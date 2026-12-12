use std::path::{Component, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use bytes::Bytes;
use connectrpc::ErrorCode;
use serde::{Deserialize, Serialize};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, timeout_at};

use crate::artifacts::{ArtifactStorage, AttemptWriter, MAX_RECORD, sha256};
use crate::manifest::{OutputWriter, PartitionWriter, member, schema_digest};
use crate::selector::{Pages, SelectorSchemas};
use crate::usage::{AttemptContext, deadline, now, timestamp};
use crate::wire::*;
use crate::{Failure, Result};

const MAX_UNARY: Duration = Duration::from_secs(30);
const MAX_BROWSE: Duration = Duration::from_secs(15);

#[async_trait]
pub trait SourceDiscovery: Send + Sync + 'static {
    async fn probe(&self, context: &AttemptContext) -> Result<ProbeConnectionResponse>;

    /// The SDK authenticates and scopes the page token. The provider only
    /// receives and returns the underlying source cursor.
    async fn browse(
        &self,
        parent: Option<&Selector>,
        page_size: u32,
        cursor: Bytes,
        context: &AttemptContext,
    ) -> Result<BrowseSourcesResponse>;

    async fn inspect(
        &self,
        selector: &Selector,
        context: &AttemptContext,
    ) -> Result<InspectSourceResponse>;
}

pub struct PlanDefinition {
    pub source_view: SourceView,
    pub output_kind: OutputKind,
    pub schema: Option<RowSchema>,
    pub max_parallelism: u32,
    pub release_descriptor: Bytes,
    /// Actual available fields when a projection is requested. Empty means
    /// no explicit projection and the complete source schema.
    pub projected_source_fields: Vec<String>,
}

#[async_trait]
pub trait PartitionedSource: Send + Sync + 'static {
    async fn plan(
        &self,
        input: &ExecutionInput,
        partitions: &mut PartitionWriter,
        context: &AttemptContext,
    ) -> Result<PlanDefinition>;

    async fn stage(
        &self,
        plan: &ScanPlan,
        partition: &Partition,
        output: &mut OutputWriter,
        context: &AttemptContext,
    ) -> Result<()>;

    /// Release the verified plan, or clean a deterministic abandoned
    /// planning attempt. Implementations must be idempotent.
    async fn release(&self, input: &ExecutionInput, plan: Option<&ScanPlan>) -> Result<()>;
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum Mode {
    Active,
    Draining,
    Disabled,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuntimeControl {
    pub epoch: u64,
    pub mode: Mode,
    pub desired_release: String,
    pub release_allowed: bool,
}

pub trait ControlSource: Send + Sync + 'static {
    fn current(&self) -> Result<RuntimeControl>;
}

pub struct FileControl(pub PathBuf);

impl ControlSource for FileControl {
    fn current(&self) -> Result<RuntimeControl> {
        let unavailable = || {
            Failure::unavailable(
                "ADMISSION_UNAVAILABLE",
                "runtime admission signal unavailable",
            )
        };
        // Pin the kubelet atomic writer generation before reading. The
        // stable field symlinks could otherwise mix two control versions.
        let directory = std::fs::read_link(self.0.join("..data")).map_err(|_| unavailable())?;
        if !matches!(directory.components().next(), Some(Component::Normal(_)))
            || directory.components().count() != 1
        {
            return Err(unavailable());
        }
        let path = self.0.join(directory);
        let field = |name| -> Result<String> {
            let value = std::fs::read_to_string(path.join(name)).map_err(|_| unavailable())?;
            if value.len() > 256 {
                return Err(unavailable());
            }
            Ok(value.trim().to_owned())
        };
        let epoch = field("epoch")?.parse().map_err(|_| unavailable())?;
        let mode = match field("mode")?.as_str() {
            "Active" => Mode::Active,
            "Draining" => Mode::Draining,
            "Disabled" => Mode::Disabled,
            _ => return Err(unavailable()),
        };
        let desired_release = field("desiredRelease")?;
        let release_allowed = field("releaseAllowed")?
            .parse()
            .map_err(|_| unavailable())?;
        Ok(RuntimeControl {
            epoch,
            mode,
            desired_release,
            release_allowed,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuntimeSettings {
    pub identity: ConnectionIdentity,
    pub observed_generation: u64,
    pub release_version: String,
    pub image_digest: String,
    pub descriptor_digest: String,
    pub capabilities: Vec<String>,
    pub partition_concurrency: u32,
    pub control_concurrency: u32,
    pub max_attempt_seconds: u64,
    pub cleanup_grace_seconds: u64,
}

#[derive(Clone, Debug)]
pub struct Peer(pub(crate) String);

pub struct Runtime<S> {
    source: Arc<S>,
    settings: RuntimeSettings,
    schemas: SelectorSchemas,
    storage: ArtifactStorage,
    control: Arc<dyn ControlSource>,
    pages: Pages,
    retiring: AtomicBool,
    partitions: Arc<Semaphore>,
    control_calls: Arc<Semaphore>,
    planning_calls: Arc<Semaphore>,
    cleanup_calls: Arc<Semaphore>,
    artifact_probe_slot: Semaphore,
}

impl<S: SourceDiscovery + PartitionedSource> Runtime<S> {
    pub fn new(
        source: S,
        settings: RuntimeSettings,
        schemas: SelectorSchemas,
        storage: ArtifactStorage,
        control: Arc<dyn ControlSource>,
        page_key: [u8; 32],
    ) -> Result<Arc<Self>> {
        let identity = &settings.identity;
        if settings.partition_concurrency == 0
            || settings.partition_concurrency > 1024
            || settings.control_concurrency == 0
            || settings.control_concurrency > 1024
            || settings.max_attempt_seconds == 0
            || settings.max_attempt_seconds > 86_400
            || settings.cleanup_grace_seconds > 600
            || identity.installation_namespace_uid.is_empty()
            || identity.workspace_namespace_uid.is_empty()
            || identity.provider_id.is_empty()
            || identity
                .connection
                .as_option()
                .is_none_or(|connection| connection.uid.is_empty())
            || !valid_digest(&identity.config_digest)
            || !valid_digest(&settings.descriptor_digest)
            || !valid_digest(&settings.image_digest)
            || release_major(&settings.release_version) != Some(identity.provider_major)
        {
            return Err(Failure::invalid(
                "RUNTIME_CONFIG_INVALID",
                "invalid immutable runtime settings",
            ));
        }
        let partitions = Arc::new(Semaphore::new(settings.partition_concurrency as usize));
        let control_calls = Arc::new(Semaphore::new(settings.control_concurrency as usize));
        let planning_calls = Arc::new(Semaphore::new(settings.control_concurrency as usize));
        let cleanup_calls = Arc::new(Semaphore::new(1));
        Ok(Arc::new(Self {
            source: Arc::new(source),
            settings,
            schemas,
            storage,
            control,
            pages: Pages::new(page_key),
            retiring: AtomicBool::new(false),
            partitions,
            control_calls,
            planning_calls,
            cleanup_calls,
            artifact_probe_slot: Semaphore::new(1),
        }))
    }

    pub fn identity(&self) -> &ConnectionIdentity {
        &self.settings.identity
    }

    pub fn retire(&self) {
        self.retiring.store(true, Ordering::Release);
    }

    pub(crate) fn max_attempt_duration(&self) -> Duration {
        Duration::from_secs(self.settings.max_attempt_seconds)
    }

    pub(crate) fn ready(&self) -> bool {
        !self.retiring.load(Ordering::Acquire)
            && self
                .control
                .current()
                .is_ok_and(|control| control.mode != Mode::Disabled)
    }

    fn role(&self, peer: &Peer, role: &str) -> bool {
        peer.0
            == crate::protocol::caller_identity(
                &self.identity().installation_namespace_uid,
                &self.identity().workspace_namespace_uid,
                role == "executor",
            )
    }

    fn authorize(
        &self,
        expected: Option<&ConnectionIdentity>,
        peer: &Peer,
        roles: &[&str],
    ) -> Result<()> {
        if expected != Some(self.identity()) || !roles.iter().any(|role| self.role(peer, role)) {
            return Err(Failure::denied(
                "peer or expected connection does not match this runtime",
            ));
        }
        Ok(())
    }

    fn capability(&self, capability: &str) -> bool {
        self.settings
            .capabilities
            .iter()
            .any(|value| value == capability)
    }

    fn budget(&self, budget: Option<&Budget>, cap: Duration) -> Result<(Budget, Instant)> {
        let budget = required(budget, "budget")?;
        let expiry = timestamp(required(budget.deadline.as_option(), "deadline")?)?;
        let remaining = expiry
            .duration_since(SystemTime::now())
            .map_err(|_| deadline())?;
        if remaining.is_zero() {
            return Err(deadline());
        }
        if budget.max_billed_bytes.is_some() && !self.capability("strict-billed-byte-budget") {
            return Err(Failure::invalid(
                "BILLED_BYTE_LIMIT_UNSUPPORTED",
                "provider cannot enforce billed bytes",
            ));
        }
        if budget.max_source_rows.is_some() && !self.capability("source-row-budget") {
            return Err(Failure::invalid(
                "SOURCE_ROW_LIMIT_UNSUPPORTED",
                "provider cannot enforce source rows",
            ));
        }
        Ok((budget.clone(), Instant::now() + remaining.min(cap)))
    }

    fn control_permit(&self) -> Result<OwnedSemaphorePermit> {
        self.control_calls
            .clone()
            .try_acquire_owned()
            .map_err(|_| overload())
    }

    pub fn info(
        &self,
        request: GetRuntimeInfoRequest,
        peer: &Peer,
    ) -> Result<GetRuntimeInfoResponse> {
        self.authorize(request.expected.as_option(), peer, &["planner", "executor"])?;
        let control = self.control.current()?;
        let ready = !self.retiring.load(Ordering::Acquire);
        let active = control.mode == Mode::Active
            && release_major(&control.desired_release) == Some(self.identity().provider_major);
        Ok(GetRuntimeInfoResponse {
            runtime: RuntimeInfo {
                identity: self.identity().clone().into(),
                observed_generation: self.settings.observed_generation,
                release_version: self.settings.release_version.clone(),
                image_digest: self.settings.image_digest.clone(),
                descriptor_digest: self.settings.descriptor_digest.clone(),
                capabilities: self.settings.capabilities.clone(),
                selector_schema_versions: self.schemas.versions(),
                partition_concurrency: self.settings.partition_concurrency,
                accepts_new_scans: ready && active && !control.release_allowed,
                accepts_partitions: ready
                    && control.mode != Mode::Disabled
                    && !control.release_allowed,
                admission_epoch: control.epoch,
                ..Default::default()
            }
            .into(),
            ..Default::default()
        })
    }

    fn discovery(
        &self,
        expected: Option<&ConnectionIdentity>,
        peer: &Peer,
        budget: Option<&Budget>,
        cap: Duration,
        capability: &str,
    ) -> Result<(AttemptContext, OwnedSemaphorePermit)> {
        self.authorize(expected, peer, &["planner"])?;
        if !self.capability(capability) {
            return Err(Failure::new(
                ErrorCode::Unimplemented,
                "CAPABILITY_UNSUPPORTED",
                "runtime does not support discovery method",
            ));
        }
        if !self.ready() {
            return Err(overload());
        }
        let (budget, expiry) = self.budget(budget, cap)?;
        let permit = self.control_permit()?;
        Ok((
            AttemptContext::new(budget, expiry, UuidString::new_id()),
            permit,
        ))
    }

    pub async fn probe_artifact_access(
        &self,
        request: ProbeArtifactAccessRequest,
        peer: &Peer,
    ) -> Result<ProbeArtifactAccessResponse> {
        self.authorize(request.expected.as_option(), peer, &["planner"])?;
        if !self.ready() {
            return Err(Failure::unavailable(
                "ADMISSION_UNAVAILABLE",
                "runtime is unavailable",
            ));
        }
        let _slot = self
            .artifact_probe_slot
            .try_acquire()
            .map_err(|_| overload())?;
        let response = tokio::time::timeout(
            Duration::from_secs(10),
            self.storage
                .probe_access(&request.nonce, request.control.as_option()),
        )
        .await
        .unwrap_or_else(|_| ProbeArtifactAccessResponse {
            outcome: "TimedOut".into(),
            ..Default::default()
        });
        Ok(response)
    }

    pub async fn probe(
        &self,
        request: ProbeConnectionRequest,
        peer: &Peer,
    ) -> Result<ProbeConnectionResponse> {
        let (context, _permit) = self.discovery(
            request.expected.as_option(),
            peer,
            request.budget.as_option(),
            MAX_UNARY,
            "probe",
        )?;
        let mut response = timeout_at(context.deadline, self.source.probe(&context))
            .await
            .map_err(|_| deadline())?
            .map_err(|error| error.with_usage(context.usage(true)))?;
        response.usage = context.usage(true).into();
        Ok(response)
    }

    pub async fn browse(
        &self,
        request: BrowseSourcesRequest,
        peer: &Peer,
    ) -> Result<BrowseSourcesResponse> {
        let (context, _permit) = self.discovery(
            request.expected.as_option(),
            peer,
            request.budget.as_option(),
            MAX_BROWSE,
            "browse",
        )?;
        let parent = request.parent.as_option();
        if let Some(parent) = parent {
            self.schemas.validate(parent)?;
        }
        let size = if request.page_size == 0 {
            100
        } else {
            request.page_size
        };
        if size > 1000 {
            return Err(Failure::invalid(
                "PAGE_SIZE_INVALID",
                "page size must be at most 1000",
            ));
        }
        let scope = Pages::scope(&(self.identity(), parent, size))?;
        let cursor = self.pages.open(&request.page_token, &scope)?;
        let mut response = timeout_at(
            context.deadline,
            self.source.browse(parent, size, cursor, &context),
        )
        .await
        .map_err(|_| deadline())?
        .map_err(|error| error.with_usage(context.usage(true)))?;
        if response.entries.len() > size as usize {
            return Err(Failure::corrupted(
                "provider browse response exceeds page limit",
            ));
        }
        for entry in &response.entries {
            if let Some(selector) = entry.selector.as_option() {
                self.schemas.validate(selector)?;
            } else if entry.selectable {
                return Err(Failure::corrupted(
                    "selectable browse entry lacks a selector",
                ));
            }
        }
        response.next_page_token = self
            .pages
            .seal(response.next_page_token.into(), scope)?
            .to_vec();
        response.usage = context.usage(true).into();
        Ok(response)
    }

    pub async fn inspect(
        &self,
        request: InspectSourceRequest,
        peer: &Peer,
    ) -> Result<InspectSourceResponse> {
        let (context, _permit) = self.discovery(
            request.expected.as_option(),
            peer,
            request.budget.as_option(),
            MAX_UNARY,
            "inspect",
        )?;
        let selector = required(request.selector.as_option(), "selector")?;
        self.schemas.validate(selector)?;
        let mut response = timeout_at(context.deadline, self.source.inspect(selector, &context))
            .await
            .map_err(|_| deadline())?
            .map_err(|error| error.with_usage(context.usage(true)))?;
        response.usage = context.usage(true).into();
        response.collected_at = now().into();
        Ok(response)
    }

    pub(crate) async fn prepare_plan(
        self: &Arc<Self>,
        request: PlanScanRequest,
        peer: &Peer,
    ) -> Result<Planning<S>> {
        self.authorize(request.expected.as_option(), peer, &["planner"])?;
        let permit = self
            .planning_calls
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                let limit = self.settings.control_concurrency;
                Failure::new(
                    ErrorCode::ResourceExhausted,
                    "RUNTIME_OVERLOADED",
                    format!("All {limit} planning slots on this connector replica are in use."),
                )
                .diagnostic(Diagnostic {
                    code: "PLANNING_CONCURRENCY_LIMIT".into(),
                    field_path: "controlConcurrency".into(),
                    message: limit.to_string(),
                    ..Default::default()
                })
                .retryable(1000)
            })?;
        let (budget, expiry) = self.budget(
            request.budget.as_option(),
            Duration::from_secs(self.settings.max_attempt_seconds),
        )?;
        timeout_at(expiry, async {
            let reference = required(request.execution_input.as_option(), "execution input")?;
            let input = self.read_input(reference).await?;
            let options = required(input.planning_options.as_option(), "planning options")?;
            let output = required(input.planning_output.as_option(), "planning output")?.clone();
            if input.authorized_planner_identity != peer.0
                || input.run_uid != request.run_uid
                || input.planning_attempt_id != request.planning_attempt_id
                || input.selector != request.selector
                || input.planning_budget != request.budget
                || input.planning_output != request.output
                || options.accepted_consistency != request.accepted_consistency
                || options.target_partition_bytes != request.target_partition_bytes
                || options.desired_parallelism != request.desired_parallelism
                || options.projected_source_fields != request.projected_source_fields
                || options.required_source_view != request.required_source_view
            {
                return Err(Failure::denied(
                    "planning request differs from the immutable execution input",
                ));
            }
            let selector = required(input.selector.as_option(), "selector")?;
            self.schemas.validate(selector)?;
            validate_options(options)?;
            self.plan_admitted(input.admission_epoch)?;
            let (context, writer) = self
                .claim(
                    "PlanScanRequest",
                    &request,
                    &output,
                    &input.planning_attempt_id,
                    budget,
                    expiry,
                )
                .await?;
            // Catch a drain/retirement observed while the marker was being created.
            self.plan_admitted(input.admission_epoch)
                .map_err(|error| error.with_usage(context.usage(true)))?;
            Ok(Planning {
                runtime: Arc::clone(self),
                input,
                reference: reference.clone(),
                writer,
                context,
                _permit: permit,
            })
        })
        .await
        .map_err(|_| deadline())?
    }

    fn plan_admitted(&self, epoch: u64) -> Result<()> {
        let control = self.control.current()?;
        if self.retiring.load(Ordering::Acquire) {
            return Err(overload());
        }
        if control.mode != Mode::Active
            || control.release_allowed
            || control.epoch != epoch
            || release_major(&control.desired_release) != Some(self.identity().provider_major)
        {
            return Err(Failure::new(
                ErrorCode::FailedPrecondition,
                "ADMISSION_CLOSED",
                "planning admission epoch is closed",
            ));
        }
        Ok(())
    }

    fn partition_admitted(&self, epoch: u64) -> Result<()> {
        let control = self.control.current()?;
        if self.retiring.load(Ordering::Acquire) {
            return Err(overload());
        }
        if control.mode == Mode::Disabled || epoch > control.epoch || control.release_allowed {
            return Err(Failure::new(
                ErrorCode::FailedPrecondition,
                "ADMISSION_CLOSED",
                "partition admission is closed",
            ));
        }
        Ok(())
    }

    pub(crate) async fn prepare_stage(
        self: &Arc<Self>,
        request: StagePartitionRequest,
        peer: &Peer,
    ) -> Result<Staging<S>> {
        self.authorize(request.expected.as_option(), peer, &["executor"])?;
        let permit = self
            .partitions
            .clone()
            .try_acquire_owned()
            .map_err(|_| overload())?;
        let (budget, expiry) = self.budget(
            request.budget.as_option(),
            Duration::from_secs(self.settings.max_attempt_seconds),
        )?;
        timeout_at(expiry, async {
            let authorization: AttemptAuthorization = self
                .storage
                .read_control(
                    required(
                        request.attempt_authorization.as_option(),
                        "attempt authorization",
                    )?,
                    "AttemptAuthorization",
                )
                .await?;
            let partition = required(request.partition.as_option(), "partition")?.clone();
            let output = required(authorization.output.as_option(), "partition output")?.clone();
            if authorization.authorized_client_identity != peer.0
                || authorization.partition_id != partition.partition_id
                || authorization.attempt_id != request.attempt_id
                || authorization.adopted_scan != request.adopted_scan
                || authorization.output != request.output
                || authorization.budget != request.budget
                || !valid_id(&authorization.attempt_id)
            {
                return Err(Failure::denied(
                    "partition request differs from the immutable attempt grant",
                ));
            }
            let adopted: AdoptedScan = self
                .storage
                .read_control(
                    required(request.adopted_scan.as_option(), "adopted scan")?,
                    "AdoptedScan",
                )
                .await?;
            let plan_ref = required(adopted.plan.as_option(), "adopted plan")?.clone();
            let input_ref =
                required(adopted.execution_input.as_option(), "execution input")?.clone();
            if request.plan.as_option() != Some(&plan_ref) {
                return Err(Failure::denied("requested plan is not the adopted plan"));
            }
            let input = self.read_input(&input_ref).await?;
            let root = required(input.staging_root.as_option(), "staging root")?;
            let planning = required(input.planning_output.as_option(), "planning output")?;
            self.nested_output(root, &output)?;
            if output.prefix.starts_with(&planning.prefix)
                || planning.prefix.starts_with(&output.prefix)
            {
                return Err(Failure::denied("partition output overlaps planning output"));
            }
            budget_within(
                &budget,
                required(input.total_budget.as_option(), "total budget")?,
            )?;
            self.partition_admitted(input.admission_epoch)?;
            let plan = self.read_plan(&input, &input_ref, &plan_ref).await?;
            if let Some(expiration) = plan.source_view.expires_at.as_option()
                && timestamp(expiration)? <= SystemTime::now()
            {
                return Err(Failure::new(
                    ErrorCode::FailedPrecondition,
                    "SOURCE_EXPIRED",
                    "pinned source view expired",
                ));
            }
            member(
                &self.storage,
                &planning.prefix,
                &plan,
                &partition,
                required(request.partition_manifest.as_option(), "partition manifest")?,
            )
            .await?;
            self.partition_admitted(input.admission_epoch)?;
            let (context, writer) = self
                .claim(
                    "StagePartitionRequest",
                    &request,
                    &output,
                    &authorization.attempt_id,
                    budget,
                    expiry,
                )
                .await?;
            self.partition_admitted(input.admission_epoch)
                .map_err(|error| error.with_usage(context.usage(true)))?;
            Ok(Staging {
                runtime: Arc::clone(self),
                plan,
                plan_ref,
                input_ref,
                partition,
                writer,
                context,
                attempt_id: authorization.attempt_id,
                _permit: permit,
            })
        })
        .await
        .map_err(|_| deadline())?
    }

    async fn claim<T: Serialize>(
        &self,
        message_type: &str,
        request: &T,
        output: &OutputScope,
        attempt_id: &str,
        budget: Budget,
        expiry: Instant,
    ) -> Result<(AttemptContext, AttemptWriter)> {
        let invocation = UuidString::new_id();
        let context = AttemptContext::new(budget.clone(), expiry, invocation.clone());
        let marker = AttemptMarker {
            attempt_id: attempt_id.into(),
            invocation_id: invocation.clone(),
            request_digest: canonical_digest(message_type, request)?,
            deadline: budget.deadline.clone(),
            ..Default::default()
        };
        context.check()?;
        self.storage.claim(output, &marker).await?;
        let writer =
            AttemptWriter::new(self.storage.clone(), output.clone(), &invocation, &context);
        Ok((context, writer))
    }

    async fn read_input(&self, reference: &ArtifactRef) -> Result<ExecutionInput> {
        let input: ExecutionInput = self
            .storage
            .read_control(reference, "ExecutionInput")
            .await?;
        if input.identity.as_option() != Some(self.identity())
            || !valid_id(&input.run_uid)
            || !valid_id(&input.planning_attempt_id)
            || input.authorized_planner_identity.is_empty()
            || input.admission_epoch == 0
        {
            return Err(Failure::denied(
                "execution input does not bind this runtime identity",
            ));
        }
        let root = required(input.staging_root.as_option(), "staging root")?;
        let output = required(input.planning_output.as_option(), "planning output")?;
        self.nested_output(root, output)?;
        budget_within(
            required(input.planning_budget.as_option(), "planning budget")?,
            required(input.total_budget.as_option(), "total budget")?,
        )?;
        Ok(input)
    }

    fn nested_output(&self, root: &OutputScope, output: &OutputScope) -> Result<()> {
        self.storage.output(root)?;
        self.storage.output(output)?;
        if root.store != output.store
            || root.prefix == output.prefix
            || !output.prefix.starts_with(&root.prefix)
        {
            return Err(Failure::denied(
                "attempt output is outside its admitted run staging root",
            ));
        }
        Ok(())
    }

    async fn read_plan(
        &self,
        input: &ExecutionInput,
        input_ref: &ArtifactRef,
        reference: &ArtifactRef,
    ) -> Result<ScanPlan> {
        let root = required(input.planning_output.as_option(), "planning output")?;
        if reference.key != format!("{}plan.json", root.prefix) {
            return Err(Failure::denied(
                "plan key differs from the fixed completion location",
            ));
        }
        let plan: ScanPlan = self
            .storage
            .read(reference, &root.prefix, "ScanPlan")
            .await?;
        let selector = required(input.selector.as_option(), "selector")?;
        if plan.identity.as_option() != Some(self.identity())
            || plan.execution_input.as_option() != Some(input_ref)
            || plan.planning_attempt_id != input.planning_attempt_id
            || plan.selector_digest != canonical_digest("Selector", selector)?
        {
            return Err(Failure::denied(
                "plan is not bound to the immutable execution input",
            ));
        }
        let marker = self
            .storage
            .fixed::<AttemptMarker>(root, "marker.json", "AttemptMarker")
            .await?
            .ok_or_else(|| Failure::corrupted("completed plan is missing its write-once marker"))?
            .1;
        if marker.attempt_id != input.planning_attempt_id
            || plan
                .planning_usage
                .as_option()
                .is_none_or(|usage| !usage.r#final || usage.invocation_id != marker.invocation_id)
        {
            return Err(Failure::corrupted(
                "completed plan does not identify its winning invocation",
            ));
        }
        let options = required(input.planning_options.as_option(), "planning options")?;
        check_view(
            required(plan.source_view.as_option(), "source view")?,
            options,
            false,
        )?;
        check_kind(plan.output_kind.as_known(), plan.schema.as_option())?;
        if plan.max_parallelism == 0 || plan.release_descriptor.len() > 64 * 1024 {
            return Err(Failure::corrupted(
                "completed plan has invalid execution bounds",
            ));
        }
        Ok(plan)
    }

    pub async fn release(
        &self,
        request: ReleaseScanRequest,
        peer: &Peer,
    ) -> Result<ReleaseScanResponse> {
        self.authorize(request.expected.as_option(), peer, &["planner"])?;
        let _permit = self
            .cleanup_calls
            .clone()
            .try_acquire_owned()
            .map_err(|_| overload())?;
        timeout_at(Instant::now() + MAX_UNARY, async {
            let input_ref = required(request.execution_input.as_option(), "execution input")?;
            let input = self.read_input(input_ref).await?;
            if input.authorized_planner_identity != peer.0 {
                return Err(Failure::denied("caller is not the authorized planner"));
            }
            let plan = match request.target {
                Some(release_scan_request::Target::Plan(reference)) => {
                    Some(self.read_plan(&input, input_ref, &reference).await?)
                }
                Some(release_scan_request::Target::AbandonedPlanningAttempt(true)) => {
                    let expiry = timestamp(required(
                        input.planning_budget.deadline.as_option(),
                        "planning deadline",
                    )?)?
                    .checked_add(Duration::from_secs(self.settings.cleanup_grace_seconds))
                    .ok_or_else(deadline)?;
                    if SystemTime::now() < expiry {
                        return Err(Failure::new(
                            ErrorCode::FailedPrecondition,
                            "ATTEMPT_NOT_QUIESCENT",
                            "abandoned planning deadline and grace have not elapsed",
                        ));
                    }
                    let output = required(input.planning_output.as_option(), "planning output")?;
                    match self
                        .storage
                        .fixed::<ScanPlan>(output, "plan.json", "ScanPlan")
                        .await?
                    {
                        Some((reference, _)) => {
                            Some(self.read_plan(&input, input_ref, &reference).await?)
                        }
                        None => None,
                    }
                }
                _ => {
                    return Err(Failure::invalid(
                        "RELEASE_TARGET_INVALID",
                        "release must name exactly one cleanup target",
                    ));
                }
            };
            self.source.release(&input, plan.as_ref()).await?;
            Ok(ReleaseScanResponse {
                released: true,
                ..Default::default()
            })
        })
        .await
        .map_err(|_| deadline())?
    }
}

struct UuidString;

impl UuidString {
    fn new_id() -> String {
        uuid::Uuid::new_v4().hyphenated().to_string()
    }
}

pub(crate) struct Planning<S> {
    runtime: Arc<Runtime<S>>,
    input: ExecutionInput,
    reference: ArtifactRef,
    writer: AttemptWriter,
    pub(crate) context: AttemptContext,
    _permit: OwnedSemaphorePermit,
}

impl<S: SourceDiscovery + PartitionedSource> Planning<S> {
    pub(crate) async fn run(self) -> Result<ArtifactRef> {
        let Self {
            runtime,
            input,
            reference,
            writer,
            context,
            _permit,
        } = self;
        let result = timeout_at(context.deadline, async {
            let mut partitions = PartitionWriter::new(writer);
            let definition = runtime
                .source
                .plan(&input, &mut partitions, &context)
                .await?;
            let options = required(input.planning_options.as_option(), "planning options")?;
            check_view(&definition.source_view, options, true)?;
            let output_kind = check_kind(Some(definition.output_kind), definition.schema.as_ref())?;
            let capability = match output_kind {
                OutputKind::OriginalFiles => "original-files",
                OutputKind::LogicalRows => "logical-rows",
                _ => unreachable!(),
            };
            if !runtime.capability(capability)
                || definition.max_parallelism == 0
                || definition.release_descriptor.len() > 64 * 1024
                || !strict_sorted(&definition.projected_source_fields)
                || !options
                    .projected_source_fields
                    .iter()
                    .all(|field| definition.projected_source_fields.contains(field))
            {
                return Err(Failure::corrupted(
                    "provider returned unsupported plan settings",
                ));
            }
            let (writer, index, count) = partitions.finish().await?;
            let selector = required(input.selector.as_option(), "selector")?;
            let plan = ScanPlan {
                scan_id: input.planning_attempt_id.clone(),
                identity: input.identity,
                execution_input: reference.into(),
                selector_digest: canonical_digest("Selector", selector)?,
                source_view: definition.source_view.into(),
                output_kind: output_kind.into(),
                schema: definition.schema.into(),
                partition_count: count,
                partition_index: index.into(),
                max_parallelism: definition
                    .max_parallelism
                    .min(options.desired_parallelism.unwrap_or(u32::MAX)),
                release_descriptor: definition.release_descriptor.to_vec(),
                projected_source_fields: definition.projected_source_fields,
                planning_attempt_id: input.planning_attempt_id,
                planning_usage: context.usage(true).into(),
                ..Default::default()
            };
            writer.complete("plan.json", "ScanPlan", &plan).await
        })
        .await;
        // A dropped or timed-out future may leave a source request or upload
        // in flight, so deadline/transport failures cannot settle reservation.
        result
            .map_err(|_| deadline())?
            .map_err(|error| error.with_usage(context.usage(true)))
    }
}

pub(crate) struct Staging<S> {
    runtime: Arc<Runtime<S>>,
    plan: ScanPlan,
    plan_ref: ArtifactRef,
    input_ref: ArtifactRef,
    partition: Partition,
    writer: AttemptWriter,
    pub(crate) context: AttemptContext,
    attempt_id: String,
    _permit: OwnedSemaphorePermit,
}

impl<S: SourceDiscovery + PartitionedSource> Staging<S> {
    pub(crate) async fn run(self) -> Result<ArtifactRef> {
        let Self {
            runtime,
            plan,
            plan_ref,
            input_ref,
            partition,
            writer,
            context,
            attempt_id,
            _permit,
        } = self;
        let result = timeout_at(context.deadline, async {
            if let Some(expiration) = plan.source_view.expires_at.as_option()
                && timestamp(expiration)? <= SystemTime::now()
            {
                return Err(Failure::new(
                    ErrorCode::FailedPrecondition,
                    "SOURCE_EXPIRED",
                    "pinned source view expired",
                ));
            }
            let kind = check_kind(plan.output_kind.as_known(), plan.schema.as_option())?;
            let schema_digest = plan.schema.as_option().map(schema_digest).transpose()?;
            let mut output = OutputWriter::new(writer, kind, schema_digest);
            runtime
                .source
                .stage(&plan, &partition, &mut output, &context)
                .await?;
            let (writer, index, object_count, row_count) = output.finish().await?;
            let receipt = PartitionReceipt {
                plan: plan_ref.into(),
                partition_id: partition.partition_id,
                partition_ordinal: partition.ordinal,
                attempt_id,
                identity: plan.identity,
                execution_input: input_ref.into(),
                output_index: index.into(),
                usage: context.usage(true).into(),
                row_count,
                object_count,
                completed_at: now().into(),
                ..Default::default()
            };
            writer
                .complete("receipt.json", "PartitionReceipt", &receipt)
                .await
        })
        .await;
        result
            .map_err(|_| deadline())?
            .map_err(|error| error.with_usage(context.usage(true)))
    }
}

fn overload() -> Failure {
    Failure::new(
        ErrorCode::ResourceExhausted,
        "RUNTIME_OVERLOADED",
        "runtime has no available capacity",
    )
    .retryable(1000)
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn valid_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|value| {
        value.len() == 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn release_major(version: &str) -> Option<u32> {
    version.split_once('.')?.0.parse().ok()
}

fn required<'a, T>(value: Option<&'a T>, name: &'static str) -> Result<&'a T> {
    value.ok_or_else(|| Failure::invalid("FIELD_REQUIRED", format!("missing {name}")))
}

pub(crate) fn canonical_digest<T: Serialize>(name: &str, value: &T) -> Result<String> {
    let bytes = crate::protocol::canonical_payload(&format!("prokrust.connector.v1.{name}"), value)
        .map_err(|_| Failure::invalid("REQUEST_INVALID", "cannot hash canonical request"))?;
    if bytes.len() > MAX_RECORD {
        return Err(Failure::invalid(
            "REQUEST_INVALID",
            "canonical request exceeds size limit",
        ));
    }
    Ok(sha256(&bytes))
}

fn budget_within(attempt: &Budget, total: &Budget) -> Result<()> {
    let expiration =
        |budget: &Budget| timestamp(required(budget.deadline.as_option(), "budget deadline")?);
    let within = |child: Option<u64>, parent: Option<u64>| {
        parent.is_none_or(|cap| child.is_some_and(|value| value <= cap))
    };
    if expiration(attempt)? > expiration(total)?
        || !within(attempt.max_source_bytes, total.max_source_bytes)
        || !within(attempt.max_staged_bytes, total.max_staged_bytes)
        || !within(attempt.max_source_requests, total.max_source_requests)
        || !within(attempt.max_source_rows, total.max_source_rows)
        || !within(attempt.max_billed_bytes, total.max_billed_bytes)
    {
        return Err(Failure::denied(
            "attempt budget exceeds its admitted run budget",
        ));
    }
    Ok(())
}

fn strict_sorted<T: Ord>(values: &[T]) -> bool {
    values.windows(2).all(|pair| pair[0] < pair[1])
}

fn validate_options(options: &PlanningOptions) -> Result<()> {
    let values = options
        .accepted_consistency
        .iter()
        .map(|value| match value.as_known() {
            Some(Consistency::AtomicSourceSnapshot) => Ok(1),
            Some(Consistency::VersionedMembership) => Ok(2),
            _ => Err(Failure::invalid(
                "CONSISTENCY_UNSUPPORTED",
                "unsupported consistency enum",
            )),
        })
        .collect::<Result<Vec<_>>>()?;
    if values.is_empty()
        || !strict_sorted(&values)
        || !strict_sorted(&options.projected_source_fields)
        || options.projected_source_fields.iter().any(String::is_empty)
        || options.target_partition_bytes == Some(0)
        || options.desired_parallelism == Some(0)
    {
        return Err(Failure::invalid(
            "PLANNING_OPTIONS_INVALID",
            "invalid or non-canonical planning options",
        ));
    }
    if let Some(view) = options.required_source_view.as_option() {
        check_view(view, options, true)?;
    }
    Ok(())
}

fn check_view(view: &SourceView, options: &PlanningOptions, fresh: bool) -> Result<()> {
    if !matches!(
        view.consistency.as_known(),
        Some(Consistency::AtomicSourceSnapshot | Consistency::VersionedMembership)
    ) || !options.accepted_consistency.contains(&view.consistency)
        || options
            .required_source_view
            .as_option()
            .is_some_and(|required| required != view)
        || view.source_identity.is_empty()
        || view.snapshot_descriptor.is_empty()
        || view.snapshot_descriptor.len() > 64 * 1024
    {
        return Err(Failure::new(
            ErrorCode::FailedPrecondition,
            "SOURCE_VIEW_UNSUPPORTED",
            "provider cannot honor the requested immutable source view",
        ));
    }
    timestamp(required(
        view.resolved_at.as_option(),
        "source resolution time",
    )?)?;
    if let Some(expiration) = view.expires_at.as_option()
        && timestamp(expiration)? <= SystemTime::now()
        && fresh
    {
        return Err(Failure::new(
            ErrorCode::FailedPrecondition,
            "SOURCE_EXPIRED",
            "pinned source view expired",
        ));
    }
    Ok(())
}

fn check_kind(kind: Option<OutputKind>, schema: Option<&RowSchema>) -> Result<OutputKind> {
    match kind {
        Some(OutputKind::OriginalFiles) => Ok(OutputKind::OriginalFiles),
        Some(OutputKind::LogicalRows) if schema.is_some() => Ok(OutputKind::LogicalRows),
        _ => Err(Failure::invalid(
            "OUTPUT_KIND_UNSUPPORTED",
            "logical rows require a schema and the output kind must be supported",
        )),
    }
}
