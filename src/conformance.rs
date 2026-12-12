//! In-memory runtime and artifact store for provider tests.
//! Enable `conformance` in the provider's development dependencies.

use std::sync::{Arc, Mutex};

use crate::wire::*;
use crate::*;
use bytes::Bytes;

#[cfg(test)]
mod tests;
const CONTROL_CONCURRENCY: u32 = 2;

struct Control(Mutex<RuntimeControl>);

impl ControlSource for Control {
    fn current(&self) -> Result<RuntimeControl> {
        Ok(self.0.lock().unwrap().clone())
    }
}

struct Fixture<S> {
    runtime: Arc<Runtime<S>>,
    storage: ArtifactStorage,
    selector: Selector,
    projection: Vec<String>,
    #[cfg(test)]
    control: Arc<Control>,
    store: ResourceRef,
    planner: Peer,
    executor: Peer,
}

impl<S: SourceDiscovery + PartitionedSource> Fixture<S> {
    fn new(
        source: S,
        schemas: SelectorSchemas,
        selector: Selector,
        projection: Vec<String>,
        logical: bool,
    ) -> Result<Self> {
        let store = ResourceRef {
            api_version: "ml.prokrust.ai/v1".into(),
            kind: "ArtifactStore".into(),
            namespace: "test".into(),
            name: "store".into(),
            uid: "store-uid".into(),
            ..Default::default()
        };
        let identity = ConnectionIdentity {
            installation_namespace_uid: "inst".into(),
            workspace_namespace_uid: "workspace".into(),
            connection: ResourceRef {
                api_version: "fixture.example/v1".into(),
                kind: "Fixture".into(),
                namespace: "workspace-name".into(),
                name: "fixture".into(),
                uid: "connection-uid".into(),
                ..Default::default()
            }
            .into(),
            provider_id: "example/fixture".into(),
            provider_major: 1,
            config_digest: format!("sha256:{}", "0".repeat(64)),
            ..Default::default()
        };
        let settings = RuntimeSettings {
            identity,
            observed_generation: 1,
            release_version: "1.0.0".into(),
            image_digest: format!("sha256:{}", "1".repeat(64)),
            descriptor_digest: format!("sha256:{}", "2".repeat(64)),
            capabilities: vec![
                "probe".into(),
                "source-row-budget".into(),
                "inspect".into(),
                if logical {
                    "logical-rows".into()
                } else {
                    "original-files".into()
                },
            ],
            partition_concurrency: 2,
            control_concurrency: CONTROL_CONCURRENCY,
            max_attempt_seconds: 120,
            cleanup_grace_seconds: 0,
        };
        let control = Arc::new(Control(Mutex::new(RuntimeControl {
            epoch: 1,
            mode: Mode::Active,
            desired_release: "1.0.0".into(),
            release_allowed: false,
        })));
        let storage = ArtifactStorage::in_memory(store.clone());
        let runtime = Runtime::new(
            source,
            settings,
            schemas,
            storage.clone(),
            control.clone(),
            [7; 32],
        )?;
        Ok(Self {
            runtime,
            storage,
            selector,
            projection,
            #[cfg(test)]
            control,
            store,
            planner: Peer(protocol::caller_identity("inst", "workspace", false)),
            executor: Peer(protocol::caller_identity("inst", "workspace", true)),
        })
    }

    fn scope(&self, prefix: &str) -> OutputScope {
        OutputScope {
            store: self.store.clone().into(),
            prefix: prefix.into(),
            ..Default::default()
        }
    }

    fn budget(&self, seconds: i64) -> Budget {
        let mut deadline = now();
        deadline.seconds += seconds;
        Budget {
            deadline: deadline.into(),
            max_source_bytes: Some(1024),
            max_staged_bytes: Some(65_536),
            max_source_requests: Some(3),
            ..Default::default()
        }
    }

    async fn plan_request(&self, seconds: i64) -> PlanScanRequest {
        self.plan_request_for(seconds, "run").await
    }

    async fn plan_request_for(&self, seconds: i64, run: &str) -> PlanScanRequest {
        let selector = self.selector.clone();
        let identity = self.runtime.identity().clone();
        let budget = self.budget(seconds);
        let output = self.scope(&format!("staging/{run}/plan/"));
        let options = PlanningOptions {
            accepted_consistency: vec![Consistency::AtomicSourceSnapshot.into()],
            projected_source_fields: self.projection.clone(),
            desired_parallelism: Some(1),
            ..Default::default()
        };
        let input = ExecutionInput {
            identity: identity.clone().into(),
            run_uid: run.into(),
            admission_epoch: 1,
            selector: selector.clone().into(),
            definition_digest: "frozen".into(),
            total_budget: self.budget(90).into(),
            staging_root: self.scope(&format!("staging/{run}/")).into(),
            purpose: "snapshot".into(),
            accepted_at: now().into(),
            planning_attempt_id: "planning-attempt".into(),
            planning_budget: budget.clone().into(),
            planning_output: output.clone().into(),
            planning_options: options.clone().into(),
            authorized_planner_identity: self.planner.0.clone(),
            ..Default::default()
        };
        let execution_input = self
            .storage
            .test_record(
                &format!("control/{run}/input.json"),
                "ExecutionInput",
                &input,
            )
            .await;
        PlanScanRequest {
            expected: identity.into(),
            run_uid: input.run_uid,
            planning_attempt_id: input.planning_attempt_id,
            execution_input: execution_input.into(),
            selector: selector.into(),
            accepted_consistency: options.accepted_consistency,
            budget: budget.into(),
            output: output.into(),
            desired_parallelism: options.desired_parallelism,
            projected_source_fields: options.projected_source_fields,
            ..Default::default()
        }
    }

    async fn stage_request(
        &self,
        planning: &PlanScanRequest,
        plan_ref: &ArtifactRef,
        budget: Budget,
    ) -> StagePartitionRequest {
        let plan: ScanPlan = self
            .storage
            .read(plan_ref, &planning.output.prefix, "ScanPlan")
            .await
            .unwrap();
        let index: ManifestIndex = self
            .storage
            .read(
                &plan.partition_index,
                &planning.output.prefix,
                "ManifestIndex",
            )
            .await
            .unwrap();
        let Some(manifest_index::Contents::Leaves(shards)) = index.contents else {
            panic!("expected manifest leaf index")
        };
        let manifest_ref = shards.shards[0].artifact.clone();
        let manifest: PartitionManifest = self
            .storage
            .read(&manifest_ref, &planning.output.prefix, "PartitionManifest")
            .await
            .unwrap();
        let partition = manifest.partitions[0].clone();
        let adopted = AdoptedScan {
            execution_input: planning.execution_input.clone(),
            plan: plan_ref.clone().into(),
            adopted_at: now().into(),
            ..Default::default()
        };
        let adopted = self
            .storage
            .test_record("control/adopted.json", "AdoptedScan", &adopted)
            .await;
        let output = self.scope("staging/run/stage/");
        let grant = AttemptAuthorization {
            adopted_scan: adopted.clone().into(),
            partition_id: partition.partition_id.clone(),
            attempt_id: "partition-attempt".into(),
            output: output.clone().into(),
            budget: budget.clone().into(),
            authorized_client_identity: self.executor.0.clone(),
            ..Default::default()
        };
        let grant = self
            .storage
            .test_record("control/grant.json", "AttemptAuthorization", &grant)
            .await;
        StagePartitionRequest {
            expected: self.runtime.identity().clone().into(),
            adopted_scan: adopted.into(),
            plan: plan_ref.clone().into(),
            partition: partition.into(),
            partition_manifest: manifest_ref,
            attempt_id: "partition-attempt".into(),
            attempt_authorization: grant.into(),
            output: output.into(),
            budget: budget.into(),
            ..Default::default()
        }
    }
}

/// Run an atomic snapshot with one partition and one original file.
/// This uses the SDK's real grants, plan adoption, manifests and output writer.
/// Supply a local fixture with at most 1 KiB of source data and 64 KiB of staged
/// data per attempt. Source code runs as provided, including any network calls.
pub async fn scan_single_file<S: SourceDiscovery + PartitionedSource>(
    source: S,
    schemas: SelectorSchemas,
    selector: Selector,
) -> Result<Bytes> {
    let fixture = Fixture::new(source, schemas, selector, vec![], false)?;
    let planning = fixture.plan_request(30).await;
    let plan_ref = fixture
        .runtime
        .prepare_plan(planning.clone(), &fixture.planner)
        .await?
        .run()
        .await?;
    let plan: ScanPlan = fixture
        .storage
        .read(&plan_ref, &planning.output.prefix, "ScanPlan")
        .await?;
    if plan.partition_count != 1 {
        return Err(Failure::corrupted("expected exactly one fixture partition"));
    }
    let stage = fixture
        .stage_request(&planning, &plan_ref, fixture.budget(30))
        .await;
    let receipt_ref = fixture
        .runtime
        .prepare_stage(stage.clone(), &fixture.executor)
        .await?
        .run()
        .await?;
    let prefix = &stage.output.prefix;
    let receipt: PartitionReceipt = fixture
        .storage
        .read(&receipt_ref, prefix, "PartitionReceipt")
        .await?;
    if receipt.object_count != 1 || !receipt.usage.r#final {
        return Err(Failure::corrupted("expected a final single-file receipt"));
    }
    let index: ManifestIndex = fixture
        .storage
        .read(&receipt.output_index, prefix, "ManifestIndex")
        .await?;
    let Some(manifest_index::Contents::Leaves(leaves)) = index.contents else {
        return Err(Failure::corrupted("expected a fixture leaf index"));
    };
    let manifest: OutputManifest = fixture
        .storage
        .read(&leaves.shards[0].artifact, prefix, "OutputManifest")
        .await?;
    let Some(output_entry::Output::OriginalFile(file)) = &manifest.entries[0].output else {
        return Err(Failure::corrupted("expected an original file"));
    };
    let bytes = fixture.storage.test_bytes(&file.bytes.key).await;
    if file.source.content_sha256.as_deref() != Some(crate::artifacts::sha256(&bytes).as_str()) {
        return Err(Failure::corrupted(
            "fixture bytes differ from source digest",
        ));
    }
    Ok(bytes)
}
