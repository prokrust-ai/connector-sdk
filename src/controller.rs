//! Installation-scoped reconciliation for external connection pools.
mod status_reference;
#[cfg(test)]
mod workspace_tests;
use status_reference::Outcome;

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use k8s_openapi::api::core::v1::{ConfigMap, Namespace, Pod};
use kube::api::{
    ApiResource, DeleteParams, DynamicObject, GroupVersionKind, ListParams, Patch, PatchParams,
    PostParams, Preconditions,
};
use kube::{Api, Client, ResourceExt};
mod enrollment;
use enrollment::{EnrollmentPhase, INSTALLATION_LABEL, namespace_enrollment};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::runtime::{Mode, RuntimeControl, RuntimeSettings};
use crate::wire::{ConnectionIdentity, ResourceRef};
use crate::{Failure, Result, now, shutdown_signal};

pub const CONNECTION_UID: &str = "prokrust.ai/connector-uid";
pub const WORKSPACE_UID: &str = "prokrust.ai/connector-workspace-uid";
pub const INSTALLATION_UID: &str = "prokrust.ai/connector-installation-uid";
const PROVIDER: &str = "prokrust.ai/connector-provider";
const RELEASE: &str = "prokrust.ai/connector-release";
const FINALIZER: &str = "prokrust.ai/connector-runtime";
const ARTIFACT_SECRET_PREFIX: &str = "prokrust-connector-runtime-artifact-";
const POLL: Duration = Duration::from_secs(3);

pub struct ControllerProvider {
    pub provider_id: &'static str,
    pub release: &'static str,
    pub api_version: &'static str,
    pub kind: &'static str,
    pub plural: &'static str,
    pub capabilities: &'static [&'static str],
    pub connection_schema: &'static str,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Settings {
    release: String,
    runtime_image: String,
    descriptor_digest: String,
    runtime_service_account_name: String,
    /// Exact namespaces used to render this provider's workspace RoleBindings.
    workspace_rbac_bindings: BTreeSet<String>,
    /// Installer-selected audience. Connection authors cannot select token audiences or paths.
    #[serde(default)]
    runtime_source_token_audience: Option<String>,
    #[serde(default)]
    runtime_artifact_credentials_secret_name: Option<String>,
    #[serde(default)]
    runtime_node_selector: BTreeMap<String, String>,
    #[serde(default)]
    runtime_tolerations: Vec<Value>,
    replicas: u32,
    partition_concurrency: u32,
    control_concurrency: u32,
    max_attempt_seconds: u64,
    cleanup_grace_seconds: u64,
    #[serde(default)]
    egress: Vec<Value>,
    #[serde(default)]
    resources: Value,
    #[serde(default)]
    provider_config: Value,
}

#[derive(Clone, Copy)]
struct Root {
    suffix: &'static str,
    kind: &'static str,
    group: &'static str,
    version: &'static str,
    plural: &'static str,
}

const ROOTS: &[Root] = &[
    Root {
        suffix: "-network",
        kind: "NetworkPolicy",
        group: "networking.k8s.io",
        version: "v1",
        plural: "networkpolicies",
    },
    Root {
        suffix: "",
        kind: "Service",
        group: "",
        version: "v1",
        plural: "services",
    },
    Root {
        suffix: "",
        kind: "Deployment",
        group: "apps",
        version: "v1",
        plural: "deployments",
    },
];

impl Root {
    fn api(self, client: Client, namespace: &str) -> Api<DynamicObject> {
        let gvk = GroupVersionKind::gvk(self.group, self.version, self.kind);
        Api::namespaced_with(
            client,
            namespace,
            &ApiResource::from_gvk_with_plural(&gvk, self.plural),
        )
    }

    fn version(self) -> String {
        if self.group.is_empty() {
            self.version.into()
        } else {
            format!("{}/{}", self.group, self.version)
        }
    }
}

struct Controller {
    client: Client,
    installation: String,
    installation_uid: String,
    provider: ControllerProvider,
    settings: Settings,
    schema: jsonschema::Validator,
    connection: ApiResource,
}

pub async fn run(provider: ControllerProvider) -> Result<()> {
    let unavailable = || {
        Failure::unavailable(
            "KUBERNETES_UNAVAILABLE",
            "could not configure provider controller",
        )
    };
    let installation = std::env::var("POD_NAMESPACE").map_err(|_| unavailable())?;
    let settings: Settings = serde_json::from_slice(
        &tokio::fs::read("/etc/prokrust/controller/settings.json")
            .await
            .map_err(|_| unavailable())?,
    )
    .map_err(|_| {
        Failure::invalid(
            "CONTROLLER_CONFIG_INVALID",
            "invalid provider controller configuration",
        )
    })?;
    let image = settings
        .runtime_image
        .rsplit_once('@')
        .filter(|(name, _)| !name.is_empty());
    if image.is_none_or(|(_, digest)| !digest.starts_with("sha256:") || digest.len() != 71)
        || settings.replicas == 0
        || settings.replicas > 128
        || settings.runtime_service_account_name.is_empty()
        || settings
            .runtime_source_token_audience
            .as_deref()
            .is_some_and(|audience| !source_token_audience(audience))
        || settings
            .runtime_artifact_credentials_secret_name
            .as_deref()
            .is_some_and(|name| !artifact_secret_name(name))
        || major(&settings.release).is_none()
        || settings.release != provider.release
    {
        return Err(Failure::invalid(
            "CONTROLLER_CONFIG_INVALID",
            "invalid runtime release, image, service account or replica count",
        ));
    }
    let schema = jsonschema::validator_for(
        &serde_json::from_str(provider.connection_schema).map_err(|_| unavailable())?,
    )
    .map_err(|_| unavailable())?;
    let (group, version) = provider
        .api_version
        .split_once('/')
        .ok_or_else(unavailable)?;
    let gvk = GroupVersionKind::gvk(group, version, provider.kind);
    let connection = ApiResource::from_gvk_with_plural(&gvk, provider.plural);
    let client = Client::try_default().await.map_err(|_| unavailable())?;
    let system: Namespace = Api::all(client.clone())
        .get(&installation)
        .await
        .map_err(|_| unavailable())?;
    let installation_uid = system.uid().ok_or_else(unavailable)?;
    let controller = Controller {
        client,
        installation,
        installation_uid,
        provider,
        settings,
        schema,
        connection,
    };
    let shutdown = shutdown_signal()?;
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            result = controller.sweep() => {
                if let Err(error) = result {
                    controller.log_failure("Controller sweep failed", None, &error);
                }
            }
        }
        tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            _ = tokio::time::sleep(POLL) => {},
        }
    }
}

fn failure_event(provider: &str, message: &str, namespace: Option<&str>, error: &Failure) -> Value {
    json!({
        "level": "error", "component": "connector-controller",
        "provider": provider.strip_prefix("prokrust.ai/").unwrap_or(provider),
        "message": message, "namespace": namespace, "reason": error.reason(),
        "error": error.to_string(),
    })
}

impl Controller {
    fn log_failure(&self, message: &str, namespace: Option<&str>, error: &Failure) {
        let event = failure_event(self.provider.provider_id, message, namespace, error);
        eprintln!("{event}");
    }

    async fn sweep(&self) -> Result<()> {
        let namespaces: Api<Namespace> = Api::all(self.client.clone());
        let mut cursor = None;
        let selector = format!("{INSTALLATION_LABEL}={}", self.installation);
        loop {
            let params = page(cursor.as_deref()).labels(&selector);
            let listed = namespaces.list(&params).await.map_err(kube_error)?;
            for namespace in listed.items {
                let phase = namespace_enrollment(&namespace, &self.installation);
                if matches!(
                    phase,
                    Some(EnrollmentPhase::Ready | EnrollmentPhase::Draining)
                ) && let Err(error) = self
                    .workspace(&namespace, phase == Some(EnrollmentPhase::Ready))
                    .await
                {
                    self.log_failure(
                        "Workspace reconciliation failed",
                        Some(&namespace.name_any()),
                        &error,
                    );
                }
            }
            cursor = next(listed.metadata.continue_);
            if cursor.is_none() {
                return Ok(());
            }
        }
    }

    async fn workspace(&self, namespace: &Namespace, ready: bool) -> Result<()> {
        let name = namespace.name_any();
        if !self.settings.workspace_rbac_bindings.contains(&name) {
            return Ok(());
        }
        let api = Api::namespaced_with(self.client.clone(), &name, &self.connection);
        let mut cursor = None;
        loop {
            let listed = api
                .list(&page(cursor.as_deref()))
                .await
                .map_err(kube_error)?;
            for connection in listed.items {
                if let Err(error) = self.reconcile(&api, namespace, ready, connection).await {
                    self.log_failure("Connection reconciliation failed", Some(&name), &error);
                }
            }
            cursor = next(listed.metadata.continue_);
            if cursor.is_none() {
                return Ok(());
            }
        }
    }

    async fn reconcile(
        &self,
        connections: &Api<DynamicObject>,
        namespace: &Namespace,
        namespace_ready: bool,
        connection: DynamicObject,
    ) -> Result<()> {
        let name = connection.name_any();
        let namespace_name = namespace.name_any();
        let uid = connection.uid().ok_or_else(invalid_connection)?;
        let workspace_uid = namespace.uid().ok_or_else(invalid_connection)?;
        if !uid
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            || uid.len() > 42
        {
            return Err(invalid_connection());
        }
        let base = format!("connector-{uid}");
        let generation = connection.metadata.generation.unwrap_or(1);
        let deleting = connection.metadata.deletion_timestamp.is_some();
        let finalized = connection
            .finalizers()
            .iter()
            .any(|value| value == FINALIZER);
        if !finalized {
            if !deleting && namespace_ready {
                let mut finalizers = connection.finalizers().to_vec();
                finalizers.push(FINALIZER.into());
                patch_finalizers(connections, &connection, finalizers).await?;
            }
            return Ok(());
        }

        let mut status = connection
            .data
            .get("status")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let control_api: Api<ConfigMap> = Api::namespaced(self.client.clone(), &namespace_name);
        let control_map = control_api.get_opt(&base).await.map_err(kube_error)?;
        let control = control_map.as_ref().and_then(control_from);
        condition(
            &mut status,
            artifact_access_outcome(
                control_map.as_ref(),
                control.as_ref(),
                generation,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
            ),
            generation,
        );
        let labels = BTreeMap::from([
            (CONNECTION_UID, uid.clone()),
            (WORKSPACE_UID, workspace_uid.clone()),
            (INSTALLATION_UID, self.installation_uid.clone()),
        ]);

        if deleting
            || control
                .as_ref()
                .is_some_and(|control| control.mode == Mode::Disabled)
        {
            close_admission(&mut status, control.as_ref(), generation);
            let released = if let Some(control) = control
                .as_ref()
                .filter(|control| control.release_allowed && control.mode != Mode::Active)
            {
                let mut recovered = false;
                for root in ROOTS {
                    let api = root.api(self.client.clone(), &namespace_name);
                    let name = format!("{base}{}", root.suffix);
                    if let Some(current) = api.get_opt(&name).await.map_err(kube_error)? {
                        self.verify_owner(
                            &current,
                            &labels,
                            status["rootUIDs"][root.kind].as_str(),
                        )?;
                        if status["rootUIDs"][root.kind].is_null() {
                            status["rootUIDs"][root.kind] =
                                json!(current.uid().ok_or_else(invalid_connection)?);
                            recovered = true;
                        }
                    }
                }
                if recovered {
                    return update_status(connections, &connection, status).await;
                }
                self.teardown(&namespace_name, &base, &labels, &status)
                    .await?
                    .then_some(control.epoch)
            } else {
                None
            };
            if deleting && released.is_some() {
                let finalizers = connection
                    .finalizers()
                    .iter()
                    .filter(|value| value.as_str() != FINALIZER)
                    .cloned()
                    .collect();
                return patch_finalizers(connections, &connection, finalizers).await;
            }
            if let Some(epoch) = released {
                status["runtime"]["readyReplicas"] = json!(0);
                status["runtime"]["releaseVersions"] = json!([]);
                status["releasedEpoch"] = json!(epoch);
                status["rootUIDs"] = json!({});
                runtime_ready(&mut status, 0, generation);
            } else if status["runtime"]["serviceUID"].is_string()
                && status["runtime"]["deploymentUID"].is_string()
            {
                let (ready, releases) = self.ready_pods(&namespace_name, &labels).await?;
                status["runtime"]["readyReplicas"] = json!(ready);
                status["runtime"]["releaseVersions"] = json!(releases);
                runtime_ready(&mut status, ready, generation);
            }
            return update_status(connections, &connection, status).await;
        }

        let Some(control) = control else {
            return update_status(connections, &connection, status).await;
        };
        if status["releasedEpoch"]
            .as_u64()
            .is_some_and(|epoch| control.epoch <= epoch)
        {
            return Ok(());
        }
        let spec = connection.data.get("spec").ok_or_else(invalid_connection)?;
        if !self.schema.is_valid(spec) || crate::selector::check_json(spec, 1).is_err() {
            condition(&mut status, Outcome::InvalidConnectionSpec, generation);
            return update_status(connections, &connection, status).await;
        }
        let credential = match Self::credential_binding(spec) {
            Ok(credential) => credential,
            Err(_) => {
                condition(
                    &mut status,
                    Outcome::CredentialBindingUnavailable,
                    generation,
                );
                return update_status(connections, &connection, status).await;
            }
        };
        let mut runtime =
            self.runtime_settings(&name, &namespace_name, uid, workspace_uid, generation, spec)?;
        let deployment_api = ROOTS[2].api(self.client.clone(), &namespace_name);
        let mut deployment = deployment_api.get_opt(&base).await.map_err(kube_error)?;
        let previous_major = deployment
            .as_ref()
            .map(|deployment| {
                self.verify_owner(
                    deployment,
                    &labels,
                    status["rootUIDs"]["Deployment"].as_str(),
                )?;
                deployment
                    .annotations()
                    .get(RELEASE)
                    .and_then(|release| major(release))
                    .ok_or_else(invalid_connection)
            })
            .transpose()?;
        let compatible =
            previous_major.is_none_or(|major| major == runtime.identity.provider_major);
        let can_roll = namespace_ready
            && control.desired_release == self.settings.release
            && (compatible && control.mode == Mode::Active || control.release_allowed);
        if !can_roll && deployment.is_none() {
            return Ok(());
        }
        if can_roll {
            // Read the installation-owned public binding through the API, then
            // freeze it in the Pod template. A reused immutable ConfigMap name
            // can otherwise resolve to stale node-local volume contents.
            let binding_name = format!("{base}-binding");
            let binding_map = control_api.get(&binding_name).await.map_err(kube_error)?;
            let binding = crate::binding_snapshot::Snapshot::from_config_map(
                &binding_map,
                &namespace_name,
                &binding_name,
                &labels,
            )?;
            let mut root_uids =
                serde_json::from_value::<BTreeMap<String, String>>(status["rootUIDs"].clone())
                    .unwrap_or_default();
            for root in ROOTS {
                let root_name = format!("{base}{}", root.suffix);
                let mut metadata = json!({
                    "name": root_name,
                    "namespace": namespace_name,
                    "labels": labels,
                    "annotations": {PROVIDER: self.provider.provider_id},
                });
                let body = match root.kind {
                    "NetworkPolicy" => json!({"spec": self.network(&labels)}),
                    "Service" => {
                        json!({"spec": {"selector": labels, "ports": [{"name":"connect", "port":8443, "targetPort":"connect"}]}})
                    }
                    "Deployment" => {
                        metadata["annotations"][RELEASE] = json!(self.settings.release);
                        json!({"spec": self.deployment(&labels, &base, &runtime, spec, credential.as_deref(), &binding)?})
                    }
                    _ => unreachable!(),
                };
                let mut desired = body;
                desired["apiVersion"] = json!(root.version());
                desired["kind"] = json!(root.kind);
                desired["metadata"] = metadata;
                let api = root.api(self.client.clone(), &namespace_name);
                let current = self
                    .upsert(
                        &api,
                        &root_name,
                        *root,
                        desired,
                        &labels,
                        root_uids.get(root.kind).map(String::as_str),
                    )
                    .await?;
                root_uids.insert(
                    root.kind.into(),
                    current.uid().ok_or_else(invalid_connection)?,
                );
                if root.kind == "Deployment" {
                    deployment = Some(current);
                }
            }
            status["rootUIDs"] = json!(root_uids);
        }
        let Some(deployment) = deployment else {
            return Ok(());
        };
        self.verify_owner(
            &deployment,
            &labels,
            status["rootUIDs"]["Deployment"].as_str(),
        )?;
        let deployed_release = deployment
            .annotations()
            .get(RELEASE)
            .cloned()
            .ok_or_else(invalid_connection)?;
        runtime.identity.provider_major =
            major(&deployed_release).ok_or_else(invalid_connection)?;
        let service = ROOTS[1]
            .api(self.client.clone(), &namespace_name)
            .get(&base)
            .await
            .map_err(kube_error)?;
        self.verify_owner(&service, &labels, status["rootUIDs"]["Service"].as_str())?;
        let (ready, release_versions) = self.ready_pods(&namespace_name, &labels).await?;
        let accepts = namespace_ready
            && ready > 0
            && control.mode == Mode::Active
            && !control.release_allowed
            && major(&control.desired_release) == Some(runtime.identity.provider_major);
        status["observedGeneration"] = json!(generation);
        status["configDigest"] = json!(runtime.identity.config_digest);
        status["resolvedConfigRefs"] = json!([]);
        status["runtime"] = json!({
            "serviceName": base, "serviceUID": service.uid().ok_or_else(invalid_connection)?,
            "deploymentUID": deployment.uid().ok_or_else(invalid_connection)?,
            "port": 8443, "providerId": self.provider.provider_id,
            "providerMajor": runtime.identity.provider_major, "protocolMajor": 1,
            "readyReplicas": ready, "releaseVersions": release_versions,
            "admissionEpoch": control.epoch, "acceptsNewScans": accepts,
        });
        condition(&mut status, Outcome::ConfigResolved, generation);
        // CredentialsValid here reports the protected binding resolution. Probe
        // is the independently bounded upstream access/identity check.
        condition(&mut status, Outcome::CredentialBindingResolved, generation);
        runtime_ready(&mut status, ready, generation);
        condition(
            &mut status,
            if accepts {
                Outcome::AdmissionActive
            } else {
                Outcome::AdmissionClosed
            },
            generation,
        );
        update_status(connections, &connection, status).await
    }

    fn credential_binding(spec: &Value) -> Result<Option<String>> {
        spec.get("credentialsSecretRef")
            .map(|reference| {
                reference["name"]
                    .as_str()
                    .filter(|secret| {
                        !secret.is_empty()
                            && !secret.starts_with("connector-")
                            && !secret.starts_with(ARTIFACT_SECRET_PREFIX)
                            && !matches!(
                                *secret,
                                "prokrust-connector-planner-tls"
                                    | "prokrust-connector-executor-tls"
                            )
                    })
                    .map(str::to_owned)
                    .ok_or_else(|| Failure::denied("invalid source Secret reference"))
            })
            .transpose()
    }

    fn runtime_settings(
        &self,
        name: &str,
        namespace: &str,
        uid: String,
        workspace_uid: String,
        observed_generation: i64,
        spec: &Value,
    ) -> Result<RuntimeSettings> {
        let hash_input = json!({
            "apiVersion":self.provider.api_version, "kind":self.provider.kind, "uid":uid,
            "spec":spec, "resolvedConfigRefs":[],
        });
        let bytes =
            serde_json_canonicalizer::to_vec(&hash_input).map_err(|_| invalid_connection())?;
        let config_digest = format!("sha256:{}", crate::protocol::sha256_hex(&bytes));
        Ok(RuntimeSettings {
            identity: ConnectionIdentity {
                installation_namespace_uid: self.installation_uid.clone(),
                workspace_namespace_uid: workspace_uid,
                connection: ResourceRef {
                    api_version: self.provider.api_version.into(),
                    kind: self.provider.kind.into(),
                    namespace: namespace.into(),
                    name: name.into(),
                    uid,
                    ..Default::default()
                }
                .into(),
                provider_id: self.provider.provider_id.into(),
                provider_major: major(&self.settings.release).ok_or_else(invalid_connection)?,
                config_digest,
                ..Default::default()
            },
            observed_generation: observed_generation as u64,
            release_version: self.settings.release.clone(),
            image_digest: self
                .settings
                .runtime_image
                .rsplit_once('@')
                .ok_or_else(invalid_connection)?
                .1
                .into(),
            descriptor_digest: self.settings.descriptor_digest.clone(),
            capabilities: self
                .provider
                .capabilities
                .iter()
                .map(|value| (*value).to_owned())
                .collect(),
            partition_concurrency: self.settings.partition_concurrency,
            control_concurrency: self.settings.control_concurrency,
            max_attempt_seconds: self.settings.max_attempt_seconds,
            cleanup_grace_seconds: self.settings.cleanup_grace_seconds,
        })
    }

    fn verify_owner(
        &self,
        resource: &DynamicObject,
        labels: &BTreeMap<&str, String>,
        recorded_uid: Option<&str>,
    ) -> Result<()> {
        if labels
            .iter()
            .any(|(key, value)| resource.labels().get(*key) != Some(value))
            || resource.annotations().get(PROVIDER).map(String::as_str)
                != Some(self.provider.provider_id)
            || resource
                .metadata
                .owner_references
                .as_ref()
                .is_some_and(|owners| !owners.is_empty())
            || recorded_uid
                .is_some_and(|expected| resource.metadata.uid.as_deref() != Some(expected))
        {
            return Err(Failure::denied(
                "runtime root ownership or recorded UID differs",
            ));
        }
        Ok(())
    }

    async fn upsert(
        &self,
        api: &Api<DynamicObject>,
        name: &str,
        root: Root,
        mut desired: Value,
        labels: &BTreeMap<&str, String>,
        recorded_uid: Option<&str>,
    ) -> Result<DynamicObject> {
        let Some(existing) = api.get_opt(name).await.map_err(kube_error)? else {
            if recorded_uid.is_some() {
                return Err(Failure::denied(
                    "recorded runtime root disappeared before controlled teardown",
                ));
            }
            let desired = serde_json::from_value(desired).map_err(|_| invalid_connection())?;
            return api
                .create(&PostParams::default(), &desired)
                .await
                .map_err(kube_error);
        };
        self.verify_owner(&existing, labels, recorded_uid)?;
        if root.kind == "Service" {
            // The fixed Service is immutable from this controller's perspective.
            return Ok(existing);
        }
        if root.kind == "Deployment"
            && existing.annotations().get(RELEASE).map(String::as_str)
                != Some(&self.settings.release)
            && recorded_uid.is_none()
        {
            return Err(Failure::denied(
                "runtime deployment has no recorded ownership for an upgrade",
            ));
        }
        let current = serde_json::to_value(&existing).map_err(|_| invalid_connection())?;
        if includes(&current, &desired) {
            return Ok(existing);
        }
        desired["metadata"]["resourceVersion"] = json!(existing.resource_version());
        api.patch(name, &PatchParams::default(), &Patch::Merge(desired))
            .await
            .map_err(kube_error)
    }

    async fn teardown(
        &self,
        namespace: &str,
        base: &str,
        labels: &BTreeMap<&str, String>,
        status: &Value,
    ) -> Result<bool> {
        let mut gone = true;
        // Stop the workload first. Leave TLS, control and artifact bindings
        // for the platform to retire after this controller's finalizer clears.
        for root in ROOTS.iter().rev() {
            let api = root.api(self.client.clone(), namespace);
            let name = format!("{base}{}", root.suffix);
            if let Some(current) = api.get_opt(&name).await.map_err(kube_error)? {
                let recorded = status["rootUIDs"][root.kind]
                    .as_str()
                    .ok_or_else(invalid_connection)?;
                self.verify_owner(&current, labels, Some(recorded))?;
                let uid = current.uid().ok_or_else(invalid_connection)?;
                let params = DeleteParams {
                    preconditions: Some(Preconditions {
                        uid: Some(uid),
                        resource_version: None,
                    }),
                    ..DeleteParams::foreground()
                };
                if current.metadata.deletion_timestamp.is_none() {
                    api.delete(&name, &params).await.map_err(kube_error)?;
                }
                gone = false;
                if root.kind == "Deployment" {
                    return Ok(false);
                }
            }
        }
        Ok(gone)
    }

    async fn ready_pods(
        &self,
        namespace: &str,
        labels: &BTreeMap<&str, String>,
    ) -> Result<(u64, BTreeSet<String>)> {
        let api: Api<Pod> = Api::namespaced(self.client.clone(), namespace);
        let selector = labels
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join(",");
        let mut cursor = None;
        let mut ready = 0;
        let mut releases = BTreeSet::new();
        loop {
            let listed = api
                .list(&page(cursor.as_deref()).labels(&selector))
                .await
                .map_err(kube_error)?;
            for pod in listed.items {
                if pod.metadata.deletion_timestamp.is_none()
                    && pod
                        .status
                        .as_ref()
                        .and_then(|status| status.conditions.as_ref())
                        .is_some_and(|conditions| {
                            conditions.iter().any(|condition| {
                                condition.type_ == "Ready" && condition.status == "True"
                            })
                        })
                    && let Some(release) = pod.labels().get(RELEASE)
                {
                    releases.insert(release.clone());
                    ready += 1;
                }
            }
            cursor = next(listed.metadata.continue_);
            if cursor.is_none() {
                return Ok((ready, releases));
            }
        }
    }

    fn network(&self, labels: &BTreeMap<&str, String>) -> Value {
        json!({
            "podSelector":{"matchLabels":labels}, "policyTypes":["Ingress","Egress"],
            "ingress":[{
                "from":[
                    {"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":self.installation}}},
                    {"namespaceSelector":{"matchLabels":{INSTALLATION_LABEL:self.installation}}}
                ],
                "ports":[{"protocol":"TCP","port":8443}]
            }],
            "egress":self.settings.egress,
        })
    }

    fn deployment(
        &self,
        labels: &BTreeMap<&str, String>,
        base: &str,
        runtime: &RuntimeSettings,
        spec: &Value,
        secret: Option<&str>,
        binding: &crate::binding_snapshot::Snapshot,
    ) -> Result<Value> {
        let mut pod_labels = labels.clone();
        pod_labels.insert(RELEASE, self.settings.release.clone());
        let mut mounts = vec![
            json!({"name":"control","mountPath":"/etc/prokrust/connector/control","readOnly":true}),
            json!({"name":"binding","mountPath":"/etc/prokrust/connector/binding","readOnly":true}),
            json!({"name":"tls","mountPath":"/etc/prokrust/connector/tls","readOnly":true}),
            json!({"name":"pages","mountPath":"/etc/prokrust/connector/pages","readOnly":true}),
        ];
        let mut volumes = vec![
            json!({"name":"control","configMap":{"name":base}}),
            json!({"name":"binding","configMap":{"name":format!("{base}-binding")}}),
            json!({"name":"tls","secret":{"secretName":format!("{base}-tls")}}),
            json!({"name":"pages","secret":{"secretName":format!("{base}-pages")}}),
        ];
        if let Some(secret) = secret {
            mounts.push(json!({"name":"source","mountPath":"/etc/prokrust/connector/source","readOnly":true}));
            volumes.push(json!({"name":"source","secret":{"secretName":secret}}));
        }
        if let Some(audience) = &self.settings.runtime_source_token_audience {
            let (mount, volume) = source_token_projection(audience);
            mounts.push(mount);
            volumes.push(volume);
        }
        // Placement is platform configuration and has no provider-specific semantics.
        let mut source_spec = spec.clone();
        let reference = source_spec
            .as_object_mut()
            .ok_or_else(invalid_connection)?
            .remove("placementTemplateRef");
        let template_name = reference
            .as_ref()
            .map(|r| {
                r.get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(invalid_connection)
            })
            .transpose()?;
        let source = serde_json::to_string(&source_spec).map_err(|_| invalid_connection())?;
        let settings = serde_json::to_string(runtime).map_err(|_| invalid_connection())?;
        let mut deployment = json!({
            "replicas": self.settings.replicas,
            "selector":{"matchLabels":labels},
            "strategy":{"type":"RollingUpdate","rollingUpdate":{"maxUnavailable":0,"maxSurge":1}},
            "template":{
                "metadata":{"labels":pod_labels},
                "spec":{
                    "automountServiceAccountToken":false,
                    "serviceAccountName":self.settings.runtime_service_account_name,
                    "terminationGracePeriodSeconds":65,
                    "securityContext":{"runAsNonRoot":true,"runAsUser":65532,"runAsGroup":65532,"seccompProfile":{"type":"RuntimeDefault"}},
                    "volumes":volumes,
                    "containers":[{
                        "name":"runtime","image":self.settings.runtime_image,"args":["runtime"],
                        "securityContext":{"allowPrivilegeEscalation":false,"readOnlyRootFilesystem":true,"capabilities":{"drop":["ALL"]}},
                        "env":[{"name":"PROKRUST_CONNECTOR_SOURCE_JSON","value":source},{"name":"PROKRUST_CONNECTOR_RUNTIME_JSON","value":settings},binding.env()],
                        "ports":[{"name":"connect","containerPort":8443},{"name":"health","containerPort":8081}],
                        "volumeMounts":mounts,
                        "readinessProbe":{"httpGet":{"path":"/ready","port":"health"},"periodSeconds":3},
                        "livenessProbe":{"httpGet":{"path":"/health","port":"health"},"periodSeconds":10}
                    }]
                }
            }
        });
        let pod = &mut deployment["template"]["spec"];
        if !self.settings.runtime_node_selector.is_empty() {
            pod["nodeSelector"] = json!(self.settings.runtime_node_selector);
        }
        if !self.settings.runtime_tolerations.is_empty() {
            pod["tolerations"] = json!(self.settings.runtime_tolerations);
        }
        binding.apply_placement(pod, template_name)?;
        if let Some(secret) = &self.settings.runtime_artifact_credentials_secret_name {
            deployment["template"]["spec"]["containers"][0]["env"]
                .as_array_mut()
                .expect("runtime environment")
                .extend(artifact_credential_env(secret));
        }
        if !self.settings.provider_config.is_null() {
            deployment["template"]["spec"]["containers"][0]["env"]
                .as_array_mut()
                .expect("runtime environment")
                .push(json!({
                    "name":"PROKRUST_CONNECTOR_PROVIDER_JSON",
                    "value":serde_json::to_string(&self.settings.provider_config).map_err(|_| invalid_connection())?,
                }));
        }
        if self.settings.resources.is_object() {
            deployment["template"]["spec"]["containers"][0]["resources"] =
                self.settings.resources.clone();
        }
        Ok(deployment)
    }
}

fn source_token_audience(audience: &str) -> bool {
    !audience.is_empty()
        && audience.len() <= 2048
        && audience.bytes().all(|value| value.is_ascii_graphic())
}

fn source_token_projection(audience: &str) -> (Value, Value) {
    (
        json!({"name":"source-identity","mountPath":"/var/run/prokrust/connector/source-identity","readOnly":true}),
        json!({"name":"source-identity","projected":{"defaultMode":420,"sources":[{"serviceAccountToken":{"audience":audience,"expirationSeconds":900,"path":"token"}}]}}),
    )
}

fn artifact_secret_name(name: &str) -> bool {
    name.strip_prefix(ARTIFACT_SECRET_PREFIX)
        .is_some_and(|suffix| {
            name.len() <= 63
                && suffix
                    .as_bytes()
                    .first()
                    .is_some_and(|value| value.is_ascii_alphanumeric())
                && suffix
                    .as_bytes()
                    .last()
                    .is_some_and(|value| value.is_ascii_alphanumeric())
                && suffix.bytes().all(|value| {
                    value.is_ascii_lowercase() || value.is_ascii_digit() || value == b'-'
                })
        })
}

fn artifact_credential_env(secret: &str) -> [Value; 3] {
    ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"].map(|key| json!({
        "name":key,
        "valueFrom":{"secretKeyRef":{"name":secret,"key":key,"optional":key == "AWS_SESSION_TOKEN"}}
    }))
}

fn includes(current: &Value, desired: &Value) -> bool {
    match desired {
        Value::Object(fields) => fields
            .iter()
            .all(|(key, value)| current.get(key).is_some_and(|field| includes(field, value))),
        Value::Array(values) => current.as_array().is_some_and(|current| {
            current.len() == values.len()
                && current
                    .iter()
                    .zip(values)
                    .all(|(current, value)| includes(current, value))
        }),
        _ => current == desired,
    }
}

fn page(cursor: Option<&str>) -> ListParams {
    let params = ListParams::default().limit(200);
    if let Some(cursor) = cursor {
        params.continue_token(cursor)
    } else {
        params
    }
}

fn next(cursor: Option<String>) -> Option<String> {
    cursor.filter(|value| !value.is_empty())
}

fn major(release: &str) -> Option<u32> {
    release.split_once('.')?.0.parse().ok()
}

fn artifact_access_outcome(
    map: Option<&ConfigMap>,
    control: Option<&RuntimeControl>,
    generation: i64,
    now: u64,
) -> Outcome {
    let (Some(data), Some(control)) = (map.and_then(|m| m.data.as_ref()), control) else {
        return Outcome::ArtifactAccessPending;
    };
    let checked_at = data
        .get("artifactAccessCheckedAt")
        .and_then(|v| v.parse::<u64>().ok());
    if !checked_at.is_some_and(|t| t <= now.saturating_add(30) && now.saturating_sub(t) <= 1800) {
        return Outcome::ArtifactAccessPending;
    }
    if data
        .get("artifactAccessGeneration")
        .and_then(|v| v.parse::<i64>().ok())
        != Some(generation)
        || data
            .get("artifactAccessEpoch")
            .and_then(|v| v.parse::<u64>().ok())
            != Some(control.epoch)
        || data.get("artifactAccessRelease") != Some(&control.desired_release)
    {
        return Outcome::ArtifactAccessPending;
    }
    match data.get("artifactAccessOutcome").map(String::as_str) {
        Some("Ready") => Outcome::ArtifactAccessVerified,
        Some("CredentialsUnavailable") => Outcome::ArtifactCredentialsUnavailable,
        Some("ConnectivityUnavailable") => Outcome::ArtifactConnectivityUnavailable,
        Some("ControlReadDenied") => Outcome::ArtifactControlReadDenied,
        Some("StagingWriteDenied") => Outcome::ArtifactStagingWriteDenied,
        Some("StagingReadDenied") => Outcome::ArtifactStagingReadDenied,
        Some("InvalidEvidence") => Outcome::ArtifactEvidenceInvalid,
        Some("TimedOut") => Outcome::ArtifactProbeTimedOut,
        Some("Unsupported") => Outcome::ArtifactProbeUnsupported,
        Some("OperatorStoreUnavailable") => Outcome::ArtifactOperatorStoreUnavailable,
        Some("RuntimeUnavailable") => Outcome::ArtifactRuntimeUnavailable,
        Some("CleanupPending") => Outcome::ArtifactCleanupPending,
        _ => Outcome::ArtifactAccessPending,
    }
}

fn control_from(map: &ConfigMap) -> Option<RuntimeControl> {
    let data = map.data.as_ref()?;
    let mode = match data.get("mode")?.as_str() {
        "Active" => Mode::Active,
        "Draining" => Mode::Draining,
        "Disabled" => Mode::Disabled,
        _ => return None,
    };
    Some(RuntimeControl {
        epoch: data.get("epoch")?.parse().ok()?,
        mode,
        desired_release: data.get("desiredRelease")?.clone(),
        release_allowed: data.get("releaseAllowed")?.parse().ok()?,
    })
}

async fn patch_finalizers(
    api: &Api<DynamicObject>,
    connection: &DynamicObject,
    finalizers: Vec<String>,
) -> Result<()> {
    api.patch(
        &connection.name_any(),
        &PatchParams::default(),
        &Patch::Merge(json!({
            "metadata": {"resourceVersion":connection.resource_version(), "finalizers":finalizers}
        })),
    )
    .await
    .map_err(kube_error)?;
    Ok(())
}

async fn update_status(
    api: &Api<DynamicObject>,
    connection: &DynamicObject,
    status: Value,
) -> Result<()> {
    if connection.data.get("status") != Some(&status) {
        api.patch_status(
            &connection.name_any(),
            &PatchParams::default(),
            &Patch::Merge(json!({
                "metadata":{"resourceVersion":connection.resource_version()}, "status":status
            })),
        )
        .await
        .map_err(kube_error)?;
    }
    Ok(())
}

fn close_admission(status: &mut Value, control: Option<&RuntimeControl>, generation: i64) {
    status["runtime"]["acceptsNewScans"] = json!(false);
    if let Some(control) = control {
        // Accepted scans and cleanup still route to this pool. The current
        // control epoch must match the runtime's authenticated GetRuntimeInfo.
        status["runtime"]["admissionEpoch"] = json!(control.epoch);
    }
    condition(status, Outcome::AdmissionClosed, generation);
}

fn runtime_ready(status: &mut Value, ready: u64, generation: i64) {
    condition(
        status,
        if ready > 0 {
            Outcome::RuntimeReplicasReady
        } else {
            Outcome::WaitingForRuntimeReplicas
        },
        generation,
    );
}

fn condition(status: &mut Value, outcome: Outcome, generation: i64) {
    let (name, state, reason) = outcome.wire();
    let state = if state { "True" } else { "False" };
    if !status["conditions"].is_array() {
        status["conditions"] = json!([]);
    }
    let conditions = status["conditions"]
        .as_array_mut()
        .expect("conditions array");
    let index = conditions.iter().position(|entry| entry["type"] == name);
    let timestamp = index
        .filter(|index| conditions[*index]["status"] == state)
        .map(|index| conditions[index]["lastTransitionTime"].clone())
        .unwrap_or_else(|| json!(now()));
    let value = json!({
        "type":name,"status":state,"reason":reason,"message":if name == "ArtifactAccessReady" { outcome.guidance() } else { "" },
        "observedGeneration":generation,"lastTransitionTime":timestamp
    });
    if let Some(index) = index {
        conditions[index] = value;
    } else {
        conditions.push(value);
    }
}

fn invalid_connection() -> Failure {
    Failure::invalid(
        "CONNECTION_INVALID",
        "invalid immutable provider connection",
    )
}

fn kube_error(_: kube::Error) -> Failure {
    Failure::unavailable(
        "KUBERNETES_UNAVAILABLE",
        "provider controller Kubernetes request failed",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconciliation_failure_preserves_context_in_one_json_record() {
        let error = Failure::invalid("CONFIG_INVALID", "a\nb");
        let event = failure_event(
            "prokrust.ai/bigquery",
            "Workspace reconciliation failed",
            Some("workspace"),
            &error,
        );
        let line = event.to_string();
        assert_eq!(line.lines().count(), 1);
        let value: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(
            value,
            json!({
                "level":"error", "component":"connector-controller", "provider":"bigquery",
                "message":"Workspace reconciliation failed", "namespace":"workspace",
                "reason":"CONFIG_INVALID", "error":"CONFIG_INVALID: a\nb",
            })
        );
    }

    #[test]
    fn source_identity_projection_is_short_lived_and_separate_from_other_credentials() {
        let audience = "https://iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/pool/providers/provider";
        assert!(source_token_audience(audience));
        for invalid in ["", "bad audience", "bad\naudience", "\0"] {
            assert!(!source_token_audience(invalid));
        }
        assert!(!source_token_audience(&"a".repeat(2049)));
        let (mount, volume) = source_token_projection(audience);
        assert_eq!(
            mount["mountPath"],
            "/var/run/prokrust/connector/source-identity"
        );
        assert_eq!(mount["readOnly"], true);
        assert_eq!(volume["projected"]["sources"].as_array().unwrap().len(), 1);
        assert_eq!(
            volume["projected"]["sources"][0]["serviceAccountToken"],
            json!({"audience":audience,"expirationSeconds":900,"path":"token"})
        );
        assert!(volume.get("secret").is_none());
    }

    #[test]
    fn artifact_secret_is_exact_and_cannot_be_selected_as_source() {
        let name = "prokrust-connector-runtime-artifact-synthetic";
        assert!(artifact_secret_name(name));
        for invalid in [
            "credentials",
            "connector-uid-tls",
            ARTIFACT_SECRET_PREFIX,
            "prokrust-connector-runtime-artifact-A",
            "prokrust-connector-runtime-artifact--",
        ] {
            assert!(!artifact_secret_name(invalid));
        }
        assert!(
            Controller::credential_binding(&json!({"credentialsSecretRef":{"name":name}})).is_err()
        );
        assert_eq!(
            Controller::credential_binding(
                &json!({"credentialsSecretRef":{"name":"tenant-source"}})
            )
            .unwrap()
            .as_deref(),
            Some("tenant-source")
        );
        let env = artifact_credential_env(name);
        for (item, key) in env.iter().zip([
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
        ]) {
            assert_eq!(item["name"], key);
            assert_eq!(item["valueFrom"]["secretKeyRef"]["name"], name);
            assert_eq!(item["valueFrom"]["secretKeyRef"]["key"], key);
            assert_eq!(
                item["valueFrom"]["secretKeyRef"]["optional"],
                key == "AWS_SESSION_TOKEN"
            );
            assert!(item.get("value").is_none());
        }
    }

    #[test]
    fn artifact_access_requires_current_fresh_evidence_and_preserves_metadata_readiness() {
        let control = RuntimeControl {
            epoch: 7,
            mode: Mode::Active,
            desired_release: "1.2.0".into(),
            release_allowed: false,
        };
        let mut map = ConfigMap::default();
        let mut fields = BTreeMap::from([
            ("artifactAccessGeneration".into(), "4".into()),
            ("artifactAccessEpoch".into(), "7".into()),
            ("artifactAccessRelease".into(), "1.2.0".into()),
            ("artifactAccessOutcome".into(), "Ready".into()),
            ("artifactAccessCheckedAt".into(), "100".into()),
        ]);
        let mut status = json!({});
        runtime_ready(&mut status, 2, 4);
        for (state, reason) in [
            ("Ready", "ArtifactAccessVerified"),
            ("StagingWriteDenied", "ArtifactStagingWriteDenied"),
            ("Unsupported", "ArtifactProbeUnsupported"),
            ("other", "ArtifactAccessPending"),
        ] {
            fields.insert("artifactAccessOutcome".into(), state.into());
            map.data = Some(fields.clone());
            let outcome = artifact_access_outcome(Some(&map), Some(&control), 4, 101);
            assert_eq!(outcome.wire().2, reason);
            condition(&mut status, outcome, 4);
            assert_eq!(status["conditions"][0]["status"], "True");
            assert!(
                !status["conditions"][1]["message"]
                    .as_str()
                    .unwrap()
                    .is_empty()
            );
        }
        fields.insert("artifactAccessOutcome".into(), "Ready".into());
        for (key, bad) in [
            ("artifactAccessGeneration", "3"),
            ("artifactAccessEpoch", "6"),
            ("artifactAccessRelease", "1.1.0"),
            ("artifactAccessCheckedAt", "999999"),
        ] {
            let mut wrong = fields.clone();
            wrong.insert(key.into(), bad.into());
            map.data = Some(wrong);
            assert_eq!(
                artifact_access_outcome(Some(&map), Some(&control), 4, 101)
                    .wire()
                    .2,
                "ArtifactAccessPending"
            );
        }
        map.data = Some(fields);
        assert_eq!(
            artifact_access_outcome(Some(&map), Some(&control), 4, 1901)
                .wire()
                .2,
            "ArtifactAccessPending"
        );
    }

    #[test]
    fn closing_admission_publishes_control_epoch_without_hiding_draining_runtime() {
        let mut status = json!({
            "observedGeneration": 1,
            "runtime": {
                "admissionEpoch": 4,
                "acceptsNewScans": true,
                "serviceUID": "service-uid",
                "deploymentUID": "deployment-uid",
                "readyReplicas": 2
            }
        });
        runtime_ready(&mut status, 2, 1);
        let control = RuntimeControl {
            epoch: 5,
            mode: Mode::Draining,
            desired_release: "1.0.0".into(),
            release_allowed: false,
        };
        close_admission(&mut status, Some(&control), 1);
        assert_eq!(
            status["runtime"],
            json!({
                "admissionEpoch": 5,
                "acceptsNewScans": false,
                "serviceUID": "service-uid",
                "deploymentUID": "deployment-uid",
                "readyReplicas": 2
            })
        );
        assert_eq!(status["conditions"][0]["type"], "RuntimeReady");
        assert_eq!(status["conditions"][0]["status"], "True");
        assert_eq!(status["conditions"][1]["type"], "AcceptingNewScans");
        assert_eq!(status["conditions"][1]["status"], "False");

        // Only publish fields that explain this observation. Keep pod identity
        // and timestamps out of the shipped example.
        let conditions: Vec<Value> = status["conditions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| {
                json!({"type":c["type"], "status":c["status"], "reason":c["reason"],
                "observedGeneration":c["observedGeneration"]})
            })
            .collect();
        let mut reference = status_reference::catalog();
        reference["example"] = json!({
            "title": "When the runtime is draining",
            "introduction": "The installation closes admission while two runtime pods remain ready. Existing scans can finish.",
            "status": {"observedGeneration":status["observedGeneration"],"runtime":{
                "acceptsNewScans":status["runtime"]["acceptsNewScans"],
                "readyReplicas":status["runtime"]["readyReplicas"],
                "admissionEpoch":status["runtime"]["admissionEpoch"]},"conditions":conditions},
            "nextCheck": "Check the workspace and release before starting another scan. Wait for `AcceptingNewScans=True` at the current generation."
        });
        let bytes = serde_json::to_string_pretty(&reference).unwrap() + "\n";
        if let Some(out) = std::env::var_os("PROKRUST_CONNECTOR_REFERENCE_OUT") {
            if let Some(crd) = std::env::var_os("PROKRUST_CONNECTOR_REFERENCE_CRD") {
                assert_eq!(bytes, include_str!("../reference/connector-status.json"));
                let resource: k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinition =
                    serde_yaml::from_slice(&std::fs::read(crd).unwrap()).unwrap();
                let served: Vec<_> = resource.spec.versions.iter().filter(|v| v.served).collect();
                assert_eq!(
                    served.len(),
                    1,
                    "choose a served version explicitly if the CRD gains another"
                );
                reference["apiVersion"] =
                    json!(format!("{}/{}", resource.spec.group, served[0].name));
                reference["kind"] = json!(resource.spec.names.kind);
            }
            std::fs::write(
                out,
                serde_json::to_string_pretty(&reference).unwrap() + "\n",
            )
            .unwrap();
        } else {
            assert_eq!(bytes, include_str!("../reference/connector-status.json"));
        }
    }
}
