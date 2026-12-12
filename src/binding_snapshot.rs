//! Public artifact bindings frozen by the provider controller into the Pod template.
use crate::{Failure, Result, StorageSettings};

pub(crate) const ENV: &str = "PROKRUST_CONNECTOR_ARTIFACT_BINDING_JSON";
pub(crate) const MAX_BYTES: usize = 64 * 1024;

fn invalid() -> Failure {
    Failure::invalid(
        "ARTIFACT_CONFIG_INVALID",
        "invalid immutable artifact binding snapshot",
    )
}

pub(crate) fn decode(bytes: &[u8]) -> Result<StorageSettings> {
    if bytes.len() > MAX_BYTES {
        return Err(invalid());
    }
    let json: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    let store = json
        .get("store")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(invalid)?;
    if store.len() != 5
        || store.keys().any(|key| {
            !matches!(
                key.as_str(),
                "apiVersion" | "kind" | "namespace" | "name" | "uid"
            )
        })
    {
        return Err(invalid());
    }
    let settings: StorageSettings = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    if settings.store.api_version.is_empty()
        || settings.store.kind != "ArtifactStore"
        || settings.store.namespace.is_empty()
        || settings.store.name.is_empty()
        || settings.store.uid.is_empty()
        || settings.bucket.is_empty()
        || !crate::artifacts::prefix(&settings.control_prefix)
        || !crate::artifacts::prefix(&settings.staging_prefix)
        || settings
            .control_prefix
            .starts_with(&settings.staging_prefix)
        || settings
            .staging_prefix
            .starts_with(&settings.control_prefix)
        || match settings.backend.as_str() {
            "s3" => settings
                .endpoint
                .as_deref()
                .is_some_and(|endpoint| !endpoint.starts_with("https://")),
            "gcs" => {
                settings.endpoint.is_some()
                    || settings.region.is_some()
                    || settings.force_path_style
            }
            _ => true,
        }
    {
        return Err(invalid());
    }
    Ok(settings)
}

#[cfg(test)]
pub(crate) fn fixture() -> String {
    serde_json::json!({
        "store": {"apiVersion":"ml.prokrust.ai/v1alpha1", "kind":"ArtifactStore", "namespace":"workspace", "name":"default", "uid":"new-store"},
        "controlPrefix":"new-control/", "stagingPrefix":"new-staging/",
        "backend":"s3", "bucket":"fixture", "region":"us-west-2", "endpoint":"https://127.0.0.1:9", "forcePathStyle":true,
    }).to_string()
}

#[cfg(all(test, feature = "controller"))]
mod tests {
    use super::*;
    use crate::controller::{CONNECTION_UID, INSTALLATION_UID, WORKSPACE_UID};
    use k8s_openapi::api::core::v1::ConfigMap;
    use serde_json::json;
    use std::collections::BTreeMap;

    fn labels() -> BTreeMap<&'static str, String> {
        BTreeMap::from([
            (CONNECTION_UID, "connection".into()),
            (INSTALLATION_UID, "installation".into()),
            (WORKSPACE_UID, "workspace-uid".into()),
        ])
    }

    fn config() -> serde_json::Value {
        let mut labels = labels();
        labels.insert("prokrust.ai/connector-platform-root", "binding".into());
        json!({"apiVersion":"v1", "kind":"ConfigMap", "metadata":{
            "namespace":"workspace", "name":"connector-connection-binding", "uid":"binding-uid", "labels":labels
        }, "immutable":true, "data":{"artifact.json":fixture()}})
    }

    fn snapshot(value: serde_json::Value) -> Result<Snapshot> {
        let map: ConfigMap = serde_json::from_value(value).unwrap();
        Snapshot::from_config_map(&map, "workspace", "connector-connection-binding", &labels())
    }

    #[test]
    fn trusted_api_binding_becomes_exact_literal_snapshot() {
        let env = snapshot(config()).unwrap().env();
        assert_eq!(env, json!({"name":ENV,"value":fixture()}));
        assert!(env.get("valueFrom").is_none());
        let mut value = config();
        let bytes = fixture().replace(
            "https://127.0.0.1:9",
            "https://fixture.invalid/$(AWS_SECRET_ACCESS_KEY)/$$/tail$",
        );
        value["data"]["artifact.json"] = bytes.clone().into();
        let env = snapshot(value).unwrap().env();
        assert_eq!(env["value"], bytes.replace('$', "$$"));
        assert!(
            env["value"]
                .as_str()
                .unwrap()
                .contains("$$(AWS_SECRET_ACCESS_KEY)/$$$$/tail$$")
        );
    }

    #[test]
    fn frozen_placement_preserves_provider_constraints_and_checks_reference() {
        let mut value = config();
        let toleration =
            json!({"key":"pool","operator":"Equal","value":"shared","effect":"NoSchedule"});
        let affinity = json!({"nodeAffinity":{"requiredDuringSchedulingIgnoredDuringExecution":{"nodeSelectorTerms":[{"matchExpressions":[{"key":"storage","operator":"In","values":["ssd"]}]}]}}});
        value["data"]["placement.json"] = json!({
            "templateName":"shared", "nodeSelector":{"pool":"shared"},
            "tolerations":[toleration], "affinity":affinity
        })
        .to_string()
        .into();
        let binding = snapshot(value).unwrap();
        let baseline =
            json!({"nodeSelector":{"kubernetes.io/arch":"arm64"}, "tolerations":[toleration]});
        let mut pod = baseline.clone();
        binding.apply_placement(&mut pod, Some("shared")).unwrap();
        assert_eq!(
            pod["nodeSelector"],
            json!({"kubernetes.io/arch":"arm64","pool":"shared"})
        );
        assert_eq!(pod["tolerations"], baseline["tolerations"]);
        assert_eq!(pod["affinity"], affinity);
        assert!(binding.apply_placement(&mut pod, Some("another")).is_err());
        pod["nodeSelector"]["pool"] = "dedicated".into();
        assert!(binding.apply_placement(&mut pod, None).is_err());
        let mut constrained = json!({"affinity":{"podAffinity":{}}});
        assert!(
            binding
                .apply_placement(&mut constrained, Some("shared"))
                .is_err()
        );
        let mut value = config();
        value["data"]["placement.json"] = json!({"templateName":"shared","tolerations":[
            {"key":"pool","operator":"Exists","effect":"NoExecute"}
        ]})
        .to_string()
        .into();
        let mut pod = json!({"tolerations":[{"key":"pool","value":"gpu","effect":"NoExecute","tolerationSeconds":60}]});
        assert!(
            snapshot(value)
                .unwrap()
                .apply_placement(&mut pod, Some("shared"))
                .is_err()
        );
        let legacy = snapshot(config()).unwrap();
        let mut pod = baseline.clone();
        legacy.apply_placement(&mut pod, None).unwrap();
        assert_eq!(pod, baseline);
        assert!(legacy.apply_placement(&mut pod, Some("shared")).is_err());
    }

    #[test]
    fn snapshot_rejects_wrong_owner_identity_lifecycle_and_data() {
        for (pointer, bad) in [
            ("/metadata/namespace", json!("other")),
            ("/metadata/name", json!("other")),
            ("/metadata/uid", json!("")),
            (
                "/metadata/labels/prokrust.ai~1connector-uid",
                json!("other"),
            ),
            (
                "/metadata/labels/prokrust.ai~1connector-workspace-uid",
                json!("other"),
            ),
            (
                "/metadata/labels/prokrust.ai~1connector-installation-uid",
                json!("other"),
            ),
            (
                "/metadata/labels/prokrust.ai~1connector-platform-root",
                json!("control"),
            ),
            ("/immutable", json!(false)),
            ("/data/artifact.json", json!("invalid")),
            ("/data/artifact.json", json!(" ".repeat(MAX_BYTES + 1))),
        ] {
            let mut value = config();
            *value.pointer_mut(pointer).unwrap() = bad;
            assert!(snapshot(value).is_err(), "{pointer}");
        }
        for (field, bad) in [
            ("deletionTimestamp", json!("2026-11-14T00:00:00Z")),
            (
                "ownerReferences",
                json!([{"apiVersion":"v1","kind":"Pod","name":"other","uid":"other"}]),
            ),
        ] {
            let mut value = config();
            value["metadata"][field] = bad;
            assert!(snapshot(value).is_err());
        }
        let mut value = config();
        value["data"]["extra"] = "not permitted".into();
        assert!(snapshot(value).is_err());
        let mut value = config();
        value["binaryData"] = json!({"extra":"YQ=="});
        assert!(snapshot(value).is_err());
        let mut value = config();
        value["data"]["artifact.json"] = fixture().replace("workspace", "other").into();
        assert!(snapshot(value).is_err());
        let mut value = config();
        value["data"]["artifact.json"] = fixture()
            .replace("fixture", &"$".repeat(MAX_BYTES / 2))
            .into();
        assert!(value["data"]["artifact.json"].as_str().unwrap().len() < MAX_BYTES);
        assert!(
            snapshot(value).is_err(),
            "escaped environment must also fit the bound"
        );
    }
}

#[cfg(feature = "controller")]
pub(crate) struct Snapshot {
    env_value: String,
    placement: Option<ConnectorPlacement>,
}

#[cfg(feature = "controller")]
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ConnectorPlacement {
    template_name: String,
    #[serde(default)]
    node_selector: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    tolerations: Vec<k8s_openapi::api::core::v1::Toleration>,
    affinity: Option<k8s_openapi::api::core::v1::Affinity>,
}

#[cfg(feature = "controller")]
impl Snapshot {
    pub(crate) fn from_config_map(
        map: &k8s_openapi::api::core::v1::ConfigMap,
        namespace: &str,
        name: &str,
        labels: &std::collections::BTreeMap<&str, String>,
    ) -> Result<Self> {
        let metadata = &map.metadata;
        if metadata.namespace.as_deref() != Some(namespace)
            || metadata.name.as_deref() != Some(name)
            || metadata.uid.as_deref().is_none_or(str::is_empty)
            || metadata.deletion_timestamp.is_some()
            || !metadata.owner_references.as_ref().is_none_or(Vec::is_empty)
            || labels.iter().any(|(key, value)| {
                metadata.labels.as_ref().and_then(|labels| labels.get(*key)) != Some(value)
            })
            || metadata
                .labels
                .as_ref()
                .and_then(|labels| labels.get("prokrust.ai/connector-platform-root"))
                .map(String::as_str)
                != Some("binding")
            || map.immutable != Some(true)
            || !map.binary_data.as_ref().is_none_or(|data| data.is_empty())
        {
            return Err(invalid());
        }
        let data = map
            .data
            .as_ref()
            .filter(|data| {
                data.keys()
                    .all(|key| matches!(key.as_str(), "artifact.json" | "placement.json"))
            })
            .ok_or_else(invalid)?;
        let bytes = data.get("artifact.json").ok_or_else(invalid)?;
        let settings = decode(bytes.as_bytes())?;
        if settings.store.namespace != namespace {
            return Err(invalid());
        }
        // Kubelet expands $(VAR) and $$ even in literal env values. Escape every
        // dollar so the process receives exactly the API-read binding bytes.
        let env_value = bytes.replace('$', "$$");
        if env_value.len() > MAX_BYTES {
            return Err(invalid());
        }
        let placement = data
            .get("placement.json")
            .map(|raw| {
                if raw.len() > MAX_BYTES {
                    return Err(invalid());
                }
                serde_json::from_str(raw).map_err(|_| invalid())
            })
            .transpose()?;
        Ok(Self {
            env_value,
            placement,
        })
    }

    pub(crate) fn apply_placement(
        &self,
        pod: &mut serde_json::Value,
        reference: Option<&str>,
    ) -> Result<()> {
        let invalid = || {
            Failure::invalid(
                "PLACEMENT_INVALID",
                "missing or incompatible frozen connector placement",
            )
        };
        if reference.is_some()
            && self.placement.as_ref().map(|p| p.template_name.as_str()) != reference
        {
            return Err(invalid());
        }
        let Some(placement) = &self.placement else {
            return Ok(());
        };
        // Provider settings remain mandatory. Additional selectors are conjunctive.
        for (key, value) in &placement.node_selector {
            if pod["nodeSelector"]
                .get(key)
                .is_some_and(|current| current.as_str() != Some(value))
            {
                return Err(invalid());
            }
            pod["nodeSelector"][key] = serde_json::json!(value);
        }
        if !placement.tolerations.is_empty() {
            let mut allowed = pod
                .get("tolerations")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            for item in &placement.tolerations {
                let item = serde_json::to_value(item).map_err(|_| invalid())?;
                // An extra matching NoExecute toleration could outlive a provider eviction deadline.
                if item["effect"] == "NoExecute"
                    && allowed.iter().any(|base| {
                        let Some(limit) = base["tolerationSeconds"].as_i64() else {
                            return false;
                        };
                        matches!(base["effect"].as_str(), None | Some("" | "NoExecute"))
                            && (base["key"].as_str().unwrap_or_default().is_empty()
                                || base["key"] == item["key"])
                            && (base["operator"] == "Exists"
                                || item["operator"] == "Exists"
                                || base["value"].as_str().unwrap_or_default()
                                    == item["value"].as_str().unwrap_or_default())
                            && item["tolerationSeconds"]
                                .as_i64()
                                .is_none_or(|seconds| seconds > limit)
                    })
                {
                    return Err(invalid());
                }
                if !allowed.contains(&item) {
                    allowed.push(item);
                }
            }
            pod["tolerations"] = serde_json::Value::Array(allowed);
        }
        if let Some(affinity) = &placement.affinity {
            let selected = serde_json::to_value(affinity).map_err(|_| invalid())?;
            if pod
                .get("affinity")
                .is_some_and(|baseline| !baseline.is_null() && baseline != &selected)
            {
                return Err(invalid());
            }
            pod["affinity"] = selected;
        }
        Ok(())
    }

    pub(crate) fn env(&self) -> serde_json::Value {
        serde_json::json!({"name": ENV, "value": self.env_value})
    }
}
