//! Fixed guard outcomes and canonical hashes only; never log reference contents.
use std::io::Write;

use serde::Serialize;

use super::{ArtifactRef, ResourceRef, object_key, sha256};

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ReferenceChecks {
    store_matches: bool,
    prefix_matches: bool,
    key_normalized: bool,
    version_present_when_required: bool,
    sha256_length: bool,
    sha256_lower_hex: bool,
}

impl ReferenceChecks {
    pub(super) fn new(
        reference: &ArtifactRef,
        store: &ResourceRef,
        prefix: &str,
        require_versions: bool,
    ) -> Self {
        Self {
            store_matches: reference.store.as_option() == Some(store),
            prefix_matches: reference.key.starts_with(prefix),
            key_normalized: object_key(&reference.key),
            version_present_when_required: !require_versions || !reference.version.is_empty(),
            sha256_length: reference.sha256.len() == 64,
            sha256_lower_hex: reference
                .sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        }
    }

    pub(super) fn authorized(self) -> bool {
        self.store_matches
            && self.prefix_matches
            && self.key_normalized
            && self.version_present_when_required
            && self.sha256_length
            && self.sha256_lower_hex
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Rejection {
    event: &'static str,
    level: &'static str,
    component: &'static str,
    message: &'static str,
    checks: ReferenceChecks,
    received_reference_sha256: Option<String>,
    bound_store_sha256: Option<String>,
    authorized_prefix_sha256: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BootstrapBinding {
    event: &'static str,
    level: &'static str,
    component: &'static str,
    message: &'static str,
    raw_binding_sha256: String,
    bound_store_sha256: Option<String>,
    control_prefix_sha256: Option<String>,
    staging_prefix_sha256: Option<String>,
}

fn canonical_hash(value: &impl Serialize) -> Option<String> {
    serde_json_canonicalizer::to_vec(value)
        .ok()
        .map(|bytes| sha256(&bytes))
}

fn line(
    checks: ReferenceChecks,
    reference: &ArtifactRef,
    store: &ResourceRef,
    prefix: &str,
) -> Option<String> {
    serde_json::to_string(&Rejection {
        event: "prokrust.connector.artifact-reference-rejection/v1",
        level: "warn",
        component: "connector-runtime",
        message: "Artifact reference rejected",
        checks,
        received_reference_sha256: canonical_hash(reference),
        bound_store_sha256: canonical_hash(store),
        authorized_prefix_sha256: canonical_hash(&prefix),
    })
    .ok()
}

pub(super) fn emit(
    checks: ReferenceChecks,
    reference: &ArtifactRef,
    store: &ResourceRef,
    prefix: &str,
) {
    // One bounded line per rejected guard; independent of tracing/RUST_LOG.
    // A serialization or stderr failure must never change the denial result.
    if let Some(line) = line(checks, reference, store, prefix) {
        let _ = writeln!(std::io::stderr().lock(), "{line}");
    }
}

fn bootstrap_line(
    bytes: &[u8],
    store: &ResourceRef,
    control: &str,
    staging: &str,
) -> Option<String> {
    serde_json::to_string(&BootstrapBinding {
        event: "prokrust.connector.artifact-binding-bootstrap/v1",
        level: "info",
        component: "connector-runtime",
        message: "Artifact binding loaded",
        raw_binding_sha256: sha256(bytes),
        bound_store_sha256: canonical_hash(store),
        control_prefix_sha256: canonical_hash(&control),
        staging_prefix_sha256: canonical_hash(&staging),
    })
    .ok()
}

pub(super) fn emit_bootstrap(bytes: &[u8], store: &ResourceRef, control: &str, staging: &str) {
    // The caller supplies the very bytes decoded at startup and effective fields
    // of the constructed storage moved into Runtime; no second file read.
    if let Some(line) = bootstrap_line(bytes, store, control, staging) {
        let _ = writeln!(std::io::stderr().lock(), "{line}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::artifacts::ArtifactStorage;
    use connectrpc::ErrorCode;
    use serde_json::Value;

    fn fixture() -> (ArtifactStorage, ArtifactRef) {
        let store = ResourceRef {
            api_version: "private-api-canary".into(),
            kind: "ArtifactStore".into(),
            namespace: "private-namespace-canary".into(),
            name: "private-name-canary".into(),
            uid: "private-uid-canary".into(),
            ..Default::default()
        };
        let mut storage = ArtifactStorage::in_memory(store.clone());
        storage.require_versions = true;
        let reference = ArtifactRef {
            store: store.into(),
            key: "control/private-key-canary.json".into(),
            version: "private-version-canary".into(),
            sha256: "a".repeat(64),
            size_bytes: 12,
            ..Default::default()
        };
        (storage, reference)
    }

    #[test]
    fn valid_reference_is_silent_and_keeps_optional_version_semantics() {
        let (mut storage, mut reference) = fixture();
        storage
            .reference_under_observed(&reference, "control/", |_| panic!("valid guard logged"))
            .unwrap();
        storage.require_versions = false;
        reference.version.clear();
        storage
            .reference_under_observed(&reference, "control/", |_| panic!("valid guard logged"))
            .unwrap();
    }

    #[test]
    fn each_failed_predicate_logs_once_without_changing_denial() {
        let (storage, original) = fixture();
        for failed in [
            "storeMatches",
            "prefixMatches",
            "keyNormalized",
            "versionPresentWhenRequired",
            "sha256Length",
            "sha256LowerHex",
        ] {
            let mut reference = original.clone();
            match failed {
                "storeMatches" => reference.store = ResourceRef::default().into(),
                "prefixMatches" => reference.key = "elsewhere/private-key-canary.json".into(),
                "keyNormalized" => reference.key = "control/../private-key-canary.json".into(),
                "versionPresentWhenRequired" => reference.version.clear(),
                "sha256Length" => {
                    reference.sha256.pop();
                }
                "sha256LowerHex" => reference.sha256 = "A".repeat(64),
                _ => unreachable!(),
            }
            let mut lines = Vec::new();
            let error = storage
                .reference_under_observed(&reference, "control/", |checks| {
                    lines.push(line(checks, &reference, &storage.store, "control/").unwrap());
                })
                .unwrap_err();
            assert_eq!(error.code, ErrorCode::PermissionDenied);
            assert_eq!(error.reason(), "AUTHORIZATION_MISMATCH");
            assert_eq!(
                error.message,
                "artifact reference is outside its authorized immutable binding"
            );
            assert!(!error.detail.retry_same_plan);
            assert_eq!(lines.len(), 1);
            assert!(lines[0].len() < 768);
            assert!(!lines[0].contains("canary"));
            assert!(!lines[0].contains("control/"));
            let event: Value = serde_json::from_str(&lines[0]).unwrap();
            assert_eq!(
                event["event"],
                "prokrust.connector.artifact-reference-rejection/v1"
            );
            assert_eq!(event["level"], "warn");
            assert_eq!(event["component"], "connector-runtime");
            assert_eq!(event["message"], "Artifact reference rejected");
            for (check, passed) in event["checks"].as_object().unwrap() {
                assert_eq!(passed.as_bool(), Some(check != failed));
            }
            assert_eq!(
                event["receivedReferenceSha256"],
                canonical_hash(&reference).unwrap()
            );
            assert_eq!(
                event["boundStoreSha256"],
                canonical_hash(&storage.store).unwrap()
            );
            assert_eq!(
                event["authorizedPrefixSha256"],
                canonical_hash(&"control/").unwrap()
            );
        }
    }

    #[test]
    fn hashes_bind_canonical_values_and_distinguish_authorized_prefixes() {
        let value: Value = serde_json::from_str(r#"{"z":2,"a":1}"#).unwrap();
        assert_eq!(canonical_hash(&value), Some(sha256(br#"{"a":1,"z":2}"#)));
        assert_ne!(
            canonical_hash(&"control/"),
            canonical_hash(&"staging/plan/")
        );
    }

    #[test]
    fn startup_fingerprints_exact_decoded_bytes_and_effective_binding_without_values() {
        let (storage, _) = fixture();
        let value = serde_json::json!({
            "store": storage.store,
            "controlPrefix": "control/private-control-canary/",
            "stagingPrefix": "staging/private-staging-canary/",
            "backend": "s3", "bucket": "private-bucket-canary", "region": "us-west-2",
            "endpoint": "https://127.0.0.1:9", "forcePathStyle": true,
        });
        let raw = serde_json::to_vec(&value).unwrap();
        let decode = |bytes: &[u8]| {
            let binding: crate::StorageSettings = serde_json::from_slice(bytes).unwrap();
            let storage = binding.connect().unwrap();
            let line =
                bootstrap_line(bytes, &storage.store, &storage.control, &storage.staging).unwrap();
            assert!(line.len() < 512);
            assert!(!line.contains("canary"));
            assert!(!line.contains("127.0.0.1"));
            serde_json::from_str::<Value>(&line).unwrap()
        };
        let exact = decode(&raw);
        assert_eq!(exact["level"], "info");
        assert_eq!(exact["component"], "connector-runtime");
        assert_eq!(exact["message"], "Artifact binding loaded");
        assert_eq!(exact["rawBindingSha256"], sha256(&raw));
        assert_eq!(
            exact["boundStoreSha256"],
            canonical_hash(&value["store"]).unwrap()
        );
        assert_eq!(
            exact["controlPrefixSha256"],
            canonical_hash(&value["controlPrefix"]).unwrap()
        );
        assert_eq!(
            exact["stagingPrefixSha256"],
            canonical_hash(&value["stagingPrefix"]).unwrap()
        );

        let reformatted = decode(&serde_json::to_vec_pretty(&value).unwrap());
        assert_ne!(exact["rawBindingSha256"], reformatted["rawBindingSha256"]);
        for field in [
            "boundStoreSha256",
            "controlPrefixSha256",
            "stagingPrefixSha256",
        ] {
            assert_eq!(exact[field], reformatted[field]);
        }
        let mut stale = value;
        stale["store"]["uid"] = "stale-private-uid-canary".into();
        stale["controlPrefix"] = "old-control/private-control-canary/".into();
        stale["stagingPrefix"] = "old-staging/private-staging-canary/".into();
        let alternate = decode(&serde_json::to_vec(&stale).unwrap());
        for field in [
            "rawBindingSha256",
            "boundStoreSha256",
            "controlPrefixSha256",
            "stagingPrefixSha256",
        ] {
            assert_ne!(exact[field], alternate[field]);
        }
    }
}
