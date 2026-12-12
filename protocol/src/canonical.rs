use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::LazyLock;

use crate::prokrust::connector::v1::ConnectionIdentity;

#[derive(Debug, thiserror::Error)]
pub enum ArtifactError {
    #[error("invalid artifact JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported artifact format or message type")]
    Format,
    #[error("artifact is not canonical ProtoJSON")]
    NonCanonical,
    #[error("invalid protobuf enum value")]
    Enum,
}

static TYPES: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("generated/json_types.json"))
        .expect("generated descriptor metadata must be valid")
});

// Generated Buffa serde emits symbolic enum names. The storage protocol uses
// integer enums, recursively, including repeated messages and oneof payloads.
fn normalize(message_type: &str, value: &mut Value) -> Result<(), ArtifactError> {
    if let Value::Array(values) = value {
        for value in values {
            normalize(message_type, value)?;
        }
    } else if let Some(enumeration) = TYPES["enums"].get(message_type) {
        if let Some(name) = value.as_str() {
            *value = enumeration.get(name).ok_or(ArtifactError::Enum)?.clone();
        } else if value.as_i64().and_then(|v| i32::try_from(v).ok()).is_none() {
            return Err(ArtifactError::Enum);
        }
    } else if let (Some(fields), Some(object)) = (
        TYPES["messages"]
            .get(message_type)
            .and_then(Value::as_object),
        value.as_object_mut(),
    ) {
        for (field, field_type) in fields {
            if let Some(value) = object.get_mut(field) {
                normalize(field_type.as_str().ok_or(ArtifactError::Format)?, value)?;
            }
        }
    }
    Ok(())
}

/// Canonical ProtoJSON payload, without the artifact envelope (request digests).
pub fn canonical_payload<T: Serialize>(
    message_type: &str,
    value: &T,
) -> Result<Vec<u8>, ArtifactError> {
    let mut payload = serde_json::to_value(value)?;
    normalize(message_type, &mut payload)?;
    Ok(serde_json_canonicalizer::to_vec(&payload)?)
}

/// Encode the format-v1 envelope. `message_type` is a fully qualified proto name.
pub fn encode_artifact<T: Serialize>(
    message_type: &str,
    value: &T,
) -> Result<Vec<u8>, ArtifactError> {
    if !message_type.starts_with("prokrust.") || !message_type.contains(".v1.") {
        return Err(ArtifactError::Format);
    }
    let mut payload = serde_json::to_value(value)?;
    normalize(message_type, &mut payload)?;
    Ok(serde_json_canonicalizer::to_vec(&json!({
        "formatVersion": 1, "messageType": message_type, "payload": payload
    }))?)
}

/// Decode only the requested envelope; reject duplicate keys and noncanonical
/// representation by comparing canonical bytes before interpreting the payload.
pub fn decode_artifact<T: DeserializeOwned>(
    message_type: &str,
    bytes: &[u8],
) -> Result<T, ArtifactError> {
    let mut envelope: Value = serde_json::from_slice(bytes)?;
    if envelope["formatVersion"] != 1
        || envelope["messageType"] != message_type
        || envelope
            .as_object()
            .is_none_or(|o| o.len() != 3 || !o.contains_key("payload"))
    {
        return Err(ArtifactError::Format);
    }
    normalize(message_type, &mut envelope["payload"])?;
    if serde_json_canonicalizer::to_vec(&envelope)? != bytes {
        return Err(ArtifactError::NonCanonical);
    }
    Ok(serde_json::from_value(envelope["payload"].take())?)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Private TLS verification name; transport destinations come from trusted routes.
pub fn runtime_server_name(identity: &ConnectionIdentity) -> Result<String, ArtifactError> {
    let digest = sha256_hex(&canonical_payload(
        "prokrust.connector.v1.ConnectionIdentity",
        identity,
    )?);
    Ok(format!("c-{}.connectors.prokrust.internal", &digest[..48]))
}

pub fn caller_identity(installation_uid: &str, workspace_uid: &str, executor: bool) -> String {
    let role = if executor { "executor" } else { "planner" };
    format!("urn:prokrust:caller:{installation_uid}:{workspace_uid}:{role}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prokrust::connector::v1::{UsageCertainty, UsageCounter};

    #[test]
    fn exact_wire_encoding_and_strict_envelope() {
        let usage = UsageCounter {
            value: u64::MAX,
            certainty: UsageCertainty::Exact.into(),
            ..Default::default()
        };
        let bytes = encode_artifact("prokrust.connector.v1.UsageCounter", &usage).unwrap();
        assert_eq!(
            String::from_utf8(bytes.clone()).unwrap(),
            "{\"formatVersion\":1,\"messageType\":\"prokrust.connector.v1.UsageCounter\",\"payload\":{\"certainty\":1,\"value\":\"18446744073709551615\"}}"
        );
        let decoded: UsageCounter =
            decode_artifact("prokrust.connector.v1.UsageCounter", &bytes).unwrap();
        assert_eq!(decoded.value, u64::MAX);
        assert!(decode_artifact::<UsageCounter>("prokrust.connector.v1.ScanPlan", &bytes).is_err());
        let duplicate = String::from_utf8(bytes).unwrap().replace(
            "\"formatVersion\":1",
            "\"formatVersion\":1,\"formatVersion\":1",
        );
        assert!(
            decode_artifact::<UsageCounter>(
                "prokrust.connector.v1.UsageCounter",
                duplicate.as_bytes()
            )
            .is_err()
        );
    }

    #[test]
    fn profile_request_uses_numeric_enums_recursively() {
        use crate::prokrust::profile::v1::{
            MetricKind, MetricRequest, ProfileMode, StartTableProfileRequest,
        };

        let message = "prokrust.profile.v1.StartTableProfileRequest";
        let request = StartTableProfileRequest {
            mode: ProfileMode::Sample.into(),
            metrics: vec![MetricRequest {
                kind: MetricKind::RowCount.into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert_eq!(
            canonical_payload(message, &request).unwrap(),
            br#"{"metrics":[{"kind":1}],"mode":2}"#
        );
        let encoded = encode_artifact(message, &request).unwrap();
        let decoded: StartTableProfileRequest = decode_artifact(message, &encoded).unwrap();
        assert_eq!(decoded, request);
        assert!(matches!(
            canonical_payload(message, &json!({"mode":"UNKNOWN_MODE"})),
            Err(ArtifactError::Enum)
        ));
    }

    #[test]
    fn identity_is_bound_and_dns_label_is_valid() {
        let mut identity = ConnectionIdentity {
            workspace_namespace_uid: "first".into(),
            ..Default::default()
        };
        let first = runtime_server_name(&identity).unwrap();
        assert_eq!(
            first,
            "c-6f3858b7bf0d0bdb24b7d63a935dc75f331d0d37397941dd.connectors.prokrust.internal"
        );
        assert_eq!(
            caller_identity("i", "w", false),
            "urn:prokrust:caller:i:w:planner"
        );
        assert_eq!(
            caller_identity("i", "w", true),
            "urn:prokrust:caller:i:w:executor"
        );
        identity.workspace_namespace_uid = "second".into();
        assert_ne!(first, runtime_server_name(&identity).unwrap());
        assert_eq!(first.split('.').next().unwrap().len(), 50);
    }
}
