//! Read persisted namespace enrollment for provider reconciliation.
use k8s_openapi::api::core::v1::Namespace;

pub(super) const INSTALLATION_LABEL: &str = "prokrust.ai/installation";
const ENROLLMENT_PHASE: &str = "prokrust.ai/enrollment-phase";
const ENROLLMENT_UID: &str = "prokrust.ai/enrollment-uid";
const ENROLLMENT_INSTALLATION: &str = "prokrust.ai/enrollment-installation";
const DRAIN_REQUEST: &str = "prokrust.ai/drain";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum EnrollmentPhase {
    Pending,
    Ready,
    Draining,
    Released,
}

/// Returns verified persisted enrollment, never trusting a label alone. Callers
/// separately enforce discovery freshness and their service-account permissions.
pub(super) fn namespace_enrollment(
    namespace: &Namespace,
    installation: &str,
) -> Option<EnrollmentPhase> {
    let name = namespace.metadata.name.as_deref()?;
    let uid = namespace.metadata.uid.as_deref()?;
    if name == installation || uid.is_empty() || namespace.metadata.deletion_timestamp.is_some() {
        return None;
    }
    if namespace
        .metadata
        .labels
        .as_ref()?
        .get(INSTALLATION_LABEL)?
        .as_str()
        != installation
    {
        return None;
    }
    let annotations = namespace.metadata.annotations.as_ref()?;
    if annotations.get(ENROLLMENT_UID)?.as_str() != uid
        || annotations.get(ENROLLMENT_INSTALLATION)?.as_str() != installation
    {
        return None;
    }
    let phase = match annotations.get(ENROLLMENT_PHASE)?.as_str() {
        "Pending" => EnrollmentPhase::Pending,
        "Ready" => EnrollmentPhase::Ready,
        "Draining" => EnrollmentPhase::Draining,
        "Released" => EnrollmentPhase::Released,
        _ => return None,
    };
    // A drain request closes admission immediately, before the controller tick.
    if phase == EnrollmentPhase::Ready
        && annotations.get(DRAIN_REQUEST).is_some_and(|v| v == "true")
    {
        Some(EnrollmentPhase::Draining)
    } else {
        Some(phase)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn enrollment_requires_uid_assignment_and_not_system_namespace() {
        let mut ns: Namespace = serde_json::from_value(json!({"metadata": {
            "name":"workspace", "uid":"uid-1", "labels":{INSTALLATION_LABEL:"system"},
            "annotations":{ENROLLMENT_UID:"uid-1", ENROLLMENT_INSTALLATION:"system", ENROLLMENT_PHASE:"Ready"}
        }})).unwrap();
        assert_eq!(
            namespace_enrollment(&ns, "system"),
            Some(EnrollmentPhase::Ready)
        );
        assert_eq!(namespace_enrollment(&ns, "other"), None);
        ns.metadata.uid = Some("uid-2".into());
        assert_eq!(namespace_enrollment(&ns, "system"), None);
        ns.metadata.uid = Some("uid-1".into());
        ns.metadata
            .annotations
            .as_mut()
            .unwrap()
            .insert(DRAIN_REQUEST.into(), "true".into());
        assert_eq!(
            namespace_enrollment(&ns, "system"),
            Some(EnrollmentPhase::Draining)
        );
        ns.metadata.name = Some("system".into());
        assert_eq!(namespace_enrollment(&ns, "system"), None);
    }
}
