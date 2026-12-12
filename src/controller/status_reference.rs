//! Wire values for connector conditions used by the controller and the reference export.
macro_rules! connector_conditions {
    ($($kind:ident => $meaning:literal { $($reason:ident: $state:literal => $guidance:literal;)+ })+) => {
        #[derive(Clone, Copy)]
        pub(super) enum Outcome { $($($reason,)+)+ }
        impl Outcome {
            pub(super) fn guidance(self) -> &'static str {
                match self { $($(Self::$reason => $guidance,)+)+ }
            }
            pub(super) fn wire(self) -> (&'static str, bool, &'static str) {
                match self { $($(Self::$reason => (stringify!($kind), $state, stringify!($reason)),)+)+ }
            }
        }
        #[cfg(test)]
        pub(super) fn catalog() -> serde_json::Value {
            use serde_json::json;
            let mut outcomes = Vec::new();
            $($(
                let (kind, state, reason) = Outcome::$reason.wire();
                outcomes.push(json!({"conditionType":kind, "status": if state {"True"} else {"False"},
                    "reason":reason, "guidance":$guidance}));
            )+)+
            json!({"contractVersion":1,"conditions":[$({"type":stringify!($kind),"meaning":$meaning},)+],"outcomes":outcomes})
        }
    };
}

connector_conditions! {
    ConfigValid => "Reports whether the controller accepted the connection configuration. Compare the condition’s observed generation with the resource generation." {
        ConfigResolved: true => "The configuration passed validation. Check the runtime and admission conditions before starting a new scan.";
        InvalidConnectionSpec: false => "The specification failed validation. Check the provider’s connection schema. Create a new connection to correct an immutable specification.";
    }
    CredentialsValid => "Reports whether the controller accepted the source credential reference, when the configuration requires one. A connection probe tests access to the source." {
        CredentialBindingResolved: true => "The credential reference is acceptable, or the configuration needs none. Run a connection probe if you need to verify remote access.";
        CredentialBindingUnavailable: false => "The controller rejected the source Secret reference. Check the name, including whether it is reserved for a Prokrust-managed Secret.";
    }
    ArtifactAccessReady => "Reports whether one responding replica using the current generation, admission epoch and release verified within the last 30 minutes the workspace artifact challenge. Source discovery is independent." {
        ArtifactAccessVerified: true => "The runtime verified the exact control object version and created and read the scoped staging object.";
        ArtifactAccessPending: false => "Wait for the operator to probe this connection generation, runtime release and admission epoch.";
        ArtifactCredentialsUnavailable: false => "Check the runtime service account, workload identity trust or mounted artifact credentials and reachability of the token endpoint.";
        ArtifactConnectivityUnavailable: false => "Check DNS, TLS, artifact endpoint configuration, network policies and storage service availability.";
        ArtifactControlReadDenied: false => "Grant the runtime identity version-specific read access to this connection's control prefix.";
        ArtifactStagingWriteDenied: false => "Grant the runtime identity create-only access to its connection staging prefix using the configured encryption policy.";
        ArtifactStagingReadDenied: false => "Grant the runtime identity version-specific read access to its connection staging prefix.";
        ArtifactEvidenceInvalid: false => "Check bucket object versioning, object integrity and the immutable workspace binding.";
        ArtifactProbeTimedOut: false => "Check token and storage endpoint latency and network policy before retrying the bounded probe.";
        ArtifactProbeUnsupported: false => "Install a connector runtime that supports the artifact access probe.";
        ArtifactOperatorStoreUnavailable: false => "Check the operator's workspace store binding and permission to issue a versioned control challenge.";
        ArtifactRuntimeUnavailable: false => "Check runtime replica health, TLS identity and connectivity from the operator.";
        ArtifactCleanupPending: false => "Check the designated owner's access to remove the two scoped probe objects.";
    }
    RuntimeReady => "Reports whether at least one runtime pod is ready. Read status.runtime.readyReplicas for the count." {
        RuntimeReplicasReady: true => "At least one runtime pod is ready. Check AcceptingNewScans to determine whether it can accept new work.";
        WaitingForRuntimeReplicas: false => "The controller counted zero ready runtime pods. Inspect the runtime Deployment and pod readiness in the workspace.";
    }
    AcceptingNewScans => "Reports whether the workspace can start a new scan on this runtime. Existing work can continue during a drain." {
        AdmissionActive: true => "The workspace is ready, a runtime pod is ready, and admission is open for the requested provider major version.";
        AdmissionClosed: false => "Check workspace enrollment, runtime readiness, and whether the installation is draining, disabling, or replacing the runtime.";
    }
}
