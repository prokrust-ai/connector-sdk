//! Runtime and provider-facing SDK for the Prokrust connector protocol.
pub mod artifacts;
pub mod aws_identity;
mod binding_snapshot;
mod bootstrap;
#[cfg(any(test, feature = "conformance"))]
pub mod conformance;
#[cfg(feature = "controller")]
pub mod controller;
#[cfg(feature = "google-source-auth")]
pub mod google_source;
#[cfg(feature = "lakehouse")]
pub mod lakehouse;
mod manifest;
mod runtime;
mod selector;
mod transport;
mod usage;

pub use artifacts::{ArtifactStorage, AttemptWriter, ByteStream, StorageSettings};
pub use bootstrap::{provider_config, serve_from_files, shutdown_signal, source_config};
pub use manifest::{OriginalInput, OutputWriter, PartitionWriter};
pub use prokrust_connector_proto as protocol;
pub use prokrust_connector_proto::prokrust::connector::v1 as wire;
pub use runtime::{
    ControlSource, FileControl, Mode, PartitionedSource, Peer, PlanDefinition, Runtime,
    RuntimeControl, RuntimeSettings, SourceDiscovery,
};
pub use selector::{SelectorSchemas, make_selector};
pub use transport::{TlsFiles, serve};
pub use usage::{AttemptContext, now};

use connectrpc::{ConnectError, ErrorCode, ErrorDetail};
use wire::{Diagnostic, FailureDetail, Usage};

pub type Result<T> = std::result::Result<T, Failure>;

#[derive(Debug)]
pub struct Failure {
    code: ErrorCode,
    message: String,
    detail: Box<FailureDetail>,
}

impl Failure {
    pub fn new(code: ErrorCode, reason: &str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            detail: Box::new(FailureDetail {
                reason: reason.into(),
                ..Default::default()
            }),
        }
    }

    pub fn invalid(reason: &str, message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidArgument, reason, message)
    }

    pub fn denied(message: &'static str) -> Self {
        Self::new(
            ErrorCode::PermissionDenied,
            "AUTHORIZATION_MISMATCH",
            message,
        )
    }

    pub fn corrupted(message: &'static str) -> Self {
        Self::new(ErrorCode::DataLoss, "ARTIFACT_INVALID", message)
    }

    pub fn unavailable(reason: &str, message: &'static str) -> Self {
        Self::new(ErrorCode::Unavailable, reason, message).retryable(1000)
    }

    pub fn retryable(mut self, backoff_ms: u32) -> Self {
        self.detail.retry_same_plan = true;
        self.detail.retry_after_ms = Some(backoff_ms);
        self
    }

    pub fn diagnostic(mut self, diagnostic: Diagnostic) -> Self {
        if self.detail.diagnostics.len() < 20 {
            self.detail.diagnostics.push(diagnostic);
        }
        self
    }

    pub fn reason(&self) -> &str {
        &self.detail.reason
    }

    fn with_usage(mut self, usage: Usage) -> Self {
        self.detail.usage = usage.into();
        self
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.detail.reason, self.message)
    }
}

impl std::error::Error for Failure {}

impl From<Failure> for ConnectError {
    fn from(failure: Failure) -> Self {
        Self::new(failure.code, failure.message).with_detail(ErrorDetail::from_message(
            "prokrust.connector.v1.FailureDetail",
            failure.detail.as_ref(),
        ))
    }
}
