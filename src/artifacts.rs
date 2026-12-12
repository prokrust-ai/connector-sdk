use std::pin::Pin;
use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use connectrpc::ErrorCode;
use futures::{Stream, StreamExt};
use object_store::aws::{AmazonS3, AmazonS3Builder, S3ConditionalPut};
use object_store::gcp::GoogleCloudStorageBuilder;
use object_store::path::Path;
use object_store::{GetOptions, ObjectStore, ObjectStoreExt, PutMode, PutOptions, PutResult};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::usage::AttemptContext;
use crate::wire::{ArtifactRef, AttemptMarker, OutputScope, ResourceRef};
use crate::{Failure, Result};

mod s3_absence;
use s3_absence::{FixedRecordS3Connector, prove_s3_fixed_record_absence};
mod access_probe;
mod reference_diagnostic;
use reference_diagnostic::ReferenceChecks;

pub(crate) const MAX_RECORD: usize = 4 * 1024 * 1024;
const UPLOAD_PART: usize = 16 * 1024 * 1024;
const MAX_UPLOAD_PARTS: usize = 10_000;

pub type ByteStream<'a> = Pin<Box<dyn Stream<Item = Result<Bytes>> + Send + 'a>>;

pub(crate) fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub(crate) fn object_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 1024
        && key.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
        })
}

pub(crate) fn prefix(value: &str) -> bool {
    value.strip_suffix('/').is_some_and(object_key)
}

fn path(key: &str) -> Result<Path> {
    if !object_key(key) {
        return Err(Failure::denied("artifact key is not normalized"));
    }
    Path::parse(key).map_err(|_| Failure::denied("invalid artifact key"))
}

pub(crate) fn encode<T: Serialize>(name: &str, value: &T) -> Result<Bytes> {
    crate::protocol::encode_artifact(&format!("prokrust.connector.v1.{name}"), value)
        .map(Bytes::from)
        .map_err(|_| Failure::corrupted("could not encode artifact"))
}

pub(crate) fn decode<T: serde::de::DeserializeOwned>(name: &str, bytes: &[u8]) -> Result<T> {
    crate::protocol::decode_artifact(&format!("prokrust.connector.v1.{name}"), bytes)
        .map_err(|_| Failure::corrupted("invalid artifact envelope"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StorageSettings {
    pub store: ResourceRef,
    pub control_prefix: String,
    pub staging_prefix: String,
    /// S3 or GCS. Backend and connection details come from an admin binding.
    pub backend: String,
    pub bucket: String,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub force_path_style: bool,
}

impl StorageSettings {
    pub fn connect(&self) -> Result<ArtifactStorage> {
        let mut s3_absence = None;
        let mut gcp_credentials = None;
        let store: Arc<dyn ObjectStore> = match self.backend.as_str() {
            "s3" => {
                let mut builder = AmazonS3Builder::from_env()
                    .with_bucket_name(&self.bucket)
                    .with_virtual_hosted_style_request(!self.force_path_style)
                    .with_conditional_put(S3ConditionalPut::ETagMatch)
                    .with_http_connector(FixedRecordS3Connector);
                if let Some(region) = &self.region {
                    builder = builder.with_region(region);
                }
                if let Some(endpoint) = &self.endpoint {
                    if !endpoint.starts_with("https://") {
                        return Err(Failure::denied("artifact backend requires HTTPS"));
                    }
                    builder = builder.with_endpoint(endpoint);
                }
                let store = Arc::new(builder.build().map_err(|_| {
                    Failure::invalid("ARTIFACT_CONFIG_INVALID", "invalid S3 artifact binding")
                })?);
                s3_absence = Some(Arc::clone(&store));
                store
            }
            "gcs" if self.endpoint.is_none() && self.region.is_none() && !self.force_path_style => {
                let store = Arc::new(
                    GoogleCloudStorageBuilder::from_env()
                        .with_bucket_name(&self.bucket)
                        .build()
                        .map_err(|_| {
                            Failure::invalid(
                                "ARTIFACT_CONFIG_INVALID",
                                "invalid GCS artifact binding",
                            )
                        })?,
                );
                gcp_credentials = Some(store.credentials().clone());
                store
            }
            _ => {
                return Err(Failure::invalid(
                    "ARTIFACT_CONFIG_INVALID",
                    "unsupported artifact binding",
                ));
            }
        };
        let mut storage = ArtifactStorage::new(
            self.store.clone(),
            store,
            &self.control_prefix,
            &self.staging_prefix,
        )?;
        storage.s3_absence = s3_absence;
        storage.gcp_credentials = gcp_credentials;
        Ok(storage)
    }
}

#[derive(Clone)]
pub struct ArtifactStorage {
    store: ResourceRef,
    backend: Arc<dyn ObjectStore>,
    control: String,
    staging: String,
    require_versions: bool,
    s3_absence: Option<Arc<AmazonS3>>,
    gcp_credentials: Option<object_store::gcp::GcpCredentialProvider>,
}

impl ArtifactStorage {
    pub(crate) fn observe_bootstrap_binding(&self, bytes: &[u8]) {
        reference_diagnostic::emit_bootstrap(bytes, &self.store, &self.control, &self.staging);
    }

    /// The provider identity has read access to the control prefix, and
    /// write access to the staging prefix. Backend IAM enforces that split.
    pub fn new(
        store: ResourceRef,
        backend: Arc<dyn ObjectStore>,
        control: &str,
        staging: &str,
    ) -> Result<Self> {
        if store.uid.is_empty()
            || !prefix(control)
            || !prefix(staging)
            || control.starts_with(staging)
            || staging.starts_with(control)
        {
            return Err(Failure::invalid(
                "ARTIFACT_CONFIG_INVALID",
                "invalid control or staging binding",
            ));
        }
        Ok(Self {
            store,
            backend,
            control: control.into(),
            staging: staging.into(),
            require_versions: true,
            s3_absence: None,
            gcp_credentials: None,
        })
    }

    #[cfg(any(test, feature = "conformance"))]
    pub(crate) async fn test_record<T: Serialize>(
        &self,
        key: &str,
        name: &str,
        record: &T,
    ) -> ArtifactRef {
        self.create(key, encode(name, record).unwrap())
            .await
            .unwrap()
    }

    #[cfg(any(test, feature = "conformance"))]
    pub(crate) async fn test_bytes(&self, key: &str) -> Bytes {
        self.read_bytes(key, None).await.unwrap().unwrap().bytes
    }

    #[cfg(any(test, feature = "conformance"))]
    pub(crate) fn in_memory(store: ResourceRef) -> Self {
        let mut storage = Self::new(
            store,
            Arc::new(object_store::memory::InMemory::new()),
            "control/",
            "staging/",
        )
        .unwrap();
        storage.require_versions = false;
        storage
    }

    pub(crate) fn output(&self, output: &OutputScope) -> Result<()> {
        if output.store.as_option() != Some(&self.store)
            || !prefix(&output.prefix)
            || !output.prefix.starts_with(&self.staging)
            || output.prefix == self.staging
        {
            return Err(Failure::denied(
                "output is outside the runtime staging binding",
            ));
        }
        Ok(())
    }

    pub(crate) fn reference_under(&self, reference: &ArtifactRef, prefix: &str) -> Result<()> {
        self.reference_under_observed(reference, prefix, |checks| {
            reference_diagnostic::emit(checks, reference, &self.store, prefix);
        })
    }

    fn reference_under_observed(
        &self,
        reference: &ArtifactRef,
        prefix: &str,
        rejected: impl FnOnce(ReferenceChecks),
    ) -> Result<()> {
        let checks = ReferenceChecks::new(reference, &self.store, prefix, self.require_versions);
        if !checks.authorized() {
            rejected(checks);
            return Err(Failure::denied(
                "artifact reference is outside its authorized immutable binding",
            ));
        }
        Ok(())
    }

    pub(crate) async fn read_control<T: serde::de::DeserializeOwned>(
        &self,
        reference: &ArtifactRef,
        name: &str,
    ) -> Result<T> {
        self.read(reference, &self.control, name).await
    }

    pub(crate) async fn read<T: serde::de::DeserializeOwned>(
        &self,
        reference: &ArtifactRef,
        root: &str,
        name: &str,
    ) -> Result<T> {
        self.reference_under(reference, root)?;
        if reference.size_bytes > MAX_RECORD as u64 {
            return Err(Failure::corrupted("artifact exceeds bounded record size"));
        }
        let data = self
            .read_bytes(&reference.key, Some(&reference.version))
            .await?
            .ok_or_else(|| Failure::corrupted("referenced immutable record is absent"))?;
        if &data.reference != reference {
            return Err(Failure::corrupted(
                "artifact size, version or digest mismatch",
            ));
        }
        decode(name, &data.bytes)
    }

    async fn read_bytes(&self, key: &str, version: Option<&str>) -> Result<Option<ReadRecord>> {
        let response = match self
            .backend
            .get_opts(
                &path(key)?,
                GetOptions::new().with_version(version.filter(|value| !value.is_empty())),
            )
            .await
        {
            Ok(response) => response,
            Err(object_store::Error::NotFound { .. }) => return Ok(None),
            Err(_) => return Err(storage_unavailable()),
        };
        self.read_response(key, response).await.map(Some)
    }

    async fn read_response(
        &self,
        key: &str,
        response: object_store::GetResult,
    ) -> Result<ReadRecord> {
        if response.meta.size > MAX_RECORD as u64 {
            return Err(Failure::corrupted("stored record exceeds maximum size"));
        }
        let version = response.meta.version.clone();
        let mut stream = response.into_stream();
        let mut buffer = BytesMut::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|_| storage_unavailable())?;
            if buffer.len().saturating_add(chunk.len()) > MAX_RECORD {
                return Err(Failure::corrupted("stored record exceeds maximum size"));
            }
            buffer.extend_from_slice(&chunk);
        }
        let bytes = buffer.freeze();
        let reference = self.reference(key, bytes.len() as u64, sha256(&bytes), version)?;
        Ok(ReadRecord { reference, bytes })
    }

    pub(crate) async fn fixed<T: serde::de::DeserializeOwned>(
        &self,
        output: &OutputScope,
        file: &str,
        name: &str,
    ) -> Result<Option<(ArtifactRef, T)>> {
        self.output(output)?;
        let key = format!("{}{file}", output.prefix);
        let data = if let Some(s3) = self
            .s3_absence
            .as_ref()
            .filter(|_| matches!(file, "plan.json" | "marker.json"))
        {
            match s3.get(&path(&key)?).await {
                Ok(response) => Some(self.read_response(&key, response).await?),
                Err(object_store::Error::NotFound { .. }) => None,
                Err(object_store::Error::PermissionDenied { .. }) => {
                    prove_s3_fixed_record_absence(s3, &key).await?;
                    None
                }
                Err(_) => return Err(storage_unavailable()),
            }
        } else {
            self.read_bytes(&key, None).await?
        };
        data.map(|data| Ok((data.reference, decode(name, &data.bytes)?)))
            .transpose()
    }

    pub(crate) async fn claim(&self, output: &OutputScope, marker: &AttemptMarker) -> Result<()> {
        self.output(output)?;
        let key = format!("{}marker.json", output.prefix);
        let bytes = encode("AttemptMarker", marker)?;
        match self.create(&key, bytes).await {
            Ok(_) => Ok(()),
            Err(error) => {
                // A timeout after a successful conditional create is ambiguous.
                // Never continue until our own invocation is proven the winner.
                let Some((_, found)) = self
                    .fixed::<AttemptMarker>(output, "marker.json", "AttemptMarker")
                    .await?
                else {
                    return Err(error);
                };
                if &found == marker {
                    return Ok(());
                }
                if found.attempt_id != marker.attempt_id
                    || found.request_digest != marker.request_digest
                    || found.deadline != marker.deadline
                {
                    return Err(Failure::new(
                        ErrorCode::FailedPrecondition,
                        "ATTEMPT_CONFLICT",
                        "attempt marker binds a different request",
                    ));
                }
                Err(Failure::new(
                    ErrorCode::AlreadyExists,
                    "ATTEMPT_STARTED",
                    "source attempt has already started",
                )
                .retryable(1000))
            }
        }
    }

    async fn create(&self, key: &str, bytes: Bytes) -> Result<ArtifactRef> {
        let len = bytes.len() as u64;
        let digest = sha256(&bytes);
        let options = PutOptions::from(PutMode::Create);
        let result = self
            .backend
            .put_opts(&path(key)?, bytes.into(), options)
            .await
            .map_err(|error| match error {
                object_store::Error::AlreadyExists { .. }
                | object_store::Error::Precondition { .. } => Failure::new(
                    ErrorCode::AlreadyExists,
                    "ARTIFACT_EXISTS",
                    "immutable artifact already exists",
                ),
                _ => storage_unavailable(),
            })?;
        self.reference(key, len, digest, result.version)
    }

    fn reference(
        &self,
        key: &str,
        size_bytes: u64,
        sha256: String,
        version: Option<String>,
    ) -> Result<ArtifactRef> {
        let version = version.unwrap_or_default();
        if self.require_versions && (version.is_empty() || version == "null") {
            return Err(Failure::new(
                ErrorCode::FailedPrecondition,
                "ARTIFACT_VERSION_REQUIRED",
                "artifact backend did not return an immutable object version",
            ));
        }
        Ok(ArtifactRef {
            store: self.store.clone().into(),
            key: key.into(),
            version,
            sha256,
            size_bytes,
            ..Default::default()
        })
    }
}

struct ReadRecord {
    reference: ArtifactRef,
    bytes: Bytes,
}

fn storage_unavailable() -> Failure {
    Failure::unavailable("ARTIFACT_IO", "artifact store operation failed")
}

pub struct AttemptWriter {
    storage: ArtifactStorage,
    output: OutputScope,
    context: AttemptContext,
    directory: String,
    next_object: u64,
}

impl AttemptWriter {
    pub(crate) fn new(
        storage: ArtifactStorage,
        output: OutputScope,
        invocation: &str,
        context: &AttemptContext,
    ) -> Self {
        let directory = format!("{}invocations/{invocation}/", output.prefix);
        Self {
            storage,
            output,
            context: context.meter(),
            directory,
            next_object: 0,
        }
    }

    fn key(&mut self, suffix: &str) -> String {
        let ordinal = self.next_object;
        self.next_object += 1;
        format!("{}{ordinal:016x}.{suffix}", self.directory)
    }

    /// Stages provider data under a generated key and charges the staged byte
    /// budget. Only the SDK can write the attempt marker or completion record.
    pub async fn put_bytes(&mut self, bytes: Bytes) -> Result<ArtifactRef> {
        let key = self.key("data");
        self.context.stage_bytes(bytes.len() as u64)?;
        let result = self.storage.create(&key, bytes).await?;
        Ok(result)
    }

    pub(crate) async fn put_record<T: Serialize>(
        &mut self,
        name: &str,
        value: &T,
    ) -> Result<ArtifactRef> {
        let bytes = encode(name, value)?;
        if bytes.len() > MAX_RECORD {
            return Err(Failure::corrupted("artifact record exceeds maximum size"));
        }
        let key = self.key("json");
        self.context.stage_bytes(bytes.len() as u64)?;
        self.storage.create(&key, bytes).await
    }

    /// Stream a whole original object with bounded buffering. The caller must
    /// meter delivered source bytes before yielding each chunk.
    pub async fn put_stream(
        &mut self,
        mut stream: ByteStream<'_>,
        expected_size: u64,
    ) -> Result<ArtifactRef> {
        let key = self.key("data");
        let mut buffer = BytesMut::new();
        let mut received = 0u64;
        let mut hash = Sha256::new();
        let mut upload = None;
        let upload_path = path(&key)?;
        let result = async {
            let mut parts = 0usize;
            while let Some(chunk) = stream.next().await {
                self.context.check()?;
                let chunk = chunk?;
                received = received
                    .checked_add(chunk.len() as u64)
                    .filter(|size| *size <= expected_size)
                    .ok_or_else(|| Failure::corrupted("original object exceeds its pinned size"))?;
                hash.update(&chunk);
                for part in chunk.chunks(UPLOAD_PART) {
                    buffer.extend_from_slice(part);
                    while buffer.len() >= UPLOAD_PART && expected_size > UPLOAD_PART as u64 {
                        self.context.stage_bytes(UPLOAD_PART as u64)?;
                        if upload.is_none() {
                            upload = Some(
                                self.storage
                                    .backend
                                    .put_multipart(&upload_path)
                                    .await
                                    .map_err(|_| storage_unavailable())?,
                            );
                        }
                        parts += 1;
                        if parts > MAX_UPLOAD_PARTS {
                            return Err(Failure::invalid(
                                "ORIGINAL_OBJECT_TOO_LARGE",
                                "object exceeds bounded multipart capacity",
                            ));
                        }
                        upload
                            .as_mut()
                            .expect("multipart started")
                            .put_part(buffer.split_to(UPLOAD_PART).freeze().into())
                            .await
                            .map_err(|_| storage_unavailable())?;
                    }
                }
            }
            if received != expected_size {
                return Err(Failure::corrupted(
                    "original object is smaller than its pinned size",
                ));
            }
            let Some(upload) = upload.as_mut() else {
                self.context.stage_bytes(buffer.len() as u64)?;
                return self.storage.create(&key, buffer.freeze()).await;
            };
            if !buffer.is_empty() {
                self.context.stage_bytes(buffer.len() as u64)?;
                if parts == MAX_UPLOAD_PARTS {
                    return Err(Failure::invalid(
                        "ORIGINAL_OBJECT_TOO_LARGE",
                        "object exceeds bounded multipart capacity",
                    ));
                }
                upload
                    .put_part(buffer.freeze().into())
                    .await
                    .map_err(|_| storage_unavailable())?;
            }
            self.context.check()?;
            let PutResult { version, .. } =
                upload.complete().await.map_err(|_| storage_unavailable())?;
            self.storage
                .reference(&key, received, hex::encode(hash.finalize()), version)
        }
        .await;
        if result.is_err()
            && let Some(mut upload) = upload
        {
            let _ = tokio::time::timeout_at(self.context.deadline, upload.abort()).await;
        }
        let reference = result?;
        Ok(reference)
    }

    pub(crate) async fn complete<T: Serialize>(
        &self,
        file: &str,
        name: &str,
        value: &T,
    ) -> Result<ArtifactRef> {
        self.context.check()?;
        let key = format!("{}{file}", self.output.prefix);
        let bytes = encode(name, value)?;
        if bytes.len() > MAX_RECORD {
            return Err(Failure::corrupted("completion record exceeds maximum size"));
        }
        match self.storage.create(&key, bytes.clone()).await {
            Ok(reference) => Ok(reference),
            Err(error) => {
                let Some(found) = self.storage.read_bytes(&key, None).await? else {
                    return Err(error);
                };
                if found.bytes != bytes {
                    return Err(Failure::corrupted(
                        "completion key contains a different record",
                    ));
                }
                Ok(found.reference)
            }
        }
    }
}
