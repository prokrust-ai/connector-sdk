use std::fmt;
use std::path::{Component, Path as LocalPath};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use crate::aws_identity::AwsRoleArn;
use async_trait::async_trait;
use aws_credential_types::Credentials;
use aws_sdk_sts::config::{Region, retry::RetryConfig as AwsRetries};
use bytes::Bytes;
use connectrpc::ErrorCode;
use http_body::{Body, Frame};
use object_store::aws::AmazonS3Builder;
use object_store::client::{
    ClientOptions, HttpClient, HttpConnector, HttpError, HttpErrorKind, HttpRequest, HttpResponse,
    HttpResponseBody, HttpService,
};
use object_store::gcp::GoogleCloudStorageBuilder;
use object_store::path::Path;
use object_store::{ObjectStore, ObjectStoreExt, RetryConfig};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{AttemptContext, Failure, Result};

const SOURCE_DIR: &str = "/etc/prokrust/connector/source";
const MAX_SECRET: usize = 64 * 1024;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SourceStorage {
    pub backend: String,
    pub bucket: String,
    pub prefix: String,
    pub expected_principal: String,
    pub region: Option<String>,
}

impl SourceStorage {
    pub fn validate(&self) -> Result<()> {
        let bucket = self.bucket.as_bytes();
        if !(3..=63).contains(&bucket.len())
            || !bucket[0].is_ascii_alphanumeric()
            || !bucket[bucket.len() - 1].is_ascii_alphanumeric()
            || !bucket.iter().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b".-".contains(byte)
            })
            || !(self.prefix.is_empty() || self.prefix.strip_suffix('/').is_some_and(safe_path))
            || self.expected_principal.is_empty()
        {
            return Err(config_error());
        }
        match self.backend.as_str() {
            "s3" if self.region.as_deref().is_some_and(|region| {
                AwsRoleArn::parse(&self.expected_principal)
                    .is_ok_and(|role| role.endpoint_suffix(region).is_ok())
            }) =>
            {
                Ok(())
            }
            "gcs"
                if self.region.is_none()
                    && self.expected_principal.ends_with(".gserviceaccount.com")
                    && self.expected_principal.contains('@') =>
            {
                Ok(())
            }
            _ => Err(config_error()),
        }
    }

    pub fn origin(&self) -> String {
        format!(
            "{}://{}/{}",
            if self.backend == "gcs" { "gs" } else { "s3" },
            self.bucket,
            self.prefix
        )
    }

    pub async fn connect(&self, context: &AttemptContext) -> Result<ScopedStore> {
        self.validate()?;
        let path = secret_generation().await?;
        let meter = Arc::new(Meter {
            context: context.meter(),
            failure: Mutex::new(None),
        });
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_proxy()
            .https_only(true)
            .connect_timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| config_error())?;
        let connector = MeteredTransport {
            client,
            meter: Arc::clone(&meter),
        };
        let retry = RetryConfig {
            max_retries: 0,
            ..Default::default()
        };
        let store: Arc<dyn ObjectStore> = if self.backend == "gcs" {
            let key = read_secret(&path, "service-account.json", false)
                .await?
                .ok_or_else(credential_error)?;
            let identity: Value = serde_json::from_str(&key).map_err(|_| credential_error())?;
            if identity["client_email"] != self.expected_principal
                || identity
                    .get("disable_oauth")
                    .is_some_and(|value| value != false)
                || identity
                    .get("gcs_base_url")
                    .is_some_and(|value| value != "https://storage.googleapis.com")
                || identity
                    .get("token_uri")
                    .is_some_and(|value| value != "https://oauth2.googleapis.com/token")
            {
                return Err(credential_error());
            }
            Arc::new(
                GoogleCloudStorageBuilder::new()
                    .with_bucket_name(&self.bucket)
                    .with_base_url("https://storage.googleapis.com")
                    .with_service_account_key(key)
                    .with_retry(retry)
                    .with_http_connector(connector)
                    .build()
                    .map_err(|_| config_error())?,
            )
        } else {
            let access = read_secret(&path, "access-key-id", false)
                .await?
                .ok_or_else(credential_error)?;
            let secret = read_secret(&path, "secret-access-key", false)
                .await?
                .ok_or_else(credential_error)?;
            let token = read_secret(&path, "session-token", true).await?;
            let region = self.region.as_deref().ok_or_else(config_error)?;
            let role = AwsRoleArn::parse(&self.expected_principal).map_err(|_| config_error())?;
            let credentials =
                Credentials::new(&access, &secret, token.clone(), None, "lakehouse-source");
            let sts = aws_sdk_sts::Client::from_conf(
                aws_sdk_sts::Config::builder()
                    .behavior_version_latest()
                    .region(Region::new(region.to_owned()))
                    .credentials_provider(credentials)
                    .retry_config(AwsRetries::standard().with_max_attempts(1))
                    .build(),
            );
            context.source_request()?;
            let caller = sts.get_caller_identity().send().await.map_err(|_| {
                Failure::unavailable(
                    "SOURCE_IDENTITY_UNAVAILABLE",
                    "could not verify AWS source principal",
                )
            })?;
            let (account, arn, id) = (
                caller.account().unwrap_or_default(),
                caller.arn().unwrap_or_default(),
                caller.user_id().unwrap_or_default(),
            );
            context.source_bytes(
                serde_json::to_vec(&(account, arn, id))
                    .map_err(|_| credential_error())?
                    .len() as u64,
            )?;
            if !role.matches_caller(account, arn, id) {
                return Err(credential_error());
            }
            let endpoint = format!(
                "https://s3.{region}.{}",
                role.endpoint_suffix(region).map_err(|_| config_error())?
            );
            let mut builder = AmazonS3Builder::new()
                .with_bucket_name(&self.bucket)
                .with_region(region)
                .with_endpoint(endpoint)
                .with_access_key_id(access)
                .with_secret_access_key(secret)
                .with_retry(retry)
                .with_http_connector(connector);
            if let Some(token) = token {
                builder = builder.with_token(token);
            }
            Arc::new(builder.build().map_err(|_| config_error())?)
        };
        Ok(ScopedStore {
            config: self.clone(),
            store,
            meter: Some(meter),
        })
    }
}

/// Source-side authority. Native readers must resolve every location through
/// this binding, including manifests, delete vectors and historical schemas.
#[derive(Clone)]
pub struct ScopedStore {
    config: SourceStorage,
    store: Arc<dyn ObjectStore>,
    meter: Option<Arc<Meter>>,
}

impl fmt::Debug for ScopedStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ScopedLakehouseStore")
    }
}

impl ScopedStore {
    pub fn with_store(config: SourceStorage, store: Arc<dyn ObjectStore>) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            store,
            meter: None,
        })
    }

    pub fn uri_prefix(&self) -> String {
        self.config.origin()
    }

    pub fn object_prefix(&self) -> &str {
        &self.config.prefix
    }

    pub fn store(&self) -> Arc<dyn ObjectStore> {
        Arc::clone(&self.store)
    }

    pub fn path(&self, uri: &str) -> Result<Path> {
        let scope = self.config.origin();
        let relative = uri
            .strip_prefix(&scope)
            .filter(|value| safe_path(value))
            .ok_or_else(|| {
                Failure::denied("lakehouse source URI is outside the configured storage scope")
            })?;
        let key = format!("{}{relative}", self.config.prefix);
        Path::parse(&key).map_err(|_| Failure::denied("lakehouse source URI is invalid"))
    }

    pub async fn read_bounded(&self, uri: &str, limit: u64) -> Result<Bytes> {
        use futures::StreamExt;
        let path = self.path(uri)?;
        let result = self
            .store
            .get(&path)
            .await
            .map_err(|error| self.map_error(error))?;
        if result.meta.size > limit {
            return Err(Failure::invalid(
                "SOURCE_METADATA_TOO_LARGE",
                "lakehouse metadata exceeds read limit",
            ));
        }
        let expected = result.meta.size;
        let mut stream = result.into_stream();
        let mut buffer = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|error| self.map_error(error))?;
            if (buffer.len() as u64).saturating_add(chunk.len() as u64) > expected {
                return Err(Failure::corrupted(
                    "lakehouse metadata size differs from storage headers",
                ));
            }
            buffer.extend_from_slice(&chunk);
        }
        if buffer.len() as u64 != expected {
            return Err(Failure::corrupted(
                "lakehouse metadata download is incomplete",
            ));
        }
        Ok(Bytes::from(buffer))
    }

    pub fn source_failure(&self) -> Option<Failure> {
        self.meter.as_ref()?.failure.lock().ok()?.take()
    }

    fn map_error(&self, error: object_store::Error) -> Failure {
        if let Some(failure) = self.source_failure() {
            return failure;
        }
        match error {
            object_store::Error::NotFound { .. } => Failure::new(
                ErrorCode::FailedPrecondition,
                "SOURCE_EXPIRED",
                "pinned lakehouse object is missing",
            ),
            object_store::Error::PermissionDenied { .. }
            | object_store::Error::Unauthenticated { .. } => {
                Failure::denied("lakehouse storage rejected the source identity")
            }
            object_store::Error::Precondition { .. } => Failure::new(
                ErrorCode::FailedPrecondition,
                "SOURCE_CHANGED",
                "pinned lakehouse object changed",
            ),
            _ => Failure::unavailable("SOURCE_UNAVAILABLE", "lakehouse storage request failed"),
        }
    }
}

pub fn safe_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 1024
        && !path.chars().any(char::is_control)
        && !path.contains(['?', '#', '%', '\\', '\0'])
        && path
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

pub(super) async fn secret_generation() -> Result<std::path::PathBuf> {
    let root = LocalPath::new(SOURCE_DIR);
    let generation = tokio::fs::read_link(root.join("..data"))
        .await
        .map_err(|_| credential_error())?;
    if generation.components().count() != 1
        || !matches!(generation.components().next(), Some(Component::Normal(_)))
    {
        return Err(credential_error());
    }
    Ok(root.join(generation))
}

pub(super) async fn read_secret(
    path: &LocalPath,
    name: &str,
    optional: bool,
) -> Result<Option<String>> {
    match tokio::fs::read_to_string(path.join(name)).await {
        Ok(value) if value.len() <= MAX_SECRET && !value.trim().is_empty() => {
            Ok(Some(value.trim().to_owned()))
        }
        Err(error) if optional && error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        _ => Err(credential_error()),
    }
}

fn config_error() -> Failure {
    Failure::invalid(
        "SOURCE_CONFIG_INVALID",
        "invalid immutable lakehouse storage configuration",
    )
}

fn credential_error() -> Failure {
    Failure::new(
        ErrorCode::PermissionDenied,
        "SOURCE_IDENTITY_MISMATCH",
        "mounted storage credentials do not match the lakehouse source principal",
    )
}

struct Meter {
    context: AttemptContext,
    failure: Mutex<Option<Failure>>,
}

impl Meter {
    fn check(&self, result: Result<()>) -> std::result::Result<(), HttpError> {
        result.map_err(|error| {
            self.failure
                .lock()
                .expect("source meter lock")
                .get_or_insert(error);
            HttpError::new(
                HttpErrorKind::Unknown,
                std::io::Error::other("lakehouse source budget stopped transport"),
            )
        })
    }
}

#[derive(Clone)]
struct MeteredTransport {
    client: reqwest::Client,
    meter: Arc<Meter>,
}

impl fmt::Debug for MeteredTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MeteredLakehouseTransport")
    }
}

impl HttpConnector for MeteredTransport {
    fn connect(&self, _: &ClientOptions) -> object_store::Result<HttpClient> {
        Ok(HttpClient::new(self.clone()))
    }
}

#[async_trait]
impl HttpService for MeteredTransport {
    async fn call(&self, request: HttpRequest) -> std::result::Result<HttpResponse, HttpError> {
        self.meter.check(self.meter.context.source_request())?;
        let response = HttpService::call(&self.client, request).await?;
        let (parts, body) = response.into_parts();
        Ok(HttpResponse::from_parts(
            parts,
            HttpResponseBody::new(MeteredBody {
                body,
                meter: Arc::clone(&self.meter),
            }),
        ))
    }
}

struct MeteredBody {
    body: HttpResponseBody,
    meter: Arc<Meter>,
}

impl Body for MeteredBody {
    type Data = Bytes;
    type Error = HttpError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Bytes>, HttpError>>> {
        let frame = ready!(Pin::new(&mut self.body).poll_frame(cx));
        if let Some(Ok(frame)) = &frame
            && let Some(data) = frame.data_ref()
            && let Err(error) = self
                .meter
                .check(self.meter.context.source_bytes(data.len() as u64))
        {
            return Poll::Ready(Some(Err(error)));
        }
        Poll::Ready(frame)
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.body.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Budget;

    #[tokio::test]
    async fn response_bodies_share_one_attempt_budget_across_requests() {
        let context = AttemptContext::new(
            Budget {
                max_source_bytes: Some(5),
                ..Default::default()
            },
            tokio::time::Instant::now() + Duration::from_secs(10),
            "invocation".into(),
        );
        let meter = Arc::new(Meter {
            context: context.meter(),
            failure: Mutex::new(None),
        });
        let response = |bytes: &'static [u8]| {
            HttpResponseBody::new(MeteredBody {
                body: HttpResponseBody::from(Bytes::from_static(bytes)),
                meter: Arc::clone(&meter),
            })
        };
        assert_eq!(response(b"123").bytes().await.unwrap(), "123");
        assert_eq!(response(b"45").bytes().await.unwrap(), "45");
        assert!(response(b"6").bytes().await.is_err());
        assert_eq!(context.usage(true).source_bytes.value, 5);
        assert!(meter.failure.lock().unwrap().is_some());
    }

    #[test]
    fn rejects_path_aliases_and_scope_escapes() {
        let source = ScopedStore::with_store(
            SourceStorage {
                backend: "gcs".into(),
                bucket: "test-bucket".into(),
                prefix: "tables/".into(),
                expected_principal: "reader@test.iam.gserviceaccount.com".into(),
                region: None,
            },
            Arc::new(object_store::memory::InMemory::new()),
        )
        .unwrap();
        assert_eq!(
            source
                .path("gs://test-bucket/tables/data/a")
                .unwrap()
                .as_ref(),
            "tables/data/a"
        );
        for uri in [
            "gs://other-bucket/tables/data/a",
            "gs://test-bucket/tables2/data/a",
            "gs://test-bucket/tables/../data/a",
            "gs://test-bucket/tables/%2e%2e/data/a",
            "gs://test-bucket/tables/data//a",
            "gs://test-bucket/tables/data/a\n",
        ] {
            assert!(source.path(uri).is_err(), "accepted source alias {uri}");
        }
    }
}
