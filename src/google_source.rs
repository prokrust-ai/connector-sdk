//! Explicit, metered source-account impersonation from GKE or a federated Kubernetes workload.
use std::time::{Duration, Instant};

use connectrpc::ErrorCode;
use reqwest_google::{Client, RequestBuilder, Response, StatusCode, Url};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::io::AsyncReadExt;
use tokio::sync::Mutex;

use crate::{AttemptContext, Failure, Result};

const METADATA_TOKEN_ENDPOINT: &str =
    "http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token";
const IAM_ENDPOINT: &str = "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts";
const STS_ENDPOINT: &str = "https://sts.googleapis.com/v1/token";
const SOURCE_TOKEN_FILE: &str = "/var/run/prokrust/connector/source-identity/token";
const CLOUD_PLATFORM_SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";
const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
const TOKEN_LIFETIME_SECONDS: u64 = 900;
pub const MAX_TOKEN_RESPONSE_BYTES: usize = 16 * 1024;

/// A cache tied to one admitted source principal and provider-selected API
/// scope. The workload token is sent only to the fixed IAM Credentials API.
pub struct SourceImpersonation {
    principal: String,
    scope: &'static str,
    metadata: Client,
    iam: Client,
    federation_audience: Option<String>,
    cached: Mutex<Option<(String, Instant)>>,
}

#[derive(Deserialize)]
struct WorkloadToken {
    access_token: String,
    expires_in: u64,
    token_type: String,
}

#[derive(Deserialize)]
struct FederatedToken {
    #[serde(flatten)]
    token: WorkloadToken,
    issued_token_type: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ImpersonatedToken {
    access_token: String,
    expire_time: String,
}

impl SourceImpersonation {
    pub fn new(principal: &str, scope: &'static str) -> Result<Self> {
        let (account, project) = principal.split_once('@').ok_or_else(invalid)?;
        let project = project
            .strip_suffix(".iam.gserviceaccount.com")
            .ok_or_else(invalid)?;
        if principal.len() > 254 || !dns_label(account) || !dns_label(project) {
            return Err(invalid());
        }
        Ok(Self {
            principal: principal.into(),
            scope,
            metadata: client(false)?,
            iam: client(true)?,
            federation_audience: None,
            cached: Mutex::new(None),
        })
    }

    /// Exchange only the controller's fixed projected token with Google's fixed STS endpoint.
    /// The audience names an admitted Google workload-identity provider, not a URL to fetch.
    pub fn federated(principal: &str, scope: &'static str, audience: &str) -> Result<Self> {
        if !federation_audience(audience) {
            return Err(invalid());
        }
        let mut source = Self::new(principal, scope)?;
        source.federation_audience = Some(audience.into());
        Ok(source)
    }

    pub async fn token(&self, context: &AttemptContext) -> Result<String> {
        let mut cached = self.cached.lock().await;
        context.check()?;
        if let Some((token, refresh_at)) = cached.as_ref()
            && Instant::now() < *refresh_at
        {
            return Ok(token.clone());
        }
        let workload = if let Some(audience) = &self.federation_audience {
            let subject = read_projected_token(SOURCE_TOKEN_FILE).await?;
            let response = send(self.federation_request(audience, &subject), context).await?;
            let response: FederatedToken = decode(response, context).await?;
            if response.issued_token_type != ACCESS_TOKEN_TYPE {
                return Err(invalid());
            }
            response.token
        } else {
            let metadata = send(
                self.metadata
                    .get(METADATA_TOKEN_ENDPOINT)
                    .header("Metadata-Flavor", "Google"),
                context,
            )
            .await?;
            if metadata
                .headers()
                .get("Metadata-Flavor")
                .is_none_or(|value| value != "Google")
            {
                return Err(invalid());
            }
            decode::<WorkloadToken>(metadata, context).await?
        };
        if !valid_token(&workload.access_token)
            || !workload.token_type.eq_ignore_ascii_case("bearer")
            || !(1..=3600).contains(&workload.expires_in)
        {
            return Err(invalid());
        }
        let response = send(self.impersonation_request(&workload.access_token), context).await?;
        let source: ImpersonatedToken = decode(response, context).await?;
        let refresh = source.refresh_at(OffsetDateTime::now_utc(), Instant::now())?;
        *cached = Some((source.access_token.clone(), refresh));
        Ok(source.access_token)
    }

    fn federation_request(&self, audience: &str, subject: &str) -> RequestBuilder {
        let body = serde_json::json!({
            "grantType": "urn:ietf:params:oauth:grant-type:token-exchange",
            "audience": audience,
            "scope": CLOUD_PLATFORM_SCOPE,
            "requestedTokenType": ACCESS_TOKEN_TYPE,
            "subjectTokenType": "urn:ietf:params:oauth:token-type:jwt",
            "subjectToken": subject,
        });
        self.iam
            .post(STS_ENDPOINT)
            .header(reqwest_google::header::CONTENT_TYPE, "application/json")
            .body(body.to_string())
    }

    fn impersonation_request(&self, workload_token: &str) -> RequestBuilder {
        let mut url = Url::parse(IAM_ENDPOINT).expect("fixed Google IAM Credentials endpoint");
        url.path_segments_mut()
            .expect("HTTPS URL has path segments")
            .push(&format!("{}:generateAccessToken", self.principal));
        let body = serde_json::json!({
            "scope": [self.scope],
            "lifetime": format!("{TOKEN_LIFETIME_SECONDS}s"),
        });
        self.iam
            .post(url)
            .bearer_auth(workload_token)
            .header(reqwest_google::header::CONTENT_TYPE, "application/json")
            .body(body.to_string())
    }
}

fn federation_audience(audience: &str) -> bool {
    let parts: Vec<_> = audience.split('/').collect();
    parts.len() == 11
        && parts[..4] == ["", "", "iam.googleapis.com", "projects"]
        && !parts[4].is_empty()
        && parts[4].len() <= 20
        && parts[4].bytes().all(|value| value.is_ascii_digit())
        && parts[5..8] == ["locations", "global", "workloadIdentityPools"]
        && parts[8].len() <= 32
        && dns_label(parts[8])
        && parts[9] == "providers"
        && parts[10].len() <= 32
        && dns_label(parts[10])
}

async fn read_projected_token(path: &str) -> Result<String> {
    let file = tokio::fs::File::open(path).await.map_err(|_| invalid())?;
    let mut bytes = Vec::new();
    file.take(MAX_TOKEN_RESPONSE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .await
        .map_err(|_| invalid())?;
    if bytes.len() > MAX_TOKEN_RESPONSE_BYTES {
        return Err(invalid());
    }
    let token = String::from_utf8(bytes).map_err(|_| invalid())?;
    let token = token.trim();
    if !valid_token(token) || token.split('.').count() != 3 || token.split('.').any(str::is_empty) {
        return Err(invalid());
    }
    Ok(token.into())
}

impl ImpersonatedToken {
    fn refresh_at(&self, wall: OffsetDateTime, monotonic: Instant) -> Result<Instant> {
        let expiry = OffsetDateTime::parse(&self.expire_time, &Rfc3339).map_err(|_| invalid())?;
        let remaining = Duration::try_from(expiry - wall).map_err(|_| invalid())?;
        if !valid_token(&self.access_token)
            || remaining <= Duration::from_secs(60)
            || remaining > Duration::from_secs(TOKEN_LIFETIME_SECONDS + 60)
        {
            return Err(invalid());
        }
        Ok(monotonic + remaining - Duration::from_secs(60))
    }
}

fn dns_label(value: &str) -> bool {
    value
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .as_bytes()
            .last()
            .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn valid_token(token: &str) -> bool {
    !token.is_empty() && token.bytes().all(|byte| byte.is_ascii_graphic())
}

fn client(https_only: bool) -> Result<Client> {
    Client::builder()
        .https_only(https_only)
        .no_proxy()
        .redirect(reqwest_google::redirect::Policy::none())
        .retry(reqwest_google::retry::never())
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(Duration::from_secs(30))
        .build()
        .map_err(|_| unavailable())
}

async fn send(request: RequestBuilder, context: &AttemptContext) -> Result<Response> {
    context.source_request()?;
    let response = request.send().await.map_err(|_| unavailable())?;
    match response.status() {
        StatusCode::OK => Ok(response),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Err(Failure::new(
            ErrorCode::PermissionDenied,
            "SOURCE_ACCESS_DENIED",
            "Google rejected the admitted source-account impersonation",
        )),
        StatusCode::TOO_MANY_REQUESTS | StatusCode::REQUEST_TIMEOUT => Err(unavailable()),
        status if status.is_server_error() => Err(unavailable()),
        _ => Err(invalid()),
    }
}

async fn decode<T: DeserializeOwned>(
    mut response: Response,
    context: &AttemptContext,
) -> Result<T> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| unavailable())? {
        context.source_bytes(chunk.len() as u64)?;
        if chunk.len() > MAX_TOKEN_RESPONSE_BYTES - bytes.len() {
            return Err(Failure::new(
                ErrorCode::ResourceExhausted,
                "SOURCE_METADATA_LIMIT",
                "Google impersonation response exceeded its size limit",
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| invalid())
}

fn invalid() -> Failure {
    Failure::new(
        ErrorCode::FailedPrecondition,
        "SOURCE_CREDENTIALS_UNAVAILABLE",
        "admitted Google source impersonation is invalid or unavailable",
    )
}

fn unavailable() -> Failure {
    Failure::unavailable(
        "SOURCE_UNAVAILABLE",
        "Google source impersonation request did not complete",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn federation_accepts_only_canonical_google_provider_audiences() {
        let audience = "//iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/example-pool/providers/example-provider";
        let source = SourceImpersonation::federated(
            "source@project.iam.gserviceaccount.com",
            "scope",
            audience,
        )
        .unwrap();
        let request = source
            .federation_request(audience, "header.payload.signature")
            .build()
            .unwrap();
        assert_eq!(request.url().as_str(), STS_ENDPOINT);
        assert!(
            request
                .headers()
                .get(reqwest_google::header::AUTHORIZATION)
                .is_none()
        );
        let body: serde_json::Value =
            serde_json::from_slice(request.body().unwrap().as_bytes().unwrap()).unwrap();
        assert_eq!(body["audience"], audience);
        assert_eq!(body["subjectToken"], "header.payload.signature");
        assert_eq!(body["scope"], CLOUD_PLATFORM_SCOPE);
        assert_eq!(body["requestedTokenType"], ACCESS_TOKEN_TYPE);
        for invalid in [
            audience.replace("iam.googleapis.com", "attacker.example"),
            audience.replace("//iam.", "https://iam."),
            audience.replace("123456789012", "project-id"),
            format!("{audience}?extra=1"),
            format!("{audience}/extra"),
            audience.replace(
                "providers/example-provider",
                "providers/../example-provider",
            ),
        ] {
            assert!(
                SourceImpersonation::federated(
                    "source@project.iam.gserviceaccount.com",
                    "scope",
                    &invalid
                )
                .is_err(),
                "{invalid}"
            );
        }
    }

    #[tokio::test]
    async fn projected_token_is_reread_on_rotation_and_bounded() {
        let directory =
            std::env::temp_dir().join(format!("connector-source-token-{}", uuid::Uuid::new_v4()));
        tokio::fs::create_dir(&directory).await.unwrap();
        let path = directory.join("token");
        let path_str = path.to_str().unwrap();
        assert!(read_projected_token(path_str).await.is_err());
        tokio::fs::write(&path, "first.payload.signature\n")
            .await
            .unwrap();
        assert_eq!(
            read_projected_token(path_str).await.unwrap(),
            "first.payload.signature"
        );
        let rotated = directory.join("new-token");
        tokio::fs::write(&rotated, "second.payload.signature")
            .await
            .unwrap();
        tokio::fs::rename(rotated, &path).await.unwrap();
        assert_eq!(
            read_projected_token(path_str).await.unwrap(),
            "second.payload.signature"
        );
        for invalid in [
            "".to_string(),
            "not-jwt".into(),
            "head..sig".into(),
            "head.bad payload.sig".into(),
            "a".repeat(MAX_TOKEN_RESPONSE_BYTES + 1),
        ] {
            tokio::fs::write(&path, invalid).await.unwrap();
            assert!(read_projected_token(path_str).await.is_err());
        }
        tokio::fs::remove_dir_all(directory).await.unwrap();
    }

    #[test]
    fn source_impersonation_pins_target_scope_and_token_lifetime() {
        let scope = "https://www.googleapis.com/auth/devstorage.read_only";
        let source =
            SourceImpersonation::new("source@project.iam.gserviceaccount.com", scope).unwrap();
        let request = source
            .impersonation_request("fixture-workload-token")
            .build()
            .unwrap();
        assert_eq!(request.method(), reqwest_google::Method::POST);
        assert_eq!(
            request.url().as_str(),
            "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/source@project.iam.gserviceaccount.com:generateAccessToken"
        );
        let body: serde_json::Value =
            serde_json::from_slice(request.body().unwrap().as_bytes().unwrap()).unwrap();
        assert_eq!(
            body,
            serde_json::json!({"scope":[scope], "lifetime":"900s"})
        );
        assert!(SourceImpersonation::new("source@untrusted.example", scope).is_err());
        let wall = OffsetDateTime::parse("2026-11-06T00:00:00Z", &Rfc3339).unwrap();
        let now = Instant::now();
        let mut token = ImpersonatedToken {
            access_token: "fixture-source-token".into(),
            expire_time: "2026-11-06T00:15:00Z".into(),
        };
        assert_eq!(
            token.refresh_at(wall, now).unwrap(),
            now + Duration::from_secs(840)
        );
        token.expire_time = "2026-11-06T01:00:00Z".into();
        assert!(token.refresh_at(wall, now).is_err());
        token.expire_time = "2026-11-06T00:00:30Z".into();
        assert!(token.refresh_at(wall, now).is_err());
    }
}
