//! Bounded absence proof for fixed S3 staging records after a denied GET.
use bytes::BytesMut;
use futures::StreamExt;
use object_store::ClientOptions;
use object_store::aws::AmazonS3;
use object_store::client::{
    HttpClient, HttpConnector, HttpError, HttpErrorKind, HttpRequest, HttpResponse, HttpService,
    ReqwestConnector,
};
use object_store::list::{PaginatedListOptions, PaginatedListStore};
use serde::Deserialize;

use super::storage_unavailable;
use crate::Result;

const MAX_ABSENCE_RESPONSE: usize = 8 * 1024;

#[derive(Debug)]
pub(super) struct FixedRecordS3Connector;

impl HttpConnector for FixedRecordS3Connector {
    fn connect(&self, options: &ClientOptions) -> object_store::Result<HttpClient> {
        Ok(HttpClient::new(FixedRecordS3Http(
            ReqwestConnector::default().connect(options)?,
        )))
    }
}

#[derive(Clone, Debug)]
struct FixedAbsenceProbe(String);

#[derive(Debug)]
struct FixedRecordS3Http(HttpClient);

#[async_trait::async_trait]
impl HttpService for FixedRecordS3Http {
    async fn call(&self, request: HttpRequest) -> std::result::Result<HttpResponse, HttpError> {
        let probe = request.extensions().get::<FixedAbsenceProbe>().cloned();
        let response = self.0.execute(request).await?;
        let Some(probe) = probe.filter(|_| response.status() == 200) else {
            return Ok(response);
        };
        let (parts, body) = response.into_parts();
        let mut stream = body.bytes_stream();
        let mut bytes = BytesMut::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            if bytes.len().saturating_add(chunk.len()) > MAX_ABSENCE_RESPONSE {
                return Err(unproved_absence());
            }
            bytes.extend_from_slice(&chunk);
        }
        if !complete_empty_list(&bytes, &probe.0) {
            return Err(unproved_absence());
        }
        Ok(HttpResponse::from_parts(parts, bytes.freeze().into()))
    }
}

fn unproved_absence() -> HttpError {
    HttpError::new(
        HttpErrorKind::Decode,
        std::io::Error::other("S3 did not prove absence of the fixed artifact key"),
    )
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct S3ListResult {
    prefix: String,
    max_keys: u32,
    key_count: u32,
    is_truncated: bool,
    contents: Option<serde::de::IgnoredAny>,
    common_prefixes: Option<serde::de::IgnoredAny>,
    next_continuation_token: Option<serde::de::IgnoredAny>,
}

fn complete_empty_list(bytes: &[u8], key: &str) -> bool {
    use quick_xml::events::Event;

    // The object_store result keeps the token but discards IsTruncated and
    // KeyCount. Require the full S3 envelope before permitting a negative result.
    let mut document = quick_xml::Reader::from_reader(bytes);
    document.config_mut().trim_text(true);
    let root_name = loop {
        match document.read_event() {
            Ok(Event::Decl(_) | Event::Comment(_)) => continue,
            Ok(Event::Start(root)) if root.local_name().as_ref() == b"ListBucketResult" => {
                break root.name().0.to_vec();
            }
            _ => return false,
        }
    };
    if document
        .read_to_end(quick_xml::name::QName(&root_name))
        .is_err()
    {
        return false;
    }
    loop {
        match document.read_event() {
            Ok(Event::Comment(_)) => continue,
            Ok(Event::Eof) => break,
            _ => return false,
        }
    }
    quick_xml::de::from_reader::<_, S3ListResult>(bytes).is_ok_and(|value| {
        value.prefix == key
            && value.max_keys == 1
            && value.key_count == 0
            && !value.is_truncated
            && value.contents.is_none()
            && value.common_prefixes.is_none()
            && value.next_continuation_token.is_none()
    })
}

pub(super) async fn prove_s3_fixed_record_absence(s3: &AmazonS3, key: &str) -> Result<()> {
    let mut options = PaginatedListOptions {
        max_keys: Some(1),
        ..Default::default()
    };
    options.extensions.insert(FixedAbsenceProbe(key.to_owned()));
    let page = s3
        .list_paginated(Some(key), options)
        .await
        .map_err(|_| storage_unavailable())?;
    if !page.result.objects.is_empty()
        || !page.result.common_prefixes.is_empty()
        || page.page_token.is_some()
    {
        return Err(storage_unavailable());
    }
    Ok(())
}

#[cfg(test)]
mod s3_absence_tests {
    use super::super::{ArtifactStorage, encode};
    use super::*;
    use crate::wire::{ArtifactRef, OutputScope, ResourceRef};
    use object_store::aws::AmazonS3Builder;
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    const KEY: &str = "staging/run-1/planning/plan.json";

    #[derive(Debug, Clone)]
    struct FakeS3(Arc<Mutex<VecDeque<Exchange>>>);

    #[derive(Debug)]
    struct Exchange {
        method: &'static str,
        path: String,
        query: String,
        status: u16,
        body: Vec<u8>,
    }

    #[async_trait::async_trait]
    impl HttpService for FakeS3 {
        async fn call(&self, request: HttpRequest) -> std::result::Result<HttpResponse, HttpError> {
            let exchange = self
                .0
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected S3 request");
            assert_eq!(request.method().as_str(), exchange.method);
            if exchange.method == "PUT" {
                assert_eq!(request.headers()["if-none-match"], "*");
            }
            assert_eq!(request.uri().path(), exchange.path);
            assert_eq!(request.uri().query().unwrap_or_default(), exchange.query);
            assert!(request.headers().contains_key("authorization"));
            if exchange.status == 0 {
                return Err(HttpError::new(
                    HttpErrorKind::Connect,
                    std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        "fixture endpoint unavailable",
                    ),
                ));
            }
            Ok(axum::http::Response::builder()
                .status(exchange.status)
                .header("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT")
                .header("content-length", exchange.body.len())
                .header("etag", "\"test-etag\"")
                .header("x-amz-version-id", "v1")
                .body(exchange.body.into())
                .unwrap())
        }
    }

    impl HttpConnector for FakeS3 {
        fn connect(&self, _: &ClientOptions) -> object_store::Result<HttpClient> {
            Ok(HttpClient::new(FixedRecordS3Http(HttpClient::new(
                self.clone(),
            ))))
        }
    }

    fn fake_storage(exchanges: impl IntoIterator<Item = Exchange>) -> (ArtifactStorage, FakeS3) {
        let fake = FakeS3(Arc::new(Mutex::new(exchanges.into_iter().collect())));
        let s3 = Arc::new(
            AmazonS3Builder::new()
                .with_region("us-west-2")
                .with_bucket_name("test-artifacts")
                .with_endpoint("https://s3.us-west-2.amazonaws.com")
                .with_access_key_id("test-access-key")
                .with_secret_access_key("test-signing-secret")
                .with_retry(object_store::RetryConfig {
                    max_retries: 0,
                    ..Default::default()
                })
                .with_http_connector(fake.clone())
                .build()
                .unwrap(),
        );
        let store = ResourceRef {
            uid: "test".into(),
            ..Default::default()
        };
        let mut storage = ArtifactStorage::new(store, s3.clone(), "control/", "staging/").unwrap();
        storage.s3_absence = Some(s3);
        (storage, fake)
    }

    fn get(key: &str, query: &str, status: u16, body: impl Into<Vec<u8>>) -> Exchange {
        Exchange {
            method: "GET",
            path: format!("/test-artifacts/{key}"),
            query: query.into(),
            status,
            body: body.into(),
        }
    }

    fn list(key: &str, status: u16, body: impl Into<Vec<u8>>) -> Exchange {
        let query = format!("list-type=2&prefix={}&max-keys=1", key.replace('/', "%2F"));
        Exchange {
            method: "GET",
            path: "/test-artifacts".into(),
            query,
            status,
            body: body.into(),
        }
    }

    const DENIED: &str = "<Error><Code>AccessDenied</Code></Error>";

    fn page(prefix: &str, count: u32, truncated: bool, tail: &str) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                 <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\n\
                 <Name>test-artifacts</Name><Prefix>{prefix}</Prefix><MaxKeys>1</MaxKeys>\n\
                 <KeyCount>{count}</KeyCount><IsTruncated>{truncated}</IsTruncated>{tail}\n\
                 </ListBucketResult>"
        )
    }

    async fn fixed(storage: &ArtifactStorage, file: &str) -> Result<Option<(ArtifactRef, u32)>> {
        let output = OutputScope {
            store: storage.store.clone().into(),
            prefix: "staging/run-1/planning/".into(),
            ..Default::default()
        };
        storage.fixed(&output, file, "Test").await
    }

    #[tokio::test]
    async fn fixed_s3_403_requires_one_explicit_empty_literal_key_list() {
        for file in ["plan.json", "marker.json"] {
            let key = format!("staging/run-1/planning/{file}");
            let (storage, fake) = fake_storage([
                get(&key, "", 403, DENIED),
                list(&key, 200, page(&key, 0, false, "")),
            ]);
            assert!(fixed(&storage, file).await.unwrap().is_none());
            assert!(fake.0.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn s3_fixed_absence_rejects_present_collision_denied_and_ambiguous_listings() {
        let contents = |key: &str| {
            format!(
                "<Contents><Key>{key}</Key><Size>1</Size><LastModified>2026-07-01T00:00:00Z</LastModified></Contents>"
            )
        };
        let cases = [
            (200, page(KEY, 1, false, &contents(KEY))),
            (200, page(KEY, 1, false, &contents(&format!("{KEY}.other")))),
            (
                200,
                page(
                    KEY,
                    0,
                    true,
                    "<NextContinuationToken>later</NextContinuationToken>",
                ),
            ),
            (200, page(KEY, 0, true, "")),
            (
                200,
                page(
                    KEY,
                    0,
                    false,
                    "<NextContinuationToken>later</NextContinuationToken>",
                ),
            ),
            (200, page(KEY, 0, false, &contents(KEY))),
            (200, page("staging/run-1/planning/", 0, false, "")),
            (
                200,
                page(KEY, 0, false, "").replace("<MaxKeys>1</MaxKeys>", "<MaxKeys>2</MaxKeys>"),
            ),
            (
                200,
                page(KEY, 0, false, "").replace("<KeyCount>0</KeyCount>", ""),
            ),
            (
                200,
                page(KEY, 0, false, "").replace("<IsTruncated>false</IsTruncated>", ""),
            ),
            (
                200,
                page(KEY, 0, false, "").replace("ListBucketResult", "Error"),
            ),
            (200, format!("{}<extra/>", page(KEY, 0, false, ""))),
            (200, "x".repeat(MAX_ABSENCE_RESPONSE + 1)),
            (403, DENIED.into()),
        ];
        for (status, body) in cases {
            let (storage, fake) =
                fake_storage([get(KEY, "", 403, DENIED), list(KEY, status, body)]);
            assert_eq!(
                fixed(&storage, "plan.json").await.unwrap_err().reason(),
                "ARTIFACT_IO"
            );
            assert!(fake.0.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn s3_success_not_found_and_nonfixed_reads_keep_existing_behavior() {
        let payload = encode("Test", &42_u32).unwrap();
        let (storage, fake) = fake_storage([
            get(KEY, "", 200, payload.to_vec()),
            get(KEY, "", 404, "<Error><Code>NoSuchKey</Code></Error>"),
            get("staging/run-1/planning/finished.json", "", 403, DENIED),
            get("control/input.json", "versionId=v1", 403, DENIED),
        ]);
        let (reference, value) = fixed(&storage, "plan.json").await.unwrap().unwrap();
        assert_eq!(value, 42);
        assert_eq!(reference.version, "v1");
        assert!(fixed(&storage, "plan.json").await.unwrap().is_none());
        assert_eq!(
            fixed(&storage, "finished.json").await.unwrap_err().reason(),
            "ARTIFACT_IO"
        );
        let mut versioned = reference;
        versioned.key = "control/input.json".into();
        assert_eq!(
            storage
                .read_control::<u32>(&versioned, "Test")
                .await
                .unwrap_err()
                .reason(),
            "ARTIFACT_IO"
        );
        assert!(fake.0.lock().unwrap().is_empty());
    }
    #[tokio::test]
    async fn artifact_probe_reads_exact_versions_and_only_creates_in_bound_staging() {
        let nonce = "f".repeat(32);
        let bytes = format!("prokrust-connector-artifact-probe/v1\n{nonce}\n").into_bytes();
        let control = format!("control/access-probe/{nonce}.bin");
        let staged = format!("staging/access-probe/{nonce}.bin");
        for (denied_at, expected) in [
            (None, "Ready"),
            (Some(0), "ControlReadDenied"),
            (Some(1), "StagingWriteDenied"),
            (Some(2), "StagingReadDenied"),
        ] {
            let mut exchanges = vec![
                get(&control, "versionId=v1", 200, bytes.clone()),
                Exchange {
                    method: "PUT",
                    ..get(&staged, "", 200, vec![])
                },
                get(&staged, "versionId=v1", 200, bytes.clone()),
            ];
            if let Some(i) = denied_at {
                exchanges.truncate(i + 1);
                exchanges[i].status = 403;
                exchanges[i].body = b"<Error><Code>AccessDenied</Code></Error>".to_vec();
            }
            let (storage, fake) = fake_storage(exchanges);
            let reference = ArtifactRef {
                store: storage.store.clone().into(),
                key: control.clone(),
                version: "v1".into(),
                sha256: super::super::sha256(&bytes),
                size_bytes: bytes.len() as u64,
                ..Default::default()
            };
            let response = storage.probe_access(&nonce, Some(&reference)).await;
            assert_eq!(response.outcome, expected);
            assert_eq!(
                response
                    .staged
                    .as_option()
                    .map(|r| (&r.key, r.version.as_str())),
                (denied_at.is_none() || denied_at == Some(2)).then_some((&staged, "v1"))
            );
            assert!(fake.0.lock().unwrap().is_empty());
            for (key, version) in [
                ("other-workspace/control", "v1"),
                ("snapshots/final", "v1"),
                (&control, "null"),
            ] {
                let other = ArtifactRef {
                    key: key.into(),
                    version: version.into(),
                    ..reference.clone()
                };
                assert_eq!(
                    storage.probe_access(&nonce, Some(&other)).await.outcome,
                    "InvalidEvidence"
                );
            }
        }
    }
    #[derive(Debug)]
    struct MissingCredentials;

    #[async_trait::async_trait]
    impl object_store::CredentialProvider for MissingCredentials {
        type Credential = object_store::gcp::GcpCredential;
        async fn get_credential(&self) -> object_store::Result<Arc<Self::Credential>> {
            Err(object_store::Error::Generic {
                store: "fixture",
                source: "token exchange failed".into(),
            })
        }
    }

    #[tokio::test]
    async fn artifact_probe_separates_token_failure_from_refused_storage_connection() {
        let nonce = "b".repeat(32);
        let bytes = format!("prokrust-connector-artifact-probe/v1\n{nonce}\n");
        let key = format!("control/access-probe/{nonce}.bin");
        let (mut storage, mock) = fake_storage([get(&key, "versionId=v1", 0, vec![])]);
        let control = ArtifactRef {
            store: storage.store.clone().into(),
            key,
            version: "v1".into(),
            sha256: super::super::sha256(bytes.as_bytes()),
            size_bytes: bytes.len() as u64,
            ..Default::default()
        };
        storage.s3_absence = None;
        storage.gcp_credentials = Some(Arc::new(MissingCredentials));
        assert_eq!(
            storage.probe_access(&nonce, Some(&control)).await.outcome,
            "CredentialsUnavailable"
        );
        assert_eq!(mock.0.lock().unwrap().len(), 1);
        storage.gcp_credentials = None;
        assert_eq!(
            storage.probe_access(&nonce, Some(&control)).await.outcome,
            "ConnectivityUnavailable"
        );
        assert!(mock.0.lock().unwrap().is_empty());
    }
}
