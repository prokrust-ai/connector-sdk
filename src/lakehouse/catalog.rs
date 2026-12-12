//! Read-only catalog transport. Only installation policy can authorize origins.
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use connectrpc::ErrorCode;
use ipnet::IpNet;
use reqwest::{Client, StatusCode, Url, header::HeaderValue};
use serde::Deserialize;
use serde_json::Value;

use super::storage::{read_secret, safe_path, secret_generation};
use crate::{AttemptContext, Failure, Result};

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CatalogSource {
    endpoint: String,
    policy_ref: String,
    allowed_namespaces: Vec<Vec<String>>,
    auth: Auth,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Auth {
    Anonymous,
    Bearer,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CatalogPolicies {
    #[serde(default)]
    catalog_endpoint_policies: BTreeMap<String, EndpointPolicy>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EndpointPolicy {
    origin: String,
    allowed_resolved_cidrs: Vec<IpNet>,
    #[serde(default)]
    deny_cidrs: Vec<IpNet>,
}

#[derive(Clone, Copy)]
pub enum CatalogDialect {
    Iceberg,
    Paimon,
}

pub struct CatalogClient {
    endpoint: Url,
    policy: EndpointPolicy,
    namespaces: Vec<Vec<String>>,
    auth: Auth,
    dialect: CatalogDialect,
}

impl CatalogClient {
    pub fn new(
        source: &CatalogSource,
        policies: &CatalogPolicies,
        dialect: CatalogDialect,
    ) -> Result<Self> {
        let endpoint = parse_endpoint(&source.endpoint)?;
        let policy = policies
            .catalog_endpoint_policies
            .get(&source.policy_ref)
            .ok_or_else(|| Failure::denied("catalog endpoint policy is absent"))?;
        let origin = parse_endpoint(&policy.origin)?;
        let prefix = origin.path().trim_end_matches('/');
        if origin.origin() != endpoint.origin()
            || !(endpoint.path() == prefix
                || endpoint
                    .path()
                    .strip_prefix(prefix)
                    .is_some_and(|suffix| suffix.starts_with('/')))
            || policy.allowed_resolved_cidrs.is_empty()
        {
            return Err(Failure::denied(
                "catalog endpoint is outside installation policy",
            ));
        }
        let mut namespaces = source.allowed_namespaces.clone();
        if namespaces.is_empty()
            || namespaces.len() > 512
            || namespaces.iter().any(|ns| {
                ns.is_empty()
                    || ns.len() > 8
                    || ns.iter().any(|part| !catalog_identifier(part))
                    || matches!(dialect, CatalogDialect::Paimon) && ns.len() != 1
            })
        {
            return Err(invalid());
        }
        namespaces.sort();
        namespaces.dedup();
        Ok(Self {
            endpoint,
            policy: policy.clone(),
            namespaces,
            auth: source.auth,
            dialect,
        })
    }

    pub fn namespace_page(&self, size: u32, token: &str) -> Result<(&[Vec<String>], String)> {
        let offset = if token.is_empty() {
            0
        } else {
            token.parse::<usize>().map_err(|_| invalid())?
        };
        if size == 0 || offset > self.namespaces.len() {
            return Err(invalid());
        }
        let end = offset
            .saturating_add(size as usize)
            .min(self.namespaces.len());
        let next = if end < self.namespaces.len() {
            end.to_string()
        } else {
            String::new()
        };
        Ok((&self.namespaces[offset..end], next))
    }

    pub async fn probe(&self, context: &AttemptContext) -> Result<()> {
        self.browse(&self.namespaces[0], 100, "", context).await?;
        Ok(())
    }

    pub async fn table(
        &self,
        namespace: &[String],
        table: &str,
        context: &AttemptContext,
        limit: u64,
    ) -> Result<Value> {
        if !catalog_identifier(table) {
            return Err(invalid());
        }
        let mut url = self.tables_url(namespace)?;
        url.path_segments_mut().map_err(|_| invalid())?.push(table);
        let (_, value) = self.get(url, context, limit, false).await?;
        Ok(value)
    }

    /// Returns a possible 404 body for the native Paimon typed snapshot error parser.
    pub async fn paimon_snapshot(
        &self,
        database: &str,
        table: &str,
        context: &AttemptContext,
        limit: u64,
    ) -> Result<(bool, Value)> {
        if !matches!(self.dialect, CatalogDialect::Paimon) || !catalog_identifier(table) {
            return Err(invalid());
        }
        let mut url = self.tables_url(&[database.to_owned()])?;
        url.path_segments_mut()
            .map_err(|_| invalid())?
            .push(table)
            .push("snapshot");
        self.get(url, context, limit, true).await
    }

    pub async fn browse(
        &self,
        namespace: &[String],
        size: u32,
        token: &str,
        context: &AttemptContext,
    ) -> Result<(Vec<String>, String)> {
        if size == 0 || size > 1000 || !page_token(token) {
            return Err(invalid());
        }
        let mut url = self.tables_url(namespace)?;
        let (size_key, token_key) = match self.dialect {
            CatalogDialect::Iceberg => ("page-size", "page-token"),
            CatalogDialect::Paimon => ("maxResults", "pageToken"),
        };
        url.query_pairs_mut()
            .append_pair(size_key, &size.to_string());
        if !token.is_empty() {
            url.query_pairs_mut().append_pair(token_key, token);
        }
        let (_, value) = self.get(url, context, 8 << 20, false).await?;
        self.table_page(namespace, size, token, &value)
    }

    fn table_page(
        &self,
        namespace: &[String],
        size: u32,
        token: &str,
        value: &Value,
    ) -> Result<(Vec<String>, String)> {
        let (items, next) = match self.dialect {
            CatalogDialect::Iceberg => ("identifiers", "next-page-token"),
            CatalogDialect::Paimon => ("tables", "nextPageToken"),
        };
        let items = value[items]
            .as_array()
            .filter(|items| items.len() <= size as usize)
            .ok_or_else(|| {
                Failure::corrupted("catalog table page is invalid or exceeds its bound")
            })?;
        let mut names = BTreeSet::new();
        for item in items {
            let name = match self.dialect {
                CatalogDialect::Iceberg if item["namespace"] == serde_json::json!(namespace) => {
                    item["name"].as_str()
                }
                CatalogDialect::Paimon => item.as_str(),
                CatalogDialect::Iceberg => None,
            }
            .filter(|name| catalog_identifier(name))
            .ok_or_else(|| {
                Failure::corrupted("catalog table identifier is outside its namespace or invalid")
            })?;
            if !names.insert(name.to_owned()) {
                return Err(Failure::corrupted(
                    "catalog table page repeats an identifier",
                ));
            }
        }
        let next = match &value[next] {
            Value::Null => "",
            Value::String(next) if page_token(next) && (next.is_empty() || next != token) => next,
            _ => {
                return Err(Failure::corrupted(
                    "catalog page cursor is invalid or repeated",
                ));
            }
        };
        Ok((names.into_iter().collect(), next.into()))
    }

    fn tables_url(&self, namespace: &[String]) -> Result<Url> {
        if self
            .namespaces
            .binary_search_by(|allowed| allowed.as_slice().cmp(namespace))
            .is_err()
        {
            return Err(Failure::denied(
                "catalog namespace is outside connection scope",
            ));
        }
        let mut url = self.endpoint.clone();
        let mut path = url.path_segments_mut().map_err(|_| invalid())?;
        path.pop_if_empty().push("v1");
        match self.dialect {
            CatalogDialect::Iceberg => {
                path.push("namespaces").push(&namespace.join("\u{1f}"));
            }
            CatalogDialect::Paimon => {
                path.push("databases").push(&namespace[0]);
            }
        }
        path.push("tables");
        drop(path);
        Ok(url)
    }

    async fn get(
        &self,
        url: Url,
        context: &AttemptContext,
        mut limit: u64,
        missing_snapshot: bool,
    ) -> Result<(bool, Value)> {
        context.check()?;
        if url.origin() != self.endpoint.origin() || limit == 0 || limit > 256 << 20 {
            return Err(invalid());
        }
        let host = self
            .endpoint
            .host_str()
            .ok_or_else(invalid)?
            .trim_matches(['[', ']']);
        let port = self.endpoint.port_or_known_default().ok_or_else(invalid)?;
        let addresses = tokio::time::timeout(
            Duration::from_secs(10),
            tokio::net::lookup_host((host, port)),
        )
        .await
        .map_err(|_| unavailable())?
        .map_err(|_| unavailable())?
        .take(65)
        .collect::<Vec<_>>();
        self.verify_addresses(&addresses)?;
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_proxy()
            .https_only(true)
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10))
            .resolve_to_addrs(host, &addresses)
            .build()
            .map_err(|_| invalid())?;
        let mut request = client.get(url);
        if matches!(self.auth, Auth::Bearer) {
            let token = read_secret(&secret_generation().await?, "catalog-token", false)
                .await?
                .ok_or_else(|| Failure::denied("catalog bearer credential unavailable"))?;
            let mut value = HeaderValue::from_str(&format!("Bearer {token}"))
                .map_err(|_| Failure::denied("catalog bearer credential invalid"))?;
            value.set_sensitive(true);
            request = request.header(reqwest::header::AUTHORIZATION, value);
        }
        context.source_request()?;
        let mut response = request.send().await.map_err(|_| unavailable())?;
        let missing = response.status() == StatusCode::NOT_FOUND && missing_snapshot;
        match response.status().as_u16() {
            200 => {}
            404 if missing => limit = limit.min(64 << 10),
            404 => {
                return Err(Failure::new(
                    ErrorCode::NotFound,
                    "CATALOG_TABLE_MISSING",
                    "catalog table is unavailable",
                ));
            }
            401 | 403 => return Err(Failure::denied("catalog rejected its configured identity")),
            429 | 500..=599 => return Err(unavailable()),
            _ => {
                return Err(Failure::invalid(
                    "CATALOG_RESPONSE_REJECTED",
                    "catalog did not return an accepted response",
                ));
            }
        }
        if let Some(length) = response.content_length() {
            if length > limit {
                return Err(response_limit());
            }
            context.require_source_capacity(length)?;
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| unavailable())? {
            context.source_bytes(chunk.len() as u64)?;
            if (bytes.len() as u64).saturating_add(chunk.len() as u64) > limit {
                return Err(response_limit());
            }
            bytes.extend_from_slice(&chunk);
        }
        let value = serde_json::from_slice(&bytes)
            .map_err(|_| Failure::corrupted("catalog returned invalid JSON"))?;
        Ok((missing, value))
    }

    fn verify_addresses(&self, addresses: &[SocketAddr]) -> Result<()> {
        if addresses.is_empty()
            || addresses.len() > 64
            || addresses.iter().any(|addr| {
                !self
                    .policy
                    .allowed_resolved_cidrs
                    .iter()
                    .any(|cidr| contains(cidr, addr.ip()))
                    || self
                        .policy
                        .deny_cidrs
                        .iter()
                        .any(|cidr| contains(cidr, addr.ip()))
            })
        {
            return Err(Failure::denied(
                "catalog DNS resolution is outside installation policy",
            ));
        }
        Ok(())
    }
}

fn contains(cidr: &IpNet, ip: IpAddr) -> bool {
    cidr.contains(&ip) || cidr.contains(&ip.to_canonical())
}

fn parse_endpoint(raw: &str) -> Result<Url> {
    if raw.len() > 2048 || raw.chars().any(char::is_control) || raw.contains(['\\', '%']) {
        return Err(invalid());
    }
    let url = Url::parse(raw).map_err(|_| invalid())?;
    let path = url
        .path()
        .trim_start_matches('/')
        .strip_suffix('/')
        .unwrap_or(url.path().trim_start_matches('/'));
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path().contains("//")
        || !(path.is_empty() || safe_path(path))
    {
        return Err(invalid());
    }
    Ok(url)
}

pub fn catalog_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 1024
        && value != "."
        && value != ".."
        && !value
            .chars()
            .any(|char| char.is_control() || matches!(char, '/' | '\\' | '%'))
}

fn page_token(token: &str) -> bool {
    token.len() <= 8192 && !token.chars().any(char::is_control)
}

fn invalid() -> Failure {
    Failure::invalid(
        "CATALOG_CONFIG_INVALID",
        "invalid catalog endpoint, namespace or request",
    )
}

fn unavailable() -> Failure {
    Failure::unavailable("CATALOG_UNAVAILABLE", "catalog request could not complete")
}

fn response_limit() -> Failure {
    Failure::new(
        ErrorCode::ResourceExhausted,
        "CATALOG_RESPONSE_LIMIT",
        "catalog response exceeded its limit",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn source(endpoint: &str) -> CatalogSource {
        serde_json::from_value(json!({
            "endpoint": endpoint,
            "policyRef": "warehouse",
            "allowedNamespaces": [["sales", "events"]],
            "auth": "anonymous"
        }))
        .unwrap()
    }

    fn policies() -> CatalogPolicies {
        serde_json::from_value(json!({
            "catalogEndpointPolicies":{"warehouse":{
                "origin":"https://catalog.example/lake",
                "allowedResolvedCidrs":["10.0.0.0/8"],
                "denyCidrs":["10.0.0.5/32"]
            }}
        }))
        .unwrap()
    }

    #[test]
    fn enforces_administrator_origin_paths_and_all_resolved_addresses() {
        for invalid in [
            "http://catalog.example/lake",
            "https://catalog.example/lakehouse",
            "https://catalog.example/lake/../outside",
            "https://catalog.example/lake%2Fescape",
            "https://catalog.example:444/lake",
            "https://user@catalog.example/lake",
            "https://outside.example/lake",
        ] {
            assert!(
                CatalogClient::new(&source(invalid), &policies(), CatalogDialect::Iceberg).is_err(),
                "{invalid}"
            );
        }
        let client = CatalogClient::new(
            &source("https://catalog.example/lake/warehouse"),
            &policies(),
            CatalogDialect::Iceberg,
        )
        .unwrap();
        assert!(
            client
                .verify_addresses(&["10.0.0.1:443".parse().unwrap()])
                .is_ok()
        );
        for forbidden in ["127.0.0.1:443", "10.0.0.5:443", "[::ffff:10.0.0.5]:443"] {
            assert!(
                client
                    .verify_addresses(&[
                        "10.0.0.1:443".parse().unwrap(),
                        forbidden.parse().unwrap()
                    ])
                    .is_err()
            );
        }
        assert!(client.tables_url(&["other".into()]).is_err());
        assert_eq!(
            client
                .tables_url(&["sales".into(), "events".into()])
                .unwrap()
                .path(),
            "/lake/warehouse/v1/namespaces/sales%1Fevents/tables"
        );
    }

    #[test]
    fn validates_catalog_membership_and_cursor() {
        let client = CatalogClient::new(
            &source("https://catalog.example/lake"),
            &policies(),
            CatalogDialect::Iceberg,
        )
        .unwrap();
        let namespace = &["sales".into(), "events".into()];
        let response = json!({"identifiers":[{"namespace":namespace,"name":"orders"}],"next-page-token":"cursor"});
        assert_eq!(
            client.table_page(namespace, 1, "", &response).unwrap(),
            (vec!["orders".into()], "cursor".into())
        );
        assert!(
            client
                .table_page(namespace, 1, "cursor", &response)
                .is_err()
        );
        assert!(
            client
                .table_page(&["other".into()], 1, "", &response)
                .is_err()
        );
    }
}
