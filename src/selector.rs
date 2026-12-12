use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;

use crate::artifacts::sha256;
use crate::wire::Selector;
use crate::{Failure, Result};

pub(crate) const MAX_SELECTOR: usize = 64 * 1024;
const MAX_DEPTH: usize = 16;
const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;

pub struct SelectorSchemas(BTreeMap<String, jsonschema::Validator>);

impl SelectorSchemas {
    pub fn new(schemas: impl IntoIterator<Item = (&'static str, &'static str)>) -> Result<Self> {
        let mut versions = BTreeMap::new();
        for (version, schema) in schemas {
            let schema = serde_json::from_str(schema)
                .map_err(|_| invalid_selector("invalid packaged selector schema"))?;
            let validator = jsonschema::validator_for(&schema)
                .map_err(|_| invalid_selector("invalid packaged selector schema"))?;
            if versions.insert(version.to_owned(), validator).is_some() {
                return Err(invalid_selector("duplicate selector schema version"));
            }
        }
        if versions.is_empty() {
            return Err(invalid_selector("no packaged selector schemas"));
        }
        Ok(Self(versions))
    }

    pub(crate) fn versions(&self) -> Vec<String> {
        self.0.keys().cloned().collect()
    }

    pub fn validate(&self, selector: &Selector) -> Result<()> {
        if selector.canonical_json.len() > MAX_SELECTOR {
            return Err(invalid_selector("selector exceeds 64 KiB"));
        }
        let document = serde_json::from_slice::<Value>(&selector.canonical_json)
            .map_err(|_| invalid_selector("selector is not JSON"))?;
        let canonical = make_selector(&selector.schema_version, &document)?;
        if canonical.canonical_json != selector.canonical_json {
            return Err(invalid_selector(
                "selector must be canonical JSON with unique object keys",
            ));
        }
        let schema = self
            .0
            .get(&selector.schema_version)
            .ok_or_else(|| invalid_selector("unsupported selector schema version"))?;
        if let Err(error) = schema.validate(&document) {
            return Err(
                invalid_selector("selector fails its provider schema").diagnostic(
                    crate::wire::Diagnostic {
                        code: "SELECTOR_INVALID".into(),
                        field_path: error.instance_path().to_string(),
                        message: "invalid value for provider selector field".into(),
                        ..Default::default()
                    },
                ),
            );
        }
        Ok(())
    }
}

pub fn make_selector(schema_version: &str, value: &Value) -> Result<Selector> {
    if !value.is_object() {
        return Err(invalid_selector("selector config must be an object"));
    }
    check_json(value, 1)?;
    let canonical = serde_json_canonicalizer::to_vec(value)
        .map_err(|_| invalid_selector("selector cannot be canonicalized"))?;
    if canonical.len() > MAX_SELECTOR {
        return Err(invalid_selector("selector exceeds 64 KiB"));
    }
    Ok(Selector {
        schema_version: schema_version.into(),
        canonical_json: canonical,
        ..Default::default()
    })
}

pub(crate) fn check_json(value: &Value, depth: usize) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(invalid_selector(
            "JSON nesting exceeds the configured maximum",
        ));
    }
    match value {
        Value::Object(fields) => {
            for field in fields.values() {
                check_json(field, depth + 1)?;
            }
        }
        Value::Array(values) => {
            for field in values {
                check_json(field, depth + 1)?;
            }
        }
        Value::Number(number)
            if number.as_f64().is_none_or(|value| {
                !value.is_finite() || (value.fract() == 0.0 && value.abs() > MAX_SAFE_INTEGER)
            }) =>
        {
            return Err(invalid_selector(
                "JSON integers must be safe; encode larger values as strings",
            ));
        }
        _ => {}
    }
    Ok(())
}

fn invalid_selector(message: &'static str) -> Failure {
    Failure::invalid("SELECTOR_INVALID", message)
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PageToken {
    scope: String,
    expiry: i64,
    cursor: Vec<u8>,
}

pub(crate) struct Pages {
    key: [u8; 32],
}

impl Pages {
    pub(crate) fn new(key: [u8; 32]) -> Self {
        Self { key }
    }

    fn mac(&self) -> Hmac<Sha256> {
        <Hmac<Sha256> as KeyInit>::new_from_slice(&self.key).expect("valid HMAC key")
    }

    pub(crate) fn scope<T: Serialize>(value: &T) -> Result<String> {
        serde_json_canonicalizer::to_vec(value)
            .map(|bytes| sha256(&bytes))
            .map_err(|_| invalid_selector("invalid browsing scope"))
    }

    pub(crate) fn open(&self, token: &[u8], scope: &str) -> Result<Bytes> {
        if token.is_empty() {
            return Ok(Bytes::new());
        }
        let invalid =
            || Failure::invalid("PAGE_TOKEN_INVALID", "invalid or expired browsing token");
        if token.len() > MAX_SELECTOR {
            return Err(invalid());
        }
        let decoded = URL_SAFE_NO_PAD.decode(token).map_err(|_| invalid())?;
        let (payload, signature) = decoded
            .split_at_checked(decoded.len().saturating_sub(32))
            .ok_or_else(invalid)?;
        let mut mac = self.mac();
        mac.update(payload);
        mac.verify_slice(signature).map_err(|_| invalid())?;
        let decoded: PageToken = serde_json::from_slice(payload).map_err(|_| invalid())?;
        if decoded.scope != scope || decoded.expiry < crate::now().seconds {
            return Err(invalid());
        }
        Ok(Bytes::from(decoded.cursor))
    }

    pub(crate) fn seal(&self, cursor: Bytes, scope: String) -> Result<Bytes> {
        if cursor.is_empty() {
            return Ok(cursor);
        }
        if cursor.len() > 4096 {
            return Err(Failure::invalid(
                "PAGE_TOKEN_INVALID",
                "provider cursor exceeds the bounded token size",
            ));
        }
        let token = PageToken {
            scope,
            expiry: crate::now().seconds + 900,
            cursor: cursor.to_vec(),
        };
        let mut payload =
            serde_json::to_vec(&token).map_err(|_| invalid_selector("invalid browsing scope"))?;
        let mut mac = self.mac();
        mac.update(&payload);
        payload.extend_from_slice(&mac.finalize().into_bytes());
        Ok(Bytes::from(URL_SAFE_NO_PAD.encode(payload)))
    }
}
