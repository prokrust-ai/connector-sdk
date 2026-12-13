use std::sync::{Arc, Mutex};

use axum::Router;
use axum::http::{StatusCode, Uri};

use super::*;

const THELOOK: &str = "thelook-ecommerce";
const RETAIL: &str = "uci-retail";

fn namespace(name: &str, phase: &str) -> Value {
    json!({"metadata": {
        "name": name, "uid": name, "labels": {INSTALLATION_LABEL: "system"},
        "annotations": {
            "prokrust.ai/enrollment-installation": "system",
            "prokrust.ai/enrollment-uid": name,
            "prokrust.ai/enrollment-phase": phase
        }
    }})
}

fn settings() -> Value {
    json!({
        "release":"1.0.0", "runtimeImage":"example.test/connector", "descriptorDigest":"digest",
        "runtimeServiceAccountName":"runtime", "workspaceRbacBindings":[],
        "replicas":1, "partitionConcurrency":1, "controlConcurrency":1,
        "maxAttemptSeconds":60, "cleanupGraceSeconds":10
    })
}

#[test]
fn scope_requires_an_explicit_list_of_namespace_names() {
    let mut config = settings();
    config
        .as_object_mut()
        .unwrap()
        .remove("workspaceRbacBindings");
    assert!(serde_json::from_value::<Settings>(config.clone()).is_err());
    for invalid in [Value::Null, json!(THELOOK), json!([{"name":THELOOK}])] {
        config["workspaceRbacBindings"] = invalid;
        assert!(serde_json::from_value::<Settings>(config.clone()).is_err());
    }
}

// A denial in TheLook must surface as an error without blocking the next workspace.
fn api(path: &str, requests: &Mutex<Vec<String>>) -> (StatusCode, String) {
    if path == "/api/v1/namespaces" {
        let list = json!({
            "apiVersion":"v1", "kind":"NamespaceList", "metadata":{},
            "items":[namespace(THELOOK, "Ready"), namespace(RETAIL, "Draining"),
                     namespace("pending", "Pending"), namespace("released", "Released")]
        });
        return (StatusCode::OK, list.to_string());
    }
    requests.lock().unwrap().push(path.to_owned());
    if path.contains(THELOOK) {
        let denied = json!({
            "apiVersion":"v1", "kind":"Status", "status":"Failure",
            "code":403, "reason":"Forbidden", "message":"denied"
        });
        return (StatusCode::FORBIDDEN, denied.to_string());
    }
    let list =
        json!({"apiVersion":"example.test/v1","kind":"ConnectionList","items":[],"metadata":{}});
    (StatusCode::OK, list.to_string())
}

fn controller(plural: &'static str, bindings: &[&str]) -> (Controller, Arc<Mutex<Vec<String>>>) {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let requests = calls.clone();
    let service = Router::new().fallback(move |uri: Uri| {
        let requests = requests.clone();
        async move { api(uri.path(), &requests) }
    });
    let mut config = settings();
    config["workspaceRbacBindings"] = json!(bindings);
    let provider = ControllerProvider {
        provider_id: "prokrust.ai/example",
        release: "1.0.0",
        api_version: "example.test/v1",
        kind: "Connection",
        plural,
        capabilities: &[],
        connection_schema: "{}",
    };
    let controller = Controller {
        client: Client::new(service, "system"),
        installation: "system".into(),
        installation_uid: "system-uid".into(),
        settings: serde_json::from_value(config).unwrap(),
        schema: jsonschema::validator_for(&json!({})).unwrap(),
        connection: ApiResource::from_gvk_with_plural(
            &GroupVersionKind::gvk("example.test", "v1", provider.kind),
            provider.plural,
        ),
        provider,
    };
    (controller, calls)
}

#[tokio::test]
async fn sweeps_only_bound_ready_or_draining_workspaces() {
    let both = [THELOOK, RETAIL];
    let only_thelook = [THELOOK];
    for (plural, bindings) in [
        ("s3connections", both.as_slice()),
        ("bigqueryconnections", &only_thelook),
        ("gcsconnections", &only_thelook),
        ("icebergconnections", &only_thelook),
        ("paimonconnections", &only_thelook),
        ("syntheticconnections", &only_thelook),
        ("s3connections", &[]),
    ] {
        let (controller, calls) = controller(plural, bindings);
        controller.sweep().await.unwrap();
        let expected: Vec<_> = bindings
            .iter()
            .map(|name| format!("/apis/example.test/v1/namespaces/{name}/{plural}"))
            .collect();
        assert_eq!(*calls.lock().unwrap(), expected);
    }
    let (controller, calls) = controller("s3connections", &["pending", "released", "thelook", "*"]);
    controller.sweep().await.unwrap();
    assert!(calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn bound_workspace_list_failures_still_reach_the_sweep() {
    let (controller, calls) = controller("s3connections", &[THELOOK]);
    let ns = serde_json::from_value(namespace(THELOOK, "Ready")).unwrap();
    let error = controller.workspace(&ns, true).await.unwrap_err();
    assert_eq!(error.reason(), "KUBERNETES_UNAVAILABLE");
    assert_eq!(calls.lock().unwrap().len(), 1);
}
