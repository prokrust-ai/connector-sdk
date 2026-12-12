use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::de::DeserializeOwned;
use tokio_util::sync::CancellationToken;

use crate::{
    Failure, FileControl, PartitionedSource, Result, Runtime, RuntimeSettings, SelectorSchemas,
    SourceDiscovery, StorageSettings, TlsFiles, transport::serve_runtime,
};

const ROOT: &str = "/etc/prokrust/connector";

async fn config<T: DeserializeOwned>(path: &Path) -> Result<(T, Vec<u8>)> {
    let invalid = || {
        Failure::invalid(
            "RUNTIME_CONFIG_INVALID",
            "could not read provisioned runtime configuration",
        )
    };
    let bytes = tokio::fs::read(path).await.map_err(|_| invalid())?;
    if bytes.len() > 128 * 1024 {
        return Err(invalid());
    }
    let value = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    Ok((value, bytes))
}

async fn artifact_config(
    snapshot: Option<OsString>,
    legacy_path: &Path,
) -> Result<(StorageSettings, Vec<u8>)> {
    match snapshot {
        Some(value) => {
            let value = value.into_string().map_err(|_| {
                Failure::invalid(
                    "ARTIFACT_CONFIG_INVALID",
                    "invalid immutable artifact binding snapshot",
                )
            })?;
            let bytes = value.into_bytes();
            let settings = crate::binding_snapshot::decode(&bytes)?;
            Ok((settings, bytes))
        }
        None => config(legacy_path).await,
    }
}

fn env_config<T: DeserializeOwned>(name: &str) -> Result<T> {
    let invalid = || {
        Failure::invalid(
            "RUNTIME_CONFIG_INVALID",
            "invalid immutable pod configuration",
        )
    };
    let value = std::env::var(name).map_err(|_| invalid())?;
    if value.len() > 128 * 1024 {
        return Err(invalid());
    }
    serde_json::from_str(&value).map_err(|_| invalid())
}

pub fn source_config<T: DeserializeOwned>() -> Result<T> {
    env_config("PROKRUST_CONNECTOR_SOURCE_JSON")
}

/// Installation-owned settings supplied by the trusted provider controller.
pub fn provider_config<T: DeserializeOwned + Default>() -> Result<T> {
    if std::env::var_os("PROKRUST_CONNECTOR_PROVIDER_JSON").is_none() {
        return Ok(T::default());
    }
    env_config("PROKRUST_CONNECTOR_PROVIDER_JSON")
}

pub async fn serve_from_files<S: SourceDiscovery + PartitionedSource>(
    source: S,
    schemas: SelectorSchemas,
    release: &str,
) -> Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let runtime: RuntimeSettings = env_config("PROKRUST_CONNECTOR_RUNTIME_JSON")?;
    if runtime.release_version != release {
        return Err(Failure::invalid(
            "RUNTIME_RELEASE_MISMATCH",
            "runtime image release differs from its controller settings",
        ));
    }
    let (storage, binding_bytes) = artifact_config(
        std::env::var_os(crate::binding_snapshot::ENV),
        Path::new(&format!("{ROOT}/binding/artifact.json")),
    )
    .await?;
    let page_key: [u8; 32] = tokio::fs::read(format!("{ROOT}/pages/key"))
        .await
        .ok()
        .and_then(|key| key.try_into().ok())
        .ok_or_else(|| {
            Failure::invalid(
                "RUNTIME_CONFIG_INVALID",
                "could not load browsing token key",
            )
        })?;
    let storage = storage.connect()?;
    storage.observe_bootstrap_binding(&binding_bytes);
    let runtime = Runtime::new(
        source,
        runtime,
        schemas,
        storage,
        Arc::new(FileControl(PathBuf::from(format!("{ROOT}/control")))),
        page_key,
    )?;
    let shutdown = shutdown_signal()?;
    serve_runtime(
        runtime,
        None,
        TlsFiles {
            certificate: PathBuf::from(format!("{ROOT}/tls/tls.crt")),
            private_key: PathBuf::from(format!("{ROOT}/tls/tls.key")),
            client_ca: PathBuf::from(format!("{ROOT}/tls/ca.crt")),
        },
        shutdown,
    )
    .await
}

pub fn shutdown_signal() -> Result<CancellationToken> {
    let token = CancellationToken::new();
    let signal = token.clone();
    #[cfg(unix)]
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|_| {
            Failure::unavailable(
                "SIGNAL_UNAVAILABLE",
                "could not install runtime shutdown handler",
            )
        })?;
    tokio::spawn(async move {
        #[cfg(unix)]
        tokio::select! { _ = term.recv() => {}, _ = tokio::signal::ctrl_c() => {} }
        #[cfg(not(unix))]
        let _ = tokio::signal::ctrl_c().await;
        signal.cancel();
    });
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn snapshot_wins_over_stale_file_and_absence_retains_legacy_loading() {
        let file =
            std::env::temp_dir().join(format!("binding-snapshot-{}.json", uuid::Uuid::new_v4()));
        let current = crate::binding_snapshot::fixture();
        let stale = current
            .replace("new-store", "old-store")
            .replace("new-control/", "old-control/");
        tokio::fs::write(&file, stale.as_bytes()).await.unwrap();
        let (settings, bytes) = artifact_config(Some(current.clone().into()), &file)
            .await
            .unwrap();
        assert_eq!(settings.store.uid, "new-store");
        assert_eq!(settings.control_prefix, "new-control/");
        assert_eq!(bytes, current.as_bytes());
        let (legacy, legacy_bytes) = artifact_config(None, &file).await.unwrap();
        assert_eq!(legacy.store.uid, "old-store");
        assert_eq!(legacy.control_prefix, "old-control/");
        assert_eq!(legacy_bytes, stale.as_bytes());
        for invalid in [
            String::new(),
            "invalid".into(),
            " ".repeat(crate::binding_snapshot::MAX_BYTES + 1),
            current.replace("new-staging/", "new-control/sub/"),
        ] {
            let error = artifact_config(Some(invalid.into()), &file)
                .await
                .unwrap_err();
            assert_eq!(error.reason(), "ARTIFACT_CONFIG_INVALID");
        }
        tokio::fs::remove_file(&file).await.unwrap();
        assert!(
            artifact_config(Some(current.into()), &file).await.is_ok(),
            "snapshot must not require a readable legacy file"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn non_unicode_snapshot_does_not_fall_back() {
        use std::os::unix::ffi::OsStringExt;
        let error = artifact_config(
            Some(OsString::from_vec(vec![0xff])),
            Path::new("/absent-binding.json"),
        )
        .await
        .unwrap_err();
        assert_eq!(error.reason(), "ARTIFACT_CONFIG_INVALID");
    }
}
