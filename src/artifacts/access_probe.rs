use super::*;
use crate::wire::ProbeArtifactAccessResponse;

fn versioned(value: &str) -> bool {
    !value.is_empty() && value != "null" && value.len() <= 1024
}

fn operation_error(err: object_store::Error, denied: &'static str) -> &'static str {
    use object_store::Error;
    match err {
        Error::PermissionDenied { .. } => denied,
        Error::Unauthenticated { .. } => "CredentialsUnavailable",
        Error::NotFound { .. } | Error::Precondition { .. } | Error::AlreadyExists { .. } => {
            "InvalidEvidence"
        }
        _ => "ConnectivityUnavailable",
    }
}

impl ArtifactStorage {
    pub(crate) async fn probe_access(
        &self,
        nonce: &str,
        control: Option<&ArtifactRef>,
    ) -> ProbeArtifactAccessResponse {
        let mut staged = None;
        let result = self.round_trip(nonce, control, &mut staged).await;
        ProbeArtifactAccessResponse {
            outcome: result.err().unwrap_or("Ready").into(),
            staged: staged.into(),
            ..Default::default()
        }
    }

    async fn round_trip(
        &self,
        nonce: &str,
        control: Option<&ArtifactRef>,
        staged: &mut Option<ArtifactRef>,
    ) -> std::result::Result<(), &'static str> {
        if nonce.len() != 32
            || !nonce
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        {
            return Err("InvalidEvidence");
        }
        let control = control.ok_or("InvalidEvidence")?;
        let tail = format!("access-probe/{nonce}.bin");
        let bytes = Bytes::from(format!("prokrust-connector-artifact-probe/v1\n{nonce}\n"));
        if control.store.as_option() != Some(&self.store)
            || control.key != format!("{}{tail}", self.control)
            || !versioned(&control.version)
            || control.sha256 != sha256(&bytes)
            || control.size_bytes != bytes.len() as u64
        {
            return Err("InvalidEvidence");
        }
        // Acquire the same provider used by the actual store to distinguish federation or
        // token failures from object access denials. Never propagate credential error text.
        let credentials = async {
            if let Some(s3) = &self.s3_absence {
                s3.credentials().get_credential().await?;
            }
            if let Some(gcp) = &self.gcp_credentials {
                gcp.get_credential().await?;
            }
            Ok::<_, object_store::Error>(())
        };
        tokio::time::timeout(std::time::Duration::from_secs(3), credentials)
            .await
            .map_err(|_| "CredentialsUnavailable")?
            .map_err(|_| "CredentialsUnavailable")?;
        self.read_probe(control, &bytes, "ControlReadDenied")
            .await?;
        let key = format!("{}{tail}", self.staging);
        let path = path(&key).map_err(|_| "InvalidEvidence")?;
        let put = self
            .backend
            .put_opts(
                &path,
                bytes.clone().into(),
                PutOptions::from(PutMode::Create),
            )
            .await
            .map_err(|err| operation_error(err, "StagingWriteDenied"))?;
        let version = put
            .version
            .filter(|v| versioned(v))
            .ok_or("InvalidEvidence")?;
        let reference = staged.insert(ArtifactRef {
            store: self.store.clone().into(),
            key,
            version,
            sha256: control.sha256.clone(),
            size_bytes: bytes.len() as u64,
            ..Default::default()
        });
        self.read_probe(reference, &bytes, "StagingReadDenied")
            .await
    }

    async fn read_probe(
        &self,
        reference: &ArtifactRef,
        bytes: &[u8],
        denied: &'static str,
    ) -> std::result::Result<(), &'static str> {
        let key = path(&reference.key).map_err(|_| "InvalidEvidence")?;
        let response = self
            .backend
            .get_opts(
                &key,
                GetOptions::new().with_version(Some(&reference.version)),
            )
            .await
            .map_err(|err| operation_error(err, denied))?;
        if response.meta.version.as_deref() != Some(&reference.version)
            || response.meta.size != bytes.len() as u64
        {
            return Err("InvalidEvidence");
        }
        let mut stream = response.into_stream();
        let mut expected = bytes;
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|err| operation_error(err, denied))?;
            expected = expected
                .strip_prefix(chunk.as_ref())
                .ok_or("InvalidEvidence")?;
        }
        if !expected.is_empty() {
            return Err("InvalidEvidence");
        }
        Ok(())
    }
}
