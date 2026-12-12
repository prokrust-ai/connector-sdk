use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::get;
use connectrpc::{
    ConnectError, ConnectRpcService, DeadlinePolicy, Limits, RequestContext, Response,
    ServiceRequest, ServiceResult, ServiceStream,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use hyper_util::service::TowerToHyperService;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use x509_parser::extensions::GeneralName;
use x509_parser::parse_x509_certificate;

use crate::artifacts::MAX_RECORD;
use crate::wire::*;
use crate::{Failure, PartitionedSource, Peer, Result, Runtime, SourceDiscovery};

const MAX_CONNECTIONS: usize = 256;
const CONNECTION_LIFETIME: Duration = Duration::from_secs(600);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DRAIN: Duration = Duration::from_secs(60);

#[derive(Clone)]
pub struct TlsFiles {
    pub certificate: PathBuf,
    pub private_key: PathBuf,
    pub client_ca: PathBuf,
}

impl TlsFiles {
    fn load(&self, expected_dns: &str) -> Result<TlsAcceptor> {
        let invalid = || {
            Failure::invalid(
                "TLS_CONFIG_INVALID",
                "runtime TLS certificate, key or trust bundle is invalid",
            )
        };
        let certs = certificates(&self.certificate)?;
        let (rest, leaf) = parse_x509_certificate(certs.first().ok_or_else(invalid)?.as_ref())
            .map_err(|_| invalid())?;
        let names = leaf
            .subject_alternative_name()
            .map_err(|_| invalid())?
            .ok_or_else(invalid)?;
        if !rest.is_empty()
            || !names
                .value
                .general_names
                .iter()
                .any(|name| matches!(name, GeneralName::DNSName(dns) if *dns == expected_dns))
        {
            return Err(invalid());
        }
        let key = PrivateKeyDer::from_pem_file(&self.private_key).map_err(|_| invalid())?;
        let mut roots = RootCertStore::empty();
        for certificate in certificates(&self.client_ca)? {
            roots.add(certificate).map_err(|_| invalid())?;
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                .build()
                .map_err(|_| invalid())?;
        let mut server = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| invalid())?
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(|_| invalid())?;
        server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(TlsAcceptor::from(Arc::new(server)))
    }
}

fn certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let invalid = || {
        Failure::invalid(
            "TLS_CONFIG_INVALID",
            "could not read runtime TLS certificates",
        )
    };
    CertificateDer::pem_file_iter(path)
        .map_err(|_| invalid())?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| invalid())
}

fn peer(certificate: &CertificateDer<'_>) -> Option<Peer> {
    let (rest, leaf) = parse_x509_certificate(certificate.as_ref()).ok()?;
    if !rest.is_empty() {
        return None;
    }
    let names = leaf.subject_alternative_name().ok()??;
    let mut identities = names.value.general_names.iter().filter_map(|name| {
        if let GeneralName::URI(uri) = name {
            Some(*uri)
        } else {
            None
        }
    });
    let identity = identities.next()?;
    if identities.next().is_some() || !identity.starts_with("urn:prokrust:caller:") {
        return None;
    }
    Some(Peer(identity.to_owned()))
}

fn ipv6_unavailable(error: &io::Error) -> bool {
    #[cfg(unix)]
    if matches!(
        error.raw_os_error(),
        Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT)
    ) {
        return true;
    }
    matches!(
        error.kind(),
        io::ErrorKind::AddrNotAvailable | io::ErrorKind::Unsupported
    )
}

fn dual_stack_listener(port: u16) -> io::Result<TcpListener> {
    let socket = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_only_v6(false)?;
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)).into())?;
    socket.listen(1024)?;
    TcpListener::from_std(socket.into())
}

async fn wildcard_listener(port: u16) -> io::Result<TcpListener> {
    match dual_stack_listener(port) {
        Err(error) if ipv6_unavailable(&error) => {
            TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)).await
        }
        result => result,
    }
}

fn health_routes(ready: impl Fn() -> bool + Clone + Send + Sync + 'static) -> Router {
    Router::new()
        .route("/health", get(|| async { StatusCode::NO_CONTENT }))
        .route(
            "/ready",
            get(move || async move {
                if ready() {
                    StatusCode::NO_CONTENT
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                }
            }),
        )
}

/// Serve the direct RPC endpoint with verified peer certificates. The
/// independent health listener exposes only liveness and readiness.
pub async fn serve<S: SourceDiscovery + PartitionedSource>(
    runtime: Arc<Runtime<S>>,
    rpc_address: SocketAddr,
    health_address: SocketAddr,
    tls: TlsFiles,
    shutdown: CancellationToken,
) -> Result<()> {
    serve_runtime(runtime, Some((rpc_address, health_address)), tls, shutdown).await
}

pub(crate) async fn serve_runtime<S: SourceDiscovery + PartitionedSource>(
    runtime: Arc<Runtime<S>>,
    explicit_addresses: Option<(SocketAddr, SocketAddr)>,
    tls: TlsFiles,
    shutdown: CancellationToken,
) -> Result<()> {
    let expected_dns = crate::protocol::runtime_server_name(runtime.identity())
        .map_err(|_| Failure::invalid("TLS_CONFIG_INVALID", "invalid runtime TLS identity"))?;
    // Fail before reporting readiness if initial keys do not bind this runtime.
    tls.load(&expected_dns)?;
    let bind = |_| Failure::unavailable("LISTENER_UNAVAILABLE", "could not bind runtime listener");
    let (listener, health_listener) = match explicit_addresses {
        Some((rpc, health)) => (
            TcpListener::bind(rpc).await.map_err(bind)?,
            TcpListener::bind(health).await.map_err(bind)?,
        ),
        None => (
            wildcard_listener(8443).await.map_err(bind)?,
            wildcard_listener(8081).await.map_err(bind)?,
        ),
    };
    let readiness = Arc::clone(&runtime);
    let health = health_routes(move || readiness.ready());
    let health_stop = shutdown.clone();
    let health_task = tokio::spawn(async move {
        axum::serve(health_listener, health)
            .with_graceful_shutdown(health_stop.cancelled_owned())
            .await
    });

    let transport = Arc::new(Transport(Arc::clone(&runtime)));
    let routes = connectrpc::Router::new().add_service(transport);
    let service = ConnectRpcService::new(routes)
        .with_limits(
            Limits::default()
                .with_max_request_body_size(MAX_RECORD + 5)
                .with_max_message_size(MAX_RECORD),
        )
        .with_deadline_policy(
            DeadlinePolicy::new()
                .with_default_timeout(Duration::from_secs(30))
                .with_max(Duration::from_secs(86_400))
                .with_enforce_on_streams(true),
        );
    let app = Router::new().fallback_service(service);
    let stream_drain = runtime.max_attempt_duration();
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => break,
            _ = connections.join_next(), if !connections.is_empty() => {},
            incoming = listener.accept() => {
                let (stream, _) = incoming.map_err(|_| Failure::unavailable("LISTENER_UNAVAILABLE", "runtime listener failed"))?;
                let Ok(permit) = permits.clone().try_acquire_owned() else { continue };
                let app = app.clone();
                let tls = tls.clone();
                let expected_dns = expected_dns.clone();
                let shutdown = shutdown.clone();
                connections.spawn(async move {
                    let _permit = permit;
                    let loaded = tokio::task::spawn_blocking(move || tls.load(&expected_dns)).await;
                    let Ok(Ok(acceptor)) = loaded else { return };
                    let handshake = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream));
                    let Ok(Ok(stream)) = handshake.await else { return };
                    let Some(peer) = stream.get_ref().1.peer_certificates().and_then(|certificates| certificates.first()).and_then(peer) else { return };
                    let app = app.layer(axum::Extension(peer));
                    let builder = auto::Builder::new(TokioExecutor::new());
                    let connection = builder.serve_connection(TokioIo::new(stream), TowerToHyperService::new(app));
                    tokio::pin!(connection);
                    tokio::select! {
                        _ = &mut connection => return,
                        _ = shutdown.cancelled() => {},
                        _ = tokio::time::sleep(CONNECTION_LIFETIME) => {
                            // Rotate transport trust for new requests. Existing
                            // streams retain their bounded operation deadlines.
                            connection.as_mut().graceful_shutdown();
                            tokio::select! {
                                _ = &mut connection => return,
                                _ = shutdown.cancelled() => {},
                                _ = tokio::time::sleep(stream_drain) => return,
                            }
                        }
                    }
                    connection.as_mut().graceful_shutdown();
                    let _ = tokio::time::timeout(DRAIN, connection).await;
                });
            }
        }
    }
    runtime.retire();
    drop(listener);
    if tokio::time::timeout(DRAIN, async {
        while connections.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        connections.shutdown().await;
    }
    health_task.abort();
    Ok(())
}

struct Transport<S>(Arc<Runtime<S>>);

fn caller(context: &RequestContext) -> std::result::Result<&Peer, ConnectError> {
    context
        .extensions()
        .get::<Peer>()
        .ok_or_else(|| ConnectError::unauthenticated("verified mTLS caller required"))
}

fn progress<E: Send + 'static>(
    context: crate::AttemptContext,
    operation: impl std::future::Future<Output = Result<ArtifactRef>> + Send + 'static,
    status: fn(Progress) -> E,
    complete: fn(ArtifactRef) -> E,
    phase: &'static str,
) -> ServiceStream<E> {
    Box::pin(async_stream::stream! {
        let start = tokio::time::Instant::now() + Duration::from_secs(1);
        let mut ticker = tokio::time::interval_at(start, Duration::from_secs(1));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tokio::pin!(operation);
        loop {
            tokio::select! {
                biased;
                outcome = &mut operation => {
                    yield outcome.map(complete).map_err(ConnectError::from);
                    break;
                }
                _ = ticker.tick() => {
                    yield Ok(status(Progress {
                        usage: context.usage(false).into(),
                        phase: phase.into(),
                        ..Default::default()
                    }));
                }
            }
        }
    })
}

#[allow(refining_impl_trait)]
impl<S: SourceDiscovery + PartitionedSource> ConnectorService for Transport<S> {
    async fn get_runtime_info(
        &self,
        context: RequestContext,
        request: ServiceRequest<'_, GetRuntimeInfoRequest>,
    ) -> ServiceResult<GetRuntimeInfoResponse> {
        Response::ok(self.0.info(request.to_owned_message(), caller(&context)?)?)
    }

    async fn probe_artifact_access(
        &self,
        context: RequestContext,
        request: ServiceRequest<'_, ProbeArtifactAccessRequest>,
    ) -> ServiceResult<ProbeArtifactAccessResponse> {
        Response::ok(
            self.0
                .probe_artifact_access(request.to_owned_message(), caller(&context)?)
                .await?,
        )
    }

    async fn probe_connection(
        &self,
        context: RequestContext,
        request: ServiceRequest<'_, ProbeConnectionRequest>,
    ) -> ServiceResult<ProbeConnectionResponse> {
        Response::ok(
            self.0
                .probe(request.to_owned_message(), caller(&context)?)
                .await?,
        )
    }

    async fn browse_sources(
        &self,
        context: RequestContext,
        request: ServiceRequest<'_, BrowseSourcesRequest>,
    ) -> ServiceResult<BrowseSourcesResponse> {
        Response::ok(
            self.0
                .browse(request.to_owned_message(), caller(&context)?)
                .await?,
        )
    }

    async fn inspect_source(
        &self,
        context: RequestContext,
        request: ServiceRequest<'_, InspectSourceRequest>,
    ) -> ServiceResult<InspectSourceResponse> {
        Response::ok(
            self.0
                .inspect(request.to_owned_message(), caller(&context)?)
                .await?,
        )
    }

    async fn plan_scan(
        &self,
        context: RequestContext,
        request: ServiceRequest<'_, PlanScanRequest>,
    ) -> ServiceResult<ServiceStream<PlanScanResponse>> {
        let attempt = self
            .0
            .prepare_plan(request.to_owned_message(), caller(&context)?)
            .await?;
        Response::ok(progress(
            attempt.context.meter(),
            attempt.run(),
            |progress| PlanScanResponse {
                event: Some(plan_scan_response::Event::Progress(Box::new(progress))),
                ..Default::default()
            },
            |reference| PlanScanResponse {
                event: Some(plan_scan_response::Event::CompletedPlan(Box::new(
                    reference,
                ))),
                ..Default::default()
            },
            "planning",
        ))
    }

    async fn stage_partition(
        &self,
        context: RequestContext,
        request: ServiceRequest<'_, StagePartitionRequest>,
    ) -> ServiceResult<ServiceStream<StagePartitionResponse>> {
        let attempt = self
            .0
            .prepare_stage(request.to_owned_message(), caller(&context)?)
            .await?;
        Response::ok(progress(
            attempt.context.meter(),
            attempt.run(),
            |progress| StagePartitionResponse {
                event: Some(stage_partition_response::Event::Progress(Box::new(
                    progress,
                ))),
                ..Default::default()
            },
            |reference| StagePartitionResponse {
                event: Some(stage_partition_response::Event::CompletedReceipt(Box::new(
                    reference,
                ))),
                ..Default::default()
            },
            "staging",
        ))
    }

    async fn release_scan(
        &self,
        context: RequestContext,
        request: ServiceRequest<'_, ReleaseScanRequest>,
    ) -> ServiceResult<ReleaseScanResponse> {
        Response::ok(
            self.0
                .release(request.to_owned_message(), caller(&context)?)
                .await?,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    async fn assert_wildcard_runtime_ports(ip: IpAddr) {
        let rpc = wildcard_listener(0).await.unwrap();
        let rpc_port = rpc.local_addr().unwrap().port();
        let health = wildcard_listener(0).await.unwrap();
        let health_port = health.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            axum::serve(health, health_routes(|| true)).await.unwrap();
        });

        tokio::time::timeout(Duration::from_secs(5), async {
            let _client = TcpStream::connect((ip, rpc_port))
                .await
                .unwrap_or_else(|error| panic!("RPC connection failed on {ip}: {error}"));
            rpc.accept().await.unwrap();

            for path in ["/health", "/ready"] {
                let mut client = TcpStream::connect((ip, health_port)).await.unwrap();
                let request =
                    format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
                client.write_all(request.as_bytes()).await.unwrap();
                let mut response = String::new();
                client.read_to_string(&mut response).await.unwrap();
                assert!(
                    response.starts_with("HTTP/1.1 204 "),
                    "{ip} {path}: {response}"
                );
            }
        })
        .await
        .unwrap_or_else(|_| panic!("runtime listeners timed out on {ip}"));
        server.abort();
    }

    #[tokio::test]
    async fn wildcard_runtime_ports_accept_ipv4() {
        assert_wildcard_runtime_ports(Ipv4Addr::LOCALHOST.into()).await;
    }

    #[tokio::test]
    async fn wildcard_runtime_ports_accept_ipv6_when_loopback_is_available() {
        // The build sandbox can support IPv6 sockets without assigning ::1.
        // Check the host independently of the wildcard listener under test.
        match TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await {
            Ok(_) => assert_wildcard_runtime_ports(Ipv6Addr::LOCALHOST.into()).await,
            Err(error) if ipv6_unavailable(&error) => {
                eprintln!("IPv6 loopback unavailable: {error}")
            }
            Err(error) => panic!("could not check IPv6 loopback: {error}"),
        }
    }

    #[tokio::test]
    async fn wildcard_listener_does_not_hide_an_ipv6_port_conflict() {
        let socket = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP)).unwrap();
        socket.set_only_v6(true).unwrap();
        socket
            .bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)).into())
            .unwrap();
        socket.listen(1).unwrap();
        let port = socket.local_addr().unwrap().as_socket().unwrap().port();
        assert_eq!(
            wildcard_listener(port).await.unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
    }

    #[test]
    fn ipv4_fallback_requires_unavailable_ipv6() {
        #[cfg(unix)]
        for error in [libc::EAFNOSUPPORT, libc::EPROTONOSUPPORT] {
            assert!(ipv6_unavailable(&io::Error::from_raw_os_error(error)));
        }
        assert!(ipv6_unavailable(&io::ErrorKind::AddrNotAvailable.into()));
        for error in [
            io::ErrorKind::AddrInUse,
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::Other,
        ] {
            assert!(!ipv6_unavailable(&error.into()));
        }
    }
}
