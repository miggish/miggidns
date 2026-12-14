//! The mTLS gRPC endpoint nodes sync with (dns.proto): TLS 1.3 with the
//! control plane's server certificate, a node certificate verified when one
//! is given. Register is the one method without one; every other needs a
//! certificate of a node that still exists and still accepts it (deleting a
//! node revokes it).
//!
//! Sync streams the change log of the node's pool: a node whose position
//! the log still covers resumes from it, any other gets a snapshot first.
//! Every zone of a snapshot carries its settings (secondary zones, zone
//! transfers). Nodes also fetch DNSSEC keys (GetZoneKeys) and transfer keys
//! (GetTransferKeys), and pass on NOTIFYs for secondary zones (Notify).

use std::{
    convert::Infallible,
    future::Future,
    io,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use prost::Message;
use rustls::{RootCertStore, ServerConfig, server::WebPkiClientVerifier};
use sea_orm::{
    AccessMode, ConnectionTrait, DatabaseConnection, EntityTrait, IsolationLevel, TransactionTrait,
};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    time::Sleep,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use tokio_stream::{Stream, wrappers::ReceiverStream};
use tonic::{
    Request, Response, Status,
    body::Body,
    codegen::{BoxFuture, http},
    server::NamedService,
    transport::{
        Server,
        server::{Connected, TcpConnectInfo, TlsConnectInfo},
    },
};

use crate::{
    Error,
    api::AppState,
    auth::now_micros,
    changelog::statement,
    config::Settings,
    db::entity::node,
    dnssec, health, ids,
    nodes::{self, Ended},
    pb::{
        self,
        control_plane_service_server::{ControlPlaneService, ControlPlaneServiceServer},
    },
    pki::{self, Ca},
    secondary, stats, transfers,
};

/// How many changes one read of the log returns; a node catching up after a
/// long absence gets them over several reads.
const CHANGES_BATCH: u64 = 500;
/// How many bytes of stored changes one read returns, about: a change can
/// be large (up to the change log's limit), and a stream holds what it
/// read until it is sent. A read returns at least one change.
const CHANGES_BATCH_BYTES: i64 = 32 * 1024 * 1024;
/// How often a stream reads the log without being woken: wakes cover every
/// write of this process, polling is the safety net.
const POLL: Duration = Duration::from_secs(5);
/// The largest message the control plane sends: a Sync part is at most
/// PART_SIZE and one record (nodes take 16 MiB).
const MAX_MESSAGE: usize = 10 * 1024 * 1024;
/// The largest request of Register (a CSR, a setup key, a host name), Sync,
/// Heartbeat, PropagationStatus and RenewCertificate, all a few KiB at
/// most. Requests are refused by their announced size before any of it is
/// buffered: with 10 MiB for every method, streams without a certificate
/// announcing 10 MB to Register took 560 MB in 2 s.
const MAX_REQUEST: usize = 64 * 1024;
/// GetZoneKeys: up to [`dnssec::MAX_ZONE_KEYS_REQUEST`] zone names of up to
/// 255 bytes each.
const MAX_ZONE_KEYS_REQUEST: usize = dnssec::MAX_ZONE_KEYS_REQUEST * 260 + 1024;
/// ReportStats: up to an hour of minutes of every zone's counters a node
/// held back while the control plane was away. Only connections with a
/// node certificate get to send it.
const MAX_STATS_REQUEST: usize = MAX_MESSAGE;
/// ReportHealth: up to [`health::MAX_REPORT`] results, each an id, an
/// error of up to 256 bytes and a few numbers.
const MAX_HEALTH_REQUEST: usize = health::MAX_REPORT * 320 + 1024;
/// Streams one connection may have open at once, and calls it may have in
/// progress (a node has a Sync stream and the odd unary call).
const MAX_STREAMS: u32 = 32;
/// HTTP/2 flow control windows: what a peer may send before it is read.
const STREAM_WINDOW: u32 = 1024 * 1024;
const CONNECTION_WINDOW: u32 = 2 * 1024 * 1024;
/// The largest header block of a request; gRPC's are a few hundred bytes.
const MAX_HEADER_LIST: u32 = 16 * 1024;
/// From about this size on a snapshot or change goes to the node in parts
/// (dns.proto): well below MAX_MESSAGE and the 4 MiB older nodes accept.
const PART_SIZE: usize = 1024 * 1024;
/// Decisions health reports may have running at once; a report that finds
/// them all taken starts none (the health sweep decides its checks within
/// [`health::SWEEP`]).
const MAX_EVALUATING: usize = 8;
/// How long a TLS handshake may take.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// What gRPC connections may hold. At the global cap no new connection is
/// taken until one ends. Connections without a node certificate (still in
/// their TLS handshake, or registering) are capped per IP address and live
/// a short while, so that idle anonymous TLS connections cannot use up the
/// process's open files.
#[derive(Clone, Copy, Debug)]
pub struct GrpcConnLimits {
    /// Connections open at once; 0: a quarter of the open-file limit.
    pub max: usize,
    /// Of those, connections without a node certificate (yet), from all
    /// sources; further ones are closed at once, so that they never hold
    /// the places nodes need. 0: a quarter of `max`.
    pub max_anonymous: usize,
    /// Connections without a node certificate one IP address (one /64 for
    /// IPv6) may hold; 0: no limit. Nodes behind one NAT share an address,
    /// so those with their certificate are not counted.
    pub anonymous_per_ip: usize,
    /// How long a connection without a node certificate lives: Register is
    /// one call.
    pub anonymous_lifetime: Duration,
}

impl GrpcConnLimits {
    pub const DEFAULT_MAX: usize = 1024;
    pub const DEFAULT_ANONYMOUS_PER_IP: usize = 16;
    pub const DEFAULT_ANONYMOUS_LIFETIME: Duration = Duration::from_secs(30);
}

pub struct GrpcListener {
    /// One per --grpc-address, sharing the connection caps.
    listeners: Vec<TcpListener>,
    acceptor: TlsAcceptor,
    service: NodeService,
    /// The maximum connection age and its grace.
    age: (Duration, Duration),
    conns: GrpcConnLimits,
}

/// Binds the gRPC endpoint; `open_files` as in [`crate::http::listen`].
pub async fn listen(
    settings: &Settings,
    ca: Ca,
    state: AppState,
    open_files: Option<u64>,
) -> Result<GrpcListener, Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots
        .add(ca.certificate().clone())
        .map_err(crate::pki::PkiError::from)?;
    // Verified when given, not required: Register works without one.
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .allow_unauthenticated()
        .build()
        .map_err(|e| Error::Config(format!("node certificate verifier: {e}")))?;
    let resolver = ca.server_cert_resolver(settings.grpc_hosts.clone());
    // Made now, so that a CA that cannot sign fails the start.
    resolver.get()?;
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(crate::pki::PkiError::from)?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(Arc::new(resolver));
    config.alpn_protocols = vec![b"h2".to_vec()];

    // 0 or unset: 30 minutes, 5 minutes grace.
    let age = match settings.grpc_max_connection_age {
        Some(age) => (age, age),
        None => (Duration::from_secs(30 * 60), Duration::from_secs(5 * 60)),
    };
    let mut conns = settings.grpc_conns;
    conns.max = crate::http::connection_cap(
        conns.max,
        GrpcConnLimits::DEFAULT_MAX,
        open_files,
        "--grpc-max-connections",
    );
    conns.max_anonymous = match conns.max_anonymous {
        0 => (conns.max / 4).max(1),
        n => n.min(conns.max),
    };
    tracing::info!(
        max = conns.max,
        max_anonymous = conns.max_anonymous,
        anonymous_per_ip = conns.anonymous_per_ip,
        "gRPC connections taken at once"
    );
    Ok(GrpcListener {
        listeners: crate::http::bind_all(
            &settings.grpc_addresses,
            settings.grpc_port,
            ("gRPC endpoint", "--grpc-address", "--grpc-port"),
        )
        .await?,
        acceptor: TlsAcceptor::from(Arc::new(config)),
        service: NodeService {
            state,
            ca,
            url: settings.grpc_url.clone(),
            evaluating: Arc::new(Semaphore::new(MAX_EVALUATING)),
        },
        age,
        conns,
    })
}

impl GrpcListener {
    /// Every address it is bound to.
    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        self.listeners
            .iter()
            .map(|l| l.local_addr().expect("bound socket"))
            .collect()
    }

    pub async fn serve(self) -> Result<(), Error> {
        let (tx, rx) = mpsc::channel(64);
        let (listeners, acceptor, conns) = (self.listeners, self.acceptor, self.conns);
        // One accept loop per address, sharing the caps.
        let open = Arc::new(Semaphore::new(conns.max));
        let anonymous_open = Arc::new(Semaphore::new(conns.max_anonymous));
        let anonymous = crate::http::Sources::default();
        for listener in listeners {
            let (open, anonymous_open, anonymous) =
                (open.clone(), anonymous_open.clone(), anonymous.clone());
            let (acceptor, tx) = (acceptor.clone(), tx.clone());
            tokio::spawn(async move {
                loop {
                    // At the cap no connection is taken: new ones wait in the
                    // kernel's queue, without a file of ours, until one ends.
                    let slot = open.clone().acquire_owned().await.expect("never closed");
                    let (stream, peer) = match listener.accept().await {
                        Ok(accepted) => accepted,
                        Err(e) => {
                            crate::http::accept_failed("gRPC", e).await;
                            continue;
                        }
                    };
                    // Counted as anonymous until its handshake shows a node
                    // certificate. Dropping the stream closes it.
                    let Ok(anonymous_slot) = anonymous_open.clone().try_acquire_owned() else {
                        tracing::debug!(%peer, "gRPC: anonymous connections at the cap, closed a new one");
                        continue;
                    };
                    let Some(source) =
                        anonymous.take(anonymous_key(peer.ip()), conns.anonymous_per_ip)
                    else {
                        tracing::debug!(%peer, "gRPC: the source holds all the anonymous connections it may, closed a new one");
                        continue;
                    };
                    let (acceptor, tx) = (acceptor.clone(), tx.clone());
                    tokio::spawn(async move {
                        match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await
                        {
                            Ok(Ok(tls)) => {
                                let conn = Conn::new(
                                    tls,
                                    slot,
                                    (anonymous_slot, source),
                                    conns.anonymous_lifetime,
                                );
                                let _ = tx.send(Ok::<_, io::Error>(conn)).await;
                            }
                            Ok(Err(e)) => tracing::debug!(%peer, "gRPC TLS handshake: {e}"),
                            Err(_) => tracing::debug!(%peer, "gRPC TLS handshake timed out"),
                        }
                    });
                }
            });
        }
        let service = |limit| {
            ControlPlaneServiceServer::new(self.service.clone())
                .max_decoding_message_size(limit)
                .max_encoding_message_size(MAX_MESSAGE)
        };
        Server::builder()
            .http2_keepalive_interval(Some(Duration::from_secs(5 * 60)))
            .http2_keepalive_timeout(Some(Duration::from_secs(20)))
            .max_connection_age(self.age.0)
            .max_connection_age_grace(self.age.1)
            .max_concurrent_streams(MAX_STREAMS)
            .concurrency_limit_per_connection(MAX_STREAMS as usize)
            .initial_stream_window_size(STREAM_WINDOW)
            .initial_connection_window_size(CONNECTION_WINDOW)
            .http2_max_header_list_size(MAX_HEADER_LIST)
            .add_service(PerMethod {
                small: service(MAX_REQUEST),
                zone_keys: service(MAX_ZONE_KEYS_REQUEST),
                stats: service(MAX_STATS_REQUEST),
                health: service(MAX_HEALTH_REQUEST),
            })
            .serve_with_incoming(ReceiverStream::new(rx))
            .await
            .map_err(|e| Error::Io {
                what: "gRPC server".into(),
                source: std::io::Error::other(e),
            })
    }
}

/// The service with a decode limit per method: tonic sets one per service,
/// so the same service is there three times, and the method picks which.
/// A call without a node certificate to anything but Register is refused
/// here, before its message is read.
#[derive(Clone)]
struct PerMethod {
    small: ControlPlaneServiceServer<NodeService>,
    zone_keys: ControlPlaneServiceServer<NodeService>,
    stats: ControlPlaneServiceServer<NodeService>,
    health: ControlPlaneServiceServer<NodeService>,
}

impl NamedService for PerMethod {
    const NAME: &'static str = <ControlPlaneServiceServer<NodeService> as NamedService>::NAME;
}

impl tower::Service<http::Request<Body>> for PerMethod {
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        // The generated services are always ready.
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<Body>) -> Self::Future {
        let method = req.uri().path().rsplit('/').next().unwrap_or_default();
        let certified = req
            .extensions()
            .get::<TlsConnectInfo<TcpConnectInfo>>()
            .and_then(|info| info.peer_certs())
            .is_some_and(|certs| !certs.is_empty());
        if !certified && method != "Register" {
            // As NodeService::authenticate says it.
            let status = Status::unauthenticated("client certificate required");
            return Box::pin(std::future::ready(Ok(status.into_http())));
        }
        match method {
            // Both take up to 1000 zone names.
            "GetZoneKeys" | "GetTransferKeys" => self.zone_keys.call(req),
            "ReportStats" => self.stats.call(req),
            "ReportHealth" => self.health.call(req),
            _ => self.small.call(req),
        }
    }
}

/// A node's TLS connection, holding its place under the caps until it
/// ends. One without a node certificate keeps its place among its
/// address's anonymous ones and is cut off after its lifetime.
struct Conn {
    tls: TlsStream<TcpStream>,
    _slot: OwnedSemaphorePermit,
    _anonymous: Option<Anonymous>,
    /// When an anonymous connection ends.
    deadline: Option<Pin<Box<Sleep>>>,
}

/// An anonymous connection's places: among all of them, and among its
/// source's.
type Anonymous = (OwnedSemaphorePermit, crate::http::SourceSlot);

/// What anonymous connections are counted by: an IPv4 address as is (also
/// seen over IPv6), an IPv6 one by its /64, which one host usually has
/// all of.
fn anonymous_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !(u128::MAX >> 64))),
        v4 => v4,
    }
}

impl Conn {
    fn new(
        tls: TlsStream<TcpStream>,
        slot: OwnedSemaphorePermit,
        source: Anonymous,
        lifetime: Duration,
    ) -> Conn {
        let certified = tls
            .get_ref()
            .1
            .peer_certificates()
            .is_some_and(|c| !c.is_empty());
        let (anonymous, deadline) = if certified {
            (None, None)
        } else {
            (Some(source), Some(Box::pin(tokio::time::sleep(lifetime))))
        };
        Conn {
            tls,
            _slot: slot,
            _anonymous: anonymous,
            deadline,
        }
    }

    /// An error once an anonymous connection's time is up. The server
    /// always waits to read, so this is polled and the timer's wake-up
    /// comes through.
    fn expired(&mut self, cx: &mut Context<'_>) -> Option<io::Error> {
        let deadline = self.deadline.as_mut()?;
        deadline.as_mut().poll(cx).is_ready().then(|| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "connection without a node certificate: time is up",
            )
        })
    }
}

impl Connected for Conn {
    type ConnectInfo = <TlsStream<TcpStream> as Connected>::ConnectInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.tls.connect_info()
    }
}

impl AsyncRead for Conn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(e) = self.expired(cx) {
            return Poll::Ready(Err(e));
        }
        Pin::new(&mut self.tls).poll_read(cx, buf)
    }
}

impl AsyncWrite for Conn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(e) = self.expired(cx) {
            return Poll::Ready(Err(e));
        }
        Pin::new(&mut self.tls).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if let Some(e) = self.expired(cx) {
            return Poll::Ready(Err(e));
        }
        Pin::new(&mut self.tls).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.tls.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tls).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tls).poll_shutdown(cx)
    }
}

#[derive(Clone)]
struct NodeService {
    state: AppState,
    ca: Ca,
    /// The endpoint as nodes reach it (`--grpc-url`).
    url: String,
    /// Slots for decisions reports start ([`MAX_EVALUATING`]).
    evaluating: Arc<Semaphore>,
}

/// The node calling: its certificate's node and serial, and its pool.
struct Caller {
    node: String,
    serial: String,
    pool: String,
}

impl NodeService {
    fn db(&self) -> &DatabaseConnection {
        &self.state.db
    }

    /// Checks the client certificate: issued to a node that still exists
    /// and still accepts that serial.
    async fn authenticate<T>(&self, req: &Request<T>) -> Result<Caller, Status> {
        let certs = req
            .peer_certs()
            .filter(|c| !c.is_empty())
            .ok_or_else(|| Status::unauthenticated("client certificate required"))?;
        let der = &certs[0];
        let node = pki::node_of(der)
            .ok_or_else(|| Status::unauthenticated("certificate names no node"))?;
        let row = node::Entity::find_by_id(node.as_str())
            .one(self.db())
            .await
            .map_err(|e| {
                tracing::error!(node, "failed to load node: {e}");
                Status::unavailable("failed to load node")
            })?
            .ok_or_else(|| Status::unauthenticated("unknown node"))?;
        let serial = pki::serial_hex(der)
            .ok_or_else(|| Status::unauthenticated("certificate does not parse"))?;
        if serial != row.cert_serial && serial != row.prev_cert_serial {
            return Err(Status::unauthenticated("certificate revoked"));
        }
        Ok(Caller {
            node,
            serial,
            pool: row.pool_id,
        })
    }

    fn credentials(&self, cert: Vec<u8>) -> pb::NodeCredentials {
        pb::NodeCredentials {
            certificate: cert,
            ca_certificate: self.ca.certificate().to_vec(),
            management_url: self.url.clone(),
        }
    }
}

/// The id in a request must be empty or the certificate's.
fn claimed(caller: &Caller, claimed: &str) -> Result<(), Status> {
    if !claimed.is_empty() && claimed != caller.node {
        return Err(Status::permission_denied(
            "node id does not match the certificate",
        ));
    }
    Ok(())
}

type SyncStream = Pin<Box<dyn Stream<Item = Result<pb::SyncUpdate, Status>> + Send>>;

#[tonic::async_trait]
impl ControlPlaneService for NodeService {
    async fn register(
        &self,
        req: Request<pb::RegisterRequest>,
    ) -> Result<Response<pb::RegisterResponse>, Status> {
        let req = req.into_inner();
        let key = nodes::setup_key_of(&req.setup_key).map_err(Status::invalid_argument)?;
        if req.csr.is_empty() {
            return Err(Status::invalid_argument("csr required"));
        }
        let id = ids::xid();
        // Signed before the node exists, so that a bad CSR does not use up
        // the setup key. Without a valid key the certificate is dropped.
        let cert = self
            .ca
            .sign_node(&req.csr, &id)
            .map_err(Status::invalid_argument)?;
        let (hostname, serial, node_id) = (req.hostname, cert.serial.clone(), id.clone());
        let registered = self
            .db()
            .transaction::<_, (), String>(move |tx| {
                Box::pin(async move { nodes::register(tx, &key, &id, &hostname, &serial).await })
            })
            .await;
        if let Err(e) = registered {
            // A valid key, refused for the account's standing (billing):
            // its holder may know why.
            if let sea_orm::TransactionError::Transaction(e) = &e
                && let Some(why) = e.strip_prefix(crate::standing::REFUSED)
            {
                tracing::info!("node refused: {why}");
                return Err(Status::failed_precondition(why.to_owned()));
            }
            tracing::info!("invalid setup key: {e}");
            return Err(Status::unauthenticated("Invalid setup key"));
        }
        tracing::info!(node = %node_id, "registered a node");
        Ok(Response::new(pb::RegisterResponse {
            node_id,
            credentials: Some(self.credentials(cert.der)),
        }))
    }

    type SyncStream = SyncStream;

    async fn sync(&self, req: Request<pb::SyncRequest>) -> Result<Response<SyncStream>, Status> {
        let caller = self.authenticate(&req).await?;
        let req = req.into_inner();
        claimed(&caller, &req.node_id)?;
        // Registered before anything else: a node deleted from now on has
        // its session revoked.
        let guard = self.state.sessions.open(&caller.node);
        let (tx, rx) = mpsc::channel(16);
        let (db, wakes) = (self.state.db.clone(), self.state.wakes.clone());
        tokio::spawn(async move {
            let result = stream_log(&db, &wakes, &caller, req, &guard, &tx).await;
            if let Err(status) = result {
                let _ = tx.send(Err(status)).await;
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn heartbeat(
        &self,
        req: Request<pb::HeartbeatRequest>,
    ) -> Result<Response<pb::HeartbeatResponse>, Status> {
        let caller = self.authenticate(&req).await?;
        let req = req.into_inner();
        claimed(&caller, &req.node_id)?;
        let now = now_micros();
        // A position of 0 leaves the stored one.
        let updated = self
            .db()
            .execute_raw(statement(
                "UPDATE nodes SET last_seen = $2, updated_at = $2,
                     synced_seq = CASE WHEN $3 > 0 THEN $3 ELSE synced_seq END
                 WHERE id = $1",
                [caller.node.into(), now.into(), (req.seq as i64).into()],
            ))
            .await
            .map_err(|_| Status::aborted("invalid node id"))?;
        if updated.rows_affected() == 0 {
            return Err(Status::aborted("invalid node id"));
        }
        Ok(Response::new(pb::HeartbeatResponse { success: true }))
    }

    async fn propagation_status(
        &self,
        _: Request<pb::PropagationStatusRequest>,
    ) -> Result<Response<pb::PropagationStatusResponse>, Status> {
        Err(Status::unimplemented(
            "PropagationStatus is not implemented",
        ))
    }

    async fn renew_certificate(
        &self,
        req: Request<pb::RenewCertificateRequest>,
    ) -> Result<Response<pb::NodeCredentials>, Status> {
        let caller = self.authenticate(&req).await?;
        let cert = self
            .ca
            .sign_node(&req.into_inner().csr, &caller.node)
            .map_err(Status::invalid_argument)?;
        // The serial it renewed with stays accepted until the next renewal.
        let stored = self
            .db()
            .execute_raw(statement(
                "UPDATE nodes SET cert_serial = $2, prev_cert_serial = $3, updated_at = $4
                 WHERE id = $1",
                [
                    caller.node.clone().into(),
                    cert.serial.clone().into(),
                    caller.serial.into(),
                    now_micros().into(),
                ],
            ))
            .await;
        match stored {
            Ok(r) if r.rows_affected() > 0 => {}
            other => {
                tracing::error!(node = %caller.node, "failed to store renewed certificate: {other:?}");
                return Err(Status::internal("failed to store certificate"));
            }
        }
        tracing::info!(node = %caller.node, "renewed node certificate");
        Ok(Response::new(self.credentials(cert.der)))
    }

    /// Stores a node's query counters. A failed report is sent again with
    /// the next one; buckets stored already are skipped.
    async fn report_stats(
        &self,
        req: Request<pb::StatsReport>,
    ) -> Result<Response<pb::StatsReportResponse>, Status> {
        let caller = self.authenticate(&req).await?;
        let report = req.into_inner();
        claimed(&caller, &report.node_id)?;
        match stats::record(
            self.db(),
            &caller.node,
            report.buckets,
            OffsetDateTime::now_utc(),
        )
        .await
        {
            Ok(()) => Ok(Response::new(pb::StatsReportResponse {})),
            Err(e @ stats::ReportError::Race) => Err(Status::aborted(e.to_string())),
            Err(e) => {
                tracing::error!(node = %caller.node, "failed to store query stats: {e}");
                Err(Status::internal("failed to store query stats"))
            }
        }
    }

    /// The DNSSEC key sets of the requested zones the node's pool serves;
    /// zones it does not serve are left out. Every call is logged: the
    /// answer holds private keys.
    async fn get_zone_keys(
        &self,
        req: Request<pb::ZoneKeysRequest>,
    ) -> Result<Response<pb::ZoneKeysResponse>, Status> {
        let caller = self.authenticate(&req).await?;
        let zones = req.into_inner().zones;
        if zones.len() > dnssec::MAX_ZONE_KEYS_REQUEST {
            return Err(Status::invalid_argument(format!(
                "at most {} zones per request",
                dnssec::MAX_ZONE_KEYS_REQUEST
            )));
        }
        let requested = zones.len();
        let sets = dnssec::key_sets(self.db(), self.state.sealer.as_deref(), &caller.pool, zones)
            .await
            .map_err(|e| {
                tracing::error!(node = %caller.node, "failed to build zone key sets: {e}");
                Status::internal("failed to build zone key sets")
            })?;
        let signed = sets.iter().filter(|s| s.zsk.is_some()).count();
        tracing::info!(node = %caller.node, requested, sets = sets.len(), signed, "sent zone keys");
        Ok(Response::new(pb::ZoneKeysResponse { sets }))
    }

    /// A NOTIFY a node accepted for a secondary zone: the zone is checked
    /// soon if the node's pool serves it and the NOTIFY came from one of
    /// its primaries ([`secondary::notified`]). Any other is ignored, and
    /// answered OK all the same: the node has answered the NOTIFY already.
    async fn notify(
        &self,
        req: Request<pb::NotifyRequest>,
    ) -> Result<Response<pb::NotifyResponse>, Status> {
        let caller = self.authenticate(&req).await?;
        let req = req.into_inner();
        let due = secondary::notified(
            self.db(),
            &self.state.transfers,
            &caller.pool,
            &req.zone,
            req.serial,
            &req.source,
        )
        .await
        .map_err(|e| {
            tracing::error!(node = %caller.node, zone = %req.zone, "failed to take a NOTIFY: {e}");
            Status::internal("failed to take the NOTIFY")
        })?;
        if due {
            tracing::info!(node = %caller.node, zone = %req.zone, source = %req.source,
                serial = req.serial, "NOTIFY: checking the zone's primaries");
        } else {
            tracing::info!(node = %caller.node, zone = %req.zone, source = %req.source,
                serial = req.serial, "NOTIFY ignored: no secondary zone of the pool with that primary, or not newer");
        }
        Ok(Response::new(pb::NotifyResponse {}))
    }

    /// The TSIG keys zone transfers from the node's pool are signed with:
    /// of the requested zones those the pool serves that have one. Every
    /// call is logged: the answer holds secrets.
    async fn get_transfer_keys(
        &self,
        req: Request<pb::TransferKeysRequest>,
    ) -> Result<Response<pb::TransferKeysResponse>, Status> {
        let caller = self.authenticate(&req).await?;
        let zones = req.into_inner().zones;
        if zones.len() > transfers::MAX_KEYS_REQUEST {
            return Err(Status::invalid_argument(format!(
                "at most {} zones per request",
                transfers::MAX_KEYS_REQUEST
            )));
        }
        let keys = transfers::keys_for_pool(self.db(), &caller.pool, &zones, now_micros())
            .await
            .map_err(|e| {
                tracing::error!(node = %caller.node, "failed to read transfer keys: {e}");
                Status::internal("failed to read transfer keys")
            })?;
        tracing::info!(node = %caller.node, requested = zones.len(), keys = keys.len(),
            "sent zone transfer keys");
        Ok(Response::new(pb::TransferKeysResponse { keys }))
    }

    /// A node's views of the health checks its pool runs: stored, then the
    /// checks whose decision they may change are decided again
    /// ([`health::evaluate`]) in a task of their own, so that the node does
    /// not wait for the account's turn; at most [`MAX_EVALUATING`] such
    /// tasks at once.
    async fn report_health(
        &self,
        req: Request<pb::HealthReport>,
    ) -> Result<Response<pb::HealthReportResponse>, Status> {
        let caller = self.authenticate(&req).await?;
        let report = req.into_inner();
        claimed(&caller, &report.node_id)?;
        let stored = health::report(self.db(), &caller.node, &caller.pool, report.results)
            .await
            .map_err(|e| match e {
                health::ReportError::TooMany => Status::invalid_argument(e.to_string()),
                health::ReportError::Db(e) => {
                    tracing::error!(node = %caller.node, "failed to store health views: {e}");
                    Status::internal("failed to store health views")
                }
            })?;
        if stored.is_empty() {
            return Ok(Response::new(pb::HealthReportResponse {}));
        }
        let Ok(slot) = self.evaluating.clone().try_acquire_owned() else {
            tracing::debug!(node = %caller.node, checks = stored.len(),
                "health decisions busy: left to the sweep");
            return Ok(Response::new(pb::HealthReportResponse {}));
        };
        let (db, wakes) = (self.state.db.clone(), self.state.wakes.clone());
        tokio::spawn(async move {
            let _slot = slot;
            if let Err(e) = health::evaluate(&db, &wakes, &stored).await {
                tracing::error!("failed to decide health checks: {e}");
            }
        });
        Ok(Response::new(pb::HealthReportResponse {}))
    }
}

/// Why a node that asks to resume gets a snapshot instead.
#[derive(Debug)]
enum Refusal {
    NoPosition,
    Pruned,
    Ahead,
    Diverged,
}

/// Whether a node at (`seq`, `hash`) can continue from the pool's log.
async fn check_resume(
    db: &impl ConnectionTrait,
    pool: &str,
    seq: u64,
    hash: &[u8],
) -> Result<Result<(), Refusal>, sea_orm::DbErr> {
    if seq == 0 {
        return Ok(Err(Refusal::NoPosition));
    }
    let head = db
        .query_one_raw(statement(
            "SELECT log_seq, log_floor, log_floor_hash FROM pools WHERE id = $1",
            [pool.into()],
        ))
        .await?
        .ok_or_else(|| sea_orm::DbErr::RecordNotFound(format!("pool {pool}")))?;
    let log_seq: i64 = head.try_get("", "log_seq")?;
    let floor: i64 = head.try_get("", "log_floor")?;
    if seq > log_seq as u64 {
        return Ok(Err(Refusal::Ahead));
    }
    if seq < floor as u64 {
        return Ok(Err(Refusal::Pruned));
    }
    let want: Option<Vec<u8>> = if seq > floor as u64 {
        let row = db
            .query_one_raw(statement(
                "SELECT hash FROM changes WHERE pool_id = $1 AND seq = $2",
                [pool.into(), (seq as i64).into()],
            ))
            .await?;
        match row {
            // Pruned since the floor was read.
            None => return Ok(Err(Refusal::Pruned)),
            Some(row) => row.try_get("", "hash")?,
        }
    } else {
        head.try_get("", "log_floor_hash")?
    };
    if want.as_deref().unwrap_or_default() != hash {
        return Ok(Err(Refusal::Diverged));
    }
    Ok(Ok(()))
}

/// The changes of the pool after `after`, in order, each stamped with its
/// position: up to `limit` of them, and no more after those read add up to
/// `max_bytes` (stored size), at least one. Also whether there may be more
/// to read right away.
async fn changes(
    db: &impl ConnectionTrait,
    pool: &str,
    after: u64,
    limit: u64,
    max_bytes: i64,
) -> Result<(Vec<pb::SyncUpdate>, bool), String> {
    // `before` is the size of the changes ahead of each row: the first row
    // always has 0. The running sum streams with the index scan and stops
    // at the limit; octet_length does not detoast.
    let rows = db
        .query_all_raw(statement(
            "SELECT seq, hash, update, before + octet_length(update) AS upto FROM (
                 SELECT seq, hash, update,
                        COALESCE(SUM(octet_length(update)) OVER (
                            ORDER BY seq ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING
                        ), 0) AS before
                 FROM changes WHERE pool_id = $1 AND seq > $2 ORDER BY seq LIMIT $3
             ) c WHERE before < $4 ORDER BY seq",
            [
                pool.into(),
                (after as i64).into(),
                (limit as i64).into(),
                max_bytes.into(),
            ],
        ))
        .await
        .map_err(|e| e.to_string())?;
    let mut read = 0;
    if let Some(last) = rows.last() {
        read = last.try_get::<i64>("", "upto").map_err(|e| e.to_string())?;
    }
    let more = read_more(rows.len() as u64, read, limit, max_bytes);
    let mut updates = Vec::with_capacity(rows.len());
    for row in rows {
        let seq: i64 = row.try_get("", "seq").map_err(|e| e.to_string())?;
        let hash: Vec<u8> = row.try_get("", "hash").map_err(|e| e.to_string())?;
        let data: Vec<u8> = row.try_get("", "update").map_err(|e| e.to_string())?;
        let mut u =
            pb::SyncUpdate::decode(data.as_slice()).map_err(|e| format!("change {seq}: {e}"))?;
        u.seq = seq as u64;
        u.hash = hash;
        updates.push(u);
    }
    Ok((updates, more))
}

/// Whether a read of `count` changes of `bytes` in all stopped at a bound
/// rather than at the end of the log.
fn read_more(count: u64, bytes: i64, limit: u64, max_bytes: i64) -> bool {
    count == limit || bytes >= max_bytes
}

/// What a field adds to a message besides its value, at most: tag and
/// length prefix.
const FIELD_OVERHEAD: usize = 6;

/// `u` as the messages that carry it (dns.proto, Parts): itself if it
/// encodes to at most `size` bytes, else parts of about `size` each (one
/// record more at most). Only the last part has seq and hash; a zone whose
/// records do not fit the rest of a part goes on in the next one, which is
/// marked continued and repeats the zone's fields. Health checks and then
/// states come before the zones, spread over as many parts as they need
/// (one larger than size alone); the node takes them from every part. The
/// log keeps storing and hashing the whole update: parts exist only on the
/// wire.
fn parts(u: pb::SyncUpdate, size: usize) -> Vec<pb::SyncUpdate> {
    if u.encoded_len() <= size {
        return vec![u];
    }
    let pb::SyncUpdate {
        zones,
        full,
        seq,
        hash,
        health_checks,
        health_states,
        ..
    } = u;
    let empty = || pb::SyncUpdate {
        full,
        ..pb::SyncUpdate::default()
    };
    let has_health =
        |p: &pb::SyncUpdate| !p.health_checks.is_empty() || !p.health_states.is_empty();
    let mut out = Vec::new();
    let mut part = empty();
    // The size of part encoded, counting each field's overhead as its
    // largest.
    let base = part.encoded_len();
    let mut used = base;
    // Ends part if it holds anything and n more bytes do not fit; counts
    // them.
    let cut =
        |out: &mut Vec<pb::SyncUpdate>, part: &mut pb::SyncUpdate, used: &mut usize, n: usize| {
            if *used + n > size && (has_health(part) || !part.zones.is_empty()) {
                out.push(pb::SyncUpdate {
                    more: true,
                    ..std::mem::replace(part, empty())
                });
                *used = base;
            }
            *used += n;
        };
    for c in health_checks {
        cut(
            &mut out,
            &mut part,
            &mut used,
            c.encoded_len() + FIELD_OVERHEAD,
        );
        part.health_checks.push(c);
    }
    for s in health_states {
        cut(
            &mut out,
            &mut part,
            &mut used,
            s.encoded_len() + FIELD_OVERHEAD,
        );
        part.health_states.push(s);
    }
    for mut zone in zones {
        let records = std::mem::take(&mut zone.records);
        let head = zone.encoded_len() + FIELD_OVERHEAD;
        cut(&mut out, &mut part, &mut used, head);
        part.zones.push(zone.clone());
        for r in records {
            let n = r.encoded_len() + FIELD_OVERHEAD;
            // A part holds at least one record: one larger than size goes
            // alone.
            let alone =
                !has_health(&part) && part.zones.len() == 1 && part.zones[0].records.is_empty();
            if used + n > size && !alone {
                out.push(pb::SyncUpdate {
                    more: true,
                    ..std::mem::replace(
                        &mut part,
                        pb::SyncUpdate {
                            continued: true,
                            zones: vec![zone.clone()],
                            ..empty()
                        },
                    )
                });
                used = base + head;
            }
            if let Some(z) = part.zones.last_mut() {
                z.records.push(r);
            }
            used += n;
        }
    }
    part.seq = seq;
    part.hash = hash;
    out.push(part);
    out
}

/// Sends `u` to the node, in parts if it is large; false once the node is
/// gone.
async fn send(tx: &mpsc::Sender<Result<pb::SyncUpdate, Status>>, u: pb::SyncUpdate) -> bool {
    for part in parts(u, PART_SIZE) {
        if tx.send(Ok(part)).await.is_err() {
            return false;
        }
    }
    true
}

/// Every zone active in the pool with all its records, stamped with the log
/// position it reflects: the node continues from there. One read-only
/// transaction at repeatable read, so zones, records and head agree.
async fn snapshot(db: &DatabaseConnection, pool: &str) -> Result<pb::SyncUpdate, sea_orm::DbErr> {
    let tx = db
        .begin_with_config(
            Some(IsolationLevel::RepeatableRead),
            Some(AccessMode::ReadOnly),
        )
        .await?;
    let head = tx
        .query_one_raw(statement(
            "SELECT log_seq, log_hash FROM pools WHERE id = $1",
            [pool.into()],
        ))
        .await?
        .ok_or_else(|| sea_orm::DbErr::RecordNotFound(format!("pool {pool}")))?;
    let mut update = pb::SyncUpdate {
        full: true,
        seq: head.try_get::<i64>("", "log_seq")? as u64,
        hash: head
            .try_get::<Option<Vec<u8>>>("", "log_hash")?
            .unwrap_or_default(),
        ..pb::SyncUpdate::default()
    };
    let zones = tx
        .query_all_raw(statement(
            &format!(
                "SELECT z.id, z.name, z.serial, z.keys_version, {} FROM zones z
                 JOIN zone_pools zp ON zp.zone_id = z.id {}
                 WHERE zp.pool_id = $1 AND zp.state = 'active' ORDER BY z.name",
                transfers::SETTINGS_COLUMNS,
                transfers::SETTINGS_JOIN
            ),
            [pool.into()],
        ))
        .await?;
    for z in zones {
        let id: String = z.try_get("", "id")?;
        let records = tx
            .query_all_raw(statement(
                "SELECT id, name, type, ttl, data, weight, health_check_id FROM records
                 WHERE zone_id = $1 ORDER BY id",
                [id.into()],
            ))
            .await?;
        let mut zone = pb::Zone {
            update_type: pb::UpdateType::Add as i32,
            name: z.try_get("", "name")?,
            serial: z.try_get::<i64>("", "serial")? as u32,
            keys: Some(pb::ZoneKeysRef {
                version: z.try_get::<i64>("", "keys_version")? as u64,
            }),
            settings: Some(transfers::settings_of_row(&z)?),
            ..pb::Zone::default()
        };
        for r in records {
            zone.records.push(pb::Record {
                update_type: pb::UpdateType::Add as i32,
                id: r.try_get("", "id")?,
                name: r.try_get("", "name")?,
                r#type: r.try_get::<i32>("", "type")? as u32,
                ttl: r.try_get::<i64>("", "ttl")? as u32,
                data: r.try_get("", "data")?,
                weight: r.try_get::<i32>("", "weight")?.max(0) as u32,
                health_check: r
                    .try_get::<Option<String>>("", "health_check_id")?
                    .unwrap_or_default(),
            });
        }
        update.zones.push(zone);
    }
    // The health checks of every account whose zones the pool serves.
    let (checks, states) = health::pool_sync(&tx, pool).await?;
    update.health_checks = checks;
    update.health_states = states;
    tx.commit().await?;
    Ok(update)
}

/// A Sync stream: a resume marker or a snapshot, then every change after
/// the node's position as it is committed. Ends when the node goes away,
/// opens a newer stream or is deleted.
async fn stream_log(
    db: &DatabaseConnection,
    wakes: &crate::changelog::Wakes,
    caller: &Caller,
    req: pb::SyncRequest,
    guard: &nodes::SessionGuard,
    tx: &mpsc::Sender<Result<pb::SyncUpdate, Status>>,
) -> Result<(), Status> {
    let (node, pool) = (caller.node.as_str(), caller.pool.as_str());
    let internal = |what: &str, e: &dyn std::fmt::Display| {
        tracing::error!(node, "failed to {what}: {e}");
        Status::internal(format!("failed to {what}"))
    };
    let mut pos = req.last_seq;
    match check_resume(db, pool, req.last_seq, &req.last_hash).await {
        Ok(Ok(())) => {
            tracing::info!(node, seq = pos, "node resumes");
            let marker = pb::SyncUpdate {
                resume: true,
                seq: req.last_seq,
                hash: req.last_hash,
                ..pb::SyncUpdate::default()
            };
            if tx.send(Ok(marker)).await.is_err() {
                return Ok(());
            }
        }
        Ok(Err(reason)) => {
            let snapshot = snapshot(db, pool)
                .await
                .map_err(|e| internal("build snapshot", &e))?;
            tracing::info!(
                node,
                seq = snapshot.seq,
                node_seq = req.last_seq,
                ?reason,
                "sending snapshot"
            );
            pos = snapshot.seq;
            if !send(tx, snapshot).await {
                return Ok(());
            }
        }
        Err(e) => return Err(internal("read the change log", &e)),
    }
    loop {
        // Before reading: a change committed after the read still wakes us.
        let mut woken = wakes.subscribe(pool);
        woken.borrow_and_update();
        let (updates, full) = changes(db, pool, pos, CHANGES_BATCH, CHANGES_BATCH_BYTES)
            .await
            .map_err(|e| internal("read the change log", &e))?;
        for u in updates {
            if u.seq != pos + 1 {
                // Pruned while the node was catching up: it reconnects and
                // gets a snapshot.
                tracing::warn!(node, want = pos + 1, got = u.seq, "gap in the change log");
                return Err(Status::aborted("changes were pruned, reconnect"));
            }
            pos = u.seq;
            if !send(tx, u).await {
                return Ok(());
            }
        }
        if full {
            continue;
        }
        tokio::select! {
            _ = woken.changed() => {}
            () = tokio::time::sleep(POLL) => {}
            why = guard.session.ended() => {
                return Err(match why {
                    Ended::Revoked => {
                        tracing::warn!(node, "node deleted, ending its stream");
                        Status::unauthenticated("node deleted")
                    }
                    Ended::Superseded => {
                        tracing::warn!(node, "stream superseded by a newer one");
                        Status::aborted("update stream superseded, reconnect")
                    }
                });
            }
            () = tx.closed() => {
                tracing::info!(node, "sync stream closed");
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One IPv6 host has a /64: its addresses count as one source.
    #[test]
    fn anonymous_sources() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(
            anonymous_key(ip("2001:db8:1:2:aaaa::1")),
            anonymous_key(ip("2001:db8:1:2:bbbb::9"))
        );
        assert_eq!(
            anonymous_key(ip("2001:db8:1:2:aaaa::1")),
            ip("2001:db8:1:2::")
        );
        assert_ne!(
            anonymous_key(ip("2001:db8:1:2::1")),
            anonymous_key(ip("2001:db8:1:3::1"))
        );
        assert_eq!(anonymous_key(ip("::ffff:192.0.2.7")), ip("192.0.2.7"));
        assert_eq!(anonymous_key(ip("192.0.2.7")), ip("192.0.2.7"));
    }

    fn record(i: usize, data_len: usize) -> pb::Record {
        pb::Record {
            update_type: pb::UpdateType::Add as i32,
            id: format!("r{i}"),
            name: format!("n{i}"),
            r#type: 16,
            ttl: 300,
            data: "x".repeat(data_len),
            ..pb::Record::default()
        }
    }

    fn zone(name: &str, records: Vec<pb::Record>) -> pb::Zone {
        pb::Zone {
            update_type: pb::UpdateType::Add as i32,
            name: name.into(),
            serial: 7,
            keys: Some(pb::ZoneKeysRef { version: 3 }),
            records,
            ..pb::Zone::default()
        }
    }

    /// The node's side of dns.proto's Parts, as plainly as it reads.
    fn join(parts: Vec<pb::SyncUpdate>) -> pb::SyncUpdate {
        let mut whole = pb::SyncUpdate::default();
        let n = parts.len();
        for (i, p) in parts.into_iter().enumerate() {
            assert_eq!(p.more, i + 1 < n, "more on every part but the last");
            if i + 1 < n {
                assert_eq!((p.seq, p.hash.as_slice()), (0, &[][..]), "seq on a part");
            }
            whole.full = p.full;
            whole.health_checks.extend(p.health_checks);
            whole.health_states.extend(p.health_states);
            let mut zones = p.zones.into_iter();
            if p.continued {
                let first = zones.next().unwrap();
                let last = whole.zones.last_mut().unwrap();
                assert_eq!(
                    (&last.name, last.serial, last.keys),
                    (&first.name, first.serial, first.keys)
                );
                last.records.extend(first.records);
            }
            whole.zones.extend(zones);
            whole.seq = p.seq;
            whole.hash = p.hash;
        }
        whole
    }

    #[test]
    fn log_reads_go_on_after_a_bound() {
        // The end of the log.
        assert!(!read_more(3, 300, 500, 1000));
        assert!(!read_more(0, 0, 500, 1000));
        // Stopped at the count, or at the size (one large change).
        assert!(read_more(500, 300, 500, 1000));
        assert!(read_more(1, 5000, 500, 1000));
        assert!(read_more(4, 1000, 500, 1000));
    }

    #[test]
    fn small_updates_go_whole() {
        let u = pb::SyncUpdate {
            zones: vec![zone("a.net", vec![record(1, 10)])],
            seq: 4,
            hash: vec![1; 32],
            ..pb::SyncUpdate::default()
        };
        assert_eq!(parts(u.clone(), 1000), vec![u]);
    }

    #[test]
    fn large_updates_go_in_parts() {
        let u = pb::SyncUpdate {
            zones: vec![
                zone("a.net", (0..5).map(|i| record(i, 50)).collect()),
                zone("big.net", (5..400).map(|i| record(i, 50)).collect()),
                zone("empty.net", vec![]),
                zone("huge.net", vec![record(400, 3000), record(401, 10)]),
                zone("b.net", (402..410).map(|i| record(i, 50)).collect()),
            ],
            full: true,
            seq: 9,
            hash: vec![2; 32],
            health_checks: vec![pb::HealthCheck {
                id: "c1".into(),
                kind: "tcp".into(),
                target: "192.0.2.1:80".into(),
                ..pb::HealthCheck::default()
            }],
            health_states: vec![pb::HealthState {
                check_id: "c1".into(),
                healthy: false,
            }],
            ..pb::SyncUpdate::default()
        };
        let split = parts(u.clone(), 1000);
        assert_eq!(split[0].health_checks.len(), 1);
        assert!(split.len() > 20, "{} parts", split.len());
        for p in &split {
            // One record beyond the size at most; the 3000-byte one alone.
            assert!(p.encoded_len() <= 1000 + 100 || p.zones[0].records[0].id == "r400");
            assert!(p.full);
        }
        assert!(split.iter().any(|p| p.continued));
        assert_eq!(join(split), u);
    }

    #[test]
    fn many_health_checks_go_in_parts() {
        let check = |i: usize, len: usize| pb::HealthCheck {
            id: format!("c{i}"),
            kind: "http".into(),
            target: format!("http://192.0.2.1/{}", "x".repeat(len)),
            expect_body: "y".repeat(len),
            ..pb::HealthCheck::default()
        };
        let mut checks: Vec<pb::HealthCheck> = (0..300).map(|i| check(i, 100)).collect();
        // One larger than a part goes alone.
        checks.push(check(300, 3000));
        let u = pb::SyncUpdate {
            zones: vec![zone("a.net", (0..20).map(|i| record(i, 50)).collect())],
            full: true,
            seq: 9,
            hash: vec![2; 32],
            health_states: (0..300)
                .map(|i| pb::HealthState {
                    check_id: format!("c{i}"),
                    healthy: i % 2 == 0,
                })
                .collect(),
            health_checks: checks,
            ..pb::SyncUpdate::default()
        };
        let split = parts(u.clone(), 1000);
        assert!(split.len() > 60, "{} parts", split.len());
        for p in &split {
            let alone = p.health_checks.len() == 1 && p.health_checks[0].id == "c300";
            assert!(p.encoded_len() <= 1000 || alone, "{}", p.encoded_len());
            assert!(p.full);
        }
        assert!(split.iter().filter(|p| !p.health_states.is_empty()).count() > 1);
        // The zone follows the states, in the parts after them.
        let last_states = split.iter().rposition(|p| !p.health_states.is_empty());
        let first_zone = split.iter().position(|p| !p.zones.is_empty());
        assert!(last_states <= first_zone);
        assert_eq!(join(split), u);
        // Checks beyond what one message may carry still go.
        let big = pb::SyncUpdate {
            health_checks: (0..20_000).map(|i| check(i, 300)).collect(),
            ..pb::SyncUpdate::default()
        };
        assert!(big.encoded_len() > MAX_MESSAGE);
        let split = parts(big.clone(), PART_SIZE);
        assert!(split.iter().all(|p| p.encoded_len() <= MAX_MESSAGE));
        assert_eq!(join(split), big);
    }
}
