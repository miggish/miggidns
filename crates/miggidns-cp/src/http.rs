//! The HTTP API, at the root and under `--api-prefix` (`/api`). Who may
//! call what: [`crate::auth`].

use std::{
    collections::HashMap,
    convert::Infallible,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::{Pin, pin},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    http::{Request, StatusCode},
    response::IntoResponse,
    routing::{delete, get, patch, post},
};
use hyper::body::Incoming;
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder,
};
use sea_orm::{ConnectionTrait, DatabaseConnection};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore},
};
use tower::Service;

use crate::{
    Error, accounts,
    api::{self, ApiError, AppState},
    config::Settings,
    dnssec, nodes, pools, standing, stats, tokens, tsig_keys, usage, zones,
};

/// What HTTP connections may hold. At the global cap no new connection is
/// taken until one ends; one over its source's cap is closed as soon as it
/// is taken, so that connections that send half a request or nothing cannot
/// use up the process's open files, and with them the API, gRPC and the
/// update listener.
#[derive(Clone, Copy, Debug)]
pub struct ConnLimits {
    /// Connections open at once, from all sources; 0: a quarter of the
    /// open-file limit.
    pub max: usize,
    /// Connections one IP address may hold; 0: no limit.
    pub per_ip: usize,
    /// From a request's first byte to the end of its header.
    pub header_timeout: Duration,
    /// From the end of a request's header to the end of its body.
    pub body_timeout: Duration,
    /// Without a request in progress and without traffic.
    pub idle_timeout: Duration,
}

impl ConnLimits {
    pub const DEFAULT_MAX: usize = 512;
    /// None: all of the API's traffic may come from the gateway's one
    /// address, whose bursts would be cut.
    pub const DEFAULT_PER_IP: usize = 0;
    pub const DEFAULT_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
    /// The largest body, a zone import of 8 MiB, at 0.6 Mbit/s.
    pub const DEFAULT_BODY_TIMEOUT: Duration = Duration::from_secs(120);
    /// Longer than the API gateway keeps an unused connection (60 s): it
    /// never sends a request on one the control plane is just closing.
    pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
}

pub struct HttpListener {
    /// One per --http-address, sharing the connection caps.
    listeners: Vec<TcpListener>,
    router: Router,
    conns: ConnLimits,
}

/// Binds the HTTP API. `open_files` is the process's open-file limit, if
/// known: connections are capped at a quarter of it, so that they cannot
/// take the files gRPC, the update listener and the database need.
pub async fn listen(
    settings: &Settings,
    state: AppState,
    open_files: Option<u64>,
) -> Result<HttpListener, Error> {
    let health = crate::db::connect_health(&settings.database_url, HEALTH_TIMEOUT).await?;
    let listeners = bind_all(
        &settings.http_addresses,
        settings.http_port,
        ("HTTP API", "--http-address", "--port"),
    )
    .await?;
    let mut conns = settings.http_conns;
    conns.max = connection_cap(
        conns.max,
        ConnLimits::DEFAULT_MAX,
        open_files,
        "--http-max-connections",
    );
    tracing::info!(
        max = conns.max,
        per_ip = conns.per_ip,
        "HTTP connections taken at once"
    );
    Ok(HttpListener {
        listeners,
        router: router(state, health, settings.api_prefix.as_deref()),
        conns,
    })
}

impl HttpListener {
    /// Every address it is bound to.
    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        self.listeners
            .iter()
            .map(|l| l.local_addr().expect("bound socket"))
            .collect()
    }

    /// Takes connections until the process ends; each is served by a task
    /// of its own, as `axum::serve` did, with the caps and timeouts of
    /// [`ConnLimits`] on top. All addresses share the caps.
    pub async fn serve(self) -> Result<(), Error> {
        let HttpListener {
            listeners,
            router,
            conns,
        } = self;
        let open = Arc::new(Semaphore::new(conns.max));
        let sources = Sources::default();
        let mut tasks = tokio::task::JoinSet::new();
        for listener in listeners {
            tasks.spawn(accept_loop(
                listener,
                router.clone(),
                conns,
                open.clone(),
                sources.clone(),
            ));
        }
        // The loops only end by panicking.
        while let Some(done) = tasks.join_next().await {
            done.map_err(|e| Error::Io {
                what: "HTTP server".into(),
                source: std::io::Error::other(e),
            })?;
        }
        Ok(())
    }
}

/// Takes the connections of one listener, for ever.
async fn accept_loop(
    listener: TcpListener,
    router: Router,
    conns: ConnLimits,
    open: Arc<Semaphore>,
    sources: Sources,
) {
    loop {
        // At the cap no connection is taken: new ones wait in the
        // kernel's queue, without a file of ours, until one ends.
        let slot = open.clone().acquire_owned().await.expect("never closed");
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                accept_failed("HTTP", e).await;
                continue;
            }
        };
        // Dropping the stream closes it.
        let Some(source) = sources.take(peer.ip(), conns.per_ip) else {
            tracing::debug!(%peer, "HTTP: the source holds all it may, closed a new one");
            continue;
        };
        tokio::spawn(serve_connection(
            stream,
            peer,
            router.clone(),
            conns,
            (slot, source),
        ));
    }
}

/// The cap on a listener's connections: `max`, at most a quarter of
/// `open_files`, so that it cannot take the files the other listeners and
/// the database need; 0: that quarter (`default` when the limit is not
/// known). `flag` names it in the warning when it is cut.
pub fn connection_cap(max: usize, default: usize, open_files: Option<u64>, flag: &str) -> usize {
    let quarter = open_files.map(|n| usize::try_from(n / 4).unwrap_or(usize::MAX).max(1));
    let wanted = match (max, quarter) {
        (0, Some(quarter)) => quarter,
        (0, None) => default,
        (max, _) => max,
    };
    let cap = quarter
        .map_or(wanted, |q| wanted.min(q))
        .min(Semaphore::MAX_PERMITS);
    if cap < wanted {
        tracing::warn!(
            cap,
            "{flag} {wanted} is more than a quarter of the open-file limit: cut"
        );
    }
    cap
}

/// An error taking a connection: one the client gave up on is skipped; any
/// other (no file left, say) waits a second, as `axum::serve` does, rather
/// than spin.
pub async fn accept_failed(what: &str, e: io::Error) {
    if matches!(
        e.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
    ) {
        return;
    }
    tracing::error!("{what}: cannot take a connection: {e}");
    tokio::time::sleep(Duration::from_secs(1)).await;
}

/// Serves one connection (HTTP/1, or HTTP/2 without TLS) until
/// it ends, its request header takes too long or it sits idle. `_slots`
/// are given back when it ends.
async fn serve_connection(
    stream: TcpStream,
    peer: SocketAddr,
    router: Router,
    conns: ConnLimits,
    _slots: (OwnedSemaphorePermit, SourceSlot),
) {
    let activity = Arc::new(Activity::new());
    let io = TokioIo::new(Watched {
        stream,
        activity: activity.clone(),
    });
    let service = {
        let activity = activity.clone();
        hyper::service::service_fn(move |request: Request<Incoming>| {
            let busy = activity.request();
            let mut router = router.clone();
            let late = Arc::new(AtomicBool::new(false));
            let request = request.map(|body| {
                axum::body::Body::new(TimedBody {
                    body,
                    deadline: tokio::time::Instant::now() + conns.body_timeout,
                    timer: None,
                    late: late.clone(),
                })
            });
            async move {
                let mut response = router.call(request).await?;
                // The handler only saw a body that broke off.
                if late.load(Ordering::Relaxed) {
                    response = ApiError::new(
                        StatusCode::REQUEST_TIMEOUT,
                        "the request body took too long",
                    )
                    .into_response();
                }
                // Then sending until the body is sent, not only its head.
                let sending = busy.sending();
                Ok::<_, Infallible>(response.map(|body| {
                    axum::body::Body::new(BusyBody {
                        body,
                        busy: Some(sending),
                    })
                }))
            }
        })
    };
    let builder = Builder::new(TokioExecutor::new());
    let mut conn = pin!(builder.serve_connection(io, service));
    let every = (conns.header_timeout.min(conns.idle_timeout) / 4).max(Duration::from_millis(10));
    let mut check = tokio::time::interval(every);
    check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            result = conn.as_mut() => {
                if let Err(e) = result {
                    tracing::debug!(%peer, "HTTP connection: {e}");
                }
                return;
            }
            _ = check.tick() => {
                if let Some(why) = activity.expired(&conns, Instant::now()) {
                    tracing::debug!(%peer, "HTTP connection closed: {why}");
                    return;
                }
            }
        }
    }
}

/// Connections open per IP address (IPv4 seen over IPv6 as IPv4).
#[derive(Clone, Default)]
pub struct Sources(Arc<Mutex<HashMap<IpAddr, usize>>>);

impl Sources {
    /// A slot for one more connection from `ip`; `None` when it holds `cap`
    /// (0: no cap).
    pub fn take(&self, ip: IpAddr, cap: usize) -> Option<SourceSlot> {
        let ip = ip.to_canonical();
        let mut open = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let n = open.entry(ip).or_insert(0);
        if cap != 0 && *n >= cap {
            return None;
        }
        *n += 1;
        Some(SourceSlot {
            sources: self.clone(),
            ip,
        })
    }
}

/// One connection's place in [`Sources`], given back on drop.
pub struct SourceSlot {
    sources: Sources,
    ip: IpAddr,
}

impl Drop for SourceSlot {
    fn drop(&mut self) {
        let mut open = self.sources.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = open.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                open.remove(&self.ip);
            }
        }
    }
}

/// What a connection did lately, for its timeouts:
/// - A request's header is timed from its first byte (from the connection's
///   start for the first one), not from the end of the last answer: hyper's own
///   header timeout runs from there, which would close idle kept-alive
///   connections as soon as half-sent requests.
/// - While a handler runs, nothing is timed here; the request body it waits for
///   has a deadline of its own ([`TimedBody`]).
/// - While only answers are being sent, the idle timeout runs from the last
///   byte written: a client that stops reading is cut off.
/// - Otherwise it runs from the last request's start or end. Bytes that are no
///   request do not count: HTTP/2 control frames (pings) would hold the
///   connection for good.
///
/// HTTP/2 has no header timeout (its control frames come between requests),
/// but a connection is HTTP/2 only once its whole preface is in; until then
/// the header timeout runs.
struct Activity(Mutex<ActivityState>);

struct ActivityState {
    /// Requests handed to the router whose handler has not answered yet.
    handlers: usize,
    /// Answers whose body is being sent.
    bodies: usize,
    /// The last byte written.
    last_write: Instant,
    /// The connection's start, or the last request's start or end.
    quiet_since: Instant,
    /// Since the connection's start, or the first byte read since the last
    /// request was handed on: a request whose header has not ended.
    header_since: Option<Instant>,
    /// The first bytes read, up to the length of the HTTP/2 preface, while
    /// they may still be one.
    preface: Vec<u8>,
    /// What the first bytes showed, once they did.
    protocol: Protocol,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Protocol {
    Unknown,
    Http1,
    Http2,
}

/// How an HTTP/2 connection starts (RFC 9113 3.4); no HTTP/1 request does.
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

impl Activity {
    fn new() -> Activity {
        let now = Instant::now();
        Activity(Mutex::new(ActivityState {
            handlers: 0,
            bodies: 0,
            last_write: now,
            quiet_since: now,
            header_since: Some(now),
            preface: Vec::new(),
            protocol: Protocol::Unknown,
        }))
    }

    fn state(&self) -> std::sync::MutexGuard<'_, ActivityState> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn read(&self, bytes: &[u8]) {
        let now = Instant::now();
        let mut s = self.state();
        if s.protocol == Protocol::Unknown {
            let want = H2_PREFACE.len() - s.preface.len();
            s.preface.extend_from_slice(&bytes[..bytes.len().min(want)]);
            if !H2_PREFACE.starts_with(&s.preface) {
                s.protocol = Protocol::Http1;
                s.preface = Vec::new();
            } else if s.preface.len() == H2_PREFACE.len() {
                s.protocol = Protocol::Http2;
                s.header_since = None;
                s.preface = Vec::new();
            }
        }
        if s.protocol != Protocol::Http2 && s.handlers == 0 && s.header_since.is_none() {
            s.header_since = Some(now);
        }
    }

    fn wrote(&self) {
        self.state().last_write = Instant::now();
    }

    /// A request's header is complete; its handler runs until the guard is
    /// dropped or turned into [`Sending`].
    fn request(self: &Arc<Self>) -> Busy {
        let mut s = self.state();
        s.handlers += 1;
        s.header_since = None;
        s.quiet_since = Instant::now();
        Busy(self.clone())
    }

    /// Why the connection is to be closed at `now`, if it is.
    fn expired(&self, conns: &ConnLimits, now: Instant) -> Option<&'static str> {
        let s = self.state();
        if s.handlers > 0 {
            return None;
        }
        if s.header_since
            .is_some_and(|t| now.duration_since(t) >= conns.header_timeout)
        {
            return Some("the request header took too long");
        }
        if s.bodies > 0 {
            return (now.duration_since(s.last_write) >= conns.idle_timeout)
                .then_some("the answer is not read");
        }
        (now.duration_since(s.quiet_since) >= conns.idle_timeout).then_some("idle")
    }
}

/// A request whose handler runs (see [`Activity::request`]).
struct Busy(Arc<Activity>);

impl Busy {
    /// The handler has answered; its body is being sent.
    fn sending(self) -> Sending {
        let activity = self.0.clone();
        activity.state().bodies += 1;
        // Counted as sending before the handler stops counting.
        drop(self);
        Sending(activity)
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        let mut s = self.0.state();
        s.handlers -= 1;
        s.quiet_since = Instant::now();
    }
}

/// An answer whose body is being sent (see [`Busy::sending`]).
struct Sending(Arc<Activity>);

impl Drop for Sending {
    fn drop(&mut self) {
        let mut s = self.0.state();
        s.bodies -= 1;
        s.quiet_since = Instant::now();
    }
}

/// A request body that fails, and sets `late`, when the handler waits for
/// more of it past the deadline. The other requests of an HTTP/2 connection
/// go on.
struct TimedBody {
    body: Incoming,
    deadline: tokio::time::Instant,
    /// Set once the body has to be waited for.
    timer: Option<Pin<Box<tokio::time::Sleep>>>,
    late: Arc<AtomicBool>,
}

impl hyper::body::Body for TimedBody {
    type Data = axum::body::Bytes;
    type Error = axum::BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        let this = &mut *self;
        if let Poll::Ready(frame) = Pin::new(&mut this.body).poll_frame(cx) {
            return Poll::Ready(frame.map(|f| f.map_err(Into::into)));
        }
        let deadline = this.deadline;
        let timer = this
            .timer
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(deadline)));
        ready!(timer.as_mut().poll(cx));
        this.late.store(true, Ordering::Relaxed);
        Poll::Ready(Some(Err("the request body took too long".into())))
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.body.size_hint()
    }
}

/// A response body that counts as being sent until it has been sent in
/// full (or dropped).
struct BusyBody {
    body: axum::body::Body,
    busy: Option<Sending>,
}

impl hyper::body::Body for BusyBody {
    type Data = axum::body::Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        let poll = Pin::new(&mut self.body).poll_frame(cx);
        if matches!(poll, Poll::Ready(None)) {
            self.busy = None;
        }
        poll
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.body.size_hint()
    }
}

/// The TCP stream, telling [`Activity`] of every byte read and written.
struct Watched {
    stream: TcpStream,
    activity: Arc<Activity>,
}

impl AsyncRead for Watched {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.stream).poll_read(cx, buf);
        if buf.filled().len() > before {
            self.activity.read(&buf.filled()[before..]);
        }
        poll
    }
}

impl AsyncWrite for Watched {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.stream).poll_write(cx, buf);
        if matches!(poll, Poll::Ready(Ok(n)) if n > 0) {
            self.activity.wrote();
        }
        poll
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.stream).poll_write_vectored(cx, bufs);
        if matches!(poll, Poll::Ready(Ok(n)) if n > 0) {
            self.activity.wrote();
        }
        poll
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

fn router(state: AppState, health: DatabaseConnection, api_prefix: Option<&str>) -> Router {
    let api = Router::new()
        .route("/healthz", get(move || healthz(health.clone())))
        .route(
            "/instance/tokens",
            get(tokens::list_instance).post(tokens::create_instance),
        )
        .route("/instance/tokens/{id}", delete(tokens::delete_instance))
        .route("/accounts", get(accounts::list).post(accounts::create))
        .route(
            "/accounts/{account}",
            get(accounts::get)
                .put(accounts::put)
                .delete(accounts::delete),
        )
        .route(
            "/accounts/{account}/tokens",
            get(tokens::list).post(tokens::create),
        )
        .route("/accounts/{account}/tokens/{id}", delete(tokens::delete))
        .route(
            "/accounts/{account}/zones",
            get(zones::list).post(zones::create),
        )
        .route(
            "/accounts/{account}/zones/{zone}",
            get(zones::get).patch(zones::update).delete(zones::delete),
        )
        .route(
            "/accounts/{account}/zones/{zone}/records",
            get(zones::list_records).post(zones::create_record),
        )
        .route(
            "/accounts/{account}/zones/{zone}/records/{record}",
            get(zones::get_record)
                .patch(zones::update_record)
                .delete(zones::delete_record),
        )
        .route(
            "/accounts/{account}/zones/{zone}/export",
            get(crate::zonefile::export),
        )
        .route(
            "/accounts/{account}/zones/{zone}/import",
            post(crate::zonefile::import).layer(axum::extract::DefaultBodyLimit::max(
                crate::zonefile::MAX_IMPORT_BODY,
            )),
        )
        .route(
            "/accounts/{account}/zones/{zone}/secondary",
            get(crate::secondary::get)
                .put(crate::secondary::put)
                .delete(crate::secondary::delete),
        )
        .route(
            "/accounts/{account}/zones/{zone}/secondary/refresh",
            post(crate::secondary::refresh),
        )
        .route(
            "/accounts/{account}/zones/{zone}/transfers",
            get(crate::transfers::get)
                .put(crate::transfers::put)
                .delete(crate::transfers::delete),
        )
        .route(
            "/accounts/{account}/zones/{zone}/dnssec",
            get(dnssec::get)
                .post(dnssec::enable)
                .delete(dnssec::disable),
        )
        .route(
            "/accounts/{account}/zones/{zone}/dnssec/check",
            post(dnssec::check),
        )
        .route(
            "/accounts/{account}/zones/{zone}/dnssec/rollover",
            post(dnssec::rollover),
        )
        .route(
            "/accounts/{account}/tsig-keys",
            get(tsig_keys::list).post(tsig_keys::create),
        )
        .route(
            "/accounts/{account}/tsig-keys/{id}",
            get(tsig_keys::get).delete(tsig_keys::delete),
        )
        .route(
            "/accounts/{account}/health-checks",
            get(crate::health::list).post(crate::health::create),
        )
        .route(
            "/accounts/{account}/health-checks/{id}",
            get(crate::health::get)
                .patch(crate::health::update)
                .delete(crate::health::delete),
        )
        .route("/accounts/{account}/audit", get(crate::audit::list))
        .route(
            "/accounts/{account}/zones/{zone}/audit",
            get(crate::audit::list_zone),
        )
        .route("/accounts/{account}/stats", get(stats::account))
        .route("/accounts/{account}/zones/{zone}/stats", get(stats::zone))
        .route("/instance/stats", get(stats::instance))
        .route("/instance/usage", get(usage::days))
        .route("/instance/standings", get(standing::list))
        .route(
            "/instance/accounts/{account}/standing",
            axum::routing::put(standing::put),
        )
        .route(
            "/instance/accounts/{account}/zones/{zone}/move-check",
            get(crate::moves::check),
        )
        .route(
            "/instance/accounts/{account}/zones/{zone}/move",
            post(crate::moves::move_zone),
        )
        .route("/accounts/{account}/nodes", get(nodes::list))
        .route(
            "/accounts/{account}/nodes/{node}",
            patch(nodes::update).delete(nodes::delete),
        )
        .route(
            "/accounts/{account}/setup-keys",
            get(nodes::list_setup_keys).post(nodes::create_setup_key),
        )
        .route(
            "/accounts/{account}/setup-keys/{id}",
            get(nodes::get_setup_key).delete(nodes::delete_setup_key),
        )
        .route("/accounts/{account}/pools", get(pools::list_for_account))
        .route("/accounts/{account}/pools/{pool}", patch(pools::patch_own))
        .route(
            "/accounts/{account}/zones/{zone}/pools",
            get(pools::list_for_zone).post(pools::publish),
        )
        .route(
            "/accounts/{account}/zones/{zone}/pools/{pool}",
            delete(pools::unpublish),
        )
        .route(
            "/instance/pools",
            get(pools::list_instance).post(pools::create_instance),
        )
        .route("/instance/pools/promote", post(pools::promote))
        .route("/instance/pools/{pool}", patch(pools::patch_instance))
        .route(
            "/instance/pools/{pool}/nodes",
            get(pools::list_instance_nodes),
        )
        .route(
            "/instance/pools/{pool}/nodes/{node}",
            patch(pools::update_instance_node).delete(pools::delete_instance_node),
        )
        .route(
            "/instance/pools/{pool}/setup-keys",
            get(pools::list_instance_setup_keys).post(pools::create_instance_setup_key),
        )
        .route(
            "/instance/pools/{pool}/setup-keys/{id}",
            delete(pools::delete_instance_setup_key),
        )
        .fallback(not_found)
        .layer(axum::middleware::from_fn(api::reject_control_chars))
        .with_state(state);
    match api_prefix {
        Some(prefix) => Router::new().merge(api.clone()).nest(prefix, api),
        None => api,
    }
}

/// A path no route matches: a plain `404 page not found`.
async fn not_found() -> ApiError {
    ApiError::page_not_found()
}

/// Binds `port` on every address, IPv6 and IPv4; IPv4 alone where the
/// machine has no IPv6.
pub async fn bind_any(port: u16, flag: &str) -> Result<TcpListener, Error> {
    let io = |source| crate::binds::bind_error(flag, port, source);
    match crate::binds::tcp_listener((Ipv6Addr::UNSPECIFIED, port).into()) {
        Ok(listener) => Ok(listener),
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => Err(io(e)),
        Err(_) => crate::binds::tcp_listener((Ipv4Addr::UNSPECIFIED, port).into()).map_err(io),
    }
}

/// One listener on `port` per address; none given: every address, with a
/// warning. `names` is the listener's name for the warning, its address
/// flag and its port flag.
pub async fn bind_all(
    addrs: &[IpAddr],
    port: u16,
    names: (&str, &str, &str),
) -> Result<Vec<TcpListener>, Error> {
    let (what, addr_flag, port_flag) = names;
    if addrs.is_empty() {
        crate::binds::warn_every_address(what, addr_flag);
        return Ok(vec![bind_any(port, port_flag).await?]);
    }
    let mut listeners = Vec::new();
    for &ip in addrs {
        if ip.is_unspecified() {
            crate::binds::warn_every_address(what, addr_flag);
        }
        let l = crate::binds::tcp_listener((ip, port).into())
            .map_err(|e| crate::binds::bind_error(addr_flag, ip, e))?;
        listeners.push(l);
    }
    Ok(listeners)
}

/// How long `/healthz` waits for the database.
const HEALTH_TIMEOUT: Duration = Duration::from_secs(5);

/// `GET /healthz`, for anyone: the control plane runs and its database
/// answers within 5 s (503 when it does not). It asks over connections of
/// its own ([`crate::db::connect_health`]): busy API requests holding every
/// connection of the main pool do not make the database look down.
async fn healthz(health: DatabaseConnection) -> Result<Json<Value>, ApiError> {
    let start = Instant::now();
    let answer = tokio::time::timeout(HEALTH_TIMEOUT, health.execute_unprepared("SELECT 1")).await;
    let postgres_probe_us = start.elapsed().as_micros() as u64;
    let failed = match answer {
        Ok(Ok(_)) => None,
        Ok(Err(err)) => Some(err.to_string()),
        Err(_) => Some(format!("no answer within {HEALTH_TIMEOUT:?}")),
    };
    if let Some(err) = failed {
        tracing::warn!(postgres_probe_us, error = %err, "health check: the database does not answer");
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "the database does not answer",
        ));
    }
    tracing::debug!(postgres_probe_us, "health check: the database answered");
    Ok(Json(
        json!({ "ok": true, "version": env!("CARGO_PKG_VERSION") }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: ConnLimits = ConnLimits {
        max: 1,
        per_ip: 0,
        header_timeout: Duration::from_secs(10),
        body_timeout: Duration::from_secs(120),
        idle_timeout: Duration::from_secs(120),
    };
    const HEADER: Option<&str> = Some("the request header took too long");

    fn at(start: Instant, secs: u64) -> Instant {
        start + Duration::from_secs(secs)
    }

    /// "P" alone made a connection HTTP/2 and switched its header timeout
    /// off; it takes the whole preface now.
    #[test]
    fn a_trickled_preface_keeps_the_header_timeout() {
        let start = Instant::now();
        let a = Activity::new();
        a.read(b"P");
        a.read(b"RI * HTTP/2.0\r\n");
        assert_eq!(a.state().protocol, Protocol::Unknown);
        assert_eq!(a.expired(&LIMITS, at(start, 11)), HEADER);
        a.read(b"\r\nSM\r\n\r\n\0\0\0\x04");
        assert_eq!(a.state().protocol, Protocol::Http2);
        assert_eq!(a.expired(&LIMITS, at(start, 11)), None);
        assert_eq!(a.expired(&LIMITS, at(start, 121)), Some("idle"));

        let a = Activity::new();
        a.read(b"P");
        a.read(b"OST / HTTP/1.1\r\n");
        assert_eq!(a.state().protocol, Protocol::Http1);
        assert_eq!(a.expired(&LIMITS, at(start, 11)), HEADER);
    }

    /// HTTP/2 control frames between requests (pings and their answers) do
    /// not hold a connection without requests.
    #[test]
    fn pings_do_not_hold_a_connection() {
        let start = Instant::now();
        let a = Activity::new();
        a.read(H2_PREFACE);
        for _ in 0..10 {
            a.read(&[0, 0, 8, 6, 0, 0, 0, 0, 0]);
            a.wrote();
        }
        assert_eq!(a.expired(&LIMITS, at(start, 119)), None);
        assert_eq!(a.expired(&LIMITS, at(start, 121)), Some("idle"));
    }

    /// While a handler runs nothing is timed; while its answer is sent the
    /// idle timeout runs from the last byte written: an answer the client
    /// stops reading does not hold the connection for good.
    #[test]
    fn a_stalled_answer_is_cut_off() {
        let start = Instant::now();
        let a = Arc::new(Activity::new());
        a.read(b"GET / HTTP/1.1\r\n\r\n");
        let busy = a.request();
        assert_eq!(a.expired(&LIMITS, at(start, 10_000)), None);
        let sending = busy.sending();
        assert_eq!(
            a.expired(&LIMITS, at(start, 121)),
            Some("the answer is not read")
        );
        a.wrote();
        assert_eq!(a.expired(&LIMITS, at(start, 100)), None);
        drop(sending);
        let done = Instant::now();
        assert_eq!(a.expired(&LIMITS, done + Duration::from_secs(100)), None);
        assert_eq!(
            a.expired(&LIMITS, done + Duration::from_secs(121)),
            Some("idle")
        );
    }
}
