//! UDP and TCP serving. One thread per core, each with its own
//! single-threaded runtime and its own SO_REUSEPORT sockets: the kernel
//! spreads queries over them, and nothing is shared on the query path but
//! the index.

use crate::{
    engine::{Engine, MAX_TCP_MESSAGE, Outcome, PerSource, Scratch, Transport, UpstreamAnswer},
    stats::{LogLimit, Shard},
    transfer::Stream,
    wire::{self, Name},
};
use miggidns_dns::xfr;
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    cell::Cell,
    net::{SocketAddr, ToSocketAddrs},
    rc::Rc,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::watch,
};
use tracing::{error, info, warn};

/// The first TCP read may take 2s, later ones (idle) 8s, and a connection
/// carries at most 1024 queries and lives at most 2 minutes: a client that
/// keeps asking cannot keep its connection, and its slot, forever.
const TCP_READ_TIMEOUT: Duration = Duration::from_secs(2);
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(8);
const TCP_WRITE_TIMEOUT: Duration = Duration::from_secs(8);
const TCP_LIFETIME: Duration = Duration::from_secs(120);
const MAX_TCP_QUERIES: usize = 1024;
/// Open TCP connections across all threads; more are closed on accept.
/// Never more than half the open-file limit (see tcp_conn_limit), so that
/// connections cannot use up the descriptors that UDP, the database, sync
/// and the forwards need.
const MAX_TCP_CONNS: usize = 4096;
/// Open TCP connections from one source (an IPv4 address or an IPv6 /64);
/// more are closed on accept. Resolvers keep a few at most, so one source
/// cannot hold all the slots.
pub const MAX_TCP_CONNS_PER_SOURCE: usize = 32;
/// ALIAS lookups and update forwards waiting per thread; more are dropped.
const MAX_PENDING: usize = 1024;
const FORWARD_TIMEOUT: Duration = Duration::from_secs(5);
/// After a handover, the old process's open TCP connections (zone
/// transfers among them) and upstream lookups and forwards get this long to
/// finish; then they are closed, so that the old process exits.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
/// How often a draining thread looks whether it is done.
const DRAIN_POLL: Duration = Duration::from_millis(10);

static TCP_CONNS: AtomicUsize = AtomicUsize::new(0);
/// The cap on TCP_CONNS, set by start.
static TCP_CONN_LIMIT: AtomicUsize = AtomicUsize::new(MAX_TCP_CONNS);
static TCP_SOURCES: LazyLock<PerSource> =
    LazyLock::new(|| PerSource::new(MAX_TCP_CONNS_PER_SOURCE));
/// Connections closed on accept and failed forwards: clients cause both.
static TCP_LOG: LazyLock<LogLimit> = LazyLock::new(|| LogLimit::new(5));
static FORWARD_LOG: LazyLock<LogLimit> = LazyLock::new(|| LogLimit::new(5));

/// Raises the soft limit on open files to the hard one (systemd's default
/// soft limit is 1024) and returns the TCP connection cap: MAX_TCP_CONNS,
/// or half the limit if that is less.
#[cfg(unix)]
fn tcp_conn_limit() -> usize {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: lim is a valid rlimit the kernel fills or reads.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        return MAX_TCP_CONNS;
    }
    if lim.rlim_cur < lim.rlim_max {
        let raised = libc::rlimit {
            rlim_cur: lim.rlim_max,
            rlim_max: lim.rlim_max,
        };
        // SAFETY: as above.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) } == 0 {
            lim.rlim_cur = lim.rlim_max;
        }
    }
    let files = usize::try_from(lim.rlim_cur).unwrap_or(usize::MAX);
    MAX_TCP_CONNS.min(files / 2)
}

#[cfg(not(unix))]
fn tcp_conn_limit() -> usize {
    MAX_TCP_CONNS
}

/// The address of a `listen` entry: host:port, [v6]:port, :port (every
/// address, both families), or a host name.
pub fn resolve_listen(s: &str) -> Result<SocketAddr, String> {
    if let Some(port) = s.strip_prefix(':') {
        let port: u16 = port
            .parse()
            .map_err(|_| format!("listen {s:?}: bad port"))?;
        return Ok(SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port)));
    }
    if let Ok(a) = s.parse() {
        return Ok(a);
    }
    s.to_socket_addrs()
        .map_err(|e| format!("listen {s:?}: {e}"))?
        .next()
        .ok_or(format!("listen {s:?}: no address"))
}

fn socket(addr: SocketAddr, ty: Type, reuseport: bool) -> std::io::Result<Socket> {
    let proto = if ty == Type::DGRAM {
        Protocol::UDP
    } else {
        Protocol::TCP
    };
    let s = Socket::new(Domain::for_address(addr), ty, Some(proto))?;
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        // [::] serves IPv4 too.
        s.set_only_v6(false)?;
    }
    if ty == Type::STREAM {
        s.set_reuse_address(true)?;
    }
    if reuseport {
        s.set_reuse_port(true)?;
    }
    if ty == Type::DGRAM {
        // Room for a burst: the 208 KB default holds only a few hundred
        // queries (each costs ~1 KB of kernel accounting) before the kernel
        // drops them. Capped at net.core.rmem_max; only queued packets use it.
        let _ = s.set_recv_buffer_size(4 << 20);
    }
    s.set_nonblocking(true)?;
    s.bind(&addr.into())?;
    if ty == Type::STREAM {
        s.listen(1024)?;
    }
    Ok(s)
}

/// The listening sockets of one serving thread, each with the configured
/// address it serves.
pub struct ThreadSockets {
    pub udp: Vec<(SocketAddr, std::net::UdpSocket)>,
    pub tcp: Vec<(SocketAddr, std::net::TcpListener)>,
}

/// Binds every address over UDP and TCP once per thread. Fails if any
/// socket cannot be bound: a half-up server (UDP without TCP) looks healthy
/// while failing every truncated answer's retry.
pub fn bind(listen: &[SocketAddr], threads: usize) -> Result<Vec<ThreadSockets>, String> {
    if listen.is_empty() {
        return Err("no listen address configured".into());
    }
    let reuseport = threads > 1;
    let mut per_thread: Vec<ThreadSockets> = (0..threads)
        .map(|_| ThreadSockets {
            udp: Vec::new(),
            tcp: Vec::new(),
        })
        .collect();
    let mut errs = Vec::new();
    for &addr in listen {
        for (net, ty) in [("udp", Type::DGRAM), ("tcp", Type::STREAM)] {
            for t in per_thread.iter_mut() {
                match socket(addr, ty, reuseport) {
                    Ok(s) if ty == Type::DGRAM => t.udp.push((addr, s.into())),
                    Ok(s) => t.tcp.push((addr, s.into())),
                    Err(e) => {
                        errs.push(crate::binds::bind_error(addr, net, &e));
                        break;
                    }
                }
            }
            if errs.is_empty() {
                info!(addr = %addr, network = net, threads, "Listening");
            }
        }
    }
    if !errs.is_empty() {
        return Err(errs.join("; "));
    }
    Ok(per_thread)
}

/// Serves the sockets, one thread for each ThreadSockets, until stop; or
/// until drain, and then until what was taken up is done (serve_thread).
pub fn start(
    engine: Arc<Engine>,
    sockets: Vec<ThreadSockets>,
    stop: watch::Receiver<bool>,
    drain: watch::Receiver<bool>,
) -> Result<Vec<std::thread::JoinHandle<()>>, String> {
    if sockets.iter().all(|t| t.udp.is_empty() && t.tcp.is_empty()) {
        return Err("no listen address configured".into());
    }
    let tcp_limit = tcp_conn_limit();
    TCP_CONN_LIMIT.store(tcp_limit, Ordering::Relaxed);
    info!(
        max = tcp_limit,
        per_source = MAX_TCP_CONNS_PER_SOURCE,
        "TCP connection limits"
    );

    let mut handles = Vec::new();
    for (i, socks) in sockets.into_iter().enumerate() {
        let engine = engine.clone();
        let (stop, drain) = (stop.clone(), drain.clone());
        let h = std::thread::Builder::new()
            .name(format!("dns-{i}"))
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("runtime");
                let local = tokio::task::LocalSet::new();
                local.block_on(&rt, serve_thread(engine, socks, stop, drain));
            })
            .map_err(|e| e.to_string())?;
        handles.push(h);
    }
    Ok(handles)
}

/// Serves a thread's sockets until stop, which ends everything at once, or
/// drain: then it reads no more datagrams and accepts no more connections
/// (another process serves the same sockets) and returns once its open TCP
/// connections, upstream lookups and forwards are done or DRAIN_TIMEOUT
/// has passed. What is still open then is dropped with the thread's tasks.
async fn serve_thread(
    engine: Arc<Engine>,
    socks: ThreadSockets,
    mut stop: watch::Receiver<bool>,
    mut drain: watch::Receiver<bool>,
) {
    let pending = Rc::new(Cell::new(0usize));
    let conns = Rc::new(Cell::new(0usize));
    // The loops watch a channel of their own thread: one that all threads
    // share would be read by every thread for every datagram.
    let (draining, draining_rx) = watch::channel(false);
    let shard = engine.stats.shard();
    for (_, s) in socks.udp {
        match UdpSocket::from_std(s) {
            Ok(s) => {
                tokio::task::spawn_local(udp_loop(
                    engine.clone(),
                    Rc::new(s),
                    pending.clone(),
                    shard.clone(),
                    draining_rx.clone(),
                ));
            }
            Err(e) => error!(err = %e, "UDP socket"),
        }
    }
    for (_, l) in socks.tcp {
        match TcpListener::from_std(l) {
            Ok(l) => {
                tokio::task::spawn_local(tcp_accept(
                    engine.clone(),
                    l,
                    shard.clone(),
                    conns.clone(),
                    draining_rx.clone(),
                ));
            }
            Err(e) => error!(err = %e, "TCP listener"),
        }
    }
    tokio::select! {
        _ = stop.wait_for(|s| *s) => return,
        _ = drain.wait_for(|d| *d) => {}
    }
    let _ = draining.send(true);
    let deadline = tokio::time::Instant::now() + DRAIN_TIMEOUT;
    while conns.get() > 0 || pending.get() > 0 {
        tokio::select! {
            _ = stop.wait_for(|s| *s) => return,
            _ = tokio::time::sleep_until(deadline) => {
                warn!(tcp_connections = conns.get(), pending = pending.get(), after = ?DRAIN_TIMEOUT, "Draining: closing what is still open");
                return;
            }
            _ = tokio::time::sleep(DRAIN_POLL) => {}
        }
    }
}

async fn udp_loop(
    engine: Arc<Engine>,
    sock: Rc<UdpSocket>,
    pending: Rc<Cell<usize>>,
    shard: Arc<Shard>,
    mut draining: watch::Receiver<bool>,
) {
    let mut buf = vec![0u8; 65535];
    let mut out = Vec::with_capacity(4096);
    let mut scratch = Scratch::counting(shard.clone());
    let drained = draining.wait_for(|d| *d);
    tokio::pin!(drained);
    loop {
        // recv_from is cancel safe: a datagram is either read and answered
        // here or left in the socket for the process that serves on.
        let received = tokio::select! {
            biased;
            _ = &mut drained => return,
            r = sock.recv_from(&mut buf) => r,
        };
        let (n, peer) = match received {
            Ok(r) => r,
            Err(e) => {
                // ICMP errors from earlier sends surface here; keep serving.
                warn!(err = %e, "UDP receive");
                continue;
            }
        };
        match engine.handle(
            &buf[..n],
            peer,
            Transport::Udp,
            None,
            &mut scratch,
            &mut out,
        ) {
            Outcome::Reply => send_udp(&sock, &out, peer).await,
            Outcome::Drop => {}
            Outcome::Upstream(name, qtype) => {
                if pending.get() >= MAX_PENDING {
                    continue;
                }
                pending.set(pending.get() + 1);
                let (engine, sock, pending, pkt, shard, started) = (
                    engine.clone(),
                    sock.clone(),
                    pending.clone(),
                    buf[..n].to_vec(),
                    shard.clone(),
                    scratch.started(),
                );
                tokio::task::spawn_local(async move {
                    let mut out = Vec::new();
                    if answer_upstream(
                        &engine,
                        &pkt,
                        peer,
                        Transport::Udp,
                        name,
                        qtype,
                        &shard,
                        started,
                        &mut out,
                    )
                    .await
                    {
                        send_udp(&sock, &out, peer).await;
                    }
                    pending.set(pending.get() - 1);
                });
            }
            Outcome::Forward => {
                if pending.get() >= MAX_PENDING {
                    engine.forward_done(peer);
                    engine.stats.update_forwarded(false, None);
                    continue;
                }
                pending.set(pending.get() + 1);
                let (engine, sock, pending, pkt) = (
                    engine.clone(),
                    sock.clone(),
                    pending.clone(),
                    buf[..n].to_vec(),
                );
                tokio::task::spawn_local(async move {
                    let mut out = Vec::new();
                    forward(&engine, &pkt, peer, &mut out).await;
                    send_udp(&sock, &out, peer).await;
                    pending.set(pending.get() - 1);
                });
            }
            // TCP only: the engine refuses transfers over UDP itself.
            Outcome::Transfer => {}
        }
    }
}

async fn send_udp(sock: &UdpSocket, out: &[u8], peer: SocketAddr) {
    match sock.try_send_to(out, peer) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
            if let Err(e) = sock.send_to(out, peer).await {
                error!(err = %e, "Failed to write reply");
            }
        }
        Err(e) => error!(err = %e, peer = %peer, "Failed to write reply"),
    }
}

/// Looks up an ALIAS target upstream and answers the query again with the
/// result. Whether out holds a reply. started is when the query was taken
/// up: its answer time includes the lookup.
#[allow(clippy::too_many_arguments)]
async fn answer_upstream(
    engine: &Engine,
    pkt: &[u8],
    peer: SocketAddr,
    tr: Transport,
    mut name: Name,
    mut qtype: u16,
    shard: &Arc<Shard>,
    started: Option<Instant>,
    out: &mut Vec<u8>,
) -> bool {
    let Some(up) = engine.upstream.clone() else {
        return false;
    };
    let mut scratch = Scratch::resumed(shard.clone(), started);
    // One lookup per query is all an answer needs; a few more guard
    // against an index that changed in between.
    for _ in 0..3 {
        let result = match up.resolve(&name, qtype).await {
            Ok((addrs, ttl)) => {
                let ttl = engine
                    .alias_cache
                    .store(name.as_bytes(), qtype, &addrs, ttl);
                Ok((addrs, ttl))
            }
            Err(e) => {
                engine.alias_cache.store_failure(name.as_bytes(), qtype, &e);
                Err(e)
            }
        };
        let ans = UpstreamAnswer {
            name,
            qtype,
            result,
        };
        match engine.handle(pkt, peer, tr, Some(&ans), &mut scratch, out) {
            Outcome::Reply => return true,
            Outcome::Upstream(n, t) => (name, qtype) = (n, t),
            Outcome::Drop | Outcome::Transfer => return false,
            Outcome::Forward => {
                engine.forward_done(peer);
                return false;
            }
        }
    }
    false
}

/// Passes an update verbatim to the control plane over TCP and puts its
/// answer (or SERVFAIL) in out. Releases the forward slot.
async fn forward(engine: &Engine, pkt: &[u8], peer: SocketAddr, out: &mut Vec<u8>) {
    // Released even when the connection's lifetime ends mid-forward and
    // this future is dropped.
    let slot = ForwardSlot { engine, peer };
    let addr = engine.cfg.forward.clone().unwrap_or_default();
    let id = crate::wire::u16_at(pkt, 0);
    let start = Instant::now();
    let res = tokio::time::timeout(FORWARD_TIMEOUT, exchange_raw(&addr, pkt, id))
        .await
        .unwrap_or_else(|_| Err("timeout".into()));
    drop(slot);
    engine
        .stats
        .update_forwarded(res.is_ok(), Some(start.elapsed()));
    match res {
        Ok(resp) => {
            let rcode = (resp[3] & 0xF) as u16;
            info!(from = %peer, to = %addr, rcode = crate::wire::rcode::name(rcode), took = ?start.elapsed(), "Update forwarded");
            engine.forward_answered(pkt, &resp);
            *out = resp;
        }
        Err(e) => {
            if let Some(held_back) = FORWARD_LOG.allow() {
                error!(from = %peer, to = %addr, err = %e, held_back, "Update forward failed");
            }
            engine.forward_failed(pkt, &mut Scratch::default(), out);
        }
    }
}

/// A forward slot (Outcome::Forward), given back when dropped.
struct ForwardSlot<'a> {
    engine: &'a Engine,
    peer: SocketAddr,
}

impl Drop for ForwardSlot<'_> {
    fn drop(&mut self) {
        self.engine.forward_done(self.peer);
    }
}

async fn exchange_raw(addr: &str, msg: &[u8], id: u16) -> Result<Vec<u8>, String> {
    let mut c = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let mut framed = Vec::with_capacity(2 + msg.len());
    framed.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    framed.extend_from_slice(msg);
    c.write_all(&framed).await.map_err(|e| e.to_string())?;
    let len = c.read_u16().await.map_err(|e| e.to_string())? as usize;
    let mut resp = vec![0u8; len];
    c.read_exact(&mut resp).await.map_err(|e| e.to_string())?;
    // A DNS header, QR set, the request's id.
    if resp.len() < 12 || resp[2] & 0x80 == 0 || crate::wire::u16_at(&resp, 0) != id {
        return Err(format!("not a response to message {id}"));
    }
    Ok(resp)
}

async fn tcp_accept(
    engine: Arc<Engine>,
    l: TcpListener,
    shard: Arc<Shard>,
    conns: Rc<Cell<usize>>,
    mut draining: watch::Receiver<bool>,
) {
    let conn_draining = draining.clone();
    let drained = draining.wait_for(|d| *d);
    tokio::pin!(drained);
    loop {
        // accept is cancel safe: a connection is either taken up here or
        // left queued for the process that serves on.
        let accepted = tokio::select! {
            biased;
            _ = &mut drained => return,
            c = l.accept() => c,
        };
        let (conn, peer) = match accepted {
            Ok(c) => c,
            Err(e) => {
                warn!(err = %e, "TCP accept");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        if TCP_CONNS.fetch_add(1, Ordering::AcqRel) >= TCP_CONN_LIMIT.load(Ordering::Relaxed) {
            TCP_CONNS.fetch_sub(1, Ordering::AcqRel);
            drop(conn);
            if let Some(held_back) = TCP_LOG.allow() {
                warn!(from = %peer, held_back, "TCP connection closed: too many open");
            }
            continue;
        }
        if !TCP_SOURCES.acquire(peer.ip()) {
            TCP_CONNS.fetch_sub(1, Ordering::AcqRel);
            drop(conn);
            if let Some(held_back) = TCP_LOG.allow() {
                warn!(from = %peer, held_back, "TCP connection closed: too many open from this source");
            }
            continue;
        }
        let (engine, shard, draining) = (engine.clone(), shard.clone(), conn_draining.clone());
        conns.set(conns.get() + 1);
        let slot = TcpSlot(peer, conns.clone());
        tokio::task::spawn_local(async move {
            let _slot = slot;
            tcp_conn(&engine, conn, peer, &shard, draining).await;
        });
    }
}

/// A TCP connection's place in TCP_CONNS, TCP_SOURCES and its thread's count
/// of open connections, given back when dropped: also when serving it
/// panics or its task is cancelled.
struct TcpSlot(SocketAddr, Rc<Cell<usize>>);

impl Drop for TcpSlot {
    fn drop(&mut self) {
        TCP_SOURCES.release(self.0.ip());
        TCP_CONNS.fetch_sub(1, Ordering::AcqRel);
        self.1.set(self.1.get().saturating_sub(1));
    }
}

/// Serves a connection for at most TCP_LIFETIME, then counts its round
/// trip time if it sent a query.
async fn tcp_conn(
    engine: &Engine,
    mut conn: TcpStream,
    peer: SocketAddr,
    shard: &Arc<Shard>,
    draining: watch::Receiver<bool>,
) {
    let _ = conn.set_nodelay(true);
    let mut queried = false;
    let _ = tokio::time::timeout(
        TCP_LIFETIME,
        tcp_queries(engine, &mut conn, peer, shard, &mut queried, draining),
    )
    .await;
    if queried && let Some(rtt) = tcp_rtt(&conn) {
        shard.tcp_rtt(rtt);
    }
}

/// The kernel's smoothed round trip time of a TCP connection.
#[cfg(target_os = "linux")]
fn tcp_rtt(conn: &TcpStream) -> Option<Duration> {
    use std::os::fd::AsRawFd;
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    // SAFETY: info is a tcp_info of len bytes the kernel fills at most.
    let rc = unsafe {
        libc::getsockopt(
            conn.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&raw mut info).cast(),
            &mut len,
        )
    };
    (rc == 0 && info.tcpi_rtt > 0).then(|| Duration::from_micros(info.tcpi_rtt.into()))
}

#[cfg(not(target_os = "linux"))]
fn tcp_rtt(_: &TcpStream) -> Option<Duration> {
    None
}

/// Writes a zone transfer's messages and logs it; false if the connection
/// failed on the way. Its slot is held until the last message is written.
async fn send_transfer(conn: &mut TcpStream, peer: SocketAddr, t: &Stream<'_>) -> bool {
    let start = Instant::now();
    for (i, m) in t.messages.iter().enumerate() {
        if !matches!(
            tokio::time::timeout(TCP_WRITE_TIMEOUT, conn.write_all(&xfr::frame(m))).await,
            Ok(Ok(_))
        ) {
            warn!(to = %peer, zone = %t.zone, sent = i, messages = t.messages.len(), took = ?start.elapsed(), "Zone transfer aborted: the connection failed");
            return false;
        }
    }
    info!(to = %peer, zone = %t.zone, qtype = if t.qtype == wire::rtype::IXFR { "IXFR" } else { "AXFR" }, records = t.records, messages = t.messages.len(), bytes = t.bytes(), signed = t.signed, took = ?start.elapsed(), "Zone transferred");
    true
}

async fn tcp_queries(
    engine: &Engine,
    conn: &mut TcpStream,
    peer: SocketAddr,
    shard: &Arc<Shard>,
    queried: &mut bool,
    mut draining: watch::Receiver<bool>,
) {
    let mut scratch = Scratch::counting(shard.clone());
    let mut out = Vec::with_capacity(4096);
    let mut buf = Vec::new();
    let mut timeout = TCP_READ_TIMEOUT;
    for _ in 0..MAX_TCP_QUERIES {
        // Draining, a connection that was answered and has sent nothing
        // since is closed, as a server may close an idle one: the client
        // asks again on a new connection, which the next process accepts.
        // The first query is always read: the client has sent it or is
        // about to.
        if *queried {
            tokio::select! {
                biased;
                r = conn.readable() => {
                    if r.is_err() {
                        return;
                    }
                }
                _ = draining.wait_for(|d| *d) => return,
                _ = tokio::time::sleep(timeout) => return,
            }
        }
        let len = match tokio::time::timeout(timeout, conn.read_u16()).await {
            Ok(Ok(l)) => l as usize,
            _ => return,
        };
        buf.resize(len, 0);
        if !matches!(
            tokio::time::timeout(timeout, conn.read_exact(&mut buf)).await,
            Ok(Ok(_))
        ) {
            return;
        }
        timeout = TCP_IDLE_TIMEOUT;
        *queried = true;
        let reply = match engine.handle(&buf, peer, Transport::Tcp, None, &mut scratch, &mut out) {
            Outcome::Reply => true,
            Outcome::Drop => false,
            Outcome::Upstream(name, qtype) => {
                answer_upstream(
                    engine,
                    &buf,
                    peer,
                    Transport::Tcp,
                    name,
                    qtype,
                    shard,
                    scratch.started(),
                    &mut out,
                )
                .await
            }
            Outcome::Forward => {
                forward(engine, &buf, peer, &mut out).await;
                true
            }
            Outcome::Transfer => match engine.transfer(&buf, peer, &mut scratch, &mut out) {
                None => true,
                Some(t) => {
                    if !send_transfer(conn, peer, &t).await {
                        return;
                    }
                    false
                }
            },
        };
        if reply {
            // The engine keeps answers within MAX_TCP_MESSAGE; should one
            // ever be larger, SERVFAIL beats a wrapped length prefix, which
            // garbles every later message on the connection.
            if out.len() > MAX_TCP_MESSAGE {
                error!(from = %peer, len = out.len(), "Answer too large for TCP");
                wire::encode_reject(&buf, wire::rcode::SERVFAIL, &mut out);
            }
            let mut framed = Vec::with_capacity(2 + out.len());
            framed.extend_from_slice(&(out.len() as u16).to_be_bytes());
            framed.extend_from_slice(&out);
            if !matches!(
                tokio::time::timeout(TCP_WRITE_TIMEOUT, conn.write_all(&framed)).await,
                Ok(Ok(_))
            ) {
                return;
            }
        }
    }
}
