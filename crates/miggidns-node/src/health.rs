//! Health checks, failover and weighted records (dns.proto HealthCheck,
//! Record.weight, Record.health_check).
//!
//! The node runs the checks the control plane sends with sync and reports
//! its view of each one (ReportHealth). The control plane decides each
//! check's state from the views of its nodes and sends the decision back
//! (SyncUpdate.health_states). Answers use the decisions only, never the
//! node's own results, so that every node answers alike.
//!
//! A node's view of a check is set by its first healthy result, or by
//! `threshold` failures in a row before any success, and then flips after
//! `threshold` results in a row that disagree with it. It is reported
//! once it is set: the views that changed every 10
//! seconds, all of them every minute, except views whose last result is
//! older than two intervals.
//!
//! A pool RRset (an A/AAAA RRset some of whose records carry a weight or a
//! check) is answered by choose: the healthy records; when any record has a
//! weight, one of them picked at random by weight (a record of weight 0
//! only when no candidate has a weight); when none is healthy, every record
//! is a candidate (fail open). Its TTL is capped at POOL_TTL.

use crate::{
    pb::{self, control_plane_service_client::ControlPlaneServiceClient},
    zone::Member,
};
use arc_swap::ArcSwap;
use hyper::body::Body as _;
use hyper_util::rt::TokioIo;
use std::{
    cell::Cell,
    cmp::Reverse,
    collections::{BinaryHeap, HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    sync::{Semaphore, watch},
    task::JoinSet,
};
use tonic::transport::Channel;
use tracing::{debug, info, warn};

/// The most a pool RRset is answered with as TTL, so that resolvers follow
/// a failover soon.
pub const POOL_TTL: u32 = 60;
/// Checks running at once, node-wide; due ones wait for a slot. A check is
/// one socket and a little memory while it waits on the network, so this is
/// high: a tenant whose many checks hang until their timeout must not keep
/// everyone else's from running. Never more than an eighth of the open-file
/// limit (in_flight_limit).
pub const MAX_IN_FLIGHT: usize = 512;
const MIN_IN_FLIGHT: usize = 16;
/// Name lookups (blocking threads) the checks may use at once.
pub const MAX_RESOLVING: usize = 32;
/// The part of a response body expect_body is looked for in.
pub const MAX_BODY: usize = 64 * 1024;
/// The shortest interval and the longest error dns.proto allows (the
/// hidden config key health_min_interval lowers the interval for tests).
pub const MIN_INTERVAL: u32 = 30;
const MAX_ERROR: usize = 256;
/// The timeout of a check that names none.
const DEFAULT_TIMEOUT: u32 = 10;
/// A new check first runs within this (or its interval, if shorter), so
/// that checks added together do not all run at the same moment.
const FIRST_RUN_SPREAD: Duration = Duration::from_secs(10);
/// How often the views that changed are reported, and every how many of
/// those reports all of them are.
const REPORT_EVERY: Duration = Duration::from_secs(10);
const FULL_REPORT_EVERY: u64 = 6;
/// Results per ReportHealth call.
const REPORT_BATCH: usize = 1000;
const CALL_TIMEOUT: Duration = Duration::from_secs(10);
const USER_AGENT: &str = concat!("miggidns-health/", env!("CARGO_PKG_VERSION"));

/// What the engine and the runner share: the control plane's decisions and
/// the checks to run, both from the zone database.
pub struct Health {
    /// The checks decided unhealthy; every other check counts as healthy.
    unhealthy: ArcSwap<HashSet<Box<str>>>,
    checks: watch::Sender<Arc<[pb::HealthCheck]>>,
}

impl Default for Health {
    fn default() -> Health {
        Health {
            unhealthy: ArcSwap::from_pointee(HashSet::new()),
            checks: watch::Sender::new(Arc::from([])),
        }
    }
}

impl Health {
    /// The checks decided unhealthy, for answering.
    pub fn unhealthy(&self) -> arc_swap::Guard<Arc<HashSet<Box<str>>>> {
        self.unhealthy.load()
    }

    pub fn set_unhealthy(&self, ids: HashSet<Box<str>>) {
        self.unhealthy.store(Arc::new(ids));
    }

    /// Hands the runner the checks to run.
    pub fn set_checks(&self, checks: Vec<pb::HealthCheck>) {
        self.checks.send_replace(checks.into());
    }

    pub fn checks(&self) -> Arc<[pb::HealthCheck]> {
        self.checks.borrow().clone()
    }
}

/// Which records of a pool RRset to answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    All,
    Healthy,
    /// The record at this index.
    One(usize),
}

impl Choice {
    /// Whether the i-th record is answered.
    pub fn answers(self, i: usize, members: &[Member], unhealthy: &HashSet<Box<str>>) -> bool {
        match self {
            Choice::All => true,
            Choice::Healthy => members.get(i).is_some_and(|m| healthy(m, unhealthy)),
            Choice::One(j) => i == j,
        }
    }
}

/// A member is healthy unless its check is decided unhealthy: no check, or
/// no decision yet, is healthy.
fn healthy(m: &Member, unhealthy: &HashSet<Box<str>>) -> bool {
    m.check.as_deref().is_none_or(|c| !unhealthy.contains(c))
}

/// The records of a pool RRset to answer (see the module doc). rand is
/// called only for a weighted set.
pub fn choose(
    members: &[Member],
    unhealthy: &HashSet<Box<str>>,
    rand: impl FnOnce() -> u64,
) -> Choice {
    let up = members.iter().filter(|m| healthy(m, unhealthy)).count();
    // Fail open: with no member healthy, every one is a candidate.
    let open = up == 0;
    let candidate = |m: &Member| open || healthy(m, unhealthy);
    if !members.iter().any(|m| m.weight > 0) {
        return if open || up == members.len() {
            Choice::All
        } else {
            Choice::Healthy
        };
    }
    let r = rand();
    let total: u64 = members
        .iter()
        .filter(|m| candidate(m))
        .map(|m| u64::from(m.weight))
        .sum();
    if total > 0 {
        let mut r = r % total;
        for (i, m) in members.iter().enumerate() {
            let w = u64::from(m.weight);
            if w == 0 || !candidate(m) {
                continue;
            }
            if r < w {
                return Choice::One(i);
            }
            r -= w;
        }
    }
    // Only candidates without a weight: one of them, evenly.
    let n = if open { members.len() } else { up };
    let mut k = r % n as u64;
    for (i, m) in members.iter().enumerate() {
        if candidate(m) {
            if k == 0 {
                return Choice::One(i);
            }
            k -= 1;
        }
    }
    Choice::All
}

/// A fast random number for weighted picks (splitmix64, seeded per thread
/// from the system): not for secrets.
pub fn random() -> u64 {
    thread_local! {
        static STATE: Cell<u64> = Cell::new(seed());
    }
    STATE.with(|s| {
        let x = s.get().wrapping_add(0x9E37_79B9_7F4A_7C15);
        s.set(x);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    })
}

fn seed() -> u64 {
    let mut b = [0u8; 8];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut b);
    u64::from_le_bytes(b)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Http,
    Https,
    Tcp,
}

/// What a check does, from its kind and target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
    pub kind: Kind,
    /// A name or an IP literal (IPv6 without brackets).
    pub host: String,
    pub port: u16,
    /// http(s): path and query, from "/".
    pub path: String,
    /// 0: any 2xx or 3xx.
    pub expect_status: u16,
    pub expect_body: String,
}

impl Probe {
    /// The Host header: the port only when it is not the scheme's default.
    fn host_header(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        match (self.kind, self.port) {
            (Kind::Http, 80) | (Kind::Https, 443) => host,
            _ => format!("{host}:{}", self.port),
        }
    }
}

/// A check as the runner runs it: dns.proto HealthCheck with the limits
/// applied (interval at least the minimum, 30 s; timeout from 1 s up to
/// the interval; threshold at least 1).
#[derive(Clone, Debug)]
pub struct Check {
    pub id: Box<str>,
    pub probe: Probe,
    pub interval: Duration,
    pub timeout: Duration,
    pub threshold: u32,
}

impl Check {
    /// The check c, run at least every min_interval seconds (MIN_INTERVAL
    /// but in tests; at least 1).
    pub fn from_proto(c: &pb::HealthCheck, min_interval: u32) -> Result<Check, String> {
        if c.id.is_empty() {
            return Err("no id".into());
        }
        let kind = match c.kind.as_str() {
            "http" => Kind::Http,
            "https" => Kind::Https,
            "tcp" => Kind::Tcp,
            k => return Err(format!("unknown kind {k:?}")),
        };
        let (host, port, path) = match kind {
            Kind::Tcp => {
                let (host, port) = host_port(&c.target, None)?;
                (host, port, String::new())
            }
            _ => parse_url(&c.target, kind)?,
        };
        let expect_status = u16::try_from(c.expect_status)
            .ok()
            .filter(|s| *s == 0 || (100..=599).contains(s))
            .ok_or_else(|| format!("expect_status {} is no HTTP status", c.expect_status))?;
        let interval = c.interval.max(min_interval).max(1);
        let timeout = match c.timeout {
            0 => DEFAULT_TIMEOUT.min(interval),
            t => t.min(interval),
        };
        Ok(Check {
            id: c.id.as_str().into(),
            probe: Probe {
                kind,
                host,
                port,
                path,
                expect_status,
                expect_body: c.expect_body.clone(),
            },
            interval: Duration::from_secs(interval.into()),
            timeout: Duration::from_secs(timeout.into()),
            threshold: c.threshold.max(1),
        })
    }
}

/// Host, port and path of an http(s) URL of the given kind.
fn parse_url(url: &str, kind: Kind) -> Result<(String, u16, String), String> {
    let (scheme, default) = match kind {
        Kind::Https => ("https://", 443),
        _ => ("http://", 80),
    };
    let rest = url
        .get(..scheme.len())
        .filter(|s| s.eq_ignore_ascii_case(scheme))
        .map(|_| &url[scheme.len()..])
        .ok_or_else(|| format!("target {url:?} does not start with {scheme}"))?;
    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(i) => rest.split_at(i),
        None => (rest, ""),
    };
    if authority.contains('@') {
        return Err(format!("target {url:?}: credentials in the URL"));
    }
    let (host, port) = host_port(authority, Some(default))?;
    let path = path.split('#').next().unwrap_or("");
    let path = match path.chars().next() {
        None => "/".to_string(),
        Some('?') => format!("/{path}"),
        Some(_) => path.to_string(),
    };
    if path.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(format!(
            "target {url:?}: spaces or control characters in the path"
        ));
    }
    Ok((host, port, path))
}

/// "host:port" or "[v6]:port"; without a port, default (if any).
fn host_port(s: &str, default: Option<u16>) -> Result<(String, u16), String> {
    let (host, port) = if let Some(v6) = s.strip_prefix('[') {
        let (h, rest) = v6
            .split_once(']')
            .ok_or_else(|| format!("target {s:?}: bad IPv6 address"))?;
        h.parse::<Ipv6Addr>()
            .map_err(|_| format!("target {s:?}: bad IPv6 address"))?;
        let port = match rest {
            "" => None,
            p => Some(
                p.strip_prefix(':')
                    .ok_or_else(|| format!("target {s:?}: bad port"))?,
            ),
        };
        (h, port)
    } else {
        match s.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (s, None),
        }
    };
    let port = match port {
        Some(p) => p
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| format!("target {s:?}: bad port"))?,
        None => default.ok_or_else(|| format!("target {s:?}: no port"))?,
    };
    let name_ok = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    if !name_ok && host.parse::<Ipv6Addr>().is_err() {
        return Err(format!("target {s:?}: bad host"));
    }
    if host.contains(':') && !s.starts_with('[') {
        return Err(format!("target {s:?}: an IPv6 address goes in brackets"));
    }
    Ok((host.to_string(), port))
}

/// Runs probes. Cheap to clone.
#[derive(Clone)]
pub struct Prober {
    /// Targets may be private addresses (config health_allow_private_targets).
    pub allow_private: bool,
    tls: Arc<rustls::ClientConfig>,
    /// Name lookups running at once (see address).
    resolvers: Arc<Semaphore>,
}

/// The result of one check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// Why it failed (at most MAX_ERROR bytes); None: healthy.
    pub error: Option<String>,
    pub latency: Duration,
}

impl Prober {
    /// https targets verified against the webpki roots.
    pub fn new(allow_private: bool) -> Result<Prober, String> {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Prober::with_roots(allow_private, roots)
    }

    pub fn with_roots(allow_private: bool, roots: rustls::RootCertStore) -> Result<Prober, String> {
        let mut tls = rustls::ClientConfig::builder_with_provider(crate::identity::provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Prober {
            allow_private,
            tls: Arc::new(tls),
            resolvers: Arc::new(Semaphore::new(MAX_RESOLVING)),
        })
    }

    /// Runs the probe once, within timeout.
    pub async fn check(&self, p: &Probe, timeout: Duration) -> Outcome {
        let start = Instant::now();
        let r = match tokio::time::timeout(timeout, self.probe(p)).await {
            Ok(r) => r,
            Err(_) => Err(format!("timeout after {}s", timeout.as_secs())),
        };
        Outcome {
            error: r.err().map(|mut e| {
                if e.len() > MAX_ERROR {
                    let mut end = MAX_ERROR;
                    while !e.is_char_boundary(end) {
                        end -= 1;
                    }
                    e.truncate(end);
                }
                e
            }),
            latency: start.elapsed(),
        }
    }

    async fn probe(&self, p: &Probe) -> Result<(), String> {
        let addr = self.address(&p.host, p.port).await?;
        let tcp = TcpStream::connect(addr)
            .await
            .map_err(|e| format!("connect {addr}: {e}"))?;
        match p.kind {
            Kind::Tcp => Ok(()),
            Kind::Http => {
                let _ = tcp.set_nodelay(true);
                get(p, tcp).await
            }
            Kind::Https => {
                let _ = tcp.set_nodelay(true);
                let name = rustls::pki_types::ServerName::try_from(p.host.clone())
                    .map_err(|e| format!("server name {:?}: {e}", p.host))?;
                let tls = tokio_rustls::TlsConnector::from(self.tls.clone())
                    .connect(name, tcp)
                    .await
                    .map_err(|e| format!("TLS: {e}"))?;
                get(p, tls).await
            }
        }
    }

    /// The address to connect to: the first host resolves to. Unless
    /// private targets are allowed, every address it resolves to must be
    /// public, and the one checked is the one connected to.
    ///
    /// A name is looked up with the system resolver (getaddrinfo) on the
    /// blocking pool, which sync shares; a lookup holds one of
    /// MAX_RESOLVING slots until it returns, even after its check timed
    /// out, so checks never take more blocking threads than that. Waiting
    /// for a slot counts against the check's timeout. IP literals need
    /// none.
    async fn address(&self, host: &str, port: u16) -> Result<SocketAddr, String> {
        let addrs: Vec<SocketAddr> = match host.parse::<IpAddr>() {
            Ok(ip) => vec![SocketAddr::new(ip, port)],
            Err(_) => {
                let slot = self
                    .resolvers
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|e| e.to_string())?;
                let name = host.to_string();
                tokio::task::spawn_blocking(move || {
                    let _slot = slot;
                    std::net::ToSocketAddrs::to_socket_addrs(&(name.as_str(), port))
                        .map(Iterator::collect)
                })
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| format!("resolve {host}: {e}"))?
            }
        };
        let first = *addrs
            .first()
            .ok_or_else(|| format!("{host} has no address"))?;
        if !self.allow_private && addrs.iter().any(|a| !is_global(a.ip())) {
            return Err("target not public".into());
        }
        Ok(first)
    }
}

/// GET over io; healthy when the status (and body) are as expected.
/// Redirects are not followed.
async fn get<S>(p: &Probe, io: S) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .map_err(|e| format!("HTTP: {e}"))?;
    let _driver = AbortOnDrop(tokio::spawn(async move {
        let _ = conn.await;
    }));
    use hyper::header;
    let req = hyper::Request::get(p.path.as_str())
        .header(header::HOST, p.host_header())
        .header(header::USER_AGENT, USER_AGENT)
        .header(header::ACCEPT, "*/*")
        .header(header::CONNECTION, "close")
        .body(String::new())
        .map_err(|e| format!("request: {e}"))?;
    let resp = send
        .send_request(req)
        .await
        .map_err(|e| format!("HTTP: {e}"))?;
    let status = resp.status().as_u16();
    let ok = match p.expect_status {
        0 => (200..400).contains(&status),
        s => status == s,
    };
    if !ok {
        return Err(format!("status {status}"));
    }
    if p.expect_body.is_empty() {
        return Ok(());
    }
    let mut body = resp.into_body();
    let mut buf = Vec::new();
    while buf.len() < MAX_BODY {
        let Some(frame) = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await
        else {
            break;
        };
        let frame = frame.map_err(|e| format!("body: {e}"))?;
        if let Ok(data) = frame.into_data() {
            let room = MAX_BODY - buf.len();
            buf.extend_from_slice(&data[..data.len().min(room)]);
        }
    }
    let needle = p.expect_body.as_bytes();
    if buf.windows(needle.len()).any(|w| w == needle) {
        Ok(())
    } else {
        Err("body does not contain the expected text".into())
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Whether ip is a public unicast address. Not global: IPv4 0/8, 10/8,
/// 100.64/10, 127/8, 169.254/16, 172.16/12, 192.0.0/24, 192.0.2/24,
/// 192.88.99/24, 192.168/16, 198.18/15, 198.51.100/24, 203.0.113/24, 224/4,
/// 240/4; IPv6 ::/96 (with :: and ::1), 64:ff9b:1::/48, 100::/64, 2001::/23,
/// 2001:db8::/32, 3fff::/20, fc00::/7, fe80::/10, fec0::/10, ff00::/8.
/// IPv4-mapped, NAT64 (64:ff9b::/96) and 6to4 addresses are judged by
/// their IPv4 address.
pub fn is_global(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_global_v4(ip),
        IpAddr::V6(ip) => is_global_v6(ip),
    }
}

fn is_global_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !matches!(
        (a, b, c),
        (0 | 10 | 127, _, _)
            | (100, 64..=127, _)
            | (169, 254, _)
            | (172, 16..=31, _)
            | (192, 0, 0 | 2)
            | (192, 88, 99)
            | (192, 168, _)
            | (198, 18..=19, _)
            | (198, 51, 100)
            | (203, 0, 113)
            | (224..=255, _, _)
    )
}

fn is_global_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    let embedded = |hi: u16, lo: u16| Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo));
    match s {
        [0, 0, 0, 0, 0, 0xffff, hi, lo] => is_global_v4(embedded(hi, lo)),
        [0, 0, 0, 0, 0, 0, _, _] => false,
        [0x64, 0xff9b, 0, 0, 0, 0, hi, lo] => is_global_v4(embedded(hi, lo)),
        [0x64, 0xff9b, 1, ..] => false,
        [0x100, 0, 0, 0, ..] => false,
        [0x2001, 0..=0x1ff, ..] | [0x2001, 0xdb8, ..] => false,
        [0x2002, hi, lo, ..] => is_global_v4(embedded(hi, lo)),
        [0x3fff, 0..=0x0fff, ..] => false,
        [first, ..] => !matches!(first, 0xfc00..=0xfdff | 0xfe80..=0xffff),
    }
}

/// A node's view of one check: none at first; the first healthy result
/// makes it healthy, `threshold` failures in a row (before any success)
/// make it unhealthy. After that it flips after `threshold` results in a
/// row that disagree with it. So a node that starts (or restarts) votes
/// neither healthy for a down check while it waits for failures, nor
/// unhealthy on one transient failure.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct View {
    pub healthy: bool,
    /// Whether there is a view yet; none is reported before.
    pub established: bool,
    /// Results in a row that disagree with healthy.
    streak: u32,
}

impl View {
    /// Takes one result; true when the view is new or flips.
    pub fn record(&mut self, ok: bool, threshold: u32) -> bool {
        if !self.established {
            // Healthy at once; unhealthy only after threshold failures in
            // a row, so that one transient failure right after a start
            // does not make this node vote unhealthy.
            if !ok {
                self.streak += 1;
                if self.streak < threshold.max(1) {
                    return false;
                }
            }
            self.established = true;
            self.healthy = ok;
            self.streak = 0;
            return true;
        }
        if ok == self.healthy {
            self.streak = 0;
            return false;
        }
        self.streak += 1;
        if self.streak < threshold.max(1) {
            return false;
        }
        self.healthy = ok;
        self.streak = 0;
        true
    }
}

/// The views to report, shared by the runner and the reporter.
#[derive(Default)]
struct Views {
    /// Each check's latest view, with the check's interval in seconds.
    all: HashMap<Box<str>, (pb::HealthResult, u64)>,
    /// Views the control plane has not been sent since they changed.
    dirty: HashSet<Box<str>>,
}

impl Views {
    /// Takes a check's latest view (of a check run every interval
    /// seconds); changed (or a first view) is reported with the next
    /// report.
    fn put(&mut self, r: pb::HealthResult, interval: u64, changed: bool) {
        let id: Box<str> = r.check_id.as_str().into();
        let first = self.all.insert(id.clone(), (r, interval)).is_none();
        if changed || first {
            self.dirty.insert(id);
        }
    }

    fn retain(&mut self, keep: impl Fn(&str) -> bool) {
        self.all.retain(|id, _| keep(id));
        self.dirty.retain(|id| keep(id));
    }

    /// The views to send at unix time now: the changed ones, or with full
    /// all of them. A view whose last result is older than two intervals
    /// (its check could not run, say for want of a slot) is not sent, so
    /// that it ages out at the control plane instead of looking fresh.
    fn take(&mut self, full: bool, now: u64) -> Vec<pb::HealthResult> {
        let dirty = std::mem::take(&mut self.dirty);
        let fresh = |(r, interval): &(pb::HealthResult, u64)| {
            r.checked_at.saturating_add(2 * interval) >= now
        };
        let mut out: Vec<pb::HealthResult> = if full {
            // Changed views that are stale now stay to be sent, as below.
            for id in dirty {
                if self.all.get(&id).is_some_and(|v| !fresh(v)) {
                    self.dirty.insert(id);
                }
            }
            self.all
                .values()
                .filter(|v| fresh(v))
                .map(|v| v.0.clone())
                .collect()
        } else {
            let mut out = Vec::new();
            for id in dirty {
                match self.all.get(&id) {
                    Some(v) if fresh(v) => out.push(v.0.clone()),
                    // Stale now (the check could not run for a while):
                    // not sent, but still to be, so that a flip is not
                    // delayed until the next full report.
                    Some(_) => {
                        self.dirty.insert(id);
                    }
                    None => {}
                }
            }
            out
        };
        out.sort_by(|a, b| a.check_id.cmp(&b.check_id));
        out
    }

    /// Marks views whose report failed to be sent again.
    fn retry(&mut self, sent: &[pb::HealthResult]) {
        for r in sent {
            if let Some((id, _)) = self.all.get_key_value(r.check_id.as_str()) {
                self.dirty.insert(id.clone());
            }
        }
    }
}

fn lock(views: &Mutex<Views>) -> std::sync::MutexGuard<'_, Views> {
    views.lock().unwrap_or_else(|e| e.into_inner())
}

/// A check the runner has.
struct Entry {
    check: Check,
    view: View,
    /// When it runs next.
    next: Instant,
    /// Changes when the probe does: results of an earlier probe are dropped.
    generation: u64,
}

/// One finished check.
struct Done {
    id: Box<str>,
    generation: u64,
    outcome: Outcome,
    checked_at: u64,
}

/// How many checks may run at once: MAX_IN_FLIGHT, or an eighth of the
/// open-file limit if that is less (the server raises the soft limit to
/// the hard one before the checks start; TCP clients may take half).
fn in_flight_limit() -> usize {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: lim is a valid rlimit the kernel fills.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        return MIN_IN_FLIGHT;
    }
    let files = usize::try_from(lim.rlim_cur).unwrap_or(usize::MAX);
    (files / 8).clamp(MIN_IN_FLIGHT, MAX_IN_FLIGHT)
}

/// Runs the checks: each every interval (a little jittered), at most
/// max_in_flight at once.
struct Runner {
    max_in_flight: usize,
    /// The shortest interval, in seconds (MIN_INTERVAL but in tests).
    min_interval: u32,
    prober: Prober,
    views: Arc<Mutex<Views>>,
    entries: HashMap<Box<str>, Entry>,
    /// When each entry runs next, the soonest first: (next, generation,
    /// id). An item whose entry is gone or has another next or generation
    /// is stale and skipped when it comes up.
    queue: BinaryHeap<Reverse<(Instant, u64, Box<str>)>>,
    tasks: JoinSet<Done>,
    generation: u64,
}

/// d stretched or shrunk by up to a tenth, so that checks that started
/// together drift apart.
fn jittered(d: Duration) -> Duration {
    let tenth = d.as_millis() as u64 / 10;
    let off = random() % (2 * tenth + 1);
    d - Duration::from_millis(tenth) + Duration::from_millis(off)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl Runner {
    fn new(prober: Prober, views: Arc<Mutex<Views>>, min_interval: u32) -> Runner {
        Runner {
            max_in_flight: in_flight_limit(),
            min_interval,
            prober,
            views,
            entries: HashMap::new(),
            queue: BinaryHeap::new(),
            tasks: JoinSet::new(),
            generation: 0,
        }
    }

    /// Queues the entry id at its next.
    fn schedule(&mut self, id: &str) {
        if let Some((id, e)) = self.entries.get_key_value(id) {
            self.queue.push(Reverse((e.next, e.generation, id.clone())));
        }
    }

    /// Whether a queue item is the entry's current one.
    fn current(&self, (next, generation, id): &(Instant, u64, Box<str>)) -> bool {
        self.entries
            .get(id)
            .is_some_and(|e| e.next == *next && e.generation == *generation)
    }

    /// Takes the checks to run: new ones first run within
    /// FIRST_RUN_SPREAD, changed ones keep their view unless what they
    /// probe changed, the others go.
    fn set(&mut self, checks: &[pb::HealthCheck], now: Instant) {
        let mut keep: HashSet<Box<str>> = HashSet::new();
        let mut moved: Vec<Box<str>> = Vec::new();
        for c in checks {
            let check = match Check::from_proto(c, self.min_interval) {
                Ok(c) => c,
                Err(e) => {
                    warn!(check = %c.id, err = %e, "Health check not run");
                    continue;
                }
            };
            keep.insert(check.id.clone());
            let first = now + first_delay(check.interval);
            match self.entries.get_mut(&check.id) {
                Some(e) if e.check.probe != check.probe => {
                    self.generation += 1;
                    e.generation = self.generation;
                    e.view = View::default();
                    e.next = first;
                    let id = check.id.clone();
                    e.check = check;
                    lock(&self.views).retain(|v| *v != *id);
                    moved.push(id);
                }
                Some(e) => {
                    let next = e.next.min(now + check.interval);
                    if next != e.next {
                        e.next = next;
                        moved.push(check.id.clone());
                    }
                    e.check = check;
                }
                None => {
                    self.generation += 1;
                    moved.push(check.id.clone());
                    self.entries.insert(
                        check.id.clone(),
                        Entry {
                            check,
                            view: View::default(),
                            next: first,
                            generation: self.generation,
                        },
                    );
                }
            }
        }
        self.entries.retain(|id, _| keep.contains(id));
        lock(&self.views).retain(|id| keep.contains(id));
        for id in moved {
            self.schedule(&id);
        }
        // Stale items of removed or moved entries go when they come up;
        // rebuilt when they are most of the queue.
        if self.queue.len() > 2 * self.entries.len() + 64 {
            let queue = std::mem::take(&mut self.queue);
            self.queue = queue.into_iter().filter(|i| self.current(&i.0)).collect();
        }
    }

    /// Starts the checks that are due, the longest due first, while there
    /// are slots.
    fn start_due(&mut self, now: Instant) {
        while self.tasks.len() < self.max_in_flight {
            match self.queue.peek() {
                Some(Reverse((next, _, _))) if *next <= now => {}
                _ => return,
            }
            let Some(Reverse(item)) = self.queue.pop() else {
                return;
            };
            if !self.current(&item) {
                continue;
            }
            let Some(e) = self.entries.get_mut(&item.2) else {
                continue;
            };
            // The timeout is at most the interval: a run ends before the
            // next one is due.
            e.next = now + jittered(e.check.interval);
            let prober = self.prober.clone();
            let probe = e.check.probe.clone();
            let (id, generation, timeout) = (e.check.id.clone(), e.generation, e.check.timeout);
            self.queue.push(Reverse((e.next, generation, id.clone())));
            self.tasks.spawn(async move {
                let outcome = prober.check(&probe, timeout).await;
                Done {
                    id,
                    generation,
                    outcome,
                    checked_at: unix_now(),
                }
            });
        }
    }

    /// When the next check is due; None while every slot is taken.
    fn wake(&mut self) -> Option<Instant> {
        if self.tasks.len() >= self.max_in_flight {
            return None;
        }
        while let Some(Reverse(item)) = self.queue.peek() {
            if self.current(item) {
                return Some(item.0);
            }
            self.queue.pop();
        }
        None
    }

    /// Takes a finished check into its view.
    fn finish(&mut self, d: Done) {
        let Some(e) = self.entries.get_mut(&d.id) else {
            return;
        };
        if e.generation != d.generation {
            return;
        }
        let ok = d.outcome.error.is_none();
        let changed = e.view.record(ok, e.check.threshold);
        if changed {
            info!(check = %d.id, healthy = e.view.healthy, err = d.outcome.error.as_deref().unwrap_or(""), "Health check view changed");
        } else {
            debug!(check = %d.id, ok, err = d.outcome.error.as_deref().unwrap_or(""), latency = ?d.outcome.latency, "Health check ran");
        }
        if !e.view.established {
            return;
        }
        let r = pb::HealthResult {
            check_id: d.id.to_string(),
            healthy: e.view.healthy,
            checked_at: d.checked_at,
            error: d.outcome.error.unwrap_or_default(),
            latency_ms: d.outcome.latency.as_millis().min(u32::MAX as u128) as u32,
        };
        lock(&self.views).put(r, e.check.interval.as_secs(), changed);
    }
}

/// When a new check first runs: spread over FIRST_RUN_SPREAD (or its
/// interval, if shorter).
fn first_delay(interval: Duration) -> Duration {
    let span = interval.min(FIRST_RUN_SPREAD).as_millis() as u64;
    Duration::from_millis(random() % span.max(1))
}

/// Runs the checks from health and reports the views to the control plane,
/// until stop.
pub async fn run(
    health: Arc<Health>,
    prober: Prober,
    min_interval: u32,
    cp: ControlPlaneServiceClient<Channel>,
    node_id: String,
    mut stop: watch::Receiver<bool>,
) {
    let views = Arc::new(Mutex::new(Views::default()));
    let _reporter = AbortOnDrop(tokio::spawn(report(cp, node_id, views.clone())));
    let mut runner = Runner::new(prober, views, min_interval);
    let mut checks = health.checks.subscribe();
    let initial = checks.borrow_and_update().clone();
    runner.set(&initial, Instant::now());
    loop {
        let now = Instant::now();
        runner.start_due(now);
        let wake = runner
            .wake()
            .unwrap_or(now + Duration::from_secs(3600))
            .max(now);
        tokio::select! {
            _ = stop.changed() => return,
            r = checks.changed() => {
                if r.is_err() {
                    return;
                }
                let c = checks.borrow_and_update().clone();
                runner.set(&c, Instant::now());
            }
            Some(done) = runner.tasks.join_next(), if !runner.tasks.is_empty() => {
                if let Ok(d) = done {
                    runner.finish(d);
                }
            }
            _ = tokio::time::sleep_until(wake.into()) => {}
        }
    }
}

/// Sends the views (ReportHealth): those that changed every REPORT_EVERY,
/// all of them every FULL_REPORT_EVERY reports. Views a report failed to
/// carry go with the next one. A control plane without ReportHealth yet is
/// logged once.
async fn report(
    mut cp: ControlPlaneServiceClient<Channel>,
    node_id: String,
    views: Arc<Mutex<Views>>,
) {
    let mut tick =
        tokio::time::interval_at(tokio::time::Instant::now() + REPORT_EVERY, REPORT_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let (mut n, mut unimplemented, mut failing) = (0u64, false, 0u64);
    loop {
        tick.tick().await;
        n += 1;
        let results = lock(&views).take(n % FULL_REPORT_EVERY == 0, unix_now());
        if results.is_empty() {
            continue;
        }
        let mut err = None;
        for chunk in results.chunks(REPORT_BATCH) {
            let req = pb::HealthReport {
                node_id: node_id.clone(),
                results: chunk.to_vec(),
            };
            match tokio::time::timeout(CALL_TIMEOUT, cp.report_health(req)).await {
                Ok(Ok(_)) => {}
                Ok(Err(e)) if e.code() == tonic::Code::Unimplemented => {
                    if !std::mem::replace(&mut unimplemented, true) {
                        warn!(node_id = %node_id, "The control plane does not take health reports yet; retrying (logged once)");
                    }
                    err = Some(e.to_string());
                    break;
                }
                Ok(Err(e)) => {
                    err = Some(e.to_string());
                    break;
                }
                Err(_) => {
                    err = Some("timeout".into());
                    break;
                }
            }
        }
        match err {
            None => {
                if std::mem::take(&mut failing) > 0 {
                    info!(node_id = %node_id, "Health reports sent again");
                }
                debug!(node_id = %node_id, results = results.len(), "Sent health report");
            }
            Some(e) => {
                lock(&views).retry(&results);
                failing += 1;
                if failing == 1 && !unimplemented {
                    warn!(node_id = %node_id, err = %e, "Health report failed; retrying");
                } else {
                    debug!(node_id = %node_id, err = %e, failing, "Health report failed");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(weight: u32, check: Option<&str>) -> Member {
        Member {
            weight,
            check: check.map(Into::into),
        }
    }

    fn down(ids: &[&str]) -> HashSet<Box<str>> {
        ids.iter().map(|&s| s.into()).collect()
    }

    #[test]
    fn view_flips_after_threshold_in_a_row() {
        // No view before the first result. A first success sets it
        // healthy at once; unhealthy takes threshold failures in a row,
        // and a success among them makes it healthy.
        let mut v = View::default();
        assert!(!v.established);
        assert!(!v.record(false, 3));
        assert!(!v.record(false, 3));
        assert!(!v.established);
        assert!(v.record(false, 3));
        assert!(v.established && !v.healthy);
        let mut v = View::default();
        assert!(!v.record(false, 3));
        assert!(v.record(true, 3));
        assert!(v.established && v.healthy);
        let mut v = View::default();
        assert!(v.record(false, 1), "threshold 1: at once");
        assert!(!v.healthy);
        let mut v = View::default();
        assert!(v.record(true, 3));
        assert!(v.healthy);
        // Two failures, then a success: the streak starts over.
        assert!(!v.record(false, 3));
        assert!(!v.record(false, 3));
        assert!(!v.record(true, 3));
        assert!(!v.record(false, 3));
        assert!(!v.record(false, 3));
        assert!(v.record(false, 3));
        assert!(!v.healthy);
        // More failures change nothing; back after three successes.
        assert!(!v.record(false, 3));
        assert!(!v.record(true, 3));
        assert!(!v.record(true, 3));
        assert!(v.record(true, 3));
        assert!(v.healthy);
        // Threshold 1 (and 0, taken as 1) flips at once.
        assert!(v.record(false, 1));
        assert!(v.record(true, 0));
    }

    #[test]
    fn unhealthy_members_left_out() {
        let ms = [m(0, Some("a")), m(0, Some("b")), m(0, None)];
        let none = down(&[]);
        assert_eq!(choose(&ms, &none, || unreachable!()), Choice::All);
        // A check without a decision is healthy.
        assert_eq!(choose(&ms, &down(&["x"]), || 0), Choice::All);
        let c = choose(&ms, &down(&["a"]), || 0);
        assert_eq!(c, Choice::Healthy);
        let picked: Vec<usize> = (0..3)
            .filter(|&i| c.answers(i, &ms, &down(&["a"])))
            .collect();
        assert_eq!(picked, [1, 2]);
    }

    #[test]
    fn all_unhealthy_fails_open() {
        let ms = [m(0, Some("a")), m(0, Some("b"))];
        assert_eq!(choose(&ms, &down(&["a", "b"]), || 0), Choice::All);
        // Weighted: one of all of them, by weight.
        let ms = [m(1, Some("a")), m(3, Some("b"))];
        let u = down(&["a", "b"]);
        let mut n = [0; 2];
        for i in 0..400 {
            match choose(&ms, &u, || i) {
                Choice::One(j) => n[j] += 1,
                c => panic!("{c:?}"),
            }
        }
        assert_eq!(n, [100, 300]);
    }

    #[test]
    fn weighted_pick_follows_the_weights() {
        let ms = [m(1, None), m(3, None)];
        let none = down(&[]);
        let mut n = [0u32; 2];
        for _ in 0..4000 {
            match choose(&ms, &none, random) {
                Choice::One(j) => n[j] += 1,
                c => panic!("{c:?}"),
            }
        }
        // 1000 and 3000 expected; the standard deviation is about 27.
        assert!((850..=1150).contains(&n[0]), "{n:?}");
        assert_eq!(n[0] + n[1], 4000);

        // An unhealthy member is never picked.
        let ms = [m(5, Some("a")), m(1, None), m(1, None)];
        for i in 0..100 {
            assert_ne!(choose(&ms, &down(&["a"]), || i), Choice::One(0));
        }
    }

    #[test]
    fn weight_zero_only_when_no_weighted_candidate() {
        let ms = [m(0, None), m(2, Some("a")), m(0, None)];
        for i in 0..50 {
            assert_eq!(choose(&ms, &down(&[]), || i), Choice::One(1));
        }
        // The weighted one is down: the others, evenly.
        let mut n = [0; 3];
        for i in 0..100 {
            match choose(&ms, &down(&["a"]), || i) {
                Choice::One(j) => n[j] += 1,
                c => panic!("{c:?}"),
            }
        }
        assert_eq!(n, [50, 0, 50]);
    }

    fn hc(kind: &str, target: &str) -> pb::HealthCheck {
        pb::HealthCheck {
            id: "c1".into(),
            kind: kind.into(),
            target: target.into(),
            interval: 30,
            timeout: 5,
            threshold: 2,
            ..Default::default()
        }
    }

    fn check(c: &pb::HealthCheck) -> Result<Check, String> {
        Check::from_proto(c, MIN_INTERVAL)
    }

    #[test]
    fn checks_parse() {
        let c = check(&hc("https", "HTTPS://Example.com/health?x=1#frag")).unwrap();
        assert_eq!(
            c.probe,
            Probe {
                kind: Kind::Https,
                host: "Example.com".into(),
                port: 443,
                path: "/health?x=1".into(),
                expect_status: 0,
                expect_body: String::new(),
            }
        );
        assert_eq!(c.probe.host_header(), "Example.com");
        let c = check(&hc("http", "http://[2001:db8::1]:8080")).unwrap();
        assert_eq!(
            (c.probe.host.as_str(), c.probe.port, c.probe.path.as_str()),
            ("2001:db8::1", 8080, "/")
        );
        assert_eq!(c.probe.host_header(), "[2001:db8::1]:8080");
        let c = check(&hc("tcp", "db.example.net:5432")).unwrap();
        assert_eq!(
            (c.probe.host.as_str(), c.probe.port),
            ("db.example.net", 5432)
        );
        // Limits: interval at least 30 s, timeout within it, threshold 1.
        let c = check(&pb::HealthCheck {
            interval: 5,
            timeout: 99,
            threshold: 0,
            ..hc("tcp", "192.0.2.1:22")
        })
        .unwrap();
        assert_eq!(
            (c.interval, c.timeout, c.threshold),
            (Duration::from_secs(30), Duration::from_secs(30), 1)
        );
        // A lowered minimum (tests), never below 1 s.
        let short = |interval, min| {
            let c = pb::HealthCheck {
                interval,
                ..hc("tcp", "192.0.2.1:22")
            };
            Check::from_proto(&c, min).unwrap().interval.as_secs()
        };
        assert_eq!((short(1, 1), short(5, 1), short(0, 0)), (1, 5, 1));

        for (kind, target) in [
            ("ftp", "ftp://example.com"),
            ("http", "https://example.com"),
            ("http", "http://user:pw@example.com/"),
            ("http", "http://exa mple.com/"),
            ("http", "http://example.com/a b"),
            ("http", "http://example.com:0/"),
            ("http", "http://:80/"),
            ("tcp", "example.com"),
            ("tcp", "2001:db8::1:22"),
            ("tcp", "[2001:db8::1]"),
        ] {
            assert!(check(&hc(kind, target)).is_err(), "{kind} {target}");
        }
        assert!(
            check(&pb::HealthCheck {
                expect_status: 1000,
                ..hc("http", "http://example.com/")
            })
            .is_err()
        );
    }

    #[test]
    fn public_addresses() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.20.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "192.0.2.1",
            "::1",
            "::",
            "fd00::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
        ] {
            assert!(!is_global(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["1.1.1.1", "8.8.8.8", "2620:fe::fe", "::ffff:1.1.1.1"] {
            assert!(is_global(ip.parse().unwrap()), "{ip}");
        }
    }

    /// A one-shot HTTP server on 127.0.0.1 that answers every connection
    /// with response (none: reads and never answers); its port.
    async fn server(response: Option<&'static str>) -> (u16, tokio::task::JoinHandle<Vec<u8>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let h = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 1024];
            while !req.ends_with(b"\r\n\r\n") {
                let n = s.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&buf[..n]);
            }
            match response {
                Some(r) => {
                    s.write_all(r.as_bytes()).await.unwrap();
                    let _ = s.shutdown().await;
                }
                None => tokio::time::sleep(Duration::from_secs(30)).await,
            }
            req
        });
        (port, h)
    }

    fn probe(kind: Kind, port: u16) -> Probe {
        Probe {
            kind,
            host: "127.0.0.1".into(),
            port,
            path: "/health".into(),
            expect_status: 0,
            expect_body: String::new(),
        }
    }

    const T: Duration = Duration::from_secs(5);

    #[tokio::test]
    async fn private_targets_refused_unless_allowed() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let strict = Prober::new(false).unwrap();
        for host in ["127.0.0.1", "localhost", "::1"] {
            let p = Probe {
                host: host.into(),
                ..probe(Kind::Tcp, port)
            };
            assert_eq!(
                strict.check(&p, T).await.error.as_deref(),
                Some("target not public"),
                "{host}"
            );
        }
        let open = Prober::new(true).unwrap();
        assert_eq!(open.check(&probe(Kind::Tcp, port), T).await.error, None);
        // Refused once nothing listens.
        drop(l);
        let e = open.check(&probe(Kind::Tcp, port), T).await.error.unwrap();
        assert!(e.contains("connect"), "{e}");
    }

    #[tokio::test]
    async fn http_status_and_body() {
        let prober = Prober::new(true).unwrap();
        let ok = "HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\nall is fine!";
        let (port, h) = server(Some(ok)).await;
        assert_eq!(prober.check(&probe(Kind::Http, port), T).await.error, None);
        let req = String::from_utf8(h.await.unwrap()).unwrap();
        assert!(req.starts_with("GET /health HTTP/1.1\r\n"), "{req}");
        assert!(
            req.contains(&format!("host: 127.0.0.1:{port}\r\n")),
            "{req}"
        );
        assert!(req.contains("user-agent: miggidns-health/"), "{req}");

        // The body holds the text, or does not.
        for (text, want) in [
            ("is fine", None),
            ("broken", Some("body does not contain the expected text")),
        ] {
            let (port, _) = server(Some(ok)).await;
            let p = Probe {
                expect_body: text.into(),
                ..probe(Kind::Http, port)
            };
            assert_eq!(prober.check(&p, T).await.error.as_deref(), want, "{text}");
        }
        // Chunked, too.
        let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nall \r\n8\r\nis fine!\r\n0\r\n\r\n";
        let (port, _) = server(Some(chunked)).await;
        let p = Probe {
            expect_body: "all is fine".into(),
            ..probe(Kind::Http, port)
        };
        assert_eq!(prober.check(&p, T).await.error, None);

        // A redirect is healthy for any 2xx/3xx and not followed; other
        // statuses as expected.
        let redirect =
            "HTTP/1.1 302 Found\r\nLocation: http://192.0.2.1/\r\nContent-Length: 0\r\n\r\n";
        for (expect, want) in [(0, None), (302, None), (200, Some("status 302"))] {
            let (port, _) = server(Some(redirect)).await;
            let p = Probe {
                expect_status: expect,
                ..probe(Kind::Http, port)
            };
            assert_eq!(prober.check(&p, T).await.error.as_deref(), want, "{expect}");
        }
        let (port, _) = server(Some(
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n",
        ))
        .await;
        assert_eq!(
            prober
                .check(&probe(Kind::Http, port), T)
                .await
                .error
                .as_deref(),
            Some("status 503")
        );
    }

    /// With every lookup slot taken, a check of a name waits (within its
    /// timeout); one of an IP literal needs no slot.
    #[tokio::test]
    async fn name_lookups_are_capped() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let prober = Prober::new(true).unwrap();
        let held = prober
            .resolvers
            .clone()
            .acquire_many_owned(MAX_RESOLVING as u32)
            .await
            .unwrap();
        let name = Probe {
            host: "localhost".into(),
            ..probe(Kind::Tcp, port)
        };
        let o = prober.check(&name, Duration::from_secs(1)).await;
        assert_eq!(o.error.as_deref(), Some("timeout after 1s"));
        assert_eq!(prober.check(&probe(Kind::Tcp, port), T).await.error, None);
        drop(held);
        // Resolved now (localhost may come first as ::1, where nothing
        // listens).
        let e = prober.check(&name, T).await.error;
        assert!(
            e.as_deref().is_none_or(|e| e.starts_with("connect")),
            "{e:?}"
        );
        assert_eq!(prober.resolvers.available_permits(), MAX_RESOLVING);
    }

    #[tokio::test]
    async fn http_timeout() {
        let prober = Prober::new(true).unwrap();
        let (port, h) = server(None).await;
        let o = prober
            .check(&probe(Kind::Http, port), Duration::from_secs(1))
            .await;
        assert_eq!(o.error.as_deref(), Some("timeout after 1s"));
        assert!(o.latency >= Duration::from_secs(1));
        h.abort();
    }

    #[tokio::test]
    async fn https_verifies_the_certificate() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let der = cert.cert.der().clone();
        let key =
            rustls::pki_types::PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();
        let server_cfg = rustls::ServerConfig::builder_with_provider(crate::identity::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![der.clone()], key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = l.accept().await else { return };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut s) = acceptor.accept(s).await else {
                        return;
                    };
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                    let _ = s.shutdown().await;
                });
            }
        });
        let mut roots = rustls::RootCertStore::empty();
        roots.add(der).unwrap();
        let trusting = Prober::with_roots(true, roots).unwrap();
        let p = Probe {
            expect_body: "ok".into(),
            ..probe(Kind::Https, port)
        };
        assert_eq!(trusting.check(&p, T).await.error, None);
        // Not signed by a webpki root.
        let e = Prober::new(true).unwrap().check(&p, T).await.error.unwrap();
        assert!(e.starts_with("TLS:"), "{e}");
    }

    const T0: u64 = 1_800_000_000;

    #[test]
    fn runner_reports_first_and_changed_views() {
        let views = Arc::new(Mutex::new(Views::default()));
        let mut r = Runner::new(Prober::new(true).unwrap(), views.clone(), MIN_INTERVAL);
        let now = Instant::now();
        let checks = vec![
            pb::HealthCheck {
                id: "a".into(),
                threshold: 2,
                ..hc("tcp", "192.0.2.1:80")
            },
            pb::HealthCheck {
                id: "bad".into(),
                ..hc("smtp", "x")
            },
        ];
        r.set(&checks, now);
        assert_eq!(r.entries.len(), 1);
        assert!(r.entries["a"].next < now + FIRST_RUN_SPREAD + Duration::from_millis(1));
        let generation = r.entries["a"].generation;
        let done = |ok: bool, generation| Done {
            id: "a".into(),
            generation,
            outcome: Outcome {
                error: (!ok).then(|| "down".to_string()),
                latency: Duration::from_millis(7),
            },
            checked_at: T0,
        };
        let take = |full| views.lock().unwrap().take(full, T0 + 1);
        // Nothing before the first result.
        assert!(take(true).is_empty());
        // One failure (threshold 2) is no view yet; the second sets it
        // unhealthy, and it is reported.
        r.finish(done(false, generation));
        assert!(take(true).is_empty());
        r.finish(done(false, generation));
        let sent = take(false);
        assert_eq!(sent.len(), 1);
        assert_eq!(
            sent[0],
            pb::HealthResult {
                check_id: "a".into(),
                healthy: false,
                checked_at: T0,
                error: "down".into(),
                latency_ms: 7,
            }
        );
        // One success is below the threshold of 2; the second flips it.
        r.finish(done(true, generation));
        assert!(take(false).is_empty());
        r.finish(done(true, generation));
        let sent = take(false);
        assert_eq!((sent.len(), sent[0].healthy), (1, true));
        // Unchanged: only in the full report; a failed one goes again.
        r.finish(done(true, generation));
        assert!(take(false).is_empty());
        let all = take(true);
        assert_eq!(all.len(), 1);
        views.lock().unwrap().retry(&all);
        assert_eq!(take(false).len(), 1);
        // Two intervals (30 s) after its last result a view is no longer
        // sent, not even when it changed.
        let at = |now| views.lock().unwrap().take(true, now).len();
        assert_eq!((at(T0 + 60), at(T0 + 61)), (1, 0));
        views.lock().unwrap().retry(&all);
        assert!(views.lock().unwrap().take(false, T0 + 61).is_empty());
        // ... but it stays to be sent once the check has run again.
        assert_eq!(views.lock().unwrap().take(false, T0 + 1).len(), 1);
        // So does a full report it is too stale for.
        views.lock().unwrap().retry(&all);
        assert_eq!(at(T0 + 61), 0);
        assert_eq!(views.lock().unwrap().take(false, T0 + 1).len(), 1);
        assert!(views.lock().unwrap().take(false, T0 + 1).is_empty());
        // A changed target starts over and drops results of the old one.
        r.set(
            &[pb::HealthCheck {
                id: "a".into(),
                ..hc("tcp", "192.0.2.2:80")
            }],
            now,
        );
        assert!(take(true).is_empty());
        r.finish(done(false, generation));
        assert!(take(true).is_empty());
        assert!(!r.entries["a"].view.established);
        // Removed checks go with their views.
        r.finish(done(true, r.entries["a"].generation));
        assert_eq!(take(true).len(), 1);
        r.set(&[], now);
        assert!(r.entries.is_empty());
        assert!(take(true).is_empty());
    }

    #[tokio::test]
    async fn runner_starts_the_longest_due_first() {
        let views = Arc::new(Mutex::new(Views::default()));
        let mut r = Runner::new(Prober::new(true).unwrap(), views, MIN_INTERVAL);
        r.max_in_flight = 2;
        let now = Instant::now();
        let check = |id: &str, port: u16| pb::HealthCheck {
            id: id.into(),
            timeout: 1,
            ..hc("tcp", &format!("192.0.2.1:{port}"))
        };
        r.set(&[check("a", 1), check("b", 2), check("c", 3)], now);
        let next = |r: &Runner, id: &str| r.entries[id].next;
        let mut order: Vec<&str> = vec!["a", "b", "c"];
        order.sort_by_key(|id| next(&r, id));
        assert_eq!(r.wake(), Some(next(&r, order[0])));
        // Nothing is due yet.
        r.start_due(now);
        assert!(r.tasks.is_empty());
        // All are due: the two longest due start, the slots are full.
        let later = now + FIRST_RUN_SPREAD;
        r.start_due(later);
        assert_eq!(r.tasks.len(), 2);
        assert!(next(&r, order[0]) > later && next(&r, order[1]) > later);
        assert!(next(&r, order[2]) <= later);
        assert_eq!(r.wake(), None);
        // A changed target moves the entry; its old queue item is skipped.
        r.tasks.abort_all();
        while r.tasks.join_next().await.is_some() {}
        r.set(
            &[check("a", 11), check("b", 2), check("c", 3)],
            later + Duration::from_secs(1),
        );
        let soonest = ["a", "b", "c"].map(|id| next(&r, id)).into_iter().min();
        assert_eq!(r.wake(), soonest);
        r.start_due(later + Duration::from_secs(100));
        assert_eq!(r.tasks.len(), 2);
        // Removed entries leave only stale items, which wake drops.
        r.tasks.abort_all();
        while r.tasks.join_next().await.is_some() {}
        r.set(&[], later);
        assert_eq!(r.wake(), None);
        assert!(r.queue.is_empty());
    }

    #[test]
    fn in_flight_limit_is_high_but_bounded() {
        let n = in_flight_limit();
        assert!((MIN_IN_FLIGHT..=MAX_IN_FLIGHT).contains(&n), "{n}");
    }
}
