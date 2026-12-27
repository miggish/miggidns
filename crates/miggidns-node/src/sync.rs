//! Keeps the zone database and the index in step with the control plane,
//! and renews the node certificate.

use crate::{
    db::{self, Applier, Position, Touched},
    engine::Engine,
    identity::{self, Identity, Store},
    pb,
    pb::control_plane_service_client::ControlPlaneServiceClient,
    stats::Stats,
    zone::Index,
};
use hyper_util::rt::TokioIo;
use prost::Message;
use std::{
    error::Error as _,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::watch;
use tonic::transport::{Channel, Endpoint, Uri};
use tracing::{debug, error, info, warn};

/// The build, as reported to the control plane: `node 0.1.0 (76ffb7f)`.
pub fn version() -> String {
    version_static().to_string()
}

/// The build: the version and, when known, the commit the binary was built
/// from. `--version` prints it after the program name.
pub const fn version_static() -> &'static str {
    if env!("MIGGIDNS_REVISION").is_empty() {
        concat!("node ", env!("CARGO_PKG_VERSION"))
    } else {
        concat!(
            "node ",
            env!("CARGO_PKG_VERSION"),
            " (",
            env!("MIGGIDNS_REVISION"),
            ")"
        )
    }
}

/// A host and port from an https management URL (https://host:port).
pub fn parse_url(url: &str) -> Result<(String, u16), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or(format!("management url {url:?}: scheme must be https"))?;
    let (hostport, path) = rest.split_once('/').map_or((rest, ""), |(h, p)| (h, p));
    if !path.is_empty() {
        return Err(format!(
            "management url {url:?} has a path; the mTLS endpoint is https://host:port"
        ));
    }
    let (host, port) = if let Some(v6) = hostport.strip_prefix('[') {
        let (h, rest) = v6
            .split_once(']')
            .ok_or(format!("management url {url:?}: bad host"))?;
        (h.to_string(), rest.strip_prefix(':').unwrap_or(""))
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p),
            None => (hostport.to_string(), ""),
        }
    };
    if host.is_empty() {
        return Err(format!("management url {url:?} has no host"));
    }
    let port = if port.is_empty() {
        443
    } else {
        port.parse()
            .map_err(|_| format!("management url {url:?}: bad port"))?
    };
    Ok((host, port))
}

/// A lazily connecting channel to the control plane over our own TLS
/// (TLS 1.3, ALPN h2), with a keepalive: a ping after a minute of silence,
/// dead after 15s without an answer.
pub fn channel(url: &str, tls: rustls::ClientConfig) -> Result<Channel, String> {
    let (host, port) = parse_url(url)?;
    let server_name = rustls::pki_types::ServerName::try_from(host.clone())
        .map_err(|e| format!("management url host: {e}"))?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls));
    let authority = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let origin: Uri = format!("https://{authority}")
        .parse()
        .map_err(|e| format!("{e}"))?;
    let endpoint = Endpoint::from_shared(format!("http://{authority}"))
        .map_err(|e| e.to_string())?
        .origin(origin)
        .http2_keep_alive_interval(Duration::from_secs(60))
        .keep_alive_timeout(Duration::from_secs(15))
        .keep_alive_while_idle(true)
        .connect_timeout(Duration::from_secs(20));
    let svc = tower::service_fn(move |_: Uri| {
        let connector = connector.clone();
        let server_name = server_name.clone();
        let (host, port) = (host.clone(), port);
        async move {
            let tcp = tokio::net::TcpStream::connect((host.as_str(), port)).await?;
            tcp.set_nodelay(true)?;
            let tls = connector.connect(server_name, tcp).await?;
            Ok::<_, std::io::Error>(TokioIo::new(tls))
        }
    });
    Ok(endpoint.connect_with_connector_lazy(svc))
}

/// Applies updates and rebuilds the zones they touch. The database is only
/// used from here (and before the server starts).
pub struct Syncer {
    pub applier: Mutex<Applier>,
    pub engine: Arc<Engine>,
    /// The database holds changes that could not be loaded into the engine.
    /// Changed with the applier locked.
    stale: AtomicBool,
}

impl Syncer {
    pub fn new(applier: Applier, engine: Arc<Engine>) -> Syncer {
        Syncer {
            applier: Mutex::new(applier),
            engine,
            stale: AtomicBool::new(false),
        }
    }

    /// Loading from the database failed: the next rebuild loads everything.
    pub fn set_stale(&self) {
        self.stale.store(true, Ordering::Relaxed);
    }

    /// Where the next stream resumes. The control plane does not send the
    /// changes before it again, so the engine must have them: those that
    /// could not be loaded are loaded first. Blocking.
    fn position(&self) -> Result<Position, String> {
        let applier = self.applier.lock().unwrap();
        if self.stale.load(Ordering::Relaxed) {
            self.rebuild(&applier, Touched::All)?;
        }
        applier.position()
    }

    /// The zones whose key sets the updates need fetched first. Blocking.
    fn keys_needed(&self, us: &[pb::SyncUpdate]) -> Result<Vec<String>, String> {
        self.applier.lock().unwrap().keys_needed(us)
    }

    /// Writes the updates and the key sets fetched for them in one
    /// transaction, then swaps the zones they touch, each rebuilt once, into
    /// the index. When that fails for several, they go one at a time up to
    /// the one that fails: a bad change does not hold back those before it.
    /// Blocking: run off the async thread.
    fn apply(&self, us: &[pb::SyncUpdate], keys: &[pb::ZoneKeySet]) -> Outcome {
        // The lock also orders the index swaps: each builds on the last.
        let mut applier = self.applier.lock().unwrap();
        let mut out = Outcome::default();
        let touched = match applier.apply_all(us, keys) {
            Ok(a) => {
                out.applied = us.len();
                out.held = a.held;
                a.touched
            }
            Err(e) if us.len() == 1 => {
                out.err = Some(e.to_string());
                return out;
            }
            Err(_) => {
                let mut touched = Touched::Zones(Vec::new());
                for u in us {
                    match applier.apply_all(std::slice::from_ref(u), keys) {
                        Ok(a) => {
                            out.applied += 1;
                            out.held.extend(a.held);
                            touched.add(a.touched);
                        }
                        Err(e) => {
                            out.err = Some(e.to_string());
                            break;
                        }
                    }
                }
                touched
            }
        };
        if let Err(e) = self.rebuild(&applier, touched) {
            out.err.get_or_insert(e);
        }
        if us[..out.applied].iter().any(db::health_changed)
            && let Err(e) = load_health(&applier.conn, &self.engine)
        {
            self.set_stale();
            out.err.get_or_insert(e);
        }
        // Transfer keys follow the settings: fetched again when they may
        // have changed.
        if out.applied > 0 && us[..out.applied].iter().any(settings_changed) {
            self.engine.transfer_keys.refresh.notify_one();
        }
        out
    }

    /// Drops the zones whose removal the guard has held back long enough
    /// (all of them with --allow-zone-drop), and loads what could not be
    /// loaded before. Blocking.
    fn release_held(&self) -> Result<Vec<String>, String> {
        let mut applier = self.applier.lock().unwrap();
        let names = applier.release_held()?;
        if !names.is_empty() || self.stale.load(Ordering::Relaxed) {
            self.rebuild(&applier, Touched::Zones(names.clone()))?;
        }
        Ok(names)
    }

    /// Loads the touched zones into the index, or everything while the
    /// engine is stale.
    fn rebuild(&self, applier: &Applier, touched: Touched) -> Result<(), String> {
        let done = if self.stale.load(Ordering::Relaxed) {
            self.load(applier, Touched::All)
                .and_then(|()| load_health(&applier.conn, &self.engine))
        } else {
            self.load(applier, touched)
        };
        self.stale.store(done.is_err(), Ordering::Relaxed);
        done
    }

    fn load(&self, applier: &Applier, touched: Touched) -> Result<(), String> {
        let conn = &applier.conn;
        match touched {
            Touched::All => {
                let index = db::load_index(conn)?;
                self.engine.index.store(Arc::new(index));
            }
            Touched::Zones(names) if !names.is_empty() => {
                let built = db::load_zones(conn, &names)?;
                let cur = self.engine.index.load();
                let mut next = Index {
                    zones: cur.zones.clone(),
                };
                for (name, z) in built {
                    match z {
                        Some(z) => next.insert(z),
                        None => next.remove(&name),
                    }
                }
                self.engine.index.store(Arc::new(next));
            }
            Touched::Zones(_) => {}
        }
        Ok(())
    }
}

/// Loads the health checks and the decided states from the database into
/// the engine (answers) and the runner (checks).
pub fn load_health(conn: &rusqlite::Connection, engine: &Engine) -> Result<(), String> {
    let unhealthy = db::unhealthy_checks(conn)?;
    let checks = db::health_checks(conn)?;
    let before = engine.health.unhealthy();
    if **before != unhealthy {
        let mut down: Vec<&str> = unhealthy.iter().map(|s| &**s).collect();
        down.sort_unstable();
        down.truncate(10);
        info!(checks = checks.len(), unhealthy = unhealthy.len(), first = ?down, "Health check states");
    }
    drop(before);
    engine.health.set_unhealthy(unhealthy);
    if *engine.health.checks() != *checks {
        engine.health.set_checks(checks);
    }
    Ok(())
}

/// Whether an update may change which zones need a transfer key: a
/// snapshot, settings, or a zone removed.
fn settings_changed(u: &pb::SyncUpdate) -> bool {
    u.full
        || u.zones
            .iter()
            .any(|z| z.settings.is_some() || z.update_type == pb::UpdateType::Remove as i32)
}

/// What Syncer::apply did with a batch.
#[derive(Default)]
struct Outcome {
    /// How many of the updates, from the first on, are applied.
    applied: usize,
    /// Zones whose removal the guard newly holds back.
    held: Vec<String>,
    err: Option<String>,
}

/// The largest message the node takes: at least the control plane's
/// largest (10 MiB), which it splits updates well below (dns.proto).
pub const MAX_MESSAGE: usize = 16 * 1024 * 1024;
/// The most the parts of one update may add up to (dns.proto): far beyond
/// any pool today, and short of what the node's memory could not hold.
const MAX_UPDATE: usize = 256 * 1024 * 1024;
/// Updates that arrived while the last batch applied go into one
/// transaction, up to this many or this size (encoded).
const MAX_BATCH: usize = 256;
const MAX_BATCH_BYTES: usize = 32 * 1024 * 1024;
/// A stream that lived this long counts as healthy, however it ended.
const HEALTHY_AFTER: Duration = Duration::from_secs(60);
/// How often held zone removals are checked for release.
const RELEASE_EVERY: Duration = Duration::from_secs(60);

/// A control plane client that takes messages up to MAX_MESSAGE.
pub fn client(channel: Channel) -> ControlPlaneServiceClient<Channel> {
    ControlPlaneServiceClient::new(channel).max_decoding_message_size(MAX_MESSAGE)
}

/// Collects the parts of an update (dns.proto) into the whole.
#[derive(Default)]
struct Parts {
    update: Option<pb::SyncUpdate>,
    bytes: usize,
}

impl Parts {
    /// Takes the next message; answers the update it completes, with the
    /// size of its parts. Errors end the stream: the reconnect starts the
    /// update over.
    fn push(&mut self, m: pb::SyncUpdate) -> Result<Option<(pb::SyncUpdate, usize)>, String> {
        let size = m.encoded_len();
        let Some(mut u) = self.update.take() else {
            if m.continued {
                return Err("continued part without a first part".into());
            }
            if !m.more {
                return Ok(Some((m, size)));
            }
            if m.resume {
                return Err("resume marker in parts".into());
            }
            self.bytes = size;
            self.update = Some(pb::SyncUpdate { more: false, ..m });
            return Ok(None);
        };
        self.bytes += size;
        if self.bytes > MAX_UPDATE {
            return Err(format!(
                "update in parts larger than {} MiB",
                MAX_UPDATE >> 20
            ));
        }
        if m.full != u.full || m.resume {
            return Err("part does not match the update it continues".into());
        }
        let mut zones = m.zones.into_iter();
        if m.continued {
            let first = zones.next().ok_or("continued part without zones")?;
            match u.zones.last_mut() {
                Some(last) if last.name == first.name => last.records.extend(first.records),
                _ => {
                    return Err(format!(
                        "part continues zone {:?} it did not start",
                        first.name
                    ));
                }
            }
        }
        u.zones.extend(zones);
        // Checks and states come on any part; all are taken too.
        u.health_checks.extend(m.health_checks);
        u.health_states.extend(m.health_states);
        if m.more {
            self.update = Some(u);
            return Ok(None);
        }
        u.seq = m.seq;
        u.hash = m.hash;
        Ok(Some((u, std::mem::take(&mut self.bytes))))
    }
}

/// f's output if it is ready at once, without waiting.
fn ready<F: Future>(f: F) -> Option<F::Output> {
    let mut f = std::pin::pin!(f);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match f.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(v) => Some(v),
        std::task::Poll::Pending => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct SyncStatus {
    connected: bool,
    last_sync_unix: i64,
    served_zones: usize,
}

pub struct Client {
    cp: ControlPlaneServiceClient<Channel>,
    node_id: String,
    syncer: Arc<Syncer>,
    seq: Arc<AtomicU64>,
    status: Option<SyncStatus>,
    pub heartbeat: Duration,
    pub min_backoff: Duration,
    pub max_backoff: Duration,
}

/// d spread over [d/2, d], so nodes that lost the control plane together do
/// not all come back together.
fn jitter(d: Duration) -> Duration {
    let mut b = [0u8; 8];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut b);
    let half = d / 2;
    let span = half.as_nanos() as u64 + 1;
    half + Duration::from_nanos(u64::from_le_bytes(b) % span)
}

impl Client {
    pub fn new(channel: Channel, node_id: String, syncer: Arc<Syncer>) -> Client {
        Client {
            cp: client(channel),
            node_id,
            syncer,
            seq: Arc::new(AtomicU64::new(0)),
            status: None,
            heartbeat: Duration::from_secs(10),
            min_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(60),
        }
    }

    // A heartbeat can succeed while the sync stream is stalled. Only a
    // validated resume or a fully applied batch advances this timestamp.
    fn sync_status(&mut self, connected: bool) {
        let status = SyncStatus {
            connected,
            last_sync_unix: if connected {
                unix_now()
            } else {
                self.status.map_or(0, |s| s.last_sync_unix)
            },
            served_zones: self.syncer.engine.index.load().zones.len(),
        };
        if self.status != Some(status) {
            self.status = Some(status);
            info!(
                sync_connected = status.connected,
                last_sync_unix = status.last_sync_unix,
                served_zones = status.served_zones,
                "Sync status"
            );
        }
    }

    /// Syncs until stop, reconnecting with backoff. The server keeps
    /// answering from the index throughout. Heartbeats go on while the
    /// node reconnects or is stuck on an update, so that the control plane
    /// still sees it (and the position it has).
    pub async fn run(mut self, mut stop: watch::Receiver<bool>) {
        let syncer = self.syncer.clone();
        if let Ok(Ok(pos)) = tokio::task::spawn_blocking(move || syncer.position()).await {
            self.seq.store(pos.seq, Ordering::Relaxed);
        }
        self.sync_status(false);
        let _heartbeats = AbortOnDrop(tokio::spawn(heartbeats(
            self.cp.clone(),
            self.node_id.clone(),
            self.seq.clone(),
            self.heartbeat,
            self.syncer.engine.stats.clone(),
        )));
        let _release = AbortOnDrop(tokio::spawn(release_held(
            self.syncer.clone(),
            self.node_id.clone(),
        )));
        let _notices = self.syncer.engine.notifier.take_receiver().map(|rx| {
            AbortOnDrop(tokio::spawn(crate::notify::forward(
                self.cp.clone(),
                rx,
                self.node_id.clone(),
            )))
        });
        let _transfer_keys = AbortOnDrop(tokio::spawn(transfer_keys(
            self.cp.clone(),
            self.syncer.engine.clone(),
            self.node_id.clone(),
        )));
        let mut backoff = self.min_backoff;
        loop {
            info!(node_id = %self.node_id, "Connecting to management");
            let start = Instant::now();
            let mut ended = tokio::select! {
                r = self.session() => r,
                _ = stop.changed() => return,
            };
            ended.lived = start.elapsed();
            self.sync_status(false);
            if ended.healthy() {
                backoff = self.min_backoff;
            }
            let wait = jitter(backoff);
            if ended.superseded {
                warn!(node_id = %self.node_id, retry_in = ?wait, "Another connection with this node's identity took over the sync stream: is a second node running with the same identity.pem and state? Backing off");
            }
            error!(node_id = %self.node_id, err = %ended.err, retry_in = ?wait, "Sync stream ended");
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = stop.changed() => return,
            }
            backoff = (backoff * 2).min(self.max_backoff);
        }
    }

    /// One Sync stream, until it ends.
    async fn session(&mut self) -> Ended {
        let syncer = self.syncer.clone();
        let pos = match tokio::task::spawn_blocking(move || syncer.position()).await {
            Ok(Ok(p)) => p,
            Ok(Err(e)) => return Ended::failed(format!("read sync position: {e}")),
            Err(e) => return Ended::failed(e.to_string()),
        };
        self.seq.store(pos.seq, Ordering::Relaxed);
        let req = pb::SyncRequest {
            node_id: self.node_id.clone(),
            meta: Some(pb::NodeMeta {
                dns_version: version(),
                flags: None,
            }),
            last_seq: pos.seq,
            last_hash: pos.hash.clone(),
        };
        let mut stream = match self.cp.sync(req).await {
            Ok(r) => r.into_inner(),
            Err(e) => return Ended::status(false, false, e),
        };

        let mut pos = pos;
        let mut synced = false;
        let mut applied = false;
        let mut first = true;
        let mut parts = Parts::default();
        loop {
            // Waits for one whole update, then takes whatever else has
            // arrived meanwhile: under a burst of changes the node applies
            // them in batches, one transaction and one rebuild per zone each.
            let mut batch: Vec<pb::SyncUpdate> = Vec::new();
            let mut bytes = 0;
            let mut end: Option<Ended> = None;
            while batch.len() < MAX_BATCH && bytes < MAX_BATCH_BYTES {
                let msg = if batch.is_empty() {
                    stream.message().await
                } else {
                    match ready(stream.message()) {
                        Some(m) => m,
                        None => break,
                    }
                };
                match msg {
                    Ok(Some(m)) => match parts.push(m) {
                        Ok(Some((u, size))) => {
                            bytes += size;
                            batch.push(u);
                        }
                        Ok(None) => {}
                        Err(e) => {
                            end = Some(Ended::failed(e));
                            break;
                        }
                    },
                    Ok(None) => {
                        end = Some(Ended::closed());
                        break;
                    }
                    Err(e) => {
                        end = Some(Ended::status(synced, applied, e));
                        break;
                    }
                }
            }

            // In order: the resume marker, then each change one after the
            // other; a snapshot starts over.
            let mut take = Vec::with_capacity(batch.len());
            let mut at = pos.seq;
            for u in batch {
                let was_first = std::mem::replace(&mut first, false);
                if u.resume {
                    if !was_first || u.seq != pos.seq {
                        end = Some(Ended::failed(format!(
                            "unexpected resume marker at seq {} (at {})",
                            u.seq, pos.seq
                        )));
                        break;
                    }
                    synced = true;
                    self.sync_status(true);
                    info!(node_id = %self.node_id, seq = pos.seq, "Resumed");
                    continue;
                }
                if !(u.full || u.seq == 0) && u.seq != at + 1 {
                    // A change went missing; reconnecting resumes from what
                    // we have.
                    end = Some(Ended::failed(format!(
                        "change log gap: got seq {} after {at}",
                        u.seq
                    )));
                    break;
                }
                if !u.full
                    && !synced
                    && !u.zones.is_empty()
                    && !take.iter().any(|t: &pb::SyncUpdate| t.full)
                {
                    warn!(node_id = %self.node_id, "Applying update without a snapshot; changes made while disconnected are missing");
                }
                at = u.seq;
                take.push(u);
            }

            if !take.is_empty() {
                let keys = match self.fetch_keys(&take).await {
                    Ok(k) => k,
                    // Not applied: the reconnect resumes before these
                    // updates and fetches again.
                    Err(e) => {
                        return Ended::failed(format!("fetch zone keys for seq {at}: {e}"))
                            .after(synced, applied);
                    }
                };
                let summary = Summary::of(&take);
                let syncer = self.syncer.clone();
                let (take, out) = match tokio::task::spawn_blocking(move || {
                    let out = syncer.apply(&take, &keys);
                    (take, out)
                })
                .await
                {
                    Ok(r) => r,
                    Err(e) => {
                        return Ended::failed(format!("apply update: {e}")).after(synced, applied);
                    }
                };
                if !out.held.is_empty() {
                    let shown: Vec<&str> = out.held.iter().take(10).map(String::as_str).collect();
                    error!(node_id = %self.node_id, zones = out.held.len(), first = ?shown, hold = ?Duration::from_secs(db::DROP_HOLD_SECS as u64), "Holding back the removal of most of the zones this node has had for a while: they stay served until the hold is over; everything else applies. If they really were deleted, restart once with --allow-zone-drop");
                }
                if out.applied > 0 {
                    let last = &take[out.applied - 1];
                    pos = Position {
                        seq: last.seq,
                        hash: last.hash.clone(),
                    };
                    self.seq.store(pos.seq, Ordering::Relaxed);
                    applied = true;
                    let s = if out.applied == take.len() {
                        summary
                    } else {
                        Summary::of(&take[..out.applied])
                    };
                    if s.full {
                        synced = true;
                        info!(node_id = %self.node_id, zones = s.zones, records = s.records, seq = pos.seq, updates = s.updates, "Applied snapshot");
                    } else if s.updates == 1 {
                        info!(node_id = %self.node_id, zones = s.zones, records = s.records, seq = pos.seq, "Applied update");
                    } else {
                        info!(node_id = %self.node_id, zones = s.zones, records = s.records, seq = pos.seq, updates = s.updates, "Applied updates");
                    }
                }
                if let Some(e) = out.err {
                    return Ended::failed(format!("apply update: {e}")).after(synced, applied);
                }
                self.sync_status(true);
            }
            if let Some(ended) = end {
                return ended.after(synced, applied);
            }
        }
    }
}

/// What a batch of updates holds, for the log.
struct Summary {
    updates: usize,
    zones: usize,
    records: usize,
    full: bool,
}

impl Summary {
    fn of(us: &[pb::SyncUpdate]) -> Summary {
        Summary {
            updates: us.len(),
            zones: us.iter().map(|u| u.zones.len()).sum(),
            records: us
                .iter()
                .flat_map(|u| &u.zones)
                .map(|z| z.records.len())
                .sum(),
            full: us.iter().any(|u| u.full),
        }
    }
}

/// How a Sync stream ended.
#[derive(Debug, Default)]
struct Ended {
    err: String,
    /// It got as far as a snapshot or resume.
    synced: bool,
    /// It applied at least one update.
    applied: bool,
    /// The node could not go on (an update it could not apply, say), or
    /// the control plane answered with an error of its own: reconnecting
    /// at once would most likely end the same way.
    failed: bool,
    /// Another stream for this node's identity replaced it.
    superseded: bool,
    lived: Duration,
}

impl Ended {
    fn failed(err: String) -> Ended {
        Ended {
            err,
            failed: true,
            ..Ended::default()
        }
    }

    /// With what the session got done before it ended.
    fn after(mut self, synced: bool, applied: bool) -> Ended {
        self.synced |= synced;
        self.applied |= applied;
        self
    }

    fn closed() -> Ended {
        Ended {
            err: "stream closed".into(),
            ..Ended::default()
        }
    }

    /// The stream ended with e. Errors of the connection (a control plane
    /// that went away, a rotated connection) are not failures; errors the
    /// control plane or the decoder answered are.
    fn status(synced: bool, applied: bool, e: tonic::Status) -> Ended {
        use tonic::Code;
        let superseded = e.code() == Code::Aborted && e.message().contains("superseded");
        let transport = e.source().is_some()
            || matches!(
                e.code(),
                Code::Unavailable | Code::Cancelled | Code::Aborted | Code::DeadlineExceeded
            );
        Ended {
            err: e.to_string(),
            synced,
            applied,
            failed: !transport,
            superseded,
            lived: Duration::ZERO,
        }
    }

    /// Whether the stream went well enough to reconnect at the shortest
    /// backoff: it made progress, or got going and then lost its
    /// connection, or lived long. Not when it keeps failing at the same
    /// place (an update the node cannot apply), nor when another node with
    /// the same identity keeps taking the stream over: those back off up to
    /// the maximum.
    fn healthy(&self) -> bool {
        !self.superseded
            && (self.applied || (self.synced && (!self.failed || self.lived >= HEALTHY_AFTER)))
    }
}

/// Every minute, drops the zones whose removal the guard has held back
/// long enough.
async fn release_held(syncer: Arc<Syncer>, node_id: String) {
    let mut t = tokio::time::interval(RELEASE_EVERY);
    loop {
        t.tick().await;
        let s = syncer.clone();
        match tokio::task::spawn_blocking(move || s.release_held()).await {
            Ok(Ok(names)) if !names.is_empty() => {
                let shown: Vec<&str> = names.iter().take(10).map(String::as_str).collect();
                error!(node_id = %node_id, zones = names.len(), served_zones = syncer.engine.index.load().zones.len(), first = ?shown, "Removed zones whose removal was held back");
            }
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                error!(node_id = %node_id, err = %e, "Releasing held zone removals failed")
            }
            Err(e) => error!(node_id = %node_id, err = %e, "Releasing held zone removals failed"),
        }
    }
}

impl Client {
    /// The key sets the updates name that the node does not have yet, from
    /// the control plane.
    async fn fetch_keys(&mut self, us: &[pb::SyncUpdate]) -> Result<Vec<pb::ZoneKeySet>, String> {
        let syncer = self.syncer.clone();
        // Only the zones and their key references: the records stay here.
        let refs: Vec<pb::SyncUpdate> = us
            .iter()
            .map(|u| pb::SyncUpdate {
                full: u.full,
                zones: u
                    .zones
                    .iter()
                    .map(|z| pb::Zone {
                        update_type: z.update_type,
                        name: z.name.clone(),
                        keys: z.keys,
                        ..pb::Zone::default()
                    })
                    .collect(),
                ..pb::SyncUpdate::default()
            })
            .collect();
        let needed = tokio::task::spawn_blocking(move || syncer.keys_needed(&refs))
            .await
            .map_err(|e| e.to_string())??;
        let mut sets = Vec::new();
        for chunk in needed.chunks(KEYS_BATCH) {
            let req = pb::ZoneKeysRequest {
                zones: chunk.to_vec(),
            };
            let resp = tokio::time::timeout(Duration::from_secs(30), self.cp.get_zone_keys(req))
                .await
                .map_err(|_| "timeout".to_string())?
                .map_err(|e| e.to_string())?
                .into_inner();
            sets.extend(resp.sets);
        }
        if !needed.is_empty() {
            let signed = sets.iter().filter(|s| s.zsk.is_some()).count();
            info!(node_id = %self.node_id, zones = needed.len(), sets = sets.len(), signed, "Fetched zone keys");
        }
        Ok(sets)
    }
}

/// Zones per GetZoneKeys and GetTransferKeys call.
const KEYS_BATCH: usize = 200;
/// How often the transfer keys are fetched again without a reason (a key
/// rotated in the control plane keeps its name); after a failure, sooner.
const TRANSFER_KEYS_EVERY: Duration = Duration::from_secs(600);
const TRANSFER_KEYS_RETRY: Duration = Duration::from_secs(60);

/// Keeps the transfer keys of the zones whose settings name one in memory
/// (GetTransferKeys): at start, when the settings may have changed and
/// every TRANSFER_KEYS_EVERY. A zone without its key refuses transfers.
/// A control plane without GetTransferKeys yet is logged once.
async fn transfer_keys(
    mut cp: ControlPlaneServiceClient<Channel>,
    engine: Arc<Engine>,
    node_id: String,
) {
    let mut unimplemented = false;
    loop {
        let wait = match fetch_transfer_keys(&mut cp, &engine, &node_id).await {
            Ok(()) => TRANSFER_KEYS_EVERY,
            Err(e) if e.code() == tonic::Code::Unimplemented => {
                if !std::mem::replace(&mut unimplemented, true) {
                    warn!(node_id = %node_id, "The control plane does not hand out transfer keys yet; transfers that need one are refused (logged once)");
                }
                TRANSFER_KEYS_EVERY
            }
            Err(e) => {
                warn!(node_id = %node_id, err = %e, retry_in = ?TRANSFER_KEYS_RETRY, "Fetching transfer keys failed; the keys loaded stay");
                TRANSFER_KEYS_RETRY
            }
        };
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = engine.transfer_keys.refresh.notified() => {}
        }
    }
}

/// Fetches the keys of every zone whose settings name one and replaces
/// the ones in memory with them.
async fn fetch_transfer_keys(
    cp: &mut ControlPlaneServiceClient<Channel>,
    engine: &Engine,
    node_id: &str,
) -> Result<(), tonic::Status> {
    let mut wanted: Vec<(String, Box<str>)> = engine
        .index
        .load()
        .zones
        .values()
        .filter_map(|z| {
            let key = z.settings.as_deref()?.transfer_key.clone()?;
            Some((z.text.to_string(), key))
        })
        .collect();
    wanted.sort();
    let mut keys = std::collections::HashMap::new();
    for chunk in wanted.chunks(KEYS_BATCH) {
        let req = pb::TransferKeysRequest {
            zones: chunk.iter().map(|(z, _)| z.clone()).collect(),
        };
        let resp = tokio::time::timeout(Duration::from_secs(30), cp.get_transfer_keys(req))
            .await
            .map_err(|_| tonic::Status::deadline_exceeded("timeout"))??
            .into_inner();
        for k in resp.keys {
            let zone = db::normalize_zone(&k.zone);
            match miggidns_dns::tsig::Key::new(&k.name, &k.algorithm, k.secret) {
                Ok(key) => {
                    keys.insert(zone.into_boxed_str(), key);
                }
                Err(e) => {
                    error!(node_id = %node_id, zone = %zone, err = %e, "Transfer key from the control plane does not load")
                }
            }
        }
    }
    let before = engine.transfer_keys.summary();
    engine.transfer_keys.replace(keys);
    let after = engine.transfer_keys.summary();
    if before != after {
        let missing: Vec<&str> = wanted
            .iter()
            .filter(|(z, name)| !after.iter().any(|(az, an)| az == z && *an == **name))
            .map(|(z, _)| z.as_str())
            .take(10)
            .collect();
        info!(node_id = %node_id, zones = wanted.len(), keys = after.len(), "Loaded transfer keys");
        if !missing.is_empty() {
            warn!(node_id = %node_id, first = ?missing, "Zones without their transfer key: transfers refused");
        }
    }
    Ok(())
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Sends heartbeats and counts their round trips into stats.
async fn heartbeats(
    mut cp: ControlPlaneServiceClient<Channel>,
    node_id: String,
    seq: Arc<AtomicU64>,
    every: Duration,
    stats: Arc<Stats>,
) {
    let mut t = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
    let mut failing = 0u64;
    loop {
        t.tick().await;
        let req = pb::HeartbeatRequest {
            node_id: node_id.clone(),
            seq: seq.load(Ordering::Relaxed),
        };
        let send = async {
            let start = Instant::now();
            match cp.heartbeat(req.clone()).await {
                // The control plane retires connections (MaxConnectionAge):
                // a request queued on one it just sent GOAWAY on is canceled
                // unsent, and one in flight when it closes fails. Heartbeats
                // are idempotent; the retry goes out on a new connection,
                // and only its round trip counts.
                Err(e) if connection_lost(&e) => {
                    debug!(node_id = %node_id, err = %e, "Heartbeat lost with its connection; retrying on a new one");
                    let start = Instant::now();
                    cp.heartbeat(req).await.map(|_| start.elapsed())
                }
                r => r.map(|_| start.elapsed()),
            }
        };
        let err = match tokio::time::timeout(Duration::from_secs(5), send).await {
            Ok(Ok(rtt)) => {
                stats.control_plane_rtt(rtt);
                if std::mem::take(&mut failing) > 0 {
                    info!(node_id = %node_id, "Heartbeats answered again");
                }
                continue;
            }
            Ok(Err(e)) => e.to_string(),
            Err(_) => "timeout".to_string(),
        };
        // They go on while the control plane is away: one warning, not
        // one every few seconds.
        failing += 1;
        if failing == 1 {
            warn!(node_id = %node_id, err = %err, "Heartbeat failed");
        } else {
            debug!(node_id = %node_id, err = %err, failing, "Heartbeat failed");
        }
    }
}

/// Whether e is the connection failing a request rather than the control
/// plane answering it: hyper cancels what is queued on a connection that
/// is closing, and fails what is in flight when it closes.
fn connection_lost(e: &tonic::Status) -> bool {
    e.source()
        .and_then(|s| s.downcast_ref::<tonic::transport::Error>())
        .is_some()
}

/// Renews the node certificate when less than a third of its lifetime is
/// left, saves it to dir and swaps it into store.
pub struct Renewer {
    pub cp: ControlPlaneServiceClient<Channel>,
    pub store: Arc<Store>,
    pub dir: std::path::PathBuf,
    pub check: Duration,
    pub retry: Duration,
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

impl Renewer {
    pub async fn run(mut self, mut stop: watch::Receiver<bool>) {
        loop {
            let mut wait = self.check;
            if self.store.current().needs_renewal(unix_now())
                && let Err(e) = self.renew().await
            {
                error!(err = %e, not_after = self.store.current().not_after, retry_in = ?self.retry, "Certificate renewal failed");
                wait = self.retry;
            }
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = stop.changed() => return,
            }
        }
    }

    /// A certificate for a fresh key, saved before it is used: the control
    /// plane keeps accepting the old one until the next renewal.
    pub async fn renew(&mut self) -> Result<(), String> {
        let key = identity::new_key()?;
        let csr = identity::csr(&key)?;
        let creds = tokio::time::timeout(
            Duration::from_secs(30),
            self.cp
                .renew_certificate(pb::RenewCertificateRequest { csr }),
        )
        .await
        .map_err(|_| "timeout".to_string())?
        .map_err(|e| e.to_string())?
        .into_inner();
        let trusted = self.store.current().ca.clone();
        let id = Identity::from_credentials(&key, Some(&creds), "", Some(&trusted))?;
        let dir = self.dir.clone();
        let id = tokio::task::spawn_blocking(move || id.save(&dir).map(|_| id))
            .await
            .map_err(|e| e.to_string())??;
        info!(not_after = id.not_after, "Renewed certificate");
        self.store.replace(id);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        assert_eq!(
            parse_url("https://cp.example:50051").unwrap(),
            ("cp.example".into(), 50051)
        );
        assert_eq!(
            parse_url("https://cp.example").unwrap(),
            ("cp.example".into(), 443)
        );
        assert_eq!(
            parse_url("https://cp.example/").unwrap(),
            ("cp.example".into(), 443)
        );
        assert_eq!(
            parse_url("https://[2001:db8::1]:50051").unwrap(),
            ("2001:db8::1".into(), 50051)
        );
        assert!(parse_url("http://cp.example").is_err());
        assert!(parse_url("https://cp.example/x").is_err());
        assert!(parse_url("https://:1").is_err());
    }

    #[test]
    fn jitter_range() {
        for _ in 0..100 {
            let j = jitter(Duration::from_secs(10));
            assert!(j >= Duration::from_secs(5) && j <= Duration::from_secs(10));
        }
    }

    fn rec(id: &str) -> pb::Record {
        pb::Record {
            id: id.into(),
            name: "www".into(),
            r#type: 1,
            ttl: 60,
            data: "192.0.2.1".into(),
            ..Default::default()
        }
    }

    fn zone(name: &str, ids: &[&str]) -> pb::Zone {
        pb::Zone {
            name: name.into(),
            serial: 3,
            records: ids.iter().map(|id| rec(id)).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn parts_join_into_the_update() {
        let mut p = Parts::default();
        // A whole update passes as it is.
        let whole = pb::SyncUpdate {
            zones: vec![zone("a.net", &["1"])],
            seq: 4,
            ..Default::default()
        };
        let (u, _) = p.push(whole.clone()).unwrap().unwrap();
        assert_eq!(u, whole);

        let part = |zones, more, continued, seq| pb::SyncUpdate {
            zones,
            full: true,
            more,
            continued,
            seq,
            hash: if seq > 0 { vec![9] } else { vec![] },
            ..Default::default()
        };
        assert!(
            p.push(part(
                vec![zone("a.net", &["1"]), zone("b.net", &["2"])],
                true,
                false,
                0
            ))
            .unwrap()
            .is_none()
        );
        assert!(
            p.push(part(vec![zone("b.net", &["3"])], true, true, 0))
                .unwrap()
                .is_none()
        );
        let (u, bytes) = p
            .push(part(
                vec![zone("b.net", &["4"]), zone("c.net", &[])],
                false,
                true,
                7,
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            u,
            pb::SyncUpdate {
                zones: vec![
                    zone("a.net", &["1"]),
                    zone("b.net", &["2", "3", "4"]),
                    zone("c.net", &[]),
                ],
                full: true,
                seq: 7,
                hash: vec![9],
                ..Default::default()
            }
        );
        assert!(bytes > 0);
        // Ready for the next one.
        assert_eq!(p.push(whole.clone()).unwrap().unwrap().0, whole);
    }

    #[test]
    fn parts_that_do_not_fit_are_refused() {
        let first = pb::SyncUpdate {
            zones: vec![zone("a.net", &["1"])],
            more: true,
            ..Default::default()
        };
        // Continuing a zone the previous part did not end with.
        let mut p = Parts::default();
        p.push(first.clone()).unwrap();
        let other = pb::SyncUpdate {
            zones: vec![zone("b.net", &["2"])],
            continued: true,
            ..Default::default()
        };
        assert!(p.push(other.clone()).is_err());
        // Continued without a first part; a snapshot part in a change.
        assert!(Parts::default().push(other).is_err());
        let mut p = Parts::default();
        p.push(first.clone()).unwrap();
        assert!(
            p.push(pb::SyncUpdate {
                full: true,
                ..Default::default()
            })
            .is_err()
        );
        // Beyond MAX_UPDATE in all.
        let mut p = Parts::default();
        p.push(first).unwrap();
        let big = pb::SyncUpdate {
            zones: vec![pb::Zone {
                name: "a.net".into(),
                records: vec![pb::Record {
                    data: "x".repeat(1 << 20),
                    ..rec("big")
                }],
                ..Default::default()
            }],
            more: true,
            continued: true,
            ..Default::default()
        };
        let mut refused = false;
        for _ in 0..(MAX_UPDATE >> 20) + 2 {
            if p.push(big.clone()).is_err() {
                refused = true;
                break;
            }
        }
        assert!(refused);
    }

    fn test_syncer(path: &std::path::Path) -> Syncer {
        let conn = db::connect(path, true).unwrap();
        let engine = Arc::new(Engine::new(
            Index::default(),
            crate::engine::Config {
                nsid: Vec::new(),
                dnssec: false,
                soa: crate::engine::SoaConfig::default(),
                forward: None,
            },
            crate::dnssec::KeyStore::new("/nonexistent"),
            None,
        ));
        Syncer::new(Applier::new(conn).unwrap(), engine)
    }

    /// A change that is stored but cannot be loaded is served once it can
    /// be: before the next stream, which resumes after it, and with the
    /// minutely release of held zones.
    #[test]
    fn failed_rebuild_is_made_up_for() {
        let dir = std::env::temp_dir().join(format!("miggidns-stale-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let syncer = test_syncer(&dir.join("dns.db"));
        let sql = |s: &str| {
            syncer
                .applier
                .lock()
                .unwrap()
                .conn
                .execute_batch(s)
                .unwrap()
        };
        let served = || syncer.engine.index.load().zones.len();
        for (i, name) in ["a.net", "b.net"].into_iter().enumerate() {
            // Data that is no text does not load.
            sql("CREATE TRIGGER bad AFTER INSERT ON records BEGIN
                     UPDATE records SET data = x'ff' WHERE id = new.id; END");
            let seq = i as u64 + 1;
            let out = syncer.apply(
                &[pb::SyncUpdate {
                    zones: vec![zone(name, &[name])],
                    seq,
                    ..Default::default()
                }],
                &[],
            );
            assert_eq!((out.applied, out.err.is_some()), (1, true));
            assert!(syncer.position().is_err());
            assert!(syncer.release_held().is_err());
            assert_eq!(served(), i);
            sql("DROP TRIGGER bad; UPDATE records SET data = '192.0.2.1'");
            if i == 0 {
                assert_eq!(syncer.position().unwrap().seq, seq);
            } else {
                syncer.release_held().unwrap();
            }
            assert_eq!(served(), i + 1);
        }
        drop(syncer);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    #[ignore]
    fn baseline_sync() {
        let dir = std::env::temp_dir().join(format!("miggidns-baseline-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let syncer = test_syncer(&dir.join("dns.db"));
        let mut z = zone("a.net", &[]);
        z.records = (0..1000)
            .map(|i| pb::Record {
                name: format!("host{i}"),
                ..rec(&i.to_string())
            })
            .collect();
        let mut u = pb::SyncUpdate {
            full: true,
            zones: vec![z],
            ..Default::default()
        };
        for label in ["replacement", "incremental"] {
            crate::measure(label, 10, 100, || {
                u.seq += 1;
                u.zones[0].serial += 1;
                u.zones[0].records[0].data = format!("192.0.2.{}", 1 + u.seq % 2);
                let out = syncer.apply(std::slice::from_ref(&u), &[]);
                assert!(out.err.is_none(), "{:?}", out.err);
            });
            u.full = false;
            let z = &mut u.zones[0];
            z.records.truncate(1);
            z.update_type = pb::UpdateType::Update as i32;
            z.records[0].update_type = z.update_type;
        }
        drop(syncer);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Checks and states of every part go into the update; once applied,
    /// the engine answers with the states and the runner gets the checks.
    #[test]
    fn health_from_parts_reaches_the_engine() {
        let state = |id: &str, healthy| pb::HealthState {
            check_id: id.into(),
            healthy,
        };
        let check = pb::HealthCheck {
            id: "c1".into(),
            kind: "tcp".into(),
            target: "192.0.2.1:80".into(),
            interval: 30,
            ..Default::default()
        };
        let mut p = Parts::default();
        assert!(
            p.push(pb::SyncUpdate {
                zones: vec![zone("a.net", &["1"])],
                full: true,
                more: true,
                health_checks: vec![check.clone()],
                health_states: vec![state("c1", false)],
                ..Default::default()
            })
            .unwrap()
            .is_none()
        );
        let (u, _) = p
            .push(pb::SyncUpdate {
                full: true,
                seq: 2,
                health_states: vec![state("c2", false)],
                ..Default::default()
            })
            .unwrap()
            .unwrap();
        assert_eq!(u.health_checks, std::slice::from_ref(&check));
        assert_eq!(u.health_states.len(), 2);

        let dir = std::env::temp_dir().join(format!("miggidns-sync-health-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("dns.db");
        let syncer = test_syncer(&path);
        let engine = syncer.engine.clone();
        let out = syncer.apply(&[u], &[]);
        assert!(out.err.is_none(), "{:?}", out.err);
        let down = |e: &Engine| {
            let mut v: Vec<String> = e.health.unhealthy().iter().map(|s| s.to_string()).collect();
            v.sort();
            v
        };
        assert_eq!(down(&engine), ["c1", "c2"]);
        assert_eq!(&*engine.health.checks(), [check]);
        // A change of states only.
        let out = syncer.apply(
            &[pb::SyncUpdate {
                seq: 3,
                health_states: vec![state("c1", true)],
                ..Default::default()
            }],
            &[],
        );
        assert!(out.err.is_none());
        assert_eq!(down(&engine), ["c2"]);
        // A restart loads them from the database.
        drop(syncer);
        let fresh = Engine::new(
            Index::default(),
            crate::engine::Config {
                nsid: Vec::new(),
                dnssec: false,
                soa: crate::engine::SoaConfig::default(),
                forward: None,
            },
            crate::dnssec::KeyStore::new("/nonexistent"),
            None,
        );
        load_health(&db::connect(&path, false).unwrap(), &fresh).unwrap();
        assert_eq!(down(&fresh), ["c2"]);
        assert_eq!(fresh.health.checks().len(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn backoff_resets_only_after_a_healthy_stream() {
        let ended = |synced, applied, failed, superseded, lived| Ended {
            synced,
            applied,
            failed,
            superseded,
            lived: Duration::from_secs(lived),
            ..Ended::default()
        };
        // Progress, or a stream that got going and lost its connection.
        assert!(ended(true, true, true, false, 1).healthy());
        assert!(ended(true, false, false, false, 1).healthy());
        assert!(ended(true, false, true, false, 61).healthy());
        // Stuck on the same update, or never got going.
        assert!(!ended(true, false, true, false, 5).healthy());
        assert!(!ended(false, false, false, false, 5).healthy());
        // Another node with the same identity.
        assert!(!ended(true, true, false, true, 120).healthy());

        let status = |s: tonic::Status| Ended::status(true, false, s);
        assert!(
            status(tonic::Status::aborted(
                "update stream superseded, reconnect"
            ))
            .superseded
        );
        assert!(!status(tonic::Status::aborted("changes were pruned, reconnect")).failed);
        assert!(!status(tonic::Status::unavailable("gone")).failed);
        assert!(status(tonic::Status::out_of_range("message too large")).failed);
        assert!(status(tonic::Status::internal("failed to build snapshot")).failed);
    }
}
