//! RFC 2136 dynamic updates signed with TSIG (RFC 8945), over UDP and TCP
//! on `--dns-update-listen`, so that DNS clients such as Stalwart's
//! automatic DNS management, certbot or lego can change records of a zone
//! with a key from [`crate::tsig_keys`]. Plain queries for those zones are
//! answered from the database too: Stalwart reads the TXT and CAA records at
//! a name before it replaces them, to keep the ones it does not own.
//!
//! It is not a name server: the nodes are. A query is answered only for the
//! exact name and type, without wildcards, CNAMEs or DNSSEC.

mod plan;
mod tsig;

use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use base64::Engine;
use miggidns_dns::{
    message::{FLAG_AA, FLAG_QR, FLAG_RD, FLAG_TC, Message, push_rr},
    rdata, record, udp,
    wire::{self, CLASS_IN, Name, opcode, rcode, rtype},
};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseConnection, EntityTrait, QueryFilter, sea_query::Expr,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore, watch},
};

use crate::{
    Error,
    api::ApiError,
    audit,
    auth::now_micros,
    changelog::{self, Logged, Wakes, statement},
    db::entity::{record as record_row, zone},
    ids,
    limits::{self, Limits},
    pb, zones,
};
use plan::Edit;
use tsig::{Signer, Tsig};

/// The largest time window a client may ask for in its TSIG: a signed
/// message can be replayed within it, so a larger fudge is BADTIME.
/// Stalwart signs with 60 s, nsupdate and dnspython with 300 s.
const MAX_FUDGE: u64 = 300;

/// The largest UDP answer to an EDNS client (DNS flag day 2020); others get
/// 512 bytes.
const UDP_SIZE: u16 = 1232;
const MIN_MSG_SIZE: usize = 512;

/// How long a TCP connection may sit idle between messages.
const TCP_IDLE: Duration = Duration::from_secs(8);

/// The longest TCP answer: its length must fit the 16-bit length field.
const TCP_SIZE: usize = 65_535;

/// Requests answered at once. Each may take a database connection, so a
/// flood of (unsigned) queries must not take them all (the pool has 16):
/// a UDP request over this is dropped, a TCP one waits. An update gives its
/// place up once its key is checked and waits for its account's turn.
const MAX_IN_FLIGHT: usize = 8;
/// Updates of one account applied at once (they take turns on the
/// account's lock anyway); more wait, at most UPDATE_TURN_WAIT, so that one
/// account cannot hold every database connection.
const UPDATES_PER_ACCOUNT: usize = 2;
const UPDATE_TURN_WAIT: Duration = Duration::from_secs(10);
/// Open TCP connections, and from one source (an IPv4 address or an IPv6
/// /64); one over either is closed at once. A connection lives at most
/// TCP_LIFETIME, so that a client that keeps asking cannot keep its slot.
const MAX_TCP_CONNS: usize = 64;
const MAX_TCP_CONNS_PER_SOURCE: usize = 4;
const TCP_LIFETIME: Duration = Duration::from_secs(120);

/// Requests per second one source (an IPv4 address, an IPv6 /64) may send,
/// and how many at once after a quiet time. Clients send a handful.
const SOURCE_RATE: f64 = 100.0;
const SOURCE_BURST: f64 = 500.0;
/// Sources the rate limit remembers.
const MAX_SOURCES: usize = 10_000;

/// Updates the replay cache holds, in all and of one account (not key: an
/// account may make any number of keys); while either is full, further
/// updates (of that account) are answered SERVFAIL rather than taken
/// without replay protection. An update stays for its signature's time
/// window (at most 2 × MAX_FUDGE): 2000 an account is over 6 a second.
const MAX_SEEN: usize = 200_000;
const MAX_SEEN_PER_ACCOUNT: usize = 2_000;
/// How long an update sent again while the first is still being applied
/// waits for its answer.
const REPLAY_WAIT: Duration = Duration::from_secs(10);

const TYPE_ANY: u16 = 255;
const TYPE_AXFR: u16 = 252;
const TYPE_IXFR: u16 = 251;

/// The answer to an update, once there is one.
type AnswerCell = Option<Arc<[u8]>>;

/// The update listener.
pub struct UpdateServer {
    db: DatabaseConnection,
    wakes: Wakes,
    /// Quotas of every account.
    limits: Limits,
    /// The updates accepted, by MAC, until they are outside the time window,
    /// so that a captured update cannot be applied again. One sent again
    /// gets the answer the first got: a client whose UDP answer was lost
    /// resends, and must not be told it was refused when it was applied.
    seen: Mutex<ReplayCache>,
    in_flight: Arc<Semaphore>,
    turns: AccountTurns,
    tcp_conns: Arc<Semaphore>,
    tcp_sources: TcpSources,
    sources: Mutex<Sources>,
}

/// The replay cache: accepted updates by MAC, and each account's in the
/// order they came, so that one account cannot fill it for all.
#[derive(Default)]
struct ReplayCache {
    entries: HashMap<Vec<u8>, Seen>,
    /// Per account id: (until, MAC) of its entries, oldest first.
    by_account: HashMap<String, VecDeque<(u64, Vec<u8>)>>,
}

/// An accepted update in the replay cache.
struct Seen {
    /// Unix time after which its signature is no longer valid.
    until: u64,
    answer: watch::Receiver<AnswerCell>,
}

/// What the replay cache says about an update's MAC.
enum Fresh {
    /// First seen: the answer goes here.
    New(watch::Sender<AnswerCell>),
    /// Seen before: its answer (when there is one).
    Again(watch::Receiver<AnswerCell>),
    /// The cache is full.
    Full,
}

/// Binds every address over UDP and TCP and serves them all (sharing one
/// replay cache and the caps) until the process ends. The addresses bound.
pub async fn listen(
    addrs: &[SocketAddr],
    db: DatabaseConnection,
    wakes: Wakes,
    limits: Limits,
) -> Result<Vec<SocketAddr>, Error> {
    let mut sockets = Vec::new();
    for &addr in addrs {
        if crate::binds::is_wildcard(&addr) {
            crate::binds::warn_every_address("the RFC 2136 update listener", "--dns-update-listen");
        }
        let io = |source| crate::binds::bind_error("--dns-update-listen", addr, source);
        let (udp, tcp) = bind_both(addr).await.map_err(io)?;
        let bound = udp.local_addr().map_err(io)?;
        sockets.push((bound, udp, tcp));
    }
    let server = Arc::new(UpdateServer {
        db,
        wakes,
        limits,
        seen: Mutex::default(),
        in_flight: Arc::new(Semaphore::new(MAX_IN_FLIGHT)),
        turns: AccountTurns::default(),
        tcp_conns: Arc::new(Semaphore::new(MAX_TCP_CONNS)),
        tcp_sources: TcpSources::default(),
        sources: Mutex::default(),
    });
    let mut bound = Vec::new();
    for (addr, udp, tcp) in sockets {
        tokio::spawn(server.clone().serve_udp(Arc::new(udp)));
        tokio::spawn(server.clone().serve_tcp(tcp));
        bound.push(addr);
    }
    Ok(bound)
}

/// Binds UDP, then TCP on the port UDP got: for port 0 another port is
/// tried when TCP has that one in use.
async fn bind_both(addr: SocketAddr) -> std::io::Result<(udp::Socket, TcpListener)> {
    let mut attempt = 0;
    loop {
        let udp = crate::binds::udp_socket(addr)?;
        // The port UDP got; a wildcard stays one (dual-stack for `[::]`).
        let mut tcp_addr = addr;
        tcp_addr.set_port(udp.local_addr()?.port());
        match crate::binds::tcp_listener(tcp_addr) {
            Ok(tcp) => return Ok((udp, tcp)),
            Err(e) if addr.port() != 0 || attempt == 10 => return Err(e),
            Err(_) => attempt += 1,
        }
    }
}

impl UpdateServer {
    async fn serve_udp(self: Arc<Self>, socket: Arc<udp::Socket>) {
        let mut buf = vec![0; 65535];
        loop {
            let (n, peer, local) = match socket.recv(&mut buf).await {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!("update listener (UDP): {e}");
                    continue;
                }
            };
            // Dropped rather than answered: an answer to a flood (of
            // spoofed sources, maybe) would only add to it.
            if !self.allow(peer.ip()) {
                continue;
            }
            let Ok(permit) = self.in_flight.clone().try_acquire_owned() else {
                tracing::debug!(%peer, "update listener busy: request dropped");
                continue;
            };
            let request = buf[..n].to_vec();
            let (server, socket) = (self.clone(), socket.clone());
            tokio::spawn(async move {
                let answer = server.handle(&request, true, peer, permit).await;
                if let Some(answer) = answer
                    && let Err(e) = socket.send(&answer, peer, local).await
                {
                    tracing::warn!(%peer, "failed to write the answer: {e}");
                }
            });
        }
    }

    async fn serve_tcp(self: Arc<Self>, listener: TcpListener) {
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!("update listener (TCP): {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            if !self.allow(peer.ip()) {
                continue;
            }
            let Some(slot) = self.tcp_sources.take(peer.ip()) else {
                tracing::debug!(%peer, "source has too many connections: connection closed");
                continue;
            };
            let Ok(permit) = self.tcp_conns.clone().try_acquire_owned() else {
                tracing::debug!(%peer, "update listener busy: connection closed");
                continue;
            };
            let server = self.clone();
            tokio::spawn(async move {
                let _held = (slot, permit);
                let deadline = tokio::time::Instant::now() + TCP_LIFETIME;
                server.serve_conn(stream, peer, deadline).await;
            });
        }
    }

    /// Answers messages on one connection until it closes, idles or
    /// reaches `deadline`. The deadline only cuts the wait for a message:
    /// an update being handled is never cancelled (its answer must reach
    /// the replay cache).
    async fn serve_conn(
        self: Arc<Self>,
        mut stream: TcpStream,
        peer: SocketAddr,
        deadline: tokio::time::Instant,
    ) {
        loop {
            let Some(request) = read_message(&mut stream, deadline).await else {
                return;
            };
            if !self.allow(peer.ip()) {
                return;
            }
            let Ok(permit) = self.in_flight.clone().acquire_owned().await else {
                return;
            };
            let answer = self.handle(&request, false, peer, permit).await;
            let Some(framed) = answer.and_then(|a| tcp_frame(&a)) else {
                return;
            };
            // A client that does not read its answer does not keep the slot.
            if !matches!(
                tokio::time::timeout(TCP_IDLE, stream.write_all(&framed)).await,
                Ok(Ok(()))
            ) {
                return;
            }
        }
    }

    /// Whether a request from `ip` is within its source's rate.
    fn allow(&self, ip: IpAddr) -> bool {
        let mut sources = self.sources.lock().unwrap_or_else(|e| e.into_inner());
        let allowed = sources.allow(ip, Instant::now());
        if !allowed {
            tracing::debug!(%ip, "update listener: source over its rate");
        }
        allowed
    }

    /// The answer to `request`; `None` for one too short to answer.
    /// `in_flight` is the request's place among MAX_IN_FLIGHT, given up
    /// before anything that waits long (an update's turn, a replay's first
    /// answer).
    async fn handle(
        &self,
        request: &[u8],
        udp: bool,
        peer: SocketAddr,
        in_flight: OwnedSemaphorePermit,
    ) -> Option<Vec<u8>> {
        if request.len() < wire::HEADER_LEN {
            return None;
        }
        let id = wire::u16_at(request, 0);
        let flags = wire::u16_at(request, 2);
        let mut reply = Reply::new(id, flags);
        let Some(m) = Message::parse(request) else {
            return Some(reply.finish(rcode::FORMERR, udp, None));
        };
        reply.question(&m);
        reply.edns = m
            .additionals
            .iter()
            .find(|rr| rr.rtype == rtype::OPT && rr.class > 0)
            .map(|rr| rr.class);
        if m.questions.len() != 1 {
            return Some(reply.finish(rcode::FORMERR, udp, None));
        }
        let Ok(t) = Tsig::of(&m) else {
            return Some(reply.finish(rcode::FORMERR, udp, None));
        };

        let mut signed = None;
        let mut first = None;
        if let Some(t) = &t {
            match self.verify(&m, t).await {
                Ok((key, signer, fresh)) => {
                    signed = Some((key, signer));
                    first = fresh;
                }
                Err(Failure::Replay(answer)) => {
                    tracing::info!(from = %peer, key = %t.key_name(), "update sent again: answered as the first time");
                    drop(in_flight);
                    return Some(match earlier_answer(answer).await {
                        Some(a) => a.to_vec(),
                        // The first is still running after REPLAY_WAIT,
                        // or ended without an answer (a panic: handle is
                        // never cancelled otherwise). It may have been
                        // applied: SERVFAIL, not a REFUSED that says it
                        // was not.
                        None => reply.finish(rcode::SERVFAIL, udp, None),
                    });
                }
                Err(failure) => {
                    tracing::warn!(from = %peer, key = %t.key_name(), "TSIG check failed: {failure}");
                    return Some(self.tsig_error(reply, &m, t, failure, udp));
                }
            }
        }

        let rcode = match m.opcode() {
            opcode::UPDATE => match &signed {
                None => {
                    // RFC 2136 3.3: an update the server will not take is
                    // refused.
                    tracing::warn!(from = %peer, zone = %m.questions[0].name, "unsigned update refused");
                    rcode::REFUSED
                }
                Some((key, _)) => self.update(&m, key, peer, in_flight).await,
            },
            opcode::QUERY => {
                self.query(
                    &m,
                    &mut reply,
                    signed.as_ref().map(|(k, _)| k.account.as_str()),
                )
                .await
            }
            _ => rcode::NOTIMP,
        };
        let answer = reply.finish(rcode, udp, signed.as_ref().map(|(_, s)| s));
        if let Some(first) = first {
            first.send_replace(Some(answer.as_slice().into()));
        }
        Some(answer)
    }

    /// Checks the TSIG of `m` against the key it names. For an update, also
    /// where its answer goes for the replay cache.
    async fn verify(
        &self,
        m: &Message<'_>,
        t: &Tsig,
    ) -> Result<(Key, Signer, Option<watch::Sender<AnswerCell>>), Failure> {
        let key = self
            .key_by_name(&t.key_name())
            .await
            .map_err(Failure::Other)?
            .ok_or(Failure::BadKey)?;
        // A key is only good with its own algorithm, or an attacker could
        // pick a weaker one.
        let now = unix_now();
        if key.expires_at.is_some_and(|at| now_micros() >= at)
            || !t.algorithm_name().eq_ignore_ascii_case(&key.algorithm)
        {
            return Err(Failure::BadKey);
        }
        let secret = base64::engine::general_purpose::STANDARD
            .decode(&key.secret)
            .map_err(|e| Failure::Other(format!("key {}: {e}", key.id)))?;
        let hmac = tsig::hmac_of(&key.algorithm).ok_or(Failure::BadSig)?;
        // A request carrying a TSIG error is no signed request.
        if t.error == tsig::BADKEY || t.error == tsig::BADSIG || !tsig::verify(m, t, hmac, &secret)
        {
            return Err(Failure::BadSig);
        }
        let skew = now.abs_diff(t.time_signed);
        if skew > u64::from(t.fudge) || u64::from(t.fudge) > MAX_FUDGE || skew > MAX_FUDGE {
            return Err(Failure::BadTime);
        }
        let signer = Signer {
            key_name: Name::from_text(&key.key_name).ok_or(Failure::BadKey)?,
            algorithm: Name::from_text(&key.algorithm).ok_or(Failure::BadKey)?,
            hmac,
            secret,
            fudge: t.fudge,
            request_mac: t.mac.clone(),
        };
        let mut first = None;
        if m.opcode() == opcode::UPDATE {
            // Past time signed + fudge the update is BADTIME anyway.
            let until = t.time_signed.saturating_add(u64::from(t.fudge));
            let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
            match seen.remember(&key.account, &t.mac, until, now) {
                Fresh::New(answer) => first = Some(answer),
                Fresh::Again(answer) => return Err(Failure::Replay(answer)),
                Fresh::Full => {
                    return Err(Failure::Other(format!(
                        "key {}: its account has too many updates in the time window",
                        key.id
                    )));
                }
            }
        }
        Ok((key, signer, first))
    }

    /// The answer to a request whose TSIG failed (RFC 8945 5.3.2): NOTAUTH
    /// with the TSIG error, unsigned.
    fn tsig_error(
        &self,
        reply: Reply,
        m: &Message<'_>,
        t: &Tsig,
        f: Failure,
        udp: bool,
    ) -> Vec<u8> {
        let (error, other) = match f {
            Failure::Replay(_) => return reply.finish(rcode::REFUSED, udp, None),
            Failure::Other(_) => return reply.finish(rcode::SERVFAIL, udp, None),
            Failure::BadKey => (tsig::BADKEY, Vec::new()),
            Failure::BadSig => (tsig::BADSIG, Vec::new()),
            // Unsigned too: clients only need the server's time to retry.
            Failure::BadTime => (tsig::BADTIME, unix_now().to_be_bytes()[2..].to_vec()),
        };
        let rd = tsig::rdata(
            t.algorithm.as_bytes(),
            t.time_signed,
            t.fudge,
            &[],
            m.id,
            error,
            &other,
        );
        let mut answer = reply.finish(rcode::NOTAUTH, udp, None);
        tsig::push_tsig(&mut answer, t.name.as_bytes(), &rd);
        answer
    }

    async fn key_by_name(&self, key_name: &str) -> Result<Option<Key>, String> {
        let row = self
            .db
            .query_one_raw(statement(
                "SELECT id::text AS id, key_name, algorithm, secret, account_id, expires_at
                 FROM tsig_keys WHERE key_name = $1",
                [key_name.to_lowercase().into()],
            ))
            .await
            .map_err(|e| e.to_string())?;
        let Some(row) = row else { return Ok(None) };
        let get = |c: &str| row.try_get::<String>("", c).map_err(|e| e.to_string());
        Ok(Some(Key {
            id: get("id")?,
            key_name: get("key_name")?,
            algorithm: get("algorithm")?,
            secret: get("secret")?,
            account: get("account_id")?,
            expires_at: row.try_get("", "expires_at").map_err(|e| e.to_string())?,
        }))
    }

    /// Applies an UPDATE signed with `key`; returns its response code.
    async fn update(
        &self,
        m: &Message<'_>,
        key: &Key,
        peer: SocketAddr,
        in_flight: OwnedSemaphorePermit,
    ) -> u16 {
        let q = &m.questions[0];
        if q.qtype != rtype::SOA || q.qclass != CLASS_IN {
            return rcode::FORMERR;
        }
        let text = wire::Display(q.name.to_lowercase().as_bytes()).to_string();
        let zone_name = text.strip_suffix('.').unwrap_or(&text).to_string();
        // Prerequisites count too: checking them is work as well.
        let ops = m.answers.len() + m.authorities.len();
        let max_ops = self.limits.ops_per_update;
        if limits::over(max_ops, ops as u64) {
            tracing::warn!(key = %key.id, zone = %zone_name, ops,
                "update refused: more than the limit of {max_ops} prerequisites and updates");
            return rcode::REFUSED;
        }
        let zone_id = match self.key_zone(key, &zone_name).await {
            Ok(Some(id)) => id,
            Ok(None) => {
                tracing::warn!(key = %key.id, zone = %zone_name, "update for a zone the key does not cover");
                return rcode::NOTAUTH;
            }
            Err(e) => {
                tracing::error!(key = %key.id, zone = %zone_name, "update failed: {e}");
                return rcode::SERVFAIL;
            }
        };

        // Waiting for the account's turn (and then its lock) can take long:
        // not in another request's place.
        drop(in_flight);
        let Some(_turn) = self.turns.turn(&key.account, UPDATE_TURN_WAIT).await else {
            tracing::warn!(key = %key.id, zone = %zone_name,
                "update not applied: the account's other updates took too long");
            return rcode::SERVFAIL;
        };
        let request = m.bytes.to_vec();
        let account = key.account.clone();
        let limits = self.limits;
        let origin = audit::Origin::dns_update(&key.key_name);
        let applied = changelog::change(&self.db, &self.wakes, &key.account, move |tx| {
            Box::pin(
                async move { edit_zone(tx, &account, &zone_id, request, limits, &origin).await },
            )
        })
        .await;
        match applied {
            Ok(Applied::Done(counts)) => {
                tracing::info!(key = %key.id, from = %peer, zone = %zone_name,
                    added = counts.0, changed = counts.1, removed = counts.2, "update applied");
                if let Err(e) = self
                    .db
                    .execute_raw(statement(
                        "UPDATE tsig_keys SET last_used = $2, updated_at = $2 WHERE id = $1::uuid",
                        [key.id.clone().into(), now_micros().into()],
                    ))
                    .await
                {
                    tracing::error!(key = %key.id, "failed to record key use: {e}");
                }
                rcode::NOERROR
            }
            Ok(Applied::Rcode(rc)) => {
                tracing::info!(key = %key.id, zone = %zone_name, rcode = rc, "update not applied");
                rc
            }
            Ok(Applied::Invalid(e)) => {
                tracing::warn!(key = %key.id, zone = %zone_name, "update refused: {e}");
                rcode::REFUSED
            }
            Ok(Applied::NoZone) => rcode::NOTAUTH,
            Err(e) => {
                tracing::error!(key = %key.id, zone = %zone_name, "update failed: {e}");
                rcode::SERVFAIL
            }
        }
    }

    /// The id of the key's zone called `name`, if the key covers it.
    async fn key_zone(&self, key: &Key, name: &str) -> Result<Option<String>, String> {
        let row = self
            .db
            .query_one_raw(statement(
                "SELECT z.id FROM tsig_key_zones k JOIN zones z ON z.id = k.zone_id
                 WHERE k.tsig_key_id = $1::uuid AND z.name = $2",
                [key.id.clone().into(), name.into()],
            ))
            .await
            .map_err(|e| e.to_string())?;
        row.map(|r| r.try_get("", "id").map_err(|e| e.to_string()))
            .transpose()
    }

    /// Answers a plain query for a zone some valid key covers, with the
    /// records stored at exactly the name asked for. `account`, for a signed
    /// query, keeps the key's account's zones only.
    async fn query(&self, m: &Message<'_>, reply: &mut Reply, account: Option<&str>) -> u16 {
        let q = &m.questions[0];
        if q.qclass != CLASS_IN || q.qtype == TYPE_AXFR || q.qtype == TYPE_IXFR {
            return rcode::REFUSED;
        }
        let text = wire::Display(q.name.to_lowercase().as_bytes()).to_string();
        let name = text.strip_suffix('.').unwrap_or(&text).to_string();
        let mut candidates = Vec::new();
        let mut n = name.as_str();
        while let Some(dot) = n.find('.') {
            candidates.push(n.to_string());
            n = &n[dot + 1..];
        }
        if candidates.is_empty() {
            return rcode::REFUSED;
        }
        let zones = match self.update_zones(candidates, account).await {
            Ok(z) => z,
            Err(e) => {
                tracing::error!(%name, "zone lookup failed: {e}");
                return rcode::SERVFAIL;
            }
        };
        // The closest enclosing zone; refused if two accounts both have it,
        // rather than answered from a parent zone.
        let Some(zone) = zones.iter().max_by_key(|z| z.name.len()) else {
            return rcode::REFUSED;
        };
        if zones
            .iter()
            .any(|z| z.name == zone.name && z.account_id != zone.account_id)
        {
            return rcode::REFUSED;
        }
        reply.flags |= FLAG_AA;

        let rel = plan::owner(&zone.name, &q.name).unwrap_or_default();
        if rel.is_empty() && q.qtype == rtype::SOA {
            reply.answer_soa(zone);
            return rcode::NOERROR;
        }
        let (rows, exists) = match self.records_for(zone, &rel, q.qtype).await {
            Ok(r) => r,
            Err(e) => {
                tracing::error!(zone = %zone.name, "record lookup failed: {e}");
                return rcode::SERVFAIL;
            }
        };
        for row in rows {
            let t = row.rtype as u16;
            if (q.qtype != TYPE_ANY && t != q.qtype) || t == record::TYPE_ALIAS {
                continue;
            }
            let mut rd = Vec::new();
            if rdata::encode(t, &row.data, &mut rd).is_err() {
                continue;
            }
            reply.answers.0 += 1;
            push_rr(
                &mut reply.answers.1,
                q.name.as_bytes(),
                t,
                CLASS_IN,
                row.ttl as u32,
                &rd,
            );
        }
        if reply.answers.0 == 0 {
            reply.authority_soa(zone);
            if !exists {
                return rcode::NXDOMAIN;
            }
        }
        rcode::NOERROR
    }

    /// The zone's records at `owner` (relative, "" for the apex) of type
    /// `t` (every type for ANY), and whether the name exists. Only that name
    /// is read: anyone may ask, and a big zone must not cost a full read per
    /// query.
    async fn records_for(
        &self,
        zone: &zone::Model,
        owner: &str,
        t: u16,
    ) -> Result<(Vec<record_row::Model>, bool), sea_orm::DbErr> {
        let names: &[&str] = if owner.is_empty() {
            &["@", ""]
        } else {
            &[owner]
        };
        let at = || {
            record_row::Entity::find()
                .filter(record_row::Column::ZoneId.eq(zone.id.as_str()))
                .filter(record_row::Column::Name.is_in(names.iter().copied()))
        };
        let mut q = at();
        if t != TYPE_ANY {
            q = q.filter(record_row::Column::Rtype.eq(i32::from(t)));
        }
        let rows = q.all(&self.db).await?;
        let exists = owner.is_empty() || !rows.is_empty() || at().one(&self.db).await?.is_some();
        Ok((rows, exists))
    }

    /// Among `names`, the zones a valid key covers, of `account` only if
    /// given.
    async fn update_zones(
        &self,
        names: Vec<String>,
        account: Option<&str>,
    ) -> Result<Vec<zone::Model>, sea_orm::DbErr> {
        let mut q = zone::Entity::find()
            .filter(zone::Column::Name.is_in(names))
            .filter(sea_orm::sea_query::Expr::cust_with_values(
                "EXISTS (SELECT 1 FROM tsig_key_zones kz JOIN tsig_keys k ON k.id = kz.tsig_key_id
                     WHERE kz.zone_id = zones.id AND (k.expires_at IS NULL OR k.expires_at > $1))",
                [now_micros()],
            ));
        if let Some(account) = account {
            q = q.filter(zone::Column::AccountId.eq(account));
        }
        q.all(&self.db).await
    }
}

/// A TSIG key as the listener uses it.
struct Key {
    id: String,
    key_name: String,
    algorithm: String,
    secret: String,
    account: String,
    expires_at: Option<time::OffsetDateTime>,
}

/// Why a TSIG did not verify.
#[derive(Debug)]
enum Failure {
    BadKey,
    BadSig,
    BadTime,
    /// An update seen before, with the first one's answer.
    Replay(watch::Receiver<AnswerCell>),
    Other(String),
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Failure::BadKey => "unknown key",
            Failure::BadSig => "signature does not verify",
            Failure::BadTime => "signature outside the time window",
            Failure::Replay(_) => "update seen before",
            Failure::Other(e) => e,
        })
    }
}

/// What an update did, inside its transaction.
enum Applied {
    /// Records added, changed, removed.
    Done((usize, usize, usize)),
    Rcode(u16),
    /// Would leave a record the nodes cannot serve, or two that clash.
    Invalid(String),
    /// The zone is gone.
    NoZone,
}

/// Rows per statement when an update writes many: well below Postgres'
/// 65535 parameters.
const WRITE_CHUNK: usize = 1_000;

/// Plans the update in `request` for the zone and applies the edit: checked
/// against the zone as it will be and against the quotas, logged to its
/// pools, and in the audit log as by `origin`. An empty edit changes
/// nothing, not even the serial. Nothing is written before every check
/// passed.
async fn edit_zone(
    tx: &impl ConnectionTrait,
    account: &str,
    zone_id: &str,
    request: Vec<u8>,
    limits: Limits,
    origin: &audit::Origin,
) -> Result<(Applied, Option<Logged>), ApiError> {
    let Some(zone) = zone::Entity::find_by_id(zone_id)
        .filter(zone::Column::AccountId.eq(account))
        .one(tx)
        .await?
    else {
        return Ok((Applied::NoZone, None));
    };
    // A secondary zone's records come from its primaries: an update goes
    // to them (RFC 2136 6 has a secondary forward it; we refuse instead,
    // the client is told the zone is not changed here).
    if zone.is_secondary() {
        tracing::warn!(zone = %zone.name, "update refused: a secondary zone");
        return Ok((Applied::Rcode(rcode::REFUSED), None));
    }
    // Only the records at the names the update is about: every rule is
    // about one name, and a big zone must not be read whole per update.
    let names = plan::names(
        &zone.name,
        &Message::parse(&request).expect("parsed before"),
    );
    let rows = zones::records_at(tx, &zone.id, names.iter().map(String::as_str)).await?;
    let before = rows.clone();
    // Planning and checking take CPU in proportion to the update and the
    // records at its names: not on the async runtime.
    let checking = zone.clone();
    let planned = tokio::task::spawn_blocking(move || {
        let m = Message::parse(&request).expect("parsed before");
        let mut edit = match plan::plan(&checking.name, rows.clone(), &m) {
            Ok(e) => e,
            Err(rc) => return Err(Applied::Rcode(rc)),
        };
        if edit.is_empty() {
            return Err(Applied::Done((0, 0, 0)));
        }
        check_edit(&checking, &rows, &mut edit).map_err(Applied::Invalid)?;
        Ok(edit)
    })
    .await
    .map_err(|e| {
        tracing::error!(zone = %zone.name, "update check failed: {e}");
        ApiError::new(
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "Internal Server Error",
        )
    })?;
    let edit = match planned {
        Ok(e) => e,
        Err(applied) => return Ok((applied, None)),
    };
    // Counted under the account's lock, as the zone's records cannot change
    // meanwhile.
    let max = limits.records_per_zone;
    if edit.add.len() > edit.remove.len() && max != 0 {
        let after = zones::record_count(tx, &zone.id).await? + edit.add.len() as u64
            - edit.remove.len() as u64;
        if limits::over(max, after) {
            return Ok((
                Applied::Invalid(format!(
                    "zone {} would hold {after} records, more than its limit of {max}",
                    zone.name
                )),
                None,
            ));
        }
    }

    let mut ops = Vec::new();
    for ids in edit.remove.chunks(WRITE_CHUNK) {
        record_row::Entity::delete_many()
            .filter(record_row::Column::ZoneId.eq(zone.id.as_str()))
            .filter(record_row::Column::Id.is_in(ids.iter().map(String::as_str)))
            .exec(tx)
            .await?;
        ops.extend(ids.iter().map(|id| pb::Record {
            update_type: pb::UpdateType::Remove as i32,
            id: id.clone(),
            ..pb::Record::default()
        }));
    }
    // An update gives one TTL to a whole RRset: one statement per TTL.
    let mut by_ttl: BTreeMap<i64, Vec<&str>> = BTreeMap::new();
    for r in &edit.update {
        by_ttl.entry(r.ttl).or_default().push(&r.id);
    }
    let now = now_micros();
    for (ttl, ids) in by_ttl {
        for ids in ids.chunks(WRITE_CHUNK) {
            record_row::Entity::update_many()
                .col_expr(record_row::Column::Ttl, Expr::value(ttl))
                .col_expr(record_row::Column::UpdatedAt, Expr::value(now))
                .filter(record_row::Column::ZoneId.eq(zone.id.as_str()))
                .filter(record_row::Column::Id.is_in(ids.iter().copied()))
                .exec(tx)
                .await?;
        }
    }
    ops.extend(
        edit.update
            .iter()
            .map(|r| zones::record_proto(r, pb::UpdateType::Update)),
    );
    for rows in edit.add.chunks(WRITE_CHUNK) {
        record_row::Entity::insert_many(rows.iter().cloned().map(record_row::ActiveModel::from))
            .exec(tx)
            .await?;
        ops.extend(
            rows.iter()
                .map(|r| zones::record_proto(r, pb::UpdateType::Add)),
        );
    }
    let after = zones::records_at(tx, &zone.id, names.iter().map(String::as_str)).await?;
    audit::record_changes(tx, account, &zone.name, origin, &before, &after).await?;
    let logged = zones::zone_update(tx, &zone, ops).await?;
    let counts = (edit.add.len(), edit.update.len(), edit.remove.len());
    Ok((Applied::Done(counts), Some(logged)))
}

/// Gives the new records their ids and zone, and checks every added or
/// changed record against the zone as it will be after the edit: on its
/// own, against the other records at its name, and its RRset's size.
/// `rows` must hold the stored records at every name the edit touches.
fn check_edit(
    zone: &zone::Model,
    rows: &[record_row::Model],
    edit: &mut Edit,
) -> Result<(), String> {
    for r in &mut edit.add {
        r.id = ids::xid();
        r.zone_id = zone.id.clone();
    }
    let gone: HashSet<&str> = edit
        .remove
        .iter()
        .map(String::as_str)
        .chain(edit.update.iter().map(|r| r.id.as_str()))
        .collect();
    // The records after the edit, by name: every rule is about one name.
    let mut after: HashMap<String, Vec<&record_row::Model>> = HashMap::new();
    for r in rows
        .iter()
        .filter(|r| !gone.contains(r.id.as_str()))
        .chain(&edit.update)
        .chain(&edit.add)
    {
        // A name no record could have is left out, as check_set leaves it.
        if let Ok(owner) = record::owner(&zone.name, &r.name) {
            after.entry(owner).or_default().push(r);
        }
    }
    let mut sized = HashSet::new();
    for r in edit.update.iter().chain(&edit.add) {
        let candidate = zones::checked(r);
        record::validate(&zone.name, &candidate)?;
        let owner = record::owner(&zone.name, &r.name)?;
        let here = after.get(&owner).map(Vec::as_slice).unwrap_or_default();
        let others: Vec<record::Record<'_>> = here
            .iter()
            .filter(|o| o.id != r.id && may_clash(r.rtype as u16, o.rtype as u16))
            .map(|o| zones::checked(o))
            .collect();
        record::check_set(&zone.name, &candidate, &others)?;
        if sized.insert((owner.clone(), r.rtype)) {
            let rrset = here
                .iter()
                .filter(|o| o.rtype == r.rtype)
                .map(|o| o.data.as_str());
            limits::check_rrset(&zone.name, &owner, r.rtype as u16, rrset)?;
        }
    }
    Ok(())
}

/// Whether a record of type `t` can clash with one of type `o` at its name
/// in [`record::check_set`]: a CNAME with anything, an ALIAS with A, AAAA
/// and ALIAS, and a record with the same of its type. Leaving out the
/// others changes no outcome and saves comparing whole RRsets of other
/// types.
fn may_clash(t: u16, o: u16) -> bool {
    let address = |t| t == rtype::A || t == rtype::AAAA;
    t == o
        || t == rtype::CNAME
        || o == rtype::CNAME
        || (t == record::TYPE_ALIAS && address(o))
        || (o == record::TYPE_ALIAS && address(t))
}

/// An answer being built.
struct Reply {
    id: u16,
    flags: u16,
    question: (u16, Vec<u8>),
    answers: (u16, Vec<u8>),
    authorities: (u16, Vec<u8>),
    /// The request's EDNS buffer size, if it had EDNS.
    edns: Option<u16>,
}

impl Reply {
    /// An answer with the request's id, opcode and RD.
    fn new(id: u16, request_flags: u16) -> Reply {
        Reply {
            id,
            flags: FLAG_QR | (request_flags & (0xF << 11)) | (request_flags & FLAG_RD),
            question: (0, Vec::new()),
            answers: (0, Vec::new()),
            authorities: (0, Vec::new()),
            edns: None,
        }
    }

    /// The request's first question. Only the first, as the nodes do: a
    /// request with thousands made an answer as large.
    fn question(&mut self, m: &Message<'_>) {
        self.question = match m.questions.first() {
            Some(q) => {
                let mut bytes = q.name.as_bytes().to_vec();
                bytes.extend_from_slice(&q.qtype.to_be_bytes());
                bytes.extend_from_slice(&q.qclass.to_be_bytes());
                (1, bytes)
            }
            None => (0, Vec::new()),
        };
    }

    /// A SOA for the zone, so that clients that look for the zone of a name
    /// by asking for its SOA (certbot's RFC 2136 plugin does) find it. The
    /// nodes serve the real one; this one has their serial but no names.
    fn soa(zone: &zone::Model) -> (Name, Vec<u8>) {
        let owner = Name::from_text(&zone.name).unwrap_or_default();
        let mut rd = vec![0, 0];
        for n in [zone.serial as u32, 3600, 600, 604_800, 300] {
            rd.extend_from_slice(&n.to_be_bytes());
        }
        (owner, rd)
    }

    fn answer_soa(&mut self, zone: &zone::Model) {
        let (owner, rd) = Reply::soa(zone);
        self.answers.0 += 1;
        push_rr(
            &mut self.answers.1,
            owner.as_bytes(),
            rtype::SOA,
            CLASS_IN,
            300,
            &rd,
        );
    }

    fn authority_soa(&mut self, zone: &zone::Model) {
        let (owner, rd) = Reply::soa(zone);
        self.authorities.0 += 1;
        push_rr(
            &mut self.authorities.1,
            owner.as_bytes(),
            rtype::SOA,
            CLASS_IN,
            300,
            &rd,
        );
    }

    /// The answer with `rcode`, cut to fit a UDP answer or a TCP one (whose
    /// length must fit 16 bits), signed with `signer` if given.
    fn finish(mut self, rc: u16, udp: bool, signer: Option<&Signer>) -> Vec<u8> {
        let (limit, tsig_room) = if udp {
            let limit = match self.edns {
                Some(size) => usize::from(size).clamp(MIN_MSG_SIZE, usize::from(UDP_SIZE)),
                None => MIN_MSG_SIZE,
            };
            // Room for a TSIG with a SHA-512 MAC.
            (limit, 128)
        } else {
            // Room for a TSIG with the longest key and algorithm names.
            (TCP_SIZE, 1024)
        };
        if self.len() + tsig_room > limit {
            self.answers = (0, Vec::new());
            self.authorities = (0, Vec::new());
            self.flags |= FLAG_TC;
        }
        let mut out = Vec::with_capacity(self.len());
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&(self.flags | (rc & 0xF)).to_be_bytes());
        for n in [
            self.question.0,
            self.answers.0,
            self.authorities.0,
            u16::from(self.edns.is_some()),
        ] {
            out.extend_from_slice(&n.to_be_bytes());
        }
        out.extend_from_slice(&self.question.1);
        out.extend_from_slice(&self.answers.1);
        out.extend_from_slice(&self.authorities.1);
        if self.edns.is_some() {
            push_rr(&mut out, &[0], rtype::OPT, UDP_SIZE, 0, &[]);
        }
        if let Some(s) = signer {
            s.sign(&mut out, unix_now());
        }
        out
    }

    fn len(&self) -> usize {
        wire::HEADER_LEN
            + self.question.1.len()
            + self.answers.1.len()
            + self.authorities.1.len()
            + if self.edns.is_some() { 11 } else { 0 }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The next length-prefixed message on `stream`, waiting at most TCP_IDLE
/// and never past `deadline`; `None` when it closes, idles or the deadline
/// has come.
async fn read_message<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    deadline: tokio::time::Instant,
) -> Option<Vec<u8>> {
    let left = deadline.saturating_duration_since(tokio::time::Instant::now());
    if left.is_zero() {
        return None;
    }
    let read = async {
        let mut len = [0; 2];
        stream.read_exact(&mut len).await?;
        let mut buf = vec![0; u16::from_be_bytes(len) as usize];
        stream.read_exact(&mut buf).await?;
        Ok::<_, std::io::Error>(buf)
    };
    tokio::time::timeout(left.min(TCP_IDLE), read)
        .await
        .ok()?
        .ok()
}

/// `answer` with its TCP length in front; `None` for one too long for the
/// 16-bit length (never sent with a wrapped length).
fn tcp_frame(answer: &[u8]) -> Option<Vec<u8>> {
    let Ok(len) = u16::try_from(answer.len()) else {
        tracing::error!(len = answer.len(), "answer too long for TCP: not sent");
        return None;
    };
    let mut framed = Vec::with_capacity(answer.len() + 2);
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(answer);
    Some(framed)
}

impl ReplayCache {
    /// Looks the update of `account` (its key's) with this MAC up and
    /// remembers it until `until`, the end of its signature's time window.
    fn remember(&mut self, account: &str, mac: &[u8], until: u64, now: u64) -> Fresh {
        if let Some(s) = self.entries.get(mac)
            && now <= s.until
        {
            return Fresh::Again(s.answer.clone());
        }
        self.expire(account, now);
        if self.by_account.get(account).map_or(0, VecDeque::len) >= MAX_SEEN_PER_ACCOUNT {
            return Fresh::Full;
        }
        if self.entries.len() >= MAX_SEEN {
            let accounts: Vec<String> = self.by_account.keys().cloned().collect();
            for a in accounts {
                self.expire(&a, now);
            }
            if self.entries.len() >= MAX_SEEN {
                return Fresh::Full;
            }
        }
        let (answer, receiver) = watch::channel(None);
        self.entries.insert(
            mac.to_vec(),
            Seen {
                until,
                answer: receiver,
            },
        );
        self.by_account
            .entry(account.to_string())
            .or_default()
            .push_back((until, mac.to_vec()));
        Fresh::New(answer)
    }

    /// Forgets the account's updates whose window has passed. They are in
    /// the order they came, which is near enough the order they end in
    /// (clocks and fudges differ by minutes at most): one that ends later
    /// can keep the next ones a while longer, never shorter.
    fn expire(&mut self, account: &str, now: u64) {
        let Some(queue) = self.by_account.get_mut(account) else {
            return;
        };
        while let Some((until, _)) = queue.front()
            && *until < now
        {
            let (until, mac) = queue.pop_front().expect("front exists");
            // The MAC may have come again after it ended: that entry stays.
            if self.entries.get(&mac).is_some_and(|s| s.until == until) {
                self.entries.remove(&mac);
            }
        }
        if queue.is_empty() {
            self.by_account.remove(account);
        }
    }
}

/// Each account's turns at applying updates.
#[derive(Default)]
struct AccountTurns {
    accounts: Mutex<HashMap<String, Arc<Semaphore>>>,
}

impl AccountTurns {
    /// A turn of `account`, waiting at most `wait`; `None` if none came.
    async fn turn(&self, account: &str, wait: Duration) -> Option<OwnedSemaphorePermit> {
        let turns = {
            let mut accounts = self.accounts.lock().unwrap_or_else(|e| e.into_inner());
            if accounts.len() >= MAX_SOURCES {
                // Accounts nobody is updating now.
                accounts.retain(|_, s| Arc::strong_count(s) > 1);
            }
            accounts
                .entry(account.to_string())
                .or_insert_with(|| Arc::new(Semaphore::new(UPDATES_PER_ACCOUNT)))
                .clone()
        };
        tokio::time::timeout(wait, turns.acquire_owned())
            .await
            .ok()?
            .ok()
    }
}

/// Open TCP connections per source.
#[derive(Clone, Default)]
struct TcpSources(Arc<Mutex<HashMap<IpAddr, usize>>>);

/// One of a source's connections; given back when dropped.
struct TcpSlot {
    sources: TcpSources,
    source: IpAddr,
}

impl TcpSources {
    /// A connection slot of `ip`'s source; `None` if it has all of its.
    fn take(&self, ip: IpAddr) -> Option<TcpSlot> {
        let source = source_of(ip);
        let mut open = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let n = open.entry(source).or_default();
        if *n >= MAX_TCP_CONNS_PER_SOURCE {
            return None;
        }
        *n += 1;
        Some(TcpSlot {
            sources: self.clone(),
            source,
        })
    }
}

impl Drop for TcpSlot {
    fn drop(&mut self) {
        let mut open = self.sources.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = open.get_mut(&self.source) {
            *n -= 1;
            if *n == 0 {
                open.remove(&self.source);
            }
        }
    }
}

/// The answer the first of an update sent again got, once it has one;
/// `None` if the first never got one.
async fn earlier_answer(mut answer: watch::Receiver<AnswerCell>) -> Option<Arc<[u8]>> {
    let first = tokio::time::timeout(REPLAY_WAIT, answer.wait_for(Option::is_some)).await;
    match first {
        Ok(Ok(a)) => a.clone(),
        _ => None,
    }
}

/// The request rate of each source, as token buckets.
#[derive(Default)]
struct Sources {
    /// Tokens left and when they were counted.
    buckets: HashMap<IpAddr, (f64, Instant)>,
}

impl Sources {
    /// Whether `ip` may send a request at `now`; takes a token if so.
    fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        let source = source_of(ip);
        if self.buckets.len() >= MAX_SOURCES && !self.buckets.contains_key(&source) {
            // Sources whose bucket is full again are as good as new.
            self.buckets.retain(|_, (tokens, at)| {
                *tokens + now.duration_since(*at).as_secs_f64() * SOURCE_RATE < SOURCE_BURST
            });
            if self.buckets.len() >= MAX_SOURCES {
                // Then the half quiet longest: a source sending now (a
                // flood among them) keeps its bucket, and its rate.
                let mut seen: Vec<Instant> = self.buckets.values().map(|(_, at)| *at).collect();
                let middle = seen.len() / 2;
                let (_, cut, _) = seen.select_nth_unstable(middle);
                let cut = *cut;
                self.buckets.retain(|_, (_, at)| *at > cut);
            }
        }
        let (tokens, at) = self.buckets.entry(source).or_insert((SOURCE_BURST, now));
        *tokens = (*tokens + now.duration_since(*at).as_secs_f64() * SOURCE_RATE).min(SOURCE_BURST);
        *at = now;
        if *tokens < 1.0 {
            return false;
        }
        *tokens -= 1.0;
        true
    }
}

/// The source a rate is kept for: the address, for IPv6 its /64 (one
/// host has all of it).
fn source_of(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let prefix = u128::from(v6) & !((1u128 << 64) - 1);
                IpAddr::V6(prefix.into())
            }
        },
        v4 => v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An UPDATE of `zone` adding these A records (owner, last octet).
    fn update_adding(zone: &str, adds: impl IntoIterator<Item = (String, u8)>) -> Vec<u8> {
        let adds: Vec<_> = adds.into_iter().collect();
        let mut msg = vec![0, 1, 0x28, 0, 0, 1, 0, 0];
        msg.extend_from_slice(&(adds.len() as u16).to_be_bytes());
        msg.extend_from_slice(&[0, 0]);
        msg.extend_from_slice(Name::from_text(zone).unwrap().as_bytes());
        msg.extend_from_slice(&[0, 6, 0, 1]);
        for (owner, last) in adds {
            let name = Name::from_text(&format!("{owner}.{zone}")).unwrap();
            push_rr(
                &mut msg,
                name.as_bytes(),
                rtype::A,
                CLASS_IN,
                60,
                &[192, 0, 2, last],
            );
        }
        msg
    }

    fn zone_model(name: &str) -> zone::Model {
        let now = now_micros();
        zone::Model {
            id: "z1".into(),
            name: name.into(),
            account_id: "a1".into(),
            serial: 1,
            created_at: now,
            updated_at: Some(now),
            dnssec_algorithm: 0,
            keys_version: 0,
            dnssec_removing_since: None,
            ds_state: String::new(),
            ds_checked_at: None,
            ds_error: String::new(),
            ds_ttl: 0,
            ds_absent_since: None,
            kind: zone::PRIMARY.into(),
        }
    }

    fn row(id: usize, name: &str, t: u16, data: &str) -> record_row::Model {
        let now = now_micros();
        record_row::Model {
            id: format!("r{id}"),
            zone_id: "z1".into(),
            name: name.into(),
            rtype: i32::from(t),
            ttl: 300,
            data: data.into(),
            created_at: now,
            updated_at: Some(now),
            weight: 0,
            health_check_id: None,
        }
    }

    /// A big update into a big zone stays fast: each add is checked against
    /// its own name only, not against the whole zone.
    #[test]
    fn big_update_into_big_zone() {
        let zone = zone_model("example.com");
        let rows: Vec<_> = (0..50_000)
            .map(|i| row(i, &format!("r{i}"), rtype::A, "192.0.2.1"))
            .collect();
        let request = update_adding("example.com", (0..2000).map(|i| (format!("n{i}"), 7)));
        let m = Message::parse(&request).unwrap();
        let started = Instant::now();
        let mut edit = plan::plan(&zone.name, rows.clone(), &m).unwrap();
        check_edit(&zone, &rows, &mut edit).unwrap();
        let took = started.elapsed();
        assert_eq!(edit.add.len(), 2000);
        assert!(took < Duration::from_secs(3), "took {took:?}");
    }

    /// Every rule between records of one name still holds.
    #[test]
    fn checks_against_the_name() {
        let zone = zone_model("example.com");
        let rows = vec![
            row(1, "www", rtype::CNAME, "target.example.net."),
            row(2, "mail", rtype::A, "192.0.2.1"),
        ];
        // An A next to the CNAME: refused by the plan (ignored, RFC 2136
        // 3.4.2.2), an A record twice: kept once, with the new TTL.
        let request = update_adding("example.com", [("www".into(), 1), ("mail".into(), 1)]);
        let m = Message::parse(&request).unwrap();
        let edit = plan::plan(&zone.name, rows.clone(), &m).unwrap();
        assert!(edit.add.is_empty() && edit.remove.is_empty(), "{edit:?}");
        assert_eq!(edit.update.len(), 1);
        assert_eq!((edit.update[0].id.as_str(), edit.update[0].ttl), ("r2", 60));

        // A record over the RRset size limit.
        let big = "x".repeat(40_000);
        let rows = vec![row(1, "t", rtype::TXT, &big)];
        let mut edit = Edit {
            add: vec![row(2, "t", rtype::TXT, &"y".repeat(30_000))],
            ..Edit::default()
        };
        let e = check_edit(&zone, &rows, &mut edit).unwrap_err();
        assert!(e.starts_with("t TXT records would take "), "{e}");
        // Not against another name's.
        let mut edit = Edit {
            add: vec![row(2, "u", rtype::TXT, &"y".repeat(30_000))],
            ..Edit::default()
        };
        check_edit(&zone, &rows, &mut edit).unwrap();

        // An ALIAS next to an A of the same name.
        let rows = vec![row(1, "@", rtype::A, "192.0.2.1")];
        let mut edit = Edit {
            add: vec![row(2, "@", record::TYPE_ALIAS, "target.example.net.")],
            ..Edit::default()
        };
        let e = check_edit(&zone, &rows, &mut edit).unwrap_err();
        assert!(e.contains("ALIAS"), "{e}");
    }

    /// A TCP answer never grows past the 65535 bytes its length prefix holds.
    #[test]
    fn tcp_answers_fit_the_length() {
        let mut reply = Reply::new(1, 0);
        for _ in 0..300 {
            reply.answers.0 += 1;
            push_rr(
                &mut reply.answers.1,
                &[0],
                rtype::TXT,
                CLASS_IN,
                60,
                &[0xAA; 255],
            );
        }
        assert!(reply.len() > 65_535);
        let answer = reply.finish(rcode::NOERROR, false, None);
        assert!(answer.len() <= 65_535, "{} bytes", answer.len());
        assert_ne!(wire::u16_at(&answer, 2) & FLAG_TC, 0, "TC set");
        assert!(tcp_frame(&answer).is_some());
        assert!(tcp_frame(&[0; 70_000]).is_none());
    }

    /// A refused request with many questions (thousands in a TCP request)
    /// gets only the first one back, not all of them.
    #[test]
    fn echoes_only_the_first_question() {
        let mut msg = vec![0, 1, 0x28, 0, 0, 200, 0, 0, 0, 0, 0, 0];
        let name = Name::from_text("a-rather-long-label.example.com").unwrap();
        for _ in 0..200 {
            msg.extend_from_slice(name.as_bytes());
            msg.extend_from_slice(&[0, 6, 0, 1]);
        }
        let m = Message::parse(&msg).unwrap();
        assert_eq!(m.questions.len(), 200);
        let mut reply = Reply::new(1, 0x2800);
        reply.question(&m);
        let answer = reply.finish(rcode::FORMERR, false, None);
        assert_eq!(wire::u16_at(&answer, 4), 1, "one question");
        let mut want = vec![0, 1];
        want.extend_from_slice(&(FLAG_QR | 0x2800 | rcode::FORMERR).to_be_bytes());
        want.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
        want.extend_from_slice(name.as_bytes());
        want.extend_from_slice(&[0, 6, 0, 1]);
        assert_eq!(answer, want);
    }

    /// An update sent again gets the first one's answer, once there is
    /// one; outside the time window it is new.
    #[tokio::test]
    async fn replay_cache() {
        let mut seen = ReplayCache::default();
        let mut remember = |mac: &[u8], now| seen.remember("k", mac, 1300, now);
        let Fresh::New(first) = remember(b"mac", 1000) else {
            panic!("first is new")
        };
        let Fresh::Again(again) = remember(b"mac", 1001) else {
            panic!("seen again")
        };
        let waiting = tokio::spawn(earlier_answer(again));
        first.send_replace(Some(b"answer".as_slice().into()));
        assert_eq!(
            waiting.await.unwrap().as_deref(),
            Some(b"answer".as_slice())
        );

        // The first never answered: no answer.
        let Fresh::New(first) = remember(b"other", 1000) else {
            panic!("first is new")
        };
        let Fresh::Again(again) = remember(b"other", 1000) else {
            panic!("seen again")
        };
        drop(first);
        assert_eq!(earlier_answer(again).await, None);

        // Past the end of its window (time signed + fudge) it is new.
        assert!(matches!(remember(b"mac", 1300), Fresh::Again(_)));
        assert!(matches!(remember(b"mac", 1301), Fresh::New(_)));
    }

    /// One account sending many updates (with any number of keys) fills its
    /// own share of the replay cache, not everyone's (with one shared cap of
    /// 50,000 for 600 s, about 85 cheap updates a second of one key made
    /// every key's SERVFAIL).
    #[test]
    fn replay_cache_share_per_account() {
        let mut seen = ReplayCache::default();
        let now = 1000;
        for i in 0..MAX_SEEN_PER_ACCOUNT {
            let mac = format!("flood-{i}");
            assert!(matches!(
                seen.remember("flood", mac.as_bytes(), now + 300, now),
                Fresh::New(_)
            ));
        }
        assert!(matches!(
            seen.remember("flood", b"one more", now + 300, now),
            Fresh::Full
        ));
        assert!(matches!(
            seen.remember("other", b"mac", now + 300, now),
            Fresh::New(_)
        ));
        // Once their window has passed, the flooding key's updates go.
        assert!(matches!(
            seen.remember("flood", b"one more", now + 400, now + 301),
            Fresh::New(_)
        ));
        assert_eq!(seen.by_account["flood"].len(), 1);
        assert_eq!(seen.entries.len(), 2);
    }

    /// A connection's lifetime only cuts the wait for its next message (it
    /// was a timeout around the whole connection, which could cancel an
    /// update being handled and lose its answer for the replay cache).
    #[tokio::test]
    async fn tcp_lifetime_between_messages() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let now = tokio::time::Instant::now;
        client.write_all(&[0, 3, 1, 2, 3]).await.unwrap();
        let deadline = now() + Duration::from_millis(200);
        assert_eq!(
            read_message(&mut server, deadline).await,
            Some(vec![1, 2, 3])
        );
        // Waiting for the next one ends at the deadline, not after TCP_IDLE.
        let started = now();
        assert_eq!(read_message(&mut server, deadline).await, None);
        assert!(started.elapsed() < Duration::from_secs(1));
        // Past it, a waiting message is not read.
        client.write_all(&[0, 1, 9]).await.unwrap();
        assert_eq!(read_message(&mut server, now()).await, None);
    }

    /// One account's updates take at most UPDATES_PER_ACCOUNT turns; other
    /// accounts are not held up.
    #[tokio::test]
    async fn account_turns() {
        let turns = AccountTurns::default();
        let wait = Duration::from_millis(50);
        let a1 = turns.turn("a", wait).await.expect("first turn");
        let _a2 = turns.turn("a", wait).await.expect("second turn");
        assert!(turns.turn("a", wait).await.is_none(), "a third waits");
        let _b = turns.turn("b", wait).await.expect("b's turn");
        drop(a1);
        assert!(turns.turn("a", wait).await.is_some(), "a's turn again");
    }

    /// One source holds at most MAX_TCP_CONNS_PER_SOURCE connections (an
    /// IPv6 /64 is one source); a closed one gives its slot back.
    #[test]
    fn tcp_connections_per_source() {
        let sources = TcpSources::default();
        let a: IpAddr = "2001:db8::1".parse().unwrap();
        let a2: IpAddr = "2001:db8::2".parse().unwrap();
        let mut held: Vec<TcpSlot> = (0..MAX_TCP_CONNS_PER_SOURCE)
            .map(|_| sources.take(a).expect("a slot"))
            .collect();
        assert!(sources.take(a2).is_none(), "same /64");
        assert!(sources.take("192.0.2.1".parse().unwrap()).is_some());
        held.pop();
        assert!(sources.take(a).is_some());
        drop(held);
        assert!(sources.0.lock().unwrap().is_empty());
    }

    /// One source gets its burst, then its rate; others are not held up.
    #[test]
    fn source_rates() {
        let mut sources = Sources::default();
        let now = Instant::now();
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let b: IpAddr = "2001:db8::1".parse().unwrap();
        let b2: IpAddr = "2001:db8::2".parse().unwrap();
        let allowed = (0..1000).filter(|_| sources.allow(a, now)).count();
        assert_eq!(allowed, SOURCE_BURST as usize);
        assert!(sources.allow(b, now));
        let later = now + Duration::from_millis(100);
        let allowed = (0..1000).filter(|_| sources.allow(a, later)).count();
        assert_eq!(allowed, (SOURCE_RATE / 10.0) as usize);
        // One /64 is one source.
        let allowed = (0..1000).filter(|_| sources.allow(b2, now)).count();
        assert_eq!(allowed, SOURCE_BURST as usize - 1);
    }

    /// With every slot taken, new sources push out the longest quiet ones,
    /// not everyone: a source over its rate stays over it.
    #[test]
    fn full_source_table_keeps_busy_sources() {
        let mut sources = Sources::default();
        let start = Instant::now();
        for i in 0..MAX_SOURCES as u32 - 1 {
            assert!(sources.allow(IpAddr::from((0x0a00_0000 + i).to_be_bytes()), start));
        }
        let flood: IpAddr = "192.0.2.1".parse().unwrap();
        let now = start + Duration::from_millis(1);
        while sources.allow(flood, now) {}
        // The table is full; a new source comes in.
        assert!(sources.allow("198.51.100.1".parse().unwrap(), now));
        assert!(sources.buckets.len() < MAX_SOURCES);
        assert!(
            !sources.allow(flood, now),
            "the flood is still over its rate"
        );
    }
}
