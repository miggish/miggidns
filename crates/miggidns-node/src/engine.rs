//! Answers queries from the zone index. Synchronous; the steps that wait
//! on the network (an ALIAS target upstream, forwarding an update, sending
//! a zone transfer) are handed back to the caller as an Outcome.

mod additional;
mod referral;

use crate::{
    alias::{AliasCache, Resolved, Upstream},
    cookie::{self, Cookies},
    dnssec::{self, KeyError, KeyStore, RrsetToSign, ZoneKey},
    health::{self, Health},
    notify::{Notifier, Queued},
    rdata,
    stats::{self, LogLimit, Shard, Stats},
    transfer,
    wire::{self, NO_SLOT, Name, Parsed, QNAME, Query, Response, Rr, edns, rcode, rtype},
    zone::{self, Index, NodeId, SetId, Zone},
};
use arc_swap::ArcSwap;
use miggidns_dns::{message::Message, tsig, xfr};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tracing::{debug, error, info, warn};

/// The EDNS buffer size we advertise and the most we send over UDP: under
/// the common 1280-byte IPv6 MTU once headers are counted.
pub const ADVERTISED_UDP_SIZE: usize = 1232;
const ANY_TTL: u32 = 3600;
const MAX_CNAME_DEPTH: usize = 8;
const MAX_ALIAS_DEPTH: usize = 8;
/// Updates forwarded at once; more are refused.
pub const MAX_FORWARDS: usize = 8;
/// Updates forwarded at once from one source (see PerSource): a flood from
/// one place leaves the other slots to everyone else. Clients send one
/// update at a time and wait for its answer.
pub const MAX_FORWARDS_PER_SOURCE: usize = 2;
/// UDP updates forwarded per second, node-wide; more are answered SERVFAIL with
/// TC so the client retries over TCP, where a source cannot be spoofed.
pub const MAX_UDP_FORWARDS_PER_SEC: u64 = 20;
/// How long a key the control plane does not know (BADKEY) is answered
/// BADKEY here without asking it again. Key names are generated when a key
/// is made, so no client uses one before it exists.
const BAD_KEY_TTL: Duration = Duration::from_secs(60);
const MAX_BAD_KEYS: usize = 1024;
/// The largest DNS message over TCP: its length prefix is 16 bits.
pub const MAX_TCP_MESSAGE: usize = 65535;
/// RFC 8914 EDE 22, No Reachable Authority: an expired secondary zone.
const EDE_NO_REACHABLE_AUTHORITY: u16 = 22;

/// What the SOA needs beyond the zones table.
#[derive(Clone)]
pub struct SoaConfig {
    pub mname: Name,
    pub rname: Name,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub minimum: u32,
}

impl Default for SoaConfig {
    fn default() -> Self {
        SoaConfig {
            mname: Name::from_text(miggidns_dns::zonefile::DEFAULT_SOA_MNAME).unwrap(),
            rname: Name::from_text(miggidns_dns::zonefile::DEFAULT_SOA_RNAME).unwrap(),
            refresh: 86400,
            retry: 7200,
            expire: 1209600,
            minimum: 300,
        }
    }
}

pub struct Config {
    /// Reported as the EDNS NSID when asked for.
    pub nsid: Vec<u8>,
    pub dnssec: bool,
    pub soa: SoaConfig,
    /// Where TSIG-signed updates go; None answers them NOTIMP.
    pub forward: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// out holds the response.
    Reply,
    /// Nothing is sent.
    Drop,
    /// An ALIAS target outside the served zones must be looked up upstream;
    /// call handle again with the result.
    Upstream(Name, u16),
    /// Forward the packet as it is to the update address. A forward slot is
    /// held: release it with Engine::forward_done(peer).
    Forward,
    /// An AXFR or IXFR over TCP: Engine::transfer answers it.
    Transfer,
}

/// An upstream lookup done for an earlier Outcome::Upstream.
pub struct UpstreamAnswer {
    pub name: Name,
    pub qtype: u16,
    pub result: Resolved,
}

/// Per-thread buffers, reused for every query.
#[derive(Default)]
pub struct Scratch {
    resp: Response,
    types: Vec<u16>,
    rrs: Vec<Rr>,
    rdatas: Vec<Vec<u8>>,
    /// Signs the answer being made, to a query signed with the zone's
    /// transfer key.
    signer: Option<tsig::Signer>,
    /// Where answers are counted; None counts nothing.
    shard: Option<Arc<Shard>>,
    /// Length of the query being answered.
    query_len: usize,
    /// When the query being answered was taken up (counting only).
    started: Option<Instant>,
}

impl Scratch {
    /// Buffers that count answers into shard.
    pub fn counting(shard: Arc<Shard>) -> Scratch {
        Scratch {
            shard: Some(shard),
            ..Default::default()
        }
    }

    /// When the last query handled was taken up; an answer that has to wait
    /// for an upstream lookup carries it over with resumed.
    pub fn started(&self) -> Option<Instant> {
        self.started
    }

    /// Buffers that count into shard, for answering a query taken up at
    /// started.
    pub fn resumed(shard: Arc<Shard>, started: Option<Instant>) -> Scratch {
        Scratch {
            shard: Some(shard),
            started,
            ..Default::default()
        }
    }

    fn took(&self) -> Duration {
        self.started.map(|t| t.elapsed()).unwrap_or_default()
    }
}

pub struct Engine {
    pub index: ArcSwap<Index>,
    pub cfg: Config,
    cookies: Cookies,
    keys: KeyStore,
    pub upstream: Option<Arc<Upstream>>,
    pub alias_cache: Arc<AliasCache>,
    forwards: AtomicUsize,
    /// Forwards in flight per source, so that one cannot take them all.
    forward_sources: PerSource,
    /// Key and algorithm (lower-case wire names) the control plane answered
    /// BADKEY for, until when the node answers that itself.
    bad_keys: Mutex<HashMap<KeyId, Instant>>,
    /// Updates refused here: a client can send as many as it likes.
    update_log: LogLimit,
    /// Failed ALIAS lookups: one per query for a broken target.
    alias_log: LogLimit,
    /// UDP updates forwarded per second (a LogLimit counts any event).
    udp_forward_rate: LogLimit,
    /// Zone transfers running and started, per source and node-wide.
    transfers: transfer::Limiter,
    /// The TSIG keys zone transfers are signed with.
    pub transfer_keys: transfer::Keys,
    /// NOTIFYs accepted, for the control plane.
    pub notifier: Notifier,
    /// Transfers and NOTIFYs refused: a client can send as many as it likes.
    xfr_log: LogLimit,
    pub stats: Arc<Stats>,
    /// Health checks and the control plane's decisions on them, which pool
    /// RRsets are answered by.
    pub health: Arc<Health>,
}

/// Counts what each source holds of a shared limit (TCP connections,
/// update forwards), so that no single source can take all of it. A source
/// is an IPv4 address or an IPv6 /64: what one host commonly has, and a
/// v6 host has a whole /64 to pick addresses from.
pub struct PerSource {
    max: usize,
    held: Mutex<HashMap<IpAddr, usize>>,
}

impl PerSource {
    pub fn new(max: usize) -> PerSource {
        PerSource {
            max,
            held: Mutex::new(HashMap::new()),
        }
    }

    /// Takes one for ip's source; false when it already holds max.
    pub fn acquire(&self, ip: IpAddr) -> bool {
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        let n = held.entry(source_of(ip)).or_insert(0);
        if *n >= self.max {
            return false;
        }
        *n += 1;
        true
    }

    /// Gives back one that acquire took.
    pub fn release(&self, ip: IpAddr) {
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        let src = source_of(ip);
        if let Some(n) = held.get_mut(&src) {
            *n -= 1;
            if *n == 0 {
                held.remove(&src);
            }
        }
    }
}

/// The source an address counts against: IPv4 (also as mapped into IPv6,
/// as a dual-stack socket reports it) as is, IPv6 by its /64.
pub(crate) fn source_of(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::from([s[0], s[1], s[2], s[3], 0, 0, 0, 0])
        }
        v4 => v4,
    }
}

/// A TSIG key's identity for the BADKEY cache: its name and algorithm,
/// lower-case wire names.
type KeyId = (Box<[u8]>, Box<[u8]>);

fn key_id(t: &wire::Tsig) -> KeyId {
    (
        t.key.to_lowercase().as_bytes().into(),
        t.algorithm.to_lowercase().as_bytes().into(),
    )
}

enum Lookup {
    /// The set answers (the qtype, or a CNAME). wildcard: synthesized from a
    /// wildcard, so the owner is the query name.
    Found(SetId, bool),
    /// The name exists without the type; the node (if it has records) gives
    /// the NSEC bitmap.
    NoData(Option<NodeId>),
    NxDomain,
    /// A or AAAA at a name with an ALIAS.
    Alias(NodeId),
}

enum Target {
    Addrs(Vec<IpAddr>, u32),
    Upstream(Name),
    Failed(String),
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Whether name (lower case) is zone or below it; the relative part.
fn in_zone<'a>(name: &'a [u8], zone: &[u8]) -> Option<&'a [u8]> {
    let rel_len = name.len().checked_sub(zone.len())?;
    if &name[rel_len..] != zone {
        return None;
    }
    // Only on a label boundary.
    let mut i = 0;
    while i < rel_len {
        i += 1 + name[i] as usize;
    }
    (i == rel_len).then(|| &name[..rel_len])
}

impl Engine {
    pub fn new(index: Index, cfg: Config, keys: KeyStore, upstream: Option<Upstream>) -> Engine {
        Engine {
            index: ArcSwap::from_pointee(index),
            cfg,
            cookies: Cookies::new(),
            keys,
            upstream: upstream.map(Arc::new),
            alias_cache: Arc::new(AliasCache::new(10000)),
            forwards: AtomicUsize::new(0),
            forward_sources: PerSource::new(MAX_FORWARDS_PER_SOURCE),
            bad_keys: Mutex::new(HashMap::new()),
            update_log: LogLimit::new(5),
            alias_log: LogLimit::new(5),
            udp_forward_rate: LogLimit::with_window(
                MAX_UDP_FORWARDS_PER_SEC,
                Duration::from_secs(1),
            ),
            transfers: transfer::Limiter::default(),
            transfer_keys: transfer::Keys::default(),
            notifier: Notifier::default(),
            xfr_log: LogLimit::new(5),
            stats: Arc::new(Stats::default()),
            health: Arc::new(Health::default()),
        }
    }

    /// Releases the forward slot an Outcome::Forward for a query from peer
    /// held.
    pub fn forward_done(&self, peer: SocketAddr) {
        self.forwards.fetch_sub(1, Ordering::Release);
        self.forward_sources.release(peer.ip());
    }

    /// Learns from the control plane's answer to a forwarded update: a
    /// BADKEY means it has no such key (or not with that algorithm), and
    /// the node answers that itself for BAD_KEY_TTL.
    pub fn forward_answered(&self, pkt: &[u8], resp: &[u8]) {
        if resp.len() < wire::HEADER_LEN || (resp[3] & 0xF) as u16 != rcode::NOTAUTH {
            return;
        }
        let answer_error = Message::parse(resp)
            .and_then(|m| m.additionals.last().map(|rr| (rr.rtype, rr.start)))
            .filter(|&(t, _)| t == rtype::TSIG)
            .and_then(|(_, at)| wire::parse_tsig(resp, at))
            .map(|t| t.error);
        if answer_error != Some(wire::tsig_error::BADKEY) {
            return;
        }
        let Parsed::Ok(q) = wire::parse_query(pkt) else {
            return;
        };
        let Some(t) = q.tsig_at.and_then(|at| wire::parse_tsig(pkt, at)) else {
            return;
        };
        let now = Instant::now();
        let mut bad = self.bad_keys.lock().unwrap_or_else(|e| e.into_inner());
        if bad.len() >= MAX_BAD_KEYS {
            bad.retain(|_, until| now < *until);
            if bad.len() >= MAX_BAD_KEYS {
                bad.clear();
            }
        }
        bad.insert(key_id(&t), now + BAD_KEY_TTL);
    }

    /// Whether the control plane lately answered BADKEY for t's key and
    /// algorithm.
    fn known_bad_key(&self, t: &wire::Tsig) -> bool {
        let bad = self.bad_keys.lock().unwrap_or_else(|e| e.into_inner());
        bad.get(&key_id(t))
            .is_some_and(|until| Instant::now() < *until)
    }

    /// The response to an update that could not be forwarded: SERVFAIL with
    /// the question.
    pub fn forward_failed(&self, pkt: &[u8], s: &mut Scratch, out: &mut Vec<u8>) {
        if let Parsed::Ok(q) = wire::parse_query(pkt) {
            s.resp.reset(&q);
            s.resp.rcode = rcode::SERVFAIL;
            s.resp.encode(&[], out);
        }
    }

    pub fn handle(
        &self,
        pkt: &[u8],
        peer: SocketAddr,
        tr: Transport,
        up: Option<&UpstreamAnswer>,
        s: &mut Scratch,
        out: &mut Vec<u8>,
    ) -> Outcome {
        s.query_len = pkt.len();
        // A query handed back for an upstream lookup leaves its signer here.
        s.signer = None;
        // An upstream answer resumes a query taken up before.
        if s.shard.is_some() && (up.is_none() || s.started.is_none()) {
            s.started = Some(Instant::now());
        }
        let q = match wire::parse_query(pkt) {
            Parsed::Drop => {
                if let Some(sh) = &s.shard {
                    sh.dropped();
                }
                return Outcome::Drop;
            }
            Parsed::Reject(rc) => {
                wire::encode_reject(pkt, rc, out);
                if let Some(sh) = &s.shard {
                    sh.no_zone(rc, s.took());
                }
                return Outcome::Reply;
            }
            Parsed::FormErr(q) => {
                s.resp.reset(&q);
                self.finish(&q, None, rcode::FORMERR, tr, s, out);
                return Outcome::Reply;
            }
            Parsed::Ok(q) => q,
        };
        s.resp.reset(&q);
        debug!(id = q.id, qname = %q.qname, qtype = q.qtype, "Question");

        // Before EDNS: a forwarded update goes on byte for byte; its TSIG
        // covers the OPT record too.
        if q.opcode == wire::opcode::UPDATE && self.cfg.forward.is_some() {
            return self.update(&q, pkt, peer, tr, s, out);
        }

        // RFC 3225 3: the DO bit is copied into the response.
        let mut do_bit = q.edns.as_ref().is_some_and(|e| e.dnssec_ok);
        if let Some(rc) = self.apply_edns(&q, pkt, peer, do_bit, s) {
            self.finish(&q, None, rc, tr, s, out);
            return Outcome::Reply;
        }
        // RFC 1996: a NOTIFY asks about a zone's SOA; other questions are
        // no NOTIFY the node knows and get NOTIMP.
        if q.opcode == xfr::OPCODE_NOTIFY && q.qtype == rtype::SOA && q.qclass == wire::CLASS_IN {
            self.notify(&q, pkt, peer, tr, s, out);
            return Outcome::Reply;
        }
        if q.opcode != wire::opcode::QUERY {
            self.finish(&q, None, rcode::NOTIMP, tr, s, out);
            return Outcome::Reply;
        }
        // Only IN data is stored.
        if q.qclass != wire::CLASS_IN {
            self.finish(&q, None, rcode::REFUSED, tr, s, out);
            return Outcome::Reply;
        }
        if q.qtype == rtype::AXFR || q.qtype == rtype::IXFR {
            if tr == Transport::Tcp {
                return Outcome::Transfer;
            }
            add_ede(&mut s.resp, edns::EDE_PROHIBITED);
            self.finish(&q, None, rcode::REFUSED, tr, s, out);
            return Outcome::Reply;
        }

        let lower = q.qname.to_lowercase();
        let index = self.index.load();
        let Some((mut z, mut rel_len)) = index.find_zone(lower.as_bytes()) else {
            add_ede(&mut s.resp, edns::EDE_NOT_AUTHORITATIVE);
            self.finish(&q, None, rcode::REFUSED, tr, s, out);
            return Outcome::Reply;
        };
        // RFC 4035 3.1.4.1: DS at a zone's apex belongs to the parent's side
        // of the cut; when the parent is served here too, it answers.
        if q.qtype == rtype::DS
            && rel_len == 0
            && let Some(parent) = ds_parent(&index, lower.as_bytes())
        {
            (z, rel_len) = parent;
        }
        let z: &Zone = z;
        if let Some(key) = self.query_key(&q, pkt, z) {
            let Some(m) = Message::parse(pkt) else {
                self.finish(&q, None, rcode::FORMERR, tr, s, out);
                return Outcome::Reply;
            };
            let now = now_secs();
            match tsig::verify_request(&m, &key, now) {
                Ok(signer) => s.signer = Some(signer),
                Err(e) => {
                    self.tsig_failed(&q, &m, e, Some(&key), tr, now, s, out);
                    return Outcome::Reply;
                }
            }
        }
        // RFC 1035 4.3.5: a secondary zone past its expire is not served.
        if transfer::expired(z) {
            add_ede(&mut s.resp, EDE_NO_REACHABLE_AUTHORITY);
            self.finish(&q, Some(z), rcode::SERVFAIL, tr, s, out);
            return Outcome::Reply;
        }
        s.resp.aa = true;

        // Keys from the control plane win over key files.
        let file_key = if z.signing.is_some() {
            None
        } else {
            match self.file_key(z) {
                Ok(k) => k,
                Err(e) => {
                    error!(id = q.id, zone = %z.text, err = %e, "Failed to load zone key");
                    self.finish(&q, Some(z), rcode::SERVFAIL, tr, s, out);
                    return Outcome::Reply;
                }
            }
        };
        let key = z
            .signing
            .as_deref()
            .map(|sg| &sg.zsk)
            .or(file_key.as_deref());
        if key.is_none() {
            do_bit = false;
        }
        let kd = if do_bit { key } else { None };
        let rel = &lower.as_bytes()[..rel_len];

        let rc = match self.answer(&q, z, rel, kd, key, up, s) {
            Ok(rc) => rc,
            Err(o) => return o,
        };
        self.finish(&q, Some(z), rc, tr, s, out);
        Outcome::Reply
    }

    /// The transfer key of z, if q is signed with a key of that name: a
    /// secondary signs its SOA query with it and takes only a signed answer
    /// (RFC 8945 5.3).
    ///
    /// A query signed with any other key is answered as an unsigned one, not
    /// BADKEY: clients of dynamic updates sign queries with their update
    /// key, which only the control plane has, and some take the unsigned
    /// answer.
    fn query_key(&self, q: &Query, pkt: &[u8], z: &Zone) -> Option<tsig::Key> {
        let t = wire::parse_tsig(pkt, q.tsig_at?)?;
        let name = z.settings.as_deref()?.transfer_key.as_deref()?;
        self.transfer_key(z, name)
            .filter(|k| t.key.eq_ignore_case(&k.name))
    }

    /// The transfer key of z, if the one loaded is the one named name in
    /// its settings.
    fn transfer_key(&self, z: &Zone, name: &str) -> Option<tsig::Key> {
        self.transfer_keys
            .get(&z.text)
            .filter(|k| *k.name_text() == *name)
    }

    /// The key file key of z: dnssec on and a key on disk.
    fn file_key(&self, z: &Zone) -> Result<Option<Arc<ZoneKey>>, String> {
        if !self.cfg.dnssec {
            return Ok(None);
        }
        match self.keys.zone_key(&z.text) {
            Ok(k) => Ok(Some(k)),
            Err(KeyError::NoKey) => Ok(None),
            Err(KeyError::Failed(e)) => Err(e),
        }
    }

    /// Fills the response for a query in zone z; returns its rcode. kd is
    /// the key when the answer is to be signed; key is the zone's key
    /// regardless (with a key file it decides whether DNSKEY is answered;
    /// with keys from the control plane, z.signing does).
    #[allow(clippy::too_many_arguments)]
    fn answer(
        &self,
        q: &Query,
        z: &Zone,
        rel: &[u8],
        kd: Option<&ZoneKey>,
        key: Option<&ZoneKey>,
        up: Option<&UpstreamAnswer>,
        s: &mut Scratch,
    ) -> Result<u16, Outcome> {
        let t = q.qtype;
        // The apex SOA and DNSKEY are not rows in the records table.
        if rel.is_empty() {
            if t == rtype::SOA {
                let rr = self.soa_rr(z, QNAME, &mut s.resp);
                s.resp.answer.push(rr);
                return Ok(self.sign_answer(z, kd, s));
            }
            if let Some(sg) = z.signing.as_deref() {
                // DNSKEY, CDS, CDNSKEY: signed by the KSK in the control
                // plane, served with its signatures.
                if let Some(set) = sg.apex(t) {
                    for rd in &set.rdatas {
                        let rd = s.resp.local_rdata(|b| b.extend_from_slice(rd));
                        s.resp
                            .answer
                            .push(Rr::local(QNAME, t, sg.apex_ttl, rd, NO_SLOT));
                    }
                    if kd.is_some() {
                        for sig in &set.rrsigs {
                            let rd = s.resp.local_rdata(|b| b.extend_from_slice(sig));
                            s.resp.answer.push(Rr::local(
                                QNAME,
                                rtype::RRSIG,
                                sg.apex_ttl,
                                rd,
                                NO_SLOT,
                            ));
                        }
                    }
                    return Ok(rcode::NOERROR);
                }
            } else if t == rtype::DNSKEY
                && let Some(k) = key
            {
                let rd = s
                    .resp
                    .local_rdata(|b| b.extend_from_slice(&k.dnskey_rdata()));
                let slot = zone::dnskey_slot(z) as u32;
                s.resp.answer.push(Rr::local(
                    QNAME,
                    rtype::DNSKEY,
                    dnssec::DNSKEY_TTL,
                    rd,
                    slot,
                ));
                return Ok(self.sign_answer(z, kd, s));
            }
        }

        // At or below a cut the child is authoritative, except for DS at the
        // cut itself, which the parent answers.
        if let Some((cut_len, ns_set)) = find_cut(z, rel)
            && !(t == rtype::DS && cut_len == rel.len())
        {
            return Ok(self.referral(z, rel, cut_len, ns_set, kd, s));
        }

        let found = lookup(z, rel, t);
        if t == rtype::ANY && !matches!(found, Lookup::NxDomain) {
            // RFC 8482 4.2: one HINFO instead of every RRset.
            let rd = s
                .resp
                .local_rdata(|b| b.extend_from_slice(b"\x07RFC8482\x00"));
            s.resp
                .answer
                .push(Rr::local(QNAME, rtype::HINFO, ANY_TTL, rd, NO_SLOT));
            return Ok(self.sign_answer(z, kd, s));
        }
        let missing = |node, nx| Missing {
            owner: QNAME,
            apex: rel.is_empty(),
            node,
            nx,
        };
        match found {
            Lookup::Alias(node) => match self.alias_rrs(z, node, QNAME, t, up, s) {
                Err(Some(o)) => Err(o),
                Err(None) => Ok(rcode::SERVFAIL),
                Ok(0) => Ok(self.negative(z, t, missing(Some(node), false), kd, s)),
                Ok(_) => Ok(self.sign_answer(z, kd, s)),
            },
            Lookup::NoData(node) => Ok(self.negative(z, t, missing(node, false), kd, s)),
            Lookup::NxDomain => Ok(self.negative(z, t, missing(None, true), kd, s)),
            Lookup::Found(set, wildcard) => {
                if z.set(set).is_empty() {
                    // Rows exist but none could be served: our data is bad,
                    // not the name absent.
                    error!(zone = %z.text, qname = %q.qname, rtype = z.set(set).rtype, "Every record of the RRset is malformed");
                    return Ok(rcode::SERVFAIL);
                }
                push_set(z, set, QNAME, wildcard, &self.health, &mut s.resp.answer);
                let end = if t == rtype::CNAME {
                    None
                } else {
                    self.chase_cname(z, t, up, s)?
                };
                let rc = self.sign_answer(z, kd, s);
                if rc == rcode::NOERROR {
                    if let Some(end) = end {
                        return Ok(self.negative(z, t, end, kd, s));
                    }
                    self.target_addresses(z, kd, s);
                }
                Ok(rc)
            }
        }
    }

    /// Appends the A or AAAA RRs the ALIAS at node answers with, owned by
    /// the pool name owner; returns how many. Err(None): the lookup failed
    /// (logged).
    fn alias_rrs(
        &self,
        z: &Zone,
        node: NodeId,
        owner: u16,
        qtype: u16,
        up: Option<&UpstreamAnswer>,
        s: &mut Scratch,
    ) -> Result<usize, Option<Outcome>> {
        let alias = z.find_set(node, rtype::ALIAS).expect("an ALIAS set");
        let Some(rd) = z.first(alias) else {
            if let Some(held_back) = self.alias_log.allow() {
                error!(zone = %z.text, name = %s.resp.names[owner as usize], held_back, "ALIAS record is malformed");
            }
            return Err(None);
        };
        let target = Name::from_wire(rd);
        let (addrs, ttl) = match self.resolve_target(&target, qtype, 0, up) {
            Target::Addrs(a, t) => (a, t),
            Target::Upstream(n) => return Err(Some(Outcome::Upstream(n, qtype))),
            Target::Failed(e) => {
                // Every query for the name fails the same way until the
                // failure is forgotten (alias::FAILURE_TTL): logged a few
                // times per window, with how many were held back.
                if let Some(held_back) = self.alias_log.allow() {
                    error!(zone = %z.text, name = %s.resp.names[owner as usize], target = %target, rtype = qtype, err = %e, held_back, "ALIAS lookup failed");
                }
                return Err(None);
            }
        };
        let ttl = z.set(alias).ttl.min(ttl);
        let n = addrs.len();
        for ip in addrs {
            let (rd, rt) = match ip {
                IpAddr::V4(v4) => (
                    s.resp.local_rdata(|b| b.extend_from_slice(&v4.octets())),
                    rtype::A,
                ),
                IpAddr::V6(v6) => (
                    s.resp.local_rdata(|b| b.extend_from_slice(&v6.octets())),
                    rtype::AAAA,
                ),
            };
            s.resp.answer.push(Rr::local(owner, rt, ttl, rd, NO_SLOT));
        }
        Ok(n)
    }

    /// The qtype addresses of an ALIAS target: from the index when this
    /// node is authoritative for it, else upstream.
    fn resolve_target(
        &self,
        target: &Name,
        qtype: u16,
        depth: usize,
        up: Option<&UpstreamAnswer>,
    ) -> Target {
        if depth >= MAX_ALIAS_DEPTH {
            return Target::Failed(format!(
                "more than {MAX_ALIAS_DEPTH} ALIAS/CNAME hops at {target}"
            ));
        }
        let lower = target.to_lowercase();
        let index = self.index.load();
        let Some((z, rel_len)) = index.find_zone(lower.as_bytes()) else {
            return self.upstream_target(lower, qtype, up);
        };
        if transfer::expired(z) {
            return Target::Failed(format!("zone {} has expired", z.text));
        }
        let rel = &lower.as_bytes()[..rel_len];
        if find_cut(z, rel).is_some() {
            // The child zone holds the answer, not us.
            return self.upstream_target(lower, qtype, up);
        }
        match lookup(z, rel, qtype) {
            Lookup::Alias(node) => match z.first(z.find_set(node, rtype::ALIAS).unwrap()) {
                Some(rd) => self.resolve_target(&Name::from_wire(rd), qtype, depth + 1, up),
                None => Target::Failed(format!("malformed ALIAS at {target}")),
            },
            Lookup::Found(set, _) => {
                let st = z.set(set);
                if st.broken() {
                    return Target::Failed(format!("malformed record at {target}"));
                }
                if st.rtype == rtype::CNAME {
                    // A CNAME is alone at its name, so it is the whole answer.
                    let next = Name::from_wire(z.first(set).unwrap());
                    return match self.resolve_target(&next, qtype, depth + 1, up) {
                        Target::Addrs(addrs, t) => Target::Addrs(addrs, st.ttl.min(t)),
                        other => other,
                    };
                }
                let addr = |(a, b): (u32, u32)| {
                    let d = &z.data[a as usize..b as usize];
                    if d.len() == 4 {
                        IpAddr::from(<[u8; 4]>::try_from(d).unwrap())
                    } else {
                        IpAddr::from(<[u8; 16]>::try_from(d).unwrap())
                    }
                };
                // A pool answers the ALIAS as it answers a query for it.
                if let Some(members) = z.pool(set) {
                    let unhealthy = self.health.unhealthy();
                    let choice = health::choose(members, &unhealthy, health::random);
                    let addrs = z
                        .rdata(set)
                        .enumerate()
                        .filter(|&(i, _)| choice.answers(i, members, &unhealthy))
                        .map(|(_, rd)| addr(rd))
                        .collect();
                    return Target::Addrs(addrs, st.ttl.min(health::POOL_TTL));
                }
                Target::Addrs(z.rdata(set).map(addr).collect(), st.ttl)
            }
            Lookup::NoData(_) | Lookup::NxDomain => {
                Target::Addrs(Vec::new(), z.min_ttl_or(self.cfg.soa.minimum))
            }
        }
    }

    fn upstream_target(&self, name: Name, qtype: u16, up: Option<&UpstreamAnswer>) -> Target {
        if let Some(u) = up
            && u.qtype == qtype
            && u.name == name
        {
            return match &u.result {
                Ok((a, t)) => Target::Addrs(a.clone(), *t),
                Err(e) => Target::Failed(e.clone()),
            };
        }
        if self.upstream.is_none() {
            return Target::Failed("no upstream resolver for ALIAS targets".into());
        }
        let rt = tokio::runtime::Handle::try_current().ok();
        if let Some(c) = self.alias_cache.get(name.as_bytes(), qtype, rt.is_some()) {
            if c.refresh
                && let (Some(rt), Some(up)) = (rt, self.upstream.clone())
            {
                // Answered from the cache; its replacement is looked up off
                // the query path.
                let cache = self.alias_cache.clone();
                rt.spawn(async move {
                    if let Err(e) = cache.resolve(&up, &name, qtype).await
                        && let Some(held_back) = cache.refresh_log.allow()
                    {
                        warn!(target = %name, rtype = qtype, err = %e, held_back, "ALIAS refresh failed, serving the cached answer");
                    }
                });
            }
            return Target::Addrs(c.addrs, c.ttl);
        }
        // A lookup that failed moments ago fails again without asking.
        match self.alias_cache.failure(name.as_bytes(), qtype) {
            Some(e) => Target::Failed(e),
            None => Target::Upstream(name),
        }
    }

    /// The part of name (lower case) relative to z, if z is authoritative
    /// for it: not in a delegated subtree, nor in a child zone served here
    /// too, which z need not delegate.
    fn authoritative_rel<'n>(&self, z: &Zone, name: &'n Name) -> Option<&'n [u8]> {
        let rel = in_zone(name.as_bytes(), &z.name)?;
        let index = self.index.load();
        let (closest, _) = index.find_zone(name.as_bytes())?;
        (closest.name == z.name && find_cut(z, rel).is_none()).then_some(rel)
    }

    /// Follows a CNAME at the end of the answer inside the zone, up to 8
    /// hops, never into a delegated subtree or a child zone. A chain that
    /// comes back to a name it had ends there. Returns where the chain ends
    /// when that name has no records of qtype: the rcode and the authority
    /// section are about it (RFC 6604, RFC 2308 2).
    fn chase_cname(
        &self,
        z: &Zone,
        qtype: u16,
        up: Option<&UpstreamAnswer>,
        s: &mut Scratch,
    ) -> Result<Option<Missing>, Outcome> {
        for _ in 0..MAX_CNAME_DEPTH {
            let Some(&last) = s.resp.answer.last() else {
                return Ok(None);
            };
            if last.rtype != rtype::CNAME {
                return Ok(None);
            }
            // The target as the answer spells it.
            let rd = s.resp.rdata(&last, &z.data);
            let target = wire::match_case_suffix(
                rdata::target(rtype::CNAME, rd),
                s.resp.owner(&last).as_bytes(),
            );
            let resp = &s.resp;
            if resp
                .answer
                .iter()
                .any(|rr| resp.owner(rr).eq_ignore_case(&target))
            {
                return Ok(None);
            }
            let lower = target.to_lowercase();
            // Out of zone: the resolver takes it from here.
            let Some(rel) = self.authoritative_rel(z, &lower) else {
                return Ok(None);
            };
            let apex = rel.is_empty();
            // The apex has these, though not as records: the resolver asks
            // for them itself.
            if apex
                && (matches!(qtype, rtype::SOA | rtype::DNSKEY | rtype::DS)
                    || z.signing
                        .as_deref()
                        .is_some_and(|sg| sg.apex(qtype).is_some()))
            {
                return Ok(None);
            }
            let found = lookup(z, rel, qtype);
            let owner = s.resp.name(target);
            let missing = |node, nx| {
                Ok(Some(Missing {
                    owner,
                    apex,
                    node,
                    nx,
                }))
            };
            match found {
                Lookup::Alias(node) => {
                    return match self.alias_rrs(z, node, owner, qtype, up, s) {
                        Err(Some(o)) => Err(o),
                        // The resolver follows the CNAME itself and gets the
                        // error there.
                        Err(None) => Ok(None),
                        Ok(0) => missing(Some(node), false),
                        Ok(_) => Ok(None),
                    };
                }
                Lookup::Found(set, wildcard) => {
                    // Bad data, as in answer: the resolver gets the error
                    // when it asks for the target.
                    if z.set(set).is_empty() {
                        return Ok(None);
                    }
                    push_set(z, set, owner, wildcard, &self.health, &mut s.resp.answer);
                }
                Lookup::NoData(node) => return missing(node, false),
                Lookup::NxDomain => return missing(None, true),
            }
        }
        Ok(None)
    }

    /// NODATA or NXDOMAIN for qtype at a name, with a black-lie denial when
    /// signing.
    fn negative(
        &self,
        z: &Zone,
        qtype: u16,
        missing: Missing,
        kd: Option<&ZoneKey>,
        s: &mut Scratch,
    ) -> u16 {
        let apex = s.resp.name(Name::from_wire(&z.name));
        let soa = self.soa_rr(z, apex, &mut s.resp);
        s.resp.authority.push(soa);
        let Some(key) = kd else {
            return if missing.nx {
                rcode::NXDOMAIN
            } else {
                rcode::NOERROR
            };
        };
        // The bitmap lists what does exist, or validators cache the
        // nonexistence of those types too.
        s.types.clear();
        zone::present_types(z, missing.node, &mut s.types);
        if missing.apex {
            s.types
                .extend_from_slice(&[rtype::SOA, rtype::NS, rtype::DNSKEY]);
            if let Some(sg) = z.signing.as_deref() {
                s.types.extend(sg.apex.iter().map(|a| a.rtype));
            }
        }
        s.types.retain(|&t| t != qtype);
        let name = s.resp.names[missing.owner as usize].clone();
        let rd = s
            .resp
            .local_rdata(|b| dnssec::nsec_black_lie(name.as_bytes(), &mut s.types, b));
        s.resp.authority.push(Rr::local(
            missing.owner,
            rtype::NSEC,
            z.min_ttl_or(self.cfg.soa.minimum),
            rd,
            NO_SLOT,
        ));
        std::mem::swap(&mut s.rrs, &mut s.resp.authority);
        let r = self.sign_into(z, key, s);
        std::mem::swap(&mut s.rrs, &mut s.resp.authority);
        if let Err(e) = r {
            error!(zone = %z.text, err = %e, "Failed to sign authority section");
            return rcode::SERVFAIL;
        }
        rcode::NOERROR
    }

    /// The zone's SOA, owned by the pool name owner; its TTL and MINIMUM
    /// are the negative-caching TTL.
    fn soa_rr(&self, z: &Zone, owner: u16, resp: &mut Response) -> Rr {
        let neg = z.min_ttl_or(self.cfg.soa.minimum);
        let rd = resp.local_rdata(|b| self.soa_rdata(z, b));
        Rr::local(owner, rtype::SOA, neg, rd, zone::soa_slot(z) as u32)
    }

    /// Appends the RDATA of the zone's SOA.
    fn soa_rdata(&self, z: &Zone, b: &mut Vec<u8>) {
        let c = &self.cfg.soa;
        let or = |v: u32, d: u32| if v == 0 { d } else { v };
        b.extend_from_slice(c.mname.as_bytes());
        b.extend_from_slice(c.rname.as_bytes());
        for v in [
            z.serial,
            or(z.refresh, c.refresh),
            or(z.retry, c.retry),
            or(z.expire, c.expire),
            z.min_ttl_or(c.minimum),
        ] {
            b.extend_from_slice(&v.to_be_bytes());
        }
    }

    /// Signs the answer section if kd is set; the rcode to answer with.
    fn sign_answer(&self, z: &Zone, kd: Option<&ZoneKey>, s: &mut Scratch) -> u16 {
        let Some(key) = kd else { return rcode::NOERROR };
        std::mem::swap(&mut s.rrs, &mut s.resp.answer);
        let r = self.sign_into(z, key, s);
        std::mem::swap(&mut s.rrs, &mut s.resp.answer);
        match r {
            Ok(()) => rcode::NOERROR,
            Err(e) => {
                error!(zone = %z.text, err = %e, "Failed to sign answer section");
                rcode::SERVFAIL
            }
        }
    }

    /// Replaces s.rrs with the same RRs grouped into RRsets (by owner, any
    /// case, and type, in order of first appearance), each followed by its
    /// RRSIG. Signatures of RRsets from the index are cached in the zone by
    /// slot, those of RRsets made per query at a name the zone holds by
    /// content.
    fn sign_into(&self, z: &Zone, key: &ZoneKey, s: &mut Scratch) -> Result<(), String> {
        let rrs = std::mem::take(&mut s.rrs);
        let mut out: Vec<Rr> = Vec::with_capacity(rrs.len() * 2);
        let mut done = vec![false; rrs.len()];
        let now = now_secs();
        for i in 0..rrs.len() {
            if done[i] {
                continue;
            }
            let first = rrs[i];
            let owner = s.resp.owner(&first).clone();
            let members: Vec<usize> = (i..rrs.len())
                .filter(|&j| {
                    !done[j]
                        && rrs[j].rtype == first.rtype
                        && s.resp.owner(&rrs[j]).eq_ignore_case(&owner)
                })
                .collect();
            let slot = (first.slot != NO_SLOT
                && members.iter().all(|&j| rrs[j].slot == first.slot))
            .then_some(first.slot as usize);

            let cached = slot.and_then(|slot| {
                let sig = z.sigs.get()?[slot].load_full()?;
                sig.fresh(now).then_some(sig)
            });
            let sig = match cached {
                Some(sig) => sig,
                None => {
                    s.rdatas.clear();
                    for &j in &members {
                        let mut c = Vec::new();
                        dnssec::canonical_rdata(
                            first.rtype,
                            s.resp.rdata(&rrs[j], &z.data),
                            &mut c,
                        );
                        s.rdatas.push(c);
                    }
                    s.rdatas.sort();
                    s.rdatas.dedup();
                    let lower = owner.to_lowercase();
                    // Without a slot, cached by content, but only at a name
                    // the zone holds: wildcard expansions and NXDOMAIN
                    // denials are owned by the query name, which a client
                    // picks freely, so caching them would only push out the
                    // signatures that are asked for again.
                    let held = slot.is_none()
                        && in_zone(lower.as_bytes(), &z.name)
                            .is_some_and(|rel| rel.is_empty() || z.node(rel).is_some());
                    let set = RrsetToSign {
                        owner: lower.as_bytes(),
                        labels: dnssec::rrsig_labels(lower.as_bytes()),
                        rtype: first.rtype,
                        ttl: first.ttl,
                        rdatas: &mut s.rdatas,
                    };
                    let content = held.then(|| dnssec::content_key(key, &set));
                    if let Some(sig) = content.as_ref().and_then(|k| z.content_sigs.get(k, now)) {
                        sig
                    } else {
                        let sig = Arc::new(dnssec::sign(key, &z.name, set, now)?);
                        if let Some(k) = content {
                            z.content_sigs.put(k, sig.clone(), now);
                        }
                        if let Some(slot) = slot {
                            let sigs = z.sigs.get_or_init(|| {
                                (0..z.set_count() + 2)
                                    .map(|_| arc_swap::ArcSwapOption::empty())
                                    .collect()
                            });
                            sigs[slot].store(Some(sig.clone()));
                        }
                        sig
                    }
                }
            };
            for &j in &members {
                done[j] = true;
                out.push(rrs[j]);
            }
            let rd = s.resp.local_rdata(|b| b.extend_from_slice(&sig.rdata));
            out.push(Rr::local(first.owner, rtype::RRSIG, first.ttl, rd, NO_SLOT));
        }
        s.rrs = out;
        Ok(())
    }

    /// Takes the query's EDNS (version, cookie, buffer size) into the
    /// answer. Some(rcode) rejects the query outright.
    fn apply_edns(
        &self,
        q: &Query,
        pkt: &[u8],
        peer: SocketAddr,
        do_bit: bool,
        s: &mut Scratch,
    ) -> Option<u16> {
        let e = q.edns.as_ref()?;
        s.resp.edns = Some(do_bit);
        // RFC 6891 6.1.3: version 0 only; ours tells the client what to use.
        if e.version > 0 {
            return Some(rcode::BADVERS);
        }
        // Each option counts once: RFC 7873 5.2 has every COOKIE but the first
        // ignored, and an NSID per 4 bytes of query would amplify it.
        let (mut nsid, mut cookie) = (false, false);
        for (code, data) in q.options(pkt) {
            match code {
                // RFC 5001: only when asked for.
                edns::NSID if !self.cfg.nsid.is_empty() && !nsid => {
                    nsid = true;
                    s.resp.add_opt(edns::NSID, &self.cfg.nsid)
                }
                edns::COOKIE if !cookie => {
                    cookie = true;
                    if !cookie::well_formed(data.len()) {
                        return Some(rcode::FORMERR);
                    }
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_nanos() as i128)
                        .unwrap_or(0);
                    let mut c = [0u8; 40];
                    let n = self.cookies.answer(data, peer.ip(), now, &mut c);
                    s.resp.add_opt(edns::COOKIE, &c[..n]);
                }
                _ => {}
            }
        }
        None
    }

    /// An UPDATE when forwarding is on: checked here, forwarded by the caller.
    ///
    /// The node has no TSIG secrets, so it cannot verify a signature; it
    /// answers what it can tell without one, as the control plane would:
    /// a TSIG that does not parse is FORMERR, an algorithm the control plane
    /// has no keys for, or a key it answered BADKEY for lately, is BADKEY,
    /// a MAC of the wrong length BADSIG (RFC 8945 5.3.2 sends both
    /// unsigned). The time is not checked: RFC 8945 5.2.3 checks it only
    /// after the MAC, and its BADTIME answer must be signed.
    fn update(
        &self,
        q: &Query,
        pkt: &[u8],
        peer: SocketAddr,
        tr: Transport,
        s: &mut Scratch,
        out: &mut Vec<u8>,
    ) -> Outcome {
        let zone = q.qname.to_lowercase();
        if q.qtype != rtype::SOA || q.qclass != wire::CLASS_IN {
            self.finish(q, None, rcode::FORMERR, tr, s, out);
            return Outcome::Reply;
        }
        if !q.tsig {
            if let Some(held_back) = self.update_log.allow() {
                warn!(from = %peer, zone = %zone, held_back, "Unsigned update refused");
            }
            self.finish(q, None, rcode::REFUSED, tr, s, out);
            return Outcome::Reply;
        }
        if !self.index.load().zones.contains_key(zone.as_bytes()) {
            if let Some(held_back) = self.update_log.allow() {
                warn!(from = %peer, zone = %zone, held_back, "Update for a zone not served here");
            }
            self.finish(q, None, rcode::NOTAUTH, tr, s, out);
            return Outcome::Reply;
        }
        let Some(t) = q.tsig_at.and_then(|at| wire::parse_tsig(pkt, at)) else {
            if let Some(held_back) = self.update_log.allow() {
                warn!(from = %peer, zone = %zone, held_back, "Update with a malformed TSIG");
            }
            self.finish(q, None, rcode::FORMERR, tr, s, out);
            return Outcome::Reply;
        };
        // In the control plane's order: the key first, then the MAC.
        let mac_len = t.mac.1 - t.mac.0;
        let error = match t.mac_size() {
            None => Some(wire::tsig_error::BADKEY),
            Some(_) if self.known_bad_key(&t) => Some(wire::tsig_error::BADKEY),
            // RFC 8945 5.2.2.1: shorter than max(10, half the hash) or
            // longer than the hash is FORMERR.
            Some(n) if mac_len < (n / 2).max(10) || mac_len > n => {
                if let Some(held_back) = self.update_log.allow() {
                    warn!(from = %peer, zone = %zone, mac_len, held_back, "Update with a TSIG MAC of impossible length");
                }
                self.finish(q, None, rcode::FORMERR, tr, s, out);
                return Outcome::Reply;
            }
            // A truncated MAC: the control plane verifies whole ones only.
            Some(n) if mac_len != n => Some(wire::tsig_error::BADSIG),
            Some(_) => None,
        };
        if let Some(error) = error {
            if let Some(held_back) = self.update_log.allow() {
                warn!(from = %peer, zone = %zone, key = %t.key, algorithm = %t.algorithm, error, held_back, "Update refused: TSIG cannot verify");
            }
            if q.edns.is_some() {
                s.resp.edns = Some(false);
            }
            if self.finish_with_room(q, None, rcode::NOTAUTH, tr, s, out, t.error_room()) {
                wire::push_tsig_error(out, q.id, &t, error);
            }
            return Outcome::Reply;
        }
        // Known residual risk: over UDP the source can be spoofed, so a
        // flood from random addresses with random key names passes every
        // check above and the per-source cap. Past a node-wide rate, UDP
        // updates get TC instead: clients retry over TCP as for any
        // truncated answer (nsupdate, dnspython and miekg do),
        // whose sources are real and capped per source.
        if tr == Transport::Udp && self.udp_forward_rate.allow().is_none() {
            // An error rcode, not NOERROR: a client that ignores TC must not
            // take an update that was never forwarded for applied.
            s.resp.tc = true;
            self.finish(q, None, rcode::SERVFAIL, tr, s, out);
            return Outcome::Reply;
        }
        if !self.forward_sources.acquire(peer.ip()) {
            if let Some(held_back) = self.update_log.allow() {
                warn!(from = %peer, zone = %zone, held_back, "Update refused: too many in flight from this source");
            }
            self.finish(q, None, rcode::REFUSED, tr, s, out);
            return Outcome::Reply;
        }
        if self.forwards.fetch_add(1, Ordering::AcqRel) >= MAX_FORWARDS {
            self.forwards.fetch_sub(1, Ordering::AcqRel);
            self.forward_sources.release(peer.ip());
            if let Some(held_back) = self.update_log.allow() {
                warn!(from = %peer, zone = %zone, held_back, "Update refused: too many in flight");
            }
            self.finish(q, None, rcode::REFUSED, tr, s, out);
            return Outcome::Reply;
        }
        Outcome::Forward
    }

    /// A NOTIFY for a zone's SOA (RFC 1996). Taken (NOERROR, AA, the
    /// question echoed) from an address in the zone's notify_from, and
    /// queued for the control plane; REFUSED from anyone else or for a zone
    /// without notify_from; NOTAUTH for a zone not served here. Its TSIG,
    /// if any, is not checked and the answer is unsigned (see notify.rs).
    fn notify(
        &self,
        q: &Query,
        pkt: &[u8],
        peer: SocketAddr,
        tr: Transport,
        s: &mut Scratch,
        out: &mut Vec<u8>,
    ) {
        let lower = q.qname.to_lowercase();
        let index = self.index.load();
        let Some(z) = index.zones.get(lower.as_bytes()) else {
            if let Some(held_back) = self.xfr_log.allow() {
                warn!(from = %peer, zone = %lower, held_back, "NOTIFY for a zone not served here");
            }
            self.finish(q, None, rcode::NOTAUTH, tr, s, out);
            return;
        };
        let allowed = z
            .settings
            .as_deref()
            .is_some_and(|st| st.notify_from.contains(peer.ip()));
        if !allowed {
            if let Some(held_back) = self.xfr_log.allow() {
                warn!(from = %peer, zone = %z.text, held_back, "NOTIFY refused: not from one of the zone's primaries");
            }
            self.finish(q, None, rcode::REFUSED, tr, s, out);
            return;
        }
        let serial = Message::parse(pkt)
            .as_ref()
            .and_then(xfr::read_notify)
            .and_then(|n| n.serial);
        match self.notifier.push(&z.text, serial, peer.ip()) {
            Queued::Yes => {
                info!(from = %peer, zone = %z.text, serial = ?serial, "NOTIFY accepted")
            }
            Queued::Duplicate => {
                debug!(from = %peer, zone = %z.text, serial = ?serial, "NOTIFY repeated")
            }
            Queued::Full => {
                if let Some(held_back) = self.xfr_log.allow() {
                    warn!(from = %peer, zone = %z.text, held_back, "NOTIFY not passed on: too many waiting for the control plane");
                }
            }
        }
        s.resp.aa = true;
        self.finish(q, None, rcode::NOERROR, tr, s, out);
    }

    /// Answers an AXFR or IXFR that came over TCP (Outcome::Transfer): the
    /// whole zone as messages to send in order, or None with a refusal in
    /// out. See transfer.rs for who may and the rcodes.
    pub fn transfer(
        &self,
        pkt: &[u8],
        peer: SocketAddr,
        s: &mut Scratch,
        out: &mut Vec<u8>,
    ) -> Option<transfer::Stream<'_>> {
        let tr = Transport::Tcp;
        let q = match wire::parse_query(pkt) {
            Parsed::Ok(q) => q,
            _ => {
                wire::encode_reject(pkt, rcode::FORMERR, out);
                return None;
            }
        };
        s.resp.reset(&q);
        if let Some(rc) = self.apply_edns(&q, pkt, peer, false, s) {
            self.finish(&q, None, rc, tr, s, out);
            return None;
        }
        let lower = q.qname.to_lowercase();
        let index = self.index.load();
        let refuse = |s: &mut Scratch, out: &mut Vec<u8>, ede: u16, why: &str| {
            if let Some(held_back) = self.xfr_log.allow() {
                warn!(from = %peer, zone = %lower, qtype = q.qtype, held_back, "Zone transfer refused: {why}");
            }
            add_ede(&mut s.resp, ede);
            self.finish(&q, None, rcode::REFUSED, tr, s, out);
        };
        let Some(z) = index.zones.get(lower.as_bytes()) else {
            refuse(
                s,
                out,
                edns::EDE_NOT_AUTHORITATIVE,
                "not a zone served here",
            );
            return None;
        };
        let Some(st) = z
            .settings
            .as_deref()
            .filter(|st| st.transfer_allow.contains(peer.ip()))
        else {
            refuse(s, out, edns::EDE_PROHIBITED, "address not allowed");
            return None;
        };
        if st.expired {
            add_ede(&mut s.resp, EDE_NO_REACHABLE_AUTHORITY);
            self.finish(&q, Some(z), rcode::SERVFAIL, tr, s, out);
            return None;
        }
        let Some(m) = Message::parse(pkt) else {
            self.finish(&q, None, rcode::FORMERR, tr, s, out);
            return None;
        };
        let now = now_secs();
        let signer = match st.transfer_key.as_deref() {
            None if q.tsig => {
                // No key here to check it with (RFC 8945 5.2.1).
                self.tsig_failed(&q, &m, tsig::Error::BadKey, None, tr, now, s, out);
                return None;
            }
            None => None,
            Some(_) if !q.tsig => {
                refuse(
                    s,
                    out,
                    edns::EDE_PROHIBITED,
                    "unsigned, the zone needs a key",
                );
                return None;
            }
            Some(name) => {
                let Some(key) = self.transfer_key(z, name) else {
                    if let Some(held_back) = self.xfr_log.allow() {
                        error!(from = %peer, zone = %z.text, key = %name, held_back, "Zone transfer refused: its transfer key is not loaded from the control plane");
                    }
                    add_ede(&mut s.resp, edns::EDE_PROHIBITED);
                    self.finish(&q, None, rcode::REFUSED, tr, s, out);
                    return None;
                };
                match tsig::verify_request(&m, &key, now) {
                    Ok(signer) => Some(signer),
                    Err(e) => {
                        self.tsig_failed(&q, &m, e, Some(&key), tr, now, s, out);
                        return None;
                    }
                }
            }
        };
        let slot = match self.transfers.acquire(peer.ip()) {
            Ok(slot) => slot,
            Err(busy) => {
                refuse(s, out, edns::EDE_PROHIBITED, &busy.to_string());
                if let Some(signer) = &signer {
                    signer.sign(out, now);
                }
                return None;
            }
        };
        let signed = signer.is_some();
        let mut soa = Vec::with_capacity(128);
        self.soa_rdata(z, &mut soa);
        let w = xfr::Writer::new(&m, z.min_ttl_or(self.cfg.soa.minimum), &soa, signer, now);
        let messages = match transfer::write_zone(z, w) {
            Ok((messages, _)) => messages,
            Err(e) => {
                error!(from = %peer, zone = %z.text, err = %e, "Zone transfer failed");
                self.finish(&q, None, rcode::SERVFAIL, tr, s, out);
                return None;
            }
        };
        let records = messages
            .iter()
            .map(|m| usize::from(wire::u16_at(m, 6)))
            .sum();
        let t = transfer::Stream {
            messages,
            zone: z.text.clone(),
            qtype: q.qtype,
            records,
            signed,
            _slot: slot,
        };
        if let Some(sh) = &s.shard {
            sh.zone(
                &z.text,
                &stats::Query {
                    qtype: q.qtype,
                    outcome: stats::Outcome::Answered,
                    tcp: true,
                    dnssec_ok: false,
                    truncated: false,
                    bytes_in: pkt.len(),
                    bytes_out: t.bytes(),
                    took: s.took(),
                },
            );
        }
        Some(t)
    }

    /// The answer to a request whose TSIG failed: NOTAUTH with the TSIG
    /// error (RFC 8945 5.3.2), FORMERR for one that does not parse. key is
    /// what the request was checked with; it signs the answer to one that
    /// failed only for its time.
    #[allow(clippy::too_many_arguments)]
    fn tsig_failed(
        &self,
        q: &Query,
        m: &Message<'_>,
        e: tsig::Error,
        key: Option<&tsig::Key>,
        tr: Transport,
        now: u64,
        s: &mut Scratch,
        out: &mut Vec<u8>,
    ) {
        let t = tsig::Tsig::of(m).ok().flatten();
        let (Some(code), Some(t)) = (e.code(), t) else {
            self.finish(q, None, rcode::FORMERR, tr, s, out);
            return;
        };
        if let Some(held_back) = self.xfr_log.allow() {
            warn!(qname = %q.qname, qtype = q.qtype, key = %t.key_name(), err = %e, held_back, "Signed query refused: TSIG");
        }
        // Only a request whose MAC verified fails for its time.
        let bad_time = key.filter(|_| e == tsig::Error::BadTime);
        let room = bad_time.map_or_else(|| tsig::error_room(&t), tsig::bad_time_room);
        if self.finish_with_room(q, None, rcode::NOTAUTH, tr, s, out, room) {
            match bad_time {
                Some(key) => tsig::push_bad_time(out, &t, key, now),
                None => tsig::push_error(out, &t, code),
            }
        }
    }

    /// Sets the rcode, truncates to what the transport carries, encodes the
    /// response and signs it if the query was signed (Scratch::signer).
    fn finish(
        &self,
        q: &Query,
        z: Option<&Zone>,
        rc: u16,
        tr: Transport,
        s: &mut Scratch,
        out: &mut Vec<u8>,
    ) {
        self.finish_with_room(q, z, rc, tr, s, out, 0);
    }

    /// finish, keeping room bytes free for a TSIG record the caller appends.
    /// Whether it fits: a made-up algorithm name can alone be too long.
    #[allow(clippy::too_many_arguments)]
    fn finish_with_room(
        &self,
        q: &Query,
        z: Option<&Zone>,
        rc: u16,
        tr: Transport,
        s: &mut Scratch,
        out: &mut Vec<u8>,
        room: usize,
    ) -> bool {
        s.resp.rcode = rc;
        // Before truncation empties the answer section.
        let outcome = stats::Outcome::of(rc, s.resp.aa, s.resp.answer.len());
        // TCP too: a larger answer than its 16-bit length prefix can say
        // would go out with the length wrapped and garble the stream.
        let limit = match (tr, &q.edns) {
            (Transport::Tcp, _) => MAX_TCP_MESSAGE,
            (Transport::Udp, Some(e)) => {
                (e.udp_size as usize).clamp(wire::MIN_MSG_SIZE, ADVERTISED_UDP_SIZE)
            }
            (Transport::Udp, None) => wire::MIN_MSG_SIZE,
        };
        let signer = s.signer.take();
        let signature = signer.as_ref().map_or(0, tsig::Signer::room);
        s.resp.truncate(limit.saturating_sub(room + signature));
        s.resp.encode(z.map_or(&[], |z| &z.data), out);
        if let Some(signer) = signer {
            signer.sign(out, now_secs());
        }
        if let Some(sh) = &s.shard {
            match z {
                Some(z) => sh.zone(
                    &z.text,
                    &stats::Query {
                        qtype: q.qtype,
                        outcome,
                        tcp: tr == Transport::Tcp,
                        dnssec_ok: q.edns.as_ref().is_some_and(|e| e.dnssec_ok),
                        truncated: s.resp.tc,
                        bytes_in: s.query_len,
                        bytes_out: out.len(),
                        took: s.took(),
                    },
                ),
                None => sh.no_zone(rc, s.took()),
            }
        }
        out.len() + room <= limit
    }
}

impl Zone {
    /// The SOA MINIMUM, which is also the negative-caching TTL.
    pub fn min_ttl_or(&self, default: u32) -> u32 {
        if self.min_ttl == 0 {
            default
        } else {
            self.min_ttl
        }
    }
}

fn add_ede(resp: &mut Response, code: u16) {
    // Only with EDNS: without it there is nowhere to put one.
    if resp.edns.is_some() {
        resp.add_opt(edns::EDE, &code.to_be_bytes());
    }
}

/// Appends the records of a set, owned by the pool name owner. A wildcard
/// expansion's signature is per query name, so it is not cached. A pool
/// set (failover, weighted) answers the records health::choose picks, with
/// its TTL capped at health::POOL_TTL; their signature is made per answer,
/// over exactly those records.
fn push_set(z: &Zone, set: SetId, owner: u16, wildcard: bool, health: &Health, to: &mut Vec<Rr>) {
    let st = z.set(set);
    if let Some(members) = z.pool(set) {
        let unhealthy = health.unhealthy();
        let choice = health::choose(members, &unhealthy, health::random);
        let ttl = st.ttl.min(health::POOL_TTL);
        for (i, rd) in z.rdata(set).enumerate() {
            if choice.answers(i, members, &unhealthy) {
                to.push(Rr::zone(owner, st.rtype, ttl, rd, NO_SLOT));
            }
        }
        return;
    }
    let slot = if wildcard { NO_SLOT } else { set };
    for rd in z.rdata(set) {
        to.push(Rr::zone(owner, st.rtype, st.ttl, rd, slot));
    }
}

/// The topmost delegation rel falls under: the length of the cut's relative
/// name and its NS set. The apex is never a cut.
fn find_cut(z: &Zone, rel: &[u8]) -> Option<(usize, SetId)> {
    if rel.is_empty() {
        return None;
    }
    // Suffixes of rel from the shortest (one label) to rel itself.
    let mut offs = [0usize; 128];
    let mut n = 0;
    let mut off = 0;
    while off < rel.len() && n < 128 {
        offs[n] = off;
        n += 1;
        off += 1 + rel[off] as usize;
    }
    for i in (0..n).rev() {
        let cand = &rel[offs[i]..];
        // An absent name has no descendants: nothing below can be a cut.
        let node = z.node(cand)?;
        if let Some(set) = z.find_set(node, rtype::NS) {
            return Some((cand.len(), set));
        }
    }
    None
}

/// The zone that answers DS at the apex name of a served zone instead of it
/// (RFC 4035 3.1.4.1): the closest served zone above, if it delegates exactly
/// that name; and the length of the name relative to it. Without such a
/// delegation the zone itself answers (NODATA with its SOA), as a server
/// that holds only the child does.
fn ds_parent<'a>(index: &'a Index, apex: &[u8]) -> Option<(&'a Arc<Zone>, usize)> {
    let first = 1 + apex[0] as usize;
    let (p, off) = index.find_zone(&apex[first..])?;
    let rel_len = first + off;
    let (cut_len, _) = find_cut(p, &apex[..rel_len])?;
    (cut_len == rel_len).then_some((p, rel_len))
}

/// The name itself, else an empty non-terminal (NODATA),
/// else the wildcard at the closest encloser (RFC 4592), else NXDOMAIN.
fn lookup(z: &Zone, rel: &[u8], qtype: u16) -> Lookup {
    if let Some(node) = z.node(rel) {
        if z.sets(node).is_empty() {
            return Lookup::NoData(None);
        }
        return resolve_set(z, node, qtype, false);
    }
    let mut off = 0;
    let mut wc = [0u8; wire::MAX_NAME + 2];
    while off < rel.len() {
        off += 1 + rel[off] as usize;
        let ancestor = &rel[off..];
        if z.node(ancestor).is_none() {
            continue;
        }
        // The closest encloser: only its wildcard may answer.
        wc[0] = 1;
        wc[1] = b'*';
        wc[2..2 + ancestor.len()].copy_from_slice(ancestor);
        if let Some(w) = z.node(&wc[..2 + ancestor.len()])
            && !z.sets(w).is_empty()
        {
            return resolve_set(z, w, qtype, true);
        }
        break;
    }
    Lookup::NxDomain
}

/// A name of the zone without records of the type asked for.
struct Missing {
    /// The name, in the answer's pool.
    owner: u16,
    /// It is the zone's apex.
    apex: bool,
    /// Its node (the wildcard's when one covers it), if it has records.
    node: Option<NodeId>,
    /// It does not exist.
    nx: bool,
}

/// The qtype, else for A and AAAA an ALIAS, else a CNAME, else NODATA.
fn resolve_set(z: &Zone, node: NodeId, qtype: u16, wildcard: bool) -> Lookup {
    if qtype != rtype::ALIAS
        && let Some(s) = z.find_set(node, qtype)
    {
        return Lookup::Found(s, wildcard);
    }
    if (qtype == rtype::A || qtype == rtype::AAAA) && z.find_set(node, rtype::ALIAS).is_some() {
        return Lookup::Alias(node);
    }
    if let Some(s) = z.find_set(node, rtype::CNAME) {
        return Lookup::Found(s, wildcard);
    }
    Lookup::NoData(Some(node))
}

#[cfg(test)]
mod fuzz;
