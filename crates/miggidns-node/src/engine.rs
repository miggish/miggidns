//! Answers queries from the zone index. Synchronous; the steps that wait
//! on the network (an ALIAS target upstream, forwarding an update, sending
//! a zone transfer) are handed back to the caller as an Outcome.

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
        match found {
            Lookup::Alias(node) => match self.alias_rrs(z, node, QNAME, t, up, s) {
                Err(Some(o)) => Err(o),
                Err(None) => Ok(rcode::SERVFAIL),
                Ok(0) => Ok(self.negative(q, z, rel, Some(node), false, kd, s)),
                Ok(_) => Ok(self.sign_answer(z, kd, s)),
            },
            Lookup::NoData(node) => Ok(self.negative(q, z, rel, node, false, kd, s)),
            Lookup::NxDomain => Ok(self.negative(q, z, rel, None, true, kd, s)),
            Lookup::Found(set, wildcard) => {
                if z.set(set).is_empty() {
                    // Rows exist but none could be served: our data is bad,
                    // not the name absent.
                    error!(zone = %z.text, qname = %q.qname, rtype = z.set(set).rtype, "Every record of the RRset is malformed");
                    return Ok(rcode::SERVFAIL);
                }
                push_set(z, set, QNAME, wildcard, &self.health, &mut s.resp.answer);
                if t != rtype::CNAME {
                    self.chase_cname(z, t, up, s)?;
                }
                let rc = self.sign_answer(z, kd, s);
                if rc == rcode::NOERROR {
                    self.target_addresses(z, kd, s);
                }
                Ok(rc)
            }
        }
    }

    /// Fills the additional section with the A and AAAA records of the
    /// names that the NS, MX and SRV records of the answer point to (RFC
    /// 1034 4.3.2, RFC 2782), so the resolver need not ask for them. Only
    /// names this zone is authoritative for: not below a cut, and no
    /// wildcard expansions or ALIAS lookups. Pools answer as they would to
    /// a query for the name. Signed when the answer is.
    fn target_addresses(&self, z: &Zone, kd: Option<&ZoneKey>, s: &mut Scratch) {
        let qname = s.resp.names[QNAME as usize].clone();
        let mut seen: Vec<Name> = Vec::new();
        for i in 0..s.resp.answer.len() {
            let rr = s.resp.answer[i];
            if !matches!(rr.rtype, rtype::NS | rtype::MX | rtype::SRV) {
                continue;
            }
            let target = rdata::target(rr.rtype, s.resp.rdata(&rr, &z.data));
            // SRV "." says the service is not offered.
            if target.len() <= 1 {
                continue;
            }
            let target = wire::match_case_suffix(target, qname.as_bytes());
            let lower = target.to_lowercase();
            if seen.contains(&lower) {
                continue;
            }
            seen.push(lower.clone());
            let Some(trel) = in_zone(lower.as_bytes(), &z.name) else {
                continue;
            };
            if find_cut(z, trel).is_some() {
                continue;
            }
            let Some(node) = z.node(trel) else { continue };
            let owner = s.resp.name(target);
            for t in [rtype::A, rtype::AAAA] {
                if let Some(set) = z.find_set(node, t) {
                    push_set(z, set, owner, false, &self.health, &mut s.resp.additional);
                }
            }
        }
        let Some(key) = kd else { return };
        std::mem::swap(&mut s.rrs, &mut s.resp.additional);
        let r = self.sign_into(z, key, s);
        std::mem::swap(&mut s.rrs, &mut s.resp.additional);
        if let Err(e) = r {
            // The answer is complete without them.
            error!(zone = %z.text, err = %e, "Failed to sign additional section");
            s.resp.additional.clear();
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

    /// Follows a CNAME at the end of the answer inside the zone, up to 8
    /// hops, never into a delegated subtree.
    fn chase_cname(
        &self,
        z: &Zone,
        qtype: u16,
        up: Option<&UpstreamAnswer>,
        s: &mut Scratch,
    ) -> Result<(), Outcome> {
        for _ in 0..MAX_CNAME_DEPTH {
            let Some(&last) = s.resp.answer.last() else {
                return Ok(());
            };
            if last.rtype != rtype::CNAME {
                return Ok(());
            }
            // The target as the answer spells it.
            let rd = s.resp.rdata(&last, &z.data);
            let target = wire::match_case_suffix(
                rdata::target(rtype::CNAME, rd),
                s.resp.owner(&last).as_bytes(),
            );
            let lower = target.to_lowercase();
            // Out of zone: the resolver takes it from here.
            let Some(rel) = in_zone(lower.as_bytes(), &z.name) else {
                return Ok(());
            };
            if find_cut(z, rel).is_some() {
                return Ok(());
            }
            match lookup(z, rel, qtype) {
                Lookup::Alias(node) => {
                    let owner = s.resp.name(target);
                    return match self.alias_rrs(z, node, owner, qtype, up, s) {
                        Err(Some(o)) => Err(o),
                        // The resolver follows the CNAME itself and gets the
                        // error there.
                        _ => Ok(()),
                    };
                }
                Lookup::Found(set, wildcard) => {
                    let owner = s.resp.name(target);
                    push_set(z, set, owner, wildcard, &self.health, &mut s.resp.answer);
                }
                _ => return Ok(()),
            }
        }
        Ok(())
    }

    fn referral(
        &self,
        z: &Zone,
        rel: &[u8],
        cut_len: usize,
        ns_set: SetId,
        kd: Option<&ZoneKey>,
        s: &mut Scratch,
    ) -> u16 {
        s.resp.aa = false;
        let st = z.set(ns_set);
        if st.is_empty() {
            // Every NS row was broken: we can neither refer nor answer.
            return rcode::SERVFAIL;
        }
        let cut_name = Name::from_wire(&[&rel[rel.len() - cut_len..], &z.name[..]].concat());
        let qname = s.resp.names[QNAME as usize].clone();
        let owner = s.resp.name(wire::match_case_suffix(
            cut_name.as_bytes(),
            qname.as_bytes(),
        ));
        for rd in z.rdata(ns_set) {
            s.resp
                .authority
                .push(Rr::zone(owner, rtype::NS, st.ttl, rd, NO_SLOT).case_from_qname());
        }

        // Glue: A and AAAA of the nameservers that are names in this zone.
        // Every record of the set, with its own TTL: a pool's health,
        // weights and TTL cap (push_set) do not apply to glue, which is
        // only a hint for finding the child's servers. A resolver cannot
        // reach a server named below the cut without it, so a referral
        // that has no room for its glue is truncated.
        s.resp.additional_needed = true;
        let mut seen: Vec<Name> = Vec::new();
        for (a, b) in z.rdata(ns_set) {
            let target = wire::match_case_suffix(&z.data[a as usize..b as usize], qname.as_bytes());
            let lower = target.to_lowercase();
            let Some(trel) = in_zone(lower.as_bytes(), &z.name) else {
                continue;
            };
            if trel.is_empty() || seen.contains(&lower) {
                continue;
            }
            let Some(node) = z.node(trel) else { continue };
            seen.push(lower.clone());
            let glue_owner = s.resp.name(target);
            for t in [rtype::A, rtype::AAAA] {
                if let Some(set) = z.find_set(node, t) {
                    let ttl = z.set(set).ttl;
                    for rd in z.rdata(set) {
                        s.resp
                            .additional
                            .push(Rr::zone(glue_owner, t, ttl, rd, NO_SLOT));
                    }
                }
            }
        }

        if let Some(key) = kd {
            // No DS at the cut: the zone table holds none, so every
            // delegation is insecure. The NS RRset itself belongs to the child
            // and is not signed.
            s.types.clear();
            s.types.push(rtype::NS);
            let owner_name = s.resp.names[owner as usize].clone();
            let rd = s
                .resp
                .local_rdata(|b| dnssec::nsec_black_lie(owner_name.as_bytes(), &mut s.types, b));
            s.rrs.clear();
            s.rrs.push(Rr::local(
                owner,
                rtype::NSEC,
                z.min_ttl_or(self.cfg.soa.minimum),
                rd,
                NO_SLOT,
            ));
            if let Err(e) = self.sign_into(z, key, s) {
                error!(zone = %z.text, err = %e, "Failed to sign referral");
                return rcode::SERVFAIL;
            }
            s.resp.authority.extend_from_slice(&s.rrs);
        }
        rcode::NOERROR
    }

    /// NODATA or NXDOMAIN, with a black-lie denial when signing.
    #[allow(clippy::too_many_arguments)]
    fn negative(
        &self,
        q: &Query,
        z: &Zone,
        rel: &[u8],
        node: Option<NodeId>,
        nx: bool,
        kd: Option<&ZoneKey>,
        s: &mut Scratch,
    ) -> u16 {
        let apex = s.resp.name(Name::from_wire(&z.name));
        let soa = self.soa_rr(z, apex, &mut s.resp);
        s.resp.authority.push(soa);
        let Some(key) = kd else {
            return if nx { rcode::NXDOMAIN } else { rcode::NOERROR };
        };
        // The bitmap lists what does exist, or validators cache the
        // nonexistence of those types too.
        s.types.clear();
        zone::present_types(z, node, &mut s.types);
        if rel.is_empty() {
            s.types
                .extend_from_slice(&[rtype::SOA, rtype::NS, rtype::DNSKEY]);
            if let Some(sg) = z.signing.as_deref() {
                s.types.extend(sg.apex.iter().map(|a| a.rtype));
            }
        }
        s.types.retain(|&t| t != q.qtype);
        let rd = s
            .resp
            .local_rdata(|b| dnssec::nsec_black_lie(q.qname.as_bytes(), &mut s.types, b));
        s.resp.authority.push(Rr::local(
            QNAME,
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
        for (code, data) in q.options(pkt) {
            match code {
                // RFC 5001: only when asked for.
                edns::NSID if !self.cfg.nsid.is_empty() => {
                    s.resp.add_opt(edns::NSID, &self.cfg.nsid)
                }
                edns::COOKIE => {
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
            self.finish(q, None, rcode::NOTAUTH, tr, s, out);
            wire::push_tsig_error(out, q.id, &t, error);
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
                self.tsig_failed(&q, &m, tsig::Error::BadKey, now, s, out);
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
                let Some(key) = self
                    .transfer_keys
                    .get(&z.text)
                    .filter(|k| *k.name_text() == *name)
                else {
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
                        self.tsig_failed(&q, &m, e, now, s, out);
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
    /// error (RFC 8945 5.3.2), FORMERR for one that does not parse.
    fn tsig_failed(
        &self,
        q: &Query,
        m: &Message<'_>,
        e: tsig::Error,
        now: u64,
        s: &mut Scratch,
        out: &mut Vec<u8>,
    ) {
        let t = tsig::Tsig::of(m).ok().flatten();
        let (Some(code), Some(t)) = (e.code(), t) else {
            self.finish(q, None, rcode::FORMERR, Transport::Tcp, s, out);
            return;
        };
        if let Some(held_back) = self.xfr_log.allow() {
            warn!(zone = %q.qname, key = %t.key_name(), err = %e, held_back, "Zone transfer refused: TSIG");
        }
        self.finish(q, None, rcode::NOTAUTH, Transport::Tcp, s, out);
        tsig::push_error(out, &t, code, now);
    }

    /// Sets the rcode, truncates to what the transport carries and encodes
    /// the response.
    fn finish(
        &self,
        q: &Query,
        z: Option<&Zone>,
        rc: u16,
        tr: Transport,
        s: &mut Scratch,
        out: &mut Vec<u8>,
    ) {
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
        s.resp.truncate(limit);
        s.resp.encode(z.map_or(&[], |z| &z.data), out);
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
mod fuzz {
    use super::*;
    use crate::{
        dnssec::{KeyStore, ZoneKey},
        zone::{RecordRow, Zone, ZoneRow},
    };

    fn rec(name: &str, t: u16, data: &str) -> RecordRow {
        RecordRow {
            id: format!("{name}{t}{data}"),
            name: name.into(),
            rtype: t,
            data: data.into(),
            ttl: 300,
            ..Default::default()
        }
    }

    /// An engine over zones with repeated labels, wildcards, cuts, chains
    /// and ALIAS records; "s.s" is signed with a key file, "a.a.example"
    /// with keys from the control plane.
    fn engine() -> Engine {
        let mut idx = Index::default();
        for zone in ["de.de", "s.s", "a.a.example"] {
            let mut recs = vec![
                rec("", rtype::A, "192.0.2.1"),
                rec("", rtype::NS, &format!("ns.{zone}")),
                rec("", rtype::MX, &format!("10 de.{zone}")),
                rec("de", rtype::A, "192.0.2.2"),
                rec("de.de", rtype::CNAME, &format!("de.{zone}")),
                rec("*", rtype::TXT, "wild"),
                rec("*.de", rtype::A, "192.0.2.3"),
                rec("loop", rtype::CNAME, &format!("loop.{zone}")),
                rec("cut", rtype::NS, &format!("ns.cut.{zone}")),
                rec("ns.cut", rtype::A, "192.0.2.4"),
                rec("al", rtype::ALIAS, &format!("de.{zone}")),
                rec("ext", rtype::ALIAS, "out.example.net"),
                rec("srv", rtype::SRV, &format!("1 2 3 de.de.{zone}")),
                rec("h", rtype::HTTPS, "1 . alpn=h2"),
                rec("big", rtype::TXT, &"x".repeat(2000)),
                rec("bad", rtype::A, "nope"),
                rec("kid", rtype::NS, "ns.example.net"),
            ];
            for i in 0..60 {
                recs.push(rec("many", rtype::A, &format!("10.0.0.{i}")));
            }
            let mut z = Zone::build(
                &ZoneRow {
                    name: zone.into(),
                    serial: 1,
                    ..Default::default()
                },
                &mut recs,
            )
            .unwrap();
            if zone == "a.a.example" {
                let k = crate::dnssec::testkeys::keyset(zone, 1);
                z.signing = crate::dnssec::Signing::from_proto(&k)
                    .unwrap()
                    .map(Arc::new);
            }
            idx.insert(z);
            // A delegated child served here too.
            let kid = format!("kid.{zone}");
            let mut recs = vec![
                rec("", rtype::NS, "ns.example.net"),
                rec("de", rtype::A, "192.0.2.5"),
            ];
            idx.insert(
                Zone::build(
                    &ZoneRow {
                        name: kid,
                        serial: 1,
                        ..Default::default()
                    },
                    &mut recs,
                )
                .unwrap(),
            );
        }
        let keys = KeyStore::new("/nonexistent");
        keys.insert("s.s", ZoneKey::generate(13, 257).unwrap().0);
        let cfg = Config {
            nsid: b"fuzz".to_vec(),
            dnssec: true,
            soa: SoaConfig::default(),
            forward: Some("127.0.0.1:9".into()),
        };
        Engine::new(
            idx,
            cfg,
            keys,
            Some(crate::alias::Upstream::new(&["127.0.0.1:9".into()]).unwrap()),
        )
    }

    fn query(name: &str, t: u16, edns: Option<(u16, bool)>, opts: &[u8]) -> Vec<u8> {
        let mut m = vec![
            0x12,
            0x34,
            0x01,
            0x00,
            0,
            1,
            0,
            0,
            0,
            0,
            0,
            edns.is_some() as u8,
        ];
        m.extend_from_slice(Name::from_text(name).unwrap().as_bytes());
        m.extend_from_slice(&t.to_be_bytes());
        m.extend_from_slice(&1u16.to_be_bytes());
        if let Some((size, d)) = edns {
            m.extend_from_slice(&[0, 0, 41]);
            m.extend_from_slice(&size.to_be_bytes());
            m.extend_from_slice(&[0, 0, if d { 0x80 } else { 0 }, 0]);
            m.extend_from_slice(&(opts.len() as u16).to_be_bytes());
            m.extend_from_slice(opts);
        }
        m
    }

    struct Rng(u64);
    impl Rng {
        fn n(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % n as u64) as usize
        }
    }

    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    /// A zone with keys from the control plane is signed even with dnssec
    /// off (that switch is for key files): DNSKEY and CDS come with the
    /// control plane's signatures, everything else is signed with the ZSK.
    #[test]
    fn control_plane_keys() {
        use crate::dnssec::{Signing, testkeys};
        let mut recs = vec![
            rec("", rtype::NS, "ns.cp.test"),
            rec("www", rtype::A, "192.0.2.7"),
        ];
        let mut z = Zone::build(
            &ZoneRow {
                name: "cp.test".into(),
                serial: 1,
                ..Default::default()
            },
            &mut recs,
        )
        .unwrap();
        let signing = Signing::from_proto(&testkeys::keyset("cp.test", 1))
            .unwrap()
            .unwrap();
        let tag = signing.zsk.tag.to_be_bytes();
        let zsk = signing.zsk.dnskey_rdata();
        z.signing = Some(Arc::new(signing));
        let mut idx = Index::default();
        idx.insert(z);
        let cfg = Config {
            nsid: Vec::new(),
            dnssec: false,
            soa: SoaConfig::default(),
            forward: None,
        };
        let e = Engine::new(idx, cfg, KeyStore::new("/nonexistent"), None);
        let peer: SocketAddr = "192.0.2.99:5353".parse().unwrap();
        let ask = |name: &str, t: u16, d: bool| {
            let mut s = Scratch::default();
            let mut out = Vec::new();
            e.handle(
                &query(name, t, Some((4096, d)), &[]),
                peer,
                Transport::Udp,
                None,
                &mut s,
                &mut out,
            );
            out
        };
        let rrsig = rtype::RRSIG.to_be_bytes();

        let r = ask("cp.test", rtype::DNSKEY, true);
        assert_eq!(
            u16::from_be_bytes([r[6], r[7]]),
            3,
            "two DNSKEYs and their RRSIG"
        );
        assert!(contains(&r, &zsk) && contains(&r, &testkeys::FAKE_SIG));
        let r = ask("cp.test", rtype::DNSKEY, false);
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 2);
        assert!(!contains(&r, &testkeys::FAKE_SIG));
        let r = ask("cp.test", rtype::CDS, true);
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 2, "CDS and its RRSIG");
        assert!(contains(&r, &testkeys::FAKE_SIG));
        let r = ask("cp.test", rtype::CDNSKEY, true);
        assert_eq!(
            u16::from_be_bytes([r[6], r[7]]),
            0,
            "no CDNSKEY in this set"
        );

        // A + RRSIG by the ZSK: type covered A ... key tag.
        let r = ask("www.cp.test", rtype::A, true);
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 2);
        let at = r.windows(2).rposition(|w| w == rrsig).unwrap();
        let rdata = &r[at + 10..];
        assert_eq!(&rdata[0..2], &rtype::A.to_be_bytes());
        assert_eq!(&rdata[16..18], &tag);
        // Without DO: unsigned.
        let r = ask("www.cp.test", rtype::A, false);
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 1);
    }

    /// A response taken apart for the tests: rcode, AA and per section (answer,
    /// authority, additional) each RR's owner (lower case), type and RDATA.
    struct Msg {
        rcode: u16,
        aa: bool,
        sections: [Vec<(String, u16, Vec<u8>)>; 3],
    }

    impl Msg {
        fn parse(m: &[u8]) -> Msg {
            let mut off = 12;
            let (_, o) = Name::parse(m, off).unwrap();
            off = o + 4;
            let mut sections: [Vec<(String, u16, Vec<u8>)>; 3] = Default::default();
            for (i, at) in [6, 8, 10].into_iter().enumerate() {
                for _ in 0..wire::u16_at(m, at) {
                    let (n, o) = Name::parse(m, off).unwrap();
                    let len = wire::u16_at(m, o + 8) as usize;
                    sections[i].push((
                        n.to_lowercase().to_string(),
                        wire::u16_at(m, o),
                        m[o + 10..o + 10 + len].to_vec(),
                    ));
                    off = o + 10 + len;
                }
            }
            Msg {
                rcode: (m[3] & 0x0f) as u16,
                aa: m[2] & 0x04 != 0,
                sections,
            }
        }

        /// The RRs of type t in the authority section.
        fn auth(&self, t: u16) -> Vec<&(String, u16, Vec<u8>)> {
            self.sections[1].iter().filter(|r| r.1 == t).collect()
        }

        /// The owner of the authority SOA: the zone that answered.
        fn soa_owner(&self) -> String {
            let soa = self.auth(rtype::SOA);
            assert_eq!(soa.len(), 1, "one SOA in the authority section");
            soa[0].0.clone()
        }

        /// The signer of every RRSIG in the authority section.
        fn signers(&self) -> Vec<String> {
            self.auth(rtype::RRSIG)
                .iter()
                .map(|r| Name::parse(&r.2, 18).unwrap().0.to_lowercase().to_string())
                .collect()
        }
    }

    /// Whether an NSEC's type bitmap holds t.
    fn nsec_has(rd: &[u8], t: u16) -> bool {
        let (_, mut off) = Name::parse(rd, 0).unwrap();
        while off + 2 <= rd.len() {
            let (win, len) = (rd[off], rd[off + 1] as usize);
            let bits = &rd[off + 2..off + 2 + len];
            if win as u16 == t >> 8 {
                let i = (t & 0xff) as usize;
                return i / 8 < bits.len() && bits[i / 8] & (0x80 >> (i % 8)) != 0;
            }
            off += 2 + len;
        }
        false
    }

    /// RFC 4035 3.1.4.1: DS at the apex of a delegated child that is served
    /// here as its own zone comes from the parent (its SOA, its signed NSEC
    /// proving the insecure delegation), not from the child. Everything else
    /// at and below the child, and DS where the parent is not served or does
    /// not delegate exactly there, is answered from the child as usual.
    #[test]
    fn ds_at_served_child_from_parent() {
        use crate::dnssec::{Signing, testkeys};
        let build = |name: &str, mut recs: Vec<RecordRow>, cp_keys: bool| {
            let mut z = Zone::build(
                &ZoneRow {
                    name: name.into(),
                    serial: 1,
                    ..Default::default()
                },
                &mut recs,
            )
            .unwrap();
            if cp_keys {
                z.signing = Signing::from_proto(&testkeys::keyset(name, 1))
                    .unwrap()
                    .map(Arc::new);
            }
            z
        };
        let mut idx = Index::default();
        // Signed with keys from the control plane.
        idx.insert(build(
            "parent.test",
            vec![
                rec("", rtype::NS, "ns1.parent.test"),
                rec("ns1", rtype::A, "192.0.2.53"),
                rec("kid", rtype::NS, "ns1.miggidns.com"),
                rec("kid", rtype::NS, "ns2.miggidns.com"),
                rec("skid", rtype::NS, "ns1.miggidns.com"),
                rec("c.b", rtype::NS, "ns1.miggidns.com"),
                rec("x", rtype::NS, "ns1.miggidns.com"),
                rec("ref", rtype::NS, "ns.ref.parent.test"),
                rec("ns.ref", rtype::A, "192.0.2.54"),
                rec("nodeleg", rtype::TXT, "no NS here"),
            ],
            true,
        ));
        // Unsigned children.
        let child = vec![
            rec("", rtype::NS, "ns1.miggidns.com"),
            rec("www", rtype::A, "198.51.100.1"),
        ];
        for name in [
            "kid.parent.test",
            "c.b.parent.test",
            "y.x.parent.test",
            "nodeleg.parent.test",
            "orphan.example",
            "kid.filep.test",
        ] {
            idx.insert(build(name, child.clone(), false));
        }
        // A signed child under the signed parent.
        idx.insert(build("skid.parent.test", child.clone(), true));
        // A parent signed with a key file.
        idx.insert(build(
            "filep.test",
            vec![
                rec("", rtype::NS, "ns1.filep.test"),
                rec("kid", rtype::NS, "ns1.miggidns.com"),
            ],
            false,
        ));
        let keys = KeyStore::new("/nonexistent");
        keys.insert("filep.test", ZoneKey::generate(13, 257).unwrap().0);
        let cfg = Config {
            nsid: Vec::new(),
            dnssec: true,
            soa: SoaConfig::default(),
            forward: None,
        };
        let e = Engine::new(idx, cfg, keys, None);
        let peer: SocketAddr = "192.0.2.99:5353".parse().unwrap();
        let ask = |name: &str, t: u16, d: bool| {
            let mut s = Scratch::default();
            let mut out = Vec::new();
            assert_eq!(
                e.handle(
                    &query(name, t, Some((4096, d)), &[]),
                    peer,
                    Transport::Udp,
                    None,
                    &mut s,
                    &mut out
                ),
                Outcome::Reply
            );
            Msg::parse(&out)
        };

        // The common case, with DO: the parent's NODATA, its NSEC at the
        // cut with NS and without DS or SOA, all signed by the parent.
        for (qname, parent) in [
            ("kid.parent.test", "parent.test."),
            ("KiD.Parent.TEST", "parent.test."),
            ("c.b.parent.test", "parent.test."),
            ("skid.parent.test", "parent.test."),
            ("kid.filep.test", "filep.test."),
        ] {
            let m = ask(qname, rtype::DS, true);
            assert_eq!(
                (m.rcode, m.aa, m.sections[0].len()),
                (rcode::NOERROR, true, 0),
                "{qname}"
            );
            assert_eq!(m.soa_owner(), parent, "{qname}");
            let nsec = m.auth(rtype::NSEC);
            assert_eq!(nsec.len(), 1, "{qname}");
            assert_eq!(nsec[0].0, format!("{}.", qname.to_lowercase()));
            assert!(
                nsec_has(&nsec[0].2, rtype::NS)
                    && !nsec_has(&nsec[0].2, rtype::DS)
                    && !nsec_has(&nsec[0].2, rtype::SOA),
                "{qname}"
            );
            assert_eq!(
                m.signers(),
                vec![parent; 2],
                "{qname}: SOA and NSEC signed by the parent"
            );
        }
        // Without DO: the parent's SOA, nothing signed.
        let m = ask("kid.parent.test", rtype::DS, false);
        assert_eq!(
            (m.rcode, m.aa, m.soa_owner()),
            (rcode::NOERROR, true, "parent.test.".to_string())
        );
        assert_eq!(m.sections[1].len(), 1);

        // Not the parent's: no parent served (the zone's own NODATA, as
        // before), a parent without NS at the name, a cut above the child.
        for (qname, zone) in [
            ("orphan.example", "orphan.example."),
            ("parent.test", "parent.test."),
            ("nodeleg.parent.test", "nodeleg.parent.test."),
            ("y.x.parent.test", "y.x.parent.test."),
        ] {
            for d in [false, true] {
                let m = ask(qname, rtype::DS, d);
                assert_eq!(
                    (m.rcode, m.aa, m.soa_owner()),
                    (rcode::NOERROR, true, zone.to_string()),
                    "{qname} do={d}"
                );
            }
        }

        // The rest at and below the child is the child's.
        let m = ask("kid.parent.test", rtype::SOA, true);
        assert_eq!(m.sections[0].len(), 1);
        assert_eq!(
            (m.aa, m.sections[0][0].0.as_str()),
            (true, "kid.parent.test.")
        );
        let m = ask("kid.parent.test", rtype::NS, false);
        assert_eq!((m.aa, m.sections[0].len()), (true, 1));
        let m = ask("www.kid.parent.test", rtype::A, true);
        assert_eq!(
            (m.rcode, m.aa, m.sections[0].len()),
            (rcode::NOERROR, true, 1)
        );
        for (qname, rc) in [
            ("www.kid.parent.test", rcode::NOERROR),
            ("nope.kid.parent.test", rcode::NXDOMAIN),
        ] {
            let m = ask(qname, rtype::DS, true);
            assert_eq!(
                (m.rcode, m.soa_owner()),
                (rc, "kid.parent.test.".to_string()),
                "{qname}"
            );
        }
        let m = ask("skid.parent.test", rtype::DNSKEY, true);
        assert!(
            m.sections[0].iter().any(|r| r.1 == rtype::DNSKEY),
            "the signed child's keys"
        );

        // A delegation not served here: referral below the cut, the parent's
        // signed NODATA for DS at it.
        let m = ask("www.ref.parent.test", rtype::A, true);
        assert_eq!(
            (m.rcode, m.aa, m.auth(rtype::NS).len()),
            (rcode::NOERROR, false, 1)
        );
        assert_eq!(m.auth(rtype::NS)[0].0, "ref.parent.test.");
        let m = ask("ref.parent.test", rtype::DS, true);
        assert_eq!((m.aa, m.soa_owner().as_str()), (true, "parent.test."));
        assert_eq!(m.signers(), vec!["parent.test."; 2]);
    }

    /// A record of a pool: weight and health check.
    fn member(name: &str, t: u16, data: &str, weight: u32, check: &str) -> RecordRow {
        RecordRow {
            weight,
            health_check: check.into(),
            ..rec(name, t, data)
        }
    }

    /// An engine over pool.test: failover sets "fo" (A) and "v6" (AAAA),
    /// the weighted "w", a plain "plain", a CNAME and an ALIAS to "fo", a
    /// wildcard pool; signed with keys from the control plane when signed.
    fn pool_engine(signed: bool) -> Engine {
        let mut recs = vec![
            rec("", rtype::NS, "ns.pool.test"),
            member("fo", rtype::A, "192.0.2.1", 0, "c1"),
            member("fo", rtype::A, "192.0.2.2", 0, "c2"),
            member("fo", rtype::A, "192.0.2.3", 0, ""),
            member("v6", rtype::AAAA, "2001:db8::1", 0, "c1"),
            member("v6", rtype::AAAA, "2001:db8::2", 0, "c2"),
            member("w", rtype::A, "192.0.2.10", 1, ""),
            member("w", rtype::A, "192.0.2.11", 3, ""),
            rec("plain", rtype::A, "192.0.2.20"),
            rec("cn", rtype::CNAME, "fo.pool.test"),
            rec("al", rtype::ALIAS, "fo.pool.test"),
            member("*.wc", rtype::A, "192.0.2.30", 0, "c1"),
            member("*.wc", rtype::A, "192.0.2.31", 0, ""),
            // Weight and check on anything but A/AAAA mean nothing.
            member("txt", rtype::TXT, "hello", 5, "c1"),
        ];
        let mut z = Zone::build(
            &ZoneRow {
                name: "pool.test".into(),
                serial: 1,
                ..Default::default()
            },
            &mut recs,
        )
        .unwrap();
        if signed {
            z.signing = crate::dnssec::Signing::from_proto(&crate::dnssec::testkeys::keyset(
                "pool.test",
                1,
            ))
            .unwrap()
            .map(Arc::new);
        }
        let mut idx = Index::default();
        idx.insert(z);
        let cfg = Config {
            nsid: Vec::new(),
            dnssec: false,
            soa: SoaConfig::default(),
            forward: None,
        };
        Engine::new(idx, cfg, KeyStore::new("/nonexistent"), None)
    }

    /// The answer section: type, TTL and RDATA of each RR.
    fn answers(m: &[u8]) -> Vec<(u16, u32, Vec<u8>)> {
        let (_, mut off) = Name::parse(m, 12).unwrap();
        off += 4;
        let mut out = Vec::new();
        for _ in 0..wire::u16_at(m, 6) {
            let (_, o) = Name::parse(m, off).unwrap();
            let len = wire::u16_at(m, o + 8) as usize;
            out.push((
                wire::u16_at(m, o),
                wire::u32_at(m, o + 4),
                m[o + 10..o + 10 + len].to_vec(),
            ));
            off = o + 10 + len;
        }
        out
    }

    fn ask(e: &Engine, name: &str, t: u16, d: bool) -> Vec<(u16, u32, Vec<u8>)> {
        let mut s = Scratch::default();
        let mut out = Vec::new();
        let peer: SocketAddr = "192.0.2.99:5353".parse().unwrap();
        assert_eq!(
            e.handle(
                &query(name, t, Some((4096, d)), &[]),
                peer,
                Transport::Udp,
                None,
                &mut s,
                &mut out
            ),
            Outcome::Reply
        );
        assert_eq!(out[3] & 0x0f, 0, "{name}: NOERROR");
        answers(&out)
    }

    /// The last octet of each A (or AAAA) in an answer, and every TTL.
    fn hosts(a: &[(u16, u32, Vec<u8>)], t: u16) -> (Vec<u8>, Vec<u32>) {
        let rrs: Vec<_> = a.iter().filter(|r| r.0 == t).collect();
        (
            rrs.iter().map(|r| *r.2.last().unwrap()).collect(),
            rrs.iter().map(|r| r.1).collect(),
        )
    }

    fn set_down(e: &Engine, ids: &[&str]) {
        e.health
            .set_unhealthy(ids.iter().map(|&s| Box::from(s)).collect());
    }

    /// Unhealthy members are left out, all unhealthy answers all, a check
    /// without a decision is healthy; TTL capped at 60 for pools only; the
    /// same through a CNAME, an ALIAS and a wildcard.
    #[test]
    fn pool_answers_follow_the_decided_states() {
        let e = pool_engine(false);
        let a = |name: &str, t: u16| hosts(&ask(&e, name, t, false), t);
        assert_eq!(a("fo.pool.test", rtype::A), (vec![1, 2, 3], vec![60; 3]));
        assert_eq!(a("plain.pool.test", rtype::A), (vec![20], vec![300]));
        set_down(&e, &["c9"]);
        assert_eq!(a("fo.pool.test", rtype::A).0, [1, 2, 3], "unknown check");
        set_down(&e, &["c1"]);
        assert_eq!(a("fo.pool.test", rtype::A).0, [2, 3]);
        assert_eq!(a("v6.pool.test", rtype::AAAA), (vec![2], vec![60]));
        assert_eq!(a("cn.pool.test", rtype::A).0, [2, 3]);
        assert_eq!(a("al.pool.test", rtype::A), (vec![2, 3], vec![60; 2]));
        assert_eq!(a("x.wc.pool.test", rtype::A).0, [31]);
        set_down(&e, &["c1", "c2"]);
        assert_eq!(a("fo.pool.test", rtype::A).0, [3]);
        // Fail open.
        assert_eq!(a("v6.pool.test", rtype::AAAA).0, [1, 2]);
        set_down(&e, &[]);
        assert_eq!(a("v6.pool.test", rtype::AAAA).0, [1, 2]);
        assert_eq!(a("x.wc.pool.test", rtype::A).0, [30, 31]);
        let txt = ask(&e, "txt.pool.test", rtype::TXT, false);
        assert_eq!((txt.len(), txt[0].1), (1, 300));
    }

    /// A weighted set answers one record, picked by weight.
    #[test]
    fn weighted_pool_answers_one_by_weight() {
        let e = pool_engine(false);
        let mut n = [0u32; 2];
        for _ in 0..4000 {
            let (h, ttl) = hosts(&ask(&e, "w.pool.test", rtype::A, false), rtype::A);
            assert_eq!((h.len(), ttl), (1, vec![60]));
            n[(h[0] - 10) as usize] += 1;
        }
        // 1000 : 3000 expected; the standard deviation is about 27.
        assert!((850..=1150).contains(&n[0]), "{n:?}");
    }

    /// Whether sig (RRSIG RDATA) signs the RRset of type t at owner (lower
    /// case, wire) made of rdatas, with the DNSKEY RDATA dnskey (ECDSA
    /// P-256).
    fn verifies(owner: &[u8], t: u16, rdatas: &[Vec<u8>], sig: &[u8], dnskey: &[u8]) -> bool {
        let mut end = 18;
        while sig[end] != 0 {
            end += 1 + sig[end] as usize;
        }
        end += 1;
        let mut data = sig[..end].to_vec();
        let mut sorted = rdatas.to_vec();
        sorted.sort();
        for rd in sorted {
            data.extend_from_slice(owner);
            data.extend_from_slice(&t.to_be_bytes());
            data.extend_from_slice(&1u16.to_be_bytes());
            data.extend_from_slice(&sig[4..8]);
            data.extend_from_slice(&(rd.len() as u16).to_be_bytes());
            data.extend_from_slice(&rd);
        }
        let public = [&[4u8][..], &dnskey[4..]].concat();
        ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_FIXED, public)
            .verify(&data, &sig[end..])
            .is_ok()
    }

    /// The RRSIG of a pool answer signs exactly the records answered, with
    /// the capped TTL, also after the states change.
    #[test]
    fn pool_answer_signature_covers_the_records_answered() {
        let e = pool_engine(true);
        let dnskey =
            crate::dnssec::Signing::from_proto(&crate::dnssec::testkeys::keyset("pool.test", 1))
                .unwrap()
                .unwrap()
                .zsk
                .dnskey_rdata();
        let owner = Name::from_text("fo.pool.test").unwrap();
        let check = |down: &[&str], want: &[u8]| {
            set_down(&e, down);
            let a = ask(&e, "fo.pool.test", rtype::A, true);
            let (h, _) = hosts(&a, rtype::A);
            assert_eq!(h, want, "{down:?}");
            let rdatas: Vec<Vec<u8>> = a
                .iter()
                .filter(|r| r.0 == rtype::A)
                .map(|r| r.2.clone())
                .collect();
            let sigs: Vec<_> = a.iter().filter(|r| r.0 == rtype::RRSIG).collect();
            assert_eq!(sigs.len(), 1);
            assert_eq!(wire::u32_at(&sigs[0].2, 4), 60, "original TTL");
            assert!(
                verifies(owner.as_bytes(), rtype::A, &rdatas, &sigs[0].2, &dnskey),
                "{down:?}"
            );
        };
        check(&["c1"], &[2, 3]);
        check(&[], &[1, 2, 3]);
        check(&["c2"], &[1, 3]);
        check(&["c1"], &[2, 3]);
        // A plain set's signature verifies too.
        let a = ask(&e, "plain.pool.test", rtype::A, true);
        let sig = a.iter().find(|r| r.0 == rtype::RRSIG).unwrap();
        let plain = Name::from_text("plain.pool.test").unwrap();
        assert!(verifies(
            plain.as_bytes(),
            rtype::A,
            &[vec![192, 0, 2, 20]],
            &sig.2,
            &dnskey
        ));
    }

    /// Every query built from the zones' labels, and mutations of them, is
    /// answered (or dropped) without a panic, and every answer parses.
    #[test]
    fn handle_never_panics() {
        let e = engine();
        let peer: SocketAddr = "192.0.2.99:5353".parse().unwrap();
        let mut s = Scratch::counting(e.stats.shard());
        let mut out = Vec::new();
        let labels = [
            "de", "s", "a", "example", "*", "loop", "cut", "ns", "al", "ext", "srv", "h", "big",
            "bad", "many", "x", "DE", "S", "kid",
        ];
        let types = [
            1, 2, 5, 6, 12, 15, 16, 28, 33, 43, 46, 47, 48, 59, 60, 64, 65, 99, 251, 252, 255, 257,
            65401,
        ];
        let cookie: Vec<u8> = [&[0, 10, 0, 8][..], b"clientck"].concat();
        let mut rng = Rng(0x2545F4914F6CDD1D);
        let iterations = std::env::var("FUZZ_ITERATIONS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(300_000);
        for i in 0..iterations {
            let len = 1 + rng.n(6);
            let name: Vec<&str> = (0..len).map(|_| labels[rng.n(labels.len())]).collect();
            let t = types[rng.n(types.len())];
            let edns = match rng.n(4) {
                0 => None,
                1 => Some((512, false)),
                2 => Some((1232, true)),
                _ => Some((4096, rng.n(2) == 0)),
            };
            let opts: &[u8] = if rng.n(3) == 0 { &cookie } else { &[] };
            let mut pkt = query(&name.join("."), t, edns, opts);
            // Every other packet is mutated: flipped bytes, cut, or grown.
            if i % 2 == 1 {
                for _ in 0..1 + rng.n(4) {
                    match rng.n(3) {
                        0 if !pkt.is_empty() => {
                            let at = rng.n(pkt.len());
                            pkt[at] = rng.n(256) as u8;
                        }
                        0 => {}
                        1 => pkt.truncate(rng.n(pkt.len() + 1)),
                        _ => pkt.extend((0..rng.n(8)).map(|_| rng.n(256) as u8)),
                    }
                }
            }
            let tr = if rng.n(4) == 0 {
                Transport::Tcp
            } else {
                Transport::Udp
            };
            let outcome = e.handle(&pkt, peer, tr, None, &mut s, &mut out);
            if let Outcome::Upstream(n, qt) = &outcome {
                let ans = UpstreamAnswer {
                    name: n.clone(),
                    qtype: *qt,
                    result: Ok((vec!["198.51.100.1".parse().unwrap()], 60)),
                };
                assert_eq!(
                    e.handle(&pkt, peer, tr, Some(&ans), &mut s, &mut out),
                    Outcome::Reply
                );
            }
            if outcome == Outcome::Forward {
                e.forward_done(peer);
                continue;
            }
            if outcome == Outcome::Transfer {
                // No zone here allows transfers: always a refusal.
                assert!(e.transfer(&pkt, peer, &mut s, &mut out).is_none());
            }
            if outcome != Outcome::Drop {
                assert!(out.len() >= 12, "short answer for {pkt:?}");
                if tr == Transport::Udp {
                    assert!(
                        out.len() <= ADVERTISED_UDP_SIZE.max(512) + 12,
                        "{} bytes over UDP for {pkt:?}",
                        out.len()
                    );
                }
                assert!(
                    wire::parse_query_response(&out).is_some(),
                    "unparsable answer for {pkt:?}: {out:?}"
                );
            }
        }
    }

    /// Each answer is counted once, in the zone it came from or node-wide.
    #[test]
    fn counts_answers() {
        use crate::stats::NodeCounters;
        let e = engine();
        let peer: SocketAddr = "192.0.2.99:5353".parse().unwrap();
        let mut s = Scratch::counting(e.stats.shard());
        let mut out = Vec::new();
        let mut ask = |name: &str, t: u16, edns: Option<(u16, bool)>, tr: Transport| {
            let pkt = query(name, t, edns, &[]);
            match e.handle(&pkt, peer, tr, None, &mut s, &mut out) {
                Outcome::Reply => {}
                // Refused: no zone here allows transfers.
                Outcome::Transfer => assert!(e.transfer(&pkt, peer, &mut s, &mut out).is_none()),
                o => panic!("{name} {t}: {o:?}"),
            }
            (pkt.len(), out.len())
        };
        let (qin, qout) = ask("de.s.s", rtype::A, None, Transport::Udp);
        ask("DE.S.S", rtype::MX, Some((1232, true)), Transport::Tcp);
        ask("x.cut.s.s", rtype::A, None, Transport::Udp);
        ask("bad.s.s", rtype::A, None, Transport::Udp);
        ask("many.s.s", rtype::A, None, Transport::Udp);
        ask("de.de", 35, None, Transport::Udp);
        ask("nothere.example.org", rtype::A, None, Transport::Udp);
        ask("de.s.s", rtype::AXFR, None, Transport::Tcp);
        assert_eq!(
            e.handle(
                &[0x12, 0x34, 0x81],
                peer,
                Transport::Udp,
                None,
                &mut s,
                &mut out
            ),
            Outcome::Drop
        );

        let c = e.stats.take();
        let z = &c.zones["s.s"];
        assert_eq!(z.queries, 5);
        // answered, nodata, nxdomain, referral, servfail, other
        assert_eq!(z.outcomes, [2, 1, 0, 1, 1, 0]);
        assert_eq!(
            (z.tcp, z.dnssec_ok, z.truncated),
            (1, 1, 1),
            "many.s.s does not fit 512 bytes"
        );
        assert_eq!(z.qtypes[0], 4, "A");
        assert!(z.bytes_in >= qin as u64 && z.bytes_out >= qout as u64);
        assert_eq!(
            c.zones["de.de"].qtypes[crate::stats::QTYPES.len() - 1],
            1,
            "NAPTR counts as other"
        );
        assert_eq!(
            z.answer_time.0.iter().sum::<u64>(),
            5,
            "one time per answer"
        );
        assert_eq!(
            c.node.answer_time.0.iter().sum::<u64>(),
            2,
            "the refused ones; drops take no time"
        );
        assert_eq!(
            c.node,
            NodeCounters {
                refused: 2,
                dropped: 1,
                answer_time: c.node.answer_time,
                ..Default::default()
            }
        );
    }

    /// An answer that waited for an upstream lookup counts from when the
    /// query was taken up.
    #[test]
    fn resumed_answer_time() {
        let e = engine();
        let peer: SocketAddr = "192.0.2.99:5353".parse().unwrap();
        let mut out = Vec::new();
        let pkt = query("nothere.example.org", rtype::A, None, &[]);
        let started = Instant::now() - Duration::from_millis(50);
        let mut s = Scratch::resumed(e.stats.shard(), Some(started));
        let up = UpstreamAnswer {
            name: Name::from_text("x.example.").unwrap(),
            qtype: rtype::A,
            result: Err("unused".into()),
        };
        e.handle(&pkt, peer, Transport::Udp, Some(&up), &mut s, &mut out);
        assert_eq!(
            s.started(),
            Some(started),
            "kept across the upstream answer"
        );
        let t = e.stats.take().node.answer_time;
        assert_eq!(t.0[17], 1, "50 ms: 512 ns << 16 .. << 17, {t:?}");
    }

    /// An update of zone signed (in form only) with a TSIG of algorithm
    /// and a MAC of mac_len bytes.
    fn update_pkt(zone: &str, key: &str, algorithm: &str, mac_len: usize) -> Vec<u8> {
        let mut m = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 0, 0, 1];
        m.extend_from_slice(Name::from_text(zone).unwrap().as_bytes());
        m.extend_from_slice(&[0, 6, 0, 1]);
        let mut rd = Name::from_text(algorithm).unwrap().as_bytes().to_vec();
        rd.extend_from_slice(&[0, 0, 0x65, 0x53, 0xF1, 0x00, 1, 44]);
        rd.extend_from_slice(&(mac_len as u16).to_be_bytes());
        rd.extend(std::iter::repeat_n(0xAB, mac_len));
        rd.extend_from_slice(&[0x12, 0x34, 0, 0, 0, 0]);
        m.extend_from_slice(Name::from_text(key).unwrap().as_bytes());
        m.extend_from_slice(&rtype::TSIG.to_be_bytes());
        m.extend_from_slice(&wire::CLASS_ANY.to_be_bytes());
        m.extend_from_slice(&0u32.to_be_bytes());
        m.extend_from_slice(&(rd.len() as u16).to_be_bytes());
        m.extend_from_slice(&rd);
        m
    }

    /// The TSIG error in an answer's last record, if it has a TSIG.
    fn tsig_error_of(out: &[u8]) -> Option<u16> {
        let m = Message::parse(out)?;
        let rr = m.additionals.last().filter(|rr| rr.rtype == rtype::TSIG)?;
        wire::parse_tsig(out, rr.start).map(|t| t.error)
    }

    #[test]
    fn per_source() {
        let p = PerSource::new(2);
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let mapped: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        assert!(p.acquire(a));
        assert!(p.acquire(mapped), "the same IPv4 source");
        assert!(!p.acquire(a));
        assert!(p.acquire("192.0.2.2".parse().unwrap()));
        p.release(mapped);
        assert!(p.acquire(a));
        let v6: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        assert!(p.acquire(v6));
        assert!(p.acquire("2001:db8:1:2:ffff::9".parse().unwrap()));
        assert!(!p.acquire("2001:db8:1:2::77".parse().unwrap()), "same /64");
        assert!(p.acquire("2001:db8:1:3::1".parse().unwrap()), "other /64");
        p.release(v6);
        p.release(v6);
        assert!(p.held.lock().unwrap().get(&source_of(v6)).is_none());
    }

    /// One source gets MAX_FORWARDS_PER_SOURCE forwards at once, not all
    /// MAX_FORWARDS; others still get theirs.
    #[test]
    fn forwards_per_source() {
        let e = engine();
        let flood: SocketAddr = "192.0.2.66:5353".parse().unwrap();
        let other: SocketAddr = "198.51.100.7:5353".parse().unwrap();
        let pkt = update_pkt("s.s", "k.tsig.miggidns", "hmac-sha256", 32);
        let mut s = Scratch::default();
        let mut out = Vec::new();
        for _ in 0..MAX_FORWARDS_PER_SOURCE {
            assert_eq!(
                e.handle(&pkt, flood, Transport::Udp, None, &mut s, &mut out),
                Outcome::Forward
            );
        }
        assert_eq!(
            e.handle(&pkt, flood, Transport::Udp, None, &mut s, &mut out),
            Outcome::Reply
        );
        assert_eq!((out[3] & 0xF) as u16, rcode::REFUSED);
        assert_eq!(
            e.handle(&pkt, other, Transport::Udp, None, &mut s, &mut out),
            Outcome::Forward,
            "another source"
        );
        e.forward_done(flood);
        assert_eq!(
            e.handle(&pkt, flood, Transport::Udp, None, &mut s, &mut out),
            Outcome::Forward,
            "a slot given back"
        );
    }

    /// What the node can tell about a TSIG without the key is answered
    /// here, as the control plane would answer it.
    #[test]
    fn implausible_tsig_not_forwarded() {
        let e = engine();
        let peer: SocketAddr = "192.0.2.66:5353".parse().unwrap();
        let mut s = Scratch::default();
        let mut out = Vec::new();
        let mut ask = |pkt: &[u8]| {
            let o = e.handle(pkt, peer, Transport::Udp, None, &mut s, &mut out);
            if o == Outcome::Forward {
                e.forward_done(peer);
            }
            (o, (out[3] & 0xF) as u16, tsig_error_of(&out))
        };
        let md5 = update_pkt("s.s", "k.tsig.miggidns", "hmac-md5.sig-alg.reg.int", 16);
        assert_eq!(
            ask(&md5),
            (
                Outcome::Reply,
                rcode::NOTAUTH,
                Some(wire::tsig_error::BADKEY)
            )
        );
        // Truncated to 16 of 32 bytes: allowed, but the control plane
        // verifies whole MACs only.
        let truncated = update_pkt("s.s", "k.tsig.miggidns", "hmac-sha256", 16);
        assert_eq!(
            ask(&truncated),
            (
                Outcome::Reply,
                rcode::NOTAUTH,
                Some(wire::tsig_error::BADSIG)
            )
        );
        // RFC 8945 5.2.2.1: under max(10, 16) bytes, or over the hash.
        for len in [0, 10, 15, 33] {
            let bad = update_pkt("s.s", "k.tsig.miggidns", "hmac-sha256", len);
            assert_eq!(ask(&bad), (Outcome::Reply, rcode::FORMERR, None), "{len}");
        }
        let mut garbled = update_pkt("s.s", "k.tsig.miggidns", "hmac-sha256", 32);
        let l = garbled.len();
        garbled[l - 1] = 9; // other data longer than the record
        assert_eq!(ask(&garbled), (Outcome::Reply, rcode::FORMERR, None));
        let fine = update_pkt("s.s", "k.tsig.miggidns", "hmac-sha256", 32);
        assert_eq!(ask(&fine).0, Outcome::Forward);
    }

    /// After the control plane answers BADKEY for a key, the node answers
    /// that itself for a while; the same key with another algorithm, and
    /// other keys, still go through.
    #[test]
    fn remembers_badkey() {
        let e = engine();
        let peer: SocketAddr = "192.0.2.66:5353".parse().unwrap();
        let mut s = Scratch::default();
        let mut out = Vec::new();
        let pkt = update_pkt("s.s", "k-0.tsig.miggidns", "hmac-sha256", 32);
        assert_eq!(
            e.handle(&pkt, peer, Transport::Udp, None, &mut s, &mut out),
            Outcome::Forward
        );
        e.forward_done(peer);
        // The control plane's answer: NOTAUTH, TSIG error BADKEY.
        let mut resp = vec![0x12, 0x34, 0xA8, 0x09, 0, 1, 0, 0, 0, 0, 0, 0];
        resp.extend_from_slice(&pkt[12..12 + 4 + 5]);
        let Parsed::Ok(q) = wire::parse_query(&pkt) else {
            panic!()
        };
        let t = wire::parse_tsig(&pkt, q.tsig_at.unwrap()).unwrap();
        wire::push_tsig_error(&mut resp, 0x1234, &t, wire::tsig_error::BADKEY);
        e.forward_answered(&pkt, &resp);

        let upper = update_pkt("s.s", "K-0.TSIG.miggidns", "HMAC-SHA256", 32);
        assert_eq!(
            e.handle(&upper, peer, Transport::Tcp, None, &mut s, &mut out),
            Outcome::Reply
        );
        assert_eq!((out[3] & 0xF) as u16, rcode::NOTAUTH);
        assert_eq!(tsig_error_of(&out), Some(wire::tsig_error::BADKEY));
        // The key is checked before the MAC, as the control plane does.
        let truncated = update_pkt("s.s", "k-0.tsig.miggidns", "hmac-sha256", 16);
        assert_eq!(
            e.handle(&truncated, peer, Transport::Udp, None, &mut s, &mut out),
            Outcome::Reply
        );
        assert_eq!(tsig_error_of(&out), Some(wire::tsig_error::BADKEY));
        for other in [
            update_pkt("s.s", "k-0.tsig.miggidns", "hmac-sha512", 64),
            update_pkt("s.s", "k-1.tsig.miggidns", "hmac-sha256", 32),
        ] {
            assert_eq!(
                e.handle(&other, peer, Transport::Udp, None, &mut s, &mut out),
                Outcome::Forward
            );
            e.forward_done(peer);
        }
        // A BADSIG (the key exists) is not remembered.
        let k2 = update_pkt("s.s", "k-2.tsig.miggidns", "hmac-sha256", 32);
        let t2 = wire::parse_tsig(&k2, q.tsig_at.unwrap()).unwrap();
        let mut badsig = resp[..17 + 4].to_vec();
        badsig[10..12].copy_from_slice(&[0, 0]);
        wire::push_tsig_error(&mut badsig, 0x1234, &t2, wire::tsig_error::BADSIG);
        e.forward_answered(&k2, &badsig);
        assert_eq!(
            e.handle(&k2, peer, Transport::Udp, None, &mut s, &mut out),
            Outcome::Forward
        );
        e.forward_done(peer);
    }

    /// Past MAX_UDP_FORWARDS_PER_SEC, UDP updates from any source get TC
    /// (spoofed sources defeat the per-source cap); TCP still forwards.
    #[test]
    fn udp_forwards_rate_limited() {
        let e = engine();
        let pkt = update_pkt("s.s", "k.tsig.miggidns", "hmac-sha256", 32);
        let mut s = Scratch::default();
        let mut out = Vec::new();
        let peer = |i: u64| SocketAddr::from(([10, 0, (i >> 8) as u8, i as u8], 5353));
        for i in 0..MAX_UDP_FORWARDS_PER_SEC {
            assert_eq!(
                e.handle(&pkt, peer(i), Transport::Udp, None, &mut s, &mut out),
                Outcome::Forward
            );
            e.forward_done(peer(i));
        }
        let late = peer(999);
        assert_eq!(
            e.handle(&pkt, late, Transport::Udp, None, &mut s, &mut out),
            Outcome::Reply
        );
        assert_eq!((out[3] & 0xF) as u16, rcode::SERVFAIL);
        assert_ne!(out[2] & 0x02, 0, "TC");
        assert_eq!(
            e.handle(&pkt, late, Transport::Tcp, None, &mut s, &mut out),
            Outcome::Forward,
            "over TCP"
        );
        e.forward_done(late);
    }

    /// An RRset larger than a TCP message can carry is cut to fit, with
    /// TC, instead of sent with a wrapped length.
    #[test]
    fn tcp_answer_fits_its_length() {
        let mut recs: Vec<RecordRow> = (0..3000)
            .map(|i| rec("big", rtype::TXT, &format!("{i:04}{}", "y".repeat(40))))
            .collect();
        recs.push(rec("", rtype::NS, "ns.huge.test"));
        let z = Zone::build(
            &ZoneRow {
                name: "huge.test".into(),
                serial: 1,
                ..Default::default()
            },
            &mut recs,
        )
        .unwrap();
        let mut idx = Index::default();
        idx.insert(z);
        let cfg = Config {
            nsid: Vec::new(),
            dnssec: false,
            soa: SoaConfig::default(),
            forward: None,
        };
        let e = Engine::new(idx, cfg, KeyStore::new("/nonexistent"), None);
        let peer: SocketAddr = "192.0.2.99:5353".parse().unwrap();
        let mut s = Scratch::default();
        let mut out = Vec::new();
        let pkt = query("big.huge.test", rtype::TXT, Some((4096, false)), &[]);
        assert_eq!(
            e.handle(&pkt, peer, Transport::Tcp, None, &mut s, &mut out),
            Outcome::Reply
        );
        assert!(out.len() <= MAX_TCP_MESSAGE, "{} bytes", out.len());
        assert_ne!(out[2] & 0x02, 0, "TC");
        let records = wire::parse_query_response(&out).unwrap();
        // As many as fit uncompressed (70 bytes each), the size truncation
        // reckons with.
        assert!(
            records >= MAX_TCP_MESSAGE / 70 - 2,
            "as many as fit: {records}"
        );
    }

    /// NS, MX and SRV answers carry the addresses of their targets in the
    /// additional section: only names the zone is authoritative for, a pool
    /// as it answers, signed with DO. When they do not fit they are left
    /// out without TC; a referral's glue that does not fit sets TC.
    #[test]
    fn target_addresses_in_additional() {
        let mut recs = vec![
            rec("", rtype::NS, "ns1.add.test"),
            rec("", rtype::NS, "ns2.add.test"),
            rec("", rtype::NS, "ns.elsewhere.example"),
            rec("ns1", rtype::A, "192.0.2.1"),
            rec("ns1", rtype::AAAA, "2001:db8::1"),
            rec("ns2", rtype::A, "192.0.2.2"),
            rec("", rtype::MX, "10 ns1.add.test"),
            rec("", rtype::MX, "20 mail.kid.add.test"),
            rec("", rtype::MX, "30 x.wc.add.test"),
            rec("", rtype::MX, "40 pool.add.test"),
            rec("", rtype::MX, "50 ns1.add.test"),
            rec("kid", rtype::NS, "ns.kid.add.test"),
            rec("mail.kid", rtype::A, "192.0.2.9"),
            rec("ns.kid", rtype::A, "192.0.2.10"),
            rec("*.wc", rtype::A, "192.0.2.11"),
            member("pool", rtype::A, "192.0.2.21", 0, "c1"),
            member("pool", rtype::A, "192.0.2.22", 0, "c2"),
            rec("_sip._tcp", rtype::SRV, "0 0 0 ."),
            rec("_sip._tcp", rtype::SRV, "1 1 5060 NS2.add.test"),
        ];
        // Eight in-zone mail servers and eight nameservers of a delegation:
        // their addresses do not fit 512 bytes along with the answer or the
        // referral.
        for i in 0..8 {
            recs.push(rec("big", rtype::MX, &format!("10 mx{i}.big.add.test")));
            recs.push(rec(&format!("mx{i}.big"), rtype::A, "192.0.2.100"));
            recs.push(rec("deep", rtype::NS, &format!("ns{i}.deep.add.test")));
            recs.push(rec(&format!("ns{i}.deep"), rtype::A, "192.0.2.101"));
        }
        let mut z = Zone::build(
            &ZoneRow {
                name: "add.test".into(),
                serial: 1,
                ..Default::default()
            },
            &mut recs,
        )
        .unwrap();
        z.signing =
            crate::dnssec::Signing::from_proto(&crate::dnssec::testkeys::keyset("add.test", 1))
                .unwrap()
                .map(Arc::new);
        let mut idx = Index::default();
        idx.insert(z);
        let cfg = Config {
            nsid: Vec::new(),
            dnssec: false,
            soa: SoaConfig::default(),
            forward: None,
        };
        let e = Engine::new(idx, cfg, KeyStore::new("/nonexistent"), None);
        let peer: SocketAddr = "192.0.2.99:5353".parse().unwrap();
        // The message without its OPT record, and whether TC is set.
        let ask = |name: &str, t: u16, edns: Option<(u16, bool)>| {
            let mut s = Scratch::default();
            let mut out = Vec::new();
            assert_eq!(
                e.handle(
                    &query(name, t, edns, &[]),
                    peer,
                    Transport::Udp,
                    None,
                    &mut s,
                    &mut out
                ),
                Outcome::Reply
            );
            let mut m = Msg::parse(&out);
            m.sections[2].retain(|r| r.1 != rtype::OPT);
            (m, out[2] & 0x02 != 0)
        };
        let additional = |m: &Msg| -> Vec<(String, u16)> {
            m.sections[2].iter().map(|r| (r.0.clone(), r.1)).collect()
        };
        let a = |o: &str, t: u16| (o.to_string(), t);

        let (m, tc) = ask("add.test", rtype::NS, Some((1232, false)));
        assert!(!tc);
        assert_eq!(
            additional(&m),
            vec![
                a("ns1.add.test.", rtype::A),
                a("ns1.add.test.", rtype::AAAA),
                a("ns2.add.test.", rtype::A),
            ]
        );
        // Signed: each RRset followed by its RRSIG.
        let (m, _) = ask("add.test", rtype::NS, Some((1232, true)));
        assert_eq!(
            additional(&m),
            vec![
                a("ns1.add.test.", rtype::A),
                a("ns1.add.test.", rtype::RRSIG),
                a("ns1.add.test.", rtype::AAAA),
                a("ns1.add.test.", rtype::RRSIG),
                a("ns2.add.test.", rtype::A),
                a("ns2.add.test.", rtype::RRSIG),
            ]
        );

        // Below the cut, a wildcard expansion: not ours to give. ns1 once.
        // The pool answers as to a query for it: c1 is down.
        set_down(&e, &["c1"]);
        let (m, _) = ask("add.test", rtype::MX, Some((1232, false)));
        assert_eq!(
            additional(&m),
            vec![
                a("ns1.add.test.", rtype::A),
                a("ns1.add.test.", rtype::AAAA),
                a("pool.add.test.", rtype::A),
            ]
        );
        assert_eq!(m.sections[2][2].2, [192, 0, 2, 22]);

        // SRV: "." has no address; the target in any case.
        let (m, _) = ask("_sip._tcp.add.test", rtype::SRV, Some((1232, false)));
        assert_eq!(additional(&m), vec![a("ns2.add.test.", rtype::A)]);

        // Other types get none.
        let (m, _) = ask("ns1.add.test", rtype::A, Some((1232, false)));
        assert!(m.sections[2].is_empty());

        // Too large for 512 bytes: the addresses go, the answer stays whole
        // and without TC.
        let (m, tc) = ask("big.add.test", rtype::MX, Some((1232, false)));
        assert_eq!(
            (m.sections[0].len(), m.sections[2].len(), tc),
            (8, 8, false)
        );
        let (m, tc) = ask("big.add.test", rtype::MX, None);
        assert_eq!(
            (m.sections[0].len(), m.sections[2].len(), tc),
            (8, 0, false)
        );

        // A referral without room for its glue is truncated.
        let (m, tc) = ask("www.deep.add.test", rtype::A, Some((1232, false)));
        assert_eq!(
            (m.auth(rtype::NS).len(), m.sections[2].len(), tc),
            (8, 8, false)
        );
        let (m, tc) = ask("www.deep.add.test", rtype::A, None);
        assert_eq!((m.sections[2].len(), tc), (0, true));
    }

    /// A failed ALIAS lookup is answered SERVFAIL from the failure cache
    /// while it lasts, without asking upstream again.
    #[test]
    fn alias_failure_cached() {
        let e = engine();
        let peer: SocketAddr = "192.0.2.99:5353".parse().unwrap();
        let mut s = Scratch::default();
        let mut out = Vec::new();
        let pkt = query("ext.s.s", rtype::A, None, &[]);
        let Outcome::Upstream(name, qtype) =
            e.handle(&pkt, peer, Transport::Udp, None, &mut s, &mut out)
        else {
            panic!("asks upstream")
        };
        // What the server does when the lookup fails.
        e.alias_cache
            .store_failure(name.as_bytes(), qtype, "timeout");
        assert_eq!(
            e.handle(&pkt, peer, Transport::Udp, None, &mut s, &mut out),
            Outcome::Reply
        );
        assert_eq!((out[3] & 0xF) as u16, rcode::SERVFAIL);
    }

    /// An expired ALIAS answer is served stale at once while its refresh
    /// runs off the query path, and still when that refresh fails (nothing
    /// listens on the fixture's resolver, port 9).
    #[tokio::test]
    async fn alias_stale_while_refreshing() {
        let e = engine();
        let peer: SocketAddr = "192.0.2.99:5353".parse().unwrap();
        let mut s = Scratch::default();
        let mut out = Vec::new();
        let target = Name::from_text("out.example.net").unwrap();
        let ip: IpAddr = "192.0.2.77".parse().unwrap();
        e.alias_cache.store(target.as_bytes(), rtype::A, &[ip], 600);
        e.alias_cache.expire_in(target.as_bytes(), rtype::A, -1.0);
        let pkt = query("ext.s.s", rtype::A, None, &[]);
        assert_eq!(
            e.handle(&pkt, peer, Transport::Udp, None, &mut s, &mut out),
            Outcome::Reply
        );
        assert_eq!((out[3] & 0xF) as u16, rcode::NOERROR);
        assert!(out.ends_with(&[192, 0, 2, 77]), "the stale address");
        assert!(e.alias_cache.refreshing(target.as_bytes(), rtype::A));
        // Once the refresh has failed (refused, or at the latest after the
        // resolver timeout of 2 s), the failure is remembered and the stale
        // answer still served.
        for _ in 0..100 {
            if !e.alias_cache.refreshing(target.as_bytes(), rtype::A) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(e.alias_cache.failure(target.as_bytes(), rtype::A).is_some());
        assert_eq!(
            e.handle(&pkt, peer, Transport::Udp, None, &mut s, &mut out),
            Outcome::Reply
        );
        assert!(out.ends_with(&[192, 0, 2, 77]), "still the stale address");
    }

    /// RRsets made per query at names the zone holds (an ALIAS answer, a
    /// NODATA denial) are signed once; those owned by a query name that
    /// only a wildcard or NXDOMAIN answers are not kept. ECDSA signatures
    /// differ each time, so an answer that comes out byte for byte the same
    /// was not signed again.
    #[test]
    fn content_signatures_cached() {
        for zone in ["s.s", "a.a.example"] {
            let e = engine();
            let peer: SocketAddr = "192.0.2.99:5353".parse().unwrap();
            let mut s = Scratch::default();
            let cached = || {
                let idx = e.index.load();
                let lower = Name::from_text(zone).unwrap().to_lowercase();
                idx.find_zone(lower.as_bytes())
                    .unwrap()
                    .0
                    .content_sigs
                    .len()
            };
            let mut ask = |name: &str, t: u16| {
                let pkt = query(&format!("{name}.{zone}"), t, Some((1232, true)), &[]);
                let mut out = Vec::new();
                assert_eq!(
                    e.handle(&pkt, peer, Transport::Udp, None, &mut s, &mut out),
                    Outcome::Reply
                );
                out
            };
            for (name, t, kept, rc) in [
                ("al", rtype::A, true, rcode::NOERROR),
                ("de", rtype::AAAA, true, rcode::NOERROR),
                // A black lie: NOERROR, not NXDOMAIN.
                ("x.srv", rtype::A, false, rcode::NOERROR),
                ("nothere", rtype::A, false, rcode::NOERROR),
                ("anything", rtype::TXT, false, rcode::NOERROR),
            ] {
                let before = cached();
                let first = ask(name, t);
                assert_eq!((first[3] & 0xF) as u16, rc, "{name}.{zone}");
                assert_eq!(cached(), before + kept as usize, "{name}.{zone}");
                assert_eq!(ask(name, t) == first, kept, "{name}.{zone}");
            }
            // The same NODATA denial in other cases: resolvers randomise the
            // case of the names they ask for.
            let before = cached();
            for name in ["DE", "dE"] {
                ask(name, rtype::AAAA);
            }
            assert_eq!(cached(), before, "de.{zone} in other cases");
        }
    }

    /// What a signed answer costs per query, by kind of answer: `cargo test
    /// --release sign_cost -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn sign_cost() {
        let e = engine();
        let peer: SocketAddr = "192.0.2.99:5353".parse().unwrap();
        let mut s = Scratch::default();
        let mut out = Vec::new();
        for (what, name, t, n) in [
            ("static A", "de.s.s", rtype::A, 200_000),
            ("ALIAS A", "al.s.s", rtype::A, 200_000),
            ("NODATA", "de.s.s", rtype::AAAA, 200_000),
            ("NODATA 0x20", "dE.s.S", rtype::AAAA, 200_000),
            ("black lie", "nothere.s.s", rtype::A, 20_000),
            ("wildcard", "x.de.s.s", rtype::A, 20_000),
        ] {
            let pkt = query(name, t, Some((1232, true)), &[]);
            for round in 0..3 {
                let t = std::time::Instant::now();
                for _ in 0..n {
                    e.handle(&pkt, peer, Transport::Udp, None, &mut s, &mut out);
                }
                let ns = t.elapsed().as_nanos() as f64 / n as f64;
                println!("{what:12} round {round}: {ns:9.1} ns/query");
            }
        }
    }

    /// What counting costs per query: `cargo test --release count_cost --
    /// --ignored --nocapture`.
    #[test]
    #[ignore]
    fn count_cost() {
        let e = engine();
        let peer: SocketAddr = "192.0.2.99:5353".parse().unwrap();
        let pkts: Vec<Vec<u8>> = [
            "de.s.s",
            "de.de",
            "de.a.a.example",
            "x.de.de",
            "nothere.org",
        ]
        .iter()
        .map(|n| query(n, rtype::A, Some((1232, false)), &[]))
        .collect();
        let mut out = Vec::new();
        const N: usize = 2_000_000;
        for round in 0..3 {
            for counting in [false, true] {
                let mut s = if counting {
                    Scratch::counting(e.stats.shard())
                } else {
                    Scratch::default()
                };
                let t = std::time::Instant::now();
                for i in 0..N {
                    e.handle(
                        &pkts[i % pkts.len()],
                        peer,
                        Transport::Udp,
                        None,
                        &mut s,
                        &mut out,
                    );
                }
                let ns = t.elapsed().as_nanos() as f64 / N as f64;
                println!("round {round} counting={counting}: {ns:.1} ns/query");
            }
        }
    }
}
