//! ALIAS targets outside the served zones: an upstream stub resolver and a
//! cache in front of it.
//!
//! A query waits for the resolver only when the cache holds nothing for its
//! target. An answer near the end of its TTL, or past it, is still answered
//! from the cache while one lookup in the background replaces it; past its
//! TTL it is served stale (RFC 8767) for at most STALE_FOR, so a resolver
//! that fails does not fail the ALIAS with it. Queries that miss the cache
//! at the same time share one lookup.

use crate::wire::{self, Name, rcode, rtype};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::OnceCell,
};

/// Upstream answers are kept at most this long.
const MAX_TTL: u32 = 3600;
/// How long a name without addresses is cached when the answer has no SOA.
const NEGATIVE_CACHE_TTL: u32 = 60;
const TIMEOUT: Duration = Duration::from_secs(2);
/// A query in the last 1/REFRESH_SHARE of an answer's TTL starts its
/// refresh, so that names asked for steadily never expire.
const REFRESH_SHARE: u32 = 10;
/// How long past its TTL an answer may still be served while it cannot be
/// replaced.
pub const STALE_FOR: Duration = Duration::from_secs(3600);
/// The TTL a stale answer is given (RFC 8767 section 4).
pub const STALE_TTL: u32 = 30;

/// The result of resolving an ALIAS target: addresses and how long they hold.
pub type Resolved = Result<(Vec<IpAddr>, u32), String>;

/// A cache key: the ALIAS target's name (wire form) and the address type.
type Key = (Box<[u8]>, u16);

/// How long a failed lookup (timeout, SERVFAIL) is remembered: every query
/// for the name in that time is answered SERVFAIL at once instead of asking
/// the resolver again and logging again. A name with a stale answer is
/// answered with that, and its next refresh waits as long.
pub const FAILURE_TTL: Duration = Duration::from_secs(5);
/// Failed lookups remembered at most; the oldest go first.
const MAX_FAILURES: usize = 1024;

pub struct AliasCache {
    max: usize,
    entries: Mutex<HashMap<Key, Entry>>,
    failures: Mutex<HashMap<Key, (Box<str>, Instant)>>,
    /// Lookups running, which queries for the same key wait for instead
    /// of asking the resolver again.
    inflight: Mutex<HashMap<Key, Arc<OnceCell<Resolved>>>>,
    /// Failed background refreshes: one per FAILURE_TTL for each broken
    /// target.
    pub refresh_log: crate::stats::LogLimit,
}

struct Entry {
    addrs: Box<[IpAddr]>,
    ttl: u32,
    expires: Instant,
    /// A refresh was handed out and has not stored or failed yet.
    refreshing: bool,
}

/// An answer from the cache.
#[derive(Debug, PartialEq)]
pub struct Cached {
    pub addrs: Vec<IpAddr>,
    /// The remaining lifetime (see coarse_ttl), or STALE_TTL once expired.
    pub ttl: u32,
    /// The caller is to replace the answer (AliasCache::resolve); no other
    /// caller is told so until that lookup stored or failed.
    pub refresh: bool,
}

/// A remaining lifetime of secs, as answers give it: rounded down to a step
/// of an eighth of its power of two (36 for 37, 3584 for 3599), at most
/// 12.5 % less. A TTL counting down by the second would make every signed
/// ALIAS answer a new RRset to sign; in steps, its signature is cached
/// (dnssec::ContentSigs) and served for a while.
fn coarse_ttl(secs: u32) -> u32 {
    if secs == 0 {
        return 0;
    }
    let step = 1u32 << (31 - secs.leading_zeros()).saturating_sub(3);
    secs / step * step
}

impl AliasCache {
    pub fn new(max: usize) -> AliasCache {
        AliasCache {
            max,
            entries: Mutex::new(HashMap::new()),
            failures: Mutex::new(HashMap::new()),
            inflight: Mutex::new(HashMap::new()),
            refresh_log: crate::stats::LogLimit::new(5),
        }
    }

    /// Why the last lookup of name (lower-case wire) and qtype failed, if
    /// it failed less than FAILURE_TTL ago.
    pub fn failure(&self, name: &[u8], qtype: u16) -> Option<String> {
        let failures = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        let (err, expires) = failures.get(&(Box::from(name), qtype))?;
        (Instant::now() < *expires).then(|| err.to_string())
    }

    /// Remembers a failed lookup for FAILURE_TTL. A cached answer for the
    /// name stays, to be served stale.
    pub fn store_failure(&self, name: &[u8], qtype: u16, err: &str) {
        let now = Instant::now();
        let key: Key = (Box::from(name), qtype);
        if let Some(e) = self
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(&key)
        {
            e.refreshing = false;
        }
        let mut failures = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        if failures.len() >= MAX_FAILURES {
            failures.retain(|_, (_, expires)| now < *expires);
        }
        if failures.len() >= MAX_FAILURES {
            // All recent: drop the one that expires first.
            if let Some(k) = failures
                .iter()
                .min_by_key(|(_, (_, expires))| *expires)
                .map(|(k, _)| k.clone())
            {
                failures.remove(&k);
            }
        }
        failures.insert(key, (err.into(), now + FAILURE_TTL));
    }

    /// A cached answer for name (lower-case wire) and qtype, fresh or at
    /// most STALE_FOR past its TTL. can_refresh: the caller can run a
    /// lookup in the background; without, refresh is never set and an
    /// expired answer is only served while another caller's refresh runs
    /// or fails.
    pub fn get(&self, name: &[u8], qtype: u16, can_refresh: bool) -> Option<Cached> {
        let now = Instant::now();
        let key: Key = (Box::from(name), qtype);
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let e = entries.get_mut(&key)?;
        if now >= e.expires + STALE_FOR {
            return None;
        }
        let left = e.expires.saturating_duration_since(now);
        let stale = left.is_zero();
        if stale && !e.refreshing && !can_refresh && self.failure(name, qtype).is_none() {
            // Nothing is replacing it: the caller asks upstream itself.
            return None;
        }
        let due = left * REFRESH_SHARE <= Duration::from_secs(e.ttl as u64);
        let refresh = can_refresh && due && !e.refreshing && self.failure(name, qtype).is_none();
        e.refreshing |= refresh;
        let ttl = if stale {
            STALE_TTL
        } else {
            let secs = left.as_secs() as u32 + (left.subsec_nanos() > 0) as u32;
            if secs >= e.ttl {
                e.ttl
            } else {
                coarse_ttl(secs)
            }
        };
        Some(Cached {
            addrs: e.addrs.to_vec(),
            ttl,
            refresh,
        })
    }

    /// Caps ttl, stores the answer if it may be cached at all, and returns
    /// the capped TTL. With ttl 0 an older answer is dropped, as it may no
    /// longer be served.
    pub fn store(&self, name: &[u8], qtype: u16, addrs: &[IpAddr], ttl: u32) -> u32 {
        let ttl = ttl.min(MAX_TTL);
        let key: Key = (Box::from(name), qtype);
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if ttl == 0 {
            entries.remove(&key);
            return 0;
        }
        let now = Instant::now();
        if entries.len() >= self.max && !entries.contains_key(&key) {
            entries.retain(|_, e| now < e.expires + STALE_FOR);
        }
        if entries.len() >= self.max && !entries.contains_key(&key) {
            // Still full: drop the one that expired first.
            if let Some(k) = entries
                .iter()
                .min_by_key(|(_, e)| e.expires)
                .map(|(k, _)| k.clone())
            {
                entries.remove(&k);
            }
        }
        entries.insert(
            key,
            Entry {
                addrs: addrs.into(),
                ttl,
                expires: now + Duration::from_secs(ttl as u64),
                refreshing: false,
            },
        );
        ttl
    }

    /// Moves the expiry of a cached answer to now + left seconds (negative:
    /// past).
    #[cfg(test)]
    pub fn expire_in(&self, name: &[u8], qtype: u16, left: f64) {
        let mut entries = self.entries.lock().unwrap();
        let e = entries.get_mut(&(Box::from(name), qtype)).unwrap();
        let now = Instant::now();
        e.expires = if left >= 0.0 {
            now + Duration::from_secs_f64(left)
        } else {
            now - Duration::from_secs_f64(-left)
        };
    }

    /// Whether a refresh of name and qtype was handed out and has not
    /// stored or failed yet.
    #[cfg(test)]
    pub fn refreshing(&self, name: &[u8], qtype: u16) -> bool {
        self.entries.lock().unwrap()[&(Box::from(name), qtype)].refreshing
    }

    /// Asks up for name (lower-case) and qtype, stores the answer or the
    /// failure, and returns it with the TTL capped as stored. Callers for
    /// the same key at the same time share one lookup; when the one running
    /// it is dropped, a waiting caller takes it over.
    pub async fn resolve(&self, up: &Upstream, name: &Name, qtype: u16) -> Resolved {
        let key: Key = (Box::from(name.as_bytes()), qtype);
        let cell = self
            .inflight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(key.clone())
            .or_default()
            .clone();
        let r = cell
            .get_or_init(|| async {
                match up.resolve(name, qtype).await {
                    Ok((addrs, ttl)) => {
                        let ttl = self.store(name.as_bytes(), qtype, &addrs, ttl);
                        Ok((addrs, ttl))
                    }
                    Err(e) => {
                        self.store_failure(name.as_bytes(), qtype, &e);
                        Err(e)
                    }
                }
            })
            .await
            .clone();
        let mut inflight = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
        if inflight.get(&key).is_some_and(|c| Arc::ptr_eq(c, &cell)) {
            inflight.remove(&key);
        }
        r
    }
}

/// Recursive resolvers tried in order until one answers.
pub struct Upstream {
    servers: Vec<SocketAddr>,
}

impl Upstream {
    /// Each an IP address with an optional port (53 by default).
    pub fn new(servers: &[String]) -> Result<Upstream, String> {
        if servers.is_empty() {
            return Err("no resolver given".into());
        }
        let mut out = Vec::new();
        for s in servers {
            out.push(resolver_addr(s).ok_or_else(|| {
                format!("resolver {s:?}: want an IP address with an optional port")
            })?);
        }
        Ok(Upstream { servers: out })
    }

    /// The nameservers of a resolv.conf file.
    pub fn system(path: &str) -> Result<Upstream, String> {
        let conf = std::fs::read_to_string(path).map_err(|e| format!("open {path}: {e}"))?;
        let mut servers = Vec::new();
        for line in conf.lines() {
            let mut f = line.split_whitespace();
            if f.next() == Some("nameserver")
                && let Some(ip) = f
                    .next()
                    .and_then(|s| s.split('%').next())
                    .and_then(|s| s.parse::<IpAddr>().ok())
            {
                servers.push(SocketAddr::new(ip, 53));
            }
        }
        if servers.is_empty() {
            return Err(format!("{path} lists no nameserver"));
        }
        Ok(Upstream { servers })
    }

    pub fn servers(&self) -> &[SocketAddr] {
        &self.servers
    }

    pub async fn resolve(&self, name: &Name, qtype: u16) -> Resolved {
        let mut errs = Vec::new();
        for &server in &self.servers {
            match tokio::time::timeout(TIMEOUT, exchange(server, name, qtype)).await {
                Ok(Ok(r)) => return Ok(r),
                Ok(Err(e)) => errs.push(format!("{server}: {e}")),
                Err(_) => errs.push(format!("{server}: timeout")),
            }
        }
        Err(errs.join("; "))
    }
}

fn resolver_addr(s: &str) -> Option<SocketAddr> {
    if let Ok(a) = s.parse::<SocketAddr>() {
        return Some(a);
    }
    s.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 53))
}

fn query(name: &Name, qtype: u16, id: u16) -> Vec<u8> {
    let mut m = Vec::with_capacity(12 + name.wire_len() + 4 + 11);
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    m.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 1]);
    m.extend_from_slice(name.as_bytes());
    m.extend_from_slice(&qtype.to_be_bytes());
    m.extend_from_slice(&wire::CLASS_IN.to_be_bytes());
    // OPT, 1232 bytes
    m.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]);
    m
}

async fn exchange(
    server: SocketAddr,
    name: &Name,
    qtype: u16,
) -> Result<(Vec<IpAddr>, u32), String> {
    let mut idb = [0u8; 2];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut idb)
        .map_err(|_| "rng")?;
    let id = u16::from_be_bytes(idb);
    let msg = query(name, qtype, id);

    let bind: SocketAddr = if server.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let sock = UdpSocket::bind(bind).await.map_err(|e| e.to_string())?;
    sock.connect(server).await.map_err(|e| e.to_string())?;
    sock.send(&msg).await.map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 4096];
    let resp = loop {
        let n = sock.recv(&mut buf).await.map_err(|e| e.to_string())?;
        // Not ours (a stray or spoofed datagram): keep waiting.
        if n >= 12 && wire::u16_at(&buf, 0) == id && buf[2] & 0x80 != 0 {
            break buf[..n].to_vec();
        }
    };
    let resp = if resp[2] & 0x02 != 0 {
        let mut tcp = TcpStream::connect(server)
            .await
            .map_err(|e| e.to_string())?;
        let mut framed = (msg.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&msg);
        tcp.write_all(&framed).await.map_err(|e| e.to_string())?;
        let len = tcp.read_u16().await.map_err(|e| e.to_string())? as usize;
        let mut b = vec![0u8; len];
        tcp.read_exact(&mut b).await.map_err(|e| e.to_string())?;
        if b.len() < 12 || wire::u16_at(&b, 0) != id {
            return Err("response is for another message".into());
        }
        b
    } else {
        resp
    };
    parse_answer(&resp, name, qtype)
}

/// The qtype addresses in an upstream response and how long they hold, or
/// a negative TTL when there are none.
fn parse_answer(m: &[u8], name: &Name, qtype: u16) -> Result<(Vec<IpAddr>, u32), String> {
    let qd = wire::u16_at(m, 4);
    let an = wire::u16_at(m, 6);
    let ns = wire::u16_at(m, 8);
    if qd != 1 {
        return Err("response is for another question".into());
    }
    let (qn, mut off) = Name::parse(m, 12).ok_or("bad response")?;
    if !qn.eq_ignore_case(name) {
        return Err("response is for another question".into());
    }
    off += 4;
    let rc = (m[3] & 0xF) as u16;
    let mut addrs = Vec::new();
    let mut ttl = u32::MAX;
    for _ in 0..an {
        let (_, o) = Name::parse(m, off).ok_or("bad response")?;
        if o + 10 > m.len() {
            return Err("bad response".into());
        }
        let t = wire::u16_at(m, o);
        let rttl = wire::u32_at(m, o + 4);
        let len = wire::u16_at(m, o + 8) as usize;
        let rd = m.get(o + 10..o + 10 + len).ok_or("bad response")?;
        ttl = ttl.min(rttl);
        match (t, len) {
            (rtype::A, 4) if qtype == rtype::A => {
                addrs.push(IpAddr::from(<[u8; 4]>::try_from(rd).unwrap()))
            }
            (rtype::AAAA, 16) if qtype == rtype::AAAA => {
                addrs.push(IpAddr::from(<[u8; 16]>::try_from(rd).unwrap()))
            }
            _ => {}
        }
        off = o + 10 + len;
    }
    let negative = || -> u32 {
        // RFC 2308: the smaller of the SOA's TTL and its MINIMUM.
        let mut o = off;
        for _ in 0..ns {
            let Some((_, p)) = Name::parse(m, o) else {
                break;
            };
            if p + 10 > m.len() {
                break;
            }
            let t = wire::u16_at(m, p);
            let rttl = wire::u32_at(m, p + 4);
            let len = wire::u16_at(m, p + 8) as usize;
            if t == rtype::SOA && p + 10 + len <= m.len() && len >= 20 {
                return rttl.min(wire::u32_at(m, p + 10 + len - 4));
            }
            o = p + 10 + len;
        }
        NEGATIVE_CACHE_TTL
    };
    match rc {
        rcode::NOERROR => {}
        rcode::NXDOMAIN => return Ok((Vec::new(), negative())),
        r => return Err(format!("rcode {}", rcode::name(r))),
    }
    if addrs.is_empty() {
        return Ok((Vec::new(), negative()));
    }
    Ok((addrs, ttl))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache() {
        let c = AliasCache::new(2);
        let n = Name::from_text("a.example").unwrap();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        assert!(c.get(n.as_bytes(), rtype::A, true).is_none());
        assert_eq!(c.store(n.as_bytes(), rtype::A, &[ip], 99999), MAX_TTL);
        let got = c.get(n.as_bytes(), rtype::A, true).unwrap();
        assert_eq!(got.addrs, vec![ip]);
        assert!((MAX_TTL - 1..=MAX_TTL).contains(&got.ttl));
        assert!(!got.refresh, "fresh");
        assert!(c.get(n.as_bytes(), rtype::AAAA, true).is_none());
        assert_eq!(c.store(n.as_bytes(), rtype::AAAA, &[], 0), 0);
        assert!(c.get(n.as_bytes(), rtype::AAAA, true).is_none());
        // TTL 0 also drops what was cached before.
        c.store(n.as_bytes(), rtype::A, &[ip], 0);
        assert!(c.get(n.as_bytes(), rtype::A, true).is_none());
        c.store(n.as_bytes(), rtype::A, &[ip], 10);
        c.store(b"\x01b\x00", rtype::A, &[ip], 10);
        c.store(b"\x01c\x00", rtype::A, &[ip], 10);
        assert!(c.entries.lock().unwrap().len() <= 2);
        assert!(
            c.get(b"\x01c\x00", rtype::A, true).is_some(),
            "the newest stays"
        );
    }

    fn expire_in(c: &AliasCache, name: &[u8], qtype: u16, left: f64) {
        c.expire_in(name, qtype, left);
    }

    #[test]
    fn coarse() {
        for (secs, want) in [
            (0, 0),
            (1, 1),
            (9, 9),
            (15, 15),
            (17, 16),
            (37, 36),
            (119, 112),
            (300, 288),
            (3599, 3584),
        ] {
            assert_eq!(coarse_ttl(secs), want, "{secs}");
            assert!(coarse_ttl(secs) as f64 >= secs as f64 * 0.875);
        }
        // Fresh: the TTL as stored, not rounded.
        let c = AliasCache::new(2);
        let n = b"\x01a\x00";
        c.store(n, rtype::AAAA, &[], 90);
        assert_eq!(c.get(n, rtype::AAAA, true).unwrap().ttl, 90);
        c.expire_in(n, rtype::AAAA, 85.5);
        assert_eq!(c.get(n, rtype::AAAA, true).unwrap().ttl, 80);
    }

    #[test]
    fn refresh_ahead() {
        let c = AliasCache::new(10);
        let n = b"\x01a\x07example\x00";
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        c.store(n, rtype::A, &[ip], 100);
        expire_in(&c, n, rtype::A, 50.0);
        assert!(
            !c.get(n, rtype::A, true).unwrap().refresh,
            "half its TTL left"
        );
        // In the last tenth: one caller is told to refresh, the rest not.
        expire_in(&c, n, rtype::A, 9.0);
        assert!(
            !c.get(n, rtype::A, false).unwrap().refresh,
            "cannot refresh"
        );
        let got = c.get(n, rtype::A, true).unwrap();
        assert!(got.refresh);
        assert_eq!((got.addrs, got.ttl), (vec![ip], 9));
        assert!(
            !c.get(n, rtype::A, true).unwrap().refresh,
            "handed out once"
        );
        // A failed refresh may be handed out again once the failure is
        // forgotten.
        c.store_failure(n, rtype::A, "timeout");
        assert!(
            !c.get(n, rtype::A, true).unwrap().refresh,
            "failed just now"
        );
        c.failures.lock().unwrap().clear();
        assert!(c.get(n, rtype::A, true).unwrap().refresh);
        // A stored answer starts over.
        c.store(n, rtype::A, &[ip], 100);
        assert!(!c.get(n, rtype::A, true).unwrap().refresh);
    }

    #[test]
    fn stale() {
        let c = AliasCache::new(10);
        let n = b"\x01a\x07example\x00";
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        c.store(n, rtype::A, &[ip], 100);
        expire_in(&c, n, rtype::A, -1.0);
        // Nobody to replace it: a miss, as without serve-stale.
        assert!(c.get(n, rtype::A, false).is_none());
        // Served stale while its refresh runs.
        let got = c.get(n, rtype::A, true).unwrap();
        assert_eq!(
            (got.addrs, got.ttl, got.refresh),
            (vec![ip], STALE_TTL, true)
        );
        let got = c.get(n, rtype::A, false).unwrap();
        assert_eq!((got.ttl, got.refresh), (STALE_TTL, false));
        // and after it failed: the resolver's failure does not fail the
        // ALIAS.
        c.store_failure(n, rtype::A, "timeout");
        let got = c.get(n, rtype::A, true).unwrap();
        assert_eq!((got.addrs, got.refresh), (vec![ip], false));
        assert!(c.get(n, rtype::A, false).is_some());
        // Not beyond STALE_FOR.
        expire_in(&c, n, rtype::A, -(STALE_FOR.as_secs_f64() + 1.0));
        assert!(c.get(n, rtype::A, true).is_none());
    }

    /// A resolver on localhost that answers every A query with 192.0.2.7,
    /// TTL 60, after delay; counts the queries.
    async fn fake_resolver(delay: Duration) -> (Upstream, Arc<std::sync::atomic::AtomicUsize>) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = seen.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    return;
                };
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let (_, qend) = Name::parse(&buf[..n], 12).unwrap();
                let mut m = buf[..qend + 4].to_vec();
                m[2] |= 0x80;
                m[7] = 1; // ANCOUNT
                m[11] = 0; // no OPT back
                m.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
                tokio::time::sleep(delay).await;
                let _ = sock.send_to(&m, peer).await;
            }
        });
        (Upstream::new(&[addr.to_string()]).unwrap(), seen)
    }

    #[tokio::test]
    async fn one_lookup_for_concurrent_misses() {
        let (up, seen) = fake_resolver(Duration::from_millis(100)).await;
        let c = AliasCache::new(10);
        let n = Name::from_text("t.example").unwrap();
        let want: Resolved = Ok((vec!["192.0.2.7".parse().unwrap()], 60));
        let got = tokio::join!(
            c.resolve(&up, &n, rtype::A),
            c.resolve(&up, &n, rtype::A),
            c.resolve(&up, &n, rtype::A),
        );
        assert_eq!(got, (want.clone(), want.clone(), want));
        assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(
            c.inflight.lock().unwrap().is_empty(),
            "nothing left running"
        );
        assert_eq!(c.get(n.as_bytes(), rtype::A, true).unwrap().ttl, 60);
        // A later miss asks again.
        c.resolve(&up, &n, rtype::A).await.unwrap();
        assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[test]
    fn failures() {
        let c = AliasCache::new(2);
        let n = b"\x01a\x07example\x00";
        assert!(c.failure(n, rtype::A).is_none());
        c.store_failure(n, rtype::A, "timeout");
        assert_eq!(c.failure(n, rtype::A).as_deref(), Some("timeout"));
        assert!(c.failure(n, rtype::AAAA).is_none());
        for i in 0..MAX_FAILURES as u32 + 10 {
            c.store_failure(&i.to_be_bytes(), rtype::A, "x");
        }
        assert!(c.failures.lock().unwrap().len() <= MAX_FAILURES, "bounded");
        // Expired: forgotten.
        c.failures.lock().unwrap().insert(
            (Box::from(&n[..]), rtype::A),
            ("old".into(), Instant::now() - Duration::from_secs(1)),
        );
        assert!(c.failure(n, rtype::A).is_none());
    }

    #[test]
    fn answers() {
        let name = Name::from_text("t.example").unwrap();
        let mut m = query(&name, rtype::A, 7);
        m[2] |= 0x80;
        m[7] = 2; // ANCOUNT
        m[11] = 0; // no OPT back
        m.truncate(12 + name.wire_len() + 4);
        // CNAME then A
        m.extend_from_slice(&[0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 30, 0, 2, 0xC0, 12]);
        m.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 1, 0, 0, 4, 192, 0, 2, 7]);
        let (a, ttl) = parse_answer(&m, &name, rtype::A).unwrap();
        assert_eq!(a, vec!["192.0.2.7".parse::<IpAddr>().unwrap()]);
        assert_eq!(ttl, 30);
        assert!(parse_answer(&m, &Name::from_text("other.example").unwrap(), rtype::A).is_err());
    }
}
