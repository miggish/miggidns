//! ALIAS targets outside the served zones: an upstream stub resolver and a
//! cache in front of it.

use crate::wire::{self, Name, rcode, rtype};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Mutex,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
};

/// Upstream answers are kept at most this long.
const MAX_TTL: u32 = 3600;
/// How long a name without addresses is cached when the answer has no SOA.
const NEGATIVE_CACHE_TTL: u32 = 60;
const TIMEOUT: Duration = Duration::from_secs(2);

/// The result of resolving an ALIAS target: addresses and how long they hold.
pub type Resolved = Result<(Vec<IpAddr>, u32), String>;

/// A cache key: the ALIAS target's name (wire form) and the address type.
type Key = (Box<[u8]>, u16);

/// How long a failed lookup (timeout, SERVFAIL) is remembered: every query
/// for the name in that time is answered SERVFAIL at once instead of asking
/// the resolver again and logging again.
pub const FAILURE_TTL: Duration = Duration::from_secs(5);
/// Failed lookups remembered at most; the oldest go first.
const MAX_FAILURES: usize = 1024;

pub struct AliasCache {
    max: usize,
    entries: Mutex<HashMap<Key, Entry>>,
    failures: Mutex<HashMap<Key, (Box<str>, Instant)>>,
}

struct Entry {
    addrs: Box<[IpAddr]>,
    expires: Instant,
}

impl AliasCache {
    pub fn new(max: usize) -> AliasCache {
        AliasCache {
            max,
            entries: Mutex::new(HashMap::new()),
            failures: Mutex::new(HashMap::new()),
        }
    }

    /// Why the last lookup of name (lower-case wire) and qtype failed, if
    /// it failed less than FAILURE_TTL ago.
    pub fn failure(&self, name: &[u8], qtype: u16) -> Option<String> {
        let failures = self.failures.lock().unwrap();
        let (err, expires) = failures.get(&(Box::from(name), qtype))?;
        (Instant::now() < *expires).then(|| err.to_string())
    }

    /// Remembers a failed lookup for FAILURE_TTL.
    pub fn store_failure(&self, name: &[u8], qtype: u16, err: &str) {
        let now = Instant::now();
        let mut failures = self.failures.lock().unwrap();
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
        failures.insert((Box::from(name), qtype), (err.into(), now + FAILURE_TTL));
    }

    /// A cached answer for name (lower-case wire) and qtype, with its
    /// remaining lifetime rounded up.
    pub fn get(&self, name: &[u8], qtype: u16) -> Option<(Vec<IpAddr>, u32)> {
        let now = Instant::now();
        let entries = self.entries.lock().unwrap();
        let e = entries.get(&(Box::from(name), qtype))?;
        if now >= e.expires {
            return None;
        }
        let left = e.expires - now;
        let secs = left.as_secs() as u32 + (left.subsec_nanos() > 0) as u32;
        Some((e.addrs.to_vec(), secs))
    }

    /// Caps ttl, stores the answer if it may be cached at all, and returns
    /// the capped TTL.
    pub fn store(&self, name: &[u8], qtype: u16, addrs: &[IpAddr], ttl: u32) -> u32 {
        let ttl = ttl.min(MAX_TTL);
        if ttl == 0 {
            return 0;
        }
        let now = Instant::now();
        let mut entries = self.entries.lock().unwrap();
        if entries.len() >= self.max {
            entries.retain(|_, e| now < e.expires);
        }
        if entries.len() >= self.max {
            // Still full of live entries: drop an arbitrary one.
            if let Some(k) = entries.keys().next().cloned() {
                entries.remove(&k);
            }
        }
        entries.insert(
            (Box::from(name), qtype),
            Entry {
                addrs: addrs.into(),
                expires: now + Duration::from_secs(ttl as u64),
            },
        );
        ttl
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
        assert!(c.get(n.as_bytes(), rtype::A).is_none());
        assert_eq!(c.store(n.as_bytes(), rtype::A, &[ip], 99999), MAX_TTL);
        let (a, ttl) = c.get(n.as_bytes(), rtype::A).unwrap();
        assert_eq!(a, vec![ip]);
        assert!((MAX_TTL - 1..=MAX_TTL).contains(&ttl));
        assert!(c.get(n.as_bytes(), rtype::AAAA).is_none());
        assert_eq!(c.store(n.as_bytes(), rtype::AAAA, &[], 0), 0);
        assert!(c.get(n.as_bytes(), rtype::AAAA).is_none());
        c.store(b"\x01b\x00", rtype::A, &[ip], 10);
        c.store(b"\x01c\x00", rtype::A, &[ip], 10);
        assert!(c.entries.lock().unwrap().len() <= 2);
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
