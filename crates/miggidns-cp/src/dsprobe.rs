//! Looks up the DS RRset a zone's parent publishes for it.
//!
//! A recursive resolver finds the parent zone and its name servers; the DS
//! question then goes to those servers themselves, without recursion. The
//! answer is what the parent publishes now, with the TTL it publishes, not a
//! cached copy that may be up to a TTL old: the "DS is gone, wait out its
//! TTL" step of turning DNSSEC off is based on it.

use std::{net::SocketAddr, time::Duration};

use miggidns_dns::{
    message::Message,
    wire::{self, Name, rcode, rtype},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
};

use crate::addresses::is_global;

/// One DS record, digest in binary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ds {
    pub key_tag: u16,
    pub algorithm: u8,
    pub digest_type: u8,
    pub digest: Vec<u8>,
}

/// What the parent said.
#[derive(Debug)]
pub struct Found {
    /// The parent zone, fully qualified.
    pub parent: String,
    /// The zone's DS RRset at the parent; empty when it has none.
    pub ds: Vec<Ds>,
    /// The DS RRset's TTL as the parent publishes it; 0 without DS.
    pub ttl: u32,
}

/// Asks parents for DS RRsets.
pub struct Prober {
    /// Recursive resolvers (host:port), tried in order.
    resolvers: Vec<String>,
    /// The port of the parents' name servers.
    port: u16,
    /// Bounds each query.
    timeout: Duration,
    /// How many parent server addresses one lookup tries.
    max_servers: usize,
}

/// The EDNS buffer size of every query (the DNS flag day 2020 value).
const UDP_SIZE: u16 = 1232;

impl Prober {
    /// A prober that resolves through `resolvers` (host:port).
    pub fn new(resolvers: Vec<String>) -> Prober {
        Prober {
            resolvers,
            port: 53,
            timeout: Duration::from_secs(3),
            max_servers: 4,
        }
    }

    /// The DS RRset the parent of `zone` publishes for it.
    pub async fn lookup(&self, zone: &str) -> Result<Found, String> {
        let text = format!("{}.", zone.trim_end_matches('.').to_ascii_lowercase());
        let name = Name::from_text(&text).ok_or_else(|| format!("bad zone name {text}"))?;
        if wire::count_labels(name.as_bytes()) < 2 {
            return Err(format!("{text} has no parent to ask"));
        }
        let parent = self
            .parent_zone(&name)
            .await
            .map_err(|e| format!("find the parent zone: {e}"))?;
        let servers = self
            .parent_servers(&parent)
            .await
            .map_err(|e| format!("find the servers of {parent}: {e}"))?;

        let mut errs = Vec::new();
        for addr in servers {
            let answer = match self.exchange(&name, rtype::DS, false, &addr).await {
                Ok(a) => a,
                Err(e) => {
                    errs.push(format!("{addr}: {e}"));
                    continue;
                }
            };
            let m = answer.msg();
            if !m.authoritative() || (m.rcode() != rcode::NOERROR && m.rcode() != rcode::NXDOMAIN) {
                errs.push(format!(
                    "{addr}: not an authoritative answer ({})",
                    rcode::name(m.rcode())
                ));
                continue;
            }
            let mut found = Found {
                parent: parent.to_string(),
                ds: Vec::new(),
                ttl: 0,
            };
            for rr in &m.answers {
                if rr.rtype != rtype::DS || !rr.name.eq_ignore_case(&name) {
                    continue;
                }
                let rd = m.rdata(rr);
                if rd.len() < 4 {
                    return Err(format!("{addr}: DS record of {} bytes", rd.len()));
                }
                found.ds.push(Ds {
                    key_tag: wire::u16_at(rd, 0),
                    algorithm: rd[2],
                    digest_type: rd[3],
                    digest: rd[4..].to_vec(),
                });
                if found.ttl == 0 || rr.ttl < found.ttl {
                    found.ttl = rr.ttl;
                }
            }
            return Ok(found);
        }
        Err(format!(
            "no server of {parent} answered: {}",
            errs.join("; ")
        ))
    }

    /// The zone the name above `zone` is in: the owner of the SOA a resolver
    /// returns for it, in the answer (an apex) or the authority section.
    async fn parent_zone(&self, zone: &Name) -> Result<Name, String> {
        let bytes = zone.as_bytes();
        let above = Name::from_wire(&bytes[1 + bytes[0] as usize..]);
        let answer = self.resolve(&above, rtype::SOA).await?;
        let m = answer.msg();
        m.answers
            .iter()
            .chain(&m.authorities)
            .find(|rr| rr.rtype == rtype::SOA && is_below(zone, &rr.name))
            .map(|rr| rr.name.to_lowercase())
            .ok_or_else(|| format!("no SOA for {above}"))
    }

    /// Up to `max_servers` addresses of `parent`'s name servers, IPv6 and
    /// IPv4 by turns: a host with one family only still has servers to ask.
    /// Public ones only: whoever runs the parent zone picks them, and must
    /// not make the control plane query the networks it sits in.
    async fn parent_servers(&self, parent: &Name) -> Result<Vec<SocketAddr>, String> {
        let answer = self.resolve(parent, rtype::NS).await?;
        let m = answer.msg();
        let names: Vec<Name> = m
            .answers
            .iter()
            .filter(|rr| rr.rtype == rtype::NS && rr.name.eq_ignore_case(parent))
            .filter_map(|rr| Name::parse(m.bytes, rr.rdata.0).map(|(n, _)| n))
            .collect();
        if names.is_empty() {
            return Err("no NS records".into());
        }
        let (mut v6, mut v4) = (Vec::new(), Vec::new());
        for t in [rtype::AAAA, rtype::A] {
            let addrs = if t == rtype::AAAA { &mut v6 } else { &mut v4 };
            for name in &names {
                if addrs.len() >= self.max_servers {
                    break;
                }
                let Ok(answer) = self.resolve(name, t).await else {
                    continue;
                };
                let m = answer.msg();
                for rr in m.answers.iter().filter(|rr| rr.rtype == t) {
                    let rd = m.rdata(rr);
                    let ip = match (t, rd.len()) {
                        (rtype::A, 4) => <[u8; 4]>::try_from(rd).unwrap().into(),
                        (rtype::AAAA, 16) => <[u8; 16]>::try_from(rd).unwrap().into(),
                        _ => continue,
                    };
                    if is_global(ip) {
                        addrs.push(SocketAddr::new(ip, self.port));
                    }
                }
            }
        }
        let addrs = by_turns(v6, v4, self.max_servers);
        if addrs.is_empty() {
            let names: Vec<String> = names.iter().map(Name::to_string).collect();
            return Err(format!("no public address for {}", names.join(", ")));
        }
        Ok(addrs)
    }

    /// Asks the resolvers, in order, until one answers NOERROR or NXDOMAIN.
    async fn resolve(&self, name: &Name, t: u16) -> Result<Answer, String> {
        let mut errs = Vec::new();
        for resolver in &self.resolvers {
            let addr = match tokio::net::lookup_host(resolver.as_str()).await {
                Ok(mut a) => match a.next() {
                    Some(a) => a,
                    None => {
                        errs.push(format!("{resolver}: no address"));
                        continue;
                    }
                },
                Err(e) => {
                    errs.push(format!("{resolver}: {e}"));
                    continue;
                }
            };
            match self.exchange(name, t, true, &addr).await {
                Err(e) => errs.push(format!("{resolver}: {e}")),
                Ok(a) if !matches!(a.msg().rcode(), rcode::NOERROR | rcode::NXDOMAIN) => errs.push(
                    format!("{resolver}: {} for {name}", rcode::name(a.msg().rcode())),
                ),
                Ok(a) => return Ok(a),
            }
        }
        if errs.is_empty() {
            return Err("no resolver configured".into());
        }
        Err(errs.join("; "))
    }

    /// Asks `addr` over UDP, and again over TCP if the answer is cut.
    async fn exchange(
        &self,
        name: &Name,
        t: u16,
        recurse: bool,
        addr: &SocketAddr,
    ) -> Result<Answer, String> {
        let id = u16::from_be_bytes(crate::ids::random_bytes());
        let query = query(id, name, t, recurse);
        let ask = async {
            let udp = udp_exchange(&query, addr).await?;
            let a = Answer::new(udp)?;
            if !a.msg().truncated() {
                return Ok::<_, String>(a);
            }
            Answer::new(tcp_exchange(&query, addr).await?)
        };
        let a = tokio::time::timeout(self.timeout * 2, ask)
            .await
            .map_err(|_| "i/o timeout".to_string())??;
        if a.msg().id != id {
            return Err("answer to another query".into());
        }
        Ok(a)
    }
}

/// The name servers of /etc/resolv.conf as host:port.
pub fn system_resolvers() -> Result<Vec<String>, String> {
    let text = std::fs::read_to_string("/etc/resolv.conf")
        .map_err(|e| format!("/etc/resolv.conf: {e}"))?;
    let out = resolv_conf_servers(&text);
    if out.is_empty() {
        return Err("/etc/resolv.conf names no name server".into());
    }
    Ok(out)
}

fn resolv_conf_servers(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            (words.next() == Some("nameserver"))
                .then(|| words.next())
                .flatten()
        })
        .map(|s| host_port(s, 53))
        .collect()
}

/// `host:port` from `host`, `host:port`, `[v6]` or `[v6]:port`; `port`
/// when none is given.
pub fn host_port(s: &str, port: u16) -> String {
    let s = s.trim();
    if s.parse::<SocketAddr>().is_ok() {
        return s.to_string();
    }
    let host = s.trim_start_matches('[').trim_end_matches(']');
    if host.contains(':') {
        // A bare IPv6 address.
        return format!("[{host}]:{port}");
    }
    match s.rsplit_once(':') {
        Some((_, p)) if p.parse::<u16>().is_ok() => s.to_string(),
        _ => format!("{s}:{port}"),
    }
}

/// Up to `max` addresses, one of `a` and one of `b` by turns, starting with
/// `a`; the rest of the longer list once the shorter one runs out.
fn by_turns(a: Vec<SocketAddr>, b: Vec<SocketAddr>, max: usize) -> Vec<SocketAddr> {
    let (mut a, mut b) = (a.into_iter(), b.into_iter());
    let mut out = Vec::with_capacity(max);
    while out.len() < max {
        match (a.next(), b.next()) {
            (None, None) => break,
            (x, y) => out.extend(x.into_iter().chain(y)),
        }
    }
    out.truncate(max);
    out
}

/// Whether `name` is `parent` or below it.
fn is_below(name: &Name, parent: &Name) -> bool {
    let name = name.to_lowercase();
    let parent = parent.to_lowercase();
    let (n, p) = (name.as_bytes(), parent.as_bytes());
    let mut off = 0;
    loop {
        if n[off..] == *p {
            return true;
        }
        if n[off] == 0 {
            return false;
        }
        off += 1 + n[off] as usize;
    }
}

/// A query for `name`/`t` with EDNS (no DO bit).
fn query(id: u16, name: &Name, t: u16, recurse: bool) -> Vec<u8> {
    let mut q = Vec::with_capacity(wire::HEADER_LEN + name.wire_len() + 15);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&(if recurse { 0x0100u16 } else { 0 }).to_be_bytes());
    q.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 1]);
    q.extend_from_slice(name.as_bytes());
    q.extend_from_slice(&t.to_be_bytes());
    q.extend_from_slice(&wire::CLASS_IN.to_be_bytes());
    // OPT: root owner, type 41, class = UDP size, TTL 0, no options.
    q.push(0);
    q.extend_from_slice(&rtype::OPT.to_be_bytes());
    q.extend_from_slice(&UDP_SIZE.to_be_bytes());
    q.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    q
}

async fn udp_exchange(query: &[u8], addr: &SocketAddr) -> Result<Vec<u8>, String> {
    let local: SocketAddr = if addr.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let socket = UdpSocket::bind(local).await.map_err(|e| e.to_string())?;
    socket.connect(addr).await.map_err(|e| e.to_string())?;
    socket.send(query).await.map_err(|e| e.to_string())?;
    let mut buf = vec![0; 65535];
    loop {
        let n = socket.recv(&mut buf).await.map_err(|e| e.to_string())?;
        // Not the answer to this query: keep waiting for it.
        if n >= 2 && buf[..2] == query[..2] {
            buf.truncate(n);
            return Ok(buf);
        }
    }
}

async fn tcp_exchange(query: &[u8], addr: &SocketAddr) -> Result<Vec<u8>, String> {
    let io = |e: std::io::Error| e.to_string();
    let mut c = TcpStream::connect(addr).await.map_err(io)?;
    let mut framed = (query.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(query);
    c.write_all(&framed).await.map_err(io)?;
    let mut len = [0; 2];
    c.read_exact(&mut len).await.map_err(io)?;
    let mut buf = vec![0; u16::from_be_bytes(len) as usize];
    c.read_exact(&mut buf).await.map_err(io)?;
    Ok(buf)
}

/// An answer that parses.
struct Answer(Vec<u8>);

impl Answer {
    fn new(bytes: Vec<u8>) -> Result<Answer, String> {
        Message::parse(&bytes).ok_or("malformed answer")?;
        Ok(Answer(bytes))
    }

    fn msg(&self) -> Message<'_> {
        Message::parse(&self.0).expect("checked when made")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_ports() {
        assert_eq!(host_port("192.0.2.1", 53), "192.0.2.1:53");
        assert_eq!(host_port("192.0.2.1:5353", 53), "192.0.2.1:5353");
        assert_eq!(host_port("2001:db8::1", 53), "[2001:db8::1]:53");
        assert_eq!(host_port("[2001:db8::1]", 53), "[2001:db8::1]:53");
        assert_eq!(host_port("[2001:db8::1]:54", 53), "[2001:db8::1]:54");
        assert_eq!(host_port("resolver.example", 53), "resolver.example:53");
        assert_eq!(
            resolv_conf_servers("# x\nsearch lan\nnameserver 127.0.0.53\nnameserver ::1\n"),
            ["127.0.0.53:53", "[::1]:53"]
        );
    }

    /// A resolver on 127.0.0.1 that gives `evil.example` one name server
    /// with the addresses `v4` and `v6`.
    async fn resolver(v4: &'static [&'static str], v6: &'static [&'static str]) -> Prober {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0; 512];
            while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
                let (name, end) = Name::parse(&buf[..n], wire::HEADER_LEN).unwrap();
                let t = wire::u16_at(&buf, end);
                let rdatas: Vec<Vec<u8>> = match t {
                    rtype::SOA => vec![vec![0; 22]],
                    rtype::NS => vec![
                        Name::from_text("ns.evil.example.")
                            .unwrap()
                            .as_bytes()
                            .into(),
                    ],
                    rtype::A => v4
                        .iter()
                        .map(|a| a.parse::<std::net::Ipv4Addr>().unwrap().octets().into())
                        .collect(),
                    _ => v6
                        .iter()
                        .map(|a| a.parse::<std::net::Ipv6Addr>().unwrap().octets().into())
                        .collect(),
                };
                // The question without the OPT record, then the answers.
                let mut out = buf[..end + 4].to_vec();
                out[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, rdatas.len() as u8, 0, 0, 0, 0]);
                for rd in rdatas {
                    out.extend_from_slice(name.as_bytes());
                    out.extend_from_slice(&t.to_be_bytes());
                    out.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
                    out.extend_from_slice(&(rd.len() as u16).to_be_bytes());
                    out.extend_from_slice(&rd);
                }
                socket.send_to(&out, peer).await.unwrap();
            }
        });
        Prober::new(vec![addr.to_string()])
    }

    #[tokio::test]
    async fn only_public_servers_are_asked() {
        let parent = Name::from_text("evil.example.").unwrap();
        let p = resolver(
            &[
                "127.0.0.1",
                "10.1.2.3",
                "192.168.0.1",
                "172.16.0.1",
                "9.9.9.9",
            ],
            &[
                "::1",
                "fd00::1",
                "fe80::1",
                "::ffff:10.1.2.3",
                "2620:fe::fe",
            ],
        )
        .await;
        let want: [SocketAddr; 2] = [
            "[2620:fe::fe]:53".parse().unwrap(),
            "9.9.9.9:53".parse().unwrap(),
        ];
        assert_eq!(p.parent_servers(&parent).await.unwrap(), want);

        // None left: the lookup fails without a packet to them.
        let inside = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut p = resolver(&["127.0.0.1"], &[]).await;
        p.port = inside.local_addr().unwrap().port();
        p.timeout = Duration::from_millis(200);
        let e = p.lookup("zone.evil.example").await.unwrap_err();
        assert!(e.contains("no public address for ns.evil.example."), "{e}");
        assert!(inside.try_recv(&mut [0; 512]).is_err(), "it was asked");
    }

    #[test]
    fn both_families_by_turns() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        let v6 = || vec![a("[2001:db8::1]:53"), a("[2001:db8::2]:53")];
        let v4 = || {
            [
                "192.0.2.1:53",
                "192.0.2.2:53",
                "192.0.2.3:53",
                "192.0.2.4:53",
            ]
            .map(a)
            .to_vec()
        };
        // Four servers with both families: not only the first family.
        assert_eq!(
            by_turns(v6(), v4(), 4),
            [
                a("[2001:db8::1]:53"),
                a("192.0.2.1:53"),
                a("[2001:db8::2]:53"),
                a("192.0.2.2:53")
            ]
        );
        assert_eq!(
            by_turns(v6(), v4(), 5),
            [
                a("[2001:db8::1]:53"),
                a("192.0.2.1:53"),
                a("[2001:db8::2]:53"),
                a("192.0.2.2:53"),
                a("192.0.2.3:53")
            ]
        );
        assert_eq!(by_turns(v6(), v4(), 1), [a("[2001:db8::1]:53")]);
        assert_eq!(by_turns(Vec::new(), v4(), 2), v4()[..2]);
        assert_eq!(by_turns(v6(), Vec::new(), 4), v6());
        assert!(by_turns(Vec::new(), Vec::new(), 4).is_empty());
    }

    #[test]
    fn below() {
        let n = |s| Name::from_text(s).unwrap();
        assert!(is_below(&n("Example.COM."), &n("com.")));
        assert!(is_below(&n("example.com."), &n("example.com.")));
        assert!(is_below(&n("example.com."), &n(".")));
        assert!(!is_below(&n("example.com."), &n("le.com.")));
        assert!(!is_below(&n("com."), &n("example.com.")));
    }
}
