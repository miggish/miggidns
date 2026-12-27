//! Zone transfers to others (AXFR, IXFR over TCP) and the zone settings
//! that say who may take them, whose NOTIFY counts and whether a secondary
//! zone has expired.
//!
//! A transfer is allowed when, in this order:
//! - it comes over TCP (over UDP: REFUSED);
//! - its question names a zone served here exactly (else REFUSED);
//! - the peer's address is in the zone's transfer_allow (else REFUSED; an empty
//!   list or a zone without settings refuses everyone);
//! - the zone has not expired (else SERVFAIL);
//! - with a transfer key: the request is signed with it (unsigned: REFUSED;
//!   another key, a bad MAC or time: NOTAUTH with the TSIG error, RFC 8945 5.2;
//!   key not loaded here yet: REFUSED). Without one, a signed request is
//!   NOTAUTH with BADKEY: the node has no key to check it with;
//! - the source has a slot and is within its rate (else REFUSED).
//!
//! The answer is the zone's records as the node serves them, unsigned:
//! zones are signed online with black lies, so there is no NSEC chain to
//! send, and the DNSKEY, CDS, RRSIG and NSEC records the signing makes are
//! left out. ALIAS records go out as they are stored (type 65401), as
//! PowerDNS does by default.

use crate::{
    engine::PerSource,
    pb,
    wire::{Name, rtype},
    zone::Zone,
};
use miggidns_dns::{tsig, xfr};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        Mutex, RwLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tracing::warn;

/// Transfers running at once, node-wide; more are refused.
pub const MAX_TRANSFERS: usize = 8;
/// Transfers running at once from one source (an IPv4 address or an IPv6
/// /64).
pub const MAX_TRANSFERS_PER_SOURCE: usize = 2;
/// Transfers one source may start per RATE_WINDOW.
pub const TRANSFERS_PER_WINDOW: u32 = 10;
pub const RATE_WINDOW: Duration = Duration::from_secs(60);
/// Sources remembered for the rate before old ones are dropped.
const MAX_RATE_SOURCES: usize = 4096;

/// Addresses and networks (IP or CIDR, IPv4 or IPv6). An IPv4-mapped IPv6
/// address, in the list or as the peer, counts as the IPv4 address.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Acl(Vec<(IpAddr, u8)>);

impl Acl {
    /// The list from its entries, and those that do not parse.
    pub fn parse<S: AsRef<str>>(entries: &[S]) -> (Acl, Vec<String>) {
        let mut nets = Vec::with_capacity(entries.len());
        let mut bad = Vec::new();
        for e in entries {
            match parse_net(e.as_ref()) {
                Some(n) => nets.push(n),
                None => bad.push(e.as_ref().to_string()),
            }
        }
        (Acl(nets), bad)
    }

    /// Whether ip is one of the addresses or in one of the networks.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.0.iter().any(|&(net, len)| match (net, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let m = mask32(len);
                u32::from(n) & m == u32::from(a) & m
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let m = mask128(len);
                u128::from(n) & m == u128::from(a) & m
            }
            _ => false,
        })
    }
}

fn mask32(len: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0)
}

fn mask128(len: u8) -> u128 {
    u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0)
}

/// An address ("192.0.2.1") or network ("192.0.2.0/24", "2001:db8::/32").
fn parse_net(s: &str) -> Option<(IpAddr, u8)> {
    let s = s.trim();
    let (ip, len) = match s.split_once('/') {
        Some((ip, len)) if !len.is_empty() && len.bytes().all(|b| b.is_ascii_digit()) => {
            (ip, Some(len.parse::<u8>().ok()?))
        }
        Some(_) => return None,
        None => (s, None),
    };
    let ip: IpAddr = ip.parse().ok()?;
    match ip {
        IpAddr::V4(_) => {
            let len = len.unwrap_or(32);
            (len <= 32).then_some((ip, len))
        }
        IpAddr::V6(v6) => {
            let len = len.unwrap_or(128);
            if len > 128 {
                return None;
            }
            match v6.to_ipv4_mapped() {
                Some(v4) if len >= 96 => Some((IpAddr::V4(v4), len - 96)),
                _ => Some((ip, len)),
            }
        }
    }
}

/// A zone's settings beyond its records (dns.proto ZoneSettings). A zone
/// without any has none: nobody may transfer it, no NOTIFY counts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    /// A secondary zone whose primaries were gone longer than its SOA
    /// expire: every query for it is SERVFAIL.
    pub expired: bool,
    pub transfer_allow: Acl,
    /// The TSIG key transfers must be signed with: lower case, trailing
    /// dot.
    pub transfer_key: Option<Box<str>>,
    pub notify_from: Acl,
}

impl Settings {
    /// From what the control plane sent for zone; None for the defaults.
    /// Entries that do not parse are left out, logged.
    pub fn from_proto(zone: &str, s: &pb::ZoneSettings) -> Option<Settings> {
        let (transfer_allow, bad) = Acl::parse(&s.transfer_allow);
        if !bad.is_empty() {
            warn!(zone = %zone, entries = ?bad, "Ignoring transfer_allow entries that are no IP address or network");
        }
        let (notify_from, bad) = Acl::parse(&s.notify_from);
        if !bad.is_empty() {
            warn!(zone = %zone, entries = ?bad, "Ignoring notify_from entries that are no IP address");
        }
        let key = s.transfer_key_name.trim();
        let transfer_key = (!key.is_empty()).then(|| {
            let mut k = key.to_ascii_lowercase();
            if !k.ends_with('.') {
                k.push('.');
            }
            k.into_boxed_str()
        });
        let st = Settings {
            expired: s.expired,
            transfer_allow,
            transfer_key,
            notify_from,
        };
        (st != Settings::default()).then_some(st)
    }
}

/// Whether the zone answers SERVFAIL for having expired.
pub fn expired(z: &Zone) -> bool {
    z.settings.as_deref().is_some_and(|s| s.expired)
}

/// The transfer keys from the control plane (GetTransferKeys), by zone.
/// Only in memory: secrets never go into the zone database.
#[derive(Default)]
pub struct Keys {
    keys: RwLock<HashMap<Box<str>, tsig::Key>>,
    /// Woken when the keys are to be fetched again (settings changed).
    pub refresh: tokio::sync::Notify,
}

impl Keys {
    /// The key of zone (lower case, no trailing dot).
    pub fn get(&self, zone: &str) -> Option<tsig::Key> {
        self.keys
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(zone)
            .cloned()
    }

    /// Replaces every key.
    pub fn replace(&self, keys: HashMap<Box<str>, tsig::Key>) {
        *self.keys.write().unwrap_or_else(|e| e.into_inner()) = keys;
    }

    /// The zones that have a key, and the key names, sorted: to tell
    /// whether a fetch changed anything.
    pub fn summary(&self) -> Vec<(String, String)> {
        let keys = self.keys.read().unwrap_or_else(|e| e.into_inner());
        let mut v: Vec<(String, String)> = keys
            .iter()
            .map(|(z, k)| (z.to_string(), k.name_text()))
            .collect();
        v.sort();
        v
    }
}

/// Why a transfer did not get a slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Busy {
    /// MAX_TRANSFERS_PER_SOURCE run from this source.
    Source,
    /// TRANSFERS_PER_WINDOW from this source in the current window.
    Rate,
    /// MAX_TRANSFERS run.
    Node,
}

impl std::fmt::Display for Busy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Busy::Source => "too many transfers running from this source",
            Busy::Rate => "too many transfers from this source lately",
            Busy::Node => "too many transfers running",
        })
    }
}

/// Caps transfers: at once per source and node-wide, and started per
/// source and window.
pub struct Limiter {
    running: AtomicUsize,
    max: usize,
    sources: PerSource,
    per_window: u32,
    window: Duration,
    /// Per source: when its window started, transfers started in it.
    started: Mutex<HashMap<IpAddr, (Instant, u32)>>,
}

impl Default for Limiter {
    fn default() -> Limiter {
        Limiter::new(
            MAX_TRANSFERS,
            MAX_TRANSFERS_PER_SOURCE,
            TRANSFERS_PER_WINDOW,
            RATE_WINDOW,
        )
    }
}

impl Limiter {
    pub fn new(max: usize, per_source: usize, per_window: u32, window: Duration) -> Limiter {
        Limiter {
            running: AtomicUsize::new(0),
            max,
            sources: PerSource::new(per_source),
            per_window,
            window,
            started: Mutex::new(HashMap::new()),
        }
    }

    /// A slot for a transfer to ip, given back when dropped.
    pub fn acquire(&self, ip: IpAddr) -> Result<Slot<'_>, Busy> {
        let src = crate::engine::source_of(ip);
        let now = Instant::now();
        let mut started = self.started.lock().unwrap_or_else(|e| e.into_inner());
        if started.len() >= MAX_RATE_SOURCES {
            started.retain(|_, (since, _)| now.duration_since(*since) < self.window);
        }
        let entry = started.entry(src).or_insert((now, 0));
        if now.duration_since(entry.0) >= self.window {
            *entry = (now, 0);
        }
        if entry.1 >= self.per_window {
            return Err(Busy::Rate);
        }
        if !self.sources.acquire(ip) {
            return Err(Busy::Source);
        }
        if self.running.fetch_add(1, Ordering::AcqRel) >= self.max {
            self.running.fetch_sub(1, Ordering::AcqRel);
            self.sources.release(ip);
            return Err(Busy::Node);
        }
        entry.1 += 1;
        Ok(Slot { limiter: self, ip })
    }
}

/// A running transfer's place in the Limiter.
pub struct Slot<'a> {
    limiter: &'a Limiter,
    ip: IpAddr,
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.limiter.running.fetch_sub(1, Ordering::AcqRel);
        self.limiter.sources.release(self.ip);
    }
}

/// A transfer ready to go out: its messages in order, each to be framed.
pub struct Stream<'a> {
    pub messages: Vec<Vec<u8>>,
    /// As stored: lower case, no trailing dot.
    pub zone: Box<str>,
    pub qtype: u16,
    /// Records sent, both SOAs included.
    pub records: usize,
    pub signed: bool,
    pub _slot: Slot<'a>,
}

impl Stream<'_> {
    pub fn bytes(&self) -> usize {
        self.messages.iter().map(Vec::len).sum()
    }
}

/// Appends every record of z to the transfer w writes, unsigned (see the
/// module doc), and returns the finished messages and how many records
/// went in besides the SOAs.
pub fn write_zone(z: &Zone, mut w: xfr::Writer) -> Result<(Vec<Vec<u8>>, usize), xfr::Error> {
    let mut out = Vec::new();
    let mut owner = Vec::with_capacity(Name::root().wire_len() + 255);
    let mut records = 0;
    for node in 0..z.node_count() as u32 {
        let rel = z.node_name(node);
        owner.clear();
        owner.extend_from_slice(rel);
        owner.extend_from_slice(&z.name);
        for set in z.sets(node) {
            let st = z.set(set);
            // The apex SOA opens and closes the transfer.
            if rel.is_empty() && st.rtype == rtype::SOA {
                continue;
            }
            for (a, b) in z.rdata(set) {
                let r = xfr::ZoneRecord {
                    owner: &owner,
                    rtype: st.rtype,
                    ttl: st.ttl,
                    rdata: &z.data[a as usize..b as usize],
                };
                out.extend(w.push(&r)?);
                records += 1;
            }
        }
    }
    out.extend(w.finish());
    Ok((out, records))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        dnssec::KeyStore,
        engine::{Config, Engine, Outcome, Scratch, SoaConfig, Transport},
        wire::rcode,
        zone::{Index, RecordRow, ZoneRow},
    };
    use miggidns_dns::message::Message;
    use std::{net::SocketAddr, sync::Arc};

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn acl_matches_addresses_and_networks() {
        let (acl, bad) = Acl::parse(&[
            "192.0.2.1",
            "198.51.100.0/24",
            "2001:db8::/32",
            "2001:db8:1::5",
            "::ffff:203.0.113.0/120",
            " 10.0.0.0/8 ",
            "nope",
            "192.0.2.0/33",
            "2001:db8::/129",
            "192.0.2.0/",
            "192.0.2.0/+8",
        ]);
        assert_eq!(
            bad,
            vec![
                "nope",
                "192.0.2.0/33",
                "2001:db8::/129",
                "192.0.2.0/",
                "192.0.2.0/+8"
            ]
        );
        for yes in [
            "192.0.2.1",
            "198.51.100.7",
            "2001:db8:ffff::1",
            "2001:db8:1::5",
            "203.0.113.200",
            "10.200.0.1",
            // Mapped peers count as IPv4.
            "::ffff:192.0.2.1",
            "::ffff:198.51.100.255",
        ] {
            assert!(acl.contains(ip(yes)), "{yes}");
        }
        for no in [
            "192.0.2.2",
            "198.51.101.1",
            "2001:db9::1",
            "203.0.114.1",
            "::ffff:192.0.2.2",
            // An IPv4 network does not cover IPv6 addresses.
            "::c000:201",
        ] {
            assert!(!acl.contains(ip(no)), "{no}");
        }
        // /0 is everyone of the family.
        let (all4, _) = Acl::parse(&["0.0.0.0/0"]);
        assert!(all4.contains(ip("203.0.113.9")) && !all4.contains(ip("2001:db8::1")));
        let (all6, _) = Acl::parse(&["::/0"]);
        assert!(all6.contains(ip("2001:db8::1")) && !all6.contains(ip("192.0.2.1")));
        assert!(!Acl::default().contains(ip("192.0.2.1")));
    }

    #[test]
    fn settings_from_proto() {
        assert_eq!(
            Settings::from_proto("a.test", &pb::ZoneSettings::default()),
            None
        );
        let s = Settings::from_proto(
            "a.test",
            &pb::ZoneSettings {
                transfer_allow: vec!["192.0.2.1".into(), "bad".into()],
                transfer_key_name: "XFR.Key".into(),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(s.transfer_key.as_deref(), Some("xfr.key."));
        assert!(s.transfer_allow.contains(ip("192.0.2.1")));
        assert!(!s.expired && s.notify_from == Acl::default());
    }

    #[test]
    fn limiter_caps_per_source_node_and_rate() {
        let l = Limiter::new(3, 2, 4, Duration::from_secs(60));
        let a = ip("192.0.2.1");
        let s1 = l.acquire(a).unwrap();
        let s2 = l.acquire(a).unwrap();
        assert_eq!(l.acquire(a).err(), Some(Busy::Source));
        // The same /64 is the same source.
        let v6a = ip("2001:db8::1");
        let v6b = ip("2001:db8::2");
        let s3 = l.acquire(v6a).unwrap();
        // Node-wide cap.
        assert_eq!(l.acquire(v6b).err(), Some(Busy::Node));
        drop((s1, s2, s3));
        // a started 2 of its 4 in this window.
        drop(l.acquire(a).unwrap());
        drop(l.acquire(a).unwrap());
        assert_eq!(l.acquire(a).err(), Some(Busy::Rate));
        // Others are not affected.
        drop(l.acquire(ip("192.0.2.2")).unwrap());
        // A new window starts over.
        let l = Limiter::new(8, 2, 1, Duration::from_millis(20));
        drop(l.acquire(a).unwrap());
        assert_eq!(l.acquire(a).err(), Some(Busy::Rate));
        std::thread::sleep(Duration::from_millis(30));
        assert!(l.acquire(a).is_ok());
    }

    // -----------------------------------------------------------------
    // Engine level: transfers, NOTIFY, expired zones.
    // -----------------------------------------------------------------

    const ALLOWED: &str = "192.0.2.10:53000";
    const OTHER: &str = "198.51.100.1:53000";
    const PRIMARY: &str = "203.0.113.5:53";
    const KEY: &str = "xfr.example.com.";

    fn rec(name: &str, t: u16, data: &str) -> RecordRow {
        RecordRow {
            id: format!("{name}/{t}/{data}"),
            name: name.into(),
            rtype: t,
            data: data.into(),
            ttl: 300,
            ..Default::default()
        }
    }

    fn zone(name: &str, settings: Option<Settings>, many: usize) -> Zone {
        let mut recs = vec![
            rec("", rtype::NS, "ns1.example.net"),
            rec("", rtype::MX, &format!("10 mail.{name}")),
            rec("www", rtype::A, "192.0.2.1"),
            rec("www", rtype::AAAA, "2001:db8::1"),
            rec("txt", rtype::TXT, "hello world"),
            rec("a.b.c", rtype::CNAME, &format!("www.{name}")),
        ];
        for i in 0..many {
            recs.push(rec(&format!("h{i}"), rtype::TXT, &format!("{i:0>200}")));
        }
        let mut z = Zone::build(
            &ZoneRow {
                name: name.into(),
                serial: 2024,
                ..Default::default()
            },
            &mut recs,
        )
        .unwrap();
        z.settings = settings.map(Box::new);
        z
    }

    fn settings(allow: &[&str], key: Option<&str>, notify: &[&str], expired: bool) -> Settings {
        Settings {
            expired,
            transfer_allow: Acl::parse(allow).0,
            transfer_key: key.map(Into::into),
            notify_from: Acl::parse(notify).0,
        }
    }

    fn engine() -> Engine {
        let mut idx = Index::default();
        idx.insert(zone(
            "open.test",
            Some(settings(&["192.0.2.0/24"], None, &[], false)),
            0,
        ));
        idx.insert(zone(
            "big.test",
            Some(settings(&["192.0.2.10"], None, &[], false)),
            1000,
        ));
        idx.insert(zone(
            "keyed.test",
            Some(settings(&["192.0.2.10"], Some(KEY), &[], false)),
            0,
        ));
        idx.insert(zone(
            "nokey.test",
            Some(settings(&["192.0.2.10"], Some("missing.key."), &[], false)),
            0,
        ));
        idx.insert(zone("plain.test", None, 0));
        idx.insert(zone(
            "sec.test",
            Some(settings(
                &[],
                None,
                &["203.0.113.5", "2001:db8:5::/48"],
                false,
            )),
            0,
        ));
        idx.insert(zone(
            "gone.test",
            Some(settings(&["192.0.2.10"], None, &["203.0.113.5"], true)),
            0,
        ));
        let cfg = Config {
            nsid: Vec::new(),
            dnssec: false,
            soa: SoaConfig::default(),
            forward: None,
        };
        let e = Engine::new(idx, cfg, KeyStore::new("/nonexistent"), None);
        let mut keys = HashMap::new();
        keys.insert("keyed.test".into(), key(b"right secret"));
        e.transfer_keys.replace(keys);
        e
    }

    fn key(secret: &[u8]) -> tsig::Key {
        tsig::Key::new(KEY, "hmac-sha256", secret.to_vec()).unwrap()
    }

    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn name(s: &str) -> Name {
        Name::from_text(s).unwrap()
    }

    /// What a transfer request got: the messages, or the one answer.
    enum Got {
        Stream(Vec<Vec<u8>>, usize),
        Answer(Vec<u8>),
    }

    fn rcode_of(m: &[u8]) -> u16 {
        u16::from(m[3] & 0xF)
    }

    fn ask(e: &Engine, req: &[u8], peer: &str, tr: Transport) -> Got {
        let peer: SocketAddr = peer.parse().unwrap();
        let mut s = Scratch::counting(e.stats.shard());
        let mut out = Vec::new();
        match e.handle(req, peer, tr, None, &mut s, &mut out) {
            Outcome::Reply => Got::Answer(out),
            Outcome::Transfer => match e.transfer(req, peer, &mut s, &mut out) {
                Some(t) => Got::Stream(t.messages, t.records),
                None => Got::Answer(out),
            },
            o => panic!("unexpected {o:?}"),
        }
    }

    fn answer(g: Got) -> Vec<u8> {
        match g {
            Got::Answer(a) => a,
            Got::Stream(..) => panic!("a transfer, not an answer"),
        }
    }

    const NO_LIMIT: xfr::Limits = xfr::Limits {
        max_records: usize::MAX,
        max_bytes: usize::MAX,
    };

    /// Reads a transfer back as a secondary would.
    fn read(req: &[u8], key: Option<&tsig::Key>, msgs: &[Vec<u8>]) -> xfr::Transfer {
        let mut r = xfr::Reader::new(req, key, NO_LIMIT).unwrap();
        let mut done = None;
        for m in msgs {
            assert!(done.is_none(), "messages after the end");
            done = r.feed(m, now()).unwrap();
        }
        done.expect("the transfer ends")
    }

    #[test]
    fn axfr_from_an_allowed_address() {
        let e = engine();
        let req = xfr::axfr_query(&name("open.test."), 7);
        let Got::Stream(msgs, n) = ask(&e, &req, ALLOWED, Transport::Tcp) else {
            panic!("refused");
        };
        assert_eq!(n, 8, "six records and the SOA twice");
        let xfr::Transfer::Full {
            soa,
            records,
            skipped,
        } = read(&req, None, &msgs)
        else {
            panic!("not a full transfer");
        };
        assert_eq!(soa.serial, 2024);
        assert!(skipped.is_empty(), "{skipped:?}");
        let mut got: Vec<String> = records
            .iter()
            .map(|r| format!("{} {} {}", r.name, r.rtype, r.data))
            .collect();
        got.sort();
        assert_eq!(
            got,
            vec![
                "a.b.c.open.test. 5 www.open.test.",
                "open.test. 15 10 mail.open.test.",
                "open.test. 2 ns1.example.net.",
                "txt.open.test. 16 hello world",
                "www.open.test. 1 192.0.2.1",
                "www.open.test. 28 2001:db8::1",
            ]
        );
        // IXFR gets the whole zone too; a mapped peer counts as IPv4; the
        // question's case does not matter.
        let req = xfr::ixfr_query(&name("OPEN.test."), 1, 8);
        let Got::Stream(msgs, _) = ask(&e, &req, "[::ffff:192.0.2.77]:5000", Transport::Tcp) else {
            panic!("refused");
        };
        assert!(matches!(
            read(&req, None, &msgs),
            xfr::Transfer::Full { records, .. } if records.len() == 6
        ));
    }

    #[test]
    fn large_zone_goes_in_several_messages() {
        let e = engine();
        let req = xfr::axfr_query(&name("big.test."), 9);
        let Got::Stream(msgs, n) = ask(&e, &req, ALLOWED, Transport::Tcp) else {
            panic!("refused");
        };
        assert!(msgs.len() > 1, "{} messages", msgs.len());
        assert!(msgs.iter().all(|m| m.len() <= xfr::MAX_MESSAGE));
        assert_eq!(n, 1008);
        let xfr::Transfer::Full { records, .. } = read(&req, None, &msgs) else {
            panic!("not a full transfer");
        };
        assert_eq!(records.len(), 1006);
    }

    #[test]
    fn transfers_refused() {
        let e = engine();
        let refused = |zone: &str, peer: &str, tr| {
            let req = xfr::axfr_query(&name(zone), 1);
            rcode_of(&answer(ask(&e, &req, peer, tr)))
        };
        // Over UDP, from elsewhere, without settings or with no one allowed,
        // a zone not served here or a name below one.
        assert_eq!(
            refused("open.test.", ALLOWED, Transport::Udp),
            rcode::REFUSED
        );
        assert_eq!(refused("open.test.", OTHER, Transport::Tcp), rcode::REFUSED);
        assert_eq!(
            refused("plain.test.", ALLOWED, Transport::Tcp),
            rcode::REFUSED
        );
        assert_eq!(
            refused("sec.test.", PRIMARY, Transport::Tcp),
            rcode::REFUSED
        );
        assert_eq!(
            refused("nope.test.", ALLOWED, Transport::Tcp),
            rcode::REFUSED
        );
        assert_eq!(
            refused("www.open.test.", ALLOWED, Transport::Tcp),
            rcode::REFUSED
        );
        // An expired zone has nothing to give.
        assert_eq!(
            refused("gone.test.", ALLOWED, Transport::Tcp),
            rcode::SERVFAIL
        );
        // The key is not loaded here.
        assert_eq!(
            refused("nokey.test.", ALLOWED, Transport::Tcp),
            rcode::REFUSED
        );
        // IXFR over UDP.
        let req = xfr::ixfr_query(&name("open.test."), 1, 2);
        assert_eq!(
            rcode_of(&answer(ask(&e, &req, ALLOWED, Transport::Udp))),
            rcode::REFUSED
        );
    }

    /// The TSIG error of an answer's TSIG record.
    fn tsig_error(a: &[u8]) -> Option<u16> {
        let m = Message::parse(a)?;
        tsig::Tsig::of(&m).ok()?.map(|t| t.error)
    }

    #[test]
    fn transfer_key_required() {
        let e = engine();
        let zone = name("keyed.test.");
        // Unsigned: REFUSED.
        let req = xfr::axfr_query(&zone, 3);
        assert_eq!(
            rcode_of(&answer(ask(&e, &req, ALLOWED, Transport::Tcp))),
            rcode::REFUSED
        );
        // The right name, the wrong secret: NOTAUTH, BADSIG.
        let mut req = xfr::axfr_query(&zone, 4);
        tsig::sign_request(&mut req, &key(b"wrong secret"), now());
        let a = answer(ask(&e, &req, ALLOWED, Transport::Tcp));
        assert_eq!(rcode_of(&a), rcode::NOTAUTH);
        assert_eq!(tsig_error(&a), Some(tsig::BADSIG));
        // Another key: NOTAUTH, BADKEY.
        let other = tsig::Key::new("other.key.", "hmac-sha256", b"x".to_vec()).unwrap();
        let mut req = xfr::axfr_query(&zone, 5);
        tsig::sign_request(&mut req, &other, now());
        let a = answer(ask(&e, &req, ALLOWED, Transport::Tcp));
        assert_eq!(rcode_of(&a), rcode::NOTAUTH);
        assert_eq!(tsig_error(&a), Some(tsig::BADKEY));
        // Too far off in time: BADTIME.
        let mut req = xfr::axfr_query(&zone, 6);
        tsig::sign_request(&mut req, &key(b"right secret"), now() - 3600);
        let a = answer(ask(&e, &req, ALLOWED, Transport::Tcp));
        assert_eq!(rcode_of(&a), rcode::NOTAUTH);
        assert_eq!(tsig_error(&a), Some(tsig::BADTIME));
        // The right key, but from elsewhere: REFUSED.
        let mut req = xfr::axfr_query(&zone, 7);
        tsig::sign_request(&mut req, &key(b"right secret"), now());
        assert_eq!(
            rcode_of(&answer(ask(&e, &req, OTHER, Transport::Tcp))),
            rcode::REFUSED
        );
        // The right key: every message signed, in a verified stream.
        let mut req = xfr::axfr_query(&zone, 8);
        let mac = tsig::sign_request(&mut req, &key(b"right secret"), now());
        let Got::Stream(msgs, _) = ask(&e, &req, ALLOWED, Transport::Tcp) else {
            panic!("refused");
        };
        let mut v = tsig::StreamVerifier::new(key(b"right secret"), mac);
        for m in &msgs {
            let m = Message::parse(m).unwrap();
            assert!(
                tsig::Tsig::of(&m).unwrap().is_some(),
                "every message signed"
            );
            v.verify(&m, now()).unwrap();
        }
        v.finish().unwrap();
        assert!(matches!(
            read(&req, Some(&key(b"right secret")), &msgs),
            xfr::Transfer::Full { .. }
        ));
        // A zone without a key: a signed request cannot be checked.
        let mut req = xfr::axfr_query(&name("open.test."), 9);
        tsig::sign_request(&mut req, &key(b"right secret"), now());
        let a = answer(ask(&e, &req, ALLOWED, Transport::Tcp));
        assert_eq!(rcode_of(&a), rcode::NOTAUTH);
        assert_eq!(tsig_error(&a), Some(tsig::BADKEY));
    }

    /// A secondary signs its SOA query with the transfer key too, and takes
    /// only a signed answer.
    #[test]
    fn queries_signed_with_the_transfer_key() {
        let e = engine();
        let zone = name("keyed.test.");
        let right = key(b"right secret");
        for tr in [Transport::Udp, Transport::Tcp] {
            // From any address: only transfers are limited to some.
            let mut req = xfr::soa_query(&zone, 3);
            let mac = tsig::sign_request(&mut req, &right, now());
            let a = answer(ask(&e, &req, OTHER, tr));
            let soa = xfr::read_soa_response(&req, &a, Some(&right), now()).unwrap();
            assert_eq!(soa.minimum, 300);
            tsig::verify_response(&Message::parse(&a).unwrap(), &right, &mac, now()).unwrap();

            // A bad MAC or time: NOTAUTH with the error, no records.
            for (secret, time, error) in [
                (&b"wrong secret"[..], now(), tsig::BADSIG),
                (&b"right secret"[..], now() - 3600, tsig::BADTIME),
            ] {
                let mut req = xfr::soa_query(&zone, 4);
                tsig::sign_request(&mut req, &key(secret), time);
                let a = answer(ask(&e, &req, OTHER, tr));
                assert_eq!(rcode_of(&a), rcode::NOTAUTH);
                assert_eq!(tsig_error(&a), Some(error));
                assert!(Message::parse(&a).unwrap().answers.is_empty());
            }

            // Keys the node does not have, those of update clients among
            // them: answered, unsigned.
            let other = tsig::Key::new("other.key.", "hmac-sha256", b"x".to_vec()).unwrap();
            for (zone, k) in [("keyed.test.", &other), ("open.test.", &right)] {
                let mut req = xfr::soa_query(&name(zone), 5);
                tsig::sign_request(&mut req, k, now());
                let a = answer(ask(&e, &req, OTHER, tr));
                assert_eq!(rcode_of(&a), rcode::NOERROR, "{zone}");
                assert_eq!(tsig_error(&a), None, "{zone}");
            }

            // An unsigned query stays unsigned.
            let a = answer(ask(&e, &xfr::soa_query(&zone, 6), OTHER, tr));
            assert_eq!(rcode_of(&a), rcode::NOERROR);
            assert_eq!(tsig_error(&a), None);
        }
    }

    /// The TSIG counts against what a UDP answer may hold.
    #[test]
    fn signed_answers_keep_to_the_udp_size() {
        let e = engine();
        let mut records: Vec<RecordRow> = (0..30)
            .map(|i| rec("", rtype::A, &format!("192.0.2.{i}")))
            .collect();
        let row = ZoneRow {
            name: "keyed.test".into(),
            serial: 1,
            ..Default::default()
        };
        let mut z = Zone::build(&row, &mut records).unwrap();
        z.settings = Some(Box::new(settings(&[], Some(KEY), &[], false)));
        let mut idx = Index::default();
        idx.insert(z);
        e.index.store(std::sync::Arc::new(idx));
        let right = key(b"right secret");
        let mut req = xfr::soa_query(&name("keyed.test."), 7);
        // The same query for A.
        let qtype = req.len() - 4;
        req[qtype..qtype + 2].copy_from_slice(&rtype::A.to_be_bytes());
        let mac = tsig::sign_request(&mut req, &right, now());
        for (tr, whole) in [(Transport::Udp, false), (Transport::Tcp, true)] {
            let a = answer(ask(&e, &req, OTHER, tr));
            let m = Message::parse(&a).unwrap();
            tsig::verify_response(&m, &right, &mac, now()).unwrap();
            assert_eq!(m.truncated(), !whole);
            assert_eq!(m.answers.len() == 30, whole);
            assert!(whole || a.len() <= 512, "{} bytes", a.len());
        }
    }

    /// A name of over 230 bytes that ends in `end`.
    fn long_name(c: &str, end: &str) -> String {
        let label = c.repeat(60);
        format!("{label}.{label}.{label}.{}.{end}", c.repeat(50))
    }

    /// An engine that serves keyed.test with a transfer key of a long name.
    fn engine_with_long_key() -> (Engine, tsig::Key) {
        let e = engine();
        let key_name = long_name("k", "key.");
        let row = ZoneRow {
            name: "keyed.test".into(),
            serial: 1,
            ..Default::default()
        };
        let mut z = Zone::build(&row, &mut Vec::new()).unwrap();
        z.settings = Some(Box::new(settings(&[], Some(&key_name), &[], false)));
        let mut idx = Index::default();
        idx.insert(z);
        e.index.store(std::sync::Arc::new(idx));
        let key = tsig::Key::new(&key_name, "hmac-sha512", b"right secret".to_vec()).unwrap();
        e.transfer_keys
            .replace(HashMap::from([("keyed.test".into(), key.clone())]));
        (e, key)
    }

    /// With names so long that the question and the TSIG do not fit 512
    /// bytes together, the TSIG stays: signed answers, those to a request
    /// signed at a wrong time, and errors.
    #[test]
    fn long_names_and_a_tsig_keep_to_the_udp_size() {
        let (e, right) = engine_with_long_key();
        let wrong = tsig::Key {
            secret: b"wrong secret".to_vec(),
            ..right.clone()
        };
        let query = xfr::soa_query(&name(&long_name("q", "keyed.test.")), 7);
        for tr in [Transport::Udp, Transport::Tcp] {
            let mut req = query.clone();
            let mac = tsig::sign_request(&mut req, &right, now());
            let a = answer(ask(&e, &req, OTHER, tr));
            let m = Message::parse(&a).unwrap();
            tsig::verify_response(&m, &right, &mac, now()).unwrap();
            assert_eq!(m.truncated(), tr == Transport::Udp);
            assert_eq!(m.questions.len(), usize::from(tr == Transport::Tcp));
            assert!(tr == Transport::Tcp || a.len() <= 512, "{}", a.len());

            for (key, time, error) in [
                (wrong.clone(), now(), tsig::BADSIG),
                (right.clone(), now() - 3600, tsig::BADTIME),
            ] {
                let mut req = query.clone();
                tsig::sign_request(&mut req, &key, time);
                let a = answer(ask(&e, &req, OTHER, tr));
                assert_eq!(rcode_of(&a), rcode::NOTAUTH);
                assert_eq!(tsig_error(&a), Some(error));
                assert!(tr == Transport::Tcp || a.len() <= 512, "{}", a.len());
            }
        }
    }

    /// The names of a key and an algorithm can alone be too long for the
    /// answer to repeat them.
    #[test]
    fn a_tsig_error_that_cannot_fit_is_left_out() {
        let (e, key) = engine_with_long_key();
        let algorithm = name(&long_name("a", "alg."));
        for (tr, error) in [(Transport::Udp, None), (Transport::Tcp, Some(tsig::BADKEY))] {
            let mut req = xfr::soa_query(&name("keyed.test."), 7);
            let rd = tsig::rdata(algorithm.as_bytes(), now(), 300, &[1; 32], 7, 0, &[]);
            tsig::push_tsig(&mut req, key.name.as_bytes(), &rd);
            let a = answer(ask(&e, &req, OTHER, tr));
            assert_eq!(rcode_of(&a), rcode::NOTAUTH);
            assert_eq!(tsig_error(&a), error);
            assert!(tr == Transport::Tcp || a.len() <= 512, "{}", a.len());
        }
    }

    #[test]
    fn transfers_rate_limited() {
        let e = engine();
        let req = xfr::axfr_query(&name("open.test."), 1);
        let peer: SocketAddr = ALLOWED.parse().unwrap();
        let mut s = Scratch::default();
        let mut out = Vec::new();
        // Two at once from a source.
        let t1 = e.transfer(&req, peer, &mut s, &mut out).unwrap();
        let t2 = e.transfer(&req, peer, &mut s, &mut out).unwrap();
        assert!(e.transfer(&req, peer, &mut s, &mut out).is_none());
        assert_eq!(rcode_of(&out), rcode::REFUSED);
        drop((t1, t2));
        // Ten per minute.
        for _ in 2..TRANSFERS_PER_WINDOW {
            assert!(e.transfer(&req, peer, &mut s, &mut out).is_some());
        }
        assert!(e.transfer(&req, peer, &mut s, &mut out).is_none());
        assert_eq!(rcode_of(&out), rcode::REFUSED);
        // Another allowed source still may.
        let other: SocketAddr = "192.0.2.11:1".parse().unwrap();
        assert!(e.transfer(&req, other, &mut s, &mut out).is_some());
    }

    #[test]
    fn notify_from_primaries_only() {
        let e = engine();
        let mut rx = e.notifier.take_receiver().unwrap();
        let soa = xfr::Soa {
            ttl: 3600,
            mname: "ns1.primary.example.".into(),
            rname: "hostmaster.primary.example.".into(),
            serial: 77,
            refresh: 3600,
            retry: 600,
            expire: 86400,
            minimum: 300,
        };
        let n = xfr::notify(&name("Sec.Test."), 42, Some(&soa)).unwrap();
        for tr in [Transport::Udp, Transport::Tcp] {
            let a = answer(ask(&e, &n, PRIMARY, tr));
            let m = Message::parse(&a).unwrap();
            assert_eq!(m.rcode(), rcode::NOERROR);
            assert_eq!(m.opcode(), xfr::OPCODE_NOTIFY);
            assert!(m.authoritative());
            assert_eq!(m.id, 42);
            assert_eq!(m.questions.len(), 1);
            assert_eq!(m.questions[0].qtype, rtype::SOA);
        }
        // Passed on once: the second is the same within the dedupe window.
        let got = rx.try_recv().unwrap();
        assert_eq!(
            (got.zone.as_str(), got.serial, got.source),
            ("sec.test", 77, ip("203.0.113.5"))
        );
        assert!(rx.try_recv().is_err());
        // A primary in a v6 network, a newer serial, no SOA in it.
        let n = xfr::notify(&name("sec.test."), 43, None).unwrap();
        let a = answer(ask(&e, &n, "[2001:db8:5:1::9]:53", Transport::Udp));
        assert_eq!(rcode_of(&a), rcode::NOERROR);
        let got = rx.try_recv().unwrap();
        assert_eq!((got.serial, got.source), (0, ip("2001:db8:5:1::9")));
        // An expired zone still takes them: that is how it comes back.
        let n = xfr::notify(&name("gone.test."), 44, None).unwrap();
        assert_eq!(
            rcode_of(&answer(ask(&e, &n, PRIMARY, Transport::Udp))),
            rcode::NOERROR
        );
        assert_eq!(rx.try_recv().unwrap().zone, "gone.test");

        // From elsewhere, for a zone without notify_from, for a zone not
        // served here.
        let n = xfr::notify(&name("sec.test."), 45, None).unwrap();
        assert_eq!(
            rcode_of(&answer(ask(&e, &n, OTHER, Transport::Udp))),
            rcode::REFUSED
        );
        let n = xfr::notify(&name("open.test."), 46, None).unwrap();
        assert_eq!(
            rcode_of(&answer(ask(&e, &n, PRIMARY, Transport::Udp))),
            rcode::REFUSED
        );
        let n = xfr::notify(&name("nope.test."), 47, None).unwrap();
        assert_eq!(
            rcode_of(&answer(ask(&e, &n, PRIMARY, Transport::Udp))),
            rcode::NOTAUTH
        );
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn expired_zone_servfail() {
        let e = engine();
        let q = |zone: &str, t: u16| {
            let mut m = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
            m.extend_from_slice(name(zone).as_bytes());
            m.extend_from_slice(&t.to_be_bytes());
            m.extend_from_slice(&1u16.to_be_bytes());
            m
        };
        for (n, t) in [
            ("gone.test.", rtype::SOA),
            ("www.gone.test.", rtype::A),
            ("nope.gone.test.", rtype::A),
        ] {
            let a = answer(ask(&e, &q(n, t), OTHER, Transport::Udp));
            assert_eq!(rcode_of(&a), rcode::SERVFAIL, "{n}");
        }
        let a = answer(ask(
            &e,
            &q("www.open.test.", rtype::A),
            OTHER,
            Transport::Udp,
        ));
        assert_eq!(rcode_of(&a), rcode::NOERROR);
        assert_eq!(u16::from_be_bytes([a[6], a[7]]), 1);
    }

    /// Settings reach the index from the database: see db.rs for apply and
    /// reload; here the zone they build.
    #[test]
    fn settings_build_into_the_zone() {
        let z = Arc::new(zone(
            "x.test",
            Settings::from_proto(
                "x.test",
                &pb::ZoneSettings {
                    expired: true,
                    ..Default::default()
                },
            ),
            0,
        ));
        assert!(expired(&z));
        assert!(!expired(&zone("y.test", None, 0)));
    }
}
