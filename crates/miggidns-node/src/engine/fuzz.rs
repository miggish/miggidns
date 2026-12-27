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
    let recs = vec![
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
    pool_engine_with(signed, recs)
}

/// An engine over pool.test with these records.
fn pool_engine_with(signed: bool, mut recs: Vec<RecordRow>) -> Engine {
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
        z.signing =
            crate::dnssec::Signing::from_proto(&crate::dnssec::testkeys::keyset("pool.test", 1))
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
        "de", "s", "a", "example", "*", "loop", "cut", "ns", "al", "ext", "srv", "h", "big", "bad",
        "many", "x", "DE", "S", "kid",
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
    z.signing = crate::dnssec::Signing::from_proto(&crate::dnssec::testkeys::keyset("add.test", 1))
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
    let mut s = Scratch::default();
    let mut out = Vec::new();
    // The message without its OPT record, and whether TC is set.
    let mut ask = |name: &str, t: u16, edns: Option<(u16, bool)>| {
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

    // Reuse the same buffers across a signed referral and an MX answer.
    // The MX answer must not inherit the requirement to include glue.
    let (m, tc) = ask("www.deep.add.test", rtype::A, Some((700, true)));
    assert!(tc);
    assert_eq!(m.auth(rtype::NS).len(), 8);
    assert_eq!(m.auth(rtype::RRSIG).len(), 1);
    assert!(m.sections[2].is_empty());
    let (m, tc) = ask("big.add.test", rtype::MX, Some((700, true)));
    assert!(!tc);
    assert_eq!(m.sections[0].len(), 9);
    assert_eq!(m.sections[0][8].1, rtype::RRSIG);
    assert!(m.sections[2].is_empty());
}

/// An option given many times is answered once: 4 bytes of query each would
/// bring back the whole NSID or a cookie.
#[test]
fn repeated_edns_options_answered_once() {
    let e = engine();
    let peer: SocketAddr = "192.0.2.99:5353".parse().unwrap();
    let nsid = [0, 3, 0, 0];
    let cookie = |c: &[u8; 8]| [&[0, 10, 0, 8][..], c].concat();
    let mut opts = [nsid.to_vec(), cookie(b"clientck")].concat();
    for _ in 0..100 {
        opts.extend(nsid);
        opts.extend(cookie(b"another!"));
    }
    // One too short to be a cookie is ignored like any other after the first.
    opts.extend([0, 10, 0, 1, 0]);
    for tr in [Transport::Udp, Transport::Tcp] {
        let q = query("de.de.de", rtype::A, Some((4096, false)), &opts);
        let mut s = Scratch::default();
        let mut out = Vec::new();
        let o = e.handle(&q, peer, tr, None, &mut s, &mut out);
        assert_eq!(o, Outcome::Reply);
        let m = Msg::parse(&out);
        assert_eq!(m.rcode, rcode::NOERROR);
        let opt: Vec<_> = m.sections[2].iter().filter(|r| r.1 == rtype::OPT).collect();
        assert_eq!(opt.len(), 1);
        // The NSID, then the client's first cookie and the server's.
        let rd = &opt[0].2;
        assert_eq!(rd[..8], *b"\x00\x03\x00\x04fuzz");
        assert_eq!(rd[8..10], [0, 10]);
        assert_eq!(rd[12..20], *b"clientck");
        assert_eq!(rd.len(), 12 + wire::u16_at(rd, 10) as usize);
    }
}

/// Records of a zone below the apex of a child zone served here too are
/// hidden, also from the CNAMEs, MX and SRV of the parent that point there.
/// The parent has no NS records for the child.
#[test]
fn targets_in_a_served_child() {
    let mut parent = vec![
        rec("www", rtype::CNAME, "app.kid.par.test"),
        rec("apex", rtype::CNAME, "kid.par.test"),
        rec("two", rtype::CNAME, "www.par.test"),
        rec("near", rtype::CNAME, "host.par.test"),
        rec("host", rtype::A, "192.0.2.1"),
        rec("mail", rtype::MX, "10 app.kid.par.test"),
        rec("mail", rtype::MX, "20 host.par.test"),
        rec("_sip._tcp", rtype::SRV, "1 1 5060 app.kid.par.test"),
        rec("kid", rtype::A, "192.0.2.66"),
        rec("app.kid", rtype::A, "192.0.2.66"),
    ];
    let mut child = vec![
        rec("", rtype::A, "192.0.2.5"),
        rec("app", rtype::A, "192.0.2.5"),
    ];
    let mut idx = Index::default();
    for (name, recs) in [("par.test", &mut parent), ("kid.par.test", &mut child)] {
        let row = ZoneRow {
            name: name.into(),
            serial: 1,
            ..Default::default()
        };
        idx.insert(Zone::build(&row, recs).unwrap());
    }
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
    // The owners and types of the answer and of the additional section.
    let mut ask = |name: &str, t: u16| {
        let q = query(name, t, None, &[]);
        let o = e.handle(&q, peer, Transport::Udp, None, &mut s, &mut out);
        assert_eq!(o, Outcome::Reply);
        let m = Msg::parse(&out);
        assert_eq!(m.rcode, rcode::NOERROR, "{name}");
        let [answer, _, additional] = m.sections.map(|sec| {
            sec.into_iter()
                .map(|r| (r.0, r.1))
                .collect::<Vec<(String, u16)>>()
        });
        (answer, additional)
    };
    let r = |o: &str, t: u16| (o.to_string(), t);

    // The resolver asks for the target itself, and the child answers.
    let (cname, a) = (rtype::CNAME, rtype::A);
    assert_eq!(ask("www.par.test", a).0, [r("www.par.test.", cname)]);
    assert_eq!(ask("apex.par.test", a).0, [r("apex.par.test.", cname)]);
    assert_eq!(
        ask("two.par.test", a).0,
        [r("two.par.test.", cname), r("www.par.test.", cname)]
    );
    // Within the zone the answer goes on to the address.
    assert_eq!(
        ask("near.par.test", a).0,
        [r("near.par.test.", cname), r("host.par.test.", a)]
    );

    assert_eq!(ask("mail.par.test", rtype::MX).1, [r("host.par.test.", a)]);
    assert_eq!(ask("_sip._tcp.par.test", rtype::SRV).1, []);
}

/// The end of a CNAME chain without the records asked for: its rcode and,
/// in the authority section, its denial. A loop is answered once around.
#[test]
fn cname_to_nothing() {
    for signed in [false, true] {
        let e = pool_engine_with(
            signed,
            vec![
                rec("gone", rtype::CNAME, "no.pool.test"),
                rec("two", rtype::CNAME, "gone.pool.test"),
                rec("nodata", rtype::CNAME, "host.pool.test"),
                rec("apex", rtype::CNAME, "pool.test"),
                rec("host", rtype::A, "192.0.2.1"),
                rec("c1", rtype::CNAME, "C2.pool.test"),
                rec("c2", rtype::CNAME, "c1.pool.test"),
            ],
        );
        let peer: SocketAddr = "192.0.2.99:5353".parse().unwrap();
        let mut s = Scratch::default();
        let mut out = Vec::new();
        let mut ask = |name: &str, t: u16| {
            let q = query(name, t, Some((4096, signed)), &[]);
            let o = e.handle(&q, peer, Transport::Udp, None, &mut s, &mut out);
            assert_eq!(o, Outcome::Reply);
            Msg::parse(&out)
        };
        let cnames = |m: &Msg| m.sections[0].iter().filter(|r| r.1 == rtype::CNAME).count();
        // A black lie says that the name exists.
        let nx = if signed {
            rcode::NOERROR
        } else {
            rcode::NXDOMAIN
        };
        for (name, t, links, rc, end) in [
            ("gone.pool.test", rtype::A, 1, nx, "no.pool.test."),
            ("two.pool.test", rtype::A, 2, nx, "no.pool.test."),
            (
                "nodata.pool.test",
                rtype::TXT,
                1,
                rcode::NOERROR,
                "host.pool.test.",
            ),
            (
                "apex.pool.test",
                rtype::TXT,
                1,
                rcode::NOERROR,
                "pool.test.",
            ),
        ] {
            let m = ask(name, t);
            assert_eq!((cnames(&m), m.rcode), (links, rc), "{name}");
            assert_eq!(m.soa_owner(), "pool.test.", "{name}");
            let nsec = m.auth(rtype::NSEC);
            assert_eq!(nsec.len(), usize::from(signed), "{name}");
            if signed {
                assert_eq!(nsec[0].0, end);
                assert!(!nsec_has(&nsec[0].2, t), "{name}");
                assert_eq!(m.auth(rtype::RRSIG).len(), 2, "{name}");
            }
        }
        // The apex has an SOA, and a loop no end: nothing is denied.
        for (name, t, links) in [
            ("apex.pool.test", rtype::SOA, 1),
            ("c1.pool.test", rtype::A, 2),
        ] {
            let m = ask(name, t);
            assert_eq!((cnames(&m), m.rcode), (links, rcode::NOERROR), "{name}");
            assert!(m.sections[1].is_empty(), "{name}");
        }
    }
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

#[test]
#[ignore]
fn baseline_answers() {
    let peer = "192.0.2.99:5353".parse().unwrap();
    for (label, name, typ, signed) in [
        ("A", "plain", rtype::A, false),
        ("AAAA", "v6", rtype::AAAA, false),
        ("NXDOMAIN", "absent", rtype::A, false),
        ("signed", "plain", rtype::A, true),
    ] {
        let e = pool_engine(signed);
        let pkt = query(&format!("{name}.pool.test"), typ, Some((1232, signed)), &[]);
        let mut scratch = Scratch::counting(e.stats.shard());
        let mut out = Vec::new();
        crate::measure(label, 1000, 20000, || {
            e.handle(&pkt, peer, Transport::Udp, None, &mut scratch, &mut out);
            std::hint::black_box(&out);
        });
        if name == "absent" {
            assert_eq!(out[3] & 15, 3);
        } else {
            let rr = answers(&out);
            assert_eq!(rr[0].0, typ);
            assert_eq!(rr.iter().any(|r| r.0 == rtype::RRSIG), signed);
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
