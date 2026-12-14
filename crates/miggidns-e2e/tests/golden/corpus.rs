//! The fixture zones and records, and the queries sent to the node: each
//! one built byte for byte as it was when the answers were recorded.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::{
    tsig,
    wire::{self, *},
};

/// A row of the zones table.
pub struct Zone {
    pub name: &'static str,
    pub serial: u32,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub min_ttl: u32,
}

const fn zone(name: &'static str, serial: u32, min_ttl: u32) -> Zone {
    Zone {
        name,
        serial,
        refresh: 0,
        retry: 0,
        expire: 0,
        min_ttl,
    }
}

pub fn zones() -> Vec<Zone> {
    vec![
        zone("example.com", 7, 60),
        zone("signed.test", 3, 0),
        Zone {
            name: "sub.example.com",
            serial: 1,
            refresh: 100,
            retry: 50,
            expire: 1000,
            min_ttl: 30,
        },
        zone("empty.test", 1, 0),
        zone("kid.signed.test", 2, 0),
    ]
}

/// A row of the records table (its id is `r<index>`).
pub struct Record {
    pub zone: String,
    pub name: String,
    pub rtype: u16,
    pub data: String,
    pub ttl: u32,
}

fn r(zone: &str, name: &str, rtype: u16, data: &str, ttl: u32) -> Record {
    Record {
        zone: zone.into(),
        name: name.into(),
        rtype,
        data: data.into(),
        ttl,
    }
}

/// A 32-byte digest in hex, for TLSA and SSHFP data.
pub const SHA256_HEX: &str = "2bb183af0e0f4ff10d4bb0e1aee4f7f3df6c4b6d18f7f37bd3bb56a7b1e0c0d1";

/// The zone testdata/keys holds a key for.
pub const SIGNED_ZONE: &str = "signed.test";

pub fn records() -> Vec<Record> {
    let ex = "example.com";
    let st = "signed.test";
    let long = "0123456789".repeat(60);
    let tlsa = format!("3 1 1 {SHA256_HEX}");
    let sshfp = format!("4 2 {SHA256_HEX}");
    let mut v = vec![
        r(ex, "", A, "192.0.2.1", 300),
        r(ex, "", NS, "ns1.example.com", 3600),
        r(ex, "", NS, "ns2.example.net.", 3600),
        r(ex, "", MX, "10 mail.example.com", 300),
        r(ex, "", TXT, "v=spf1 -all", 300),
        r(ex, "", CAA, r#"0 issue "letsencrypt.org""#, 300),
        r(ex, "ns1", A, "192.0.2.53", 300),
        r(ex, "www", A, "192.0.2.2", 300),
        r(ex, "www", A, "192.0.2.3", 60),
        r(ex, "www", AAAA, "2001:db8::2", 300),
        r(ex, "www", TXT, "hello", 300),
        r(ex, "mail", A, "192.0.2.25", 300),
        r(ex, "a.ent", A, "192.0.2.4", 300),
        r(ex, "*.wild", A, "192.0.2.5", 300),
        r(ex, "*.wild", TXT, "wild", 300),
        r(ex, "x.y.wild", A, "192.0.2.6", 300),
        r(ex, "*", MX, "20 mail.example.com", 300),
        r(ex, "cname", CNAME, "www.example.com", 300),
        r(ex, "chain", CNAME, "cname.example.com.", 120),
        r(ex, "out", CNAME, "target.example.net", 300),
        r(ex, "loop1", CNAME, "loop2.example.com", 300),
        r(ex, "loop2", CNAME, "loop1.example.com", 300),
        r(ex, "towild", CNAME, "q.wild.example.com", 300),
        r(ex, "todeleg", CNAME, "x.deleg.example.com", 300),
        r(ex, "deleg", NS, "ns.deleg.example.com", 300),
        r(ex, "deleg", NS, "ns.other.net", 600),
        r(ex, "ns.deleg", A, "192.0.2.80", 300),
        r(ex, "ns.deleg", AAAA, "2001:db8::80", 300),
        r(ex, "deep.deleg", NS, "ns.deeper.example.net", 300),
        r(ex, "_sip._tcp", SRV, "10 5 5060 sip.example.com", 300),
        r(ex, "_dmarc", TXT, "v=DMARC1; p=none", 300),
        r(ex, "long", TXT, &long, 300),
        r(ex, "esc", TXT, r#"quote \" and \065"#, 300),
        r(ex, "ptr", PTR, "host.example.net.", 300),
        r(ex, "https", HTTPS, "1 . alpn=h2,h3 ipv4hint=192.0.2.9", 300),
        r(ex, "_dns", SVCB, "1 dns.example.net alpn=dot", 300),
        r(ex, "_443._tcp", TLSA, &tlsa, 300),
        r(ex, "host", SSHFP, &sshfp, 300),
        r(ex, "broken", A, "not an address", 300),
        r(ex, "half", A, "192.0.2.7", 300),
        r(ex, "half", A, "bogus", 300),
        r(ex, "half", TXT, "fine", 300),
        r(ex, "alias", ALIAS, "ext.example.net", 300),
        r(ex, "alias", MX, "10 mail.example.com", 300),
        r(ex, "aliasin", ALIAS, "www.example.com.", 30),
        r(ex, "aliasgone", ALIAS, "gone.example.net", 300),
        r(ex, "aliasfail", ALIAS, "fail.example.net", 300),
        r(ex, "aliasloop", ALIAS, "aliasloop.example.com", 300),
        r(ex, "tocnamealias", CNAME, "alias.example.com", 300),
        r(ex, "*.aw", ALIAS, "ext.example.net", 300),
        r(ex, "many", A, "192.0.2.100", 300),
        r(ex, "UPPER", A, "192.0.2.101", 300),
        r("sub.example.com", "", A, "198.51.100.1", 300),
        r("sub.example.com", "x", A, "198.51.100.2", 300),
        r(st, "", A, "203.0.113.1", 300),
        r(st, "", NS, "ns1.example.com.", 300),
        r(st, "www", A, "203.0.113.2", 300),
        r(st, "www", A, "203.0.113.3", 300),
        r(st, "a.ent", TXT, "x", 300),
        r(st, "*.wild", A, "203.0.113.4", 300),
        r(st, "cname", CNAME, "www.signed.test", 300),
        r(st, "deleg", NS, "ns.deleg.signed.test", 300),
        r(st, "ns.deleg", A, "203.0.113.53", 300),
        r(st, "alias", ALIAS, "ext.example.net", 300),
        r(st, "mx", MX, "10 MAIL.Signed.Test.", 300),
        r(st, "srv", SRV, "1 2 3 Target.signed.test", 300),
        r(st, "dup", TXT, "same", 300),
        r(st, "dup", TXT, "same", 300),
        // kid.signed.test is delegated and served here too: DS at its apex
        // is the parent's to answer (RFC 4035 3.1.4.1).
        r(st, "kid", NS, "ns1.example.com.", 300),
        r("kid.signed.test", "", NS, "ns1.example.com.", 300),
        r("kid.signed.test", "www", A, "203.0.113.20", 300),
    ];
    for i in 0..40 {
        v.push(r(ex, "many", A, &format!("192.0.2.{}", 150 + i), 300));
    }
    v
}

/// The message id of every query, so that answers are stable.
pub const QUERY_ID: u16 = 0x1234;

/// One message of the corpus, sent over each of `networks`.
pub struct Query {
    pub name: String,
    pub wire: Vec<u8>,
    /// Whether the answer is printed lower case (miekg's `Security` of the
    /// query: the DO bit).
    pub dnssec_ok: bool,
    pub networks: &'static [&'static str],
}

const UDP: &[&str] = &["udp"];
const BOTH: &[&str] = &["udp", "tcp"];

/// EDNS of a query.
#[derive(Default)]
struct Edns {
    size: u16,
    dnssec_ok: bool,
    options: Vec<(u16, Vec<u8>)>,
}

/// A query with RD set, as miekg's `NewMsg` makes it. Like miekg, a buffer
/// of 512 bytes or less is no buffer (RFC 6891 6.2.5: the minimum): no OPT,
/// or one with size 0 when it carries the DO bit or options.
fn pack(name: &str, qtype: u16, class: u16, edns: Option<&Edns>) -> Vec<u8> {
    let edns = edns.filter(|e| e.size > 512 || e.dnssec_ok || !e.options.is_empty());
    let mut b = QUERY_ID.to_be_bytes().to_vec();
    b.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, u8::from(edns.is_some())]);
    wire::put_name(&mut b, name);
    b.extend_from_slice(&qtype.to_be_bytes());
    b.extend_from_slice(&class.to_be_bytes());
    if let Some(e) = edns {
        b.extend_from_slice(&[0, 0, OPT as u8]);
        b.extend_from_slice(&(if e.size > 512 { e.size } else { 0 }).to_be_bytes());
        b.extend_from_slice(&[0, 0, if e.dnssec_ok { 0x80 } else { 0 }, 0]);
        let rdata: Vec<u8> = e
            .options
            .iter()
            .flat_map(|(code, data)| {
                let mut o = code.to_be_bytes().to_vec();
                o.extend_from_slice(&(data.len() as u16).to_be_bytes());
                o.extend_from_slice(data);
                o
            })
            .collect();
        b.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        b.extend_from_slice(&rdata);
    }
    b
}

fn edns(size: u16, dnssec_ok: bool) -> Edns {
    Edns {
        size,
        dnssec_ok,
        options: Vec::new(),
    }
}

/// The query names asked for each of `TYPES`.
const NAMES: &[&str] = &[
    "example.com",
    "EXAMPLE.com",
    "www.example.com",
    "WwW.ExAmPlE.CoM",
    "nope.example.com",
    "no.such.example.com",
    "ent.example.com",
    "a.ent.example.com",
    "q.wild.example.com",
    "Q.Wild.example.com",
    "a.b.wild.example.com",
    "y.wild.example.com",
    "z.y.wild.example.com",
    "x.y.wild.example.com",
    "*.wild.example.com",
    "wild.example.com",
    "anything.example.com",
    "cname.example.com",
    "chain.example.com",
    "out.example.com",
    "loop1.example.com",
    "towild.example.com",
    "todeleg.example.com",
    "deleg.example.com",
    "x.deleg.example.com",
    "ns.deleg.example.com",
    "Deep.Deleg.Example.Com",
    "a.deep.deleg.example.com",
    "_sip._tcp.example.com",
    "_tcp.example.com",
    "_dmarc.example.com",
    "long.example.com",
    "esc.example.com",
    "ptr.example.com",
    "https.example.com",
    "_dns.example.com",
    "_443._tcp.example.com",
    "host.example.com",
    "broken.example.com",
    "half.example.com",
    "alias.example.com",
    "aliasin.example.com",
    "aliasgone.example.com",
    "aliasfail.example.com",
    "aliasloop.example.com",
    "tocnamealias.example.com",
    "x.aw.example.com",
    "many.example.com",
    "upper.example.com",
    "UPPER.example.com",
    "sub.example.com",
    "x.sub.example.com",
    "nope.sub.example.com",
    "signed.test",
    "www.signed.test",
    "nope.signed.test",
    "ent.signed.test",
    "q.wild.signed.test",
    "cname.signed.test",
    "deleg.signed.test",
    "x.deleg.signed.test",
    "alias.signed.test",
    "mx.signed.test",
    "srv.signed.test",
    "dup.signed.test",
    "WWW.Signed.TEST",
    "kid.signed.test",
    "Kid.Signed.Test",
    "www.kid.signed.test",
    "empty.test",
    "x.empty.test",
    "example.org",
    "com",
    ".",
];

/// The types asked for, with the name they have in the query names:
/// miekg's, and none for ALIAS, which miekg does not know.
const TYPES: &[(u16, &str)] = &[
    (A, "A"),
    (AAAA, "AAAA"),
    (NS, "NS"),
    (CNAME, "CNAME"),
    (SOA, "SOA"),
    (MX, "MX"),
    (TXT, "TXT"),
    (SRV, "SRV"),
    (PTR, "PTR"),
    (CAA, "CAA"),
    (HTTPS, "HTTPS"),
    (SVCB, "SVCB"),
    (TLSA, "TLSA"),
    (SSHFP, "SSHFP"),
    (DS, "DS"),
    (DNSKEY, "DNSKEY"),
    (ANY, "ANY"),
    (NSEC, "NSEC"),
    (HINFO, "HINFO"),
    (ALIAS, ""),
];

/// The whole corpus, in the order the answers were recorded. The updates
/// are signed now (a TSIG has a time).
pub fn queries() -> Vec<Query> {
    let mut out = Vec::new();
    let mut add = |name: String, wire: Vec<u8>, dnssec_ok: bool, networks| {
        out.push(Query {
            name,
            wire,
            dnssec_ok,
            networks,
        })
    };

    for n in NAMES {
        for (qtype, type_name) in TYPES {
            let label = format!("{n}/{type_name}");
            add(
                format!("{label} plain"),
                pack(n, *qtype, CLASS_IN, None),
                false,
                UDP,
            );
            let e = edns(1232, true);
            add(
                format!("{label} do"),
                pack(n, *qtype, CLASS_IN, Some(&e)),
                true,
                UDP,
            );
        }
        let e = edns(4096, false);
        add(
            format!("{n}/A edns"),
            pack(n, A, CLASS_IN, Some(&e)),
            false,
            BOTH,
        );
    }

    // Truncation: small buffers, no EDNS, TCP.
    for n in [
        "many.example.com",
        "long.example.com",
        "x.deleg.example.com",
        "www.signed.test",
    ] {
        let qtype = if n == "long.example.com" { TXT } else { A };
        for size in [0u16, 512, 600, 1232, 4096] {
            for dnssec_ok in [false, true] {
                let security = dnssec_ok && size > 0;
                let e = (size > 0).then(|| edns(size, security));
                add(
                    format!("{n} size {size} do {dnssec_ok}"),
                    pack(n, qtype, CLASS_IN, e.as_ref()),
                    security,
                    BOTH,
                );
            }
        }
    }

    // EDNS options.
    let options = |options: Vec<(u16, Vec<u8>)>| {
        let e = Edns {
            size: 1232,
            dnssec_ok: false,
            options,
        };
        pack("www.example.com.", A, CLASS_IN, Some(&e))
    };
    let nsid = || (3, Vec::new());
    let cookie = |hex: &str| (10, from_hex(hex));
    let client = "0102030405060708";
    for (name, opts) in [
        ("nsid", vec![nsid()]),
        ("cookie client", vec![cookie(client)]),
        (
            "cookie forged",
            vec![cookie(&format!("{client}{}", "ab".repeat(16)))],
        ),
        ("cookie short", vec![cookie("010203")]),
        ("cookie 12", vec![cookie("010203040506070809101112")]),
        ("nsid and cookie", vec![nsid(), cookie(client)]),
        ("nsid then bad cookie", vec![nsid(), cookie("01")]),
    ] {
        add(name.into(), options(opts), false, UDP);
    }

    // Raw messages: header tricks, versions, classes, opcodes.
    let www = "www.example.com.";
    add("class CH".into(), pack(www, A, CLASS_CH, None), false, UDP);
    add(
        "class ANY".into(),
        pack(www, A, CLASS_ANY, None),
        false,
        UDP,
    );
    add(
        "AXFR".into(),
        pack("example.com.", AXFR, CLASS_IN, None),
        false,
        BOTH,
    );
    add(
        "IXFR".into(),
        pack("example.com.", IXFR, CLASS_IN, None),
        false,
        UDP,
    );
    let e = edns(1232, false);
    add(
        "AXFR edns".into(),
        pack("example.com.", AXFR, CLASS_IN, Some(&e)),
        false,
        UDP,
    );
    add(
        "not ours edns".into(),
        pack("example.org.", A, CLASS_IN, Some(&e)),
        false,
        UDP,
    );

    let q = pack(www, A, CLASS_IN, None);
    let with = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut c = q.clone();
        f(&mut c);
        c
    };
    let set_u16 =
        |b: &mut Vec<u8>, at: usize, v: u16| b[at..at + 2].copy_from_slice(&v.to_be_bytes());
    for op in [1u16, 2, 3, 4, 5, 6, 15] {
        let w = with(&|b| {
            let flags = u16::from_be_bytes([b[2], b[3]]) & !(0xF << 11) | op << 11;
            set_u16(b, 2, flags);
        });
        add(format!("opcode {op}"), w, false, UDP);
    }
    add("QR set".into(), with(&|b| b[2] |= 0x80), false, UDP);
    add("CD and AD set".into(), with(&|b| b[3] |= 0x30), false, UDP);
    add("TC set".into(), with(&|b| b[2] |= 0x02), false, UDP);
    add("no RD".into(), with(&|b| b[2] &= !0x01), false, UDP);
    add("rcode set".into(), with(&|b| b[3] |= 0x05), false, UDP);
    add("qdcount 0".into(), with(&|b| set_u16(b, 4, 0)), false, UDP);
    add(
        "qdcount 2".into(),
        with(&|b| b.extend_from_slice(&q[12..])),
        false,
        UDP,
    );
    add(
        "qdcount 2 header".into(),
        with(&|b| set_u16(b, 4, 2)),
        false,
        UDP,
    );
    add(
        "ancount 1, nothing there".into(),
        with(&|b| set_u16(b, 6, 1)),
        false,
        UDP,
    );
    add(
        "trailing garbage".into(),
        with(&|b| b.extend_from_slice(&[0xde, 0xad])),
        false,
        UDP,
    );
    add("short header".into(), q[..7].to_vec(), false, UDP);
    add(
        "truncated question".into(),
        q[..q.len() - 2].to_vec(),
        false,
        UDP,
    );

    let b = pack(www, A, CLASS_IN, Some(&edns(1232, false)));
    let mut version = b.clone();
    let at = version.len() - 5;
    version[at] = 1; // OPT TTL: version 1
    add("edns version 1".into(), version, false, UDP);
    let mut small = b.clone();
    let at = small.len() - 8;
    set_u16(&mut small, at, 100); // OPT class: 100-byte buffer
    add("edns size 100".into(), small, false, UDP);

    // Compression pointers in the question.
    let mut ptr = q[..12].to_vec();
    ptr.extend_from_slice(&[3, b'w', b'w', b'w', 0xC0, 22, 0, 1, 0, 1]);
    ptr.extend_from_slice(&[
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
    ]);
    add("compressed qname, forward pointer".into(), ptr, false, UDP);
    let mut pointer_loop = q[..12].to_vec();
    pointer_loop.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1]);
    add("pointer loop".into(), pointer_loop, false, UDP);

    // Updates: unsigned, wrong zone, signed for a served zone.
    for (name, zone, sign, networks) in [
        ("update signed", "example.com.", true, BOTH),
        ("update unsigned", "example.com.", false, UDP),
        ("update other zone", "example.org.", true, UDP),
        ("update below zone", "www.example.com.", true, UDP),
    ] {
        add(name.into(), update(zone, sign.then(now)), false, networks);
    }
    out
}

/// Seconds since the epoch.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// An RFC 2136 update of `zone` adding `x.<zone> 60 IN TXT "hello"`,
/// TSIG-signed at `signed_at` unless it is `None`.
pub fn update(zone: &str, signed_at: Option<u64>) -> Vec<u8> {
    let mut b = QUERY_ID.to_be_bytes().to_vec();
    // opcode UPDATE and RD (miekg's NewMsg sets it), one zone, one update
    b.extend_from_slice(&[0x29, 0x00, 0, 1, 0, 0, 0, 1, 0, 0]);
    wire::put_name(&mut b, zone);
    b.extend_from_slice(&SOA.to_be_bytes());
    b.extend_from_slice(&CLASS_IN.to_be_bytes());
    // x, then a pointer to the zone name in the question
    b.extend_from_slice(&[1, b'x', 0xC0, 12]);
    b.extend_from_slice(&TXT.to_be_bytes());
    b.extend_from_slice(&CLASS_IN.to_be_bytes());
    b.extend_from_slice(&60u32.to_be_bytes());
    b.extend_from_slice(&[0, 6, 5, b'h', b'e', b'l', b'l', b'o']);
    match signed_at {
        Some(time) => tsig::sign(&b, time, None),
        None => b,
    }
}

pub fn from_hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
