//! The node against recorded answers: a fixed query corpus (~3200
//! exchanges, UDP and TCP) sent to the node on fixture zones, each answer
//! compared with `crates/miggidns-node/golden/testdata/answers.txt`. Only
//! `$MIGGIDNS_NODE_BIN` is needed: no control plane, no Postgres.
//!
//! The answers were recorded from a reference implementation, after
//! both had answered every query identically. Where this node differs on
//! purpose, the recorded answer is its own:
//! - upper.example.com: a row stored as "UPPER" (sync always stores lower
//!   case). The reference looked names up case-sensitively and never found it;
//!   this one lowercases names when it builds the index.
//! - dup.signed.test TXT: two identical records. This node serves the RRset
//!   once (RFC 2181 5), the reference served it twice.
//! - kid.signed.test DS: a child served here whose parent (signed.test)
//!   delegates it. This node answers from the parent (RFC 4035 3.1.4.1), the
//!   reference answered from the child.
//!
//! The answers are text in miekg/dns's presentation format (print.rs), the
//! format they were recorded in. The zone database (the schema nodes in
//! production have) and the signing key are fixtures, so the answers are
//! stable; what changes per run is normalized away.
//!
//! After a deliberate change in what the node answers, rewrite the file
//! from the node with `MIGGIDNS_WRITE_GOLDEN=1` and review the diff.

mod corpus;
mod fakes;
mod print;
mod tsig;
mod wire;

use std::{
    collections::HashMap,
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpStream, UdpSocket},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use hickory_proto::{
    dnssec::{
        Algorithm, PublicKeyBuf, Verifier,
        rdata::{DNSKEY, DNSSECRData},
    },
    op::Message,
    rr::{DNSClass, RData, Record},
};
use tempfile::TempDir;

use crate::corpus::{Record as Row, Zone};

/// How long an exchange waits for its answer; none by then is `<no
/// response>`.
const TIMEOUT: Duration = Duration::from_millis(500);

fn testdata() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../miggidns-node/golden/testdata")
}

#[test]
fn golden() {
    let write = std::env::var_os("MIGGIDNS_WRITE_GOLDEN").is_some_and(|v| !v.is_empty());
    let node = RunningNode::start(&corpus::zones(), &corpus::records());
    let key = fixture_key();

    let path = testdata().join("answers.txt");
    let want = if write {
        HashMap::new()
    } else {
        parse_answers(&fs::read_to_string(&path).unwrap())
    };

    let mut got = HashMap::new();
    let mut keys = Vec::new();
    let mut diffs = Vec::new();
    for q in corpus::queries() {
        for network in q.networks {
            let k = format!("{} over {network}", q.name);
            let raw = exchange(network, node.addr, &q.wire);
            let text = print::normalize(raw.as_deref(), q.dnssec_ok);
            assert!(
                got.insert(k.clone(), text.clone()).is_none(),
                "query {k:?} twice in the corpus"
            );
            keys.push(k.clone());
            if let Some(raw) = &raw
                && let Err(e) = verify_sigs(raw, &key)
            {
                diffs.push(format!("--- {k}: signature: {e}"));
            }
            if write {
                continue;
            }
            match want.get(&k) {
                None => diffs.push(format!(
                    "--- {k}: no recorded answer (new query? rewrite with MIGGIDNS_WRITE_GOLDEN=1)"
                )),
                Some(w) if *w != text => diffs.push(format!("--- {k}\nwant:\n{w}got:\n{text}")),
                Some(_) => {}
            }
        }
    }
    if !write && want.len() != got.len() {
        let mut stale: Vec<_> = want.keys().filter(|k| !got.contains_key(*k)).collect();
        stale.sort();
        diffs.push(format!("--- recorded answers no query sends: {stale:?}"));
    }
    println!("{} exchanges", keys.len());
    if !diffs.is_empty() {
        let n = diffs.len().min(40);
        panic!(
            "{} of {} exchanges differ; first {n}:\n{}",
            diffs.len(),
            keys.len(),
            diffs[..n].join("\n")
        );
    }
    if write {
        let text: String = keys
            .iter()
            .map(|k| format!("### {k}\n{}", got[k]))
            .collect();
        fs::write(&path, text).unwrap();
        println!("wrote {}", path.display());
    }
}

/// The records the control plane accepts (owners relative to the zone,
/// lower case, "" for the apex), with their TTL (0: the default, 300).
const ACCEPTED: &[(&str, u16, &str, u32)] = &[
    ("", wire::A, "192.0.2.1", 0),
    ("", wire::AAAA, "2001:db8::1", 0),
    ("www", wire::CNAME, "example.net.", 0),
    ("www2", wire::CNAME, "Host.Example.net", 0),
    ("mail", wire::A, "192.0.2.2", 0),
    ("", wire::NS, "ns1.example.com.", 0),
    ("sub", wire::NS, "ns.other.example", 0),
    ("", wire::MX, "10 mail.example.com.", 0),
    ("nomail", wire::MX, "0 .", 0),
    ("_sip._tcp", wire::SRV, "10 60 5060 sip.example.com", 0),
    ("_none._tcp", wire::SRV, "0 0 0 .", 0),
    ("1.2", wire::PTR, "host.example.com.", 0),
    ("_dmarc", wire::TXT, "v=DMARC1; p=none", 0),
    ("long", wire::TXT, LONG_X, 0),
    ("*", wire::A, "192.0.2.3", 0),
    ("*.dev", wire::A, "192.0.2.4", i32::MAX as u32),
    ("a-b_c", wire::A, "192.0.2.5", 60),
    (
        "",
        wire::CAA,
        r#"0 issue "letsencrypt.org; validationmethods=dns-01""#,
        0,
    ),
    (
        "",
        wire::CAA,
        r#"128 iodef "mailto:security@example.com""#,
        0,
    ),
    ("_443._tcp.www", wire::TLSA, TLSA_311, 0),
    ("_25._tcp.mail", wire::TLSA, "3 0 0 abcdef", 0),
    ("host", wire::SSHFP, SSHFP_42, 0),
    ("", wire::HTTPS, "1 . alpn=h2,h3", 0),
    ("cdn", wire::HTTPS, "0 cdn.example.net.", 0),
    ("_dns", wire::SVCB, "1 dns.example.net alpn=dot port=853", 0),
    ("app", wire::ALIAS, "app.example.net", 0),
];
const LONG_X: &str = concat!(
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
);
const TLSA_311: &str = "3 1 1 2bb183af0e0f4ff10d4bb0e1aee4f7f3df6c4b6d18f7f37bd3bb56a7b1e0c0d1";
const SSHFP_42: &str = "4 2 2bb183af0e0f4ff10d4bb0e1aee4f7f3df6c4b6d18f7f37bd3bb56a7b1e0c0d1";

/// Everything the control plane accepts must be served; a record the node
/// cannot build answers SERVFAIL. An ALIAS is answered with A records from
/// its target's addresses, a delegation with a referral.
#[test]
fn serves_what_the_control_plane_accepts() {
    const ZONE: &str = "example.com";
    let records: Vec<Row> = ACCEPTED
        .iter()
        .map(|(owner, rtype, data, ttl)| Row {
            zone: ZONE.into(),
            name: (*owner).into(),
            rtype: *rtype,
            data: (*data).into(),
            ttl: if *ttl == 0 { 300 } else { *ttl },
        })
        .collect();
    let zones = [Zone {
        name: ZONE,
        serial: 1,
        refresh: 0,
        retry: 0,
        expire: 0,
        min_ttl: 0,
    }];
    let node = RunningNode::start(&zones, &records);

    let mut failures = Vec::new();
    for (owner, rtype, data, _) in ACCEPTED {
        let qname = format!("{owner}.{ZONE}")
            .trim_start_matches('.')
            .replace('*', "any");
        let qtype = if *rtype == wire::ALIAS {
            wire::A
        } else {
            *rtype
        };
        let query = corpus_query(&format!("{qname}."), qtype);
        let raw = exchange("tcp", node.addr, &query);
        let what = format!("{owner} {} {data}", print::type_name(*rtype));
        let Some(m) = raw.as_deref().and_then(|r| wire::parse(r).ok()) else {
            failures.push(format!("{what}: no usable answer"));
            continue;
        };
        let found = m
            .answer
            .iter()
            .chain(&m.authority)
            .filter(|rr| rr.rtype == qtype)
            .count();
        if m.rcode() != 0 || found == 0 {
            failures.push(format!(
                "{what}: rcode {}, {found} {} records\n{}",
                m.rcode(),
                print::type_name(qtype),
                print::normalize(raw.as_deref(), false)
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// A query for `name`/`qtype` with EDNS and a 4096-byte buffer.
fn corpus_query(name: &str, qtype: u16) -> Vec<u8> {
    let mut b = corpus::QUERY_ID.to_be_bytes().to_vec();
    b.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1]);
    wire::put_name(&mut b, name);
    b.extend_from_slice(&qtype.to_be_bytes());
    b.extend_from_slice(&wire::CLASS_IN.to_be_bytes());
    b.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]);
    b
}

/// The node on a database holding the given zones and records, with the
/// fixture key, the fake upstream and the fake primary; killed when
/// dropped.
struct RunningNode {
    addr: SocketAddr,
    child: Child,
    _dir: TempDir,
}

impl RunningNode {
    fn start(zones: &[Zone], records: &[Row]) -> RunningNode {
        let bin = match std::env::var("MIGGIDNS_NODE_BIN") {
            Ok(b) if !b.is_empty() => b,
            _ => panic!("$MIGGIDNS_NODE_BIN is not set: path of the node binary under test"),
        };
        let dir = tempfile::Builder::new()
            .prefix("miggidns-golden-")
            .tempdir()
            .unwrap();
        let db = dir.path().join("dns.db");
        create_db(&db, zones, records);
        let keys = dir.path().join("keys");
        copy_keys(&keys);

        let upstream = fakes::start_upstream();
        let primary = fakes::start_primary();
        let addr = SocketAddr::from(([127, 0, 0, 1], miggidns_e2e::free_port()));
        // The node's settings come from its config file.
        let conf = dir.path().join("miggidns.toml");
        fs::write(
            &conf,
            format!(
                "id = \"ns-diff\"\nlisten = [\"{addr}\"]\ndb = {db:?}\nkeys = {keys:?}\n\
                 soa_mname = \"ns1.miggidns.com.\"\nsoa_rname = \"dns.miggi.sh.\"\ndnssec = true\nalias_resolver = [\"{upstream}\"]\nupdate_forward = \
                 \"{primary}\"\nstate = {:?}\nlog_level = \"error\"\n",
                dir.path().join("state").join("state.json"),
            ),
        )
        .unwrap();
        let child = Command::new(&bin)
            .args(["start", "--config"])
            .arg(&conf)
            .env_clear()
            .env("MIGGIDNS_THREADS", "2")
            // It logs an error per failing ALIAS lookup, which the corpus
            // asks for on purpose.
            .stdout(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("run {bin}: {e}"));
        let mut node = RunningNode {
            addr,
            child,
            _dir: dir,
        };
        node.wait_serving();
        node
    }

    fn wait_serving(&mut self) {
        let probe = corpus_query("example.com.", wire::SOA);
        for _ in 0..100 {
            if exchange("udp", self.addr, &probe).is_some() {
                return;
            }
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!("the node exited: {status}");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("the node does not answer on {}", self.addr);
    }
}

impl Drop for RunningNode {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A zone database with the nodes' schema (testdata/schema.sql; what the
/// nodes in production have) holding `zones` and `records`.
fn create_db(path: &Path, zones: &[Zone], records: &[Row]) {
    let schema = fs::read_to_string(testdata().join("schema.sql")).unwrap();
    let db = rusqlite::Connection::open(path).unwrap();
    for stmt in schema.split(";\n").filter(|s| !s.trim().is_empty()) {
        db.execute(stmt, [])
            .unwrap_or_else(|e| panic!("{stmt}: {e}"));
    }
    for z in zones {
        db.execute(
            "INSERT INTO zones (name, serial, refresh, retry, expire, min_ttl) VALUES (?1, ?2, \
             ?3, ?4, ?5, ?6)",
            (z.name, z.serial, z.refresh, z.retry, z.expire, z.min_ttl),
        )
        .unwrap();
    }
    for (i, r) in records.iter().enumerate() {
        db.execute(
            "INSERT INTO records (id, name, zone_name, type, data, ttl) VALUES (?1, ?2, ?3, ?4, \
             ?5, ?6)",
            (
                format!("r{i:03}"),
                &r.name,
                &r.zone,
                r.rtype,
                &r.data,
                r.ttl,
            ),
        )
        .unwrap();
    }
}

/// Copies the fixture key to `dir` with private file modes (git does not
/// keep them).
fn copy_keys(dir: &Path) {
    fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    for ext in [".key", ".private"] {
        let name = format!("{}{ext}", corpus::SIGNED_ZONE);
        let content = fs::read(testdata().join("keys").join(&name)).unwrap();
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join(name))
            .unwrap()
            .write_all(&content)
            .unwrap();
    }
}

/// The zone's DNSKEY from the fixture's BIND .key file.
fn fixture_key() -> DNSKEY {
    let path = testdata()
        .join("keys")
        .join(format!("{}.key", corpus::SIGNED_ZONE));
    let content = fs::read_to_string(path).unwrap();
    // signed.test. 0 IN DNSKEY 257 3 13 <base64>
    let f: Vec<&str> = content
        .split_whitespace()
        .skip_while(|f| *f != "DNSKEY")
        .collect();
    assert!(
        f.len() >= 5 && (f[2], f[3]) == ("3", "13"),
        "a DNSKEY, ECDSAP256SHA256: {content}"
    );
    let public = STANDARD.decode(f[4..].concat()).unwrap();
    DNSKEY::with_flags(
        f[1].parse().unwrap(),
        PublicKeyBuf::new(public, Algorithm::ECDSAP256SHA256),
    )
}

/// Sends `msg` and returns the raw response, or `None` when none came.
fn exchange(network: &str, addr: SocketAddr, msg: &[u8]) -> Option<Vec<u8>> {
    if network == "tcp" {
        let mut c = TcpStream::connect_timeout(&addr, TIMEOUT).ok()?;
        c.set_read_timeout(Some(TIMEOUT)).ok()?;
        c.set_write_timeout(Some(TIMEOUT)).ok()?;
        let mut frame = (msg.len() as u16).to_be_bytes().to_vec();
        frame.extend_from_slice(msg);
        c.write_all(&frame).ok()?;
        let mut len = [0; 2];
        c.read_exact(&mut len).ok()?;
        let mut buf = vec![0; u16::from_be_bytes(len) as usize];
        c.read_exact(&mut buf).ok()?;
        return Some(buf);
    }
    let s = UdpSocket::bind("127.0.0.1:0").ok()?;
    s.connect(addr).ok()?;
    s.set_read_timeout(Some(TIMEOUT)).ok()?;
    s.send(msg).ok()?;
    let mut buf = vec![0; 65535];
    let n = s.recv(&mut buf).ok()?;
    buf.truncate(n);
    Some(buf)
}

/// Checks every RRSIG in the answer and authority sections against the
/// RRset it covers, with the fixture key, and that it is valid now. A
/// response hickory cannot read is left to the comparison.
fn verify_sigs(raw: &[u8], key: &DNSKEY) -> Result<(), String> {
    let Ok(m) = Message::from_vec(raw) else {
        return Ok(());
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    for section in [&m.answers, &m.authorities] {
        for rr in section.iter() {
            let RData::DNSSEC(DNSSECRData::RRSIG(sig)) = &rr.data else {
                continue;
            };
            let input = sig.input();
            let set: Vec<&Record> = section
                .iter()
                .filter(|x| {
                    x.record_type() == input.type_covered
                        && x.name.to_ascii().eq_ignore_ascii_case(&rr.name.to_ascii())
                })
                .collect();
            if set.is_empty() {
                return Err(format!(
                    "RRSIG {}/{} covers nothing",
                    rr.name, input.type_covered
                ));
            }
            key.verify_rrsig(&rr.name, DNSClass::IN, sig, set.iter().copied())
                .map_err(|e| format!("RRSIG over {}/{}: {e}", rr.name, input.type_covered))?;
            if input.sig_inception.get() > now || input.sig_expiration.get() < now {
                return Err(format!("RRSIG over {} not valid now", rr.name));
            }
        }
    }
    Ok(())
}

/// Reads answers.txt: `### <query> over <network>`, then the answer.
fn parse_answers(s: &str) -> HashMap<String, String> {
    let mut answers = HashMap::new();
    let mut key: Option<String> = None;
    let mut body = String::new();
    for line in s.split_inclusive('\n') {
        if let Some(k) = line.strip_prefix("### ") {
            if let Some(k) = key.take() {
                answers.insert(k, std::mem::take(&mut body));
            }
            let k = k.trim_end_matches('\n').to_string();
            assert!(!answers.contains_key(&k), "answers: {k:?} twice");
            key = Some(k);
            continue;
        }
        assert!(key.is_some(), "answers: text before the first \"### \"");
        body.push_str(line);
    }
    if let Some(k) = key {
        answers.insert(k, body);
    }
    answers
}

/// A signed update as miekg/dns made it when the answers were recorded
/// (time and MAC as signed then): signed here at that time it is the same
/// bytes, and it verifies.
#[test]
fn tsig_matches_miekg() {
    let go = corpus::from_hex("123429000001000000010001076578616d706c6503636f6d00000600010178c00c001000010000003c00060568656c6c6f066b2d746573740474736967086d69676769646e730000fa00ff00000000003d0b686d61632d7368613235360000006aff7683012c002033c38753a1846703063df12833b851707d8314972fa8eeaba9b2d6713cefa2ee123400000000".trim());
    let m = wire::parse(&go).unwrap();
    let t = &m.tsig.unwrap().rdata[13..19];
    let time = u64::from_be_bytes([0, 0, t[0], t[1], t[2], t[3], t[4], t[5]]);
    assert_eq!(corpus::update("example.com.", Some(time)), go);
    tsig::verify(&go, time).unwrap();
    assert!(tsig::verify(&go, time + 301).is_err(), "outside the fudge");
    let mut flipped = go.clone();
    flipped[20] ^= 1;
    assert!(tsig::verify(&flipped, time).is_err(), "changed message");
}
