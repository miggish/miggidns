//! An HTTPS record at a wildcard owner next to wildcard A and AAAA records,
//! as an HTTP/3 rollout adds it (`*.quoted HTTPS 1 . alpn="h3,h2"`): the
//! record text parses (quoted and unquoted alpn alike), and the node
//! synthesizes it for names under the wildcard, with the wildcard's A and
//! AAAA answering at the same names (RFC 4592). Only `$MIGGIDNS_NODE_BIN` is
//! needed: the node runs on a zone database of its own; no control plane,
//! no Postgres.

use std::{
    fs,
    net::SocketAddr,
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};

use hickory_proto::{
    op::{Message, Query, ResponseCode},
    rr::{RData, RecordType, rdata::svcb::SvcParamValue},
    serialize::binary::{BinEncodable, BinEncoder},
};
use miggidns_e2e::dns;
use tempfile::TempDir;

const A: u16 = 1;
const AAAA: u16 = 28;
const HTTPS: u16 = 65;

/// (owner, type, data): the wildcard A and AAAA with the HTTPS record in the
/// quoted form (`quoted`), and the same with the unquoted form (`plain`).
const RECORDS: &[(&str, u16, &str)] = &[
    ("*.quoted", A, "192.0.2.10"),
    ("*.quoted", AAAA, "2001:db8::10"),
    ("*.quoted", HTTPS, r#"1 . alpn="h3,h2""#),
    ("*.plain", A, "192.0.2.20"),
    ("*.plain", AAAA, "2001:db8::20"),
    ("*.plain", HTTPS, "1 . alpn=h3,h2"),
];

/// The node on example.test holding RECORDS; killed when dropped.
struct Node {
    addr: SocketAddr,
    child: Child,
    _dir: TempDir,
}

impl Node {
    fn start() -> Node {
        let bin = match std::env::var("MIGGIDNS_NODE_BIN") {
            Ok(b) if !b.is_empty() => b,
            _ => panic!("$MIGGIDNS_NODE_BIN is not set: path of the node binary under test"),
        };
        let dir = tempfile::Builder::new()
            .prefix("miggidns-https-wildcard-")
            .tempdir()
            .unwrap();
        let db = dir.path().join("dns.db");
        create_db(&db);
        let addr = SocketAddr::from(([127, 0, 0, 1], miggidns_e2e::free_port()));
        let conf = dir.path().join("miggidns.toml");
        fs::write(
            &conf,
            format!(
                "id = \"ns-https-wildcard\"\nlisten = [\"{addr}\"]\ndb = {db:?}\n\
                 state = {:?}\nlog_level = \"error\"\n",
                dir.path().join("state").join("state.json"),
            ),
        )
        .unwrap();
        let child = Command::new(&bin)
            .args(["start", "--config"])
            .arg(&conf)
            .env_clear()
            .env("MIGGIDNS_THREADS", "2")
            .stdout(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("run {bin}: {e}"));
        let mut node = Node {
            addr,
            child,
            _dir: dir,
        };
        node.wait_serving();
        node
    }

    fn wait_serving(&mut self) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        for _ in 0..100 {
            if rt.block_on(dns::exchange_udp(self.addr, &probe())).is_ok() {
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

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A query for the zone's SOA, to see the node serve.
fn probe() -> Vec<u8> {
    let mut m = Message::query();
    m.add_query(Query::query(
        "example.test.".parse().unwrap(),
        RecordType::SOA,
    ));
    m.to_vec().unwrap()
}

fn create_db(path: &Path) {
    let schema = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../miggidns-node/golden/testdata/schema.sql"),
    )
    .unwrap();
    let mut db = rusqlite::Connection::open(path).unwrap();
    for stmt in schema.split(";\n").filter(|s| !s.trim().is_empty()) {
        db.execute(stmt, []).unwrap();
    }
    let tx = db.transaction().unwrap();
    tx.execute(
        "INSERT INTO zones (name, serial) VALUES ('example.test', 1)",
        [],
    )
    .unwrap();
    for (i, (name, rtype, data)) in RECORDS.iter().enumerate() {
        tx.execute(
            "INSERT INTO records (id, name, zone_name, type, data, ttl) VALUES (?1, ?2, \
             'example.test', ?3, ?4, 300)",
            (format!("r{i:03}"), name, rtype, data),
        )
        .unwrap();
    }
    tx.commit().unwrap();
}

/// The alpn ids of the one HTTPS answer for `qname`, after checking its owner,
/// priority and target.
fn https_alpn(m: &Message, qname: &str) -> Vec<String> {
    assert_eq!(m.metadata.response_code, ResponseCode::NoError, "{m:?}");
    assert_eq!(m.answers.len(), 1, "one HTTPS answer: {m:?}");
    let rr = &m.answers[0];
    assert_eq!(rr.name.to_ascii(), qname, "synthesized at the queried name");
    let RData::HTTPS(https) = &rr.data else {
        panic!("want HTTPS, got {rr:?}");
    };
    assert_eq!(https.0.svc_priority, 1);
    assert!(
        https.0.target_name.is_root(),
        "target {}",
        https.0.target_name
    );
    let [(_, SvcParamValue::Alpn(alpn))] = &https.0.svc_params[..] else {
        panic!("want only alpn, got {:?}", https.0.svc_params);
    };
    alpn.0.clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wildcard_https_beside_wildcard_a_and_aaaa() {
    let node = tokio::task::spawn_blocking(Node::start).await.unwrap();

    for (zone, v4, v6) in [
        ("quoted", "192.0.2.10", "2001:db8::10"),
        ("plain", "192.0.2.20", "2001:db8::20"),
    ] {
        // Under the wildcard, at one and two labels: the owner is the queried
        // name, not the wildcard, and alpn is h3 then h2 (the quotes are
        // gone) in both spellings.
        for host in ["a", "x.y"] {
            let qname = format!("{host}.{zone}.example.test.");
            let m = dns::query(node.addr, &qname, RecordType::HTTPS, false)
                .await
                .unwrap();
            assert_eq!(https_alpn(&m, &qname), ["h3", "h2"], "{qname}");
            assert!(m.metadata.authoritative, "{qname}");

            // The wildcard's A and AAAA still answer at the same name.
            for (qtype, want) in [(RecordType::A, v4), (RecordType::AAAA, v6)] {
                let m = dns::query(node.addr, &qname, qtype, false).await.unwrap();
                assert_eq!(m.metadata.response_code, ResponseCode::NoError);
                assert_eq!(m.answers.len(), 1, "{qname} {qtype}: {m:?}");
                let rr = &m.answers[0];
                assert_eq!(rr.name.to_ascii(), qname);
                let got = match &rr.data {
                    RData::A(a) => a.0.to_string(),
                    RData::AAAA(a) => a.0.to_string(),
                    other => panic!("{qname} {qtype}: {other:?}"),
                };
                assert_eq!(got, want, "{qname} {qtype}");
            }
        }
    }

    // The wire form: the same bytes for both spellings, alpn h3,h2 being the
    // length-prefixed ids 02 6833 02 6832 under key 1.
    let mut wire = Vec::new();
    for zone in ["quoted", "plain"] {
        let m = dns::query_tcp(
            node.addr,
            &format!("a.{zone}.example.test."),
            RecordType::HTTPS,
        )
        .await
        .unwrap();
        let RData::HTTPS(https) = &m.answers[0].data else {
            panic!("{m:?}");
        };
        let mut b = Vec::new();
        https.0.emit(&mut BinEncoder::new(&mut b)).unwrap();
        wire.push(b);
    }
    assert_eq!(wire[0], wire[1], "quoted and unquoted alpn are the same");
    let tail = [0, 1, 0, 6, 2, b'h', b'3', 2, b'h', b'2'];
    assert!(wire[0].ends_with(&tail), "{:02x?}", wire[0]);

    // The wildcard's parent is an empty non-terminal: NODATA, not
    // synthesized from the wildcard below it.
    let m = dns::query(node.addr, "quoted.example.test.", RecordType::HTTPS, false)
        .await
        .unwrap();
    assert_eq!(m.metadata.response_code, ResponseCode::NoError);
    assert!(m.answers.is_empty(), "{m:?}");
}
