//! The node under abuse from the outside: FORMERR answers that would echo
//! every question (amplification), TCP answers larger than their length
//! prefix, one source holding every TCP slot or every update forward, TSIGs
//! the node can tell are bad, and ALIAS targets whose lookups fail. Only
//! `$MIGGIDNS_NODE_BIN` is needed: the node runs on a zone database of its own,
//! with a fake primary and a fake upstream resolver; no control plane, no
//! Postgres.

use std::{
    fs,
    io::{ErrorKind, Read, Write},
    net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    path::Path,
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use tempfile::TempDir;

const A: u16 = 1;
const SOA: u16 = 6;
const TXT: u16 = 16;
const TSIG: u16 = 250;
const ALIAS: u16 = 65401;
const CLASS_IN: u16 = 1;
const CLASS_ANY: u16 = 255;

const NOERROR: u16 = 0;
const FORMERR: u16 = 1;
const SERVFAIL: u16 = 2;
const REFUSED: u16 = 5;
const NOTAUTH: u16 = 9;
const BADKEY: u16 = 17;

/// The node's per-source TCP connection cap (server.rs).
const MAX_TCP_CONNS_PER_SOURCE: usize = 32;
/// The node's per-source forward cap (engine.rs).
const MAX_FORWARDS_PER_SOURCE: usize = 2;

const TIMEOUT: Duration = Duration::from_secs(2);

// ---------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------

fn put_name(b: &mut Vec<u8>, name: &str) {
    for label in name
        .trim_end_matches('.')
        .split('.')
        .filter(|l| !l.is_empty())
    {
        b.push(label.len() as u8);
        b.extend_from_slice(label.as_bytes());
    }
    b.push(0);
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

fn rcode(b: &[u8]) -> u16 {
    (b[3] & 0xF) as u16
}

/// A query for name and qtype, RD set, with EDNS (4096 bytes) if edns.
fn query(name: &str, qtype: u16, edns: bool) -> Vec<u8> {
    let mut b = vec![0xAB, 0xCD, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, edns as u8];
    put_name(&mut b, name);
    b.extend_from_slice(&qtype.to_be_bytes());
    b.extend_from_slice(&CLASS_IN.to_be_bytes());
    if edns {
        b.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]);
    }
    b
}

/// An update of zone carrying tsigs TSIG records for key (hmac-sha256, a
/// 32-byte MAC that is not a real one: the fakes do not check it).
fn update(zone: &str, key: &str, tsigs: usize) -> Vec<u8> {
    let mut b = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 0, 0, tsigs as u8];
    put_name(&mut b, zone);
    b.extend_from_slice(&SOA.to_be_bytes());
    b.extend_from_slice(&CLASS_IN.to_be_bytes());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for _ in 0..tsigs {
        let mut rd = Vec::new();
        put_name(&mut rd, "hmac-sha256");
        rd.extend_from_slice(&now.to_be_bytes()[2..]);
        rd.extend_from_slice(&300u16.to_be_bytes());
        rd.extend_from_slice(&32u16.to_be_bytes());
        rd.extend_from_slice(&[0xAB; 32]);
        rd.extend_from_slice(&[0x12, 0x34, 0, 0, 0, 0]);
        put_name(&mut b, key);
        b.extend_from_slice(&TSIG.to_be_bytes());
        b.extend_from_slice(&CLASS_ANY.to_be_bytes());
        b.extend_from_slice(&0u32.to_be_bytes());
        b.extend_from_slice(&(rd.len() as u16).to_be_bytes());
        b.extend_from_slice(&rd);
    }
    b
}

/// The end of the question section and the TSIG error of the last
/// additional record if it is a TSIG; a minimal reader for what the tests
/// look at.
fn tsig_error(m: &[u8]) -> Option<u16> {
    fn skip_name(m: &[u8], mut at: usize) -> usize {
        loop {
            let l = m[at];
            if l & 0xC0 == 0xC0 {
                return at + 2;
            }
            at += 1 + l as usize;
            if l == 0 {
                return at;
            }
        }
    }
    let mut at = 12;
    for _ in 0..u16_at(m, 4) {
        at = skip_name(m, at) + 4;
    }
    let rrs = u16_at(m, 6) as usize + u16_at(m, 8) as usize + u16_at(m, 10) as usize;
    let mut last = None;
    for _ in 0..rrs {
        let o = skip_name(m, at);
        let len = u16_at(m, o + 8) as usize;
        last = Some((u16_at(m, o), o + 10, len));
        at = o + 10 + len;
    }
    let (t, rd, len) = last?;
    if t != TSIG {
        return None;
    }
    // algorithm name, time (6), fudge (2), MAC size (2) and MAC, original
    // id (2), then the error.
    let o = skip_name(m, rd);
    let mac = u16_at(m, o + 8) as usize;
    let e = o + 10 + mac + 2;
    (e + 2 <= rd + len).then(|| u16_at(m, e))
}

fn udp_from(source: &str, addr: SocketAddr, msg: &[u8], timeout: Duration) -> Option<Vec<u8>> {
    let s = UdpSocket::bind((source, 0)).unwrap();
    s.connect(addr).unwrap();
    s.set_read_timeout(Some(timeout)).unwrap();
    s.send(msg).unwrap();
    let mut buf = vec![0; 65535];
    let n = s.recv(&mut buf).ok()?;
    buf.truncate(n);
    Some(buf)
}

fn udp(addr: SocketAddr, msg: &[u8]) -> Option<Vec<u8>> {
    udp_from("127.0.0.1", addr, msg, TIMEOUT)
}

/// A TCP connection to addr from source.
fn connect_from(source: &str, addr: SocketAddr) -> TcpStream {
    let ip: IpAddr = source.parse().unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let c = rt.block_on(async {
        let s = tokio::net::TcpSocket::new_v4().unwrap();
        s.bind(SocketAddr::new(ip, 0)).unwrap();
        tokio::time::timeout(TIMEOUT, s.connect(addr))
            .await
            .expect("connect in time")
            .unwrap()
            .into_std()
            .unwrap()
    });
    c.set_nonblocking(false).unwrap();
    c.set_read_timeout(Some(TIMEOUT)).unwrap();
    c.set_write_timeout(Some(TIMEOUT)).unwrap();
    c
}

/// Sends msg on c and reads one framed answer: its length prefix and the
/// bytes that came, which must be as many.
fn tcp_exchange(c: &mut TcpStream, msg: &[u8]) -> Option<Vec<u8>> {
    let mut frame = (msg.len() as u16).to_be_bytes().to_vec();
    frame.extend_from_slice(msg);
    c.write_all(&frame).ok()?;
    let mut len = [0; 2];
    c.read_exact(&mut len).ok()?;
    let mut buf = vec![0; u16::from_be_bytes(len) as usize];
    c.read_exact(&mut buf).ok()?;
    Some(buf)
}

// ---------------------------------------------------------------------------
// The node and its fakes
// ---------------------------------------------------------------------------

/// Stands in for the control plane's update listener: answers every update
/// after delay, NOTAUTH with TSIG error BADKEY if badkey, else NOERROR;
/// counts what arrives.
fn start_primary(delay: Duration, badkey: bool) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { return };
            let seen = seen.clone();
            thread::spawn(move || {
                let mut len = [0; 2];
                if conn.read_exact(&mut len).is_err() {
                    return;
                }
                let mut req = vec![0; u16::from_be_bytes(len) as usize];
                if conn.read_exact(&mut req).is_err() {
                    return;
                }
                seen.fetch_add(1, Ordering::SeqCst);
                thread::sleep(delay);
                let mut b = req[..2].to_vec();
                let rc = if badkey { NOTAUTH } else { NOERROR };
                b.extend_from_slice(&(0xA800 | rc).to_be_bytes());
                b.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, badkey as u8]);
                if badkey {
                    put_name(&mut b, "k-unknown.tsig.miggidns");
                    let mut rd = Vec::new();
                    put_name(&mut rd, "hmac-sha256");
                    rd.extend_from_slice(&[0; 8]);
                    rd.extend_from_slice(&[0, 0]);
                    rd.extend_from_slice(&req[..2]);
                    rd.extend_from_slice(&BADKEY.to_be_bytes());
                    rd.extend_from_slice(&[0, 0]);
                    b.extend_from_slice(&TSIG.to_be_bytes());
                    b.extend_from_slice(&CLASS_ANY.to_be_bytes());
                    b.extend_from_slice(&0u32.to_be_bytes());
                    b.extend_from_slice(&(rd.len() as u16).to_be_bytes());
                    b.extend_from_slice(&rd);
                }
                let mut frame = (b.len() as u16).to_be_bytes().to_vec();
                frame.extend_from_slice(&b);
                let _ = conn.write_all(&frame);
            });
        }
    });
    (addr, count)
}

/// An upstream resolver that answers SERVFAIL to everything; counts.
fn start_upstream() -> (SocketAddr, Arc<AtomicUsize>) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    thread::spawn(move || {
        let mut buf = [0; 4096];
        loop {
            let Ok((n, peer)) = socket.recv_from(&mut buf) else {
                return;
            };
            seen.fetch_add(1, Ordering::SeqCst);
            let mut b = buf[..n].to_vec();
            b[2] |= 0x80;
            b[3] = (b[3] & 0xF0) | SERVFAIL as u8;
            let _ = socket.send_to(&b, peer);
        }
    });
    (addr, count)
}

/// The node on example.com: www A, an RRset too large for one TCP message
/// (big TXT) and an ALIAS to a name the upstream fails for.
struct Node {
    addr: SocketAddr,
    child: Child,
    dir: TempDir,
}

impl Node {
    fn start(primary: SocketAddr, upstream: SocketAddr) -> Node {
        let bin = match std::env::var("MIGGIDNS_NODE_BIN") {
            Ok(b) if !b.is_empty() => b,
            _ => panic!("$MIGGIDNS_NODE_BIN is not set: path of the node binary under test"),
        };
        let dir = tempfile::Builder::new()
            .prefix("miggidns-hardening-")
            .tempdir()
            .unwrap();
        let db = dir.path().join("dns.db");
        create_db(&db);
        let addr = SocketAddr::from(([127, 0, 0, 1], miggidns_e2e::free_port()));
        let conf = dir.path().join("miggidns.toml");
        fs::write(
            &conf,
            format!(
                "id = \"ns-hardening\"\nlisten = [\"{addr}\"]\ndb = {db:?}\n\
                 alias_resolver = [\"{upstream}\"]\nupdate_forward = \"{primary}\"\n\
                 state = {:?}\nlog_level = \"warn\"\n",
                dir.path().join("state").join("state.json"),
            ),
        )
        .unwrap();
        let log = fs::File::create(dir.path().join("node.log")).unwrap();
        let child = Command::new(&bin)
            .args(["start", "--config"])
            .arg(&conf)
            .env_clear()
            .env("MIGGIDNS_THREADS", "2")
            .stdout(log)
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("run {bin}: {e}"));
        let mut node = Node { addr, child, dir };
        node.wait_serving();
        node
    }

    fn wait_serving(&mut self) {
        let probe = query("example.com", SOA, false);
        for _ in 0..100 {
            if udp_from("127.0.0.1", self.addr, &probe, Duration::from_millis(200)).is_some() {
                return;
            }
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!("the node exited: {status}");
            }
            thread::sleep(Duration::from_millis(50));
        }
        panic!("the node does not answer on {}", self.addr);
    }

    /// Lines of the node's log containing what.
    fn log_lines(&self, what: &str) -> usize {
        fs::read_to_string(self.dir.path().join("node.log"))
            .unwrap_or_default()
            .lines()
            .filter(|l| l.contains(what))
            .count()
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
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
        "INSERT INTO zones (name, serial) VALUES ('example.com', 1)",
        [],
    )
    .unwrap();
    let mut rows: Vec<(String, u16, String)> = vec![
        ("www".into(), A, "192.0.2.1".into()),
        ("alias".into(), ALIAS, "broken.example.net".into()),
    ];
    for i in 0..1500 {
        rows.push(("big".into(), TXT, format!("{i:05}{}", "t".repeat(55))));
    }
    for (i, (name, rtype, data)) in rows.iter().enumerate() {
        tx.execute(
            "INSERT INTO records (id, name, zone_name, type, data, ttl) VALUES (?1, ?2, \
             'example.com', ?3, ?4, 300)",
            (format!("r{i:05}"), name, rtype, data),
        )
        .unwrap();
    }
    tx.commit().unwrap();
}

fn node() -> (Node, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let (primary, forwarded) = start_primary(Duration::ZERO, false);
    let (upstream, lookups) = start_upstream();
    (Node::start(primary, upstream), forwarded, lookups)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// A query with many questions is answered FORMERR with the first
/// question only, as small as the query's first question, and fast even
/// when it fills a whole TCP message.
#[test]
fn formerr_echoes_one_question() {
    let (node, ..) = node();
    let mut q = query("www.example.com", A, false);
    let one = q.len();
    let n: u16 = 150;
    q[4..6].copy_from_slice(&n.to_be_bytes());
    for i in 1..n {
        // Each a pointer into the first name at another label.
        let at = [12u8, 16, 24][i as usize % 3];
        q.extend_from_slice(&[0xC0, at, 0, 1, 0, 1]);
    }
    let r = udp(node.addr, &q).expect("an answer");
    assert_eq!(rcode(&r), FORMERR);
    assert_eq!(u16_at(&r, 4), 1, "one question");
    assert_eq!(r.len(), one, "header and the first question");

    // A whole TCP message of questions.
    let n: u16 = 10_900;
    q.truncate(one);
    q[4..6].copy_from_slice(&n.to_be_bytes());
    for _ in 1..n {
        q.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1]);
    }
    let mut c = connect_from("127.0.0.1", node.addr);
    let started = Instant::now();
    let r = tcp_exchange(&mut c, &q).expect("an answer");
    let took = started.elapsed();
    assert_eq!(rcode(&r), FORMERR);
    assert_eq!(r.len(), one);
    assert!(took < Duration::from_millis(500), "took {took:?}");
}

/// An RRset larger than a TCP message is cut to what fits, with TC;
/// the length prefix says what comes, and the connection still works.
#[test]
fn tcp_answer_within_its_length() {
    let (node, ..) = node();
    let mut c = connect_from("127.0.0.1", node.addr);
    let r = tcp_exchange(&mut c, &query("big.example.com", TXT, true)).expect("a whole answer");
    assert_eq!(rcode(&r), NOERROR);
    assert_ne!(r[2] & 0x02, 0, "TC");
    assert!(u16_at(&r, 6) > 500, "as many as fit: {}", u16_at(&r, 6));
    let r = tcp_exchange(&mut c, &query("www.example.com", A, false))
        .expect("the connection still in step");
    assert_eq!((rcode(&r), u16_at(&r, 6)), (NOERROR, 1));
}

/// One source gets MAX_TCP_CONNS_PER_SOURCE connections; more are
/// closed at once, while another source still gets its own.
#[test]
fn tcp_connections_per_source() {
    let (node, ..) = node();
    let conns: Vec<TcpStream> = (0..MAX_TCP_CONNS_PER_SOURCE + 8)
        .map(|_| connect_from("127.0.0.1", node.addr))
        .collect();
    // Well within the node's 2 s for a first query, after which it closes
    // silent connections itself.
    thread::sleep(Duration::from_millis(300));
    let mut open = 0;
    for mut c in conns.iter() {
        c.set_nonblocking(true).unwrap();
        let mut b = [0; 1];
        match c.read(&mut b) {
            Err(e) if e.kind() == ErrorKind::WouldBlock => open += 1,
            // EOF or reset: closed.
            _ => {}
        }
    }
    assert_eq!(open, MAX_TCP_CONNS_PER_SOURCE, "connections left open");
    let mut other = connect_from("127.0.0.2", node.addr);
    let r = tcp_exchange(&mut other, &query("www.example.com", A, false))
        .expect("another source is served");
    assert_eq!(rcode(&r), NOERROR);
    drop(conns);
}

/// One source gets MAX_FORWARDS_PER_SOURCE updates forwarded at once;
/// one more is refused at once, while another source's goes through.
#[test]
fn forwards_per_source() {
    let (primary, forwarded) = start_primary(Duration::from_millis(1500), false);
    let (upstream, _) = start_upstream();
    let node = Node::start(primary, upstream);
    let msg = update("example.com", "k-test.tsig.miggidns", 1);
    let addr = node.addr;
    let slow: Vec<_> = (0..MAX_FORWARDS_PER_SOURCE)
        .map(|_| {
            let msg = msg.clone();
            thread::spawn(move || udp_from("127.0.0.1", addr, &msg, Duration::from_secs(4)))
        })
        .collect();
    thread::sleep(Duration::from_millis(300));
    let started = Instant::now();
    let r = udp_from("127.0.0.1", addr, &msg, Duration::from_secs(4)).expect("an answer");
    assert_eq!(rcode(&r), REFUSED, "one too many from this source");
    assert!(started.elapsed() < Duration::from_millis(1000));
    let r = udp_from("127.0.0.2", addr, &msg, Duration::from_secs(4)).expect("an answer");
    assert_eq!(rcode(&r), NOERROR, "another source is forwarded");
    for t in slow {
        let r = t.join().unwrap().expect("an answer");
        assert_eq!(rcode(&r), NOERROR);
    }
    assert_eq!(
        forwarded.load(Ordering::SeqCst),
        MAX_FORWARDS_PER_SOURCE + 1
    );
}

/// After the primary answers BADKEY for a key, the node answers that
/// itself instead of forwarding every update signed with it.
#[test]
fn badkey_remembered() {
    let (primary, forwarded) = start_primary(Duration::ZERO, true);
    let (upstream, _) = start_upstream();
    let node = Node::start(primary, upstream);
    let msg = update("example.com", "k-unknown.tsig.miggidns", 1);
    for _ in 0..10 {
        let r = udp(node.addr, &msg).expect("an answer");
        assert_eq!(rcode(&r), NOTAUTH);
        assert_eq!(tsig_error(&r), Some(BADKEY));
    }
    assert_eq!(forwarded.load(Ordering::SeqCst), 1, "forwarded once");
}

/// An update with two TSIG records is FORMERR, not forwarded.
#[test]
fn two_tsigs_formerr() {
    let (node, forwarded, _) = node();
    let r = udp(node.addr, &update("example.com", "k-test.tsig.miggidns", 2)).expect("an answer");
    assert_eq!(rcode(&r), FORMERR);
    let r = udp(node.addr, &update("example.com", "k-test.tsig.miggidns", 1)).expect("an answer");
    assert_eq!(rcode(&r), NOERROR, "one TSIG is forwarded");
    assert_eq!(forwarded.load(Ordering::SeqCst), 1);
}

/// A failing ALIAS target is looked up once, not per query, and
/// logged a few times, not per query.
#[test]
fn alias_failures_cached_and_logged_rarely() {
    let (node, _, lookups) = node();
    for _ in 0..40 {
        let r = udp(node.addr, &query("alias.example.com", A, false)).expect("an answer");
        assert_eq!(rcode(&r), SERVFAIL);
    }
    assert_eq!(lookups.load(Ordering::SeqCst), 1, "upstream lookups");
    let logged = node.log_lines("ALIAS lookup failed");
    assert!((1..=5).contains(&logged), "{logged} log lines");
}
