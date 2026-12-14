//! A fake primary name server for secondary zones, and a fake secondary
//! that takes NOTIFYs, both with hickory-proto: DNS code of their own, so
//! that the control plane's transfers are not checked by its own code.
//!
//! [`Primary`] serves one zone on 127.0.0.1 over UDP and TCP: SOA queries,
//! AXFR and IXFR (from the versions it kept, see [`IxfrMode`]), with TSIG
//! when it has a key. Every answer fits one message: test zones are small.
//! [`NotifyListener`] answers NOTIFYs over UDP and keeps what came.

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use hickory_proto::{
    op::{Message, MessageType, OpCode, ResponseCode},
    rr::{Name, RData, Record, RecordType, TSigResponseContext, TSigner, rdata::SOA},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinHandle,
};

use crate::ports::free_port;

/// How the primary answers an IXFR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IxfrMode {
    /// With the changes since the client's serial, if it kept that
    /// version; else the whole zone.
    Incremental,
    /// NOTIMP: a server without IXFR.
    Refuse,
    /// Its current SOA alone, then it closes the connection (RFC 1995 4:
    /// "too large"): the client must fall back to AXFR.
    SoaThenClose,
    /// The SOA of the client's own serial, as if nothing changed, though
    /// its SOA query says otherwise (a server behind a stale replica).
    Stale,
}

/// What the primary serves and how.
struct State {
    zone: Name,
    serial: u32,
    /// Refresh, retry, expire of its SOA.
    timers: (i32, i32, i32),
    records: Vec<Record>,
    /// Earlier versions: (serial, records).
    history: Vec<(u32, Vec<Record>)>,
    key: Option<TSigner>,
    ixfr: IxfrMode,
    /// Answers REFUSED to everything.
    down: bool,
    /// What came: `SOA`, `AXFR` or `IXFR`, with ` signed` when it was.
    log: Vec<String>,
}

/// A fake primary for one zone; stops when dropped.
pub struct Primary {
    addr: SocketAddr,
    state: Arc<Mutex<State>>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Primary {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// `name` as a hickory name; panics if it is none.
pub fn name(s: &str) -> Name {
    Name::from_ascii(s).unwrap_or_else(|e| panic!("{s}: {e}"))
}

/// A record from its presentation form, `owner ttl type rdata`.
pub fn rr(text: &str) -> Record {
    let fields: Vec<&str> = text.splitn(4, ' ').collect();
    let [owner, ttl, rtype, rdata] = fields[..] else {
        panic!("not `owner ttl type rdata`: {text}")
    };
    let rtype: RecordType = rtype.parse().unwrap();
    let rdata = RData::try_from_str(rtype, rdata).unwrap_or_else(|e| panic!("{text}: {e}"));
    Record::from_rdata(name(owner), ttl.parse().unwrap(), rdata)
}

impl Primary {
    /// Serves `zone` (with the trailing dot) at `serial` with `records`
    /// (`owner ttl type rdata`, see [`rr`]); SOA timers refresh 3600, retry
    /// 60, expire 1209600; no key.
    pub async fn start(zone: &str, serial: u32, records: &[&str]) -> Primary {
        let port = free_port();
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let udp = UdpSocket::bind(addr).await.unwrap();
        let tcp = TcpListener::bind(addr).await.unwrap();
        let state = Arc::new(Mutex::new(State {
            zone: name(zone),
            serial,
            timers: (3600, 60, 1_209_600),
            records: records.iter().map(|r| rr(r)).collect(),
            history: Vec::new(),
            key: None,
            ixfr: IxfrMode::Incremental,
            down: false,
            log: Vec::new(),
        }));
        let udp_state = state.clone();
        let udp_task = tokio::spawn(async move {
            let mut buf = vec![0; 65535];
            loop {
                let Ok((n, peer)) = udp.recv_from(&mut buf).await else {
                    return;
                };
                let answers = answer(&udp_state, &buf[..n], false);
                if let Some(a) = answers.and_then(|(a, _)| a.into_iter().next()) {
                    let _ = udp.send_to(&a, peer).await;
                }
            }
        });
        let tcp_state = state.clone();
        let tcp_task = tokio::spawn(async move {
            loop {
                let Ok((conn, _)) = tcp.accept().await else {
                    return;
                };
                let state = tcp_state.clone();
                tokio::spawn(serve_tcp(conn, state));
            }
        });
        Primary {
            addr,
            state,
            tasks: vec![udp_task, tcp_task],
        }
    }

    /// Where it answers, UDP and TCP.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.state.lock().unwrap())
    }

    /// A new version of the zone: `serial` with `records`; the current one
    /// is kept for IXFR.
    pub fn set(&self, serial: u32, records: &[&str]) {
        self.with(|s| {
            let old = std::mem::take(&mut s.records);
            s.history.push((s.serial, old));
            s.serial = serial;
            s.records = records.iter().map(|r| rr(r)).collect();
        });
    }

    /// The SOA timers: refresh, retry, expire.
    pub fn set_timers(&self, refresh: i32, retry: i32, expire: i32) {
        self.with(|s| s.timers = (refresh, retry, expire));
    }

    /// The key every request must be signed with (and answers are);
    /// `None`: requests go unsigned.
    pub fn set_key(&self, key: Option<TSigner>) {
        self.with(|s| s.key = key);
    }

    /// How it answers IXFR.
    pub fn set_ixfr(&self, mode: IxfrMode) {
        self.with(|s| s.ixfr = mode);
    }

    /// Whether it answers REFUSED to everything.
    pub fn set_down(&self, down: bool) {
        self.with(|s| s.down = down);
    }

    /// What came so far (`SOA`, `AXFR`, `IXFR`, with ` signed`), and
    /// forgets it.
    pub fn take_log(&self) -> Vec<String> {
        self.with(|s| std::mem::take(&mut s.log))
    }
}

async fn serve_tcp(mut conn: TcpStream, state: Arc<Mutex<State>>) {
    loop {
        let mut len = [0; 2];
        if conn.read_exact(&mut len).await.is_err() {
            return;
        }
        let mut buf = vec![0; u16::from_be_bytes(len) as usize];
        if conn.read_exact(&mut buf).await.is_err() {
            return;
        }
        let Some((answers, close)) = answer(&state, &buf, true) else {
            return;
        };
        for a in &answers {
            let mut framed = (a.len() as u16).to_be_bytes().to_vec();
            framed.extend_from_slice(a);
            if conn.write_all(&framed).await.is_err() {
                return;
            }
        }
        if close {
            return;
        }
    }
}

/// The SOA record of the zone at `serial`.
fn soa(s: &State, serial: u32) -> Record {
    Record::from_rdata(
        s.zone.clone(),
        300,
        RData::SOA(SOA::new(
            name("ns.primary.example."),
            name("hostmaster.primary.example."),
            serial,
            s.timers.0,
            s.timers.1,
            s.timers.2,
            300,
        )),
    )
}

/// The answers to `request`, and whether to close the connection after
/// them; `None` to drop it.
fn answer(state: &Mutex<State>, request: &[u8], tcp: bool) -> Option<(Vec<Vec<u8>>, bool)> {
    let req = Message::from_vec(request).ok()?;
    if req.metadata.message_type != MessageType::Query {
        return None;
    }
    let mut s = state.lock().unwrap();
    let q = req.queries.first()?.clone();
    let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
    resp.metadata.authoritative = true;
    resp.add_query(q.clone());
    let signed = req.signature.is_some();
    s.log.push(format!(
        "{}{}",
        q.query_type(),
        if signed { " signed" } else { "" }
    ));
    let now = unix_now();
    // The request's MAC, when it verified with our key.
    let mut mac = None;
    if let Some(key) = &s.key {
        match key.verify_message_byte(request, None, true) {
            Ok((m, _, _)) => mac = Some(m),
            Err(_) => {
                resp.metadata.response_code = ResponseCode::NotAuth;
                return Some((vec![resp.to_vec().ok()?], false));
            }
        }
    }
    if s.down {
        resp.metadata.response_code = ResponseCode::Refused;
        return Some((vec![finish(resp, &s, mac.as_deref(), now)?], false));
    }
    if q.name() != &s.zone && q.name().to_lowercase() != s.zone.to_lowercase() {
        resp.metadata.response_code = ResponseCode::NotAuth;
        return Some((vec![finish(resp, &s, mac.as_deref(), now)?], false));
    }
    match q.query_type() {
        RecordType::SOA => {
            resp.add_answer(soa(&s, s.serial));
        }
        RecordType::AXFR if tcp => {
            full(&mut resp, &s);
        }
        RecordType::IXFR if tcp => {
            let theirs = req.authorities.iter().find_map(|r| match &r.data {
                RData::SOA(soa) => Some(soa.serial),
                _ => None,
            });
            match s.ixfr {
                IxfrMode::Refuse => resp.metadata.response_code = ResponseCode::NotImp,
                IxfrMode::SoaThenClose => {
                    resp.add_answer(soa(&s, s.serial));
                    // The SOA, and then nothing: the connection closes.
                    return Some((vec![finish(resp, &s, mac.as_deref(), now)?], true));
                }
                IxfrMode::Stale => {
                    resp.add_answer(soa(&s, theirs.unwrap_or(s.serial)));
                }
                IxfrMode::Incremental => incremental(&mut resp, &s, theirs),
            }
        }
        _ => resp.metadata.response_code = ResponseCode::Refused,
    }
    let one = finish(resp, &s, mac.as_deref(), now)?;
    Some((vec![one], false))
}

/// The whole zone: SOA, records, SOA.
fn full(resp: &mut Message, s: &State) {
    resp.add_answer(soa(s, s.serial));
    for r in &s.records {
        resp.add_answer(r.clone());
    }
    resp.add_answer(soa(s, s.serial));
}

/// The changes from `theirs` to now, or the whole zone when that version
/// is not kept.
fn incremental(resp: &mut Message, s: &State, theirs: Option<u32>) {
    let Some(theirs) = theirs else {
        return full(resp, s);
    };
    if theirs == s.serial {
        resp.add_answer(soa(s, s.serial));
        return;
    }
    let Some(start) = s.history.iter().position(|(serial, _)| *serial == theirs) else {
        return full(resp, s);
    };
    let mut versions: Vec<(u32, &Vec<Record>)> =
        s.history[start..].iter().map(|(n, r)| (*n, r)).collect();
    versions.push((s.serial, &s.records));
    resp.add_answer(soa(s, s.serial));
    for pair in versions.windows(2) {
        let ((from, old), (to, new)) = (pair[0], pair[1]);
        resp.add_answer(soa(s, from));
        for r in old.iter().filter(|r| !new.contains(r)) {
            resp.add_answer(r.clone());
        }
        resp.add_answer(soa(s, to));
        for r in new.iter().filter(|r| !old.contains(r)) {
            resp.add_answer(r.clone());
        }
    }
    resp.add_answer(soa(s, s.serial));
}

/// The answer's bytes, signed over the request's `mac` with the primary's
/// key if it has one.
fn finish(mut resp: Message, s: &State, mac: Option<&[u8]>, now: u64) -> Option<Vec<u8>> {
    if let (Some(key), Some(mac)) = (&s.key, mac) {
        sign(&mut resp, key, mac, now)?;
    }
    resp.to_vec().ok()
}

/// Signs `resp` as the answer to a request whose MAC was `mac`.
fn sign(resp: &mut Message, key: &TSigner, mac: &[u8], now: u64) -> Option<()> {
    let unsigned = resp.to_vec().ok()?;
    let ctx = TSigResponseContext::new(resp.metadata.id, now, key.clone(), mac.to_vec(), None);
    resp.set_signature(ctx.sign(&unsigned).ok()?);
    Some(())
}

/// A NOTIFY a [`NotifyListener`] took.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notified {
    /// The zone, as the question names it (with the trailing dot).
    pub zone: String,
    /// The serial of the SOA in the answer section, if any.
    pub serial: Option<u32>,
    /// Whether it was signed with the listener's key and the MAC checked.
    pub signed: bool,
}

/// A fake secondary: answers NOTIFYs on 127.0.0.1 over UDP (signed with
/// `key` when the NOTIFY was) and keeps them.
pub struct NotifyListener {
    addr: SocketAddr,
    got: Arc<Mutex<Vec<Notified>>>,
    task: JoinHandle<()>,
}

impl Drop for NotifyListener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl NotifyListener {
    /// Listens on a free port; NOTIFYs must verify with `key`.
    pub async fn start(key: TSigner) -> NotifyListener {
        let addr = SocketAddr::from(([127, 0, 0, 1], free_port()));
        let socket = UdpSocket::bind(addr).await.unwrap();
        let got = Arc::new(Mutex::new(Vec::new()));
        let kept = got.clone();
        let task = tokio::spawn(async move {
            let mut buf = vec![0; 65535];
            loop {
                let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                    return;
                };
                let Ok(req) = Message::from_vec(&buf[..n]) else {
                    continue;
                };
                if req.metadata.op_code != OpCode::Notify {
                    continue;
                }
                let mac = key
                    .verify_message_byte(&buf[..n], None, true)
                    .ok()
                    .map(|(m, _, _)| m);
                let zone = req
                    .queries
                    .first()
                    .map(|q| q.name().to_string())
                    .unwrap_or_default();
                let serial = req.answers.iter().find_map(|r| match &r.data {
                    RData::SOA(soa) => Some(soa.serial),
                    _ => None,
                });
                kept.lock().unwrap().push(Notified {
                    zone,
                    serial,
                    signed: mac.is_some(),
                });
                let mut resp = Message::response(req.metadata.id, OpCode::Notify);
                resp.metadata.authoritative = true;
                resp.add_queries(req.queries.clone());
                if let Some(mac) = &mac {
                    let _ = sign(&mut resp, &key, mac, unix_now());
                }
                if let Ok(bytes) = resp.to_vec() {
                    let _ = socket.send_to(&bytes, peer).await;
                }
            }
        });
        NotifyListener { addr, got, task }
    }

    /// Where it listens.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The NOTIFYs so far.
    pub fn got(&self) -> Vec<Notified> {
        self.got.lock().unwrap().clone()
    }

    /// Waits until a NOTIFY for `serial` came, at most `within`.
    pub async fn wait_for(&self, serial: u32, within: Duration) -> Notified {
        let deadline = tokio::time::Instant::now() + within;
        loop {
            if let Some(n) = self.got().into_iter().find(|n| n.serial == Some(serial)) {
                return n;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "no NOTIFY for serial {serial} within {within:?}; got {:?}",
                self.got()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}
