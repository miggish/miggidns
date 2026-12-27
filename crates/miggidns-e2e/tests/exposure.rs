//! The control plane's HTTP and gRPC ports under abuse from the outside:
//! connections that send half a request or nothing at all, more connections
//! than it takes, from one source or from all, and gRPC calls announcing
//! huge messages without a client certificate, or reports with very many
//! zones with one. None of these connections
//! may stay open for good: some thousand of them would use up the process's
//! file descriptors (API, gRPC and update listener alike). The control plane's
//! own ports only. The gRPC tests use `openssl s_client` as a TLS client.

use std::time::{Duration, Instant};

use miggidns_api::types::{NewSetupKey, NewZone, StatsRange};
use miggidns_e2e::{ControlPlane, Instance, Node, Options, TestDb};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

/// Connections one source may hold (`--http-max-connections-per-ip`, off
/// by default).
const PER_IP: usize = 64;

/// A control plane with short timeouts unless `extra` sets them: half a
/// request header for 1 s, an idle connection for 3 s.
async fn start(db: &TestDb, extra: &[&str]) -> ControlPlane {
    let mut extra_args: Vec<String> = ["--http-header-timeout=1s", "--http-idle-timeout=3s"]
        .into_iter()
        .filter(|d| {
            let flag = d.split('=').next().unwrap();
            !extra.iter().any(|a| a.starts_with(flag))
        })
        .map(String::from)
        .collect();
    extra_args.extend(extra.iter().map(|a| a.to_string()));
    ControlPlane::start_with(
        db,
        Options {
            extra_args,
            ..Default::default()
        },
    )
    .await
}

/// The port of the control plane's HTTP API.
fn http_port(cp: &ControlPlane) -> u16 {
    let url = cp.root_url();
    url.rsplit(':').next().unwrap().parse().unwrap()
}

async fn connect(port: u16) -> TcpStream {
    TcpStream::connect(("127.0.0.1", port)).await.unwrap()
}

/// Whether the control plane closes `stream` within `wait` (it is read
/// from; anything it sends is skipped).
async fn closed_within(stream: &mut TcpStream, wait: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + wait;
    let mut buf = [0u8; 4096];
    loop {
        match tokio::time::timeout_at(deadline, stream.read(&mut buf)).await {
            Err(_) => return false,
            Ok(Ok(0) | Err(_)) => return true,
            Ok(Ok(_)) => {}
        }
    }
}

const HEALTHZ: &[u8] = b"GET /healthz HTTP/1.1\r\nHost: cp\r\n\r\n";

/// Status of `GET /healthz` over `stream`, which stays open.
async fn healthz_on(stream: &mut TcpStream) -> Option<u16> {
    stream.write_all(HEALTHZ).await.ok()?;
    read_status(stream).await
}

/// Status of the answer to the request sent on `stream`.
async fn read_status(stream: &mut TcpStream) -> Option<u16> {
    let mut answer = Vec::new();
    let mut buf = [0u8; 4096];
    // The answer is small: read until its JSON body has ended.
    while !answer.ends_with(b"}") {
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            return None;
        }
        answer.extend_from_slice(&buf[..n]);
    }
    let text = String::from_utf8_lossy(&answer);
    text.split(' ').nth(1)?.parse().ok()
}

/// Status of `GET /healthz` on a new connection; `None` when it is closed
/// without an answer.
async fn healthz(port: u16) -> Option<u16> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.ok()?;
    healthz_on(&mut stream).await
}

/// Half a request header, or one sent a byte at a time, is cut off after
/// the header timeout: it does not hold a connection for good.
#[tokio::test]
async fn slow_headers_are_cut_off() {
    let db = TestDb::new().await;
    let cp = start(&db, &[]).await;
    let port = http_port(&cp);

    let mut half = connect(port).await;
    half.write_all(b"GET /healthz HTTP/1.1\r\nHost: cp\r\n")
        .await
        .unwrap();
    assert!(
        closed_within(&mut half, Duration::from_secs(3)).await,
        "half a header still open after 3 s"
    );

    // A byte every 200 ms is activity, but the header is not done in time.
    let mut slow = connect(port).await;
    let started = Instant::now();
    let request = b"GET /healthz HTTP/1.1\r\nHost: cp\r\nX-Slow: aaaaaaaaaaaaaaaaaaaaaaaa\r\n\r\n";
    let mut cut = false;
    for byte in request {
        if slow.write_all(&[*byte]).await.is_err() {
            cut = true;
            break;
        }
        if closed_within(&mut slow, Duration::from_millis(200)).await {
            cut = true;
            break;
        }
    }
    assert!(cut, "a header sent over 10 s was answered");
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "cut off only after {:?}",
        started.elapsed()
    );

    assert_eq!(healthz(port).await, Some(200));
}

/// A request body that stops, or comes a byte at a time, is given up after
/// the body timeout: neither its handler nor its connection is held for
/// good. One that takes its time but arrives is answered.
#[tokio::test]
async fn slow_bodies_are_cut_off() {
    let db = TestDb::new().await;
    let cp = start(&db, &["--http-body-timeout=2s"]).await;
    let port = http_port(&cp);
    let instance = Instance::set_up(&cp).await;
    let body = format!(r#"{{"name":"slow.example"{}}}"#, " ".repeat(100));
    let header = format!(
        "POST /accounts/{}/zones HTTP/1.1\r\nHost: cp\r\nAuthorization: Bearer {}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        instance.account.id,
        instance.admin.token,
        body.len()
    );

    let mut stopped = connect(port).await;
    stopped.write_all(header.as_bytes()).await.unwrap();
    stopped.write_all(&body.as_bytes()[..10]).await.unwrap();
    let mut trickled = connect(port).await;
    trickled.write_all(header.as_bytes()).await.unwrap();
    let (mut answer, mut feed) = trickled.into_split();
    let bytes = body.clone().into_bytes();
    let feeder = tokio::spawn(async move {
        // 10 s for all of it.
        for byte in bytes {
            if feed.write_all(&[byte]).await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
    });
    let started = Instant::now();
    let mut buf = [0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(5), answer.read(&mut buf))
        .await
        .expect("no answer to a trickled body")
        .unwrap();
    let text = String::from_utf8_lossy(&buf[..n]);
    assert!(text.starts_with("HTTP/1.1 408 "), "{text}");
    assert!(started.elapsed() >= Duration::from_millis(1500));
    assert_eq!(read_status(&mut stopped).await, Some(408));
    assert!(
        closed_within(&mut stopped, Duration::from_secs(4)).await,
        "a connection with half a body still open"
    );
    feeder.abort();

    let mut late = connect(port).await;
    late.write_all(header.as_bytes()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    late.write_all(body.as_bytes()).await.unwrap();
    assert_eq!(read_status(&mut late).await, Some(201));
}

/// A connection that never sends a byte is closed after the header timeout
/// (its first request is late); one that sends nothing after an answer
/// after the (longer) idle timeout.
#[tokio::test]
async fn idle_connections_are_closed() {
    let db = TestDb::new().await;
    let cp = start(&db, &[]).await;
    let port = http_port(&cp);

    let mut silent = connect(port).await;
    let mut kept = connect(port).await;
    assert_eq!(healthz_on(&mut kept).await, Some(200));
    let started = Instant::now();
    assert!(
        closed_within(&mut silent, Duration::from_millis(1900)).await,
        "a silent connection still open after the header timeout"
    );
    // Longer than the header timeout: the kept-alive one is still open.
    let left = Duration::from_millis(1800).saturating_sub(started.elapsed());
    assert!(!closed_within(&mut kept, left).await);
    // And reusable.
    assert_eq!(healthz_on(&mut kept).await, Some(200));
    // Closed after the idle timeout (3 s).
    assert!(
        closed_within(&mut kept, Duration::from_secs(4)).await,
        "an idle kept-alive connection still open"
    );
}

/// The HTTP/2 preface sent a byte at a time is no way around the header
/// timeout: the connection counts as HTTP/2 only once all of it is in.
/// A first read of "P" alone does not switch the header timeout off.
#[tokio::test]
async fn slow_h2_prefaces_are_cut_off() {
    let db = TestDb::new().await;
    let cp = start(&db, &[]).await;
    let mut stream = connect(http_port(&cp)).await;
    let started = Instant::now();
    let mut cut = false;
    for byte in h2_preface() {
        if stream.write_all(&[byte]).await.is_err()
            || closed_within(&mut stream, Duration::from_millis(200)).await
        {
            cut = true;
            break;
        }
    }
    assert!(cut, "a preface sent over 5 s was taken");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "cut off only after {:?}",
        started.elapsed()
    );
}

/// HTTP/2 without TLS (prior knowledge): its control frames are no request
/// header, so the header timeout does not cut it; it answers after longer
/// than that.
#[tokio::test]
async fn h2c_connections_are_not_cut_by_the_header_timeout() {
    let db = TestDb::new().await;
    let cp = start(&db, &[]).await;
    let mut stream = connect(http_port(&cp)).await;
    stream.write_all(&h2_preface()).await.unwrap();
    // Pings for 2 s, twice the header timeout.
    for i in 0..5u64 {
        tokio::time::sleep(Duration::from_millis(400)).await;
        if stream
            .write_all(&frame(PING, 0, 0, &i.to_be_bytes()))
            .await
            .is_err()
        {
            panic!("closed after {i} pings");
        }
    }
    let mut block = Vec::new();
    for (name, value) in [
        (":method", "GET"),
        (":scheme", "http"),
        (":path", "/healthz"),
        (":authority", "cp"),
    ] {
        push_literal(&mut block, name, value);
    }
    stream
        .write_all(&frame(HEADERS, END_HEADERS | END_STREAM, 1, &block))
        .await
        .unwrap();
    let mut buf = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        match read_frame(&mut stream, &mut buf, deadline).await {
            Some(Some((HEADERS, _, 1))) => break,
            Some(Some(_)) => {}
            Some(None) => panic!("the h2c connection was closed"),
            None => panic!("no answer on the h2c connection"),
        }
    }
}

/// One source gets so many connections at once; the next ones are closed
/// right away. The control plane answers again once they are gone.
#[tokio::test]
async fn connections_per_source_are_capped() {
    let db = TestDb::new().await;
    let per_ip = format!("--http-max-connections-per-ip={PER_IP}");
    let cp = start(&db, &[&per_ip]).await;
    let port = http_port(&cp);

    let mut held = Vec::new();
    for _ in 0..PER_IP + 6 {
        held.push(connect(port).await);
    }
    // Well within the idle timeout: the extras are closed by now, the rest
    // not yet.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut closed = 0;
    for stream in &mut held {
        if closed_within(stream, Duration::from_millis(5)).await {
            closed += 1;
        }
    }
    assert_eq!(closed, 6, "connections beyond {PER_IP} closed");
    // The source holds all it may: a new one is closed unanswered.
    assert_eq!(healthz(port).await, None);

    // The idle ones time out (3 s); then it answers again.
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        if healthz(port).await == Some(200) {
            break;
        }
        assert!(Instant::now() < deadline, "/healthz did not answer again");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// All sources together get `--http-max-connections`; the next one waits
/// (in the kernel's queue, without a file of the process) until one of
/// them is gone, and is answered then.
#[tokio::test]
async fn connections_are_capped() {
    let db = TestDb::new().await;
    // Held connections that send nothing outlive the test's 1 s wait.
    let cp = start(
        &db,
        &["--http-max-connections=5", "--http-header-timeout=10s"],
    )
    .await;
    let port = http_port(&cp);

    // The start's own checks may still hold one: wait until they are gone.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut held = Vec::new();
    for _ in 0..5 {
        held.push(connect(port).await);
    }
    for stream in &mut held {
        assert!(!closed_within(stream, Duration::from_millis(100)).await);
    }
    let mut extra = connect(port).await;
    extra.write_all(HEALTHZ).await.unwrap();
    let mut buf = [0u8; 1];
    let early = tokio::time::timeout(Duration::from_secs(1), extra.peek(&mut buf)).await;
    assert!(
        early.is_err(),
        "answered or closed beyond the cap: {early:?}"
    );
    drop(held.pop());
    assert_eq!(read_status(&mut extra).await, Some(200));
}

/// The port of the control plane's gRPC endpoint.
fn grpc_port(cp: &ControlPlane) -> u16 {
    cp.grpc_url().rsplit(':').next().unwrap().parse().unwrap()
}

/// An HTTP/2 frame.
fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut f = (payload.len() as u32).to_be_bytes()[1..].to_vec();
    f.extend_from_slice(&[kind, flags]);
    f.extend_from_slice(&stream.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const RST_STREAM: u8 = 3;
const SETTINGS: u8 = 4;
const PING: u8 = 6;
const END_STREAM: u8 = 1;
const ACK: u8 = 1;
const END_HEADERS: u8 = 4;

/// The client preface and empty settings.
fn h2_preface() -> Vec<u8> {
    let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    out.extend(frame(SETTINGS, 0, 0, &[]));
    out
}

/// A header field as a literal without indexing, new name, no Huffman.
fn push_literal(block: &mut Vec<u8>, name: &str, value: &str) {
    block.push(0);
    block.push(name.len() as u8);
    block.extend_from_slice(name.as_bytes());
    block.push(value.len() as u8);
    block.extend_from_slice(value.as_bytes());
}

/// The next frame (kind, flags, stream) from `r`, with `buf` holding what
/// came after the last one; `None` when `deadline` passes, `Some(None)`
/// when the connection is closed.
async fn read_frame<R: AsyncRead + Unpin>(
    r: &mut R,
    buf: &mut Vec<u8>,
    deadline: tokio::time::Instant,
) -> Option<Option<(u8, u8, u32)>> {
    loop {
        if buf.len() >= 9 {
            let len = u32::from_be_bytes([0, buf[0], buf[1], buf[2]]) as usize;
            if buf.len() >= 9 + len {
                let (kind, flags) = (buf[3], buf[4]);
                let stream = u32::from_be_bytes(buf[5..9].try_into().unwrap()) & !(1 << 31);
                buf.drain(..9 + len);
                return Some(Some((kind, flags, stream)));
            }
        }
        let mut chunk = [0u8; 16384];
        match tokio::time::timeout_at(deadline, r.read(&mut chunk)).await {
            Err(_) => return None,
            Ok(Ok(0) | Err(_)) => return Some(None),
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

/// The header block of a gRPC call of `method`, as literals (no HPACK
/// table, no Huffman).
fn grpc_headers(method: &str) -> Vec<u8> {
    let mut block = Vec::new();
    let path = format!("/dns.ControlPlaneService/{method}");
    for (name, value) in [
        (":method", "POST"),
        (":scheme", "https"),
        (":path", path.as_str()),
        (":authority", "127.0.0.1"),
        ("content-type", "application/grpc"),
        ("te", "trailers"),
    ] {
        push_literal(&mut block, name, value);
    }
    block
}

/// A TLS client (`openssl s_client`): what is written to it goes over the
/// connection, what comes back is read from it.
struct TlsClient {
    child: tokio::process::Child,
    stdin: tokio::process::ChildStdin,
    stdout: tokio::process::ChildStdout,
    buf: Vec<u8>,
}

impl TlsClient {
    /// Without a certificate.
    async fn connect(port: u16) -> TlsClient {
        TlsClient::connect_with(port, &[]).await
    }

    /// With more arguments for `openssl s_client`.
    async fn connect_with(port: u16, args: &[&std::ffi::OsStr]) -> TlsClient {
        let mut child = tokio::process::Command::new("openssl")
            .args(["s_client", "-quiet", "-alpn", "h2", "-connect"])
            .arg(format!("127.0.0.1:{port}"))
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .expect("the gRPC tests need openssl (s_client) on the PATH");
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        TlsClient {
            child,
            stdin,
            stdout,
            buf: Vec::new(),
        }
    }

    async fn send(&mut self, bytes: &[u8]) {
        self.stdin.write_all(bytes).await.unwrap();
        self.stdin.flush().await.unwrap();
    }

    /// The next frame (kind, flags, stream) within `wait`; `None` when the
    /// time is up, `Some(None)` when the connection is closed.
    async fn frame(&mut self, wait: Duration) -> Option<Option<(u8, u8, u32)>> {
        let deadline = tokio::time::Instant::now() + wait;
        read_frame(&mut self.stdout, &mut self.buf, deadline).await
    }

    /// Whether the server's settings come within `wait`: the TLS handshake
    /// is done and the gRPC server took the connection.
    async fn served_within(&mut self, wait: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match self.frame(left).await {
                Some(Some((SETTINGS, _, _))) => return true,
                Some(Some(_)) => {}
                _ => return false,
            }
        }
    }

    /// Whether the connection is closed within `wait`.
    async fn closed_within(&mut self, wait: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match self.frame(left).await {
                None => return false,
                Some(None) => return true,
                Some(Some(_)) => {}
            }
        }
    }
}

impl Drop for TlsClient {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

/// A Register call announcing a 10 MB message is refused at once, before
/// any of it is taken: requests are small, and the limit is per method.
/// No stream gets 10 MB reserved for it.
#[tokio::test]
async fn big_grpc_requests_are_refused() {
    let db = TestDb::new().await;
    let cp = start(&db, &[]).await;
    let mut client = TlsClient::connect(grpc_port(&cp)).await;
    let mut out = h2_preface();
    out.extend(frame(HEADERS, END_HEADERS, 1, &grpc_headers("Register")));
    // The gRPC prefix alone: not compressed, 10,000,000 bytes to come.
    let mut prefix = vec![0];
    prefix.extend_from_slice(&10_000_000u32.to_be_bytes());
    out.extend(frame(DATA, 0, 1, &prefix));
    client.send(&out).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match client.frame(left).await {
            Some(Some((HEADERS, flags, 1))) if flags & END_STREAM != 0 => break,
            Some(Some((RST_STREAM, _, 1))) => break,
            Some(Some(_)) => {}
            Some(None) => panic!("connection closed instead of the call refused"),
            None => panic!("the call was not refused: the server waits for 10 MB"),
        }
    }
}

/// A protobuf field of bytes.
fn push_bytes(out: &mut Vec<u8>, field: u8, bytes: &[u8]) {
    out.push(field << 3 | 2);
    push_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn push_varint(out: &mut Vec<u8>, mut n: u64) {
    while n >= 0x80 {
        out.push(n as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

/// A node's report with more zones than a statement takes parameters
/// (65535) is stored.
#[tokio::test(flavor = "multi_thread")]
async fn a_stats_report_with_very_many_zones_is_stored() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let (client, account) = (&instance.admin.client, &instance.account.id);
    let zone = NewZone {
        name: "example.com".into(),
    };
    client.create_zone(account, &zone).await.unwrap();
    let key = NewSetupKey {
        name: "e2e".into(),
        ..NewSetupKey::default()
    };
    let key = client.create_setup_key(account, &key).await.unwrap();
    let node = Node::new();
    node.register(&key.join_token, "rs1");

    // A StatsReport (dns.proto) of the last minute.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut bucket = vec![1 << 3];
    push_varint(&mut bucket, now / 60 * 60 - 60);
    for i in 0..70_000 {
        let mut zone = Vec::new();
        push_bytes(&mut zone, 1, format!("{i:x}").as_bytes());
        push_bytes(&mut bucket, 2, &zone);
    }
    let mut zone = Vec::new();
    push_bytes(&mut zone, 1, b"example.com");
    // 7 queries, all answered.
    zone.extend([2 << 3, 7, 3 << 3, 7]);
    push_bytes(&mut bucket, 2, &zone);
    let mut report = Vec::new();
    push_bytes(&mut report, 1, node.id().as_bytes());
    push_bytes(&mut report, 2, &bucket);

    let mut message = vec![0];
    message.extend_from_slice(&(report.len() as u32).to_be_bytes());
    message.extend(report);
    let identity = node.dir().join("identity.pem");
    let identity = identity.as_os_str();
    let mut client_h2 = TlsClient::connect_with(
        grpc_port(&cp),
        &["-cert".as_ref(), identity, "-key".as_ref(), identity],
    )
    .await;
    client_h2.send(&h2_preface()).await;
    assert!(client_h2.served_within(Duration::from_secs(5)).await);
    // The server's window of 1 MiB counts once its settings are acknowledged.
    let mut out = frame(SETTINGS, ACK, 0, &[]);
    out.extend(frame(HEADERS, END_HEADERS, 1, &grpc_headers("ReportStats")));
    // In frames of the default size.
    let mut parts = message.chunks(16_384).peekable();
    while let Some(part) = parts.next() {
        let flags = if parts.peek().is_none() {
            END_STREAM
        } else {
            0
        };
        out.extend(frame(DATA, flags, 1, part));
    }
    client_h2.send(&out).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match client_h2.frame(left).await {
            Some(Some((HEADERS, flags, 1))) if flags & END_STREAM != 0 => break,
            Some(Some((kind, ..))) => assert_ne!(kind, RST_STREAM, "{}", cp.log()),
            other => panic!("no answer: {other:?}\n{}", cp.log()),
        }
    }
    let log = cp.log();
    assert!(!log.contains("failed to store query stats"), "{log}");
    let stats = client
        .zone_stats(account, "example.com", StatsRange::default())
        .await
        .unwrap();
    assert_eq!(stats.totals.counts.queries, 7, "{:?}", stats.totals);
}

/// A connection without a client certificate (only Register needs none)
/// lives for `--grpc-anonymous-lifetime`, not for good.
#[tokio::test]
async fn anonymous_grpc_connections_expire() {
    let db = TestDb::new().await;
    let cp = start(&db, &["--grpc-anonymous-lifetime=2s"]).await;
    let mut client = TlsClient::connect(grpc_port(&cp)).await;
    client.send(&h2_preface()).await;
    assert!(client.served_within(Duration::from_secs(3)).await);
    let started = Instant::now();
    assert!(
        client.closed_within(Duration::from_secs(4)).await,
        "an idle anonymous connection still open after 4 s"
    );
    assert!(started.elapsed() > Duration::from_millis(500));
}

/// Connections without a client certificate yet (in their TLS handshake, or
/// without one after it) are capped per address; the next ones are closed
/// right away.
#[tokio::test]
async fn anonymous_grpc_connections_per_source_are_capped() {
    let db = TestDb::new().await;
    let cp = start(&db, &["--grpc-max-anonymous-per-ip=16"]).await;
    let port = grpc_port(&cp);
    // The start's own check may still hold one: wait until it is gone.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut held = Vec::new();
    for _ in 0..16 + 4 {
        held.push(connect(port).await);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut closed = 0;
    for stream in &mut held {
        if closed_within(stream, Duration::from_millis(5)).await {
            closed += 1;
        }
    }
    assert_eq!(closed, 4, "connections beyond 16 closed");
}

/// Connections without a client certificate from all sources together get
/// a quarter of `--grpc-max-connections`; the next ones are closed right
/// away, so that they never hold the places nodes need.
#[tokio::test]
async fn anonymous_grpc_connections_are_capped() {
    let db = TestDb::new().await;
    let cp = start(&db, &["--grpc-max-connections=8"]).await;
    let port = grpc_port(&cp);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(connect(port).await);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut closed = 0;
    for stream in &mut held {
        if closed_within(stream, Duration::from_millis(5)).await {
            closed += 1;
        }
    }
    assert_eq!(closed, 2, "anonymous connections beyond 8 / 4 closed");
}

/// All gRPC connections together get `--grpc-max-connections`; the next one
/// waits until one of them is gone.
#[tokio::test]
async fn grpc_connections_are_capped() {
    let db = TestDb::new().await;
    // All of them anonymous here.
    let cp = start(&db, &["--grpc-max-connections=3", "--grpc-max-anonymous=3"]).await;
    let port = grpc_port(&cp);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut held = Vec::new();
    for _ in 0..3 {
        held.push(connect(port).await);
    }
    let mut client = TlsClient::connect(port).await;
    client.send(&h2_preface()).await;
    assert!(
        !client.served_within(Duration::from_secs(1)).await,
        "served beyond the cap"
    );
    drop(held.pop());
    assert!(client.served_within(Duration::from_secs(3)).await);
}

/// `--http-address` binds the API to that address alone.
#[tokio::test]
async fn bind_address() {
    let db = TestDb::new().await;
    let cp = start(&db, &["--http-address=127.0.0.1"]).await;
    let port = http_port(&cp);
    assert_eq!(healthz(port).await, Some(200));
    // Not on IPv6 (where the machine has no IPv6, nothing answers there
    // either).
    assert!(TcpStream::connect(("::1", port)).await.is_err());
    assert!(cp.log().contains("127.0.0.1:"), "{}", cp.log());
}
