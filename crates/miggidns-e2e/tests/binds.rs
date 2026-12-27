//! Explicit binds only: the control plane and the node bind the addresses
//! they are given (e.g. an internal address for the control plane, the
//! public anycast addresses for a node), warn when they bind every address, and
//! refuse overlapping or foreign addresses. The control plane's own ports only.

use std::{
    path::Path,
    process::{Command, Output, Stdio},
    time::{Duration, Instant},
};

use miggidns_e2e::{ControlPlane, Node, Options, TestDb, free_port};
use tokio::net::TcpStream;

fn bin(key: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| panic!("${key} is not set (`just e2e` sets it)"))
}

/// Runs `miggidns-cp start` with `args` on `db_url` until it exits (killed
/// after 20 s: the test fails then).
fn run_cp(db_url: &str, pki: &Path, args: &[&str]) -> Output {
    let child = Command::new(bin("MIGGIDNS_CP_BIN"))
        .env_clear()
        .env("DATABASE_DSN", db_url)
        .arg("start")
        .arg("--pki-dir")
        .arg(pki)
        .args(["--port", &free_port().to_string()])
        .args(["--grpc-port", &free_port().to_string()])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id();
    let deadline = Instant::now() + Duration::from_secs(20);
    let watchdog = std::thread::spawn(move || {
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
            // Gone once waited for; signal 0 only probes.
            // SAFETY: kill on a pid is memory safe.
            if unsafe { libc::kill(pid as i32, 0) } != 0 {
                return;
            }
        }
        // SAFETY: as above.
        unsafe { libc::kill(pid as i32, 9) };
    });
    let out = child.wait_with_output().unwrap();
    watchdog.join().unwrap();
    out
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn port_of(url: &str) -> u16 {
    url.rsplit(':').next().unwrap().parse().unwrap()
}

/// HTTP and gRPC on 127.0.0.1 only: they answer there and not on another
/// loopback address or ::1.
#[tokio::test]
async fn explicit_addresses_are_the_only_ones_bound() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start_with(
        &db,
        Options {
            extra_args: ["--http-address", "127.0.0.1", "--grpc-address", "127.0.0.1"]
                .map(String::from)
                .to_vec(),
            ..Default::default()
        },
    )
    .await;
    let (http, grpc) = (port_of(&cp.root_url()), port_of(&cp.grpc_url()));
    assert_eq!(cp.get("/healthz").await.unwrap().0, 200);
    assert!(TcpStream::connect(("127.0.0.1", grpc)).await.is_ok());
    for port in [http, grpc] {
        for host in ["127.0.0.2", "::1"] {
            assert!(
                TcpStream::connect((host, port)).await.is_err(),
                "{host}:{port} is bound"
            );
        }
    }
    let log = cp.log();
    assert!(!log.contains("binds every address"), "{log}");
}

/// Without addresses the control plane binds every address and says so.
#[tokio::test]
async fn no_addresses_warns() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let log = cp.log();
    assert!(log.contains("HTTP API binds every address"), "{log}");
    assert!(log.contains("gRPC endpoint binds every address"), "{log}");
}

/// Several addresses of a list are all served.
#[tokio::test]
async fn every_listed_address_is_served() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start_with(
        &db,
        Options {
            extra_args: ["--http-address", "127.0.0.1,127.0.0.2"]
                .map(String::from)
                .to_vec(),
            ..Default::default()
        },
    )
    .await;
    let http = port_of(&cp.root_url());
    assert!(TcpStream::connect(("127.0.0.1", http)).await.is_ok());
    assert!(TcpStream::connect(("127.0.0.2", http)).await.is_ok());
}

#[tokio::test]
async fn overlapping_addresses_stop_the_start() {
    let pki = tempfile::tempdir().unwrap();
    // Refused before the database is touched.
    let dsn = "postgres://nobody@127.0.0.1:1/none";
    for (args, flag) in [
        (["--http-address", "127.0.0.1,0.0.0.0"], "--http-address"),
        (["--grpc-address", "192.0.2.1,192.0.2.1"], "--grpc-address"),
        (
            ["--dns-update-listen", "127.0.0.1:5300,:5300"],
            "--dns-update-listen",
        ),
    ] {
        let out = run_cp(dsn, pki.path(), &args);
        let text = text(&out);
        assert!(!out.status.success(), "{text}");
        assert!(
            text.contains(&format!("{flag}: ")) && text.contains("overlap"),
            "{text}"
        );
    }
}

#[tokio::test]
async fn address_not_on_the_host_is_named() {
    let db = TestDb::new().await;
    let pki = tempfile::tempdir().unwrap();
    // 192.0.2.0/24 is a documentation range: no host has it.
    let out = run_cp(
        &db.url(),
        pki.path(),
        &["--http-address", "127.0.0.1", "--grpc-address", "192.0.2.7"],
    );
    let text = text(&out);
    assert!(!out.status.success(), "{text}");
    assert!(
        text.contains("--grpc-address 192.0.2.7: address not on this host"),
        "{text}"
    );
}

/// Runs `miggidns check` on a config with `listen`.
fn node_check(listen: &str) -> Output {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("miggidns.toml");
    std::fs::write(&config, format!("listen = {listen}\n")).unwrap();
    Command::new(bin("MIGGIDNS_NODE_BIN"))
        .env_clear()
        .arg("--config")
        .arg(&config)
        .arg("check")
        .output()
        .unwrap()
}

#[test]
fn node_check_warns_about_an_address_not_on_the_host() {
    // Only a warning: an AnyIP route or ip_nonlocal_bind lets the bind work.
    let out = node_check("[\"192.0.2.1:53\"]");
    let text = text(&out);
    assert!(out.status.success(), "{text}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("192.0.2.1:53"), "{stderr}");
    assert!(stderr.contains("not on this host"), "{stderr}");
}

#[test]
fn node_check_warns_about_a_wildcard() {
    let out = node_check("[\"0.0.0.0:5353\"]");
    let text = text(&out);
    assert!(out.status.success(), "{text}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("0.0.0.0:5353 binds every address"),
        "{stderr}"
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("OK"),
        "{text}"
    );
}

#[test]
fn node_check_accepts_explicit_addresses_without_a_warning() {
    let out = node_check("[\"127.0.0.1:5353\"]");
    assert!(out.status.success(), "{}", text(&out));
    assert!(out.stderr.is_empty(), "{}", text(&out));
}

#[test]
fn node_check_refuses_overlap() {
    let out = node_check("[\"0.0.0.0:5353\", \"127.0.0.1:5353\"]");
    let text = text(&out);
    assert!(!out.status.success(), "{text}");
    assert!(text.contains("overlap"), "{text}");
}

/// A node that listens on every address answers from the one asked, over
/// UDP too: `dig` drops an answer from another address.
#[tokio::test]
async fn a_wildcard_answers_from_the_address_asked() {
    for wildcard in ["", "0.0.0.0", "[::]"] {
        let mut node = Node::new();
        let addr = node.dns_addr();
        let path = node.config_path();
        let config = std::fs::read_to_string(&path).unwrap();
        let listen = format!("{wildcard}:{}", addr.port());
        std::fs::write(&path, config.replace(&addr.to_string(), &listen)).unwrap();
        node.configure("mode = \"standalone\"");
        node.start();
        node.wait_log("Standalone mode", 1, Duration::from_secs(5))
            .await;
        for (from, to) in [("127.0.0.1", "127.0.0.3"), ("::1", "::1")] {
            if wildcard == "0.0.0.0" && from == "::1" {
                continue;
            }
            let answer = dig_udp(from, to, addr.port());
            assert!(
                answer.contains("status: REFUSED"),
                "{listen} {to}: {answer}"
            );
        }
    }
}

/// So does the control plane's update listener.
#[tokio::test]
async fn a_wildcard_update_listener_answers_from_the_address_asked() {
    let db = TestDb::new().await;
    let port = free_port();
    let _cp = ControlPlane::start_with(
        &db,
        Options {
            extra_args: vec!["--dns-update-listen".into(), format!(":{port}")],
            ..Default::default()
        },
    )
    .await;
    for (from, to) in [("127.0.0.1", "127.0.0.3"), ("::1", "::1")] {
        let answer = dig_udp(from, to, port);
        assert!(answer.contains("status: REFUSED"), "{to}: {answer}");
    }
}

/// What `dig` says to an A query sent over UDP from `from` to `to`.
fn dig_udp(from: &str, to: &str, port: u16) -> String {
    let out = Command::new("dig")
        .args(["-r", "-b", from, &format!("@{to}")])
        .args(["-p", &port.to_string()])
        .args(["+notcp", "+tries=1", "+time=2", "www.example.test.", "A"])
        .output()
        .expect("run dig");
    text(&out)
}
