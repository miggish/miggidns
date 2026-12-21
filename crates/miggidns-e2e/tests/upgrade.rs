//! `miggidns upgrade`: a running node hands its listening sockets to a new
//! process of the binary installed at its path, and no DNS query is lost.
//!
//! A stream of queries from BIND's `dig` (UDP and TCP, many a second) runs
//! at the node while it is upgraded to another copy of the binary and back:
//! every query must be answered, with the right answer. The old process
//! exits with status 0, a registered node syncs in the new one, a standalone
//! node watches its database there. A binary that fails `check`, a process
//! that dies before it serves and a changed listen address leave the old
//! process serving.

use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

use miggidns_api::types::{NewRecord, NewSetupKey, NewZone, RecordType};
use miggidns_e2e::{ControlPlane, Instance, Node, TestDb, free_port};

/// How long a change may take to be served.
const WITHIN: Duration = Duration::from_secs(10);

/// Queries in one `dig -f` run.
const BATCH: usize = 100;

/// What every query for [`NAME`] must answer: name, class, type, data (the
/// TTL differs between a registered and a standalone node).
const WANT: [&str; 4] = ["www.example.com.", "IN", "A", "192.0.2.1"];

/// The name the streams ask for.
const NAME: &str = "www.example.com";

/// How a stream asks.
#[derive(Clone, Copy)]
enum Kind {
    Udp,
    /// A new connection for every query.
    Tcp,
    /// One connection for all the queries of a batch (`+keepopen`).
    KeepOpen,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Udp => "UDP",
            Kind::Tcp => "TCP",
            Kind::KeepOpen => "TCP keepopen",
        }
    }

    fn dig_args(self) -> &'static [&'static str] {
        match self {
            Kind::Udp => &[],
            Kind::Tcp => &["+tcp"],
            Kind::KeepOpen => &["+tcp", "+keepopen"],
        }
    }
}

/// Queries sent in a row by `dig -f`, over UDP or TCP, until stopped; counts
/// the answers that are right and keeps a description of every query that
/// was not answered or answered otherwise.
struct Stream {
    stop: Arc<AtomicBool>,
    answered: Arc<AtomicUsize>,
    failures: Arc<std::sync::Mutex<Vec<String>>>,
    thread: Option<JoinHandle<()>>,
}

impl Stream {
    fn start(server: std::net::SocketAddr, kind: Kind, dir: &Path) -> Stream {
        let batch = dir.join("batch.txt");
        fs::write(&batch, format!("{NAME} A\n").repeat(BATCH)).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let answered = Arc::new(AtomicUsize::new(0));
        let failures = Arc::new(std::sync::Mutex::new(Vec::new()));
        let thread = {
            let (stop, answered, failures) = (stop.clone(), answered.clone(), failures.clone());
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let mut dig = Command::new("dig");
                    dig.arg(format!("@{}", server.ip()))
                        .args(["-p", &server.port().to_string()])
                        .args(["+tries=1", "+retry=0", "+time=2", "+noall", "+answer"])
                        .arg("-f")
                        .arg(&batch);
                    dig.args(kind.dig_args());
                    let out = dig.output().expect("run dig");
                    let text = String::from_utf8_lossy(&out.stdout).into_owned()
                        + &String::from_utf8_lossy(&out.stderr);
                    let right = text
                        .lines()
                        .filter(|l| {
                            let mut fields: Vec<&str> = l.split_whitespace().collect();
                            fields.len() == 5 && {
                                fields.remove(1);
                                fields == WANT
                            }
                        })
                        .count();
                    answered.fetch_add(right, Ordering::Relaxed);
                    if right != BATCH || !out.status.success() {
                        failures.lock().unwrap().push(format!(
                            "{} batch: {right} of {BATCH} right, dig {}:\n{text}",
                            kind.name(),
                            out.status
                        ));
                    }
                }
            })
        };
        Stream {
            stop,
            answered,
            failures,
            thread: Some(thread),
        }
    }

    fn answered(&self) -> usize {
        self.answered.load(Ordering::Relaxed)
    }
}

/// UDP, TCP and kept-open TCP streams at `node`.
struct Streams(Vec<Stream>);

impl Streams {
    fn start(node: &Node) -> Streams {
        let dir = node.dir();
        Streams(
            [Kind::Udp, Kind::Udp, Kind::Tcp, Kind::Tcp, Kind::KeepOpen]
                .into_iter()
                .enumerate()
                .map(|(i, kind)| {
                    // One batch file per stream.
                    let own = dir.join(format!("stream{i}"));
                    fs::create_dir_all(&own).unwrap();
                    Stream::start(node.dns_addr(), kind, &own)
                })
                .collect(),
        )
    }

    fn answered(&self) -> usize {
        self.0.iter().map(Stream::answered).sum()
    }

    /// Waits until the streams got `more` answers than now, so that they
    /// run across what the caller does next.
    async fn run_for(&self, more: usize) {
        let want = self.answered() + more;
        let deadline = Instant::now() + WITHIN;
        while self.answered() < want {
            assert!(
                Instant::now() < deadline,
                "the streams got {} answers, want {want}",
                self.answered()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Stops them; panics unless every query was answered right. Answers how
    /// many queries were.
    fn finish(mut self) -> usize {
        for stream in &self.0 {
            stream.stop.store(true, Ordering::Relaxed);
        }
        let mut failures = Vec::new();
        for stream in &mut self.0 {
            stream.thread.take().unwrap().join().unwrap();
            failures.extend(stream.failures.lock().unwrap().drain(..));
        }
        assert!(
            failures.is_empty(),
            "{} failed batches:\n{}",
            failures.len(),
            failures.join("\n")
        );
        self.answered()
    }
}

impl Drop for Streams {
    fn drop(&mut self) {
        for stream in &self.0 {
            stream.stop.store(true, Ordering::Relaxed);
        }
    }
}

/// A shell script at `path` that runs the real node binary `real`, except
/// that it exits with status 1 when one of its arguments is `failing`.
fn stand_in(dir: &Path, real: &Path, failing: &str) -> PathBuf {
    let path = dir.join(format!("stand-in-{failing}"));
    let text = dir.join(format!("stand-in-{failing}.sh"));
    fs::write(
        &text,
        format!(
            "#!/bin/sh\nfor arg in \"$@\"; do\n  [ \"$arg\" = {failing} ] && exit 1\ndone\n\
             exec {real:?} \"$@\"\n"
        ),
    )
    .unwrap();
    Node::install_executable(&text, &path);
    path
}

/// A second copy of the node binary, as the "other version" to upgrade to.
fn other_copy(node: &Node) -> PathBuf {
    let path = node.dir().join("other-miggidns");
    Node::install_executable(node.original_binary(), &path);
    path
}

/// `upgrade` to the binary at the node's path succeeds: its output says
/// which processes.
#[track_caller]
fn upgrade_ok(node: &mut Node) {
    let old = node.pid();
    let binary = node.binary_path().to_path_buf();
    let out = node.upgrade(&binary);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "upgrade: {}\n{stdout}{}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr),
        node.log()
    );
    let new = node.pid();
    assert_ne!(old, new, "the pid did not change");
    assert!(
        stdout.contains(&format!("upgraded: pid {old} -> {new}")),
        "upgrade output: {stdout}"
    );
}

/// `upgrade` fails with a message containing `reason`, and the node is the
/// process it was, still serving.
#[track_caller]
fn upgrade_refused(node: &mut Node, reason: &str) {
    let pid = node.pid();
    let binary = node.binary_path().to_path_buf();
    let out = node.upgrade(&binary);
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "upgrade succeeded: {text}");
    assert!(
        text.contains(reason),
        "upgrade said {text:?}, want {reason:?}"
    );
    assert_eq!(node.pid(), pid, "the pid changed");
}

/// A control plane with the zone example.com (www A 192.0.2.1) and a join
/// token for its account's pool.
async fn fixture() -> (TestDb, ControlPlane, Instance, String) {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let (client, account) = (&instance.admin.client, &instance.account.id);
    client
        .create_zone(
            account,
            &NewZone {
                name: "example.com".into(),
            },
        )
        .await
        .unwrap();
    add_a(&instance, "www", "192.0.2.1").await;
    let key = client
        .create_setup_key(
            account,
            &NewSetupKey {
                name: "e2e".into(),
                ..NewSetupKey::default()
            },
        )
        .await
        .unwrap();
    (db, cp, instance, key.join_token)
}

/// Adds `<name>.example.com A <addr>`.
async fn add_a(instance: &Instance, name: &str, addr: &str) {
    instance
        .admin
        .client
        .create_record(
            &instance.account.id,
            "example.com",
            &NewRecord {
                name: name.into(),
                record_type: RecordType::A,
                ttl: 60,
                data: addr.into(),
                weight: 0,
                health_check: None,
            },
        )
        .await
        .unwrap();
}

/// A standalone node with the zone example.com (www A 192.0.2.1), running
/// its own copy of the binary, serving.
async fn standalone() -> Node {
    let mut node = Node::new();
    node.own_binary();
    node.configure("mode = \"standalone\"\n");
    node.start();
    node.eventually("www.example.com.", "REFUSED", WITHIN).await;
    node.wait_log("Standalone mode", 1, WITHIN).await;
    node.command_ok(&["zone", "add", "example.com", "--ns", "ns1.example.net"]);
    node.command_ok(&["record", "add", "example.com", "www", "A", "192.0.2.1"]);
    node.eventually("www.example.com.", "192.0.2.1", WITHIN)
        .await;
    node
}

#[tokio::test(flavor = "multi_thread")]
async fn registered_node_loses_no_query() {
    let (_db, _cp, instance, token) = fixture().await;
    let mut node = Node::new();
    node.own_binary();
    node.register(&token, "upgrade");
    node.start();
    node.eventually("www.example.com.", "192.0.2.1", WITHIN)
        .await;
    let first = node.pid();
    let other = other_copy(&node);
    let original = node.original_binary().to_path_buf();

    let streams = Streams::start(&node);
    streams.run_for(200).await;
    // Another binary at the node's path, and back.
    node.install(&other);
    upgrade_ok(&mut node);
    let second = node.pid();
    streams.run_for(200).await;
    node.eventually("www.example.com.", "192.0.2.1", WITHIN)
        .await;
    add_a(&instance, "after-first", "192.0.2.2").await;
    node.eventually("after-first.example.com.", "192.0.2.2", WITHIN)
        .await;

    node.install(&original);
    upgrade_ok(&mut node);
    assert!(![first, second].contains(&node.pid()), "a pid came back");
    streams.run_for(200).await;
    add_a(&instance, "after-second", "192.0.2.3").await;
    node.eventually("after-second.example.com.", "192.0.2.3", WITHIN)
        .await;
    let queries = streams.finish();
    assert!(queries >= 600, "only {queries} queries");

    assert!(
        !node.log().contains("database is locked"),
        "two writers:\n{}",
        node.log()
    );
    node.stop().await;
}

/// A query for www.example.com A, with its TCP length prefix.
const RAW_QUERY: [u8; 35] = [
    0x00, 0x21, 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 3, b'w',
    b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0x00, 0x01,
    0x00, 0x01,
];

/// Whether `pid` runs (a zombie, waiting to be reaped, has exited).
fn running(pid: libc::pid_t) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|s| {
            s.rsplit_once(')')
                .map(|(_, rest)| rest.trim().starts_with(['R', 'S', 'D']))
        })
        .unwrap_or(false)
}

/// While the old process drains a TCP connection that is in the middle of a
/// query, the new one already syncs: a change in the control plane is served
/// long before the old process exits and `upgrade` returns. Another
/// upgrade meanwhile is refused at once.
#[tokio::test(flavor = "multi_thread")]
async fn registered_node_syncs_while_the_old_process_drains() {
    let (_db, _cp, instance, token) = fixture().await;
    let mut node = Node::new();
    node.own_binary();
    node.register(&token, "upgrade");
    node.start();
    node.eventually("www.example.com.", "192.0.2.1", WITHIN)
        .await;
    let old = node.pid();
    let other = other_copy(&node);
    node.install(&other);

    // A connection that has been answered and then starts another query
    // without finishing it: the old process waits for the rest of it (up to
    // 8 s) while it drains.
    let mut conn = std::net::TcpStream::connect(node.dns_addr()).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    conn.write_all(&RAW_QUERY).unwrap();
    let mut length = [0; 2];
    conn.read_exact(&mut length).unwrap();
    conn.read_exact(&mut vec![0; u16::from_be_bytes(length) as usize])
        .unwrap();
    conn.write_all(&RAW_QUERY[..2]).unwrap();

    let mut upgrade = tokio::process::Command::new(node.original_binary())
        .arg("--config")
        .arg(node.config_path())
        .args(["upgrade", "--binary"])
        .arg(node.binary_path())
        .env_clear()
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let deadline = Instant::now() + WITHIN;
    while node.pid() == old {
        assert!(
            Instant::now() < deadline,
            "no new process within {WITHIN:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Another upgrade meanwhile fails at once and says why.
    let started = Instant::now();
    let second = node.command(&[
        "upgrade",
        "--binary",
        &node.binary_path().display().to_string(),
    ]);
    assert!(!second.status.success(), "second upgrade succeeded");
    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(stderr.contains("still taking over"), "{stderr}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "second upgrade took {:?}",
        started.elapsed()
    );

    add_a(&instance, "while-draining", "192.0.2.7").await;
    node.eventually(
        "while-draining.example.com.",
        "192.0.2.7",
        Duration::from_secs(5),
    )
    .await;
    assert!(
        running(old),
        "the old process exited before the change was served"
    );
    assert!(
        upgrade.try_wait().unwrap().is_none(),
        "upgrade returned before the change was served"
    );

    // The connection ends when the old process gives up on the query; then
    // upgrade returns.
    let status = upgrade.wait().await.unwrap();
    assert!(status.success(), "upgrade: {status}\n{}", node.log());
    assert!(!running(old), "the old process still runs");
    drop(conn);
}

#[tokio::test(flavor = "multi_thread")]
async fn standalone_node_loses_no_query() {
    let mut node = standalone().await;
    let old = node.pid();
    let other = other_copy(&node);

    let streams = Streams::start(&node);
    streams.run_for(200).await;
    node.install(&other);
    upgrade_ok(&mut node);
    assert_ne!(node.pid(), old);
    streams.run_for(200).await;
    let queries = streams.finish();
    assert!(queries >= 400, "only {queries} queries");

    // The new process watches the database.
    node.command_ok(&["record", "add", "example.com", "later", "A", "192.0.2.9"]);
    node.eventually("later.example.com.", "192.0.2.9", WITHIN)
        .await;
    assert!(
        !node.log().contains("database is locked"),
        "two writers:\n{}",
        node.log()
    );
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn binary_failing_check_changes_nothing() {
    let mut node = standalone().await;
    let pid = node.pid();
    let real = node.original_binary().to_path_buf();
    let broken = stand_in(&node.dir(), &real, "check");

    let streams = Streams::start(&node);
    streams.run_for(100).await;
    node.install(&broken);
    upgrade_refused(&mut node, "check");
    streams.run_for(100).await;
    streams.finish();
    assert_eq!(node.pid(), pid);
    node.eventually("www.example.com.", "192.0.2.1", WITHIN)
        .await;

    // The real binary installed again: the upgrade works.
    node.install(&real);
    upgrade_ok(&mut node);
    node.eventually("www.example.com.", "192.0.2.1", WITHIN)
        .await;
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn child_dying_before_it_serves_leaves_the_old_node() {
    let mut node = standalone().await;
    let pid = node.pid();
    let real = node.original_binary().to_path_buf();
    let dying = stand_in(&node.dir(), &real, "start");

    let streams = Streams::start(&node);
    streams.run_for(100).await;
    node.install(&dying);
    let out = {
        let binary = node.binary_path().to_path_buf();
        node.upgrade(&binary)
    };
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "upgrade succeeded: {text}");
    assert!(!text.trim().is_empty(), "upgrade failed without a message");
    assert!(
        node.upgrade_status()
            .is_some_and(|s| s.starts_with("failed:")),
        "status file: {:?}",
        node.upgrade_status()
    );
    assert_eq!(node.pid(), pid, "the pid changed");
    streams.run_for(100).await;
    streams.finish();
    node.eventually("www.example.com.", "192.0.2.1", WITHIN)
        .await;

    // The real binary installed again: the upgrade works.
    node.install(&real);
    upgrade_ok(&mut node);
    assert_ne!(node.pid(), pid);
    node.eventually("www.example.com.", "192.0.2.1", WITHIN)
        .await;
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn changed_listen_addresses_need_a_restart() {
    let mut node = standalone().await;
    let pid = node.pid();
    let config = fs::read_to_string(node.config_path()).unwrap();
    let listen = format!("listen = [\"{}\"]", node.dns_addr());
    assert!(config.contains(&listen), "{config}");
    let more = format!(
        "listen = [\"{}\", \"127.0.0.1:{}\"]",
        node.dns_addr(),
        free_port()
    );
    fs::write(node.config_path(), config.replace(&listen, &more)).unwrap();

    upgrade_refused(&mut node, "restart instead of upgrade");
    assert_eq!(node.pid(), pid);
    node.eventually("www.example.com.", "192.0.2.1", WITHIN)
        .await;
    node.stop().await;
}

fn mock_github(node: &Node) {
    let script = node.dir().join("curl.sh");
    fs::write(
        &script,
        r#"#!/bin/sh
set -eu
while [ "$1" != --output ]; do shift; done
name=miggidns-$(uname -m)-linux-musl
case "$3" in
  https://github.com/miggish/miggidns/releases/latest/download/SHA256SUMS)
    hash=$(sha256sum < "$ASSET")
    echo "${hash%% *}  $name" > "$2" ;;
  https://github.com/miggish/miggidns/releases/latest/download/"$name")
    cp "$ASSET" "$2" ;;
  *) exit 1 ;;
esac
"#,
    )
    .unwrap();
    Node::install_executable(&script, &node.dir().join("curl"));
}

#[tokio::test(flavor = "multi_thread")]
async fn github_upgrade_restores_on_failure_then_hands_over() {
    use std::os::unix::fs::MetadataExt;

    let mut node = standalone().await;
    mock_github(&node);
    let real = node.original_binary().to_path_buf();
    let broken = stand_in(&node.dir(), &real, "start");
    let inode = fs::metadata(node.binary_path()).unwrap().ino();
    let pid = node.pid();
    let unchanged = node.upgrade_github(&real, false);
    assert!(unchanged.status.success(), "{unchanged:?}");
    assert_eq!(node.pid(), pid);
    assert_eq!(fs::metadata(node.binary_path()).unwrap().ino(), inode);
    let failure = node.upgrade_github(&broken, true);
    assert!(
        String::from_utf8_lossy(&failure.stderr).contains("restored previous binary"),
        "{failure:?}"
    );
    assert_eq!(node.pid(), pid);
    assert_eq!(fs::metadata(node.binary_path()).unwrap().ino(), inode);
    let result = node.upgrade_github(&real, true);
    assert!(result.status.success(), "{result:?}");
    assert_ne!(fs::metadata(node.binary_path()).unwrap().ino(), inode);
    node.eventually("www.example.com.", "192.0.2.1", WITHIN)
        .await;
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn github_installs_a_newer_release_without_force() {
    let mut node = standalone().await;
    mock_github(&node);
    let asset = node.dir().join("newer");
    let real = node.original_binary();
    let major = env!("CARGO_PKG_VERSION_MAJOR").parse::<u64>().unwrap() + 1;
    let version = format!("node {major}.0.0 (abcdef0)");
    fs::write(
        &asset,
        format!(
            r#"#!/bin/sh
if [ "$1" = --version ]; then
    echo "miggidns {version}"
    exit 0
fi
exec {real:?} "$@"
"#
        ),
    )
    .unwrap();
    let result = node.upgrade_github(&asset, false);
    assert!(result.status.success(), "{result:?}");
    assert!(String::from_utf8_lossy(&result.stdout).contains(&version));
    assert_eq!(
        fs::read(node.binary_path()).unwrap(),
        fs::read(asset).unwrap()
    );
    node.eventually("www.example.com.", "192.0.2.1", WITHIN)
        .await;
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn github_keeps_both_files_when_status_is_unreadable() {
    use std::os::unix::fs::MetadataExt;

    let mut node = standalone().await;
    mock_github(&node);
    let inode = fs::metadata(node.binary_path()).unwrap().ino();
    let asset = node.dir().join("uncertain");
    let status = node.dir().join("miggidns.upgrade");
    let path = std::env::var("PATH").unwrap();
    let real = node.original_binary();
    // Make the status path unreadable as a file after the CLI has cleared it.
    fs::write(
        &asset,
        format!(
            r#"#!/bin/sh
for arg in "$@"; do
    if [ "$arg" = start ]; then
        PATH={path:?} mkdir {status:?}
        exit 1
    fi
done
exec {real:?} "$@"
"#
        ),
    )
    .unwrap();
    let result = node.upgrade_github(&asset, true);
    assert!(!result.status.success(), "{result:?}");
    let stderr = String::from_utf8_lossy(&result.stderr);
    let (_, backup) = stderr.trim().rsplit_once("backup at ").expect(&stderr);
    assert_eq!(fs::metadata(backup).unwrap().ino(), inode);
    assert_eq!(
        fs::read(node.binary_path()).unwrap(),
        fs::read(asset).unwrap()
    );
    node.eventually("www.example.com.", "192.0.2.1", WITHIN)
        .await;
    node.stop().await;
}
