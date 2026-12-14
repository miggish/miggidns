//! The DNS node under test, as a process.

use std::{
    fs::File,
    net::SocketAddr,
    path::PathBuf,
    process::{Child, Command, Output, Stdio},
    time::{Duration, Instant},
};

use tempfile::TempDir;

use crate::{dns, ports::free_port};

/// How long a stop waits after SIGTERM before it fails the test.
const STOP_TIMEOUT: Duration = Duration::from_secs(10);

/// A node binary (`$MIGGIDNS_NODE_BIN`) with a directory of its own (state,
/// identity, zone database, config file) and a DNS port on 127.0.0.1 (UDP
/// and TCP). Killed when it goes out of scope.
pub struct Node {
    bin: PathBuf,
    dir: TempDir,
    dns: SocketAddr,
    /// Seconds between heartbeats (the node's hidden `--heartbeat`); `None`:
    /// its default.
    pub heartbeat: Option<u32>,
    /// Further arguments of `miggidns start`, e.g. `--allow-zone-drop`; its
    /// settings are in the config file ([`configure`](Self::configure)).
    pub extra_args: Vec<String>,
    child: Option<Child>,
}

impl Node {
    /// A node that is not registered yet.
    pub fn new() -> Node {
        let bin = crate::env("MIGGIDNS_NODE_BIN", "path of the node binary under test");
        let dir = tempfile::Builder::new()
            .prefix("miggidns-e2e-node-")
            .tempdir()
            .unwrap();
        let node = Node {
            bin: bin.into(),
            dir,
            dns: SocketAddr::from(([127, 0, 0, 1], free_port())),
            heartbeat: None,
            extra_args: Vec::new(),
            child: None,
        };
        std::fs::write(
            node.config_path(),
            format!(
                "log_level = \"debug\"\nstate = {:?}\nlisten = [\"{}\"]\ndb = {:?}\n\
                 alias_resolver = [\"127.0.0.1:9\"]\n",
                node.state_path(),
                node.dns,
                node.db_path(),
            ),
        )
        .unwrap();
        node
    }

    fn config_path(&self) -> PathBuf {
        self.dir.path().join("miggidns.toml")
    }

    /// Lets it run health checks against 127.0.0.1 and other private
    /// addresses (`health_allow_private_targets` in its config, for tests).
    /// Before [`start`](Self::start).
    pub fn allow_private_health_targets(&self) {
        let mut config = std::fs::read_to_string(self.config_path()).unwrap();
        config.push_str("health_allow_private_targets = true\n");
        std::fs::write(self.config_path(), config).unwrap();
    }

    /// Lets it run health checks as often as every `secs` seconds instead
    /// of 30 (the hidden `health_min_interval` in its config; pair with the
    /// control plane's `--health-min-interval`). Before
    /// [`start`](Self::start).
    pub fn health_min_interval(&self, secs: u32) {
        let mut config = std::fs::read_to_string(self.config_path()).unwrap();
        config.push_str(&format!("health_min_interval = {secs}\n"));
        std::fs::write(self.config_path(), config).unwrap();
    }

    /// Appends `lines` (TOML) to its config file, e.g. `mode =
    /// "standalone"`. Before [`start`](Self::start).
    pub fn configure(&self, lines: &str) {
        let mut config = std::fs::read_to_string(self.config_path()).unwrap();
        config.push_str(lines);
        if !config.ends_with('\n') {
            config.push('\n');
        }
        std::fs::write(self.config_path(), config).unwrap();
    }

    /// Runs `miggidns <args>` with its config file, e.g. the zone and record
    /// commands of a standalone node.
    pub fn command(&self, args: &[&str]) -> Output {
        Command::new(&self.bin)
            .arg("--config")
            .arg(self.config_path())
            .args(args)
            .env_clear()
            .output()
            .unwrap_or_else(|e| panic!("run {}: {e}", self.bin.display()))
    }

    /// Runs `miggidns <args>` ([`command`](Self::command)); panics unless it
    /// succeeds. Answers its standard output.
    #[track_caller]
    pub fn command_ok(&self, args: &[&str]) -> String {
        let out = self.command(args);
        assert!(
            out.status.success(),
            "miggidns {}: {}\n{}{}",
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).expect("UTF-8 output")
    }

    /// The state file `register` writes (node id, control plane URL).
    pub fn state_path(&self) -> PathBuf {
        self.dir.path().join("state.json")
    }

    /// The node's directory: state, identity.pem, ca.pem, the zone database.
    pub fn dir(&self) -> PathBuf {
        self.dir.path().to_path_buf()
    }

    /// The zone database.
    pub fn db_path(&self) -> PathBuf {
        self.dir.path().join("dns.db")
    }

    fn log_path(&self) -> PathBuf {
        self.dir.path().join("node.log")
    }

    /// Where it answers DNS, UDP and TCP.
    pub fn dns_addr(&self) -> SocketAddr {
        self.dns
    }

    /// Runs `miggidns register <token>` with `--name <name>`.
    pub fn register_output(&self, token: &str, name: &str) -> Output {
        Command::new(&self.bin)
            .arg("--config")
            .arg(self.config_path())
            .args(["register", token, "--name", name])
            .env_clear()
            .output()
            .unwrap_or_else(|e| panic!("run {}: {e}", self.bin.display()))
    }

    /// Registers with `token` as `name`; panics if it fails.
    pub fn register(&self, token: &str, name: &str) {
        let out = self.register_output(token, name);
        assert!(
            out.status.success(),
            "register: {}\n{}{}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// The node id from the state file.
    pub fn id(&self) -> String {
        let state = std::fs::read(self.state_path()).expect("state file");
        let state: serde_json::Value = serde_json::from_slice(&state).expect("state JSON");
        state["node_id"].as_str().expect("node_id").to_owned()
    }

    /// Starts `miggidns start`; does not wait for anything.
    pub fn start(&mut self) {
        assert!(self.child.is_none(), "the node is running");
        let log = File::options()
            .create(true)
            .append(true)
            .open(self.log_path())
            .unwrap();
        let mut command = Command::new(&self.bin);
        command.arg("--config").arg(self.config_path()).arg("start");
        if let Some(seconds) = self.heartbeat {
            command.args(["--heartbeat", &seconds.to_string()]);
        }
        command.args(&self.extra_args);
        let child = command
            .env_clear()
            .env("MIGGIDNS_THREADS", "1")
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap_or_else(|e| panic!("start {}: {e}", self.bin.display()));
        self.child = Some(child);
    }

    /// SIGTERM, then waits for a clean exit.
    pub async fn stop(&mut self) {
        let mut child = self.child.take().expect("the node is not running");
        // SAFETY: kill(2) with a pid of our own child that was not reaped yet.
        unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
        let deadline = Instant::now() + STOP_TIMEOUT;
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(
                    status.success(),
                    "node exited with {status}:\n{}",
                    self.log_tail()
                );
                return;
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("node did not stop within {STOP_TIMEOUT:?} of SIGTERM");
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Everything it logged, every start included.
    pub fn log(&self) -> String {
        std::fs::read_to_string(self.log_path()).unwrap_or_default()
    }

    fn log_tail(&self) -> String {
        let log = self.log();
        let lines: Vec<&str> = log.lines().collect();
        lines[lines.len().saturating_sub(60)..].join("\n")
    }

    /// The A records it gives for `name` (see [`dns::answer_a`]).
    pub async fn answer(&self, name: &str) -> String {
        dns::answer_a(self.dns, name).await
    }

    /// Waits until it answers `name` with `want` ([`Node::answer`]).
    #[track_caller]
    pub fn eventually<'a>(
        &'a self,
        name: &'a str,
        want: &'a str,
        within: Duration,
    ) -> impl Future<Output = ()> + 'a {
        let caller = std::panic::Location::caller();
        async move {
            let deadline = Instant::now() + within;
            let mut got;
            loop {
                got = self.answer(name).await;
                if got == want {
                    return;
                }
                if Instant::now() > deadline {
                    panic!("{caller}: {name}: answer {got:?}, want {want:?} after {within:?}");
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }

    /// Waits until its log has `text` at least `count` times.
    pub async fn wait_log(&self, text: &str, count: usize, within: Duration) {
        let deadline = Instant::now() + within;
        while self.log().matches(text).count() < count {
            if Instant::now() > deadline {
                panic!("node log: {text:?} not {count} times within {within:?}");
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

impl Default for Node {
    fn default() -> Self {
        Node::new()
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if std::thread::panicking() {
            eprintln!(
                "--- node log ({}):\n{}",
                self.dir.path().display(),
                self.log_tail()
            );
        }
    }
}
