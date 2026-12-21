//! The DNS node under test, as a process.

use std::{
    fs::File,
    net::SocketAddr,
    path::{Path, PathBuf},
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
///
/// [`own_binary`](Self::own_binary) makes it run a copy of the binary at a
/// path of its own, which [`install`](Self::install) replaces and
/// [`upgrade`](Self::upgrade) hands the node over to; the node then goes on
/// as another process, which [`stop`](Self::stop) and dropping follow.
pub struct Node {
    /// `$MIGGIDNS_NODE_BIN`: what runs the commands.
    bin: PathBuf,
    /// What `start` runs: `bin`, or the copy of it in the node's directory.
    run_bin: PathBuf,
    dir: TempDir,
    dns: SocketAddr,
    /// Seconds between heartbeats (the node's hidden `--heartbeat`); `None`:
    /// its default.
    pub heartbeat: Option<u32>,
    /// Further arguments of `miggidns start`, e.g. `--allow-zone-drop`; its
    /// settings are in the config file ([`configure`](Self::configure)).
    pub extra_args: Vec<String>,
    child: Option<Child>,
    /// The process that took over from `child` (or from an earlier
    /// successor) in an [`upgrade`](Self::upgrade). Not our child, but
    /// adopted by us ([`adopt_orphans`]).
    successor: Option<libc::pid_t>,
}

/// Makes this process the parent of the processes orphaned below it, so
/// that the node's successor, whose parent exits in a handover, can be
/// waited for and its exit status read.
fn adopt_orphans() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        // SAFETY: prctl(2) with PR_SET_CHILD_SUBREAPER takes only integers.
        let r = unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
        assert_eq!(r, 0, "PR_SET_CHILD_SUBREAPER");
    });
}

/// Reaps `pid` if it is a child of this process that has exited: its raw
/// wait status; `None` while it runs or if it is not our child.
fn try_reap(pid: libc::pid_t) -> Option<i32> {
    let mut status = 0;
    // SAFETY: waitpid(2) on an integer pid with a valid status pointer.
    let r = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
    (r == pid).then_some(status)
}

/// Whether `pid` is a process that has not exited (a zombie has).
fn alive(pid: libc::pid_t) -> bool {
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        // "<pid> (<comm>) <state> ...": comm may hold spaces and parentheses.
        Ok(stat) => stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.trim_start().chars().next())
            .is_some_and(|state| state != 'Z' && state != 'X'),
        Err(_) => false,
    }
}

/// Whether a raw wait status is a normal exit with code 0.
fn exited_ok(status: i32) -> bool {
    libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0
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
            run_bin: PathBuf::from(&bin),
            bin: bin.into(),
            dir,
            dns: SocketAddr::from(([127, 0, 0, 1], free_port())),
            heartbeat: None,
            extra_args: Vec::new(),
            child: None,
            successor: None,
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

    /// The config file.
    pub fn config_path(&self) -> PathBuf {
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
        let mut command = Command::new(&self.run_bin);
        command.arg("--config").arg(self.config_path()).arg("start");
        if let Some(seconds) = self.heartbeat {
            command.args(["--heartbeat", &seconds.to_string()]);
        }
        command.args(&self.extra_args);
        command
            .env_clear()
            .env("MIGGIDNS_THREADS", "1")
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log);
        let child = command
            .spawn()
            .unwrap_or_else(|e| panic!("start {}: {e}", self.run_bin.display()));
        self.child = Some(child);
    }

    /// Makes `start` run a copy of the binary in the node's directory
    /// ([`binary_path`](Self::binary_path)) instead of `$MIGGIDNS_NODE_BIN`
    /// itself, so that [`install`](Self::install) can replace it. Before
    /// [`start`](Self::start).
    pub fn own_binary(&mut self) {
        assert!(self.child.is_none(), "the node is running");
        adopt_orphans();
        let path = self.dir.path().join("bin").join("miggidns");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        Node::install_executable(&self.bin, &path);
        self.run_bin = path;
    }

    /// The binary `start` runs and `upgrade` execs.
    pub fn binary_path(&self) -> &Path {
        &self.run_bin
    }

    /// `$MIGGIDNS_NODE_BIN`, the binary under test.
    pub fn original_binary(&self) -> &Path {
        &self.bin
    }

    /// Puts an executable copy of the file `from` at `to` by an atomic
    /// rename, as a deploy does: a process running the old file keeps it.
    /// `install` makes the copy, so that this process never holds an
    /// executable open for writing, which would make an exec in a process
    /// forked meanwhile fail with ETXTBSY.
    pub fn install_executable(from: &Path, to: &Path) {
        let tmp = to.with_extension("installing");
        let status = Command::new("install")
            .args(["-m", "0755", "--"])
            .arg(from)
            .arg(&tmp)
            .status()
            .expect("run install");
        assert!(
            status.success(),
            "install {} to {}",
            from.display(),
            tmp.display()
        );
        std::fs::rename(&tmp, to).unwrap();
    }

    /// Installs a copy of the file `from` as the node's binary
    /// ([`own_binary`](Self::own_binary)).
    pub fn install(&self, from: &Path) {
        Node::install_executable(from, &self.run_bin);
    }

    /// The process id in the node's pid file (`miggidns.pid`, next to the
    /// state file).
    pub fn pid(&self) -> libc::pid_t {
        self.try_pid().expect("the node's pid file")
    }

    fn try_pid(&self) -> Option<libc::pid_t> {
        std::fs::read_to_string(self.dir.path().join("miggidns.pid"))
            .ok()?
            .trim()
            .parse()
            .ok()
    }

    /// What a failed handover left in the status file (`miggidns.upgrade`).
    pub fn upgrade_status(&self) -> Option<String> {
        std::fs::read_to_string(self.dir.path().join("miggidns.upgrade")).ok()
    }

    /// Runs `miggidns upgrade --binary <binary>`, with `$MIGGIDNS_NODE_BIN`
    /// as the command (the node's own binary may be a stand-in at that
    /// moment). When it succeeds the old process has exited, with status 0,
    /// and the node is the process in the pid file from now on.
    #[track_caller]
    pub fn upgrade(&mut self, binary: &Path) -> Output {
        let old = self.try_pid().expect("the node's pid file before upgrade");
        let out = self.command(&["upgrade", "--binary", &binary.display().to_string()]);
        self.finish_upgrade(old, out)
    }

    /// Runs the installed CLI with a local curl stand-in serving the given
    /// asset.
    pub fn upgrade_github(&mut self, asset: &Path, force: bool) -> Output {
        let old = self.pid();
        let out = Command::new(self.binary_path())
            .arg("-c")
            .arg(self.config_path())
            .args(["upgrade", "--github"])
            .args(force.then_some("--force"))
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    self.dir().display(),
                    std::env::var("PATH").unwrap()
                ),
            )
            .env("ASSET", asset)
            .output()
            .unwrap();
        if out.stdout.starts_with(b"already up to date") {
            assert_eq!(old, self.pid());
            return out;
        }
        self.finish_upgrade(old, out)
    }

    fn finish_upgrade(&mut self, old: libc::pid_t, out: Output) -> Output {
        if !out.status.success() {
            return out;
        }
        let new = self.pid();
        assert_ne!(new, old, "upgrade succeeded, the pid is the same");
        let deadline = Instant::now() + STOP_TIMEOUT;
        if let Some(mut child) = self.child.take() {
            assert_eq!(child.id() as libc::pid_t, old, "the pid file is not ours");
            let status = loop {
                if let Some(status) = child.try_wait().unwrap() {
                    break status;
                }
                assert!(Instant::now() < deadline, "the old node did not exit");
                std::thread::sleep(Duration::from_millis(20));
            };
            assert!(
                status.success(),
                "the old node exited with {status}:\n{}",
                self.log_tail()
            );
        } else {
            loop {
                if let Some(status) = try_reap(old) {
                    assert!(
                        exited_ok(status),
                        "the old node exited with wait status {status}:\n{}",
                        self.log_tail()
                    );
                    break;
                }
                assert!(Instant::now() < deadline, "the old node did not exit");
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        self.successor = Some(new);
        out
    }

    /// SIGTERM, then waits for a clean exit.
    pub async fn stop(&mut self) {
        let Some(mut child) = self.child.take() else {
            let pid = self.successor.take().expect("the node is not running");
            // SAFETY: kill(2) with the pid of a process we adopted.
            unsafe { libc::kill(pid, libc::SIGTERM) };
            let deadline = Instant::now() + STOP_TIMEOUT;
            loop {
                if let Some(status) = try_reap(pid) {
                    assert!(
                        exited_ok(status),
                        "node exited with wait status {status}:\n{}",
                        self.log_tail()
                    );
                    return;
                }
                if Instant::now() > deadline {
                    // SAFETY: as above.
                    unsafe { libc::kill(pid, libc::SIGKILL) };
                    assert!(!alive(pid), "node did not stop within {STOP_TIMEOUT:?}");
                    panic!("node did not stop within {STOP_TIMEOUT:?} of SIGTERM");
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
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
        // The process of a handover: the successor, or one that a failed
        // handover left, found by its config file in its command line.
        let config = self.config_path().display().to_string();
        for pid in self.successor.take().into_iter().chain(self.try_pid()) {
            let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            if String::from_utf8_lossy(&cmdline).contains(&config) {
                let mut status = 0;
                // SAFETY: kill(2) and waitpid(2) on an integer pid.
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                    libc::waitpid(pid, &mut status, 0);
                }
            }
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
