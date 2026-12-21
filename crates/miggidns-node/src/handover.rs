//! Replacing the running node without a moment in which nothing serves:
//! on SIGUSR2 the node starts the binary it was started from again, with
//! its listening sockets inherited (the same kernel sockets, not a second
//! bind). Both processes serve the sockets until the new one is ready; then
//! the old one stops reading them, hands the database and the control plane
//! to the new one, finishes what it took up and exits. Queries waiting in a
//! socket are read by whichever process gets to them, so none is lost and
//! nothing has to bind again.
//!
//! The new process learns its sockets from MIGGIDNS_INHERIT
//! (`<fd>:<udp|tcp>:<thread>:<addr>,...`) and its two pipes from
//! MIGGIDNS_HANDOVER (`<ready fd>:<release fd>:<old pid>`). On the ready
//! pipe it reports `ready` once it serves, or `failed: <reason>`; on the
//! release pipe the old process reports `released` once it no longer uses
//! the database and the control plane, and only then does the new one
//! start zone sync. `miggidns upgrade` sends the signal and waits for the
//! outcome, which it reads from the pid file and the status file in the
//! state directory.

use crate::server::ThreadSockets;
use socket2::{Socket, Type};
use std::{
    ffi::OsString,
    fs::File,
    io::{ErrorKind, Write},
    net::SocketAddr,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use tokio::signal::unix::{Signal, SignalKind, signal};
use tracing::{error, info, warn};

const INHERIT_ENV: &str = "MIGGIDNS_INHERIT";
const HANDOVER_ENV: &str = "MIGGIDNS_HANDOVER";
/// In the state directory: the pid of the process that serves.
pub const PID_FILE: &str = "miggidns.pid";
/// In the state directory: why the last handover failed.
pub const STATUS_FILE: &str = "miggidns.upgrade";
/// How long the new process has to serve and report ready.
const READY_TIMEOUT: Duration = Duration::from_secs(15);
/// How long `upgrade` waits for the handover and the old process's exit:
/// READY_TIMEOUT and the old process's drain fit.
pub(super) const UPGRADE_TIMEOUT: Duration = Duration::from_secs(30);
const UPGRADE_POLL: Duration = Duration::from_millis(50);
pub const LAYOUT_CHANGED: &str =
    "listen addresses or thread count changed; restart instead of upgrade";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Proto {
    Udp,
    Tcp,
}

impl Proto {
    fn name(self) -> &'static str {
        match self {
            Proto::Udp => "udp",
            Proto::Tcp => "tcp",
        }
    }
}

/// One inherited listening socket.
#[derive(Debug, PartialEq)]
struct Listed {
    fd: RawFd,
    proto: Proto,
    thread: usize,
    addr: SocketAddr,
}

fn format_inherit(listed: &[Listed]) -> String {
    listed
        .iter()
        .map(|l| format!("{}:{}:{}:{}", l.fd, l.proto.name(), l.thread, l.addr))
        .collect::<Vec<_>>()
        .join(",")
}

fn parse_inherit(s: &str) -> Result<Vec<Listed>, String> {
    let bad = |e: &str, why: &str| format!("{INHERIT_ENV}: {e:?}: {why}");
    let mut out = Vec::new();
    for e in s.split(',') {
        // The address last: an IPv6 one has colons.
        let mut parts = e.splitn(4, ':');
        let (Some(fd), Some(proto), Some(thread), Some(addr)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(bad(e, "want <fd>:<udp|tcp>:<thread>:<address>"));
        };
        let fd: RawFd = fd.parse().map_err(|_| bad(e, "bad descriptor"))?;
        // 0-2 are standard input, output and error.
        if fd < 3 {
            return Err(bad(e, "bad descriptor"));
        }
        let proto = match proto {
            "udp" => Proto::Udp,
            "tcp" => Proto::Tcp,
            _ => return Err(bad(e, "neither udp nor tcp")),
        };
        let thread = thread.parse().map_err(|_| bad(e, "bad thread"))?;
        let addr = addr.parse().map_err(|_| bad(e, "bad address"))?;
        if out.iter().any(|l: &Listed| l.fd == fd) {
            return Err(bad(e, "descriptor listed twice"));
        }
        out.push(Listed {
            fd,
            proto,
            thread,
            addr,
        });
    }
    Ok(out)
}

/// Whether the inherited sockets are what this process would bind: every
/// listen address over UDP and TCP, once per thread. Each thread serves its
/// own sockets in its own runtime, so a socket cannot move to another
/// thread, nor can a thread take on another address.
fn check_layout<'a>(
    listed: impl IntoIterator<Item = &'a Listed>,
    listen: &[SocketAddr],
    threads: usize,
) -> Result<(), String> {
    let mut want: Vec<(usize, Proto, SocketAddr)> = (0..threads)
        .flat_map(|t| {
            listen
                .iter()
                .flat_map(move |&a| [(t, Proto::Udp, a), (t, Proto::Tcp, a)])
        })
        .collect();
    let mut have: Vec<(usize, Proto, SocketAddr)> = listed
        .into_iter()
        .map(|l| (l.thread, l.proto, l.addr))
        .collect();
    want.sort();
    have.sort();
    if want != have {
        return Err(LAYOUT_CHANGED.into());
    }
    Ok(())
}

/// The ready pipe's write end, the release pipe's read end and the old
/// process's pid.
fn parse_handover(s: &str) -> Result<(RawFd, RawFd, u32), String> {
    let bad = || format!("{HANDOVER_ENV}: {s:?}: want <ready fd>:<release fd>:<pid>");
    let mut parts = s.split(':');
    let (Some(ready), Some(release), Some(pid), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(bad());
    };
    let ready: RawFd = ready.parse().map_err(|_| bad())?;
    let release: RawFd = release.parse().map_err(|_| bad())?;
    let pid: u32 = pid.parse().map_err(|_| bad())?;
    // 0-2 are standard input, output and error.
    if ready < 3 || release < 3 || ready == release || pid == 0 {
        return Err(bad());
    }
    Ok((ready, release, pid))
}

/// Whether fd is an open pipe.
fn is_pipe(fd: RawFd) -> bool {
    // SAFETY: an all-zero stat is valid; fstat fills it or fails.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstat writes at most one stat.
    (unsafe { libc::fstat(fd, &mut st) }) == 0 && st.st_mode & libc::S_IFMT == libc::S_IFIFO
}

fn set_cloexec(fd: RawFd) -> std::io::Result<()> {
    // SAFETY: fcntl on a descriptor number has no memory effects.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// A process started by a handover: the sockets and the report pipe its
/// predecessor gave it.
pub struct Successor {
    /// The predecessor, which exits once this process reports ready.
    pub old_pid: u32,
    /// The ready pipe; None once the outcome is reported.
    pipe: Option<File>,
    /// The release pipe, until taken.
    release: Option<OwnedFd>,
    /// The inherited sockets, owned from the start (see from_env), or why
    /// they cannot be; taken by take_sockets.
    sockets: Result<Vec<(Listed, Socket)>, String>,
}

impl Successor {
    /// The handover this process was started by; None for a normal start.
    /// Takes ownership of the pipes and the inherited sockets before
    /// anything else opens a file, so that no descriptor number in the
    /// environment can be one of this process's own (the database's, say).
    pub fn from_env() -> Result<Option<Successor>, String> {
        let Some(h) = std::env::var_os(HANDOVER_ENV) else {
            if std::env::var_os(INHERIT_ENV).is_some() {
                return Err(format!("{INHERIT_ENV} is set without {HANDOVER_ENV}"));
            }
            return Ok(None);
        };
        let h = h
            .into_string()
            .map_err(|h| format!("{HANDOVER_ENV}: {h:?}: not text"))?;
        let (ready, release, old_pid) = parse_handover(&h)?;
        for fd in [ready, release] {
            if !is_pipe(fd) {
                return Err(format!("{HANDOVER_ENV}: descriptor {fd} is not a pipe"));
            }
        }
        for fd in [ready, release] {
            set_cloexec(fd).map_err(|e| format!("{HANDOVER_ENV}: descriptor {fd}: {e}"))?;
        }
        // SAFETY: the predecessor opened both pipes for this process only;
        // they are two descriptors (parse_handover), and nothing else here
        // owns them.
        let (pipe, release_fd) =
            unsafe { (File::from_raw_fd(ready), OwnedFd::from_raw_fd(release)) };
        // An error here is reported on the ready pipe, by the caller.
        let sockets = match std::env::var(INHERIT_ENV) {
            Ok(s) if !s.is_empty() => take_inherited(&s, [ready, release]),
            _ => Err(format!("{INHERIT_ENV} is missing or empty")),
        };
        Ok(Some(Successor {
            old_pid,
            pipe: Some(pipe),
            release: Some(release_fd),
            sockets,
        }))
    }

    /// The release pipe, on which the predecessor reports that it no
    /// longer uses the database and the control plane (see released).
    pub fn take_release(&mut self) -> Option<OwnedFd> {
        self.release.take()
    }

    /// The inherited sockets, laid out as server::bind would have bound
    /// them for listen and threads.
    pub fn take_sockets(
        &mut self,
        listen: &[SocketAddr],
        threads: usize,
    ) -> Result<Vec<ThreadSockets>, String> {
        let taken = std::mem::replace(&mut self.sockets, Err("taken".into()))?;
        check_layout(taken.iter().map(|(l, _)| l), listen, threads)?;
        let mut per_thread: Vec<ThreadSockets> = (0..threads)
            .map(|_| ThreadSockets {
                udp: Vec::new(),
                tcp: Vec::new(),
            })
            .collect();
        for (l, s) in taken {
            let Some(t) = per_thread.get_mut(l.thread) else {
                return Err(LAYOUT_CHANGED.into());
            };
            match l.proto {
                Proto::Udp => t.udp.push((l.addr, s.into())),
                Proto::Tcp => t.tcp.push((l.addr, s.into())),
            }
        }
        for &addr in listen {
            for proto in [Proto::Udp, Proto::Tcp] {
                info!(addr = %addr, network = proto.name(), threads, inherited = true, "Listening");
            }
        }
        Ok(per_thread)
    }

    /// Reports that this process serves; its predecessor then exits.
    pub fn ready(&mut self) -> Result<(), String> {
        let Some(mut pipe) = self.pipe.take() else {
            return Ok(());
        };
        pipe.write_all(b"ready\n")
            .map_err(|e| format!("report ready to pid {}: {e}", self.old_pid))
    }

    /// Reports why this process does not serve, unless it reported before.
    pub fn fail(&mut self, reason: &str) {
        if let Some(mut pipe) = self.pipe.take() {
            let reason = reason.replace('\n', " ");
            let _ = pipe.write_all(format!("failed: {reason}\n").as_bytes());
        }
    }
}

/// Owns the sockets listed in MIGGIDNS_INHERIT, none of them one of the
/// handover pipes.
fn take_inherited(inherit: &str, pipes: [RawFd; 2]) -> Result<Vec<(Listed, Socket)>, String> {
    let listed = parse_inherit(inherit)?;
    if listed.iter().any(|l| pipes.contains(&l.fd)) {
        return Err(format!("{INHERIT_ENV} lists a {HANDOVER_ENV} pipe"));
    }
    let mut out = Vec::with_capacity(listed.len());
    for l in listed {
        let s = take_socket(&l)?;
        out.push((l, s));
    }
    Ok(out)
}

/// Owns an inherited descriptor once it is the listening socket listed.
fn take_socket(l: &Listed) -> Result<Socket, String> {
    let bad = |why: String| format!("{INHERIT_ENV}: descriptor {} ({}): {why}", l.fd, l.addr);
    // SAFETY: fcntl on a descriptor number has no memory effects.
    if unsafe { libc::fcntl(l.fd, libc::F_GETFD) } == -1 {
        return Err(bad("not open".into()));
    }
    set_cloexec(l.fd).map_err(|e| bad(e.to_string()))?;
    // SAFETY: the descriptor is open, listed once (parse_inherit) and not
    // the pipe, so this is its only owner.
    let s = unsafe { Socket::from_raw_fd(l.fd) };
    let ty = s.r#type().map_err(|e| bad(format!("not a socket: {e}")))?;
    let want = match l.proto {
        Proto::Udp => Type::DGRAM,
        Proto::Tcp => Type::STREAM,
    };
    if ty != want {
        return Err(bad(format!("not a {} socket", l.proto.name())));
    }
    let local = s
        .local_addr()
        .map_err(|e| bad(e.to_string()))?
        .as_socket()
        .ok_or_else(|| bad("not an IP socket".into()))?;
    if local != l.addr {
        return Err(bad(format!("bound to {local}")));
    }
    if l.proto == Proto::Tcp && !accepts_connections(&s) {
        return Err(bad("not listening".into()));
    }
    s.set_nonblocking(true).map_err(|e| bad(e.to_string()))?;
    Ok(s)
}

fn accepts_connections(s: &Socket) -> bool {
    let mut v: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: v is an int of len bytes the kernel fills at most.
    let rc = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ACCEPTCONN,
            (&raw mut v).cast(),
            &mut len,
        )
    };
    rc == 0 && v != 0
}

/// SIGINT and SIGTERM stop the node, SIGUSR2 hands it over. Registered
/// once and kept, so that no signal falls between two waits.
pub struct Signals {
    int: Signal,
    term: Signal,
    usr2: Signal,
}

impl Signals {
    /// Within a runtime.
    pub fn new() -> Result<Signals, String> {
        let on = |kind, name| signal(kind).map_err(|e| format!("{name} handler: {e}"));
        Ok(Signals {
            int: on(SignalKind::interrupt(), "SIGINT")?,
            term: on(SignalKind::terminate(), "SIGTERM")?,
            usr2: on(SignalKind::user_defined2(), "SIGUSR2")?,
        })
    }

    /// The next signal.
    pub async fn next(&mut self) -> Sig {
        tokio::select! {
            _ = self.int.recv() => Sig::Stop,
            _ = self.term.recv() => Sig::Stop,
            _ = self.usr2.recv() => Sig::Upgrade,
        }
    }

    /// The next SIGINT or SIGTERM.
    pub async fn stop(&mut self) {
        while self.next().await != Sig::Stop {}
    }
}

#[derive(Debug, PartialEq)]
pub enum Sig {
    /// SIGINT or SIGTERM.
    Stop,
    /// SIGUSR2.
    Upgrade,
}

/// How a handover ended.
pub enum Outcome {
    /// The new process serves; this one stops reading the sockets, hands it
    /// the database and the control plane (Release), finishes what it took
    /// up and exits.
    HandedOver(Release),
    /// This process serves on; why the handover failed is logged and in
    /// the status file.
    Failed,
    /// SIGINT or SIGTERM came while waiting: the new process is stopped,
    /// and so is this one.
    Stopped,
}

/// The process's listening sockets, kept open (duplicates) for its whole
/// life so that a handover can pass them on, and the binary it runs.
pub struct Listeners {
    socks: Vec<(OwnedFd, Proto, usize, SocketAddr)>,
    exe: Result<PathBuf, String>,
    dir: PathBuf,
}

impl Listeners {
    /// dir is the state directory, for the status file.
    pub fn new(sockets: &[ThreadSockets], dir: &Path) -> Result<Listeners, String> {
        let mut socks = Vec::new();
        for (t, s) in sockets.iter().enumerate() {
            for (addr, u) in &s.udp {
                let fd = u.try_clone().map_err(|e| format!("UDP {addr}: {e}"))?;
                socks.push((fd.into(), Proto::Udp, t, *addr));
            }
            for (addr, l) in &s.tcp {
                let fd = l.try_clone().map_err(|e| format!("TCP {addr}: {e}"))?;
                socks.push((fd.into(), Proto::Tcp, t, *addr));
            }
        }
        // Where the binary was when it started: an upgrade installs the
        // next one at the same path.
        let exe = std::env::current_exe()
            .map(|p| strip_deleted(p.into_os_string()))
            .map_err(|e| format!("the path of the running binary: {e}"));
        Ok(Listeners {
            socks,
            exe,
            dir: dir.to_path_buf(),
        })
    }

    /// Starts the binary again with the sockets and waits until it serves
    /// (or fails, or misses READY_TIMEOUT). A failed handover changes
    /// nothing: this process keeps serving.
    pub async fn hand_over(&self, signals: &mut Signals) -> Outcome {
        match self.try_hand_over(signals).await {
            Ok(o) => o,
            Err(e) => {
                self.failed(&e);
                self.serve_on();
                Outcome::Failed
            }
        }
    }

    /// Logs why a handover failed and writes it to the status file for
    /// `upgrade`.
    fn failed(&self, reason: &str) {
        error!(err = %reason, "Upgrade failed; serving on");
        let path = self.dir.join(STATUS_FILE);
        if let Err(e) = write_atomic(&path, &format!("failed: {}\n", reason.replace('\n', " "))) {
            error!(file = %path.display(), err = %e, "Writing the upgrade status");
        }
    }

    /// The new process may have told systemd that it is the main process
    /// and written its pid file before it failed: both name this process
    /// again. Called once the new process is gone, so that it cannot
    /// overwrite either afterwards.
    fn serve_on(&self) {
        if let Err(e) = crate::systemd::notify(&format!("MAINPID={}", std::process::id())) {
            error!(err = %e, "Telling systemd that this process is the main one again");
        }
        if let Err(e) = PidFile::rewrite(&self.dir) {
            error!(err = %e, "Rewriting the pid file");
        }
    }

    /// Logs a SIGUSR2 that cannot start a handover now. The status file is
    /// left alone: it belongs to the handover that is running or done.
    pub fn refuse(&self, reason: &str) {
        warn!(reason, "Upgrade refused");
    }

    async fn try_hand_over(&self, signals: &mut Signals) -> Result<Outcome, String> {
        let exe = self.exe.clone()?;
        let (read, write) = pipe()?;
        // The other way: this process tells the new one that it released
        // the database and the control plane.
        let (release_read, release_write) = pipe()?;
        let listed: Vec<Listed> = self
            .socks
            .iter()
            .map(|(fd, proto, thread, addr)| Listed {
                fd: fd.as_raw_fd(),
                proto: *proto,
                thread: *thread,
                addr: *addr,
            })
            .collect();
        let mut keep: Vec<RawFd> = listed.iter().map(|l| l.fd).collect();
        keep.push(write.as_raw_fd());
        keep.push(release_read.as_raw_fd());
        let mut cmd = Command::new(&exe);
        cmd.args(std::env::args_os().skip(1))
            .env(INHERIT_ENV, format_inherit(&listed))
            .env(
                HANDOVER_ENV,
                format!(
                    "{}:{}:{}",
                    write.as_raw_fd(),
                    release_read.as_raw_fd(),
                    std::process::id()
                ),
            )
            .stdin(Stdio::null());
        // SAFETY: between fork and exec only fcntl runs, which is
        // async-signal-safe, and nothing allocates.
        unsafe {
            cmd.pre_exec(move || {
                for &fd in &keep {
                    if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        info!(binary = %exe.display(), "Upgrade: starting the binary with the listening sockets");
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("start {}: {e}", exe.display()))?;
        drop(write);
        drop(release_read);
        let pid = child.id();

        let answer = read_line(read, "ready pipe");
        tokio::pin!(answer);
        let deadline = tokio::time::sleep(READY_TIMEOUT);
        tokio::pin!(deadline);
        let answer = loop {
            tokio::select! {
                a = &mut answer => break a,
                _ = &mut deadline => break Err(format!("the new process (pid {pid}) was not ready within {READY_TIMEOUT:?}")),
                sig = signals.next() => match sig {
                    Sig::Stop => {
                        warn!(pid, "Stopping during an upgrade: stopping the new process too");
                        stop_child(&mut child).await;
                        return Ok(Outcome::Stopped);
                    }
                    Sig::Upgrade => self.refuse("an upgrade is already running"),
                },
            }
        };
        let reason = match answer {
            Ok(line) if line == "ready" => {
                info!(
                    pid,
                    "Handed over: the new process serves; this one releases the database and the control plane, finishes what it took up and exits"
                );
                return Ok(Outcome::HandedOver(Release {
                    pipe: File::from(release_write),
                    pid,
                }));
            }
            Ok(line) => match line.strip_prefix("failed: ") {
                Some(reason) => format!("the new process failed: {reason}"),
                // EOF: it exited (or closed the pipe) without a word.
                None => {
                    let status = stop_child(&mut child).await;
                    format!("the new process exited before it was ready ({status}); see its log")
                }
            },
            Err(e) => e,
        };
        // The reason first: `upgrade` reports what it finds first.
        self.failed(&reason);
        stop_child(&mut child).await;
        self.serve_on();
        Ok(Outcome::Failed)
    }
}

/// How long a new process that did not take over gets to stop on SIGTERM
/// before it is killed.
const CHILD_STOP_TIMEOUT: Duration = Duration::from_secs(2);

/// Stops a new process that did not take over: SIGTERM, its normal stop,
/// then SIGKILL if it is still there after CHILD_STOP_TIMEOUT, and reaps
/// it. Returns its exit status.
async fn stop_child(child: &mut std::process::Child) -> String {
    if let Ok(Some(s)) = child.try_wait() {
        return s.to_string();
    }
    // SAFETY: kill only sends a signal, to a child not reaped yet.
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    let deadline = Instant::now() + CHILD_STOP_TIMEOUT;
    while Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
        match child.try_wait() {
            Ok(Some(s)) => return s.to_string(),
            Ok(None) => {}
            Err(e) => return e.to_string(),
        }
    }
    let _ = child.kill();
    child
        .wait()
        .map(|s| s.to_string())
        .unwrap_or_else(|e| e.to_string())
}

/// The first line the other process writes on a pipe, or "" if it closes
/// the pipe without one.
async fn read_line(read: OwnedFd, what: &str) -> Result<String, String> {
    use tokio::io::AsyncReadExt;
    let mut rx = tokio::net::unix::pipe::Receiver::from_owned_fd(read)
        .map_err(|e| format!("{what}: {e}"))?;
    let mut got = Vec::new();
    let mut buf = [0u8; 512];
    loop {
        let n = rx
            .read(&mut buf)
            .await
            .map_err(|e| format!("{what}: {e}"))?;
        if n == 0 {
            return Ok(String::new());
        }
        got.extend_from_slice(&buf[..n]);
        if let Some(end) = got.iter().position(|&b| b == b'\n') {
            return Ok(String::from_utf8_lossy(&got[..end]).into_owned());
        }
        if got.len() > 4096 {
            return Err(format!("{what}: no line in 4 KB"));
        }
    }
}

/// The old process's end of the release pipe.
pub struct Release {
    pipe: File,
    /// The new process.
    pid: u32,
}

impl Release {
    /// Tells the new process that this one no longer uses the database or
    /// the control plane, so that it starts zone sync, heartbeats, health
    /// checks and stats.
    pub fn send(mut self) {
        match self.pipe.write_all(b"released\n") {
            Ok(()) => info!(
                pid = self.pid,
                "Released the database and the control plane to the new process"
            ),
            // It exited meanwhile; nothing waits for this.
            Err(e) => {
                warn!(pid = self.pid, err = %e, "Telling the new process that the database is released")
            }
        }
    }
}

/// Waits until the predecessor has released the database and the control
/// plane: it wrote `released`, or closed the pipe without, which it does by
/// exiting (also when killed); then it uses neither any more either.
pub async fn released(release: Option<OwnedFd>) {
    let Some(fd) = release else {
        return;
    };
    match read_line(fd, "release pipe").await {
        Ok(line) if line == "released" => {}
        Ok(line) if line.is_empty() => {
            warn!("The previous process closed the release pipe without releasing; it has exited")
        }
        Ok(line) => {
            warn!(line = %line, "Unexpected message on the release pipe; taken as released")
        }
        // Not readable: the predecessor's exit (parent_exited) releases.
        Err(e) => {
            warn!(err = %e, "Release pipe");
            std::future::pending::<()>().await;
        }
    }
}

fn pipe() -> Result<(OwnedFd, OwnedFd), String> {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: fds has room for the two descriptors pipe2 returns.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(format!("pipe: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: pipe2 just opened both; they are owned here only.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// Waits until the process pid, this process's parent, has exited. Once
/// it has, this process has another parent, which also covers a reused pid.
pub async fn parent_exited(pid: u32) {
    let parent = || {
        // SAFETY: getppid has no preconditions.
        u32::try_from(unsafe { libc::getppid() }).unwrap_or(0)
    };
    // SAFETY: pidfd_open takes a pid and flags and returns a new
    // descriptor or -1.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    let pidfd = libc::c_int::try_from(fd)
        .ok()
        .filter(|fd| *fd >= 0)
        .and_then(|fd| {
            // SAFETY: pidfd_open just opened it.
            let fd = unsafe { OwnedFd::from_raw_fd(fd) };
            // SAFETY: the AsyncFd owns the descriptor, so it stays open and the
            // same for the AsyncFd's life. Polled within the runtime.
            unsafe {
                tokio::io::unix::AsyncFd::register_with_interest(fd, tokio::io::Interest::READABLE)
            }
            .ok()
        });
    while parent() == pid {
        // A pidfd turns readable when the process exits; polling covers
        // kernels without one.
        match &pidfd {
            Some(fd) => {
                tokio::select! {
                    r = fd.readable() => {
                        if let Ok(mut guard) = r {
                            guard.clear_ready();
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                }
            }
            None => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
}

/// The pid file, removed when dropped if it still names this process.
pub struct PidFile(PathBuf);

impl PidFile {
    pub fn write(dir: &Path) -> Result<PidFile, String> {
        let path = dir.join(PID_FILE);
        write_atomic(&path, &format!("{}\n", std::process::id()))
            .map_err(|e| format!("write {}: {e}", path.display()))?;
        Ok(PidFile(path))
    }

    /// Writes this process's pid again, for the PidFile it already holds.
    fn rewrite(dir: &Path) -> Result<(), String> {
        Self::write(dir).map(std::mem::forget)
    }
}

impl Drop for PidFile {
    fn drop(&mut self) {
        if read_pid(&self.0).ok().flatten() == Some(std::process::id()) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
}

/// Writes a file whole or not at all: a reader never sees half of it.
fn write_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".tmp{}", std::process::id()));
    let tmp = PathBuf::from(tmp);
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

fn read_pid(path: &Path) -> std::io::Result<Option<u32>> {
    match std::fs::read_to_string(path) {
        Ok(s) => Ok(s.trim().parse().ok()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// A path from /proc/<pid>/exe without the " (deleted)" the kernel adds
/// once the file was replaced.
fn strip_deleted(p: OsString) -> PathBuf {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let b = p.as_bytes();
    match b.strip_suffix(b" (deleted)") {
        Some(rest) => PathBuf::from(OsString::from_vec(rest.to_vec())),
        None => PathBuf::from(p),
    }
}

/// Whether pid is a process that has not exited: a zombie has.
fn alive(pid: u32) -> bool {
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        // "<pid> (<comm>) <state> ...": comm may hold spaces and parentheses.
        Ok(stat) => stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.trim_start().chars().next())
            .is_some_and(|state| state != 'Z' && state != 'X'),
        Err(e) if e.kind() == ErrorKind::NotFound => false,
        // /proc hides it: ask the kernel.
        Err(_) => {
            // SAFETY: signal 0 only checks that the process exists.
            let found = unsafe { libc::kill(pid as libc::pid_t, 0) } == 0;
            found || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
        }
    }
}

/// The parent of pid, from /proc/<pid>/stat.
fn parent_of(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // "<pid> (<comm>) <state> <ppid> ...": comm may hold spaces and
    // parentheses.
    let (_, rest) = stat.rsplit_once(')')?;
    rest.split_whitespace().nth(1)?.parse().ok()
}

/// Whether pid is a running node (`start`) started from exe.
fn is_node(pid: u32, exe: &Path) -> bool {
    let start = std::fs::read(format!("/proc/{pid}/cmdline"))
        .is_ok_and(|c| c.split(|&b| b == 0).any(|a| a == b"start"));
    start
        && alive(pid)
        && std::fs::read_link(format!("/proc/{pid}/exe"))
            .is_ok_and(|p| strip_deleted(p.into_os_string()) == exe)
}

/// Why the node at pid cannot hand over now, if it cannot: it still waits
/// for its predecessor (its parent) to exit, or it is handing over to a new
/// process (its child) already. The node refuses a handover then and only
/// logs it, so `upgrade` says so before it signals.
fn handover_running(pid: u32, exe: &Path) -> Option<String> {
    if let Some(parent) = parent_of(pid).filter(|&p| is_node(p, exe)) {
        return Some(format!(
            "the node (pid {pid}) is still taking over from pid {parent}; try again once that has exited"
        ));
    }
    let child = std::fs::read_dir("/proc")
        .ok()?
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse::<u32>().ok())
        .find(|&p| parent_of(p) == Some(pid) && is_node(p, exe))?;
    Some(format!(
        "an upgrade of the node (pid {pid}) is already running, to pid {child}; try again once it is done"
    ))
}

pub(super) fn denied(what: &str, e: &std::io::Error) -> String {
    if e.kind() == ErrorKind::PermissionDenied {
        format!("{what}: {e}; run upgrade as root")
    } else {
        format!("{what}: {e}")
    }
}

/// `miggidns upgrade`: checks binary, hands the running node over to it and
/// waits for the outcome. Returns the line to print.
pub fn upgrade(binary: &Path, config: &Path, dir: &Path) -> Result<String, String> {
    let binary = std::fs::canonicalize(binary).map_err(|e| format!("{}: {e}", binary.display()))?;
    let _lock = lock_upgrade(&binary, dir)?;
    let version = binary_version(&binary)?;
    check_config(&binary, config)?;
    let old = running_node(&binary, dir)?;
    request_switch(old, dir)?;
    wait_for_switch(old, &version, dir, UPGRADE_TIMEOUT)
}

pub(super) fn lock_upgrade(binary: &Path, dir: &Path) -> Result<File, String> {
    let parent = binary.parent().ok_or("missing executable directory")?;
    let lock = File::open(parent).map_err(|e| denied(&parent.display().to_string(), &e))?;
    if let Err(e) = lock.try_lock() {
        // Report a handover in progress with the PIDs involved.
        running_node(binary, dir)?;
        return Err(format!("lock {} for upgrade: {e}", parent.display()));
    }
    Ok(lock)
}

pub(super) fn binary_version(binary: &Path) -> Result<String, String> {
    let out = Command::new(binary)
        .arg("--version")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("run {} --version: {e}", binary.display()))?;
    if !out.status.success() {
        return Err(format!(
            "{} --version failed ({}): {}",
            binary.display(),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let version = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Ok(version
        .strip_prefix("miggidns ")
        .unwrap_or(&version)
        .to_string())
}

pub(super) fn check_config(binary: &Path, config: &Path) -> Result<(), String> {
    let out = Command::new(binary)
        .arg("-c")
        .arg(config)
        .arg("check")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("run {} check: {e}", binary.display()))?;
    if !out.status.success() {
        let text = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!(
            "{} -c {} check failed ({}){}{text}; the node is not touched",
            binary.display(),
            config.display(),
            out.status,
            if text.is_empty() { "" } else { ": " }
        ));
    }

    Ok(())
}

pub(super) fn running_node(binary: &Path, dir: &Path) -> Result<u32, String> {
    let pid_path = dir.join(PID_FILE);
    let old = read_pid(&pid_path)
        .map_err(|e| denied(&pid_path.display().to_string(), &e))?
        .ok_or_else(|| {
            format!(
                "{}: missing or empty; is the node running (miggidns start)?",
                pid_path.display()
            )
        })?;
    if !alive(old) {
        return Err(format!(
            "{} names pid {old}, which is not running; is the node running?",
            pid_path.display()
        ));
    }
    let cmdline = std::fs::read(format!("/proc/{old}/cmdline"))
        .map_err(|e| denied(&format!("/proc/{old}/cmdline"), &e))?;
    if !cmdline.split(|&b| b == 0).any(|a| a == b"start") {
        return Err(format!(
            "pid {old} from {} is not a node (miggidns start)",
            pid_path.display()
        ));
    }
    let exe = std::fs::read_link(format!("/proc/{old}/exe"))
        .map(|p| strip_deleted(p.into_os_string()))
        .map_err(|e| denied(&format!("/proc/{old}/exe"), &e))?;
    if exe != binary {
        return Err(format!(
            "the node (pid {old}) runs {}, not {}: install the new binary at {} first, then upgrade with --binary {}",
            exe.display(),
            binary.display(),
            exe.display(),
            exe.display()
        ));
    }
    if let Some(reason) = handover_running(old, &exe) {
        return Err(reason);
    }

    Ok(old)
}

pub(super) fn request_switch(old: u32, dir: &Path) -> Result<(), String> {
    let status_path = dir.join(STATUS_FILE);
    match std::fs::remove_file(&status_path) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(denied(&status_path.display().to_string(), &e)),
    }
    // SAFETY: kill only sends a signal.
    if unsafe { libc::kill(old as libc::pid_t, libc::SIGUSR2) } != 0 {
        return Err(denied(
            &format!("signal pid {old}"),
            &std::io::Error::last_os_error(),
        ));
    }

    Ok(())
}

pub(super) fn wait_for_switch(
    old: u32,
    version: &str,
    dir: &Path,
    timeout: Duration,
) -> Result<String, String> {
    let pid_path = dir.join(PID_FILE);
    let status_path = dir.join(STATUS_FILE);
    // What the old process wrote to the status file: the handover failed.
    let check_status = || match std::fs::read_to_string(&status_path) {
        Ok(text) => {
            let text = text.trim();
            Err(format!(
                "upgrade failed: {}",
                text.strip_prefix("failed: ").unwrap_or(text)
            ))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(denied(&status_path.display().to_string(), &e)),
    };
    let deadline = Instant::now() + timeout;
    loop {
        std::thread::sleep(UPGRADE_POLL);
        if let Some(new) = read_pid(&pid_path)
            .map_err(|e| denied(&pid_path.display().to_string(), &e))?
            .filter(|&p| p != old && alive(p))
        {
            // The new process wrote its pid file before it reported ready
            // to the old one, which may still fail the handover.
            while alive(old) {
                check_status()?;
                if !alive(new) {
                    return Err(format!(
                        "the new process (pid {new}) exited; see the node's log"
                    ));
                }
                if Instant::now() > deadline {
                    return Err(format!(
                        "pid {new} serves, but the old process (pid {old}) has not exited within {timeout:?}"
                    ));
                }
                std::thread::sleep(UPGRADE_POLL);
            }
            check_status()?;
            if !alive(new) {
                return Err(format!(
                    "the new process (pid {new}) exited; see the node's log"
                ));
            }
            return Ok(format!("upgraded: pid {old} -> {new}, {version}"));
        }
        check_status()?;
        if !alive(old) {
            return Err(format!(
                "the node (pid {old}) exited without handing over; see its log"
            ));
        }
        if Instant::now() > deadline {
            return Err(format!(
                "no handover within {timeout:?}; see the node's log"
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn inherit_round_trip() {
        let listed = vec![
            Listed {
                fd: 7,
                proto: Proto::Udp,
                thread: 0,
                addr: addr("127.0.0.1:53"),
            },
            Listed {
                fd: 8,
                proto: Proto::Tcp,
                thread: 1,
                addr: addr("[::]:5353"),
            },
        ];
        let s = format_inherit(&listed);
        assert_eq!(s, "7:udp:0:127.0.0.1:53,8:tcp:1:[::]:5353");
        assert_eq!(parse_inherit(&s), Ok(listed));
    }

    #[test]
    fn inherit_malformed() {
        for bad in [
            "",
            "7",
            "7:udp:0",
            "x:udp:0:127.0.0.1:53",
            "2:udp:0:127.0.0.1:53",
            "-1:udp:0:127.0.0.1:53",
            "7:sctp:0:127.0.0.1:53",
            "7:udp:x:127.0.0.1:53",
            "7:udp:0:127.0.0.1",
            "7:udp:0:::53",
            "7:udp:0:127.0.0.1:53,",
            "7:udp:0:127.0.0.1:53,7:tcp:0:127.0.0.1:53",
        ] {
            assert!(parse_inherit(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn layout() {
        let listen = [addr("127.0.0.1:53"), addr("[::1]:53")];
        let parse = |s: &str| parse_inherit(s).unwrap();
        let two = parse(
            "3:udp:0:127.0.0.1:53,4:tcp:0:127.0.0.1:53,5:udp:0:[::1]:53,6:tcp:0:[::1]:53,\
             7:tcp:1:[::1]:53,8:udp:1:[::1]:53,9:tcp:1:127.0.0.1:53,10:udp:1:127.0.0.1:53",
        );
        assert_eq!(check_layout(&two, &listen, 2), Ok(()));
        let changed = Err(LAYOUT_CHANGED.to_string());
        // Thread count.
        assert_eq!(check_layout(&two, &listen, 1), changed);
        assert_eq!(check_layout(&two, &listen, 3), changed);
        // An address more or less.
        assert_eq!(check_layout(&two, &listen[..1], 2), changed);
        let more = [listen[0], listen[1], addr("127.0.0.2:53")];
        assert_eq!(check_layout(&two, &more, 2), changed);
        // Another port.
        assert_eq!(
            check_layout(&two, &[listen[0], addr("[::1]:54")], 2),
            changed
        );
        // UDP without TCP.
        let udp_only = parse("3:udp:0:127.0.0.1:53");
        assert_eq!(check_layout(&udp_only, &listen[..1], 1), changed);
        // A socket in the wrong thread.
        let moved = parse("3:udp:0:127.0.0.1:53,4:tcp:1:127.0.0.1:53");
        assert_eq!(check_layout(&moved, &listen[..1], 1), changed);
        assert_eq!(check_layout(&moved, &listen[..1], 2), changed);
    }

    #[test]
    fn handover_env() {
        assert_eq!(parse_handover("9:10:1234"), Ok((9, 10, 1234)));
        for bad in [
            "",
            "9",
            "9:10",
            "9:1234",
            "9:10:",
            ":10:1234",
            "x:10:1234",
            "9:x:1234",
            "9:10:x",
            "1:10:1234",
            "9:2:1234",
            "9:9:1234",
            "9:10:0",
            "9:10:-1",
            "9:10:1234:5",
        ] {
            assert!(parse_handover(bad).is_err(), "{bad:?}");
        }
    }

    /// The release pipe releases with `released` and with the
    /// predecessor's end closed, and not before either.
    #[tokio::test]
    async fn release_pipe() {
        const WITHIN: Duration = Duration::from_secs(5);
        let (read, write) = pipe().unwrap();
        let waiting = released(Some(read));
        tokio::pin!(waiting);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut waiting)
                .await
                .is_err()
        );
        Release {
            pipe: File::from(write),
            pid: 1,
        }
        .send();
        assert!(tokio::time::timeout(WITHIN, waiting).await.is_ok());

        let (read, write) = pipe().unwrap();
        drop(write);
        assert!(
            tokio::time::timeout(WITHIN, released(Some(read)))
                .await
                .is_ok()
        );
        assert!(tokio::time::timeout(WITHIN, released(None)).await.is_ok());
    }

    #[test]
    fn taking_sockets_checks_them() {
        let listen = [addr("127.0.0.1:0")];
        let sockets = crate::server::bind(&listen, 1).unwrap();
        let udp = &sockets[0].udp[0].1;
        let tcp = &sockets[0].tcp[0].1;
        let (udp_addr, tcp_addr) = (udp.local_addr().unwrap(), tcp.local_addr().unwrap());
        let dup = |fd: RawFd| unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
        let take = |fd, proto, addr| {
            take_socket(&Listed {
                fd,
                proto,
                thread: 0,
                addr,
            })
        };
        assert!(take(dup(udp.as_raw_fd()), Proto::Udp, udp_addr).is_ok());
        assert!(take(dup(tcp.as_raw_fd()), Proto::Tcp, tcp_addr).is_ok());
        assert!(take(dup(udp.as_raw_fd()), Proto::Tcp, udp_addr).is_err());
        assert!(take(dup(tcp.as_raw_fd()), Proto::Udp, tcp_addr).is_err());
        let elsewhere = addr("127.0.0.1:1");
        assert!(take(dup(udp.as_raw_fd()), Proto::Udp, elsewhere).is_err());
        let (r, _w) = pipe().unwrap();
        let fd = dup(r.as_raw_fd());
        assert!(take(fd, Proto::Udp, udp_addr).is_err());
    }

    #[test]
    fn deleted_suffix() {
        assert_eq!(
            strip_deleted("/usr/local/bin/miggidns (deleted)".into()),
            PathBuf::from("/usr/local/bin/miggidns")
        );
        assert_eq!(
            strip_deleted("/usr/local/bin/miggidns".into()),
            PathBuf::from("/usr/local/bin/miggidns")
        );
    }

    /// A process whose child runs `start` from the same binary is handing
    /// over; seen from that child, its parent is its predecessor only if the
    /// parent runs `start` too.
    #[test]
    fn running_handover() {
        let me = std::process::id();
        // SAFETY: getppid has no preconditions.
        assert_eq!(parent_of(me), Some(unsafe { libc::getppid() } as u32));
        // The shell builtin waits for EOF without forking a child that could
        // briefly inherit the shell executable and its start argument.
        let mut child = Command::new("sh")
            .args(["-c", "read -r line || :", "start"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let pid = child.id();
        let exe = strip_deleted(
            std::fs::read_link(format!("/proc/{pid}/exe"))
                .unwrap()
                .into_os_string(),
        );
        let found = handover_running(me, &exe);
        let other = handover_running(me, Path::new("/nonexistent/miggidns"));
        let from_child = handover_running(pid, &exe);
        // wait closes the stdin pipe before reaping the shell.
        assert!(child.wait().unwrap().success());
        let found = found.expect("the child is found");
        assert!(found.contains(&format!("to pid {pid}")), "{found}");
        assert_eq!(other, None);
        // The test process does not run `start`.
        assert_eq!(from_child, None);
    }
}
