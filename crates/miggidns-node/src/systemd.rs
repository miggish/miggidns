//! Readiness notification for systemd (Type=notify): the node tells it when
//! it serves and, after a handover, which process is now the service's main
//! process. Started without NOTIFY_SOCKET (by hand, in tests) it sends
//! nothing.

use std::{
    ffi::OsStr,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        linux::net::SocketAddrExt,
        unix::{
            ffi::OsStrExt,
            net::{SocketAddr, UnixDatagram},
        },
    },
    path::PathBuf,
    time::{Duration, Instant},
};

/// How long systemd gets to confirm that it has handled the messages before
/// a barrier.
const BARRIER_TIMEOUT: Duration = Duration::from_secs(5);

/// Where systemd receives notifications: a socket file, or an abstract
/// socket (written with a leading @).
#[derive(Debug, PartialEq)]
enum Target {
    Path(PathBuf),
    Abstract(Vec<u8>),
}

fn parse_target(v: &OsStr) -> Result<Target, String> {
    let b = v.as_bytes();
    match b.split_first() {
        Some((b'/', _)) => Ok(Target::Path(PathBuf::from(v))),
        Some((b'@', name)) if !name.is_empty() => Ok(Target::Abstract(name.to_vec())),
        _ => Err(format!(
            "NOTIFY_SOCKET {v:?}: neither a socket path nor an abstract socket name (@name)"
        )),
    }
}

/// A socket connected to $NOTIFY_SOCKET; None without one.
fn connect() -> Result<Option<UnixDatagram>, String> {
    let Some(v) = std::env::var_os("NOTIFY_SOCKET").filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let addr = match parse_target(&v)? {
        Target::Path(p) => SocketAddr::from_pathname(p),
        Target::Abstract(name) => SocketAddr::from_abstract_name(name),
    }
    .map_err(|e| format!("NOTIFY_SOCKET {v:?}: {e}"))?;
    let sock = UnixDatagram::unbound().map_err(|e| format!("notify socket: {e}"))?;
    sock.connect_addr(&addr)
        .map_err(|e| format!("NOTIFY_SOCKET {v:?}: {e}"))?;
    Ok(Some(sock))
}

/// Sends one notification, such as READY=1.
pub fn notify(state: &str) -> Result<(), String> {
    let Some(sock) = connect()? else {
        return Ok(());
    };
    sock.send(state.as_bytes())
        .map_err(|e| format!("notify systemd: {e}"))?;
    Ok(())
}

/// Tells systemd that pid is the service's main process and ready, and
/// waits until systemd has handled that: the process that was the main one
/// may exit right after without systemd taking the service for stopped.
/// systemd before 246 does not confirm (no BARRIER=1): after
/// BARRIER_TIMEOUT the message has long been handled, so that only warns.
pub fn notify_main_pid(pid: u32) -> Result<(), String> {
    let Some(sock) = connect()? else {
        return Ok(());
    };
    sock.send(format!("MAINPID={pid}\nREADY=1").as_bytes())
        .map_err(|e| format!("notify systemd: {e}"))?;
    if let Err(e) = barrier(&sock) {
        tracing::warn!(err = %e, "systemd did not confirm the new main process; going on");
    }
    Ok(())
}

/// BARRIER=1: sends systemd the write end of a pipe, which it closes once
/// it has handled every message before; the read end then reports a hang
/// up.
fn barrier(sock: &UnixDatagram) -> Result<(), String> {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: fds has room for the two descriptors pipe2 returns.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(format!("pipe: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: pipe2 just opened both; they are owned here only.
    let (read, write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };

    let msg = b"BARRIER=1";
    let mut iov = libc::iovec {
        iov_base: msg.as_ptr() as *mut libc::c_void,
        iov_len: msg.len(),
    };
    let fd_len = std::mem::size_of::<libc::c_int>() as libc::c_uint;
    // Room for one control message with one descriptor, aligned for
    // cmsghdr.
    let mut control = [0u64; 8];
    // SAFETY: CMSG_SPACE only computes a size.
    let space = unsafe { libc::CMSG_SPACE(fd_len) } as usize;
    if space > std::mem::size_of_val(&control) {
        return Err("notify systemd: control message too large".into());
    }
    // SAFETY: an all-zero msghdr is valid; the fields set below point at
    // iov and control, which outlive the sendmsg call.
    let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
    hdr.msg_iov = &mut iov;
    hdr.msg_iovlen = 1;
    hdr.msg_control = control.as_mut_ptr().cast();
    hdr.msg_controllen = space as _;
    // SAFETY: hdr describes control, which holds space bytes, so the first
    // header and its data fit.
    let sent = unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&hdr);
        if cmsg.is_null() {
            return Err("notify systemd: no room for the control message".into());
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(fd_len) as _;
        std::ptr::write_unaligned(
            libc::CMSG_DATA(cmsg).cast::<libc::c_int>(),
            write.as_raw_fd(),
        );
        libc::sendmsg(sock.as_raw_fd(), &hdr, libc::MSG_NOSIGNAL)
    };
    if sent < 0 {
        return Err(format!(
            "notify systemd: {}",
            std::io::Error::last_os_error()
        ));
    }
    drop(write);

    let deadline = Instant::now() + BARRIER_TIMEOUT;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(format!(
                "systemd did not confirm the notification within {BARRIER_TIMEOUT:?}"
            ));
        }
        let mut pfd = libc::pollfd {
            fd: read.as_raw_fd(),
            events: 0,
            revents: 0,
        };
        let ms = libc::c_int::try_from(left.as_millis().max(1)).unwrap_or(libc::c_int::MAX);
        // SAFETY: pfd is one valid pollfd.
        let n = unsafe { libc::poll(&mut pfd, 1, ms) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("notify systemd: {e}"));
        }
        if pfd.revents & libc::POLLHUP != 0 {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notify_socket_addresses() {
        assert_eq!(
            parse_target(OsStr::new("/run/systemd/notify")),
            Ok(Target::Path("/run/systemd/notify".into()))
        );
        assert_eq!(
            parse_target(OsStr::new("@/org/freedesktop/systemd1/notify/123")),
            Ok(Target::Abstract(
                b"/org/freedesktop/systemd1/notify/123".to_vec()
            ))
        );
        for bad in ["@", "relative/path", "vsock:2:1234", ""] {
            assert!(parse_target(OsStr::new(bad)).is_err(), "{bad:?}");
        }
    }

    /// A barrier returns once the receiver closed the descriptor it got.
    #[test]
    fn barrier_waits_for_the_receiver() {
        let (systemd, node) = UnixDatagram::pair().unwrap();
        let receiver = std::thread::spawn(move || {
            let mut buf = [0u8; 32];
            let mut iov = libc::iovec {
                iov_base: buf.as_mut_ptr().cast(),
                iov_len: buf.len(),
            };
            let mut control = [0u64; 8];
            let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
            hdr.msg_iov = &mut iov;
            hdr.msg_iovlen = 1;
            hdr.msg_control = control.as_mut_ptr().cast();
            hdr.msg_controllen = std::mem::size_of_val(&control) as _;
            let n = unsafe { libc::recvmsg(systemd.as_raw_fd(), &mut hdr, 0) };
            assert!(n > 0);
            let fd = unsafe {
                let cmsg = libc::CMSG_FIRSTHDR(&hdr);
                assert!(!cmsg.is_null());
                assert_eq!((*cmsg).cmsg_type, libc::SCM_RIGHTS);
                std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::c_int>())
            };
            std::thread::sleep(Duration::from_millis(50));
            drop(unsafe { OwnedFd::from_raw_fd(fd) });
            buf[..n as usize].to_vec()
        });
        let start = Instant::now();
        assert_eq!(barrier(&node), Ok(()));
        assert!(start.elapsed() >= Duration::from_millis(50));
        assert_eq!(receiver.join().unwrap(), b"BARRIER=1");
    }
}
