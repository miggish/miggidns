//! Which addresses the listeners bind. In production each lists the address
//! it belongs on (the control plane's internal one); no list means every
//! address, which the dev defaults rely on and which logs a warning.

use std::net::{IpAddr, SocketAddr};

use miggidns_dns::udp;

use crate::Error;

/// Whether `addr` takes connections to every address of its family.
pub fn is_wildcard(addr: &SocketAddr) -> bool {
    addr.ip().is_unspecified()
}

/// Whether two binds would collide: the same port and the same address, or
/// one a wildcard. `[::]` also covers IPv4, as it is bound dual-stack.
fn overlaps(a: &SocketAddr, b: &SocketAddr) -> bool {
    if a.port() != b.port() {
        return false;
    }
    let covers =
        |w: &SocketAddr, o: &SocketAddr| w.ip().is_unspecified() && (w.is_ipv6() || o.is_ipv4());
    a.ip() == b.ip() || covers(a, b) || covers(b, a)
}

/// Refuses a list in which two entries overlap; `flag` names the list.
pub fn check_overlap(flag: &str, addrs: &[SocketAddr]) -> Result<(), Error> {
    for (i, a) in addrs.iter().enumerate() {
        for b in &addrs[i + 1..] {
            if overlaps(a, b) {
                return Err(Error::Config(format!(
                    "{flag}: {a} and {b} overlap (the same address twice, or a wildcard next to another address on one port)"
                )));
            }
        }
    }
    Ok(())
}

/// A socket of `ty` bound to `addr`, nonblocking. `[::]` is made dual-stack
/// whatever the host's `bindv6only` says, which is what [`overlaps`] assumes.
fn bound_socket(addr: SocketAddr, ty: socket2::Type) -> std::io::Result<socket2::Socket> {
    let s = socket2::Socket::new(socket2::Domain::for_address(addr), ty, None)?;
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        s.set_only_v6(false)?;
    }
    if ty == socket2::Type::STREAM {
        s.set_reuse_address(true)?;
    }
    s.set_nonblocking(true)?;
    s.bind(&addr.into())?;
    Ok(s)
}

/// A TCP listener on `addr` (see [`bound_socket`]). Needs the runtime.
pub fn tcp_listener(addr: SocketAddr) -> std::io::Result<tokio::net::TcpListener> {
    let s = bound_socket(addr, socket2::Type::STREAM)?;
    s.listen(1024)?;
    tokio::net::TcpListener::from_std(s.into())
}

/// A UDP socket on `addr` (see [`bound_socket`]). Needs the runtime.
pub fn udp_socket(addr: SocketAddr) -> std::io::Result<udp::Socket> {
    udp::Socket::new(bound_socket(addr, socket2::Type::DGRAM)?.into(), addr)
}

/// Parses an IP address of `flag`; whitespace around it is ignored.
pub fn parse_ip(flag: &str, text: &str) -> Result<IpAddr, Error> {
    text.trim().parse().map_err(|_| {
        Error::Config(format!(
            "{flag} {text:?}: want an IP address, e.g. 127.0.0.1 or ::1"
        ))
    })
}

/// Warns that the listener `what` binds every address, which production
/// should not: `flag` is what to set.
pub fn warn_every_address(what: &str, flag: &str) {
    tracing::warn!("{what} binds every address; set {flag} to the addresses it belongs on");
}

/// The error of a failed bind of `flag`'s `addr`: a clear one when the
/// address is not on this host.
pub fn bind_error(flag: &str, addr: impl std::fmt::Display, source: std::io::Error) -> Error {
    if source.raw_os_error() == Some(libc::EADDRNOTAVAIL) {
        return Error::Config(format!("{flag} {addr}: address not on this host"));
    }
    Error::Io {
        what: format!("{flag} {addr}"),
        source,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn wildcards() {
        assert!(is_wildcard(&a("0.0.0.0:53")));
        assert!(is_wildcard(&a("[::]:53")));
        assert!(!is_wildcard(&a("192.0.2.1:53")));
        assert!(!is_wildcard(&a("[2001:db8::1]:53")));
    }

    #[test]
    fn overlap_is_refused() {
        let bad = |l: &[&str]| {
            let l: Vec<_> = l.iter().map(|s| a(s)).collect();
            check_overlap("--x", &l)
        };
        assert!(bad(&["192.0.2.1:80", "192.0.2.2:80"]).is_ok());
        assert!(bad(&["192.0.2.1:80", "192.0.2.1:81"]).is_ok());
        assert!(bad(&["192.0.2.1:80", "[2001:db8::1]:80"]).is_ok());
        assert!(bad(&["0.0.0.0:80", "[2001:db8::1]:80"]).is_ok());
        assert!(bad(&["0.0.0.0:80", "[::]:81"]).is_ok());
        let e = bad(&["192.0.2.1:80", "192.0.2.1:80"])
            .unwrap_err()
            .to_string();
        assert!(e.starts_with("--x: ") && e.contains("overlap"), "{e}");
        assert!(bad(&["0.0.0.0:80", "192.0.2.1:80"]).is_err());
        assert!(bad(&["[::]:80", "[2001:db8::1]:80"]).is_err());
        assert!(bad(&["[::]:80", "192.0.2.1:80"]).is_err());
        assert!(bad(&["[::]:80", "0.0.0.0:80"]).is_err());
    }

    #[test]
    fn address_not_on_host() {
        let e = std::io::Error::from_raw_os_error(libc::EADDRNOTAVAIL);
        assert_eq!(
            bind_error("--grpc-address", "192.0.2.7", e).to_string(),
            "--grpc-address 192.0.2.7: address not on this host"
        );
        let e = std::io::Error::from_raw_os_error(libc::EADDRINUSE);
        assert!(
            bind_error("--grpc-address", "192.0.2.7", e)
                .to_string()
                .starts_with("--grpc-address 192.0.2.7: ")
        );
    }

    #[test]
    fn ip_parsing() {
        assert_eq!(
            parse_ip("--x", " 127.0.0.1 ").unwrap(),
            IpAddr::from([127, 0, 0, 1])
        );
        assert!(parse_ip("--x", "localhost").is_err());
    }
}
