//! Which addresses the node binds. In production `listen` names the node's
//! public anycast addresses; a wildcard is for development and warns.

use std::net::{IpAddr, SocketAddr};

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

/// Refuses a list in which two addresses overlap.
pub fn check_overlap(addrs: &[SocketAddr]) -> Result<(), String> {
    for (i, a) in addrs.iter().enumerate() {
        for b in &addrs[i + 1..] {
            if overlaps(a, b) {
                return Err(format!(
                    "listen: {a} and {b} overlap (the same address twice, or a wildcard next to another address on one port)"
                ));
            }
        }
    }
    Ok(())
}

/// The warning for every wildcard in `addrs`.
pub fn wildcard_warnings(addrs: &[SocketAddr]) -> Vec<String> {
    addrs
        .iter()
        .filter(|a| is_wildcard(a))
        .map(|a| {
            format!(
                "listen: {a} binds every address; list the node's public addresses instead (anycast ones, in production)"
            )
        })
        .collect()
}

/// A warning for each address that no interface of this host has. Only a
/// warning: the bind may still work (AnyIP routes, `ip_nonlocal_bind`); a
/// bind that fails says the address is not on this host. A wildcard is
/// always on the host.
pub fn missing_addresses(addrs: &[SocketAddr]) -> Vec<String> {
    let local = local_ips();
    addrs
        .iter()
        .filter(|a| !is_wildcard(a) && !has_ip(&local, a.ip()))
        .map(|a| {
            format!(
                "listen {a}: address not on this host (no interface has it); start fails unless the bind works anyway, as with an AnyIP route or net.ipv4.ip_nonlocal_bind"
            )
        })
        .collect()
}

/// Whether `ip` is among `local` (or is an IPv4 loopback address: the whole
/// 127.0.0.0/8 is local, though interfaces list only 127.0.0.1).
fn has_ip(local: &[IpAddr], ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    match ip {
        IpAddr::V4(v4) if v4.is_loopback() => true,
        _ => local.iter().any(|l| l.to_canonical() == ip),
    }
}

/// The addresses assigned to this host's interfaces.
#[cfg(unix)]
fn local_ips() -> Vec<IpAddr> {
    let mut ips = Vec::new();
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `list` with a linked list that freeifaddrs
    // releases; the entries are only read before that.
    unsafe {
        if libc::getifaddrs(&mut list) != 0 {
            return ips;
        }
        let mut p = list;
        while !p.is_null() {
            let ifa = &*p;
            if !ifa.ifa_addr.is_null() {
                match i32::from((*ifa.ifa_addr).sa_family) {
                    libc::AF_INET => {
                        let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                        ips.push(IpAddr::from(
                            u32::from_be(sin.sin_addr.s_addr).to_be_bytes(),
                        ));
                    }
                    libc::AF_INET6 => {
                        let sin6 = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                        ips.push(IpAddr::from(sin6.sin6_addr.s6_addr));
                    }
                    _ => {}
                }
            }
            p = ifa.ifa_next;
        }
        libc::freeifaddrs(list);
    }
    ips
}

#[cfg(not(unix))]
fn local_ips() -> Vec<IpAddr> {
    Vec::new()
}

/// The error of a failed bind of `addr`: a clear one when the address is
/// not on this host.
pub fn bind_error(addr: SocketAddr, net: &str, e: &std::io::Error) -> String {
    if e.raw_os_error() == Some(libc::EADDRNOTAVAIL) {
        return format!("listen {addr}: address not on this host");
    }
    format!("{net} {addr}: {e}")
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
        let w = wildcard_warnings(&[a("0.0.0.0:53"), a("192.0.2.1:53")]);
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("0.0.0.0:53") && w[0].contains("every address"));
    }

    #[test]
    fn overlap_is_refused() {
        let check = |l: &[&str]| check_overlap(&l.iter().map(|s| a(s)).collect::<Vec<_>>());
        assert!(check(&["192.0.2.1:53", "192.0.2.2:53"]).is_ok());
        assert!(check(&["192.0.2.1:53", "192.0.2.1:54"]).is_ok());
        assert!(check(&["192.0.2.1:53", "[2001:db8::1]:53"]).is_ok());
        assert!(check(&["0.0.0.0:53", "[2001:db8::1]:53"]).is_ok());
        assert!(check(&["0.0.0.0:53", "[::]:54"]).is_ok());
        assert!(check(&["192.0.2.1:53", "192.0.2.1:53"]).is_err());
        assert!(check(&["0.0.0.0:53", "192.0.2.1:53"]).is_err());
        assert!(check(&["[::]:53", "[2001:db8::1]:53"]).is_err());
        assert!(check(&["[::]:53", "192.0.2.1:53"]).is_err());
        assert!(check(&["[::]:53", "0.0.0.0:53"]).is_err());
    }

    #[test]
    fn not_on_host() {
        // Documentation ranges are never assigned.
        let w = missing_addresses(&[a("192.0.2.1:53")]);
        assert_eq!(w.len(), 1);
        assert!(
            w[0].contains("192.0.2.1:53") && w[0].contains("not on this host"),
            "{w:?}"
        );
        assert_eq!(missing_addresses(&[a("[2001:db8::1]:53")]).len(), 1);
        assert!(missing_addresses(&[a("0.0.0.0:53"), a("[::]:54")]).is_empty());
        assert!(missing_addresses(&[a("127.0.0.1:53"), a("127.0.0.2:53")]).is_empty());
    }

    #[test]
    fn bind_errors_are_clear() {
        let e = std::io::Error::from_raw_os_error(libc::EADDRNOTAVAIL);
        assert_eq!(
            bind_error(a("192.0.2.1:53"), "udp", &e),
            "listen 192.0.2.1:53: address not on this host"
        );
        let e = std::io::Error::from_raw_os_error(libc::EADDRINUSE);
        assert!(bind_error(a("192.0.2.1:53"), "udp", &e).starts_with("udp 192.0.2.1:53: "));
    }
}
