//! The addresses of zone transfer settings: a secondary zone's primaries
//! and NOTIFY targets, which the control plane sends packets to, and the
//! transfer ACL, which only the nodes read.
//!
//! The control plane only sends to public unicast addresses ([`is_global`]): a
//! customer must not make it query the networks it sits in. The hidden test
//! flag `--allow-private-transfer-addresses` lifts that for the end-to-end
//! tests on 127.0.0.1.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Whether `ip` is a public unicast address. Not global:
///
/// IPv4: `0.0.0.0/8` (this network), `10.0.0.0/8`, `172.16.0.0/12`,
/// `192.168.0.0/16` (private), `100.64.0.0/10` (shared, CGNAT),
/// `127.0.0.0/8` (loopback), `169.254.0.0/16` (link-local),
/// `192.0.0.0/24` (IETF protocol assignments), `192.0.2.0/24`,
/// `198.51.100.0/24`, `203.0.113.0/24` (documentation), `192.88.99.0/24`
/// (6to4 relay anycast), `198.18.0.0/15` (benchmarking), `224.0.0.0/4`
/// (multicast), `240.0.0.0/4` (reserved, incl. broadcast).
///
/// IPv6: `::` and `::1`, `::/96` (IPv4-compatible, deprecated),
/// `64:ff9b:1::/48` (local NAT64), `100::/64` (discard), `2001::/23` (IETF
/// special purpose, incl. Teredo `2001::/32`), `2001:db8::/32` and
/// `3fff::/20` (documentation), `fc00::/7` (unique local), `fe80::/10`
/// (link-local), `fec0::/10` (site-local, deprecated), `ff00::/8`
/// (multicast). Addresses that carry an IPv4 address are judged by it:
/// `::ffff:0:0/96` (IPv4-mapped), `64:ff9b::/96` (NAT64) and `2002::/16`
/// (6to4).
///
/// Everything else is global.
pub fn is_global(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_global_v4(ip),
        IpAddr::V6(ip) => is_global_v6(ip),
    }
}

fn is_global_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !matches!(
        (a, b, c),
        (0 | 10 | 127, _, _)
            | (100, 64..=127, _)
            | (169, 254, _)
            | (172, 16..=31, _)
            | (192, 0, 0 | 2)
            | (192, 88, 99)
            | (192, 168, _)
            | (198, 18..=19, _)
            | (198, 51, 100)
            | (203, 0, 113)
            | (224..=255, _, _)
    )
}

fn is_global_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    let embedded = |hi: u16, lo: u16| Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo));
    match s {
        // IPv4-mapped.
        [0, 0, 0, 0, 0, 0xffff, hi, lo] => is_global_v4(embedded(hi, lo)),
        // IPv4-compatible, `::` and `::1`.
        [0, 0, 0, 0, 0, 0, _, _] => false,
        // NAT64 well-known prefix.
        [0x64, 0xff9b, 0, 0, 0, 0, hi, lo] => is_global_v4(embedded(hi, lo)),
        // Local-use NAT64.
        [0x64, 0xff9b, 1, ..] => false,
        // Discard-only.
        [0x100, 0, 0, 0, ..] => false,
        // IETF protocol assignments (2001::/23), documentation.
        [0x2001, 0..=0x1ff, ..] | [0x2001, 0xdb8, ..] => false,
        // 6to4.
        [0x2002, hi, lo, ..] => is_global_v4(embedded(hi, lo)),
        // Documentation (3fff::/20).
        [0x3fff, 0..=0x0fff, ..] => false,
        // Unique local, link-local, site-local, multicast.
        [first, ..] => !matches!(first, 0xfc00..=0xfdff | 0xfe80..=0xffff),
    }
}

/// The most primaries a secondary zone may have.
pub const MAX_PRIMARIES: usize = 8;
/// The most NOTIFY targets a zone may have.
pub const MAX_NOTIFY: usize = 16;
/// The most entries of a transfer ACL.
pub const MAX_ALLOW: usize = 32;
/// The widest networks a transfer ACL takes.
pub const MIN_PREFIX_V4: u8 = 8;
pub const MIN_PREFIX_V6: u8 = 32;

/// A server address as the settings take it: `192.0.2.1`,
/// `192.0.2.1:5353`, `2001:db8::1` or `[2001:db8::1]:5353`; port 53 unless
/// given. `what` names the list in errors. With `allow_private`, addresses
/// that are not public pass too.
pub fn server(text: &str, what: &str, allow_private: bool) -> Result<SocketAddr, String> {
    let t = text.trim();
    let addr = if let Ok(ip) = t.parse::<IpAddr>() {
        SocketAddr::new(ip, 53)
    } else if let Ok(addr) = t.parse::<SocketAddr>() {
        addr
    } else {
        return Err(format!(
            "{what} {text:?}: want an IP address with an optional port, e.g. 192.0.2.1, \
             192.0.2.1:5353 or [2001:db8::1]:5353"
        ));
    };
    if addr.port() == 0 {
        return Err(format!("{what} {text:?}: port 0"));
    }
    let addr = SocketAddr::new(canonical(addr.ip()), addr.port());
    if !allow_private && !is_global(addr.ip()) {
        return Err(format!(
            "{what} {text:?}: not a public address (loopback, private, link-local, \
             documentation and other special ranges are refused)"
        ));
    }
    Ok(addr)
}

/// An IPv4-mapped IPv6 address as the IPv4 address it is.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// A server address as it is stored and shown: without port 53.
pub fn server_text(addr: SocketAddr) -> String {
    if addr.port() == 53 {
        addr.ip().to_string()
    } else {
        addr.to_string()
    }
}

/// A list of servers ([`server`]), as stored: duplicates refused, at most
/// `max`.
pub fn servers(
    list: &[String],
    what: &str,
    max: usize,
    allow_private: bool,
) -> Result<Vec<String>, String> {
    if list.len() > max {
        return Err(format!("{what}: at most {max}"));
    }
    let mut out: Vec<String> = Vec::with_capacity(list.len());
    for text in list {
        let s = server_text(server(text, what, allow_private)?);
        if out.contains(&s) {
            return Err(format!("{what} {text:?} is given twice"));
        }
        out.push(s);
    }
    Ok(out)
}

/// An entry of a transfer ACL: an address or a network (`192.0.2.0/24`,
/// `2001:db8::/48`), as stored: the network address with its prefix, an
/// address without one. Any address may be in it (it only lets others in);
/// networks wider than /8 (IPv4) or /32 (IPv6) are refused, `0.0.0.0/0`
/// and `::/0` above all.
pub fn acl_entry(text: &str) -> Result<String, String> {
    let t = text.trim();
    let bad = || {
        format!(
            "allow {text:?}: want an IP address or network, e.g. 192.0.2.1, 192.0.2.0/24 or \
             2001:db8::/48"
        )
    };
    let (ip, prefix) = match t.split_once('/') {
        None => (t.parse::<IpAddr>().map_err(|_| bad())?, None),
        Some((ip, len)) => {
            let ip = ip.parse::<IpAddr>().map_err(|_| bad())?;
            if len.is_empty() || !len.bytes().all(|b| b.is_ascii_digit()) || len.len() > 3 {
                return Err(bad());
            }
            (ip, Some(len.parse::<u8>().map_err(|_| bad())?))
        }
    };
    let mapped = ip.is_ipv6() && canonical(ip).is_ipv4();
    let ip = canonical(ip);
    let (bits, min) = match ip {
        IpAddr::V4(_) => (32, MIN_PREFIX_V4),
        IpAddr::V6(_) => (128, MIN_PREFIX_V6),
    };
    let Some(prefix) = prefix else {
        return Ok(ip.to_string());
    };
    // `::ffff:192.0.2.0/120` is 192.0.2.0/24; less than /96 is no IPv4
    // network.
    let prefix = if mapped {
        prefix.checked_sub(96).ok_or_else(|| {
            format!("allow {text:?}: an IPv4-mapped network needs a prefix of at least 96")
        })?
    } else {
        prefix
    };
    if prefix > bits {
        return Err(format!("allow {text:?}: the prefix is longer than {bits}"));
    }
    if prefix < min {
        return Err(format!(
            "allow {text:?}: networks wider than /{min} are refused"
        ));
    }
    if prefix == bits {
        return Ok(ip.to_string());
    }
    let network = match ip {
        IpAddr::V4(v4) => {
            let mask = u32::MAX << (32 - u32::from(prefix));
            IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
        }
        IpAddr::V6(v6) => {
            let mask = u128::MAX << (128 - u32::from(prefix));
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
        }
    };
    Ok(format!("{network}/{prefix}"))
}

/// A transfer ACL as stored ([`acl_entry`]): at least one entry, at most
/// [`MAX_ALLOW`], duplicates dropped.
pub fn acl(list: &[String]) -> Result<Vec<String>, String> {
    if list.is_empty() {
        return Err("allow: at least one address or network that may transfer the zone".into());
    }
    if list.len() > MAX_ALLOW {
        return Err(format!("allow: at most {MAX_ALLOW} entries"));
    }
    let mut out: Vec<String> = Vec::with_capacity(list.len());
    for text in list {
        let entry = acl_entry(text)?;
        if !out.contains(&entry) {
            out.push(entry);
        }
    }
    Ok(out)
}

/// The IP addresses of stored servers ([`server_text`]), without ports and
/// duplicates: whom a node takes NOTIFY from.
pub fn ips_of(servers: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for s in servers {
        if let Ok(addr) = server(s, "", true) {
            let ip = addr.ip().to_string();
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn global(text: &str) -> bool {
        is_global(text.parse().unwrap())
    }

    #[test]
    fn public_addresses() {
        for ip in [
            "1.1.1.1",
            "8.8.8.8",
            "9.9.9.9",
            "100.63.255.255",
            "100.128.0.0",
            "172.32.0.1",
            "2620:fe::fe",
            "2001:4860:4860::8888",
            "::ffff:1.1.1.1",
            "2002:0101:0101::1",
        ] {
            assert!(global(ip), "{ip}");
        }
        for ip in [
            "0.0.0.0",
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.255",
            "169.254.1.1",
            "192.0.2.1",
            "198.51.100.7",
            "203.0.113.9",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "3fff::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
            "2002:0a00:0001::1",
        ] {
            assert!(!global(ip), "{ip}");
        }
    }

    #[test]
    fn servers_parse_with_and_without_ports() {
        let s = |t: &str| server(t, "primaries", false).map(server_text);
        assert_eq!(s("1.1.1.1").unwrap(), "1.1.1.1");
        assert_eq!(s(" 1.1.1.1:53 ").unwrap(), "1.1.1.1");
        assert_eq!(s("1.1.1.1:5353").unwrap(), "1.1.1.1:5353");
        assert_eq!(s("2620:fe::fe").unwrap(), "2620:fe::fe");
        assert_eq!(s("[2620:fe::fe]:5353").unwrap(), "[2620:fe::fe]:5353");
        assert_eq!(s("[::ffff:1.1.1.1]:53").unwrap(), "1.1.1.1");
        for bad in ["ns1.example.com", "1.1.1.1:0", "1.1.1.1:x", "", "1.1.1"] {
            assert!(s(bad).is_err(), "{bad}");
        }
        for private in ["127.0.0.1", "10.0.0.1:53", "[::1]:53", "192.0.2.1"] {
            let e = s(private).unwrap_err();
            assert!(e.contains("not a public address"), "{e}");
            assert!(server(private, "primaries", true).is_ok(), "{private}");
        }
    }

    #[test]
    fn server_lists() {
        let list = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            servers(&list(&["1.1.1.1", "1.1.1.1:5353"]), "primaries", 8, false).unwrap(),
            ["1.1.1.1", "1.1.1.1:5353"]
        );
        let e = servers(&list(&["1.1.1.1", "1.1.1.1:53"]), "primaries", 8, false).unwrap_err();
        assert!(e.contains("twice"), "{e}");
        assert!(servers(&list(&["1.1.1.1"; 3]), "notify", 2, false).is_err());
        assert_eq!(
            ips_of(&list(&["1.1.1.1", "1.1.1.1:5353", "[2620:fe::fe]:54"])),
            ["1.1.1.1", "2620:fe::fe"]
        );
    }

    #[test]
    fn acl_entries() {
        let ok = |t: &str| acl_entry(t).unwrap();
        assert_eq!(ok("192.0.2.1"), "192.0.2.1");
        assert_eq!(ok("192.0.2.1/32"), "192.0.2.1");
        assert_eq!(ok("192.0.2.77/24"), "192.0.2.0/24");
        assert_eq!(ok("10.0.0.0/8"), "10.0.0.0/8");
        assert_eq!(ok("127.0.0.1"), "127.0.0.1");
        assert_eq!(ok("2001:db8::1"), "2001:db8::1");
        assert_eq!(ok("2001:db8:1:2::5/48"), "2001:db8:1::/48");
        assert_eq!(ok("::ffff:192.0.2.1"), "192.0.2.1");
        assert_eq!(ok("::ffff:192.0.2.77/120"), "192.0.2.0/24");
        assert_eq!(ok("::ffff:192.0.2.1/128"), "192.0.2.1");
        assert!(acl_entry("::ffff:192.0.2.0/96").is_err());
        assert!(acl_entry("::ffff:192.0.2.0/64").is_err());
        for bad in [
            "0.0.0.0/0",
            "::/0",
            "10.0.0.0/7",
            "2001:db8::/31",
            "192.0.2.1/33",
            "2001:db8::/129",
            "192.0.2.1/",
            "192.0.2.1/+8",
            "example.com",
            "",
        ] {
            assert!(acl_entry(bad).is_err(), "{bad}");
        }
        let list = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            acl(&list(&["192.0.2.1", "192.0.2.1/32"])).unwrap(),
            ["192.0.2.1"]
        );
        assert!(acl(&[]).is_err());
        assert!(acl(&vec!["192.0.2.1".to_string(); MAX_ALLOW + 1]).is_err());
    }
}
