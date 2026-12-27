//! Address policy for health probes, zone transfers and DS lookups.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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
