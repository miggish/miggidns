//! Zone names and records as the nodes serve them, so that the control plane
//! refuses data a node could only answer with SERVFAIL. The messages are
//! the API's.
//!
//! Data of the zone-file presentation types (CAA, TLSA, SSHFP, HTTPS, SVCB)
//! is parsed by [`rdata::encode`], the code the nodes serve it with; checks
//! parsing does not make (digest lengths, CAA flags and tags, SVCB alias
//! mode and targets) run on top.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::{
    rdata,
    wire::{Display, rtype},
    zonefile,
};

/// The largest TTL RFC 2181 allows; resolvers treat larger ones as 0.
pub const MAX_TTL: u32 = i32::MAX as u32;

/// ALIAS, from the private-use range (RFC 6895; PowerDNS uses the same). It
/// never appears on the wire: a node answers A and AAAA queries at an ALIAS
/// name with the target's addresses. The data is the target host name.
pub const TYPE_ALIAS: u16 = rtype::ALIAS;

/// A record as it is checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record<'a> {
    /// The owner as stored: "" or "@" for the apex, a name relative to the
    /// zone, or a fully qualified name with a trailing dot.
    pub name: &'a str,
    pub rtype: u16,
    pub ttl: u32,
    pub data: &'a str,
}

/// The types a zone can hold, with the names the API spells them with. SOA
/// and DNSKEY are not among them: the nodes build those themselves.
const TYPES: [(u16, &str); 14] = [
    (rtype::A, "A"),
    (rtype::NS, "NS"),
    (rtype::CNAME, "CNAME"),
    (rtype::PTR, "PTR"),
    (rtype::MX, "MX"),
    (rtype::TXT, "TXT"),
    (rtype::AAAA, "AAAA"),
    (rtype::SRV, "SRV"),
    (rtype::CAA, "CAA"),
    (rtype::TLSA, "TLSA"),
    (rtype::SSHFP, "SSHFP"),
    (rtype::HTTPS, "HTTPS"),
    (rtype::SVCB, "SVCB"),
    (TYPE_ALIAS, "ALIAS"),
];

/// Whether a zone can hold records of type `t`.
pub fn is_record_type(t: u16) -> bool {
    TYPES.iter().any(|(n, _)| *n == t)
}

/// The type the API names `name` (upper case only); SOA is not one.
pub fn type_from_name(name: &str) -> Option<u16> {
    TYPES.iter().find(|(_, s)| *s == name).map(|(t, _)| *t)
}

/// The name of type `t` as the API spells it; "" for one it has no name
/// for.
pub fn type_name(t: u16) -> &'static str {
    match t {
        rtype::SOA => "SOA",
        rtype::DNSKEY => "DNSKEY",
        _ => TYPES.iter().find(|(n, _)| *n == t).map_or("", |(_, s)| s),
    }
}

/// A type's name for messages: as [`type_name`], else `TYPE<n>`.
fn type_display(t: u16) -> String {
    match type_name(t) {
        "" => format!("TYPE{t}"),
        name => name.to_string(),
    }
}

/// Checks a zone name and returns it as the nodes store it: lower case,
/// without the trailing dot.
pub fn zone_name(name: &str) -> Result<String, String> {
    let zone = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    check_name(&zone, false).map_err(|e| format!("zone name {name:?}: {e}"))?;
    if zone.parse::<Ipv4Addr>().is_ok() {
        return Err(format!(
            "zone name {name:?}: an IP address is not a domain; want a domain such as example.com"
        ));
    }
    if !zone.contains('.') {
        return Err(format!(
            "zone name {name:?}: want a domain such as example.com"
        ));
    }
    Ok(zone)
}

/// The owner of a record named `name` in `zone` as the nodes look it up:
/// relative to the zone, lower case, "" for the apex.
///
/// A name without a trailing dot is relative. One that spells out the zone
/// anyway ("www.example.com" in example.com) is refused rather than taken as
/// www.example.com.example.com: that is almost never what was meant.
pub fn owner(zone: &str, name: &str) -> Result<String, String> {
    let zone = zone.strip_suffix('.').unwrap_or(zone).to_ascii_lowercase();
    let mut n = name.to_ascii_lowercase();
    if n.is_empty() || n == "@" {
        return Ok(String::new());
    }
    if let Some(fqdn) = n.strip_suffix('.') {
        if fqdn == zone {
            return Ok(String::new());
        }
        let Some(rel) = fqdn.strip_suffix(&format!(".{zone}")) else {
            return Err(format!("name {name:?} is outside the zone {zone}"));
        };
        n = rel.to_string();
    } else if n == zone || n.ends_with(&format!(".{zone}")) {
        let relative = n
            .strip_suffix(zone.as_str())
            .unwrap_or(&n)
            .strip_suffix('.')
            .unwrap_or("");
        return Err(format!(
            "name {name:?} already ends in the zone name; write it relative ({relative:?}) or \
             with a trailing dot ({:?})",
            format!("{name}.")
        ));
    }
    check_name(&n, true).map_err(|e| format!("name {name:?}: {e}"))?;
    if n.len() + 1 + zone.len() > 253 {
        return Err(format!(
            "name {name:?}: longer than 253 characters with the zone"
        ));
    }
    Ok(n)
}

/// Checks a record of `zone` on its own: owner, type, TTL and data.
pub fn validate(zone: &str, r: &Record<'_>) -> Result<(), String> {
    let owner = owner(zone, r.name)?;
    if !is_record_type(r.rtype) {
        return Err(format!(
            "record type {} cannot be added",
            type_display(r.rtype)
        ));
    }
    if r.rtype == rtype::CNAME && owner.is_empty() {
        return Err(
            "a CNAME cannot be at the zone apex, which holds the SOA and NS records; use an ALIAS"
                .into(),
        );
    }
    if r.ttl > MAX_TTL {
        return Err(format!("TTL {} is larger than {MAX_TTL}", r.ttl));
    }
    check_data(r.rtype, r.data).map_err(|e| format!("{} data: {e}", type_display(r.rtype)))?;
    if matches!(r.rtype, rtype::CNAME | TYPE_ALIAS) {
        let zone = zone.strip_suffix('.').unwrap_or(zone).to_ascii_lowercase();
        let own = format!("{owner}.{zone}");
        let own = own.strip_prefix('.').unwrap_or(&own);
        if r.data
            .strip_suffix('.')
            .unwrap_or(r.data)
            .eq_ignore_ascii_case(own)
        {
            return Err(format!(
                "{} cannot point at its own name",
                if r.rtype == TYPE_ALIAS {
                    "an ALIAS"
                } else {
                    "a CNAME"
                }
            ));
        }
    }
    Ok(())
}

/// Checks `r` against the zone's other records: a CNAME stands alone at its
/// name (RFC 1034 3.6.2), an ALIAS stands in for its name's A and AAAA, and
/// no record is there twice. `others` must not contain `r` itself.
pub fn check_set(zone: &str, r: &Record<'_>, others: &[Record<'_>]) -> Result<(), String> {
    let owner = owner(zone, r.name)?;
    let at = || display(&owner);
    for o in others {
        // Stored before validation existed; such a name can't be r's.
        let Ok(o_owner) = self::owner(zone, o.name) else {
            continue;
        };
        if o_owner != owner {
            continue;
        }
        let (rt, ot) = (r.rtype, o.rtype);
        let message = if rt == rtype::CNAME && ot == rtype::CNAME {
            format!("{} already has a CNAME; a name can have only one", at())
        } else if rt == rtype::CNAME {
            format!(
                "{} already has {} records; a CNAME must be the only record at its name",
                at(),
                type_display(ot)
            )
        } else if ot == rtype::CNAME {
            format!("{} has a CNAME; no other record can be at its name", at())
        } else if rt == TYPE_ALIAS && ot == TYPE_ALIAS {
            format!("{} already has an ALIAS; a name can have only one", at())
        } else if rt == TYPE_ALIAS && is_address(ot) {
            format!(
                "{} already has {} records; an ALIAS provides the name's A and AAAA records",
                at(),
                type_display(ot)
            )
        } else if ot == TYPE_ALIAS && is_address(rt) {
            format!(
                "{} has an ALIAS, which provides its A and AAAA records",
                at()
            )
        } else if ot == rt && same_data(rt, o.data, r.data) {
            format!("{} already has this {} record", at(), type_display(rt))
        } else {
            continue;
        };
        return Err(message);
    }
    Ok(())
}

fn is_address(t: u16) -> bool {
    t == rtype::A || t == rtype::AAAA
}

fn display(owner: &str) -> String {
    if owner.is_empty() {
        "the zone apex".into()
    } else {
        owner.into()
    }
}

/// An IPv4 or IPv6 address, an IPv6 one possibly with a zone
/// (`fe80::1%eth0`), and whether it has one.
fn parse_addr(s: &str) -> Option<(IpAddr, bool)> {
    if let Ok(v4) = s.parse::<Ipv4Addr>() {
        return Some((IpAddr::V4(v4), false));
    }
    let (addr, zone) = match s.split_once('%') {
        Some((a, z)) if !z.is_empty() => (a, true),
        Some(_) => return None,
        None => (s, false),
    };
    addr.parse::<Ipv6Addr>()
        .ok()
        .map(|v6| (IpAddr::V6(v6), zone))
}

fn check_data(t: u16, data: &str) -> Result<(), String> {
    if data.is_empty() {
        return Err("empty".into());
    }
    match t {
        rtype::A => match parse_addr(data) {
            Some((IpAddr::V4(_), _)) => Ok(()),
            _ => Err(format!("{data:?} is not an IPv4 address")),
        },
        rtype::AAAA => match parse_addr(data) {
            Some((IpAddr::V6(v6), false)) if v6.to_ipv4_mapped().is_none() => Ok(()),
            _ => Err(format!("{data:?} is not an IPv6 address")),
        },
        rtype::NS | rtype::CNAME | rtype::PTR | TYPE_ALIAS => check_host(data, false),
        rtype::MX => {
            let v: Vec<&str> = data.split_whitespace().collect();
            if v.len() != 2 {
                return Err(format!("{data:?}: want \"<preference> <host>\""));
            }
            if uint16(v[0]).is_none() {
                return Err(format!(
                    "preference {:?} is not a number from 0 to 65535",
                    v[0]
                ));
            }
            // "." is the null MX of RFC 7505: the domain takes no mail.
            check_host(v[1], true)
        }
        rtype::SRV => {
            let v: Vec<&str> = data.split_whitespace().collect();
            if v.len() != 4 {
                return Err(format!(
                    "{data:?}: want \"<priority> <weight> <port> <target>\""
                ));
            }
            for (what, f) in ["priority", "weight", "port"].iter().zip(&v[..3]) {
                if uint16(f).is_none() {
                    return Err(format!("{what} {f:?} is not a number from 0 to 65535"));
                }
            }
            // "." says the service is not offered (RFC 2782).
            check_host(v[3], true)
        }
        rtype::TXT => {
            // Served as 255-byte strings, each with a length byte; the RDATA
            // must fit in 65535 bytes.
            if data.len() + data.len().div_ceil(255) > u16::MAX as usize {
                return Err("longer than a TXT record can hold".into());
            }
            // Escapes the nodes cannot take (a trailing backslash, \DDD
            // above 255) are refused.
            rdata::encode(rtype::TXT, data, &mut Vec::new())?;
            Ok(())
        }
        rtype::CAA | rtype::TLSA | rtype::SSHFP | rtype::HTTPS | rtype::SVCB => {
            let rd = presentation(t, data)?;
            check_presentation(t, data, &rd)
        }
        _ => Ok(()),
    }
}

/// The wire RDATA of `data`, zone-file presentation rdata of a CAA, TLSA,
/// SSHFP, HTTPS or SVCB record, as the nodes serve it.
pub fn presentation(t: u16, data: &str) -> Result<Vec<u8>, String> {
    if !matches!(
        t,
        rtype::CAA | rtype::TLSA | rtype::SSHFP | rtype::HTTPS | rtype::SVCB
    ) {
        return Err(format!("type {} has no presentation data", type_display(t)));
    }
    // One record's rdata, one line: a line break would let data carry
    // further records or directives.
    if data.contains(['\n', '\r']) {
        return Err("must be a single line".into());
    }
    if data.trim().is_empty() {
        return Err("empty".into());
    }
    let mut rd = Vec::new();
    rdata::encode(t, data, &mut rd).map_err(|e| format!("{data:?}: {e}"))?;
    Ok(rd)
}

/// What parsing does not check: hex fields, digest lengths, CAA flags and
/// tags, SVCB alias mode and targets.
fn check_presentation(t: u16, data: &str, rd: &[u8]) -> Result<(), String> {
    let short = || format!("{data:?} is not {} data", type_display(t));
    match t {
        rtype::CAA => {
            let (&flags, rest) = rd.split_first().ok_or_else(short)?;
            if flags != 0 && flags != 128 {
                return Err(format!(
                    "flags {flags}: only 0 and 128 (critical) are defined"
                ));
            }
            let (&len, rest) = rest.split_first().ok_or_else(short)?;
            let tag = rest.get(..len as usize).ok_or_else(short)?;
            if tag.is_empty() {
                return Err("empty tag".into());
            }
            if !tag.iter().all(u8::is_ascii_alphanumeric) {
                return Err(format!(
                    "tag {:?}: only letters and digits are allowed",
                    String::from_utf8_lossy(tag)
                ));
            }
            Ok(())
        }
        rtype::TLSA => {
            // Matching type 1 is SHA-256, 2 SHA-512 (RFC 6698); 0 the full
            // data.
            let matching = *rd.get(2).ok_or_else(short)?;
            let want = match matching {
                1 => 32,
                2 => 64,
                _ => 0,
            };
            check_digest("certificate data", &fields_from(data, 3), want)
        }
        rtype::SSHFP => {
            // Fingerprint type 1 is SHA-1 (RFC 4255), 2 SHA-256 (RFC 6594).
            let fp_type = *rd.get(1).ok_or_else(short)?;
            let want = match fp_type {
                1 => 20,
                2 => 32,
                _ => 0,
            };
            check_digest("fingerprint", &fields_from(data, 2), want)
        }
        rtype::HTTPS | rtype::SVCB => {
            if rd.len() < 3 {
                return Err(short());
            }
            let priority = u16::from_be_bytes([rd[0], rd[1]]);
            let target_len = rdata::name_len(&rd[2..]);
            if priority == 0 && rd.len() > 2 + target_len {
                return Err("priority 0 (alias mode) takes no parameters".into());
            }
            let target = Display(&rd[2..2 + target_len]).to_string();
            check_host(&target, true)
        }
        _ => Ok(()),
    }
}

/// The whitespace-separated fields of `data` from the `skip`th on, joined:
/// a hex field split over several tokens is one field.
fn fields_from(data: &str, skip: usize) -> String {
    data.split_whitespace().skip(skip).collect()
}

/// Checks that `hex` is non-empty hex and, when `want` is not 0, decodes to
/// `want` bytes.
fn check_digest(what: &str, hex: &str, want: usize) -> Result<(), String> {
    let valid = !hex.is_empty()
        && hex.len().is_multiple_of(2)
        && hex.bytes().all(|b| b.is_ascii_hexdigit());
    if !valid {
        return Err(format!("{what} {hex:?} is not hex"));
    }
    let len = hex.len() / 2;
    if want != 0 && len != want {
        return Err(format!("{what} is {len} bytes, this type needs {want}"));
    }
    Ok(())
}

/// Checks a target name. The nodes take it as fully qualified with or
/// without the trailing dot, so a single label ("mail") would point at a
/// top-level domain, and is refused. `root` allows "." itself.
fn check_host(data: &str, root: bool) -> Result<(), String> {
    if data == "." {
        return if root {
            Ok(())
        } else {
            Err(r#""." is not a host name"#.into())
        };
    }
    let host = data.strip_suffix('.').unwrap_or(data);
    check_name(host, false).map_err(|e| format!("host {data:?}: {e}"))?;
    if host.parse::<Ipv4Addr>().is_ok() {
        return Err(format!("host {data:?} is an IP address; a name is needed"));
    }
    if !host.contains('.') {
        return Err(format!(
            "host {data:?} is a single label; write the full name, e.g. {host}.example.com"
        ));
    }
    Ok(())
}

/// Checks a name without the trailing dot: labels of 1 to 63 letters,
/// digits, hyphens or underscores (as in _dmarc), 253 characters at most.
/// `wildcard` allows "*" as the leftmost label.
fn check_name(name: &str, wildcard: bool) -> Result<(), String> {
    if name.is_empty() {
        return Err("empty".into());
    }
    if name.len() > 253 {
        return Err("longer than 253 characters".into());
    }
    for (i, label) in name.split('.').enumerate() {
        if label == "*" && wildcard && i == 0 {
            continue;
        }
        if label.is_empty() {
            return Err("empty label".into());
        }
        if label.len() > 63 {
            return Err(format!("label {label:?} is longer than 63 characters"));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!("label {label:?} starts or ends with a hyphen"));
        }
        if let Some(c) = label
            .chars()
            .find(|c| !(c.is_ascii_alphanumeric() || *c == '-' || *c == '_'))
        {
            return Err(format!(
                "label {label:?} has {c:?}; use letters, digits, '-' and '_'"
            ));
        }
    }
    Ok(())
}

/// A decimal number from 0 to 65535, digits only.
fn uint16(s: &str) -> Option<u16> {
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Whether `a` and `b`, data of type `t`, are the same record. Dynamic
/// updates delete records by their data, which arrives in another spelling
/// than the API stored it in.
pub fn same_data(t: u16, a: &str, b: &str) -> bool {
    match t {
        rtype::A | rtype::AAAA => {
            if let (Some(x), Some(y)) = (parse_addr(a), parse_addr(b)) {
                return x.0 == y.0;
            }
        }
        rtype::NS | rtype::CNAME | rtype::PTR => {
            return a
                .strip_suffix('.')
                .unwrap_or(a)
                .eq_ignore_ascii_case(b.strip_suffix('.').unwrap_or(b));
        }
        rtype::MX | rtype::SRV => {
            let (x, y): (Vec<&str>, Vec<&str>) = (
                a.split_whitespace().collect(),
                b.split_whitespace().collect(),
            );
            if x.len() != y.len() || x.is_empty() {
                return a == b;
            }
            let last = x.len() - 1;
            if !(0..last).all(|i| same_number(x[i], y[i])) {
                return false;
            }
            return x[last]
                .strip_suffix('.')
                .unwrap_or(x[last])
                .eq_ignore_ascii_case(y[last].strip_suffix('.').unwrap_or(y[last]));
        }
        rtype::CAA | rtype::TLSA | rtype::SSHFP | rtype::HTTPS | rtype::SVCB => {
            // `0 issue "ca.example"` and `0 issue ca.example` are one record,
            // as are hex digests in either case: the same wire data.
            if let (Ok(x), Ok(y)) = (presentation(t, a), presentation(t, b)) {
                return canonical(t, x) == canonical(t, y);
            }
        }
        // Quotes, escapes and where the text is split into strings do not
        // count: updates and imports store the strings joined into one.
        rtype::TXT if [a, b].iter().any(|d| d.contains(['"', '\\'])) => {
            if let (Ok(x), Ok(y)) = (
                zonefile::canonical_data(t, a),
                zonefile::canonical_data(t, b),
            ) {
                return x == y;
            }
        }
        _ => {}
    }
    a == b
}

/// RDATA with the SVCB/HTTPS target in lower case, as names compare.
fn canonical(t: u16, mut rd: Vec<u8>) -> Vec<u8> {
    if matches!(t, rtype::HTTPS | rtype::SVCB) && rd.len() > 2 {
        let len = rdata::name_len(&rd[2..]);
        rd[2..2 + len].make_ascii_lowercase();
    }
    rd
}

/// MX and SRV numbers compare by value: "010" is 10.
fn same_number(a: &str, b: &str) -> bool {
    match (uint16(a), uint16(b)) {
        (Some(x), Some(y)) => x == y,
        _ => a == b,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZONE: &str = "example.com";
    const SHA256_HEX: &str = "2bb183af0e0f4ff10d4bb0e1aee4f7f3df6c4b6d18f7f37bd3bb56a7b1e0c0d1";

    fn rec<'a>(name: &'a str, rtype: u16, data: &'a str) -> Record<'a> {
        Record {
            name,
            rtype,
            ttl: 0,
            data,
        }
    }

    /// Records the node serves (its golden tests answer them).
    #[test]
    fn validate_accepts() {
        let long = "x".repeat(600);
        let tlsa = format!("3 1 1 {SHA256_HEX}");
        let sshfp = format!("4 2 {SHA256_HEX}");
        let valid = [
            rec("", rtype::A, "192.0.2.1"),
            rec("@", rtype::AAAA, "2001:db8::1"),
            rec("www", rtype::CNAME, "example.net."),
            rec("WWW2", rtype::CNAME, "Host.Example.net"),
            rec("mail.example.com.", rtype::A, "192.0.2.2"),
            rec("example.com.", rtype::NS, "ns1.example.com."),
            rec("sub", rtype::NS, "ns.other.example"),
            rec("", rtype::MX, "10 mail.example.com."),
            rec("nomail", rtype::MX, "0 ."),
            rec("_sip._tcp", rtype::SRV, "10 60 5060 sip.example.com"),
            rec("_none._tcp", rtype::SRV, "0 0 0 ."),
            rec("1.2", rtype::PTR, "host.example.com."),
            rec("_dmarc", rtype::TXT, "v=DMARC1; p=none"),
            rec("long", rtype::TXT, &long),
            rec("*", rtype::A, "192.0.2.3"),
            Record {
                ttl: MAX_TTL,
                ..rec("*.dev", rtype::A, "192.0.2.4")
            },
            Record {
                ttl: 60,
                ..rec("a-b_c", rtype::A, "192.0.2.5")
            },
            rec(
                "",
                rtype::CAA,
                r#"0 issue "letsencrypt.org; validationmethods=dns-01""#,
            ),
            rec("", rtype::CAA, r#"128 iodef "mailto:security@example.com""#),
            rec("_443._tcp.www", rtype::TLSA, &tlsa),
            rec("_25._tcp.mail", rtype::TLSA, "3 0 0 abcdef"),
            rec("host", rtype::SSHFP, &sshfp),
            rec("", rtype::HTTPS, "1 . alpn=h2,h3"),
            rec("cdn", rtype::HTTPS, "0 cdn.example.net."),
            rec("_dns", rtype::SVCB, "1 dns.example.net alpn=dot port=853"),
            rec("app", TYPE_ALIAS, "app.example.net"),
        ];
        for r in &valid {
            assert_eq!(validate(ZONE, r), Ok(()), "{r:?}");
        }
    }

    #[test]
    fn validate_rejects() {
        let txt = "x".repeat(65400);
        let long_label = "a".repeat(64);
        let long_name = format!("{}x", "abcdefghi.".repeat(25));
        let tlsa_wrong = format!("3 1 2 {SHA256_HEX}");
        let sshfp_wrong = format!("4 1 {SHA256_HEX}");
        let cases: Vec<(&str, Record<'_>)> = vec![
            (
                "SOA",
                rec(
                    "",
                    rtype::SOA,
                    "ns1.example.com. host.example.com. 1 2 3 4 5",
                ),
            ),
            ("DNSKEY", rec("", rtype::DNSKEY, "257 3 13 AAAA")),
            ("unknown type", rec("", 9999, "x")),
            ("A not an address", rec("", rtype::A, "foo")),
            ("A with IPv6", rec("", rtype::A, "2001:db8::1")),
            ("A with port", rec("", rtype::A, "192.0.2.1:53")),
            ("AAAA with IPv4", rec("", rtype::AAAA, "192.0.2.1")),
            ("AAAA mapped IPv4", rec("", rtype::AAAA, "::ffff:192.0.2.1")),
            ("AAAA with zone", rec("", rtype::AAAA, "fe80::1%eth0")),
            ("empty data", rec("", rtype::TXT, "")),
            ("CNAME at apex", rec("@", rtype::CNAME, "example.net.")),
            (
                "CNAME at apex fqdn",
                rec("example.com.", rtype::CNAME, "example.net."),
            ),
            ("CNAME single label", rec("www", rtype::CNAME, "mail")),
            ("CNAME to root", rec("www", rtype::CNAME, ".")),
            ("CNAME with space", rec("www", rtype::CNAME, "a b.example.")),
            ("CNAME empty label", rec("www", rtype::CNAME, "a..example.")),
            ("NS single label", rec("sub", rtype::NS, "ns1")),
            ("MX one field", rec("", rtype::MX, "mail.example.com.")),
            (
                "MX big preference",
                rec("", rtype::MX, "70000 mail.example.com."),
            ),
            ("MX negative", rec("", rtype::MX, "-1 mail.example.com.")),
            ("MX single label", rec("", rtype::MX, "10 mail")),
            (
                "SRV three fields",
                rec("_sip._tcp", rtype::SRV, "10 60 sip.example.com"),
            ),
            (
                "SRV bad port",
                rec("_sip._tcp", rtype::SRV, "10 60 99999 sip.example.com"),
            ),
            (
                "TTL too large",
                Record {
                    ttl: MAX_TTL + 1,
                    ..rec("", rtype::A, "192.0.2.1")
                },
            ),
            ("TXT too long", rec("", rtype::TXT, &txt)),
            (
                "name outside zone",
                rec("www.example.net.", rtype::A, "192.0.2.1"),
            ),
            (
                "name spells out zone",
                rec("www.example.com", rtype::A, "192.0.2.1"),
            ),
            ("name is zone", rec("example.com", rtype::A, "192.0.2.1")),
            ("name with space", rec("a b", rtype::A, "192.0.2.1")),
            ("name empty label", rec("a..b", rtype::A, "192.0.2.1")),
            ("wildcard inside", rec("a.*", rtype::A, "192.0.2.1")),
            ("partial wildcard", rec("a*", rtype::A, "192.0.2.1")),
            ("long label", rec(&long_label, rtype::A, "192.0.2.1")),
            ("long name", rec(&long_name, rtype::A, "192.0.2.1")),
            (
                "CAA undefined flag",
                rec("", rtype::CAA, r#"1 issue "letsencrypt.org""#),
            ),
            (
                "CAA tag punctuation",
                rec("", rtype::CAA, r#"0 iss-ue "letsencrypt.org""#),
            ),
            ("CAA garbage", rec("", rtype::CAA, "nonsense")),
            (
                "CAA trailing tokens",
                rec("", rtype::CAA, r#"0 issue "x" IN A 192.0.2.1"#),
            ),
            (
                "CAA second line",
                rec("", rtype::CAA, "0 issue \"x\"\nevil. 0 IN A 192.0.2.1"),
            ),
            ("CAA unbalanced", rec("", rtype::CAA, r#"0 issue ( "x""#)),
            ("TLSA not hex", rec("_443._tcp", rtype::TLSA, "3 1 1 zz")),
            (
                "TLSA wrong digest length",
                rec("_443._tcp", rtype::TLSA, &tlsa_wrong),
            ),
            ("SSHFP no fingerprint", rec("host", rtype::SSHFP, "4 2")),
            (
                "SSHFP SHA-1 length",
                rec("host", rtype::SSHFP, &sshfp_wrong),
            ),
            (
                "HTTPS alias with params",
                rec("", rtype::HTTPS, "0 cdn.example.net. alpn=h2"),
            ),
            (
                "SVCB single label target",
                rec("_dns", rtype::SVCB, "1 dns alpn=dot"),
            ),
            ("ALIAS single label", rec("", TYPE_ALIAS, "app")),
            ("ALIAS not a name", rec("", TYPE_ALIAS, "not a name")),
            (
                "ALIAS to itself",
                rec("app", TYPE_ALIAS, "APP.example.com."),
            ),
            (
                "ALIAS at apex to the apex",
                rec("", TYPE_ALIAS, "example.com"),
            ),
        ];
        for (name, r) in &cases {
            assert!(validate(ZONE, r).is_err(), "{name}: accepted {r:?}");
        }
    }

    #[test]
    fn messages_as_go_writes_them() {
        assert_eq!(
            validate(ZONE, &rec("@", rtype::A, "not an address")),
            Err(r#"A data: "not an address" is not an IPv4 address"#.into())
        );
        assert_eq!(
            validate(ZONE, &rec("www.example.com", rtype::A, "192.0.2.1")),
            Err(r#"name "www.example.com" already ends in the zone name; write it relative ("www") or with a trailing dot ("www.example.com.")"#.into())
        );
        assert_eq!(
            validate(ZONE, &rec("@", rtype::CNAME, "example.net.")),
            Err("a CNAME cannot be at the zone apex, which holds the SOA and NS records; use an ALIAS".into())
        );
        assert_eq!(
            validate(ZONE, &rec("", rtype::SOA, "x")),
            Err("record type SOA cannot be added".into())
        );
        assert_eq!(
            validate(ZONE, &rec("", rtype::MX, "10 mail")),
            Err(r#"MX data: host "mail" is a single label; write the full name, e.g. mail.example.com"#.into())
        );
        assert_eq!(
            zone_name("com"),
            Err(r#"zone name "com": want a domain such as example.com"#.into())
        );
    }

    #[test]
    fn owners() {
        for (name, want) in [
            ("", ""),
            ("@", ""),
            ("example.com.", ""),
            ("EXAMPLE.com.", ""),
            ("www", "www"),
            ("WWW", "www"),
            ("www.example.com.", "www"),
            ("a.b", "a.b"),
            ("*.dev", "*.dev"),
        ] {
            assert_eq!(owner("Example.COM.", name).as_deref(), Ok(want), "{name:?}");
        }
    }

    #[test]
    fn zone_names() {
        for (input, want) in [
            ("example.com", Some("example.com")),
            ("Example.COM.", Some("example.com")),
            ("a.b.example", Some("a.b.example")),
            ("xn--bcher-kva", None),
            ("com", None),
            ("", None),
            (".", None),
            ("exa mple.com", None),
            ("*.example.com", None),
            ("a..example", None),
        ] {
            assert_eq!(zone_name(input).ok().as_deref(), want, "{input:?}");
        }
    }

    #[test]
    fn sets() {
        let zone = [
            rec("www", rtype::CNAME, "example.net."),
            rec("", rtype::A, "192.0.2.1"),
            rec("mx-only", rtype::MX, "10 mail.example.com."),
            rec("", rtype::MX, "10 mail.example.com."),
            rec("ns", rtype::NS, "ns1.example.net."),
            rec("_sip._tcp", rtype::SRV, "1 2 5060 sip.example.com."),
        ];
        for (name, r, ok) in [
            (
                "second CNAME",
                rec("www", rtype::CNAME, "example.org."),
                false,
            ),
            (
                "A next to CNAME",
                rec("WWW.example.com.", rtype::A, "192.0.2.9"),
                false,
            ),
            (
                "CNAME next to A",
                rec("api", rtype::CNAME, "x.example.net."),
                true,
            ),
            (
                "CNAME next to apex data",
                rec("ns", rtype::CNAME, "x.example.net."),
                false,
            ),
            ("duplicate A", rec("@", rtype::A, "192.0.2.1"), false),
            ("second A", rec("@", rtype::A, "192.0.2.2"), true),
            (
                "duplicate MX",
                rec("", rtype::MX, "10  MAIL.example.com"),
                false,
            ),
            (
                "other MX preference",
                rec("", rtype::MX, "20 mail.example.com."),
                true,
            ),
            (
                "MX preference with zero",
                rec("", rtype::MX, "010 mail.example.com."),
                false,
            ),
            (
                "SRV fields with zeros",
                rec("_sip._tcp", rtype::SRV, "01 002 05060 SIP.example.com"),
                false,
            ),
            (
                "other SRV port",
                rec("_sip._tcp", rtype::SRV, "1 2 5061 sip.example.com."),
                true,
            ),
            (
                "duplicate NS",
                rec("ns", rtype::NS, "NS1.example.net"),
                false,
            ),
            (
                "same data other type",
                rec("", rtype::TXT, "192.0.2.1"),
                true,
            ),
            (
                "ALIAS next to A",
                rec("@", TYPE_ALIAS, "app.example.net"),
                false,
            ),
            (
                "ALIAS next to MX only",
                rec("mx-only", TYPE_ALIAS, "app.example.net"),
                true,
            ),
            (
                "ALIAS next to CNAME",
                rec("www", TYPE_ALIAS, "app.example.net"),
                false,
            ),
            (
                "CAA next to A",
                rec("@", rtype::CAA, r#"0 issue "letsencrypt.org""#),
                true,
            ),
        ] {
            assert_eq!(
                check_set(ZONE, &r, &zone).is_ok(),
                ok,
                "{name}: {:?}",
                check_set(ZONE, &r, &zone)
            );
        }
        // Records stored before validation existed must not block changes.
        assert_eq!(
            check_set(
                ZONE,
                &rec("www", rtype::A, "192.0.2.1"),
                &[rec("bad name", rtype::CNAME, "x")]
            ),
            Ok(())
        );
    }

    #[test]
    fn malformed_targets_are_refused() {
        let bad = [
            rec("www", rtype::CNAME, "192.0.2.1"),
            rec("www", rtype::CNAME, "192.0.2.1."),
            rec("www", rtype::NS, "192.0.2.1"),
            rec("www", rtype::PTR, "192.0.2.1"),
            rec("www", rtype::MX, "10 192.0.2.1"),
            rec("www", rtype::SRV, "1 2 3 192.0.2.1"),
            rec("www", rtype::CNAME, "-bad.example.net"),
            rec("www", rtype::CNAME, "bad-.example.net"),
            rec("-bad", rtype::A, "192.0.2.1"),
            rec("a.-bad", rtype::A, "192.0.2.1"),
            rec("www", rtype::CNAME, "www.example.com."),
            rec("www", rtype::CNAME, "WWW.Example.com"),
            rec("a.b", rtype::CNAME, "a.b.example.com."),
            rec("t", rtype::TXT, "abc\\"),
            rec("t", rtype::TXT, "\\999"),
        ];
        for r in bad {
            assert!(validate(ZONE, &r).is_err(), "{r:?}");
        }
        assert_eq!(
            validate(ZONE, &rec("www", rtype::CNAME, "www.example.com.")),
            Err("a CNAME cannot point at its own name".into())
        );
        for z in ["1.2.3.4", "-a1.test", "a1-.test", "a.-b.test", "10.0.0.1."] {
            assert!(zone_name(z).is_err(), "{z:?}");
        }
        // Underscores, wildcards, inner hyphens, numeric names that are no
        // IPv4 address stay valid.
        for r in [
            rec("_dmarc", rtype::TXT, "v=DMARC1"),
            rec("_sip._tcp", rtype::SRV, "1 2 3 sip.example.net."),
            rec("*", rtype::A, "192.0.2.1"),
            rec("*.a-b", rtype::A, "192.0.2.1"),
            rec("www", rtype::CNAME, "x-y.example.net"),
            rec("www", rtype::CNAME, "1.2.3.example.net"),
            rec("www", rtype::CNAME, "_a.example.net"),
        ] {
            assert_eq!(validate(ZONE, &r), Ok(()), "{r:?}");
        }
        assert!(zone_name("1.2.3.4.test").is_ok());
    }

    #[test]
    fn alias_sets() {
        let zone = [
            rec("", TYPE_ALIAS, "app.example.net."),
            rec("", rtype::MX, "10 mail.example.com."),
        ];
        for (name, r, ok) in [
            ("A next to ALIAS", rec("@", rtype::A, "192.0.2.1"), false),
            (
                "AAAA next to ALIAS",
                rec("example.com.", rtype::AAAA, "2001:db8::1"),
                false,
            ),
            (
                "second ALIAS",
                rec("", TYPE_ALIAS, "other.example.net."),
                false,
            ),
            (
                "TXT next to ALIAS",
                rec("", rtype::TXT, "v=spf1 -all"),
                true,
            ),
            ("A elsewhere", rec("www", rtype::A, "192.0.2.1"), true),
        ] {
            assert_eq!(check_set(ZONE, &r, &zone).is_ok(), ok, "{name}");
        }
    }

    #[test]
    fn same_presentation() {
        let upper = SHA256_HEX.to_uppercase();
        for (t, a, b, same) in [
            (
                rtype::CAA,
                r#"0 issue "letsencrypt.org""#.to_string(),
                "0 issue letsencrypt.org".to_string(),
                true,
            ),
            (
                rtype::CAA,
                r#"0 issue "letsencrypt.org""#.into(),
                r#"0 issue "pki.goog""#.into(),
                false,
            ),
            (
                rtype::TLSA,
                format!("3 1 1 {SHA256_HEX}"),
                format!("3 1 1 {upper}"),
                true,
            ),
            (
                rtype::TLSA,
                format!("3 1 1 {SHA256_HEX}"),
                format!("3 1 2 {SHA256_HEX}"),
                false,
            ),
            (
                rtype::HTTPS,
                "1 CDN.example.net alpn=h2".into(),
                "1 cdn.example.net. alpn=h2".into(),
                true,
            ),
        ] {
            assert_eq!(same_data(t, &a, &b), same, "{a:?} {b:?}");
        }
        assert!(presentation(rtype::A, "192.0.2.1").is_err());
    }

    #[test]
    fn same_txt() {
        let long = "x".repeat(300);
        let split = format!("\"{}\" \"{}\"", &long[..255], &long[255..]);
        for (a, b, same) in [
            ("a b", "a b", true),
            ("a b", "\"a b\"", true),
            ("a b", "\"a \" \"b\"", true),
            ("a b", "a\\032b", true),
            ("say \\\"hi\\\"", "say \"hi\"", true),
            ("\u{e9}", "\\195\\169", true),
            (long.as_str(), split.as_str(), true),
            ("a b", "A b", false),
            ("a b", "a  b", false),
            ("a b", " a b", false),
            ("a b", "\"a\" \"b\"", false),
            // Data that does not parse, stored before it was checked.
            ("\"a", "\"a", true),
            ("\"a", "a", false),
        ] {
            assert_eq!(same_data(rtype::TXT, a, b), same, "{a:?} {b:?}");
            assert_eq!(same_data(rtype::TXT, b, a), same, "{b:?} {a:?}");
        }
    }

    #[test]
    fn type_names() {
        assert_eq!(type_from_name("A"), Some(rtype::A));
        assert_eq!(type_from_name("ALIAS"), Some(TYPE_ALIAS));
        assert_eq!(type_from_name("a"), None);
        assert_eq!(type_from_name("SOA"), None);
        assert_eq!(type_name(rtype::SOA), "SOA");
        assert_eq!(type_name(9999), "");
    }
}
