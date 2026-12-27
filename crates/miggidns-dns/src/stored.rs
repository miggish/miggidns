//! Wire RDATA to stored record data (the `data` column): how records that
//! arrive on the wire, in RFC 2136 dynamic updates, are stored. The inverse
//! of [`crate::rdata::encode`]: a record the API stored comes back from the
//! wire as the same record ([`crate::record::same_data`]).
//!
//! The spelling is the one earlier versions stored, so that both read each
//! other's rows the same way:
//!
//! - names as they came, labels joined with dots, a trailing dot;
//! - TXT strings joined into one, `"` and `\` escaped with a backslash and
//!   other bytes outside printable ASCII as `\DDD`: the nodes serve TXT data in
//!   255-byte strings, so a DKIM key split into several strings comes back the
//!   same. Text that is empty or only spaces is in quotes, as the checks take
//!   it only so;
//! - TLSA digests in lower case, SSHFP fingerprints in upper case;
//! - CAA as `<flag> <tag> "<value>"`;
//! - SVCB and HTTPS as `<priority> <target>` and `key="value"` per parameter.

use std::net::{Ipv4Addr, Ipv6Addr};

use base64::Engine;

use crate::wire::{Name, rtype};

/// The stored data of the RDATA at `rdata` (offset, length) in `msg`, a
/// record of type `t`; names in it may point into the message.
pub fn from_wire(msg: &[u8], t: u16, rdata: (usize, usize)) -> Result<String, String> {
    let (off, len) = rdata;
    let rd = msg.get(off..off + len).ok_or("RDATA beyond the message")?;
    let short = || format!("{} RDATA of {len} bytes", type_label(t));
    match t {
        rtype::A => {
            let b: [u8; 4] = rd.try_into().map_err(|_| short())?;
            Ok(Ipv4Addr::from(b).to_string())
        }
        rtype::AAAA => {
            let b: [u8; 16] = rd.try_into().map_err(|_| short())?;
            let ip = Ipv6Addr::from(b);
            if ip.to_ipv4_mapped().is_some() {
                return Err(format!("AAAA address {ip} is not IPv6"));
            }
            Ok(ip.to_string())
        }
        rtype::NS | rtype::CNAME | rtype::PTR => name_at(msg, off, off + len),
        rtype::MX => {
            if len < 3 {
                return Err(short());
            }
            Ok(format!(
                "{} {}",
                u16::from_be_bytes([rd[0], rd[1]]),
                name_at(msg, off + 2, off + len)?
            ))
        }
        rtype::SRV => {
            if len < 7 {
                return Err(short());
            }
            let n = |i: usize| u16::from_be_bytes([rd[i], rd[i + 1]]);
            Ok(format!(
                "{} {} {} {}",
                n(0),
                n(2),
                n(4),
                name_at(msg, off + 6, off + len)?
            ))
        }
        rtype::TXT => {
            let mut out = String::with_capacity(len);
            let mut i = 0;
            while i < rd.len() {
                let l = rd[i] as usize;
                let s = rd.get(i + 1..i + 1 + l).ok_or_else(short)?;
                for &b in s {
                    match b {
                        b'"' | b'\\' => {
                            out.push('\\');
                            out.push(b as char);
                        }
                        b' '..=b'~' => out.push(b as char),
                        _ => out.push_str(&format!("\\{b:03}")),
                    }
                }
                i += 1 + l;
            }
            // Blank text counts as no data, except in quotes.
            if len > 0 && out.trim().is_empty() {
                out = format!("\"{out}\"");
            }
            Ok(out)
        }
        rtype::TLSA => {
            if len < 3 {
                return Err(short());
            }
            Ok(format!(
                "{} {} {} {}",
                rd[0],
                rd[1],
                rd[2],
                hex(&rd[3..], false)
            ))
        }
        rtype::SSHFP => {
            if len < 2 {
                return Err(short());
            }
            Ok(format!("{} {} {}", rd[0], rd[1], hex(&rd[2..], true)))
        }
        rtype::CAA => {
            if len < 2 || rd.len() < 2 + rd[1] as usize {
                return Err(short());
            }
            let tag = &rd[2..2 + rd[1] as usize];
            let value = &rd[2 + rd[1] as usize..];
            let mut out = format!("{} {} \"", rd[0], ascii(tag)?);
            quoted(value, &mut out);
            out.push('"');
            Ok(out)
        }
        rtype::SVCB | rtype::HTTPS => svcb(msg, off, len),
        _ => Err(format!("record type {} is not supported", type_label(t))),
    }
}

fn type_label(t: u16) -> String {
    match crate::record::type_name(t) {
        "" => format!("TYPE{t}"),
        n => n.to_string(),
    }
}

/// The name at `off`, ending exactly at `end`, as text with a trailing dot.
fn name_at(msg: &[u8], off: usize, end: usize) -> Result<String, String> {
    let (name, after) = Name::parse(msg, off).ok_or("bad name in RDATA")?;
    if after != end {
        return Err("RDATA longer than its name".into());
    }
    name_text(&name)
}

/// A name as text: its labels as they are, each followed by a dot; the root
/// is ".".
fn name_text(name: &Name) -> Result<String, String> {
    let b = name.as_bytes();
    if b == [0] {
        return Ok(".".into());
    }
    let mut out = String::with_capacity(b.len());
    let mut i = 0;
    while b[i] != 0 {
        let l = b[i] as usize;
        out.push_str(ascii(&b[i + 1..i + 1 + l])?);
        out.push('.');
        i += 1 + l;
    }
    Ok(out)
}

fn ascii(b: &[u8]) -> Result<&str, String> {
    if !b.is_ascii() {
        return Err("bytes outside ASCII".into());
    }
    Ok(std::str::from_utf8(b).expect("ASCII"))
}

fn hex(b: &[u8], upper: bool) -> String {
    b.iter()
        .map(|x| {
            if upper {
                format!("{x:02X}")
            } else {
                format!("{x:02x}")
            }
        })
        .collect()
}

/// `value` as the inside of a quoted string: `\DDD` in it is read as the
/// byte it names, `\x` as x; `"` and `\` are escaped again, bytes outside
/// printable ASCII written as `\DDD`.
fn quoted(value: &[u8], out: &mut String) {
    let mut i = 0;
    while i < value.len() {
        let (b, n) = match value[i] {
            b'\\' if i + 1 == value.len() => break,
            b'\\' if value.len() - i >= 4 && value[i + 1..i + 4].iter().all(u8::is_ascii_digit) => {
                let d = |k: usize| u32::from(value[i + k] - b'0');
                ((d(1) * 100 + d(2) * 10 + d(3)) as u8, 4)
            }
            b'\\' => (value[i + 1], 2),
            b => (b, 1),
        };
        match b {
            b'"' | b'\\' => {
                out.push('\\');
                out.push(b as char);
            }
            b' '..=b'~' => out.push(b as char),
            _ => out.push_str(&format!("\\{b:03}")),
        }
        i += n;
    }
}

/// SVCB parameter keys (RFC 9460 14.3.2, RFC 9461, RFC 9540).
fn key_name(k: u16) -> String {
    match k {
        0 => "mandatory".into(),
        1 => "alpn".into(),
        2 => "no-default-alpn".into(),
        3 => "port".into(),
        4 => "ipv4hint".into(),
        5 => "ech".into(),
        6 => "ipv6hint".into(),
        7 => "dohpath".into(),
        8 => "ohttp".into(),
        65535 => String::new(),
        k => format!("key{k}"),
    }
}

fn svcb(msg: &[u8], off: usize, len: usize) -> Result<String, String> {
    let rd = &msg[off..off + len];
    if len < 3 {
        return Err(format!("SVCB RDATA of {len} bytes"));
    }
    let priority = u16::from_be_bytes([rd[0], rd[1]]);
    // The target is never compressed.
    let target = Name::parse(&rd[2..], 0).ok_or("bad SVCB target")?;
    let mut out = format!("{priority} {}", name_text(&target.0)?);
    let mut i = 2 + target.1;
    while i < rd.len() {
        let head = rd.get(i..i + 4).ok_or("SVCB parameter cut short")?;
        let key = u16::from_be_bytes([head[0], head[1]]);
        let l = u16::from_be_bytes([head[2], head[3]]) as usize;
        let v = rd.get(i + 4..i + 4 + l).ok_or("SVCB parameter cut short")?;
        let value = svcb_value(key, v)?;
        out.push_str(&format!(" {}=\"{value}\"", key_name(key)));
        i += 4 + l;
    }
    Ok(out)
}

fn svcb_value(key: u16, v: &[u8]) -> Result<String, String> {
    let bad = || format!("SVCB {} value of {} bytes", key_name(key), v.len());
    Ok(match key {
        0 => {
            if !v.len().is_multiple_of(2) {
                return Err(bad());
            }
            v.chunks(2)
                .map(|c| key_name(u16::from_be_bytes([c[0], c[1]])))
                .collect::<Vec<_>>()
                .join(",")
        }
        1 => {
            let mut out = String::new();
            let mut i = 0;
            while i < v.len() {
                let l = v[i] as usize;
                let id = v.get(i + 1..i + 1 + l).ok_or_else(bad)?;
                if i > 0 {
                    out.push(',');
                }
                for &e in id {
                    match e {
                        b'"' | b';' | b' ' => {
                            out.push('\\');
                            out.push(e as char);
                        }
                        b',' => out.push_str(r"\\\044"),
                        b'\\' => out.push_str(r"\\\092"),
                        b'!'..=b'~' => out.push(e as char),
                        _ => out.push_str(&format!("\\{e:03}")),
                    }
                }
                i += 1 + l;
            }
            out
        }
        2 | 8 => {
            if !v.is_empty() {
                return Err(bad());
            }
            String::new()
        }
        3 => {
            let b: [u8; 2] = v.try_into().map_err(|_| bad())?;
            u16::from_be_bytes(b).to_string()
        }
        4 => {
            if v.is_empty() || !v.len().is_multiple_of(4) {
                return Err(bad());
            }
            v.chunks(4)
                .map(|c| Ipv4Addr::new(c[0], c[1], c[2], c[3]).to_string())
                .collect::<Vec<_>>()
                .join(",")
        }
        5 => base64::engine::general_purpose::STANDARD.encode(v),
        6 => {
            if v.is_empty() || !v.len().is_multiple_of(16) {
                return Err(bad());
            }
            v.chunks(16)
                .map(|c| Ipv6Addr::from(<[u8; 16]>::try_from(c).unwrap()).to_string())
                .collect::<Vec<_>>()
                .join(",")
        }
        65535 => return Err("SVCB key 65535 is reserved".into()),
        _ => {
            let mut out = String::new();
            for &e in v {
                match e {
                    b'"' | b';' | b' ' | b'\\' => {
                        out.push('\\');
                        out.push(e as char);
                    }
                    b' '..=b'~' => out.push(e as char),
                    _ => out.push_str(&format!("\\{e:03}")),
                }
            }
            out
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{rdata, record};

    fn wire(t: u16, data: &str) -> Vec<u8> {
        let mut rd = Vec::new();
        rdata::encode(t, data, &mut rd).unwrap_or_else(|e| panic!("{data}: {e}"));
        rd
    }

    fn text(t: u16, rd: &[u8]) -> String {
        from_wire(rd, t, (0, rd.len())).unwrap()
    }

    #[test]
    fn spellings() {
        let tlsa = "ab".repeat(32);
        for (t, rd, want) in [
            (
                rtype::MX,
                wire(rtype::MX, "10 Mail.Example.com."),
                "10 Mail.Example.com.",
            ),
            (rtype::AAAA, wire(rtype::AAAA, "2001:DB8::1"), "2001:db8::1"),
            (
                rtype::SRV,
                wire(rtype::SRV, "0 1 443 mail.example.com"),
                "0 1 443 mail.example.com.",
            ),
            (
                rtype::CAA,
                wire(rtype::CAA, "0 issue letsencrypt.org"),
                r#"0 issue "letsencrypt.org""#,
            ),
            (
                rtype::CAA,
                wire(rtype::CAA, r#"0 iodef "mailto:a@b.example""#),
                r#"0 iodef "mailto:a@b.example""#,
            ),
            (
                rtype::TLSA,
                wire(rtype::TLSA, &format!("3 1 1 {}", tlsa.to_uppercase())),
                &format!("3 1 1 {tlsa}"),
            ),
            (
                rtype::SSHFP,
                wire(rtype::SSHFP, &format!("4 2 {tlsa}")),
                &format!("4 2 {}", tlsa.to_uppercase()),
            ),
            (
                rtype::HTTPS,
                wire(
                    rtype::HTTPS,
                    "1 . alpn=h2,h3 port=443 ipv4hint=192.0.2.1,192.0.2.2",
                ),
                r#"1 . alpn="h2,h3" port="443" ipv4hint="192.0.2.1,192.0.2.2""#,
            ),
            (
                rtype::TXT,
                b"\x0bv=DKIM1; k=\x02a\"".to_vec(),
                r#"v=DKIM1; k=a\""#,
            ),
            (rtype::TXT, b"\x02a\x01".to_vec(), r"a\001"),
            (rtype::TXT, b"\0".to_vec(), r#""""#),
            (rtype::TXT, b"\x01 \0\x01 ".to_vec(), r#""  ""#),
        ] {
            assert_eq!(text(t, &rd), want, "{}", record::type_name(t));
        }
    }

    #[test]
    fn refused() {
        let mapped: Vec<u8> = Ipv6Addr::from(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped().octets())
            .octets()
            .to_vec();
        assert!(from_wire(&mapped, rtype::AAAA, (0, 16)).is_err());
        assert!(from_wire(&[1, 2, 3], rtype::A, (0, 3)).is_err());
        assert!(from_wire(&[0, 1, 0, 0], rtype::DS, (0, 4)).is_err());
        assert!(from_wire(&[5, b'a'], rtype::TXT, (0, 2)).is_err());
    }

    #[test]
    fn compressed_names() {
        // "mail.example.com." at 0, then an MX pointing into it.
        let name = Name::from_text("mail.example.com.").unwrap();
        let mut msg = name.as_bytes().to_vec();
        let at = msg.len();
        msg.extend_from_slice(&[0, 10, 0xC0, 5]);
        assert_eq!(
            from_wire(&msg, rtype::MX, (at, 4)).unwrap(),
            "10 example.com."
        );
    }

    /// testdata/stored.txt: `TYPE<TAB>hex RDATA<TAB>stored data`, as earlier
    /// versions stored records from updates; `!` and the reason where they
    /// refused one.
    #[test]
    fn as_earlier_versions_stored() {
        let mut failures = Vec::new();
        for line in include_str!("../testdata/stored.txt").lines() {
            let mut f = line.splitn(3, '\t');
            let (t, rd, want) = (f.next().unwrap(), f.next().unwrap(), f.next().unwrap());
            let t = record::type_from_name(t).unwrap();
            let rd: Vec<u8> = (0..rd.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&rd[i..i + 2], 16).unwrap())
                .collect();
            let got = from_wire(&rd, t, (0, rd.len()));
            let ok = match (&got, want.strip_prefix('!')) {
                (Err(_), Some(_)) => true,
                (Ok(s), None) => s == want,
                _ => false,
            };
            if !ok {
                failures.push(format!("{line}\n  got {got:?}"));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    /// Every record the API accepts comes back from the wire as the same
    /// record, and one the checks take.
    #[test]
    fn round_trips() {
        let tlsa = "ab".repeat(32);
        for (t, data) in [
            (rtype::A, "192.0.2.1".to_string()),
            (rtype::AAAA, "2001:db8::1".into()),
            (rtype::NS, "ns1.example.net.".into()),
            (rtype::CNAME, "target.example.net".into()),
            (rtype::PTR, "host.example.net.".into()),
            (rtype::MX, "010 mail.example.com.".into()),
            (rtype::SRV, "0 5 5060 sip.example.com.".into()),
            (rtype::TXT, "v=spf1 -all".into()),
            (rtype::TXT, "x".repeat(600)),
            (rtype::CAA, "0 issue \"letsencrypt.org\"".into()),
            (rtype::TLSA, format!("3 1 1 {tlsa}")),
            (rtype::SSHFP, format!("4 2 {tlsa}")),
            (rtype::HTTPS, "1 . alpn=h2".into()),
            (rtype::SVCB, "0 svc.example.net.".into()),
        ] {
            let rd = wire(t, &data);
            let back = text(t, &rd);
            assert!(
                record::same_data(t, &data, &back),
                "{data} came back as {back}"
            );
            let r = record::Record {
                name: "x",
                rtype: t,
                ttl: 300,
                data: &back,
            };
            record::validate("example.com", &r).unwrap_or_else(|e| panic!("{back}: {e}"));
        }
    }
}
