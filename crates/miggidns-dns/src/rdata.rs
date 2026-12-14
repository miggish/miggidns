//! Stored record data (the `data` column, as the control plane sends it) to
//! wire RDATA, checked against the reference vectors in
//! testdata/rdata.json.
//!
//! RDATA is kept as plain wire bytes with names uncompressed and spelled as
//! stored. The type alone says where the names are ([`names`]) and how a
//! record is delimited in the index ([`layout`]), so nothing is tagged per
//! record.

use crate::wire::{Name, rtype};
use std::net::{Ipv4Addr, Ipv6Addr};

/// How the records of a type are laid out one after another in the index.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Layout {
    /// Always this many bytes (A, AAAA).
    Fixed(usize),
    /// prefix bytes, then a wire name: self-delimiting.
    Name(usize),
    /// A u16 length, then the RDATA.
    Len,
}

pub fn layout(t: u16) -> Layout {
    match t {
        rtype::A => Layout::Fixed(4),
        rtype::AAAA => Layout::Fixed(16),
        rtype::NS | rtype::CNAME | rtype::PTR | rtype::ALIAS => Layout::Name(0),
        rtype::MX => Layout::Name(2),
        rtype::SRV => Layout::Name(6),
        _ => Layout::Len,
    }
}

/// The domain names in RDATA of a type that the encoder and the signer
/// treat specially.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Names {
    /// None, or none that are compressed, case-matched or lowercased
    /// (SVCB targets, NSEC next names, RRSIG signers are written as they are).
    Opaque,
    /// One name after prefix bytes, ending the RDATA. compress: RFC 3597
    /// well-known types; the case of its last labels follows the query
    /// name; lowercased in the canonical form (RFC 4034 6.2).
    One {
        prefix: usize,
        compress: bool,
        case: bool,
    },
    /// SOA: MNAME and RNAME, compressed and canonically lowercased, then 20
    /// bytes.
    Soa,
}

pub fn names(t: u16) -> Names {
    match t {
        rtype::NS | rtype::CNAME | rtype::PTR => Names::One {
            prefix: 0,
            compress: true,
            case: true,
        },
        rtype::MX => Names::One {
            prefix: 2,
            compress: true,
            case: true,
        },
        // RFC 2782: the target is not compressed.
        rtype::SRV => Names::One {
            prefix: 6,
            compress: false,
            case: true,
        },
        rtype::SOA => Names::Soa,
        _ => Names::Opaque,
    }
}

/// The length of the uncompressed wire name at the start of b.
pub fn name_len(b: &[u8]) -> usize {
    let mut i = 0;
    while b[i] != 0 {
        i += 1 + b[i] as usize;
    }
    i + 1
}

/// The target name of an NS, CNAME, PTR, MX, SRV or ALIAS record.
pub fn target(t: u16, rd: &[u8]) -> &[u8] {
    match layout(t) {
        Layout::Name(prefix) => &rd[prefix..],
        _ => &[],
    }
}

/// Encodes the data of a record of type t as wire RDATA, appended to out.
/// On error out is left as it was.
pub fn encode(t: u16, data: &str, out: &mut Vec<u8>) -> Result<(), String> {
    let start = out.len();
    let r = encode_inner(t, data, out);
    if r.is_err() {
        out.truncate(start);
    }
    r
}

fn encode_inner(t: u16, data: &str, out: &mut Vec<u8>) -> Result<(), String> {
    match t {
        rtype::A => {
            let ip = parse_v4(data).ok_or_else(|| format!("A address {data:?} is not IPv4"))?;
            out.extend_from_slice(&ip.octets());
        }
        rtype::AAAA => {
            let ip = parse_v6_strict(data)
                .ok_or_else(|| format!("AAAA address {data:?} is not IPv6"))?;
            out.extend_from_slice(&ip.octets());
        }
        // ALIAS is never served as such: its name is the target the A and
        // AAAA answers come from.
        rtype::NS | rtype::CNAME | rtype::PTR | rtype::ALIAS => {
            out.extend_from_slice(name(data)?.as_bytes())
        }
        rtype::MX => {
            let v: Vec<&str> = data.split_whitespace().collect();
            if v.len() != 2 {
                return Err(format!(
                    "MX data {data:?}: want \"<preference> <host>\", got {} fields",
                    v.len()
                ));
            }
            let pref = uint16(v[0]).ok_or_else(|| format!("parse MX preference {:?}", v[0]))?;
            let n = name(v[1])?;
            out.extend_from_slice(&pref.to_be_bytes());
            out.extend_from_slice(n.as_bytes());
        }
        rtype::SRV => {
            let v: Vec<&str> = data.split_whitespace().collect();
            if v.len() != 4 {
                return Err(format!(
                    "SRV data {data:?}: want \"<priority> <weight> <port> <target>\", got {} fields",
                    v.len()
                ));
            }
            for (i, f) in v[..3].iter().enumerate() {
                let n = uint16(f).ok_or_else(|| format!("parse SRV field {} {f:?}", i + 1))?;
                out.extend_from_slice(&n.to_be_bytes());
            }
            out.extend_from_slice(name(v[3])?.as_bytes());
        }
        rtype::TXT => {
            for s in txt_strings(data)? {
                // Each string is cut into 255-byte character-strings after
                // its escapes are taken.
                if s.is_empty() {
                    out.push(0);
                }
                for chunk in s.chunks(255) {
                    out.push(chunk.len() as u8);
                    out.extend_from_slice(chunk);
                }
            }
        }
        rtype::CAA | rtype::TLSA | rtype::SSHFP | rtype::HTTPS | rtype::SVCB => {
            presentation(t, data, out)?
        }
        _ => return Err(format!("unsupported record type {t}")),
    }
    Ok(())
}

/// A host name in record data (escapes kept as written).
fn name(s: &str) -> Result<Name, String> {
    Name::from_text_raw(s).ok_or_else(|| format!("bad domain name {s:?}"))
}

/// A host name in zone-file presentation data (escapes taken).
fn zone_name(s: &str) -> Result<Name, String> {
    Name::from_text(s).ok_or_else(|| format!("bad domain name {s:?}"))
}

/// A decimal number from 0 to 65535, digits only.
fn uint16(s: &str) -> Option<u16> {
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn uint8(s: &str) -> Option<u8> {
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// An IPv4 address, or an IPv4-mapped IPv6 one.
fn parse_v4(s: &str) -> Option<Ipv4Addr> {
    if let Ok(ip) = s.parse::<Ipv4Addr>() {
        return Some(ip);
    }
    parse_v6(s).and_then(|ip| ip.to_ipv4_mapped())
}

/// An IPv6 address; a zone (fe80::1%eth0) is dropped, as packing does.
fn parse_v6(s: &str) -> Option<Ipv6Addr> {
    let s = s.split_once('%').map_or(s, |(a, _)| a);
    s.parse::<Ipv6Addr>().ok()
}

fn parse_v6_strict(s: &str) -> Option<Ipv6Addr> {
    let ip = parse_v6(s)?;
    if ip.to_ipv4_mapped().is_some() {
        return None;
    }
    Some(ip)
}

// ---------------------------------------------------------------------------
// Zone-file presentation data
// ---------------------------------------------------------------------------

/// A token of zone-file text: the bytes as written (escapes kept) and whether
/// any part of it was quoted.
struct Token {
    text: Vec<u8>,
    quoted: bool,
}

/// Splits one line of rdata into tokens: blanks separate, double quotes group
/// (and may follow `key=` in the same token), parentheses are dropped, `;`
/// outside quotes starts a comment.
fn tokens(s: &str) -> Result<Vec<Token>, String> {
    if s.contains(['\n', '\r']) {
        return Err("must be a single line".into());
    }
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut cur: Option<Token> = None;
    let mut depth = 0i32;
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        match c {
            b' ' | b'\t' => {
                if let Some(t) = cur.take() {
                    out.push(t);
                }
                i += 1;
            }
            b';' => break,
            b'(' => {
                depth += 1;
                if let Some(t) = cur.take() {
                    out.push(t);
                }
                i += 1;
            }
            b')' => {
                depth -= 1;
                if depth < 0 {
                    return Err("extra closing brace".into());
                }
                if let Some(t) = cur.take() {
                    out.push(t);
                }
                i += 1;
            }
            b'"' => {
                let t = cur.get_or_insert(Token {
                    text: Vec::new(),
                    quoted: false,
                });
                t.quoted = true;
                i += 1;
                loop {
                    if i == b.len() {
                        return Err("unterminated quoted string".into());
                    }
                    match b[i] {
                        b'"' => {
                            i += 1;
                            break;
                        }
                        b'\\' if i + 1 < b.len() => {
                            t.text.extend_from_slice(&b[i..i + 2]);
                            i += 2;
                        }
                        c => {
                            t.text.push(c);
                            i += 1;
                        }
                    }
                }
            }
            b'\\' if i + 1 < b.len() => {
                let t = cur.get_or_insert(Token {
                    text: Vec::new(),
                    quoted: false,
                });
                t.text.extend_from_slice(&b[i..i + 2]);
                i += 2;
            }
            c => {
                cur.get_or_insert(Token {
                    text: Vec::new(),
                    quoted: false,
                })
                .text
                .push(c);
                i += 1;
            }
        }
    }
    if depth != 0 {
        return Err("unbalanced parentheses".into());
    }
    if let Some(t) = cur.take() {
        out.push(t);
    }
    Ok(out)
}

/// The character-strings of TXT data in presentation format. Data that
/// starts with a double quote is one or more quoted strings, separated by
/// white space, as zone files and other providers write them ("v=spf1 -all"
/// is the string v=spf1 -all). Anything else is one string as written, spaces
/// included. In both, \X and \DDD escapes are resolved.
fn txt_strings(data: &str) -> Result<Vec<Vec<u8>>, String> {
    let b = data.trim_start().as_bytes();
    if b.first() != Some(&b'"') {
        return Ok(vec![unescape(data.as_bytes())?]);
    }
    let mut strings = Vec::new();
    let mut i = 0;
    loop {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i == b.len() {
            return Ok(strings);
        }
        if b[i] != b'"' {
            return Err("text after a quoted string must be another quoted string".into());
        }
        let start = i + 1;
        i = start;
        loop {
            match b.get(i) {
                None => return Err("quoted string is not closed".into()),
                Some(b'\\') => i += 2,
                Some(b'"') => break,
                Some(_) => i += 1,
            }
        }
        strings.push(unescape(&b[start..i])?);
        i += 1;
    }
}

/// Resolves \X and \DDD escapes.
fn unescape(b: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' {
            i += 1;
            if i == b.len() {
                return Err("trailing backslash: it must escape a character".into());
            }
            if i + 3 <= b.len() && b[i..i + 3].iter().all(u8::is_ascii_digit) {
                let v = (b[i] - b'0') as u32 * 100
                    + (b[i + 1] - b'0') as u32 * 10
                    + (b[i + 2] - b'0') as u32;
                if v > 255 {
                    return Err(format!(
                        "escape \\{} is above \\255",
                        String::from_utf8_lossy(&b[i..i + 3])
                    ));
                }
                out.push(v as u8);
                i += 3;
            } else {
                out.push(b[i]);
                i += 1;
            }
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Ok(out)
}

fn text(t: &Token) -> Result<&str, String> {
    std::str::from_utf8(&t.text).map_err(|_| "not UTF-8".to_string())
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

fn presentation(t: u16, data: &str, out: &mut Vec<u8>) -> Result<(), String> {
    if data.trim().is_empty() {
        return Err("empty".into());
    }
    let toks = tokens(data)?;
    let field = |i: usize, what: &str| -> Result<&Token, String> {
        toks.get(i)
            .ok_or_else(|| format!("{data:?}: missing {what}"))
    };
    match t {
        rtype::CAA => {
            if toks.len() != 3 {
                return Err(format!("{data:?} is not CAA data"));
            }
            let flag = text(field(0, "flags")?)?;
            let flag = uint8(flag)
                .ok_or_else(|| format!("bad CAA flag {flag:?}: want a number from 0 to 255"))?;
            let tag = field(1, "tag")?;
            if tag.quoted {
                return Err("bad CAA tag".into());
            }
            // Tag and value as written: CAA backslashes stay.
            let tag = &tag.text;
            if tag.is_empty() || tag.len() > 255 {
                return Err("bad CAA tag".into());
            }
            let value = &field(2, "value")?.text;
            out.push(flag);
            out.push(tag.len() as u8);
            out.extend_from_slice(tag);
            out.extend_from_slice(value);
        }
        rtype::TLSA => {
            if toks.len() < 3 {
                return Err(format!("{data:?} is not TLSA data"));
            }
            for tok in &toks[..3] {
                out.push(uint8(text(tok)?).ok_or("bad TLSA field")?);
            }
            let hex: String = toks[3..].iter().map(text).collect::<Result<_, _>>()?;
            out.extend_from_slice(&hex_decode(&hex).ok_or("bad TLSA certificate data")?);
        }
        rtype::SSHFP => {
            if toks.len() < 2 {
                return Err(format!("{data:?} is not SSHFP data"));
            }
            for tok in &toks[..2] {
                out.push(uint8(text(tok)?).ok_or("bad SSHFP field")?);
            }
            let hex: String = toks[2..].iter().map(text).collect::<Result<_, _>>()?;
            out.extend_from_slice(&hex_decode(&hex).ok_or("bad SSHFP fingerprint")?);
        }
        rtype::HTTPS | rtype::SVCB => svcb(&toks, data, out)?,
        _ => unreachable!(),
    }
    Ok(())
}

// RFC 9460 SvcParamKeys.
const KEY_MANDATORY: u16 = 0;
const KEY_ALPN: u16 = 1;
const KEY_NO_DEFAULT_ALPN: u16 = 2;
const KEY_PORT: u16 = 3;
const KEY_IPV4HINT: u16 = 4;
const KEY_ECH: u16 = 5;
const KEY_IPV6HINT: u16 = 6;
const KEY_DOHPATH: u16 = 7;
const KEY_OHTTP: u16 = 8;

fn svc_key(name: &str) -> Option<u16> {
    Some(match name {
        "mandatory" => KEY_MANDATORY,
        "alpn" => KEY_ALPN,
        "no-default-alpn" => KEY_NO_DEFAULT_ALPN,
        "port" => KEY_PORT,
        "ipv4hint" => KEY_IPV4HINT,
        "ech" => KEY_ECH,
        "ipv6hint" => KEY_IPV6HINT,
        "dohpath" => KEY_DOHPATH,
        "ohttp" => KEY_OHTTP,
        _ => {
            let n = name.strip_prefix("key")?;
            let k = uint16(n)?;
            if k == 65535 {
                return None;
            }
            k
        }
    })
}

/// Splits a value list on commas not escaped with a backslash.
fn split_list(v: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < v.len() {
        match v[i] {
            b'\\' => i += 2,
            b',' => {
                out.push(&v[start..i]);
                start = i + 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    out.push(&v[start..v.len().min(v.len())]);
    out
}

fn svcb(toks: &[Token], data: &str, out: &mut Vec<u8>) -> Result<(), String> {
    if toks.is_empty() {
        return Err(format!("{data:?} is not SVCB data"));
    }
    let prio = text(&toks[0])?;
    let prio = uint16(prio)
        .ok_or_else(|| format!("bad SVCB priority {prio:?}: want a number from 0 to 65535"))?;
    // A missing target is the root.
    let target = match toks.get(1) {
        Some(t) => zone_name(text(t)?)?,
        None => Name::root(),
    };
    out.extend_from_slice(&prio.to_be_bytes());
    out.extend_from_slice(target.as_bytes());

    let mut params: Vec<(u16, Vec<u8>)> = Vec::new();
    for tok in toks.iter().skip(2) {
        let (k, v) = match tok.text.iter().position(|&c| c == b'=') {
            Some(p) => (&tok.text[..p], Some(&tok.text[p + 1..])),
            None => (&tok.text[..], None),
        };
        let k = std::str::from_utf8(k).map_err(|_| "bad SVCB key")?;
        let key = svc_key(k).ok_or_else(|| format!("bad SVCB key {k:?}"))?;
        if params.iter().any(|(x, _)| *x == key) {
            return Err(format!("duplicate SVCB key {k:?}"));
        }
        let v = v.unwrap_or(&[]);
        let value = match key {
            KEY_MANDATORY => {
                let mut keys = Vec::new();
                for item in split_list(v) {
                    let s = std::str::from_utf8(item).map_err(|_| "bad mandatory key")?;
                    keys.push(svc_key(s).ok_or("bad mandatory key")?);
                }
                keys.sort_unstable();
                keys.iter().flat_map(|k| k.to_be_bytes()).collect()
            }
            KEY_ALPN => {
                if v.is_empty() {
                    return Err("empty alpn".into());
                }
                let mut b = Vec::new();
                // Unescaped first, so an escaped comma splits too.
                let v = unescape(v)?;
                for id in v.split(|&c| c == b',') {
                    if id.is_empty() || id.len() > 255 {
                        return Err("bad alpn id".into());
                    }
                    b.push(id.len() as u8);
                    b.extend_from_slice(id);
                }
                b
            }
            KEY_NO_DEFAULT_ALPN | KEY_OHTTP => {
                if !v.is_empty() {
                    return Err(format!("{k} takes no value"));
                }
                Vec::new()
            }
            KEY_PORT => {
                let s = std::str::from_utf8(v).map_err(|_| "bad port")?;
                uint16(s).ok_or("bad port")?.to_be_bytes().to_vec()
            }
            KEY_IPV4HINT => {
                let mut b = Vec::new();
                for item in split_list(v) {
                    let s = std::str::from_utf8(item).map_err(|_| "bad ipv4hint")?;
                    b.extend_from_slice(
                        &s.parse::<Ipv4Addr>().map_err(|_| "bad ipv4hint")?.octets(),
                    );
                }
                b
            }
            KEY_IPV6HINT => {
                let mut b = Vec::new();
                for item in split_list(v) {
                    let s = std::str::from_utf8(item).map_err(|_| "bad ipv6hint")?;
                    b.extend_from_slice(&parse_v6_strict(s).ok_or("bad ipv6hint")?.octets());
                }
                b
            }
            KEY_ECH => {
                use base64::Engine;
                let s = std::str::from_utf8(v).map_err(|_| "bad ech")?;
                base64::engine::general_purpose::STANDARD
                    .decode(s)
                    .map_err(|_| "bad ech")?
            }
            _ => unescape(v)?,
        };
        params.push((key, value));
    }
    params.sort_by_key(|(k, _)| *k);
    for (k, v) in params {
        out.extend_from_slice(&k.to_be_bytes());
        out.extend_from_slice(&(v.len() as u16).to_be_bytes());
        out.extend_from_slice(&v);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wire(t: u16, data: &str) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        encode(t, data, &mut out).ok()?;
        Some(out)
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|c| format!("{c:02x}")).collect()
    }

    #[derive(serde::Deserialize)]
    struct Vector {
        #[serde(rename = "type")]
        t: u16,
        data: String,
        /// hex RDATA; absent when the reference could not serve the record.
        rdata: Option<String>,
    }

    /// Where this code deliberately differs from the vectors: they keep
    /// SvcParams and the mandatory list in input order, RFC 9460 2.2 wants
    /// them sorted by key (clients may reject anything else). This code sorts.
    const SORTED_SVCPARAMS: &[&str] = &[
        "1 . port=8443 alpn=h2",
        "1 . no-default-alpn alpn=h2",
        "1 . mandatory=port,alpn alpn=h2 port=443",
    ];

    /// Where the vectors hold wrong data that this code refuses (an
    /// out-of-range CAA flag, SVCB priority or TXT escape, a trailing
    /// backslash) or serves differently (TXT escapes decoded before the
    /// cut into 255-byte strings): see `refused_values` and
    /// `txt_escapes_then_chunks`.
    fn fixed(v: &Vector) -> bool {
        match v.t {
            rtype::TXT => {
                v.data == "trailing backslash \\"
                    || v.data == "big \\999 escape"
                    || v.data.ends_with("\\065bc")
            }
            rtype::CAA => v.data == "256 issue \"x\"",
            rtype::HTTPS | rtype::SVCB => v.data == "65536 dns.example.net",
            _ => false,
        }
    }

    /// The reference vectors: a fixed record of the RDATA for each stored
    /// value.
    #[test]
    fn reference_vectors() {
        let vectors: Vec<Vector> =
            serde_json::from_str(include_str!("../testdata/rdata.json")).unwrap();
        let mut bad = Vec::new();
        for v in vectors
            .iter()
            .filter(|v| !SORTED_SVCPARAMS.contains(&v.data.as_str()) && !fixed(v))
        {
            let got = wire(v.t, &v.data).map(|w| hex(&w));
            if got != v.rdata {
                bad.push(format!(
                    "type {} {:?}: go {:?}, rust {:?}",
                    v.t, v.data, v.rdata, got
                ));
            }
        }
        assert!(
            bad.is_empty(),
            "{} of {} vectors differ:\n{}",
            bad.len(),
            vectors.len(),
            bad.join("\n")
        );
    }

    #[test]
    fn svcparams_sorted() {
        assert_eq!(
            hex(&wire(rtype::HTTPS, "1 . port=8443 alpn=h2").unwrap()),
            "000100000100030268320003000220fb"
        );
        assert_eq!(
            hex(&wire(rtype::HTTPS, "1 . mandatory=port,alpn alpn=h2 port=443").unwrap()),
            "0001000000000400010003000100030268320003000201bb"
        );
    }

    fn err(t: u16, data: &str) -> String {
        let mut out = Vec::new();
        encode(t, data, &mut out).unwrap_err()
    }

    #[test]
    fn refused_values() {
        // CAA flags are one byte, SVCB priorities two.
        assert!(err(rtype::CAA, "256 issue \"x\"").contains("0 to 255"));
        assert!(err(rtype::CAA, "384 issue \"x\"").contains("0 to 255"));
        assert_eq!(
            hex(&wire(rtype::CAA, "255 issue \"x\"").unwrap()),
            "ff05697373756578"
        );
        for p in ["65536", "65537", "99999999999999999999"] {
            let e = err(rtype::HTTPS, &format!("{p} dns.example.net"));
            assert!(e.contains("0 to 65535"), "{e}");
            assert!(wire(rtype::SVCB, &format!("{p} .")).is_none());
        }
        assert!(wire(rtype::HTTPS, "65535 dns.example.net").is_some());
    }

    #[test]
    fn txt_escapes_then_chunks() {
        // The escape is decoded before the cut: 254 bytes and one escaped
        // byte are one string of 255.
        let data = format!("{}\\065", "a".repeat(254));
        let w = wire(rtype::TXT, &data).unwrap();
        assert_eq!(w.len(), 256);
        assert_eq!(w[0], 255);
        assert_eq!(w[255], b'A');
        // One more byte starts a second string.
        let w = wire(rtype::TXT, &format!("{data}b")).unwrap();
        assert_eq!(w.len(), 256 + 2);
        assert_eq!(&w[256..], &[1, b'b']);
        // An escape does not count as four bytes.
        let w = wire(rtype::TXT, &"\\065".repeat(255)).unwrap();
        assert_eq!(w.len(), 256);
        assert_eq!(w[0], 255);
    }

    #[test]
    fn txt_bad_escapes() {
        assert!(err(rtype::TXT, "abc\\").contains("trailing backslash"));
        assert!(err(rtype::TXT, "\\256").contains("above"));
        assert!(err(rtype::TXT, "big \\999 escape").contains("above"));
        assert_eq!(hex(&wire(rtype::TXT, "\\255").unwrap()), "01ff");
        // A backslash escaping a backslash is not trailing.
        assert_eq!(hex(&wire(rtype::TXT, "a\\\\").unwrap()), "02615c");
    }

    #[test]
    fn txt_quoted_presentation() {
        // Surrounding quotes are not part of the text.
        assert_eq!(
            wire(rtype::TXT, "\"v=spf1 -all\""),
            wire(rtype::TXT, "v=spf1 -all")
        );
        assert_eq!(hex(&wire(rtype::TXT, "\"a b\"").unwrap()), "03612062");
        // Several quoted strings are several character-strings.
        assert_eq!(
            hex(&wire(rtype::TXT, "\"ab\"  \"c\"").unwrap()),
            "0261620163"
        );
        // Escapes work inside, an escaped quote does not end the string.
        assert_eq!(
            hex(&wire(rtype::TXT, r#""a\"b\065""#).unwrap()),
            "0461226241"
        );
        // An empty quoted string is an empty character-string.
        assert_eq!(hex(&wire(rtype::TXT, "\"\"").unwrap()), "00");
        // Without a leading quote the data is one string, quotes inside stay.
        assert_eq!(hex(&wire(rtype::TXT, "a\"b\"").unwrap()), "0461226222");
        assert!(err(rtype::TXT, "\"abc").contains("not closed"));
        assert!(err(rtype::TXT, "\"abc\\\"").contains("not closed"));
        assert!(err(rtype::TXT, "\"a\" b").contains("another quoted string"));
        assert!(err(rtype::TXT, "\"a\"b").contains("another quoted string"));
    }
}
