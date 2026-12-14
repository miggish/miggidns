//! Entries to records.

use super::{
    Limits, LineError, MAX_ERRORS, ParsedZone, Soa, ZoneRecord, canonical_data,
    lexer::{Entry, Token, entries},
};
use crate::{
    record::{self, MAX_TTL, TYPE_ALIAS},
    wire::rtype,
};

/// DNSSEC types the nodes make themselves: skipped with a warning.
const DNSSEC_TYPES: [(&str, u16); 7] = [
    ("DNSKEY", rtype::DNSKEY),
    ("RRSIG", rtype::RRSIG),
    ("NSEC", rtype::NSEC),
    ("NSEC3", 50),
    ("NSEC3PARAM", 51),
    ("CDS", rtype::CDS),
    ("CDNSKEY", rtype::CDNSKEY),
];

/// What a type token names.
enum Kind {
    Record(u16),
    Soa,
    /// A DNSSEC type, by name.
    Skipped(&'static str),
}

struct Parser {
    /// Lower case, without the trailing dot.
    zone: String,
    /// Fully qualified, with the trailing dot.
    origin: String,
    /// From `$TTL`.
    default_ttl: Option<u32>,
    /// The last TTL a record gave, for files without `$TTL` (RFC 1035 5.1).
    last_ttl: Option<u32>,
    /// Fully qualified.
    prev_owner: Option<String>,
    zone_out: ParsedZone,
}

pub(super) fn parse(zone: &str, text: &str, limits: Limits) -> Result<ParsedZone, Vec<LineError>> {
    let whole = |message: String| vec![LineError { line: 0, message }];
    let zone = record::zone_name(zone).map_err(whole)?;
    if text.len() > limits.max_bytes {
        return Err(whole(format!(
            "the zone file is {} bytes, more than the {} allowed",
            text.len(),
            limits.max_bytes
        )));
    }
    // Windows editors start files with a byte order mark.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut errors = Vec::new();
    let entries = entries(text, &mut errors);
    let mut p = Parser {
        origin: format!("{zone}."),
        zone,
        default_ttl: None,
        last_ttl: None,
        prev_owner: None,
        zone_out: ParsedZone::default(),
    };
    for e in entries.iter().filter(|e| !e.bad) {
        if errors.len() > MAX_ERRORS {
            break;
        }
        if let Err(message) = p.entry(e) {
            errors.push(LineError {
                line: e.line,
                message,
            });
        }
        if p.zone_out.records.len() > limits.max_records {
            errors.push(LineError {
                line: e.line,
                message: format!(
                    "more than {} records; the zone cannot hold more",
                    limits.max_records
                ),
            });
            break;
        }
    }
    if errors.is_empty() {
        return Ok(p.zone_out);
    }
    errors.sort_by_key(|e| e.line);
    if errors.len() > MAX_ERRORS {
        errors.truncate(MAX_ERRORS);
        errors.push(LineError {
            line: 0,
            message: format!("more than {MAX_ERRORS} errors; the first {MAX_ERRORS} are shown"),
        });
    }
    Err(errors)
}

impl Parser {
    fn entry(&mut self, e: &Entry) -> Result<(), String> {
        let mut notes = Vec::new();
        let result = self.record(e, &mut notes);
        for n in notes {
            self.warn(e.line, &n);
        }
        result
    }

    fn record(&mut self, e: &Entry, notes: &mut Vec<String>) -> Result<(), String> {
        let toks = &e.tokens[..];
        if !e.blank_owner && !toks[0].quoted && toks[0].text.starts_with('$') {
            return self.directive(toks, notes);
        }
        let (owner_abs, rest) = if e.blank_owner {
            let prev = self
                .prev_owner
                .clone()
                .ok_or("no owner name, and no record before to take it from")?;
            (prev, toks)
        } else {
            let o = name(&toks[0], &self.origin, notes)?;
            self.prev_owner = Some(o.clone());
            (o, &toks[1..])
        };

        let mut rest = rest;
        let mut ttl = None;
        let mut class = false;
        while let Some(t) = rest.first().filter(|t| !t.quoted) {
            let s = t.text.as_str();
            if s.starts_with(|c: char| c.is_ascii_digit()) {
                if ttl.is_some() {
                    return Err(format!("a second TTL {s:?}"));
                }
                ttl = Some(parse_ttl(s)?);
            } else if is_class(s) {
                if class {
                    return Err(format!("a second class {s:?}"));
                }
                if !s.eq_ignore_ascii_case("IN") {
                    return Err(format!("class {s} is not supported; only IN"));
                }
                class = true;
            } else {
                break;
            }
            rest = &rest[1..];
        }
        let (type_tok, rdata) = rest.split_first().ok_or("no record type")?;
        let kind = kind(&type_tok.text)?;

        let owner = record::owner(&self.zone, &owner_abs)?;
        if let Some(t) = ttl {
            self.last_ttl = Some(t);
        }
        let ttl = ttl.or(self.default_ttl).or(self.last_ttl);
        let line = e.line;
        match kind {
            Kind::Skipped(name) => {
                self.zone_out.warnings.push(LineError {
                    line,
                    message: format!(
                        "{name} record skipped: miggiDNS makes the DNSSEC records when it signs the zone"
                    ),
                });
                Ok(())
            }
            Kind::Soa => {
                if !owner.is_empty() {
                    return Err(format!(
                        "SOA at {owner_abs}: it can only be at the zone apex {}.",
                        self.zone
                    ));
                }
                if self.zone_out.soa.is_some() {
                    return Err("a second SOA record".into());
                }
                let mut soa = self.soa(rdata, line)?;
                soa.ttl = match ttl {
                    Some(t) => t,
                    None => {
                        self.warn(line, "no TTL; the SOA's minimum is taken");
                        soa.minimum
                    }
                };
                self.zone_out.soa = Some(soa);
                Ok(())
            }
            Kind::Record(t) => {
                let data = data(t, rdata, &self.origin, notes)
                    .and_then(|d| canonical_data(t, &d))
                    .map_err(|e| format!("{} data: {e}", record::type_name(t)))?;
                let ttl = match (ttl, &self.zone_out.soa) {
                    (Some(t), _) => t,
                    (None, Some(soa)) => {
                        let min = soa.minimum;
                        self.warn(line, "no TTL; the SOA's minimum is taken");
                        min
                    }
                    (None, None) => {
                        return Err("no TTL; give one, or a $TTL line before".into());
                    }
                };
                self.zone_out.records.push(ZoneRecord {
                    line,
                    name: if owner.is_empty() { "@".into() } else { owner },
                    ttl,
                    rtype: t,
                    data,
                });
                Ok(())
            }
        }
    }

    fn warn(&mut self, line: usize, message: &str) {
        self.zone_out.warnings.push(LineError {
            line,
            message: message.into(),
        });
    }

    fn directive(&mut self, toks: &[Token], notes: &mut Vec<String>) -> Result<(), String> {
        let d = toks[0].text.to_ascii_uppercase();
        let arg = || match toks {
            [_, a] => Ok(a),
            _ => Err(format!("{d} takes one value")),
        };
        match d.as_str() {
            "$ORIGIN" => {
                let o = name(arg()?, &self.origin, notes)?;
                self.origin = o;
                Ok(())
            }
            "$TTL" => {
                self.default_ttl = Some(parse_ttl(&arg()?.text)?);
                Ok(())
            }
            "$INCLUDE" => {
                Err("$INCLUDE is not supported: put the included records into this file".into())
            }
            "$GENERATE" => Err("$GENERATE is not supported: write the records out".into()),
            _ => Err(format!("unknown directive {}", toks[0].text)),
        }
    }

    fn soa(&self, rdata: &[Token], line: usize) -> Result<Soa, String> {
        let [mname, rname, serial, refresh, retry, expire, minimum] = rdata else {
            return Err(format!(
                "SOA data: want <mname> <rname> <serial> <refresh> <retry> <expire> <minimum>, got {} fields",
                rdata.len()
            ));
        };
        let serial = serial
            .text
            .parse::<u32>()
            .ok()
            .filter(|_| serial.text.bytes().all(|c| c.is_ascii_digit()))
            .ok_or_else(|| format!("SOA serial {:?} is not a number", serial.text))?;
        Ok(Soa {
            line,
            ttl: 0,
            mname: soa_name(mname, &self.origin)?,
            rname: soa_name(rname, &self.origin)?,
            serial,
            refresh: parse_ttl(&refresh.text)?,
            retry: parse_ttl(&retry.text)?,
            expire: parse_ttl(&expire.text)?,
            minimum: parse_ttl(&minimum.text)?,
        })
    }
}

fn is_class(s: &str) -> bool {
    let u = s.to_ascii_uppercase();
    matches!(u.as_str(), "IN" | "CH" | "CS" | "HS" | "NONE" | "ANY")
        || u.strip_prefix("CLASS")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
}

fn kind(token: &str) -> Result<Kind, String> {
    let u = token.to_ascii_uppercase();
    if u == "SOA" {
        return Ok(Kind::Soa);
    }
    if let Some(t) = record::type_from_name(&u) {
        return Ok(Kind::Record(t));
    }
    let number = u
        .strip_prefix("TYPE")
        .filter(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
        .and_then(|n| n.parse::<u16>().ok());
    if let Some((name, _)) = DNSSEC_TYPES
        .iter()
        .find(|(name, t)| *name == u || Some(*t) == number)
    {
        return Ok(Kind::Skipped(name));
    }
    if number.is_some() {
        return Err(format!(
            "record type {token}: data in the generic format of RFC 3597 is not supported"
        ));
    }
    Err(format!("record type {token} is not supported"))
}

/// A TTL: seconds, or BIND units (`1h30m`, `2d`, `1W`).
fn parse_ttl(s: &str) -> Result<u32, String> {
    let bad = || format!("TTL {s:?} is not a number of seconds or like 1h30m");
    let mut total: u64 = 0;
    let mut n: Option<u64> = None;
    for c in s.bytes() {
        if c.is_ascii_digit() {
            let v = n.unwrap_or(0) * 10 + u64::from(c - b'0');
            if v > u64::from(u32::MAX) {
                return Err(bad());
            }
            n = Some(v);
            continue;
        }
        let unit = match c.to_ascii_lowercase() {
            b's' => 1,
            b'm' => 60,
            b'h' => 3600,
            b'd' => 86400,
            b'w' => 604800,
            _ => return Err(bad()),
        };
        total += n.take().ok_or_else(bad)? * unit;
        if total > u64::from(u32::MAX) {
            return Err(bad());
        }
    }
    if s.is_empty() {
        return Err(bad());
    }
    total += n.unwrap_or(0);
    if total > u64::from(MAX_TTL) {
        return Err(format!("TTL {s:?} is larger than {MAX_TTL}"));
    }
    Ok(total as u32)
}

/// Whether `s` ends in a dot no backslash escapes.
fn ends_in_dot(s: &str) -> bool {
    let Some(head) = s.strip_suffix('.') else {
        return false;
    };
    head.bytes().rev().take_while(|&c| c == b'\\').count() % 2 == 0
}

/// `s`, a name in a zone file, fully qualified with a trailing dot.
///
/// A relative name that already ends in the origin's name
/// ("www.example.com" under example.com.) is taken as fully qualified, with
/// a note: www.example.com.example.com. is almost never meant (the API
/// refuses such names for the same reason), and Cloudflare writes its SOA
/// owner so.
fn qualify(s: &str, origin: &str, notes: &mut Vec<String>) -> Result<String, String> {
    if s.is_empty() {
        return Err("empty name".into());
    }
    if s == "@" {
        return Ok(origin.to_string());
    }
    if ends_in_dot(s) {
        return Ok(s.to_string());
    }
    if origin == "." {
        return Ok(format!("{s}."));
    }
    let bare = origin.trim_end_matches('.').to_ascii_lowercase();
    let lower = s.to_ascii_lowercase();
    if lower == bare || lower.ends_with(&format!(".{bare}")) {
        notes.push(format!(
            "{s:?} already ends in {bare}: taken as {s}., not {s}.{origin}"
        ));
        return Ok(format!("{s}."));
    }
    Ok(format!("{s}.{origin}"))
}

/// An owner or target name, fully qualified. Escapes are refused: stored
/// names cannot hold them.
fn name(t: &Token, origin: &str, notes: &mut Vec<String>) -> Result<String, String> {
    if t.quoted {
        return Err(format!("name {:?} is quoted", t.text));
    }
    if t.text.contains('\\') {
        return Err(format!(
            "name {:?}: escapes in names are not supported",
            t.text
        ));
    }
    qualify(&t.text, origin, notes)
}

/// An SOA name, escapes kept (`john\.doe.example.com.`); relative names
/// are qualified as RFC 1035 says, without notes: the SOA is managed.
fn soa_name(t: &Token, origin: &str) -> Result<String, String> {
    if t.quoted {
        return Err(format!("name {:?} is quoted", t.text));
    }
    qualify(&t.text, origin, &mut Vec::new())
}

/// The rdata of a record of type `t` as data the API takes, names fully
/// qualified.
fn data(t: u16, toks: &[Token], origin: &str, notes: &mut Vec<String>) -> Result<String, String> {
    let fields = |want: usize, form: &str| -> Result<(), String> {
        if toks.len() == want {
            Ok(())
        } else {
            Err(format!("want {form}, got {} fields", toks.len()))
        }
    };
    let plain = |t: &Token| -> Result<String, String> {
        if t.quoted {
            Err(format!("{:?} is quoted", t.text))
        } else {
            Ok(t.text.clone())
        }
    };
    match t {
        rtype::A | rtype::AAAA => {
            fields(1, "an address")?;
            plain(&toks[0])
        }
        rtype::NS | rtype::CNAME | rtype::PTR | TYPE_ALIAS => {
            fields(1, "a host name")?;
            name(&toks[0], origin, notes)
        }
        rtype::MX => {
            fields(2, "<preference> <host>")?;
            Ok(format!(
                "{} {}",
                plain(&toks[0])?,
                name(&toks[1], origin, notes)?
            ))
        }
        rtype::SRV => {
            fields(4, "<priority> <weight> <port> <target>")?;
            Ok(format!(
                "{} {} {} {}",
                plain(&toks[0])?,
                plain(&toks[1])?,
                plain(&toks[2])?,
                name(&toks[3], origin, notes)?
            ))
        }
        rtype::TXT => {
            if toks.is_empty() {
                return Err("no strings".into());
            }
            // Each token one string; the stored form joins them.
            Ok(toks
                .iter()
                .map(|t| format!("\"{}\"", t.text))
                .collect::<Vec<_>>()
                .join(" "))
        }
        rtype::CAA => {
            fields(3, "<flags> <tag> <value>")?;
            Ok(format!(
                "{} {} \"{}\"",
                plain(&toks[0])?,
                plain(&toks[1])?,
                toks[2].text
            ))
        }
        rtype::TLSA | rtype::SSHFP => toks
            .iter()
            .map(plain)
            .collect::<Result<Vec<_>, _>>()
            .map(|v| v.join(" ")),
        rtype::HTTPS | rtype::SVCB => {
            let (prio, rest) = toks
                .split_first()
                .ok_or("want <priority> <target> [<params>]")?;
            let (target, params) = rest
                .split_first()
                .ok_or("want <priority> <target> [<params>]")?;
            let mut out = format!("{} {}", plain(prio)?, name(target, origin, notes)?);
            for p in params {
                out.push(' ');
                match p.text.split_once('=') {
                    Some((k, v)) => out.push_str(&format!("{k}=\"{v}\"")),
                    None => out.push_str(&p.text),
                }
            }
            Ok(out)
        }
        _ => Err("not supported".into()),
    }
}
