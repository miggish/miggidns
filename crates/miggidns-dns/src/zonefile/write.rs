//! Records to a zone file.

use std::{cmp::Ordering, collections::HashMap, fmt::Write};

use super::Soa;
use crate::{
    rdata,
    record::{self, Record, TYPE_ALIAS},
    stored,
    wire::rtype,
};

/// The TTL of a file without records.
const DEFAULT_TTL: u32 = 3600;

/// `zone`'s records as a BIND zone file that [`super::parse`] reads back to
/// the same records: a header comment, `$ORIGIN`, `$TTL` (the most common
/// TTL), the SOA, then the records by name (the apex first, then in DNS
/// order) and type, in the order given within a type. Owners are relative
/// (`@` for the apex), targets fully qualified, data in the stored form
/// ([`super::canonical_data`]), TXT data as quoted strings of at most 255
/// bytes.
///
/// A record [`record::validate`] refuses (one stored before the checks
/// existed) is written as a comment saying why, so the file still loads.
pub fn serialize(zone: &str, soa: Option<&Soa>, records: &[Record<'_>]) -> String {
    let zone =
        record::zone_name(zone).unwrap_or_else(|_| zone.trim_end_matches('.').to_lowercase());
    let mut lines: Vec<(String, u16, String, &Record<'_>)> = Vec::new();
    let mut refused = Vec::new();
    for r in records {
        let result = record::validate(&zone, r)
            .and_then(|()| Ok((record::owner(&zone, r.name)?, rdata_text(r.rtype, r.data)?)));
        match result {
            Ok((owner, text)) => lines.push((owner, r.rtype, text, r)),
            Err(e) => refused.push((r, e)),
        }
    }
    lines.sort_by(|a, b| dns_order(&a.0, &b.0).then(a.1.cmp(&b.1)));

    let mut counts: HashMap<u32, usize> = HashMap::new();
    for (.., r) in &lines {
        *counts.entry(r.ttl).or_default() += 1;
    }
    let default_ttl = counts
        .into_iter()
        .max_by(|a, b| a.1.cmp(&b.1).then(b.0.cmp(&a.0)))
        .map(|(ttl, _)| ttl)
        .or(soa.map(|s| s.ttl))
        .unwrap_or(DEFAULT_TTL);

    let mut out = String::new();
    let _ = writeln!(out, "; Zone {zone}, exported by miggiDNS.");
    if lines.iter().any(|l| l.1 == TYPE_ALIAS) {
        out.push_str(
            "; ALIAS is miggiDNS's own record type (PowerDNS has it too); other DNS\n\
             ; servers do not load it.\n",
        );
    }
    let _ = writeln!(out, "$ORIGIN {zone}.");
    let _ = writeln!(out, "$TTL {default_ttl}");
    if let Some(s) = soa {
        let _ = writeln!(
            out,
            "@\t{}\tIN\tSOA\t{} {} (\n\t\t\t\t{:<10} ; serial\n\t\t\t\t{:<10} ; refresh\n\
             \t\t\t\t{:<10} ; retry\n\t\t\t\t{:<10} ; expire\n\t\t\t\t{:<10} ; minimum\n\t\t\t\t)",
            s.ttl, s.mname, s.rname, s.serial, s.refresh, s.retry, s.expire, s.minimum
        );
    }
    for (owner, t, text, r) in &lines {
        let owner = if owner.is_empty() { "@" } else { owner };
        let ttl = if r.ttl == default_ttl {
            String::new()
        } else {
            r.ttl.to_string()
        };
        let _ = writeln!(out, "{owner}\t{ttl}\tIN\t{}\t{text}", record::type_name(*t));
    }
    if !refused.is_empty() {
        out.push_str("\n; Records that could not be exported:\n");
        for (r, e) in refused {
            // Debug formatting escapes line breaks: a comment stays one line.
            let _ = writeln!(
                out,
                "; {:?} {} {} {:?}: {:?}",
                r.name,
                r.ttl,
                type_label(r.rtype),
                r.data,
                e
            );
        }
    }
    out
}

/// `zone`'s records as zone-file lines, one per record, in the order of
/// [`serialize`]: the owner fully qualified, the TTL and class always
/// written, so that each line reads back on its own. A record
/// [`record::validate`] refuses is a comment line saying why.
pub fn record_lines(zone: &str, records: &[Record<'_>]) -> Vec<String> {
    let zone =
        record::zone_name(zone).unwrap_or_else(|_| zone.trim_end_matches('.').to_lowercase());
    let mut lines: Vec<(String, u16, String)> = Vec::new();
    let mut refused = Vec::new();
    for r in records {
        let result = record::validate(&zone, r)
            .and_then(|()| Ok((record::owner(&zone, r.name)?, rdata_text(r.rtype, r.data)?)));
        match result {
            Ok((owner, text)) => {
                let fqdn = if owner.is_empty() {
                    format!("{zone}.")
                } else {
                    format!("{owner}.{zone}.")
                };
                let line = format!(
                    "{fqdn}\t{}\tIN\t{}\t{text}",
                    r.ttl,
                    record::type_name(r.rtype)
                );
                lines.push((owner, r.rtype, line));
            }
            Err(e) => refused.push(format!(
                "; {:?} {} {} {:?}: {:?}",
                r.name,
                r.ttl,
                type_label(r.rtype),
                r.data,
                e
            )),
        }
    }
    lines.sort_by(|a, b| dns_order(&a.0, &b.0).then(a.1.cmp(&b.1)));
    lines.into_iter().map(|(.., l)| l).chain(refused).collect()
}

fn type_label(t: u16) -> String {
    match record::type_name(t) {
        "" => format!("TYPE{t}"),
        n => n.to_string(),
    }
}

/// Owners (relative, lower case, "" for the apex) in DNS order: by their
/// labels from the right (RFC 4034 6.1).
fn dns_order(a: &str, b: &str) -> Ordering {
    let labels = |s: &str| -> Vec<String> {
        if s.is_empty() {
            Vec::new()
        } else {
            s.rsplit('.').map(str::to_string).collect()
        }
    };
    labels(a).cmp(&labels(b))
}

/// The zone-file rdata of stored data: the stored form, but TXT as quoted
/// 255-byte strings.
fn rdata_text(t: u16, data: &str) -> Result<String, String> {
    let mut rd = Vec::new();
    rdata::encode(t, data, &mut rd)?;
    if t != rtype::TXT {
        let as_type = if t == TYPE_ALIAS { rtype::CNAME } else { t };
        return stored::from_wire(&rd, as_type, (0, rd.len()));
    }
    let mut out = String::new();
    let mut i = 0;
    while i < rd.len() {
        let l = rd[i] as usize;
        if i > 0 {
            out.push(' ');
        }
        out.push('"');
        for &b in &rd[i + 1..i + 1 + l] {
            match b {
                b'"' | b'\\' => {
                    out.push('\\');
                    out.push(b as char);
                }
                b' '..=b'~' => out.push(b as char),
                _ => {
                    let _ = write!(out, "\\{b:03}");
                }
            }
        }
        out.push('"');
        i += 1 + l;
    }
    Ok(out)
}
