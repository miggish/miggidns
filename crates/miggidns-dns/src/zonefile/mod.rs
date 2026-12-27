//! BIND zone files (RFC 1035 5, the presentation format) to records as the
//! control plane stores them, and back: zone import and export.
//!
//! [`parse`] reads a zone file of one zone: `$ORIGIN`, `$TTL`, relative and
//! absolute names, `@`, a blank owner for the previous one, TTL (with BIND
//! units such as `1h30m`) and class in either order, parentheses over
//! lines, quoted strings with `\"`, `\\` and `\DDD`, `;` comments (so
//! Cloudflare's `; cf_tags=...` too), CRLF and tabs. `$INCLUDE` and
//! `$GENERATE` are refused: a file is read on its own.
//!
//! - Types the zones hold ([`record::type_from_name`]) come back as
//!   [`ZoneRecord`]s, their data in the stored form ([`canonical_data`]), names
//!   in it fully qualified with a trailing dot.
//! - The SOA comes back on its own ([`ParsedZone::soa`]): the nodes make their
//!   own.
//! - DNSSEC records (DNSKEY, RRSIG, NSEC, NSEC3, NSEC3PARAM, CDS, CDNSKEY) are
//!   skipped with a warning: the nodes sign the zone themselves.
//! - Any other type, RFC 3597 `TYPE<n>` included, is an error.
//!
//! Errors carry the 1-based line the record starts on and are collected (up
//! to [`MAX_ERRORS`]), so that one import shows all of them. Records are
//! only parsed, not checked against the zone's rules: run
//! [`record::validate`] and [`record::check_set`] on them as on any other
//! write, with [`ZoneRecord::line`] in the message.
//!
//! [`serialize`] writes records back as a zone file that [`parse`] reads to
//! the same records; [`record_lines`] writes them one self-contained line
//! each. ALIAS is written as `ALIAS`, which only miggiDNS (and
//! PowerDNS) load; the file says so in its header.

/// Reserved example names for generated SOAs until the operator configures both
/// fields.
pub const DEFAULT_SOA_MNAME: &str = "ns1.example.";
/// Placeholder for the responsible mailbox in DNS name form.
pub const DEFAULT_SOA_RNAME: &str = "hostmaster.example.";

mod lexer;
mod parse;
#[cfg(test)]
mod tests;
mod write;

use std::fmt;

use crate::{
    rdata,
    record::{self, TYPE_ALIAS},
    stored,
    wire::rtype,
};

pub use write::{record_lines, serialize};

/// Errors [`parse`] collects before it stops.
pub const MAX_ERRORS: usize = 100;

/// How much a zone file may hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The file's size in bytes.
    pub max_bytes: usize,
    /// Records returned, the SOA and skipped ones not counted.
    pub max_records: usize,
}

impl Default for Limits {
    /// 4 MiB and 10,000 records, the record quota of a zone.
    fn default() -> Self {
        Limits {
            max_bytes: 4 << 20,
            max_records: 10_000,
        }
    }
}

/// A zone file's records.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedZone {
    /// The SOA, which must be at the apex; there is at most one.
    pub soa: Option<Soa>,
    /// The records in file order, apex NS records included.
    pub records: Vec<ZoneRecord>,
    /// Records that were skipped, and TTLs taken from the SOA.
    pub warnings: Vec<LineError>,
}

/// A record of a zone file as the control plane stores it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZoneRecord {
    /// The line the record starts on, from 1.
    pub line: usize,
    /// The owner as the control plane stores it: "@" for the apex, else
    /// relative to the zone and in lower case ("www", "*.dev").
    pub name: String,
    pub ttl: u32,
    pub rtype: u16,
    /// Stored data ([`canonical_data`]).
    pub data: String,
}

impl ZoneRecord {
    /// The record for [`record::validate`] and [`record::check_set`].
    pub fn record(&self) -> record::Record<'_> {
        record::Record {
            name: &self.name,
            rtype: self.rtype,
            ttl: self.ttl,
            data: &self.data,
        }
    }
}

/// An SOA record. Names are fully qualified with a trailing dot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Soa {
    /// The line it starts on; 0 for one that was not parsed.
    pub line: usize,
    pub ttl: u32,
    pub mname: String,
    pub rname: String,
    pub serial: u32,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub minimum: u32,
}

/// An error or warning at a line of the file, from 1; 0 is the file as a
/// whole.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineError {
    pub line: usize,
    pub message: String,
}

impl fmt::Display for LineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line == 0 {
            f.write_str(&self.message)
        } else {
            write!(f, "line {}: {}", self.line, self.message)
        }
    }
}

/// Parses `text`, a zone file of `zone` (with or without the trailing dot).
/// Names are relative to `zone` until a `$ORIGIN` line. On error, all
/// errors up to [`MAX_ERRORS`] in file order, and no records.
pub fn parse(zone: &str, text: &str, limits: Limits) -> Result<ParsedZone, Vec<LineError>> {
    parse::parse(zone, text, limits)
}

/// The stored form of `data`, record data of type `t` in any spelling the
/// API takes: the form records from dynamic updates are stored in
/// ([`stored::from_wire`]). Names keep their case and get a trailing dot;
/// TXT strings are joined into one, with `\"`, `\\` and `\DDD` escapes, and
/// in quotes when that is empty or only spaces.
/// Records imported from a zone file have their data in this form; compare
/// stored records with [`record::same_data`] or after this function.
pub fn canonical_data(t: u16, data: &str) -> Result<String, String> {
    let mut rd = Vec::new();
    rdata::encode(t, data, &mut rd)?;
    // ALIAS data is a host name, packed as a CNAME's.
    let as_type = if t == TYPE_ALIAS { rtype::CNAME } else { t };
    stored::from_wire(&rd, as_type, (0, rd.len()))
}
