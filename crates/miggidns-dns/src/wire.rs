//! DNS wire format: names, query parsing and response encoding. Nothing here
//! allocates per query; buffers are owned by the caller and reused.
//!
//! What is dropped, rejected or answered FORMERR is pinned by the golden
//! tests (miggidns-e2e), so that every node version answers the same
//! malformed input the same way.

use crate::rdata::Names;
use std::fmt;

pub const HEADER_LEN: usize = 12;
pub const MIN_MSG_SIZE: usize = 512;
pub const MAX_NAME: usize = 255;

pub const CLASS_IN: u16 = 1;

pub mod rtype {
    pub const A: u16 = 1;
    pub const NS: u16 = 2;
    pub const CNAME: u16 = 5;
    pub const SOA: u16 = 6;
    pub const PTR: u16 = 12;
    pub const HINFO: u16 = 13;
    pub const MX: u16 = 15;
    pub const TXT: u16 = 16;
    pub const SIG: u16 = 24;
    pub const AAAA: u16 = 28;
    pub const SRV: u16 = 33;
    pub const OPT: u16 = 41;
    pub const DS: u16 = 43;
    pub const SSHFP: u16 = 44;
    pub const RRSIG: u16 = 46;
    pub const NSEC: u16 = 47;
    pub const DNSKEY: u16 = 48;
    pub const TLSA: u16 = 52;
    pub const CDS: u16 = 59;
    pub const CDNSKEY: u16 = 60;
    pub const SVCB: u16 = 64;
    pub const HTTPS: u16 = 65;
    pub const TSIG: u16 = 250;
    pub const IXFR: u16 = 251;
    pub const AXFR: u16 = 252;
    pub const ANY: u16 = 255;
    pub const CAA: u16 = 257;
    /// ALIAS, from the private-use range. Never on the wire.
    pub const ALIAS: u16 = 65401;
}

pub mod rcode {
    pub const NOERROR: u16 = 0;
    pub const FORMERR: u16 = 1;
    pub const SERVFAIL: u16 = 2;
    pub const NXDOMAIN: u16 = 3;
    pub const NOTIMP: u16 = 4;
    pub const REFUSED: u16 = 5;
    pub const NOTAUTH: u16 = 9;
    pub const BADVERS: u16 = 16;

    pub fn name(rcode: u16) -> &'static str {
        match rcode {
            NOERROR => "NOERROR",
            FORMERR => "FORMERR",
            SERVFAIL => "SERVFAIL",
            NXDOMAIN => "NXDOMAIN",
            NOTIMP => "NOTIMP",
            REFUSED => "REFUSED",
            6 => "YXDOMAIN",
            7 => "YXRRSET",
            8 => "NXRRSET",
            NOTAUTH => "NOTAUTH",
            10 => "NOTZONE",
            BADVERS => "BADVERS",
            _ => "RCODE?",
        }
    }
}

pub mod opcode {
    pub const QUERY: u8 = 0;
    pub const UPDATE: u8 = 5;

    /// The opcodes the node knows (QUERY, IQUERY, STATUS, NOTIFY, UPDATE, DSO);
    /// others are answered NOTIMP before the handler sees them.
    pub fn known(op: u8) -> bool {
        matches!(op, 0 | 1 | 2 | 4 | 5 | 6)
    }
}

pub mod edns {
    pub const NSID: u16 = 3;
    pub const COOKIE: u16 = 10;
    pub const EDE: u16 = 15;

    pub const EDE_PROHIBITED: u16 = 18;
    pub const EDE_NOT_AUTHORITATIVE: u16 = 20;
}

const FLAG_QR: u16 = 1 << 15;
const FLAG_AA: u16 = 1 << 10;
const FLAG_TC: u16 = 1 << 9;
const FLAG_RD: u16 = 1 << 8;

pub fn u16_at(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}

pub fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

/// A domain name in uncompressed wire format, root label included. Lives on
/// the stack; 256 bytes.
#[derive(Clone)]
pub struct Name {
    len: u8,
    buf: [u8; MAX_NAME],
}

impl Default for Name {
    fn default() -> Self {
        Name::root()
    }
}

impl PartialEq for Name {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}
impl Eq for Name {}

impl Name {
    pub fn root() -> Name {
        Name {
            len: 1,
            buf: [0; MAX_NAME],
        }
    }

    /// The name in wire format, ending in the root label.
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len as usize]
    }

    pub fn wire_len(&self) -> usize {
        self.len as usize
    }

    /// Builds a name from uncompressed wire bytes that are known to be
    /// well-formed (taken from an index or another Name).
    pub fn from_wire(b: &[u8]) -> Name {
        debug_assert!(!b.is_empty() && b.len() <= MAX_NAME && b[b.len() - 1] == 0);
        let mut n = Name {
            len: b.len() as u8,
            buf: [0; MAX_NAME],
        };
        n.buf[..b.len()].copy_from_slice(b);
        n
    }

    /// Reads a possibly compressed name at off in msg; returns it and the
    /// offset just after it.
    pub fn parse(msg: &[u8], mut off: usize) -> Option<(Name, usize)> {
        let mut n = Name {
            len: 0,
            buf: [0; MAX_NAME],
        };
        let mut len = 0usize;
        let mut end = None;
        let mut hops = 0;
        loop {
            let b = *msg.get(off)?;
            match b & 0xC0 {
                0x00 => {
                    let l = b as usize;
                    if len + 1 + l > MAX_NAME {
                        return None;
                    }
                    let label = msg.get(off + 1..off + 1 + l)?;
                    n.buf[len] = b;
                    n.buf[len + 1..len + 1 + l].copy_from_slice(label);
                    len += 1 + l;
                    off += 1 + l;
                    if l == 0 {
                        n.len = len as u8;
                        return Some((n, end.unwrap_or(off)));
                    }
                }
                0xC0 => {
                    if msg.len() < off + 2 {
                        return None;
                    }
                    let ptr = (u16_at(msg, off) & 0x3FFF) as usize;
                    // Only to a prior occurrence (RFC 1035 4.1.4); that also
                    // rules out loops.
                    if ptr >= off {
                        return None;
                    }
                    if end.is_none() {
                        end = Some(off + 2);
                    }
                    hops += 1;
                    if hops > 126 {
                        return None;
                    }
                    off = ptr;
                }
                _ => return None,
            }
        }
    }

    /// Parses a name in presentation format ("www.example.com", trailing dot
    /// optional, `\.` and `\DDD` escapes). Relative names are taken as fully
    /// qualified, as record data is. "" and "." are the root.
    pub fn from_text(s: &str) -> Option<Name> {
        let s = s.as_bytes();
        let mut n = Name::root();
        if s.is_empty() || s == b"." {
            return Some(n);
        }
        let mut len = 0usize;
        let mut label = [0u8; 63];
        let mut ll = 0usize;
        let push = |n: &mut Name, len: &mut usize, label: &[u8]| -> bool {
            // the label, its length byte, and room for the root label
            if *len + 1 + label.len() + 1 > MAX_NAME {
                return false;
            }
            n.buf[*len] = label.len() as u8;
            n.buf[*len + 1..*len + 1 + label.len()].copy_from_slice(label);
            *len += 1 + label.len();
            true
        };
        let mut i = 0;
        while i < s.len() {
            let c = s[i];
            if c == b'.' {
                if ll == 0 || !push(&mut n, &mut len, &label[..ll]) {
                    return None;
                }
                ll = 0;
                i += 1;
                continue;
            }
            let byte = if c == b'\\' {
                i += 1;
                if i == s.len() {
                    return None;
                }
                if i + 3 <= s.len() && s[i..i + 3].iter().all(u8::is_ascii_digit) {
                    let v = (s[i] - b'0') as u32 * 100
                        + (s[i + 1] - b'0') as u32 * 10
                        + (s[i + 2] - b'0') as u32;
                    if v > 255 {
                        return None;
                    }
                    i += 2;
                    v as u8
                } else {
                    s[i]
                }
            } else {
                c
            };
            if ll == 63 {
                return None;
            }
            label[ll] = byte;
            ll += 1;
            i += 1;
        }
        if ll > 0 && !push(&mut n, &mut len, &label[..ll]) {
            return None;
        }
        n.buf[len] = 0;
        n.len = (len + 1) as u8;
        Some(n)
    }

    /// Builds a name as a name held in a record field is packed: split on
    /// every dot, backslashes taken literally. Trailing dot optional;
    /// "" and "." are the root.
    pub fn from_text_raw(s: &str) -> Option<Name> {
        let s = s.strip_suffix('.').unwrap_or(s);
        let mut n = Name::root();
        if s.is_empty() {
            return Some(n);
        }
        let mut len = 0usize;
        for label in s.as_bytes().split(|&c| c == b'.') {
            if label.is_empty() || label.len() > 63 || len + 1 + label.len() + 1 > MAX_NAME {
                return None;
            }
            n.buf[len] = label.len() as u8;
            n.buf[len + 1..len + 1 + label.len()].copy_from_slice(label);
            len += 1 + label.len();
        }
        n.buf[len] = 0;
        n.len = (len + 1) as u8;
        Some(n)
    }

    pub fn to_lowercase(&self) -> Name {
        let mut n = self.clone();
        n.make_lowercase();
        n
    }

    pub fn make_lowercase(&mut self) {
        let mut off = 0;
        let len = self.len as usize;
        while off < len {
            let l = self.buf[off] as usize;
            if l == 0 {
                break;
            }
            self.buf[off + 1..off + 1 + l].make_ascii_lowercase();
            off += 1 + l;
        }
    }

    pub fn eq_ignore_case(&self, other: &Name) -> bool {
        self.as_bytes().eq_ignore_ascii_case(other.as_bytes())
    }
}

pub struct Labels<'a> {
    b: &'a [u8],
    off: usize,
}

impl<'a> Iterator for Labels<'a> {
    type Item = &'a [u8];
    fn next(&mut self) -> Option<&'a [u8]> {
        let l = *self.b.get(self.off)? as usize;
        if l == 0 {
            return None;
        }
        let label = &self.b[self.off + 1..self.off + 1 + l];
        self.off += 1 + l;
        Some(label)
    }
}

/// Number of labels in a wire name (root not counted).
pub fn count_labels(b: &[u8]) -> usize {
    Labels { b, off: 0 }.count()
}

/// The labels at the end of name that equal
/// (ignoring case) the labels at the end of reference take the reference's
/// spelling.
pub fn match_case_suffix(name: &[u8], reference: &[u8]) -> Name {
    let mut out = Name::from_wire(name);
    let mut nl: [usize; 128] = [0; 128];
    let mut rl: [usize; 128] = [0; 128];
    let nn = label_offsets(name, &mut nl);
    let rn = label_offsets(reference, &mut rl);
    let (mut i, mut j) = (nn, rn);
    while i > 0 && j > 0 {
        let a = nl[i - 1];
        let b = rl[j - 1];
        let la = name[a] as usize;
        let lb = reference[b] as usize;
        if la != lb || !name[a + 1..a + 1 + la].eq_ignore_ascii_case(&reference[b + 1..b + 1 + lb])
        {
            break;
        }
        out.buf[a + 1..a + 1 + la].copy_from_slice(&reference[b + 1..b + 1 + lb]);
        i -= 1;
        j -= 1;
    }
    out
}

fn label_offsets(b: &[u8], out: &mut [usize; 128]) -> usize {
    let mut n = 0;
    let mut off = 0;
    while off < b.len() && b[off] != 0 && n < 128 {
        out[n] = off;
        n += 1;
        off += 1 + b[off] as usize;
    }
    n
}

/// Presentation format, with the trailing dot.
pub struct Display<'a>(pub &'a [u8]);

impl fmt::Display for Display<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut any = false;
        for label in (Labels { b: self.0, off: 0 }) {
            any = true;
            for &c in label {
                match c {
                    b'.' | b'(' | b')' | b';' | b' ' | b'@' | b'"' | b'\\' => {
                        write!(f, "\\{}", c as char)?
                    }
                    0x21..=0x7e => write!(f, "{}", c as char)?,
                    _ => write!(f, "\\{:03}", c)?,
                }
            }
            f.write_str(".")?;
        }
        if !any {
            f.write_str(".")?;
        }
        Ok(())
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&Display(self.as_bytes()), f)
    }
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&Display(self.as_bytes()), f)
    }
}

// ---------------------------------------------------------------------------
// Queries
// ---------------------------------------------------------------------------

pub struct Edns {
    /// max(advertised, 512).
    pub udp_size: u16,
    pub version: u8,
    pub dnssec_ok: bool,
    /// Range of the OPT RDATA (the options) in the packet.
    pub opts: (usize, usize),
}

pub struct Query {
    pub id: u16,
    pub flags: u16,
    pub opcode: u8,
    pub qname: Name,
    pub qtype: u16,
    pub qclass: u16,
    pub edns: Option<Edns>,
    /// The last record of the additional section is a TSIG, the only one
    /// in the message.
    pub tsig: bool,
    /// Where that TSIG record starts, for [`parse_tsig`].
    pub tsig_at: Option<usize>,
}

impl Query {
    pub fn rd(&self) -> bool {
        self.flags & FLAG_RD != 0
    }

    /// EDNS options in the query, in order.
    pub fn options<'p>(&self, pkt: &'p [u8]) -> EdnsOptions<'p> {
        match &self.edns {
            Some(e) => EdnsOptions {
                b: &pkt[e.opts.0..e.opts.1],
            },
            None => EdnsOptions { b: &[] },
        }
    }
}

pub struct EdnsOptions<'a> {
    b: &'a [u8],
}

impl<'a> Iterator for EdnsOptions<'a> {
    type Item = (u16, &'a [u8]);
    fn next(&mut self) -> Option<(u16, &'a [u8])> {
        if self.b.len() < 4 {
            return None;
        }
        let code = u16_at(self.b, 0);
        let len = u16_at(self.b, 2) as usize;
        let data = &self.b[4..4 + len];
        self.b = &self.b[4 + len..];
        Some((code, data))
    }
}

pub enum Parsed {
    /// Not answered at all: shorter than a header, a response, or a question
    /// section that does not parse.
    Drop,
    /// Rejected before the handler (wrong question count, unknown opcode):
    /// the header comes back with this rcode and the question section.
    Reject(u16),
    /// The rest of the message does not parse: FORMERR with the question.
    FormErr(Query),
    Ok(Query),
}

pub fn parse_query(pkt: &[u8]) -> Parsed {
    if pkt.len() < HEADER_LEN {
        return Parsed::Drop;
    }
    let id = u16_at(pkt, 0);
    let flags = u16_at(pkt, 2);
    let qd = u16_at(pkt, 4);
    let an = u16_at(pkt, 6);
    let ns = u16_at(pkt, 8);
    let ar = u16_at(pkt, 10);

    let mut off = HEADER_LEN;
    let mut first: Option<(Name, u16, u16)> = None;
    for _ in 0..qd {
        let Some((name, mut o)) = Name::parse(pkt, off) else {
            return Parsed::Drop;
        };
        // Type and class are read only while bytes are left: a question cut
        // short after its name (or type) has 0 there.
        let mut field = || -> Option<u16> {
            match pkt.len() - o {
                0 => Some(0),
                1 => None,
                _ => {
                    o += 2;
                    Some(u16_at(pkt, o - 2))
                }
            }
        };
        let (Some(t), Some(c)) = (field(), field()) else {
            return Parsed::Drop;
        };
        if first.is_none() {
            first = Some((name, t, c));
        }
        off = o;
    }

    if flags & FLAG_QR != 0 {
        return Parsed::Drop;
    }
    let op = ((flags >> 11) & 0xF) as u8;
    if !opcode::known(op) {
        return Parsed::Reject(rcode::NOTIMP);
    }
    if qd != 1 {
        return Parsed::Reject(rcode::FORMERR);
    }
    let (qname, qtype, qclass) = first.unwrap();
    let mut q = Query {
        id,
        flags,
        opcode: op,
        qname,
        qtype,
        qclass,
        edns: None,
        tsig: false,
        tsig_at: None,
    };

    for _ in 0..(an as usize + ns as usize) {
        match skip_rr(pkt, off) {
            // RFC 8945 5.1: a TSIG anywhere but last in the additional
            // section is FORMERR.
            Some((_, rtype::TSIG, _)) | None => return Parsed::FormErr(q),
            Some((o, _, _)) => off = o,
        }
    }
    let mut opt_at = None;
    for i in 0..ar {
        let Some((o, t, rr_start)) = skip_rr(pkt, off) else {
            return Parsed::FormErr(q);
        };
        match t {
            rtype::OPT => opt_at = Some(rr_start),
            rtype::TSIG if i + 1 != ar => return Parsed::FormErr(q),
            rtype::TSIG => q.tsig_at = Some(rr_start),
            _ => {}
        }
        off = o;
    }
    if off != pkt.len() {
        return Parsed::FormErr(q);
    }
    q.tsig = q.tsig_at.is_some();
    if let Some(at) = opt_at {
        // skip_rr already checked the name and the RDATA bounds.
        let (_, o) = Name::parse(pkt, at).unwrap();
        let class = u16_at(pkt, o + 2);
        let ttl = u32_at(pkt, o + 4);
        let rdlen = u16_at(pkt, o + 8) as usize;
        let start = o + 10;
        q.edns = Some(Edns {
            udp_size: class.max(MIN_MSG_SIZE as u16),
            version: (ttl >> 16) as u8,
            dnssec_ok: ttl & 0x8000 != 0,
            opts: (start, start + rdlen),
        });
    }
    Parsed::Ok(q)
}

/// Skips one RR at off; returns the offset after it, its type and where it
/// started. Checks what a query's records can get wrong: bounds, names, and
/// OPT option framing.
fn skip_rr(pkt: &[u8], off: usize) -> Option<(usize, u16, usize)> {
    let (_, o) = Name::parse(pkt, off)?;
    if o + 10 > pkt.len() {
        return None;
    }
    let t = u16_at(pkt, o);
    let rdlen = u16_at(pkt, o + 8) as usize;
    let start = o + 10;
    let end = start + rdlen;
    if end > pkt.len() {
        return None;
    }
    if rdlen > 0 {
        match t {
            rtype::OPT => {
                let mut p = start;
                while p < end {
                    if p + 4 > end {
                        return None;
                    }
                    let l = u16_at(pkt, p + 2) as usize;
                    p += 4 + l;
                }
                if p != end {
                    return None;
                }
            }
            rtype::NS | rtype::CNAME | rtype::PTR => {
                let (_, e) = Name::parse(pkt, start)?;
                if e != end {
                    return None;
                }
            }
            rtype::A if rdlen != 4 => return None,
            rtype::AAAA if rdlen != 16 => return None,
            rtype::TSIG => {
                Name::parse(pkt, start)?;
            }
            _ => {}
        }
    }
    Some((end, t, off))
}

/// The class of a TSIG record (RFC 8945 4.2).
pub const CLASS_ANY: u16 = 255;

/// TSIG errors (RFC 8945 5.3.2) the node answers itself.
pub mod tsig_error {
    pub const BADSIG: u16 = 16;
    pub const BADKEY: u16 = 17;
}

/// A TSIG record's fields; names as they came, the MAC as a range.
pub struct Tsig {
    pub key: Name,
    pub algorithm: Name,
    pub time_signed: u64,
    pub fudge: u16,
    /// Where the MAC is in the message.
    pub mac: (usize, usize),
    pub orig_id: u16,
    pub error: u16,
}

impl Tsig {
    /// The room [`push_tsig_error`] takes in an answer.
    pub fn error_room(&self) -> usize {
        self.key.wire_len() + 10 + self.algorithm.wire_len() + 16
    }

    /// The length of the algorithm's full MAC, if it is one the control
    /// plane takes (hmac-sha256, -384, -512; RFC 8945 6 leaves out SHA-1
    /// and MD5 here).
    pub fn mac_size(&self) -> Option<usize> {
        let a = self.algorithm.to_lowercase();
        match a.as_bytes() {
            b"\x0bhmac-sha256\x00" => Some(32),
            b"\x0bhmac-sha384\x00" => Some(48),
            b"\x0bhmac-sha512\x00" => Some(64),
            _ => None,
        }
    }
}

/// Reads the TSIG record at off (Query::tsig_at); None if its RDATA is not
/// a TSIG's: algorithm name, times, MAC, original id, error and other data,
/// exactly filling it.
pub fn parse_tsig(pkt: &[u8], off: usize) -> Option<Tsig> {
    let (key, o) = Name::parse(pkt, off)?;
    let fixed = pkt.get(o..o + 10)?;
    if u16_at(fixed, 0) != rtype::TSIG {
        return None;
    }
    let end = o + 10 + u16_at(fixed, 8) as usize;
    let rd = pkt.get(..end)?;
    let (algorithm, at) = Name::parse(rd, o + 10)?;
    let t = rd.get(at..at + 10)?;
    let time_signed = (u64::from(u16_at(t, 0)) << 32) | u64::from(u32_at(t, 2));
    let fudge = u16_at(t, 6);
    let mac = (at + 10, at + 10 + u16_at(t, 8) as usize);
    let tail = rd.get(mac.1..mac.1 + 6)?;
    if mac.1 + 6 + u16_at(tail, 4) as usize != end {
        return None;
    }
    Some(Tsig {
        key,
        algorithm,
        time_signed,
        fudge,
        mac,
        orig_id: u16_at(tail, 0),
        error: u16_at(tail, 2),
    })
}

/// Appends to an encoded answer the unsigned TSIG record of a BADKEY or
/// BADSIG error (RFC 8945 5.3.2: no MAC), for the request with id and
/// TSIG t, and counts it in the additional section.
pub fn push_tsig_error(out: &mut Vec<u8>, id: u16, t: &Tsig, error: u16) {
    out.extend_from_slice(t.key.as_bytes());
    out.extend_from_slice(&rtype::TSIG.to_be_bytes());
    out.extend_from_slice(&CLASS_ANY.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    let rdlen = t.algorithm.wire_len() + 16;
    out.extend_from_slice(&(rdlen as u16).to_be_bytes());
    out.extend_from_slice(t.algorithm.as_bytes());
    out.extend_from_slice(&t.time_signed.to_be_bytes()[2..]);
    out.extend_from_slice(&t.fudge.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&error.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    let ar = u16_at(out, 10) + 1;
    out[10..12].copy_from_slice(&ar.to_be_bytes());
}

/// Walks a whole response (header, question, every RR) and returns its
/// record count, or None if it does not parse; for tests.
pub fn parse_query_response(m: &[u8]) -> Option<usize> {
    if m.len() < HEADER_LEN {
        return None;
    }
    let mut off = HEADER_LEN;
    for _ in 0..u16_at(m, 4) {
        let (_, o) = Name::parse(m, off)?;
        off = o + 4;
        if off > m.len() {
            return None;
        }
    }
    let rrs = u16_at(m, 6) as usize + u16_at(m, 8) as usize + u16_at(m, 10) as usize;
    for _ in 0..rrs {
        let (_, o) = Name::parse(m, off)?;
        if o + 10 > m.len() {
            return None;
        }
        let len = u16_at(m, o + 8) as usize;
        let t = u16_at(m, o);
        // Names inside the RDATA must parse too.
        if matches!(t, rtype::NS | rtype::CNAME | rtype::PTR | rtype::SOA) {
            Name::parse(m, o + 10)?;
        }
        off = o + 10 + len;
        if off > m.len() {
            return None;
        }
    }
    (off == m.len()).then_some(rrs)
}

// ---------------------------------------------------------------------------
// Responses
// ---------------------------------------------------------------------------

/// The query name's slot in Response::names.
pub const QNAME: u16 = 0;
/// Rr::slot when the signature cannot be cached.
pub const NO_SLOT: u32 = u32::MAX;

const RR_LOCAL: u8 = 1;
const RR_CASE_QNAME: u8 = 2;

/// A record in a response under construction: 20 bytes of references. The
/// owner is an index into the response's name pool, the RDATA a range in
/// the zone's data or in the response's own buffer (synthesized records).
#[derive(Clone, Copy)]
pub struct Rr {
    pub rd_off: u32,
    pub ttl: u32,
    /// Signature cache slot of the zone (an index RRset, the SOA or the
    /// DNSKEY), or NO_SLOT for per-query data (wildcard expansions, black
    /// lies, ALIAS answers).
    pub slot: u32,
    pub rd_len: u16,
    pub rtype: u16,
    pub owner: u16,
    flags: u8,
}

impl Rr {
    /// A record from the zone index; slot as for Rr::slot.
    pub fn zone(owner: u16, rtype: u16, ttl: u32, rd: (u32, u32), slot: u32) -> Rr {
        Rr {
            rd_off: rd.0,
            rd_len: (rd.1 - rd.0) as u16,
            ttl,
            slot,
            rtype,
            owner,
            flags: 0,
        }
    }

    /// A synthesized record whose RDATA is in the response's buffer.
    pub fn local(owner: u16, rtype: u16, ttl: u32, rd: (u32, u32), slot: u32) -> Rr {
        Rr {
            rd_off: rd.0,
            rd_len: (rd.1 - rd.0) as u16,
            ttl,
            slot,
            rtype,
            owner,
            flags: RR_LOCAL,
        }
    }

    /// Names in the RDATA take their case from the query name, not the owner
    /// (referrals: NS targets are matched against the query).
    pub fn case_from_qname(mut self) -> Rr {
        self.flags |= RR_CASE_QNAME;
        self
    }
}

/// A response under construction. Reused across queries: clearing keeps
/// every buffer's capacity.
#[derive(Default)]
pub struct Response {
    pub id: u16,
    pub opcode: u8,
    pub rd: bool,
    pub aa: bool,
    pub tc: bool,
    pub rcode: u16,
    pub question: Option<(u16, u16)>,
    pub answer: Vec<Rr>,
    pub authority: Vec<Rr>,
    pub additional: Vec<Rr>,
    /// The additional section holds records the answer cannot do without
    /// (a referral's glue): dropping them sets TC. Otherwise they only save
    /// the resolver a lookup and are dropped without TC (RFC 2181 9).
    pub additional_needed: bool,
    /// Owner names; names[QNAME] is the query name as asked.
    pub names: Vec<Name>,
    /// Set when the query had EDNS: the DO bit to send.
    pub edns: Option<bool>,
    /// Encoded EDNS options (code, length, data).
    pub opts: Vec<u8>,
    /// RDATA of synthesized records.
    pub local: Vec<u8>,
}

impl Response {
    pub fn reset(&mut self, q: &Query) {
        self.id = q.id;
        self.opcode = q.opcode;
        self.rd = q.rd();
        self.aa = false;
        self.tc = false;
        self.rcode = 0;
        self.question = Some((q.qtype, q.qclass));
        self.answer.clear();
        self.authority.clear();
        self.additional.clear();
        self.additional_needed = false;
        self.names.clear();
        self.names.push(q.qname.clone());
        self.edns = None;
        self.opts.clear();
        self.local.clear();
    }

    /// The pool slot of an owner name, added if new.
    pub fn name(&mut self, n: Name) -> u16 {
        if let Some(i) = self.names.iter().position(|x| *x == n) {
            return i as u16;
        }
        self.names.push(n);
        (self.names.len() - 1) as u16
    }

    pub fn owner(&self, rr: &Rr) -> &Name {
        &self.names[rr.owner as usize]
    }

    pub fn add_opt(&mut self, code: u16, data: &[u8]) {
        self.opts.extend_from_slice(&code.to_be_bytes());
        self.opts
            .extend_from_slice(&(data.len() as u16).to_be_bytes());
        self.opts.extend_from_slice(data);
    }

    /// Stores the RDATA of a synthesized record; returns its range.
    pub fn local_rdata(&mut self, f: impl FnOnce(&mut Vec<u8>)) -> (u32, u32) {
        let start = self.local.len();
        f(&mut self.local);
        (start as u32, self.local.len() as u32)
    }

    pub fn rdata<'a>(&'a self, rr: &Rr, zone: &'a [u8]) -> &'a [u8] {
        let (s, e) = (rr.rd_off as usize, rr.rd_off as usize + rr.rd_len as usize);
        if rr.flags & RR_LOCAL != 0 {
            &self.local[s..e]
        } else {
            &zone[s..e]
        }
    }

    fn rr_len(&self, rr: &Rr) -> usize {
        self.owner(rr).wire_len() + 10 + rr.rd_len as usize
    }

    fn opt_len(&self) -> usize {
        // A fixed 12 for the OPT RR, plus each option.
        if self.edns.is_some() {
            12 + self.opts.len()
        } else {
            0
        }
    }

    /// Uncompressed length, an estimate.
    fn len(&self, answers: bool) -> usize {
        let mut l = HEADER_LEN;
        if self.question.is_some() {
            l += self.names[QNAME as usize].wire_len() + 4;
        }
        if answers {
            l += self.answer.iter().map(|r| self.rr_len(r)).sum::<usize>();
        }
        l += self.authority.iter().map(|r| self.rr_len(r)).sum::<usize>();
        l += self
            .additional
            .iter()
            .map(|r| self.rr_len(r))
            .sum::<usize>();
        l + self.opt_len()
    }

    /// Drops records until the response fits limit
    /// and sets TC. Additional goes first, then answers from the end; the
    /// authority section stays unless not even it fits. Additional records
    /// that are not needed (additional_needed) go without TC. When not even
    /// the question and OPT fit, as with long names and room kept for a
    /// TSIG, the EDNS options go too, and then the question.
    pub fn truncate(&mut self, limit: usize) {
        if self.len(true) <= limit {
            return;
        }
        let dropped_needed = self.additional_needed && !self.additional.is_empty();
        self.additional.clear();
        let overhead = self.len(false);
        if overhead > limit {
            self.answer.clear();
            self.authority.clear();
            self.tc = true;
            if self.len(false) > limit {
                self.opts.clear();
            }
            if self.len(false) > limit {
                self.question = None;
            }
            return;
        }
        let mut size = overhead;
        let mut kept = 0;
        for rr in &self.answer {
            let n = self.rr_len(rr);
            if size + n > limit {
                break;
            }
            size += n;
            kept += 1;
        }
        let all = self.answer.len();
        self.answer.truncate(kept);
        self.tc = kept < all || dropped_needed;
    }

    /// Writes the response in wire format to out (cleared first). zone is
    /// the data of the zone the Zone records come from.
    pub fn encode(&self, zone: &[u8], out: &mut Vec<u8>) {
        out.clear();
        let mut flags = FLAG_QR | ((self.opcode as u16 & 0xF) << 11) | (self.rcode & 0xF);
        if self.aa {
            flags |= FLAG_AA;
        }
        if self.tc {
            flags |= FLAG_TC;
        }
        if self.rd {
            flags |= FLAG_RD;
        }
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
        let qd = self.question.is_some() as u16;
        let ar = self.additional.len() as u16 + self.edns.is_some() as u16;
        for c in [
            qd,
            self.answer.len() as u16,
            self.authority.len() as u16,
            ar,
        ] {
            out.extend_from_slice(&c.to_be_bytes());
        }
        let mut comp = Compressor::default();
        if let Some((t, c)) = self.question {
            comp.write(out, self.names[QNAME as usize].as_bytes(), true);
            out.extend_from_slice(&t.to_be_bytes());
            out.extend_from_slice(&c.to_be_bytes());
        }
        for rr in self
            .answer
            .iter()
            .chain(&self.authority)
            .chain(&self.additional)
        {
            self.encode_rr(rr, zone, &mut comp, out);
        }
        if let Some(dnssec_ok) = self.edns {
            out.push(0);
            out.extend_from_slice(&rtype::OPT.to_be_bytes());
            out.extend_from_slice(&1232u16.to_be_bytes());
            let ttl: u32 = ((self.rcode as u32 >> 4) << 24) | if dnssec_ok { 0x8000 } else { 0 };
            out.extend_from_slice(&ttl.to_be_bytes());
            out.extend_from_slice(&(self.opts.len() as u16).to_be_bytes());
            out.extend_from_slice(&self.opts);
        }
    }

    fn encode_rr(&self, rr: &Rr, zone: &[u8], comp: &mut Compressor, out: &mut Vec<u8>) {
        let owner = self.owner(rr);
        comp.write(out, owner.as_bytes(), true);
        out.extend_from_slice(&rr.rtype.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&rr.ttl.to_be_bytes());
        let len_at = out.len();
        out.extend_from_slice(&[0, 0]);
        let rd = self.rdata(rr, zone);
        match crate::rdata::names(rr.rtype) {
            Names::Opaque => out.extend_from_slice(rd),
            Names::One {
                prefix,
                compress,
                case,
            } => {
                out.extend_from_slice(&rd[..prefix]);
                let n = &rd[prefix..];
                if case {
                    let reference = if rr.flags & RR_CASE_QNAME != 0 {
                        &self.names[QNAME as usize]
                    } else {
                        owner
                    };
                    comp.write(
                        out,
                        match_case_suffix(n, reference.as_bytes()).as_bytes(),
                        compress,
                    );
                } else {
                    comp.write(out, n, compress);
                }
            }
            Names::Soa => {
                let l1 = crate::rdata::name_len(rd);
                let l2 = crate::rdata::name_len(&rd[l1..]);
                comp.write(out, &rd[..l1], true);
                comp.write(out, &rd[l1..l1 + l2], true);
                out.extend_from_slice(&rd[l1 + l2..]);
            }
        }
        let rdlen = (out.len() - len_at - 2) as u16;
        out[len_at..len_at + 2].copy_from_slice(&rdlen.to_be_bytes());
    }
}

/// Name compression: remembers where names were written and points at an
/// earlier copy of the longest matching suffix. Matching is case-sensitive,
/// so each name keeps its own spelling.
///
/// Each remembered suffix carries a hash of its bytes, so a lookup compares
/// hashes and reads the message only to confirm a hit. Comparing names
/// instead cost up to entries x labels x name length per name: names that
/// share long prefixes but differ at the end made a 64 KB answer take
/// seconds.
#[derive(Default)]
struct Compressor {
    entries: Vec<(u64, u16)>,
}

const MAX_COMPRESSION_ENTRIES: usize = 256;
/// Hash hits that turn out not to match before a name is written without
/// compression; only colliding hashes get there.
const MAX_FALSE_HITS: usize = 4;

/// FNV-1a over the bytes of one label, chained onto the hash of the rest of
/// the name, so equal suffixes hash alike.
fn label_hash(rest: u64, label: &[u8]) -> u64 {
    let mut h = rest ^ 0xcbf2_9ce4_8422_2325;
    for &b in label {
        h = (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

impl Compressor {
    fn write(&mut self, out: &mut Vec<u8>, name: &[u8], compress: bool) {
        // Where each label starts in name, and the hash of the suffix from
        // there, built from the root up.
        let mut at = [0usize; 128];
        let mut labels = 0;
        let mut off = 0;
        while name[off] != 0 && labels < at.len() {
            at[labels] = off;
            labels += 1;
            off += 1 + name[off] as usize;
        }
        let mut hashes = [0u64; 128];
        let mut h = 0;
        for i in (0..labels).rev() {
            let o = at[i];
            h = label_hash(h, &name[o..o + 1 + name[o] as usize]);
            hashes[i] = h;
        }
        // Where this name's labels start. They become pointer targets only
        // once the whole name is written: until then a suffix lookup within
        // the same name ("a.a.example") would follow a half-written name.
        let mut starts = [(0u64, 0u16); 128];
        let mut n = 0;
        let mut false_hits = 0;
        for i in 0..labels {
            let off = at[i];
            if compress
                && false_hits < MAX_FALSE_HITS
                && let Some(ptr) = self.find(out, hashes[i], &name[off..], &mut false_hits)
            {
                out.extend_from_slice(&(0xC000 | ptr).to_be_bytes());
                self.remember(&starts[..n]);
                return;
            }
            let pos = out.len();
            if pos < 0x3FFF {
                starts[n] = (hashes[i], pos as u16);
                n += 1;
            }
            let l = name[off] as usize;
            out.extend_from_slice(&name[off..off + 1 + l]);
        }
        out.push(0);
        self.remember(&starts[..n]);
    }

    fn remember(&mut self, starts: &[(u64, u16)]) {
        let room = MAX_COMPRESSION_ENTRIES.saturating_sub(self.entries.len());
        self.entries
            .extend_from_slice(&starts[..starts.len().min(room)]);
    }

    fn find(&self, out: &[u8], hash: u64, suffix: &[u8], false_hits: &mut usize) -> Option<u16> {
        for &(h, o) in &self.entries {
            if h != hash {
                continue;
            }
            if same_name(out, o as usize, suffix) {
                return Some(o);
            }
            *false_hits += 1;
            if *false_hits >= MAX_FALSE_HITS {
                return None;
            }
        }
        None
    }
}

/// Whether the (possibly compressed) name at off in msg is exactly wire.
fn same_name(msg: &[u8], mut off: usize, wire: &[u8]) -> bool {
    let mut i = 0;
    let mut hops = 0;
    loop {
        let Some(&b) = msg.get(off) else { return false };
        if b & 0xC0 == 0xC0 {
            if off + 1 >= msg.len() {
                return false;
            }
            off = (u16_at(msg, off) & 0x3FFF) as usize;
            hops += 1;
            if hops > 126 {
                return false;
            }
            continue;
        }
        let l = b as usize;
        if wire[i] as usize != l {
            return false;
        }
        if l == 0 {
            return true;
        }
        if msg.get(off + 1..off + 1 + l) != wire.get(i + 1..i + 1 + l) {
            return false;
        }
        off += 1 + l;
        i += 1 + l;
    }
}

/// The response to a message rejected before the handler: the query header with
/// QR set, AA and Z cleared, the rcode, and the first question as parsed.
/// Only the first: echoing every question of a message with thousands made
/// a small query a large answer (amplification) and cost the time to
/// compress them all.
pub fn encode_reject(pkt: &[u8], rcode: u16, out: &mut Vec<u8>) {
    out.clear();
    let flags = u16_at(pkt, 2);
    // Keep opcode, TC, RD, RA, AD, CD; clear AA and Z; set QR and the rcode.
    let flags = (flags & !(FLAG_AA | 0x0040 | 0xF)) | FLAG_QR | (rcode & 0xF);
    out.extend_from_slice(&pkt[..2]);
    out.extend_from_slice(&flags.to_be_bytes());
    let first = (u16_at(pkt, 4) > 0)
        .then(|| Name::parse(pkt, HEADER_LEN))
        .flatten();
    out.extend_from_slice(&(first.is_some() as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    if let Some((n, o)) = first {
        out.extend_from_slice(n.as_bytes());
        // Type and class as far as they came, zeros for the rest.
        let end = (o + 4).min(pkt.len());
        out.extend_from_slice(&pkt[o..end]);
        out.resize(out.len() + (o + 4 - end), 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_names() {
        let n = Name::from_text("www.Example.com.").unwrap();
        assert_eq!(n.as_bytes(), b"\x03www\x07Example\x03com\x00");
        assert_eq!(Name::from_text("www.Example.com").unwrap(), n);
        assert_eq!(Name::from_text("").unwrap().as_bytes(), b"\x00");
        assert_eq!(Name::from_text(".").unwrap().as_bytes(), b"\x00");
        assert_eq!(
            Name::from_text("a\\.b.c").unwrap().as_bytes(),
            b"\x03a.b\x01c\x00"
        );
        assert_eq!(
            Name::from_text("a\\065.c").unwrap().as_bytes(),
            b"\x02aA\x01c\x00"
        );
        assert!(Name::from_text("a..b").is_none());
        assert!(Name::from_text(&"a".repeat(64)).is_none());
        assert!(Name::from_text(&"a".repeat(63)).is_some());
        assert_eq!(n.to_string(), "www.Example.com.");
        assert_eq!(Name::root().to_string(), ".");
    }

    #[test]
    fn case_suffix() {
        let name = Name::from_text("ns1.example.com").unwrap();
        let reference = Name::from_text("WWW.Example.COM").unwrap();
        assert_eq!(
            match_case_suffix(name.as_bytes(), reference.as_bytes()).to_string(),
            "ns1.Example.COM."
        );
        let other = Name::from_text("ns.other.net").unwrap();
        assert_eq!(
            match_case_suffix(other.as_bytes(), reference.as_bytes()).to_string(),
            "ns.other.net."
        );
    }

    /// The canary crash of 2026-11-04: a name repeating a label.
    #[test]
    fn compression_repeated_labels() {
        let mut out = vec![0u8; 12];
        let mut c = Compressor::default();
        let names = [
            "a.a.example",
            "de.de",
            "x.x.x",
            "www.example.com",
            "example.example.com",
        ];
        let mut at = Vec::new();
        for n in names {
            at.push(out.len());
            c.write(&mut out, Name::from_text(n).unwrap().as_bytes(), true);
        }
        for (n, &a) in names.iter().zip(&at) {
            assert_eq!(
                Name::parse(&out, a).unwrap().0,
                Name::from_text(n).unwrap(),
                "{n}"
            );
        }
    }

    /// Random names over a tiny alphabet (lots of repeated labels and shared
    /// suffixes), written with compression, must read back unchanged.
    #[test]
    fn compression_roundtrip_random() {
        let mut seed: u64 = 0x9e3779b97f4a7c15;
        let mut rnd = |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        let labels = ["a", "b", "aa", "*", "x-y", "A", "_t"];
        for _ in 0..20_000 {
            let mut out = vec![0u8; 12];
            let mut c = Compressor::default();
            let mut written = Vec::new();
            for _ in 0..1 + rnd(12) {
                let len = rnd(6) as usize;
                let text: Vec<&str> = (0..len)
                    .map(|_| labels[rnd(labels.len() as u64) as usize])
                    .collect();
                let name = Name::from_text(&text.join(".")).unwrap();
                written.push((out.len(), name.clone()));
                c.write(&mut out, name.as_bytes(), rnd(4) != 0);
            }
            for (at, name) in &written {
                assert_eq!(&Name::parse(&out, *at).unwrap().0, name);
            }
        }
    }

    /// A query for www.example.com A with qdcount 1 and room to append to.
    fn query_bytes() -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend_from_slice(Name::from_text("www.example.com").unwrap().as_bytes());
        q.extend_from_slice(&[0, 1, 0, 1]);
        q
    }

    /// Thousands of questions (each a pointer to the first) are answered
    /// FORMERR with the first question only, not a copy of every one.
    #[test]
    fn reject_echoes_one_question() {
        let mut q = query_bytes();
        let one = q.len();
        let n: u16 = 5000;
        q[4..6].copy_from_slice(&n.to_be_bytes());
        for _ in 1..n {
            q.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1]);
        }
        assert!(matches!(parse_query(&q), Parsed::Reject(rcode::FORMERR)));
        let mut out = Vec::new();
        encode_reject(&q, rcode::FORMERR, &mut out);
        assert_eq!(out.len(), one, "header and one question");
        assert_eq!(u16_at(&out, 4), 1);
        assert_eq!(u16_at(&out, 2) & 0xF, rcode::FORMERR);
        assert_eq!(parse_query_response(&out), Some(0));
        // No question that parses: the header alone.
        let mut bad = q[..HEADER_LEN].to_vec();
        bad.extend_from_slice(&[0xC0, 40]);
        encode_reject(&bad, rcode::FORMERR, &mut out);
        assert_eq!(out.len(), HEADER_LEN);
        assert_eq!(u16_at(&out, 4), 0);
    }

    /// Appends a TSIG for key with an algorithm and a MAC of mac_len bytes.
    fn push_tsig(m: &mut Vec<u8>, key: &str, algorithm: &str, mac_len: usize) {
        let alg = Name::from_text(algorithm).unwrap();
        let mut rd = alg.as_bytes().to_vec();
        rd.extend_from_slice(&[0, 0, 0x65, 0x53, 0xF1, 0x00]); // time signed
        rd.extend_from_slice(&300u16.to_be_bytes());
        rd.extend_from_slice(&(mac_len as u16).to_be_bytes());
        rd.extend(std::iter::repeat_n(0xAB, mac_len));
        rd.extend_from_slice(&[0x12, 0x34, 0, 0, 0, 0]);
        m.extend_from_slice(Name::from_text(key).unwrap().as_bytes());
        m.extend_from_slice(&rtype::TSIG.to_be_bytes());
        m.extend_from_slice(&CLASS_ANY.to_be_bytes());
        m.extend_from_slice(&0u32.to_be_bytes());
        m.extend_from_slice(&(rd.len() as u16).to_be_bytes());
        m.extend_from_slice(&rd);
        let ar = u16_at(m, 10) + 1;
        m[10..12].copy_from_slice(&ar.to_be_bytes());
    }

    /// RFC 8945 5.1: one TSIG, the last additional record; anything else
    /// is FORMERR.
    #[test]
    fn tsig_must_be_last_and_alone() {
        let mut one = query_bytes();
        push_tsig(&mut one, "k.tsig.example", "hmac-sha256", 32);
        let Parsed::Ok(q) = parse_query(&one) else {
            panic!("one TSIG parses")
        };
        assert!(q.tsig);
        let t = parse_tsig(&one, q.tsig_at.unwrap()).unwrap();
        assert_eq!(t.key, Name::from_text("k.tsig.example").unwrap());
        assert_eq!(t.mac_size(), Some(32));
        assert_eq!(t.mac.1 - t.mac.0, 32);
        assert_eq!((t.fudge, t.orig_id, t.error), (300, 0x1234, 0));

        let mut two = one.clone();
        push_tsig(&mut two, "k.tsig.example", "hmac-sha256", 32);
        assert!(matches!(parse_query(&two), Parsed::FormErr(_)), "two TSIGs");

        let mut not_last = one.clone();
        not_last.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]);
        not_last[11] += 1;
        assert!(
            matches!(parse_query(&not_last), Parsed::FormErr(_)),
            "TSIG before OPT"
        );

        let mut in_answer = one.clone();
        in_answer[6..8].copy_from_slice(&1u16.to_be_bytes());
        in_answer[10..12].copy_from_slice(&0u16.to_be_bytes());
        assert!(
            matches!(parse_query(&in_answer), Parsed::FormErr(_)),
            "TSIG in the answer section"
        );
    }

    #[test]
    fn tsig_fields() {
        let mut m = query_bytes();
        push_tsig(&mut m, "k.tsig.example", "HMAC-SHA512", 64);
        let Parsed::Ok(q) = parse_query(&m) else {
            panic!()
        };
        let at = q.tsig_at.unwrap();
        assert_eq!(parse_tsig(&m, at).unwrap().mac_size(), Some(64));
        let mut md5 = query_bytes();
        push_tsig(&mut md5, "k", "hmac-md5.sig-alg.reg.int", 16);
        assert_eq!(parse_tsig(&md5, at).unwrap().mac_size(), None);
        // Other data longer than the RDATA.
        let mut bad = m.clone();
        let l = bad.len();
        bad[l - 1] = 1;
        assert!(parse_tsig(&bad, at).is_none());
        // RDATA cut short.
        assert!(parse_tsig(&m[..l - 3], at).is_none());

        let mut out = vec![0x12, 0x34, 0xA8, 0x09, 0, 0, 0, 0, 0, 0, 0, 0];
        let t = parse_tsig(&m, at).unwrap();
        push_tsig_error(&mut out, 0x1234, &t, tsig_error::BADKEY);
        assert_eq!(u16_at(&out, 10), 1);
        assert_eq!(parse_query_response(&out), Some(1));
        let back = parse_tsig(&out, HEADER_LEN).unwrap();
        assert_eq!(back.error, tsig_error::BADKEY);
        assert_eq!(back.mac.0, back.mac.1, "no MAC");
        assert_eq!(back.time_signed, t.time_signed);
    }

    /// Names sharing long prefixes, different at the end, are what made
    /// lookups compare long names against every remembered suffix. 600 of
    /// them (more than fit any answer) must encode quickly and read back.
    #[test]
    fn compression_is_not_quadratic() {
        let prefix = vec!["a"; 125].join(".");
        let names: Vec<Name> = (0..600)
            .map(|i| Name::from_text(&format!("{prefix}.{:02x}", i % 256)).unwrap())
            .collect();
        let started = std::time::Instant::now();
        let mut out = vec![0u8; 12];
        let mut c = Compressor::default();
        let mut at = Vec::new();
        for n in &names {
            at.push(out.len());
            c.write(&mut out, n.as_bytes(), true);
        }
        let took = started.elapsed();
        for (n, &a) in names.iter().zip(&at) {
            assert_eq!(&Name::parse(&out, a).unwrap().0, n);
        }
        assert!(
            took < std::time::Duration::from_millis(500),
            "600 names took {took:?}"
        );
    }

    #[test]
    fn compression() {
        let mut out = vec![0u8; 12];
        let mut c = Compressor::default();
        let a = Name::from_text("www.example.com").unwrap();
        let b = Name::from_text("mail.example.com").unwrap();
        c.write(&mut out, a.as_bytes(), true);
        let at = out.len();
        c.write(&mut out, b.as_bytes(), true);
        assert_eq!(&out[at..], b"\x04mail\xC0\x10");
        let (parsed, end) = Name::parse(&out, at).unwrap();
        assert_eq!(parsed, b);
        assert_eq!(end, out.len());
    }
}
