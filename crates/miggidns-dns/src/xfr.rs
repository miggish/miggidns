//! Zone transfers (AXFR, RFC 5936; IXFR, RFC 1995) and NOTIFY (RFC 1996),
//! for both ends:
//!
//! - a secondary (the control plane, for zones it takes from a customer's
//!   primary) builds its queries ([`soa_query`], [`axfr_query`],
//!   [`ixfr_query`]), signs them with [`tsig::sign_request`] if it has a key,
//!   and reads the answer: [`read_soa_response`] for a SOA query, a [`Reader`]
//!   fed message after message for a transfer;
//! - a primary (a node, for zones others take from us) answers a transfer with
//!   the whole zone ([`Writer`], [`axfr_response`]), an IXFR too: RFC 1995 4
//!   allows it, and nodes keep no history;
//! - NOTIFY both ways: [`notify`], [`read_notify`], [`notify_response`],
//!   [`read_notify_response`].
//!
//! Over TCP every message is preceded by its length ([`frame`],
//! [`unframe`]). Records come out as the control plane stores them
//! ([`Record`]); types it cannot hold, and DNSSEC records (a secondary
//! zone is signed here, like any other), are left out and listed
//! ([`Skipped`]).

use std::fmt;

use crate::{
    message::{FLAG_AA, FLAG_QR, FLAG_RD, Message, Rr, push_rr},
    record, stored, tsig,
    wire::{self, CLASS_IN, Name, rcode, rtype},
};

/// The NOTIFY opcode (RFC 1996).
pub const OPCODE_NOTIFY: u8 = 4;

/// The largest message, the most a TCP length prefix can say.
pub const MAX_MESSAGE: usize = u16::MAX as usize;

// ---------------------------------------------------------------------------
// TCP framing
// ---------------------------------------------------------------------------

/// The message with its 2-byte length in front, as it goes over TCP
/// (RFC 1035 4.2.2). `msg` is at most [`MAX_MESSAGE`] bytes.
pub fn frame(msg: &[u8]) -> Vec<u8> {
    debug_assert!(msg.len() <= MAX_MESSAGE);
    let mut out = Vec::with_capacity(2 + msg.len());
    out.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    out.extend_from_slice(msg);
    out
}

/// The first whole message in bytes read from TCP and how many bytes it
/// took with its length; `None` until all of it is there.
pub fn unframe(buf: &[u8]) -> Option<(&[u8], usize)> {
    let len = wire::u16_at(buf.get(..2)?, 0) as usize;
    Some((buf.get(2..2 + len)?, 2 + len))
}

// ---------------------------------------------------------------------------
// Serials and SOA
// ---------------------------------------------------------------------------

/// Whether serial `a` is newer than `b` (RFC 1982 serial arithmetic).
pub fn serial_newer(a: u32, b: u32) -> bool {
    a != b && a.wrapping_sub(b) < 1 << 31
}

/// A SOA record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Soa {
    pub ttl: u32,
    /// Names as they came, in presentation form with the trailing dot.
    pub mname: String,
    pub rname: String,
    pub serial: u32,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub minimum: u32,
}

impl Soa {
    /// The SOA whose RDATA is at `rdata` (offset, length) in `msg`; names
    /// in it may point into the message.
    pub fn from_wire(msg: &[u8], ttl: u32, rdata: (usize, usize)) -> Option<Soa> {
        let end = rdata.0 + rdata.1;
        let (mname, at) = Name::parse(msg, rdata.0)?;
        let (rname, at) = Name::parse(msg, at)?;
        if at + 20 != end || end > msg.len() {
            return None;
        }
        let n = |i: usize| wire::u32_at(msg, at + 4 * i);
        Some(Soa {
            ttl,
            mname: mname.to_string(),
            rname: rname.to_string(),
            serial: n(0),
            refresh: n(1),
            retry: n(2),
            expire: n(3),
            minimum: n(4),
        })
    }

    /// The wire RDATA, names uncompressed; `None` if a name does not parse.
    pub fn rdata(&self) -> Option<Vec<u8>> {
        let mname = Name::from_text(&self.mname)?;
        let rname = Name::from_text(&self.rname)?;
        let mut rd = Vec::with_capacity(mname.wire_len() + rname.wire_len() + 20);
        rd.extend_from_slice(mname.as_bytes());
        rd.extend_from_slice(rname.as_bytes());
        for n in [
            self.serial,
            self.refresh,
            self.retry,
            self.expire,
            self.minimum,
        ] {
            rd.extend_from_slice(&n.to_be_bytes());
        }
        Some(rd)
    }
}

// ---------------------------------------------------------------------------
// Queries and NOTIFY
// ---------------------------------------------------------------------------

fn header(id: u16, flags: u16, counts: [u16; 4]) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    for c in counts {
        out.extend_from_slice(&c.to_be_bytes());
    }
    out
}

fn push_question(out: &mut Vec<u8>, name: &Name, qtype: u16) {
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
}

fn query(zone: &Name, qtype: u16, id: u16) -> Vec<u8> {
    let mut out = header(id, 0, [1, 0, 0, 0]);
    push_question(&mut out, zone, qtype);
    out
}

/// A query for the zone's SOA, to see whether its serial moved.
pub fn soa_query(zone: &Name, id: u16) -> Vec<u8> {
    query(zone, rtype::SOA, id)
}

/// An AXFR query: the whole zone. TCP only.
pub fn axfr_query(zone: &Name, id: u16) -> Vec<u8> {
    query(zone, rtype::AXFR, id)
}

/// An IXFR query: the changes since `serial`, the one we have. It carries
/// our SOA in the authority section (RFC 1995 3); only the serial counts,
/// so the other fields are empty. TCP only here.
pub fn ixfr_query(zone: &Name, serial: u32, id: u16) -> Vec<u8> {
    let mut out = header(id, 0, [1, 0, 1, 0]);
    push_question(&mut out, zone, rtype::IXFR);
    let mut rd = vec![0, 0];
    rd.extend_from_slice(&serial.to_be_bytes());
    rd.extend_from_slice(&[0; 16]);
    push_rr(&mut out, zone.as_bytes(), rtype::SOA, CLASS_IN, 0, &rd);
    out
}

/// A NOTIFY that `zone` changed (RFC 1996 3.7): opcode NOTIFY, AA, a SOA
/// question and, if given, the new SOA as the answer (secondaries may
/// skip their SOA query when its serial is not newer). `None` if a name
/// in `soa` does not parse.
pub fn notify(zone: &Name, id: u16, soa: Option<&Soa>) -> Option<Vec<u8>> {
    let flags = (u16::from(OPCODE_NOTIFY) << 11) | FLAG_AA;
    let mut out = header(id, flags, [1, u16::from(soa.is_some()), 0, 0]);
    push_question(&mut out, zone, rtype::SOA);
    if let Some(soa) = soa {
        push_rr(
            &mut out,
            zone.as_bytes(),
            rtype::SOA,
            CLASS_IN,
            soa.ttl,
            &soa.rdata()?,
        );
    }
    Some(out)
}

/// A NOTIFY as a node receives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notify {
    /// Lower case.
    pub zone: Name,
    /// The serial of the SOA in the answer section, if there is one.
    pub serial: Option<u32>,
}

/// The NOTIFY in `m`: opcode NOTIFY, not a response, one question of type
/// SOA and class IN. `None` if it is not one (answer FORMERR, or NOTIMP for
/// another opcode). The TSIG, if any, is the caller's to check.
pub fn read_notify(m: &Message<'_>) -> Option<Notify> {
    if m.opcode() != OPCODE_NOTIFY || m.flags & FLAG_QR != 0 || m.questions.len() != 1 {
        return None;
    }
    let q = &m.questions[0];
    if q.qtype != rtype::SOA || q.qclass != CLASS_IN {
        return None;
    }
    let serial = m
        .answers
        .iter()
        .find(|rr| rr.rtype == rtype::SOA && rr.name.eq_ignore_case(&q.name))
        .and_then(|rr| Soa::from_wire(m.bytes, rr.ttl, rr.rdata))
        .map(|soa| soa.serial);
    Some(Notify {
        zone: q.name.to_lowercase(),
        serial,
    })
}

/// The answer to a NOTIFY (RFC 1996 4.7): its id, opcode and question,
/// QR and AA, NOERROR. Sign it with the [`tsig::Signer`] the request's
/// check returned, if it was signed.
pub fn notify_response(request: &Message<'_>) -> Vec<u8> {
    error_response(request, rcode::NOERROR)
}

/// An answer to `request` with its id, opcode and questions, QR and AA
/// set and `rc`, and no records: a refusal (REFUSED, NOTAUTH, ...).
pub fn error_response(request: &Message<'_>, rc: u16) -> Vec<u8> {
    let flags = FLAG_QR | FLAG_AA | (request.flags & ((0xF << 11) | FLAG_RD)) | (rc & 0xF);
    let mut out = header(request.id, flags, [request.questions.len() as u16, 0, 0, 0]);
    out.extend_from_slice(&request.bytes[wire::HEADER_LEN..request.questions_end]);
    out
}

// ---------------------------------------------------------------------------
// Reading answers
// ---------------------------------------------------------------------------

/// Why an answer was not taken.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The message does not parse, is no answer, or breaks the rules of a
    /// transfer.
    Malformed(&'static str),
    /// Another id than the query's.
    Id { want: u16, got: u16 },
    /// Another question than the query's.
    Question,
    /// The server answered with this rcode.
    Rcode(u16),
    /// The answer is not authoritative.
    NotAuthoritative,
    /// The TSIG check failed, or the server did not take ours.
    Tsig(tsig::Error),
    /// The answer does not start with the zone's SOA.
    NoSoa,
    /// An IXFR's versions do not follow on from ours or each other.
    Sequence,
    /// More records or bytes than the caller's limits.
    TooLarge,
    /// A message after the transfer ended.
    Ended,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Malformed(why) => write!(f, "malformed answer: {why}"),
            Error::Id { want, got } => write!(f, "answer with id {got}, want {want}"),
            Error::Question => f.write_str("answer to another question"),
            Error::Rcode(rc) => write!(f, "server answered {}", rcode::name(*rc)),
            Error::NotAuthoritative => f.write_str("server is not authoritative for the zone"),
            Error::Tsig(e) => write!(f, "TSIG: {e}"),
            Error::NoSoa => f.write_str("answer does not start with the zone's SOA"),
            Error::Sequence => f.write_str("IXFR versions out of sequence"),
            Error::TooLarge => f.write_str("transfer over the size limit"),
            Error::Ended => f.write_str("message after the end of the transfer"),
        }
    }
}

impl std::error::Error for Error {}

impl From<tsig::Error> for Error {
    fn from(e: tsig::Error) -> Error {
        Error::Tsig(e)
    }
}

/// What an answer has to match: the query's id and question, and the
/// TSIG stream if the query was signed.
struct Expect {
    id: u16,
    opcode: u8,
    zone: Name,
    qtype: u16,
    verifier: Option<tsig::StreamVerifier>,
}

impl Expect {
    /// From the query as sent; with `key`, it must be signed with it.
    fn new(request: &[u8], key: Option<&tsig::Key>) -> Result<Expect, Error> {
        let m = Message::parse(request).ok_or(Error::Malformed("query does not parse"))?;
        let q = match m.questions.as_slice() {
            [q] => q,
            _ => return Err(Error::Malformed("query without one question")),
        };
        let verifier = match key {
            None => None,
            Some(key) => {
                let t = tsig::Tsig::of(&m)
                    .map_err(|()| tsig::Error::Malformed)?
                    .ok_or(tsig::Error::Unsigned)?;
                Some(tsig::StreamVerifier::new(key.clone(), t.mac))
            }
        };
        Ok(Expect {
            id: m.id,
            opcode: m.opcode(),
            zone: q.name.clone(),
            qtype: q.qtype,
            verifier,
        })
    }

    /// Checks the next message of the answer: the first has to repeat the
    /// question, later ones may leave it out (RFC 5936 2.2.1).
    fn check(&mut self, m: &Message<'_>, first: bool, now: u64) -> Result<(), Error> {
        if m.flags & FLAG_QR == 0 || m.opcode() != self.opcode {
            return Err(Error::Malformed("not an answer to the query"));
        }
        if m.id != self.id {
            return Err(Error::Id {
                want: self.id,
                got: m.id,
            });
        }
        if m.rcode() != rcode::NOERROR {
            // A TSIG error tells more than NOTAUTH.
            if let Ok(Some(t)) = tsig::Tsig::of(m)
                && t.error != 0
            {
                return Err(Error::Tsig(tsig::Error::Rejected(t.error)));
            }
            return Err(Error::Rcode(m.rcode()));
        }
        let same = |q: &crate::message::Question| {
            q.name.eq_ignore_case(&self.zone) && q.qtype == self.qtype && q.qclass == CLASS_IN
        };
        match m.questions.as_slice() {
            [] if !first => {}
            [q] if same(q) => {}
            _ => return Err(Error::Question),
        }
        if m.truncated() {
            return Err(Error::Malformed("truncated"));
        }
        if let Some(v) = &mut self.verifier {
            v.verify(m, now)?;
        }
        Ok(())
    }

    fn finish(&self) -> Result<(), Error> {
        match &self.verifier {
            Some(v) => Ok(v.finish()?),
            None => Ok(()),
        }
    }
}

/// The zone's SOA from the answer to a [`soa_query`]: `request` is the
/// query as sent, `key` the key it was signed with, if any. The answer has
/// to be authoritative.
pub fn read_soa_response(
    request: &[u8],
    response: &[u8],
    key: Option<&tsig::Key>,
    now: u64,
) -> Result<Soa, Error> {
    let mut expect = Expect::new(request, key)?;
    let m = Message::parse(response).ok_or(Error::Malformed("answer does not parse"))?;
    expect.check(&m, true, now)?;
    expect.finish()?;
    if !m.authoritative() {
        return Err(Error::NotAuthoritative);
    }
    m.answers
        .iter()
        .find(|rr| {
            rr.rtype == rtype::SOA && rr.class == CLASS_IN && rr.name.eq_ignore_case(&expect.zone)
        })
        .and_then(|rr| Soa::from_wire(m.bytes, rr.ttl, rr.rdata))
        .ok_or(Error::NoSoa)
}

/// Checks the answer to a [`notify`] we sent: its id, question, rcode and,
/// with `key`, its TSIG.
pub fn read_notify_response(
    request: &[u8],
    response: &[u8],
    key: Option<&tsig::Key>,
    now: u64,
) -> Result<(), Error> {
    let mut expect = Expect::new(request, key)?;
    let m = Message::parse(response).ok_or(Error::Malformed("answer does not parse"))?;
    expect.check(&m, true, now)?;
    expect.finish()
}

/// A record as the control plane stores it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// Absolute, lower case, with the trailing dot.
    pub name: String,
    pub rtype: u16,
    pub ttl: u32,
    /// As [`stored::from_wire`] spells it.
    pub data: String,
}

/// A record of the transfer that was left out, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Skipped {
    /// As in [`Record::name`].
    pub name: String,
    pub rtype: u16,
    pub reason: SkipReason,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SkipReason {
    /// A DNSSEC record: the zone is signed here (or not at all).
    Dnssec,
    /// A type a zone here cannot hold.
    Unsupported,
    /// Owned by a name outside the zone (RFC 5936 3.5: ignored).
    OutOfZone,
    /// Data the control plane would not take, with why.
    Invalid(String),
}

impl fmt::Display for SkipReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SkipReason::Dnssec => f.write_str("DNSSEC record; the zone is signed here"),
            SkipReason::Unsupported => f.write_str("record type not supported"),
            SkipReason::OutOfZone => f.write_str("name outside the zone"),
            SkipReason::Invalid(e) => f.write_str(e),
        }
    }
}

/// One version to the next in an IXFR: what to remove, then what to add.
/// The SOA itself is in neither.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    pub from: Soa,
    pub to: Soa,
    pub removed: Vec<Record>,
    pub added: Vec<Record>,
}

/// A finished transfer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Transfer {
    /// An IXFR answered with the SOA alone: the server has nothing newer
    /// than our serial.
    UpToDate { serial: u32 },
    /// The whole zone (an AXFR, or an IXFR the server answered in full):
    /// replaces every record. The SOA is not among the records.
    Full {
        soa: Soa,
        records: Vec<Record>,
        skipped: Vec<Skipped>,
    },
    /// The changes from our serial `from` to `to`, applied step by step.
    Incremental {
        from: u32,
        to: Soa,
        steps: Vec<Step>,
        skipped: Vec<Skipped>,
    },
}

/// How much a transfer may hold; past either it fails with
/// [`Error::TooLarge`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Records in all answer sections, SOAs and skipped ones included.
    pub max_records: usize,
    /// Bytes of all messages.
    pub max_bytes: usize,
}

enum Phase {
    /// Nothing yet: the zone's SOA comes first.
    Start,
    /// The first SOA, nothing after it yet.
    First,
    /// The whole zone, until the SOA again.
    Full(Vec<Record>),
    /// IXFR: the records removed in the step, until its new SOA.
    Removing(Step),
    /// IXFR: the records added, until the next step's SOA or the last.
    Adding(Step),
    Done,
}

/// Reads the answer to an [`axfr_query`] or [`ixfr_query`]: feed it the
/// messages in order; the one that ends the transfer returns it.
///
/// Every message is checked: id, question (the first has to repeat it),
/// rcode and, if the query was signed, the TSIG stream. Over TCP an IXFR
/// that is answered with a single SOA newer than ours, and nothing after
/// it, never ends: when the server closes the connection there, fall back
/// to AXFR.
pub struct Reader {
    expect: Expect,
    /// Our serial, for an IXFR.
    ours: Option<u32>,
    limits: Limits,
    records: usize,
    bytes: usize,
    messages: usize,
    soa: Option<Soa>,
    phase: Phase,
    steps: Vec<Step>,
    skipped: Vec<Skipped>,
}

impl Reader {
    /// For the query `request` as it was sent; `key` if it was signed with
    /// one, which the answer must be signed with too.
    pub fn new(request: &[u8], key: Option<&tsig::Key>, limits: Limits) -> Result<Reader, Error> {
        let expect = Expect::new(request, key)?;
        if expect.qtype != rtype::AXFR && expect.qtype != rtype::IXFR {
            return Err(Error::Malformed("query is no AXFR or IXFR"));
        }
        let ours = if expect.qtype == rtype::IXFR {
            let m = Message::parse(request).ok_or(Error::Malformed("query does not parse"))?;
            let rr = m
                .authorities
                .iter()
                .find(|rr| rr.rtype == rtype::SOA)
                .ok_or(Error::Malformed("IXFR query without our SOA"))?;
            let soa = Soa::from_wire(m.bytes, rr.ttl, rr.rdata)
                .ok_or(Error::Malformed("IXFR query with a bad SOA"))?;
            Some(soa.serial)
        } else {
            None
        };
        Ok(Reader {
            expect,
            ours,
            limits,
            records: 0,
            bytes: 0,
            messages: 0,
            soa: None,
            phase: Phase::Start,
            steps: Vec::new(),
            skipped: Vec::new(),
        })
    }

    /// Takes the next message of the answer (without its TCP length),
    /// checked at `now` (Unix seconds). `Ok(Some(_))` once the transfer is
    /// complete, `Ok(None)` while more is to come.
    pub fn feed(&mut self, msg: &[u8], now: u64) -> Result<Option<Transfer>, Error> {
        if matches!(self.phase, Phase::Done) {
            return Err(Error::Ended);
        }
        self.bytes += msg.len();
        if self.bytes > self.limits.max_bytes {
            return Err(Error::TooLarge);
        }
        let m = Message::parse(msg).ok_or(Error::Malformed("answer does not parse"))?;
        self.expect.check(&m, self.messages == 0, now)?;
        self.messages += 1;
        if self.messages == 1 && m.answers.is_empty() {
            return Err(Error::NoSoa);
        }
        let mut done = None;
        for rr in &m.answers {
            if done.is_some() {
                return Err(Error::Malformed("records after the transfer's last SOA"));
            }
            self.records += 1;
            if self.records > self.limits.max_records {
                return Err(Error::TooLarge);
            }
            done = self.record(&m, rr)?;
        }
        if done.is_none()
            && self.messages == 1
            && matches!(self.phase, Phase::First)
            && let (Some(ours), Some(soa)) = (self.ours, &self.soa)
            && !serial_newer(soa.serial, ours)
        {
            done = Some(Transfer::UpToDate { serial: soa.serial });
        }
        if done.is_some() {
            self.expect.finish()?;
            self.phase = Phase::Done;
        }
        Ok(done)
    }

    /// Takes one answer record; the transfer if it was the last.
    fn record(&mut self, m: &Message<'_>, rr: &Rr) -> Result<Option<Transfer>, Error> {
        if rr.class != CLASS_IN {
            return Err(Error::Malformed("record of another class than IN"));
        }
        let soa = if rr.rtype == rtype::SOA && rr.name.eq_ignore_case(&self.expect.zone) {
            Some(
                Soa::from_wire(m.bytes, rr.ttl, rr.rdata)
                    .ok_or(Error::Malformed("SOA does not parse"))?,
            )
        } else {
            None
        };
        let phase = std::mem::replace(&mut self.phase, Phase::Done);
        let (phase, done) = match (phase, soa) {
            (Phase::Start, Some(soa)) => {
                self.soa = Some(soa);
                (Phase::First, None)
            }
            (Phase::Start, None) => return Err(Error::NoSoa),
            (Phase::First, Some(soa)) => {
                let last = self.last_soa();
                if self.ours.is_some() && soa.serial != last.serial {
                    // IXFR in increments: this is the first step's start.
                    if Some(soa.serial) != self.ours {
                        return Err(Error::Sequence);
                    }
                    (Phase::Removing(step(soa)), None)
                } else if soa.serial != last.serial {
                    return Err(Error::Malformed("last SOA differs from the first"));
                } else {
                    // SOA, SOA: an empty zone.
                    (Phase::Done, Some(self.full(Vec::new())))
                }
            }
            (Phase::First, None) => {
                let mut records = Vec::new();
                self.convert(m, rr, &mut records);
                (Phase::Full(records), None)
            }
            (Phase::Full(records), Some(soa)) => {
                if soa.serial != self.last_soa().serial {
                    return Err(Error::Malformed("last SOA differs from the first"));
                }
                (Phase::Done, Some(self.full(records)))
            }
            (Phase::Full(mut records), None) => {
                self.convert(m, rr, &mut records);
                (Phase::Full(records), None)
            }
            (Phase::Removing(mut s), Some(soa)) => {
                if !serial_newer(soa.serial, s.from.serial) {
                    return Err(Error::Sequence);
                }
                s.to = soa;
                (Phase::Adding(s), None)
            }
            (Phase::Removing(mut s), None) => {
                self.convert(m, rr, &mut s.removed);
                (Phase::Removing(s), None)
            }
            (Phase::Adding(s), Some(soa)) => {
                let last = self.last_soa().serial;
                let to = s.to.serial;
                self.steps.push(s);
                if soa.serial == last && to == last {
                    (Phase::Done, Some(self.incremental()))
                } else if soa.serial == to {
                    (Phase::Removing(step(soa)), None)
                } else {
                    return Err(Error::Sequence);
                }
            }
            (Phase::Adding(mut s), None) => {
                self.convert(m, rr, &mut s.added);
                (Phase::Adding(s), None)
            }
            (Phase::Done, _) => return Err(Error::Ended),
        };
        self.phase = phase;
        Ok(done)
    }

    fn last_soa(&self) -> &Soa {
        self.soa.as_ref().expect("the first SOA came")
    }

    fn full(&mut self, records: Vec<Record>) -> Transfer {
        Transfer::Full {
            soa: self.soa.take().expect("the first SOA came"),
            records,
            skipped: std::mem::take(&mut self.skipped),
        }
    }

    fn incremental(&mut self) -> Transfer {
        Transfer::Incremental {
            from: self.ours.expect("an IXFR"),
            to: self.soa.take().expect("the first SOA came"),
            steps: std::mem::take(&mut self.steps),
            skipped: std::mem::take(&mut self.skipped),
        }
    }

    /// The record in stored form, into `out`; or into the skipped list.
    fn convert(&mut self, m: &Message<'_>, rr: &Rr, out: &mut Vec<Record>) {
        let name = rr.name.to_lowercase();
        let text = name.to_string();
        let skip = |reason| Skipped {
            name: text.clone(),
            rtype: rr.rtype,
            reason,
        };
        if !in_zone(name.as_bytes(), self.expect.zone.to_lowercase().as_bytes()) {
            self.skipped.push(skip(SkipReason::OutOfZone));
        } else if is_dnssec(rr.rtype) {
            self.skipped.push(skip(SkipReason::Dnssec));
        } else if !record::is_record_type(rr.rtype) || rr.rtype == record::TYPE_ALIAS {
            self.skipped.push(skip(SkipReason::Unsupported));
        } else {
            match stored::from_wire(m.bytes, rr.rtype, rr.rdata) {
                Ok(data) => out.push(Record {
                    name: text,
                    rtype: rr.rtype,
                    ttl: rr.ttl,
                    data,
                }),
                Err(e) => self.skipped.push(skip(SkipReason::Invalid(e))),
            }
        }
    }
}

fn step(from: Soa) -> Step {
    Step {
        to: from.clone(),
        from,
        removed: Vec::new(),
        added: Vec::new(),
    }
}

/// Whether the wire name is the zone or below it; both lower case.
fn in_zone(name: &[u8], zone: &[u8]) -> bool {
    let mut off = 0;
    while name.len() - off >= zone.len() {
        if name[off..] == *zone {
            return true;
        }
        if name[off] == 0 {
            break;
        }
        off += 1 + name[off] as usize;
    }
    false
}

/// The DNSSEC types: dropped from a transfer, the zone is signed here.
fn is_dnssec(t: u16) -> bool {
    const KEY: u16 = 25;
    const NXT: u16 = 30;
    const NSEC3: u16 = 50;
    const NSEC3PARAM: u16 = 51;
    const ZONEMD: u16 = 63;
    matches!(
        t,
        rtype::SIG
            | KEY
            | NXT
            | rtype::RRSIG
            | rtype::NSEC
            | rtype::DNSKEY
            | NSEC3
            | NSEC3PARAM
            | rtype::CDS
            | rtype::CDNSKEY
            | ZONEMD
    )
}

// ---------------------------------------------------------------------------
// Answering transfers
// ---------------------------------------------------------------------------

/// A record of the zone as a node sends it.
#[derive(Clone, Copy, Debug)]
pub struct ZoneRecord<'a> {
    /// The absolute owner, uncompressed wire format.
    pub owner: &'a [u8],
    pub rtype: u16,
    pub ttl: u32,
    /// Wire RDATA, names uncompressed.
    pub rdata: &'a [u8],
}

/// Writes the whole zone as the answer to an AXFR or IXFR query, message
/// after message, each at most [`MAX_MESSAGE`] bytes with its TSIG: the
/// SOA, the records, the SOA again (RFC 5936 2.2). An IXFR gets the same
/// (RFC 1995 4). The first message repeats the question, later ones do
/// not; names are not compressed. With a [`tsig::Signer`] (the request was
/// signed) every message is signed (RFC 8945 5.3.1).
pub struct Writer {
    id: u16,
    flags: u16,
    question: Vec<u8>,
    /// The SOA record, encoded.
    soa: Vec<u8>,
    signer: Option<tsig::StreamSigner>,
    now: u64,
    /// The most a message holds before its TSIG.
    limit: usize,
    msg: Vec<u8>,
    count: u16,
}

impl Writer {
    /// For `request`, whose question names the zone; `soa_rdata` is the
    /// zone's SOA in wire form. Signed at `now` if `signer` is given.
    pub fn new(
        request: &Message<'_>,
        soa_ttl: u32,
        soa_rdata: &[u8],
        signer: Option<tsig::Signer>,
        now: u64,
    ) -> Writer {
        let signer = signer.map(tsig::StreamSigner::new);
        let limit = MAX_MESSAGE - signer.as_ref().map_or(0, |s| s.room());
        let question = request.bytes[wire::HEADER_LEN..request.questions_end].to_vec();
        let apex = request
            .questions
            .first()
            .map_or_else(Name::root, |q| q.name.clone());
        let mut soa = Vec::with_capacity(apex.wire_len() + 10 + soa_rdata.len());
        push_rr(
            &mut soa,
            apex.as_bytes(),
            rtype::SOA,
            CLASS_IN,
            soa_ttl,
            soa_rdata,
        );
        let mut w = Writer {
            id: request.id,
            flags: FLAG_QR | FLAG_AA | (request.flags & FLAG_RD),
            question,
            soa,
            signer,
            now,
            limit,
            msg: Vec::new(),
            count: 0,
        };
        w.start(true);
        let soa = w.soa.clone();
        w.msg.extend_from_slice(&soa);
        w.count = 1;
        w
    }

    fn start(&mut self, first: bool) {
        self.msg = header(self.id, self.flags, [u16::from(first), 0, 0, 0]);
        if first {
            self.msg.extend_from_slice(&self.question);
        }
        self.count = 0;
    }

    /// Ends the current message: counts and signs it.
    fn seal(&mut self) -> Vec<u8> {
        let mut msg = std::mem::take(&mut self.msg);
        msg[6..8].copy_from_slice(&self.count.to_be_bytes());
        if let Some(s) = &mut self.signer {
            s.sign(&mut msg, self.now);
        }
        msg
    }

    /// Appends an encoded record; a full message is returned first.
    fn push_encoded(&mut self, rr: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        let mut full = None;
        if self.msg.len() + rr.len() > self.limit || self.count == u16::MAX {
            if self.count == 0 {
                return Err(Error::TooLarge);
            }
            full = Some(self.seal());
            self.start(false);
            if self.msg.len() + rr.len() > self.limit {
                return Err(Error::TooLarge);
            }
        }
        self.msg.extend_from_slice(rr);
        self.count += 1;
        Ok(full)
    }

    /// Adds a record (not the SOA: that is added first and last). Returns
    /// a finished message when this one did not fit in it any more.
    /// `Err(TooLarge)` for a record that fits in no message.
    pub fn push(&mut self, r: &ZoneRecord<'_>) -> Result<Option<Vec<u8>>, Error> {
        if r.rdata.len() > MAX_MESSAGE {
            return Err(Error::TooLarge);
        }
        let mut rr = Vec::with_capacity(r.owner.len() + 10 + r.rdata.len());
        push_rr(&mut rr, r.owner, r.rtype, CLASS_IN, r.ttl, r.rdata);
        self.push_encoded(&rr)
    }

    /// Adds the closing SOA and returns the last message, or two if it did
    /// not fit in the current one.
    pub fn finish(mut self) -> Vec<Vec<u8>> {
        let soa = self.soa.clone();
        let mut out = Vec::with_capacity(2);
        // The SOA fits in an empty message: it opened the first one.
        if let Some(full) = self.push_encoded(&soa).expect("the SOA fits a message") {
            out.push(full);
        }
        out.push(self.seal());
        out
    }
}

/// The whole answer to an AXFR or IXFR query, as [`Writer`] writes it.
pub fn axfr_response<'a>(
    request: &Message<'_>,
    soa_ttl: u32,
    soa_rdata: &[u8],
    records: impl IntoIterator<Item = ZoneRecord<'a>>,
    signer: Option<tsig::Signer>,
    now: u64,
) -> Result<Vec<Vec<u8>>, Error> {
    let mut w = Writer::new(request, soa_ttl, soa_rdata, signer, now);
    let mut out = Vec::new();
    for r in records {
        out.extend(w.push(&r)?);
    }
    out.extend(w.finish());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{message::CLASS_ANY, rdata};

    const NOW: u64 = 1_700_000_000;
    const NO_LIMIT: Limits = Limits {
        max_records: usize::MAX,
        max_bytes: usize::MAX,
    };

    fn name(s: &str) -> Name {
        Name::from_text(s).unwrap()
    }

    fn soa(serial: u32) -> Soa {
        Soa {
            ttl: 3600,
            mname: "ns1.example.net.".into(),
            rname: "hostmaster.example.com.".into(),
            serial,
            refresh: 7200,
            retry: 900,
            expire: 1_209_600,
            minimum: 300,
        }
    }

    /// Records of the zone in wire form: (owner, type, ttl, rdata).
    fn zone_records(n: usize) -> Vec<(Name, u16, u32, Vec<u8>)> {
        let mut out = Vec::new();
        let enc = |t, d: &str| {
            let mut rd = Vec::new();
            rdata::encode(t, d, &mut rd).unwrap();
            rd
        };
        out.push((
            name("example.com."),
            rtype::NS,
            86400,
            enc(rtype::NS, "ns1.example.net."),
        ));
        out.push((
            name("example.com."),
            rtype::MX,
            300,
            enc(rtype::MX, "10 mail.example.com."),
        ));
        out.push((
            name("txt.example.com."),
            rtype::TXT,
            60,
            enc(rtype::TXT, "v=spf1 -all"),
        ));
        for i in 0..n {
            out.push((
                name(&format!("host-{i}.Example.COM.")),
                rtype::A,
                60,
                vec![192, 0, 2, (i % 256) as u8],
            ));
        }
        out
    }

    fn records_of(z: &[(Name, u16, u32, Vec<u8>)]) -> impl Iterator<Item = ZoneRecord<'_>> {
        z.iter().map(|(o, t, ttl, rd)| ZoneRecord {
            owner: o.as_bytes(),
            rtype: *t,
            ttl: *ttl,
            rdata: rd,
        })
    }

    /// Serves `request` with the zone at serial 5 and reads the answer.
    fn round_trip(
        request: &[u8],
        server_key: Option<&tsig::Key>,
        client_key: Option<&tsig::Key>,
        n: usize,
    ) -> (Vec<Vec<u8>>, Result<Option<Transfer>, Error>) {
        let zone = zone_records(n);
        let m = Message::parse(request).unwrap();
        let signer = server_key.map(|k| tsig::verify_request(&m, k, NOW).unwrap());
        let msgs = axfr_response(
            &m,
            3600,
            &soa(5).rdata().unwrap(),
            records_of(&zone),
            signer,
            NOW,
        )
        .unwrap();
        let mut r = Reader::new(request, client_key, NO_LIMIT).unwrap();
        let mut result = Ok(None);
        for (i, msg) in msgs.iter().enumerate() {
            result = r.feed(msg, NOW + 1);
            match &result {
                Ok(Some(_)) => assert_eq!(i, msgs.len() - 1, "ends with the last message"),
                Ok(None) => {}
                Err(_) => break,
            }
        }
        (msgs, result)
    }

    #[test]
    fn full_round_trip() {
        let q = axfr_query(&name("example.com."), 0x1234);
        let (msgs, result) = round_trip(&q, None, None, 3);
        assert_eq!(msgs.len(), 1);
        let Transfer::Full {
            soa: s,
            records,
            skipped,
        } = result.unwrap().unwrap()
        else {
            panic!("want a full transfer");
        };
        assert_eq!(s, soa(5));
        assert!(skipped.is_empty());
        assert_eq!(records.len(), 6);
        assert_eq!(
            records[1],
            Record {
                name: "example.com.".into(),
                rtype: rtype::MX,
                ttl: 300,
                data: "10 mail.example.com.".into(),
            }
        );
        assert_eq!(records[2].data, "v=spf1 -all");
        // Owners lower case.
        assert_eq!(records[3].name, "host-0.example.com.");
        assert_eq!(records[3].data, "192.0.2.0");
    }

    /// An IXFR is answered with the whole zone, which reads as Full.
    #[test]
    fn ixfr_answered_in_full() {
        let q = ixfr_query(&name("example.com."), 3, 7);
        let (_, result) = round_trip(&q, None, None, 2);
        assert!(matches!(result, Ok(Some(Transfer::Full { .. }))));
    }

    #[test]
    fn split_at_64k() {
        let q = axfr_query(&name("example.com."), 1);
        let n = 5000;
        let (msgs, result) = round_trip(&q, None, None, n);
        assert!(msgs.len() > 1, "{} messages", msgs.len());
        assert!(msgs.iter().all(|m| m.len() <= MAX_MESSAGE));
        // Full but for the last: the next record would not have fit.
        assert!(msgs[0].len() > MAX_MESSAGE - 64);
        let Ok(Some(Transfer::Full { records, .. })) = result else {
            panic!("want a full transfer");
        };
        assert_eq!(records.len(), n + 3);
        // Only the first message repeats the question.
        assert_eq!(wire::u16_at(&msgs[0], 4), 1);
        assert_eq!(wire::u16_at(&msgs[1], 4), 0);
        // The SOA first and last.
        let first = Message::parse(&msgs[0]).unwrap();
        let last = Message::parse(msgs.last().unwrap()).unwrap();
        assert_eq!(first.answers[0].rtype, rtype::SOA);
        assert_eq!(last.answers.last().unwrap().rtype, rtype::SOA);
    }

    #[test]
    fn signed_round_trip() {
        for a in ["hmac-sha256", "hmac-sha512"] {
            let key = tsig::Key::new("xfr.example.", a, vec![3; 32]).unwrap();
            let mut q = axfr_query(&name("example.com."), 9);
            tsig::sign_request(&mut q, &key, NOW);
            let (msgs, result) = round_trip(&q, Some(&key), Some(&key), 5000);
            assert!(msgs.len() > 1);
            assert!(msgs.iter().all(|m| m.len() <= MAX_MESSAGE));
            assert!(matches!(result, Ok(Some(Transfer::Full { .. }))), "{a}");

            // Another key on the client: the first message fails.
            let other = tsig::Key::new("xfr.example.", a, vec![4; 32]).unwrap();
            let (_, result) = round_trip(&q, Some(&key), Some(&other), 5);
            assert_eq!(result, Err(Error::Tsig(tsig::Error::BadSig)));

            // An unsigned answer to a signed query.
            let (_, result) = round_trip(&q, None, Some(&key), 5);
            assert_eq!(result, Err(Error::Tsig(tsig::Error::Unsigned)));
        }
    }

    #[test]
    fn signed_tampered_in_the_middle() {
        let key = tsig::Key::new("xfr.example.", "hmac-sha256", vec![3; 32]).unwrap();
        let mut q = axfr_query(&name("example.com."), 9);
        tsig::sign_request(&mut q, &key, NOW);
        let zone = zone_records(10_000);
        let m = Message::parse(&q).unwrap();
        let signer = tsig::verify_request(&m, &key, NOW).unwrap();
        let mut msgs = axfr_response(
            &m,
            3600,
            &soa(5).rdata().unwrap(),
            records_of(&zone),
            Some(signer),
            NOW,
        )
        .unwrap();
        assert!(msgs.len() >= 3);
        // The address of the first record in the second message.
        let at = Message::parse(&msgs[1]).unwrap().answers[0].rdata.0;
        msgs[1][at] ^= 1;
        let mut r = Reader::new(&q, Some(&key), NO_LIMIT).unwrap();
        assert_eq!(r.feed(&msgs[0], NOW), Ok(None));
        assert_eq!(r.feed(&msgs[1], NOW), Err(Error::Tsig(tsig::Error::BadSig)));
    }

    /// An answer as a server would send it, built by hand.
    fn answer(id: u16, qtype: u16, rrs: &[(&str, u16, Vec<u8>)]) -> Vec<u8> {
        let mut out = header(id, FLAG_QR | FLAG_AA, [1, rrs.len() as u16, 0, 0]);
        push_question(&mut out, &name("example.com."), qtype);
        for (owner, t, rd) in rrs {
            push_rr(&mut out, name(owner).as_bytes(), *t, CLASS_IN, 300, rd);
        }
        out
    }

    fn soa_rr(serial: u32) -> (&'static str, u16, Vec<u8>) {
        ("example.com.", rtype::SOA, soa(serial).rdata().unwrap())
    }

    fn a(owner: &'static str, last: u8) -> (&'static str, u16, Vec<u8>) {
        (owner, rtype::A, vec![192, 0, 2, last])
    }

    /// RFC 1995 7: from serial 1 to 3 in two steps, across two messages.
    #[test]
    fn incremental() {
        let q = ixfr_query(&name("example.com."), 1, 0x55);
        let m1 = answer(
            0x55,
            rtype::IXFR,
            &[
                soa_rr(3),
                soa_rr(1),
                a("nezu.example.com.", 1),
                soa_rr(2),
                a("jain-bb.example.com.", 4),
            ],
        );
        let mut m2 = answer(
            0x55,
            rtype::IXFR,
            &[
                soa_rr(2),
                a("jain-bb.example.com.", 4),
                soa_rr(3),
                a("jain-bb.example.com.", 5),
                ("example.com.", rtype::RRSIG, vec![0; 20]),
                soa_rr(3),
            ],
        );
        // Later messages may leave the question out.
        m2[5] = 0;
        let qlen = name("example.com.").wire_len() + 4;
        m2.drain(12..12 + qlen);
        let mut r = Reader::new(&q, None, NO_LIMIT).unwrap();
        assert_eq!(r.feed(&m1, NOW), Ok(None));
        let Ok(Some(Transfer::Incremental {
            from,
            to,
            steps,
            skipped,
        })) = r.feed(&m2, NOW)
        else {
            panic!("want an incremental transfer");
        };
        assert_eq!((from, to.serial), (1, 3));
        assert_eq!(steps.len(), 2);
        assert_eq!((steps[0].from.serial, steps[0].to.serial), (1, 2));
        assert_eq!(steps[0].removed[0].name, "nezu.example.com.");
        assert_eq!(steps[0].added[0].data, "192.0.2.4");
        assert_eq!((steps[1].from.serial, steps[1].to.serial), (2, 3));
        assert_eq!(steps[1].removed[0].data, "192.0.2.4");
        assert_eq!(steps[1].added.len(), 1);
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0].reason, SkipReason::Dnssec);
        assert_eq!(r.feed(&m2, NOW), Err(Error::Ended));
    }

    #[test]
    fn incremental_out_of_sequence() {
        // Starts from 2, ours is 1.
        let q = ixfr_query(&name("example.com."), 1, 1);
        let m = answer(
            1,
            rtype::IXFR,
            &[soa_rr(3), soa_rr(2), soa_rr(3), soa_rr(3)],
        );
        let mut r = Reader::new(&q, None, NO_LIMIT).unwrap();
        assert_eq!(r.feed(&m, NOW), Err(Error::Sequence));
    }

    #[test]
    fn up_to_date() {
        let q = ixfr_query(&name("example.com."), 5, 2);
        let mut r = Reader::new(&q, None, NO_LIMIT).unwrap();
        let m = answer(2, rtype::IXFR, &[soa_rr(5)]);
        assert_eq!(r.feed(&m, NOW), Ok(Some(Transfer::UpToDate { serial: 5 })));
        // A single newer SOA waits for more.
        let mut r = Reader::new(&q, None, NO_LIMIT).unwrap();
        let m = answer(2, rtype::IXFR, &[soa_rr(6)]);
        assert_eq!(r.feed(&m, NOW), Ok(None));
    }

    #[test]
    fn empty_zone_and_skips() {
        let q = axfr_query(&name("example.com."), 3);
        let m = answer(
            3,
            rtype::AXFR,
            &[
                soa_rr(5),
                ("example.com.", rtype::DNSKEY, vec![1, 0, 3, 13]),
                ("other.org.", rtype::A, vec![192, 0, 2, 1]),
                ("example.com.", 99, vec![1]),
                ("v6.example.com.", rtype::AAAA, vec![0; 4]),
                soa_rr(5),
            ],
        );
        let mut r = Reader::new(&q, None, NO_LIMIT).unwrap();
        let Ok(Some(Transfer::Full {
            records, skipped, ..
        })) = r.feed(&m, NOW)
        else {
            panic!("want a full transfer");
        };
        assert!(records.is_empty());
        let reasons: Vec<_> = skipped.iter().map(|s| &s.reason).collect();
        assert!(matches!(
            reasons.as_slice(),
            [
                SkipReason::Dnssec,
                SkipReason::OutOfZone,
                SkipReason::Unsupported,
                SkipReason::Invalid(_)
            ]
        ));
        // SOA, SOA: an empty zone.
        let m = answer(3, rtype::AXFR, &[soa_rr(5), soa_rr(5)]);
        let mut r = Reader::new(&q, None, NO_LIMIT).unwrap();
        assert!(matches!(
            r.feed(&m, NOW),
            Ok(Some(Transfer::Full { records, .. })) if records.is_empty()
        ));
    }

    #[test]
    fn answer_errors() {
        let q = axfr_query(&name("example.com."), 3);
        let feed = |m: &[u8]| Reader::new(&q, None, NO_LIMIT).unwrap().feed(m, NOW);
        let ok = answer(3, rtype::AXFR, &[soa_rr(5), soa_rr(5)]);
        assert_eq!(
            feed(&answer(4, rtype::AXFR, &[soa_rr(5), soa_rr(5)])),
            Err(Error::Id { want: 3, got: 4 })
        );
        assert_eq!(
            feed(&answer(3, rtype::IXFR, &[soa_rr(5), soa_rr(5)])),
            Err(Error::Question)
        );
        let mut refused = ok.clone();
        refused[3] |= rcode::REFUSED as u8;
        assert_eq!(feed(&refused), Err(Error::Rcode(rcode::REFUSED)));
        let mut no_qr = ok.clone();
        no_qr[2] &= 0x7F;
        assert!(matches!(feed(&no_qr), Err(Error::Malformed(_))));
        assert_eq!(
            feed(&answer(3, rtype::AXFR, &[a("example.com.", 1)])),
            Err(Error::NoSoa)
        );
        assert_eq!(
            feed(&answer(3, rtype::AXFR, &[soa_rr(5), soa_rr(6)])),
            Err(Error::Malformed("last SOA differs from the first"))
        );
        assert_eq!(
            feed(&answer(
                3,
                rtype::AXFR,
                &[soa_rr(5), soa_rr(5), a("example.com.", 1)]
            )),
            Err(Error::Malformed("records after the transfer's last SOA"))
        );
        // The first message must repeat the question.
        let mut no_question = answer(3, rtype::AXFR, &[soa_rr(5), soa_rr(5)]);
        no_question[5] = 0;
        no_question.drain(12..12 + name("example.com.").wire_len() + 4);
        assert_eq!(feed(&no_question), Err(Error::Question));
        // A NOTAUTH with a TSIG error.
        let key = tsig::Key::new("xfr.example.", "hmac-sha256", vec![3; 32]).unwrap();
        let mut sq = axfr_query(&name("example.com."), 3);
        tsig::sign_request(&mut sq, &key, NOW);
        let sm = Message::parse(&sq).unwrap();
        let t = tsig::Tsig::of(&sm).unwrap().unwrap();
        let mut notauth = error_response(&sm, rcode::NOTAUTH);
        tsig::push_error(&mut notauth, &t, tsig::BADKEY, NOW);
        let mut r = Reader::new(&sq, Some(&key), NO_LIMIT).unwrap();
        assert_eq!(
            r.feed(&notauth, NOW),
            Err(Error::Tsig(tsig::Error::Rejected(tsig::BADKEY)))
        );
    }

    #[test]
    fn limits() {
        let q = axfr_query(&name("example.com."), 3);
        let m = answer(
            3,
            rtype::AXFR,
            &[soa_rr(5), a("example.com.", 1), soa_rr(5)],
        );
        let mut r = Reader::new(
            &q,
            None,
            Limits {
                max_records: 2,
                max_bytes: usize::MAX,
            },
        )
        .unwrap();
        assert_eq!(r.feed(&m, NOW), Err(Error::TooLarge));
        let mut r = Reader::new(
            &q,
            None,
            Limits {
                max_records: 3,
                max_bytes: m.len() - 1,
            },
        )
        .unwrap();
        assert_eq!(r.feed(&m, NOW), Err(Error::TooLarge));
        let mut r = Reader::new(
            &q,
            None,
            Limits {
                max_records: 3,
                max_bytes: m.len(),
            },
        )
        .unwrap();
        assert!(matches!(r.feed(&m, NOW), Ok(Some(Transfer::Full { .. }))));
    }

    #[test]
    fn soa_query_and_answer() {
        let key = tsig::Key::new("xfr.example.", "hmac-sha256", vec![3; 32]).unwrap();
        let mut q = soa_query(&name("example.com."), 11);
        tsig::sign_request(&mut q, &key, NOW);
        let qm = Message::parse(&q).unwrap();
        let signer = tsig::verify_request(&qm, &key, NOW).unwrap();
        let mut r = answer(11, rtype::SOA, &[soa_rr(42)]);
        signer.sign(&mut r, NOW);
        assert_eq!(
            read_soa_response(&q, &r, Some(&key), NOW).map(|s| s.serial),
            Ok(42)
        );
        // Unsigned answer to a signed query.
        let plain = answer(11, rtype::SOA, &[soa_rr(42)]);
        assert_eq!(
            read_soa_response(&q, &plain, Some(&key), NOW),
            Err(Error::Tsig(tsig::Error::Unsigned))
        );
        // Not authoritative.
        let q = soa_query(&name("example.com."), 11);
        let mut lame = answer(11, rtype::SOA, &[soa_rr(42)]);
        lame[2] &= !((FLAG_AA >> 8) as u8);
        assert_eq!(
            read_soa_response(&q, &lame, None, NOW),
            Err(Error::NotAuthoritative)
        );
    }

    #[test]
    fn notify_both_ways() {
        let key = tsig::Key::new("xfr.example.", "hmac-sha256", vec![3; 32]).unwrap();
        let mut n = notify(&name("Example.com."), 77, Some(&soa(9))).unwrap();
        tsig::sign_request(&mut n, &key, NOW);
        let m = Message::parse(&n).unwrap();
        assert_eq!((m.opcode(), m.authoritative()), (OPCODE_NOTIFY, true));
        assert_eq!(
            read_notify(&m),
            Some(Notify {
                zone: name("example.com."),
                serial: Some(9)
            })
        );
        let signer = tsig::verify_request(&m, &key, NOW).unwrap();
        let mut resp = notify_response(&m);
        signer.sign(&mut resp, NOW);
        assert_eq!(read_notify_response(&n, &resp, Some(&key), NOW), Ok(()));
        let rm = Message::parse(&resp).unwrap();
        assert_eq!((rm.opcode(), rm.rcode()), (OPCODE_NOTIFY, 0));
        assert!(rm.flags & FLAG_QR != 0);
        // Without SOA; a query is not a NOTIFY.
        let plain = notify(&name("example.com."), 1, None).unwrap();
        let pm = Message::parse(&plain).unwrap();
        assert_eq!(read_notify(&pm).unwrap().serial, None);
        let sq = soa_query(&name("example.com."), 1);
        assert_eq!(read_notify(&Message::parse(&sq).unwrap()), None);
    }

    #[test]
    fn ixfr_query_carries_our_serial() {
        let q = ixfr_query(&name("example.com."), 0xDEAD_BEEF, 5);
        let m = Message::parse(&q).unwrap();
        assert_eq!(m.questions[0].qtype, rtype::IXFR);
        let rr = &m.authorities[0];
        let s = Soa::from_wire(m.bytes, rr.ttl, rr.rdata).unwrap();
        assert_eq!(s.serial, 0xDEAD_BEEF);
        assert_eq!(rr.class, CLASS_IN);
        assert_ne!(rr.class, CLASS_ANY);
    }

    #[test]
    fn framing_and_serials() {
        let f = frame(&[1, 2, 3]);
        assert_eq!(f, [0, 3, 1, 2, 3]);
        let mut two = f.clone();
        two.extend_from_slice(&frame(&[4]));
        assert_eq!(unframe(&two), Some((&[1u8, 2, 3][..], 5)));
        assert_eq!(unframe(&two[5..]), Some((&[4u8][..], 3)));
        assert_eq!(unframe(&two[..4]), None);
        assert!(serial_newer(2, 1));
        assert!(serial_newer(0, u32::MAX));
        assert!(!serial_newer(1, 1));
        assert!(!serial_newer(1, 2));
    }

    #[test]
    fn soa_wire_round_trip() {
        let s = soa(17);
        let rd = s.rdata().unwrap();
        assert_eq!(Soa::from_wire(&rd, 3600, (0, rd.len())), Some(s));
        assert_eq!(Soa::from_wire(&rd, 3600, (0, rd.len() - 1)), None);
    }

    #[test]
    fn in_zone_by_labels() {
        let z = name("example.com.");
        assert!(in_zone(name("example.com.").as_bytes(), z.as_bytes()));
        assert!(in_zone(name("a.b.example.com.").as_bytes(), z.as_bytes()));
        assert!(!in_zone(name("badexample.com.").as_bytes(), z.as_bytes()));
        assert!(!in_zone(name("com.").as_bytes(), z.as_bytes()));
    }
}
