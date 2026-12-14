//! Whole DNS messages as a client or an RFC 2136 server reads them: the
//! header, the questions and the records of every section, with the RDATA
//! left in place. The node's query path does not use this: it reads a query
//! without allocating ([`crate::wire::parse_query`]).

use crate::wire::{self, Name};

/// Header flags.
pub const FLAG_QR: u16 = 1 << 15;
pub const FLAG_AA: u16 = 1 << 10;
pub const FLAG_TC: u16 = 1 << 9;
pub const FLAG_RD: u16 = 1 << 8;

/// Classes beyond IN that updates use (RFC 2136 2.4, 2.5).
pub const CLASS_NONE: u16 = 254;
pub const CLASS_ANY: u16 = 255;

/// A question.
#[derive(Clone, Debug)]
pub struct Question {
    pub name: Name,
    pub qtype: u16,
    pub qclass: u16,
}

/// A resource record; its RDATA stays in the message.
#[derive(Clone, Debug)]
pub struct Rr {
    pub name: Name,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    /// Where the RDATA is: offset and length.
    pub rdata: (usize, usize),
    /// Where the record starts in the message.
    pub start: usize,
}

/// A parsed message. In an UPDATE the sections are zone, prerequisite,
/// update and additional (RFC 2136 2): `answers` holds the prerequisites,
/// `authorities` the updates.
#[derive(Clone, Debug)]
pub struct Message<'a> {
    pub bytes: &'a [u8],
    pub id: u16,
    pub flags: u16,
    pub questions: Vec<Question>,
    /// Where the question section ends.
    pub questions_end: usize,
    pub answers: Vec<Rr>,
    pub authorities: Vec<Rr>,
    pub additionals: Vec<Rr>,
}

impl<'a> Message<'a> {
    /// Reads a message; `None` if it is cut short or a name does not parse.
    pub fn parse(bytes: &'a [u8]) -> Option<Message<'a>> {
        if bytes.len() < wire::HEADER_LEN {
            return None;
        }
        let count = |i: usize| wire::u16_at(bytes, 4 + 2 * i) as usize;
        let mut off = wire::HEADER_LEN;
        let mut questions = Vec::with_capacity(count(0).min(4));
        for _ in 0..count(0) {
            let (name, at) = Name::parse(bytes, off)?;
            let fixed = bytes.get(at..at + 4)?;
            questions.push(Question {
                name,
                qtype: wire::u16_at(fixed, 0),
                qclass: wire::u16_at(fixed, 2),
            });
            off = at + 4;
        }
        let questions_end = off;
        let mut section = |n: usize| -> Option<Vec<Rr>> {
            let mut out = Vec::with_capacity(n.min(64));
            for _ in 0..n {
                let start = off;
                let (name, at) = Name::parse(bytes, off)?;
                let fixed = bytes.get(at..at + 10)?;
                let len = wire::u16_at(fixed, 8) as usize;
                bytes.get(at + 10..at + 10 + len)?;
                out.push(Rr {
                    name,
                    rtype: wire::u16_at(fixed, 0),
                    class: wire::u16_at(fixed, 2),
                    ttl: wire::u32_at(fixed, 4),
                    rdata: (at + 10, len),
                    start,
                });
                off = at + 10 + len;
            }
            Some(out)
        };
        let answers = section(count(1))?;
        let authorities = section(count(2))?;
        let additionals = section(count(3))?;
        // RFC 8945 5.1: a TSIG is the last additional record and the only
        // one; elsewhere the message is malformed (FORMERR).
        let tsig = |rr: &Rr| rr.rtype == wire::rtype::TSIG;
        let last = additionals.len().saturating_sub(1);
        if answers.iter().chain(&authorities).any(tsig) || additionals[..last].iter().any(tsig) {
            return None;
        }
        Some(Message {
            bytes,
            id: wire::u16_at(bytes, 0),
            flags: wire::u16_at(bytes, 2),
            questions,
            questions_end,
            answers,
            authorities,
            additionals,
        })
    }

    pub fn opcode(&self) -> u8 {
        ((self.flags >> 11) & 0xF) as u8
    }

    pub fn rcode(&self) -> u16 {
        self.flags & 0xF
    }

    pub fn authoritative(&self) -> bool {
        self.flags & FLAG_AA != 0
    }

    pub fn truncated(&self) -> bool {
        self.flags & FLAG_TC != 0
    }

    pub fn recursion_desired(&self) -> bool {
        self.flags & FLAG_RD != 0
    }

    pub fn rdata(&self, rr: &Rr) -> &'a [u8] {
        &self.bytes[rr.rdata.0..rr.rdata.0 + rr.rdata.1]
    }
}

/// Appends a record with an uncompressed owner.
pub fn push_rr(out: &mut Vec<u8>, owner: &[u8], rtype: u16, class: u16, ttl: u32, rdata: &[u8]) {
    out.extend_from_slice(owner);
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&class.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::rtype;

    #[test]
    fn reads_every_section() {
        let name = Name::from_text("example.com.").unwrap();
        let mut m = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 1, 0, 1, 0, 1];
        m.extend_from_slice(name.as_bytes());
        m.extend_from_slice(&[0, 6, 0, 1]);
        // A prerequisite with a compressed owner, an update, an OPT.
        let mut rr = vec![0xC0, 12];
        rr.extend_from_slice(&[0, 1, 0, 255, 0, 0, 0, 0, 0, 0]);
        m.extend_from_slice(&rr);
        push_rr(&mut m, name.as_bytes(), rtype::A, 1, 60, &[192, 0, 2, 1]);
        push_rr(&mut m, &[0], rtype::OPT, 1232, 0, &[]);
        let p = Message::parse(&m).unwrap();
        assert_eq!((p.id, p.opcode()), (0x1234, 5));
        assert_eq!(p.questions.len(), 1);
        assert_eq!(p.questions[0].qtype, rtype::SOA);
        assert_eq!(p.answers[0].class, CLASS_ANY);
        assert!(p.answers[0].name.eq_ignore_case(&name));
        assert_eq!(p.rdata(&p.authorities[0]), [192, 0, 2, 1]);
        assert_eq!(p.authorities[0].ttl, 60);
        assert_eq!(p.additionals[0].rtype, rtype::OPT);
        assert!(Message::parse(&m[..m.len() - 3]).is_none(), "cut short");
    }

    /// RFC 8945 5.1: one TSIG, last; two, or one before another record,
    /// do not parse (the update listener answers FORMERR).
    #[test]
    fn tsig_only_last() {
        let name = Name::from_text("example.com.").unwrap();
        let mut m = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 0, 0, 1];
        m.extend_from_slice(name.as_bytes());
        m.extend_from_slice(&[0, 6, 0, 1]);
        let tsig = |m: &mut Vec<u8>| push_rr(m, b"\x01k\x00", rtype::TSIG, CLASS_ANY, 0, &[1, 2]);
        tsig(&mut m);
        assert!(Message::parse(&m).is_some(), "one TSIG, last");
        let mut two = m.clone();
        two[11] = 2;
        tsig(&mut two);
        assert!(Message::parse(&two).is_none(), "two TSIGs");
        let mut before_opt = m.clone();
        before_opt[11] = 2;
        push_rr(&mut before_opt, &[0], rtype::OPT, 1232, 0, &[]);
        assert!(Message::parse(&before_opt).is_none(), "TSIG before OPT");
        let mut in_update = m.clone();
        in_update[9] = 1;
        in_update[11] = 0;
        assert!(Message::parse(&in_update).is_none(), "TSIG as an update");
    }
}
