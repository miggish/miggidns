//! A DNS message read from the wire the way miekg/dns reads it (the library
//! the recorded answers were printed with): names as their raw label bytes
//! joined with dots, compression pointers only backwards, a question cut
//! short read as far as it goes.

use std::fmt;

pub const A: u16 = 1;
pub const NS: u16 = 2;
pub const CNAME: u16 = 5;
pub const SOA: u16 = 6;
pub const PTR: u16 = 12;
pub const HINFO: u16 = 13;
pub const MX: u16 = 15;
pub const TXT: u16 = 16;
pub const AAAA: u16 = 28;
pub const SRV: u16 = 33;
pub const OPT: u16 = 41;
pub const DS: u16 = 43;
pub const SSHFP: u16 = 44;
pub const RRSIG: u16 = 46;
pub const NSEC: u16 = 47;
pub const DNSKEY: u16 = 48;
pub const TLSA: u16 = 52;
pub const SVCB: u16 = 64;
pub const HTTPS: u16 = 65;
pub const TSIG: u16 = 250;
pub const IXFR: u16 = 251;
pub const AXFR: u16 = 252;
pub const ANY: u16 = 255;
pub const CAA: u16 = 257;
/// miggidns's own type: the node answers it with its target's addresses.
pub const ALIAS: u16 = 65401;

pub const CLASS_IN: u16 = 1;
pub const CLASS_CH: u16 = 3;
pub const CLASS_ANY: u16 = 255;

/// Why a message could not be read.
#[derive(Debug)]
pub struct Error(pub &'static str);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

pub struct Question {
    pub name: String,
    pub qtype: u16,
    pub class: u16,
}

pub struct Rr {
    /// Where the record starts in the message.
    pub offset: usize,
    pub name: String,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    /// Where its RDATA starts in the message.
    pub rdata_offset: usize,
    pub rdata: Vec<u8>,
}

pub struct Message {
    pub id: u16,
    /// Bytes 2 and 3 of the header.
    pub flags: u16,
    pub question: Vec<Question>,
    pub answer: Vec<Rr>,
    pub authority: Vec<Rr>,
    /// The additional section without OPT and TSIG.
    pub additional: Vec<Rr>,
    pub opt: Option<Rr>,
    pub tsig: Option<Rr>,
}

impl Message {
    pub fn opcode(&self) -> u16 {
        (self.flags >> 11) & 0xF
    }

    pub fn flag(&self, mask: u16) -> bool {
        self.flags & mask != 0
    }

    /// The response code, with the upper bits an OPT record carries.
    pub fn rcode(&self) -> u16 {
        let ext = self.opt.as_ref().map_or(0, |o| (o.ttl >> 24) as u16);
        self.flags & 0xF | ext << 4
    }
}

/// Reads `msg`.
pub fn parse(msg: &[u8]) -> Result<Message, Error> {
    if msg.len() < 12 {
        return Err(Error("short header"));
    }
    let u16_at = |i: usize| u16::from_be_bytes([msg[i], msg[i + 1]]);
    let counts = [u16_at(4), u16_at(6), u16_at(8), u16_at(10)];
    let mut r = Reader { msg, off: 12 };
    let mut m = Message {
        id: u16_at(0),
        flags: u16_at(2),
        question: Vec::new(),
        answer: Vec::new(),
        authority: Vec::new(),
        additional: Vec::new(),
        opt: None,
        tsig: None,
    };
    for _ in 0..counts[0] {
        let name = r.name()?;
        // A question cut short reads as far as it goes, the rest zero.
        let qtype = r.u16().unwrap_or(0);
        let class = r.u16().unwrap_or(0);
        m.question.push(Question { name, qtype, class });
    }
    for (section, count) in counts[1..].iter().enumerate() {
        for _ in 0..*count {
            let rr = r.rr()?;
            match (section, rr.rtype) {
                (0, _) => m.answer.push(rr),
                (1, _) => m.authority.push(rr),
                (_, OPT) => m.opt = Some(rr),
                (_, TSIG) => m.tsig = Some(rr),
                _ => m.additional.push(rr),
            }
        }
    }
    Ok(m)
}

pub struct Reader<'a> {
    pub msg: &'a [u8],
    pub off: usize,
}

impl Reader<'_> {
    pub fn u8(&mut self) -> Result<u8, Error> {
        let b = *self.msg.get(self.off).ok_or(Error("overflow"))?;
        self.off += 1;
        Ok(b)
    }

    pub fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_be_bytes([self.u8()?, self.u8()?]))
    }

    pub fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from(self.u16()?) << 16 | u32::from(self.u16()?))
    }

    pub fn bytes(&mut self, n: usize) -> Result<&[u8], Error> {
        let b = self
            .msg
            .get(self.off..self.off + n)
            .ok_or(Error("overflow"))?;
        self.off += n;
        Ok(b)
    }

    pub fn rest(&self) -> &[u8] {
        &self.msg[self.off.min(self.msg.len())..]
    }

    /// A domain name, compressed or not.
    pub fn name(&mut self) -> Result<String, Error> {
        let mut name = Vec::new();
        let mut pos = self.off;
        let mut jumped = false;
        loop {
            let c = *self.msg.get(pos).ok_or(Error("overflow name"))?;
            match c & 0xC0 {
                0x00 if c == 0 => {
                    if !jumped {
                        self.off = pos + 1;
                    }
                    return Ok(if name.is_empty() {
                        ".".into()
                    } else {
                        String::from_utf8_lossy(&name).into_owned()
                    });
                }
                0x00 => {
                    let label = self
                        .msg
                        .get(pos + 1..pos + 1 + c as usize)
                        .ok_or(Error("overflow name"))?;
                    name.extend_from_slice(label);
                    name.push(b'.');
                    if name.len() > 255 {
                        return Err(Error("name too long"));
                    }
                    pos += 1 + c as usize;
                }
                0xC0 => {
                    let c1 = *self.msg.get(pos + 1).ok_or(Error("overflow name"))?;
                    if !jumped {
                        self.off = pos + 2;
                    }
                    let target = usize::from(c & 0x3F) << 8 | usize::from(c1);
                    if target >= pos {
                        return Err(Error("pointer not to prior occurrence of name"));
                    }
                    pos = target;
                    jumped = true;
                }
                _ => return Err(Error("reserved label type")),
            }
        }
    }

    fn rr(&mut self) -> Result<Rr, Error> {
        let offset = self.off;
        let name = self.name()?;
        let rtype = self.u16()?;
        let class = self.u16()?;
        let ttl = self.u32()?;
        let len = self.u16()? as usize;
        let rdata_offset = self.off;
        let rdata = self.bytes(len)?.to_vec();
        Ok(Rr {
            offset,
            name,
            rtype,
            class,
            ttl,
            rdata_offset,
            rdata,
        })
    }
}

/// Appends `name` uncompressed; empty labels (a trailing dot, the root) are
/// left out.
pub fn put_name(buf: &mut Vec<u8>, name: &str) {
    for label in name.split('.').filter(|l| !l.is_empty()) {
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
}
