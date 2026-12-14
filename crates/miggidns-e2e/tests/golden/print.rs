//! A response as text, the way testdata/answers.txt has it: miekg/dns's
//! presentation format (the answers were recorded in it), without what
//! changes from run to run.

use std::{
    fmt::Write,
    net::{Ipv4Addr, Ipv6Addr},
};

use base64::{Engine, engine::general_purpose::STANDARD};

use crate::wire::{self, Error, Message, Reader, Rr};

/// miekg's name of a type; `TYPE<n>` for the ones it does not know.
pub fn type_name(t: u16) -> String {
    let name = match t {
        1 => "A",
        2 => "NS",
        3 => "MD",
        4 => "MF",
        5 => "CNAME",
        6 => "SOA",
        7 => "MB",
        8 => "MG",
        9 => "MR",
        10 => "NULL",
        12 => "PTR",
        13 => "HINFO",
        14 => "MINFO",
        15 => "MX",
        16 => "TXT",
        17 => "RP",
        18 => "AFSDB",
        24 => "SIG",
        25 => "KEY",
        28 => "AAAA",
        29 => "LOC",
        33 => "SRV",
        35 => "NAPTR",
        36 => "KX",
        37 => "CERT",
        39 => "DNAME",
        41 => "OPT",
        42 => "APL",
        43 => "DS",
        44 => "SSHFP",
        46 => "RRSIG",
        47 => "NSEC",
        48 => "DNSKEY",
        49 => "DHCID",
        50 => "NSEC3",
        51 => "NSEC3PARAM",
        52 => "TLSA",
        53 => "SMIMEA",
        55 => "HIP",
        59 => "CDS",
        60 => "CDNSKEY",
        61 => "OPENPGPKEY",
        62 => "CSYNC",
        63 => "ZONEMD",
        64 => "SVCB",
        65 => "HTTPS",
        99 => "SPF",
        108 => "EUI48",
        109 => "EUI64",
        249 => "TKEY",
        250 => "TSIG",
        251 => "IXFR",
        252 => "AXFR",
        255 => "ANY",
        256 => "URI",
        257 => "CAA",
        _ => return format!("TYPE{t}"),
    };
    name.into()
}

fn class_name(c: u16) -> String {
    match c {
        1 => "IN".into(),
        3 => "CH".into(),
        4 => "HS".into(),
        254 => "NONE".into(),
        255 => "ANY".into(),
        _ => format!("CLASS{c}"),
    }
}

/// miekg's text of a response without what changes from run to run: server
/// cookie bytes (a secret per process), RRSIG times and signature bytes,
/// TSIG time and MAC, the case of names in answers to DO queries (the
/// reference lowercased them), the order of the authority and additional
/// sections and of SvcParams.
pub fn normalize(raw: Option<&[u8]>, dnssec_ok: bool) -> String {
    let Some(raw) = raw else {
        return "<no response>\n".into();
    };
    match message(raw, dnssec_ok) {
        Ok(s) => s,
        Err(e) => format!("<unparsable: {e}> {}\n", hex_spaced(raw)),
    }
}

fn hex_spaced(b: &[u8]) -> String {
    b.iter()
        .map(|x| format!("{x:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn message(raw: &[u8], dnssec_ok: bool) -> Result<String, Error> {
    let m = wire::parse(raw)?;
    let mut s = String::new();
    writeln!(
        s,
        "id={} opcode={} qr={} aa={} tc={} rd={} ra={} ad={} cd={} z={} rcode={}",
        m.id,
        m.opcode(),
        m.flag(0x8000),
        m.flag(0x0400),
        m.flag(0x0200),
        m.flag(0x0100),
        m.flag(0x0080),
        m.flag(0x0020),
        m.flag(0x0010),
        m.flag(0x0040),
        m.rcode()
    )
    .unwrap();
    for q in &m.question {
        writeln!(s, "Q {}", question(q)).unwrap();
    }
    pseudo(&mut s, &m, raw)?;
    for (prefix, rrs, sorted) in [
        ("AN", &m.answer, false),
        ("NS", &m.authority, true),
        ("AR", &m.additional, true),
    ] {
        let mut lines = rrs
            .iter()
            .map(|rr| rr_line(rr, raw, dnssec_ok))
            .collect::<Result<Vec<_>, _>>()?;
        if sorted {
            lines.sort();
        }
        for l in lines {
            writeln!(s, "{prefix} {l}").unwrap();
        }
    }
    Ok(s)
}

/// A question is printed as a record of its type with empty data, as miekg
/// keeps it.
fn question(q: &wire::Question) -> String {
    let header = format!("{}\t0\t{}", q.name, class_name(q.class));
    let empty = match q.qtype {
        wire::ANY | wire::AXFR | wire::IXFR => return header,
        wire::SOA => "  0 0 0 0 0",
        wire::MX | wire::HTTPS | wire::SVCB => "0 ",
        wire::SRV | wire::TLSA | wire::DS | wire::DNSKEY => "0 0 0 ",
        wire::SSHFP => "0 0 ",
        wire::CAA => "0  \"\"",
        wire::HINFO => "\"\" \"\"",
        wire::A | wire::AAAA | wire::NS | wire::CNAME | wire::TXT | wire::PTR | wire::NSEC => "",
        t => {
            assert_eq!(
                type_name(t),
                format!("TYPE{t}"),
                "a question of type {t}: add how miekg prints it empty"
            );
            "\\# 0 "
        }
    };
    format!("{header}\t{}\t{empty}", type_name(q.qtype))
}

/// The OPT record's values and its options, then the TSIG.
fn pseudo(s: &mut String, m: &Message, raw: &[u8]) -> Result<(), Error> {
    let mut lines = Vec::new();
    let (mut size, mut dnssec_ok, mut version) = (0, false, 0);
    if let Some(opt) = &m.opt {
        // RFC 6891 6.2.5: a buffer below 512 bytes counts as 512.
        size = opt.class.max(512);
        dnssec_ok = opt.ttl & 0x8000 != 0;
        version = (opt.ttl >> 16) & 0xFF;
        let mut r = Reader {
            msg: &opt.rdata,
            off: 0,
        };
        while !r.rest().is_empty() {
            let code = r.u16()?;
            let len = r.u16()? as usize;
            let data = r.bytes(len)?;
            lines.push(match code {
                // NSID: hex, then the bytes as they are.
                3 => format!(
                    "PSEUDO .\t\tCLASS0\tNSID\t{}: \"{}\"",
                    hex(data),
                    String::from_utf8_lossy(data)
                ),
                10 => format!(
                    "COOKIE len={} client={}",
                    data.len(),
                    &hex(data)[..(2 * data.len()).min(16)]
                ),
                15 => {
                    let mut r = Reader { msg: data, off: 0 };
                    let info = r.u16()?;
                    let name = ede_name(info).map_or(String::new(), |n| format!(" \"{n}\""));
                    format!(
                        "PSEUDO .\t\tCLASS0\tEDE\t{info}{name}: \"{}\"",
                        String::from_utf8_lossy(r.rest())
                    )
                }
                _ => panic!("EDNS option {code}: add how miekg prints it"),
            });
        }
    }
    if let Some(t) = &m.tsig {
        lines.push(format!("PSEUDO {}", tsig(t, raw)?));
    }
    if size > 0 || !lines.is_empty() {
        writeln!(s, "OPT size={size} do={dnssec_ok} version={version}").unwrap();
    }
    for l in lines {
        writeln!(s, "{l}").unwrap();
    }
    Ok(())
}

fn ede_name(code: u16) -> Option<&'static str> {
    Some(match code {
        0 => "Other",
        1 => "Unsupported DNSKEY Algorithm",
        2 => "Unsupported DS Digest Type",
        3 => "Stale Answer",
        4 => "Forged Answer",
        5 => "DNSSEC Indeterminate",
        6 => "DNSSEC Bogus",
        7 => "Signature Expired",
        8 => "Signature Not Yet Valid",
        9 => "DNSKEY Missing",
        10 => "RRSIGs Missing",
        11 => "No Zone Key Bit Set",
        12 => "NSEC Missing",
        13 => "Cached Error",
        14 => "Not Ready",
        15 => "Blocked",
        16 => "Censored",
        17 => "Filtered",
        18 => "Prohibited",
        19 => "Stale NXDOMAIN Answer",
        20 => "Not Authoritative",
        21 => "Not Supported",
        22 => "No Reachable Authority",
        23 => "Network Error",
        24 => "Invalid Data",
        25 => "Signature Expired Before Valid",
        26 => "Too Early",
        27 => "Unsupported NSEC3 Iterations Value",
        28 => "Unable To Conform To Policy",
        29 => "Synthesized",
        30 => "Invalid Query Type",
        _ => return None,
    })
}

/// A TSIG without its time and MAC (the MAC's size stays).
fn tsig(rr: &Rr, raw: &[u8]) -> Result<String, Error> {
    let mut r = rdata_reader(rr, raw);
    let algorithm = r.name()?;
    r.bytes(6)?; // time signed
    let fudge = r.u16()?;
    let mac_size = r.u16()?;
    r.bytes(mac_size as usize)?;
    let orig_id = r.u16()?;
    let error = r.u16()?;
    let other_len = r.u16()?;
    let other = r.bytes(other_len as usize)?;
    Ok(format!(
        "{}{algorithm} 19700101000000 {fudge} {mac_size}  {orig_id} {error} {other_len} {}",
        header(rr),
        hex(other).to_uppercase()
    ))
}

/// Owner, TTL, class and type, each followed by a tab.
fn header(rr: &Rr) -> String {
    format!(
        "{}\t{}\t{}\t{}\t",
        rr.name,
        rr.ttl,
        class_name(rr.class),
        type_name(rr.rtype)
    )
}

/// A reader over the whole message, at the start of `rr`'s data: names in
/// it may point anywhere before.
fn rdata_reader<'a>(rr: &Rr, raw: &'a [u8]) -> Reader<'a> {
    Reader {
        msg: &raw[..rr.rdata_offset + rr.rdata.len()],
        off: rr.rdata_offset,
    }
}

fn rr_line(rr: &Rr, raw: &[u8], dnssec_ok: bool) -> Result<String, Error> {
    let mut s = header(rr) + &rdata(rr, raw)?;
    if matches!(rr.rtype, wire::HTTPS | wire::SVCB) {
        // owner TTL class type priority target, then the SvcParams in any
        // order
        let mut f: Vec<&str> = s.split_whitespace().collect();
        if f.len() > 6 {
            f[6..].sort();
            s = f.join(" ");
        }
    }
    if dnssec_ok {
        s = s.to_ascii_lowercase();
    }
    Ok(s)
}

/// One string as miekg prints it in TXT, CAA and HINFO data.
fn quoted(b: &[u8]) -> String {
    let mut s = String::from("\"");
    for &c in b {
        match c {
            b'"' | b'\\' => {
                s.push('\\');
                s.push(c as char);
            }
            b' '..=b'~' => s.push(c as char),
            _ => write!(s, "\\{c:03}").unwrap(),
        }
    }
    s.push('"');
    s
}

fn strings(r: &mut Reader) -> Result<Vec<String>, Error> {
    let mut out = Vec::new();
    while !r.rest().is_empty() {
        let n = r.u8()? as usize;
        out.push(quoted(r.bytes(n)?));
    }
    Ok(out)
}

fn rdata(rr: &Rr, raw: &[u8]) -> Result<String, Error> {
    let mut r = rdata_reader(rr, raw);
    let d = &rr.rdata;
    Ok(match rr.rtype {
        wire::A => {
            Ipv4Addr::from(<[u8; 4]>::try_from(d.as_slice()).map_err(|_| Error("A"))?).to_string()
        }
        wire::AAAA => {
            Ipv6Addr::from(<[u8; 16]>::try_from(d.as_slice()).map_err(|_| Error("AAAA"))?)
                .to_string()
        }
        wire::NS | wire::CNAME | wire::PTR => r.name()?,
        wire::SOA => {
            let (mname, rname) = (r.name()?, r.name()?);
            format!(
                "{mname} {rname} {} {} {} {} {}",
                r.u32()?,
                r.u32()?,
                r.u32()?,
                r.u32()?,
                r.u32()?
            )
        }
        wire::MX => format!("{} {}", r.u16()?, r.name()?),
        wire::SRV => format!("{} {} {} {}", r.u16()?, r.u16()?, r.u16()?, r.name()?),
        wire::TXT | wire::HINFO => strings(&mut r)?.join(" "),
        wire::CAA => {
            let flag = r.u8()?;
            let n = r.u8()? as usize;
            let tag = String::from_utf8_lossy(r.bytes(n)?).into_owned();
            format!("{flag} {tag} {}", quoted(r.rest()))
        }
        wire::TLSA => format!("{} {} {} {}", d[0], d[1], d[2], hex(&d[3..])),
        wire::SSHFP => format!("{} {} {}", d[0], d[1], hex(&d[2..]).to_uppercase()),
        wire::DS => format!(
            "{} {} {} {}",
            u16::from_be_bytes([d[0], d[1]]),
            d[2],
            d[3],
            hex(&d[4..]).to_uppercase()
        ),
        wire::DNSKEY => format!(
            "{} {} {} {}",
            u16::from_be_bytes([d[0], d[1]]),
            d[2],
            d[3],
            STANDARD.encode(&d[4..])
        ),
        wire::RRSIG => {
            let covered = type_name(r.u16()?);
            let (algorithm, labels) = (r.u8()?, r.u8()?);
            let original_ttl = r.u32()?;
            r.bytes(8)?; // expiration, inception
            let key_tag = r.u16()?;
            let signer = r.name()?;
            format!(
                "{covered} {algorithm} {labels} {original_ttl} 19700101000000 19700101000000 \
                 {key_tag} {signer} "
            )
        }
        wire::NSEC => {
            let next = r.name()?;
            let mut s = next;
            for t in bitmap(r.rest())? {
                s.push(' ');
                s.push_str(&type_name(t));
            }
            s
        }
        wire::HTTPS | wire::SVCB => svcb(&mut r)?,
        _ => format!("\\# {} {}", d.len(), hex(d)),
    })
}

fn bitmap(mut b: &[u8]) -> Result<Vec<u16>, Error> {
    let mut types = Vec::new();
    while !b.is_empty() {
        let (window, len) = (b[0], *b.get(1).ok_or(Error("NSEC bitmap"))? as usize);
        let bits = b.get(2..2 + len).ok_or(Error("NSEC bitmap"))?;
        for (i, byte) in bits.iter().enumerate() {
            for bit in 0..8 {
                if byte & (0x80 >> bit) != 0 {
                    types.push(u16::from(window) << 8 | (i * 8 + bit) as u16);
                }
            }
        }
        b = &b[2 + len..];
    }
    Ok(types)
}

fn svcb(r: &mut Reader) -> Result<String, Error> {
    let priority = r.u16()?;
    let mut s = format!("{priority} {}", r.name()?);
    while !r.rest().is_empty() {
        let key = r.u16()?;
        let len = r.u16()? as usize;
        let v = r.bytes(len)?;
        let (name, value) = match key {
            1 => {
                let mut ids = Vec::new();
                let mut vr = Reader { msg: v, off: 0 };
                while !vr.rest().is_empty() {
                    let n = vr.u8()? as usize;
                    ids.push(String::from_utf8_lossy(vr.bytes(n)?).into_owned());
                }
                ("alpn".to_string(), ids.join(","))
            }
            3 => (
                "port".into(),
                u16::from_be_bytes(v.try_into().map_err(|_| Error("port"))?).to_string(),
            ),
            4 => (
                "ipv4hint".into(),
                v.chunks(4)
                    .map(|c| Ipv4Addr::from(<[u8; 4]>::try_from(c).unwrap()).to_string())
                    .collect::<Vec<_>>()
                    .join(","),
            ),
            6 => (
                "ipv6hint".into(),
                v.chunks(16)
                    .map(|c| Ipv6Addr::from(<[u8; 16]>::try_from(c).unwrap()).to_string())
                    .collect::<Vec<_>>()
                    .join(","),
            ),
            _ => panic!("SvcParam key {key}: add how miekg prints it"),
        };
        write!(s, " {name}=\"{value}\"").unwrap();
    }
    Ok(s)
}
