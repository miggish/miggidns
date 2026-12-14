//! TSIG with hmac-sha256 (RFC 8945), for the signed updates of the corpus
//! and the fake primary. Written out here rather than taken from hickory,
//! so that the bytes are exactly what miekg/dns signed when the answers were
//! recorded (checked by `matches_miekg`).

use ring::hmac;

use crate::wire::{self, Error, Reader};

/// The key the fake primary accepts.
pub const KEY_NAME: &str = "k-test.tsig.miggidns.";
pub const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";
const ALGORITHM: &str = "hmac-sha256.";
pub const FUDGE: u16 = 300;

/// The TSIG variables (RFC 8945 4.3.3) after the key name and class.
fn variables(time: u64, fudge: u16, error: u16, other: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&0u32.to_be_bytes()); // TTL
    wire::put_name(&mut v, ALGORITHM);
    v.extend_from_slice(&time.to_be_bytes()[2..]);
    v.extend_from_slice(&fudge.to_be_bytes());
    v.extend_from_slice(&error.to_be_bytes());
    v.extend_from_slice(&(other.len() as u16).to_be_bytes());
    v.extend_from_slice(other);
    v
}

fn mac(request_mac: Option<&[u8]>, message: &[u8], time: u64, fudge: u16) -> Vec<u8> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, SECRET);
    let mut ctx = hmac::Context::with_key(&key);
    if let Some(m) = request_mac {
        ctx.update(&(m.len() as u16).to_be_bytes());
        ctx.update(m);
    }
    ctx.update(message);
    let mut name = Vec::new();
    wire::put_name(&mut name, &KEY_NAME.to_ascii_lowercase());
    ctx.update(&name);
    ctx.update(&wire::CLASS_ANY.to_be_bytes());
    ctx.update(&variables(time, fudge, 0, &[]));
    ctx.sign().as_ref().to_vec()
}

/// `message` with a TSIG signed at `time` appended; `request_mac` is the
/// request's MAC when `message` answers it.
pub fn sign(message: &[u8], time: u64, request_mac: Option<&[u8]>) -> Vec<u8> {
    let mac = mac(request_mac, message, time, FUDGE);
    let mut out = message.to_vec();
    let arcount = u16::from_be_bytes([out[10], out[11]]) + 1;
    out[10..12].copy_from_slice(&arcount.to_be_bytes());
    wire::put_name(&mut out, KEY_NAME);
    out.extend_from_slice(&wire::TSIG.to_be_bytes());
    out.extend_from_slice(&wire::CLASS_ANY.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    let mut rdata = Vec::new();
    wire::put_name(&mut rdata, ALGORITHM);
    rdata.extend_from_slice(&time.to_be_bytes()[2..]);
    rdata.extend_from_slice(&FUDGE.to_be_bytes());
    rdata.extend_from_slice(&(mac.len() as u16).to_be_bytes());
    rdata.extend_from_slice(&mac);
    rdata.extend_from_slice(&message[..2]); // original id
    rdata.extend_from_slice(&[0, 0, 0, 0]); // error, other length
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(&rdata);
    out
}

/// A TSIG as it came.
pub struct Signature {
    pub key_name: String,
    pub algorithm: String,
    pub mac: Vec<u8>,
}

/// Checks the TSIG of `msg` against the key; returns it when it verifies
/// and was signed within its fudge of `now`.
pub fn verify(msg: &[u8], now: u64) -> Result<Signature, Error> {
    let m = wire::parse(msg)?;
    let rr = m.tsig.ok_or(Error("not signed"))?;
    let mut r = Reader {
        msg: &msg[..rr.rdata_offset + rr.rdata.len()],
        off: rr.rdata_offset,
    };
    let algorithm = r.name()?;
    let t = r.bytes(6)?;
    let time = u64::from_be_bytes([0, 0, t[0], t[1], t[2], t[3], t[4], t[5]]);
    let fudge = r.u16()?;
    let mac_len = r.u16()? as usize;
    let got = r.bytes(mac_len)?.to_vec();
    let original_id = r.u16()?;
    let sig = Signature {
        key_name: rr.name.clone(),
        algorithm,
        mac: got,
    };
    if !sig.key_name.eq_ignore_ascii_case(KEY_NAME)
        || !sig.algorithm.eq_ignore_ascii_case(ALGORITHM)
    {
        return Err(Error("unknown key"));
    }
    // The message as it was signed: without the TSIG, the original id.
    let mut unsigned = msg[..rr.offset].to_vec();
    unsigned[..2].copy_from_slice(&original_id.to_be_bytes());
    let arcount = u16::from_be_bytes([unsigned[10], unsigned[11]]) - 1;
    unsigned[10..12].copy_from_slice(&arcount.to_be_bytes());
    let want = mac(None, &unsigned, time, fudge);
    if want != sig.mac {
        return Err(Error("bad signature"));
    }
    if now.abs_diff(time) > u64::from(fudge) {
        return Err(Error("bad time"));
    }
    Ok(sig)
}
