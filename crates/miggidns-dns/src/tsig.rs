//! TSIG (RFC 8945): the HMAC of a message under a shared key, carried in a
//! TSIG record at the end of the additional section.
//!
//! Both sides of each exchange are here:
//!
//! - a client signs its request ([`sign_request`]) and checks the answer with
//!   the request's MAC ([`verify_response`], or a [`StreamVerifier`] for the
//!   many messages of a zone transfer);
//! - a server checks a request ([`verify_request`]) and signs its answer with
//!   the [`Signer`] that returns, or a [`StreamSigner`] for a zone transfer; a
//!   request that fails gets a NOTAUTH answer with the TSIG error
//!   ([`push_error`], or [`push_bad_time`] for one with a good MAC).
//!
//! Only HMAC-SHA256, -384 and -512 are taken (RFC 8945 6 leaves out SHA-1
//! and MD5 here). Truncated MACs (RFC 8945 5.2.2.1) are not: they fail as
//! BADSIG.

use std::fmt;

use ring::hmac;

use crate::{
    message::{CLASS_ANY, Message, Rr, push_rr},
    wire::{self, Name, rtype},
};

/// TSIG errors (RFC 8945 5.3.2), in the TSIG record of a NOTAUTH answer.
pub const BADSIG: u16 = 16;
pub const BADKEY: u16 = 17;
pub const BADTIME: u16 = 18;

/// The time window we sign with, and the widest one we accept: a message
/// signed more than this many seconds from now is BADTIME (RFC 8945 10
/// recommends 300).
pub const FUDGE: u16 = 300;

/// How many unsigned messages a zone transfer may have between two signed
/// ones (RFC 8945 5.3.1).
pub const MAX_UNSIGNED: usize = 99;

/// A TSIG algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    HmacSha256,
    HmacSha384,
    HmacSha512,
}

impl Algorithm {
    /// The algorithm named `name` ("hmac-sha256", any case, trailing dot
    /// optional).
    pub fn from_name(name: &str) -> Option<Algorithm> {
        let n = name.strip_suffix('.').unwrap_or(name);
        [
            Algorithm::HmacSha256,
            Algorithm::HmacSha384,
            Algorithm::HmacSha512,
        ]
        .into_iter()
        .find(|a| a.name().strip_suffix('.') == Some(n.to_ascii_lowercase().as_str()))
    }

    /// The algorithm's name as keys are stored: lower case, trailing dot.
    pub fn name(self) -> &'static str {
        match self {
            Algorithm::HmacSha256 => "hmac-sha256.",
            Algorithm::HmacSha384 => "hmac-sha384.",
            Algorithm::HmacSha512 => "hmac-sha512.",
        }
    }

    pub fn hmac(self) -> hmac::Algorithm {
        match self {
            Algorithm::HmacSha256 => hmac::HMAC_SHA256,
            Algorithm::HmacSha384 => hmac::HMAC_SHA384,
            Algorithm::HmacSha512 => hmac::HMAC_SHA512,
        }
    }

    /// The length of a full MAC.
    pub fn mac_len(self) -> usize {
        match self {
            Algorithm::HmacSha256 => 32,
            Algorithm::HmacSha384 => 48,
            Algorithm::HmacSha512 => 64,
        }
    }

    fn wire_name(self) -> Name {
        Name::from_text(self.name()).expect("algorithm names are valid")
    }
}

/// A shared key: its name, algorithm and secret.
#[derive(Clone)]
pub struct Key {
    /// Lower case.
    pub name: Name,
    pub algorithm: Algorithm,
    pub secret: Vec<u8>,
}

impl Key {
    /// A key named `name` (trailing dot optional) of the algorithm named
    /// `algorithm` (as [`Algorithm::from_name`]).
    pub fn new(name: &str, algorithm: &str, secret: Vec<u8>) -> Result<Key, String> {
        let n = Name::from_text(name)
            .filter(|n| n.wire_len() > 1)
            .ok_or_else(|| format!("TSIG key name {name:?} is not a domain name"))?;
        let algorithm = Algorithm::from_name(algorithm)
            .ok_or_else(|| format!("TSIG algorithm {algorithm:?} is not supported"))?;
        Ok(Key {
            name: n.to_lowercase(),
            algorithm,
            secret,
        })
    }

    /// The key's name as keys are stored: lower case, trailing dot.
    pub fn name_text(&self) -> String {
        self.name.to_string()
    }

    /// Whether `t` names this key and its algorithm.
    fn matches(&self, t: &Tsig) -> bool {
        t.name.eq_ignore_case(&self.name) && t.algorithm_name() == self.algorithm.name()
    }

    fn signer(&self, fudge: u16, request_mac: Vec<u8>) -> Signer {
        Signer {
            key_name: self.name.clone(),
            algorithm: self.algorithm.wire_name(),
            hmac: self.algorithm.hmac(),
            secret: self.secret.clone(),
            fudge,
            request_mac,
        }
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never the secret.
        f.debug_struct("Key")
            .field("name", &self.name)
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

/// Why a TSIG check failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A message that has to be signed is not: a request, the first or the
    /// last message of an answer, or more than [`MAX_UNSIGNED`] in a row.
    Unsigned,
    /// The TSIG record does not parse (FORMERR).
    Malformed,
    /// Another key or algorithm than the expected one.
    BadKey,
    /// The MAC does not verify.
    BadSig,
    /// Signed outside the time window.
    BadTime,
    /// The answer carries this TSIG error: the other side did not take our
    /// signature.
    Rejected(u16),
}

impl Error {
    /// The TSIG error a server answers this failure with, if any.
    pub fn code(self) -> Option<u16> {
        match self {
            Error::BadKey => Some(BADKEY),
            Error::BadSig => Some(BADSIG),
            Error::BadTime => Some(BADTIME),
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Unsigned => f.write_str("message not signed"),
            Error::Malformed => f.write_str("malformed TSIG record"),
            Error::BadKey => f.write_str("unknown key"),
            Error::BadSig => f.write_str("signature does not verify"),
            Error::BadTime => f.write_str("signature outside the time window"),
            Error::Rejected(BADKEY) => f.write_str("the server does not know the key (BADKEY)"),
            Error::Rejected(BADSIG) => {
                f.write_str("the server did not verify the signature (BADSIG)")
            }
            Error::Rejected(BADTIME) => {
                f.write_str("the server's clock differs from ours (BADTIME)")
            }
            Error::Rejected(e) => write!(f, "the server answered TSIG error {e}"),
        }
    }
}

impl std::error::Error for Error {}

/// A message's TSIG record.
pub struct Tsig {
    /// The key's name as it came.
    pub name: Name,
    /// The algorithm's name as it came.
    pub algorithm: Name,
    pub ttl: u32,
    pub time_signed: u64,
    pub fudge: u16,
    pub mac: Vec<u8>,
    pub orig_id: u16,
    pub error: u16,
    pub other: Vec<u8>,
    /// Where the TSIG record starts: what it signs ends there.
    pub start: usize,
}

impl Tsig {
    /// The message's TSIG, its last additional record; `Err` if that record
    /// does not parse.
    #[allow(clippy::result_unit_err)]
    pub fn of(m: &Message<'_>) -> Result<Option<Tsig>, ()> {
        let Some(rr) = m.additionals.last().filter(|rr| rr.rtype == rtype::TSIG) else {
            return Ok(None);
        };
        parse(m, rr).map(Some).ok_or(())
    }

    /// The key's name in canonical form, as keys are stored: lower case,
    /// trailing dot.
    pub fn key_name(&self) -> String {
        wire::Display(self.name.to_lowercase().as_bytes()).to_string()
    }

    /// The algorithm's name in lower case with the trailing dot.
    pub fn algorithm_name(&self) -> String {
        wire::Display(self.algorithm.to_lowercase().as_bytes()).to_string()
    }
}

fn parse(m: &Message<'_>, rr: &Rr) -> Option<Tsig> {
    let (off, len) = rr.rdata;
    let end = off + len;
    let (algorithm, at) = Name::parse(m.bytes, off)?;
    let rd = m.bytes.get(at..end)?;
    let fixed = rd.get(..10)?;
    let time_signed = (u64::from(wire::u16_at(fixed, 0)) << 32) | u64::from(wire::u32_at(fixed, 2));
    let fudge = wire::u16_at(fixed, 6);
    let mac_len = wire::u16_at(fixed, 8) as usize;
    let mac = rd.get(10..10 + mac_len)?.to_vec();
    let rest = rd.get(10 + mac_len..)?;
    let tail = rest.get(..6)?;
    let other_len = wire::u16_at(tail, 4) as usize;
    let other = rest.get(6..6 + other_len)?.to_vec();
    if rest.len() != 6 + other_len {
        return None;
    }
    Some(Tsig {
        name: rr.name.clone(),
        algorithm,
        ttl: rr.ttl,
        time_signed,
        fudge,
        mac,
        orig_id: wire::u16_at(tail, 0),
        error: wire::u16_at(tail, 2),
        other,
        start: rr.start,
    })
}

/// The HMAC of a TSIG algorithm name (lower case, trailing dot).
pub fn hmac_of(algorithm: &str) -> Option<hmac::Algorithm> {
    match algorithm {
        "hmac-sha256." => Some(hmac::HMAC_SHA256),
        "hmac-sha384." => Some(hmac::HMAC_SHA384),
        "hmac-sha512." => Some(hmac::HMAC_SHA512),
        _ => None,
    }
}

/// The TSIG variables (RFC 8945 4.3.3) the MAC covers after the message.
#[allow(clippy::too_many_arguments)]
fn variables(
    key: &Name,
    ttl: u32,
    algorithm: &[u8],
    time_signed: u64,
    fudge: u16,
    error: u16,
    other: &[u8],
    out: &mut Vec<u8>,
) {
    out.extend_from_slice(key.to_lowercase().as_bytes());
    out.extend_from_slice(&CLASS_ANY.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(algorithm);
    timers(time_signed, fudge, out);
    out.extend_from_slice(&error.to_be_bytes());
    out.extend_from_slice(&(other.len() as u16).to_be_bytes());
    out.extend_from_slice(other);
}

/// The timer variables alone, all the later messages of a zone transfer
/// cover (RFC 8945 5.3.1).
fn timers(time_signed: u64, fudge: u16, out: &mut Vec<u8>) {
    out.extend_from_slice(&time_signed.to_be_bytes()[2..]);
    out.extend_from_slice(&fudge.to_be_bytes());
}

/// A MAC prefixed with its length, as the next MAC covers it.
fn prior_mac(mac: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&(mac.len() as u16).to_be_bytes());
    out.extend_from_slice(mac);
}

/// Appends the message as it was signed: before its TSIG, with the
/// original id and one additional record less.
fn unsigned_part(m: &Message<'_>, t: &Tsig, out: &mut Vec<u8>) {
    let at = out.len();
    out.extend_from_slice(&m.bytes[..t.start]);
    out[at..at + 2].copy_from_slice(&t.orig_id.to_be_bytes());
    let arcount = wire::u16_at(out, at + 10).saturating_sub(1);
    out[at + 10..at + 12].copy_from_slice(&arcount.to_be_bytes());
}

fn full_variables(t: &Tsig, out: &mut Vec<u8>) {
    variables(
        &t.name,
        t.ttl,
        t.algorithm.to_lowercase().as_bytes(),
        t.time_signed,
        t.fudge,
        t.error,
        &t.other,
        out,
    );
}

/// Whether the request's MAC is the HMAC of the request under `secret`:
/// the message before its TSIG, with the original id and one record less,
/// then the TSIG variables.
pub fn verify(m: &Message<'_>, t: &Tsig, algorithm: hmac::Algorithm, secret: &[u8]) -> bool {
    let mut data = Vec::with_capacity(t.start + 128);
    unsigned_part(m, t, &mut data);
    full_variables(t, &mut data);
    hmac::verify(&hmac::Key::new(algorithm, secret), &data, &t.mac).is_ok()
}

/// Whether `t` was signed within its time window of `now`, and that window
/// is at most [`FUDGE`].
pub fn check_time(t: &Tsig, now: u64) -> Result<(), Error> {
    let skew = now.abs_diff(t.time_signed);
    let fudge = u64::from(t.fudge);
    let max = u64::from(FUDGE);
    if skew > fudge || fudge > max || skew > max {
        return Err(Error::BadTime);
    }
    Ok(())
}

/// Signs a request (as a client) at `now`, with a window of [`FUDGE`]:
/// appends its TSIG and returns the MAC, which the answer's check needs.
pub fn sign_request(msg: &mut Vec<u8>, key: &Key, now: u64) -> Vec<u8> {
    let algorithm = key.algorithm.wire_name();
    let mut data = Vec::with_capacity(msg.len() + 128);
    data.extend_from_slice(msg);
    variables(
        &key.name,
        0,
        algorithm.as_bytes(),
        now,
        FUDGE,
        0,
        &[],
        &mut data,
    );
    let mac = hmac::sign(&hmac::Key::new(key.algorithm.hmac(), &key.secret), &data);
    let id = wire::u16_at(msg, 0);
    let rd = rdata(algorithm.as_bytes(), now, FUDGE, mac.as_ref(), id, 0, &[]);
    push_tsig(msg, key.name.as_bytes(), &rd);
    mac.as_ref().to_vec()
}

/// Checks a request's TSIG (as a server) against `key`, the one key the
/// request may be signed with, and returns what signs the answer. Checked
/// in the order of RFC 8945 5.2: the key, the MAC, the time. A request
/// that fails with a TSIG error ([`Error::code`]) is answered NOTAUTH with
/// [`push_error`], or [`push_bad_time`] for the time: its MAC verified. One
/// whose TSIG is malformed is answered FORMERR.
pub fn verify_request(m: &Message<'_>, key: &Key, now: u64) -> Result<Signer, Error> {
    let t = Tsig::of(m).map_err(|()| Error::Malformed)?;
    let t = t.ok_or(Error::Unsigned)?;
    if !key.matches(&t) {
        return Err(Error::BadKey);
    }
    // A request carrying a TSIG error is no signed request.
    if t.error == BADKEY || t.error == BADSIG || !verify(m, &t, key.algorithm.hmac(), &key.secret) {
        return Err(Error::BadSig);
    }
    check_time(&t, now)?;
    Ok(key.signer(t.fudge, t.mac))
}

/// Appends to a NOTAUTH answer to the request `t` came with the unsigned
/// TSIG record of a BADKEY or BADSIG error (RFC 8945 5.3.2): the request's
/// key, algorithm and times, no MAC, the error.
pub fn push_error(answer: &mut Vec<u8>, t: &Tsig, error: u16) {
    let id = wire::u16_at(answer, 0);
    let rd = rdata(
        t.algorithm.as_bytes(),
        t.time_signed,
        t.fudge,
        &[],
        id,
        error,
        &[],
    );
    push_tsig(answer, t.name.as_bytes(), &rd);
}

/// The room [`push_error`] takes in the answer to the request `t` came with.
pub fn error_room(t: &Tsig) -> usize {
    tsig_len(&t.name, &t.algorithm, 0)
}

/// Appends to a NOTAUTH answer to the request `t` came with, signed with
/// `key` outside the time window, the TSIG record of a BADTIME error (RFC
/// 8945 5.2.3): the request's times, so that the client takes the answer
/// whatever its clock says, and our time `now` as other data, so that it can
/// tell how far off that clock is. Signed, as the request's MAC verified.
pub fn push_bad_time(answer: &mut Vec<u8>, t: &Tsig, key: &Key, now: u64) {
    let other = &now.to_be_bytes()[2..];
    key.signer(t.fudge, t.mac.clone()).sign_with(
        &t.mac,
        answer,
        t.time_signed,
        true,
        BADTIME,
        other,
    );
}

/// The room [`push_bad_time`] takes in an answer.
pub fn bad_time_room(key: &Key) -> usize {
    tsig_len(&key.name, &key.algorithm.wire_name(), 64) + 6
}

/// Checks the TSIG of a one-message answer (as a client) to a request
/// signed with `key` whose MAC was `request_mac`.
pub fn verify_response(
    m: &Message<'_>,
    key: &Key,
    request_mac: &[u8],
    now: u64,
) -> Result<(), Error> {
    let mut v = StreamVerifier::new(key.clone(), request_mac.to_vec());
    v.verify(m, now)?;
    v.finish()
}

/// What signs an answer: the request's key and MAC.
pub struct Signer {
    pub key_name: Name,
    pub algorithm: Name,
    pub hmac: hmac::Algorithm,
    pub secret: Vec<u8>,
    pub fudge: u16,
    pub request_mac: Vec<u8>,
}

impl Signer {
    /// Appends the answer's TSIG: the HMAC of the request's MAC, the answer
    /// and the TSIG variables, signed at `now`.
    pub fn sign(&self, answer: &mut Vec<u8>, now: u64) {
        self.sign_after(&self.request_mac, answer, now, true);
    }

    /// The room a TSIG of this signer takes in a message.
    pub fn room(&self) -> usize {
        tsig_len(&self.key_name, &self.algorithm, 64)
    }

    /// Signs `answer` after the MAC `prior`: with every TSIG variable
    /// (`full`), or only the timers. Returns the MAC.
    fn sign_after(&self, prior: &[u8], answer: &mut Vec<u8>, now: u64, full: bool) -> Vec<u8> {
        self.sign_with(prior, answer, now, full, 0, &[])
    }

    /// [`Signer::sign_after`] with a TSIG error and its other data.
    fn sign_with(
        &self,
        prior: &[u8],
        answer: &mut Vec<u8>,
        now: u64,
        full: bool,
        error: u16,
        other: &[u8],
    ) -> Vec<u8> {
        let mut data = Vec::with_capacity(2 + prior.len() + answer.len() + 128);
        prior_mac(prior, &mut data);
        data.extend_from_slice(answer);
        let algorithm = self.algorithm.to_lowercase();
        if full {
            variables(
                &self.key_name,
                0,
                algorithm.as_bytes(),
                now,
                self.fudge,
                error,
                other,
                &mut data,
            );
        } else {
            timers(now, self.fudge, &mut data);
        }
        let mac = hmac::sign(&hmac::Key::new(self.hmac, &self.secret), &data);
        let id = wire::u16_at(answer, 0);
        let rd = rdata(
            algorithm.as_bytes(),
            now,
            self.fudge,
            mac.as_ref(),
            id,
            error,
            other,
        );
        push_tsig(answer, self.key_name.to_lowercase().as_bytes(), &rd);
        mac.as_ref().to_vec()
    }
}

/// Signs the messages of a zone transfer one after another (RFC 8945
/// 5.3.1): the first as a one-message answer, each later one over the
/// previous MAC, itself and the timers. Every message is signed.
pub struct StreamSigner {
    signer: Signer,
    prior: Option<Vec<u8>>,
}

impl StreamSigner {
    pub fn new(signer: Signer) -> StreamSigner {
        StreamSigner {
            signer,
            prior: None,
        }
    }

    /// Appends the next message's TSIG, signed at `now`.
    pub fn sign(&mut self, msg: &mut Vec<u8>, now: u64) {
        let mac = match &self.prior {
            None => self
                .signer
                .sign_after(&self.signer.request_mac, msg, now, true),
            Some(prior) => self.signer.sign_after(prior, msg, now, false),
        };
        self.prior = Some(mac);
    }

    /// The room a TSIG of this signer takes in a message.
    pub fn room(&self) -> usize {
        self.signer.room()
    }
}

/// The length of a TSIG record with these names and a MAC of `mac_len`.
fn tsig_len(key: &Name, algorithm: &Name, mac_len: usize) -> usize {
    key.wire_len() + 10 + algorithm.wire_len() + 16 + mac_len
}

/// Checks the messages of an answer one after another, as a client: the
/// first must be signed over the request's MAC; later ones may go
/// unsigned, at most [`MAX_UNSIGNED`] in a row, and the next signed one
/// covers them (RFC 8945 5.3.1). [`StreamVerifier::finish`] checks that the
/// last one was signed.
pub struct StreamVerifier {
    key: Key,
    prior: Vec<u8>,
    signed: bool,
    /// The unsigned messages since the last signed one.
    pending: Vec<u8>,
    unsigned: usize,
}

impl StreamVerifier {
    pub fn new(key: Key, request_mac: Vec<u8>) -> StreamVerifier {
        StreamVerifier {
            key,
            prior: request_mac,
            signed: false,
            pending: Vec::new(),
            unsigned: 0,
        }
    }

    /// Checks the next message.
    pub fn verify(&mut self, m: &Message<'_>, now: u64) -> Result<(), Error> {
        let t = Tsig::of(m).map_err(|()| Error::Malformed)?;
        let Some(t) = t else {
            if !self.signed || self.unsigned == MAX_UNSIGNED {
                return Err(Error::Unsigned);
            }
            self.unsigned += 1;
            self.pending.extend_from_slice(m.bytes);
            return Ok(());
        };
        if t.error != 0 {
            return Err(Error::Rejected(t.error));
        }
        if !self.key.matches(&t) {
            return Err(Error::BadKey);
        }
        let mut data =
            Vec::with_capacity(2 + self.prior.len() + self.pending.len() + t.start + 128);
        prior_mac(&self.prior, &mut data);
        if self.signed {
            data.extend_from_slice(&self.pending);
            unsigned_part(m, &t, &mut data);
            timers(t.time_signed, t.fudge, &mut data);
        } else {
            unsigned_part(m, &t, &mut data);
            full_variables(&t, &mut data);
        }
        let key = hmac::Key::new(self.key.algorithm.hmac(), &self.key.secret);
        if hmac::verify(&key, &data, &t.mac).is_err() {
            return Err(Error::BadSig);
        }
        check_time(&t, now)?;
        self.prior = t.mac;
        self.signed = true;
        self.pending.clear();
        self.unsigned = 0;
        Ok(())
    }

    /// Whether the answer ended signed: `Err(Unsigned)` if no message was
    /// checked or the last one was unsigned.
    pub fn finish(&self) -> Result<(), Error> {
        if !self.signed || self.unsigned > 0 {
            return Err(Error::Unsigned);
        }
        Ok(())
    }
}

/// The RDATA of a TSIG record.
pub fn rdata(
    algorithm: &[u8],
    time_signed: u64,
    fudge: u16,
    mac: &[u8],
    orig_id: u16,
    error: u16,
    other: &[u8],
) -> Vec<u8> {
    let mut rd = Vec::with_capacity(algorithm.len() + 16 + mac.len() + other.len());
    rd.extend_from_slice(algorithm);
    rd.extend_from_slice(&time_signed.to_be_bytes()[2..]);
    rd.extend_from_slice(&fudge.to_be_bytes());
    rd.extend_from_slice(&(mac.len() as u16).to_be_bytes());
    rd.extend_from_slice(mac);
    rd.extend_from_slice(&orig_id.to_be_bytes());
    rd.extend_from_slice(&error.to_be_bytes());
    rd.extend_from_slice(&(other.len() as u16).to_be_bytes());
    rd.extend_from_slice(other);
    rd
}

/// Appends a TSIG record owned by `key` and counts it.
pub fn push_tsig(answer: &mut Vec<u8>, key: &[u8], rdata: &[u8]) {
    push_rr(answer, key, rtype::TSIG, CLASS_ANY, 0, rdata);
    let arcount = wire::u16_at(answer, 10) + 1;
    answer[10..12].copy_from_slice(&arcount.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_700_000_000;
    const ALGORITHMS: [&str; 3] = ["hmac-sha256", "hmac-sha384", "hmac-sha512"];

    fn key(algorithm: &str) -> Key {
        Key::new("xfr-key.example.", algorithm, vec![7; 32]).unwrap()
    }

    /// A query for example.com SOA with id 0xABCD.
    fn query() -> Vec<u8> {
        let mut msg = vec![0xAB, 0xCD, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        msg.extend_from_slice(Name::from_text("example.com.").unwrap().as_bytes());
        msg.extend_from_slice(&[0, 6, 0, 1]);
        msg
    }

    /// The answer to `query()`: one A record per call, numbered `n`.
    fn answer(n: u8) -> Vec<u8> {
        let mut msg = vec![0xAB, 0xCD, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        let name = Name::from_text("example.com.").unwrap();
        push_rr(&mut msg, name.as_bytes(), rtype::A, 1, 60, &[192, 0, 2, n]);
        msg
    }

    fn parse(b: &[u8]) -> Message<'_> {
        Message::parse(b).unwrap()
    }

    /// A request signed the way clients sign, then checked.
    #[test]
    fn signs_and_verifies() {
        let key = Name::from_text("k-1.tsig.miggidns.").unwrap();
        let algorithm = Name::from_text("hmac-sha256.").unwrap();
        let secret = [7u8; 32];
        let mut msg = vec![0xAB, 0xCD, 0x28, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        msg.extend_from_slice(Name::from_text("example.com.").unwrap().as_bytes());
        msg.extend_from_slice(&[0, 6, 0, 1]);
        // As a client: the MAC over the message and the variables.
        let mut data = msg.clone();
        variables(
            &key,
            0,
            algorithm.as_bytes(),
            1_700_000_000,
            300,
            0,
            &[],
            &mut data,
        );
        let mac = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &secret), &data);
        let rd = rdata(
            algorithm.as_bytes(),
            1_700_000_000,
            300,
            mac.as_ref(),
            0xABCD,
            0,
            &[],
        );
        push_tsig(&mut msg, key.as_bytes(), &rd);

        let m = Message::parse(&msg).unwrap();
        let t = Tsig::of(&m).unwrap().unwrap();
        assert_eq!(t.key_name(), "k-1.tsig.miggidns.");
        assert_eq!(t.algorithm_name(), "hmac-sha256.");
        assert_eq!(
            (t.time_signed, t.fudge, t.orig_id),
            (1_700_000_000, 300, 0xABCD)
        );
        assert!(verify(&m, &t, hmac::HMAC_SHA256, &secret));
        assert!(!verify(&m, &t, hmac::HMAC_SHA256, &[8; 32]));
        assert!(!verify(&m, &t, hmac::HMAC_SHA512, &secret));
        // The id may change on the way (a forwarder); the original counts.
        let mut other_id = msg.clone();
        other_id[0] = 0;
        let m2 = Message::parse(&other_id).unwrap();
        assert!(verify(
            &m2,
            &Tsig::of(&m2).unwrap().unwrap(),
            hmac::HMAC_SHA256,
            &secret
        ));
        let mut tampered = msg.clone();
        tampered[3] = 1;
        let m3 = Message::parse(&tampered).unwrap();
        assert!(!verify(
            &m3,
            &Tsig::of(&m3).unwrap().unwrap(),
            hmac::HMAC_SHA256,
            &secret
        ));
    }

    #[test]
    fn algorithms_by_name() {
        assert_eq!(
            Algorithm::from_name("HMAC-SHA384."),
            Some(Algorithm::HmacSha384)
        );
        assert_eq!(
            Algorithm::from_name("hmac-sha512"),
            Some(Algorithm::HmacSha512)
        );
        assert_eq!(Algorithm::from_name("hmac-sha1"), None);
        assert_eq!(Algorithm::from_name("hmac-md5.sig-alg.reg.int."), None);
        assert!(Key::new(".", "hmac-sha256", vec![1]).is_err());
        let k = Key::new("Xfr-Key.Example", "hmac-sha256.", vec![1]).unwrap();
        assert_eq!(k.name_text(), "xfr-key.example.");
        assert!(!format!("{k:?}").contains("secret"));
    }

    /// Request and answer, per algorithm: client signs, server checks and
    /// signs the answer, client checks that.
    #[test]
    fn request_and_answer_round_trip() {
        for a in ALGORITHMS {
            let key = key(a);
            let mut q = query();
            let mac = sign_request(&mut q, &key, NOW);
            assert_eq!(mac.len(), key.algorithm.mac_len());
            let signer = verify_request(&parse(&q), &key, NOW + 10).unwrap();
            assert_eq!(signer.request_mac, mac);
            let mut r = answer(1);
            signer.sign(&mut r, NOW + 11);
            verify_response(&parse(&r), &key, &mac, NOW + 12).unwrap();
            // Over another request's MAC it does not verify.
            assert_eq!(
                verify_response(&parse(&r), &key, &[0; 32], NOW),
                Err(Error::BadSig),
                "{a}"
            );
        }
    }

    #[test]
    fn request_failures() {
        let k = key("hmac-sha256");
        let mut q = query();
        sign_request(&mut q, &k, NOW);
        let m = parse(&q);
        // Wrong secret, wrong key name, wrong algorithm.
        let mut other = k.clone();
        other.secret = vec![8; 32];
        assert_eq!(verify_request(&m, &other, NOW).err(), Some(Error::BadSig));
        let renamed = Key::new("other.example.", "hmac-sha256", vec![7; 32]).unwrap();
        assert_eq!(verify_request(&m, &renamed, NOW).err(), Some(Error::BadKey));
        assert_eq!(
            verify_request(&m, &key("hmac-sha512"), NOW).err(),
            Some(Error::BadKey)
        );
        // Outside the window either way; inside at its edge.
        assert_eq!(
            verify_request(&m, &k, NOW + 301).err(),
            Some(Error::BadTime)
        );
        assert_eq!(
            verify_request(&m, &k, NOW - 301).err(),
            Some(Error::BadTime)
        );
        assert!(verify_request(&m, &k, NOW + 300).is_ok());
        // Tampered: one flag bit.
        let mut tampered = q.clone();
        tampered[2] ^= 1;
        assert_eq!(
            verify_request(&parse(&tampered), &k, NOW).err(),
            Some(Error::BadSig)
        );
        // Unsigned.
        let plain = query();
        assert_eq!(
            verify_request(&parse(&plain), &k, NOW).err(),
            Some(Error::Unsigned)
        );
    }

    /// A NOTAUTH answer with BADTIME is signed and carries our time; the
    /// client reports the server's TSIG error.
    #[test]
    fn error_answer() {
        let k = key("hmac-sha256");
        let mut q = query();
        let mac = sign_request(&mut q, &k, NOW);
        let m = parse(&q);
        let t = Tsig::of(&m).unwrap().unwrap();
        let mut r = vec![0xAB, 0xCD, 0x80, 9, 0, 0, 0, 0, 0, 0, 0, 0];
        let unsigned = r.len();
        push_bad_time(&mut r, &t, &k, NOW + 1000);
        assert!(r.len() - unsigned <= bad_time_room(&k));
        let rm = parse(&r);
        let rt = Tsig::of(&rm).unwrap().unwrap();
        assert_eq!((rt.error, rt.time_signed), (BADTIME, NOW));
        let mut data = Vec::new();
        prior_mac(&mac, &mut data);
        unsigned_part(&rm, &rt, &mut data);
        full_variables(&rt, &mut data);
        let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, &k.secret);
        hmac::verify(&hmac_key, &data, &rt.mac).unwrap();
        assert_eq!(rt.other, (NOW + 1000).to_be_bytes()[2..]);
        assert_eq!(
            verify_response(&rm, &k, &mac, NOW),
            Err(Error::Rejected(BADTIME))
        );
        // The other errors are not signed.
        r.truncate(unsigned);
        r[11] = 0;
        push_error(&mut r, &t, BADKEY);
        assert_eq!(r.len() - unsigned, error_room(&t));
        let rt = Tsig::of(&parse(&r)).unwrap().unwrap();
        assert_eq!((rt.error, rt.mac.len(), rt.other.len()), (BADKEY, 0, 0));
    }

    fn signed_stream(key: &Key, n: u8) -> (Vec<u8>, Vec<Vec<u8>>) {
        let mut q = query();
        let mac = sign_request(&mut q, key, NOW);
        let signer = verify_request(&parse(&q), key, NOW).unwrap();
        let mut s = StreamSigner::new(signer);
        let msgs = (0..n)
            .map(|i| {
                let mut a = answer(i);
                s.sign(&mut a, NOW + u64::from(i));
                a
            })
            .collect();
        (mac, msgs)
    }

    #[test]
    fn stream_round_trip() {
        for a in ALGORITHMS {
            let k = key(a);
            let (mac, msgs) = signed_stream(&k, 5);
            let mut v = StreamVerifier::new(k.clone(), mac.clone());
            for m in &msgs {
                v.verify(&parse(m), NOW + 2).unwrap();
            }
            v.finish().unwrap();
            // Later messages are not one-message answers: only the first
            // verifies on its own.
            verify_response(&parse(&msgs[0]), &k, &mac, NOW).unwrap();
            assert_eq!(
                verify_response(&parse(&msgs[1]), &k, &mac, NOW),
                Err(Error::BadSig)
            );
        }
    }

    #[test]
    fn stream_tampered_in_the_middle() {
        let k = key("hmac-sha256");
        let (mac, mut msgs) = signed_stream(&k, 4);
        // The last byte of the A record of message 2: header, owner, fixed
        // fields, three bytes in.
        assert_eq!(msgs[2][12 + 13 + 10 + 3], 2);
        msgs[2][12 + 13 + 10 + 3] = 9;
        let mut v = StreamVerifier::new(k, mac);
        v.verify(&parse(&msgs[0]), NOW).unwrap();
        v.verify(&parse(&msgs[1]), NOW).unwrap();
        assert_eq!(v.verify(&parse(&msgs[2]), NOW), Err(Error::BadSig));
    }

    #[test]
    fn stream_out_of_order_fails() {
        let k = key("hmac-sha256");
        let (mac, msgs) = signed_stream(&k, 3);
        let mut v = StreamVerifier::new(k, mac);
        v.verify(&parse(&msgs[0]), NOW).unwrap();
        assert_eq!(v.verify(&parse(&msgs[2]), NOW), Err(Error::BadSig));
    }

    /// Unsigned messages between signed ones are covered by the next
    /// signed one; the first and the last have to be signed.
    #[test]
    fn stream_with_unsigned_messages() {
        let k = key("hmac-sha384");
        let mut q = query();
        let mac = sign_request(&mut q, &k, NOW);
        let signer = verify_request(&parse(&q), &k, NOW).unwrap();
        let first = {
            let mut a = answer(0);
            signer.sign(&mut a, NOW);
            a
        };
        let first_mac = Tsig::of(&parse(&first)).unwrap().unwrap().mac;
        let (u1, u2) = (answer(1), answer(2));
        // The last one signed by hand, as RFC 8945 5.3.1 lays it out.
        let mut last = answer(3);
        let mut data = Vec::new();
        prior_mac(&first_mac, &mut data);
        data.extend_from_slice(&u1);
        data.extend_from_slice(&u2);
        data.extend_from_slice(&last);
        timers(NOW, FUDGE, &mut data);
        let m = hmac::sign(&hmac::Key::new(k.algorithm.hmac(), &k.secret), &data);
        let rd = rdata(
            k.algorithm.wire_name().as_bytes(),
            NOW,
            FUDGE,
            m.as_ref(),
            0xABCD,
            0,
            &[],
        );
        push_tsig(&mut last, k.name.as_bytes(), &rd);

        let mut v = StreamVerifier::new(k.clone(), mac.clone());
        for msg in [&first, &u1, &u2] {
            v.verify(&parse(msg), NOW).unwrap();
        }
        assert_eq!(v.finish(), Err(Error::Unsigned), "ends unsigned so far");
        v.verify(&parse(&last), NOW).unwrap();
        v.finish().unwrap();

        // Leaving an unsigned one out breaks the next MAC.
        let mut v = StreamVerifier::new(k.clone(), mac.clone());
        v.verify(&parse(&first), NOW).unwrap();
        v.verify(&parse(&u1), NOW).unwrap();
        assert_eq!(v.verify(&parse(&last), NOW), Err(Error::BadSig));

        // The first unsigned: refused.
        let mut v = StreamVerifier::new(k.clone(), mac.clone());
        assert_eq!(v.verify(&parse(&u1), NOW), Err(Error::Unsigned));

        // 99 unsigned in a row are fine, the 100th is not.
        let mut v = StreamVerifier::new(k, mac);
        v.verify(&parse(&first), NOW).unwrap();
        for _ in 0..MAX_UNSIGNED {
            v.verify(&parse(&u1), NOW).unwrap();
        }
        assert_eq!(v.verify(&parse(&u1), NOW), Err(Error::Unsigned));
    }

    #[test]
    fn stream_time_checked_per_message() {
        let k = key("hmac-sha256");
        let (mac, msgs) = signed_stream(&k, 2);
        let mut v = StreamVerifier::new(k, mac);
        v.verify(&parse(&msgs[0]), NOW).unwrap();
        assert_eq!(v.verify(&parse(&msgs[1]), NOW + 400), Err(Error::BadTime));
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Requests signed by BIND 9's dig, captured once with
    /// `dig -y <algorithm>:xfr-key.example.:<secret>`, the secret being
    /// base64 of "interop-test-key-not-a-secret-01".
    #[test]
    fn verifies_dig_requests() {
        let secret = b"interop-test-key-not-a-secret-01".to_vec();
        // `Example.COM AXFR` over TCP, with an EDNS cookie, hmac-sha256.
        let axfr = hex(
            "f1c300200001000000000002074578616d706c6503434f4d0000fc000100002904d0000000\
             00000c000a000804a1462a57d5bd10077866722d6b6579076578616d706c650000fa00ff00\
             000000003d0b686d61632d7368613235360000006b0b559c012c00206723259e41ce1ef81b\
             4af3587d9b9e8d99826851ca1e77672cc8c3dd8241e70df1c300000000",
        );
        // `example.com SOA` over UDP without EDNS, hmac-sha512.
        let soa = hex(
            "b6fc01200001000000000001076578616d706c6503636f6d0000060001077866722d6b6579\
             076578616d706c650000fa00ff00000000005d0b686d61632d7368613531320000006b0b55\
             a2012c0040da1e89a01d4be9f52bb41602500fdb3980c08719e3d27565ef2e6a2e60d556c7\
             a3b07ad7bf04e491989b2cae53e9cd3696c248db428f6ca51691ac790729cfafb6fc000000\
             00",
        );
        for (msg, algorithm, signed) in [
            (axfr, "hmac-sha256", 0x6b0b559c),
            (soa, "hmac-sha512", 0x6b0b55a2),
        ] {
            let k = Key::new("xfr-key.example", algorithm, secret.clone()).unwrap();
            let m = parse(&msg);
            let signer = verify_request(&m, &k, signed + 5).unwrap();
            assert_eq!(signer.fudge, 300);
            let mut wrong = k.clone();
            wrong.secret[0] ^= 1;
            assert_eq!(
                verify_request(&m, &wrong, signed).err(),
                Some(Error::BadSig)
            );
            assert_eq!(
                verify_request(&m, &k, signed + 3600).err(),
                Some(Error::BadTime)
            );
        }
    }
}
