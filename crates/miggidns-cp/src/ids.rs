//! Ids and secrets.
//!
//! Accounts and pools get xids (`9m0000000000000000g0`, as
//! github.com/rs/xid makes them): 4 bytes of Unix seconds, 3 of the
//! machine, 2 of the process, 3 of a counter, in base32hex. They sort by
//! time and are unique without asking the database.

use std::{
    sync::{
        OnceLock,
        atomic::{AtomicU32, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use ring::rand::{SecureRandom, SystemRandom};

const BASE32HEX: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";

/// `N` bytes from the system's secure random number generator.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .expect("system random numbers");
    bytes
}

/// Lower-case hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// A new xid.
pub fn xid() -> String {
    /// Machine (random per process: no machine id is read) and counter
    /// start, as xid takes a random counter start.
    static PROCESS: OnceLock<([u8; 3], u32)> = OnceLock::new();
    static COUNTER: AtomicU32 = AtomicU32::new(0);

    let (machine, start) = *PROCESS.get_or_init(|| {
        let r: [u8; 7] = random_bytes();
        (
            [r[0], r[1], r[2]],
            u32::from_be_bytes([r[3], r[4], r[5], r[6]]),
        )
    });
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after 1970")
        .as_secs() as u32;
    let pid = std::process::id() as u16;
    let counter = start.wrapping_add(COUNTER.fetch_add(1, Ordering::Relaxed));

    let mut id = [0u8; 12];
    id[0..4].copy_from_slice(&seconds.to_be_bytes());
    id[4..7].copy_from_slice(&machine);
    id[7..9].copy_from_slice(&pid.to_be_bytes());
    id[9..12].copy_from_slice(&counter.to_be_bytes()[1..]);
    encode_xid(&id)
}

/// The 12 bytes of an xid as its 20 characters: base32hex, lower case, no
/// padding (the last character holds the last bit and four zero bits).
fn encode_xid(id: &[u8; 12]) -> String {
    let mut out = String::with_capacity(20);
    let (mut buffer, mut bits) = (0u32, 0u32);
    for &b in id {
        buffer = (buffer << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32HEX[((buffer >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32HEX[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xid_encoding_as_rs_xid() {
        // The example of github.com/rs/xid's README.
        let id = [
            0x4d, 0x88, 0xe1, 0x5b, 0x60, 0xf4, 0x86, 0xe4, 0x28, 0x41, 0x2d, 0xc9,
        ];
        assert_eq!(encode_xid(&id), "9m4e2mr0ui3e8a215n4g");
    }

    #[test]
    fn xids_are_unique_and_sort_by_time() {
        let a = xid();
        let b = xid();
        assert_eq!(a.len(), 20);
        assert_ne!(a, b);
        assert!(a.bytes().all(|c| BASE32HEX.contains(&c)), "{a}");
        // The first 7 characters are the seconds (and a little of the
        // machine): the same second, the same prefix.
        assert_eq!(a[..6], b[..6]);
    }

    #[test]
    fn hex_of_bytes() {
        assert_eq!(hex(&[0, 1, 0xab, 0xff]), "0001abff");
    }
}
