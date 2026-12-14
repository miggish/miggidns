//! DNS cookies (RFC 7873) in the node's private format:
//! client(8) || issued(8, unix seconds) || HMAC-SHA256(secret, client, issued,
//! client IP)[:16].

use ring::hmac;
use std::net::IpAddr;

/// How long an issued server cookie is accepted.
const LIFETIME_NS: i128 = 3600 * 1_000_000_000;
/// A cookie older than this is still valid but replaced (RFC 9018 4.3).
const REFRESH_NS: i128 = 1800 * 1_000_000_000;

pub struct Cookies {
    key: hmac::Key,
}

/// An 8-byte client cookie, optionally followed by an 8 to 32-byte server
/// cookie (RFC 7873 5.2.2).
pub fn well_formed(len: usize) -> bool {
    len == 8 || (16..=40).contains(&len)
}

impl Cookies {
    /// A fresh secret per process.
    pub fn new() -> Cookies {
        let rng = ring::rand::SystemRandom::new();
        Cookies {
            key: hmac::Key::generate(hmac::HMAC_SHA256, &rng).expect("cookie secret"),
        }
    }

    /// The cookie to send back for a well-formed COOKIE option: the client's
    /// own when it holds a server cookie we issued less than REFRESH ago,
    /// otherwise a new one. now is unix time in nanoseconds. Never BADCOOKIE:
    /// a bad server cookie just gets a fresh one.
    pub fn answer(&self, option: &[u8], ip: IpAddr, now_ns: i128, out: &mut [u8; 40]) -> usize {
        if self.verify(option, ip, now_ns)
            && now_ns - issued(option) as i128 * 1_000_000_000 < REFRESH_NS
        {
            out[..option.len()].copy_from_slice(option);
            return option.len();
        }
        let ts = ((now_ns / 1_000_000_000) as u64).to_be_bytes();
        out[..8].copy_from_slice(&option[..8]);
        out[8..16].copy_from_slice(&ts);
        let mac = self.mac(&option[..8], &ts, ip);
        out[16..32].copy_from_slice(&mac.as_ref()[..16]);
        32
    }

    fn verify(&self, raw: &[u8], ip: IpAddr, now_ns: i128) -> bool {
        if raw.len() != 32 {
            return false;
        }
        let issued_ns = issued(raw) as i64 as i128 * 1_000_000_000;
        if now_ns - issued_ns > LIFETIME_NS || issued_ns > now_ns + 60 * 1_000_000_000 {
            return false;
        }
        let mac = self.mac(&raw[..8], &raw[8..16], ip);
        // Constant time: no early exit on the first differing byte.
        mac.as_ref()[..16]
            .iter()
            .zip(&raw[16..32])
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
    }

    /// Bound to the client's IP, not its port, which changes per query.
    fn mac(&self, client: &[u8], ts: &[u8], ip: IpAddr) -> hmac::Tag {
        let mut ctx = hmac::Context::with_key(&self.key);
        ctx.update(client);
        ctx.update(ts);
        match ip {
            IpAddr::V4(v4) => ctx.update(&v4.octets()),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => ctx.update(&v4.octets()),
                None => ctx.update(&v6.octets()),
            },
        }
        ctx.sign()
    }
}

fn issued(raw: &[u8]) -> u64 {
    u64::from_be_bytes(raw[8..16].try_into().unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: i128 = 1_000_000_000;

    #[test]
    fn cookies() {
        let c = Cookies::new();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let now = 1_800_000_000 * S;
        let mut out = [0u8; 40];
        let n = c.answer(b"clientck", ip, now, &mut out);
        assert_eq!(n, 32);
        let full = out[..32].to_vec();
        assert_eq!(&full[..8], b"clientck");

        // Echoed while fresh.
        let mut out2 = [0u8; 40];
        assert_eq!(c.answer(&full, ip, now + 10 * S, &mut out2), 32);
        assert_eq!(&out2[..32], &full[..]);

        // Replaced after the refresh age, from another IP, or when expired.
        c.answer(&full, ip, now + 1801 * S, &mut out2);
        assert_ne!(&out2[8..16], &full[8..16]);
        c.answer(&full, "192.0.2.2".parse().unwrap(), now + 10 * S, &mut out2);
        assert_ne!(&out2[16..32], &full[16..32]);
        // A v4-mapped address is the same client.
        c.answer(
            &full,
            "::ffff:192.0.2.1".parse().unwrap(),
            now + 10 * S,
            &mut out2,
        );
        assert_eq!(&out2[..32], &full[..]);

        assert!(well_formed(8) && well_formed(16) && well_formed(40));
        assert!(!well_formed(9) && !well_formed(15) && !well_formed(41) && !well_formed(0));
    }
}
