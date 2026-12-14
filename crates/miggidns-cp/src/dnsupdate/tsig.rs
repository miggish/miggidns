//! TSIG (RFC 8945): the HMAC of a message under a shared key, carried in a
//! TSIG record at the end of the additional section. The code is shared
//! with the nodes and the zone transfer client ([`miggidns_dns::tsig`]);
//! the update listener looks the key up by the name the request carries
//! and uses these parts of it.

pub use miggidns_dns::tsig::{
    BADKEY, BADSIG, BADTIME, Signer, Tsig, hmac_of, push_tsig, rdata, verify,
};

#[cfg(test)]
mod tests {
    use super::*;
    use miggidns_dns::{
        message::Message,
        tsig::{Key, sign_request},
        wire::Name,
    };
    use ring::hmac;

    /// A request signed the way clients sign, then checked.
    #[test]
    fn signs_and_verifies() {
        let key = Key::new("k-1.tsig.miggidns.", "hmac-sha256.", vec![7; 32]).unwrap();
        let mut msg = vec![0xAB, 0xCD, 0x28, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        msg.extend_from_slice(Name::from_text("example.com.").unwrap().as_bytes());
        msg.extend_from_slice(&[0, 6, 0, 1]);
        sign_request(&mut msg, &key, 1_700_000_000);

        let m = Message::parse(&msg).unwrap();
        let t = Tsig::of(&m).unwrap().unwrap();
        assert_eq!(t.key_name(), "k-1.tsig.miggidns.");
        assert_eq!(t.algorithm_name(), "hmac-sha256.");
        assert_eq!(
            (t.time_signed, t.fudge, t.orig_id),
            (1_700_000_000, 300, 0xABCD)
        );
        let algorithm = hmac_of(&t.algorithm_name()).unwrap();
        assert!(verify(&m, &t, algorithm, &[7; 32]));
        assert!(!verify(&m, &t, algorithm, &[8; 32]));
        assert!(!verify(&m, &t, hmac::HMAC_SHA512, &[7; 32]));
        // The id may change on the way (a forwarder); the original counts.
        let mut other_id = msg.clone();
        other_id[0] = 0;
        let m2 = Message::parse(&other_id).unwrap();
        assert!(verify(
            &m2,
            &Tsig::of(&m2).unwrap().unwrap(),
            algorithm,
            &[7; 32]
        ));
        let mut tampered = msg.clone();
        tampered[3] = 1;
        let m3 = Message::parse(&tampered).unwrap();
        assert!(!verify(
            &m3,
            &Tsig::of(&m3).unwrap().unwrap(),
            algorithm,
            &[7; 32]
        ));
    }
}
