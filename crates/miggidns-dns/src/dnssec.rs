//! DNSSEC (RFC 4034): zone keys, key tags, DS digests, RRSIGs and NSEC type
//! bitmaps. The control plane signs a zone's apex DNSKEY, CDS and CDNSKEY
//! RRsets with its KSK; nodes sign everything else with the ZSK.

use ring::{
    digest,
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair},
};

use crate::{
    rdata::{self, Names},
    wire::{self, rtype},
};

/// The algorithms keys are made and served with (RFC 8624: both are
/// recommended for signing).
pub const ALG_ECDSAP256SHA256: u8 = 13;
pub const ALG_ED25519: u8 = 15;

/// DNSKEY flags: a ZSK has the zone flag, a KSK the secure entry point too.
pub const FLAGS_ZSK: u16 = 256;
pub const FLAGS_KSK: u16 = 257;

/// The DS digest type the control plane publishes (RFC 4509).
pub const DIGEST_SHA256: u8 = 2;

/// Whether keys of `algorithm` can be made and signed with.
pub fn supported(algorithm: u8) -> bool {
    matches!(algorithm, ALG_ECDSAP256SHA256 | ALG_ED25519)
}

/// A zone key that can sign: the DNSKEY fields and the private key.
pub struct ZoneKey {
    pub flags: u16,
    pub algorithm: u8,
    pub public: Vec<u8>,
    pub tag: u16,
    signer: Signer,
    rng: SystemRandom,
}

enum Signer {
    Ecdsa(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
}

impl ZoneKey {
    /// Builds a key from a DNSKEY public key and a raw private key (the
    /// P-256 scalar or the Ed25519 seed); fails if they do not belong
    /// together.
    pub fn new(
        flags: u16,
        algorithm: u8,
        public: Vec<u8>,
        private: &[u8],
    ) -> Result<ZoneKey, String> {
        let rng = SystemRandom::new();
        let signer = match algorithm {
            ALG_ECDSAP256SHA256 => {
                if public.len() != 64 {
                    return Err("ECDSA P-256 public key is not 64 bytes".into());
                }
                let mut point = Vec::with_capacity(65);
                point.push(4);
                point.extend_from_slice(&public);
                Signer::Ecdsa(
                    EcdsaKeyPair::from_private_key_and_public_key(
                        &ECDSA_P256_SHA256_FIXED_SIGNING,
                        private,
                        &point,
                        &rng,
                    )
                    .map_err(|e| format!("private key does not match the public key: {e}"))?,
                )
            }
            ALG_ED25519 => Signer::Ed25519(
                Ed25519KeyPair::from_seed_and_public_key(private, &public)
                    .map_err(|e| format!("private key does not match the public key: {e}"))?,
            ),
            a => {
                return Err(format!(
                    "algorithm {a} is not supported (13 ECDSAP256SHA256 and 15 ED25519 are)"
                ));
            }
        };
        let mut k = ZoneKey {
            flags,
            algorithm,
            public,
            tag: 0,
            signer,
            rng,
        };
        k.tag = key_tag(&k.dnskey_rdata());
        Ok(k)
    }

    /// A fresh key, and its raw private key to keep (the P-256 scalar or
    /// the Ed25519 seed).
    pub fn generate(algorithm: u8, flags: u16) -> Result<(ZoneKey, Vec<u8>), String> {
        let rng = SystemRandom::new();
        let failed = |e: ring::error::Unspecified| format!("generate a key: {e}");
        let (public, private) = match algorithm {
            ALG_ECDSAP256SHA256 => {
                let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                    .map_err(failed)?;
                let pair =
                    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref(), &rng)
                        .map_err(|e| format!("generate a key: {e}"))?;
                // The DNSKEY holds X||Y, without the uncompressed-point
                // prefix (RFC 6605 4).
                let public = pair.public_key().as_ref()[1..].to_vec();
                (public, pkcs8_private(doc.as_ref(), P256_PRIVATE)?)
            }
            ALG_ED25519 => {
                let doc = Ed25519KeyPair::generate_pkcs8(&rng).map_err(failed)?;
                let pair = Ed25519KeyPair::from_pkcs8(doc.as_ref())
                    .map_err(|e| format!("generate a key: {e}"))?;
                let public = pair.public_key().as_ref().to_vec();
                (public, pkcs8_private(doc.as_ref(), ED25519_SEED)?)
            }
            a => {
                return Err(format!(
                    "algorithm {a} is not supported (13 ECDSAP256SHA256 and 15 ED25519 are)"
                ));
            }
        };
        // Built again from the raw parts: what is kept is what signs.
        let key = ZoneKey::new(flags, algorithm, public, &private)?;
        Ok((key, private))
    }

    /// DNSKEY RDATA: flags, protocol 3, algorithm, public key.
    pub fn dnskey_rdata(&self) -> Vec<u8> {
        dnskey_rdata(self.flags, self.algorithm, &self.public)
    }

    /// The signature of `data`: r||s for ECDSA (RFC 6605 4), the plain
    /// signature for Ed25519.
    pub fn sign(&self, data: &[u8]) -> Result<Vec<u8>, String> {
        match &self.signer {
            Signer::Ecdsa(k) => k
                .sign(&self.rng, data)
                .map(|s| s.as_ref().to_vec())
                .map_err(|_| "ecdsa sign failed".into()),
            Signer::Ed25519(k) => Ok(k.sign(data).as_ref().to_vec()),
        }
    }
}

/// Where the raw private key sits in the PKCS#8 documents ring makes: the
/// DER bytes in front of it, and its length.
struct Pkcs8Field {
    before: &'static [u8],
    len: usize,
}

/// RFC 5915 ECPrivateKey in RFC 5208 PKCS#8, P-256: version 0, the
/// id-ecPublicKey and prime256v1 OIDs, then ECPrivateKey version 1 and the
/// 32-byte scalar.
const P256_PRIVATE: Pkcs8Field = Pkcs8Field {
    before: &[
        0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
        0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d, 0x30,
        0x6b, 0x02, 0x01, 0x01, 0x04, 0x20,
    ],
    len: 32,
};

/// RFC 8410 PKCS#8 v2, Ed25519: version 1, the id-Ed25519 OID, then the
/// 32-byte seed as an OCTET STRING in an OCTET STRING.
const ED25519_SEED: Pkcs8Field = Pkcs8Field {
    before: &[
        0x30, 0x51, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ],
    len: 32,
};

fn pkcs8_private(doc: &[u8], field: Pkcs8Field) -> Result<Vec<u8>, String> {
    match doc.strip_prefix(field.before) {
        Some(rest) if rest.len() >= field.len => Ok(rest[..field.len].to_vec()),
        _ => Err("generate a key: unexpected PKCS#8 layout".into()),
    }
}

/// DNSKEY RDATA of a key: flags, protocol 3, algorithm, public key.
pub fn dnskey_rdata(flags: u16, algorithm: u8, public: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(4 + public.len());
    b.extend_from_slice(&flags.to_be_bytes());
    b.push(3);
    b.push(algorithm);
    b.extend_from_slice(public);
    b
}

/// RFC 4034 Appendix B.
pub fn key_tag(rdata: &[u8]) -> u16 {
    let mut ac: u32 = 0;
    for (i, &b) in rdata.iter().enumerate() {
        ac += if i & 1 == 1 {
            b as u32
        } else {
            (b as u32) << 8
        };
    }
    ac += (ac >> 16) & 0xFFFF;
    (ac & 0xFFFF) as u16
}

/// The digest a DS record of `digest_type` (1 SHA-1, 2 SHA-256, 4 SHA-384)
/// holds for the key with DNSKEY RDATA `dnskey` at `owner` (canonical wire
/// form); `None` for another digest type.
pub fn ds_digest(owner: &[u8], dnskey: &[u8], digest_type: u8) -> Option<Vec<u8>> {
    let algorithm = match digest_type {
        1 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
        DIGEST_SHA256 => &digest::SHA256,
        4 => &digest::SHA384,
        _ => return None,
    };
    let mut h = digest::Context::new(algorithm);
    h.update(owner);
    h.update(dnskey);
    Some(h.finish().as_ref().to_vec())
}

/// The RDATA of the DS (or CDS) record with a SHA-256 digest for the key
/// with DNSKEY RDATA `dnskey` at `owner` (canonical wire form).
pub fn ds_rdata(owner: &[u8], dnskey: &[u8]) -> Vec<u8> {
    let digest = ds_digest(owner, dnskey, DIGEST_SHA256).expect("SHA-256");
    let mut b = Vec::with_capacity(4 + digest.len());
    b.extend_from_slice(&key_tag(dnskey).to_be_bytes());
    b.push(dnskey[3]);
    b.push(DIGEST_SHA256);
    b.extend_from_slice(&digest);
    b
}

/// One RRset to sign: canonical owner (lower case), its label count for the
/// RRSIG, type, TTL, and canonical RDATA of each record.
pub struct RrsetToSign<'a> {
    pub owner: &'a [u8],
    pub labels: u8,
    pub rtype: u16,
    pub ttl: u32,
    pub rdatas: &'a mut Vec<Vec<u8>>,
}

/// The RRSIG RDATA by `key` for the zone `signer` (lower-case wire name)
/// over `set`, valid from `inception` to `expiration` (Unix seconds, RFC
/// 1982 arithmetic). The records are put in canonical order and duplicates
/// dropped (RFC 4034 6.3).
pub fn rrsig(
    key: &ZoneKey,
    signer: &[u8],
    set: RrsetToSign<'_>,
    inception: u32,
    expiration: u32,
) -> Result<Vec<u8>, String> {
    let mut rdata = Vec::with_capacity(18 + signer.len() + 64);
    rdata.extend_from_slice(&set.rtype.to_be_bytes());
    rdata.push(key.algorithm);
    rdata.push(set.labels);
    rdata.extend_from_slice(&set.ttl.to_be_bytes());
    rdata.extend_from_slice(&expiration.to_be_bytes());
    rdata.extend_from_slice(&inception.to_be_bytes());
    rdata.extend_from_slice(&key.tag.to_be_bytes());
    rdata.extend_from_slice(signer);

    set.rdatas.sort();
    set.rdatas.dedup();
    let mut data = Vec::with_capacity(
        rdata.len()
            + set
                .rdatas
                .iter()
                .map(|r| set.owner.len() + 10 + r.len())
                .sum::<usize>(),
    );
    data.extend_from_slice(&rdata);
    for r in set.rdatas.iter() {
        data.extend_from_slice(set.owner);
        data.extend_from_slice(&set.rtype.to_be_bytes());
        data.extend_from_slice(&wire::CLASS_IN.to_be_bytes());
        data.extend_from_slice(&set.ttl.to_be_bytes());
        data.extend_from_slice(&(r.len() as u16).to_be_bytes());
        data.extend_from_slice(r);
    }
    rdata.extend_from_slice(&key.sign(&data)?);
    Ok(rdata)
}

/// The canonical (RFC 4034 6.2) RDATA of a record of type t: names of the
/// listed types lower case (they are stored uncompressed already).
pub fn canonical_rdata(t: u16, rd: &[u8], out: &mut Vec<u8>) {
    let start = out.len();
    out.extend_from_slice(rd);
    let lower = |out: &mut Vec<u8>, from: usize, len: usize| {
        out[start + from..start + from + len].make_ascii_lowercase()
    };
    match rdata::names(t) {
        Names::Opaque => {}
        Names::One { prefix, .. } => lower(out, prefix, rd.len() - prefix),
        Names::Soa => {
            let l1 = rdata::name_len(rd);
            let l2 = rdata::name_len(&rd[l1..]);
            lower(out, 0, l1 + l2);
        }
    }
}

/// The RRSIG Labels field for an owner: its labels, less a leading "*".
pub fn rrsig_labels(owner: &[u8]) -> u8 {
    let n = wire::count_labels(owner) as u8;
    if owner.len() >= 2 && owner[0] == 1 && owner[1] == b'*' {
        n - 1
    } else {
        n
    }
}

/// A black lie: the RDATA of an NSEC at qname
/// whose next name is \000.qname and whose bitmap lists the given types plus
/// NSEC and RRSIG. The next name is in lower case whatever case the query
/// used: NSEC RDATA is signed as it is (RFC 6840 5.1), so the same denial
/// asked in another case (resolvers randomise it) signs and caches the same.
pub fn nsec_black_lie(qname: &[u8], types: &mut Vec<u16>, out: &mut Vec<u8>) {
    types.push(rtype::NSEC);
    types.push(rtype::RRSIG);
    types.sort_unstable();
    types.dedup();
    let start = out.len();
    if qname.len() + 2 <= wire::MAX_NAME {
        out.extend_from_slice(&[1, 0]);
        out.extend_from_slice(qname);
    } else {
        // \000.qname would be longer than a name can be. qname itself as next
        // name still denies nothing but the types missing from the bitmap.
        out.extend_from_slice(qname);
    }
    // Length octets are at most 63, so only label bytes are A-Z.
    out[start..].make_ascii_lowercase();
    type_bitmap(types, out);
}

/// RFC 4034 4.1.2 type bitmap of sorted types.
pub fn type_bitmap(types: &[u16], out: &mut Vec<u8>) {
    let mut i = 0;
    while i < types.len() {
        let window = (types[i] >> 8) as u8;
        let mut bits = [0u8; 32];
        let mut len = 0;
        while i < types.len() && (types[i] >> 8) as u8 == window {
            let lo = (types[i] & 0xFF) as usize;
            bits[lo / 8] |= 0x80 >> (lo % 8);
            len = len.max(lo / 8 + 1);
            i += 1;
        }
        out.push(window);
        out.push(len as u8);
        out.extend_from_slice(&bits[..len]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{ECDSA_P256_SHA256_FIXED, ED25519, UnparsedPublicKey};

    #[test]
    fn bitmap() {
        let mut out = Vec::new();
        type_bitmap(
            &[rtype::A, rtype::MX, rtype::RRSIG, rtype::NSEC, rtype::CAA],
            &mut out,
        );
        // window 0: A(1) MX(15) RRSIG(46) NSEC(47); window 1: CAA(257)
        assert_eq!(out, vec![0, 6, 0x40, 0x01, 0, 0, 0, 0x03, 1, 1, 0x40]);
    }

    #[test]
    fn black_lie_next_name_lower_case() {
        let mut types = vec![rtype::A];
        let mut out = Vec::new();
        nsec_black_lie(b"\x03WwW\x07EXAMPLE\x00", &mut types, &mut out);
        // \000.www.example. and the bitmap A, RRSIG, NSEC.
        assert_eq!(
            out,
            b"\x01\x00\x03www\x07example\x00\x00\x06\x40\x00\x00\x00\x00\x03"
        );
    }

    #[test]
    fn generated_keys_sign() {
        for (alg, verifier, public_len) in [
            (
                ALG_ECDSAP256SHA256,
                &ECDSA_P256_SHA256_FIXED as &dyn ring::signature::VerificationAlgorithm,
                64,
            ),
            (ALG_ED25519, &ED25519, 32),
        ] {
            let (key, private) = ZoneKey::generate(alg, FLAGS_KSK).unwrap();
            assert_eq!(key.public.len(), public_len);
            assert_eq!(private.len(), 32);
            assert_eq!(key.tag, key_tag(&key.dnskey_rdata()));
            // The kept parts make the same key again.
            let again = ZoneKey::new(FLAGS_KSK, alg, key.public.clone(), &private).unwrap();
            assert_eq!(again.dnskey_rdata(), key.dnskey_rdata());
            let mut wrong = private.clone();
            wrong[0] ^= 1;
            assert!(ZoneKey::new(FLAGS_KSK, alg, key.public.clone(), &wrong).is_err());

            let sig = key.sign(b"data").unwrap();
            let mut public = key.public.clone();
            if alg == ALG_ECDSAP256SHA256 {
                public.insert(0, 4);
            }
            UnparsedPublicKey::new(verifier, &public)
                .verify(b"data", &sig)
                .unwrap();
        }
        assert!(ZoneKey::generate(8, FLAGS_ZSK).is_err());
    }

    #[test]
    fn ds_of_rfc_4509_example() {
        // RFC 4509 2.3: dskey.example.com. DNSKEY and its SHA-256 DS.
        use base64::Engine;
        let public = base64::engine::general_purpose::STANDARD
            .decode(
                "AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxeYCmZ\
                 DRD99WYwYqUSdjMmmAphXdvxegXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2wwjM9Xzc\
                 nOf+EPbtG9DMBmADjFDc2w/rljwvFw==",
            )
            .unwrap();
        let dnskey = dnskey_rdata(256, 5, &public);
        assert_eq!(key_tag(&dnskey), 60485);
        let owner = wire::Name::from_text("dskey.example.com.").unwrap();
        let ds = ds_rdata(owner.as_bytes(), &dnskey);
        let hex: String = ds[4..].iter().map(|b| format!("{b:02X}")).collect();
        assert_eq!(&ds[..4], &[0xEC, 0x45, 5, 2]);
        assert_eq!(
            hex,
            "D4B7D520E7BB5F0F67674A0CCEB1E3E0614B93C4F9E99B8383F6A1E4469DA50A"
        );
        assert_eq!(ds_digest(owner.as_bytes(), &dnskey, 3), None);
    }
}
