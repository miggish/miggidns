//! Zone keys and online signing (RFC 4034). Keys come from the control
//! plane (a ZSK plus the apex RRsets its KSK signed, see Signing) or, for
//! zones it does not sign (a standalone node's), from BIND key files
//! (KeyStore).

use crate::{pb, wire::rtype};
pub use miggidns_dns::dnssec::{
    RrsetToSign, ZoneKey, canonical_rdata, nsec_black_lie, rrsig, rrsig_labels,
};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub const DNSKEY_TTL: u32 = 3600;
const INCEPTION_SKEW: u32 = 3600;
const VALIDITY: u32 = 14 * 24 * 3600;
/// A cached signature is replaced once less than a quarter of its validity
/// is left.
const REFRESH_LEFT: u32 = VALIDITY / 4;

/// An apex RRset the control plane signed with the zone's KSK: DNSKEY, CDS
/// or CDNSKEY. Served with the given RRSIGs; the node cannot sign it.
pub struct ApexSet {
    pub rtype: u16,
    pub rdatas: Vec<Box<[u8]>>,
    pub rrsigs: Vec<Box<[u8]>>,
}

/// What a zone with keys from the control plane is signed with.
pub struct Signing {
    /// Signs every RRset but the apex ones.
    pub zsk: ZoneKey,
    pub apex_ttl: u32,
    pub apex: Vec<ApexSet>,
}

impl Signing {
    /// Checks a key set from the control plane; None if it signs nothing
    /// (version 0 or no ZSK).
    pub fn from_proto(s: &pb::ZoneKeySet) -> Result<Option<Signing>, String> {
        let Some(k) = s.zsk.as_ref().filter(|_| s.version != 0) else {
            return Ok(None);
        };
        let alg = u8::try_from(k.algorithm).map_err(|_| format!("algorithm {}", k.algorithm))?;
        let flags = u16::try_from(k.flags).map_err(|_| format!("flags {}", k.flags))?;
        let zsk = ZoneKey::new(flags, alg, k.public_key.clone(), &k.private_key)?;
        let mut apex = Vec::with_capacity(s.apex.len());
        for a in &s.apex {
            let rtype = match u16::try_from(a.r#type) {
                Ok(t @ (rtype::DNSKEY | rtype::CDS | rtype::CDNSKEY)) => t,
                _ => return Err(format!("apex RRset of type {}", a.r#type)),
            };
            if apex.iter().any(|x: &ApexSet| x.rtype == rtype) {
                return Err(format!("apex RRset of type {rtype} twice"));
            }
            if a.rdatas.is_empty() || a.rrsigs.is_empty() {
                return Err(format!(
                    "apex RRset of type {rtype} without records or signatures"
                ));
            }
            // An RRSIG holds at least the fixed fields and the root.
            if let Some(sig) = a
                .rrsigs
                .iter()
                .find(|r| r.len() < 19 || u16::from_be_bytes([r[0], r[1]]) != rtype)
            {
                return Err(format!(
                    "apex RRset of type {rtype}: bad RRSIG ({} bytes)",
                    sig.len()
                ));
            }
            apex.push(ApexSet {
                rtype,
                rdatas: a
                    .rdatas
                    .iter()
                    .map(|r| r.clone().into_boxed_slice())
                    .collect(),
                rrsigs: a
                    .rrsigs
                    .iter()
                    .map(|r| r.clone().into_boxed_slice())
                    .collect(),
            });
        }
        let own = zsk.dnskey_rdata();
        match apex.iter().find(|a| a.rtype == rtype::DNSKEY) {
            Some(d) if d.rdatas.iter().any(|r| **r == *own) => {}
            _ => return Err("the DNSKEY RRset does not hold the ZSK".into()),
        }
        Ok(Some(Signing {
            zsk,
            apex_ttl: if s.apex_ttl == 0 {
                DNSKEY_TTL
            } else {
                s.apex_ttl
            },
            apex,
        }))
    }

    pub fn apex(&self, t: u16) -> Option<&ApexSet> {
        self.apex.iter().find(|a| a.rtype == t)
    }
}

pub enum KeyError {
    /// The zone has no key: it is served unsigned.
    NoKey,
    Failed(String),
}

/// Reads zone keys from <dir>/<zone>.key and <zone>.private. Keys are kept
/// once read; a missing key is looked for again after a minute.
pub struct KeyStore {
    dir: PathBuf,
    recheck: Duration,
    inner: Mutex<KeysInner>,
}

#[derive(Default)]
struct KeysInner {
    keys: HashMap<Box<str>, Arc<ZoneKey>>,
    missing: HashMap<Box<str>, Instant>,
}

impl KeyStore {
    pub fn new(dir: impl Into<PathBuf>) -> KeyStore {
        KeyStore {
            dir: dir.into(),
            recheck: Duration::from_secs(60),
            inner: Mutex::default(),
        }
    }

    #[cfg(test)]
    pub fn insert(&self, zone: &str, key: ZoneKey) {
        self.inner
            .lock()
            .unwrap()
            .keys
            .insert(zone.into(), Arc::new(key));
    }

    pub fn zone_key(&self, zone: &str) -> Result<Arc<ZoneKey>, KeyError> {
        let mut inner = self.inner.lock().unwrap();
        if let Some(k) = inner.keys.get(zone) {
            return Ok(k.clone());
        }
        if let Some(at) = inner.missing.get(zone)
            && at.elapsed() < self.recheck
        {
            return Err(KeyError::NoKey);
        }
        let pub_path = self.dir.join(format!("{zone}.key"));
        let pub_data = match std::fs::read_to_string(&pub_path) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                inner.missing.insert(zone.into(), Instant::now());
                return Err(KeyError::NoKey);
            }
            Err(e) => {
                return Err(KeyError::Failed(format!(
                    "dnssec: read public key for {zone}: {e}"
                )));
            }
        };
        let (flags, alg, public) = parse_dnskey(&pub_data)
            .map_err(|e| KeyError::Failed(format!("dnssec: parse public key for {zone}: {e}")))?;
        let priv_data = std::fs::read_to_string(self.dir.join(format!("{zone}.private")))
            .map_err(|e| KeyError::Failed(format!("dnssec: read private key for {zone}: {e}")))?;
        let private = parse_private(&priv_data, alg)
            .map_err(|e| KeyError::Failed(format!("dnssec: parse private key for {zone}: {e}")))?;
        let key = ZoneKey::new(flags, alg, public, &private)
            .map_err(|e| KeyError::Failed(format!("dnssec: key for {zone}: {e}")))?;
        let key = Arc::new(key);
        inner.keys.insert(zone.into(), key.clone());
        inner.missing.remove(zone);
        Ok(key)
    }
}

/// The DNSKEY RR of a BIND .key file: flags, algorithm, public key.
fn parse_dnskey(s: &str) -> Result<(u16, u8, Vec<u8>), String> {
    let mut toks = Vec::new();
    for line in s.lines() {
        let line = line.split(';').next().unwrap_or("");
        toks.extend(line.split_whitespace().filter(|t| *t != "(" && *t != ")"));
    }
    let at = toks
        .iter()
        .position(|t| t.eq_ignore_ascii_case("DNSKEY"))
        .ok_or("no DNSKEY RR")?;
    let f = toks.get(at + 1..).ok_or("short DNSKEY")?;
    if f.len() < 4 {
        return Err("short DNSKEY".into());
    }
    let flags: u16 = f[0].parse().map_err(|_| "bad flags")?;
    let alg: u8 = f[2].parse().map_err(|_| "bad algorithm")?;
    let b64: String = f[3..].concat();
    use base64::Engine;
    let public = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|e| format!("public key: {e}"))?;
    Ok((flags, alg, public))
}

/// The private key of a BIND .private file (Private-key-format v1.x).
fn parse_private(s: &str, alg: u8) -> Result<Vec<u8>, String> {
    let mut algorithm = None;
    let mut key = None;
    for line in s.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        match k.trim() {
            "Algorithm" => {
                algorithm = v
                    .split_whitespace()
                    .next()
                    .and_then(|a| a.parse::<u8>().ok())
            }
            "PrivateKey" => key = Some(v.trim().to_string()),
            _ => {}
        }
    }
    if algorithm != Some(alg) {
        return Err("algorithm does not match the public key".into());
    }
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(key.ok_or("no PrivateKey")?)
        .map_err(|e| format!("private key: {e}"))
}

/// A signature kept for an RRset: the full RRSIG RDATA.
pub struct CachedSig {
    pub rdata: Box<[u8]>,
    /// Unix time after which it is replaced.
    pub refresh_at: u64,
}

impl CachedSig {
    pub fn fresh(&self, now: u64) -> bool {
        now < self.refresh_at
    }
}

/// Signatures cached per zone at most in ContentSigs.
const MAX_CONTENT_SIGS: usize = 1024;

/// Signatures of RRsets that are put together per query but come out the
/// same again: ALIAS answers, the records a pool answers with, and NSEC
/// denials at names the zone holds. Keyed by content (see content_key), so
/// an RRset that changes gets a new signature. Without it every such
/// answer costs a signing operation.
#[derive(Default)]
pub struct ContentSigs(Mutex<HashMap<Box<[u8]>, Arc<CachedSig>>>);

impl ContentSigs {
    /// The signature for key if it is cached and fresh.
    pub fn get(&self, key: &[u8], now: u64) -> Option<Arc<CachedSig>> {
        let m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        m.get(key).filter(|s| s.fresh(now)).cloned()
    }

    /// Keeps sig for key. Full: the stale ones go, and if that frees
    /// nothing, all of them; the RRsets asked for again are signed again.
    pub fn put(&self, key: Box<[u8]>, sig: Arc<CachedSig>, now: u64) {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() >= MAX_CONTENT_SIGS && !m.contains_key(&key) {
            m.retain(|_, s| s.fresh(now));
            if m.len() >= MAX_CONTENT_SIGS {
                m.clear();
            }
        }
        m.insert(key, sig);
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// What a ContentSigs entry is keyed by: everything an RRSIG covers but
/// its times (the key, the RRset's owner, type and TTL, and its canonical
/// RDATAs, sorted and without duplicates). The signer is the zone the
/// cache belongs to.
pub fn content_key(key: &ZoneKey, set: &RrsetToSign<'_>) -> Box<[u8]> {
    let mut k = Vec::with_capacity(
        3 + set.owner.len() + 6 + set.rdatas.iter().map(|r| 2 + r.len()).sum::<usize>(),
    );
    k.push(key.algorithm);
    k.extend_from_slice(&key.tag.to_be_bytes());
    k.extend_from_slice(set.owner);
    k.extend_from_slice(&set.rtype.to_be_bytes());
    k.extend_from_slice(&set.ttl.to_be_bytes());
    for r in set.rdatas.iter() {
        k.extend_from_slice(&(r.len() as u16).to_be_bytes());
        k.extend_from_slice(r);
    }
    k.into_boxed_slice()
}

/// Signs set with key for the zone signer (lower-case wire name) at unix time
/// now; returns the RRSIG RDATA and when to refresh it.
pub fn sign(
    key: &ZoneKey,
    signer: &[u8],
    set: RrsetToSign<'_>,
    now: u64,
) -> Result<CachedSig, String> {
    let inception = (now as u32).wrapping_sub(INCEPTION_SKEW);
    let expiration = (now as u32).wrapping_add(VALIDITY);
    let rdata = rrsig(key, signer, set, inception, expiration)?;
    Ok(CachedSig {
        rdata: rdata.into_boxed_slice(),
        refresh_at: now + (VALIDITY - REFRESH_LEFT) as u64,
    })
}

/// A key set as the control plane sends it, with the golden fixture's key
/// as the ZSK and made-up KSK, CDS and signatures (0xAB bytes).
#[cfg(test)]
pub mod testkeys {
    use super::*;

    pub const FAKE_SIG: [u8; 64] = [0xAB; 64];

    pub fn keyset(zone: &str, version: u64) -> pb::ZoneKeySet {
        let (_, alg, public) =
            parse_dnskey(include_str!("../golden/testdata/keys/signed.test.key")).unwrap();
        let private = parse_private(
            include_str!("../golden/testdata/keys/signed.test.private"),
            alg,
        )
        .unwrap();
        let zsk = ZoneKey::new(256, alg, public.clone(), &private).unwrap();
        let mut ksk = vec![1, 1, 3, alg];
        ksk.extend_from_slice(&[7; 64]);
        let owner = crate::wire::Name::from_text(zone).unwrap();
        let sig = |t: u16| {
            let mut r = t.to_be_bytes().to_vec();
            r.extend_from_slice(&[alg, 2, 0, 0, 14, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34]);
            r.extend_from_slice(owner.to_lowercase().as_bytes());
            r.extend_from_slice(&FAKE_SIG);
            r
        };
        let mut cds = vec![0x12, 0x34, alg, 2];
        cds.extend_from_slice(&[9; 32]);
        pb::ZoneKeySet {
            zone: zone.into(),
            version,
            zsk: Some(pb::SigningKey {
                algorithm: alg as u32,
                flags: 256,
                public_key: public,
                private_key: private,
            }),
            apex_ttl: 3600,
            apex: vec![
                pb::ApexRRset {
                    r#type: rtype::DNSKEY as u32,
                    rdatas: vec![ksk, zsk.dnskey_rdata()],
                    rrsigs: vec![sig(rtype::DNSKEY)],
                },
                pb::ApexRRset {
                    r#type: rtype::CDS as u32,
                    rdatas: vec![cds],
                    rrsigs: vec![sig(rtype::CDS)],
                },
            ],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use miggidns_dns::dnssec::key_tag;

    #[test]
    fn signing_from_proto() {
        let s = Signing::from_proto(&testkeys::keyset("example.com", 5))
            .unwrap()
            .unwrap();
        assert_eq!(s.zsk.flags, 256);
        assert_eq!(s.apex(rtype::DNSKEY).unwrap().rdatas.len(), 2);
        assert!(s.apex(rtype::CDNSKEY).is_none());

        // Nothing to sign with.
        assert!(
            Signing::from_proto(&testkeys::keyset("example.com", 0))
                .unwrap()
                .is_none()
        );
        let mut k = testkeys::keyset("example.com", 5);
        k.zsk = None;
        assert!(Signing::from_proto(&k).unwrap().is_none());

        // Broken sets are refused.
        let mut k = testkeys::keyset("example.com", 5);
        k.zsk.as_mut().unwrap().private_key[0] ^= 1;
        assert!(Signing::from_proto(&k).is_err(), "private key not matching");
        let mut k = testkeys::keyset("example.com", 5);
        k.apex[0].rdatas.pop();
        assert!(Signing::from_proto(&k).is_err(), "ZSK missing from DNSKEY");
        let mut k = testkeys::keyset("example.com", 5);
        k.apex[1].r#type = rtype::A as u32;
        assert!(Signing::from_proto(&k).is_err(), "apex A");
        let mut k = testkeys::keyset("example.com", 5);
        k.apex[1].rrsigs.clear();
        assert!(Signing::from_proto(&k).is_err(), "unsigned CDS");
        let mut k = testkeys::keyset("example.com", 5);
        k.apex[1].rrsigs[0][1] = 48;
        assert!(
            Signing::from_proto(&k).is_err(),
            "RRSIG covering another type"
        );
    }

    #[test]
    fn keytag() {
        // RFC 6605 6.1, split over lines like a BIND .key file.
        let k = parse_dnskey("; This is a key-signing key, keyid 55648, for example.net.\nexample.net. 3600 IN DNSKEY 257 3 13 (\n GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edb\n krSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA== )").unwrap();
        assert_eq!(k.0, 257);
        assert_eq!(k.1, 13);
        assert_eq!(k.2.len(), 64);
        let mut rd = vec![1, 1, 3, 13];
        rd.extend_from_slice(&k.2);
        // RFC 6605 6.1: key tag 55648.
        assert_eq!(key_tag(&rd), 55648);
    }
}
