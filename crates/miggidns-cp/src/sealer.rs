//! Private DNSSEC keys are sealed at rest with AES-256-GCM. The master key
//! lives in a file next to the node CA, never in the database: a copy of
//! the database alone does not give the keys away.
//!
//! A sealed key is the 12-byte nonce, then the ciphertext and its tag; the
//! zone and key id are the associated data, so a sealed key copied to
//! another row does not open there.

use std::{
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
};

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};

/// The size of the master key: AES-256.
const MASTER_KEY_SIZE: usize = 32;

/// Seals and opens private zone keys.
pub struct Sealer {
    key: LessSafeKey,
}

#[derive(Debug, thiserror::Error)]
pub enum SealerError {
    #[error("master key file not found: {0}")]
    NoMasterKey(String),
    #[error("master key is {0} bytes, want 32")]
    Size(usize),
    #[error("{path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
}

impl Sealer {
    /// Reads the master key from `path`. With `create`, a missing file is
    /// made with a new key (0600; its directory 0700 if new), never
    /// replacing one that appeared meanwhile.
    pub fn load(path: &Path, create: bool) -> Result<Sealer, SealerError> {
        let io = |source| SealerError::Io {
            path: path.display().to_string(),
            source,
        };
        match std::fs::read(path) {
            Ok(key) => Sealer::new(&key),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if !create {
                    return Err(SealerError::NoMasterKey(path.display().to_string()));
                }
                let key: [u8; MASTER_KEY_SIZE] = crate::ids::random_bytes();
                if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
                    std::fs::DirBuilder::new()
                        .recursive(true)
                        .mode(0o700)
                        .create(dir)
                        .map_err(io)?;
                }
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)
                    .map_err(io)?;
                f.write_all(&key).map_err(io)?;
                f.sync_all().map_err(io)?;
                Sealer::new(&key)
            }
            Err(e) => Err(io(e)),
        }
    }

    /// Uses `key` (32 bytes) as the master key.
    pub fn new(key: &[u8]) -> Result<Sealer, SealerError> {
        let unbound =
            UnboundKey::new(&AES_256_GCM, key).map_err(|_| SealerError::Size(key.len()))?;
        Ok(Sealer {
            key: LessSafeKey::new(unbound),
        })
    }

    /// `plaintext` encrypted and bound to `context` (the zone and key id),
    /// the nonce first.
    pub fn seal(&self, plaintext: &[u8], context: &str) -> Vec<u8> {
        let nonce: [u8; NONCE_LEN] = crate::ids::random_bytes();
        let mut out = Vec::with_capacity(NONCE_LEN + plaintext.len() + AES_256_GCM.tag_len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(plaintext);
        let mut body = out.split_off(NONCE_LEN);
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(context.as_bytes()),
                &mut body,
            )
            .expect("AES-GCM seals any key-sized input");
        out.extend_from_slice(&body);
        out
    }

    /// What [`Sealer::seal`] sealed for the same context.
    pub fn open(&self, sealed: &[u8], context: &str) -> Result<Vec<u8>, String> {
        if sealed.len() < NONCE_LEN + AES_256_GCM.tag_len() {
            return Err("sealed key is too short".into());
        }
        let (nonce, body) = sealed.split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce).expect("12 bytes");
        let mut body = body.to_vec();
        let plain = self
            .key
            .open_in_place(nonce, Aad::from(context.as_bytes()), &mut body)
            .map_err(|_| "cannot open sealed key: wrong master key or damaged data".to_string())?;
        Ok(plain.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counting(from: u8, n: usize) -> Vec<u8> {
        (0..n).map(|i| from + i as u8).collect()
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn opens_what_earlier_versions_sealed() {
        // Master key 00..1f, nonce a0..ab, key 40..5f, context "zone1/key1",
        // as earlier versions stored it.
        let sealed = unhex(
            "a0a1a2a3a4a5a6a7a8a9aaaba6593e6e018e44f82a2ccd984b378e9120fd0b43c6e2143bc4577cdd23f62b5e61021f13cc9095f644987e2c3a4e7f82",
        );
        let s = Sealer::new(&counting(0, 32)).unwrap();
        assert_eq!(s.open(&sealed, "zone1/key1").unwrap(), counting(0x40, 32));
        assert!(s.open(&sealed, "zone1/key2").is_err(), "other context");
        assert!(
            Sealer::new(&[1; 32])
                .unwrap()
                .open(&sealed, "zone1/key1")
                .is_err(),
            "other master key"
        );
        assert!(s.open(&sealed[..20], "zone1/key1").is_err());
    }

    #[test]
    fn seal_and_open() {
        let s = Sealer::new(&[7; 32]).unwrap();
        let a = s.seal(b"secret", "z/k");
        let b = s.seal(b"secret", "z/k");
        assert_ne!(a, b, "a fresh nonce each time");
        assert_eq!(a.len(), 12 + 6 + 16);
        assert_eq!(s.open(&a, "z/k").unwrap(), b"secret");
        assert!(matches!(Sealer::new(&[0; 16]), Err(SealerError::Size(16))));
    }

    #[test]
    fn master_key_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pki/zone-keys.key");
        assert!(matches!(
            Sealer::load(&path, false),
            Err(SealerError::NoMasterKey(_))
        ));
        let s = Sealer::load(&path, true).unwrap();
        let sealed = s.seal(b"k", "c");
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // Read, not replaced.
        let again = Sealer::load(&path, true).unwrap();
        assert_eq!(again.open(&sealed, "c").unwrap(), b"k");
        std::fs::write(&path, [1; 5]).unwrap();
        assert!(matches!(
            Sealer::load(&path, false),
            Err(SealerError::Size(5))
        ));
    }
}
