//! What a node remembers between runs, and the join token.

use serde::{Deserialize, Serialize};
use std::{io::Write, path::Path};

pub const DEFAULT_PATH: &str = "/var/lib/miggidns/state.json";

#[derive(Default, Serialize, Deserialize, Clone, Debug)]
pub struct State {
    #[serde(default)]
    pub node_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub management_url: String,
}

/// Reads the state file; a missing file is an empty state.
pub fn load(path: &Path) -> Result<State, String> {
    match std::fs::read(path) {
        Ok(data) => {
            serde_json::from_slice(&data).map_err(|e| format!("parse {}: {e}", path.display()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(State::default()),
        Err(e) => Err(format!("open {}: {e}", path.display())),
    }
}

pub fn save(path: &Path, s: &State) -> Result<(), String> {
    let mut data = serde_json::to_vec_pretty(s).map_err(|e| e.to_string())?;
    data.push(b'\n');
    write_file(path, &data)
}

/// Writes a file only its owner can read, atomically: after a crash the old
/// or the new content, never a mix.
pub fn write_file(path: &Path, data: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("mkdir {}: {e}", dir.display()))?;

    let mut rnd = [0u8; 8];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut rnd)
        .map_err(|_| "rng")?;
    let tmp = dir.join(format!(".state-{}", u64::from_le_bytes(rnd)));
    let result = (|| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(data)?;
        // On disk before the rename is, or a power loss can keep the rename
        // without the data.
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)?;
        std::fs::File::open(dir)?.sync_all()
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result.map_err(|e| format!("write {}: {e}", path.display()))
}

const TOKEN_PREFIX: &str = "mgd1_";

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct JoinToken {
    pub url: String,
    #[serde(rename = "ca")]
    pub ca_fingerprint: String,
    #[serde(rename = "key")]
    pub setup_key: String,
}

impl JoinToken {
    pub fn is_token(s: &str) -> bool {
        s.starts_with(TOKEN_PREFIX)
    }

    pub fn parse(s: &str) -> Result<JoinToken, String> {
        use base64::Engine;
        let rest = s
            .trim()
            .strip_prefix(TOKEN_PREFIX)
            .ok_or(format!("join token: missing {TOKEN_PREFIX} prefix"))?;
        let data = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(rest)
            .map_err(|e| format!("join token: {e}"))?;
        let t: JoinToken = serde_json::from_slice(&data).map_err(|e| format!("join token: {e}"))?;
        t.check()?;
        Ok(t)
    }

    pub fn check(&self) -> Result<(), String> {
        let ok = self
            .url
            .strip_prefix("https://")
            .is_some_and(|rest| !rest.is_empty() && !rest.starts_with('/'));
        if !ok {
            return Err(format!(
                "join token: url {:?} is not an https url",
                self.url
            ));
        }
        let fp = &self.ca_fingerprint;
        if fp.len() != 64 || !fp.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err("join token: ca fingerprint is not a hex sha-256".into());
        }
        if self.setup_key.is_empty() {
            return Err("join token: no setup key".into());
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn encode(&self) -> String {
        use base64::Engine;
        TOKEN_PREFIX.to_string()
            + &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(self).unwrap())
    }
}

/// SHA-256 of a DER certificate, hex (jointoken.Fingerprint).
pub fn fingerprint(der: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, der)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_roundtrip() {
        let t = JoinToken {
            url: "https://cp.example:50051".into(),
            ca_fingerprint: "ab".repeat(32),
            setup_key: "k".into(),
        };
        let s = t.encode();
        assert!(JoinToken::is_token(&s));
        assert_eq!(JoinToken::parse(&s).unwrap(), t);
        assert!(JoinToken::parse("mgd1_!!").is_err());
        let bad = JoinToken {
            url: "http://x".into(),
            ..t.clone()
        };
        assert!(JoinToken::parse(&bad.encode()).is_err());
    }

    #[test]
    fn state_file() {
        let dir = std::env::temp_dir().join(format!("miggidns-state-{}", std::process::id()));
        let p = dir.join("state.json");
        assert_eq!(load(&p).unwrap().node_id, "");
        save(
            &p,
            &State {
                node_id: "n1".into(),
                management_url: "https://x".into(),
            },
        )
        .unwrap();
        let s = load(&p).unwrap();
        assert_eq!(s.node_id, "n1");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Two-space indent, trailing newline.
        assert_eq!(
            std::fs::read_to_string(&p).unwrap(),
            "{\n  \"node_id\": \"n1\",\n  \"management_url\": \"https://x\"\n}\n"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
