//! The control plane's private certificate authority. It issues the client
//! certificates nodes authenticate with and the server certificate of the
//! mTLS gRPC endpoint.
//!
//! The files: `ca.pem` (the CA certificate) and `ca-key.pem` (its P-256
//! key, PKCS#8), the same as in earlier versions. Losing them locks out every
//! node, so a directory with only one of the two is refused, never replaced.

use std::{
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PublicKeyData, SerialNumber,
};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::{
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, pem::PemObject};
use time::{Duration, OffsetDateTime};

const CA_CERT_FILE: &str = "ca.pem";
const CA_KEY_FILE: &str = "ca-key.pem";
const CA_COMMON_NAME: &str = "miggidns CA";
const SERVER_COMMON_NAME: &str = "miggidns control plane";

/// How long the CA is valid.
const CA_LIFETIME: Duration = Duration::days(20 * 365);
/// The server certificate lives in memory only and is made again when a
/// third of this is left; nodes trust the CA, not this certificate.
const SERVER_CERT_LIFETIME: Duration = Duration::days(30);
/// Tolerates clocks that are a little behind.
const BACKDATE: Duration = Duration::minutes(5);

#[derive(Debug, thiserror::Error)]
pub enum PkiError {
    #[error("pki: {}: {source}", path.display())]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error(
        "pki: only one of {} and {} exists; restore the other from backup",
        cert.display(),
        key.display()
    )]
    HalfThere { cert: PathBuf, key: PathBuf },
    #[error("pki: load ca: {0}")]
    Load(String),
    #[error("pki: {0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("pki: {0}")]
    Rustls(#[from] rustls::Error),
}

/// The CA, cheap to clone.
#[derive(Clone)]
pub struct Ca(Arc<Inner>);

struct Inner {
    issuer: Issuer<'static, KeyPair>,
    cert: CertificateDer<'static>,
}

impl Ca {
    /// Loads the CA from `dir`, making a new one there on first start.
    pub fn load_or_create(dir: &Path) -> Result<Ca, PkiError> {
        let (cert_path, key_path) = (dir.join(CA_CERT_FILE), dir.join(CA_KEY_FILE));
        match (read_optional(&cert_path)?, read_optional(&key_path)?) {
            (Some(cert), Some(key)) => Ca::parse(&cert, &key),
            (None, None) => Ca::create(dir),
            _ => Err(PkiError::HalfThere {
                cert: cert_path,
                key: key_path,
            }),
        }
    }

    fn parse(cert_pem: &str, key_pem: &str) -> Result<Ca, PkiError> {
        let key = KeyPair::from_pem(key_pem).map_err(|e| PkiError::Load(e.to_string()))?;
        let cert = CertificateDer::from_pem_slice(cert_pem.as_bytes())
            .map_err(|e| PkiError::Load(e.to_string()))?;
        let (_, parsed) = x509_parser::parse_x509_certificate(&cert)
            .map_err(|e| PkiError::Load(e.to_string()))?;
        if !parsed.is_ca() {
            return Err(PkiError::Load("the ca certificate is not a CA".into()));
        }
        if parsed.public_key().raw != key.subject_public_key_info().as_slice() {
            return Err(PkiError::Load(
                "private key does not match public key".into(),
            ));
        }
        let issuer = Issuer::from_ca_cert_der(&cert, key)?;
        Ok(Ca(Arc::new(Inner { issuer, cert })))
    }

    fn create(dir: &Path) -> Result<Ca, PkiError> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let now = OffsetDateTime::now_utc();
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, CA_COMMON_NAME);
        params.serial_number = Some(random_serial());
        params.not_before = now - BACKDATE;
        params.not_after = now + CA_LIFETIME;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let cert = params.self_signed(&key)?;

        create_dir(dir)?;
        // Key first: a crash in between leaves a lone key, which
        // load_or_create refuses, rather than a certificate whose key is lost.
        write_file(
            &dir.join(CA_KEY_FILE),
            key.serialize_pem().as_bytes(),
            0o600,
        )?;
        write_file(&dir.join(CA_CERT_FILE), cert.pem().as_bytes(), 0o644)?;
        tracing::info!(dir = %dir.display(), "made a new node CA; back it up");

        Ok(Ca(Arc::new(Inner {
            issuer: Issuer::new(params, key),
            cert: cert.der().clone(),
        })))
    }

    /// The CA certificate (DER): nodes trust it for the server, the server
    /// trusts it for nodes.
    pub fn certificate(&self) -> &CertificateDer<'static> {
        &self.0.cert
    }

    /// The CA in join tokens: lower-case hex SHA-256 of its certificate.
    pub fn fingerprint(&self) -> String {
        let sum = ring::digest::digest(&ring::digest::SHA256, &self.0.cert);
        sum.as_ref().iter().map(|b| format!("{b:02x}")).collect()
    }

    /// A client certificate for `node` to the key in the DER CSR. Only the
    /// key is taken from the request (P-256, P-384 or Ed25519, its signature
    /// checked); the identity is the control plane's: CN and the URI
    /// `spiffe://miggidns/node/<id>`, valid for [`NODE_CERT_LIFETIME`].
    pub fn sign_node(&self, csr: &[u8], node: &str) -> Result<NodeCert, String> {
        let csr = rcgen::CertificateSigningRequestParams::from_der(&csr.to_vec().into())
            .map_err(|e| format!("parse csr: {e}"))?;
        let alg = csr.public_key.algorithm();
        if alg != &rcgen::PKCS_ECDSA_P256_SHA256
            && alg != &rcgen::PKCS_ECDSA_P384_SHA384
            && alg != &rcgen::PKCS_ED25519
        {
            return Err("csr: unsupported key type".into());
        }
        let now = OffsetDateTime::now_utc();
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, node);
        let uri = format!("{NODE_URI_PREFIX}{}", path_escape(node));
        params.subject_alt_names = vec![rcgen::SanType::URI(
            rcgen::string::Ia5String::try_from(uri).map_err(|e| e.to_string())?,
        )];
        params.serial_number = Some(random_serial());
        params.not_before = now - BACKDATE;
        params.not_after = now + NODE_CERT_LIFETIME;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let cert = params
            .signed_by(&csr.public_key, &self.0.issuer)
            .map_err(|e| e.to_string())?;
        let der = cert.der().to_vec();
        let serial = serial_hex(&der).ok_or("signed certificate does not parse")?;
        Ok(NodeCert { der, serial })
    }

    /// Server certificates for `hosts`, the names and addresses nodes dial,
    /// made as they are needed.
    pub fn server_cert_resolver(&self, hosts: Vec<String>) -> ServerCertResolver {
        ServerCertResolver {
            ca: self.clone(),
            hosts,
            current: Mutex::new(None),
        }
    }

    fn issue_server_cert(&self, hosts: &[String]) -> Result<ServerCert, PkiError> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let now = OffsetDateTime::now_utc();
        // Names that parse as addresses become IP SANs, the rest DNS names.
        let mut params = CertificateParams::new(hosts.to_vec())?;
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, SERVER_COMMON_NAME);
        params.serial_number = Some(random_serial());
        params.not_before = now - BACKDATE;
        params.not_after = now + SERVER_CERT_LIFETIME;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf = params.signed_by(&key, &self.0.issuer)?;

        let signing_key = rustls::crypto::ring::sign::any_supported_type(&PrivateKeyDer::Pkcs8(
            PrivatePkcs8KeyDer::from(key.serialize_der()),
        ))?;
        // The CA goes along with the leaf: a node registering for the first
        // time does not have it yet and pins it by fingerprint.
        let chain = vec![leaf.der().clone(), self.0.cert.clone()];
        Ok(ServerCert {
            key: Arc::new(CertifiedKey::new(chain, signing_key)),
            not_after: params.not_after,
        })
    }
}

/// A node certificate just signed.
pub struct NodeCert {
    pub der: Vec<u8>,
    /// As nodes.cert_serial stores it ([`serial_hex`]).
    pub serial: String,
}

/// How long a node certificate is valid. Nodes renew well before; one that
/// stays offline longer has to register again.
pub const NODE_CERT_LIFETIME: Duration = Duration::days(90);
const NODE_URI_PREFIX: &str = "spiffe://miggidns/node/";

/// The node a certificate signed by [`Ca::sign_node`] belongs to.
pub fn node_of(der: &[u8]) -> Option<String> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    let san = cert.subject_alternative_name().ok()??;
    san.value.general_names.iter().find_map(|name| match name {
        x509_parser::extensions::GeneralName::URI(uri) => uri
            .strip_prefix(NODE_URI_PREFIX)
            .filter(|id| !id.is_empty())
            .and_then(path_unescape),
        _ => None,
    })
}

/// A certificate's serial as nodes.cert_serial stores it: lower-case hex
/// without leading zeros.
pub fn serial_hex(der: &[u8]) -> Option<String> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    Some(cert.tbs_certificate.serial.to_str_radix(16))
}

/// A node id as a URI path segment: xids need no escaping, anything else is
/// percent-encoded.
fn path_escape(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

fn path_unescape(s: &str) -> Option<String> {
    let mut out = Vec::with_capacity(s.len());
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let hex = [bytes.next()?, bytes.next()?];
            out.push(u8::from_str_radix(std::str::from_utf8(&hex).ok()?, 16).ok()?);
        } else {
            out.push(b);
        }
    }
    String::from_utf8(out).ok()
}

struct ServerCert {
    key: Arc<CertifiedKey>,
    not_after: OffsetDateTime,
}

/// The gRPC endpoint's certificate for rustls, made again before it runs
/// out.
pub struct ServerCertResolver {
    ca: Ca,
    hosts: Vec<String>,
    current: Mutex<Option<ServerCert>>,
}

impl std::fmt::Debug for ServerCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerCertResolver")
            .field("hosts", &self.hosts)
            .finish_non_exhaustive()
    }
}

impl ServerCertResolver {
    /// The current certificate, a new one when a third of its life is left.
    pub fn get(&self) -> Result<Arc<CertifiedKey>, PkiError> {
        let mut current = self.current.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cert) = current.as_ref()
            && cert.not_after - OffsetDateTime::now_utc() > SERVER_CERT_LIFETIME / 3
        {
            return Ok(cert.key.clone());
        }
        let cert = self.ca.issue_server_cert(&self.hosts)?;
        let key = cert.key.clone();
        *current = Some(cert);
        Ok(key)
    }
}

impl ResolvesServerCert for ServerCertResolver {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        match self.get() {
            Ok(key) => Some(key),
            Err(e) => {
                tracing::error!("gRPC server certificate: {e}");
                None
            }
        }
    }
}

/// A positive serial of 127 bits whose first byte is not 0 (DER takes no
/// leading zero byte; strict parsers refuse one).
fn random_serial() -> SerialNumber {
    let mut bytes = [0u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .expect("system random numbers");
    bytes[0] = (bytes[0] & 0x7f) | 0x40;
    SerialNumber::from_slice(&bytes)
}

fn read_optional(path: &Path) -> Result<Option<String>, PkiError> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(PkiError::Io {
            path: path.to_owned(),
            source,
        }),
    }
}

fn create_dir(dir: &Path) -> Result<(), PkiError> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|source| PkiError::Io {
            path: dir.to_owned(),
            source,
        })
}

/// Writes `path` through a temporary file in the same directory, so that it
/// is either there whole or not at all.
fn write_file(path: &Path, data: &[u8], mode: u32) -> Result<(), PkiError> {
    use std::os::unix::fs::OpenOptionsExt;
    let io = |source| PkiError::Io {
        path: path.to_owned(),
        source,
    };
    let tmp = path.with_extension("tmp");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(&tmp)
        .map_err(io)?;
    file.write_all(data).map_err(io)?;
    file.sync_all().map_err(io)?;
    drop(file);
    std::fs::rename(&tmp, path).map_err(io)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn created_once_then_loaded() {
        let dir = tempfile::tempdir().unwrap();
        let pki = dir.path().join("pki");
        let made = Ca::load_or_create(&pki).unwrap();
        let loaded = Ca::load_or_create(&pki).unwrap();
        assert_eq!(made.certificate(), loaded.certificate());

        use std::os::unix::fs::PermissionsExt;
        let mode = |f: &str| std::fs::metadata(pki.join(f)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(CA_KEY_FILE), 0o600);
        assert_eq!(mode(CA_CERT_FILE), 0o644);
        assert_eq!(mode("."), 0o700);

        let key = std::fs::read_to_string(pki.join(CA_KEY_FILE)).unwrap();
        assert!(
            key.starts_with("-----BEGIN PRIVATE KEY-----"),
            "PKCS#8: {key}"
        );
        let (_, cert) = x509_parser::parse_x509_certificate(made.certificate()).unwrap();
        assert!(cert.is_ca());
        assert_eq!(cert.subject().to_string(), format!("CN={CA_COMMON_NAME}"));
        let bc = cert.basic_constraints().unwrap().unwrap().value;
        assert_eq!(bc.path_len_constraint, Some(0));
    }

    #[test]
    fn half_a_ca_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        Ca::load_or_create(dir.path()).unwrap();
        std::fs::remove_file(dir.path().join(CA_CERT_FILE)).unwrap();
        let err = Ca::load_or_create(dir.path()).err().unwrap();
        assert!(matches!(err, PkiError::HalfThere { .. }), "{err}");
        assert!(!dir.path().join(CA_CERT_FILE).exists(), "nothing replaced");
    }

    #[test]
    fn key_of_another_ca_is_refused() {
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        Ca::load_or_create(a.path()).unwrap();
        Ca::load_or_create(b.path()).unwrap();
        std::fs::copy(b.path().join(CA_KEY_FILE), a.path().join(CA_KEY_FILE)).unwrap();
        let err = Ca::load_or_create(a.path()).err().unwrap().to_string();
        assert!(err.contains("does not match"), "{err}");
    }

    #[test]
    fn server_cert_for_hosts_chained_to_the_ca() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::load_or_create(dir.path()).unwrap();
        let resolver = ca.server_cert_resolver(vec!["cp.example".into(), "127.0.0.1".into()]);
        let key = resolver.get().unwrap();
        assert!(Arc::ptr_eq(&key, &resolver.get().unwrap()), "reused");
        assert_eq!(key.cert.len(), 2);
        assert_eq!(&key.cert[1], ca.certificate());

        let (_, leaf) = x509_parser::parse_x509_certificate(&key.cert[0]).unwrap();
        assert_eq!(leaf.issuer().to_string(), format!("CN={CA_COMMON_NAME}"));
        let sans = format!(
            "{:?}",
            leaf.subject_alternative_name().unwrap().unwrap().value
        );
        assert!(
            sans.contains(r#"DNSName("cp.example")"#) && sans.contains("IPAddress([127, 0, 0, 1])"),
            "{sans}"
        );
        let (_, ca_cert) = x509_parser::parse_x509_certificate(ca.certificate()).unwrap();
        leaf.verify_signature(Some(ca_cert.public_key())).unwrap();
    }
}

#[cfg(test)]
mod node_tests {
    use super::*;

    #[test]
    fn signs_a_node_certificate_for_the_csr_key() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::load_or_create(dir.path()).unwrap();
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, "claims to be someone");
        let csr = params.serialize_request(&key).unwrap();

        let node = "9m0000000000000000g0";
        let cert = ca.sign_node(csr.der(), node).unwrap();
        assert_eq!(node_of(&cert.der).as_deref(), Some(node));
        assert_eq!(serial_hex(&cert.der).as_deref(), Some(cert.serial.as_str()));
        assert!(!cert.serial.starts_with('0'), "{}", cert.serial);

        let (_, parsed) = x509_parser::parse_x509_certificate(&cert.der).unwrap();
        assert_eq!(
            parsed.subject().to_string(),
            format!("CN={node}"),
            "the CSR's name is dropped"
        );
        assert_eq!(
            parsed.public_key().raw,
            key.subject_public_key_info().as_slice()
        );
        let eku = parsed.extended_key_usage().unwrap().unwrap().value;
        assert!(eku.client_auth && !eku.server_auth);
        let days = (parsed.validity().not_after.timestamp()
            - parsed.validity().not_before.timestamp())
            / 86400;
        assert_eq!(days, 90);
        let (_, ca_cert) = x509_parser::parse_x509_certificate(ca.certificate()).unwrap();
        parsed.verify_signature(Some(ca_cert.public_key())).unwrap();
        assert_eq!(ca.fingerprint().len(), 64);

        // A CSR that is not one, or whose signature does not hold.
        assert!(ca.sign_node(b"nonsense", node).is_err());
        let mut bad = csr.der().to_vec();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(ca.sign_node(&bad, node).is_err());
    }

    #[test]
    fn escaped_node_ids() {
        assert_eq!(path_escape("a b/c"), "a%20b%2Fc");
        assert_eq!(path_unescape("a%20b%2Fc").as_deref(), Some("a b/c"));
    }
}
