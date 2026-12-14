//! The node's mTLS identity: its key, the certificate the control plane
//! issued for it, and the control plane's CA.
//! Files: identity.pem (certificate + PKCS#8 key) and ca.pem.

use crate::{
    pb,
    state::{self, fingerprint},
};
use arc_swap::ArcSwap;
use rustls::{
    DigitallySignedStruct, SignatureScheme,
    client::{
        ResolvesClientCert,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::CryptoProvider,
    pki_types::{
        CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime, pem::PemObject,
    },
    sign::CertifiedKey,
};
use std::{path::Path, sync::Arc};
use x509_parser::prelude::*;

const IDENTITY_FILE: &str = "identity.pem";
const CA_FILE: &str = "ca.pem";
/// As the control plane's pki package names nodes.
const NODE_URI_PREFIX: &str = "spiffe://miggidns/node/";

pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub struct Identity {
    pub cert: Vec<u8>,
    /// PKCS#8 DER.
    pub key: Vec<u8>,
    pub ca: Vec<u8>,
    pub node_id: String,
    pub not_before: i64,
    pub not_after: i64,
    certified: Arc<CertifiedKey>,
}

/// A new P-256 node key (PKCS#8 DER). It never leaves the node.
pub fn new_key() -> Result<Vec<u8>, String> {
    let kp =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| e.to_string())?;
    Ok(kp.serialize_der())
}

/// A DER certificate request for key, with an empty subject.
pub fn csr(key: &[u8]) -> Result<Vec<u8>, String> {
    let kp = key_pair(key)?;
    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    let req = params.serialize_request(&kp).map_err(|e| e.to_string())?;
    Ok(req.der().to_vec())
}

fn key_pair(key: &[u8]) -> Result<rcgen::KeyPair, String> {
    let der = PrivatePkcs8KeyDer::from(key.to_vec());
    rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&der, &rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| format!("node key: {e}"))
}

impl Identity {
    /// Checks what the control plane issued for key: the certificate must be
    /// for key, chain to the CA it came with, and that CA must be the
    /// expected one, by fingerprint when registering or the CA already
    /// trusted when renewing.
    pub fn from_credentials(
        key: &[u8],
        c: Option<&pb::NodeCredentials>,
        fp: &str,
        trusted: Option<&[u8]>,
    ) -> Result<Identity, String> {
        if fp.is_empty() && trusted.is_none() {
            return Err("no CA fingerprint or trusted CA to check the issued CA against".into());
        }
        let c = c.ok_or("control plane issued no certificate")?;
        X509Certificate::from_der(&c.ca_certificate).map_err(|e| format!("issued ca: {e}"))?;
        if !fp.is_empty() && fingerprint(&c.ca_certificate) != fp {
            return Err("control plane sent a CA that does not match the join token".into());
        }
        if trusted.is_some_and(|t| t != c.ca_certificate.as_slice()) {
            return Err("control plane sent a different CA".into());
        }
        let (_, leaf) = X509Certificate::from_der(&c.certificate)
            .map_err(|e| format!("issued certificate: {e}"))?;
        let kp = key_pair(key)?;
        if leaf.public_key().subject_public_key.data.as_ref() != kp.public_key_raw() {
            return Err("issued certificate is not for this node's key".into());
        }
        let id = Identity::assemble(
            c.certificate.clone(),
            key.to_vec(),
            c.ca_certificate.clone(),
        )?;
        id.verify()
            .map_err(|e| format!("issued certificate: {e}"))?;
        Ok(id)
    }

    fn assemble(cert: Vec<u8>, key: Vec<u8>, ca: Vec<u8>) -> Result<Identity, String> {
        let (_, leaf) = X509Certificate::from_der(&cert).map_err(|e| e.to_string())?;
        let node_id = node_id(&leaf);
        let not_before = leaf.validity().not_before.timestamp();
        let not_after = leaf.validity().not_after.timestamp();
        let signing = provider()
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.clone())))
            .map_err(|e| format!("node key: {e}"))?;
        let certified = Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(cert.clone())],
            signing,
        ));
        Ok(Identity {
            cert,
            key,
            ca,
            node_id,
            not_before,
            not_after,
            certified,
        })
    }

    fn verify(&self) -> Result<(), String> {
        let (_, ca) = X509Certificate::from_der(&self.ca).map_err(|e| e.to_string())?;
        if !ca.is_ca() {
            return Err("ca certificate is not a CA".into());
        }
        verify_chain(&self.cert, &self.ca, webpki::KeyUsage::client_auth(), None)?;
        if self.node_id.is_empty() {
            return Err("certificate names no node".into());
        }
        Ok(())
    }

    /// Less than a third of the certificate's lifetime is left.
    pub fn needs_renewal(&self, now: i64) -> bool {
        self.not_after - now < (self.not_after - self.not_before) / 3
    }

    /// The identity stored in dir; None when there is none.
    pub fn load(dir: &Path) -> Result<Option<Identity>, String> {
        let pem = match std::fs::read(dir.join(IDENTITY_FILE)) {
            Ok(p) => p,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("open {}: {e}", dir.join(IDENTITY_FILE).display())),
        };
        let cert = CertificateDer::pem_slice_iter(&pem)
            .next()
            .ok_or(format!("{IDENTITY_FILE}: no certificate"))?
            .map_err(|e| format!("{IDENTITY_FILE}: {e}"))?;
        let key = match PrivateKeyDer::from_pem_slice(&pem)
            .map_err(|e| format!("{IDENTITY_FILE}: {e}"))?
        {
            PrivateKeyDer::Pkcs8(k) => k.secret_pkcs8_der().to_vec(),
            _ => return Err(format!("{IDENTITY_FILE}: not a PKCS#8 key")),
        };
        key_pair(&key).map_err(|_| format!("{IDENTITY_FILE}: not an ecdsa key"))?;
        let ca_pem = std::fs::read(dir.join(CA_FILE))
            .map_err(|e| format!("open {}: {e}", dir.join(CA_FILE).display()))?;
        let ca = CertificateDer::from_pem_slice(&ca_pem)
            .map_err(|_| format!("{CA_FILE}: no certificate"))?;
        X509Certificate::from_der(&ca).map_err(|e| format!("{CA_FILE}: {e}"))?;
        let id = Identity::assemble(cert.to_vec(), key, ca.to_vec())
            .map_err(|e| format!("{IDENTITY_FILE}: {e}"))?;
        if id.node_id.is_empty() {
            return Err(format!("{IDENTITY_FILE}: certificate names no node"));
        }
        Ok(Some(id))
    }

    /// Writes the identity to dir, readable only by its owner; the CA first,
    /// an identity file is only read together with it.
    pub fn save(&self, dir: &Path) -> Result<(), String> {
        state::write_file(&dir.join(CA_FILE), pem("CERTIFICATE", &self.ca).as_bytes())?;
        let mut id = pem("CERTIFICATE", &self.cert);
        id.push_str(&pem("PRIVATE KEY", &self.key));
        state::write_file(&dir.join(IDENTITY_FILE), id.as_bytes())
    }
}

fn pem(label: &str, der: &[u8]) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut s = format!("-----BEGIN {label}-----\n");
    for line in b64.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(line).unwrap());
        s.push('\n');
    }
    s.push_str(&format!("-----END {label}-----\n"));
    s
}

fn node_id(cert: &X509Certificate) -> String {
    let Ok(Some(san)) = cert.subject_alternative_name() else {
        return String::new();
    };
    for n in &san.value.general_names {
        if let GeneralName::URI(u) = n
            && let Some(id) = u.strip_prefix(NODE_URI_PREFIX)
            && let Some(id) = percent_decode(id)
        {
            return id;
        }
    }
    String::new()
}

/// url.PathUnescape.
fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Verifies that cert chains to ca for usage, and is for name if given.
fn verify_chain(
    cert: &[u8],
    ca: &[u8],
    usage: webpki::KeyUsage,
    name: Option<&ServerName>,
) -> Result<(), String> {
    let ca_der = CertificateDer::from(ca);
    let anchor = webpki::anchor_from_trusted_cert(&ca_der).map_err(|e| format!("ca: {e:?}"))?;
    let cert_der = CertificateDer::from(cert);
    let ee = webpki::EndEntityCert::try_from(&cert_der).map_err(|e| format!("{e:?}"))?;
    let algs = provider().signature_verification_algorithms.all;
    ee.verify_for_usage(algs, &[anchor], &[], UnixTime::now(), usage, None, None)
        .map_err(|e| format!("{e:?}"))?;
    if let Some(n) = name {
        ee.verify_is_valid_for_subject_name(n)
            .map_err(|e| format!("{e:?}"))?;
    }
    Ok(())
}

/// The identity a running node uses; a renewal swaps it, and new
/// connections present the new certificate.
pub struct Store {
    current: ArcSwap<Identity>,
}

impl Store {
    pub fn new(id: Identity) -> Arc<Store> {
        Arc::new(Store {
            current: ArcSwap::from_pointee(id),
        })
    }

    pub fn current(&self) -> Arc<Identity> {
        self.current.load_full()
    }

    pub fn replace(&self, id: Identity) {
        self.current.store(Arc::new(id));
    }

    /// TLS 1.3, trusting only the control plane's CA, presenting the
    /// current certificate.
    pub fn tls_config(self: &Arc<Store>) -> Result<rustls::ClientConfig, String> {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(self.current().ca.clone()))
            .map_err(|e| format!("ca: {e}"))?;
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_client_cert_resolver(Arc::new(Resolver(self.clone())));
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        Ok(cfg)
    }
}

#[derive(Debug)]
struct Resolver(Arc<Store>);

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Store")
    }
}

impl ResolvesClientCert for Resolver {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        Some(self.0.current().certified.clone())
    }
    fn has_certs(&self) -> bool {
        true
    }
}

/// For registering, before the node has a CA: the server is trusted if the
/// chain it presents includes the CA with the join token's fingerprint and
/// its certificate is valid under that CA.
pub fn pinned_tls_config(fp: &str) -> Result<rustls::ClientConfig, String> {
    let p = provider();
    let mut cfg = rustls::ClientConfig::builder_with_provider(p.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pinned {
            fp: fp.to_string(),
            provider: p,
        }))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(cfg)
}

#[derive(Debug)]
struct Pinned {
    fp: String,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        for ca in intermediates {
            let Ok((_, parsed)) = X509Certificate::from_der(ca) else {
                continue;
            };
            if !parsed.is_ca() || fingerprint(ca) != self.fp {
                continue;
            }
            return verify_chain(end_entity, ca, webpki::KeyUsage::server_auth(), Some(name))
                .map(|_| ServerCertVerified::assertion())
                .map_err(rustls::Error::General);
        }
        Err(rustls::Error::General(
            "server does not present the CA from the join token".into(),
        ))
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not used".into()))
    }

    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            msg,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A CA and a node certificate for key, as the control plane issues them.
    pub fn issue(key: &[u8], node: &str, days: i64) -> (Vec<u8>, Vec<u8>) {
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = rcgen::CertificateParams::default();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(ca_params, ca_key);

        let mut p = rcgen::CertificateParams::default();
        p.subject_alt_names = vec![rcgen::SanType::URI(
            rcgen::string::Ia5String::try_from(format!("{NODE_URI_PREFIX}{node}")).unwrap(),
        )];
        p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let now = ::time::OffsetDateTime::now_utc();
        p.not_before = now - ::time::Duration::minutes(1);
        p.not_after = now + ::time::Duration::days(days);
        let leaf = p.signed_by(&key_pair(key).unwrap(), &issuer).unwrap();
        (leaf.der().to_vec(), ca.der().to_vec())
    }

    #[test]
    fn credentials_roundtrip() {
        let key = new_key().unwrap();
        assert!(!csr(&key).unwrap().is_empty());
        let (cert, ca) = issue(&key, "node%2F1", 400);
        let creds = pb::NodeCredentials {
            certificate: cert.clone(),
            ca_certificate: ca.clone(),
            management_url: String::new(),
        };
        let fp = fingerprint(&ca);
        let id = Identity::from_credentials(&key, Some(&creds), &fp, None).unwrap();
        assert_eq!(id.node_id, "node/1");
        assert!(Identity::from_credentials(&key, Some(&creds), &"00".repeat(32), None).is_err());
        assert!(Identity::from_credentials(&new_key().unwrap(), Some(&creds), &fp, None).is_err());
        assert!(Identity::from_credentials(&key, Some(&creds), "", Some(&cert)).is_err());

        let dir = std::env::temp_dir().join(format!("miggidns-id-{}", std::process::id()));
        id.save(&dir).unwrap();
        let back = Identity::load(&dir).unwrap().unwrap();
        assert_eq!(back.cert, cert);
        assert_eq!(back.key, key);
        assert_eq!(back.node_id, "node/1");
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(Identity::load(&dir).unwrap().is_none());
    }
}
