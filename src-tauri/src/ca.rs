//! Certificate authority: generates/loads the Belchy root CA and mints leaf
//! certificates per host on the fly for HTTPS interception.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use base64::Engine as _;
use parking_lot::Mutex;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SerialNumber,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use sha1::Sha1;
use sha2::{Digest, Sha256};

pub const CA_NAME: &str = "Belchy Proxy CA";
pub const CERT_FILE: &str = "belchy-ca.pem";
pub const KEY_FILE: &str = "belchy-ca.key";
pub const DER_FILE: &str = "belchy-ca.cer";

pub struct CertAuthority {
    pub cert_pem: String,
    pub cert_der: Vec<u8>,
    issuer: Certificate,
    issuer_key: KeyPair,
    leaf_key: KeyPair,
    leaf_key_der: Vec<u8>,
    cache: Mutex<HashMap<String, Arc<ServerConfig>>>,
}

fn random_serial() -> SerialNumber {
    static CTR: AtomicU64 = AtomicU64::new(0);
    let mut h = Sha256::new();
    h.update(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
            .to_le_bytes(),
    );
    h.update(CTR.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    h.update(std::process::id().to_le_bytes());
    let d = h.finalize();
    let mut b = d[..16].to_vec();
    b[0] = (b[0] & 0x7f) | 0x40; // positive, minimal DER encoding
    SerialNumber::from(b)
}

fn ca_params() -> Result<CertificateParams> {
    let mut p = CertificateParams::new(Vec::<String>::new())?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, CA_NAME);
    dn.push(DnType::OrganizationName, "Belchy");
    dn.push(DnType::OrganizationalUnitName, "Belchy Intercepting Proxy");
    p.distinguished_name = dn;
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let now = time::OffsetDateTime::now_utc();
    p.not_before = now - time::Duration::days(2);
    p.not_after = now + time::Duration::days(3650);
    p.serial_number = Some(random_serial());
    Ok(p)
}

fn pem_to_der(pem: &str) -> Result<Vec<u8>> {
    let b64: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .map(|l| l.trim())
        .collect();
    Ok(base64::engine::general_purpose::STANDARD.decode(b64)?)
}

impl CertAuthority {
    pub fn load_or_create(dir: &Path) -> Result<Self> {
        let (cp, kp) = (dir.join(CERT_FILE), dir.join(KEY_FILE));
        if cp.exists() && kp.exists() {
            match Self::load(dir) {
                Ok(ca) => return Ok(ca),
                Err(e) => eprintln!("could not load CA ({e:#}); generating a new one"),
            }
        }
        Self::create(dir)
    }

    /// Generates a brand new CA and writes it to `dir` (PEM cert, PEM key, DER cert).
    pub fn create(dir: &Path) -> Result<Self> {
        let key = KeyPair::generate()?;
        let cert = ca_params()?.self_signed(&key)?;
        let cert_pem = cert.pem();
        let cert_der = cert.der().to_vec();
        fs::create_dir_all(dir)?;
        fs::write(dir.join(CERT_FILE), &cert_pem)?;
        fs::write(dir.join(KEY_FILE), key.serialize_pem())?;
        fs::write(dir.join(DER_FILE), &cert_der)?;
        Self::build(cert_pem, cert_der, cert, key)
    }

    fn load(dir: &Path) -> Result<Self> {
        let cert_pem = fs::read_to_string(dir.join(CERT_FILE))?;
        let key_pem = fs::read_to_string(dir.join(KEY_FILE))?;
        let key = KeyPair::from_pem(&key_pem).context("invalid CA key")?;
        let cert_der = pem_to_der(&cert_pem).context("invalid CA certificate")?;
        // Re-create an issuer with the same subject + key. Leaf certs only need
        // the issuer DN and key identifier, which are derived deterministically.
        let issuer = ca_params()?.self_signed(&key)?;
        let _ = fs::write(dir.join(DER_FILE), &cert_der);
        Self::build(cert_pem, cert_der, issuer, key)
    }

    fn build(cert_pem: String, cert_der: Vec<u8>, issuer: Certificate, issuer_key: KeyPair) -> Result<Self> {
        let leaf_key = KeyPair::generate()?;
        let leaf_key_der = leaf_key.serialize_der();
        Ok(Self {
            cert_pem,
            cert_der,
            issuer,
            issuer_key,
            leaf_key,
            leaf_key_der,
            cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn fingerprint(&self) -> String {
        Sha256::digest(&self.cert_der)
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    }

    pub fn sha1_hex(&self) -> String {
        Sha1::digest(&self.cert_der).iter().map(|b| format!("{b:02x}")).collect()
    }

    /// TLS server config presenting a certificate for `host`, signed by our CA. With `h2` the
    /// browser may pick HTTP/2 (ALPN), else it is offered HTTP/1.1 only.
    pub fn server_config(&self, host: &str, h2: bool) -> Result<Arc<ServerConfig>> {
        let name = host.trim().to_ascii_lowercase();
        let key = format!("{name}|{}", if h2 { "h2" } else { "h1" });
        if let Some(c) = self.cache.lock().get(&key) {
            return Ok(c.clone());
        }
        let mut p = CertificateParams::new(vec![name.clone()])?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, name.as_str());
        dn.push(DnType::OrganizationName, "Belchy");
        p.distinguished_name = dn;
        p.is_ca = IsCa::ExplicitNoCa;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::KeyEncipherment];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        p.use_authority_key_identifier_extension = true;
        let now = time::OffsetDateTime::now_utc();
        p.not_before = now - time::Duration::days(2);
        p.not_after = now + time::Duration::days(365);
        p.serial_number = Some(random_serial());
        let cert = p.signed_by(&self.leaf_key, &self.issuer, &self.issuer_key)?;

        let chain = vec![cert.der().clone(), CertificateDer::from(self.cert_der.clone())];
        let pk = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.leaf_key_der.clone()));
        let mut cfg = ServerConfig::builder().with_no_client_auth().with_single_cert(chain, pk)?;
        cfg.alpn_protocols = if h2 { vec![b"h2".to_vec(), b"http/1.1".to_vec()] } else { vec![b"http/1.1".to_vec()] };
        let cfg = Arc::new(cfg);
        self.cache.lock().insert(key, cfg.clone());
        Ok(cfg)
    }
}
