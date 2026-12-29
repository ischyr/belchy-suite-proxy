//! Client-certificate authentication backed by a smartcard / USB token, where the private key is
//! non-exportable and never leaves the device. Belchy asks the device to sign each upstream TLS
//! handshake instead of holding the key, so mutual-TLS sites that require a hardware token can be
//! intercepted (the PEM path in `upstream.rs` can't — there is no key to load).
//!
//!   * Windows (`cng`): uses the Windows CNG key store. Any token with a Windows minidriver / KSP
//!     (SafeNet/Thales, YubiKey, PIV/CAC, most eID) appears here, and the KSP shows its own PIN
//!     dialog on first sign.
//!   * PKCS#11 (`p11`): loads the vendor module directly (eTPKCS11.dll, opensc-pkcs11.so, …) — the
//!     cross-platform path, used on the Linux build.
//!
//! Both produce a rustls `SigningKey` that signs the handshake transcript on the device, wrapped in
//! the same `Identity` / `CertifiedKey` the PEM loader uses.

/// One certificate available on the machine (Windows store or a PKCS#11 token), for the picker UI.
#[derive(serde::Serialize, Debug, Clone)]
pub struct TokenCert {
    /// Windows: SHA-1 thumbprint (hex). PKCS#11: the object CKA_ID (hex).
    pub id: String,
    pub subject: String,
    pub issuer: String,
    pub not_after: String,
    /// "RSA 2048", "EC P-256", …
    pub algo: String,
    /// where it lives, for display (key storage provider / token label)
    pub store: String,
    #[serde(default)]
    pub not_before: String,
    /// serial number, hex with colons
    #[serde(default)]
    pub serial: String,
    /// true when this is an RSA token without PSS support, so it must use TLS 1.2
    #[serde(default)]
    pub tls12: bool,
    /// meant for logging in to servers (extended key usage)
    #[serde(default)]
    pub client_auth: bool,
}

/// Encode a raw ECDSA signature (r‖s, fixed width) as the DER the TLS layer expects.
pub fn ecdsa_raw_to_der(raw: &[u8]) -> Vec<u8> {
    let half = raw.len() / 2;
    let int = |b: &[u8]| -> Vec<u8> {
        // strip leading zeros, then re-add one if the high bit is set (DER INTEGER is signed)
        let mut i = 0;
        while i + 1 < b.len() && b[i] == 0 {
            i += 1;
        }
        let mut v = b[i..].to_vec();
        if v.first().map(|x| x & 0x80 != 0).unwrap_or(false) {
            v.insert(0, 0);
        }
        let mut out = vec![0x02, v.len() as u8];
        out.extend_from_slice(&v);
        out
    };
    let mut body = int(&raw[..half]);
    body.extend(int(&raw[half..]));
    let mut out = vec![0x30, body.len() as u8];
    out.extend(body);
    out
}

// PKCS#11 identities are unlocked with a PIN at runtime (never stored); configure() pulls the live
// Identity from here. The real backend is in the `p11` module below.
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

fn unlocked() -> &'static Mutex<HashMap<String, crate::upstream::Identity>> {
    static U: OnceLock<Mutex<HashMap<String, crate::upstream::Identity>>> = OnceLock::new();
    U.get_or_init(|| Mutex::new(HashMap::new()))
}

/// One logon serves every rule that uses the same key.
fn key_name(module: &str, token: &str, key_id: &str) -> String {
    format!("{module}|{token}|{key_id}")
}

/// The live PKCS#11 identity for a client-cert rule, if its token was unlocked this session.
pub fn pkcs11_unlocked(r: &crate::upstream::ClientCertRule) -> Option<crate::upstream::Identity> {
    let mut id = unlocked().lock().unwrap().get(&key_name(&r.module, &r.token, &r.key_id)).cloned()?;
    id.id = r.id.clone();
    Some(id)
}

/// One token as the module sees it, read without a login.
#[derive(serde::Serialize, Debug, Clone, Default)]
pub struct TokenSlot {
    pub label: String,
    pub maker: String,
    pub model: String,
    /// Serial number: how the token is found again later.
    pub serial: String,
    /// ok · low (a wrong PIN was entered) · final (one try left) · locked · unset
    pub pin: String,
    /// The PIN is typed on the reader's own keypad.
    pub keypad: bool,
    pub pin_min: usize,
    pub pin_max: usize,
    /// Certificates that can be read without the PIN.
    pub certs: Vec<TokenCert>,
}

/// The tokens a PKCS#11 module sees, with the state of their PIN. No login.
pub fn slots_pkcs11(module: &str) -> anyhow::Result<Vec<TokenSlot>> {
    p11::slots(module)
}

/// List the certificates (with a matching private key) on a PKCS#11 token.
pub fn list_pkcs11(module: &str, token: &str, pin: &str, last_try: bool) -> anyhow::Result<Vec<TokenCert>> {
    p11::list(module, token, pin, last_try)
}

/// Unlock a PKCS#11 key with the token's PIN and remember it for this session.
pub fn unlock_pkcs11(module: &str, token: &str, key_id_hex: &str, pin: &str, last_try: bool) -> anyhow::Result<TokenCert> {
    let (id, info) = p11::load("p11", module, token, key_id_hex, pin, last_try)?;
    unlocked().lock().unwrap().insert(key_name(module, token, key_id_hex), id);
    Ok(info)
}

/// Forgets the PIN and logs the token out. The next use asks for the PIN again.
pub fn logout_pkcs11(module: &str, token: &str) {
    unlocked().lock().unwrap().retain(|k, _| !k.starts_with(&format!("{module}|{token}|")));
    p11::logout(module, token);
}

/// Closes the key of a Windows certificate, so the token has to be logged in again.
pub fn logout_windows(thumbprint: &str) {
    #[cfg(windows)]
    cng::cache().lock().unwrap().remove(&thumbprint.to_ascii_lowercase());
    #[cfg(not(windows))]
    let _ = thumbprint;
}

/// Where the makers of tokens install their PKCS#11 module: (name, path under a base folder).
#[cfg(windows)]
const MODULES: &[(&str, &str)] = &[
    ("SafeNet / Thales eToken", r"%SystemRoot%\System32\eTPKCS11.dll"),
    ("SafeNet / Thales eToken", r"%SystemRoot%\System32\eToken.dll"),
    ("Thales IDPrime", r"%SystemRoot%\System32\IDPrimePKCS1164.dll"),
    ("Gemalto Classic Client", r"%ProgramFiles%\Gemalto\Classic Client\BIN\gclib.dll"),
    ("Gemalto IDGo 800", r"%ProgramFiles%\Gemalto\IDGo 800 PKCS#11\IDPrimePKCS1164.dll"),
    ("OpenSC", r"%ProgramFiles%\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll"),
    ("OpenSC", r"%SystemRoot%\System32\opensc-pkcs11.dll"),
    ("YubiKey (PIV)", r"%ProgramFiles%\Yubico\Yubico PIV Tool\bin\libykcs11.dll"),
    ("Bit4id", r"%SystemRoot%\System32\bit4xpki.dll"),
    ("Bit4id", r"%SystemRoot%\System32\bit4ipki.dll"),
    ("Bit4id", r"%SystemRoot%\System32\bit4opki.dll"),
    ("SafeSign (A.E.T.)", r"%SystemRoot%\System32\aetpkss1.dll"),
    ("Oberthur / IDEMIA", r"%SystemRoot%\System32\OcsCryptoki.dll"),
    ("Oberthur / IDEMIA", r"%SystemRoot%\System32\OcsPKCS11Wrapper.dll"),
    ("Feitian ePass2003", r"%SystemRoot%\System32\eps2003csp11.dll"),
    ("Feitian ePass3003", r"%SystemRoot%\System32\ShuttleCsp11_3003.dll"),
    ("ActivIdentity / HID", r"%SystemRoot%\System32\acpkcs211.dll"),
    ("Charismathics", r"%SystemRoot%\System32\cmP11_64.dll"),
    ("CardOS (Atos)", r"%SystemRoot%\System32\CardOS_PKCS11.dll"),
    ("CardOS (Atos)", r"%SystemRoot%\System32\siecap11.dll"),
    ("Nitrokey / SmartCard-HSM", r"%SystemRoot%\System32\sc-hsm-pkcs11.dll"),
    ("Belgian eID", r"%SystemRoot%\System32\beidpkcs11.dll"),
    ("SoftHSM", r"C:\SoftHSM2\lib\softhsm2-x64.dll"),
];
#[cfg(not(windows))]
const MODULES: &[(&str, &str)] = &[
    ("SafeNet / Thales eToken", "/usr/lib/libeTPkcs11.so"),
    ("SafeNet / Thales eToken", "/usr/lib/libeToken.so"),
    ("SafeNet / Thales eToken", "/usr/lib64/libeTPkcs11.so"),
    ("Thales IDPrime", "/usr/lib/libIDPrimePKCS11.so"),
    ("OpenSC", "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so"),
    ("OpenSC", "/usr/lib/aarch64-linux-gnu/opensc-pkcs11.so"),
    ("OpenSC", "/usr/lib64/opensc-pkcs11.so"),
    ("OpenSC", "/usr/lib/opensc-pkcs11.so"),
    ("OpenSC", "/usr/lib64/pkcs11/opensc-pkcs11.so"),
    ("YubiKey (PIV)", "/usr/lib/x86_64-linux-gnu/libykcs11.so"),
    ("YubiKey (PIV)", "/usr/lib/x86_64-linux-gnu/libykcs11.so.2"),
    ("YubiKey (PIV)", "/usr/lib64/libykcs11.so"),
    ("Bit4id", "/usr/lib/bit4id/libbit4xpki.so"),
    ("Bit4id", "/usr/lib/libbit4xpki.so"),
    ("SafeSign (A.E.T.)", "/usr/lib/libaetpkss.so"),
    ("SafeSign (A.E.T.)", "/usr/lib/libaetpkss.so.3"),
    ("Oberthur / IDEMIA", "/usr/lib/libOcsCryptoki.so"),
    ("Feitian ePass2003", "/usr/lib/libcastle.so.1.0.0"),
    ("Nitrokey / SmartCard-HSM", "/usr/lib/libsc-hsm-pkcs11.so"),
    ("Belgian eID", "/usr/lib/x86_64-linux-gnu/libbeidpkcs11.so.0"),
    ("SoftHSM", "/usr/lib/softhsm/libsofthsm2.so"),
    ("SoftHSM", "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so"),
    ("SoftHSM", "/usr/lib64/pkcs11/libsofthsm2.so"),
    ("All tokens of this system (p11-kit)", "/usr/lib/x86_64-linux-gnu/p11-kit-proxy.so"),
    ("All tokens of this system (p11-kit)", "/usr/lib64/p11-kit-proxy.so"),
];

#[derive(serde::Serialize, Debug, Clone)]
pub struct Module {
    pub name: String,
    pub path: String,
}

/// The PKCS#11 modules installed in the usual places. Only looks for the files: loading a module
/// runs its maker's code, so that waits until the user picks one.
pub fn installed_modules() -> Vec<Module> {
    let expand = |p: &str| -> String {
        let mut p = p.to_string();
        for (k, d) in [("SystemRoot", r"C:\Windows"), ("ProgramFiles", r"C:\Program Files")] {
            let tag = format!("%{k}%");
            if p.contains(&tag) {
                p = p.replace(&tag, &std::env::var(k).unwrap_or_else(|_| d.to_string()));
            }
        }
        p
    };
    let mut seen = std::collections::HashSet::new();
    MODULES
        .iter()
        .map(|(name, p)| Module { name: name.to_string(), path: expand(p) })
        .filter(|m| std::path::Path::new(&m.path).is_file())
        .filter(|m| seen.insert(std::fs::canonicalize(&m.path).unwrap_or_else(|_| m.path.clone().into())))
        .collect()
}

// ---------------------------------------------------------------------------- token logon (shared)

/// A hardware-backed key that needs the user to log the token in (enter the PIN) once.
pub trait TokenUnlock: Send + Sync {
    /// Already logged in this session?
    fn unlocked(&self) -> bool;
    /// Log the token in by making one signature: the token's own PIN dialog (e.g. SafeNet "Token
    /// Logon") appears. Blocking — run it off the async workers.
    fn unlock_blocking(&self) -> anyhow::Result<()>;
    /// On a device that asks for a PIN (not a key Windows keeps on the disk or in the TPM).
    fn on_token(&self) -> bool {
        true
    }
    /// What to call it in "enter the PIN for …" messages (the certificate's subject).
    fn label(&self) -> String;
}

use std::sync::atomic::{AtomicIsize, Ordering};

static PARENT_HWND: AtomicIsize = AtomicIsize::new(0);

/// The window the token's PIN dialog is parented to (so it opens in front of Belchy instead of
/// behind the browser). Set to the main window at startup, and to the certificate prompt while
/// the user is choosing.
pub fn set_parent_window(hwnd: isize) {
    PARENT_HWND.store(hwnd, Ordering::SeqCst);
}
#[cfg_attr(not(windows), allow(dead_code))] // only the Windows CNG backend parents dialogs
pub fn parent_window() -> isize {
    PARENT_HWND.load(Ordering::SeqCst)
}

fn forced12() -> &'static Mutex<std::collections::HashSet<String>> {
    static F: OnceLock<Mutex<std::collections::HashSet<String>>> = OnceLock::new();
    F.get_or_init(Default::default)
}
/// Pin this identity to TLS 1.2 for the rest of the session (its token can't make the RSA-PSS
/// signature TLS 1.3 requires) — set automatically after such a handshake fails.
/// A turn for one TLS handshake with a token identity. A smartcard signs one thing at a time, and a
/// browser opens several connections to a site at once (with Intercept off): handshakes queue here
/// instead of colliding on the card. TLS session resumption keeps most later ones signature-free.
pub async fn handshake_turn(id: &str) -> tokio::sync::OwnedSemaphorePermit {
    static Q: OnceLock<Mutex<HashMap<String, std::sync::Arc<tokio::sync::Semaphore>>>> = OnceLock::new();
    let sem = Q.get_or_init(|| Mutex::new(HashMap::new())).lock().unwrap_or_else(|p| p.into_inner()).entry(id.to_string()).or_insert_with(|| std::sync::Arc::new(tokio::sync::Semaphore::new(1))).clone();
    sem.acquire_owned().await.expect("semaphore never closed")
}

pub fn mark_tls12(id: &str) {
    forced12().lock().unwrap().insert(id.to_string());
}
pub fn forced_tls12(id: &str) -> bool {
    forced12().lock().unwrap().contains(id)
}

#[cfg(windows)]
pub use cng::{list as list_windows_certs, load as load_windows_identity};

/// Load a Windows-store identity, reusing the already-open key of the same certificate. Settings
/// saves reload every rule; reopening the key would forget the token logon and ask the PIN again.
#[cfg(windows)]
pub fn windows_identity_cached(id: &str, thumbprint: &str) -> anyhow::Result<crate::upstream::Identity> {
    let key = thumbprint.to_ascii_lowercase();
    if let Some(cached) = cng::cache().lock().unwrap().get(&key) {
        let mut i = cached.clone();
        i.id = id.to_string();
        return Ok(i);
    }
    let i = cng::load(id, thumbprint)?;
    cng::cache().lock().unwrap().insert(key, i.clone());
    Ok(i)
}

#[cfg(not(windows))]
pub fn list_windows_certs() -> anyhow::Result<Vec<TokenCert>> {
    Err(anyhow::anyhow!("the Windows certificate store is only available on Windows"))
}
#[cfg(not(windows))]
pub fn load_windows_identity(_id: &str, _thumbprint: &str) -> anyhow::Result<crate::upstream::Identity> {
    Err(anyhow::anyhow!("the Windows certificate store is only available on Windows"))
}
#[cfg(not(windows))]
pub fn windows_identity_cached(_id: &str, _thumbprint: &str) -> anyhow::Result<crate::upstream::Identity> {
    Err(anyhow::anyhow!("the Windows certificate store is only available on Windows"))
}

// ============================================================================ Windows CNG
#[cfg(windows)]
mod cng {
    use super::{ecdsa_raw_to_der, TokenCert, TokenUnlock};
    use crate::upstream::{certified_key, Identity};
    use anyhow::{bail, Result};
    use rustls::pki_types::CertificateDer;
    use rustls::sign::{Signer, SigningKey};
    use rustls::{SignatureAlgorithm, SignatureScheme};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use windows_sys::Win32::Security::Cryptography::*;

    const X509_ASN: u32 = 0x1;
    const PKCS7_ASN: u32 = 0x10000;
    const CERT_FIND_SHA1_HASH: u32 = 0x10000; // CERT_FIND_HASH
    const ACQUIRE_ONLY_NCRYPT: u32 = 0x40000; // CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG
    const ACQUIRE_WINDOW_HANDLE: u32 = 0x80; // CRYPT_ACQUIRE_WINDOW_HANDLE_FLAG (pvParameters = &HWND)
    const KEY_PROV_INFO_PROP: u32 = 2; // CERT_KEY_PROV_INFO_PROP_ID
    const TRUST_IS_SELF_SIGNED: u32 = 0x8; // CERT_TRUST_IS_SELF_SIGNED
    const PAD_PKCS1: u32 = 0x2;
    const PAD_PSS: u32 = 0x8;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe fn from_wide(p: *const u16) -> String {
        if p.is_null() {
            return String::new();
        }
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    }

    #[repr(C)]
    struct HashBlob {
        cb: u32,
        pb: *const u8,
    }

    /// SHA-1 thumbprint (hex) of a DER cert — the id the Windows store finds certs by.
    fn thumbprint(der: &[u8]) -> String {
        use sha1::{Digest, Sha1};
        Sha1::digest(der).iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Identities by thumbprint, so the same open key (and its token logon) is reused.
    pub fn cache() -> &'static Mutex<HashMap<String, Identity>> {
        static C: OnceLock<Mutex<HashMap<String, Identity>>> = OnceLock::new();
        C.get_or_init(Default::default)
    }

    /// One open CNG key. The private key never leaves the token; every signature is made by it.
    struct Inner {
        /// NCRYPT key handle; the mutex serialises signatures (a token does one at a time)
        handle: Mutex<usize>,
        rsa: bool,
        bits: u32,
        thumb: String,
        label: String,
        unlocked: AtomicBool,
        /// Windows itself keeps the key (disk or TPM): no PIN
        software: bool,
    }

    /// Key providers of Windows that need no PIN. Smart cards and Windows Hello do.
    fn is_software(provider: &str) -> bool {
        let p = provider.to_ascii_lowercase();
        p.starts_with("microsoft") && !p.contains("smart card") && !p.contains("passport")
    }

    impl Drop for Inner {
        fn drop(&mut self) {
            let h = *self.handle.lock().unwrap();
            if h != 0 {
                unsafe { NCryptFreeObject(h) };
            }
        }
    }
    // the handle is an opaque number; CNG guards the object behind it
    unsafe impl Send for Inner {}
    unsafe impl Sync for Inner {}

    impl Inner {
        /// Sign a digest on the token. `pss` only applies to RSA.
        fn sign_digest(&self, hash: &[u8], alg: &str, pss: bool) -> std::result::Result<Vec<u8>, String> {
            // the guard lives until the signature is done: a token signs one thing at a time, and
            // overlapping calls (parallel TLS handshakes) fail with "busy" / "refused to sign"
            let guard = self.handle.lock().unwrap_or_else(|p| p.into_inner());
            let mut last = String::new();
            for attempt in 0..3 {
                match self.sign_once(*guard, hash, alg, pss) {
                    Ok(sig) => return Ok(sig),
                    Err((code, msg)) if transient(code) && attempt < 2 => {
                        last = msg;
                        std::thread::sleep(std::time::Duration::from_millis(250 * (attempt + 1) as u64));
                    }
                    Err((_, msg)) => return Err(msg),
                }
            }
            Err(last)
        }

        fn sign_once(&self, h: usize, hash: &[u8], alg: &str, pss: bool) -> std::result::Result<Vec<u8>, (u32, String)> {
            let algw = wide(alg);
            unsafe {
                // parent the PIN dialog to Belchy's foreground window, and say who is asking
                let hwnd = super::parent_window();
                if hwnd != 0 {
                    let _ = NCryptSetProperty(h, wide("HWnd Handle").as_ptr(), &hwnd as *const isize as *const u8, std::mem::size_of::<isize>() as u32, 0);
                }
                let ctx = wide("Belchy — client certificate login");
                let _ = NCryptSetProperty(h, wide("Use Context").as_ptr(), ctx.as_ptr() as *const u8, (ctx.len() * 2) as u32, 0);

                let pkcs1 = BCRYPT_PKCS1_PADDING_INFO { pszAlgId: algw.as_ptr() };
                let pssi = BCRYPT_PSS_PADDING_INFO { pszAlgId: algw.as_ptr(), cbSalt: hash.len() as u32 };
                let (pad, flags): (*const std::ffi::c_void, u32) = if !self.rsa {
                    (std::ptr::null(), 0)
                } else if pss {
                    (&pssi as *const _ as *const _, PAD_PSS)
                } else {
                    (&pkcs1 as *const _ as *const _, PAD_PKCS1)
                };
                let mut need = 0u32;
                let st = NCryptSignHash(h, pad, hash.as_ptr(), hash.len() as u32, std::ptr::null_mut(), 0, &mut need, flags);
                if st != 0 {
                    return Err((st as u32, sign_error(st)));
                }
                let mut buf = vec![0u8; need as usize];
                let st = NCryptSignHash(h, pad, hash.as_ptr(), hash.len() as u32, buf.as_mut_ptr(), buf.len() as u32, &mut need, flags);
                if st != 0 {
                    return Err((st as u32, sign_error(st)));
                }
                buf.truncate(need as usize);
                self.unlocked.store(true, Ordering::SeqCst);
                Ok(buf)
            }
        }
    }

    /// A busy or just-reset card: worth trying again in a moment.
    fn transient(code: u32) -> bool {
        matches!(code, 0x8010_000B | 0x8010_0068 | 0x8010_002F | 0x8010_0013 | 0x8010_000A)
    }

    /// Human message for the usual CNG/smartcard failures.
    fn sign_error(st: i32) -> String {
        let what = match st as u32 {
            0x8010_000B => "the token is busy (another program or connection is using it)",
            0x8010_0068 => "the token was reset",
            0x8010_001D => "the Smart Card service is not running",
            0x8010_002F | 0x8010_0013 => "the token connection was interrupted",
            0x8010_000A => "the token timed out",
            0x8010_006E | 0x8009_0036 => "the PIN entry was cancelled",
            0x8010_006B => "wrong PIN",
            0x8010_006C => "the token PIN is blocked",
            0x8010_0069 | 0x8010_0017 | 0x8010_000C => "the token was removed",
            0x8009_0029 | 0x8009_0009 => "the token does not support this signature type",
            _ => "the token refused to sign",
        };
        format!("token sign failed: {what} (0x{:08x})", st as u32)
    }

    impl TokenUnlock for Inner {
        fn unlocked(&self) -> bool {
            self.unlocked.load(Ordering::SeqCst)
        }
        fn unlock_blocking(&self) -> anyhow::Result<()> {
            use sha2::{Digest, Sha256};
            let digest = Sha256::digest(b"belchy token logon");
            match self.sign_digest(&digest, "SHA256", false) {
                Ok(_) => Ok(()),
                Err(e) => {
                    // a removed / re-inserted token needs a fresh key handle next time
                    cache().lock().unwrap().remove(&self.thumb);
                    Err(anyhow::anyhow!("{e}"))
                }
            }
        }
        fn on_token(&self) -> bool {
            !self.software
        }
        fn label(&self) -> String {
            self.label.clone()
        }
    }

    struct CngKey(Arc<Inner>);
    impl std::fmt::Debug for CngKey {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("CngKey").field("rsa", &self.0.rsa).field("bits", &self.0.bits).finish()
        }
    }

    fn digest(scheme: SignatureScheme, msg: &[u8]) -> (Vec<u8>, &'static str) {
        use sha2::{Digest as _, Sha256, Sha384, Sha512};
        match scheme {
            SignatureScheme::RSA_PKCS1_SHA384 | SignatureScheme::RSA_PSS_SHA384 | SignatureScheme::ECDSA_NISTP384_SHA384 => (Sha384::digest(msg).to_vec(), "SHA384"),
            SignatureScheme::RSA_PKCS1_SHA512 | SignatureScheme::RSA_PSS_SHA512 => (Sha512::digest(msg).to_vec(), "SHA512"),
            _ => (Sha256::digest(msg).to_vec(), "SHA256"),
        }
    }

    impl SigningKey for CngKey {
        fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
            // PKCS#1 first: valid for every RSA token in TLS 1.2; TLS 1.3 only offers PSS, so PSS is
            // used there (and a token that can't do PSS is retried pinned to TLS 1.2)
            let order: &[SignatureScheme] = if self.0.rsa {
                &[
                    SignatureScheme::RSA_PKCS1_SHA256,
                    SignatureScheme::RSA_PKCS1_SHA384,
                    SignatureScheme::RSA_PKCS1_SHA512,
                    SignatureScheme::RSA_PSS_SHA256,
                    SignatureScheme::RSA_PSS_SHA384,
                    SignatureScheme::RSA_PSS_SHA512,
                ]
            } else if self.0.bits >= 384 {
                &[SignatureScheme::ECDSA_NISTP384_SHA384]
            } else {
                &[SignatureScheme::ECDSA_NISTP256_SHA256]
            };
            let scheme = *order.iter().find(|s| offered.contains(s))?;
            Some(Box::new(CngSigner { inner: self.0.clone(), scheme }))
        }
        fn algorithm(&self) -> SignatureAlgorithm {
            if self.0.rsa {
                SignatureAlgorithm::RSA
            } else {
                SignatureAlgorithm::ECDSA
            }
        }
    }

    struct CngSigner {
        inner: Arc<Inner>,
        scheme: SignatureScheme,
    }
    impl std::fmt::Debug for CngSigner {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("CngSigner").field("scheme", &self.scheme).finish()
        }
    }

    impl Signer for CngSigner {
        fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, rustls::Error> {
            let (hash, alg) = digest(self.scheme, message);
            let pss = matches!(self.scheme, SignatureScheme::RSA_PSS_SHA256 | SignatureScheme::RSA_PSS_SHA384 | SignatureScheme::RSA_PSS_SHA512);
            let sig = self.inner.sign_digest(&hash, alg, pss).map_err(rustls::Error::General)?;
            // TLS wants ECDSA signatures DER-encoded; CNG returns raw r‖s
            Ok(if self.inner.rsa { sig } else { ecdsa_raw_to_der(&sig) })
        }
        fn scheme(&self) -> SignatureScheme {
            self.scheme
        }
    }

    /// Read an NCRYPT string property (e.g. "Algorithm Group").
    unsafe fn ncrypt_str(h: usize, prop: &str) -> Option<String> {
        let p = wide(prop);
        let mut need = 0u32;
        if NCryptGetProperty(h, p.as_ptr(), std::ptr::null_mut(), 0, &mut need, 0) != 0 {
            return None;
        }
        let mut buf = vec![0u8; need as usize];
        if NCryptGetProperty(h, p.as_ptr(), buf.as_mut_ptr(), need, &mut need, 0) != 0 {
            return None;
        }
        let u16s: Vec<u16> = buf.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&c| c != 0).collect();
        Some(String::from_utf16_lossy(&u16s))
    }

    /// Read an NCRYPT DWORD property (e.g. "Length").
    unsafe fn ncrypt_dword(h: usize, prop: &str) -> Option<u32> {
        let p = wide(prop);
        let mut out = 0u32;
        let mut need = 0u32;
        if NCryptGetProperty(h, p.as_ptr(), &mut out as *mut u32 as *mut u8, 4, &mut need, 0) != 0 {
            return None;
        }
        Some(out)
    }

    /// Open the current-user "MY" store and run `f` over every certificate context.
    unsafe fn each_cert(mut f: impl FnMut(*const CERT_CONTEXT)) -> Result<()> {
        let store = CertOpenSystemStoreW(0, wide("MY").as_ptr());
        if store.is_null() {
            bail!("could not open the Windows certificate store");
        }
        let mut ctx: *mut CERT_CONTEXT = CertEnumCertificatesInStore(store, std::ptr::null_mut());
        while !ctx.is_null() {
            f(ctx);
            ctx = CertEnumCertificatesInStore(store, ctx);
        }
        CertCloseStore(store, 0);
        Ok(())
    }

    unsafe fn cert_der(ctx: *const CERT_CONTEXT) -> Vec<u8> {
        std::slice::from_raw_parts((*ctx).pbCertEncoded, (*ctx).cbCertEncoded as usize).to_vec()
    }

    /// The key storage provider of a certificate's private key ("SafeNet Smart Card Key Storage
    /// Provider", "Microsoft Software Key Storage Provider", …) — read from the certificate's
    /// properties WITHOUT opening the key, so listing never pops "insert your smart card" dialogs.
    /// None = the certificate has no private key.
    unsafe fn key_provider(ctx: *const CERT_CONTEXT) -> Option<String> {
        let mut cb = 0u32;
        if CertGetCertificateContextProperty(ctx, KEY_PROV_INFO_PROP, std::ptr::null_mut(), &mut cb) == 0 || cb == 0 {
            return None;
        }
        let mut buf = vec![0u8; cb as usize];
        if CertGetCertificateContextProperty(ctx, KEY_PROV_INFO_PROP, buf.as_mut_ptr() as *mut _, &mut cb) == 0 {
            return None;
        }
        let info = &*(buf.as_ptr() as *const CRYPT_KEY_PROV_INFO);
        let name = from_wide(info.pwszProvName);
        Some(if name.is_empty() { "Windows certificate store".to_string() } else { name })
    }

    /// The certificate chain to present: the leaf plus the intermediates Windows can build from
    /// its stores (the self-signed root is left out, as TLS expects).
    unsafe fn chain_of(ctx: *const CERT_CONTEXT, leaf: Vec<u8>) -> Vec<CertificateDer<'static>> {
        let mut out = vec![CertificateDer::from(leaf)];
        let mut para: CERT_CHAIN_PARA = std::mem::zeroed();
        para.cbSize = std::mem::size_of::<CERT_CHAIN_PARA>() as u32;
        let mut chain: *mut CERT_CHAIN_CONTEXT = std::ptr::null_mut();
        if CertGetCertificateChain(std::mem::zeroed(), ctx, std::ptr::null(), std::ptr::null_mut(), &para, 0, std::ptr::null(), &mut chain) == 0 || chain.is_null() {
            return out;
        }
        if (*chain).cChain > 0 {
            let simple = *(*chain).rgpChain;
            for i in 1..(*simple).cElement as usize {
                let el = *(*simple).rgpElement.add(i);
                if (*el).TrustStatus.dwInfoStatus & TRUST_IS_SELF_SIGNED != 0 {
                    continue;
                }
                out.push(CertificateDer::from(cert_der((*el).pCertContext)));
            }
        }
        CertFreeCertificateChain(chain);
        out
    }

    /// Open the CNG key of a certificate. May show the token's UI (e.g. "insert your token") —
    /// parented to Belchy's window. Returns (handle, is-RSA, bits).
    unsafe fn acquire_key(ctx: *const CERT_CONTEXT) -> Option<(usize, bool, u32)> {
        let mut key: usize = 0;
        let mut spec: u32 = 0;
        let mut caller_free: i32 = 0;
        let hwnd = super::parent_window();
        let (flags, param) = if hwnd != 0 {
            (ACQUIRE_ONLY_NCRYPT | ACQUIRE_WINDOW_HANDLE, &hwnd as *const isize as *const std::ffi::c_void)
        } else {
            (ACQUIRE_ONLY_NCRYPT, std::ptr::null())
        };
        let ok = CryptAcquireCertificatePrivateKey(ctx, flags, param, &mut key, &mut spec, &mut caller_free);
        if ok == 0 || key == 0 {
            return None;
        }
        let group = ncrypt_str(key, "Algorithm Group").unwrap_or_default();
        let bits = ncrypt_dword(key, "Length").unwrap_or(0);
        Some((key, group.contains("RSA"), bits))
    }

    fn algo_label(key_type: &str, bits: u32) -> String {
        match (key_type, bits) {
            ("RSA", 0) => "RSA".into(),
            ("RSA", b) => format!("RSA {b}"),
            ("EC", 256) => "EC P-256".into(),
            ("EC", 384) => "EC P-384".into(),
            ("EC", 521) => "EC P-521".into(),
            ("EC", _) => "EC".into(),
            _ => "key".into(),
        }
    }

    /// Certificates in the user's store that have a private key — software keys, and smartcards /
    /// USB tokens with a Windows minidriver (they appear here while plugged in). No key is opened.
    pub fn list() -> Result<Vec<TokenCert>> {
        let mut out = Vec::new();
        unsafe {
            each_cert(|ctx| {
                let Some(provider) = key_provider(ctx) else { return };
                let der = cert_der(ctx);
                let f = crate::upstream::x509_fields(&der).unwrap_or_default();
                out.push(TokenCert {
                    id: thumbprint(&der),
                    algo: algo_label(&f.key_type, f.key_bits),
                    subject: f.subject,
                    issuer: f.issuer,
                    not_after: f.not_after,
                    not_before: f.not_before,
                    serial: f.serial,
                    store: provider,
                    tls12: false,
                    client_auth: crate::certs::details(&der).map_or(true, |d| d.client_auth),
                });
            })?;
        }
        Ok(out)
    }

    /// Build an Identity from the store cert with this SHA-1 thumbprint, signing on its CNG key.
    pub fn load(id: &str, thumbprint_hex: &str) -> Result<Identity> {
        let want: Vec<u8> = (0..thumbprint_hex.len())
            .step_by(2)
            .filter_map(|i| u8::from_str_radix(thumbprint_hex.get(i..i + 2)?, 16).ok())
            .collect();
        if want.len() != 20 {
            bail!("invalid thumbprint");
        }
        unsafe {
            let store = CertOpenSystemStoreW(0, wide("MY").as_ptr());
            if store.is_null() {
                bail!("could not open the Windows certificate store");
            }
            let blob = HashBlob { cb: want.len() as u32, pb: want.as_ptr() };
            let ctx = CertFindCertificateInStore(store, X509_ASN | PKCS7_ASN, 0, CERT_FIND_SHA1_HASH, &blob as *const _ as *const _, std::ptr::null_mut());
            if ctx.is_null() {
                CertCloseStore(store, 0);
                bail!("certificate not found in the Windows store — is the token plugged in?");
            }
            let der = cert_der(ctx);
            let chain = chain_of(ctx, der.clone());
            let software = key_provider(ctx).is_some_and(|p| is_software(&p));
            let key = acquire_key(ctx);
            CertFreeCertificateContext(ctx);
            CertCloseStore(store, 0);
            let Some((handle, rsa, bits)) = key else {
                bail!("could not open the certificate's private key — is the token plugged in?");
            };
            let label = crate::upstream::x509_fields(&der).map(|f| f.subject).unwrap_or_default();
            let inner = Arc::new(Inner { handle: Mutex::new(handle), rsa, bits, thumb: thumbprint_hex.to_ascii_lowercase(), label, unlocked: AtomicBool::new(false), software });
            let signing: Arc<dyn SigningKey> = Arc::new(CngKey(inner.clone()));
            let ck = certified_key(chain.clone(), signing);
            Ok(Identity { id: id.to_string(), chain, ck, kind: "windows", force_tls12: false, unlock: Some(inner), thumbprint: Some(thumbprint_hex.to_ascii_lowercase()), late_cert: false })
        }
    }
}

// ============================================================================ PKCS#11
mod p11 {
    use super::{ecdsa_raw_to_der, TokenCert};
    use crate::upstream::{certified_key, Identity};
    use anyhow::{anyhow, bail, Context, Result};
    use cryptoki::context::{CInitializeArgs, Pkcs11};
    use cryptoki::mechanism::rsa::{PkcsMgfType, PkcsPssParams};
    use cryptoki::mechanism::{Mechanism, MechanismType};
    use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
    use cryptoki::session::UserType;
    use cryptoki::slot::Slot;
    use cryptoki::types::AuthPin;
    use rustls::pki_types::CertificateDer;
    use rustls::sign::{Signer, SigningKey};
    use rustls::{SignatureAlgorithm, SignatureScheme};
    use std::sync::{Arc, Mutex};

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).filter_map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
    }

    /// A module is loaded once and stays loaded: it can only be initialised once per program, and
    /// closing it would log out every certificate that is in use.
    fn open(module: &str) -> Result<Arc<Pkcs11>> {
        static OPEN: std::sync::OnceLock<Mutex<std::collections::HashMap<String, Arc<Pkcs11>>>> = std::sync::OnceLock::new();
        let mut m = OPEN.get_or_init(Default::default).lock().unwrap_or_else(|p| p.into_inner());
        if let Some(p) = m.get(module) {
            return Ok(p.clone());
        }
        // the library panics on a file that loads but has no PKCS#11 functions
        let loaded = std::panic::catch_unwind(|| -> Result<Pkcs11> {
            let p = Pkcs11::new(module).with_context(|| format!("could not load the PKCS#11 module {module}"))?;
            p.initialize(CInitializeArgs::OsThreads).context("PKCS#11 initialize failed")?;
            Ok(p)
        });
        let p = loaded.unwrap_or_else(|_| Err(anyhow!("this file is not a PKCS#11 module")))?;
        let p = Arc::new(p);
        m.insert(module.to_string(), p.clone());
        Ok(p)
    }

    fn pin_state(t: &cryptoki::slot::TokenInfo) -> &'static str {
        if t.user_pin_locked() {
            "locked"
        } else if !t.user_pin_initialized() {
            "unset"
        } else if t.user_pin_final_try() {
            "final"
        } else if t.user_pin_count_low() {
            "low"
        } else {
            "ok"
        }
    }

    /// Log the session in; a token already logged in by another session is fine. The state of the
    /// PIN is read first, so a mistake can't block the token without a warning (`last_try`).
    fn login_ok(p: &Pkcs11, slot: Slot, session: &cryptoki::session::Session, pin: &str, last_try: bool) -> Result<()> {
        let info = p.get_token_info(slot)?;
        match pin_state(&info) {
            "locked" => bail!("the token's PIN is blocked: unblock it with the token's own software (it needs the PUK or administrator PIN)"),
            "final" if !last_try => bail!("LAST_TRY: only one try is left before the token blocks its PIN"),
            _ => {}
        }
        let auth = AuthPin::new(pin.to_string());
        // a reader with its own keypad takes no PIN from the program
        let r = session.login(UserType::User, if pin.is_empty() && info.protected_authentication_path() { None } else { Some(&auth) });
        let Err(e) = r else { return Ok(()) };
        let text = e.to_string().to_lowercase();
        if text.contains("already logged") {
            return Ok(());
        }
        let left = match p.get_token_info(slot).map(|t| pin_state(&t)) {
            Ok("locked") => ". The PIN is now blocked",
            Ok("final") => ". Only one try is left",
            _ => "",
        };
        if text.contains("pin") && (text.contains("incorrect") || text.contains("length") || text.contains("invalid") || text.contains("range")) {
            bail!("wrong PIN{left}");
        }
        bail!("the token refused the login{left}: {e}")
    }

    /// The slot of the token with this serial number, or the first one with a token.
    fn slot_of(p: &Pkcs11, token: &str) -> Result<Slot> {
        let all = p.get_slots_with_token()?;
        if token.is_empty() {
            return all.into_iter().next().ok_or_else(|| anyhow!("no token is plugged in"));
        }
        all.into_iter().find(|s| p.get_token_info(*s).is_ok_and(|t| t.serial_number().trim() == token)).ok_or_else(|| anyhow!("the token with serial number {token} is not plugged in"))
    }

    pub fn logout(module: &str, token: &str) {
        let Ok(p) = open(module) else { return };
        let Ok(slot) = slot_of(&p, token) else { return };
        if let Ok(s) = p.open_ro_session(slot) {
            let _ = s.logout(); // logs out every session of this token
        };
    }

    pub fn slots(module: &str) -> Result<Vec<super::TokenSlot>> {
        let p = open(module)?;
        let mut out = Vec::new();
        for slot in p.get_slots_with_token()? {
            let Ok(t) = p.get_token_info(slot) else { continue };
            let certs = p.open_ro_session(slot).map(|s| certs_of(&p, slot, &s, false)).unwrap_or_default();
            out.push(super::TokenSlot {
                label: t.label().trim().to_string(),
                maker: t.manufacturer_id().trim().to_string(),
                model: t.model().trim().to_string(),
                serial: t.serial_number().trim().to_string(),
                pin: pin_state(&t).into(),
                keypad: t.protected_authentication_path(),
                pin_min: t.min_pin_length(),
                pin_max: t.max_pin_length(),
                certs,
            });
        }
        Ok(out)
    }

    fn key_shape(session: &cryptoki::session::Session, key: ObjectHandle) -> (bool, u32) {
        let attrs = session.get_attributes(key, &[AttributeType::KeyType, AttributeType::ModulusBits, AttributeType::EcParams]).unwrap_or_default();
        let mut rsa = false;
        let mut bits = 0u32;
        for a in attrs {
            match a {
                Attribute::KeyType(kt) => rsa = kt == KeyType::RSA,
                Attribute::ModulusBits(n) => bits = n.to_string().parse().unwrap_or(0),
                Attribute::EcParams(params) => {
                    // named-curve OIDs: prime256v1 and secp384r1 (match the tail bytes)
                    if params.ends_with(&[0x03, 0x01, 0x07]) {
                        bits = 256;
                    } else if params.ends_with(&[0x2b, 0x81, 0x04, 0x00, 0x22]) {
                        bits = 384;
                    }
                }
                _ => {}
            }
        }
        (rsa, bits)
    }

    fn algo_label(rsa: bool, bits: u32) -> String {
        if rsa {
            format!("RSA {bits}")
        } else {
            match bits {
                256 => "EC P-256".into(),
                384 => "EC P-384".into(),
                n => format!("EC {n}"),
            }
        }
    }

    /// Does this slot's token advertise an RSA-PSS mechanism? (TLS 1.3 client auth needs PSS.)
    fn supports_pss(p: &Pkcs11, slot: Slot) -> bool {
        p.get_mechanism_list(slot)
            .map(|m| m.iter().any(|x| *x == MechanismType::SHA256_RSA_PKCS_PSS || *x == MechanismType::RSA_PKCS_PSS))
            .unwrap_or(false)
    }

    /// The certificates on a token. Private keys are only visible after the login, so before it
    /// (`logged_in` = false) every personal certificate is listed.
    fn certs_of(p: &Pkcs11, slot: Slot, session: &cryptoki::session::Session, logged_in: bool) -> Vec<TokenCert> {
        let label = p.get_token_info(slot).map(|t| t.label().trim().to_string()).unwrap_or_else(|_| "PKCS#11 token".into());
        let pss = supports_pss(p, slot);
        let mut out = Vec::new();
        for c in session.find_objects(&[Attribute::Class(ObjectClass::CERTIFICATE)]).unwrap_or_default() {
            let attrs = session.get_attributes(c, &[AttributeType::Value, AttributeType::Id]).unwrap_or_default();
            let mut der = None;
            let mut id = Vec::new();
            for a in attrs {
                match a {
                    Attribute::Value(v) => der = Some(v),
                    Attribute::Id(v) => id = v,
                    _ => {}
                }
            }
            let Some(der) = der else { continue };
            let f = crate::upstream::x509_fields(&der).unwrap_or_default();
            let (rsa, bits) = if logged_in {
                // only offer certs whose private key is on the token
                let keys = session.find_objects(&[Attribute::Class(ObjectClass::PRIVATE_KEY), Attribute::Id(id.clone())]).unwrap_or_default();
                let Some(&key) = keys.first() else { continue };
                key_shape(session, key)
            } else {
                if crate::certs::details(&der).is_some_and(|d| d.ca) {
                    continue;
                }
                (f.key_type == "RSA", f.key_bits)
            };
            let (subject, issuer, not_after, _fp) = crate::upstream::describe(&der);
            out.push(TokenCert { id: hex(&id), subject, issuer, not_after, not_before: f.not_before, serial: f.serial, algo: algo_label(rsa, bits), store: label.clone(), tls12: rsa && !pss, client_auth: crate::certs::details(&der).map_or(true, |d| d.client_auth) });
        }
        out
    }

    pub fn list(module: &str, token: &str, pin: &str, last_try: bool) -> Result<Vec<TokenCert>> {
        let p = open(module)?;
        let slot = slot_of(&p, token)?;
        let session = p.open_ro_session(slot)?;
        login_ok(&p, slot, &session, pin, last_try)?;
        Ok(certs_of(&p, slot, &session, true))
    }

    pub fn load(rule_id: &str, module: &str, token: &str, key_id_hex: &str, pin: &str, last_try: bool) -> Result<(Identity, TokenCert)> {
        let p = open(module)?;
        let slot = slot_of(&p, token)?;
        let label = p.get_token_info(slot).map(|t| t.label().trim().to_string()).unwrap_or_else(|_| "PKCS#11 token".into());
        let id_bytes = unhex(key_id_hex);
        let session = p.open_ro_session(slot)?;
        login_ok(&p, slot, &session, pin, last_try)?;
        let certs = session.find_objects(&[Attribute::Class(ObjectClass::CERTIFICATE), Attribute::Id(id_bytes.clone())])?;
        let cert = certs.first().ok_or_else(|| anyhow!("no certificate with that id on the token"))?;
        let der = session
            .get_attributes(*cert, &[AttributeType::Value])?
            .into_iter()
            .find_map(|a| if let Attribute::Value(v) = a { Some(v) } else { None })
            .ok_or_else(|| anyhow!("certificate has no value"))?;
        let keys = session.find_objects(&[Attribute::Class(ObjectClass::PRIVATE_KEY), Attribute::Id(id_bytes.clone())])?;
        let key = keys.first().ok_or_else(|| anyhow!("no private key with that id on the token"))?;
        let (rsa, bits) = key_shape(&session, *key);
        let force_tls12 = rsa && !supports_pss(&p, slot); // RSA without PSS → TLS 1.2 only
        let signer = P11Key { ctx: p.clone(), slot, pin: pin.to_string(), id: id_bytes.clone(), rsa, bits, lock: Mutex::new(()) };
        let (subject, issuer, not_after, _fp) = crate::upstream::describe(&der);
        let f = crate::upstream::x509_fields(&der).unwrap_or_default();
        let info = TokenCert { id: key_id_hex.to_string(), subject, issuer, not_after, not_before: f.not_before, serial: f.serial, algo: algo_label(rsa, bits), store: label, tls12: force_tls12, client_auth: crate::certs::details(&der).map_or(true, |d| d.client_auth) };
        let signing: Arc<dyn SigningKey> = Arc::new(signer);
        let chain = vec![CertificateDer::from(der)];
        let ck = certified_key(chain.clone(), signing);
        Ok((Identity { id: rule_id.to_string(), chain, ck, kind: "pkcs11", force_tls12, unlock: None, thumbprint: None, late_cert: false }, info))
    }

    struct P11Key {
        ctx: Arc<Pkcs11>,
        slot: Slot,
        pin: String,
        id: Vec<u8>,
        rsa: bool,
        bits: u32,
        lock: Mutex<()>,
    }
    impl std::fmt::Debug for P11Key {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("P11Key").field("rsa", &self.rsa).field("bits", &self.bits).finish()
        }
    }

    fn hashed(scheme: SignatureScheme, msg: &[u8]) -> Vec<u8> {
        use sha2::{Digest, Sha256, Sha384, Sha512};
        match scheme {
            SignatureScheme::RSA_PKCS1_SHA384 | SignatureScheme::RSA_PSS_SHA384 | SignatureScheme::ECDSA_NISTP384_SHA384 => Sha384::digest(msg).to_vec(),
            SignatureScheme::RSA_PKCS1_SHA512 | SignatureScheme::RSA_PSS_SHA512 => Sha512::digest(msg).to_vec(),
            _ => Sha256::digest(msg).to_vec(),
        }
    }

    impl P11Key {
        /// Sign `message` (the TLS transcript) under `scheme`, returning the TLS-encoded signature.
        fn sign_raw(&self, scheme: SignatureScheme, message: &[u8]) -> Result<Vec<u8>, String> {
            let _g = self.lock.lock().unwrap();
            let session = self.ctx.open_ro_session(self.slot).map_err(|e| e.to_string())?;
            let _ = session.login(UserType::User, Some(&AuthPin::new(self.pin.clone())));
            let keys = session
                .find_objects(&[Attribute::Class(ObjectClass::PRIVATE_KEY), Attribute::Id(self.id.clone())])
                .map_err(|e| e.to_string())?;
            let key = *keys.first().ok_or_else(|| "private key disappeared from the token".to_string())?;
            let sig = if self.rsa {
                let mech = match scheme {
                    SignatureScheme::RSA_PSS_SHA256 => Mechanism::Sha256RsaPkcsPss(pss(MechanismType::SHA256, PkcsMgfType::MGF1_SHA256, 32u32)),
                    SignatureScheme::RSA_PSS_SHA384 => Mechanism::Sha384RsaPkcsPss(pss(MechanismType::SHA384, PkcsMgfType::MGF1_SHA384, 48u32)),
                    SignatureScheme::RSA_PSS_SHA512 => Mechanism::Sha512RsaPkcsPss(pss(MechanismType::SHA512, PkcsMgfType::MGF1_SHA512, 64u32)),
                    SignatureScheme::RSA_PKCS1_SHA384 => Mechanism::Sha384RsaPkcs,
                    SignatureScheme::RSA_PKCS1_SHA512 => Mechanism::Sha512RsaPkcs,
                    _ => Mechanism::Sha256RsaPkcs,
                };
                session.sign(&mech, key, message).map_err(|e| e.to_string())?
            } else {
                // hash ourselves and sign the digest; the token returns raw r‖s
                let digest = hashed(scheme, message);
                let raw = session.sign(&Mechanism::Ecdsa, key, &digest).map_err(|e| e.to_string())?;
                ecdsa_raw_to_der(&raw)
            };
            Ok(sig)
        }
    }

    fn pss(hash: MechanismType, mgf: PkcsMgfType, len: u32) -> PkcsPssParams {
        // CK_ULONG is u32 on Windows (LLP64) but u64 on Unix (LP64); cast through the platform type
        PkcsPssParams { hash_alg: hash, mgf, s_len: (len as std::os::raw::c_ulong).into() }
    }

    impl SigningKey for P11Key {
        fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
            // PKCS#1 first (see the CNG signer): works for every RSA token in TLS 1.2
            let order: &[SignatureScheme] = if self.rsa {
                &[
                    SignatureScheme::RSA_PKCS1_SHA256,
                    SignatureScheme::RSA_PKCS1_SHA384,
                    SignatureScheme::RSA_PKCS1_SHA512,
                    SignatureScheme::RSA_PSS_SHA256,
                    SignatureScheme::RSA_PSS_SHA384,
                    SignatureScheme::RSA_PSS_SHA512,
                ]
            } else if self.bits >= 384 {
                &[SignatureScheme::ECDSA_NISTP384_SHA384]
            } else {
                &[SignatureScheme::ECDSA_NISTP256_SHA256]
            };
            let scheme = *order.iter().find(|s| offered.contains(s))?;
            Some(Box::new(P11Signer {
                key: P11Key { ctx: self.ctx.clone(), slot: self.slot, pin: self.pin.clone(), id: self.id.clone(), rsa: self.rsa, bits: self.bits, lock: Mutex::new(()) },
                scheme,
            }))
        }
        fn algorithm(&self) -> SignatureAlgorithm {
            if self.rsa {
                SignatureAlgorithm::RSA
            } else {
                SignatureAlgorithm::ECDSA
            }
        }
    }

    #[derive(Debug)]
    struct P11Signer {
        key: P11Key,
        scheme: SignatureScheme,
    }
    impl Signer for P11Signer {
        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
            self.key.sign_raw(self.scheme, message).map_err(|e| rustls::Error::General(format!("PKCS#11 token sign failed: {e}")))
        }
        fn scheme(&self) -> SignatureScheme {
            self.scheme
        }
    }

}

#[cfg(test)]
mod tests {
    use super::ecdsa_raw_to_der;

    // Full PKCS#11 signing check: unlock a SoftHSM token, then run an in-memory mutual-TLS handshake
    // where the SERVER verifies the client's CertificateVerify signature. It only passes if the token
    // signed the transcript correctly. Enable with a configured token:
    //   BELCHY_P11_MODULE=/usr/lib/softhsm/libsofthsm2.so BELCHY_P11_PIN=1234 BELCHY_P11_ID=01 \
    //     cargo test pkcs11_token_signs_mtls_handshake -- --ignored --nocapture
    // Two tokens in one module: each is found by its serial number, a wrong PIN is refused and
    // doesn't disturb the other token, and a logout makes the PIN necessary again.
    #[test]
    #[ignore]
    fn pkcs11_two_tokens_and_logout() {
        let (Ok(module), Ok(pin), Ok(second)) = (std::env::var("BELCHY_P11_MODULE"), std::env::var("BELCHY_P11_PIN"), std::env::var("BELCHY_P11_SECOND")) else { return };
        let slots = super::slots_pkcs11(&module).expect("slots");
        let b = slots.iter().find(|s| s.label.trim() == second).expect("second token");
        let a = slots.iter().find(|s| s.label.trim() != second && !s.certs.is_empty()).expect("first token");
        assert!(a.serial != b.serial && b.pin == "ok" && !b.keypad, "{slots:?}");
        let cert = &b.certs[0];
        assert!(cert.client_auth && !a.certs.iter().any(|c| c.id == cert.id), "{slots:?}");
        let e = super::list_pkcs11(&module, &b.serial, "9999", false).unwrap_err().to_string();
        assert!(e.to_lowercase().contains("pin"), "{e}");
        assert!(super::unlock_pkcs11(&module, &a.serial, &cert.id, &pin, false).is_err(), "the key is on the other token");
        super::unlock_pkcs11(&module, &b.serial, &cert.id, &pin, false).expect("unlock");
        let rule = crate::upstream::ClientCertRule { id: "r".into(), module: module.clone(), token: b.serial.clone(), key_id: cert.id.clone(), ..Default::default() };
        assert_eq!(super::pkcs11_unlocked(&rule).expect("unlocked").id, "r");
        assert!(super::pkcs11_unlocked(&crate::upstream::ClientCertRule { token: a.serial.clone(), ..rule.clone() }).is_none());
        // the list can still be read while a token is in use
        assert_eq!(super::slots_pkcs11(&module).expect("slots again").len(), slots.len());
        super::logout_pkcs11(&module, &b.serial);
        assert!(super::pkcs11_unlocked(&rule).is_none());
        assert!(super::list_pkcs11(&module, &b.serial, "9999", false).is_err(), "logged out: the PIN counts again");
    }

    #[test]
    #[ignore]
    fn pkcs11_token_signs_mtls_handshake() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
        use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
        use std::sync::Arc;

        let module = std::env::var("BELCHY_P11_MODULE").expect("set BELCHY_P11_MODULE");
        let pin = std::env::var("BELCHY_P11_PIN").expect("set BELCHY_P11_PIN");
        let want_id = std::env::var("BELCHY_P11_ID").expect("set BELCHY_P11_ID");

        let certs = super::list_pkcs11(&module, "", &pin, false).expect("list token");
        assert!(certs.iter().any(|c| c.id == want_id), "token has no cert with id {want_id}: {certs:?}");
        super::unlock_pkcs11(&module, "", &want_id, &pin, false).expect("unlock token");
        let identity = super::pkcs11_unlocked(&crate::upstream::ClientCertRule { id: "test-rule".into(), module: module.clone(), key_id: want_id.clone(), ..Default::default() }).expect("identity after unlock");

        // a server that REQUIRES a client cert and verifies the handshake signature for real
        #[derive(Debug)]
        struct AnyClient(rustls::crypto::WebPkiSupportedAlgorithms);
        impl ClientCertVerifier for AnyClient {
            fn offer_client_auth(&self) -> bool {
                true
            }
            fn client_auth_mandatory(&self) -> bool {
                true
            }
            fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
                &[]
            }
            fn verify_client_cert(&self, _e: &CertificateDer, _i: &[CertificateDer], _now: rustls::pki_types::UnixTime) -> Result<ClientCertVerified, rustls::Error> {
                Ok(ClientCertVerified::assertion())
            }
            fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer, d: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
                rustls::crypto::verify_tls12_signature(m, c, d, &self.0)
            }
            fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer, d: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
                rustls::crypto::verify_tls13_signature(m, c, d, &self.0)
            }
            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                self.0.supported_schemes()
            }
        }

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let algs = provider.signature_verification_algorithms;
        let server_id = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let server_chain = vec![CertificateDer::from(server_id.cert.der().to_vec())];
        let server_key = PrivateKeyDer::Pkcs8(server_id.key_pair.serialize_der().into());
        let scfg = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(Arc::new(AnyClient(algs)))
            .with_single_cert(server_chain, server_key)
            .unwrap();

        #[derive(Debug)]
        struct NoVerify(Arc<rustls::crypto::CryptoProvider>);
        impl rustls::client::danger::ServerCertVerifier for NoVerify {
            fn verify_server_cert(&self, _e: &CertificateDer, _i: &[CertificateDer], _n: &ServerName, _o: &[u8], _t: rustls::pki_types::UnixTime) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer, d: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
                rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
            }
            fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer, d: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
                rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
            }
            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                self.0.signature_verification_algorithms.supported_schemes()
            }
        }
        let ccfg = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(provider.clone())))
            .with_client_cert_resolver(crate::upstream::resolver(&identity));

        let mut client = rustls::ClientConnection::new(Arc::new(ccfg), ServerName::try_from("localhost").unwrap()).unwrap();
        let mut server = rustls::ServerConnection::new(Arc::new(scfg)).unwrap();
        // pump the handshake through in-memory buffers
        for _ in 0..20 {
            let mut buf = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut buf).unwrap();
            }
            if !buf.is_empty() {
                server.read_tls(&mut &buf[..]).unwrap();
                server.process_new_packets().expect("server handshake");
            }
            let mut buf = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut buf).unwrap();
            }
            if !buf.is_empty() {
                client.read_tls(&mut &buf[..]).unwrap();
                client.process_new_packets().expect("client handshake");
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
        }
        assert!(!client.is_handshaking(), "client handshake did not finish");
        assert!(server.peer_certificates().is_some(), "server did not receive the token client cert");
        println!("OK: the PKCS#11 token signed a complete mutual-TLS handshake that the server verified");
    }

    #[test]
    fn ecdsa_der_roundtrips_and_pads_high_bit() {
        // r has the high bit set (needs a 0x00 pad), s does not
        let mut raw = vec![0u8; 64];
        raw[0] = 0x80; // r = 0x80 00…00  (high bit set → needs a 0x00 pad)
        raw[63] = 0x01; // s = 0x00…00 01  (strips to a single 0x01 byte)
        let der = ecdsa_raw_to_der(&raw);
        assert_eq!(der[0], 0x30); // SEQUENCE
        assert_eq!(der[2], 0x02); // INTEGER r
        assert_eq!(der[3], 33); // 32 bytes + a leading zero
        assert_eq!(der[4], 0x00);
        assert_eq!(der[5], 0x80);
        // s starts right after r
        let s_tag = 4 + 33;
        assert_eq!(der[s_tag], 0x02);
        assert_eq!(der[s_tag + 1], 1); // the single 0x01 byte, zeros stripped
        assert_eq!(der[s_tag + 2], 0x01);
    }
}
