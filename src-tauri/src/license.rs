//! Offline license gate (manual activation, like Burp's). The app can only *verify*: it holds the
//! issuer's public key, computes a machine fingerprint, and checks that a stored activation was
//! signed by the owner for this exact machine and has not expired. Minting keys and signing
//! activations happens only in the owner's `licensegen` tool, which holds the private key.
//!
//! See `license-core` for the token format and `ui/license.html` for the activation window.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use parking_lot::Mutex;
use serde::Serialize;
use sha2::{Digest, Sha256};

use license_core as lic;

/// The owner's Ed25519 public key. The app never holds it as one constant: `protect` rebuilds it
/// from two shares (a single 32-byte run would be an easy target to swap for a cracker's own key).
fn issuer() -> [u8; 32] {
    crate::protect::issuer_key()
}

/// After an activation's expiry, Belchy still runs for this long (shown as a warning) so a wrong
/// system clock or a licence that lapses mid-engagement doesn't lock someone out on the spot.
const GRACE_SECS: i64 = 3 * 86_400;

// ---- editions & feature flags ------------------------------------------------------------------

/// The tier a licence grants. It comes from the owner-signed activation (so it can't be edited
/// without breaking the signature); an unknown edition string counts as the most limited one.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Edition {
    Trial,
    Pro,
    Team,
}

impl Edition {
    pub const ALL: [Edition; 3] = [Edition::Trial, Edition::Pro, Edition::Team];

    pub fn parse(s: &str) -> Edition {
        match s.trim().to_ascii_lowercase().as_str() {
            "team" | "enterprise" => Edition::Team,
            "pro" | "professional" => Edition::Pro,
            _ => Edition::Trial,
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Edition::Trial => "trial",
            Edition::Pro => "pro",
            Edition::Team => "team",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Edition::Trial => "Trial",
            Edition::Pro => "Pro",
            Edition::Team => "Team",
        }
    }

    fn code(self) -> u8 {
        self as u8 + 1
    }

    fn from_code(c: u8) -> Option<Edition> {
        Edition::ALL.get((c as usize).checked_sub(1)?).copied()
    }
}

/// A tool or capability that only some editions include. Everything not listed here is in every
/// edition. To change what a tier gets, change `min_edition` — the UI and the backend checks both
/// read it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Feature {
    Nuclei,
    Assistant,
    AuthMatrix,
    /// saved projects in MongoDB (Trial runs temporary projects only)
    Projects,
    /// projects on a MongoDB server on another machine, shared by a team
    SharedProjects,
}

impl Feature {
    pub const ALL: [Feature; 5] = [Feature::Nuclei, Feature::Assistant, Feature::AuthMatrix, Feature::Projects, Feature::SharedProjects];

    pub fn key(self) -> &'static str {
        match self {
            Feature::Nuclei => "nuclei",
            Feature::Assistant => "assistant",
            Feature::AuthMatrix => "auth_matrix",
            Feature::Projects => "projects",
            Feature::SharedProjects => "shared_projects",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Feature::Nuclei => "Nuclei templates",
            Feature::Assistant => "AI Assistant",
            Feature::AuthMatrix => "Auth matrix",
            Feature::Projects => "Saved projects (MongoDB)",
            Feature::SharedProjects => "Shared projects on a remote MongoDB",
        }
    }

    pub fn min_edition(self) -> Edition {
        match self {
            Feature::Nuclei | Feature::Assistant | Feature::AuthMatrix | Feature::Projects => Edition::Pro,
            Feature::SharedProjects => Edition::Team,
        }
    }
}

/// The running licence's edition (0 = not licensed). Set by `Manager::refresh`, read on hot paths.
static EDITION: AtomicU8 = AtomicU8::new(0);

/// The licensed edition, or None while the app is not licensed.
pub fn edition() -> Option<Edition> {
    Edition::from_code(EDITION.load(Ordering::SeqCst))
}

pub fn allows(f: Feature) -> bool {
    edition().map_or(false, |e| e >= f.min_edition())
}

/// Err with a readable message when the licence's edition doesn't include `f`.
pub fn require(f: Feature) -> Result<(), String> {
    match edition() {
        Some(e) if e >= f.min_edition() => Ok(()),
        Some(e) => Err(format!("{} is not included in Belchy {} — it needs the {} edition.", f.label(), e.label(), f.min_edition().label())),
        None => Err(crate::obf!("Belchy is not activated.")),
    }
}

/// One row of the edition's feature list (Settings › License, locked tool pages).
#[derive(Serialize, Clone)]
pub struct FeatureInfo {
    pub key: &'static str,
    pub label: &'static str,
    pub enabled: bool,
    /// the edition that includes it
    pub needs: &'static str,
}

fn feature_list(e: Option<Edition>) -> Vec<FeatureInfo> {
    Feature::ALL
        .iter()
        .map(|f| FeatureInfo { key: f.key(), label: f.label(), enabled: e.map_or(false, |e| e >= f.min_edition()), needs: f.min_edition().label() })
        .collect()
}

/// Is this MongoDB connection string on this machine? (`mongodb+srv://` is always remote)
pub fn mongo_uri_is_local(uri: &str) -> bool {
    let u = uri.trim();
    let Some(rest) = u.strip_prefix("mongodb://") else { return false };
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    let hosts = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    !hosts.is_empty()
        && hosts.split(',').all(|h| {
            let h = h.trim();
            let name = if let Some(v6) = h.strip_prefix('[') { v6.split(']').next().unwrap_or("") } else { h.split(':').next().unwrap_or("") };
            let name = name.to_ascii_lowercase();
            name == "localhost" || name.parse::<std::net::IpAddr>().map_or(false, |ip| ip.is_loopback())
        })
}

/// Project storage at `uri` needs Pro, and Team when the server is on another machine.
pub fn require_projects(uri: &str) -> Result<(), String> {
    require(Feature::Projects)?;
    if !mongo_uri_is_local(uri) {
        require(Feature::SharedProjects)?;
    }
    Ok(())
}

/// What the stored `license.lic` holds: the pasted key and the owner-signed activation for it.
#[derive(Serialize, serde::Deserialize)]
struct Stored {
    key: String,
    activation: String,
}

#[derive(Serialize, Clone)]
pub struct Status {
    /// may the app run? (valid, machine-matched, unexpired activation)
    pub licensed: bool,
    /// "active" | "grace" | "none" | "expired" | "machine_mismatch" | "invalid" | "reactivate"
    pub state: String,
    pub name: Option<String>,
    pub edition: Option<String>,
    /// the edition as Belchy understands it ("trial" | "pro" | "team"); None while not licensed
    pub edition_key: Option<&'static str>,
    pub edition_label: Option<&'static str>,
    /// what this edition includes
    pub features: Vec<FeatureInfo>,
    /// unix seconds
    pub expires: Option<i64>,
    /// days until expiry (negative once expired, during the grace window)
    pub days_left: Option<i64>,
    /// while in the grace window: whole days of grace remaining
    pub grace_days_left: Option<i64>,
    /// short, shown in the activation window so the owner can match the request
    pub fp_short: String,
    /// anti-tamper state (Settings › License)
    pub protection: String,
}

/// The activation request shown to the user after they paste a (valid) license key.
#[derive(Serialize)]
pub struct Request {
    pub request: String,
    pub name: String,
    pub edition: String,
    pub key_expires: i64,
    pub key_days_left: i64,
    pub fp_short: String,
}

pub struct Manager {
    data_dir: PathBuf,
    fp: String,
    licensed: AtomicBool,
    /// the key the user just submitted and the nonce we put in its request, awaiting a response
    pending: Mutex<Option<(String, String)>>,
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

/// Classify an activation that expires at `expires`, as of `now`: still active, in the post-expiry
/// grace window (still usable, with a warning), or fully expired (locked out). Returns (state, ok).
fn classify(expires: i64, now: i64) -> (&'static str, bool) {
    if expires < now - GRACE_SECS {
        ("expired", false)
    } else if expires < now {
        ("grace", true)
    } else {
        ("active", true)
    }
}

impl Manager {
    pub fn new(data_dir: &Path) -> Self {
        Manager {
            data_dir: data_dir.to_path_buf(),
            fp: machine_fingerprint(data_dir),
            licensed: AtomicBool::new(false),
            pending: Mutex::new(None),
        }
    }

    fn set_unlicensed(&self) {
        self.licensed.store(false, Ordering::SeqCst);
        EDITION.store(0, Ordering::SeqCst);
    }

    pub fn is_licensed(&self) -> bool {
        self.licensed.load(Ordering::SeqCst)
    }

    fn file(&self) -> PathBuf {
        self.data_dir.join(crate::obf!("license.lic"))
    }

    /// Read and fully validate the stored activation. Sets the licensed flag and returns the status.
    pub fn refresh(&self) -> Status {
        let fp_short: String = self.fp.chars().take(12).collect();
        let bad = |state: &str| Status {
            licensed: false,
            state: state.to_string(),
            name: None,
            edition: None,
            edition_key: None,
            edition_label: None,
            features: feature_list(None),
            expires: None,
            days_left: None,
            grace_days_left: None,
            fp_short: fp_short.clone(),
            protection: crate::protect::summary(),
        };
        let Ok(text) = std::fs::read_to_string(self.file()) else {
            self.set_unlicensed();
            return bad("none");
        };
        let Ok(stored) = serde_json::from_str::<Stored>(&text) else {
            self.set_unlicensed();
            return bad("invalid");
        };
        // the activation must be genuinely signed, and the key it names must also be genuine
        let (Ok(act), Ok(key)) = (
            lic::verify_activation(&issuer(), &stored.activation),
            lic::verify_license(&issuer(), &stored.key),
        ) else {
            self.set_unlicensed();
            return bad("invalid");
        };
        if act.lid != key.lid {
            self.set_unlicensed();
            return bad("invalid");
        }
        if act.fp != self.fp {
            self.set_unlicensed();
            return bad("machine_mismatch");
        }
        let now = now();
        let (state, ok) = classify(act.expires, now);
        // protected builds: the activation must carry the owner's unlock secret for this machine
        // (activations signed before it existed need a one-time re-activation)
        if ok && !crate::protect::set_secret(lic::open_unlock(&act.unlock, &self.fp)) {
            self.set_unlicensed();
            let mut st = bad("reactivate");
            st.name = Some(act.name);
            st.edition = Some(act.edition);
            return st;
        }
        self.licensed.store(ok, Ordering::SeqCst);
        let ed = Edition::parse(&act.edition);
        EDITION.store(if ok { ed.code() } else { 0 }, Ordering::SeqCst);
        Status {
            licensed: ok,
            state: state.to_string(),
            name: Some(act.name),
            edition: Some(act.edition),
            edition_key: Some(ed.key()),
            edition_label: Some(ed.label()),
            features: feature_list(ok.then_some(ed)),
            expires: Some(act.expires),
            days_left: Some((act.expires - now).div_euclid(86_400)),
            grace_days_left: (state == "grace").then(|| ((act.expires + GRACE_SECS) - now).div_euclid(86_400)),
            fp_short,
            protection: crate::protect::summary(),
        }
    }

    /// A fresh activation request for the key already stored on this machine (re-activation of an
    /// install whose activation predates this version's protection).
    pub fn begin_reactivation(&self) -> Result<Request, String> {
        let text = std::fs::read_to_string(self.file()).map_err(|_| "no stored licence key on this machine".to_string())?;
        let stored: Stored = serde_json::from_str(&text).map_err(|_| "the stored licence is unreadable".to_string())?;
        self.begin_activation(&stored.key)
    }

    /// Verify a pasted license key and produce this machine's activation request for the owner.
    pub fn begin_activation(&self, key_blob: &str) -> Result<Request, String> {
        let key = lic::verify_license(&issuer(), key_blob)?;
        if key.expires < now() {
            return Err("this license key has expired.".to_string());
        }
        let nonce = self.new_nonce();
        let req = lic::ActivationRequest {
            v: lic::TOKEN_VERSION,
            license: key_blob.chars().filter(|c| !c.is_whitespace()).collect(),
            fp: self.fp.clone(),
            nonce: nonce.clone(),
            app: env!("CARGO_PKG_VERSION").to_string(),
        };
        let blob = lic::encode_request(&req)?;
        *self.pending.lock() = Some((req.license.clone(), nonce));
        Ok(Request {
            request: lic::wrap(&blob, 72),
            name: key.name,
            edition: key.edition,
            key_expires: key.expires,
            key_days_left: (key.expires - now()) / 86_400,
            fp_short: self.fp.chars().take(12).collect(),
        })
    }

    /// Verify an owner-signed activation response against the pending request, and store it on success.
    pub fn complete_activation(&self, response: &str) -> Result<Status, String> {
        let act = lic::verify_activation(&issuer(), response)?;
        let pending = self.pending.lock().clone();
        let Some((key_blob, nonce)) = pending else {
            return Err("paste your license key first, then its activation response.".to_string());
        };
        let key = lic::verify_license(&issuer(), &key_blob)?;
        if act.lid != key.lid {
            return Err("this activation is for a different license key.".to_string());
        }
        if act.nonce != nonce {
            return Err("this activation does not match the request shown above. Generate a fresh request and try again.".to_string());
        }
        if act.fp != self.fp {
            return Err("this activation was issued for a different machine.".to_string());
        }
        if act.expires < now() {
            return Err("this activation has already expired.".to_string());
        }
        if crate::protect::PROTECTED && lic::open_unlock(&act.unlock, &self.fp).map(|s| lic::unlock_check(&s)).is_none() {
            return Err("this activation was made with an older licensing tool — ask the owner to sign the request again.".to_string());
        }
        let stored = Stored { key: key_blob, activation: response.chars().filter(|c| !c.is_whitespace()).collect() };
        let tmp = self.file().with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_string(&stored).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, self.file()).map_err(|e| e.to_string())?;
        *self.pending.lock() = None;
        Ok(self.refresh())
    }

    fn new_nonce(&self) -> String {
        // 16 random bytes via the OS CSPRNG (ring), hex
        use ring::rand::SecureRandom;
        let mut b = [0u8; 16];
        let _ = ring::rand::SystemRandom::new().fill(&mut b);
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}

/// A stable, balanced per-machine fingerprint (hex sha-256). Survives app reinstalls and most
/// hardware swaps; a new machine or OS reinstall changes it and needs re-activation.
fn machine_fingerprint(data_dir: &Path) -> String {
    let mut parts: Vec<String> = Vec::new();

    #[cfg(windows)]
    {
        if let Some(g) = windows_machine_guid() {
            parts.push(format!("mg:{g}"));
        }
        if let Some(v) = windows_volume_serial() {
            parts.push(format!("vs:{v}"));
        }
    }

    #[cfg(target_os = "linux")]
    {
        for p in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
            if let Ok(s) = std::fs::read_to_string(p) {
                let s = s.trim();
                if !s.is_empty() {
                    parts.push(format!("mi:{s}"));
                    break;
                }
            }
        }
        if let Ok(s) = std::fs::read_to_string("/sys/class/dmi/id/product_uuid") {
            let s = s.trim();
            if !s.is_empty() {
                parts.push(format!("pu:{s}"));
            }
        }
    }

    // Fallback: if nothing stable was found, keep a random per-install id in the data dir so the
    // fingerprint is at least constant on this install rather than empty.
    if parts.is_empty() {
        let f = data_dir.join(".machine");
        let id = std::fs::read_to_string(&f).ok().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| {
            use ring::rand::SecureRandom;
            let mut b = [0u8; 16];
            let _ = ring::rand::SystemRandom::new().fill(&mut b);
            let s: String = b.iter().map(|x| format!("{x:02x}")).collect();
            let _ = std::fs::write(&f, &s);
            s
        });
        parts.push(format!("rnd:{}", id.trim()));
    }

    let mut h = Sha256::new();
    h.update(b"belchy.machine.v1\n");
    h.update(parts.join("|").as_bytes());
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(windows)]
fn windows_machine_guid() -> Option<String> {
    let hklm = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE);
    let key = hklm.open_subkey("SOFTWARE\\Microsoft\\Cryptography").ok()?;
    key.get_value::<String, _>("MachineGuid").ok().filter(|s| !s.is_empty())
}

#[cfg(windows)]
fn windows_volume_serial() -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationW;
    let root: Vec<u16> = std::ffi::OsStr::new("C:\\").encode_wide().chain(std::iter::once(0)).collect();
    let mut serial: u32 = 0;
    let ok = unsafe {
        GetVolumeInformationW(
            root.as_ptr(),
            std::ptr::null_mut(),
            0,
            &mut serial,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
        )
    };
    if ok != 0 && serial != 0 {
        Some(format!("{serial:08x}"))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_stable_and_nonempty() {
        let dir = std::env::temp_dir();
        let a = machine_fingerprint(&dir);
        let b = machine_fingerprint(&dir);
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn grace_window_classification() {
        let now = 1_000_000_000;
        assert_eq!(classify(now + 86_400, now), ("active", true)); // a day left
        assert_eq!(classify(now, now), ("active", true)); // exactly now = still active
        assert_eq!(classify(now - 1, now), ("grace", true)); // just expired → grace, still usable
        assert_eq!(classify(now - 2 * 86_400, now), ("grace", true)); // 2 days past, within 3-day grace
        assert_eq!(classify(now - GRACE_SECS - 1, now), ("expired", false)); // past grace → locked
    }

    #[test]
    fn editions_and_features() {
        assert_eq!(Edition::parse("PRO"), Edition::Pro);
        assert_eq!(Edition::parse(" team "), Edition::Team);
        assert_eq!(Edition::parse("trial"), Edition::Trial);
        assert_eq!(Edition::parse("whatever"), Edition::Trial); // unknown = most limited
        for e in Edition::ALL {
            assert_eq!(Edition::from_code(e.code()), Some(e));
        }
        assert_eq!(Edition::from_code(0), None);
        let trial: Vec<_> = feature_list(Some(Edition::Trial)).into_iter().filter(|f| f.enabled).collect();
        assert!(trial.is_empty());
        let pro = feature_list(Some(Edition::Pro));
        assert!(pro.iter().find(|f| f.key == "nuclei").unwrap().enabled);
        assert!(!pro.iter().find(|f| f.key == "shared_projects").unwrap().enabled);
        assert!(feature_list(Some(Edition::Team)).iter().all(|f| f.enabled));
        assert!(feature_list(None).iter().all(|f| !f.enabled));
    }

    #[test]
    fn mongo_locality() {
        assert!(mongo_uri_is_local("mongodb://127.0.0.1:27017"));
        assert!(mongo_uri_is_local("mongodb://localhost"));
        assert!(mongo_uri_is_local("mongodb://user:p%40ss@localhost:27017/belchy?authSource=admin"));
        assert!(mongo_uri_is_local("mongodb://[::1]:27017"));
        assert!(mongo_uri_is_local("mongodb://127.0.0.1:27017,localhost:27018/?replicaSet=rs"));
        assert!(!mongo_uri_is_local("mongodb://10.0.0.5:27017"));
        assert!(!mongo_uri_is_local("mongodb://localhost:27017,db.team.lan:27017"));
        assert!(!mongo_uri_is_local("mongodb+srv://cluster0.example.net"));
        assert!(!mongo_uri_is_local("mongodb://127.0.0.1.evil.example"));
        assert!(!mongo_uri_is_local(""));
    }

    #[test]
    fn unlicensed_by_default() {
        let dir = std::env::temp_dir().join(format!("belchy-lic-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let m = Manager::new(&dir);
        let s = m.refresh();
        assert!(!s.licensed);
        assert_eq!(s.state, "none");
        assert!(!m.is_licensed());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
