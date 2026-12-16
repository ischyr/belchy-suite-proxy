//! Licence protection (anti-tamper). Layers, so that patching any single place is not enough:
//!
//! 1. **Data only a valid activation unlocks.** In protected builds the built-in data in
//!    `assets/protected/` (default checks, the native scans' wordlists, starter wordlists, the
//!    Assistant's check guide) is encrypted with the owner's unlock secret. Every activation the
//!    owner signs carries that secret for one machine; nothing else in the binary does. A build
//!    with its licence check patched out — or a forged licence — never gets it.
//! 2. **Owner seal.** Release builds carry an Ed25519 signature (by the issuer key) over their own
//!    code sections. At startup and later at random times Belchy re-hashes its executable and
//!    verifies it; a modified binary can't be re-sealed without the owner's private key.
//! 3. **Many checks.** `guard!()` expands inline at each tool entry point, `guard_strong!()` also
//!    re-checks the unlock secret itself, and a watchdog re-verifies the licence, the seal and the
//!    debugger state at random intervals.
//! 4. **Debugger detection** (release builds).
//! 5. **Obfuscation.** Licence strings are stored encrypted (`obf!`), and the issuer public key is
//!    kept as two XOR shares instead of 32 plain bytes.
//!
//! A detection doesn't announce itself on the spot: protected features stop working at once, and
//! the "integrity" message appears later, so the cause is hard to pin down.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::{Mutex, RwLock};

mod gen {
    include!(concat!(env!("OUT_DIR"), "/protect_gen.rs"));
}
pub use gen::PROTECTED;

static BUNDLE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/assets.bin"));

/// The owner-seal bytes (magic + signature), filled in after linking by `belchy-licensegen seal`.
#[used]
static SEAL: [u8; gen::SEAL_INIT.len()] = gen::SEAL_INIT;

// ---- string obfuscation -------------------------------------------------------------------------

/// Encrypts a string literal at compile time; it is decrypted only when used.
#[macro_export]
macro_rules! obf {
    ($s:literal) => {{
        const N: usize = $s.len();
        const E: [u8; N] = $crate::protect::enc::<N>($s.as_bytes());
        $crate::protect::dec(&E)
    }};
}

#[doc(hidden)]
pub const fn enc<const N: usize>(s: &[u8]) -> [u8; N] {
    let mut o = [0u8; N];
    let mut x = gen::OBF_KEY;
    let mut i = 0;
    while i < N {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        o[i] = s[i] ^ (x as u8);
        i += 1;
    }
    o
}

#[doc(hidden)]
#[inline(never)]
pub fn dec(e: &[u8]) -> String {
    // black_box: keep the compiler from folding the decryption back into a plain literal
    let mut x = std::hint::black_box(gen::OBF_KEY);
    let e = std::hint::black_box(e);
    let mut o = Vec::with_capacity(e.len());
    for b in e {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        o.push(b ^ (x as u8));
    }
    String::from_utf8_lossy(&o).into_owned()
}

/// The issuer's public key, rebuilt from its two shares.
#[inline(never)]
pub fn issuer_key() -> [u8; 32] {
    let a = std::hint::black_box(gen::PK_A);
    let b = std::hint::black_box(gen::PK_B);
    let mut k = [0u8; 32];
    for i in 0..32 {
        k[i] = a[i] ^ b[i];
    }
    k
}

// ---- state ----------------------------------------------------------------------------------------

/// Why protection tripped (0 = it didn't): 1 seal, 2 debugger, 3 licence vanished mid-run.
static POISON: AtomicU8 = AtomicU8::new(0);
static UNLOCKED: AtomicBool = AtomicBool::new(false);
static SECRET: Mutex<Option<[u8; 32]>> = Mutex::new(None);
static ASSETS: RwLock<Option<Arc<HashMap<String, Vec<u8>>>>> = RwLock::new(None);
static APP: std::sync::OnceLock<tauri::AppHandle> = std::sync::OnceLock::new();

fn parse_bundle(b: &[u8]) -> Option<HashMap<String, Vec<u8>>> {
    let rd = |o: usize, n: usize| b.get(o..o + n);
    let count = u32::from_le_bytes(rd(0, 4)?.try_into().ok()?) as usize;
    let mut at = 4;
    let mut out = HashMap::with_capacity(count);
    for _ in 0..count {
        let nl = u16::from_le_bytes(rd(at, 2)?.try_into().ok()?) as usize;
        let name = String::from_utf8(rd(at + 2, nl)?.to_vec()).ok()?;
        at += 2 + nl;
        let dl = u32::from_le_bytes(rd(at, 4)?.try_into().ok()?) as usize;
        let data = rd(at + 4, dl)?.to_vec();
        at += 4 + dl;
        out.insert(name, data);
    }
    Some(out)
}

/// Hands over the activation's unlock secret (protected builds). Returns whether it is the right
/// one; the protected data becomes readable only then.
pub fn set_secret(secret: Option<[u8; 32]>) -> bool {
    if !PROTECTED {
        UNLOCKED.store(true, Ordering::SeqCst);
        return true;
    }
    let Some(s) = secret else { return false };
    if POISON.load(Ordering::SeqCst) != 0 || license_core::unlock_check(&s) != gen::UNLOCK_CHECK {
        return false;
    }
    let mut data = BUNDLE.to_vec();
    license_core::bundle_xor(&s, &mut data);
    let Some(map) = parse_bundle(&data) else { return false };
    *ASSETS.write() = Some(Arc::new(map));
    *SECRET.lock() = Some(s);
    UNLOCKED.store(true, Ordering::SeqCst);
    true
}

fn assets() -> Option<Arc<HashMap<String, Vec<u8>>>> {
    if !PROTECTED {
        // readable as-is in development builds
        let mut g = ASSETS.write();
        if g.is_none() {
            *g = parse_bundle(BUNDLE).map(Arc::new);
        }
        return g.clone();
    }
    if !UNLOCKED.load(Ordering::SeqCst) || POISON.load(Ordering::SeqCst) != 0 {
        return None;
    }
    ASSETS.read().clone()
}

/// One built-in data file (`assets/protected/<name>`), when this install may read it.
pub fn asset(name: &str) -> Option<String> {
    assets()?.get(name).map(|b| String::from_utf8_lossy(b).into_owned())
}

/// Every built-in data file under `prefix`, sorted by name.
pub fn assets_under(prefix: &str) -> Vec<(String, String)> {
    let Some(a) = assets() else { return Vec::new() };
    let mut v: Vec<(String, String)> = a.iter().filter(|(k, _)| k.starts_with(prefix)).map(|(k, b)| (k[prefix.len()..].to_string(), String::from_utf8_lossy(b).into_owned())).collect();
    v.sort();
    v
}

/// Protection tripped: drop the secret and the decrypted data now; tell the user later.
pub fn poison(code: u8) {
    if POISON.compare_exchange(0, code, Ordering::SeqCst, Ordering::SeqCst).is_err() {
        return;
    }
    UNLOCKED.store(false, Ordering::SeqCst);
    if let Some(s) = SECRET.lock().as_mut() {
        s.fill(0);
    }
    *SECRET.lock() = None;
    *ASSETS.write() = None;
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(jitter(25, 110)));
        if let Some(app) = APP.get() {
            use tauri::Emitter;
            let _ = app.emit("license:integrity", ());
        }
    });
}

pub fn poisoned() -> bool {
    POISON.load(Ordering::SeqCst) != 0
}

/// Seal state seen at startup: 0 not enforced in this build, 1 verified, 2 failed.
static SEALED: AtomicU8 = AtomicU8::new(0);

/// One line for Settings › License.
pub fn summary() -> String {
    if !PROTECTED {
        return "Development build (unprotected)".into();
    }
    let seal = match SEALED.load(Ordering::SeqCst) {
        1 => "sealed",
        2 => "seal check failed",
        _ => "not sealed",
    };
    let data = if poisoned() {
        "licensed data locked (integrity)"
    } else if UNLOCKED.load(Ordering::SeqCst) {
        "licensed data unlocked"
    } else {
        "licensed data locked"
    };
    format!("Protected build · {seal} · {data}")
}

/// Cheap check, expanded at every guarded entry point (see `guard!`).
#[inline(always)]
pub fn ok() -> bool {
    crate::license::edition().is_some() && POISON.load(Ordering::Relaxed) == 0 && (!PROTECTED || UNLOCKED.load(Ordering::Relaxed))
}

/// Also re-derives the unlock check from the secret itself (a flipped flag isn't enough).
#[inline(always)]
pub fn ok_strong() -> bool {
    ok() && (!PROTECTED || SECRET.lock().map_or(false, |s| license_core::unlock_check(&s) == std::hint::black_box(gen::UNLOCK_CHECK)))
}

/// `guard!()` at the top of a command: refuse unless licensed (inlined at each use).
#[macro_export]
macro_rules! guard {
    () => {
        if !$crate::protect::ok() {
            return Err($crate::obf!("Belchy is not activated."));
        }
    };
    (strong) => {
        if !$crate::protect::ok_strong() {
            return Err($crate::obf!("Belchy is not activated."));
        }
    };
}

// ---- integrity + debugger -------------------------------------------------------------------------

/// Verifies the owner seal of this executable. None: not enforced in this build.
pub fn seal_ok() -> Option<bool> {
    if !gen::REQUIRE_SEAL {
        return None;
    }
    let exe = std::env::current_exe().ok()?;
    let file = std::fs::read(exe).ok()?;
    // the marker comes from our own seal bytes, so it appears exactly once in the file
    let magic: Vec<u8> = (0..16).map(|i| unsafe { std::ptr::read_volatile(SEAL.as_ptr().add(i)) }).collect();
    Some(license_core::seal_valid(&issuer_key(), &file, &magic).unwrap_or(false))
}

/// Is a debugger attached? (always false in debug builds)
pub fn debugger() -> bool {
    if cfg!(debug_assertions) {
        return false;
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Diagnostics::Debug::{CheckRemoteDebuggerPresent, IsDebuggerPresent};
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        let mut remote = 0;
        unsafe {
            if IsDebuggerPresent() != 0 {
                return true;
            }
            if CheckRemoteDebuggerPresent(GetCurrentProcess(), &mut remote) != 0 && remote != 0 {
                return true;
            }
        }
        false
    }
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| s.lines().find(|l| l.starts_with("TracerPid:")).map(|l| l[10..].trim() != "0"))
            .unwrap_or(false)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        false
    }
}

fn jitter(lo: u64, hi: u64) -> u64 {
    let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos() as u64).unwrap_or(7);
    lo + n % (hi - lo + 1)
}

/// Starts the background checks: the seal once at startup, then the licence, the seal and the
/// debugger again at random intervals.
pub fn start(app: tauri::AppHandle, lic: Arc<crate::license::Manager>) {
    let _ = APP.set(app);
    std::thread::spawn(move || {
        match seal_ok() {
            Some(true) => SEALED.store(1, Ordering::SeqCst),
            Some(false) => {
                SEALED.store(2, Ordering::SeqCst);
                poison(1);
            }
            None => {}
        }
        if debugger() {
            std::thread::sleep(Duration::from_secs(jitter(5, 40)));
            poison(2);
        }
        loop {
            std::thread::sleep(Duration::from_secs(jitter(240, 900)));
            let was = lic.is_licensed();
            let now = lic.refresh().licensed;
            if was && !now && crate::license::edition().is_none() {
                // the activation stopped verifying mid-run (file swapped / edited)
                poison(3);
            }
            if debugger() {
                poison(2);
            }
            if jitter(0, 3) == 0 && seal_ok() == Some(false) {
                poison(1);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn obfuscated_strings_round_trip() {
        assert_eq!(crate::obf!("Belchy is not activated."), "Belchy is not activated.");
        assert_eq!(crate::obf!(""), "");
        // the stored bytes are not the plain text
        const E: [u8; 11] = enc::<11>(b"license.lic");
        assert_ne!(&E, b"license.lic");
    }

    #[test]
    fn issuer_key_is_rebuilt_from_shares() {
        assert_eq!(issuer_key(), license_core::ISSUER_PUBLIC_KEY);
        assert_ne!(gen::PK_A, license_core::ISSUER_PUBLIC_KEY);
        assert_ne!(gen::PK_B, license_core::ISSUER_PUBLIC_KEY);
    }

    #[test]
    fn dev_build_assets_are_readable() {
        if PROTECTED {
            return;
        }
        assert!(set_secret(None));
        assert_eq!(assets_under("checks/").len(), 87);
        assert!(asset("native/params.txt").unwrap().lines().count() > 100);
        assert!(asset("check_guide.txt").unwrap().contains("BELCHY CHECK FORMAT"));
    }

    #[test]
    fn seal_marker_is_the_seal_bytes() {
        assert_eq!(&SEAL[..16], &license_core::SEAL_MAGIC);
        assert_eq!(gen::REQUIRE_SEAL, false); // tests are never built with the seal enforced
    }
}
