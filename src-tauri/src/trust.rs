//! Installing / removing the Belchy CA in OS and browser trust stores.
//!
//! * Windows: Current User › Trusted Root store (`certutil.exe -user`), used by Chrome/Edge
//!   (and Firefox via `security.enterprise_roots.enabled`).
//! * Linux (Kali): NSS databases — `~/.pki/nssdb` (Chromium/Chrome) and every Firefox profile —
//!   via NSS `certutil` (package `libnss3-tools`), no root needed. Optionally the system store
//!   (`/usr/local/share/ca-certificates` + `update-ca-certificates`, through `pkexec`).
//! * macOS: login keychain via `security`.

use std::ffi::OsStr;
use std::path::PathBuf;
use std::process::Command;

use serde::Serialize;

use crate::ca::CA_NAME;

/// Paths and identifiers of the active CA certificate.
#[allow(dead_code)] // pem / pem_text / fingerprint are only used by the Linux backend
pub struct CaFiles {
    pub der: PathBuf,
    pub pem: PathBuf,
    pub pem_text: String,
    /// SHA-256, upper-case hex with colons
    pub fingerprint: String,
    /// SHA-1, lower-case hex
    pub sha1: String,
}

#[derive(Serialize)]
pub struct Store {
    pub id: String,
    pub label: String,
    pub installed: bool,
    /// true for stores changed by the "system" scope (needs admin rights)
    pub system: bool,
}

#[derive(Serialize)]
pub struct TrustStatus {
    pub platform: &'static str,
    pub stores: Vec<Store>,
    /// set when a required tool is missing, e.g. "sudo apt install libnss3-tools"
    pub missing_tool: Option<String>,
}

pub fn run<I, S>(program: impl AsRef<OsStr>, args: I) -> Result<String, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut cmd = Command::new(program.as_ref());
    cmd.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let out = cmd
        .output()
        .map_err(|e| format!("could not run {}: {e}", program.as_ref().to_string_lossy()))?;
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    if out.status.success() {
        Ok(text)
    } else {
        Err(text.trim().to_string())
    }
}

/// Finds an executable in PATH plus the usual system dirs (GUI apps often get a short PATH).
pub fn which(name: &str) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    if cfg!(unix) {
        for d in ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin", "/snap/bin"] {
            dirs.push(PathBuf::from(d));
        }
    }
    let exe = if cfg!(windows) { format!("{name}.exe") } else { name.to_string() };
    dirs.into_iter().map(|d| d.join(&exe)).find(|p| p.is_file())
}

#[cfg(unix)]
pub fn is_root() -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").map(|m| m.uid() == 0).unwrap_or(false)
}

#[cfg(not(unix))]
pub fn is_root() -> bool {
    false
}

fn normalize_hex(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_ascii_uppercase()
}

// =============================================================================== Windows
#[cfg(windows)]
mod imp {
    use super::*;

    fn store_has(sha1: &str) -> bool {
        run("certutil", ["-user", "-store", "Root", CA_NAME])
            .map(|t| normalize_hex(&t).contains(&sha1.to_ascii_uppercase()))
            .unwrap_or(false)
    }

    pub fn status(f: &CaFiles) -> TrustStatus {
        TrustStatus {
            platform: "windows",
            stores: vec![Store {
                id: "windows-user".into(),
                label: "Windows trust store (Chrome, Edge, Firefox via enterprise roots)".into(),
                installed: store_has(&f.sha1),
                system: false,
            }],
            missing_tool: None,
        }
    }

    pub fn install(f: &CaFiles, _scope: &str) -> Result<String, String> {
        run("certutil", [OsStr::new("-user"), OsStr::new("-addstore"), OsStr::new("Root"), f.der.as_os_str()])?;
        Ok("Installed into Windows › Current User › Trusted Root Certification Authorities. Restart your browsers.".into())
    }

    pub fn uninstall(_scope: &str) -> Result<String, String> {
        run("certutil", ["-user", "-delstore", "Root", CA_NAME])?;
        Ok("Removed the Belchy CA from the Windows trust store.".into())
    }
}

// =============================================================================== Linux
#[cfg(all(unix, not(target_os = "macos")))]
pub mod imp {
    use super::*;
    use std::fs;
    use std::path::Path;

    pub const SYSTEM_CERT: &str = "/usr/local/share/ca-certificates/belchy-ca.crt";
    const NSS_HINT: &str = "NSS certutil is missing — install it with: sudo apt install libnss3-tools";

    pub struct NssDb {
        pub id: String,
        pub label: String,
        pub dir: PathBuf,
    }

    /// Chromium's shared NSS DB plus every Firefox profile we can find (regular, snap, flatpak).
    pub fn nss_dbs() -> Vec<NssDb> {
        let mut v = Vec::new();
        let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else { return v };
        v.push(NssDb {
            id: "nss-chromium".into(),
            label: "Chromium / Chrome / Brave (~/.pki/nssdb)".into(),
            dir: home.join(".pki/nssdb"),
        });
        for base in [
            ".mozilla/firefox",
            "snap/firefox/common/.mozilla/firefox",
            ".var/app/org.mozilla.firefox/.mozilla/firefox",
        ] {
            let Ok(rd) = fs::read_dir(home.join(base)) else { continue };
            let mut profiles: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| p.join("cert9.db").exists()).collect();
            profiles.sort();
            for p in profiles {
                let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                v.push(NssDb {
                    id: format!("firefox:{}", p.display()),
                    label: format!("Firefox profile “{name}”"),
                    dir: p,
                });
            }
        }
        v
    }

    fn db(dir: &Path) -> String {
        format!("sql:{}", dir.display())
    }

    pub fn nss_has(certutil: &Path, dir: &Path, fingerprint: &str) -> bool {
        if !dir.join("cert9.db").exists() {
            return false;
        }
        run(certutil, ["-L", "-d", &db(dir), "-n", CA_NAME])
            .map(|out| normalize_hex(&out).contains(&normalize_hex(fingerprint)))
            .unwrap_or(false)
    }

    /// Adds the CA (replacing older Belchy CAs) to an NSS DB, creating the DB if needed.
    pub fn nss_add(certutil: &Path, dir: &Path, der: &Path) -> Result<(), String> {
        if !dir.join("cert9.db").exists() {
            fs::create_dir_all(dir).map_err(|e| e.to_string())?;
            run(certutil, ["-N", "-d", &db(dir), "--empty-password"])?;
        }
        nss_remove(certutil, dir);
        run(
            certutil,
            [OsStr::new("-A"), OsStr::new("-d"), OsStr::new(&db(dir)), OsStr::new("-n"), OsStr::new(CA_NAME), OsStr::new("-t"), OsStr::new("C,,"), OsStr::new("-i"), der.as_os_str()],
        )?;
        Ok(())
    }

    pub fn nss_remove(certutil: &Path, dir: &Path) -> usize {
        let mut n = 0;
        while n < 20 && run(certutil, ["-D", "-d", &db(dir), "-n", CA_NAME]).is_ok() {
            n += 1;
        }
        n
    }

    fn system_installed(pem: &str) -> bool {
        fs::read_to_string(SYSTEM_CERT).map(|s| s.trim() == pem.trim()).unwrap_or(false)
    }

    /// Runs a root shell script, through pkexec (graphical password prompt) unless already root.
    fn run_as_root(script: &str, arg: &OsStr) -> Result<String, String> {
        if is_root() {
            return run("/bin/sh", [OsStr::new("-c"), OsStr::new(script), OsStr::new("sh"), arg]);
        }
        let pkexec = which("pkexec").ok_or_else(|| "pkexec not found — run Belchy with sudo or use the manual commands shown in the CA panel".to_string())?;
        run(pkexec, [OsStr::new("/bin/sh"), OsStr::new("-c"), OsStr::new(script), OsStr::new("sh"), arg])
            .map_err(|e| format!("Authorization failed or was cancelled.\n{e}"))
    }

    pub fn status(f: &CaFiles) -> TrustStatus {
        let certutil = which("certutil");
        let mut stores: Vec<Store> = nss_dbs()
            .into_iter()
            .map(|d| Store {
                installed: certutil.as_deref().map(|c| nss_has(c, &d.dir, &f.fingerprint)).unwrap_or(false),
                id: d.id,
                label: d.label,
                system: false,
            })
            .collect();
        stores.push(Store {
            id: "system".into(),
            label: "System store (curl, wget, Python, Go… — needs admin)".into(),
            installed: system_installed(&f.pem_text),
            system: true,
        });
        TrustStatus {
            platform: "linux",
            stores,
            missing_tool: certutil.is_none().then(|| NSS_HINT.to_string()),
        }
    }

    pub fn install(f: &CaFiles, scope: &str) -> Result<String, String> {
        if scope == "system" {
            run_as_root(
                &format!("install -m 644 \"$1\" {SYSTEM_CERT} && update-ca-certificates"),
                f.pem.as_os_str(),
            )?;
            return Ok("Installed into the system CA store (update-ca-certificates).".into());
        }
        let certutil = which("certutil").ok_or_else(|| NSS_HINT.to_string())?;
        let mut ok = Vec::new();
        let mut failed = Vec::new();
        for d in nss_dbs() {
            match nss_add(&certutil, &d.dir, &f.der) {
                Ok(()) => ok.push(d.label),
                Err(e) => failed.push(format!("{}: {e}", d.label)),
            }
        }
        if ok.is_empty() {
            return Err(format!("Could not install the CA.\n{}", failed.join("\n")));
        }
        let mut msg = format!("Trusted in:\n• {}\nRestart the browsers to pick it up.", ok.join("\n• "));
        if !failed.is_empty() {
            msg.push_str(&format!("\nFailed:\n• {}", failed.join("\n• ")));
        }
        Ok(msg)
    }

    pub fn uninstall(scope: &str) -> Result<String, String> {
        if scope == "system" {
            run_as_root(&format!("rm -f {SYSTEM_CERT} && update-ca-certificates --fresh"), OsStr::new(""))?;
            return Ok("Removed the Belchy CA from the system store.".into());
        }
        let certutil = which("certutil").ok_or_else(|| NSS_HINT.to_string())?;
        let removed: usize = nss_dbs().iter().map(|d| nss_remove(&certutil, &d.dir)).sum();
        Ok(format!("Removed {removed} Belchy CA entr{} from browser stores.", if removed == 1 { "y" } else { "ies" }))
    }
}

// =============================================================================== macOS
#[cfg(target_os = "macos")]
mod imp {
    use super::*;

    fn keychain() -> PathBuf {
        PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join("Library/Keychains/login.keychain-db")
    }

    pub fn status(f: &CaFiles) -> TrustStatus {
        let installed = run("security", [OsStr::new("find-certificate"), OsStr::new("-a"), OsStr::new("-c"), OsStr::new(CA_NAME), OsStr::new("-Z"), keychain().as_os_str()])
            .map(|t| normalize_hex(&t).contains(&f.sha1.to_ascii_uppercase()))
            .unwrap_or(false);
        TrustStatus {
            platform: "macos",
            stores: vec![Store { id: "keychain".into(), label: "macOS login keychain".into(), installed, system: false }],
            missing_tool: None,
        }
    }

    pub fn install(f: &CaFiles, _scope: &str) -> Result<String, String> {
        run("security", [OsStr::new("add-trusted-cert"), OsStr::new("-r"), OsStr::new("trustRoot"), OsStr::new("-k"), keychain().as_os_str(), f.der.as_os_str()])?;
        Ok("Installed into the login keychain. Restart your browsers.".into())
    }

    pub fn uninstall(_scope: &str) -> Result<String, String> {
        let mut n = 0;
        while n < 20 && run("security", ["delete-certificate", "-c", CA_NAME]).is_ok() {
            n += 1;
        }
        Ok(format!("Removed {n} Belchy CA certificate(s) from the keychain."))
    }
}

pub fn status(f: &CaFiles) -> TrustStatus {
    imp::status(f)
}

pub fn install(f: &CaFiles, scope: &str) -> Result<String, String> {
    imp::install(f, scope)
}

pub fn uninstall(scope: &str) -> Result<String, String> {
    imp::uninstall(scope)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::ca::{CertAuthority, CERT_FILE, DER_FILE};

    fn files(ca: &CertAuthority, dir: &std::path::Path) -> CaFiles {
        CaFiles {
            der: dir.join(DER_FILE),
            pem: dir.join(CERT_FILE),
            pem_text: ca.cert_pem.clone(),
            fingerprint: ca.fingerprint(),
            sha1: ca.sha1_hex(),
        }
    }

    fn user_stores(f: &CaFiles) -> Vec<bool> {
        status(f).stores.iter().filter(|s| !s.system).map(|s| s.installed).collect()
    }

    /// Real NSS round-trip: Chromium DB (created on demand) + an existing Firefox profile.
    #[test]
    fn nss_install_regenerate_uninstall() {
        let Some(certutil) = which("certutil") else {
            eprintln!("NSS certutil not installed; skipping");
            return;
        };
        let home = std::env::temp_dir().join(format!("belchy-trust-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let profile = home.join(".mozilla/firefox/abcd1234.default-esr");
        std::fs::create_dir_all(&profile).unwrap();
        run(&certutil, ["-N", "-d", &format!("sql:{}", profile.display()), "--empty-password"]).unwrap();
        std::env::set_var("HOME", &home);
        let data = home.join("data");

        let ca1 = CertAuthority::create(&data).unwrap();
        let f1 = files(&ca1, &data);
        let st = status(&f1);
        assert!(st.missing_tool.is_none());
        assert_eq!(user_stores(&f1), vec![false, false], "chromium + firefox profile, nothing trusted yet");

        let msg = install(&f1, "user").unwrap();
        assert!(msg.contains("Firefox profile"), "{msg}");
        assert_eq!(user_stores(&f1), vec![true, true]);

        // a regenerated CA replaces the old one under the same nickname
        let ca2 = CertAuthority::create(&data).unwrap();
        let f2 = files(&ca2, &data);
        assert_eq!(user_stores(&f2), vec![false, false], "old CA must not count as the new one");
        install(&f2, "user").unwrap();
        assert_eq!(user_stores(&f2), vec![true, true]);

        uninstall("user").unwrap();
        assert_eq!(user_stores(&f2), vec![false, false]);
        let _ = std::fs::remove_dir_all(&home);
    }
}
