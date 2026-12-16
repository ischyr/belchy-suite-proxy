//! Belchy Licensing — the owner's window for issuing licence keys and signing machine
//! activations. It runs on the owner's machine only, reads `~/.belchy/issuer.key`, and signs with
//! the same code as the `belchy-licensegen` CLI. Never ship it with Belchy.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use base64::Engine as _;
use belchy_licensegen::{self as ops, Backup, Issued, LogEntry, RequestInfo, Rotation, Signed, B64};
use serde::Serialize;
use std::path::{Path, PathBuf};

#[derive(Serialize)]
struct Status {
    key_path: String,
    key_exists: bool,
    /// the key's public key (base64), when it could be read
    public_key: Option<String>,
    /// the public key built into this build (= what the Belchy built alongside it trusts)
    trusted_key: String,
    /// the key is the one this build trusts: licences signed with it will be accepted
    trusted: bool,
    error: Option<String>,
    log_path: String,
    /// the Belchy repo this window was built from (where the trusted key is written)
    repo: Option<String>,
    /// the public key in the repo's source: what the NEXT build will trust
    source_key: Option<String>,
    /// the key was changed: the source already has it, the builds don't yet
    pending_rebuild: bool,
    backups: Vec<Backup>,
    /// ~/.belchy/unlock.key (protected builds need it; created with the first activation)
    unlock_path: String,
    unlock_fp: Option<String>,
}

/// The Belchy checkout: BELCHY_REPO, the folder this window was built in, or above the .exe.
fn repo() -> Option<PathBuf> {
    let ok = |p: &Path| ops::source_file(p).exists();
    if let Some(r) = std::env::var_os("BELCHY_REPO").map(PathBuf::from) {
        return ok(&r).then_some(r);
    }
    let built = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..");
    if ok(&built) {
        return Some(built.canonicalize().map(strip_unc).unwrap_or(built));
    }
    std::env::current_exe().ok()?.ancestors().find(|a| ok(a)).map(Path::to_path_buf)
}

/// Drops the `\\?\` prefix `canonicalize` adds on Windows (the path goes into commands).
fn strip_unc(p: PathBuf) -> PathBuf {
    let s = p.display().to_string();
    match s.strip_prefix(r"\\?\") {
        Some(rest) => PathBuf::from(rest),
        None => p,
    }
}

/// The signing key, refused unless it is the one this build trusts.
fn signing_key() -> Result<Vec<u8>, String> {
    let path = ops::default_key_path();
    let (sk, pk) = ops::read_key(&path)?;
    if !ops::is_trusted(&pk) {
        return Err(format!(
            "{} is not the key this build trusts. If you just changed the key, rebuild Belchy, the installer and this window first (the commands are at the top).",
            path.display()
        ));
    }
    Ok(sk)
}

#[tauri::command]
fn status() -> Status {
    let path = ops::default_key_path();
    let trusted_key = B64.encode(license_core::ISSUER_PUBLIC_KEY);
    let (public_key, trusted, error) = match ops::read_key(&path) {
        Ok((_, pk)) => (Some(B64.encode(&pk)), ops::is_trusted(&pk), None),
        Err(e) => (None, false, Some(e)),
    };
    let repo = repo();
    let source_key = repo.as_deref().and_then(ops::source_public_key).map(|k| B64.encode(k));
    let pending_rebuild = !trusted && public_key.is_some() && public_key == source_key;
    Status {
        key_path: path.display().to_string(),
        key_exists: path.exists(),
        public_key,
        trusted_key,
        trusted,
        error,
        log_path: ops::log_path().display().to_string(),
        repo: repo.map(|r| r.display().to_string()),
        source_key,
        pending_rebuild,
        backups: ops::backups(&path),
        unlock_path: ops::unlock_key_path().display().to_string(),
        unlock_fp: ops::load_unlock(false).ok().map(|s| ops::unlock_fingerprint(&s)),
    }
}

#[tauri::command]
fn issue(name: String, edition: String, days: Option<i64>, until: Option<String>) -> Result<Issued, String> {
    let sk = signing_key()?;
    let expires = ops::expiry_from(days, &until)?;
    let lic = ops::issue(&sk, &name, &edition, expires, None)?;
    ops::log_issued(&lic);
    Ok(lic)
}

/// Decodes a pasted activation request (live preview before signing).
#[tauri::command]
fn peek(request: String) -> Result<RequestInfo, String> {
    let sk = signing_key()?;
    let pk = license_core::public_key_of(&sk)?;
    ops::read_request(&pk, &request).map(|(_, _, info)| info)
}

#[tauri::command]
fn activate(request: String, cap_days: Option<i64>, cap_until: Option<String>) -> Result<Signed, String> {
    let sk = signing_key()?;
    let cap = if cap_days.is_some() || cap_until.is_some() { Some(ops::expiry_from(cap_days, &cap_until)?) } else { None };
    let unlock = ops::load_unlock(true)?;
    let s = ops::activate(&sk, &request, cap, Some(&unlock))?;
    ops::log_signed(&s);
    Ok(s)
}

#[tauri::command]
fn history() -> Vec<LogEntry> {
    ops::read_log()
}

/// Generates a new signing key (the old one is backed up) and writes its public key into the
/// repo's license-core/src/lib.rs. Belchy, the installer and this window must then be rebuilt.
#[tauri::command]
fn rotate_key() -> Result<Rotation, String> {
    ops::rotate(&ops::default_key_path(), repo().as_deref())
}

/// Puts a backed-up key back (undo a rotation); the current key is backed up first.
#[tauri::command]
fn restore_key(path: String) -> Result<Rotation, String> {
    let p = PathBuf::from(&path);
    let dir = ops::default_key_path().parent().map(Path::to_path_buf).unwrap_or_default();
    if p.parent() != Some(dir.as_path()) {
        return Err("only keys saved next to issuer.key can be restored".into());
    }
    ops::restore(&ops::default_key_path(), &p, repo().as_deref())
}

#[derive(Serialize)]
struct Rebuild {
    windows: String,
    linux: String,
    installer: String,
}

/// What to run after the key changed: Belchy + installer, the CLI, and this window.
#[tauri::command]
fn rebuild_commands() -> Rebuild {
    let repo = repo();
    let root = repo.as_ref().map(|r| r.display().to_string()).unwrap_or_else(|| "<your Belchy repo>".into());
    let version = repo
        .as_ref()
        .and_then(|r| std::fs::read_to_string(r.join("src-tauri").join("tauri.conf.json")).ok())
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|v| v["version"].as_str().map(str::to_string))
        .unwrap_or_else(|| "<version>".into());
    let windows = [
        format!(r#"cd "{root}""#),
        format!(r"# 1. Belchy (release) + the Windows installer -> dist\Belchy-Setup-{version}.exe"),
        r"powershell -ExecutionPolicy Bypass -File scripts\build-installer.ps1".to_string(),
        "# 2. the licensing CLI".to_string(),
        r"cargo build --release --manifest-path licensing\Cargo.toml".to_string(),
        "# 3. this window: close Belchy Licensing first (its .exe is in use while it runs)".to_string(),
        r"cargo build --release --manifest-path licensing\gui\Cargo.toml".to_string(),
    ]
    .join("\n");
    let linux = "# Linux (Docker image belchy-kali-build) -> dist\\belchy-linux-x86_64, protected + sealed:\npowershell -ExecutionPolicy Bypass -File scripts\\build-linux.ps1".to_string();
    Rebuild { windows, linux, installer: format!(r"{root}\dist\Belchy-Setup-{version}.exe") }
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![status, issue, peek, activate, history, rotate_key, restore_key, rebuild_commands])
        .run(tauri::generate_context!())
        .expect("error while running Belchy Licensing");
}
