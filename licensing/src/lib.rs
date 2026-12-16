//! The owner's licensing operations, shared by the `belchy-licensegen` CLI and the Belchy
//! Licensing window (`gui/`). Everything that touches the private key lives here, so both front
//! ends sign exactly the same way. Neither ships with Belchy.

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

pub const B64: base64::engine::general_purpose::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// The editions Belchy understands (see Belchy's license.rs › Feature::min_edition).
pub const EDITIONS: [&str; 3] = ["trial", "pro", "team"];

pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

/// Days since the civil epoch (1970-01-01) for a Y-M-D date — Howard Hinnant's algorithm, no deps.
fn ymd_to_unix(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    (era * 146_097 + doe - 719_468) * 86_400
}

/// `YYYY-MM-DD` → the end of that day (23:59:59 UTC).
pub fn parse_until(s: &str) -> Result<i64, String> {
    let p: Vec<_> = s.trim().split('-').collect();
    if p.len() != 3 {
        return Err("date must be YYYY-MM-DD".into());
    }
    let y: i64 = p[0].parse().map_err(|_| "bad year")?;
    let m: i64 = p[1].parse().map_err(|_| "bad month")?;
    let d: i64 = p[2].parse().map_err(|_| "bad day")?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return Err("month 1-12, day 1-31".into());
    }
    Ok(ymd_to_unix(y, m, d) + 86_399)
}

pub fn expiry_from(days: Option<i64>, until: &Option<String>) -> Result<i64, String> {
    let t = match (days, until) {
        (Some(d), _) if d > 0 => now() + d * 86_400,
        (Some(_), _) => return Err("the number of days must be at least 1".into()),
        (_, Some(u)) => parse_until(u)?,
        _ => return Err("give a number of days or a date (YYYY-MM-DD)".into()),
    };
    if t <= now() {
        return Err("that date is in the past".into());
    }
    Ok(t)
}

/// The default private-key location: `~/.belchy/issuer.key`. Absolute on purpose — a relative
/// default made the tool silently pick up whatever `issuer.key` sat in the current folder.
pub fn default_key_path() -> PathBuf {
    belchy_dir().join("issuer.key")
}

/// `~/.belchy` (or `BELCHY_LICENSING_DIR`): the key, its backups and the issued log.
pub fn belchy_dir() -> PathBuf {
    match std::env::var_os("BELCHY_LICENSING_DIR") {
        Some(d) if !d.is_empty() => PathBuf::from(d),
        _ => home().join(".belchy"),
    }
}

fn home() -> PathBuf {
    std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")).map(PathBuf::from).unwrap_or_default()
}

/// Reads a private key: (private key, its public key).
pub fn read_key(path: &Path) -> Result<(Vec<u8>, Vec<u8>), String> {
    let text = fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let clean: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let sk = B64.decode(clean.as_bytes()).map_err(|_| "key file is not valid base64".to_string())?;
    let pk = license_core::public_key_of(&sk)?;
    Ok((sk, pk))
}

/// Is this the key Belchy trusts (the public key built into it)?
pub fn is_trusted(pk: &[u8]) -> bool {
    pk == license_core::ISSUER_PUBLIC_KEY
}

pub fn mismatch_message(path: &Path, pk: &[u8]) -> String {
    format!(
        "{} is NOT the key built into Belchy.\n  this key's public key:   {}\n  Belchy trusts:            {}\nLicences signed with it are rejected (\"signature does not match\"). Use the original key ({}),\nor — only if you are rotating keys — pass --allow-other-key and rebuild Belchy + the installer with this key's public key.",
        path.display(),
        B64.encode(pk),
        B64.encode(license_core::ISSUER_PUBLIC_KEY),
        default_key_path().display()
    )
}

pub fn fmt_date(ts: i64) -> String {
    // minimal UTC date-time for display (days since epoch -> Y-M-D)
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC", secs / 3600, (secs % 3600) / 60, secs % 60)
}

pub fn rand_id(prefix: &str) -> String {
    // A fresh keypair's PUBLIC key is 32 random bytes. (The private key's PKCS#8 document starts
    // with a fixed ASN.1 header, so taking its first bytes gave every licence the same id.)
    let (_sk, pk) = license_core::generate_keypair().unwrap();
    let hex: String = pk.iter().take(8).map(|b| format!("{b:02x}")).collect();
    format!("{prefix}-{hex}")
}

// ---- issue / activate -------------------------------------------------------------------------

#[derive(Serialize, Clone, Debug)]
pub struct Issued {
    pub lid: String,
    pub name: String,
    pub edition: String,
    pub issued: i64,
    pub expires: i64,
    /// the licence key, wrapped at 72 columns — what the licensee pastes
    pub key: String,
}

/// Mints a licence key for `name`, valid until `expires`.
pub fn issue(sk: &[u8], name: &str, edition: &str, expires: i64, lid: Option<String>) -> Result<Issued, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("give the licensee's name".into());
    }
    let edition = edition.trim().to_ascii_lowercase();
    if !EDITIONS.contains(&edition.as_str()) {
        return Err(format!("unknown edition {edition:?} — use trial, pro or team"));
    }
    let lic = license_core::License { v: license_core::TOKEN_VERSION, lid: lid.unwrap_or_else(|| rand_id("LIC")), name: name.to_string(), edition, issued: now(), expires };
    let blob = license_core::sign_license(sk, &lic)?;
    Ok(Issued { lid: lic.lid, name: lic.name, edition: lic.edition, issued: lic.issued, expires: lic.expires, key: license_core::wrap(&blob, 72) })
}

/// What an activation request contains (checked against the signing key).
#[derive(Serialize, Clone, Debug)]
pub struct RequestInfo {
    pub lid: String,
    pub name: String,
    pub edition: String,
    pub license_expires: i64,
    pub fp: String,
    pub app: String,
}

/// Decodes a machine's activation request and verifies the licence key inside it.
pub fn read_request(pk: &[u8], blob: &str) -> Result<(license_core::ActivationRequest, license_core::License, RequestInfo), String> {
    let req = license_core::decode_request(blob).map_err(|e| format!("not an activation request ({e})"))?;
    let lic = license_core::verify_license(pk, &req.license).map_err(|e| format!("the licence key inside this request is not valid for this signing key ({e})"))?;
    let info = RequestInfo { lid: lic.lid.clone(), name: lic.name.clone(), edition: lic.edition.clone(), license_expires: lic.expires, fp: req.fp.clone(), app: req.app.clone() };
    Ok((req, lic, info))
}

#[derive(Serialize, Clone, Debug)]
pub struct Signed {
    pub lid: String,
    pub name: String,
    pub edition: String,
    pub fp: String,
    pub app: String,
    pub expires: i64,
    /// the activation response, wrapped at 72 columns — what the user pastes back
    pub response: String,
}

/// Signs a machine's activation request. The activation never outlasts the licence; `cap` can
/// shorten it.
pub fn activate(sk: &[u8], blob: &str, cap: Option<i64>, unlock: Option<&[u8; 32]>) -> Result<Signed, String> {
    let pk = license_core::public_key_of(sk)?;
    let (req, lic, _) = read_request(&pk, blob)?;
    if lic.expires < now() {
        return Err(format!("that licence expired on {}", fmt_date(lic.expires)));
    }
    let expires = cap.map_or(lic.expires, |c| c.min(lic.expires));
    let act = license_core::Activation { v: license_core::TOKEN_VERSION, lid: lic.lid.clone(), name: lic.name.clone(), edition: lic.edition.clone(), fp: req.fp.clone(), nonce: req.nonce.clone(), expires, unlock: unlock.map(|u| license_core::wrap_unlock(u, &req.fp)).unwrap_or_default() };
    let resp = license_core::sign_activation(sk, &act)?;
    Ok(Signed { lid: lic.lid, name: lic.name, edition: lic.edition, fp: req.fp, app: req.app, expires, response: license_core::wrap(&resp, 72) })
}

// ---- unlock key + seal (protected builds) ----------------------------------------------------

/// `~/.belchy/unlock.key`: the secret protected Belchy builds encrypt their built-in data with.
/// Every activation carries it (masked per machine). Keep it with issuer.key; back it up.
pub fn unlock_key_path() -> PathBuf {
    belchy_dir().join("unlock.key")
}

/// Reads the unlock key, creating it the first time when `create` is set.
pub fn load_unlock(create: bool) -> Result<[u8; 32], String> {
    let p = unlock_key_path();
    match fs::read_to_string(&p) {
        Ok(t) => {
            let b = B64.decode(t.trim().as_bytes()).map_err(|_| format!("{} is not valid base64", p.display()))?;
            b.try_into().map_err(|_| format!("{} must hold 32 bytes", p.display()))
        }
        Err(_) if create => {
            let (_, pk) = license_core::generate_keypair()?; // 32 fresh random bytes
            let mut s = [0u8; 32];
            s.copy_from_slice(&pk);
            if let Some(d) = p.parent() {
                let _ = fs::create_dir_all(d);
            }
            fs::write(&p, B64.encode(s)).map_err(|e| format!("cannot write {}: {e}", p.display()))?;
            Ok(s)
        }
        Err(e) => Err(format!("cannot read {}: {e}", p.display())),
    }
}

/// Short, non-secret fingerprint of the unlock key (to match builds and activations by eye).
pub fn unlock_fingerprint(s: &[u8; 32]) -> String {
    B64.encode(license_core::unlock_check(s))[..12].to_string()
}

/// Seals a release executable in place: signs its code sections with the issuer key.
pub fn seal_exe(sk: &[u8], path: &Path) -> Result<String, String> {
    let mut f = fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let digest = license_core::seal_file(sk, &mut f)?;
    let tmp = path.with_extension("sealing");
    fs::write(&tmp, &f).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| format!("cannot replace {}: {e}", path.display()))?;
    Ok(digest.iter().take(8).map(|b| format!("{b:02x}")).collect())
}

// ---- the owner's log of what was issued -------------------------------------------------------

/// One line of `~/.belchy/issued.jsonl`: a key issued, or a machine activated.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct LogEntry {
    /// "key" | "activation"
    pub kind: String,
    /// when (unix seconds)
    pub at: i64,
    pub lid: String,
    pub name: String,
    pub edition: String,
    pub expires: i64,
    /// machine fingerprint (activations)
    #[serde(default)]
    pub fp: String,
    /// the key / response text, to send again
    #[serde(default)]
    pub token: String,
}

pub fn log_path() -> PathBuf {
    belchy_dir().join("issued.jsonl")
}

/// Appends to the log (best effort: a failure never blocks issuing).
pub fn log(entry: &LogEntry) {
    log_to(&log_path(), entry)
}

fn log_to(p: &Path, entry: &LogEntry) {
    if let Some(d) = p.parent() {
        let _ = fs::create_dir_all(d);
    }
    if let (Ok(mut f), Ok(line)) = (fs::OpenOptions::new().create(true).append(true).open(p), serde_json::to_string(entry)) {
        let _ = writeln!(f, "{line}");
    }
}

/// The log, newest first.
pub fn read_log() -> Vec<LogEntry> {
    let mut v: Vec<LogEntry> = fs::read_to_string(log_path()).unwrap_or_default().lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
    v.reverse();
    v
}

pub fn log_issued(i: &Issued) {
    log(&LogEntry { kind: "key".into(), at: now(), lid: i.lid.clone(), name: i.name.clone(), edition: i.edition.clone(), expires: i.expires, fp: String::new(), token: i.key.clone() });
}

pub fn log_signed(s: &Signed) {
    log(&LogEntry { kind: "activation".into(), at: now(), lid: s.lid.clone(), name: s.name.clone(), edition: s.edition.clone(), expires: s.expires, fp: s.fp.clone(), token: s.response.clone() });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_then_activate_round_trip() {
        let (sk, pk) = license_core::generate_keypair().unwrap();
        let i = issue(&sk, " Jane ", "PRO", now() + 86_400 * 10, None).unwrap();
        assert_eq!((i.name.as_str(), i.edition.as_str()), ("Jane", "pro"));
        assert!(issue(&sk, "", "pro", now() + 10, None).is_err());
        assert!(issue(&sk, "x", "gold", now() + 10, None).is_err());
        let blob: String = i.key.chars().filter(|c| !c.is_whitespace()).collect();
        let req = license_core::ActivationRequest { v: 1, license: blob, fp: "f".repeat(64), nonce: "n1".into(), app: "0.1.0".into() };
        let req_blob = license_core::encode_request(&req).unwrap();
        let (_, _, info) = read_request(&pk, &req_blob).unwrap();
        assert_eq!(info.name, "Jane");
        let s = activate(&sk, &req_blob, Some(now() + 86_400), Some(&[9u8; 32])).unwrap();
        assert!(s.expires <= now() + 86_400);
        let act = license_core::verify_activation(&pk, &s.response.chars().filter(|c| !c.is_whitespace()).collect::<String>()).unwrap();
        assert_eq!((act.fp.len(), act.nonce.as_str()), (64, "n1"));
        // another key can't sign for this licence
        let (sk2, _) = license_core::generate_keypair().unwrap();
        assert!(activate(&sk2, &req_blob, None, None).is_err());
        let act2 = license_core::verify_activation(&pk, &s.response.chars().filter(|c| !c.is_whitespace()).collect::<String>()).unwrap();
        assert_eq!(license_core::open_unlock(&act2.unlock, &act2.fp), Some([9u8; 32]));
    }

    #[test]
    fn dates() {
        assert!(expiry_from(Some(0), &None).is_err());
        assert!(expiry_from(None, &Some("2001-01-01".into())).is_err());
        assert!(expiry_from(None, &Some("2099-12-31".into())).unwrap() > now());
        assert!(fmt_date(parse_until("2030-06-15").unwrap()).starts_with("2030-06-15 23:59:59"));
    }
}

// ---- signing-key rotation ---------------------------------------------------------------------

/// The Belchy source file that holds the trusted public key, inside a repo checkout.
pub fn source_file(repo: &Path) -> PathBuf {
    repo.join("license-core").join("src").join("lib.rs")
}

const CONST_HEAD: &str = "pub const ISSUER_PUBLIC_KEY: [u8; 32] = [";

/// The public key currently written in the repo's source (what the NEXT build will trust).
pub fn source_public_key(repo: &Path) -> Option<Vec<u8>> {
    let text = fs::read_to_string(source_file(repo)).ok()?;
    let start = text.find(CONST_HEAD)? + CONST_HEAD.len();
    let end = start + text[start..].find("];")?;
    let bytes: Vec<u8> = text[start..end].split(',').map(|s| s.trim()).filter(|s| !s.is_empty()).map(|s| s.parse::<u8>()).collect::<Result<_, _>>().ok()?;
    (bytes.len() == 32).then_some(bytes)
}

/// The constant, as it is written into license-core/src/lib.rs.
pub fn const_line(pk: &[u8]) -> String {
    let nums: Vec<String> = pk.iter().map(|b| b.to_string()).collect();
    format!("{CONST_HEAD}\n    {},\n    {},\n];", nums[..16].join(", "), nums[16..].join(", "))
}

/// Replaces the trusted public key in the repo's source.
pub fn write_source_public_key(repo: &Path, pk: &[u8]) -> Result<PathBuf, String> {
    let file = source_file(repo);
    let text = fs::read_to_string(&file).map_err(|e| format!("cannot read {}: {e}", file.display()))?;
    let start = text.find(CONST_HEAD).ok_or_else(|| format!("ISSUER_PUBLIC_KEY not found in {}", file.display()))?;
    let end = start + text[start..].find("];").ok_or("malformed ISSUER_PUBLIC_KEY")? + 2;
    let out = format!("{}{}{}", &text[..start], const_line(pk), &text[end..]);
    fs::write(&file, out).map_err(|e| format!("cannot write {}: {e}", file.display()))?;
    Ok(file)
}

/// `YYYYMMDD-HHMMSS` (UTC) for backup file names.
fn stamp() -> String {
    let d = fmt_date(now()); // "YYYY-MM-DD HH:MM:SS UTC"
    d[..19].replace(['-', ':'], "").replace(' ', "-")
}

#[derive(Serialize, Clone, Debug)]
pub struct Rotation {
    pub key_path: String,
    /// where the previous key was saved (None when there was none)
    pub backup_path: Option<String>,
    /// the new key's public key (base64)
    pub public_key: String,
    /// license-core/src/lib.rs, when it was updated
    pub source_path: Option<String>,
    /// the constant to paste by hand when the repo wasn't found
    pub const_line: String,
}

/// Saves a copy of the current key as `issuer-<stamp>[tag].key` next to it.
fn backup_current(key: &Path, tag: &str) -> Result<Option<PathBuf>, String> {
    if !key.exists() {
        return Ok(None);
    }
    let dir = key.parent().unwrap_or(Path::new("."));
    let mut b = dir.join(format!("issuer-{}{tag}.key", stamp()));
    let mut n = 1;
    while b.exists() {
        n += 1;
        b = dir.join(format!("issuer-{}{tag}-{n}.key", stamp()));
    }
    fs::copy(key, &b).map_err(|e| format!("cannot back up {}: {e}", key.display()))?;
    Ok(Some(b))
}

fn install_key(key: &Path, sk: &[u8], backup: Option<PathBuf>, repo: Option<&Path>) -> Result<Rotation, String> {
    let pk = license_core::public_key_of(sk)?;
    if let Some(d) = key.parent() {
        let _ = fs::create_dir_all(d);
    }
    fs::write(key, B64.encode(sk)).map_err(|e| format!("cannot write {}: {e}", key.display()))?;
    let source_path = match repo {
        Some(r) if source_file(r).exists() => Some(write_source_public_key(r, &pk)?.display().to_string()),
        _ => None,
    };
    log_to(
        &key.parent().unwrap_or(Path::new(".")).join("issued.jsonl"),
        &LogEntry { kind: "rotation".into(), at: now(), lid: B64.encode(&pk)[..12].to_string(), name: "Signing key changed".into(), edition: String::new(), expires: 0, fp: String::new(), token: String::new() },
    );
    Ok(Rotation { key_path: key.display().to_string(), backup_path: backup.map(|b| b.display().to_string()), public_key: B64.encode(&pk), source_path, const_line: const_line(&pk) })
}

/// Generates a new signing key: the current one is backed up first, the new one becomes
/// `issuer.key`, and (with a repo) its public key is written into license-core/src/lib.rs.
pub fn rotate(key: &Path, repo: Option<&Path>) -> Result<Rotation, String> {
    let backup = backup_current(key, "")?;
    let (sk, _) = license_core::generate_keypair()?;
    install_key(key, &sk, backup, repo)
}

/// Puts a backed-up key back (the current one is backed up too, so nothing is lost).
pub fn restore(key: &Path, backup: &Path, repo: Option<&Path>) -> Result<Rotation, String> {
    let (sk, _) = read_key(backup)?;
    let saved = backup_current(key, "-replaced")?;
    install_key(key, &sk, saved, repo)
}

#[derive(Serialize, Clone, Debug)]
pub struct Backup {
    pub path: String,
    pub public_key: String,
    /// unix seconds
    pub modified: i64,
    /// this backup is the key the running build trusts
    pub trusted: bool,
}

/// Saved keys (`issuer-*.key` next to `key`), newest first.
pub fn backups(key: &Path) -> Vec<Backup> {
    let dir = key.parent().unwrap_or(Path::new("."));
    let mut out: Vec<Backup> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            let n = e.file_name().to_string_lossy().to_string();
            n.starts_with("issuer-") && n.ends_with(".key")
        })
        .filter_map(|e| {
            let p = e.path();
            let (_, pk) = read_key(&p).ok()?;
            let modified = e.metadata().ok()?.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs() as i64;
            Some(Backup { path: p.display().to_string(), public_key: B64.encode(&pk), modified, trusted: is_trusted(&pk) })
        })
        .collect();
    out.sort_by(|a, b| b.modified.cmp(&a.modified).then(b.path.cmp(&a.path)));
    out
}

#[cfg(test)]
mod rotation_tests {
    use super::*;

    #[test]
    fn rotate_backs_up_updates_source_and_restores() {
        let base = std::env::temp_dir().join(format!("belchy-rot-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let repo = base.join("repo");
        fs::create_dir_all(source_file(&repo).parent().unwrap()).unwrap();
        fs::write(source_file(&repo), format!("// head\n{}\nconst X: u8 = 1;\n", const_line(&[7u8; 32]))).unwrap();
        assert_eq!(source_public_key(&repo).unwrap(), vec![7u8; 32]);
        let key = home.join("issuer.key");

        // first key: nothing to back up
        let r1 = rotate(&key, Some(&repo)).unwrap();
        assert!(r1.backup_path.is_none() && r1.source_path.is_some());
        let pk1 = read_key(&key).unwrap().1;
        assert_eq!(source_public_key(&repo).unwrap(), pk1);
        assert!(fs::read_to_string(source_file(&repo)).unwrap().contains("const X: u8 = 1;"));

        // rotate: the first key is backed up
        let r2 = rotate(&key, Some(&repo)).unwrap();
        let pk2 = read_key(&key).unwrap().1;
        assert_ne!(pk1, pk2);
        assert_eq!(read_key(Path::new(r2.backup_path.as_ref().unwrap())).unwrap().1, pk1);
        assert_eq!(source_public_key(&repo).unwrap(), pk2);

        // undo: restore the backup; the second key is kept as a backup too
        assert!(backups(&key).iter().any(|x| x.public_key == B64.encode(&pk1)));
        restore(&key, Path::new(r2.backup_path.as_ref().unwrap()), Some(&repo)).unwrap();
        assert_eq!(read_key(&key).unwrap().1, pk1);
        assert_eq!(source_public_key(&repo).unwrap(), pk1);
        assert!(backups(&key).iter().any(|x| x.public_key == B64.encode(&pk2)));
        // both changes were logged next to the key, not in the real log
        assert_eq!(fs::read_to_string(home.join("issued.jsonl")).unwrap().lines().count(), 3);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn reads_the_real_constant_format() {
        let text = "pub const ISSUER_PUBLIC_KEY: [u8; 32] = [\n    234, 9, 197, 204, 107, 1, 222, 231, 49, 53, 189, 118, 163, 98, 24, 169, 184, 143, 231, 68, 143,\n    126, 110, 131, 90, 108, 239, 230, 223, 121, 6, 245,\n];";
        let base = std::env::temp_dir().join(format!("belchy-rot2-{}", std::process::id()));
        fs::create_dir_all(source_file(&base).parent().unwrap()).unwrap();
        fs::write(source_file(&base), text).unwrap();
        assert_eq!(source_public_key(&base).unwrap(), license_core::ISSUER_PUBLIC_KEY.to_vec());
        let _ = fs::remove_dir_all(&base);
    }
}
