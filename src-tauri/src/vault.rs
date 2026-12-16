//! Test-account vault + built-in authenticator.
//!
//! * Encrypted identities (label, role, hosts, username, email, password, TOTP seed, backup codes,
//!   custom fields) in `<data>/vault.json`: AES-256-GCM with a random data key. The key is
//!   protected by the Windows user account (DPAPI) — or, after "Set master password", by
//!   PBKDF2-HMAC-SHA512(password); then the vault starts locked. On other platforms without a
//!   master password the key sits in `<data>/vault.key`.
//! * TOTP / HOTP (RFC 6238 / 4226: SHA1/256/512, 6–8 digits, any period) so 2FA test accounts
//!   can be enrolled and used without a phone.
//! * Enrolment input: `otpauth://` URIs, bare base32 secrets, Google Authenticator export
//!   (`otpauth-migration://`) and QR images (screenshots / files / proxied responses).
//! * Placeholders filled in just before a request is sent, everywhere requests are sent:
//!   `{{totp:LABEL}}`, `{{vault:LABEL:password}}`, `{{vault:LABEL:username}}`, `…:email`,
//!   `…:role`, `…:backup` (first unused backup code), `…:<custom field>`.
//! * Passive detection of 2FA enrolment in proxied traffic (otpauth URIs, QR images, secret
//!   fields) so a TOTP set up in the browser can be saved with one click.

use std::collections::HashSet;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use base64::Engine as _;
use parking_lot::{Mutex, RwLock};
use regex::Regex;
use ring::aead;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};

use crate::http::{self, Head, Target};

const FILE: &str = "vault.json";
const KEY_FILE: &str = "vault.key";
const PBKDF2_ITER: u32 = 210_000;
const AAD: &[u8] = b"belchy-vault-v1";
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

// =========================================================================== model

fn sha1() -> String {
    "SHA1".into()
}
fn six() -> u32 {
    6
}
fn thirty() -> u64 {
    30
}
fn totp_kind() -> String {
    "totp".into()
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Otp {
    /// base32, upper case, no padding / spaces
    pub secret: String,
    #[serde(default)]
    pub issuer: String,
    #[serde(default)]
    pub account: String,
    #[serde(default = "sha1")]
    pub algorithm: String,
    #[serde(default = "six")]
    pub digits: u32,
    #[serde(default = "thirty")]
    pub period: u64,
    /// "totp" or "hotp"
    #[serde(default = "totp_kind")]
    pub kind: String,
    /// HOTP counter (next value to use)
    #[serde(default)]
    pub counter: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct BackupCode {
    pub code: String,
    #[serde(default)]
    pub used: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Field {
    pub name: String,
    pub value: String,
    #[serde(default)]
    pub secret: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Account {
    pub id: String,
    pub label: String,
    pub role: String,
    /// scope patterns this account belongs to (comma separated)
    pub hosts: String,
    pub username: String,
    pub email: String,
    pub password: String,
    pub otp: Option<Otp>,
    pub backup_codes: Vec<BackupCode>,
    pub fields: Vec<Field>,
    pub notes: String,
    pub created: u64,
    pub updated: u64,
    /// the account's logged-in session as header lines ("Cookie: …", "Authorization: Bearer …"),
    /// used by the Auth matrix. Captured when you log in as the account through the proxy, or set
    /// from a history request. Only changed through `set_session` (a plain save keeps it).
    pub session: Vec<String>,
    /// where the session came from (shown next to it)
    pub session_source: String,
    /// when it was set (ms)
    pub session_at: u64,
}

/// What the list shows (no secrets).
#[derive(Serialize, Clone)]
pub struct AccountSummary {
    pub id: String,
    pub label: String,
    pub role: String,
    pub hosts: String,
    pub username: String,
    pub email: String,
    pub has_password: bool,
    pub otp_kind: Option<String>,
    pub otp_issuer: String,
    pub backup_left: usize,
    pub fields: Vec<String>,
    pub updated: u64,
    /// session header names (values are secret), e.g. ["Cookie (3)", "Authorization"]
    pub session: Vec<String>,
    pub session_source: String,
    pub session_at: u64,
}

impl Account {
    fn summary(&self) -> AccountSummary {
        AccountSummary {
            id: self.id.clone(),
            label: self.label.clone(),
            role: self.role.clone(),
            hosts: self.hosts.clone(),
            username: self.username.clone(),
            email: self.email.clone(),
            has_password: !self.password.is_empty(),
            otp_kind: self.otp.as_ref().map(|o| o.kind.clone()),
            otp_issuer: self.otp.as_ref().map(|o| o.issuer.clone()).unwrap_or_default(),
            backup_left: self.backup_codes.iter().filter(|b| !b.used).count(),
            fields: self.fields.iter().map(|f| f.name.clone()).collect(),
            updated: self.updated,
            session: self.session.iter().map(|l| session_line_label(l)).collect(),
            session_source: self.session_source.clone(),
            session_at: self.session_at,
        }
    }
}

// =========================================================================== OTP

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut bits: u64 = 0;
    let mut n = 0u32;
    let mut out = Vec::new();
    for c in s.chars() {
        if c == '=' || c == ' ' || c == '-' {
            continue;
        }
        let v = B32.iter().position(|&b| b as char == c.to_ascii_uppercase())? as u64;
        bits = (bits << 5) | v;
        n += 5;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
            bits &= (1 << n) - 1;
        }
    }
    (!out.is_empty()).then_some(out)
}

pub fn base32_encode(b: &[u8]) -> String {
    let mut out = String::new();
    let mut bits: u64 = 0;
    let mut n = 0u32;
    for &x in b {
        bits = (bits << 8) | x as u64;
        n += 8;
        while n >= 5 {
            n -= 5;
            out.push(B32[((bits >> n) & 31) as usize] as char);
        }
        bits &= (1 << n) - 1;
    }
    if n > 0 {
        out.push(B32[((bits << (5 - n)) & 31) as usize] as char);
    }
    out
}

/// Normalises a typed / pasted secret ("jbsw y3dp ehpk 3pxp") to upper-case base32.
pub fn normalize_secret(s: &str) -> Option<String> {
    let t: String = s.chars().filter(|c| !c.is_whitespace() && *c != '-' && *c != '=').collect::<String>().to_ascii_uppercase();
    (t.len() >= 8 && base32_decode(&t).map_or(false, |b| b.len() >= 5)).then_some(t)
}

fn hmac_digest(algo: &str, key: &[u8], msg: &[u8]) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    match algo.to_ascii_uppercase().as_str() {
        "SHA256" => {
            let mut m = Hmac::<sha2::Sha256>::new_from_slice(key).expect("hmac key");
            m.update(msg);
            m.finalize().into_bytes().to_vec()
        }
        "SHA512" => {
            let mut m = Hmac::<sha2::Sha512>::new_from_slice(key).expect("hmac key");
            m.update(msg);
            m.finalize().into_bytes().to_vec()
        }
        _ => {
            let mut m = Hmac::<sha1::Sha1>::new_from_slice(key).expect("hmac key");
            m.update(msg);
            m.finalize().into_bytes().to_vec()
        }
    }
}

/// RFC 4226 HOTP value for `counter`.
pub fn hotp(key: &[u8], counter: u64, algo: &str, digits: u32) -> String {
    let mac = hmac_digest(algo, key, &counter.to_be_bytes());
    let o = (mac[mac.len() - 1] & 0x0f) as usize;
    let bin = ((mac[o] as u32 & 0x7f) << 24) | ((mac[o + 1] as u32) << 16) | ((mac[o + 2] as u32) << 8) | mac[o + 3] as u32;
    let digits = digits.clamp(6, 10);
    let code = bin as u64 % 10u64.pow(digits);
    format!("{code:0width$}", width = digits as usize)
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()
}

/// Current code, the next one, and seconds left in this period. HOTP: code at the counter.
pub fn code_at(o: &Otp, unix: u64) -> Option<(String, String, u64)> {
    let key = base32_decode(&o.secret)?;
    if o.kind == "hotp" {
        return Some((hotp(&key, o.counter, &o.algorithm, o.digits), hotp(&key, o.counter + 1, &o.algorithm, o.digits), 0));
    }
    let p = o.period.max(1);
    let step = unix / p;
    Some((hotp(&key, step, &o.algorithm, o.digits), hotp(&key, step + 1, &o.algorithm, o.digits), p - unix % p))
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut o = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() && b[i + 1].is_ascii_hexdigit() && b[i + 2].is_ascii_hexdigit() {
            let h = |c: u8| (c as char).to_digit(16).unwrap_or(0) as u8;
            o.push(h(b[i + 1]) * 16 + h(b[i + 2]));
            i += 3;
        } else if b[i] == b'+' {
            o.push(b' ');
            i += 1;
        } else {
            o.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&o).into_owned()
}

/// A parsed enrolment (what the UI previews before saving).
#[derive(Serialize, Clone, Debug)]
pub struct OtpInfo {
    pub otp: Otp,
    pub code: String,
    pub remaining: u64,
    /// "otpauth URI", "secret", "Google Authenticator export", "QR image", "secret field"
    pub source: String,
}

fn info(otp: Otp, source: &str) -> Option<OtpInfo> {
    let (code, _, remaining) = code_at(&otp, now_secs())?;
    Some(OtpInfo { otp, code, remaining, source: source.into() })
}

/// `otpauth://totp/Issuer:alice@example.com?secret=…&issuer=…&algorithm=SHA1&digits=6&period=30`
pub fn parse_otpauth(uri: &str) -> Option<Otp> {
    let rest = uri.trim().strip_prefix("otpauth://").or_else(|| uri.trim().strip_prefix("OTPAUTH://"))?;
    let (kind, rest) = rest.split_once('/')?;
    let kind = kind.to_ascii_lowercase();
    if kind != "totp" && kind != "hotp" {
        return None;
    }
    let (label, query) = rest.split_once('?').unwrap_or((rest, ""));
    let label = pct_decode(label);
    let (mut issuer, account) = match label.split_once(':') {
        Some((i, a)) => (i.trim().to_string(), a.trim().to_string()),
        None => (String::new(), label.trim().to_string()),
    };
    let mut otp = Otp { secret: String::new(), issuer: String::new(), account, algorithm: sha1(), digits: 6, period: 30, kind, counter: 0 };
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let v = pct_decode(v);
        match k.to_ascii_lowercase().as_str() {
            "secret" => otp.secret = normalize_secret(&v)?,
            "issuer" if !v.trim().is_empty() => issuer = v.trim().to_string(),
            "algorithm" => otp.algorithm = v.trim().to_ascii_uppercase().replace('-', ""),
            "digits" => otp.digits = v.trim().parse().unwrap_or(6),
            "period" => otp.period = v.trim().parse().unwrap_or(30),
            "counter" => otp.counter = v.trim().parse().unwrap_or(0),
            _ => {}
        }
    }
    if otp.secret.is_empty() {
        return None;
    }
    if !["SHA1", "SHA256", "SHA512"].contains(&otp.algorithm.as_str()) {
        otp.algorithm = sha1();
    }
    otp.issuer = issuer;
    Some(otp)
}

fn varint(b: &[u8], i: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    let mut shift = 0;
    loop {
        let x = *b.get(*i)?;
        *i += 1;
        v |= ((x & 0x7f) as u64) << shift;
        if x & 0x80 == 0 {
            return Some(v);
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
}

/// Walks protobuf fields: (field number, wire type, varint value, bytes).
fn pb_fields(b: &[u8]) -> Option<Vec<(u64, u64, u64, &[u8])>> {
    let mut i = 0;
    let mut out = Vec::new();
    while i < b.len() {
        let tag = varint(b, &mut i)?;
        let (f, wt) = (tag >> 3, tag & 7);
        match wt {
            0 => out.push((f, wt, varint(b, &mut i)?, &b[0..0])),
            2 => {
                let n = varint(b, &mut i)? as usize;
                let s = b.get(i..i + n)?;
                i += n;
                out.push((f, wt, 0, s));
            }
            1 => i += 8,
            5 => i += 4,
            _ => return None,
        }
    }
    Some(out)
}

/// Google Authenticator "Transfer accounts" export: `otpauth-migration://offline?data=<base64 protobuf>`.
pub fn parse_migration(uri: &str) -> Vec<Otp> {
    let Some(q) = uri.trim().split_once("data=").map(|x| x.1) else { return Vec::new() };
    let data = pct_decode(q.split('&').next().unwrap_or(""));
    let data = data.replace(' ', "+");
    let Ok(bytes) = B64.decode(data.trim()).or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(data.trim().trim_end_matches('='))) else { return Vec::new() };
    let mut out = Vec::new();
    for (f, wt, _, sub) in pb_fields(&bytes).unwrap_or_default() {
        if f != 1 || wt != 2 {
            continue;
        }
        let mut otp = Otp { secret: String::new(), issuer: String::new(), account: String::new(), algorithm: sha1(), digits: 6, period: 30, kind: "totp".into(), counter: 0 };
        for (g, _, v, s) in pb_fields(sub).unwrap_or_default() {
            match g {
                1 => otp.secret = base32_encode(s),
                2 => otp.account = String::from_utf8_lossy(s).into_owned(),
                3 => otp.issuer = String::from_utf8_lossy(s).into_owned(),
                4 => otp.algorithm = match v { 2 => "SHA256", 3 => "SHA512", _ => "SHA1" }.into(),
                5 => otp.digits = if v == 2 { 8 } else { 6 },
                6 => otp.kind = if v == 1 { "hotp" } else { "totp" }.into(),
                7 => otp.counter = v,
                _ => {}
            }
        }
        if let Some((i, a)) = otp.account.clone().split_once(':') {
            if otp.issuer.is_empty() {
                otp.issuer = i.trim().into();
            }
            otp.account = a.trim().into();
        }
        if !otp.secret.is_empty() {
            out.push(otp);
        }
    }
    out
}

fn otpauth_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)otpauth(?:-migration)?://[^\s"'<>`\\)]+"#).unwrap())
}

/// Un-escapes the ways an otpauth URI hides in HTML / JSON / JS / URLs.
fn unescape_blob(t: &str) -> String {
    let mut s = t.replace("\\/", "/").replace("\\u0026", "&").replace("\\u003d", "=").replace("\\u003D", "=").replace("&amp;", "&").replace("&#x2F;", "/").replace("&#47;", "/");
    // otpauth%3A%2F%2F… (inside a QR-generator URL such as chart.googleapis.com?chl=…)
    if let Some(i) = s.to_ascii_lowercase().find("otpauth%3a") {
        let tail = &s[i..];
        let end = tail.find(|c: char| c.is_whitespace() || "\"'<>&".contains(c)).unwrap_or(tail.len());
        let decoded = pct_decode(&tail[..end]);
        s.push(' ');
        s.push_str(&decoded);
    }
    s
}

/// Everything enrollable in a pasted / decoded text: otpauth URIs, migration exports, or a bare secret.
pub fn parse_any(text: &str, source: &str) -> Vec<OtpInfo> {
    let t = unescape_blob(text);
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for m in otpauth_re().find_iter(&t) {
        let u = m.as_str();
        let list = if u.to_ascii_lowercase().starts_with("otpauth-migration://") {
            parse_migration(u).into_iter().filter_map(|o| info(o, "Google Authenticator export")).collect::<Vec<_>>()
        } else {
            parse_otpauth(u).and_then(|o| info(o, if source.is_empty() { "otpauth URI" } else { source })).into_iter().collect()
        };
        for i in list {
            if seen.insert(i.otp.secret.clone()) {
                out.push(i);
            }
        }
    }
    if out.is_empty() {
        let bare = text.trim();
        if bare.len() <= 128 && !bare.contains("://") {
            if let Some(secret) = normalize_secret(bare) {
                if let Some(i) = info(Otp { secret, issuer: String::new(), account: String::new(), algorithm: sha1(), digits: 6, period: 30, kind: "totp".into(), counter: 0 }, "secret") {
                    out.push(i);
                }
            }
        }
    }
    out
}

// =========================================================================== QR

/// Decodes every QR code in an image (PNG / JPEG / GIF / BMP). Also tries the inverted image.
pub fn decode_qr(bytes: &[u8]) -> Result<Vec<String>, String> {
    let img = image::load_from_memory(bytes).map_err(|e| format!("Not an image Belchy can read: {e}"))?;
    let mut luma = img.to_luma8();
    // big screenshots: scale down (QR detection is about structure, not resolution)
    let (w, h) = luma.dimensions();
    if w.max(h) > 2400 {
        let f = 2400.0 / w.max(h) as f32;
        luma = image::imageops::resize(&luma, (w as f32 * f) as u32, (h as f32 * f) as u32, image::imageops::FilterType::Triangle);
    }
    let mut out = Vec::new();
    for invert in [false, true] {
        let (w, h) = luma.dimensions();
        let mut prep = rqrr::PreparedImage::prepare_from_greyscale(w as usize, h as usize, |x, y| {
            let v = luma.get_pixel(x as u32, y as u32)[0];
            if invert { 255 - v } else { v }
        });
        for g in prep.detect_grids() {
            if let Ok((_, content)) = g.decode() {
                if !out.contains(&content) {
                    out.push(content);
                }
            }
        }
        if !out.is_empty() {
            break;
        }
    }
    Ok(out)
}

// =========================================================================== crypto

fn rng_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    SystemRandom::new().fill(&mut b).expect("system RNG");
    b
}

fn seal(key: &[u8; 32], plain: &[u8]) -> Result<Vec<u8>, String> {
    let nonce = rng_bytes::<12>();
    let k = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, key).map_err(|_| "bad key")?);
    let mut buf = plain.to_vec();
    k.seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(nonce), aead::Aad::from(AAD), &mut buf).map_err(|_| "encryption failed")?;
    let mut out = nonce.to_vec();
    out.extend(buf);
    Ok(out)
}

fn open(key: &[u8; 32], data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < 12 + 16 {
        return Err("vault data is truncated".into());
    }
    let (nonce, ct) = data.split_at(12);
    let k = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, key).map_err(|_| "bad key")?);
    let mut buf = ct.to_vec();
    let n = aead::Nonce::try_assume_unique_for_key(nonce).map_err(|_| "bad nonce")?;
    let plain = k.open_in_place(n, aead::Aad::from(AAD), &mut buf).map_err(|_| "wrong password, or the vault file was modified")?;
    Ok(plain.to_vec())
}

fn kek(password: &str, salt: &[u8], iter: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    ring::pbkdf2::derive(ring::pbkdf2::PBKDF2_HMAC_SHA512, NonZeroU32::new(iter.max(1)).unwrap(), salt, password.as_bytes(), &mut out);
    out
}

#[cfg(windows)]
fn dpapi(data: &[u8], protect: bool) -> Result<Vec<u8>, String> {
    dpapi_with(data, protect, b"belchy-vault")
}

/// Windows DPAPI (current user) with a purpose string, so blobs of one feature can't be fed to
/// another. Used by the vault and the temporary-project journal.
#[cfg(windows)]
pub(crate) fn dpapi_with(data: &[u8], protect: bool, purpose: &[u8]) -> Result<Vec<u8>, String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB};
    let entropy_bytes = purpose.to_vec();
    let entropy = CRYPT_INTEGER_BLOB { cbData: entropy_bytes.len() as u32, pbData: entropy_bytes.as_ptr() as *mut u8 };
    let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
    let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    // SAFETY: the input blobs point at live buffers for the duration of the call; the output
    // buffer is allocated by the API and released with LocalFree below.
    let ok = unsafe {
        if protect {
            CryptProtectData(&input, std::ptr::null(), &entropy, std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        } else {
            CryptUnprotectData(&input, std::ptr::null_mut(), &entropy, std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        }
    };
    if ok == 0 {
        return Err(format!("Windows data protection failed: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: on success `out` describes a buffer of cbData bytes owned by us.
    let v = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec() };
    unsafe {
        LocalFree(out.pbData as _);
    }
    Ok(v)
}

// =========================================================================== vault

#[derive(Serialize, Deserialize, Clone, Default)]
struct VaultFile {
    v: u32,
    /// "os" (DPAPI) | "password" | "keyfile"
    mode: String,
    #[serde(default)]
    salt: String,
    #[serde(default)]
    iter: u32,
    /// the data key: DPAPI blob (os) or AES-GCM(kek, key) (password), base64
    #[serde(default)]
    wrapped: String,
    /// AES-GCM(key, accounts JSON), base64
    data: String,
}

#[derive(Serialize, Clone)]
pub struct Status {
    pub mode: String,
    pub locked: bool,
    pub accounts: usize,
    pub protection: String,
    pub path: String,
    pub error: Option<String>,
}

#[derive(Serialize, Clone)]
pub struct Code {
    pub id: String,
    pub code: String,
    pub next: String,
    pub remaining: u64,
    pub period: u64,
    pub kind: String,
}

/// A 2FA enrolment seen in proxied traffic.
#[derive(Serialize, Clone)]
pub struct Detected {
    pub id: u64,
    pub time: u64,
    pub host: String,
    pub url: String,
    pub entry_id: u64,
    pub info: OtpInfo,
}

struct State {
    mode: String,
    key: Option<[u8; 32]>,
    accounts: Vec<Account>,
    file: Option<VaultFile>,
    error: Option<String>,
    /// modification time of vault.json when last read / written by this process (another
    /// project window may write it meanwhile)
    stamp: Option<std::time::SystemTime>,
}

pub struct Vault {
    dir: PathBuf,
    state: RwLock<State>,
    detected: Mutex<Vec<Detected>>,
    detected_seen: Mutex<HashSet<String>>,
    /// host → the account last seen logging in there through the proxy, and how to recognise
    /// its browser's requests
    logins: Mutex<std::collections::HashMap<String, Follow>>,
    next_detected: std::sync::atomic::AtomicU64,
}

static GLOBAL: OnceLock<Arc<Vault>> = OnceLock::new();

/// The app's vault (set at startup), for placeholder expansion from any send path.
pub fn global() -> Option<&'static Arc<Vault>> {
    GLOBAL.get()
}

fn new_id() -> String {
    rng_bytes::<6>().iter().map(|b| format!("{b:02x}")).collect()
}

fn default_mode() -> &'static str {
    if cfg!(windows) {
        "os"
    } else {
        "keyfile"
    }
}

impl Vault {
    pub fn new(data_dir: &Path) -> Arc<Self> {
        let v = Arc::new(Self {
            dir: data_dir.to_path_buf(),
            state: RwLock::new(State { mode: default_mode().into(), key: None, accounts: Vec::new(), file: None, error: None, stamp: None }),
            detected: Mutex::new(Vec::new()),
            detected_seen: Mutex::new(HashSet::new()),
            logins: Mutex::new(std::collections::HashMap::new()),
            next_detected: std::sync::atomic::AtomicU64::new(1),
        });
        v.load();
        let _ = GLOBAL.set(v.clone());
        v
    }

    fn path(&self) -> PathBuf {
        self.dir.join(FILE)
    }

    fn file_stamp(&self) -> Option<std::time::SystemTime> {
        std::fs::metadata(self.path()).ok()?.modified().ok()
    }

    /// Another Belchy window changed vault.json since we last read it: take its accounts, so a
    /// save here doesn't overwrite what was added there. (Unlocked with the same key only.)
    fn sync(&self, st: &mut State) {
        let Some(key) = st.key else { return };
        let now = self.file_stamp();
        if now.is_none() || now == st.stamp {
            return;
        }
        let Some(file) = std::fs::read_to_string(self.path()).ok().and_then(|t| serde_json::from_str::<VaultFile>(&t).ok()) else { return };
        if let Ok(accounts) = decrypt_accounts(&key, &file) {
            st.accounts = accounts;
            st.file = Some(file);
        }
        st.stamp = now;
    }

    fn refresh(&self) {
        if self.state.read().stamp != self.file_stamp() {
            let mut st = self.state.write();
            self.sync(&mut st);
        }
    }

    fn load(&self) {
        let mut st = self.state.write();
        let Ok(text) = std::fs::read_to_string(self.path()) else {
            // new vault: a fresh key, written on the first save
            st.key = Some(rng_bytes::<32>());
            return;
        };
        let file: VaultFile = match serde_json::from_str(&text) {
            Ok(f) => f,
            Err(e) => {
                st.error = Some(format!("vault.json is unreadable: {e}"));
                return;
            }
        };
        st.mode = file.mode.clone();
        let key = match file.mode.as_str() {
            "password" => None, // locked until the user enters the master password
            "os" => self.unwrap_os(&file),
            _ => self.read_keyfile(),
        };
        st.file = Some(file.clone());
        if let Some(k) = key {
            match decrypt_accounts(&k, &file) {
                Ok(a) => {
                    st.accounts = a;
                    st.key = Some(k);
                }
                Err(e) => st.error = Some(e),
            }
        } else if file.mode != "password" {
            st.error = Some("Could not unlock the vault key on this machine / user account".into());
        }
    }

    #[cfg(windows)]
    fn unwrap_os(&self, f: &VaultFile) -> Option<[u8; 32]> {
        let blob = B64.decode(&f.wrapped).ok()?;
        dpapi(&blob, false).ok()?.try_into().ok()
    }
    #[cfg(not(windows))]
    fn unwrap_os(&self, _f: &VaultFile) -> Option<[u8; 32]> {
        self.read_keyfile()
    }

    fn read_keyfile(&self) -> Option<[u8; 32]> {
        B64.decode(std::fs::read_to_string(self.dir.join(KEY_FILE)).ok()?.trim()).ok()?.try_into().ok()
    }

    fn write_keyfile(&self, key: &[u8; 32]) -> Result<(), String> {
        let p = self.dir.join(KEY_FILE);
        std::fs::write(&p, B64.encode(key)).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    /// Re-encrypts and writes the vault (keeps the current protection mode).
    fn persist(&self, st: &mut State) -> Result<(), String> {
        let key = st.key.ok_or("The vault is locked")?;
        let plain = serde_json::to_vec(&st.accounts).map_err(|e| e.to_string())?;
        let mut file = st.file.clone().unwrap_or_default();
        file.v = 1;
        if file.mode.is_empty() || file.wrapped.is_empty() && file.mode != "keyfile" {
            file.mode = st.mode.clone();
            self.wrap_key(&mut file, &key, None)?;
        }
        file.data = B64.encode(seal(&key, &plain)?);
        let tmp = self.dir.join(format!("{FILE}.tmp"));
        std::fs::write(&tmp, serde_json::to_string_pretty(&file).map_err(|e| e.to_string())?).map_err(|e| format!("Could not save the vault: {e}"))?;
        std::fs::rename(&tmp, self.path()).map_err(|e| format!("Could not save the vault: {e}"))?;
        st.file = Some(file);
        st.stamp = self.file_stamp();
        Ok(())
    }

    /// Sets `file.wrapped` for its mode ("password" needs the password).
    fn wrap_key(&self, file: &mut VaultFile, key: &[u8; 32], password: Option<&str>) -> Result<(), String> {
        match file.mode.as_str() {
            "password" => {
                let pw = password.ok_or("password required")?;
                let salt = rng_bytes::<16>();
                file.salt = B64.encode(salt);
                file.iter = PBKDF2_ITER;
                file.wrapped = B64.encode(seal(&kek(pw, &salt, PBKDF2_ITER), key)?);
            }
            #[cfg(windows)]
            "os" => {
                file.wrapped = B64.encode(dpapi(key, true)?);
                file.salt.clear();
                file.iter = 0;
            }
            _ => {
                file.mode = "keyfile".into();
                self.write_keyfile(key)?;
                file.wrapped.clear();
                file.salt.clear();
                file.iter = 0;
            }
        }
        Ok(())
    }

    pub fn status(&self) -> Status {
        let st = self.state.read();
        let protection = match st.mode.as_str() {
            "password" => "Master password (PBKDF2-SHA512 + AES-256-GCM)",
            "os" => "Your Windows account (DPAPI + AES-256-GCM)",
            _ => "Key file next to the vault (set a master password for real protection)",
        };
        Status { mode: st.mode.clone(), locked: st.key.is_none(), accounts: st.accounts.len(), protection: protection.into(), path: self.path().to_string_lossy().into_owned(), error: st.error.clone() }
    }

    pub fn unlock(&self, password: &str) -> Result<(), String> {
        let mut st = self.state.write();
        if st.key.is_some() {
            return Ok(());
        }
        let file = st.file.clone().ok_or("Nothing to unlock")?;
        let salt = B64.decode(&file.salt).map_err(|e| e.to_string())?;
        let k = kek(password, &salt, file.iter);
        let key: [u8; 32] = open(&k, &B64.decode(&file.wrapped).map_err(|e| e.to_string())?).map_err(|_| "Wrong master password".to_string())?.try_into().map_err(|_| "bad key")?;
        st.accounts = decrypt_accounts(&key, &file)?;
        st.key = Some(key);
        st.error = None;
        Ok(())
    }

    /// Locks a password-protected vault (forgets the key and the decrypted accounts).
    pub fn lock(&self) -> Result<(), String> {
        let mut st = self.state.write();
        if st.mode != "password" {
            return Err("Set a master password first: without one the vault unlocks automatically with your account".into());
        }
        st.key = None;
        st.accounts.clear();
        Ok(())
    }

    /// Sets / changes (Some) or removes (None) the master password. `current` must match when one is set.
    pub fn set_password(&self, current: Option<&str>, new: Option<&str>) -> Result<(), String> {
        let mut st = self.state.write();
        let key = st.key.ok_or("Unlock the vault first")?;
        if st.mode == "password" {
            let file = st.file.clone().unwrap_or_default();
            let salt = B64.decode(&file.salt).map_err(|e| e.to_string())?;
            open(&kek(current.unwrap_or(""), &salt, file.iter), &B64.decode(&file.wrapped).map_err(|e| e.to_string())?).map_err(|_| "The current master password is wrong".to_string())?;
        }
        let mut file = st.file.clone().unwrap_or_default();
        match new {
            Some(pw) if pw.chars().count() >= 8 => {
                file.mode = "password".into();
                self.wrap_key(&mut file, &key, Some(pw))?;
                let _ = std::fs::remove_file(self.dir.join(KEY_FILE));
            }
            Some(_) => return Err("Use at least 8 characters".into()),
            None => {
                file.mode = default_mode().into();
                self.wrap_key(&mut file, &key, None)?;
            }
        }
        st.mode = file.mode.clone();
        st.file = Some(file);
        self.persist(&mut st)
    }

    pub fn list(&self) -> Vec<AccountSummary> {
        self.refresh();
        self.state.read().accounts.iter().map(|a| a.summary()).collect()
    }

    pub fn get(&self, id: &str) -> Option<Account> {
        self.refresh();
        self.state.read().accounts.iter().find(|a| a.id == id).cloned()
    }

    /// Changes whenever the accounts, their roles / emails or their sessions change, or the vault
    /// is locked / unlocked. Cheap: nothing is copied.
    pub fn fingerprint(&self) -> u64 {
        use std::hash::{Hash, Hasher};
        self.refresh();
        let st = self.state.read();
        let mut h = std::collections::hash_map::DefaultHasher::new();
        st.key.is_some().hash(&mut h);
        for a in &st.accounts {
            (&a.id, &a.role, &a.email, &a.username, a.updated, a.session_at, &a.session).hash(&mut h);
        }
        h.finish()
    }

    /// Every account with its secrets, for matching sessions inside Belchy (never sent to the UI).
    /// Empty while the vault is locked.
    pub fn accounts(&self) -> Vec<Account> {
        self.refresh();
        let st = self.state.read();
        if st.key.is_none() {
            return Vec::new();
        }
        st.accounts.clone()
    }

    pub fn save(&self, mut a: Account) -> Result<Account, String> {
        let mut st = self.state.write();
        self.sync(&mut st);
        if st.key.is_none() {
            return Err("The vault is locked".into());
        }
        a.label = a.label.trim().to_string();
        if a.label.is_empty() {
            return Err("Give the account a label (it names the account in {{vault:label:…}})".into());
        }
        if a.label.contains(':') || a.label.contains('}') {
            return Err("Labels can't contain ':' or '}'".into());
        }
        if st.accounts.iter().any(|x| x.id != a.id && x.label.eq_ignore_ascii_case(&a.label)) {
            return Err(format!("Another account is already called “{}”", a.label));
        }
        if let Some(o) = a.otp.as_mut() {
            o.secret = normalize_secret(&o.secret).ok_or("The 2FA secret is not valid base32")?;
            o.algorithm = o.algorithm.to_ascii_uppercase();
            o.digits = o.digits.clamp(6, 10);
            o.period = o.period.clamp(5, 600);
        }
        let now = crate::engine::now_ms();
        a.updated = now;
        match st.accounts.iter().position(|x| x.id == a.id && !a.id.is_empty()) {
            Some(i) => {
                a.created = st.accounts[i].created;
                // the session is managed by set_session (captured / picked from history)
                a.session = st.accounts[i].session.clone();
                a.session_source = st.accounts[i].session_source.clone();
                a.session_at = st.accounts[i].session_at;
                st.accounts[i] = a.clone();
            }
            None => {
                a.id = new_id();
                a.created = now;
                a.session.clear();
                a.session_source.clear();
                a.session_at = 0;
                st.accounts.push(a.clone());
            }
        }
        self.persist(&mut st)?;
        Ok(a)
    }

    pub fn delete(&self, id: &str) -> Result<(), String> {
        let mut st = self.state.write();
        self.sync(&mut st);
        st.accounts.retain(|a| a.id != id);
        self.persist(&mut st)
    }

    /// HOTP: the code was used, move to the next counter.
    pub fn hotp_advance(&self, id: &str) -> Result<(), String> {
        let mut st = self.state.write();
        self.sync(&mut st);
        if let Some(o) = st.accounts.iter_mut().find(|a| a.id == id).and_then(|a| a.otp.as_mut()) {
            o.counter += 1;
        }
        self.persist(&mut st)
    }

    pub fn codes(&self) -> Vec<Code> {
        let now = now_secs();
        self.state
            .read()
            .accounts
            .iter()
            .filter_map(|a| {
                let o = a.otp.as_ref()?;
                let (code, next, remaining) = code_at(o, now)?;
                Some(Code { id: a.id.clone(), code, next, remaining, period: o.period, kind: o.kind.clone() })
            })
            .collect()
    }

    fn find<'a>(accounts: &'a [Account], label: &str) -> Option<&'a Account> {
        let l = label.trim();
        accounts.iter().find(|a| a.label.eq_ignore_ascii_case(l)).or_else(|| accounts.iter().find(|a| a.id == l))
    }

    /// Value of one placeholder, plus whether it's a secret.
    fn resolve(&self, inner: &str) -> Option<(String, bool)> {
        let st = self.state.read();
        st.key?;
        let lower = inner.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("totp:").map(|_| &inner[5..]) {
            let a = Self::find(&st.accounts, rest)?;
            return Some((code_at(a.otp.as_ref()?, now_secs())?.0, true));
        }
        // {{session:bob}} = bob's captured session header lines ("Cookie: …", "Authorization: …"),
        // placed where a header line goes; used by Ctrl+K plans that send a request "as bob"
        if let Some(rest) = lower.strip_prefix("session:").map(|_| &inner[8..]) {
            let a = Self::find(&st.accounts, rest.trim())?;
            if a.session.is_empty() {
                return None;
            }
            return Some((a.session.join("\n"), true));
        }
        let rest = lower.strip_prefix("vault:").map(|_| &inner[6..])?;
        let (label, field) = match rest.rsplit_once(':') {
            Some((l, f)) => (l, f.trim()),
            None => (rest, "password"),
        };
        let a = Self::find(&st.accounts, label)?;
        let f = field.to_ascii_lowercase();
        Some(match f.as_str() {
            "username" | "user" | "login" => (a.username.clone(), false),
            "password" | "pass" | "pwd" => (a.password.clone(), true),
            "email" | "mail" => (a.email.clone(), false),
            "role" => (a.role.clone(), false),
            "label" => (a.label.clone(), false),
            "totp" | "otp" | "code" | "2fa" | "mfa" => (code_at(a.otp.as_ref()?, now_secs())?.0, true),
            "backup" | "backup_code" | "recovery" => (a.backup_codes.iter().find(|b| !b.used)?.code.clone(), true),
            _ => {
                let fl = a.fields.iter().find(|x| x.name.eq_ignore_ascii_case(field))?;
                (fl.value.clone(), fl.secret)
            }
        })
    }

    /// Fills `{{vault:…}}` / `{{totp:…}}`; returns the text and the secret values used.
    pub fn expand_tracked(&self, text: &str) -> (String, Vec<String>) {
        let mut secrets = Vec::new();
        if !text.contains("{{") {
            return (text.to_string(), secrets);
        }
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(i) = rest.find("{{") {
            out.push_str(&rest[..i]);
            let after = &rest[i + 2..];
            match after.find("}}").filter(|j| *j <= 200) {
                Some(j) => {
                    let inner = after[..j].trim();
                    let l = inner.to_ascii_lowercase();
                    let val = if l.starts_with("vault:") || l.starts_with("totp:") || l.starts_with("session:") { self.resolve(inner) } else { None };
                    match val {
                        Some((v, secret)) => {
                            if secret && v.len() >= 4 {
                                secrets.push(v.clone());
                            }
                            out.push_str(&v);
                        }
                        None => out.push_str(&rest[i..i + 2 + j + 2]),
                    }
                    rest = &after[j + 2..];
                }
                None => {
                    out.push_str("{{");
                    rest = after;
                }
            }
        }
        out.push_str(rest);
        (out, secrets)
    }

    // ---- detection in traffic

    pub fn detected(&self) -> Vec<Detected> {
        self.detected.lock().clone()
    }

    pub fn dismiss(&self, id: u64) {
        self.detected.lock().retain(|d| d.id != id);
    }

    fn push_detected(&self, app: &AppHandle, target: &Target, url: &str, entry_id: u64, info: OtpInfo) {
        if !self.detected_seen.lock().insert(info.otp.secret.clone()) {
            return;
        }
        // already saved in an account?
        if self.state.read().accounts.iter().any(|a| a.otp.as_ref().map_or(false, |o| o.secret == info.otp.secret)) {
            return;
        }
        let d = Detected { id: self.next_detected.fetch_add(1, std::sync::atomic::Ordering::SeqCst), time: crate::engine::now_ms(), host: target.host.clone(), url: url.to_string(), entry_id, info };
        {
            let mut l = self.detected.lock();
            l.push(d.clone());
            if l.len() > 50 {
                l.remove(0);
            }
        }
        let _ = app.emit("vault:detected", d);
    }

    /// Cheap check for the proxy path: is there an unlocked account with a password to follow?
    pub fn follows_logins(&self) -> bool {
        let st = self.state.read();
        st.key.is_some() && st.accounts.iter().any(|a| !a.password.is_empty())
    }

    /// Sets (or clears, with no lines) an account's session headers.
    pub fn set_session(&self, id: &str, lines: Vec<String>, source: &str) -> Result<Account, String> {
        let mut st = self.state.write();
        self.sync(&mut st);
        if st.key.is_none() {
            return Err("The vault is locked".into());
        }
        let lines: Vec<String> = lines
            .into_iter()
            .map(|l| l.trim().to_string())
            .filter(|l| l.split_once(':').map_or(false, |(k, _)| !k.trim().is_empty() && !k.trim().contains(' ')))
            .collect();
        let a = st.accounts.iter_mut().find(|a| a.id == id).ok_or("No such account")?;
        a.session_source = if lines.is_empty() { String::new() } else { source.to_string() };
        a.session_at = if lines.is_empty() { 0 } else { crate::engine::now_ms() };
        a.session = lines;
        let out = a.clone();
        self.persist(&mut st)?;
        Ok(out)
    }

    /// Follows logins through the proxy. A request carrying one of the accounts' username +
    /// password is a login as it: the session that exchange produces becomes the account's
    /// session. For two minutes after, requests that carry the cookies (or bearer token) the login
    /// handed out keep it current (a 2FA step, cookie rotation) — other windows browsing the same
    /// host as someone else are ignored. Returns the account it updated, if any.
    pub fn capture_session(&self, target: &Target, request: &[u8], response: &[u8]) -> Option<Account> {
        if self.state.read().key.is_none() {
            return None;
        }
        let host = target.host.to_ascii_lowercase();
        let now = crate::engine::now_ms();
        let (method, path, query) = http::request_line_parts(request);
        let status = http::status_of(response);
        let req_bs = http::split_head(request);
        let req_head = Head::parse(&request[..req_bs]);
        let resp_bs = http::split_head(response);
        let resp_head = Head::parse(&response[..resp_bs]);

        // 1. a login as one of the accounts?
        let mut login = None;
        if matches!(method.as_str(), "POST" | "PUT" | "PATCH") && (200..400).contains(&status) {
            let (body, _) = http::decode_body(&req_head, &request[req_bs..]);
            if body.len() <= 256 * 1024 {
                let raw = format!("{}\n{}", String::from_utf8_lossy(&body), query);
                let hay = format!("{raw}\n{}", crate::params::pct_decode(&raw.replace('+', " ")));
                login = self.state.read().accounts.iter().find(|a| login_matches(a, &host, &hay)).map(|a| a.id.clone());
            }
        }

        let (resp_body, _) = http::decode_body(&resp_head, &response[resp_bs..]);
        let set = set_cookies(&resp_head);
        let id = if let Some(id) = login {
            let bearer = bearer_in(&resp_head, &resp_body);
            let cookies: Vec<(String, String)> = set.iter().filter(|(_, v)| v.is_some()).map(|(n, v)| (n.clone(), v.clone().unwrap_or_default())).collect();
            if cookies.is_empty() && bearer.is_none() {
                // the login answered without starting a session (wrong password page, …)
                self.logins.lock().remove(&host);
                return None;
            }
            self.logins.lock().insert(host.clone(), Follow { id: id.clone(), at: now, cookies, bearer });
            id
        } else {
            // 2. a later request from the browser that logged in (it carries that session)?
            let mut logins = self.logins.lock();
            let f = logins.get_mut(&host)?;
            if now.saturating_sub(f.at) > LOGIN_FOLLOW_MS || logout_re().is_match(&path) {
                logins.remove(&host);
                return None;
            }
            let jar = request_cookies(&req_head);
            let by_cookie = !f.cookies.is_empty() && f.cookies.iter().all(|(n, v)| jar.iter().any(|(jn, jv)| jn == n && jv == v));
            let by_token = f.bearer.as_deref().map_or(false, |t| req_head.get("authorization").map_or(false, |a| a.trim() == format!("Bearer {t}")));
            if !by_cookie && !by_token {
                return None;
            }
            // follow rotations: cookies this response sets / deletes, a new token
            for (n, v) in &set {
                f.cookies.retain(|(x, _)| x != n);
                if let Some(v) = v {
                    f.cookies.push((n.clone(), v.clone()));
                }
            }
            if let Some(t) = bearer_in(&resp_head, &resp_body) {
                f.bearer = Some(t);
            }
            f.id.clone()
        };

        let lines = session_lines(&req_head, &resp_head, &resp_body);
        if lines.is_empty() {
            return None;
        }
        let changed = self.state.read().accounts.iter().find(|a| a.id == id).map_or(false, |a| a.session != lines);
        if !changed {
            return None;
        }
        self.set_session(&id, lines, &format!("captured from your login through the proxy ({host})")).ok()
    }

    /// Looks for a 2FA enrolment (otpauth URI, QR image, secret field) in one proxied exchange.
    pub fn scan(&self, app: &AppHandle, target: &Target, request: &[u8], response: &[u8], entry_id: u64) {
        let (_, path, q) = http::request_line_parts(request);
        let url = format!("{}{}{}", target.origin(), path, if q.is_empty() { String::new() } else { format!("?{q}") });
        let bs = http::split_head(response);
        let head = Head::parse(&response[..bs]);
        let ctype = head.get("content-type").unwrap_or("").to_ascii_lowercase();
        let (body, _) = http::decode_body(&head, &response[bs..]);
        if body.is_empty() || body.len() > 4 * 1024 * 1024 {
            return;
        }
        let hint = hint_re();
        if ctype.starts_with("image/") {
            // QR served as an image: only small ones on 2FA-looking URLs (or tiny square images)
            if body.len() <= 400 * 1024 && (hint.is_match(&url) || body.len() <= 60 * 1024) {
                if let Ok(texts) = decode_qr(&body) {
                    for t in texts {
                        for i in parse_any(&t, "QR image") {
                            self.push_detected(app, target, &url, entry_id, i);
                        }
                    }
                }
            }
            return;
        }
        if !(ctype.contains("json") || ctype.contains("html") || ctype.contains("text") || ctype.contains("javascript") || ctype.contains("xml") || ctype.is_empty()) {
            return;
        }
        let text = String::from_utf8_lossy(&body);
        let lower = text.to_ascii_lowercase();
        if lower.contains("otpauth") {
            for i in parse_any(&text, "otpauth URI in the response") {
                self.push_detected(app, target, &url, entry_id, i);
            }
        }
        if !hint.is_match(&lower) && !hint.is_match(&url) {
            return;
        }
        // QR codes embedded as data: URIs
        for c in data_img_re().captures_iter(&text).take(6) {
            if c[1].len() > 1_000_000 {
                continue;
            }
            if let Ok(bytes) = B64.decode(c[1].replace('\\', "")) {
                if let Ok(texts) = decode_qr(&bytes) {
                    for t in texts {
                        for i in parse_any(&t, "QR image in the response") {
                            self.push_detected(app, target, &url, entry_id, i);
                        }
                    }
                }
            }
        }
        // a bare secret in a field named like one (JSON / HTML / JS)
        for c in secret_field_re().captures_iter(&text).take(4) {
            let v = &c[1];
            if v.chars().any(|ch| ch.is_ascii_lowercase()) && v.chars().any(|ch| ch.is_ascii_uppercase()) {
                continue; // mixed case: not a base32 secret
            }
            for mut i in parse_any(v, "secret field") {
                i.source = "secret field in the response".into();
                self.push_detected(app, target, &url, entry_id, i);
            }
        }
    }
}

fn hint_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)(qr|2fa|mfa|otp|totp|authenticator|two.?factor|tfa)").unwrap())
}

/// `data:image/png;base64,…` — unbounded on purpose: a `{100,600000}` repetition is too big to compile.
fn data_img_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"data:image/(?:png|jpeg|jpg|gif|bmp);base64,([A-Za-z0-9+/=\\]{100,})").unwrap())
}

fn secret_field_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)["']?(?:totp_?secret|otp_?secret|mfa_?secret|tfa_?secret|two_?factor_?secret|2fa_?secret|shared_?secret|secret_?key|manual_?entry_?key|base32_?secret|secret)["']?\s*[:=]\s*["']([A-Za-z2-7 ]{16,80})["']"#).unwrap()
    })
}

/// How long after a login through the proxy the account's session follows the browser's cookies.
const LOGIN_FOLLOW_MS: u64 = 120_000;

/// A login being followed on one host: the account, when, and what the login handed out.
#[derive(Clone, Debug)]
struct Follow {
    id: String,
    at: u64,
    cookies: Vec<(String, String)>,
    bearer: Option<String>,
}

fn request_cookies(req: &Head) -> Vec<(String, String)> {
    let mut jar: Vec<(String, String)> = Vec::new();
    for (k, v) in &req.headers {
        if k.eq_ignore_ascii_case("cookie") {
            for c in v.split(';') {
                if let Some((n, val)) = c.trim().split_once('=') {
                    let n = n.trim();
                    if !n.is_empty() {
                        jar.retain(|(x, _)| x != n);
                        jar.push((n.to_string(), val.trim().to_string()));
                    }
                }
            }
        }
    }
    jar
}

/// The response's Set-Cookie headers as (name, Some(value)), or (name, None) for a deletion.
fn set_cookies(resp: &Head) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    for (k, v) in &resp.headers {
        if !k.eq_ignore_ascii_case("set-cookie") {
            continue;
        }
        let mut parts = v.split(';');
        let Some((n, val)) = parts.next().and_then(|p| p.trim().split_once('=')) else { continue };
        let n = n.trim().to_string();
        if n.is_empty() {
            continue;
        }
        let val = val.trim().to_string();
        let attrs = parts.map(|a| a.trim().to_ascii_lowercase()).collect::<Vec<_>>();
        let deleted = val.is_empty()
            || attrs.iter().any(|a| a.strip_prefix("max-age=").map_or(false, |m| m.trim().parse::<i64>().map_or(false, |x| x <= 0)))
            || attrs.iter().any(|a| a.starts_with("expires=") && a.contains("1970"));
        out.push((n, (!deleted).then_some(val)));
    }
    out
}

/// A bearer token a JSON response hands out (access_token / token / jwt …).
fn bearer_in(resp: &Head, body: &[u8]) -> Option<String> {
    let ctype = resp.get("content-type").unwrap_or("").to_ascii_lowercase();
    if !ctype.contains("json") || body.len() > 256 * 1024 {
        return None;
    }
    token_re().captures(&String::from_utf8_lossy(body)).map(|c| c[1].to_string())
}

fn logout_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)(log_?-?out|sign_?-?out|sign_?-?off|logoff|end_?session)").unwrap())
}

/// Is `hay` (a request body + query) a login as `a`? Needs the account's username or email AND its
/// password, on one of the account's hosts (any host when it has none).
fn login_matches(a: &Account, host: &str, hay: &str) -> bool {
    if a.password.chars().count() < 3 || !hay.contains(&a.password) {
        return false;
    }
    let user_ok = [&a.username, &a.email].iter().any(|u| u.trim().chars().count() >= 2 && hay.contains(u.trim()));
    if !user_ok {
        return false;
    }
    let pats: Vec<String> = a.hosts.split(',').map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect();
    pats.is_empty() || crate::scope::in_scope(&pats, host)
}

/// The session the browser holds after this exchange: its cookies with the response's Set-Cookie
/// applied, plus a bearer token (one the response just handed out, or the request's own).
pub fn session_lines(req: &Head, resp: &Head, resp_body: &[u8]) -> Vec<String> {
    let mut jar = request_cookies(req);
    for (n, v) in set_cookies(resp) {
        jar.retain(|(x, _)| *x != n);
        if let Some(v) = v {
            jar.push((n, v));
        }
    }
    let mut out = Vec::new();
    if !jar.is_empty() {
        out.push(format!("Cookie: {}", jar.iter().map(|(n, v)| format!("{n}={v}")).collect::<Vec<_>>().join("; ")));
    }
    match (bearer_in(resp, resp_body), req.get("authorization")) {
        (Some(t), _) => out.push(format!("Authorization: Bearer {t}")),
        (None, Some(a)) if !a.trim().is_empty() => out.push(format!("Authorization: {}", a.trim())),
        _ => {}
    }
    out
}

fn token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#""(?:access_?token|accessToken|id_?token|idToken|auth_?token|authToken|jwt|token)"\s*:\s*"([A-Za-z0-9\-_.~+/=]{16,})""#).unwrap())
}

/// "Cookie: a=1; b=2" → "Cookie (2)"; other lines → their header name.
fn session_line_label(line: &str) -> String {
    let (name, v) = line.split_once(':').unwrap_or((line, ""));
    let name = name.trim();
    if name.eq_ignore_ascii_case("cookie") {
        format!("{name} ({})", v.split(';').filter(|c| c.contains('=')).count())
    } else {
        name.to_string()
    }
}

fn decrypt_accounts(key: &[u8; 32], file: &VaultFile) -> Result<Vec<Account>, String> {
    if file.data.is_empty() {
        return Ok(Vec::new());
    }
    let plain = open(key, &B64.decode(&file.data).map_err(|e| e.to_string())?)?;
    serde_json::from_slice(&plain).map_err(|e| format!("vault contents unreadable: {e}"))
}

/// Hides every stored secret (passwords, secret fields, backup codes, current TOTP codes) in
/// text shown to the AI model.
pub fn mask(text: &str) -> String {
    let Some(v) = global() else { return text.to_string() };
    let st = v.state.read();
    let mut out = text.to_string();
    let now = now_secs();
    for a in &st.accounts {
        let mut secrets: Vec<String> = vec![a.password.clone()];
        secrets.extend(a.fields.iter().filter(|f| f.secret).map(|f| f.value.clone()));
        secrets.extend(a.backup_codes.iter().map(|b| b.code.clone()));
        if let Some((c, n, _)) = a.otp.as_ref().and_then(|o| code_at(o, now)) {
            secrets.push(c);
            secrets.push(n);
        }
        // session cookie / token values
        for line in &a.session {
            if let Some((_, v)) = line.split_once(':') {
                for part in v.split(';') {
                    let part = part.trim();
                    let val = part.split_once('=').map_or(part, |(_, x)| x).trim();
                    let val = val.strip_prefix("Bearer ").unwrap_or(val);
                    if val.len() >= 8 {
                        secrets.push(val.to_string());
                    }
                }
            }
        }
        for s in secrets.into_iter().filter(|s| s.len() >= 4) {
            if out.contains(&s) {
                out = out.replace(&s, "[vault secret]");
            }
        }
    }
    out
}

/// Fills vault placeholders (no-op without a vault / when locked).
pub fn expand(text: &str) -> String {
    match global() {
        Some(v) if text.contains("{{") => v.expand_tracked(text).0,
        _ => text.to_string(),
    }
}

// =========================================================================== tests

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_from_login_exchange() {
        let req = Head::parse(b"POST /login HTTP/1.1\r\nHost: lab\r\nCookie: csrf=abc; old=1\r\n\r\n");
        let resp = Head::parse(b"HTTP/1.1 302 Found\r\nSet-Cookie: sid=NEW123; Path=/; HttpOnly\r\nSet-Cookie: old=; Max-Age=0\r\nLocation: /\r\n\r\n");
        assert_eq!(session_lines(&req, &resp, b""), vec!["Cookie: csrf=abc; sid=NEW123".to_string()]);
        // a JSON login handing out a bearer token
        let resp = Head::parse(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n");
        let out = session_lines(&Head::parse(b"POST /api/login HTTP/1.1\r\n\r\n"), &resp, br#"{"ok":true,"access_token":"eyJhbGciOiJIUzI1NiJ9.e30.sig_abc"}"#);
        assert_eq!(out, vec!["Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.e30.sig_abc".to_string()]);
        assert_eq!(session_line_label("Cookie: a=1; b=2"), "Cookie (2)");
        assert_eq!(session_line_label("X-Api-Key: k"), "X-Api-Key");
    }

    #[test]
    fn two_windows_share_the_vault_without_overwriting() {
        let dir = std::env::temp_dir().join(format!("belchy-vault-2win-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = Vault::new(&dir);
        if a.status().locked {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        a.save(Account { label: "first".into(), ..Default::default() }).unwrap();
        let b = Vault::new(&dir); // the second window, opened later
        assert_eq!(b.list().len(), 1);
        std::thread::sleep(std::time::Duration::from_millis(30));
        a.save(Account { label: "added-in-a".into(), ..Default::default() }).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(30));
        // b saves without having seen a's new account: it must not wipe it
        b.save(Account { label: "added-in-b".into(), ..Default::default() }).unwrap();
        let labels: Vec<String> = Vault::new(&dir).list().into_iter().map(|x| x.label).collect();
        assert!(labels.contains(&"added-in-a".to_string()) && labels.contains(&"added-in-b".to_string()) && labels.len() == 3, "{labels:?}");
        // and a sees b's account without restarting
        assert_eq!(a.list().len(), 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn follows_only_the_browser_that_logged_in() {
        let dir = std::env::temp_dir().join(format!("belchy-vault-follow-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let v = Vault::new(&dir);
        if v.status().locked {
            let _ = std::fs::remove_dir_all(&dir);
            return; // no OS-protected key here: nothing to test
        }
        let bob = v.save(Account { label: "bob".into(), username: "bob".into(), password: "bobpass123".into(), ..Default::default() }).unwrap();
        let t = Target { host: "lab".into(), port: 80, tls: false };
        let login = b"POST /login HTTP/1.1\r\nHost: lab\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 34\r\n\r\nusername=bob&password=bobpass123\r\n".to_vec();
        let ok = b"HTTP/1.1 302 Found\r\nSet-Cookie: sid=BOB1; Path=/\r\nLocation: /\r\nContent-Length: 0\r\n\r\n".to_vec();
        let a = v.capture_session(&t, &login, &ok).expect("login captured");
        assert_eq!(a.session, vec!["Cookie: sid=BOB1".to_string()]);
        // another window, browsing as admin on the same host: ignored
        let admin = b"GET /admin HTTP/1.1\r\nHost: lab\r\nCookie: sid=ADMIN9\r\n\r\n".to_vec();
        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec();
        assert!(v.capture_session(&t, &admin, &resp).is_none());
        assert_eq!(v.get(&bob.id).unwrap().session, vec!["Cookie: sid=BOB1".to_string()]);
        // bob's browser picks up another cookie: followed
        let next = b"GET / HTTP/1.1\r\nHost: lab\r\nCookie: sid=BOB1\r\n\r\n".to_vec();
        let more = b"HTTP/1.1 200 OK\r\nSet-Cookie: csrf=T0K; Path=/\r\nContent-Length: 0\r\n\r\n".to_vec();
        let a = v.capture_session(&t, &next, &more).expect("follow-up captured");
        assert_eq!(a.session, vec!["Cookie: sid=BOB1; csrf=T0K".to_string()]);
        // a failed login (no session started) captures nothing
        let bad = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5\r\n\r\nWrong".to_vec();
        assert!(v.capture_session(&t, &login, &bad).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn login_detection_needs_user_and_password() {
        let a = Account { username: "alice".into(), password: "S3cret!pw".into(), ..Default::default() };
        assert!(login_matches(&a, "lab", "username=alice&password=S3cret!pw"));
        assert!(login_matches(&a, "lab", r#"{"user":"alice","pass":"S3cret!pw"}"#));
        assert!(!login_matches(&a, "lab", "username=alice&password=wrong"));
        assert!(!login_matches(&a, "lab", "q=S3cret!pw"));
        let scoped = Account { hosts: "app.test".into(), ..a.clone() };
        assert!(!login_matches(&scoped, "other.test", "username=alice&password=S3cret!pw"));
        assert!(login_matches(&scoped, "app.test", "username=alice&password=S3cret!pw"));
        assert!(logout_re().is_match("/account/logout") && logout_re().is_match("/signOut") && !logout_re().is_match("/login"));
    }

    #[test]
    fn rfc6238_vectors() {
        // RFC 6238 appendix B: ASCII "12345678901234567890" (SHA1), 8 digits
        let secret = base32_encode(b"12345678901234567890");
        assert_eq!(secret, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        let o = Otp { secret: secret.clone(), issuer: String::new(), account: String::new(), algorithm: "SHA1".into(), digits: 8, period: 30, kind: "totp".into(), counter: 0 };
        assert_eq!(code_at(&o, 59).unwrap().0, "94287082");
        assert_eq!(code_at(&o, 1111111109).unwrap().0, "07081804");
        assert_eq!(code_at(&o, 20000000000).unwrap().0, "65353130");
        let s256 = Otp { secret: base32_encode(b"12345678901234567890123456789012"), algorithm: "SHA256".into(), ..o.clone() };
        assert_eq!(code_at(&s256, 59).unwrap().0, "46119246");
        let s512 = Otp { secret: base32_encode(b"1234567890123456789012345678901234567890123456789012345678901234"), algorithm: "SHA512".into(), ..o.clone() };
        assert_eq!(code_at(&s512, 59).unwrap().0, "90693936");
        // RFC 4226 HOTP vectors (6 digits)
        assert_eq!(hotp(b"12345678901234567890", 0, "SHA1", 6), "755224");
        assert_eq!(hotp(b"12345678901234567890", 9, "SHA1", 6), "520489");
        let (_, _, left) = code_at(&o, 59).unwrap();
        assert_eq!(left, 1);
    }

    #[test]
    fn base32_roundtrip_and_normalize() {
        for v in [b"a".to_vec(), b"hello world".to_vec(), (0u8..=255).collect::<Vec<_>>()] {
            assert_eq!(base32_decode(&base32_encode(&v)).unwrap(), v);
        }
        assert_eq!(normalize_secret("jbsw y3dp ehpk 3pxp").unwrap(), "JBSWY3DPEHPK3PXP");
        assert!(normalize_secret("not-base32!!").is_none());
        assert!(normalize_secret("ABC").is_none());
    }

    #[test]
    fn otpauth_parsing() {
        let o = parse_otpauth("otpauth://totp/ACME%20Corp:alice%40acme.test?secret=JBSWY3DPEHPK3PXP&issuer=ACME%20Corp&algorithm=SHA256&digits=8&period=60").unwrap();
        assert_eq!((o.issuer.as_str(), o.account.as_str(), o.algorithm.as_str(), o.digits, o.period), ("ACME Corp", "alice@acme.test", "SHA256", 8, 60));
        let o = parse_otpauth("otpauth://totp/bob?secret=jbswy3dpehpk3pxp").unwrap();
        assert_eq!((o.issuer.as_str(), o.account.as_str(), o.secret.as_str(), o.digits), ("", "bob", "JBSWY3DPEHPK3PXP", 6));
        assert!(parse_otpauth("otpauth://totp/x?issuer=y").is_none());
        // escaped inside JSON / HTML, and percent-encoded inside a QR-generator URL
        let json = r#"{"uri":"otpauth:\/\/totp\/Shop:carol?secret=GEZDGNBVGY3TQOJQ&issuer=Shop"}"#;
        let l = parse_any(json, "");
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].otp.issuer, "Shop");
        let img = r#"<img src="https://chart.example/qr?chl=otpauth%3A%2F%2Ftotp%2FShop%3Adave%3Fsecret%3DMZXW6YTBOI%26issuer%3DShop">"#;
        let l = parse_any(img, "");
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].otp.account, "dave");
        // bare secret
        let l = parse_any("  JBSW Y3DP EHPK 3PXP ", "");
        assert_eq!(l[0].source, "secret");
        assert_eq!(l[0].code.len(), 6);
    }

    #[test]
    fn google_authenticator_export() {
        // two accounts: secret "Hello!" (SHA1, 6 digits, TOTP) and "abc" (SHA256, 8 digits, HOTP counter 5)
        fn field(n: u8, wt: u8, body: &[u8]) -> Vec<u8> {
            let mut v = vec![(n << 3) | wt];
            if wt == 2 {
                v.push(body.len() as u8);
            }
            v.extend_from_slice(body);
            v
        }
        let mut a = Vec::new();
        a.extend(field(1, 2, b"Hello!"));
        a.extend(field(2, 2, b"Shop:alice"));
        a.extend(field(4, 0, &[1]));
        a.extend(field(5, 0, &[1]));
        a.extend(field(6, 0, &[2]));
        let mut b = Vec::new();
        b.extend(field(1, 2, b"abc"));
        b.extend(field(2, 2, b"bob"));
        b.extend(field(3, 2, b"Bank"));
        b.extend(field(4, 0, &[2]));
        b.extend(field(5, 0, &[2]));
        b.extend(field(6, 0, &[1]));
        b.extend(field(7, 0, &[5]));
        let mut payload = field(1, 2, &a);
        payload.extend(field(1, 2, &b));
        payload.extend(field(2, 0, &[1]));
        let uri = format!("otpauth-migration://offline?data={}", B64.encode(&payload).replace('+', "%2B").replace('/', "%2F").replace('=', "%3D"));
        let l = parse_migration(&uri);
        assert_eq!(l.len(), 2);
        assert_eq!((l[0].issuer.as_str(), l[0].account.as_str(), l[0].secret.as_str()), ("Shop", "alice", base32_encode(b"Hello!").as_str()));
        assert_eq!((l[1].issuer.as_str(), l[1].algorithm.as_str(), l[1].digits, l[1].kind.as_str(), l[1].counter), ("Bank", "SHA256", 8, "hotp", 5));
        assert_eq!(parse_any(&uri, "").len(), 2);
    }

    #[test]
    fn detection_patterns_compile_and_match() {
        assert!(hint_re().is_match("/api/2fa/setup"));
        let png = test_qr_png("otpauth://totp/X:y?secret=JBSWY3DPEHPK3PXP", false);
        let html = format!(r#"<img src="data:image/png;base64,{}">"#, B64.encode(&png));
        let c = data_img_re().captures(&html).unwrap();
        assert_eq!(B64.decode(&c[1]).unwrap(), png);
        let json = r#"{"user":"a","totp_secret":"JBSWY3DPEHPK3PXP","name":"Bob"}"#;
        assert_eq!(&secret_field_re().captures(json).unwrap()[1], "JBSWY3DPEHPK3PXP");
    }

    #[test]
    fn qr_roundtrip() {
        let uri = "otpauth://totp/Lab:alice?secret=JBSWY3DPEHPK3PXP&issuer=Lab";
        let png = test_qr_png(uri, false);
        assert_eq!(decode_qr(&png).unwrap(), vec![uri.to_string()]);
        // white-on-black
        assert_eq!(decode_qr(&test_qr_png(uri, true)).unwrap(), vec![uri.to_string()]);
        assert!(decode_qr(b"nope").is_err());
    }

    /// Renders `text` as a QR PNG (tests only).
    pub fn test_qr_png(text: &str, invert: bool) -> Vec<u8> {
        let code = qrcode::QrCode::new(text.as_bytes()).unwrap();
        let w = code.width();
        let colors = code.to_colors();
        let scale = 6u32;
        let quiet = 4u32;
        let size = (w as u32 + 2 * quiet) * scale;
        let img = image::GrayImage::from_fn(size, size, |x, y| {
            let (mx, my) = ((x / scale) as i64 - quiet as i64, (y / scale) as i64 - quiet as i64);
            let dark = mx >= 0 && my >= 0 && (mx as usize) < w && (my as usize) < w && colors[my as usize * w + mx as usize] == qrcode::Color::Dark;
            image::Luma([if dark != invert { 0 } else { 255 }])
        });
        let mut out = std::io::Cursor::new(Vec::new());
        img.write_to(&mut out, image::ImageFormat::Png).unwrap();
        out.into_inner()
    }

    /// `QR_OUT=<dir> cargo test write_test_qrs -- --ignored` writes PNGs for the E2E test.
    #[test]
    #[ignore]
    fn write_test_qrs() {
        let Ok(dir) = std::env::var("QR_OUT") else { return };
        let dir = PathBuf::from(dir);
        std::fs::write(dir.join("qr-lab.png"), test_qr_png("otpauth://totp/QRLab:qr-user%40lab.test?secret=KRSXG5CTMVRXEZLU&issuer=QRLab", false)).unwrap();
    }

    fn temp_vault() -> (Arc<Vault>, PathBuf) {
        let dir = std::env::temp_dir().join(format!("belchy-vault-{}", new_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let v = Arc::new(Vault {
            dir: dir.clone(),
            state: RwLock::new(State { mode: default_mode().into(), key: None, accounts: Vec::new(), file: None, error: None, stamp: None }),
            detected: Mutex::new(Vec::new()),
            detected_seen: Mutex::new(HashSet::new()),
            logins: Mutex::new(std::collections::HashMap::new()),
            next_detected: std::sync::atomic::AtomicU64::new(1),
        });
        v.load();
        (v, dir)
    }

    fn reopen(dir: &Path) -> Arc<Vault> {
        let v = Arc::new(Vault {
            dir: dir.to_path_buf(),
            state: RwLock::new(State { mode: default_mode().into(), key: None, accounts: Vec::new(), file: None, error: None, stamp: None }),
            detected: Mutex::new(Vec::new()),
            detected_seen: Mutex::new(HashSet::new()),
            logins: Mutex::new(std::collections::HashMap::new()),
            next_detected: std::sync::atomic::AtomicU64::new(1),
        });
        v.load();
        v
    }

    #[test]
    fn encrypt_save_reload_password_and_placeholders() {
        let (v, dir) = temp_vault();
        let a = v
            .save(Account {
                label: "alice".into(),
                role: "admin".into(),
                username: "alice@acme.test".into(),
                password: "S3cret!pass".into(),
                otp: Some(Otp { secret: "jbsw y3dp ehpk 3pxp".into(), issuer: "ACME".into(), account: "alice".into(), algorithm: "sha1".into(), digits: 6, period: 30, kind: "totp".into(), counter: 0 }),
                backup_codes: vec![BackupCode { code: "1111-2222".into(), used: true }, BackupCode { code: "3333-4444".into(), used: false }],
                fields: vec![Field { name: "api_key".into(), value: "ak_live_123".into(), secret: true }],
                ..Default::default()
            })
            .unwrap();
        assert_eq!(a.otp.as_ref().unwrap().secret, "JBSWY3DPEHPK3PXP");
        // file is encrypted: no plaintext secrets on disk
        let raw = std::fs::read_to_string(dir.join(FILE)).unwrap();
        assert!(!raw.contains("S3cret") && !raw.contains("alice@acme") && !raw.contains("JBSWY3DP"));
        // placeholders
        let (t, secrets) = v.expand_tracked("u={{vault:ALICE:username}}&p={{vault:alice:password}}&c={{totp:alice}}&b={{vault:alice:backup}}&k={{vault:alice:api_key}}&x={{vault:nobody:password}}&y={{other}}");
        let code = code_at(a.otp.as_ref().unwrap(), now_secs()).unwrap().0;
        assert_eq!(t, format!("u=alice@acme.test&p=S3cret!pass&c={code}&b=3333-4444&k=ak_live_123&x={{{{vault:nobody:password}}}}&y={{{{other}}}}"));
        assert!(secrets.contains(&"S3cret!pass".to_string()) && secrets.contains(&"ak_live_123".to_string()) && !secrets.contains(&"alice@acme.test".to_string()));
        // {{session:…}}: nothing until a session is captured, then the header lines
        assert_eq!(v.expand_tracked("GET / HTTP/1.1\n{{session:alice}}\n").0, "GET / HTTP/1.1\n{{session:alice}}\n");
        v.set_session(&a.id, vec!["Cookie: sid=abc123def".into(), "Authorization: Bearer tok_456789".into()], "test").unwrap();
        let (t, secrets) = v.expand_tracked("GET / HTTP/1.1\nHost: x\n{{session:ALICE}}\n\n");
        assert_eq!(t, "GET / HTTP/1.1\nHost: x\nCookie: sid=abc123def\nAuthorization: Bearer tok_456789\n\n");
        assert!(!secrets.is_empty());
        // reload with the OS-protected / key-file key
        let v2 = reopen(&dir);
        assert!(!v2.status().locked);
        assert_eq!(v2.list().len(), 1);
        // master password: locked after reload, wrong password rejected, right one unlocks
        v2.set_password(None, Some("correct horse battery")).unwrap();
        let v3 = reopen(&dir);
        assert!(v3.status().locked);
        assert_eq!(v3.expand_tracked("{{vault:alice:password}}").0, "{{vault:alice:password}}");
        assert!(v3.unlock("wrong password").is_err());
        v3.unlock("correct horse battery").unwrap();
        assert_eq!(v3.get(&a.id).unwrap().password, "S3cret!pass");
        // remove the password again (needs the current one)
        assert!(v3.set_password(Some("nope"), None).is_err());
        v3.set_password(Some("correct horse battery"), None).unwrap();
        assert!(!reopen(&dir).status().locked);
        // duplicate labels are refused
        assert!(v3.save(Account { label: "Alice".into(), ..Default::default() }).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
