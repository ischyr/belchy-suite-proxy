//! Who may use Belchy's own listeners. A proxy listening on 0.0.0.0 (a phone, a VM, the invisible
//! proxy's :443 / :80, the DNS responder) is an open door into the client's network for anyone on
//! the same Wi-Fi — so connections from other machines are checked here:
//!
//! - an allowlist (IPs / CIDRs; with "only allowed addresses" on, anyone else is refused),
//! - a blocklist (always refused),
//! - optional proxy authentication (Basic, PBKDF2-hashed password) for the main proxy,
//! - and a notice the first time each other machine connects (or is refused).
//!
//! This computer (loopback) is always allowed.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};

const B64: base64::engine::general_purpose::GeneralPurpose = base64::engine::general_purpose::STANDARD;
const PBKDF2_ROUNDS: u32 = 100_000;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct GuardConfig {
    /// only this computer and the allowed addresses may connect
    pub strict: bool,
    /// IPs or CIDRs ("192.168.1.23", "10.0.0.0/24", "fe80::/10")
    pub allow: Vec<String>,
    /// always refused
    pub block: Vec<String>,
    /// require a proxy username / password (Basic) on the main proxy listener
    pub auth: bool,
    /// ...from this computer too (otherwise only from other machines)
    pub auth_local: bool,
    pub username: String,
    /// only ever sent by the UI to set a new password; never stored or returned
    #[serde(skip_serializing_if = "String::is_empty")]
    pub password: String,
    /// "pbkdf2-sha256$<rounds>$<salt b64>$<hash b64>"
    pub password_hash: String,
}

impl Default for GuardConfig {
    fn default() -> Self {
        GuardConfig { strict: true, allow: Vec::new(), block: Vec::new(), auth: false, auth_local: false, username: String::new(), password: String::new(), password_hash: String::new() }
    }
}

#[derive(Serialize, Clone, Debug)]
pub struct Seen {
    pub ip: String,
    pub listener: String,
    pub first: u64,
    pub last: u64,
    /// connections let in
    pub allowed: u64,
    /// connections refused (not on the allowlist / blocked)
    pub refused: u64,
    /// requests refused for missing / wrong proxy credentials
    pub auth_failed: u64,
    /// "allowed" | "listed" | "refused" | "blocked"
    pub status: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct Notice {
    pub ip: String,
    pub listener: String,
    /// "allowed" (let in: only-allowed-addresses is off), "refused", "auth"
    pub kind: String,
}

static CFG: RwLock<Option<GuardConfig>> = RwLock::new(None);
static SEEN: OnceLock<Mutex<HashMap<String, Seen>>> = OnceLock::new();
static NOTIFIED: OnceLock<Mutex<HashMap<(String, String), Instant>>> = OnceLock::new();
static APP: OnceLock<tauri::AppHandle> = OnceLock::new();
/// SHA-256 of `Proxy-Authorization` values that already verified: browsers send the header on
/// every request, and PBKDF2 is deliberately slow. Cleared whenever the settings change.
static VERIFIED: OnceLock<Mutex<std::collections::HashSet<[u8; 32]>>> = OnceLock::new();

fn verified() -> &'static Mutex<std::collections::HashSet<[u8; 32]>> {
    VERIFIED.get_or_init(|| Mutex::new(std::collections::HashSet::new()))
}

tokio::task_local! {
    /// set by the main proxy's accept loop when this connection has to send proxy credentials:
    /// (peer, listener label)
    pub static AUTH: (SocketAddr, String);
}

fn seen() -> &'static Mutex<HashMap<String, Seen>> {
    SEEN.get_or_init(|| Mutex::new(HashMap::new()))
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

pub fn init(app: tauri::AppHandle) {
    let _ = APP.set(app);
}

pub fn configure(c: &GuardConfig) {
    *CFG.write() = Some(c.clone());
    verified().lock().clear();
}

fn cfg() -> GuardConfig {
    CFG.read().clone().unwrap_or_default()
}

/// Hashes a newly entered password before the settings are saved.
pub fn seal(c: &mut GuardConfig, previous: &GuardConfig) {
    if !c.password.is_empty() {
        c.password_hash = hash_password(&c.password);
        c.password.clear();
    } else if c.password_hash.is_empty() && c.username == previous.username {
        // the UI never sees the plain password: keep the stored hash
        c.password_hash = previous.password_hash.clone();
    }
}

fn hash_password(pw: &str) -> String {
    let mut salt = [0u8; 16];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut salt);
    let mut out = [0u8; 32];
    ring::pbkdf2::derive(ring::pbkdf2::PBKDF2_HMAC_SHA256, NonZeroU32::new(PBKDF2_ROUNDS).unwrap(), &salt, pw.as_bytes(), &mut out);
    format!("pbkdf2-sha256${PBKDF2_ROUNDS}${}${}", B64.encode(salt), B64.encode(out))
}

fn verify_password(stored: &str, pw: &str) -> bool {
    let p: Vec<&str> = stored.split('$').collect();
    if p.len() != 4 || p[0] != "pbkdf2-sha256" {
        return false;
    }
    let (Some(rounds), Ok(salt), Ok(hash)) = (p[1].parse::<u32>().ok().and_then(NonZeroU32::new), B64.decode(p[2]), B64.decode(p[3])) else {
        return false;
    };
    ring::pbkdf2::verify(ring::pbkdf2::PBKDF2_HMAC_SHA256, rounds, &salt, pw.as_bytes(), &hash).is_ok()
}

/// An IPv4-mapped IPv6 address (::ffff:1.2.3.4) as plain IPv4.
fn canon(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

/// This computer. (Debug builds can treat 127.0.0.2+ as another machine for the E2E tests.)
pub fn is_local(ip: IpAddr) -> bool {
    let ip = canon(ip);
    #[cfg(debug_assertions)]
    if std::env::var_os("BELCHY_GUARD_TEST").is_some() {
        return ip == IpAddr::from([127, 0, 0, 1]) || ip == IpAddr::from(std::net::Ipv6Addr::LOCALHOST);
    }
    ip.is_loopback()
}

/// Does `ip` match an entry ("1.2.3.4", "10.0.0.0/8", "fe80::/10", "192.168.1.*")?
pub fn matches(entry: &str, ip: IpAddr) -> bool {
    let e = entry.trim();
    if e.is_empty() {
        return false;
    }
    let ip = canon(ip);
    if e.contains('*') && !e.contains(':') {
        let (a, b) = (e.split('.').collect::<Vec<_>>(), ip.to_string());
        let b: Vec<&str> = b.split('.').collect();
        return a.len() == 4 && b.len() == 4 && a.iter().zip(&b).all(|(x, y)| *x == "*" || x == y);
    }
    let (addr, bits) = match e.split_once('/') {
        Some((a, b)) => (a.trim(), b.trim().parse::<u32>().ok()),
        None => (e, None),
    };
    let Ok(net) = addr.parse::<IpAddr>().map(canon) else { return false };
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(i)) => {
            let bits = bits.unwrap_or(32).min(32);
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
            u32::from(n) & mask == u32::from(i) & mask
        }
        (IpAddr::V6(n), IpAddr::V6(i)) => {
            let bits = bits.unwrap_or(128).min(128);
            let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
            u128::from(n) & mask == u128::from(i) & mask
        }
        _ => false,
    }
}

/// Should a connection from `peer` to `listener` ("proxy :8080", "invisible :443", "DNS") be let in?
/// Records it and tells the UI the first time a machine shows up (or is refused).
pub fn admit(peer: SocketAddr, listener: &str) -> bool {
    let ip = canon(peer.ip());
    if is_local(ip) {
        return true;
    }
    let c = cfg();
    let (ok, status) = if c.block.iter().any(|e| matches(e, ip)) {
        (false, "blocked")
    } else if c.allow.iter().any(|e| matches(e, ip)) {
        (true, "listed")
    } else if c.strict {
        (false, "refused")
    } else {
        (true, "allowed")
    };
    record(ip, listener, status, if ok { 1 } else { 0 }, if ok { 0 } else { 1 }, 0);
    // a machine on the allowlist is expected: no notice for it
    if status != "listed" && status != "blocked" {
        notify(ip, listener, if ok { "allowed" } else { "refused" });
    }
    ok
}

fn record(ip: IpAddr, listener: &str, status: &str, allowed: u64, refused: u64, auth_failed: u64) {
    let now = now_ms();
    let mut g = seen().lock();
    let e = g.entry(ip.to_string()).or_insert_with(|| Seen { ip: ip.to_string(), listener: listener.into(), first: now, last: now, allowed: 0, refused: 0, auth_failed: 0, status: status.into() });
    e.last = now;
    e.allowed += allowed;
    e.refused += refused;
    e.auth_failed += auth_failed;
    if auth_failed == 0 {
        e.status = status.into();
        if !e.listener.split(", ").any(|l| l == listener) {
            e.listener = format!("{}, {listener}", e.listener);
        }
    }
}

/// One notice per machine and kind, then at most once every 10 minutes.
fn notify(ip: IpAddr, listener: &str, kind: &str) {
    let key = (ip.to_string(), kind.to_string());
    {
        let mut n = NOTIFIED.get_or_init(|| Mutex::new(HashMap::new())).lock();
        if n.get(&key).map_or(false, |t| t.elapsed() < Duration::from_secs(600)) {
            return;
        }
        n.insert(key, Instant::now());
    }
    if let Some(app) = APP.get() {
        use tauri::Emitter;
        let _ = app.emit("guard:notice", Notice { ip: ip.to_string(), listener: listener.into(), kind: kind.into() });
    }
}

/// Whether a connection from `peer` must authenticate to the main proxy.
pub fn needs_auth(peer: SocketAddr) -> bool {
    let c = cfg();
    c.auth && !c.password_hash.is_empty() && (c.auth_local || !is_local(peer.ip()))
}

/// Checks a `Proxy-Authorization` value against the configured account.
pub fn credentials_ok(header: Option<&str>) -> bool {
    let c = cfg();
    let Some(v) = header.map(str::trim) else { return false };
    let digest: [u8; 32] = {
        use sha2::Digest;
        sha2::Sha256::digest(format!("{}|{}", c.password_hash, v).as_bytes()).into()
    };
    if verified().lock().contains(&digest) {
        return true;
    }
    let Some(tok) = v.strip_prefix("Basic ").or_else(|| v.strip_prefix("basic ")) else { return false };
    let Ok(dec) = B64.decode(tok.trim()) else { return false };
    let dec = String::from_utf8_lossy(&dec);
    let Some((u, p)) = dec.split_once(':') else { return false };
    let ok = u == c.username && verify_password(&c.password_hash, p);
    if ok {
        let mut g = verified().lock();
        if g.len() > 256 {
            g.clear();
        }
        g.insert(digest);
    }
    ok
}

/// A request refused for missing / wrong credentials (for the "devices seen" list + one notice).
pub fn auth_failed(peer: SocketAddr, listener: &str) {
    let ip = canon(peer.ip());
    // this computer can't be blocked: the list and the notices are about other machines
    if is_local(ip) {
        return;
    }
    record(ip, listener, "", 0, 0, 1);
    notify(ip, listener, "auth");
}

pub fn seen_list() -> Vec<Seen> {
    let c = cfg();
    let mut v: Vec<Seen> = seen().lock().values().cloned().collect();
    // the current lists decide the status shown (an address allowed / blocked since)
    for s in v.iter_mut() {
        if let Ok(ip) = s.ip.parse::<IpAddr>() {
            s.status = if c.block.iter().any(|e| matches(e, ip)) {
                "blocked"
            } else if c.allow.iter().any(|e| matches(e, ip)) {
                "listed"
            } else if c.strict {
                "refused"
            } else {
                "allowed"
            }
            .into();
        }
    }
    v.sort_by(|a, b| b.last.cmp(&a.last));
    v
}

pub fn forget(ip: &str) {
    seen().lock().remove(ip);
    NOTIFIED.get_or_init(|| Mutex::new(HashMap::new())).lock().retain(|(i, _), _| i != ip);
}

/// The listener's address is reachable from other machines (not loopback-only).
pub fn exposed(bind_host: &str) -> bool {
    let h = bind_host.trim().trim_start_matches('[').trim_end_matches(']');
    #[cfg(debug_assertions)]
    if std::env::var_os("BELCHY_GUARD_TEST").is_some() {
        if let Ok(ip) = h.parse::<IpAddr>() {
            return !is_local(ip);
        }
    }
    match h.parse::<IpAddr>() {
        Ok(ip) => !ip.is_loopback(),
        Err(_) => !h.eq_ignore_ascii_case("localhost"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matching() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(matches("192.168.1.23", ip("192.168.1.23")));
        assert!(!matches("192.168.1.23", ip("192.168.1.24")));
        assert!(matches("10.0.0.0/8", ip("10.200.3.4")));
        assert!(!matches("10.0.0.0/8", ip("11.0.0.1")));
        assert!(matches("192.168.1.*", ip("192.168.1.77")));
        assert!(matches("0.0.0.0/0", ip("8.8.8.8")));
        assert!(matches("fe80::/10", ip("fe80::1234")));
        assert!(matches("192.168.1.5", ip("::ffff:192.168.1.5")));
        assert!(!matches("garbage", ip("1.2.3.4")));
        assert!(exposed("0.0.0.0") && exposed("192.168.1.5") && !exposed("127.0.0.1") && !exposed("localhost") && !exposed("::1"));
    }

    #[test]
    fn passwords_and_admission() {
        let mut c = GuardConfig { auth: true, username: "tester".into(), password: "S3cret pass".into(), ..Default::default() };
        seal(&mut c, &GuardConfig::default());
        assert!(c.password.is_empty() && c.password_hash.starts_with("pbkdf2-sha256$") && !c.password_hash.contains("S3cret"));
        assert!(!serde_json::to_string(&c).unwrap().contains("\"password\""));
        // saving again without retyping keeps the hash
        let mut again = GuardConfig { password_hash: String::new(), ..c.clone() };
        seal(&mut again, &c);
        assert_eq!(again.password_hash, c.password_hash);
        configure(&GuardConfig { allow: vec!["10.1.0.0/16".into()], block: vec!["10.1.2.3".into()], ..c.clone() });
        let tok = |u: &str, p: &str| format!("Basic {}", B64.encode(format!("{u}:{p}")));
        assert!(credentials_ok(Some(&tok("tester", "S3cret pass"))));
        assert!(!credentials_ok(Some(&tok("tester", "wrong"))) && !credentials_ok(Some(&tok("other", "S3cret pass"))) && !credentials_ok(None));
        let sa = |s: &str| SocketAddr::new(s.parse().unwrap(), 5000);
        assert!(admit(sa("127.0.0.1"), "proxy :8080"));
        assert!(admit(sa("10.1.9.9"), "proxy :8080"));
        assert!(!admit(sa("10.1.2.3"), "proxy :8080"));
        assert!(!admit(sa("192.168.50.2"), "invisible :443"));
        assert!(needs_auth(sa("10.1.9.9")) && !needs_auth(sa("127.0.0.1")));
        let l = seen_list();
        assert!(l.iter().any(|s| s.ip == "192.168.50.2" && s.status == "refused" && s.refused == 1));
        assert!(l.iter().any(|s| s.ip == "10.1.2.3" && s.status == "blocked"));
        assert!(!l.iter().any(|s| s.ip == "127.0.0.1"));
        configure(&GuardConfig::default());
    }
}
