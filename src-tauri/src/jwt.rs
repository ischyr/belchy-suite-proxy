//! JWT secret recovery. Decoding, editing and re-signing (alg:none, key confusion, weak secret)
//! happen in the UI with WebCrypto; this module does the one thing that belongs on the backend:
//! finding an HS256/384/512 signing secret, first among the words Belchy knows (sample secrets,
//! framework defaults, names from the token and the site), then in a wordlist streamed from disk.
//! Entirely offline — nothing is sent.

use std::path::Path;

use base64::Engine;
use hmac::{Hmac, Mac};
use serde::Serialize;
use sha2::{Sha256, Sha384, Sha512};

/// Common JWT signing secrets, tried when no wordlist is given.
const COMMON: &[&str] = &[
    "secret", "password", "123456", "changeme", "admin", "jwt", "token", "key", "private", "secretkey", "secret_key", "jwtsecret", "jwt_secret", "supersecret", "super_secret", "your-256-bit-secret", "your-384-bit-secret", "your-512-bit-secret", "s3cr3t", "p@ssw0rd", "qwerty", "test", "dev", "development", "prod", "production", "default", "root", "toor", "letmein", "welcome", "password1", "123456789", "0", "1", "null", "none", "hmac", "signature", "mysecret", "my_secret", "sh4r3d-s3cr3t", "secretkeyhere",
];

fn decode_b64url(s: &str) -> Option<Vec<u8>> {
    let s = s.trim().trim_end_matches('=');
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s).ok()
}

/// The algorithm, the "header.payload" signing input, and the decoded signature of a token.
fn parts(token: &str) -> Result<(String, String, Vec<u8>), String> {
    let token = token.trim();
    let dot2 = token.rfind('.').ok_or("Not a JWT (no '.' separators)")?;
    let signing_input = &token[..dot2];
    if signing_input.matches('.').count() != 1 {
        return Err("Not a JWT (expected header.payload.signature)".into());
    }
    let sig = decode_b64url(&token[dot2 + 1..]).ok_or("The signature is not valid base64url")?;
    let header_b64 = &token[..token.find('.').unwrap()];
    let header = decode_b64url(header_b64).ok_or("The header is not valid base64url")?;
    let alg = serde_json::from_slice::<serde_json::Value>(&header)
        .ok()
        .and_then(|v| v.get("alg").and_then(|a| a.as_str()).map(|s| s.to_string()))
        .ok_or("Could not read the \"alg\" from the header")?;
    Ok((alg, signing_input.to_string(), sig))
}

fn hs256(key: &[u8], input: &[u8], sig: &[u8]) -> bool {
    let mut m = match Hmac::<Sha256>::new_from_slice(key) {
        Ok(m) => m,
        Err(_) => return false,
    };
    m.update(input);
    m.verify_slice(sig).is_ok()
}
fn hs384(key: &[u8], input: &[u8], sig: &[u8]) -> bool {
    let mut m = match Hmac::<Sha384>::new_from_slice(key) {
        Ok(m) => m,
        Err(_) => return false,
    };
    m.update(input);
    m.verify_slice(sig).is_ok()
}
fn hs512(key: &[u8], input: &[u8], sig: &[u8]) -> bool {
    let mut m = match Hmac::<Sha512>::new_from_slice(key) {
        Ok(m) => m,
        Err(_) => return false,
    };
    m.update(input);
    m.verify_slice(sig).is_ok()
}

fn matches(alg: &str, signing_input: &[u8], sig: &[u8], key: &[u8]) -> bool {
    match alg {
        "HS256" => hs256(key, signing_input, sig),
        "HS384" => hs384(key, signing_input, sig),
        "HS512" => hs512(key, signing_input, sig),
        _ => false,
    }
}

/// A recovered secret. `encoding` says how the bytes are written: "raw" (the text itself) or
/// "base64" (many libraries decode the configured text first).
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Found {
    pub secret: String,
    pub encoding: &'static str,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct Outcome {
    pub found: Option<Found>,
    pub tried: u64,
    pub ms: u64,
    pub stopped: bool,
    pub error: Option<String>,
}

fn b64_any(s: &str) -> Option<Vec<u8>> {
    if s.len() < 4 || !s.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'-' | b'_' | b'=')) {
        return None;
    }
    let s: String = s.trim_end_matches('=').chars().map(|c| match c { '-' => '+', '_' => '/', c => c }).collect();
    base64::engine::general_purpose::STANDARD_NO_PAD.decode(s).ok().filter(|b| !b.is_empty())
}

/// A token prepared for many quick tries.
#[derive(Clone)]
struct Lock {
    alg: String,
    input: Vec<u8>,
    sig: Vec<u8>,
}

impl Lock {
    fn new(token: &str) -> Result<Lock, String> {
        let (alg, input, sig) = parts(token)?;
        if !matches!(alg.as_str(), "HS256" | "HS384" | "HS512") {
            return Err(format!("Only tokens signed with a shared secret (HS256, HS384, HS512) can be searched. This one uses {alg}: try the attacks for RS/ES tokens instead."));
        }
        Ok(Lock { alg, input: input.into_bytes(), sig })
    }
    fn opens(&self, key: &[u8]) -> bool {
        matches(&self.alg, &self.input, &self.sig, key)
    }
    /// The text itself, then the bytes it stands for when it is base64.
    fn try_word(&self, w: &str) -> Option<Found> {
        if self.opens(w.as_bytes()) {
            return Some(Found { secret: w.to_string(), encoding: "raw" });
        }
        b64_any(w).filter(|b| self.opens(b)).map(|_| Found { secret: w.to_string(), encoding: "base64" })
    }
}

/// Secrets built from names in the token and on the site: "shop" gives "shop-secret", "shop2026"…
pub fn from_names(token: &str, hints: &[String]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let mut add = |s: &str| {
        for w in s.split(|c: char| !c.is_alphanumeric()).filter(|w| (3..=32).contains(&w.len())) {
            if !matches!(w.to_ascii_lowercase().as_str(), "www" | "com" | "net" | "org" | "http" | "https" | "api" | "local" | "localhost") && w.parse::<u64>().is_err() {
                names.push(w.to_string());
            }
        }
    };
    for h in hints {
        add(h);
    }
    let mut p = token.split('.');
    let _ = p.next();
    if let Some(v) = p.next().and_then(decode_b64url).and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok()) {
        for k in ["iss", "aud", "azp", "client_id", "sub", "name", "username", "user", "email", "tenant", "app"] {
            if let Some(s) = v.get(k).and_then(|x| x.as_str()) {
                add(s);
            }
        }
    }
    names.sort();
    names.dedup();
    names.truncate(40);
    let mut out = Vec::new();
    for n in &names {
        let low = n.to_lowercase();
        let mut cs = low.chars();
        let cap: String = cs.next().into_iter().flat_map(char::to_uppercase).chain(cs).collect();
        for b in [n.clone(), low.clone(), low.to_uppercase(), cap] {
            out.push(b.clone());
            for sep in ["", "-", "_", "."] {
                for tail in ["secret", "Secret", "SECRET", "key", "Key", "jwt", "jwt-secret", "jwt_secret", "secret-key", "secret_key", "token", "secretkey", "password"] {
                    out.push(format!("{b}{sep}{tail}"));
                }
            }
            for tail in ["1", "123", "1234", "12345", "!", "@123", "2020", "2021", "2022", "2023", "2024", "2025", "2026", "2027"] {
                out.push(format!("{b}{tail}"));
            }
        }
    }
    let mut seen = std::collections::HashSet::new();
    out.retain(|w| seen.insert(w.clone()));
    out
}

/// The words Belchy knows by itself (sample secrets, framework defaults, names from the token).
pub fn quick(token: &str, hints: &[String]) -> Result<Option<Found>, String> {
    let l = Lock::new(token)?;
    Ok(COMMON.iter().chain(crate::facts::KNOWN).find_map(|w| l.try_word(w)).or_else(|| from_names(token, hints).iter().find_map(|w| l.try_word(w))).or_else(|| l.opens(b"").then(|| Found { secret: String::new(), encoding: "raw" })))
}

const CHUNK: usize = 1 << 18;

/// Reads the word list once, in blocks, and tries the words on half of the processor's threads (so
/// the proxy stays quick). `tick(tried, bytes read, bytes in all)` is called about ten times a second.
pub fn search_file(token: &str, path: &Path, cancelled: impl Fn() -> bool + Sync, tick: impl Fn(u64, u64, u64) + Sync) -> Result<Outcome, String> {
    use std::io::Read;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    let started = std::time::Instant::now();
    let lock = Lock::new(token)?;
    let mut file = std::fs::File::open(path).map_err(|e| format!("Cannot open {}: {e}", path.display()))?;
    let size = file.metadata().map(|m| m.len()).unwrap_or(0);
    let threads = std::thread::available_parallelism().map(|n| n.get() / 2).unwrap_or(1).clamp(1, 16);
    let found: parking_lot::Mutex<Option<Found>> = Default::default();
    let stop = AtomicBool::new(false);
    let (tried, read, busy) = (AtomicU64::new(0), AtomicU64::new(0), AtomicUsize::new(threads));
    let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(threads * 2);
    let rx = parking_lot::Mutex::new(rx);
    let mut failed = None;
    std::thread::scope(|sc| {
        for _ in 0..threads {
            sc.spawn(|| loop {
                let next = rx.lock().recv();
                let Ok(block) = next else {
                    busy.fetch_sub(1, Ordering::Relaxed);
                    break;
                };
                // keep taking blocks after the end, so the reader is never stuck on a full queue
                if stop.load(Ordering::Relaxed) {
                    continue;
                }
                let mut n = 0u64;
                for line in block.split(|c| *c == b'\n') {
                    let line = line.strip_suffix(b"\r").unwrap_or(line);
                    if line.is_empty() {
                        continue;
                    }
                    n += 1;
                    let hit = if lock.opens(line) {
                        Some("raw")
                    } else {
                        std::str::from_utf8(line).ok().filter(|w| w.len() >= 16).and_then(b64_any).filter(|b| lock.opens(b)).map(|_| "base64")
                    };
                    if let Some(encoding) = hit {
                        *found.lock() = Some(Found { secret: String::from_utf8_lossy(line).into_owned(), encoding });
                        stop.store(true, Ordering::Relaxed);
                        break;
                    }
                    if n % 4096 == 0 && stop.load(Ordering::Relaxed) {
                        break;
                    }
                }
                tried.fetch_add(n, Ordering::Relaxed);
                read.fetch_add(block.len() as u64, Ordering::Relaxed);
            });
        }
        let mut told = std::time::Instant::now();
        let mut say = || {
            if told.elapsed().as_millis() >= 100 {
                told = std::time::Instant::now();
                tick(tried.load(Ordering::Relaxed), read.load(Ordering::Relaxed), size);
            }
        };
        let mut rest = Vec::new();
        loop {
            if stop.load(Ordering::Relaxed) || cancelled() {
                break;
            }
            let mut block = std::mem::take(&mut rest);
            let from = block.len();
            block.resize(from + CHUNK, 0);
            let n = match file.read(&mut block[from..]) {
                Ok(n) => n,
                Err(e) => {
                    failed = Some(format!("Cannot read {}: {e}", path.display()));
                    break;
                }
            };
            block.truncate(from + n);
            if n == 0 {
                if !block.is_empty() {
                    let _ = tx.send(block);
                }
                break;
            }
            // cut at the last line end; a "line" of several MB is no secret, so it isn't kept
            match memchr::memrchr(b'\n', &block) {
                Some(i) => {
                    rest = block.split_off(i + 1);
                    let _ = tx.send(block);
                }
                None if block.len() < 4 * CHUNK => rest = block,
                None => {}
            }
            say();
        }
        drop(tx); // no more blocks: the threads finish what is queued
        while busy.load(Ordering::Relaxed) > 0 {
            if cancelled() {
                stop.store(true, Ordering::Relaxed);
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
            say();
        }
    });
    if let Some(e) = failed {
        return Err(e);
    }
    let found = found.into_inner();
    Ok(Outcome { stopped: found.is_none() && cancelled(), found, tried: tried.into_inner(), ms: started.elapsed().as_millis() as u64, error: None })
}

/// The search as a background job; ends with a `jwtcrack:done` event.
pub fn search_job(app: tauri::AppHandle, id: u64, token: String, file: String, name: String) {
    use tauri::Emitter;
    let job = crate::jobs::begin(crate::jobs::Start {
        kind: "jwtcrack",
        id: id.to_string(),
        title: "JWT secret search".into(),
        target: name,
        view: "jwt",
        unit: "% of the list",
        total: 100,
        no_pause: Some("It only uses this computer and is over in seconds."),
        ..Default::default()
    });
    let h = job.handle();
    let r = search_file(&token, Path::new(&file), || crate::runctl::cancelled(id), |tried, read, size| {
        h.progress((read * 100 / size.max(1)) as usize, 100);
        let _ = app.emit("jwtcrack:progress", serde_json::json!({ "id": id, "tried": tried, "read": read, "size": size }));
    });
    let out = r.unwrap_or_else(|e| Outcome { error: Some(e), ..Default::default() });
    if out.error.is_none() && !out.stopped {
        h.progress(100, 100);
    }
    h.found(out.found.is_some() as usize);
    job.end(out.stopped, out.error.clone());
    crate::runctl::finish(id);
    let _ = app.emit("jwtcrack:done", (id, &out));
}

#[cfg(test)]
mod tests {
    use super::*;

    // HS256("secret") token for {"alg":"HS256","typ":"JWT"} . {"user":"admin"}
    fn make(secret: &str, alg: &str) -> String {
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!("{{\"alg\":\"{alg}\",\"typ\":\"JWT\"}}"));
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("{\"user\":\"admin\"}");
        let signing_input = format!("{header}.{payload}");
        let sig = match alg {
            "HS256" => {
                let mut m = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
                m.update(signing_input.as_bytes());
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(m.finalize().into_bytes())
            }
            "HS512" => {
                let mut m = Hmac::<Sha512>::new_from_slice(secret.as_bytes()).unwrap();
                m.update(signing_input.as_bytes());
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(m.finalize().into_bytes())
            }
            _ => String::new(),
        };
        format!("{signing_input}.{sig}")
    }

    fn raw(s: &str) -> Option<Found> {
        Some(Found { secret: s.into(), encoding: "raw" })
    }
    fn file(tok: &str, p: &Path) -> Outcome {
        search_file(tok, p, || false, |_, _, _| {}).unwrap()
    }

    #[test]
    fn finds_known_secrets() {
        assert_eq!(quick(&make("secret", "HS256"), &[]).unwrap(), raw("secret"));
        assert_eq!(quick(&make("your-256-bit-secret", "HS256"), &[]).unwrap(), raw("your-256-bit-secret"));
        assert_eq!(quick(&make("changeme", "HS512"), &[]).unwrap(), raw("changeme"));
        assert_eq!(quick(&make("", "HS256"), &[]).unwrap(), raw(""));
        assert_eq!(quick(&make("uncommon-xyz-123", "HS256"), &[]).unwrap(), None);
    }

    #[test]
    fn finds_secrets_made_from_names() {
        assert_eq!(quick(&make("Acme-secret", "HS256"), &["shop.acme.example".into()]).unwrap(), raw("Acme-secret"));
        assert_eq!(quick(&make("acme2026", "HS256"), &["https://acme.example".into()]).unwrap(), raw("acme2026"));
        // no panic on names that start with a non-ASCII letter
        assert!(from_names("a.e30.x", &["école ümlaut".into()]).iter().any(|w| w == "École-secret" || w == "école-secret"));
    }

    #[test]
    fn finds_in_a_file() {
        let p = std::env::temp_dir().join(format!("belchy-jwt-{}.txt", std::process::id()));
        std::fs::write(&p, "alpha\r\nbravo\r\nmy-l33t-secret\r\ncharlie\r\n").unwrap();
        assert_eq!(file(&make("my-l33t-secret", "HS256"), &p).found, raw("my-l33t-secret"));
        let miss = file(&make("not-here", "HS256"), &p);
        assert_eq!((miss.found, miss.tried, miss.stopped), (None, 4, false));
        // last line without a line end
        std::fs::write(&p, "alpha\nlast-one").unwrap();
        assert_eq!(file(&make("last-one", "HS256"), &p).found, raw("last-one"));
        // several blocks, with the word right at the end; nothing is skipped at block borders
        let mut big = String::new();
        for i in 0..250_000 {
            big.push_str(&format!("word-number-{i}\n"));
        }
        big.push_str("needle-at-the-end\n");
        std::fs::write(&p, &big).unwrap();
        assert_eq!(file(&make("needle-at-the-end", "HS256"), &p).found, raw("needle-at-the-end"));
        assert_eq!(file(&make("nope", "HS256"), &p).tried, 250_001);
        let cut = search_file(&make("nope", "HS256"), &p, || true, |_, _, _| {}).unwrap();
        assert!(cut.stopped && cut.found.is_none());
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn finds_base64_secrets() {
        // "MTIzNDU2Nzg5MGFiY2RlZg==" stands for "1234567890abcdef", which is what signs the token
        let p = std::env::temp_dir().join(format!("belchy-jwt64-{}.txt", std::process::id()));
        std::fs::write(&p, "x\nMTIzNDU2Nzg5MGFiY2RlZg==\n").unwrap();
        assert_eq!(file(&make("1234567890abcdef", "HS256"), &p).found, Some(Found { secret: "MTIzNDU2Nzg5MGFiY2RlZg==".into(), encoding: "base64" }));
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn rejects_non_hmac_and_garbage() {
        assert!(quick("not.a.jwt.at.all", &[]).is_err());
        let rs = {
            let header = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("{\"alg\":\"RS256\"}");
            let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("{}");
            format!("{header}.{payload}.AAAA")
        };
        assert!(quick(&rs, &[]).unwrap_err().contains("RS256"));
        assert!(quick("only-one-part", &[]).is_err());
    }
}
