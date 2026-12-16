//! CSRF PoC support for the generator dialog (the HTML itself is built in the UI):
//! * PoC pages are kept in memory and served at `http://belchy/csrf/<id>` through the proxy, so
//!   "Test in browser" opens them from a real cross-site origin in the proxied browser;
//! * how the request's cookies were set (SameSite, Secure, HttpOnly), read from the Set-Cookie
//!   headers in History — SameSite decides whether a cross-site page can ride the session.

use std::collections::VecDeque;
use std::sync::OnceLock;

use parking_lot::Mutex;
use serde::Serialize;

use crate::engine::Engine;
use crate::http::{self, Head};

const KEEP: usize = 64;
const MAX_HTML: usize = 4 * 1024 * 1024;
/// History entries looked at for Set-Cookie (newest first)
const SCAN: usize = 4000;

fn store() -> &'static Mutex<VecDeque<(String, String)>> {
    static S: OnceLock<Mutex<VecDeque<(String, String)>>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(VecDeque::new()))
}

/// Keeps a PoC page; returns its id.
pub fn put(html: String) -> Result<String, String> {
    if html.len() > MAX_HTML {
        return Err("The PoC is too large".into());
    }
    let mut b = [0u8; 8];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut b);
    let id: String = b.iter().map(|x| format!("{x:02x}")).collect();
    let mut s = store().lock();
    s.push_back((id.clone(), html));
    while s.len() > KEEP {
        s.pop_front();
    }
    Ok(id)
}

pub fn get(id: &str) -> Option<String> {
    store().lock().iter().find(|(i, _)| i == id).map(|(_, h)| h.clone())
}

/// The response for `http://belchy/csrf/<id>`.
pub fn page(path_rest: &str) -> Vec<u8> {
    let id = path_rest.split(['?', '/', '#', '.']).next().unwrap_or("");
    match get(id) {
        Some(html) => http::simple_response(200, "OK", "text/html; charset=utf-8", html.as_bytes(), &[("Cache-Control", "no-store")]),
        None => http::simple_response(404, "Not Found", "text/plain", b"This PoC is no longer available - generate it again.\n", &[]),
    }
}

#[derive(Serialize, Clone, Debug, Default, PartialEq)]
pub struct CookieFlags {
    pub name: String,
    /// as set: "Strict" | "Lax" | "None" | "" (not set: browsers treat it as Lax)
    pub samesite: String,
    pub secure: bool,
    pub httponly: bool,
    /// a Set-Cookie for it was found in History
    pub found: bool,
    /// where it was set ("https://app.test/login")
    pub set_by: String,
}

/// name, SameSite, Secure, HttpOnly of one Set-Cookie value.
fn parse_set_cookie(v: &str) -> (String, String, bool, bool) {
    let mut parts = v.split(';');
    let name = parts.next().unwrap_or("").split('=').next().unwrap_or("").trim().to_string();
    let (mut ss, mut secure, mut httponly) = (String::new(), false, false);
    for p in parts {
        let (k, val) = match p.split_once('=') {
            Some((k, v)) => (k.trim().to_ascii_lowercase(), v.trim()),
            None => (p.trim().to_ascii_lowercase(), ""),
        };
        match k.as_str() {
            "samesite" => {
                let l = val.to_ascii_lowercase();
                ss = match l.as_str() {
                    "strict" => "Strict".into(),
                    "lax" => "Lax".into(),
                    "none" => "None".into(),
                    _ => val.to_string(),
                };
            }
            "secure" => secure = true,
            "httponly" => httponly = true,
            _ => {}
        }
    }
    (name, ss, secure, httponly)
}

/// Cookies set by `host` or its parent / child domains.
fn related(a: &str, b: &str) -> bool {
    a == b || a.ends_with(&format!(".{b}")) || b.ends_with(&format!(".{a}"))
}

/// How each of `names` was last set for `host`, from the Set-Cookie headers in History.
pub fn cookie_flags(eng: &Engine, host: &str, names: &[String]) -> Vec<CookieFlags> {
    let host = host.to_ascii_lowercase();
    let mut out: Vec<CookieFlags> = names.iter().map(|n| CookieFlags { name: n.clone(), ..Default::default() }).collect();
    let ids: Vec<u64> = eng.summaries().into_iter().rev().filter(|s| s.status.is_some() && related(&s.host.to_ascii_lowercase(), &host)).take(SCAN).map(|s| s.id).collect();
    for id in ids {
        if out.iter().all(|c| c.found) {
            break;
        }
        let Some(Some((resp, url))) = eng.with_entry(id, |e| e.response.clone().map(|r| (r, format!("{}{}", e.target.origin(), e.summary().full_path())))) else { continue };
        let bs = http::split_head(&resp).min(resp.len());
        let head = Head::parse(&resp[..bs]);
        for (k, v) in &head.headers {
            if !k.eq_ignore_ascii_case("set-cookie") {
                continue;
            }
            let (name, ss, secure, httponly) = parse_set_cookie(v);
            if let Some(c) = out.iter_mut().find(|c| !c.found && c.name == name) {
                *c = CookieFlags { name, samesite: ss, secure, httponly, found: true, set_by: url.clone() };
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_cookie_flags_and_store() {
        assert_eq!(parse_set_cookie("sid=abc; Path=/; Secure; HttpOnly; SameSite=lax"), ("sid".into(), "Lax".into(), true, true));
        assert_eq!(parse_set_cookie("t=1; samesite=None; secure"), ("t".into(), "None".into(), true, false));
        assert_eq!(parse_set_cookie("plain=1; Path=/"), ("plain".into(), String::new(), false, false));
        assert!(related("app.test", "www.app.test") && related("a.app.test", "app.test") && !related("app.test", "other.test") && !related("evilapp.test", "app.test"));
        let id = put("<html>poc</html>".into()).unwrap();
        assert_eq!(id.len(), 16);
        assert_eq!(get(&id).as_deref(), Some("<html>poc</html>"));
        let r = page(&format!("{id}.html"));
        assert!(r.starts_with(b"HTTP/1.1 200") && String::from_utf8_lossy(&r).contains("<html>poc</html>"));
        assert!(page("nope").starts_with(b"HTTP/1.1 404"));
        for i in 0..KEEP + 5 {
            put(format!("x{i}")).unwrap();
        }
        assert!(get(&id).is_none(), "old PoCs are dropped");
    }
}
