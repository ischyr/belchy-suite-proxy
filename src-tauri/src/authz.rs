//! Access-control testing (like Burp's Autorize). Every proxied request is replayed with a second
//! user's session, and once more with no session; each replay's response is compared with the
//! original. A replay that comes back the same as the original means that identity can reach the
//! same resource — possible IDOR / broken access control.
//!
//! Replays go out through `client::send` directly, so they are never re-captured as history nor
//! tested again (no loop), and they never reach the browser.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};

use crate::checks::Severity;
use crate::client;
use crate::http::{self, Head, MessageView, Target};

const KEEP: usize = 2000;
const STATIC_EXT: &[&str] = &["css", "js", "png", "jpg", "jpeg", "gif", "svg", "ico", "woff", "woff2", "ttf", "map", "webp", "avif"];

#[derive(Deserialize, Serialize, Clone, Debug)]
#[serde(default)]
pub struct AuthzConfig {
    pub enabled: bool,
    /// header lines applied to the low-privilege replay, e.g. "Cookie: session=LOWPRIV"
    /// (each replaces that header by name, or is added). Empty = don't test the low-priv user.
    pub low_headers: Vec<String>,
    /// also replay with no session (Cookie / Authorization removed)
    pub test_unauth: bool,
    pub in_scope_only: bool,
    /// if this text appears in a replay response but not the original, access control is enforced
    pub enforced_indicator: String,
    /// skip CSS / JS / images and other static files
    pub skip_static: bool,
}

impl Default for AuthzConfig {
    fn default() -> Self {
        Self { enabled: false, low_headers: Vec::new(), test_unauth: true, in_scope_only: true, enforced_indicator: String::new(), skip_static: true }
    }
}

#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// the replay matched the original — access control is missing
    Bypassed,
    /// the replay was clearly different — access control is working
    Enforced,
    /// same status but a different body — needs a manual look
    Unclear,
    /// not tested (no low-priv headers, or the original itself was an error)
    Skipped,
}

#[derive(Serialize, Clone)]
pub struct Replay {
    pub verdict: Verdict,
    pub status: Option<u16>,
    pub length: Option<usize>,
}

#[derive(Serialize, Clone)]
pub struct AuthzRow {
    pub id: u64,
    pub method: String,
    pub url: String,
    pub orig_status: u16,
    pub orig_length: usize,
    pub low: Replay,
    pub unauth: Replay,
    pub time: u64,
    /// worst verdict across the identities, for sorting / filtering
    pub flag: Verdict,
}

struct RowData {
    row: AuthzRow,
    original: (Vec<u8>, Vec<u8>),
    low: Option<(Vec<u8>, Vec<u8>)>,
    unauth: Option<(Vec<u8>, Vec<u8>)>,
}

#[derive(Serialize)]
pub struct AuthzView {
    pub row: AuthzRow,
    pub original_request: MessageView,
    pub original_response: MessageView,
    pub low_request: Option<MessageView>,
    pub low_response: Option<MessageView>,
    pub unauth_request: Option<MessageView>,
    pub unauth_response: Option<MessageView>,
}

pub struct Authz {
    config: RwLock<AuthzConfig>,
    rows: Mutex<VecDeque<RowData>>,
    /// dedupe key (method + url + config generation) -> row id, so reloads don't flood the table
    seen: Mutex<std::collections::HashMap<String, u64>>,
    next: AtomicU64,
    /// bumped whenever the config changes, so a new config re-tests already-seen URLs
    generation: AtomicU64,
}

impl Authz {
    pub fn new() -> Self {
        Self {
            config: RwLock::new(AuthzConfig::default()),
            rows: Mutex::new(VecDeque::new()),
            seen: Mutex::new(std::collections::HashMap::new()),
            next: AtomicU64::new(1),
            generation: AtomicU64::new(0),
        }
    }

    pub fn config(&self) -> AuthzConfig {
        self.config.read().clone()
    }

    pub fn set_config(&self, c: AuthzConfig) {
        *self.config.write() = c;
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.seen.lock().clear();
    }

    pub fn set_config_json(&self, json: Option<&String>) {
        if let Some(c) = json.and_then(|s| serde_json::from_str(s).ok()) {
            *self.config.write() = c;
        } else {
            *self.config.write() = AuthzConfig::default();
        }
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.seen.lock().clear();
    }

    pub fn rows(&self) -> Vec<AuthzRow> {
        self.rows.lock().iter().map(|d| d.row.clone()).collect()
    }

    pub fn clear(&self) {
        self.rows.lock().clear();
        self.seen.lock().clear();
    }

    pub fn view(&self, id: u64) -> Option<AuthzView> {
        let rows = self.rows.lock();
        let d = rows.iter().find(|d| d.row.id == id)?;
        Some(AuthzView {
            row: d.row.clone(),
            original_request: http::view(&d.original.0),
            original_response: http::view(&d.original.1),
            low_request: d.low.as_ref().map(|(r, _)| http::view(r)),
            low_response: d.low.as_ref().map(|(_, r)| http::view(r)),
            unauth_request: d.unauth.as_ref().map(|(r, _)| http::view(r)),
            unauth_response: d.unauth.as_ref().map(|(_, r)| http::view(r)),
        })
    }

    /// Should this proxied request be access-control tested? (cheap check on the proxy path)
    pub fn wants(&self, method: &str, path: &str, in_scope: bool) -> bool {
        let c = self.config.read();
        if !c.enabled {
            return false;
        }
        if c.in_scope_only && !in_scope {
            return false;
        }
        let m = method.to_ascii_uppercase();
        if m == "OPTIONS" || m == "CONNECT" || m == "TRACE" || m == "HEAD" {
            return false;
        }
        if c.skip_static {
            let p = path.split(['?', '#']).next().unwrap_or(path);
            if let Some(ext) = p.rsplit('.').next().filter(|e| p.contains('.') && !e.contains('/')) {
                if STATIC_EXT.contains(&ext.to_ascii_lowercase().as_str()) {
                    return false;
                }
            }
        }
        true
    }

    /// Replays `request` (already sent, giving `response`) as the low-priv user and anonymously,
    /// compares, stores a row and raises an issue for a bypass. Runs off the proxy path.
    pub async fn test(self: Arc<Self>, app: AppHandle, checks: Arc<crate::checks::Checks>, target: Target, request: Vec<u8>, response: Vec<u8>, timeout: Duration) {
        let c = self.config.read().clone();
        if !c.enabled {
            return;
        }
        self.do_test(app, checks, target, request, response, timeout, c, false).await;
    }

    /// Manually test one request ("Send to Access Control"): runs even when the live
    /// toggle is off, sends the original itself when no response is supplied, and
    /// re-tests (replacing any earlier row) for the same URL.
    pub async fn run_manual(self: Arc<Self>, app: AppHandle, checks: Arc<crate::checks::Checks>, target: Target, request: Vec<u8>, response: Option<Vec<u8>>, timeout: Duration) -> Result<(), String> {
        let c = self.config.read().clone();
        if c.low_headers.iter().all(|h| h.trim().is_empty()) && !c.test_unauth {
            return Err("Set the low-privilege user's headers, or turn on \"Also test unauthenticated\", on the Access Control page first.".into());
        }
        let response = match response {
            Some(r) if !r.is_empty() => r,
            _ => client::send(&target, &request, timeout).await.map_err(|e| format!("Could not send the original request: {e}"))?.response,
        };
        self.do_test(app, checks, target, request, response, timeout, c, true).await;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn do_test(self: &Arc<Self>, app: AppHandle, checks: Arc<crate::checks::Checks>, target: Target, request: Vec<u8>, response: Vec<u8>, timeout: Duration, c: AuthzConfig, force: bool) {
        let (method, path, query) = http::request_line_parts(&request);
        let url = format!("{}{}{}", target.origin(), path, if query.is_empty() { String::new() } else { format!("?{query}") });
        let gen = self.generation.load(Ordering::SeqCst);
        let key = format!("{gen}|{method} {url}");
        {
            let mut seen = self.seen.lock();
            if let Some(old) = seen.get(&key).copied() {
                if !force {
                    return;
                }
                // manual re-test: drop the previous row for this URL so the fresh one shows
                seen.remove(&key);
                drop(seen);
                self.rows.lock().retain(|d| d.row.id != old);
            }
        }

        let orig_status = http::status_of(&response);
        let orig_len = decoded_len(&response);
        // the original itself was denied / errored: nothing meaningful to compare against
        let testable = (200..400).contains(&orig_status);

        let do_low = testable && !c.low_headers.iter().all(|h| h.trim().is_empty());
        let low = if do_low {
            let lows: Vec<String> = c.low_headers.iter().map(|h| crate::vault::expand(h)).collect();
            let req = set_headers(&request, &lows);
            replay(&target, req, timeout, orig_status, orig_len, &c.enforced_indicator, &response).await
        } else {
            (Replay { verdict: Verdict::Skipped, status: None, length: None }, None)
        };
        let do_unauth = testable && c.test_unauth;
        let unauth = if do_unauth {
            let req = strip_auth(&request);
            replay(&target, req, timeout, orig_status, orig_len, &c.enforced_indicator, &response).await
        } else {
            (Replay { verdict: Verdict::Skipped, status: None, length: None }, None)
        };

        let flag = worst(low.0.verdict, unauth.0.verdict);
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        self.seen.lock().insert(key, id);
        let row = AuthzRow {
            id,
            method: method.clone(),
            url: url.clone(),
            orig_status,
            orig_length: orig_len,
            low: low.0.clone(),
            unauth: unauth.0.clone(),
            time: crate::engine::now_ms(),
            flag,
        };

        // an issue per bypassing identity
        for (ident, rep, data) in [("another user", &low.0, &low.1), ("an unauthenticated user", &unauth.0, &unauth.1)] {
            if rep.verdict == Verdict::Bypassed {
                if let Some((req, resp)) = data {
                    checks.add_external(
                        &app,
                        "access-control",
                        &format!("Broken access control — reachable by {ident}"),
                        Severity::High,
                        &format!("{method} {url} returned the same response ({}, {} bytes) to {ident} as to the original session. This resource is not protected by access control.", rep.status.unwrap_or(0), rep.length.unwrap_or(0)),
                        target.clone(),
                        req.clone(),
                        Some(resp.clone()),
                    );
                }
            }
        }

        {
            let mut rows = self.rows.lock();
            rows.push_back(RowData { row: row.clone(), original: (request, response), low: low.1, unauth: unauth.1 });
            while rows.len() > KEEP {
                if let Some(d) = rows.pop_front() {
                    self.seen.lock().retain(|_, v| *v != d.row.id);
                }
            }
        }
        let _ = app.emit("authz:row", &row);
    }
}

async fn replay(target: &Target, request: Vec<u8>, timeout: Duration, orig_status: u16, orig_len: usize, indicator: &str, original_response: &[u8]) -> (Replay, Option<(Vec<u8>, Vec<u8>)>) {
    crate::throttle::wait(&target.host).await;
    match client::send(target, &request, timeout).await {
        Ok(ex) => {
            let status = ex.status;
            let len = decoded_len(&ex.response);
            let verdict = compare(orig_status, orig_len, status, len, indicator, original_response, &ex.response);
            (Replay { verdict, status: Some(status), length: Some(len) }, Some((request, ex.response)))
        }
        Err(_) => (Replay { verdict: Verdict::Unclear, status: None, length: None }, None),
    }
}

pub(crate) fn decoded_len(raw: &[u8]) -> usize {
    let bs = http::split_head(raw);
    let head = Head::parse(&raw[..bs]);
    let (body, _) = http::decode_body(&head, &raw[bs..]);
    body.len()
}

pub(crate) fn body_text(raw: &[u8]) -> String {
    let bs = http::split_head(raw);
    let head = Head::parse(&raw[..bs]);
    let (body, _) = http::decode_body(&head, &raw[bs..]);
    String::from_utf8_lossy(&body[..body.len().min(512 * 1024)]).into_owned()
}

/// Decides whether a replay reached the same resource as the original.
pub(crate) fn compare(orig_status: u16, orig_len: usize, status: u16, len: usize, indicator: &str, original_response: &[u8], replay_response: &[u8]) -> Verdict {
    if status == 401 || status == 403 {
        return Verdict::Enforced;
    }
    if !indicator.trim().is_empty() {
        let ind = indicator.trim();
        let in_replay = body_text(replay_response).to_lowercase().contains(&ind.to_lowercase());
        let in_orig = body_text(original_response).to_lowercase().contains(&ind.to_lowercase());
        if in_replay && !in_orig {
            return Verdict::Enforced;
        }
    }
    if status != orig_status {
        return Verdict::Enforced;
    }
    // same status: compare body size
    let diff = orig_len.abs_diff(len);
    let tolerance = (orig_len / 20).max(32); // 5%, min 32 bytes
    if diff <= tolerance {
        Verdict::Bypassed
    } else {
        Verdict::Unclear
    }
}

pub(crate) fn worst(a: Verdict, b: Verdict) -> Verdict {
    let rank = |v: Verdict| match v {
        Verdict::Bypassed => 3,
        Verdict::Unclear => 2,
        Verdict::Enforced => 1,
        Verdict::Skipped => 0,
    };
    if rank(a) >= rank(b) {
        a
    } else {
        b
    }
}

/// Sets each "Name: value" header line in the request (replace by name, or add after the first line).
pub(crate) fn set_headers(request: &[u8], headers: &[String]) -> Vec<u8> {
    let sep = find_head_end(request);
    let head = String::from_utf8_lossy(&request[..sep.0]);
    let mut lines: Vec<String> = head.split('\n').map(|l| l.trim_end_matches('\r').to_string()).collect();
    for h in headers {
        let h = h.trim();
        let Some((name, _)) = h.split_once(':') else { continue };
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        let line = h.to_string();
        match lines.iter().skip(1).position(|l| l.split_once(':').map_or(false, |(k, _)| k.trim().eq_ignore_ascii_case(name))) {
            Some(i) => lines[i + 1] = line,
            None => lines.push(line),
        }
    }
    rebuild(lines, &request[sep.0..])
}

/// Removes Cookie and Authorization (the anonymous replay).
fn strip_auth(request: &[u8]) -> Vec<u8> {
    let sep = find_head_end(request);
    let head = String::from_utf8_lossy(&request[..sep.0]);
    let lines: Vec<String> = head
        .split('\n')
        .map(|l| l.trim_end_matches('\r').to_string())
        .enumerate()
        .filter(|(i, l)| *i == 0 || !l.split_once(':').map_or(false, |(k, _)| matches!(k.trim().to_ascii_lowercase().as_str(), "cookie" | "authorization")))
        .map(|(_, l)| l)
        .collect();
    rebuild(lines, &request[sep.0..])
}

/// byte offset of the header/body separator, and its length
pub(crate) fn find_head_end(request: &[u8]) -> (usize, usize) {
    if let Some(i) = request.windows(4).position(|w| w == b"\r\n\r\n") {
        (i, 4)
    } else if let Some(i) = request.windows(2).position(|w| w == b"\n\n") {
        (i, 2)
    } else {
        (request.len(), 0)
    }
}

pub(crate) fn rebuild(lines: Vec<String>, tail: &[u8]) -> Vec<u8> {
    let mut out = lines.join("\r\n").into_bytes();
    out.extend_from_slice(tail); // keeps the original separator + body
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(status: u16, body: &str) -> Vec<u8> {
        format!("HTTP/1.1 {status} X\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
    }

    #[test]
    fn verdicts() {
        let orig = resp(200, "secret admin dashboard with lots of content here");
        let ol = decoded_len(&orig);
        // identical reply → bypassed
        assert_eq!(compare(200, ol, 200, ol, "", &orig, &orig), Verdict::Bypassed);
        // 403 → enforced
        assert_eq!(compare(200, ol, 403, 10, "", &orig, &resp(403, "nope")), Verdict::Enforced);
        // different status → enforced
        assert_eq!(compare(200, ol, 302, 0, "", &orig, &resp(302, "")), Verdict::Enforced);
        // same status, very different length → unclear
        assert_eq!(compare(200, ol, 200, 5, "", &orig, &resp(200, "login")), Verdict::Unclear);
        // enforced indicator present only in the replay → enforced even if lengths match
        let denied = resp(200, "Access Denied: you are not allowed here at all now ok");
        assert_eq!(compare(200, ol, 200, decoded_len(&denied), "Access Denied", &orig, &denied), Verdict::Enforced);
    }

    #[test]
    fn header_replacement() {
        let req = b"GET /a HTTP/1.1\r\nHost: lab\r\nCookie: session=HIGH\r\nAccept: */*\r\n\r\n".to_vec();
        let low = set_headers(&req, &["Cookie: session=LOW".into(), "X-Role: user".into()]);
        let s = String::from_utf8(low).unwrap();
        assert!(s.contains("Cookie: session=LOW") && !s.contains("session=HIGH") && s.contains("X-Role: user") && s.ends_with("\r\n\r\n"));
        let anon = String::from_utf8(strip_auth(&req)).unwrap();
        assert!(!anon.to_lowercase().contains("cookie") && anon.contains("Accept: */*"));
    }

    #[test]
    fn body_is_kept() {
        let req = b"POST /a HTTP/1.1\r\nHost: lab\r\nCookie: s=1\r\nContent-Length: 5\r\n\r\nhello".to_vec();
        let low = set_headers(&req, &["Cookie: s=2".into()]);
        assert!(String::from_utf8(low).unwrap().ends_with("\r\n\r\nhello"));
    }

    #[test]
    fn wants_filters() {
        let a = Authz::new();
        a.set_config(AuthzConfig { enabled: true, skip_static: true, in_scope_only: false, ..Default::default() });
        assert!(a.wants("GET", "/account", true));
        assert!(!a.wants("GET", "/app.js", true));
        assert!(!a.wants("OPTIONS", "/account", true));
        assert!(!a.wants("GET", "/style.css?v=2", true));
        assert!(a.wants("POST", "/api/user.update", true)); // dot but not a static ext
    }
}
