//! Live Assistant commentary: while enabled (Assistant page), every NEW in-scope endpoint seen by
//! the proxy is summarised compactly (no raw tokens / cookie values) and sent to the AI provider
//! in small batches; the terse note that comes back ("takes user_id: IDOR candidate") is stored
//! on the History entry (`ai_note`, an "AI note" column) and reused instantly for later requests
//! to the same endpoint. Endpoint key = method + origin + path with id segments normalised.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use parking_lot::Mutex;
use serde::Serialize;
use tauri::Emitter;

use crate::engine::{Engine, Entry};
use crate::http::{self, Head, Target};

const BATCH: usize = 8;
const MAX_QUEUE: usize = 300;
const MAX_WAITING: usize = 25;
const RECENT: usize = 40;

#[derive(Serialize, Clone)]
pub struct NoteRec {
    pub key: String,
    pub note: String,
    pub entry_id: u64,
    pub time: u64,
}

#[derive(Serialize)]
pub struct LiveStatus {
    pub enabled: bool,
    /// the scope has at least one include rule (required: notes are never sent for "everything")
    pub scope_ok: bool,
    pub queued: usize,
    pub annotated: u64,
    pub errors: u64,
    pub dropped: u64,
    pub busy: bool,
    pub paused: bool,
    pub last_error: Option<String>,
    pub recent: Vec<NoteRec>,
}

struct Pending {
    key: String,
    entry_id: u64,
    summary: String,
    tries: u8,
}

#[derive(Default)]
struct Inner {
    seen: HashSet<String>,
    notes: HashMap<String, String>,
    waiting: HashMap<String, Vec<u64>>,
    queue: VecDeque<Pending>,
    recent: VecDeque<NoteRec>,
    annotated: u64,
    errors: u64,
    dropped: u64,
    fails_in_row: u32,
    paused_until: Option<Instant>,
    last_error: Option<String>,
    busy: bool,
}

#[derive(Default)]
pub struct LiveNotes {
    inner: Mutex<Inner>,
    notify: tokio::sync::Notify,
    epoch: AtomicU64,
}

pub fn scope_ok(eng: &Engine) -> bool {
    eng.settings().scope.iter().any(|s| {
        let t = s.trim();
        !t.is_empty() && !t.starts_with('!') && !t.starts_with('-')
    })
}

pub(crate) fn is_static(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    let ext = p.rsplit('/').next().unwrap_or("").rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    matches!(ext, "js" | "mjs" | "css" | "map" | "png" | "jpg" | "jpeg" | "gif" | "svg" | "ico" | "webp" | "avif" | "bmp" | "woff" | "woff2" | "ttf" | "otf" | "eot" | "mp4" | "webm" | "mp3" | "wav" | "ogg")
}

pub fn endpoint_key(method: &str, target: &Target, path: &str) -> String {
    format!("{method} {}{}", target.origin(), crate::params::normalize_path(path))
}

// ---------------------------------------------------------------------------- summaries

pub(crate) fn mask(v: &str) -> String {
    let t = v.trim();
    // "<scheme> <credential>" (Bearer / Basic / Token / ApiKey …): keep the scheme, mask the rest
    if let Some((scheme, rest)) = t.split_once(' ') {
        if !rest.trim().is_empty() && !rest.contains(' ') && scheme.len() <= 12 && scheme.chars().all(|c| c.is_ascii_alphabetic()) && rest.len() >= 8 {
            return format!("{scheme} <{} chars>", rest.trim().len());
        }
    }
    let tokenish = t.len() >= 24 && !t.contains(' ') && t.chars().filter(|c| c.is_ascii_alphanumeric()).count() * 10 >= t.len() * 8;
    if t.starts_with("eyJ") && t.matches('.').count() == 2 {
        return "<JWT>".into();
    }
    if tokenish {
        return format!("<token {} chars>", t.len());
    }
    if t.chars().count() > 40 {
        format!("{}…", t.chars().take(40).collect::<String>())
    } else {
        t.to_string()
    }
}

fn b64url_json(part: &str) -> Option<serde_json::Value> {
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(part.trim_end_matches('=')).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// "Bearer JWT alg=HS256 claims=[sub, role, exp]" — the token itself is never sent.
fn describe_auth(v: &str) -> String {
    let (scheme, rest) = v.split_once(' ').unwrap_or((v, ""));
    let tok = rest.trim();
    let parts: Vec<&str> = tok.split('.').collect();
    if parts.len() == 3 && tok.starts_with("eyJ") {
        let alg = b64url_json(parts[0]).and_then(|h| h["alg"].as_str().map(String::from)).unwrap_or_else(|| "?".into());
        let claims = b64url_json(parts[1]).and_then(|p| p.as_object().map(|o| o.keys().take(12).cloned().collect::<Vec<_>>().join(", "))).unwrap_or_default();
        return format!("{scheme} JWT alg={alg} claims=[{claims}]");
    }
    if tok.is_empty() {
        return scheme.to_string();
    }
    format!("{scheme} <{} chars>", tok.len())
}

fn jwt_alg(v: &str) -> Option<String> {
    let parts: Vec<&str> = v.trim().split('.').collect();
    (parts.len() == 3 && v.trim().starts_with("eyJ")).then(|| b64url_json(parts[0]).and_then(|h| h["alg"].as_str().map(String::from)).unwrap_or_else(|| "?".into()))
}

/// A compact, privacy-reduced description of one exchange for the model (≈ 300–700 chars).
pub fn summarize(target: &Target, request: &[u8], response: Option<&[u8]>) -> String {
    let bs = http::split_head(request);
    let head = Head::parse(&request[..bs]);
    let (method, path, query) = http::request_line_parts(request);
    let mut lines = vec![format!("{method} {}{}{}", target.origin(), path, if query.is_empty() { String::new() } else { "?…".into() })];
    let mut auth = Vec::new();
    let mut custom = Vec::new();
    for (n, v) in &head.headers {
        let l = n.to_ascii_lowercase();
        if l == "authorization" {
            auth.push(describe_auth(v));
        } else if l == "cookie" {
            let names: Vec<String> = v
                .split(';')
                .filter_map(|c| {
                    let (k, val) = c.trim().split_once('=')?;
                    Some(match jwt_alg(val) {
                        Some(alg) => format!("{k} (JWT {alg})"),
                        None => k.to_string(),
                    })
                })
                .take(15)
                .collect();
            if !names.is_empty() {
                auth.push(format!("cookies: {}", names.join(", ")));
            }
        } else if (l.starts_with("x-") && !l.starts_with("x-forwarded") && l != "x-requested-with") || l.contains("api-key") || l.contains("token") {
            custom.push(format!("{n}: {}", mask(v)));
        }
    }
    if !auth.is_empty() {
        lines.push(format!("auth: {}", auth.join(" | ")));
    }
    if !custom.is_empty() {
        lines.push(format!("headers: {}", custom.into_iter().take(8).collect::<Vec<_>>().join("; ")));
    }
    if let Some(ct) = head.get("content-type") {
        lines.push(format!("request content-type: {}", ct.split(';').next().unwrap_or(ct)));
    }
    let inputs: Vec<String> = crate::params::request_inputs(request)
        .into_iter()
        // cookies and headers are described (safely) on their own lines above
        .filter(|(loc, _, _)| loc != "cookie" && loc != "header")
        .take(25)
        .map(|(loc, name, value)| format!("{loc} {name}={}", mask(&value)))
        .collect();
    if !inputs.is_empty() {
        lines.push(format!("inputs: {}", inputs.join("; ")));
    }
    match response {
        Some(r) => {
            let rbs = http::split_head(r);
            let rh = Head::parse(&r[..rbs]);
            let ct = rh.get("content-type").map(|c| c.split(';').next().unwrap_or(c).trim().to_string()).unwrap_or_default();
            let mut resp = format!("response: {} {} {} bytes", rh.status(), ct, r.len().saturating_sub(rbs));
            let set: Vec<String> = rh.headers.iter().filter(|(n, _)| n.eq_ignore_ascii_case("set-cookie")).filter_map(|(_, v)| v.split('=').next().map(|s| s.trim().to_string())).take(8).collect();
            if !set.is_empty() {
                resp.push_str(&format!("; set-cookie: {}", set.join(", ")));
            }
            for h in ["location", "access-control-allow-origin", "www-authenticate", "x-powered-by", "server"] {
                if let Some(v) = rh.get(h) {
                    resp.push_str(&format!("; {h}: {}", mask(v)));
                }
            }
            lines.push(resp);
            let keys = crate::params::response_json_keys(r);
            if !keys.is_empty() {
                let mut uniq: Vec<String> = Vec::new();
                for k in keys {
                    if !uniq.contains(&k) {
                        uniq.push(k);
                    }
                    if uniq.len() >= 30 {
                        break;
                    }
                }
                lines.push(format!("response json keys: {}", uniq.join(", ")));
            }
        }
        None => lines.push("response: none".into()),
    }
    let s = lines.join("\n");
    if s.len() > 1400 {
        let mut end = 1400;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}…", &s[..end])
    } else {
        s
    }
}

// ---------------------------------------------------------------------------- queue

impl LiveNotes {
    pub fn new() -> Self {
        Self::default()
    }

    /// New project: forget everything, then relearn notes already stored on its History.
    pub fn reset_from(&self, history: &[Entry]) {
        self.epoch.fetch_add(1, Ordering::SeqCst);
        let mut g = self.inner.lock();
        *g = Inner::default();
        for e in history {
            if !e.ai_note.is_empty() {
                let (m, p, _) = e.request_line();
                let key = endpoint_key(&m, &e.target, &p);
                g.seen.insert(key.clone());
                g.notes.insert(key, e.ai_note.clone());
            }
        }
    }

    /// Called for each completed in-scope exchange (proxy) or history item (backfill).
    /// Returns true when the endpoint was newly queued.
    pub fn observe(&self, eng: &Engine, entry_id: u64, target: &Target, request: &[u8], response: Option<&[u8]>) -> bool {
        let (method, path, _) = http::request_line_parts(request);
        if matches!(method.as_str(), "OPTIONS" | "HEAD" | "CONNECT" | "") || is_static(&path) {
            return false;
        }
        let key = endpoint_key(&method, target, &path);
        let mut g = self.inner.lock();
        if let Some(n) = g.notes.get(&key).cloned() {
            drop(g);
            eng.update_entry(entry_id, |e| e.ai_note = n);
            return false;
        }
        let w = g.waiting.entry(key.clone()).or_default();
        if w.len() < MAX_WAITING && !w.contains(&entry_id) {
            w.push(entry_id);
        }
        if !g.seen.insert(key.clone()) {
            return false;
        }
        let summary = summarize(target, request, response);
        g.queue.push_back(Pending { key, entry_id, summary, tries: 0 });
        while g.queue.len() > MAX_QUEUE {
            if let Some(p) = g.queue.pop_front() {
                g.seen.remove(&p.key);
                g.waiting.remove(&p.key);
                g.dropped += 1;
            }
        }
        drop(g);
        self.notify.notify_one();
        true
    }

    pub fn status(&self, eng: &Engine) -> LiveStatus {
        let g = self.inner.lock();
        LiveStatus {
            enabled: eng.assistant.live_enabled(),
            scope_ok: scope_ok(eng),
            queued: g.queue.len(),
            annotated: g.annotated,
            errors: g.errors,
            dropped: g.dropped,
            busy: g.busy,
            paused: g.paused_until.map_or(false, |t| t > Instant::now()),
            last_error: g.last_error.clone(),
            recent: g.recent.iter().cloned().collect(),
        }
    }

    pub fn wake(&self) {
        let mut g = self.inner.lock();
        g.paused_until = None;
        g.fails_in_row = 0;
        drop(g);
        self.notify.notify_one();
    }

    fn emit_status(&self, eng: &Engine) {
        let _ = eng.app.emit("assistant:live", serde_json::json!({ "kind": "status", "status": self.status(eng) }));
    }
}

/// Background worker: batches queued endpoints to the AI provider while live notes are on.
pub fn spawn(eng: Arc<Engine>) {
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::select! {
                _ = eng.live_notes.notify.notified() => {}
                _ = tokio::time::sleep(Duration::from_secs(5)) => {}
            }
            if !eng.assistant.live_enabled() {
                continue;
            }
            {
                let g = eng.live_notes.inner.lock();
                if g.queue.is_empty() || g.paused_until.map_or(false, |t| t > Instant::now()) {
                    continue;
                }
            }
            // let a page load's burst of requests arrive, so they go out as one batch
            tokio::time::sleep(Duration::from_millis(1200)).await;
            let epoch = eng.live_notes.epoch.load(Ordering::SeqCst);
            let batch: Vec<Pending> = {
                let mut g = eng.live_notes.inner.lock();
                let n = g.queue.len().min(BATCH);
                g.busy = n > 0;
                g.queue.drain(..n).collect()
            };
            if batch.is_empty() {
                continue;
            }
            eng.live_notes.emit_status(&eng);
            let summaries: Vec<String> = batch.iter().map(|p| p.summary.clone()).collect();
            let res = crate::assistant::annotate(&eng, &summaries).await;
            if eng.live_notes.epoch.load(Ordering::SeqCst) != epoch {
                continue; // project switched mid-call: these ids belong to another project
            }
            match res {
                Ok(notes) => {
                    let mut applied = Vec::new();
                    {
                        let mut g = eng.live_notes.inner.lock();
                        g.fails_in_row = 0;
                        g.last_error = None;
                        for (i, note) in notes {
                            let Some(p) = batch.get(i) else { continue };
                            g.notes.insert(p.key.clone(), note.clone());
                            let ids = g.waiting.remove(&p.key).unwrap_or_else(|| vec![p.entry_id]);
                            g.annotated += 1;
                            let rec = NoteRec { key: p.key.clone(), note: note.clone(), entry_id: p.entry_id, time: crate::engine::now_ms() };
                            g.recent.push_front(rec.clone());
                            g.recent.truncate(RECENT);
                            applied.push((ids, note, rec));
                        }
                        g.busy = false;
                    }
                    for (ids, note, rec) in applied {
                        for id in ids {
                            let n = note.clone();
                            eng.update_entry(id, move |e| e.ai_note = n);
                        }
                        let _ = eng.app.emit("assistant:live", serde_json::json!({ "kind": "note", "note": rec }));
                    }
                }
                Err(e) => {
                    let mut g = eng.live_notes.inner.lock();
                    g.busy = false;
                    g.errors += 1;
                    g.fails_in_row += 1;
                    g.last_error = Some(format!("{e:#}"));
                    // retry each endpoint once; then let it go (it can be re-queued by a backfill)
                    for mut p in batch.into_iter().rev() {
                        if p.tries < 1 {
                            p.tries += 1;
                            g.queue.push_front(p);
                        } else {
                            g.seen.remove(&p.key);
                            g.waiting.remove(&p.key);
                        }
                    }
                    if g.fails_in_row >= 3 {
                        g.paused_until = Some(Instant::now() + Duration::from_secs(60));
                    }
                }
            }
            eng.live_notes.emit_status(&eng);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_never_contains_secrets() {
        let t = Target { host: "shop.test".into(), port: 443, tls: true };
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIiwicm9sZSI6InVzZXIifQ.c2lnbmF0dXJlc2lnbmF0dXJl";
        let req = format!("POST /api/users/42/orders?user_id=7 HTTP/1.1\r\nHost: shop.test\r\nAuthorization: Bearer {jwt}\r\nCookie: session=abcdefabcdefabcdefabcdefabcdef12; theme=dark\r\nX-Api-Key: AKIAIOSFODNN7EXAMPLEKEY123\r\nContent-Type: application/json\r\n\r\n{{\"role\":\"user\",\"password\":\"hunter2\"}}");
        let resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: session=zzz\r\n\r\n{\"id\":1,\"email\":\"a@b.c\",\"isAdmin\":false}";
        let s = summarize(&t, req.as_bytes(), Some(resp));
        assert!(s.starts_with("POST https://shop.test/api/users/42/orders?…"), "{s}");
        assert!(s.contains("Bearer JWT alg=HS256 claims=[sub, role]"), "{s}");
        assert!(s.contains("cookies: session, theme"), "{s}");
        assert!(s.contains("query user_id=7") && s.contains("json role=user"), "{s}");
        assert!(s.contains("response json keys: id, email, isAdmin") && s.contains("set-cookie: session"), "{s}");
        assert!(!s.contains("abcdefabcdef") && !s.contains("eyJ") && !s.contains("AKIAIOSFODNN7EXAMPLEKEY123") && !s.contains("zzz"), "{s}");
        assert_eq!(mask("Basic dXNlcjpwYXNzd29yZA=="), "Basic <20 chars>");
        assert_eq!(mask("Token abcdef123456"), "Token <12 chars>");
        assert_eq!(mask("dark"), "dark");
        assert_eq!(mask("hello world"), "hello world");
    }

    #[test]
    fn endpoint_keys_normalise_ids_and_skip_static() {
        let t = Target { host: "a.test".into(), port: 443, tls: true };
        assert_eq!(endpoint_key("GET", &t, "/api/users/42"), endpoint_key("GET", &t, "/api/users/7"));
        assert_ne!(endpoint_key("GET", &t, "/api/users/42"), endpoint_key("POST", &t, "/api/users/42"));
        assert!(is_static("/static/app.js") && is_static("/img/logo.PNG") && !is_static("/api/data.json") && !is_static("/login"));
    }
}
