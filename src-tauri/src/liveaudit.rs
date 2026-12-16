//! Live audit: as you browse, new in-scope requests are queued and auto-scanned with the
//! enabled active checks (Burp's "live audit"). De-duplicated by an insertion-point signature
//! so the same endpoint isn't re-scanned for every value. Enabled by `Settings.live_audit`;
//! the engine's flush loop drains the queue in small batches through `checks::start_scan`,
//! so findings stream to Issues and the batches appear as tasks on the Dashboard.

use std::collections::{HashSet, VecDeque};

use parking_lot::Mutex;

use crate::http::{self, Target};

const MAX_QUEUE: usize = 1000;
const MAX_SEEN: usize = 50_000;
const STATIC_EXT: &[&str] = &["js", "css", "png", "jpg", "jpeg", "gif", "svg", "ico", "woff", "woff2", "ttf", "eot", "map", "mp4", "webm", "webp", "avif", "pdf", "zip", "gz"];

#[derive(Default)]
pub struct LiveAudit {
    queue: Mutex<VecDeque<(Target, String)>>,
    seen: Mutex<HashSet<String>>,
}

impl LiveAudit {
    pub fn new() -> Self {
        Self::default()
    }

    /// Clears the queue and the de-dup memory (on project switch, or when turned off).
    pub fn reset(&self) {
        self.queue.lock().clear();
        self.seen.lock().clear();
    }

    /// Queue a proxied request for active scanning, unless it is static, a non-body method,
    /// or an endpoint signature already audited this session.
    pub fn enqueue(&self, target: &Target, request: &[u8]) {
        let (method, path, query) = http::request_line_parts(request);
        let m = method.to_ascii_uppercase();
        if matches!(m.as_str(), "OPTIONS" | "HEAD" | "CONNECT" | "TRACE") {
            return;
        }
        let p = path.split(['?', '#']).next().unwrap_or(&path);
        if let Some(ext) = p.rsplit('.').next().filter(|e| p.contains('.') && !e.contains('/')) {
            if STATIC_EXT.contains(&ext.to_ascii_lowercase().as_str()) {
                return;
            }
        }
        // signature: method + origin + path + sorted query parameter names (values ignored)
        let mut keys: Vec<&str> = query.split('&').filter_map(|kv| kv.split('=').next()).filter(|k| !k.is_empty()).collect();
        keys.sort_unstable();
        keys.dedup();
        let sig = format!("{m} {}{}?{}", target.origin(), p, keys.join(","));
        {
            let mut seen = self.seen.lock();
            if seen.len() > MAX_SEEN {
                seen.clear();
            }
            if !seen.insert(sig) {
                return;
            }
        }
        let mut q = self.queue.lock();
        if q.len() >= MAX_QUEUE {
            q.pop_front();
        }
        q.push_back((target.clone(), String::from_utf8_lossy(request).into_owned()));
    }

    pub fn drain(&self, max: usize) -> Vec<(Target, String)> {
        let mut q = self.queue.lock();
        let n = q.len().min(max);
        q.drain(..n).collect()
    }

    pub fn queued(&self) -> usize {
        self.queue.lock().len()
    }
}
