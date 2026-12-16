//! Organizer — a lightweight shelf for parking interesting requests out of the
//! history noise, each with a free-text note. Stored in the per-project kv store
//! (the engine persists it under the "organizer" key).

use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::http::{self, MessageView, Target};

const MAX_ITEMS: usize = 1000;
const MAX_TEXT: usize = 2 * 1024 * 1024;

#[derive(Clone, Serialize, Deserialize)]
pub struct OrgItem {
    pub id: u64,
    #[serde(default)]
    pub note: String,
    pub name: String,
    pub method: String,
    pub url: String,
    pub host: String,
    #[serde(default)]
    pub status: Option<u16>,
    #[serde(default)]
    pub length: Option<usize>,
    pub time: u64,
    pub target: Target,
    /// request text (as shown in the editor)
    pub request: String,
    /// response text, if one was captured
    #[serde(default)]
    pub response: Option<String>,
}

/// List row (no request/response bodies).
#[derive(Serialize)]
pub struct OrgSummary {
    pub id: u64,
    pub note: String,
    pub name: String,
    pub method: String,
    pub url: String,
    pub host: String,
    pub status: Option<u16>,
    pub length: Option<usize>,
    pub time: u64,
}

impl OrgItem {
    fn summary(&self) -> OrgSummary {
        OrgSummary {
            id: self.id,
            note: self.note.clone(),
            name: self.name.clone(),
            method: self.method.clone(),
            url: self.url.clone(),
            host: self.host.clone(),
            status: self.status,
            length: self.length,
            time: self.time,
        }
    }
}

#[derive(Serialize)]
pub struct OrgView {
    pub item: OrgSummary,
    pub target: Target,
    pub request: MessageView,
    pub response: Option<MessageView>,
}

#[derive(Deserialize)]
pub struct AddReq {
    pub target: Target,
    pub request: String,
    #[serde(default)]
    pub response: Option<String>,
    #[serde(default)]
    pub note: String,
}

#[derive(Default)]
pub struct Organizer {
    items: Mutex<Vec<OrgItem>>,
    next: AtomicU64,
}

impl Organizer {
    pub fn new() -> Self {
        Self { items: Mutex::new(Vec::new()), next: AtomicU64::new(1) }
    }

    /// Replaces the shelf from the stored JSON (on project switch).
    pub fn load(&self, json: Option<&str>) {
        let items: Vec<OrgItem> = json.and_then(|s| serde_json::from_str(s).ok()).unwrap_or_default();
        let max = items.iter().map(|i| i.id).max().unwrap_or(0);
        self.next.store(max + 1, Ordering::SeqCst);
        *self.items.lock() = items;
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(&*self.items.lock()).unwrap_or_else(|_| "[]".into())
    }

    pub fn add(&self, req: AddReq) -> OrgItem {
        let (method, path, query) = http::request_line_parts(req.request.as_bytes());
        let url = format!("{}{}{}", req.target.origin(), path, if query.is_empty() { String::new() } else { format!("?{query}") });
        let response = req.response.map(|r| truncate(r));
        let status = response.as_deref().map(|r| http::status_of(r.as_bytes())).filter(|s| *s > 0);
        let length = response.as_deref().map(|r| r.len());
        let name = if req.note.trim().is_empty() {
            let short = if path.len() > 28 { format!("…{}", &path[path.len() - 27..]) } else { path.clone() };
            format!("{method} {short}")
        } else {
            req.note.clone()
        };
        let item = OrgItem {
            id: self.next.fetch_add(1, Ordering::SeqCst),
            note: req.note,
            name,
            method,
            url,
            host: req.target.host.clone(),
            status,
            length,
            time: crate::engine::now_ms(),
            target: req.target,
            request: truncate(req.request),
            response,
        };
        let mut items = self.items.lock();
        items.push(item.clone());
        let n = items.len();
        if n > MAX_ITEMS {
            items.drain(..n - MAX_ITEMS);
        }
        item
    }

    pub fn list(&self) -> Vec<OrgSummary> {
        self.items.lock().iter().rev().map(|i| i.summary()).collect()
    }

    pub fn get(&self, id: u64) -> Option<OrgView> {
        let items = self.items.lock();
        let it = items.iter().find(|i| i.id == id)?;
        Some(OrgView {
            item: it.summary(),
            target: it.target.clone(),
            request: http::view(it.request.as_bytes()),
            response: it.response.as_deref().map(|r| http::view(r.as_bytes())),
        })
    }

    pub fn set_note(&self, id: u64, note: String) -> bool {
        let mut items = self.items.lock();
        if let Some(it) = items.iter_mut().find(|i| i.id == id) {
            it.note = note.clone();
            // keep the label in sync when it was the auto one or empty
            if !note.trim().is_empty() {
                it.name = note;
            }
            true
        } else {
            false
        }
    }

    pub fn delete(&self, ids: &[u64]) {
        self.items.lock().retain(|i| !ids.contains(&i.id));
    }

    pub fn clear(&self) {
        self.items.lock().clear();
    }
}

fn truncate(mut s: String) -> String {
    if s.len() > MAX_TEXT {
        s.truncate(MAX_TEXT);
        s.push_str("\n… (truncated by the Organizer)");
    }
    s
}
