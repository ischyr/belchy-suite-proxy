//! AI privacy gate: every call to an AI model passes here first (from `Ai::chat`), before a single
//! byte leaves the machine.
//!
//! Rules come from two places and the strictest wins:
//!   - global (assistant.json `privacy`): preview mode, local models only, never-send hosts
//!   - this project (project key/value `ai.privacy`): AI off, local models only, never-send hosts,
//!     a stricter preview mode — for sensitive clients
//!
//! Checks, in order: AI off for the project → refused; local only and the job's model isn't local
//! → refused; the outgoing text mentions a never-send host → refused; preview on (always, or only
//! for cloud models) → the UI is shown exactly what would be sent (with masked values marked) and
//! the call waits until the user sends, masks-and-sends, or declines. "Allow for this session"
//! skips the preview for that kind of job until the project changes. Every decision is logged.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{bail, Result};
use parking_lot::Mutex;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tauri::Emitter;
use tokio::sync::watch;

use crate::aiuse::Job;
use crate::engine::Engine;

pub const PROJECT_KEY: &str = "ai.privacy";
/// how long a call waits for the user to answer the preview
const WAIT: Duration = Duration::from_secs(600);
const LOG_MAX: usize = 300;
const MAX_PATTERNS: usize = 200;
const PREVIEWS: &[&str] = &["off", "cloud", "always"];

// ------------------------------------------------------------------------------------ rules

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct GlobalRules {
    /// "off" | "cloud" (preview calls to non-local models) | "always"
    pub preview: String,
    pub local_only: bool,
    /// host patterns (like scope: `acme.com`, `*.acme.com`, `10.0.0.0/8`) never sent to an AI
    pub never_hosts: Vec<String>,
}

impl Default for GlobalRules {
    fn default() -> Self {
        Self { preview: "off".into(), local_only: false, never_hosts: vec![] }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct ProjectRules {
    /// no AI at all for this project
    pub ai_off: bool,
    pub local_only: bool,
    pub never_hosts: Vec<String>,
    /// "" = the global setting; otherwise it can only make the preview stricter
    pub preview: String,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Effective {
    pub ai_off: bool,
    pub local_only: bool,
    /// "project" | "global" | ""
    pub local_only_from: String,
    /// (pattern, "global" | "project")
    pub never_hosts: Vec<(String, String)>,
    pub preview: String,
}

fn rank(p: &str) -> usize {
    PREVIEWS.iter().position(|x| *x == p).unwrap_or(0)
}

/// "https://Acme.com/x" → "acme.com"; drops blanks, duplicates and exclusions ("!x" makes no sense here).
pub fn clean_patterns(v: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in v {
        let mut t = raw.trim().trim_start_matches(['!', '-']).trim().to_ascii_lowercase();
        if let Some((_, rest)) = t.split_once("://") {
            t = rest.to_string();
        }
        if let Some((a, m)) = t.split_once('/') {
            // keep CIDR masks ("10.0.0.0/8"), cut paths
            if m.is_empty() || !m.chars().all(|c| c.is_ascii_digit()) || a.parse::<std::net::Ipv4Addr>().is_err() {
                t = a.to_string();
            }
        }
        if !t.is_empty() && !out.contains(&t) && out.len() < MAX_PATTERNS {
            out.push(t);
        }
    }
    out
}

pub fn normalize_global(mut g: GlobalRules) -> GlobalRules {
    if !PREVIEWS.contains(&g.preview.as_str()) {
        g.preview = "off".into();
    }
    g.never_hosts = clean_patterns(&g.never_hosts);
    g
}

pub fn normalize_project(mut p: ProjectRules) -> ProjectRules {
    if !p.preview.is_empty() && !PREVIEWS.contains(&p.preview.as_str()) {
        p.preview = String::new();
    }
    p.never_hosts = clean_patterns(&p.never_hosts);
    p
}

pub fn effective(g: &GlobalRules, p: &ProjectRules) -> Effective {
    let mut never: Vec<(String, String)> = g.never_hosts.iter().map(|h| (h.clone(), "global".into())).collect();
    for h in &p.never_hosts {
        if !never.iter().any(|(x, _)| x == h) {
            never.push((h.clone(), "project".into()));
        }
    }
    let preview = if rank(&p.preview) > rank(&g.preview) { p.preview.clone() } else { g.preview.clone() };
    Effective {
        ai_off: p.ai_off,
        local_only: p.local_only || g.local_only,
        local_only_from: if p.local_only { "project".into() } else if g.local_only { "global".into() } else { String::new() },
        never_hosts: never,
        preview: if PREVIEWS.contains(&preview.as_str()) { preview } else { "off".into() },
    }
}

pub fn project_rules(eng: &Engine) -> ProjectRules {
    eng.kv_get(PROJECT_KEY).and_then(|s| serde_json::from_str(&s).ok()).map(normalize_project).unwrap_or_default()
}

pub fn rules(eng: &Engine) -> Effective {
    effective(&normalize_global(eng.assistant.config().privacy), &project_rules(eng))
}

/// The host part of a provider URL ("http://127.0.0.1:11434/v1" → "127.0.0.1").
pub fn url_host(base_url: &str) -> String {
    let rest = base_url.trim().split_once("://").map_or(base_url.trim(), |(_, r)| r);
    let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
    let auth = auth.rsplit_once('@').map_or(auth, |(_, h)| h);
    if let Some(v6) = auth.strip_prefix('[') {
        return v6.split(']').next().unwrap_or("").to_ascii_lowercase();
    }
    auth.split(':').next().unwrap_or("").to_ascii_lowercase()
}

/// Is the model on this machine or the local network (Ollama, LM Studio, an on-prem GPU box)?
pub fn is_local(base_url: &str) -> bool {
    let h = url_host(base_url);
    if h.is_empty() {
        return false;
    }
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v) => v.is_loopback() || v.is_private() || v.is_link_local(),
            std::net::IpAddr::V6(v) => v.is_loopback() || (v.segments()[0] & 0xfe00) == 0xfc00 || (v.segments()[0] & 0xffc0) == 0xfe80,
        };
    }
    h == "localhost" || !h.contains('.') || [".localhost", ".local", ".lan", ".internal", ".home.arpa", ".intranet", ".corp"].iter().any(|s| h.ends_with(s))
}

fn host_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\b(?:\d{1,3}\.){3}\d{1,3}\b|\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]\b|\blocalhost\b").unwrap())
}

/// Host names and IPv4 addresses mentioned anywhere in `text`.
pub fn hosts_in(text: &str) -> BTreeSet<String> {
    host_re().find_iter(text).map(|m| m.as_str().to_ascii_lowercase()).collect()
}

/// Globs and CIDR ranges work like scope; a plain name also covers its subdomains
/// ("acme.com" → api.acme.com), because leaking a subdomain leaks the client too.
fn pattern_hits(pattern: &str, host: &str) -> bool {
    if pattern.contains(['*', '?', '/']) {
        return crate::scope::in_scope(&[pattern.to_string()], host);
    }
    let p = pattern.split(':').next().unwrap_or(pattern);
    host == p || host.ends_with(&format!(".{p}"))
}

/// The first mentioned host that a never-send rule covers: (host, pattern).
pub fn blocked_by(text: &str, eff: &Effective) -> Option<(String, String)> {
    if eff.never_hosts.is_empty() {
        return None;
    }
    for h in hosts_in(text) {
        if let Some((p, _)) = eff.never_hosts.iter().find(|(p, _)| pattern_hits(p, &h)) {
            return Some((h, p.clone()));
        }
    }
    None
}

// ------------------------------------------------------------------------------------ the outgoing body

fn collect(v: &Value, out: &mut String) {
    match v {
        Value::String(s) => {
            out.push_str(s);
            out.push('\n');
        }
        Value::Array(a) => a.iter().for_each(|x| collect(x, out)),
        Value::Object(o) => o.values().for_each(|x| collect(x, out)),
        _ => {}
    }
}

/// Everything the model would read: every string in the messages.
pub fn outgoing_text(body: &Value) -> String {
    let mut s = String::new();
    collect(&body["messages"], &mut s);
    s
}

fn replace_in(v: &mut Value, needles: &[String], n: &mut usize) {
    match v {
        Value::String(s) => {
            for x in needles {
                if s.contains(x.as_str()) {
                    *n += s.matches(x.as_str()).count();
                    *s = s.replace(x.as_str(), "[masked]");
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| replace_in(x, needles, n)),
        Value::Object(o) => o.values_mut().for_each(|x| replace_in(x, needles, n)),
        _ => {}
    }
}

/// Masks these exact strings everywhere in the messages; returns how many were replaced.
pub fn redact(body: &mut Value, needles: &[String]) -> usize {
    let mut list: Vec<String> = needles.iter().filter(|x| x.chars().count() >= 4).cloned().collect();
    list.sort_by_key(|x| std::cmp::Reverse(x.len())); // longest first, so a part never splits a whole
    list.dedup();
    let mut n = 0;
    replace_in(&mut body["messages"], &list, &mut n);
    n
}

/// The messages as the preview shows them: role + plain text (tool calls written out).
fn preview_messages(body: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    for m in body["messages"].as_array().into_iter().flatten() {
        let role = m["role"].as_str().unwrap_or("?");
        let mut text = match &m["content"] {
            Value::String(s) => s.clone(),
            Value::Array(parts) => parts.iter().filter_map(|p| p["text"].as_str().or_else(|| p.as_str())).collect::<Vec<_>>().join("\n"),
            Value::Null => String::new(),
            other => other.to_string(),
        };
        for c in m["tool_calls"].as_array().into_iter().flatten() {
            let f = &c["function"];
            text.push_str(&format!("{}→ {}({})", if text.is_empty() { "" } else { "\n" }, f["name"].as_str().unwrap_or("?"), f["arguments"].as_str().unwrap_or("")));
        }
        out.push(json!({ "role": role, "text": text }));
    }
    out
}

// ------------------------------------------------------------------------------------ state

#[derive(Deserialize, Clone, Debug)]
pub struct Decision {
    /// "send" | "allow_job" (send, and don't ask again for this kind of job this session) | "deny"
    pub action: String,
    /// exact strings to replace with [masked] before sending
    #[serde(default)]
    pub redact: Vec<String>,
}

#[derive(Serialize, Clone, Debug)]
pub struct LogEntry {
    pub id: u64,
    pub time: u64,
    pub job: String,
    pub provider: String,
    pub model: String,
    pub host: String,
    pub local: bool,
    pub chars: usize,
    /// "sent" | "previewed" | "masked" | "declined" | "blocked" | "timeout"
    pub outcome: String,
    pub detail: String,
}

struct Pending {
    tx: watch::Sender<Option<Decision>>,
    payload: Value,
}

#[derive(Default)]
pub struct Gate {
    pending: Mutex<HashMap<u64, Pending>>,
    /// job kinds the user allowed without preview until the project changes
    allowed: Mutex<HashSet<String>>,
    log: Mutex<VecDeque<LogEntry>>,
    next: AtomicU64,
}

impl Gate {
    pub fn answer(&self, id: u64, d: Decision) -> bool {
        match self.pending.lock().get(&id) {
            Some(p) => p.tx.send(Some(d)).is_ok(),
            None => false,
        }
    }

    pub fn pending(&self) -> Vec<Value> {
        let mut v: Vec<(u64, Value)> = self.pending.lock().iter().map(|(k, p)| (*k, p.payload.clone())).collect();
        v.sort_by_key(|(k, _)| *k);
        v.into_iter().map(|(_, p)| p).collect()
    }

    pub fn log(&self) -> Vec<LogEntry> {
        self.log.lock().iter().rev().cloned().collect()
    }

    pub fn allowed(&self) -> Vec<String> {
        let mut v: Vec<String> = self.allowed.lock().iter().cloned().collect();
        v.sort();
        v
    }

    /// New project: previews are asked for again.
    pub fn reset_session(&self) {
        self.allowed.lock().clear();
    }

    pub fn forget_allowed(&self) {
        self.allowed.lock().clear();
    }

    fn push(&self, e: LogEntry) {
        let mut l = self.log.lock();
        l.push_back(e);
        while l.len() > LOG_MAX {
            l.pop_front();
        }
    }
}

pub fn job_label(job: Job) -> &'static str {
    match job {
        Job::Chat => "Chat (Assistant, copilot, Ctrl+K, Ask)",
        Job::Passive => "Passive (live notes, IDOR triage)",
        Job::Agent => "Agent (Autopilot, AI scan, Test cases)",
    }
}

async fn cancelled(cancel: &mut watch::Receiver<bool>) {
    loop {
        if *cancel.borrow() {
            return;
        }
        if cancel.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Runs the rules (and the preview) for one call. `body` may come back with values masked.
pub async fn check(eng: &Engine, job: Job, provider: &str, base_url: &str, model: &str, body: &mut Value, cancel: &mut watch::Receiver<bool>) -> Result<()> {
    let eff = rules(eng);
    let gate = &eng.ai_gate;
    let local = is_local(base_url);
    let host = url_host(base_url);
    let text = outgoing_text(body);
    let id = gate.next.fetch_add(1, Ordering::SeqCst) + 1;
    let entry = |outcome: &str, detail: String| LogEntry {
        id,
        time: crate::engine::now_ms(),
        job: job.key().to_string(),
        provider: provider.to_string(),
        model: model.to_string(),
        host: host.clone(),
        local,
        chars: text.len(),
        outcome: outcome.to_string(),
        detail,
    };
    if eff.ai_off {
        gate.push(entry("blocked", "AI is off for this project".into()));
        bail!("Not sent: AI is turned off for this project (Assistant › AI privacy).");
    }
    if eff.local_only && !local {
        let who = if eff.local_only_from == "project" { "This project allows" } else { "AI privacy allows" };
        gate.push(entry("blocked", format!("local models only; {host} is not local")));
        bail!("Not sent: {who} local models only, and {model} at {host} is not on this machine or network (Assistant › AI privacy).");
    }
    if let Some((h, p)) = blocked_by(&text, &eff) {
        gate.push(entry("blocked", format!("mentions {h} (rule “{p}”)")));
        bail!("Not sent: the request to the AI mentions {h}, which a never-send-to-AI rule covers (“{p}”, Assistant › AI privacy).");
    }
    let ask = match eff.preview.as_str() {
        "always" => true,
        "cloud" => !local,
        _ => false,
    } && !gate.allowed.lock().contains(job.key());
    if !ask {
        gate.push(entry("sent", String::new()));
        return Ok(());
    }
    // ---- preview: show the exact messages and wait for the user
    let tools: Vec<String> = body["tools"].as_array().into_iter().flatten().filter_map(|t| t["function"]["name"].as_str().map(String::from)).collect();
    let payload = json!({
        "id": id,
        "job": job.key(),
        "job_label": job_label(job),
        "provider": provider,
        "model": model,
        "host": host,
        "local": local,
        "chars": text.len(),
        "tokens": crate::aiuse::estimate(text.len()),
        "messages": preview_messages(body),
        "tools": tools,
        "preview": eff.preview,
        "time": crate::engine::now_ms(),
    });
    let (tx, mut rx) = watch::channel(None);
    gate.pending.lock().insert(id, Pending { tx, payload: payload.clone() });
    let _ = eng.app.emit("ai-gate", payload);
    let wait = async {
        loop {
            if let Some(d) = rx.borrow().clone() {
                return Some(d);
            }
            if rx.changed().await.is_err() {
                return None;
            }
        }
    };
    let res = tokio::select! {
        d = wait => d.map(Ok).unwrap_or(Err("no answer")),
        _ = cancelled(cancel) => Err("cancelled"),
        _ = tokio::time::sleep(WAIT) => Err("timeout"),
    };
    gate.pending.lock().remove(&id);
    let _ = eng.app.emit("ai-gate-done", json!({ "id": id }));
    match res {
        Ok(d) if d.action == "send" || d.action == "allow_job" => {
            if d.action == "allow_job" {
                gate.allowed.lock().insert(job.key().to_string());
            }
            let n = redact(body, &d.redact);
            gate.push(entry(if n > 0 { "masked" } else { "previewed" }, if n > 0 { format!("{n} value{} masked by you", if n == 1 { "" } else { "s" }) } else { String::new() }));
            Ok(())
        }
        Ok(_) => {
            gate.push(entry("declined", String::new()));
            bail!("Not sent — you declined it in the AI privacy preview.")
        }
        Err(why) => {
            gate.push(entry(if why == "timeout" { "timeout" } else { "declined" }, why.into()));
            if why == "cancelled" {
                bail!("stopped");
            }
            bail!("Not sent — the AI privacy preview was not answered.")
        }
    }
}

// ------------------------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_models_are_recognised() {
        for u in ["http://127.0.0.1:11434/v1", "http://localhost:1234/v1", "http://[::1]:8080", "http://192.168.1.20:8000/v1", "http://10.1.2.3/v1", "http://gpu-box:8000", "https://llm.corp/v1", "http://user:pw@172.20.0.5:80"] {
            assert!(is_local(u), "{u}");
        }
        for u in ["https://api.openai.com/v1", "https://api.anthropic.com", "https://8.8.8.8/v1", "https://openrouter.ai/api/v1", "http://172.32.0.1/v1", ""] {
            assert!(!is_local(u), "{u}");
        }
    }

    #[test]
    fn strictest_rule_wins() {
        let g = GlobalRules { preview: "cloud".into(), local_only: false, never_hosts: vec!["bank.example".into()] };
        let p = ProjectRules { local_only: true, never_hosts: vec!["bank.example".into(), "*.client.test".into()], preview: "off".into(), ..Default::default() };
        let e = effective(&g, &p);
        assert_eq!(e.preview, "cloud", "a project can't loosen the global preview");
        assert!(e.local_only && e.local_only_from == "project");
        assert_eq!(e.never_hosts, vec![("bank.example".to_string(), "global".to_string()), ("*.client.test".to_string(), "project".to_string())]);
        let p2 = ProjectRules { preview: "always".into(), ..Default::default() };
        assert_eq!(effective(&g, &p2).preview, "always");
        assert_eq!(normalize_global(GlobalRules { preview: "bogus".into(), ..Default::default() }).preview, "off");
    }

    #[test]
    fn never_send_hosts_are_found_in_the_text() {
        let e = effective(&GlobalRules::default(), &normalize_project(ProjectRules { never_hosts: vec!["https://Client.test/app".into(), "!x".into(), "10.9.0.0/16".into(), " ".into()], ..Default::default() }));
        assert_eq!(e.never_hosts.iter().map(|x| x.0.as_str()).collect::<Vec<_>>(), vec!["client.test", "x", "10.9.0.0/16"]);
        let body = json!({ "messages": [{ "role": "system", "content": "You are…" }, { "role": "user", "content": "GET /a HTTP/1.1\nHost: api.client.test\n\nsee app.js" }] });
        assert_eq!(blocked_by(&outgoing_text(&body), &e), Some(("api.client.test".into(), "client.test".into())));
        assert_eq!(blocked_by("ping 10.9.3.4 please", &e), Some(("10.9.3.4".into(), "10.9.0.0/16".into())));
        assert_eq!(blocked_by("Host: shop.other.test", &e), None);
        assert_eq!(blocked_by("anything", &effective(&GlobalRules::default(), &ProjectRules::default())), None);
    }

    #[test]
    fn redaction_replaces_every_occurrence_in_messages_only() {
        let mut body = json!({ "model": "m", "messages": [
            { "role": "user", "content": "token eyJabc.def.ghi and again eyJabc.def.ghi" },
            { "role": "assistant", "content": null, "tool_calls": [{ "function": { "name": "send", "arguments": "{\"q\":\"eyJabc.def.ghi\"}" } }] }
        ], "tools": [{ "function": { "name": "eyJabc.def.ghi" } }] });
        let n = redact(&mut body, &["eyJabc.def.ghi".into(), "ab".into()]);
        assert_eq!(n, 3);
        let s = body["messages"].to_string();
        assert!(!s.contains("eyJabc") && s.matches("[masked]").count() == 3, "{s}");
        assert_eq!(body["tools"][0]["function"]["name"], "eyJabc.def.ghi", "tool definitions are left alone");
        let pm = preview_messages(&body);
        assert_eq!(pm[1]["text"], "→ send({\"q\":\"[masked]\"})");
    }
}
