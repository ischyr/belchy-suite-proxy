//! Desktop notifications: one place that decides whether a finished run or a new finding is worth
//! a native Windows notification. It listens to the events the tools already emit (so no tool
//! needs to know about notifications), applies the user's rules — on/off, per source, only while
//! Belchy is in the background, a minimum run length, a severity floor for issues — and merges
//! bursts (an OOB hit + the issue it raises, ten findings in a second) into one notification.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tauri::{AppHandle, Listener, Manager};

use crate::engine::{now_ms, Engine};

/// Every source that can notify (ids used in `NotifyConfig::muted` and by the UI).
pub const SOURCES: &[(&str, &str)] = &[
    ("intruder", "Intruder attacks"),
    ("checks", "Active scans (Checks)"),
    ("nuclei", "Nuclei runs"),
    ("scanning", "Scanning (ports / services)"),
    ("crawler", "URL extraction / crawl"),
    ("minimizer", "Request minimizer"),
    ("cache", "Cache poisoning / deception"),
    ("smuggling", "Request smuggling"),
    ("authmatrix", "Auth matrix"),
    ("oob", "Out-of-band (OOB) hits"),
    ("issues", "New issues"),
    ("captcha", "CAPTCHA / bot challenge pauses"),
    ("intercept", "Intercept stopped what a rule waits for"),
];

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct NotifyConfig {
    pub enabled: bool,
    /// only while no Belchy window has the focus (when you're watching, the in-app toast is enough)
    pub background_only: bool,
    /// a run must take at least this long before "finished" is worth a notification
    pub min_run_secs: u64,
    /// new issues notify from this severity up: critical | high | medium | low | info
    pub issue_severity: String,
    /// sources switched off (ids from `SOURCES`)
    pub muted: Vec<String>,
    /// show the tray icon (proxy state, click toggles intercept)
    pub tray: bool,
}

impl Default for NotifyConfig {
    fn default() -> Self {
        Self { enabled: true, background_only: true, min_run_secs: 8, issue_severity: "high".into(), muted: Vec::new(), tray: true }
    }
}

fn sev_rank(s: &str) -> u8 {
    match s.to_ascii_lowercase().as_str() {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

// ---------------------------------------------------------------------------- delivery

struct Note {
    source: String,
    title: String,
    body: String,
}

/// Notifications waiting out the merge window.
static PENDING: Mutex<Vec<Note>> = Mutex::new(Vec::new());
static FLUSH_SCHEDULED: AtomicBool = AtomicBool::new(false);
/// first time a run id was seen (runs whose events carry no start time)
static RUN_START: Mutex<Option<HashMap<String, u64>>> = Mutex::new(None);
/// runs already reported (summaries can be emitted more than once in the final state)
static REPORTED: Mutex<Option<HashSet<String>>> = Mutex::new(None);
/// how long notifications are held so a burst becomes one
const MERGE_MS: u64 = 2000;

fn engine(app: &AppHandle) -> Option<Arc<Engine>> {
    app.try_state::<Arc<Engine>>().map(|s| s.inner().clone())
}

fn config(app: &AppHandle) -> NotifyConfig {
    engine(app).map(|e| e.settings().notifications).unwrap_or_default()
}

/// Is any Belchy window in front?
fn foreground(app: &AppHandle) -> bool {
    app.webview_windows().values().any(|w| w.is_focused().unwrap_or(false) && w.is_visible().unwrap_or(false))
}

/// Would a notification from `source` be shown now?
fn wanted(app: &AppHandle, source: &str, force: bool) -> bool {
    let c = config(app);
    c.enabled && !c.muted.iter().any(|m| m == source) && (force || !c.background_only || !foreground(app))
}

/// Queues a notification (merged with others arriving within `MERGE_MS`).
pub fn push(app: &AppHandle, source: &str, title: impl Into<String>, body: impl Into<String>) {
    push_opts(app, source, title.into(), body.into(), false);
}

fn push_opts(app: &AppHandle, source: &str, title: String, body: String, force: bool) {
    if !wanted(app, source, force) {
        return;
    }
    PENDING.lock().push(Note { source: source.to_string(), title, body });
    if !FLUSH_SCHEDULED.swap(true, Ordering::SeqCst) {
        let app = app.clone();
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(Duration::from_millis(MERGE_MS)).await;
            FLUSH_SCHEDULED.store(false, Ordering::SeqCst);
            let notes: Vec<Note> = std::mem::take(&mut *PENDING.lock());
            if let Some((title, body)) = merge(&notes) {
                show(&app, &title, &body);
            }
        });
    }
}

/// One notification for a burst: the note itself, or a count + the first few lines.
fn merge(notes: &[Note]) -> Option<(String, String)> {
    match notes.len() {
        0 => None,
        1 => Some((format!("Belchy — {}", notes[0].title), notes[0].body.clone())),
        n => {
            let findings = notes.iter().filter(|x| x.source == "issues" || x.source == "oob").count();
            let title = if findings == n { format!("Belchy — {n} new findings") } else { format!("Belchy — {n} updates") };
            let mut lines: Vec<String> = notes.iter().take(3).map(|x| if x.body.is_empty() { x.title.clone() } else { format!("{}: {}", x.title, first_line(&x.body)) }).collect();
            if n > 3 {
                lines.push(format!("… and {} more", n - 3));
            }
            Some((title, lines.join("\n")))
        }
    }
}

fn first_line(s: &str) -> &str {
    s.lines().next().unwrap_or("")
}

/// The privacy screen is on: nothing outside the window names a host, project or finding.
static PRIVATE: AtomicBool = AtomicBool::new(false);

pub fn private() -> bool {
    PRIVATE.load(Ordering::SeqCst)
}

/// Returns the previous value.
pub fn set_private(on: bool) -> bool {
    PRIVATE.swap(on, Ordering::SeqCst)
}

fn show(app: &AppHandle, title: &str, body: &str) {
    use tauri_plugin_notification::NotificationExt;
    let (title, body) = if private() { ("Belchy — something new", "The privacy screen is on: open Belchy to see it.") } else { (title, body) };
    let body: String = body.chars().take(300).collect();
    // automated tests record instead of popping notifications on the desktop
    if std::env::var_os("BELCHY_NOTIFY_DRY").is_none() {
        let _ = app.notification().builder().title(title).body(body.clone()).show();
    }
    let mut h = SHOWN.lock();
    h.push(LastNote { title: title.to_string(), body, time: now_ms() });
    let n = h.len();
    if n > 20 {
        h.drain(..n - 20);
    }
}

/// The notifications shown recently (newest last).
static SHOWN: Mutex<Vec<LastNote>> = Mutex::new(Vec::new());

/// A run ended: notify when it took at least `min_run_secs`.
fn run_done(app: &AppHandle, source: &str, elapsed_ms: u64, title: String, body: String) {
    if elapsed_ms < config(app).min_run_secs.saturating_mul(1000) {
        return;
    }
    push_opts(app, source, title, body, false);
}

/// Start time of a run first seen now (events without a start time of their own).
fn seen_start(key: &str) -> u64 {
    let mut g = RUN_START.lock();
    let m = g.get_or_insert_with(HashMap::new);
    if m.len() > 500 {
        m.clear();
    }
    *m.entry(key.to_string()).or_insert_with(now_ms)
}

fn forget(key: &str) {
    if let Some(m) = RUN_START.lock().as_mut() {
        m.remove(key);
    }
}

/// true the first time `key` is reported
fn first_report(key: &str) -> bool {
    let mut g = REPORTED.lock();
    let s = g.get_or_insert_with(HashSet::new);
    if s.len() > 2000 {
        s.clear();
    }
    s.insert(key.to_string())
}

fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{} {}", fmt_n(n), if n == 1 { one } else { many })
}

fn fmt_n(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn u(v: &Value, k: &str) -> u64 {
    v.get(k).and_then(|x| x.as_u64()).unwrap_or(0)
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(|x| x.as_str()).unwrap_or("")
}

fn b(v: &Value, k: &str) -> bool {
    v.get(k).and_then(|x| x.as_bool()).unwrap_or(false)
}

fn dur(ms: u64) -> String {
    let s = ms / 1000;
    if s < 60 {
        format!("{s} s")
    } else if s < 3600 {
        format!("{} min {} s", s / 60, s % 60)
    } else {
        format!("{} h {} min", s / 3600, (s % 3600) / 60)
    }
}

// ---------------------------------------------------------------------------- event handlers

/// Turns one backend event into a notification (pure apart from the run bookkeeping; unit-tested).
/// Returns (source, title, body, elapsed_ms) for runs, or (source, title, body, None) for findings.
pub(crate) fn interpret(event: &str, p: &Value, issue_floor: u8, intruder_name: &dyn Fn(u64) -> Option<String>) -> Vec<(String, String, String, Option<u64>)> {
    let mut out = Vec::new();
    let mut run = |src: &str, title: String, body: String, ms: u64| out.push((src.to_string(), title, body, Some(ms)));
    match event {
        "intruder:progress" => {
            let id = u(p, "id");
            let key = format!("intruder:{id}");
            let start = seen_start(&key);
            if b(p, "finished") {
                forget(&key);
                let name = intruder_name(id).unwrap_or_else(|| "Intruder attack".into());
                let done = u(p, "done");
                let total = u(p, "total");
                let ms = now_ms().saturating_sub(start);
                let what = if done < total { format!("stopped after {} of {}", fmt_n(done), plural(total, "request", "requests")) } else { plural(done, "request", "requests") };
                run("intruder", "Intruder attack finished".into(), format!("{name} · {what} · {}", dur(ms)), ms);
            }
        }
        "checks:progress" => {
            let id = u(p, "id");
            let key = format!("checks:{id}");
            let start = seen_start(&key);
            if b(p, "finished") {
                forget(&key);
                let ms = now_ms().saturating_sub(start);
                let issues = u(p, "issues");
                let err = s(p, "error");
                let body = if !err.is_empty() { format!("Stopped with an error: {err}") } else { format!("{} · {} · {}", plural(u(p, "done"), "request", "requests"), plural(issues, "new finding", "new findings"), dur(ms)) };
                run("checks", "Active scan finished".into(), body, ms);
            }
        }
        "nuclei:progress" => {
            if b(p, "finished") && first_report(&format!("nuclei:{}", u(p, "id"))) {
                let ms = u(p, "elapsed_ms");
                let verb = if b(p, "stopped") { "stopped" } else { "finished" };
                run(
                    "nuclei",
                    format!("Nuclei run {verb}"),
                    format!("{} · {} · {} templates × {} targets · {}", plural(u(p, "matched"), "match", "matches"), plural(u(p, "requests"), "request", "requests"), fmt_n(u(p, "templates")), fmt_n(u(p, "targets")), dur(ms)),
                    ms,
                );
            }
        }
        "estate:progress" => {
            let state = s(p, "state");
            if matches!(state, "done" | "stopped" | "error") && first_report(&format!("estate:{}", s(p, "id"))) {
                let ms = u(p, "ended").saturating_sub(u(p, "started"));
                let name = s(p, "name");
                let body = if state == "error" {
                    format!("{name}: {}", s(p, "error"))
                } else {
                    let svc = p.get("services").and_then(|x| x.as_u64()).unwrap_or(0);
                    format!("{name} · {} · {} on {} · {}", plural(u(p, "open"), "open port", "open ports"), plural(svc, "service", "services"), plural(u(p, "addresses"), "address", "addresses"), dur(ms))
                };
                run("scanning", format!("Scan {}", if state == "done" { "finished" } else { state }), body, ms);
            }
        }
        "urlx:progress" => {
            let state = s(p, "state");
            if matches!(state, "done" | "stopped" | "error") && first_report(&format!("urlx:{}", s(p, "id"))) {
                let ms = u(p, "ended").saturating_sub(u(p, "started"));
                let body = if state == "error" { s(p, "error").to_string() } else { format!("{} · {} · {} fetched · {}", s(p, "name"), plural(u(p, "urls"), "URL", "URLs"), fmt_n(u(p, "fetched")), dur(ms)) };
                run("crawler", format!("URL extraction {}", if state == "done" { "finished" } else { state }), body, ms);
            }
        }
        "minimize:done" | "cachepoison:done" | "cachedecept:done" | "smuggle:done" => {
            // payload (run id = start time in ms, report)
            let id = p.get(0).and_then(|x| x.as_u64()).unwrap_or(0);
            let r = p.get(1).cloned().unwrap_or(Value::Null);
            let ms = if id > 1_000_000_000_000 { now_ms().saturating_sub(id) } else { 0 };
            let note = s(&r, "note").to_string();
            let (src, title) = match event {
                "minimize:done" => ("minimizer", if b(&r, "stopped") { "Minimizer stopped" } else { "Minimizer finished" }),
                "cachepoison:done" => ("cache", if b(&r, "vulnerable") { "Cache poisoning confirmed" } else { "Cache poisoning test finished" }),
                "cachedecept:done" => ("cache", if b(&r, "vulnerable") { "Cache deception confirmed" } else { "Cache deception test finished" }),
                _ => ("smuggling", if b(&r, "vulnerable") { "Request smuggling confirmed" } else { "Smuggling test finished" }),
            };
            run(src, title.into(), note, ms);
        }
        "authmatrix:done" => {
            let ms = u(p, "finished").saturating_sub(u(p, "started"));
            let err = s(p, "error");
            run("authmatrix", "Auth matrix finished".into(), if err.is_empty() { format!("{} · {}", plural(u(p, "done"), "check", "checks"), dur(ms)) } else { err.to_string() }, ms);
        }
        "oob:hit" => {
            let proto = s(p, "protocol").to_uppercase();
            let tool = s(p, "tool");
            let src_url = s(p, "source_url");
            let mut body = format!("{proto} from {}", s(p, "remote"));
            if !tool.is_empty() {
                body.push_str(&format!(" · planted by {tool}"));
            }
            if !src_url.is_empty() {
                body.push_str(&format!("\n{src_url}"));
            }
            out.push(("oob".into(), format!("Out-of-band {proto} interaction"), body, None));
        }
        "issues:new" | "issues:address" => {
            for i in p.as_array().into_iter().flatten() {
                // an OOB hit already notified on its own
                if s(i, "source") == "oob" || sev_rank(s(i, "severity")) < issue_floor {
                    continue;
                }
                let sev = s(i, "severity");
                let sev = format!("{}{}", sev.get(..1).unwrap_or("").to_uppercase(), sev.get(1..).unwrap_or(""));
                out.push(("issues".into(), format!("{sev}: {}", s(i, "name")), s(i, "url").to_string(), None));
            }
        }
        _ => {}
    }
    out
}

const EVENTS: &[&str] = &[
    "intruder:progress",
    "checks:progress",
    "nuclei:progress",
    "estate:progress",
    "urlx:progress",
    "minimize:done",
    "cachepoison:done",
    "cachedecept:done",
    "smuggle:done",
    "authmatrix:done",
    "oob:hit",
    "issues:new",
    "issues:address",
];

/// Starts listening (once per process).
pub fn init(app: &AppHandle) {
    static STARTED: AtomicBool = AtomicBool::new(false);
    if STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    for ev in EVENTS {
        let app2 = app.clone();
        let name = ev.to_string();
        app.listen_any(*ev, move |e| {
            let Ok(p) = serde_json::from_str::<Value>(e.payload()) else { return };
            let c = config(&app2);
            if !c.enabled {
                // keep run bookkeeping cheap: nothing to do
                return;
            }
            let floor = if c.issue_severity == "off" { u8::MAX } else { sev_rank(&c.issue_severity) };
            let eng = engine(&app2);
            let name_of = |id: u64| eng.as_ref().and_then(|e| e.intruder.attack_name(id));
            for (src, title, body, ms) in interpret(&name, &p, floor, &name_of) {
                match ms {
                    Some(ms) => run_done(&app2, &src, ms, title, body),
                    None => push(&app2, &src, title, body),
                }
            }
        });
    }
}

// ---------------------------------------------------------------------------- commands

#[derive(Serialize)]
pub struct SourceInfo {
    pub id: &'static str,
    pub label: &'static str,
}

#[tauri::command]
pub fn notify_sources() -> Vec<SourceInfo> {
    SOURCES.iter().map(|(id, label)| SourceInfo { id, label }).collect()
}

/// From the UI (CAPTCHA pause and similar): same rules as backend notifications.
#[tauri::command]
pub fn notify_send(app: AppHandle, source: String, title: String, body: String) {
    push(&app, &source, title, body);
}

/// The "Send a test notification" button: shown even while Belchy is focused (but not when
/// notifications are off — the button says so).
#[tauri::command]
pub fn notify_test(app: AppHandle) -> bool {
    if !config(&app).enabled {
        return false;
    }
    show(&app, "Belchy — test notification", "Notifications work. Long runs and new findings appear like this while Belchy is in the background.");
    true
}

#[derive(Serialize, Clone)]
pub struct LastNote {
    pub title: String,
    pub body: String,
    pub time: u64,
}

/// Recently shown notifications (newest last).
#[tauri::command]
pub fn notify_last() -> Vec<LastNote> {
    SHOWN.lock().clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn none(_: u64) -> Option<String> {
        None
    }

    #[test]
    fn runs_and_findings_are_described() {
        let start = json!({ "id": 7, "done": 0, "total": 100, "finished": false });
        assert!(interpret("intruder:progress", &start, 3, &none).is_empty());
        let end = json!({ "id": 7, "done": 100, "total": 100, "finished": true });
        let named = |id: u64| (id == 7).then(|| "Login brute".to_string());
        let r = interpret("intruder:progress", &end, 3, &named);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].0, "intruder");
        assert!(r[0].2.starts_with("Login brute · 100 requests"), "{}", r[0].2);
        assert!(r[0].3.is_some());

        let est = json!({ "id": "r1", "name": "10.0.0.0/24", "state": "done", "started": 1000, "ended": 61000, "open": 12, "services": 9, "addresses": 256 });
        let r = interpret("estate:progress", &est, 3, &none);
        assert_eq!(r[0].1, "Scan finished");
        assert!(r[0].2.contains("12 open ports") && r[0].2.contains("1 min 0 s"), "{}", r[0].2);
        assert_eq!(r[0].3, Some(60000));
        // the final summary can be emitted twice: notified once
        assert!(interpret("estate:progress", &est, 3, &none).is_empty());

        let id = now_ms() - 20_000;
        let r = interpret("minimize:done", &json!([id, { "note": "Removed 20 of 23 elements", "stopped": false }]), 3, &none);
        assert_eq!((r[0].0.as_str(), r[0].1.as_str()), ("minimizer", "Minimizer finished"));
        assert!(r[0].3.unwrap() >= 20_000);

        let issues = json!([
            { "name": "SQL injection", "severity": "critical", "url": "https://a/x", "source": "active" },
            { "name": "Missing header", "severity": "low", "url": "https://a/", "source": "passive" },
            { "name": "Out-of-band interaction", "severity": "high", "url": "https://a/y", "source": "oob" }
        ]);
        let r = interpret("issues:new", &issues, 3, &none);
        assert_eq!(r.len(), 1, "low is below the floor, the OOB one notified as oob:hit");
        assert_eq!(r[0].1, "Critical: SQL injection");
        assert_eq!(interpret("issues:new", &issues, 0, &none).len(), 2);

        let hit = json!({ "protocol": "dns", "remote": "8.8.8.8", "tool": "Repeater", "source_url": "https://a/ssrf" });
        let r = interpret("oob:hit", &hit, 3, &none);
        assert_eq!(r[0].1, "Out-of-band DNS interaction");
        assert!(r[0].3.is_none());
    }

    #[test]
    fn bursts_merge() {
        let n = |src: &str, t: &str, b: &str| Note { source: src.into(), title: t.into(), body: b.into() };
        assert!(merge(&[]).is_none());
        let one = merge(&[n("oob", "Out-of-band DNS interaction", "DNS from 1.2.3.4")]).unwrap();
        assert_eq!(one.0, "Belchy — Out-of-band DNS interaction");
        let many: Vec<Note> = (0..5).map(|i| n("issues", &format!("High: issue {i}"), "https://a/\nmore")).collect();
        let m = merge(&many).unwrap();
        assert_eq!(m.0, "Belchy — 5 new findings");
        assert_eq!(m.1.lines().count(), 4);
        assert!(m.1.ends_with("… and 2 more"));
        let mixed = merge(&[n("cache", "Cache poisoning confirmed", "1 issue"), n("issues", "High: Web cache poisoning", "https://a/")]).unwrap();
        assert_eq!(mixed.0, "Belchy — 2 updates");
        assert_eq!(fmt_n(1234567), "1,234,567");
    }
}
