//! One list of everything that runs on its own: attacks, scans, probes, crawls, AI runs.
//!
//! A tool calls `begin` when a run starts and keeps the returned `Job` for as long as it runs;
//! dropping it ends the entry, so a run that returns early (or panics) can never stay "running".
//! Workers use a cheap `Handle`:
//!
//! - `handle.gate(|| cancelled).await` right BEFORE the tool's own cancel check. It returns at once
//!   unless the user paused the job; a stop while paused releases it, so the check sees the stop.
//! - `handle.progress(done, total)`, `handle.found(n)`, `handle.label(…)`.
//!
//! Requests already on the wire finish when a job is paused; no new one is sent. Stopping goes
//! through each tool's own stop function (`Engine::job_stop`), so its page sees a normal stop.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use parking_lot::Mutex;
use serde::Serialize;
use tauri::Emitter;
use tokio::sync::Notify;

use crate::engine::now_ms;

/// Finished runs kept in the list.
const KEEP_FINISHED: usize = 60;

#[derive(Clone, Debug, Default, Serialize)]
pub struct Info {
    /// `kind:id`
    pub key: String,
    pub kind: String,
    pub id: String,
    pub title: String,
    /// host or URL
    pub target: String,
    /// the page that shows the results
    pub view: String,
    /// what it is doing right now
    pub label: String,
    /// running | paused | stopping | done | stopped | error
    pub state: String,
    pub error: Option<String>,
    pub done: u64,
    /// 0 = unknown
    pub total: u64,
    /// what `done` counts
    pub unit: String,
    pub found: u64,
    pub started: u64,
    pub ended: u64,
    /// time spent paused so far (without the current pause)
    pub paused_ms: u64,
    pub paused_at: u64,
    /// set when pausing makes no sense for this run: why
    pub no_pause: Option<String>,
    pub parent: Option<String>,
    /// a live-audit batch: only the latest finished one stays in the list
    pub live: bool,
}

impl Info {
    fn active(&self) -> bool {
        matches!(self.state.as_str(), "running" | "paused" | "stopping")
    }
}

#[derive(Default)]
struct Registry {
    list: Mutex<Vec<Info>>,
    dirty: AtomicBool,
    /// how many jobs are paused (the fast path of `gate`)
    paused: AtomicUsize,
    wake: Notify,
}

fn reg() -> &'static Registry {
    static R: OnceLock<Registry> = OnceLock::new();
    R.get_or_init(Registry::default)
}

fn with<T>(key: &str, f: impl FnOnce(&mut Info) -> T) -> Option<T> {
    let r = reg();
    let mut l = r.list.lock();
    let out = l.iter_mut().find(|j| j.key == key).map(f);
    r.paused.store(l.iter().filter(|j| j.state == "paused").count(), Ordering::SeqCst);
    r.dirty.store(true, Ordering::SeqCst);
    out
}

// ---------------------------------------------------------------------------- the tools' side

#[derive(Default)]
pub struct Start<'a> {
    pub kind: &'a str,
    pub id: String,
    pub title: String,
    pub target: String,
    pub view: &'a str,
    pub total: u64,
    pub unit: &'a str,
    pub no_pause: Option<&'a str>,
    pub parent: Option<String>,
    pub live: bool,
}

/// Owned by the run itself: the job ends when this is dropped.
pub struct Job {
    h: Handle,
    /// `started` tells this run from a later one with the same key
    started: u64,
}

#[derive(Clone)]
pub struct Handle {
    key: Arc<str>,
}

pub fn key(kind: &str, id: impl std::fmt::Display) -> String {
    format!("{kind}:{id}")
}

/// The handle of a job by kind and id (for code far away from where it was started).
pub fn handle(kind: &str, id: impl std::fmt::Display) -> Handle {
    Handle { key: key(kind, id).into() }
}

pub fn begin(s: Start<'_>) -> Job {
    let k = key(s.kind, &s.id);
    let r = reg();
    let mut l = r.list.lock();
    // unique, so a run can't be taken for a later one with the same key
    let started = now_ms().max(l.iter().map(|j| j.started + 1).max().unwrap_or(0));
    // a tool with one run at a time reuses its key
    l.retain(|j| j.key != k);
    l.push(Info {
        key: k.clone(),
        kind: s.kind.into(),
        id: s.id,
        title: s.title,
        target: s.target,
        view: s.view.into(),
        state: "running".into(),
        total: s.total,
        unit: if s.unit.is_empty() { "requests".into() } else { s.unit.into() },
        started,
        no_pause: s.no_pause.map(String::from),
        parent: s.parent,
        live: s.live,
        ..Default::default()
    });
    drop(l);
    r.dirty.store(true, Ordering::SeqCst);
    Job { h: Handle { key: k.into() }, started }
}

impl Job {
    pub fn handle(&self) -> Handle {
        self.h.clone()
    }

    fn finish(&self, state: Option<&str>, error: Option<String>) {
        let r = reg();
        let mut l = r.list.lock();
        let Some(i) = l.iter().position(|j| j.key == *self.h.key && j.started == self.started && j.active()) else { return };
        let now = now_ms();
        {
            let j = &mut l[i];
            if j.paused_at > 0 {
                j.paused_ms += now.saturating_sub(j.paused_at);
                j.paused_at = 0;
            }
            j.state = match state {
                Some(s) => s.into(),
                None if j.state == "stopping" => "stopped".into(),
                None => "done".into(),
            };
            j.error = error;
            j.ended = now;
            j.label.clear();
        }
        if l[i].live {
            let k = l[i].key.clone();
            l.retain(|j| !j.live || j.active() || j.key == k);
        }
        trim(&mut l);
        r.paused.store(l.iter().filter(|j| j.state == "paused").count(), Ordering::SeqCst);
        drop(l);
        r.dirty.store(true, Ordering::SeqCst);
        r.wake.notify_waiters();
    }

    /// Ends the job with a known outcome (otherwise dropping it means done, or stopped when a
    /// stop was asked for here).
    pub fn end(self, stopped: bool, error: Option<String>) {
        let state = if error.is_some() {
            "error"
        } else if stopped {
            "stopped"
        } else {
            "done"
        };
        self.finish(Some(state), error);
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        self.finish(None, None);
    }
}

fn trim(l: &mut Vec<Info>) {
    let mut over = l.iter().filter(|j| !j.active()).count().saturating_sub(KEEP_FINISHED);
    l.retain(|j| {
        if over > 0 && !j.active() {
            over -= 1;
            return false;
        }
        true
    });
}

impl Handle {
    pub fn progress(&self, done: usize, total: usize) {
        with(&self.key, |j| {
            j.done = done as u64;
            j.total = total as u64;
        });
    }

    pub fn found(&self, n: usize) {
        with(&self.key, |j| j.found = n as u64);
    }

    /// What it is doing now.
    pub fn label(&self, s: &str) {
        with(&self.key, |j| {
            if j.active() && j.label != s {
                j.label = s.chars().take(160).collect();
            }
        });
    }

    fn is_paused(&self) -> bool {
        let l = reg().list.lock();
        let Some(j) = l.iter().find(|j| j.key == *self.key) else { return false };
        j.state == "paused" || j.parent.as_deref().map_or(false, |p| l.iter().any(|x| x.key == p && x.state == "paused"))
    }

    /// Holds the caller while the job (or the one it belongs to) is paused. `cancelled` is polled
    /// too, so a stop from the tool's own page also releases it.
    pub async fn gate(&self, cancelled: impl Fn() -> bool) {
        let r = reg();
        while r.paused.load(Ordering::SeqCst) > 0 && self.is_paused() && !cancelled() {
            let _ = tokio::time::timeout(Duration::from_millis(200), r.wake.notified()).await;
        }
    }
}

// ---------------------------------------------------------------------------- the user's side

pub fn list() -> Vec<Info> {
    reg().list.lock().clone()
}

pub fn active_keys() -> Vec<String> {
    reg().list.lock().iter().filter(|j| j.active()).map(|j| j.key.clone()).collect()
}

/// Pauses / resumes one job. False: it can't be paused, or isn't running.
pub fn set_paused(key: &str, on: bool) -> bool {
    let ok = with(key, |j| match (on, j.state.as_str()) {
        (true, "running") if j.no_pause.is_none() => {
            j.state = "paused".into();
            j.paused_at = now_ms();
            true
        }
        (false, "paused") => {
            j.state = "running".into();
            j.paused_ms += now_ms().saturating_sub(j.paused_at);
            j.paused_at = 0;
            true
        }
        _ => false,
    })
    .unwrap_or(false);
    reg().wake.notify_waiters();
    ok
}

/// Marks a job as being stopped (its tool's stop is called by the engine) and releases a pause.
pub fn mark_stopping(key: &str) {
    with(key, |j| {
        if j.active() {
            if j.paused_at > 0 {
                j.paused_ms += now_ms().saturating_sub(j.paused_at);
                j.paused_at = 0;
            }
            j.state = "stopping".into();
        }
    });
    reg().wake.notify_waiters();
}

/// Removes finished jobs from the list (all of them when `keys` is empty).
pub fn dismiss(keys: &[String]) {
    let set: HashSet<&str> = keys.iter().map(|s| s.as_str()).collect();
    let r = reg();
    r.list.lock().retain(|j| j.active() || !(set.is_empty() || set.contains(j.key.as_str())));
    r.dirty.store(true, Ordering::SeqCst);
}

/// Sends the list to the windows when it changed, at most four times a second.
pub fn spawn_emitter(app: tauri::AppHandle) {
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(250)).await;
            if reg().dirty.swap(false, Ordering::SeqCst) {
                let _ = app.emit("jobs:changed", list());
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn start(kind: &'static str, id: u32) -> Job {
        begin(Start { kind, id: id.to_string(), title: "t".into(), view: "v", total: 10, ..Default::default() })
    }

    fn get(k: &str) -> Option<Info> {
        list().into_iter().find(|j| j.key == k)
    }

    // the registry is one per process: each test uses its own kind

    #[test]
    fn ends_on_drop_and_with_an_outcome() {
        let j = start("t-drop", 1);
        j.handle().progress(4, 10);
        j.handle().found(2);
        let i = get("t-drop:1").unwrap();
        assert_eq!((i.state.as_str(), i.done, i.total, i.found, i.unit.as_str()), ("running", 4, 10, 2, "requests"));
        drop(j);
        assert_eq!(get("t-drop:1").unwrap().state, "done");
        assert!(get("t-drop:1").unwrap().ended > 0);

        start("t-drop", 2).end(false, Some("boom".into()));
        let i = get("t-drop:2").unwrap();
        assert_eq!((i.state.as_str(), i.error.as_deref()), ("error", Some("boom")));
        start("t-drop", 3).end(true, None);
        assert_eq!(get("t-drop:3").unwrap().state, "stopped");

        // asked to stop, then the run just returns
        let j = start("t-drop", 4);
        mark_stopping("t-drop:4");
        assert_eq!(get("t-drop:4").unwrap().state, "stopping");
        drop(j);
        assert_eq!(get("t-drop:4").unwrap().state, "stopped");
        dismiss(&["t-drop:4".into()]);
        assert!(get("t-drop:4").is_none() && get("t-drop:3").is_some());
    }

    #[test]
    fn an_old_run_does_not_end_the_new_one_with_the_same_key() {
        let old = start("t-reuse", 1);
        let new = start("t-reuse", 1);
        drop(old);
        assert_eq!(get("t-reuse:1").unwrap().state, "running");
        drop(new);
        assert_eq!(get("t-reuse:1").unwrap().state, "done");
    }

    #[tokio::test]
    async fn gate_holds_while_paused() {
        let j = start("t-gate", 1);
        let h = j.handle();
        // running: returns at once
        tokio::time::timeout(Duration::from_millis(50), h.gate(|| false)).await.unwrap();

        assert!(set_paused("t-gate:1", true));
        assert!(!set_paused("t-gate:1", true), "already paused");
        assert!(tokio::time::timeout(Duration::from_millis(300), h.gate(|| false)).await.is_err(), "must hold");
        let h2 = h.clone();
        let w = tokio::spawn(async move { h2.gate(|| false).await });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(set_paused("t-gate:1", false));
        tokio::time::timeout(Duration::from_millis(500), w).await.unwrap().unwrap();
        assert!(get("t-gate:1").unwrap().paused_ms >= 300);

        // the tool's own stop button while paused
        set_paused("t-gate:1", true);
        tokio::time::timeout(Duration::from_millis(500), h.gate(|| true)).await.unwrap();
        // the list's stop button while paused
        mark_stopping("t-gate:1");
        tokio::time::timeout(Duration::from_millis(500), h.gate(|| false)).await.unwrap();
    }

    #[tokio::test]
    async fn a_paused_parent_holds_its_children() {
        let p = start("t-parent", 1);
        let c = begin(Start { kind: "t-child", id: "1".into(), parent: Some("t-parent:1".into()), ..Default::default() });
        set_paused("t-parent:1", true);
        assert!(tokio::time::timeout(Duration::from_millis(250), c.handle().gate(|| false)).await.is_err());
        drop(p);
        tokio::time::timeout(Duration::from_millis(500), c.handle().gate(|| false)).await.unwrap();
    }

    #[test]
    fn some_runs_cannot_be_paused_and_live_batches_do_not_pile_up() {
        let _r = begin(Start { kind: "t-np", id: "1".into(), no_pause: Some("timing"), ..Default::default() });
        assert!(!set_paused("t-np:1", true));
        assert!(!set_paused("t-np:404", true));
        for id in 0..5 {
            begin(Start { kind: "t-live", id: id.to_string(), live: true, ..Default::default() });
        }
        let left: Vec<String> = list().into_iter().filter(|j| j.kind == "t-live").map(|j| j.key).collect();
        assert_eq!(left, vec!["t-live:4"]);
    }
}
