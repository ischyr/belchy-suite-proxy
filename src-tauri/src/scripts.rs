//! Custom actions: small JavaScript snippets the tester runs from Repeater and Macros (like Burp's
//! Bambda custom actions).
//!
//! * The **library** is one JSON file in the data dir, shared by every project. The UI owns its
//!   shape (`[{ id, name, description, code, auto_run }]`); the backend only stores it.
//! * Scripts always execute in the UI, in a sandboxed Web Worker (no DOM, no Tauri access). A
//!   macro run that has a before/after script on a request asks the main window to run it through
//!   [`run`] (event `script:run`) and waits for the window's answer ([`resolve`], command
//!   `script_result`). That way the same action behaves identically from a Repeater button, a
//!   macro step and an Intruder session-handling macro.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};
use tokio::sync::oneshot;

const LIBRARY_FILE: &str = "custom-actions.json";
const LIBRARY_LIMIT: usize = 4 * 1024 * 1024;
/// Safety net for a script whose window never answers (the UI enforces its own, shorter limit
/// on execution time; a script waiting for the tester to answer a prompt can take longer).
const ANSWER_TIMEOUT: Duration = Duration::from_secs(600);

// ---------------------------------------------------------------------------- library

/// The stored library (JSON array text), or `None` when there is none yet.
pub fn load(data_dir: &Path) -> Option<String> {
    std::fs::read_to_string(data_dir.join(LIBRARY_FILE)).ok().filter(|s| !s.trim().is_empty())
}

/// Replaces the library. Must be a JSON array.
pub fn save(data_dir: &Path, json: &str) -> Result<(), String> {
    if json.len() > LIBRARY_LIMIT {
        return Err("The custom actions library is too large (limit 4 MB).".into());
    }
    let v: serde_json::Value = serde_json::from_str(json).map_err(|e| format!("Invalid custom actions: {e}"))?;
    if !v.is_array() {
        return Err("Invalid custom actions: expected a list".into());
    }
    let path = data_dir.join(LIBRARY_FILE);
    let tmp = data_dir.join(format!("{LIBRARY_FILE}.tmp"));
    std::fs::write(&tmp, serde_json::to_string_pretty(&v).unwrap_or_else(|_| json.to_string())).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &path).map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------- bridge

/// A script attached to a macro request (the UI copies the action's code into the definition).
#[derive(Deserialize, Serialize, Clone, Debug, Default)]
pub struct Hook {
    #[serde(default)]
    pub name: String,
    pub code: String,
}

/// What a script run produced.
#[derive(Deserialize, Serialize, Clone, Debug, Default)]
pub struct Outcome {
    /// `setRequest(text)`: the request to send instead (before-send scripts)
    #[serde(default)]
    pub request: Option<String>,
    /// `setVar(name, value)`
    #[serde(default)]
    pub vars: HashMap<String, String>,
    /// `fail(message)`: the script asked to stop the run
    #[serde(default)]
    pub fail: Option<String>,
    /// the script threw (syntax error, exception, time limit)
    #[serde(default)]
    pub error: Option<String>,
    /// `log()` / `show()` output, one line each
    #[serde(default)]
    pub log: Vec<String>,
}

#[derive(Serialize, Clone)]
struct Call {
    id: u64,
    name: String,
    code: String,
    ctx: serde_json::Value,
}

struct Bridge {
    app: Option<AppHandle>,
    pending: HashMap<u64, oneshot::Sender<Outcome>>,
}

static NEXT: AtomicU64 = AtomicU64::new(1);

fn bridge() -> &'static Mutex<Bridge> {
    static B: OnceLock<Mutex<Bridge>> = OnceLock::new();
    B.get_or_init(|| Mutex::new(Bridge { app: None, pending: HashMap::new() }))
}

pub fn init(app: AppHandle) {
    bridge().lock().app = Some(app);
}

/// Runs `hook` in the main window with `ctx` (the script's inputs) and waits for the result.
/// Returns `Err` when the run was stopped or the window never answered.
pub async fn run(hook: &Hook, ctx: serde_json::Value, cancel: &AtomicBool) -> Result<Outcome, String> {
    let id = NEXT.fetch_add(1, Ordering::SeqCst);
    let (tx, mut rx) = oneshot::channel();
    let app = {
        let mut b = bridge().lock();
        b.pending.insert(id, tx);
        b.app.clone()
    };
    let Some(app) = app else {
        bridge().lock().pending.remove(&id);
        return Err("custom actions need the Belchy window".into());
    };
    // only the main window runs scripts (attack windows listen to the same events)
    if let Err(e) = app.emit_to("main", "script:run", Call { id, name: hook.name.clone(), code: hook.code.clone(), ctx }) {
        bridge().lock().pending.remove(&id);
        return Err(format!("could not start the script: {e}"));
    }
    let started = Instant::now();
    loop {
        match tokio::time::timeout(Duration::from_millis(200), &mut rx).await {
            Ok(Ok(outcome)) => return Ok(outcome),
            Ok(Err(_)) => return Err("the script was abandoned".into()),
            Err(_) => {
                if cancel.load(Ordering::SeqCst) {
                    bridge().lock().pending.remove(&id);
                    let _ = app.emit_to("main", "script:cancel", id);
                    return Err("Stopped".into());
                }
                if started.elapsed() > ANSWER_TIMEOUT {
                    bridge().lock().pending.remove(&id);
                    return Err("the script did not finish (no answer from the Belchy window)".into());
                }
            }
        }
    }
}

/// The window's answer to a [`run`].
pub fn resolve(id: u64, outcome: Outcome) -> bool {
    match bridge().lock().pending.remove(&id) {
        Some(tx) => tx.send(outcome).is_ok(),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn library_round_trip() {
        let dir = std::env::temp_dir().join(format!("belchy-actions-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(load(&dir).is_none());
        assert!(save(&dir, "{\"not\":\"a list\"}").is_err());
        assert!(save(&dir, "nope").is_err());
        save(&dir, r#"[{"id":"a1","name":"Show token","code":"show('x', 1)"}]"#).unwrap();
        let back: serde_json::Value = serde_json::from_str(&load(&dir).unwrap()).unwrap();
        assert_eq!(back[0]["name"], "Show token");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn outcome_defaults() {
        let o: Outcome = serde_json::from_str(r#"{"vars":{"t":"1"}}"#).unwrap();
        assert_eq!(o.vars["t"], "1");
        assert!(o.request.is_none() && o.fail.is_none() && o.error.is_none() && o.log.is_empty());
    }

    #[tokio::test]
    async fn run_without_window_fails_fast() {
        let cancel = AtomicBool::new(false);
        let r = run(&Hook { name: "x".into(), code: "1".into() }, serde_json::json!({}), &cancel).await;
        assert!(r.is_err());
        assert!(bridge().lock().pending.is_empty());
    }
}
