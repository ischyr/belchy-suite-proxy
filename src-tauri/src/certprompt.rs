//! "<host> has requested that you identify yourself with a certificate" — Belchy's version of the
//! browser's client-certificate prompt, and the one-time token logon behind it.
//!
//! With Belchy in the middle, the browser never sees the server's certificate request (it talks
//! TLS to Belchy), so Belchy must answer it. When a server asks and no certificate is configured
//! for that host, every connection to it waits while an always-on-top window asks the user which
//! certificate to present (Windows store / smartcard / USB token). After OK the token is logged in
//! ONCE — its own PIN dialog (e.g. SafeNet "Token Logon") opens in front of that window — and the
//! waiting connections continue with the certificate, so the page simply loads.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use anyhow::anyhow;
use tauri::{AppHandle, Emitter, Manager};
use tokio::sync::watch;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Outcome {
    /// a certificate was chosen (and the token logged in): reconnect with it
    Use,
    /// "Don't send a certificate", the prompt was closed, or nobody answered
    Decline,
}

struct Pending {
    tx: watch::Sender<Option<Outcome>>,
    /// acceptable CA names from the server's request (readable form), to preselect a match
    cas: Vec<String>,
    label: String,
}

#[derive(Default)]
struct Prompts {
    pending: HashMap<String, Pending>,
    /// hosts the user declined this session (don't prompt again until reset)
    declined: HashSet<String>,
}

fn prompts() -> &'static Mutex<Prompts> {
    static P: OnceLock<Mutex<Prompts>> = OnceLock::new();
    P.get_or_init(Default::default)
}

static APP: OnceLock<AppHandle> = OnceLock::new();

/// How long a connection waits for the user to pick a certificate (and type the PIN).
const WAIT: Duration = Duration::from_secs(180);

/// Called once at startup. Without it (unit tests), requests for a certificate are declined.
pub fn init(app: AppHandle) {
    let _ = APP.set(app);
}

pub fn window_label(host: &str) -> String {
    let safe: String = host.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
    format!("certpick-{safe}")
}

/// The server at `host` asked for a client certificate and none is configured: ask the user.
/// All connections to the same host wait on the same prompt.
pub async fn ask(host: &str, cas: Vec<String>) -> Outcome {
    let Some(app) = APP.get().cloned() else { return Outcome::Decline };
    let mut rx = {
        let mut p = prompts().lock().unwrap();
        if p.declined.contains(host) {
            return Outcome::Decline;
        }
        let existing = p.pending.get(host).map(|pe| pe.tx.subscribe());
        if let Some(rx) = existing {
            rx
        } else {
            let (tx, rx) = watch::channel(None);
            let label = window_label(host);
            p.pending.insert(host.to_string(), Pending { tx, cas, label: label.clone() });
            drop(p);
            open_window(&app, host, &label);
            rx
        }
    };
    let got = match tokio::time::timeout(WAIT, rx.wait_for(|v| v.is_some())).await {
        Ok(Ok(v)) => *v,
        _ => None,
    };
    match got {
        Some(o) => o,
        None => {
            // nobody answered in time: give up on this request (the next one asks again)
            let pe = prompts().lock().unwrap().pending.remove(host);
            if let Some(pe) = pe {
                close_window(&app, &pe.label);
            }
            Outcome::Decline
        }
    }
}

fn open_window(app: &AppHandle, host: &str, label: &str) {
    let init = format!("window.__CERTPICK__ = {{ host: {} }};", serde_json::to_string(host).unwrap_or_default());
    let built = tauri::WebviewWindowBuilder::new(app, label, tauri::WebviewUrl::App("certpick.html".into()))
        .title(format!("Belchy — certificate for {host}"))
        .inner_size(700.0, 640.0)
        .min_inner_size(560.0, 500.0)
        .decorations(false)
        // like the browser's dialog: on top of the browser window the user is looking at
        .always_on_top(true)
        .focused(true)
        .center()
        .theme(Some(tauri::Theme::Dark))
        .initialization_script(&init)
        .build();
    match built {
        Ok(w) => {
            let _ = w.set_focus();
            let _ = w.request_user_attention(Some(tauri::UserAttentionType::Critical));
        }
        Err(e) => {
            // can't ask → don't hang the connection for minutes
            resolve(host, Outcome::Decline, false);
            let _ = app.emit("clientcert:error", format!("Could not open the certificate prompt for {host}: {e}"));
        }
    }
    let _ = app.emit("clientcert:requested", host);
}

fn close_window(app: &AppHandle, label: &str) {
    if let Some(w) = app.get_webview_window(label) {
        let _ = w.close();
    }
}

/// The acceptable CA names the server sent for `host` (None when no prompt is pending).
pub fn pending_cas(host: &str) -> Option<Vec<String>> {
    prompts().lock().unwrap().pending.get(host).map(|p| p.cas.clone())
}

/// Answer the prompt for `host`. `remember_decline` keeps "don't send" for the rest of the session.
pub fn resolve(host: &str, outcome: Outcome, remember_decline: bool) {
    let pe = {
        let mut p = prompts().lock().unwrap();
        if outcome == Outcome::Decline && remember_decline {
            p.declined.insert(host.to_string());
        }
        p.pending.remove(host)
    };
    if let Some(pe) = pe {
        let _ = pe.tx.send(Some(outcome));
        if let Some(app) = APP.get() {
            close_window(app, &pe.label);
        }
    }
}

/// The prompt window was closed with its own ✕ (or Alt+F4): same as "Don't send a certificate".
pub fn window_closed(label: &str) {
    let host = prompts().lock().unwrap().pending.iter().find(|(_, p)| p.label == label).map(|(h, _)| h.clone());
    if let Some(host) = host {
        resolve(&host, Outcome::Decline, true);
    }
}

/// Hosts the user declined this session.
pub fn declined_hosts() -> Vec<String> {
    let mut v: Vec<String> = prompts().lock().unwrap().declined.iter().cloned().collect();
    v.sort();
    v
}

/// Ask again for sites declined earlier this session.
pub fn reset_declined() {
    prompts().lock().unwrap().declined.clear();
}

// ---------------------------------------------------------------------------- token logon

fn gates() -> &'static Mutex<HashMap<usize, Arc<tokio::sync::Mutex<()>>>> {
    static G: OnceLock<Mutex<HashMap<usize, Arc<tokio::sync::Mutex<()>>>>> = OnceLock::new();
    G.get_or_init(Default::default)
}

/// Make sure a hardware-backed identity is logged in before its first handshake: ONE PIN dialog
/// (other connections wait for it), entered off the async workers so the proxy keeps running.
pub async fn ensure_unlocked(id: &crate::upstream::Identity) -> anyhow::Result<()> {
    let Some(u) = id.unlock.clone() else { return Ok(()) };
    if u.unlocked() {
        return Ok(());
    }
    let key = Arc::as_ptr(&u) as *const () as usize;
    let gate = gates().lock().unwrap().entry(key).or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))).clone();
    let _held = gate.lock().await;
    if u.unlocked() {
        return Ok(()); // someone else logged it in while we waited
    }
    if let Some(app) = APP.get().filter(|_| u.on_token()) {
        let _ = app.emit("token:pin", u.label());
    }
    let label = u.label();
    match tokio::time::timeout(WAIT, tauri::async_runtime::spawn_blocking(move || u.unlock_blocking())).await {
        Ok(Ok(Ok(()))) => Ok(()),
        Ok(Ok(Err(e))) => Err(anyhow!("token logon for “{label}” failed: {e:#}")),
        Ok(Err(e)) => Err(anyhow!("token logon failed: {e}")),
        Err(_) => Err(anyhow!("timed out waiting for the token PIN for “{label}”")),
    }
}
