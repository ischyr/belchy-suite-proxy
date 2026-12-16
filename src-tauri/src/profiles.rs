//! Proxy profiles: named snapshots of the parts of the settings that change between clients or
//! environments ("Client A – VPN", "Client B – mTLS", "Local lab"). A profile holds only the parts
//! it was saved with; applying it overwrites those settings and leaves everything else alone.
//! Stored in `<data>/profiles.json` (global, like settings.json — not per project).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tauri::Emitter;

use crate::engine::{now_ms, Engine, Settings};

const FILE: &str = "profiles.json";

/// (part id, label, settings keys it covers)
pub const PARTS: &[(&str, &str, &[&str])] = &[
    ("listener", "Proxy listener (address + port)", &["listen_host", "listen_port"]),
    ("scope", "Target scope (+ in-scope-only switches)", &["scope", "intercept_in_scope_only", "checks_in_scope_only"]),
    ("upstream", "Upstream proxies", &["upstream"]),
    ("client_certs", "Client certificates (mutual TLS)", &["client_certs"]),
    ("match_replace", "Match & replace rules", &["match_replace"]),
    ("impersonate", "TLS impersonation + HTTP/2", &["impersonate", "http2_upstream", "http2_browser"]),
    ("network", "Network routing (system proxy, DNS)", &["network"]),
    ("windows_auth", "Windows sign-in (Kerberos / NTLM)", &["windows_auth"]),
    ("throttle", "Per-host throttle", &["throttle"]),
    ("timeout", "Upstream timeout", &["timeout_secs"]),
];

/// What a new profile includes unless the user picks otherwise.
pub const DEFAULT_PARTS: &[&str] = &["listener", "scope", "upstream", "client_certs", "match_replace", "impersonate", "network"];

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub note: String,
    /// accent for the chip / list: "" | "blue" | "green" | "amber" | "red" | "violet"
    pub color: String,
    pub parts: Vec<String>,
    /// settings key → value, for the keys of `parts`
    pub values: Map<String, Value>,
    pub created: u64,
    pub updated: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
struct Store {
    active: Option<String>,
    profiles: Vec<Profile>,
}

static LOCK: Mutex<()> = Mutex::new(());
/// parsed file + its modification time (the tray reads profiles on every intercept event)
static CACHE: Mutex<Option<(Option<std::time::SystemTime>, Store)>> = Mutex::new(None);

fn path(dir: &Path) -> PathBuf {
    dir.join(FILE)
}

fn load(dir: &Path) -> Store {
    let mtime = std::fs::metadata(path(dir)).and_then(|m| m.modified()).ok();
    if let Some((t, st)) = CACHE.lock().as_ref() {
        if *t == mtime && mtime.is_some() {
            return st.clone();
        }
    }
    let st: Store = std::fs::read_to_string(path(dir)).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    *CACHE.lock() = Some((mtime, st.clone()));
    st
}

fn save(dir: &Path, s: &Store) -> Result<(), String> {
    let text = serde_json::to_string_pretty(s).map_err(|e| e.to_string())?;
    // write-then-rename: a crash never leaves a half-written file
    let tmp = dir.join(format!("{FILE}.tmp"));
    std::fs::write(&tmp, text).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path(dir)).map_err(|e| e.to_string())?;
    *CACHE.lock() = None;
    Ok(())
}

fn keys_of(parts: &[String]) -> Vec<&'static str> {
    PARTS.iter().filter(|(id, _, _)| parts.iter().any(|p| p == id)).flat_map(|(_, _, keys)| keys.iter().copied()).collect()
}

/// The values of `parts` in `settings`.
pub fn capture(settings: &Settings, parts: &[String]) -> Map<String, Value> {
    let all = serde_json::to_value(settings).unwrap_or(Value::Null);
    let mut m = Map::new();
    for k in keys_of(parts) {
        if let Some(v) = all.get(k) {
            m.insert(k.to_string(), v.clone());
        }
    }
    m
}

/// `settings` with the profile's values written over it. `skip_listener`: a secondary project
/// window keeps its own port.
pub fn merged(settings: &Settings, p: &Profile, skip_listener: bool) -> Result<Settings, String> {
    let mut all = serde_json::to_value(settings).map_err(|e| e.to_string())?;
    let obj = all.as_object_mut().ok_or("settings are not an object")?;
    for (k, v) in &p.values {
        if skip_listener && (k == "listen_host" || k == "listen_port") {
            continue;
        }
        // only keys a part covers (a hand-edited file can't switch other settings)
        if PARTS.iter().any(|(_, _, keys)| keys.contains(&k.as_str())) {
            obj.insert(k.clone(), v.clone());
        }
    }
    serde_json::from_value(all).map_err(|e| format!("the profile does not fit these settings: {e}"))
}

/// Do the current settings still equal the profile (for the parts it holds)?
pub fn matches(settings: &Settings, p: &Profile) -> bool {
    let cur = capture(settings, &p.parts);
    p.values.iter().all(|(k, v)| cur.get(k) == Some(v))
}

fn slug_id(name: &str) -> String {
    let base: String = name.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect();
    let base = base.trim_matches('-').chars().take(40).collect::<String>();
    format!("{}-{}", if base.is_empty() { "profile" } else { &base }, now_ms() % 1_000_000)
}

// ---------------------------------------------------------------------------- views + operations

#[derive(Serialize)]
pub struct PartInfo {
    pub id: &'static str,
    pub label: &'static str,
    pub default: bool,
}

#[derive(Serialize)]
pub struct ProfileView {
    #[serde(flatten)]
    pub profile: Profile,
    /// current settings equal the profile
    pub matches: bool,
    /// one-line description of what it sets
    pub summary: String,
}

#[derive(Serialize)]
pub struct ProfilesView {
    pub active: Option<String>,
    /// the active profile no longer matches the settings (something was changed after applying)
    pub modified: bool,
    pub profiles: Vec<ProfileView>,
    pub parts: Vec<PartInfo>,
}

/// Short human summary: "127.0.0.1:8081 · 3 scope hosts · upstream corp-proxy:3128 · 1 client cert".
pub fn summary(p: &Profile) -> String {
    let v = &p.values;
    let mut out = Vec::new();
    if let (Some(h), Some(port)) = (v.get("listen_host").and_then(|x| x.as_str()), v.get("listen_port").and_then(|x| x.as_u64())) {
        out.push(format!("{h}:{port}"));
    }
    if let Some(s) = v.get("scope").and_then(|x| x.as_array()) {
        out.push(match s.len() {
            0 => "all hosts".to_string(),
            1 => s[0].as_str().unwrap_or("1 host").to_string(),
            n => format!("{n} scope hosts"),
        });
    }
    if let Some(u) = v.get("upstream").and_then(|x| x.as_array()) {
        let on: Vec<String> = u
            .iter()
            .filter(|r| r.get("enabled").and_then(|x| x.as_bool()).unwrap_or(false))
            .map(|r| format!("{}:{}", r.get("proxy_host").and_then(|x| x.as_str()).unwrap_or("?"), r.get("proxy_port").and_then(|x| x.as_u64()).unwrap_or(0)))
            .collect();
        out.push(match on.len() {
            0 => "direct".to_string(),
            1 => format!("via {}", on[0]),
            n => format!("{n} upstream rules"),
        });
    }
    if let Some(c) = v.get("client_certs").and_then(|x| x.as_array()) {
        let n = c.iter().filter(|r| r.get("enabled").and_then(|x| x.as_bool()).unwrap_or(false)).count();
        if n > 0 {
            out.push(format!("{n} client cert{}", if n == 1 { "" } else { "s" }));
        }
    }
    if let Some(m) = v.get("match_replace").and_then(|x| x.as_array()) {
        let n = m.iter().filter(|r| r.get("enabled").and_then(|x| x.as_bool()).unwrap_or(true)).count();
        if n > 0 {
            out.push(format!("{n} match & replace"));
        }
    }
    if v.get("impersonate").and_then(|x| x.get("enabled")).and_then(|x| x.as_bool()) == Some(true) {
        out.push("Chrome TLS".into());
    }
    out.join(" · ")
}

pub fn list(eng: &Engine) -> ProfilesView {
    let _g = LOCK.lock();
    let st = load(&eng.data_dir);
    let cur = eng.settings();
    let profiles: Vec<ProfileView> = st.profiles.iter().map(|p| ProfileView { matches: matches(&cur, p), summary: summary(p), profile: p.clone() }).collect();
    let modified = st.active.as_ref().and_then(|a| profiles.iter().find(|p| &p.profile.id == a)).map(|p| !p.matches).unwrap_or(false);
    ProfilesView {
        active: st.active.clone().filter(|a| profiles.iter().any(|p| &p.profile.id == a)),
        modified,
        profiles,
        parts: PARTS.iter().map(|(id, label, _)| PartInfo { id, label, default: DEFAULT_PARTS.contains(id) }).collect(),
    }
}

fn changed(eng: &Arc<Engine>) {
    let _ = eng.app.emit("profiles:changed", ());
    crate::tray::refresh(&eng.app);
}

/// Saves the current settings as a new profile (`id` = None) or into an existing one.
pub fn save_current(eng: &Arc<Engine>, id: Option<String>, name: String, parts: Vec<String>, note: String, color: String) -> Result<Profile, String> {
    let name = name.trim().to_string();
    if name.is_empty() {
        return Err("Give the profile a name".into());
    }
    let parts: Vec<String> = parts.into_iter().filter(|p| PARTS.iter().any(|(id, _, _)| id == p)).collect();
    if parts.is_empty() {
        return Err("Pick at least one part of the settings to keep in the profile".into());
    }
    let values = capture(&eng.settings(), &parts);
    let p = {
        let _g = LOCK.lock();
        let mut st = load(&eng.data_dir);
        if st.profiles.iter().any(|p| p.name.eq_ignore_ascii_case(&name) && Some(&p.id) != id.as_ref()) {
            return Err(format!("A profile named “{name}” already exists"));
        }
        let now = now_ms();
        let p = match id.as_ref().and_then(|id| st.profiles.iter_mut().find(|p| &p.id == id)) {
            Some(p) => {
                p.name = name;
                p.parts = parts;
                p.values = values;
                p.note = note;
                p.color = color;
                p.updated = now;
                p.clone()
            }
            None => {
                let p = Profile { id: slug_id(&name), name, note, color, parts, values, created: now, updated: now };
                st.profiles.push(p.clone());
                p
            }
        };
        // saving the current settings makes that profile the active one
        st.active = Some(p.id.clone());
        save(&eng.data_dir, &st)?;
        p
    };
    changed(eng);
    Ok(p)
}

#[derive(Serialize)]
pub struct Applied {
    pub name: String,
    pub warnings: Vec<String>,
}

/// Applies a profile to the running settings.
pub fn apply(eng: &Arc<Engine>, id: &str) -> Result<Applied, String> {
    let p = {
        let _g = LOCK.lock();
        load(&eng.data_dir).profiles.into_iter().find(|p| p.id == id).ok_or("That profile no longer exists")?
    };
    let mut warnings = Vec::new();
    let skip_listener = eng.secondary && p.values.contains_key("listen_port");
    if skip_listener {
        warnings.push("This is an extra project window: it keeps its own listener port".into());
    }
    let before = eng.settings();
    let next = merged(&before, &p, eng.secondary)?;
    let port_change = !eng.secondary && (before.listen_port != next.listen_port || before.listen_host != next.listen_host);
    eng.set_settings(next).map_err(|e| e.to_string())?;
    if port_change {
        warnings.push(format!("Listener moved to {}:{} — point your browser there", eng.settings().listen_host, eng.settings().listen_port));
    }
    {
        let _g = LOCK.lock();
        let mut st = load(&eng.data_dir);
        st.active = Some(p.id.clone());
        save(&eng.data_dir, &st)?;
    }
    let _ = eng.app.emit("settings:changed", eng.settings());
    let out = Applied { name: p.name.clone(), warnings };
    let _ = eng.app.emit("profiles:applied", &out);
    changed(eng);
    Ok(out)
}

pub fn delete(eng: &Arc<Engine>, id: &str) -> Result<(), String> {
    {
        let _g = LOCK.lock();
        let mut st = load(&eng.data_dir);
        st.profiles.retain(|p| p.id != id);
        if st.active.as_deref() == Some(id) {
            st.active = None;
        }
        save(&eng.data_dir, &st)?;
    }
    changed(eng);
    Ok(())
}

/// Renames / re-notes / recolours without touching the stored settings.
pub fn edit(eng: &Arc<Engine>, id: &str, name: String, note: String, color: String) -> Result<(), String> {
    let name = name.trim().to_string();
    if name.is_empty() {
        return Err("Give the profile a name".into());
    }
    {
        let _g = LOCK.lock();
        let mut st = load(&eng.data_dir);
        if st.profiles.iter().any(|p| p.name.eq_ignore_ascii_case(&name) && p.id != id) {
            return Err(format!("A profile named “{name}” already exists"));
        }
        let p = st.profiles.iter_mut().find(|p| p.id == id).ok_or("That profile no longer exists")?;
        p.name = name;
        p.note = note;
        p.color = color;
        p.updated = now_ms();
        save(&eng.data_dir, &st)?;
    }
    changed(eng);
    Ok(())
}

/// Moves a profile up / down in the list (tray + chip order).
pub fn reorder(eng: &Arc<Engine>, ids: Vec<String>) -> Result<(), String> {
    {
        let _g = LOCK.lock();
        let mut st = load(&eng.data_dir);
        st.profiles.sort_by_key(|p| ids.iter().position(|i| i == &p.id).unwrap_or(usize::MAX));
        save(&eng.data_dir, &st)?;
    }
    changed(eng);
    Ok(())
}

/// The profile prepared for sharing: passwords removed (upstream proxy logins, Windows sign-in).
pub fn exportable(p: &Profile) -> (Profile, Vec<String>) {
    let mut p = p.clone();
    let mut notes = Vec::new();
    if let Some(Value::Array(rules)) = p.values.get_mut("upstream") {
        for r in rules.iter_mut() {
            if r.get("password").and_then(|x| x.as_str()).is_some_and(|s| !s.is_empty()) {
                r["password"] = Value::String(String::new());
                notes.push("upstream proxy passwords".to_string());
            }
        }
    }
    if let Some(Value::Array(rules)) = p.values.get_mut("windows_auth") {
        for r in rules.iter_mut() {
            for k in ["password", "password_enc"] {
                if r.get(k).and_then(|x| x.as_str()).is_some_and(|s| !s.is_empty()) {
                    r[k] = Value::String(String::new());
                    notes.push("Windows sign-in passwords".to_string());
                }
            }
        }
    }
    if p.values.get("client_certs").and_then(|x| x.as_array()).is_some_and(|a| !a.is_empty()) {
        notes.push("client certificates refer to files / stores on this machine".to_string());
    }
    notes.dedup();
    (p, notes)
}

#[derive(Serialize, Deserialize)]
struct ExportFile {
    belchy_profile: u32,
    profile: Profile,
}

pub fn export_json(eng: &Engine, id: &str) -> Result<(String, String, Vec<String>), String> {
    let _g = LOCK.lock();
    let p = load(&eng.data_dir).profiles.into_iter().find(|p| p.id == id).ok_or("That profile no longer exists")?;
    let (p, notes) = exportable(&p);
    let name = p.name.clone();
    let text = serde_json::to_string_pretty(&ExportFile { belchy_profile: 1, profile: p }).map_err(|e| e.to_string())?;
    Ok((name, text, notes))
}

pub fn import_json(eng: &Arc<Engine>, text: &str) -> Result<Profile, String> {
    let f: ExportFile = serde_json::from_str(text).map_err(|_| "Not a Belchy profile file".to_string())?;
    let mut p = f.profile;
    // must still produce valid settings
    merged(&eng.settings(), &p, false)?;
    p.parts.retain(|x| PARTS.iter().any(|(id, _, _)| id == x));
    {
        let _g = LOCK.lock();
        let mut st = load(&eng.data_dir);
        let base = p.name.trim().to_string();
        let mut name = if base.is_empty() { "Imported profile".to_string() } else { base };
        let mut n = 2;
        while st.profiles.iter().any(|x| x.name.eq_ignore_ascii_case(&name)) {
            name = format!("{} ({n})", p.name.trim());
            n += 1;
        }
        p.name = name;
        p.id = slug_id(&p.name);
        p.created = now_ms();
        p.updated = p.created;
        st.profiles.push(p.clone());
        save(&eng.data_dir, &st)?;
    }
    changed(eng);
    Ok(p)
}

/// (id, name, active, matches) for the tray menu.
pub fn tray_items(eng: &Engine) -> Vec<(String, String, bool, bool)> {
    let v = list(eng);
    v.profiles.iter().map(|p| (p.profile.id.clone(), p.profile.name.clone(), v.active.as_deref() == Some(p.profile.id.as_str()), p.matches)).collect()
}

/// Name of the active profile (+ whether settings drifted from it).
pub fn active_label(eng: &Engine) -> Option<(String, bool)> {
    let v = list(eng);
    let a = v.active.as_ref()?;
    v.profiles.iter().find(|p| &p.profile.id == a).map(|p| (p.profile.name.clone(), !p.matches))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_apply_match_round_trip() {
        let mut a = Settings::default();
        a.listen_port = 8081;
        a.scope = vec!["client-a.test".into()];
        a.timeout_secs = 45;
        let parts: Vec<String> = vec!["listener".into(), "scope".into()];
        let p = Profile { id: "a".into(), name: "Client A".into(), parts: parts.clone(), values: capture(&a, &parts), ..Default::default() };
        assert!(p.values.contains_key("listen_port") && p.values.contains_key("scope") && !p.values.contains_key("timeout_secs"));

        let mut b = Settings::default();
        b.timeout_secs = 10;
        b.passive_checks = false;
        assert!(!matches(&b, &p));
        let m = merged(&b, &p, false).unwrap();
        assert_eq!(m.listen_port, 8081);
        assert_eq!(m.scope, vec!["client-a.test".to_string()]);
        // parts not in the profile are left alone
        assert_eq!(m.timeout_secs, 10);
        assert!(!m.passive_checks);
        assert!(matches(&m, &p));
        // a secondary window keeps its port
        let s = merged(&b, &p, true).unwrap();
        assert_eq!(s.listen_port, b.listen_port);
        assert_eq!(s.scope, vec!["client-a.test".to_string()]);
        assert!(summary(&p).contains("127.0.0.1:8081") && summary(&p).contains("client-a.test"), "{}", summary(&p));
    }

    #[test]
    fn hand_edited_keys_outside_parts_are_ignored_and_exports_drop_passwords() {
        let mut p = Profile { parts: vec!["upstream".into()], ..Default::default() };
        p.values.insert("mongo_uri".into(), Value::String("mongodb://evil".into()));
        p.values.insert("upstream".into(), serde_json::json!([{ "enabled": true, "hosts": "*", "kind": "http", "proxy_host": "corp", "proxy_port": 3128, "username": "u", "password": "hunter2" }]));
        let base = Settings::default();
        let m = merged(&base, &p, false).unwrap();
        assert_eq!(m.mongo_uri, base.mongo_uri);
        assert_eq!(m.upstream.len(), 1);
        assert_eq!(summary(&p), "via corp:3128");
        let (x, notes) = exportable(&p);
        assert_eq!(x.values["upstream"][0]["password"], "");
        assert_eq!(x.values["upstream"][0]["username"], "u");
        assert_eq!(notes, vec!["upstream proxy passwords".to_string()]);
        // a broken value is refused instead of half-applied
        p.values.insert("upstream".into(), Value::String("nope".into()));
        assert!(merged(&base, &p, false).is_err());
    }
}
