//! Several projects open at once: every project window is its own Belchy process (own engine,
//! listener, scope and history), so one client's crash or heavy scan never touches another's.
//! A small registry in `<data>/instances/<pid>.json` lets the windows find each other: a new
//! window picks a free listener port, the same saved project can't be opened twice, and the
//! project menu lists (and focuses) the other windows.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Instance {
    pub pid: u32,
    pub host: String,
    pub port: u16,
    /// project name ("" until one is chosen)
    pub project: String,
    /// "temp" | "mongo" | "none"
    pub kind: String,
    pub uri: Option<String>,
    pub db: Option<String>,
    pub started_ms: u64,
}

fn dir(data: &Path) -> PathBuf {
    data.join("instances")
}

fn own_file(data: &Path) -> PathBuf {
    dir(data).join(format!("{}.json", std::process::id()))
}

/// The other running Belchy windows (registry files of exited processes are removed).
pub fn others(data: &Path) -> Vec<Instance> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir(data)) else { return out };
    for e in rd.flatten() {
        let p = e.path();
        let Some(pid) = p.file_stem().and_then(|s| s.to_str()).and_then(|s| s.parse::<u32>().ok()) else { continue };
        if pid == std::process::id() {
            continue;
        }
        if !crate::bodystore::process_alive(pid) {
            let _ = std::fs::remove_file(&p);
            continue;
        }
        if let Some(i) = std::fs::read_to_string(&p).ok().and_then(|t| serde_json::from_str::<Instance>(&t).ok()) {
            out.push(i);
        }
    }
    out.sort_by_key(|i| i.started_ms);
    out
}

/// Writes (or refreshes) this window's registry entry.
pub fn publish(data: &Path, inst: &Instance) {
    let _ = std::fs::create_dir_all(dir(data));
    if let Ok(t) = serde_json::to_string(inst) {
        let tmp = own_file(data).with_extension("tmp");
        if std::fs::write(&tmp, t).is_ok() {
            let _ = std::fs::rename(&tmp, own_file(data));
        }
    }
}

pub fn unpublish(data: &Path) {
    let _ = std::fs::remove_file(own_file(data));
}

/// A listener port nobody uses, starting after `from` (skipping other windows' ports).
pub fn free_port(host: &str, from: u16, taken: &[u16]) -> u16 {
    for p in from.saturating_add(1)..from.saturating_add(200) {
        if taken.contains(&p) {
            continue;
        }
        if std::net::TcpListener::bind((host, p)).is_ok() {
            return p;
        }
    }
    from
}

/// The other window that has this saved project open, if any.
pub fn holding(data: &Path, uri: &str, db: &str) -> Option<Instance> {
    others(data).into_iter().find(|i| i.kind == "mongo" && i.db.as_deref() == Some(db) && i.uri.as_deref().map(str::trim) == Some(uri.trim()))
}

/// Opens another project window (a new Belchy process, with the project chooser).
pub fn spawn_window() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    std::process::Command::new(exe).arg("--new-window").spawn().map_err(|e| format!("Could not open a new window: {e}"))?;
    Ok(())
}

/// Brings another Belchy window to the front.
pub fn focus(pid: u32) -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{HWND, LPARAM};
        use windows_sys::Win32::UI::WindowsAndMessaging::{EnumWindows, GetWindowThreadProcessId, IsWindowVisible, SetForegroundWindow, ShowWindow, SW_RESTORE};
        struct Find {
            pid: u32,
            hwnd: HWND,
        }
        unsafe extern "system" fn each(hwnd: HWND, lp: LPARAM) -> i32 {
            // SAFETY: lp is the &mut Find passed to EnumWindows below, alive for the whole call.
            let f = unsafe { &mut *(lp as *mut Find) };
            let mut pid = 0u32;
            unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
            if pid == f.pid && unsafe { IsWindowVisible(hwnd) } != 0 {
                f.hwnd = hwnd;
                return 0; // stop
            }
            1
        }
        let mut f = Find { pid, hwnd: std::ptr::null_mut() };
        unsafe { EnumWindows(Some(each), &mut f as *mut Find as LPARAM) };
        if f.hwnd.is_null() {
            return false;
        }
        unsafe {
            ShowWindow(f.hwnd, SW_RESTORE);
            SetForegroundWindow(f.hwnd) != 0
        }
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_round_trip() {
        let data = std::env::temp_dir().join(format!("belchy-inst-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data);
        publish(&data, &Instance { pid: std::process::id(), port: 8080, project: "A".into(), kind: "temp".into(), ..Default::default() });
        // our own entry is not "another window"
        assert!(others(&data).is_empty());
        // a dead process's entry is cleaned up
        std::fs::write(dir(&data).join("4000000000.json"), r#"{"pid":4000000000,"port":8081}"#).unwrap();
        assert!(others(&data).is_empty());
        assert!(!dir(&data).join("4000000000.json").exists());
        unpublish(&data);
        let p = free_port("127.0.0.1", 18500, &[18501]);
        assert!(p > 18501);
        let _ = std::fs::remove_dir_all(&data);
    }
}
