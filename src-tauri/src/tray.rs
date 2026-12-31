//! Tray icon: shows the proxy state at a glance (a dot on the icon: orange = intercept on,
//! red = listener down), the tooltip says where it listens and what is waiting. A click pauses or
//! resumes intercept, a double-click brings Belchy to the front, the right-click menu switches
//! proxy profiles and notifications. Only the main instance has one (extra project windows are
//! separate processes and would otherwise add more icons).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tauri::image::Image;
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Listener, Manager};

use crate::engine::{now_ms, Engine};

const ID: &str = "belchy-tray";

static TRAY: Mutex<Option<TrayIcon>> = Mutex::new(None);
/// what the menu was last built from — rebuilt only when this changes
static MENU_KEY: Mutex<String> = Mutex::new(String::new());
static ICON_KEY: Mutex<String> = Mutex::new(String::new());
/// single click vs double click: a click acts only if no second click / double-click follows
static CLICK_GEN: AtomicU64 = AtomicU64::new(0);
static LAST_DOUBLE: AtomicU64 = AtomicU64::new(0);
const CLICK_DELAY_MS: u64 = 450;

fn engine(app: &AppHandle) -> Option<Arc<Engine>> {
    app.try_state::<Arc<Engine>>().map(|s| s.inner().clone())
}

/// Called once the engine runs (and again after settings change: shows / hides the icon).
pub fn sync(app: &AppHandle) {
    let Some(eng) = engine(app) else { return };
    let want = !eng.secondary && eng.settings().notifications.tray;
    let have = TRAY.lock().is_some();
    if want && !have {
        // Linux loads libayatana-appindicator at runtime and panics without it: no tray then
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| create(app))) {
            Ok(Err(e)) => eprintln!("tray: {e}"),
            Err(_) => eprintln!("tray: no system tray support (install libayatana-appindicator3-1)"),
            Ok(Ok(())) => {}
        }
    } else if !want && have {
        if let Some(t) = TRAY.lock().take() {
            let _ = t.set_visible(false);
        }
        let _ = app.remove_tray_by_id(ID);
        MENU_KEY.lock().clear();
        ICON_KEY.lock().clear();
    }
    refresh(app);
}

fn create(app: &AppHandle) -> tauri::Result<()> {
    static LISTENING: AtomicBool = AtomicBool::new(false);
    if !LISTENING.swap(true, Ordering::SeqCst) {
        for ev in ["intercept:state", "intercept:rules", "intercept:queue", "proxy:status", "settings:changed", "profiles:changed"] {
            let a = app.clone();
            app.listen_any(ev, move |_| refresh(&a));
        }
    }
    let icon = app.default_window_icon().cloned().ok_or_else(|| tauri::Error::AssetNotFound("window icon".into()))?;
    let tray = TrayIconBuilder::with_id(ID)
        .icon(icon)
        .tooltip("Belchy")
        .show_menu_on_left_click(false)
        .on_menu_event(|app, e| on_menu(app, e.id().as_ref()))
        .on_tray_icon_event(|tray, e| on_icon(tray.app_handle(), e))
        .build(app)?;
    *TRAY.lock() = Some(tray);
    Ok(())
}

fn on_icon(app: &AppHandle, e: TrayIconEvent) {
    match e {
        TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } => {
            let gen = CLICK_GEN.fetch_add(1, Ordering::SeqCst) + 1;
            let at = now_ms();
            let app = app.clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(Duration::from_millis(CLICK_DELAY_MS)).await;
                // a later click, or this click was the second half of a double-click
                if CLICK_GEN.load(Ordering::SeqCst) != gen || LAST_DOUBLE.load(Ordering::SeqCst) + CLICK_DELAY_MS >= at {
                    return;
                }
                toggle_intercept(&app);
            });
        }
        TrayIconEvent::DoubleClick { button: MouseButton::Left, .. } => {
            LAST_DOUBLE.store(now_ms(), Ordering::SeqCst);
            show_main(app);
        }
        _ => {}
    }
}

pub fn toggle_intercept(app: &AppHandle) {
    if let Some(eng) = engine(app) {
        let on = !eng.intercept.enabled();
        eng.intercept.set(app, on, eng.intercept.responses());
    }
}

fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

fn on_menu(app: &AppHandle, id: &str) {
    let Some(eng) = engine(app) else { return };
    match id {
        "show" => show_main(app),
        "intercept" => toggle_intercept(app),
        "floatbar" => crate::floatbar::toggle(app),
        "notifications" => {
            let mut s = eng.settings();
            s.notifications.enabled = !s.notifications.enabled;
            if eng.set_settings(s).is_ok() {
                let _ = app.emit("settings:changed", eng.settings());
            }
            refresh(app);
        }
        "profiles" => {
            show_main(app);
            let _ = app.emit("ui:show", "settings#profiles");
        }
        "quit" => {
            // the normal close path: asks about an unsaved temporary project first
            if let Some(w) = app.get_webview_window("main") {
                show_main(app);
                let _ = w.close();
            }
        }
        _ => {
            if let Some(pid) = id.strip_prefix("profile:") {
                match crate::profiles::apply(&eng, pid) {
                    Ok(_) => {}
                    Err(e) => crate::notify::push(app, "profiles", "Could not switch profile", e),
                }
            }
        }
    }
}

struct View {
    listening: bool,
    addr: String,
    error: Option<String>,
    intercept: bool,
    /// it stops only what matches the rules
    by_rules: bool,
    waiting: usize,
    notifications: bool,
    floatbar: bool,
    profile: Option<(String, bool)>,
    profiles: Vec<(String, String, bool, bool)>,
}

fn view(app: &AppHandle, eng: &Engine) -> View {
    let st = eng.status();
    View {
        listening: st.listening,
        addr: st.addr.clone(),
        error: st.error.clone(),
        intercept: eng.intercept.enabled(),
        by_rules: eng.intercept.rules().only(),
        waiting: eng.intercept.waiting(),
        notifications: eng.settings().notifications.enabled,
        floatbar: crate::floatbar::is_open(app),
        profile: crate::profiles::active_label(eng),
        profiles: crate::profiles::tray_items(eng),
    }
}

/// Tooltip text (Windows shows at most ~127 characters).
fn tooltip(v: &View) -> String {
    let mut t = String::from("Belchy");
    if v.listening {
        t.push_str(&format!(" · {}", v.addr));
    } else if v.error.is_some() {
        t.push_str(" · proxy stopped");
    } else {
        t.push_str(" · starting");
    }
    t.push_str(if v.intercept && v.by_rules { " · Intercept ON, by rules" } else if v.intercept { " · Intercept ON" } else { " · intercept off" });
    if v.waiting > 0 {
        t.push_str(&format!(" ({} waiting)", v.waiting));
    }
    if let Some((name, modified)) = &v.profile {
        t.push_str(&format!("\nProfile: {name}{}", if *modified { " (modified)" } else { "" }));
    }
    t.push_str("\nClick: intercept on/off · Double-click: open");
    t.chars().take(127).collect()
}

/// Updates icon, tooltip and (when its inputs changed) the menu.
pub fn refresh(app: &AppHandle) {
    let Some(tray) = TRAY.lock().clone() else { return };
    let Some(eng) = engine(app) else { return };
    let v = view(app, &eng);
    let _ = tray.set_tooltip(Some(tooltip(&v)));

    let dot = if !v.listening && v.error.is_some() { Some(RED) } else if v.intercept { Some(ORANGE) } else { None };
    let ikey = format!("{dot:?}");
    if *ICON_KEY.lock() != ikey {
        if let Some(base) = app.default_window_icon() {
            let img = match dot {
                Some(c) => badge(base, c),
                None => base.clone().to_owned(),
            };
            let _ = tray.set_icon(Some(img));
        }
        *ICON_KEY.lock() = ikey;
    }

    let mkey = format!("{}|{}|{}|{}|{}|{:?}|{:?}", v.listening, v.addr, v.intercept, v.notifications, v.floatbar, v.profile, v.profiles);
    if *MENU_KEY.lock() != mkey {
        match menu(app, &v) {
            Ok(m) => {
                let _ = tray.set_menu(Some(m));
                *MENU_KEY.lock() = mkey;
            }
            Err(e) => eprintln!("tray menu: {e}"),
        }
    }
}

fn menu(app: &AppHandle, v: &View) -> tauri::Result<Menu<tauri::Wry>> {
    let head = if v.listening { format!("Listening on {}", v.addr) } else if let Some(e) = &v.error { format!("Proxy stopped: {}", e.chars().take(60).collect::<String>()) } else { "Proxy starting…".into() };
    let status = MenuItem::with_id(app, "status", head, false, None::<&str>)?;
    let show = MenuItem::with_id(app, "show", "Open Belchy", true, None::<&str>)?;
    let icpt = CheckMenuItem::with_id(app, "intercept", "Intercept", true, v.intercept, None::<&str>)?;
    let bar = CheckMenuItem::with_id(app, "floatbar", "Floating intercept bar", true, v.floatbar, None::<&str>)?;
    let notif = CheckMenuItem::with_id(app, "notifications", "Desktop notifications", true, v.notifications, None::<&str>)?;
    let sub = Submenu::with_id(app, "profile-menu", match &v.profile {
        Some((n, m)) => format!("Proxy profile: {n}{}", if *m { " (modified)" } else { "" }),
        None => "Proxy profile".into(),
    }, true)?;
    if v.profiles.is_empty() {
        sub.append(&MenuItem::with_id(app, "no-profiles", "No profiles yet", false, None::<&str>)?)?;
    }
    for (id, name, active, matches) in &v.profiles {
        let label = if *active && !matches { format!("{name} (modified)") } else { name.clone() };
        sub.append(&CheckMenuItem::with_id(app, format!("profile:{id}"), label, true, *active, None::<&str>)?)?;
    }
    sub.append(&PredefinedMenuItem::separator(app)?)?;
    sub.append(&MenuItem::with_id(app, "profiles", "Manage profiles…", true, None::<&str>)?)?;
    let quit = MenuItem::with_id(app, "quit", "Quit Belchy", true, None::<&str>)?;
    let sep = || PredefinedMenuItem::separator(app);
    Menu::with_items(app, &[&status, &show, &sep()?, &icpt, &bar, &sub, &notif, &sep()?, &quit])
}

const ORANGE: [u8; 3] = [0xff, 0x6a, 0x35];
const RED: [u8; 3] = [0xe5, 0x48, 0x4d];

/// The app icon with a coloured dot (white ring) in the bottom-right corner.
fn badge(base: &Image<'_>, c: [u8; 3]) -> Image<'static> {
    let (w, h) = (base.width() as i64, base.height() as i64);
    let mut px = base.rgba().to_vec();
    let r = (w.min(h) as f64 * 0.24).max(3.0);
    let ring = (r * 0.28).max(1.0);
    let (cx, cy) = (w as f64 - r - 0.5, h as f64 - r - 0.5);
    for y in 0..h {
        for x in 0..w {
            let d = ((x as f64 + 0.5 - cx).powi(2) + (y as f64 + 0.5 - cy).powi(2)).sqrt();
            let i = ((y * w + x) * 4) as usize;
            if d <= r {
                let col = if d > r - ring { [255, 255, 255] } else { c };
                // soft edge
                let a = (r - d).clamp(0.0, 1.0);
                for k in 0..3 {
                    px[i + k] = (col[k] as f64 * a + px[i + k] as f64 * (1.0 - a)) as u8;
                }
                px[i + 3] = (255.0 * a + px[i + 3] as f64 * (1.0 - a)) as u8;
            }
        }
    }
    Image::new_owned(px, w as u32, h as u32)
}

// ---------------------------------------------------------------------------- commands

#[derive(serde::Serialize)]
pub struct TrayStatus {
    pub shown: bool,
    pub tooltip: String,
    pub badge: String,
}

#[tauri::command]
pub fn tray_status(app: AppHandle) -> TrayStatus {
    let shown = TRAY.lock().is_some();
    let tip = engine(&app).map(|e| tooltip(&view(&app, &e))).unwrap_or_default();
    TrayStatus { shown, tooltip: if shown { tip } else { String::new() }, badge: ICON_KEY.lock().clone() }
}

/// Runs the tray's own click / double-click / menu handling (the native icon can't be clicked
/// from a test).
#[tauri::command]
pub fn tray_simulate(app: AppHandle, action: String) -> Result<(), String> {
    if TRAY.lock().is_none() {
        return Err("no tray icon".into());
    }
    match action.as_str() {
        "click" | "double" => {
            let fire = |a: &AppHandle| {
                let gen = CLICK_GEN.fetch_add(1, Ordering::SeqCst) + 1;
                let at = now_ms();
                let a = a.clone();
                tauri::async_runtime::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(CLICK_DELAY_MS)).await;
                    if CLICK_GEN.load(Ordering::SeqCst) != gen || LAST_DOUBLE.load(Ordering::SeqCst) + CLICK_DELAY_MS >= at {
                        return;
                    }
                    toggle_intercept(&a);
                });
            };
            fire(&app);
            if action == "double" {
                // Windows order: up, double-click, up
                LAST_DOUBLE.store(now_ms(), Ordering::SeqCst);
                fire(&app);
            }
            Ok(())
        }
        m if m.starts_with("menu:") => {
            on_menu(&app, &m[5..]);
            Ok(())
        }
        _ => Err(format!("unknown action {action}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tooltip_and_badge() {
        let v = View { listening: true, addr: "127.0.0.1:8080".into(), error: None, intercept: true, by_rules: false, waiting: 3, notifications: true, floatbar: false, profile: Some(("Client A – VPN".into(), true)), profiles: vec![] };
        let t = tooltip(&v);
        assert!(t.starts_with("Belchy · 127.0.0.1:8080 · Intercept ON (3 waiting)\nProfile: Client A – VPN (modified)"), "{t}");
        assert!(t.chars().count() <= 127);
        let base = Image::new_owned(vec![0u8; 32 * 32 * 4], 32, 32);
        let b = badge(&base, ORANGE);
        let px = b.rgba();
        let at = |x: usize, y: usize| &px[(y * 32 + x) * 4..(y * 32 + x) * 4 + 4];
        // centre of the dot is the colour, opaque; the top-left corner untouched
        let c = (32.0 - 32.0 * 0.24 - 0.5) as usize;
        assert_eq!(at(c, c), &[0xff, 0x6a, 0x35, 255]);
        assert_eq!(at(0, 0), &[0, 0, 0, 0]);
    }
}
