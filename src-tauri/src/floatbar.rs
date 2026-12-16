//! Floating intercept bar: a small frameless always-on-top window (floatbar.html) for testing with
//! the browser full screen. It shows the held message with Forward / Drop / Edit, intercept on/off,
//! and counts of new OOB hits and issues — no switching to the main window for every held request.
//! Opened from the Intercept page, Ctrl+K or the tray; it remembers where you dragged it.

use std::sync::atomic::{AtomicI32, Ordering};

use serde::Serialize;
use tauri::{AppHandle, Emitter, LogicalSize, Manager, PhysicalPosition, WebviewUrl, WebviewWindowBuilder};

type Res<T> = Result<T, String>;

pub const LABEL: &str = "floatbar";
const WIDTH: f64 = 860.0;
const HEIGHT: f64 = 46.0;
const EXPANDED: f64 = 420.0;

#[derive(Clone, Serialize)]
struct BarState {
    open: bool,
}

pub fn is_open(app: &AppHandle) -> bool {
    app.get_webview_window(LABEL).is_some()
}

/// Tells the main window (button state, "reopen at start") and the tray menu.
pub fn announce(app: &AppHandle, open: bool) {
    let _ = app.emit("floatbar:state", BarState { open });
    crate::tray::refresh(app);
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// Opens the bar (at a saved physical position if that is still on a screen, else top centre of the
/// screen Belchy is on) or brings it forward when it is already open.
pub fn open(app: &AppHandle, pos: Option<(i32, i32)>) -> Res<()> {
    if let Some(w) = app.get_webview_window(LABEL) {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
        return Ok(());
    }
    let w = WebviewWindowBuilder::new(app, LABEL, WebviewUrl::App("floatbar.html".into()))
        .title("Belchy — Intercept bar")
        .inner_size(WIDTH, HEIGHT)
        .min_inner_size(520.0, HEIGHT)
        .resizable(false)
        .decorations(false)
        .always_on_top(true)
        .skip_taskbar(true)
        .visible_on_all_workspaces(true)
        .theme(Some(tauri::Theme::Dark))
        .visible(false)
        .build()
        .map_err(err)?;
    let monitors = w.available_monitors().unwrap_or_default();
    let size = w.outer_size().ok();
    let on_screen = |x: i32, y: i32| {
        monitors.iter().any(|m| {
            let (p, s) = (m.position(), m.size());
            // at least the left 120 px of the bar's top edge must be on this screen
            x + 120 > p.x && x < p.x + s.width as i32 && y >= p.y - 4 && y < p.y + s.height as i32 - 20
        })
    };
    let placed = match pos {
        Some((x, y)) if on_screen(x, y) => w.set_position(PhysicalPosition::new(x, y)).is_ok(),
        _ => false,
    };
    if !placed {
        let mon = app
            .get_webview_window("main")
            .and_then(|m| m.current_monitor().ok().flatten())
            .or_else(|| w.primary_monitor().ok().flatten());
        if let (Some(m), Some(sz)) = (mon, size) {
            let (p, s) = (m.position(), m.size());
            let x = p.x + (s.width as i32 - sz.width as i32) / 2;
            let y = p.y + (10.0 * m.scale_factor()) as i32;
            let _ = w.set_position(PhysicalPosition::new(x, y));
        }
    }
    let _ = w.show();
    let _ = w.set_focus();
    announce(app, true);
    Ok(())
}

pub fn close(app: &AppHandle) {
    if let Some(w) = app.get_webview_window(LABEL) {
        let _ = w.close(); // Destroyed → announce(false) in main.rs
    }
}

pub fn toggle(app: &AppHandle) {
    if is_open(app) {
        close(app);
    } else if let Err(e) = open(app, None) {
        eprintln!("floatbar: {e}");
    }
}

/// Opens or closes the bar. `x`/`y`: the physical position it was last dragged to.
#[tauri::command]
pub async fn float_bar_set(app: AppHandle, open: bool, x: Option<i32>, y: Option<i32>) -> Res<bool> {
    if open {
        self::open(&app, x.zip(y))?;
    } else {
        close(&app);
    }
    Ok(is_open(&app))
}

#[tauri::command]
pub async fn float_bar_is_open(app: AppHandle) -> Res<bool> {
    Ok(is_open(&app))
}

/// How far the bar moved up to fit its editor (it moves back down when the editor closes).
static SHIFTED: AtomicI32 = AtomicI32::new(0);

/// Grows the bar into its editor and back. Near the bottom of the screen it grows upwards.
#[tauri::command]
pub async fn float_bar_expand(app: AppHandle, expanded: bool) -> Res<()> {
    let Some(w) = app.get_webview_window(LABEL) else { return Ok(()) };
    let scale = w.scale_factor().unwrap_or(1.0);
    let width = w.inner_size().map_err(err)?.width as f64 / scale; // inner: outer includes the invisible frame and would grow the bar on every edit
    let pos = w.outer_position().map_err(err)?;
    w.set_size(LogicalSize::new(width, if expanded { EXPANDED } else { HEIGHT })).map_err(err)?;
    if expanded {
        let mut shift = 0;
        if let Some(m) = w.current_monitor().ok().flatten() {
            let bottom = m.position().y + m.size().height as i32;
            let need = (EXPANDED * scale) as i32;
            if pos.y + need > bottom {
                let y = (bottom - need).max(m.position().y);
                shift = pos.y - y;
                let _ = w.set_position(PhysicalPosition::new(pos.x, y));
            }
        }
        SHIFTED.store(shift, Ordering::SeqCst);
    } else {
        let shift = SHIFTED.swap(0, Ordering::SeqCst);
        if shift > 0 {
            let _ = w.set_position(PhysicalPosition::new(pos.x, pos.y + shift));
        }
    }
    Ok(())
}

/// Brings the main window forward on a page: "intercept", "settings#oob", "checks#issues".
#[tauri::command]
pub async fn float_bar_goto(app: AppHandle, page: String) -> Res<()> {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
    let _ = app.emit_to("main", "ui:show", page);
    Ok(())
}
