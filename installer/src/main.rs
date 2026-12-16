//! Belchy Setup: a themed installer / uninstaller for Belchy on Windows.
//!
//!   Belchy-Setup.exe                         interactive install (or update)
//!   Belchy-Setup.exe --silent [--all-users] [--dir <folder>] [--no-desktop] [--no-start-menu] [--launch]
//!   uninstall.exe [--uninstall]              interactive removal (Installed apps runs this;
//!                                            a program named uninstall.exe always uninstalls)
//!   uninstall.exe --uninstall --silent [--keep-data]   removes everything unless --keep-data
//!
//! "Everyone on this PC" installs run the file / registry work in an elevated copy of this
//! program (`--worker`), which reports progress through a JSON-lines file.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod setup;

use std::io::Write;
use std::path::PathBuf;

use serde::Serialize;
use setup::{Existing, Plan, Progress, Scope, UninstallPlan};
use tauri::{AppHandle, Emitter, Manager, WebviewUrl, WebviewWindowBuilder};

struct Mode {
    uninstall: bool,
    target: Option<Existing>,
}

#[derive(Serialize)]
struct Info {
    mode: &'static str,
    version: &'static str,
    payload_size: u64,
    existing: Option<Existing>,
    target: Option<Existing>,
    default_user_dir: String,
    default_machine_dir: String,
    is_admin: bool,
    data_dirs: Vec<String>,
}

#[tauri::command]
fn info(mode: tauri::State<'_, Mode>) -> Info {
    Info {
        mode: if mode.uninstall { "uninstall" } else { "install" },
        version: setup::VERSION,
        payload_size: setup::payload_size(),
        existing: setup::existing(),
        target: mode.target.clone(),
        default_user_dir: setup::default_dir(Scope::User).to_string_lossy().into_owned(),
        default_machine_dir: setup::default_dir(Scope::Machine).to_string_lossy().into_owned(),
        is_admin: setup::is_admin(),
        data_dirs: setup::data_dirs().iter().map(|d| d.to_string_lossy().into_owned()).collect(),
    }
}

#[tauri::command]
fn free_space(dir: String) -> Option<u64> {
    setup::free_space(&PathBuf::from(dir))
}

#[tauri::command]
fn ready(window: tauri::WebviewWindow) {
    let _ = window.show();
    let _ = window.set_focus();
}

#[tauri::command]
fn quit(app: AppHandle) {
    app.exit(0);
}

#[tauri::command]
async fn close_belchy(dir: String) -> bool {
    tauri::async_runtime::spawn_blocking(move || setup::close_belchy(&PathBuf::from(dir))).await.unwrap_or(false)
}

#[tauri::command]
fn launch(dir: String) -> Result<(), String> {
    let dir = PathBuf::from(dir);
    std::process::Command::new(dir.join(setup::EXE)).current_dir(&dir).spawn().map(|_| ()).map_err(|e| format!("Couldn't start Belchy: {e}"))
}

fn err_text(e: anyhow::Error) -> String {
    let s = format!("{e:#}");
    if s.starts_with(setup::RUNNING) {
        setup::RUNNING.to_string()
    } else {
        s
    }
}

#[tauri::command]
async fn install(app: AppHandle, plan: Plan) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut emit = |p: Progress| {
            let _ = app.emit("progress", p);
        };
        if plan.scope == Scope::Machine && !setup::is_admin() {
            elevated("install", &serde_json::to_string(&plan).unwrap(), &mut emit)
        } else {
            setup::install(&plan, &mut emit).map_err(err_text)
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn uninstall(app: AppHandle, remove_data: bool) -> Result<(), String> {
    let target = app.state::<Mode>().target.clone().ok_or("Belchy doesn't seem to be installed.")?;
    tauri::async_runtime::spawn_blocking(move || {
        let mut emit = |p: Progress| {
            let _ = app.emit("progress", p);
        };
        let plan = UninstallPlan { dir: PathBuf::from(&target.dir), scope: target.scope, wait_pid: std::process::id() };
        if plan.scope == Scope::Machine && !setup::is_admin() {
            elevated("uninstall", &serde_json::to_string(&plan).unwrap(), &mut emit)?;
        } else {
            setup::uninstall(&plan, &mut emit).map_err(err_text)?;
        }
        // personal data lives in the user's profile: removed here, never by the elevated worker
        if remove_data {
            setup::remove_user_data(&mut emit);
        }
        emit(Progress { pct: 100.0, step: "Done".into(), log: None });
        Ok(())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Runs `op` in an elevated copy of this program and relays its progress.
fn elevated(op: &str, plan_json: &str, emit: &mut dyn FnMut(Progress)) -> Result<(), String> {
    let base = std::env::temp_dir().join(format!("belchy-setup-{}-{op}", std::process::id()));
    let plan_path = base.with_extension("plan.json");
    let prog_path = base.with_extension("progress.jsonl");
    std::fs::write(&plan_path, plan_json).map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(&prog_path);
    let args = format!("--worker {op} \"{}\" \"{}\"", plan_path.display(), prog_path.display());
    emit(Progress { pct: 1.0, step: "Waiting for administrator permission".into(), log: None });
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(setup::run_elevated(&args));
    });
    let mut seen = 0usize;
    let mut outcome: Option<Result<(), String>> = None;
    let relay = |seen: &mut usize, outcome: &mut Option<Result<(), String>>, emit: &mut dyn FnMut(Progress)| {
        let text = std::fs::read_to_string(&prog_path).unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        // the last line may still be being written: only take complete ones
        let complete = if text.ends_with('\n') { lines.len() } else { lines.len().saturating_sub(1) };
        for l in &lines[*seen..complete.max(*seen)] {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(l) else { continue };
            if let Some(e) = v.get("error").and_then(|e| e.as_str()) {
                *outcome = Some(Err(e.to_string()));
            } else if v.get("done").is_some() {
                *outcome = Some(Ok(()));
            } else if let Ok(p) = serde_json::from_value::<Progress>(v) {
                emit(p);
            }
        }
        *seen = complete.max(*seen);
    };
    let exit = loop {
        relay(&mut seen, &mut outcome, emit);
        match rx.recv_timeout(std::time::Duration::from_millis(120)) {
            Ok(r) => break r,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(_) => break Err(anyhow::anyhow!("the elevated installer stopped unexpectedly")),
        }
    };
    relay(&mut seen, &mut outcome, emit);
    let _ = std::fs::remove_file(&plan_path);
    let _ = std::fs::remove_file(&prog_path);
    match (exit, outcome) {
        (Err(e), _) => Err(format!("{e:#}")),
        (_, Some(r)) => r,
        (Ok(0), None) => Ok(()),
        (Ok(code), None) => Err(format!("The elevated installer failed (exit code {code})")),
    }
}

/// `--worker <op> <plan.json> <progress.jsonl>` (elevated, no window).
fn worker(args: &[String]) -> i32 {
    let (Some(op), Some(plan), Some(prog)) = (args.first(), args.get(1), args.get(2)) else { return 2 };
    let Ok(mut out) = std::fs::OpenOptions::new().create(true).append(true).open(prog) else { return 3 };
    let mut line = |v: serde_json::Value| {
        let _ = writeln!(out, "{v}");
        let _ = out.flush();
    };
    let plan = std::fs::read_to_string(plan).unwrap_or_default();
    let res = match op.as_str() {
        "install" => match serde_json::from_str::<Plan>(&plan) {
            Ok(p) => setup::install(&p, &mut |pr| line(serde_json::to_value(pr).unwrap())),
            Err(e) => Err(e.into()),
        },
        "uninstall" => match serde_json::from_str::<UninstallPlan>(&plan) {
            Ok(p) => setup::uninstall(&p, &mut |pr| line(serde_json::to_value(pr).unwrap())),
            Err(e) => Err(e.into()),
        },
        _ => Err(anyhow::anyhow!("unknown operation {op}")),
    };
    match res {
        Ok(()) => {
            line(serde_json::json!({ "done": true }));
            0
        }
        Err(e) => {
            line(serde_json::json!({ "error": err_text(e) }));
            1
        }
    }
}

fn arg_value(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

/// Unattended install / uninstall. Exit codes: 0 ok, 1 failed, 4 Belchy running, 5 needs admin.
fn silent(args: &[String], uninstall: bool, target: Option<Existing>) -> i32 {
    let has = |f: &str| args.iter().any(|a| a == f);
    let mut quiet = |_p: Progress| {};
    let code = |e: anyhow::Error| if format!("{e:#}").starts_with(setup::RUNNING) { 4 } else { 1 };
    if uninstall {
        let Some(t) = target else { return 0 };
        if t.scope == Scope::Machine && !setup::is_admin() {
            return 5;
        }
        let plan = UninstallPlan { dir: PathBuf::from(&t.dir), scope: t.scope, wait_pid: std::process::id() };
        if let Err(e) = setup::uninstall(&plan, &mut quiet) {
            return code(e);
        }
        if !has("--keep-data") {
            setup::remove_user_data(&mut quiet);
        }
        return 0;
    }
    let scope = if has("--all-users") { Scope::Machine } else { Scope::User };
    if scope == Scope::Machine && !setup::is_admin() {
        return 5;
    }
    let dir = arg_value(args, "--dir").map(PathBuf::from).unwrap_or_else(|| setup::default_dir(scope));
    let plan = Plan { dir: dir.clone(), scope, start_menu: !has("--no-start-menu"), desktop: !has("--no-desktop") };
    if let Err(e) = setup::install(&plan, &mut quiet) {
        return code(e);
    }
    if has("--launch") {
        let _ = std::process::Command::new(dir.join(setup::EXE)).current_dir(&dir).spawn();
    }
    0
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let Some(i) = args.iter().position(|a| a == "--worker") {
        std::process::exit(worker(&args[i + 1..]));
    }
    // the copy in the install folder is always the uninstaller, however it is started
    let named_uninstall = std::env::current_exe().ok().and_then(|p| p.file_name().map(|n| n.to_string_lossy().eq_ignore_ascii_case(setup::UNINSTALLER))).unwrap_or(false);
    let uninstall_mode = named_uninstall || args.iter().skip(1).any(|a| matches!(a.to_ascii_lowercase().as_str(), "--uninstall" | "/uninstall" | "-uninstall" | "/x" | "/u"));
    // what an uninstaller removes: the registered install, else the folder it runs from
    let target = setup::existing().or_else(|| {
        let dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
        dir.join(setup::EXE).exists().then(|| Existing { version: String::new(), dir: dir.to_string_lossy().into_owned(), scope: Scope::User })
    });
    if args.iter().any(|a| a == "--silent" || a.eq_ignore_ascii_case("/S")) {
        std::process::exit(silent(&args, uninstall_mode, target));
    }
    let title = if uninstall_mode { "Uninstall Belchy" } else { "Belchy Setup" };
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(Mode { uninstall: uninstall_mode, target })
        .invoke_handler(tauri::generate_handler![info, free_space, ready, quit, close_belchy, launch, install, uninstall])
        .setup(move |app| {
            WebviewWindowBuilder::new(app, "setup", WebviewUrl::App("index.html".into()))
                .title(title)
                .inner_size(860.0, 560.0)
                .resizable(false)
                .maximizable(false)
                .decorations(false)
                .center()
                .visible(false)
                .theme(Some(tauri::Theme::Dark))
                // keep WebView2's profile out of the user's AppData
                .data_directory(std::env::temp_dir().join("belchy-setup-webview"))
                .build()?;
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("Belchy Setup failed to start");
}
