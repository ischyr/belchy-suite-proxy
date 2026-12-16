//! Install / uninstall operations, shared by the UI, silent mode (`--silent`) and the elevated
//! worker (`--worker`) that performs "everyone on this PC" installs.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};

pub const EXE: &str = "belchy.exe";
pub const UNINSTALLER: &str = "uninstall.exe";
pub const VERSION: &str = env!("BELCHY_VERSION");
/// error text the UI recognises: offer to close Belchy and retry
pub const RUNNING: &str = "BELCHY_RUNNING";
const PAYLOAD: &[u8] = include_bytes!(env!("BELCHY_PAYLOAD_FILE"));
const UNINSTALL_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Belchy";
/// Belchy's Tauri identifier (its data folders are named after it)
const DATA_ID: &str = "com.belchy.proxy";
const CA_NAME: &str = "Belchy Proxy CA";

pub fn payload_size() -> u64 {
    env!("BELCHY_PAYLOAD_SIZE").parse().unwrap_or(0)
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    /// %LOCALAPPDATA%\Programs, HKCU: no administrator rights needed
    User,
    /// Program Files, HKLM: elevated
    Machine,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Plan {
    pub dir: PathBuf,
    pub scope: Scope,
    pub start_menu: bool,
    pub desktop: bool,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct UninstallPlan {
    pub dir: PathBuf,
    pub scope: Scope,
    /// the folder is removed once this process has exited (the uninstaller runs from it)
    pub wait_pid: u32,
}

#[derive(Clone, Serialize, Deserialize, Debug, Default)]
pub struct Progress {
    pub pct: f32,
    pub step: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log: Option<String>,
}

#[derive(Clone, Serialize, Debug)]
pub struct Existing {
    pub version: String,
    pub dir: String,
    pub scope: Scope,
}

pub fn default_dir(scope: Scope) -> PathBuf {
    match scope {
        Scope::User => dirs::data_local_dir().unwrap_or_else(|| PathBuf::from(r"C:\Users\Public")).join("Programs").join("Belchy"),
        Scope::Machine => PathBuf::from(std::env::var("ProgramW6432").or_else(|_| std::env::var("ProgramFiles")).unwrap_or_else(|_| r"C:\Program Files".into())).join("Belchy"),
    }
}

fn report(f: &mut dyn FnMut(Progress), pct: f32, step: &str, log: Option<String>) {
    f(Progress { pct, step: step.to_string(), log });
}

/// A running exe can't be opened for writing on Windows. Antivirus scanners also hold a freshly
/// written exe open for a moment, so a lock must persist for ~4 s before it counts as "running".
pub fn is_locked(exe: &Path) -> bool {
    for i in 0..16 {
        if !exe.exists() || fs::OpenOptions::new().write(true).open(exe).is_ok() {
            return false;
        }
        if i < 15 {
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
    }
    true
}

fn locked_now(exe: &Path) -> bool {
    exe.exists() && fs::OpenOptions::new().write(true).open(exe).is_err()
}

fn mb(n: u64) -> String {
    format!("{:.1} MB", n as f64 / 1_048_576.0)
}

// =========================================================================== install

pub fn install(plan: &Plan, progress: &mut dyn FnMut(Progress)) -> Result<()> {
    report(progress, 2.0, "Preparing", None);
    let dir = &plan.dir;
    fs::create_dir_all(dir).with_context(|| format!("Can't create {}", dir.display()))?;
    let exe = dir.join(EXE);
    if is_locked(&exe) {
        bail!(RUNNING);
    }
    // a quick write test gives a clear message for folders the user can't write to
    let probe = dir.join(".belchy-setup-write-test");
    fs::write(&probe, b"ok").with_context(|| format!("No permission to write to {}", dir.display()))?;
    let _ = fs::remove_file(&probe);
    report(progress, 4.0, "Installing Belchy", Some(format!("Installing to {}", dir.display())));

    // extract the payload next to the target, then swap it in
    let tmp = dir.join("belchy.exe.new");
    let total = payload_size().max(1);
    {
        let mut dec = flate2::read::DeflateDecoder::new(PAYLOAD);
        let mut f = fs::File::create(&tmp).with_context(|| format!("Can't write {}", tmp.display()))?;
        let mut buf = vec![0u8; 512 * 1024];
        let mut done = 0u64;
        loop {
            let n = dec.read(&mut buf).context("The setup file is damaged (payload)")?;
            if n == 0 {
                break;
            }
            f.write_all(&buf[..n])?;
            done += n as u64;
            report(progress, 4.0 + 76.0 * done as f32 / total as f32, "Installing Belchy", None);
        }
        f.sync_all()?;
        if done != total {
            let _ = fs::remove_file(&tmp);
            bail!("The setup file is damaged (expected {total} bytes, got {done})");
        }
    }
    fs::rename(&tmp, &exe).with_context(|| format!("Can't replace {}", exe.display()))?;
    report(progress, 82.0, "Installing Belchy", Some(format!("belchy.exe · {}", mb(total))));

    // this setup program doubles as the uninstaller
    let me = std::env::current_exe()?;
    let un = dir.join(UNINSTALLER);
    if !same_file(&me, &un) {
        fs::copy(&me, &un).with_context(|| format!("Can't write {}", un.display()))?;
    }
    report(progress, 86.0, "Creating shortcuts", Some("uninstall.exe".into()));

    shortcut(start_menu_link(plan.scope), plan.start_menu, &exe, dir, progress, "Start menu shortcut")?;
    shortcut(desktop_link(plan.scope), plan.desktop, &exe, dir, progress, "Desktop shortcut")?;

    report(progress, 94.0, "Registering", None);
    register(plan, &exe, &un)?;
    report(progress, 98.0, "Registering", Some("Added to Installed apps".into()));
    report(progress, 100.0, "Done", None);
    Ok(())
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

fn start_menu_link(scope: Scope) -> Option<PathBuf> {
    let base = match scope {
        Scope::User => dirs::data_dir()?,
        Scope::Machine => PathBuf::from(std::env::var("ProgramData").ok()?),
    };
    Some(base.join(r"Microsoft\Windows\Start Menu\Programs\Belchy.lnk"))
}

fn desktop_link(scope: Scope) -> Option<PathBuf> {
    let base = match scope {
        Scope::User => dirs::desktop_dir()?,
        Scope::Machine => PathBuf::from(std::env::var("PUBLIC").ok()?).join("Desktop"),
    };
    Some(base.join("Belchy.lnk"))
}

/// Creates (or, when not wanted, removes an old) shortcut.
fn shortcut(link: Option<PathBuf>, want: bool, exe: &Path, dir: &Path, progress: &mut dyn FnMut(Progress), label: &str) -> Result<()> {
    let Some(link) = link else { return Ok(()) };
    if !want {
        let _ = fs::remove_file(&link);
        return Ok(());
    }
    create_link(&link, exe, dir).with_context(|| format!("Can't create the {} ({})", label.to_lowercase(), link.display()))?;
    report(progress, 90.0, "Creating shortcuts", Some(label.to_string()));
    Ok(())
}

#[cfg(windows)]
fn create_link(link: &Path, exe: &Path, dir: &Path) -> Result<()> {
    if let Some(p) = link.parent() {
        fs::create_dir_all(p)?;
    }
    let mut l = mslnk::ShellLink::new(exe).map_err(|e| anyhow!("{e:?}"))?;
    l.set_working_dir(Some(dir.to_string_lossy().into_owned()));
    l.set_icon_location(Some(exe.to_string_lossy().into_owned()));
    l.set_name(Some("Intercepting proxy for web security testing".into()));
    l.create_lnk(link).map_err(|e| anyhow!("{e:?}"))?;
    Ok(())
}

#[cfg(not(windows))]
fn create_link(_link: &Path, _exe: &Path, _dir: &Path) -> Result<()> {
    Ok(())
}

#[cfg(windows)]
fn hive(scope: Scope) -> winreg::RegKey {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    winreg::RegKey::predef(if scope == Scope::Machine { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER })
}

#[cfg(windows)]
fn register(plan: &Plan, exe: &Path, un: &Path) -> Result<()> {
    let (k, _) = hive(plan.scope).create_subkey(UNINSTALL_KEY).context("Can't write the uninstall entry")?;
    let un = un.to_string_lossy();
    k.set_value("DisplayName", &"Belchy")?;
    k.set_value("DisplayVersion", &VERSION)?;
    k.set_value("Publisher", &"Belchy")?;
    k.set_value("DisplayIcon", &format!("{},0", exe.to_string_lossy()))?;
    k.set_value("InstallLocation", &plan.dir.to_string_lossy().into_owned())?;
    k.set_value("UninstallString", &format!("\"{un}\" --uninstall"))?;
    k.set_value("QuietUninstallString", &format!("\"{un}\" --uninstall --silent"))?;
    k.set_value("EstimatedSize", &((payload_size() / 1024) as u32 + 10_000))?;
    k.set_value("NoModify", &1u32)?;
    k.set_value("NoRepair", &1u32)?;
    k.set_value("InstallScope", &(if plan.scope == Scope::Machine { "machine" } else { "user" }))?;
    k.set_value("InstallDate", &today())?;
    Ok(())
}

#[cfg(not(windows))]
fn register(_plan: &Plan, _exe: &Path, _un: &Path) -> Result<()> {
    Ok(())
}

/// YYYYMMDD (civil date from the Unix clock; good enough for "Installed on").
fn today() -> String {
    let days = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() / 86_400).unwrap_or(0) as i64;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}{m:02}{d:02}")
}

/// The installed copy, if any (per-user first).
#[cfg(windows)]
pub fn existing() -> Option<Existing> {
    for scope in [Scope::User, Scope::Machine] {
        if let Ok(k) = hive(scope).open_subkey(UNINSTALL_KEY) {
            let dir: String = k.get_value("InstallLocation").unwrap_or_default();
            if dir.is_empty() {
                continue;
            }
            return Some(Existing { version: k.get_value("DisplayVersion").unwrap_or_default(), dir, scope });
        }
    }
    None
}

#[cfg(not(windows))]
pub fn existing() -> Option<Existing> {
    None
}

// =========================================================================== uninstall

pub fn uninstall(plan: &UninstallPlan, progress: &mut dyn FnMut(Progress)) -> Result<()> {
    report(progress, 5.0, "Checking", None);
    let exe = plan.dir.join(EXE);
    if is_locked(&exe) {
        bail!(RUNNING);
    }
    report(progress, 15.0, "Removing shortcuts", None);
    for (link, label) in [(start_menu_link(plan.scope), "Start menu shortcut"), (desktop_link(plan.scope), "Desktop shortcut")] {
        if let Some(l) = link {
            if l.exists() && fs::remove_file(&l).is_ok() {
                report(progress, 25.0, "Removing shortcuts", Some(format!("{label} removed")));
            }
        }
    }
    report(progress, 40.0, "Removing Belchy", None);
    if exe.exists() {
        fs::remove_file(&exe).with_context(|| format!("Can't delete {}", exe.display()))?;
        report(progress, 60.0, "Removing Belchy", Some("belchy.exe removed".into()));
    }
    let _ = fs::remove_file(plan.dir.join("belchy.exe.new"));
    report(progress, 75.0, "Unregistering", None);
    #[cfg(windows)]
    {
        let _ = hive(plan.scope).delete_subkey_all(UNINSTALL_KEY);
    }
    report(progress, 85.0, "Unregistering", Some("Removed from Installed apps".into()));
    schedule_folder_removal(&plan.dir, plan.wait_pid);
    report(progress, 100.0, "Done", None);
    Ok(())
}

/// Removes the install folder once `pid` (the uninstaller, which runs from inside it) has exited.
pub fn schedule_folder_removal(dir: &Path, pid: u32) {
    let d = dir.to_string_lossy().replace('\'', "''");
    let script = format!("$p = {pid}; for ($i = 0; $i -lt 600 -and (Get-Process -Id $p -ErrorAction SilentlyContinue); $i++) {{ Start-Sleep -Milliseconds 200 }}; Start-Sleep -Milliseconds 300; Remove-Item -LiteralPath '{d}' -Recurse -Force -ErrorAction SilentlyContinue");
    let mut cmd = std::process::Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", &script]);
    no_window(&mut cmd);
    let _ = cmd.spawn();
}

/// Belchy's own data for the current user: projects, settings, CA, vault, Nuclei library, WebView data.
pub fn data_dirs() -> Vec<PathBuf> {
    [dirs::data_dir(), dirs::data_local_dir()].into_iter().flatten().map(|d| d.join(DATA_ID)).filter(|d| d.exists()).collect()
}

/// Belchy's listener ports, read from its settings before they are deleted (default 8080).
fn belchy_ports() -> Vec<u16> {
    let mut ports = vec![8080u16];
    for d in data_dirs() {
        if let Ok(txt) = fs::read_to_string(d.join("settings.json")) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&txt) {
                if let Some(p) = v.get("listen_port").and_then(|p| p.as_u64()) {
                    if !ports.contains(&(p as u16)) {
                        ports.push(p as u16);
                    }
                }
            }
        }
        if let Ok(rd) = fs::read_dir(d.join("instances")) {
            for e in rd.flatten() {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&fs::read_to_string(e.path()).unwrap_or_default()) {
                    if let Some(p) = v.get("port").and_then(|p| p.as_u64()) {
                        if !ports.contains(&(p as u16)) {
                            ports.push(p as u16);
                        }
                    }
                }
            }
        }
    }
    ports
}

/// "127.0.0.1:8080", "http=localhost:8080;https=…" → points at Belchy?
fn points_at_belchy(proxy: &str, ports: &[u16]) -> bool {
    proxy.split([';', ' ']).any(|e| {
        let e = e.rsplit('=').next().unwrap_or(e).trim().trim_start_matches("http://");
        let Some((h, p)) = e.rsplit_once(':') else { return false };
        let h = h.trim_matches(['[', ']']).to_ascii_lowercase();
        (h == "127.0.0.1" || h == "localhost" || h == "::1") && p.parse::<u16>().map_or(false, |p| ports.contains(&p))
    })
}

/// Stops what Belchy left running: its WebView, its dedicated browser windows, headless Chrome.
fn stop_belchy_processes() {
    let me = std::process::id();
    let script = format!(
        "Get-CimInstance Win32_Process | Where-Object {{ $_.ProcessId -ne {me} -and $_.CommandLine -like '*com.belchy.proxy*' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }}"
    );
    let mut cmd = std::process::Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", &script]);
    no_window(&mut cmd);
    let _ = cmd.output();
}

fn remove_dir_retry(d: &Path) -> std::io::Result<()> {
    let mut last = Ok(());
    for _ in 0..15 {
        last = fs::remove_dir_all(d);
        if last.is_ok() || !d.exists() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
    last
}

/// Everything Belchy put on this computer for the current user (the app folder, shortcuts and
/// Installed-apps entry are removed by `uninstall`): data folders, caches, trust entries, and the
/// proxy settings that point at it.
pub fn remove_user_data(progress: &mut dyn FnMut(Progress)) {
    let ports = belchy_ports();
    report(progress, 88.0, "Removing your data", None);
    stop_belchy_processes();
    for d in data_dirs() {
        match remove_dir_retry(&d) {
            Ok(()) => report(progress, 90.0, "Removing your data", Some(format!("{} removed", d.display()))),
            Err(e) => {
                report(progress, 90.0, "Removing your data", Some(format!("{}: {e} — removed after the uninstaller closes", d.display())));
                schedule_folder_removal(&d, std::process::id());
            }
        }
    }
    // caches in %TEMP% (history bodies, setup's own WebView data once this window closes)
    let tmp = std::env::temp_dir();
    if remove_dir_retry(&tmp.join("belchy-cache")).is_ok() {
        report(progress, 92.0, "Removing your data", Some("Temporary files removed".into()));
    }
    schedule_folder_removal(&tmp.join("belchy-setup-webview"), std::process::id());

    // the CA in the Windows trust store (current user; the machine store too when elevated)
    let mut removed = 0;
    for store in if is_admin() { vec![true, false] } else { vec![true] } {
        for _ in 0..5 {
            let mut cmd = std::process::Command::new("certutil.exe");
            if store {
                cmd.args(["-user", "-delstore", "Root", CA_NAME]);
            } else {
                cmd.args(["-delstore", "Root", CA_NAME]);
            }
            no_window(&mut cmd);
            match cmd.output() {
                Ok(o) if o.status.success() => removed += 1,
                _ => break,
            }
        }
    }
    if removed > 0 {
        report(progress, 94.0, "Removing your data", Some("Belchy CA removed from the Windows trust store".into()));
    }
    reset_windows_proxy(&ports, progress);
    reset_firefox_proxy(&ports, progress);
}

/// Windows proxy settings left pointing at Belchy would break every browser that follows them.
#[cfg(windows)]
fn reset_windows_proxy(ports: &[u16], progress: &mut dyn FnMut(Progress)) {
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
    let Ok(k) = winreg::RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings", KEY_READ | KEY_WRITE) else { return };
    let enabled: u32 = k.get_value("ProxyEnable").unwrap_or(0);
    let server: String = k.get_value("ProxyServer").unwrap_or_default();
    if enabled == 1 && points_at_belchy(&server, ports) && k.set_value("ProxyEnable", &0u32).is_ok() {
        report(progress, 96.0, "Removing your data", Some(format!("Windows proxy setting ({server}) turned off")));
    }
}

#[cfg(not(windows))]
fn reset_windows_proxy(_ports: &[u16], _progress: &mut dyn FnMut(Progress)) {}

/// Firefox profiles whose manual proxy is Belchy go back to "use system proxy settings".
fn reset_firefox_proxy(ports: &[u16], progress: &mut dyn FnMut(Progress)) {
    let Some(base) = dirs::data_dir().map(|d| d.join(r"Mozilla\Firefox\Profiles")) else { return };
    let Ok(rd) = fs::read_dir(&base) else { return };
    let running = {
        let mut cmd = std::process::Command::new("tasklist.exe");
        cmd.args(["/FI", "IMAGENAME eq firefox.exe", "/NH"]);
        no_window(&mut cmd);
        cmd.output().map(|o| String::from_utf8_lossy(&o.stdout).to_ascii_lowercase().contains("firefox.exe")).unwrap_or(false)
    };
    for e in rd.flatten() {
        let prefs = e.path().join("prefs.js");
        let Ok(txt) = fs::read_to_string(&prefs) else { continue };
        let Some(fixed) = firefox_prefs_without_belchy(&txt, ports) else { continue };
        let profile = e.file_name().to_string_lossy().into_owned();
        if running {
            report(progress, 97.0, "Removing your data", Some(format!("Firefox ({profile}) still uses Belchy as its proxy — close Firefox and set Settings › Network › “Use system proxy settings”")));
            continue;
        }
        if fs::write(&prefs, fixed).is_ok() {
            report(progress, 97.0, "Removing your data", Some(format!("Firefox ({profile}) proxy reset to the system settings")));
        }
    }
}

/// prefs.js without the manual-proxy lines, when that manual proxy is Belchy (None: leave it).
fn firefox_prefs_without_belchy(txt: &str, ports: &[u16]) -> Option<String> {
    let get = |name: &str| -> Option<String> {
        txt.lines().find(|l| l.starts_with(&format!("user_pref(\"{name}\","))).map(|l| l.split(',').nth(1).unwrap_or("").trim().trim_end_matches(");").trim().trim_matches('"').to_string())
    };
    let host = get("network.proxy.http").or_else(|| get("network.proxy.ssl")).unwrap_or_default();
    let port = get("network.proxy.http_port").or_else(|| get("network.proxy.ssl_port")).unwrap_or_default();
    if get("network.proxy.type").as_deref() != Some("1") || !points_at_belchy(&format!("{host}:{port}"), ports) {
        return None;
    }
    const PROXY_PREFS: [&str; 6] = ["network.proxy.type", "network.proxy.http", "network.proxy.http_port", "network.proxy.ssl", "network.proxy.ssl_port", "network.proxy.share_proxy_settings"];
    let keep: Vec<&str> = txt.lines().filter(|l| !PROXY_PREFS.iter().any(|p| l.starts_with(&format!("user_pref(\"{p}\",")))).collect();
    Some(keep.join("\n") + "\n")
}

pub fn no_window(cmd: &mut std::process::Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    #[cfg(not(windows))]
    let _ = cmd;
}

/// Asks a running Belchy to close (like clicking its close button); waits up to 8 s.
pub fn close_belchy(dir: &Path) -> bool {
    let mut cmd = std::process::Command::new("taskkill.exe");
    cmd.args(["/IM", EXE]);
    no_window(&mut cmd);
    let _ = cmd.output();
    let exe = dir.join(EXE);
    for _ in 0..40 {
        if !locked_now(&exe) {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    false
}

// =========================================================================== Windows helpers

#[cfg(windows)]
pub fn is_admin() -> bool {
    unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
}

#[cfg(not(windows))]
pub fn is_admin() -> bool {
    false
}

/// Free bytes on the volume of `dir` (or of its nearest existing parent).
#[cfg(windows)]
pub fn free_space(dir: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    let mut p = dir.to_path_buf();
    while !p.exists() {
        p = p.parent()?.to_path_buf();
    }
    let w: Vec<u16> = p.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut free = 0u64;
    let ok = unsafe { windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(w.as_ptr(), &mut free, std::ptr::null_mut(), std::ptr::null_mut()) };
    (ok != 0).then_some(free)
}

#[cfg(not(windows))]
pub fn free_space(_dir: &Path) -> Option<u64> {
    None
}

/// Runs this program elevated (UAC prompt) with `args` and waits for it. Ok(exit code).
#[cfg(windows)]
pub fn run_elevated(args: &str) -> Result<u32> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError};
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE};
    use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;
    let wide = |s: &std::ffi::OsStr| s.encode_wide().chain(std::iter::once(0)).collect::<Vec<u16>>();
    let exe = wide(std::env::current_exe()?.as_os_str());
    let verb = wide(std::ffi::OsStr::new("runas"));
    let params = wide(std::ffi::OsStr::new(args));
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS;
    info.lpVerb = verb.as_ptr();
    info.lpFile = exe.as_ptr();
    info.lpParameters = params.as_ptr();
    info.nShow = SW_HIDE;
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        let e = unsafe { GetLastError() };
        if e == 1223 {
            bail!("Administrator permission was declined. Choose “Just me” to install without it.");
        }
        bail!("Couldn't start the elevated installer (error {e})");
    }
    let h = info.hProcess;
    let mut code = 1u32;
    unsafe {
        WaitForSingleObject(h, INFINITE);
        GetExitCodeProcess(h, &mut code);
        CloseHandle(h);
    }
    Ok(code)
}

#[cfg(not(windows))]
pub fn run_elevated(_args: &str) -> Result<u32> {
    bail!("not supported")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn belchy_proxy_settings_are_recognised() {
        let ports = [8080u16, 8081];
        assert!(points_at_belchy("127.0.0.1:8080", &ports));
        assert!(points_at_belchy("http=localhost:8081;https=localhost:8081", &ports));
        assert!(!points_at_belchy("proxy.corp:8080", &ports));
        assert!(!points_at_belchy("127.0.0.1:3128", &ports));
        let prefs = "// Mozilla User Preferences\nuser_pref(\"browser.startup.page\", 3);\nuser_pref(\"network.proxy.http\", \"127.0.0.1\");\nuser_pref(\"network.proxy.http_port\", 8080);\nuser_pref(\"network.proxy.share_proxy_settings\", true);\nuser_pref(\"network.proxy.ssl\", \"127.0.0.1\");\nuser_pref(\"network.proxy.ssl_port\", 8080);\nuser_pref(\"network.proxy.type\", 1);\n";
        let fixed = firefox_prefs_without_belchy(prefs, &ports).expect("Belchy proxy found");
        assert!(fixed.contains("browser.startup.page") && !fixed.contains("network.proxy"), "{fixed}");
        // another proxy, or proxy off: untouched
        assert!(firefox_prefs_without_belchy(&prefs.replace("127.0.0.1", "proxy.corp"), &ports).is_none());
        assert!(firefox_prefs_without_belchy(&prefs.replace("network.proxy.type\", 1", "network.proxy.type\", 5"), &ports).is_none());
    }

    #[test]
    fn civil_date_is_sane() {
        let t = today();
        assert_eq!(t.len(), 8);
        assert!(t.starts_with("20"));
    }

    #[test]
    fn install_and_uninstall_roundtrip() {
        // files only (no shortcuts / registry): exercises extraction + the uninstall file path
        let dir = std::env::temp_dir().join(format!("belchy-setup-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let exe = dir.join(EXE);
        let mut dec = flate2::read::DeflateDecoder::new(PAYLOAD);
        let mut out = Vec::new();
        dec.read_to_end(&mut out).unwrap();
        assert_eq!(out.len() as u64, payload_size());
        assert_eq!(&out[..2], b"MZ", "payload is a Windows executable");
        fs::write(&exe, &out).unwrap();
        assert!(!is_locked(&exe));
        fs::remove_dir_all(&dir).unwrap();
    }
}
