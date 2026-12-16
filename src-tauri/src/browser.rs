//! "Open Browser": launches a browser with a dedicated profile routed through Belchy.
//! Chromium-family browsers are preferred; Firefox (e.g. Firefox ESR on Kali) is the fallback.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::trust::{self, CaFiles};

fn existing(paths: Vec<PathBuf>) -> Option<PathBuf> {
    paths.into_iter().find(|p| p.is_file())
}

fn program_dirs() -> Vec<PathBuf> {
    ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"]
        .iter()
        .filter_map(|k| std::env::var_os(k).map(PathBuf::from))
        .collect()
}

fn chromium_candidates() -> Vec<(&'static str, PathBuf)> {
    let mut v: Vec<(&'static str, PathBuf)> = Vec::new();
    if cfg!(windows) {
        let roots = program_dirs();
        for (name, rel) in [
            ("Chrome", r"Google\Chrome\Application\chrome.exe"),
            ("Edge", r"Microsoft\Edge\Application\msedge.exe"),
            ("Brave", r"BraveSoftware\Brave-Browser\Application\brave.exe"),
        ] {
            if let Some(p) = existing(roots.iter().map(|r| r.join(rel)).collect()) {
                v.push((name, p));
            }
        }
    } else if cfg!(target_os = "macos") {
        for (name, p) in [
            ("Chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
            ("Edge", "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
            ("Brave", "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"),
        ] {
            v.push((name, PathBuf::from(p)));
        }
    } else {
        for (name, bin) in [
            ("Chromium", "chromium"),
            ("Chromium", "chromium-browser"),
            ("Chrome", "google-chrome"),
            ("Chrome", "google-chrome-stable"),
            ("Brave", "brave-browser"),
            ("Edge", "microsoft-edge"),
        ] {
            if let Some(p) = trust::which(bin) {
                v.push((name, p));
            }
        }
    }
    v.into_iter().filter(|(_, p)| p.is_file()).collect()
}

/// The first Chrome / Edge / Chromium found (headless screenshots).
pub fn chromium_path() -> Option<PathBuf> {
    chromium_candidates().into_iter().next().map(|(_, p)| p)
}

fn firefox_candidates() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if cfg!(windows) {
        for r in program_dirs() {
            v.push(r.join(r"Mozilla Firefox\firefox.exe"));
        }
    } else if cfg!(target_os = "macos") {
        v.push(PathBuf::from("/Applications/Firefox.app/Contents/MacOS/firefox"));
    } else {
        for bin in ["firefox-esr", "firefox"] {
            if let Some(p) = trust::which(bin) {
                v.push(p);
            }
        }
    }
    v.into_iter().filter(|p| p.is_file()).collect()
}

fn firefox_prefs(host: &str, port: u16) -> String {
    let prefs: Vec<(&str, String)> = vec![
        ("network.proxy.type", "1".into()),
        ("network.proxy.http", format!("\"{host}\"")),
        ("network.proxy.http_port", port.to_string()),
        ("network.proxy.ssl", format!("\"{host}\"")),
        ("network.proxy.ssl_port", port.to_string()),
        ("network.proxy.share_proxy_settings", "true".into()),
        ("network.proxy.no_proxies_on", "\"\"".into()),
        ("network.proxy.allow_hijacking_localhost", "true".into()),
        // trust OS roots too (Windows/macOS), quieter first run, less background noise in history
        ("security.enterprise_roots.enabled", "true".into()),
        ("browser.shell.checkDefaultBrowser", "false".into()),
        ("browser.aboutwelcome.enabled", "false".into()),
        ("browser.startup.homepage_override.mstone", "\"ignore\"".into()),
        ("datareporting.policy.dataSubmissionEnabled", "false".into()),
        ("toolkit.telemetry.reportingpolicy.firstRun", "false".into()),
        ("network.captive-portal-service.enabled", "false".into()),
        ("network.connectivity-service.enabled", "false".into()),
        ("browser.safebrowsing.malware.enabled", "false".into()),
        ("browser.safebrowsing.phishing.enabled", "false".into()),
        ("extensions.pocket.enabled", "false".into()),
        ("app.normandy.enabled", "false".into()),
    ];
    prefs.iter().map(|(k, v)| format!("user_pref(\"{k}\", {v});\n")).collect()
}

fn launch_firefox(path: &Path, host: &str, port: u16, data_dir: &Path, ca: &CaFiles, landing: &str) -> Result<String, String> {
    let profile = data_dir.join("firefox-profile");
    std::fs::create_dir_all(&profile).map_err(|e| e.to_string())?;
    std::fs::write(profile.join("user.js"), firefox_prefs(host, port)).map_err(|e| e.to_string())?;

    #[allow(unused_mut)]
    let mut note = String::new();
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        // Trust the Belchy CA inside this dedicated profile's own NSS database.
        match trust::which("certutil") {
            Some(cu) => {
                if let Err(e) = trust::imp::nss_add(&cu, &profile, &ca.der) {
                    note = format!("\nCould not add the CA to the profile: {e}");
                }
            }
            None => note = "\nInstall libnss3-tools (sudo apt install libnss3-tools) so Belchy can trust its CA in this profile automatically.".into(),
        }
    }
    let _ = ca;

    Command::new(path)
        .arg("--no-remote")
        .arg("--profile")
        .arg(&profile)
        .arg(landing)
        .spawn()
        .map_err(|e| format!("could not start Firefox: {e}"))?;
    Ok(format!("Firefox launched with a dedicated profile through Belchy{note}"))
}

/// Starts a browser routed through the proxy. Returns a human-readable status message.
pub fn launch(host: &str, port: u16, data_dir: &Path, ca: &CaFiles, url: &str) -> Result<String, String> {
    let landing = if url.trim().is_empty() { "http://belchy/" } else { url.trim() };
    if let Some((name, path)) = chromium_candidates().into_iter().next() {
        let mut cmd = Command::new(&path);
        cmd.arg(format!("--proxy-server=http://{host}:{port}"))
            .arg("--proxy-bypass-list=<-loopback>")
            .arg(format!("--user-data-dir={}", data_dir.join("browser-profile").display()))
            .arg("--ignore-certificate-errors")
            .arg("--no-first-run")
            .arg("--no-default-browser-check");
        if trust::is_root() {
            // Chromium refuses to run as root (common on Kali) without these
            cmd.arg("--no-sandbox").arg("--test-type");
        }
        cmd.arg(landing).spawn().map_err(|e| format!("could not start {name}: {e}"))?;
        return Ok(format!("{name} launched with a dedicated profile through Belchy"));
    }
    if let Some(path) = firefox_candidates().into_iter().next() {
        return launch_firefox(&path, host, port, data_dir, ca, landing);
    }
    Err(if cfg!(windows) {
        "No Chrome, Edge, Brave or Firefox installation found".into()
    } else {
        "No Chromium, Chrome, Brave or Firefox found. On Kali: sudo apt install chromium".into()
    })
}
