//! How this machine reaches a host — so Belchy gets everywhere the browser gets, on networks where
//! that isn't "resolve the name and connect":
//!
//! * **System proxy** (when no Settings › Upstream rule matches): browser policy (Edge / Chrome
//!   `ProxyMode` …), then the Windows proxy settings — automatic detection (WPAD via DHCP / DNS), a
//!   PAC script, or a manual proxy with its bypass list — evaluated by WinHTTP exactly like the OS
//!   does; `HTTPS_PROXY` / `HTTP_PROXY` / `NO_PROXY` elsewhere. Several proxies fail over in order,
//!   then (optionally) direct. A system proxy that is Belchy itself is skipped (no loops).
//! * **DNS fallbacks** (when the normal lookup fails): ask every network adapter's DNS server
//!   directly (a wired network's internal DNS that Windows didn't use — another adapter answered
//!   first, or a failed lookup is cached), with the adapters' DNS suffixes for short names; then the
//!   extra DNS servers / DNS-over-HTTPS URLs from Settings.
//! * **Diagnostics**: `diagnose(url)` reports every step (Settings › Network › Check a URL).

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Settings › Network.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct NetConfig {
    /// follow the browser / Windows proxy settings when no upstream rule matches
    pub system_proxy: bool,
    /// when every system proxy is unreachable, try a direct connection (PAC "…; DIRECT")
    pub direct_fallback: bool,
    /// when the normal DNS lookup fails, ask each network adapter's DNS server directly
    pub adapter_dns: bool,
    /// extra DNS servers, one per line / comma: `10.0.0.53`, `10.0.0.53:5353`, `https://dns.example/dns-query`
    pub fallback_dns: String,
}

impl Default for NetConfig {
    fn default() -> Self {
        Self { system_proxy: true, direct_fallback: true, adapter_dns: true, fallback_dns: String::new() }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Hop {
    Direct,
    /// creds: user + password from a `http://user:pass@proxy` setting (Basic)
    Http { host: String, port: u16, creds: Option<(String, String)> },
    Socks { host: String, port: u16 },
}

impl Hop {
    pub fn label(&self) -> String {
        match self {
            Hop::Direct => "DIRECT".into(),
            Hop::Http { host, port, .. } => format!("PROXY {host}:{port}"),
            Hop::Socks { host, port } => format!("SOCKS {host}:{port}"),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Decision {
    pub hops: Vec<Hop>,
    /// how it was decided ("Windows: automatic detection (WPAD)", "Edge policy: fixed proxy"…)
    pub how: String,
}

/// Where the proxy settings come from and what they say.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SysConfig {
    /// "Windows settings" | "Edge policy" | "Chrome policy" | "environment" | "none"
    pub source: String,
    /// "system" | "direct" | "auto_detect" | "pac_script" | "fixed_servers"
    pub mode: String,
    pub auto_detect: bool,
    pub pac_url: String,
    pub proxy: String,
    pub bypass: String,
}

struct Opts {
    cfg: NetConfig,
    /// Belchy's own listener ports (this and other instances): a system proxy there is a loop
    self_ports: Vec<u16>,
}

fn opts() -> &'static RwLock<Opts> {
    static O: OnceLock<RwLock<Opts>> = OnceLock::new();
    O.get_or_init(|| RwLock::new(Opts { cfg: NetConfig::default(), self_ports: Vec::new() }))
}

type Cache = RwLock<HashMap<(String, bool), (Instant, Decision)>>;

fn cache() -> &'static Cache {
    static C: OnceLock<Cache> = OnceLock::new();
    C.get_or_init(|| RwLock::new(HashMap::new()))
}

const TTL_OK: Duration = Duration::from_secs(300);
const TTL_SHORT: Duration = Duration::from_secs(60);

/// Applies Settings › Network (and Belchy's own ports, for the loop guard). Clears the caches.
pub fn configure(cfg: &NetConfig, self_ports: Vec<u16>) {
    let first = {
        let mut o = opts().write();
        let first = o.self_ports.is_empty();
        o.cfg = cfg.clone();
        o.self_ports = self_ports;
        first
    };
    refresh();
    if first && cfg.system_proxy {
        // find the proxy (WPAD discovery can take seconds) before the first request needs it
        std::thread::spawn(|| {
            let _ = decide("example.com", true);
        });
    }
}

pub fn system_proxy_on() -> bool {
    opts().read().cfg.system_proxy
}

pub fn direct_fallback() -> bool {
    opts().read().cfg.direct_fallback
}

/// Forgets cached decisions and lookups (network changed, Settings › Network › Refresh).
pub fn refresh() {
    cache().write().clear();
    dns_cache().write().clear();
    *config_cache().write() = None;
}

/// The cached decision for `host`, without waiting (None: not decided yet).
pub fn cached(host: &str, tls: bool) -> Option<Decision> {
    let c = cache().read();
    let (at, d) = c.get(&(host.to_ascii_lowercase(), tls))?;
    let ttl = if d.how.contains("failed") { TTL_SHORT } else { TTL_OK };
    (at.elapsed() < ttl).then(|| d.clone())
}

/// How to reach `host` (decided off the async workers; cached).
pub async fn route(host: &str, tls: bool) -> Decision {
    if let Some(d) = cached(host, tls) {
        return d;
    }
    let h = host.to_string();
    let d = tokio::task::spawn_blocking(move || decide(&h, tls)).await.unwrap_or_else(|_| Decision { hops: vec![Hop::Direct], how: "direct".into() });
    cache().write().insert((host.to_ascii_lowercase(), tls), (Instant::now(), d.clone()));
    d
}

// ============================================================================ proxy settings

fn config_cache() -> &'static RwLock<Option<(Instant, SysConfig)>> {
    static C: OnceLock<RwLock<Option<(Instant, SysConfig)>>> = OnceLock::new();
    C.get_or_init(|| RwLock::new(None))
}

/// The proxy settings in force (cached 30 s).
pub fn sys_config() -> SysConfig {
    if let Some((at, c)) = config_cache().read().as_ref() {
        if at.elapsed() < Duration::from_secs(30) {
            return c.clone();
        }
    }
    let c = read_config();
    *config_cache().write() = Some((Instant::now(), c.clone()));
    c
}

/// `BELCHY_PROXY_CONFIG` (JSON, the SysConfig fields) replaces the system settings — for testing,
/// or where they can't be read (a service account).
fn override_config() -> Option<SysConfig> {
    let raw = std::env::var("BELCHY_PROXY_CONFIG").ok()?;
    let mut c: SysConfig = serde_json::from_str(&raw).ok()?;
    if c.source.is_empty() {
        c.source = "BELCHY_PROXY_CONFIG".into();
    }
    if c.mode.is_empty() {
        c.mode = "system".into();
    }
    Some(c)
}

#[cfg(windows)]
fn read_config() -> SysConfig {
    if let Some(c) = override_config() {
        return c;
    }
    if let Some(p) = win::policy() {
        return p;
    }
    match win::ie_config() {
        Some((auto, pac, proxy, bypass)) => SysConfig { source: "Windows settings".into(), mode: "system".into(), auto_detect: auto, pac_url: pac, proxy, bypass },
        None => SysConfig { source: "none".into(), mode: "direct".into(), ..Default::default() },
    }
}

#[cfg(not(windows))]
fn read_config() -> SysConfig {
    if let Some(c) = override_config() {
        return c;
    }
    let get = |k: &str| std::env::var(k).or_else(|_| std::env::var(k.to_ascii_uppercase())).unwrap_or_default();
    let (https, http, all, no) = (get("https_proxy"), get("http_proxy"), get("all_proxy"), get("no_proxy"));
    if https.is_empty() && http.is_empty() && all.is_empty() {
        return SysConfig { source: "none".into(), mode: "direct".into(), ..Default::default() };
    }
    let mut parts = Vec::new();
    if !http.is_empty() {
        parts.push(format!("http={http}"));
    }
    if !https.is_empty() {
        parts.push(format!("https={https}"));
    }
    if !all.is_empty() {
        parts.push(format!("all={all}"));
    }
    SysConfig { source: "environment".into(), mode: "fixed_servers".into(), proxy: parts.join(";"), bypass: no, ..Default::default() }
}

/// A proxy list entry: `host:port`, `http://user:pass@host:port`, `socks5://host:port`, `socks=host:port`.
fn parse_hop(raw: &str) -> Option<Hop> {
    let mut s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let up = s.to_ascii_uppercase();
    if up == "DIRECT" {
        return Some(Hop::Direct);
    }
    let mut socks = false;
    for (pre, is_socks) in [("PROXY ", false), ("HTTPS ", false), ("HTTP ", false), ("SOCKS5 ", true), ("SOCKS4 ", true), ("SOCKS ", true)] {
        if up.starts_with(pre) {
            s = s[pre.len()..].trim();
            socks = is_socks;
            break;
        }
    }
    let low = s.to_ascii_lowercase();
    if let Some(rest) = low.strip_prefix("socks=").map(|_| &s[6..]) {
        s = rest;
        socks = true;
    }
    if let Some(i) = s.find("://") {
        socks = socks || s[..i].to_ascii_lowercase().starts_with("socks");
        s = &s[i + 3..];
    }
    let s = s.trim_end_matches('/');
    let (creds, hostport) = match s.rsplit_once('@') {
        Some((c, hp)) => (Some(c), hp),
        None => (None, s),
    };
    let default_port = if socks { 1080 } else { 80 };
    let (host, port) = if let Some(rest) = hostport.strip_prefix('[') {
        let (h, p) = rest.split_once(']')?;
        (h.to_string(), p.trim_start_matches(':').parse().unwrap_or(default_port))
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => (h.to_string(), p.parse().ok()?),
            _ => (hostport.to_string(), default_port),
        }
    };
    if host.is_empty() {
        return None;
    }
    if socks {
        return Some(Hop::Socks { host, port });
    }
    let dec = |x: &str| x.replace("%40", "@").replace("%3A", ":").replace("%3a", ":").replace("%25", "%");
    let creds = creds.map(|c| match c.split_once(':') {
        Some((u, p)) => (dec(u), dec(p)),
        None => (dec(c), String::new()),
    });
    Some(Hop::Http { host, port, creds })
}

/// The proxies a manual setting gives for a scheme: `p:8080` (all schemes) or
/// `http=p:80;https=p:443;socks=s:1080`.
fn manual_hops(spec: &str, tls: bool) -> Vec<Hop> {
    let entries: Vec<&str> = spec.split([';', ' ']).map(|e| e.trim()).filter(|e| !e.is_empty()).collect();
    let want = if tls { "https=" } else { "http=" };
    let pick = |prefix: &str| entries.iter().filter(|e| e.to_ascii_lowercase().starts_with(prefix)).filter_map(|e| parse_hop(&e[prefix.len()..])).collect::<Vec<_>>();
    let mut v = pick(want);
    if v.is_empty() {
        v = entries.iter().filter(|e| !e.contains('=')).filter_map(|e| parse_hop(e)).collect();
    }
    if v.is_empty() {
        v = pick("all=");
    }
    if v.is_empty() {
        v = entries.iter().filter(|e| e.to_ascii_lowercase().starts_with("socks=")).filter_map(|e| parse_hop(e)).collect();
    }
    v
}

fn glob(pat: &str, s: &str) -> bool {
    let (p, s) = (pat.as_bytes(), s.as_bytes());
    let (mut pi, mut si, mut star, mut mark) = (0, 0, None, 0);
    while si < s.len() {
        if pi < p.len() && (p[pi] == s[si] || p[pi] == b'?') {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            pi += 1;
            mark = si;
        } else if let Some(st) = star {
            pi = st + 1;
            mark += 1;
            si = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Windows ProxyOverride / NO_PROXY: `*.corp.local;10.*;<local>`, `.corp.local`, `corp.local`, `*`.
pub fn bypassed(list: &str, host: &str) -> bool {
    let host = host.trim_matches(['[', ']']).to_ascii_lowercase();
    for raw in list.split([';', ',', ' ']).map(|e| e.trim().to_ascii_lowercase()).filter(|e| !e.is_empty()) {
        if raw == "<local>" {
            if !host.contains('.') && host.parse::<IpAddr>().is_err() {
                return true;
            }
            continue;
        }
        if raw == "*" {
            return true;
        }
        // drop a scheme and a port
        let e = raw.split("://").last().unwrap_or(&raw);
        let e = if e.starts_with('[') { e.split(']').next().unwrap_or(e).trim_start_matches('[') } else { e.rsplit_once(':').filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit())).map(|(h, _)| h).unwrap_or(e) };
        if e.contains('*') || e.contains('?') {
            if glob(e, &host) {
                return true;
            }
        } else if let Some(suffix) = e.strip_prefix('.') {
            if host == suffix || host.ends_with(&format!(".{suffix}")) {
                return true;
            }
        } else if host == e || (cfg!(not(windows)) && e.parse::<IpAddr>().is_err() && host.ends_with(&format!(".{e}"))) {
            // Windows: exact names; NO_PROXY (curl, Go…): the domain and its subdomains
            return true;
        } else if let (Some((net, bits)), Ok(ip)) = (e.split_once('/'), host.parse::<IpAddr>()) {
            if let (Ok(net), Ok(bits)) = (net.parse::<IpAddr>(), bits.parse::<u8>()) {
                if crate::scope::cidr_match(&format!("{net}/{bits}"), &ip.to_string()) == Some(true) {
                    return true;
                }
            }
        }
    }
    false
}

fn is_self(h: &Hop) -> bool {
    let (host, port) = match h {
        Hop::Direct => return false,
        Hop::Http { host, port, .. } | Hop::Socks { host, port } => (host, *port),
    };
    if !opts().read().self_ports.contains(&port) {
        return false;
    }
    let host = host.trim_matches(['[', ']']).to_ascii_lowercase();
    if host == "localhost" || host == "0.0.0.0" || host == "::" {
        return true;
    }
    match host.parse::<IpAddr>() {
        Ok(ip) => ip.is_loopback() || local_ips().contains(&ip),
        Err(_) => std::env::var("COMPUTERNAME").map(|c| c.eq_ignore_ascii_case(&host)).unwrap_or(false),
    }
}

fn local_ips() -> Vec<IpAddr> {
    // the address used for outbound traffic is enough to spot "the proxy is this machine"
    let mut v = Vec::new();
    for probe in ["8.8.8.8:53", "[2001:4860:4860::8888]:53"] {
        if let Ok(s) = std::net::UdpSocket::bind(if probe.starts_with('[') { "[::]:0" } else { "0.0.0.0:0" }) {
            if s.connect(probe).is_ok() {
                if let Ok(a) = s.local_addr() {
                    v.push(a.ip());
                }
            }
        }
    }
    v
}

/// Decides how to reach `host` (blocking: WinHTTP may download / run a PAC script).
pub fn decide(host: &str, tls: bool) -> Decision {
    let direct = |how: String| Decision { hops: vec![Hop::Direct], how };
    if !system_proxy_on() {
        return direct("direct (system proxy settings not followed)".into());
    }
    let host_l = host.trim_matches(['[', ']']).to_ascii_lowercase();
    if host_l == "localhost" || host_l.parse::<IpAddr>().map(|i| i.is_loopback()).unwrap_or(false) {
        return direct("direct (this machine)".into());
    }
    let c = sys_config();
    let finish = |hops: Vec<Hop>, how: String| {
        let all = hops.len();
        let hops: Vec<Hop> = hops.into_iter().filter(|h| !is_self(h)).collect();
        if hops.is_empty() {
            return direct(format!("{how} — skipped: that proxy is Belchy itself"));
        }
        Decision { how: if hops.len() < all { format!("{how} (Belchy's own address skipped)") } else { how }, hops }
    };
    if c.mode == "direct" || c.source == "none" {
        return direct(format!("direct ({})", if c.source == "none" { "no proxy configured" } else { "browser policy: direct" }));
    }
    let src = c.source.clone();
    let url = format!("{}://{}/", if tls { "https" } else { "http" }, if host_l.contains(':') { format!("[{host_l}]") } else { host_l.clone() });
    let mut notes: Vec<String> = Vec::new();
    #[cfg(windows)]
    {
        let auto = c.auto_detect || c.mode == "auto_detect";
        if auto {
            match win::proxy_for_url(&url, None) {
                Ok(Some(list)) => return finish(list.split([';', ' ']).filter_map(parse_hop).collect(), format!("{src}: automatic detection (WPAD)")),
                Ok(None) => return direct(format!("direct ({src}: automatic detection — the PAC script says DIRECT)")),
                Err(e) => notes.push(format!("automatic detection failed ({e})")),
            }
        }
        if !c.pac_url.is_empty() {
            if c.pac_url.to_ascii_lowercase().starts_with("file:") {
                notes.push("PAC scripts from a file:// address are not supported — serve it over http(s) or add an upstream rule".into());
            } else {
                match win::proxy_for_url(&url, Some(&c.pac_url)) {
                    Ok(Some(list)) => return finish(list.split([';', ' ']).filter_map(parse_hop).collect(), format!("{src}: PAC script {}", c.pac_url)),
                    Ok(None) => return direct(format!("direct ({src}: PAC script {} says DIRECT)", c.pac_url)),
                    Err(e) => notes.push(format!("PAC script {} failed ({e})", c.pac_url)),
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = &url;
        if !c.pac_url.is_empty() {
            notes.push("PAC scripts are only evaluated on Windows".into());
        }
    }
    if !c.proxy.is_empty() {
        if bypassed(&c.bypass, &host_l) {
            return direct(format!("direct ({src}: {host_l} is in the bypass list)"));
        }
        let hops = manual_hops(&c.proxy, tls);
        if !hops.is_empty() {
            let how = format!("{src}: manual proxy{}", if notes.is_empty() { String::new() } else { format!(" — {}", notes.join("; ")) });
            return finish(hops, how);
        }
    }
    direct(if notes.is_empty() { format!("direct ({src}: no proxy for this host)") } else { format!("direct — {}", notes.join("; ")) })
}

// ============================================================================ Windows: WinHTTP + policies

#[cfg(windows)]
mod win {
    use super::SysConfig;
    use std::sync::OnceLock;
    use windows_sys::Win32::Foundation::{GetLastError, GlobalFree};
    use windows_sys::Win32::Networking::WinHttp::*;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Reads and frees a WinHTTP-allocated string.
    unsafe fn take(p: windows_sys::core::PWSTR) -> String {
        if p.is_null() {
            return String::new();
        }
        let mut n = 0usize;
        while *p.add(n) != 0 {
            n += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, n));
        GlobalFree(p as _);
        s
    }

    pub fn ie_config() -> Option<(bool, String, String, String)> {
        let mut c: WINHTTP_CURRENT_USER_IE_PROXY_CONFIG = unsafe { std::mem::zeroed() };
        if unsafe { WinHttpGetIEProxyConfigForCurrentUser(&mut c) } == 0 {
            return None;
        }
        unsafe { Some((c.fAutoDetect != 0, take(c.lpszAutoConfigUrl), take(c.lpszProxy), take(c.lpszProxyBypass))) }
    }

    fn session() -> usize {
        static S: OnceLock<usize> = OnceLock::new();
        *S.get_or_init(|| unsafe {
            let agent = wide("Belchy");
            let h = WinHttpOpen(agent.as_ptr(), WINHTTP_ACCESS_TYPE_NO_PROXY, std::ptr::null(), std::ptr::null(), 0);
            if !h.is_null() {
                WinHttpSetTimeouts(h, 5000, 5000, 8000, 8000);
            }
            h as usize
        })
    }

    fn err_text(code: u32) -> String {
        match code {
            12180 => "no WPAD server found on this network".into(),
            12167 => "the PAC script could not be downloaded".into(),
            12166 => "the PAC script has an error".into(),
            12178 => "the PAC script returned no proxy".into(),
            12005 => "invalid PAC address".into(),
            12002 => "timed out".into(),
            c => format!("WinHTTP error {c}"),
        }
    }

    /// The PAC decision for `url`: auto-detect (WPAD) when `pac` is None. Ok(None) = DIRECT.
    pub fn proxy_for_url(url: &str, pac: Option<&str>) -> Result<Option<String>, String> {
        let h = session();
        if h == 0 {
            return Err("WinHTTP unavailable".into());
        }
        let wurl = wide(url);
        let wpac = pac.map(wide);
        let mut o: WINHTTP_AUTOPROXY_OPTIONS = unsafe { std::mem::zeroed() };
        match &wpac {
            Some(p) => {
                o.dwFlags = WINHTTP_AUTOPROXY_CONFIG_URL;
                o.lpszAutoConfigUrl = p.as_ptr();
            }
            None => {
                o.dwFlags = WINHTTP_AUTOPROXY_AUTO_DETECT;
                o.dwAutoDetectFlags = WINHTTP_AUTO_DETECT_TYPE_DHCP | WINHTTP_AUTO_DETECT_TYPE_DNS_A;
            }
        }
        o.fAutoLogonIfChallenged = 1;
        let mut info: WINHTTP_PROXY_INFO = unsafe { std::mem::zeroed() };
        let ok = unsafe { WinHttpGetProxyForUrl(h as _, wurl.as_ptr(), &mut o, &mut info) };
        if ok == 0 {
            return Err(err_text(unsafe { GetLastError() }));
        }
        let proxy = unsafe { take(info.lpszProxy) };
        let _ = unsafe { take(info.lpszProxyBypass) };
        Ok((info.dwAccessType == WINHTTP_ACCESS_TYPE_NAMED_PROXY && !proxy.trim().is_empty()).then_some(proxy))
    }

    /// Edge / Chrome proxy policy (HKLM before HKCU, Edge before Chrome).
    pub fn policy() -> Option<SysConfig> {
        use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
        use winreg::RegKey;
        for (root, rname) in [(HKEY_LOCAL_MACHINE, "machine"), (HKEY_CURRENT_USER, "user")] {
            for (path, name) in [("SOFTWARE\\Policies\\Microsoft\\Edge", "Edge"), ("SOFTWARE\\Policies\\Google\\Chrome", "Chrome")] {
                let Ok(k) = RegKey::predef(root).open_subkey(path) else { continue };
                let get = |v: &str| k.get_value::<String, _>(v).unwrap_or_default();
                let (mut mode, mut pac, mut server, mut bypass) = (get("ProxyMode"), get("ProxyPacUrl"), get("ProxyServer"), get("ProxyBypassList"));
                let settings = get("ProxySettings");
                if mode.is_empty() && !settings.is_empty() {
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&settings) {
                        let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
                        mode = s("ProxyMode");
                        pac = s("ProxyPacUrl");
                        server = s("ProxyServer");
                        bypass = s("ProxyBypassList");
                    }
                }
                if mode.is_empty() || mode == "system" {
                    continue;
                }
                let source = format!("{name} policy ({rname})");
                return Some(match mode.as_str() {
                    "direct" => SysConfig { source, mode, ..Default::default() },
                    "auto_detect" => SysConfig { source, mode, auto_detect: true, ..Default::default() },
                    "pac_script" => SysConfig { source, mode, pac_url: pac, ..Default::default() },
                    _ => SysConfig { source, mode: "fixed_servers".into(), proxy: server, bypass, ..Default::default() },
                });
            }
        }
        None
    }

    /// DNS servers of every adapter (static and DHCP) and the DNS suffixes, from the registry.
    pub fn adapter_dns() -> (Vec<String>, Vec<String>) {
        use winreg::enums::HKEY_LOCAL_MACHINE;
        use winreg::RegKey;
        let (mut servers, mut suffixes) = (Vec::<String>::new(), Vec::<String>::new());
        let hk = RegKey::predef(HKEY_LOCAL_MACHINE);
        for base in ["SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", "SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters"] {
            let Ok(params) = hk.open_subkey(base) else { continue };
            let mut keys = vec![params];
            if let Ok(ifs) = hk.open_subkey(format!("{base}\\Interfaces")) {
                for name in ifs.enum_keys().flatten() {
                    if let Ok(k) = ifs.open_subkey(&name) {
                        keys.push(k);
                    }
                }
            }
            for k in keys {
                for v in ["NameServer", "DhcpNameServer"] {
                    let s: String = k.get_value(v).unwrap_or_default();
                    for x in s.split([',', ' ']).map(|x| x.trim()).filter(|x| !x.is_empty()) {
                        if !servers.iter().any(|y| y == x) {
                            servers.push(x.to_string());
                        }
                    }
                }
                for v in ["Domain", "DhcpDomain", "SearchList"] {
                    let s: String = k.get_value(v).unwrap_or_default();
                    for x in s.split([',', ' ']).map(|x| x.trim().trim_matches('.')).filter(|x| !x.is_empty()) {
                        if !suffixes.iter().any(|y| y == x) {
                            suffixes.push(x.to_string());
                        }
                    }
                }
            }
        }
        (servers, suffixes)
    }
}

// ============================================================================ DNS fallbacks

fn dns_cache() -> &'static RwLock<HashMap<String, (Instant, Vec<IpAddr>)>> {
    static C: OnceLock<RwLock<HashMap<String, (Instant, Vec<IpAddr>)>>> = OnceLock::new();
    C.get_or_init(|| RwLock::new(HashMap::new()))
}

/// io errors from a failed name lookup (not from a failed connection).
pub fn is_dns_error(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(11001 | 11002 | 11004)) || {
        let m = e.to_string().to_ascii_lowercase();
        m.contains("failed to lookup address") || m.contains("no such host") || m.contains("name or service not known") || m.contains("nodename nor servname")
    }
}

/// DNS servers of the network adapters (and their search suffixes).
pub fn adapter_servers() -> (Vec<String>, Vec<String>) {
    #[cfg(windows)]
    {
        win::adapter_dns()
    }
    #[cfg(not(windows))]
    {
        let mut servers = Vec::new();
        let mut suffixes = Vec::new();
        for f in ["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"] {
            for l in std::fs::read_to_string(f).unwrap_or_default().lines() {
                let mut w = l.split_whitespace();
                match w.next() {
                    Some("nameserver") => {
                        if let Some(s) = w.next() {
                            if !s.starts_with("127.") && !servers.iter().any(|x: &String| x == s) {
                                servers.push(s.to_string());
                            }
                        }
                    }
                    Some("search") | Some("domain") => suffixes.extend(w.map(String::from)),
                    _ => {}
                }
            }
        }
        (servers, suffixes)
    }
}

fn dns_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut q = id.to_be_bytes().to_vec();
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        let l = &label.as_bytes()[..label.len().min(63)];
        q.push(l.len() as u8);
        q.extend_from_slice(l);
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&[0, 1]);
    q
}

fn skip_name(b: &[u8], mut p: usize) -> Option<usize> {
    loop {
        let l = *b.get(p)? as usize;
        if l == 0 {
            return Some(p + 1);
        }
        if l & 0xC0 == 0xC0 {
            return Some(p + 2);
        }
        p += 1 + l;
    }
}

/// A and AAAA records of a DNS reply (CNAME chains are followed by the server).
pub fn parse_answers(b: &[u8]) -> Vec<IpAddr> {
    let mut out = Vec::new();
    if b.len() < 12 || b[3] & 0x0F != 0 {
        return out;
    }
    let qd = u16::from_be_bytes([b[4], b[5]]) as usize;
    let an = u16::from_be_bytes([b[6], b[7]]) as usize;
    let mut p = 12;
    for _ in 0..qd {
        let Some(e) = skip_name(b, p) else { return out };
        p = e + 4;
    }
    for _ in 0..an {
        let Some(e) = skip_name(b, p) else { break };
        if e + 10 > b.len() {
            break;
        }
        let ty = u16::from_be_bytes([b[e], b[e + 1]]);
        let len = u16::from_be_bytes([b[e + 8], b[e + 9]]) as usize;
        let d = e + 10;
        if d + len > b.len() {
            break;
        }
        match (ty, len) {
            (1, 4) => out.push(IpAddr::V4(Ipv4Addr::new(b[d], b[d + 1], b[d + 2], b[d + 3]))),
            (28, 16) => {
                let mut x = [0u8; 16];
                x.copy_from_slice(&b[d..d + 16]);
                out.push(IpAddr::V6(Ipv6Addr::from(x)));
            }
            _ => {}
        }
        p = d + len;
    }
    out
}

fn server_addr(s: &str) -> Option<SocketAddr> {
    let s = s.trim();
    if let Ok(a) = s.parse::<SocketAddr>() {
        return Some(a);
    }
    let ip: IpAddr = s.trim_matches(['[', ']']).split('%').next()?.parse().ok()?;
    if ip.is_unspecified() {
        return None;
    }
    Some(SocketAddr::new(ip, 53))
}

/// A and AAAA from one DNS server over UDP.
pub async fn udp_lookup(server: SocketAddr, name: &str, wait: Duration) -> Result<Vec<IpAddr>, String> {
    let bind = if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let sock = tokio::net::UdpSocket::bind(bind).await.map_err(|e| e.to_string())?;
    sock.connect(server).await.map_err(|e| e.to_string())?;
    let base = (crate::engine::now_ms() as u16).wrapping_mul(31);
    for (i, t) in [1u16, 28].iter().enumerate() {
        sock.send(&dns_query(base.wrapping_add(i as u16), name, *t)).await.map_err(|e| e.to_string())?;
    }
    let mut ips = Vec::new();
    let mut got = 0;
    let deadline = Instant::now() + wait;
    let mut buf = [0u8; 2048];
    while got < 2 {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match tokio::time::timeout(left, sock.recv(&mut buf)).await {
            Ok(Ok(n)) if n >= 12 => {
                let id = u16::from_be_bytes([buf[0], buf[1]]);
                if id == base || id == base.wrapping_add(1) {
                    got += 1;
                    for ip in parse_answers(&buf[..n]) {
                        if !ips.contains(&ip) {
                            ips.push(ip);
                        }
                    }
                }
            }
            Ok(Err(e)) => return if ips.is_empty() { Err(e.to_string()) } else { Ok(ips) },
            _ => break,
        }
    }
    if got == 0 {
        return Err("no answer".into());
    }
    Ok(ips)
}

tokio::task_local! {
    static IN_DOH: bool;
}

/// A and AAAA from a DNS-over-HTTPS server (JSON API: Cloudflare, Google, NextDNS…).
pub async fn doh_lookup(url: &str, name: &str) -> Result<Vec<IpAddr>, String> {
    if IN_DOH.try_with(|v| *v).unwrap_or(false) {
        return Err("skipped (resolving the DNS-over-HTTPS server itself)".into());
    }
    let mut ips = Vec::new();
    for ty in ["A", "AAAA"] {
        let full = format!("{url}{}name={name}&type={ty}", if url.contains('?') { "&" } else { "?" });
        let (t, path) = crate::http::parse_absolute(&full).ok_or("bad DNS-over-HTTPS URL")?;
        let host_hdr = if (t.tls && t.port == 443) || (!t.tls && t.port == 80) { t.host.clone() } else { format!("{}:{}", t.host, t.port) };
        let req = format!("GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nAccept: application/dns-json\r\nConnection: close\r\n\r\n");
        let fut = async move { crate::client::send(&t, req.as_bytes(), Duration::from_secs(8)).await };
        let ex = IN_DOH.scope(true, fut).await.map_err(|e| format!("{e:#}"))?;
        let bs = crate::http::split_head(&ex.response).min(ex.response.len());
        let head = crate::http::Head::parse(&ex.response[..bs]);
        let (body, _) = crate::http::decode_body(&head, &ex.response[bs..]);
        if ex.status != 200 {
            return Err(format!("HTTP {}", ex.status));
        }
        let v: Value = serde_json::from_slice(&body).map_err(|_| "not a DNS JSON answer".to_string())?;
        for a in v["Answer"].as_array().into_iter().flatten() {
            if let Some(ip) = a["data"].as_str().and_then(|d| d.parse::<IpAddr>().ok()) {
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
        }
    }
    Ok(ips)
}

/// Every fallback step for one name: (method, server, result).
async fn fallback_steps(host: &str) -> Vec<(String, String, Result<Vec<IpAddr>, String>)> {
    let (cfg_adapter, extra) = {
        let o = opts().read();
        (o.cfg.adapter_dns, o.cfg.fallback_dns.clone())
    };
    let mut names = vec![host.trim_end_matches('.').to_string()];
    let (servers, suffixes) = if cfg_adapter { adapter_servers() } else { (Vec::new(), Vec::new()) };
    if !host.contains('.') {
        names.extend(suffixes.iter().map(|s| format!("{host}.{s}")));
    }
    let mut steps = Vec::new();
    // every adapter's DNS server, in parallel
    let mut tasks = Vec::new();
    for s in &servers {
        let Some(addr) = server_addr(s) else { continue };
        for n in &names {
            let (n, s) = (n.clone(), s.clone());
            tasks.push(tokio::spawn(async move { ("adapter DNS".to_string(), format!("{s} ({n})"), udp_lookup(addr, &n, Duration::from_millis(2500)).await) }));
        }
    }
    for t in tasks {
        if let Ok(r) = t.await {
            steps.push(r);
        }
    }
    if steps.iter().any(|(_, _, r)| r.as_ref().map_or(false, |v| !v.is_empty())) {
        return steps;
    }
    for e in extra.split(['\n', ',']).map(|x| x.trim()).filter(|x| !x.is_empty()) {
        if e.starts_with("https://") || e.starts_with("http://") {
            steps.push(("DNS-over-HTTPS".into(), e.to_string(), doh_lookup(e, &names[0]).await));
        } else if let Some(addr) = server_addr(e) {
            steps.push(("extra DNS".into(), e.to_string(), udp_lookup(addr, &names[0], Duration::from_millis(3000)).await));
        } else {
            steps.push(("extra DNS".into(), e.to_string(), Err("not an address or https:// URL".into())));
        }
        if steps.last().map_or(false, |(_, _, r)| r.as_ref().map_or(false, |v| !v.is_empty())) {
            break;
        }
    }
    steps
}

/// `resolve_fallback` as a type-erased future: the connection code calls it, and a
/// DNS-over-HTTPS lookup opens a connection itself (this breaks the type cycle).
pub fn resolve_fallback_boxed(host: String) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, String>> + Send>> {
    Box::pin(async move { resolve_fallback(&host).await })
}

/// Addresses for `host` from the fallbacks, or a description of what was tried.
pub async fn resolve_fallback(host: &str) -> Result<Vec<IpAddr>, String> {
    let key = host.to_ascii_lowercase();
    if let Some((at, ips)) = dns_cache().read().get(&key) {
        if at.elapsed() < Duration::from_secs(120) && !ips.is_empty() {
            return Ok(ips.clone());
        }
    }
    let steps = fallback_steps(host).await;
    let mut ips: Vec<IpAddr> = Vec::new();
    for (_, _, r) in &steps {
        if let Ok(v) = r {
            for ip in v {
                if !ips.contains(ip) {
                    ips.push(*ip);
                }
            }
        }
    }
    if !ips.is_empty() {
        // IPv4 first: the usual route on corporate networks
        ips.sort_by_key(|ip| ip.is_ipv6());
        dns_cache().write().insert(key, (Instant::now(), ips.clone()));
        return Ok(ips);
    }
    let tried: Vec<String> = steps.iter().map(|(m, s, r)| format!("{m} {s}: {}", match r { Ok(_) => "no such name".to_string(), Err(e) => e.clone() })).collect();
    Err(if tried.is_empty() { "no other DNS servers to ask (Settings › Network)".into() } else { format!("also tried {}", tried.join("; ")) })
}

// ============================================================================ diagnostics

/// Every step Belchy takes to reach `url` (Settings › Network › Check a URL).
pub async fn diagnose(url: &str) -> Value {
    let url = url.trim();
    let full = if url.contains("://") { url.to_string() } else { format!("https://{url}") };
    let Some((t, _)) = crate::http::parse_absolute(&full) else { return json!({ "error": "Enter a URL or host name" }) };
    cache().write().remove(&(t.host.to_ascii_lowercase(), t.tls));
    dns_cache().write().remove(&t.host.to_ascii_lowercase());
    *config_cache().write() = None;
    let cfg = sys_config();
    let rule = crate::upstream::explicit_rule(&t.host).map(|r| format!("{:?} {}:{} (hosts: {})", r.kind, r.proxy_host, r.proxy_port, if r.hosts.is_empty() { "all" } else { &r.hosts }));
    let decision = route(&t.host, t.tls).await;
    let over = crate::invisible::resolve(&t.host, t.port).await.map(|a| a.iter().map(|x| x.ip().to_string()).collect::<Vec<_>>());
    let system = match tokio::time::timeout(Duration::from_secs(8), tokio::net::lookup_host((t.host.as_str(), t.port))).await {
        Ok(Ok(a)) => {
            let v: Vec<String> = a.map(|x| x.ip().to_string()).collect::<std::collections::BTreeSet<_>>().into_iter().collect();
            json!({ "ok": true, "ips": v })
        }
        Ok(Err(e)) => json!({ "ok": false, "error": e.to_string() }),
        Err(_) => json!({ "ok": false, "error": "timed out" }),
    };
    let steps: Vec<Value> = if t.host.parse::<IpAddr>().is_ok() {
        Vec::new()
    } else {
        fallback_steps(&t.host)
            .await
            .into_iter()
            .map(|(m, s, r)| match r {
                Ok(v) => json!({ "method": m, "server": s, "ok": !v.is_empty(), "ips": v.iter().map(|x| x.to_string()).collect::<Vec<_>>(), "error": if v.is_empty() { "no such name" } else { "" } }),
                Err(e) => json!({ "method": m, "server": s, "ok": false, "ips": [], "error": e }),
            })
            .collect()
    };
    let t0 = Instant::now();
    let connect = match crate::upstream::dial(&t.host, t.port, Duration::from_secs(15)).await {
        Ok(_) => json!({ "ok": true, "ms": t0.elapsed().as_millis() as u64 }),
        Err(e) => json!({ "ok": false, "ms": t0.elapsed().as_millis() as u64, "error": format!("{e:#}") }),
    };
    let (servers, suffixes) = adapter_servers();
    json!({
        "host": t.host, "port": t.port, "tls": t.tls,
        "config": cfg,
        "rule": rule,
        "decision": { "hops": decision.hops.iter().map(|h| h.label()).collect::<Vec<_>>(), "how": decision.how },
        "override": over,
        "dns": { "system": system, "fallbacks": steps, "adapter_servers": servers, "suffixes": suffixes },
        "connect": connect,
        "settings": opts().read().cfg.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_strings_and_bypass() {
        assert_eq!(parse_hop("proxy.corp:8080"), Some(Hop::Http { host: "proxy.corp".into(), port: 8080, creds: None }));
        assert_eq!(parse_hop("PROXY 10.0.0.1:3128"), Some(Hop::Http { host: "10.0.0.1".into(), port: 3128, creds: None }));
        assert_eq!(parse_hop("DIRECT"), Some(Hop::Direct));
        assert_eq!(parse_hop("socks=s.corp:1080"), Some(Hop::Socks { host: "s.corp".into(), port: 1080 }));
        assert_eq!(parse_hop("socks5://s.corp"), Some(Hop::Socks { host: "s.corp".into(), port: 1080 }));
        assert_eq!(parse_hop("http://u:p%40ss@proxy:80/"), Some(Hop::Http { host: "proxy".into(), port: 80, creds: Some(("u".into(), "p@ss".into())) }));
        assert_eq!(manual_hops("http=a:80;https=b:443", true), vec![Hop::Http { host: "b".into(), port: 443, creds: None }]);
        assert_eq!(manual_hops("http=a:80;https=b:443", false), vec![Hop::Http { host: "a".into(), port: 80, creds: None }]);
        assert_eq!(manual_hops("p:8080", true), vec![Hop::Http { host: "p".into(), port: 8080, creds: None }]);
        assert_eq!(manual_hops("socks=s:1080", true), vec![Hop::Socks { host: "s".into(), port: 1080 }]);
        let list = "*.corp.local;10.*;<local>;intranet.example:8080;.svc.test";
        assert!(bypassed(list, "app.corp.local") && bypassed(list, "10.1.2.3") && bypassed(list, "fileserver") && bypassed(list, "intranet.example") && bypassed(list, "a.svc.test"));
        assert!(!bypassed(list, "corp.local.evil.com") && !bypassed(list, "pre-efactura.servicii.transfond.ro") && !bypassed(list, "110.1.1.1"));
        assert!(bypassed("10.0.0.0/8", "10.9.9.9") && !bypassed("10.0.0.0/8", "11.0.0.1"));
    }

    #[test]
    fn self_proxy_is_skipped() {
        configure(&NetConfig::default(), vec![8080]);
        assert!(is_self(&Hop::Http { host: "127.0.0.1".into(), port: 8080, creds: None }));
        assert!(is_self(&Hop::Http { host: "localhost".into(), port: 8080, creds: None }));
        assert!(!is_self(&Hop::Http { host: "127.0.0.1".into(), port: 3128, creds: None }));
        assert!(!is_self(&Hop::Http { host: "proxy.corp".into(), port: 8080, creds: None }));
        assert!(!is_self(&Hop::Direct));
    }

    #[test]
    fn dns_wire_format() {
        let q = dns_query(0x1234, "app.corp.local", 1);
        assert_eq!(&q[..2], &[0x12, 0x34]);
        assert_eq!(&q[12..], b"\x03app\x04corp\x05local\x00\x00\x01\x00\x01");
        // a reply: the question, a CNAME, an A and an AAAA (compressed names)
        let mut r = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 3, 0, 0, 0, 0];
        r.extend_from_slice(&q[12..]);
        r.extend_from_slice(&[0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 0x10]);
        r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 20, 30, 40]);
        r.extend_from_slice(&[0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
        r.extend_from_slice(&"fd00::1".parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!(parse_answers(&r), vec!["10.20.30.40".parse::<IpAddr>().unwrap(), "fd00::1".parse().unwrap()]);
        let mut nx = r.clone();
        nx[3] = 0x83; // NXDOMAIN
        assert!(parse_answers(&nx).is_empty());
        assert!(is_dns_error(&std::io::Error::from_raw_os_error(11001)));
        assert!(!is_dns_error(&std::io::Error::from(std::io::ErrorKind::ConnectionRefused)));
    }

    #[tokio::test]
    async fn udp_lookup_against_a_local_server() {
        // a tiny DNS server: answers app.lab.test with 10.1.2.3, everything else NXDOMAIN
        let srv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = srv.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = [0u8; 512];
            loop {
                let Ok((n, from)) = srv.recv_from(&mut b).await else { break };
                let q = &b[..n];
                let qtype = u16::from_be_bytes([q[n - 4], q[n - 3]]);
                let known = q[12..].starts_with(b"\x03app\x03lab\x04test\x00");
                let mut r = q[..2].to_vec();
                r.extend_from_slice(&[0x81, if known { 0x80 } else { 0x83 }, 0, 1, 0, if known && qtype == 1 { 1 } else { 0 }, 0, 0, 0, 0]);
                r.extend_from_slice(&q[12..]);
                if known && qtype == 1 {
                    r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 1, 2, 3]);
                }
                let _ = srv.send_to(&r, from).await;
            }
        });
        assert_eq!(udp_lookup(addr, "app.lab.test", Duration::from_secs(2)).await.unwrap(), vec!["10.1.2.3".parse::<IpAddr>().unwrap()]);
        assert!(udp_lookup(addr, "nope.lab.test", Duration::from_secs(2)).await.unwrap().is_empty());
        // the configured extra server is used when the adapters know nothing
        configure(&NetConfig { adapter_dns: false, fallback_dns: addr.to_string(), ..Default::default() }, vec![8080]);
        assert_eq!(resolve_fallback("app.lab.test").await.unwrap(), vec!["10.1.2.3".parse::<IpAddr>().unwrap()]);
        let e = resolve_fallback("nope.lab.test").await.unwrap_err();
        assert!(e.contains("extra DNS") && e.contains("no such name"), "{e}");
        configure(&NetConfig::default(), vec![8080]);
    }
}
