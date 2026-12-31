//! Shared application state: history, settings, CA, proxy lifecycle.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager};
use tokio::sync::{mpsc, oneshot};

use crate::ca::{self, CertAuthority};
use crate::http::{self, Target};
use crate::intercept::Intercept;
use crate::intruder::Intruder;
use crate::project::{self, Op, ProjectInfo};

const SETTINGS_FILE: &str = "settings.json";

/// "YYYY-MM-DD HH:MM" (UTC) for a unix-ms time, without a date library.
pub fn chrono_like(ms: u64) -> String {
    let secs = (ms / 1000) as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", rem / 3600, (rem % 3600) / 60)
}

/// Belchy's listener ports (this and the other running instances): a "system proxy" there is a loop.
fn self_ports(data_dir: &std::path::Path, own: u16) -> Vec<u16> {
    let mut v = vec![own];
    v.extend(crate::instances::others(data_dir).into_iter().map(|i| i.port));
    v
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub listen_host: String,
    pub listen_port: u16,
    pub scope: Vec<String>,
    pub intercept_in_scope_only: bool,
    pub timeout_secs: u64,
    /// MongoDB server used for projects
    pub mongo_uri: String,
    /// Match & Replace rules for proxied traffic (stored in the project, like the scope)
    pub match_replace: Vec<crate::rewrite::MatchRule>,
    /// talk HTTP/2 to servers that support it
    pub http2_upstream: bool,
    /// let browsers talk HTTP/2 to the proxy on HTTPS sites (ALPN h2)
    pub http2_browser: bool,
    /// run passive YAML checks on proxied traffic
    pub passive_checks: bool,
    /// ...only for in-scope hosts
    pub checks_in_scope_only: bool,
    /// live audit: auto-scan each new in-scope request with the active checks as you browse
    pub live_audit: bool,
    /// passive JavaScript recon: mine in-scope HTML/JS for endpoints and secrets as you browse
    pub js_recon: bool,
    /// spot 2FA enrolments (otpauth URIs / QR codes) in proxied responses → offer to save to the vault
    pub vault_detect: bool,
    /// per-host rate limit for automated tools (Intruder, Fuzzer, Checks, Macros, Access-Control)
    pub throttle: crate::throttle::ThrottleConfig,
    /// upstream proxy chaining rules (first enabled match wins)
    pub upstream: Vec<crate::upstream::UpstreamRule>,
    /// Windows sign-in (Kerberos / NTLM) for intranet sites (first enabled match wins)
    pub windows_auth: Vec<crate::winauth::WinAuthRule>,
    /// who may use Belchy's own listeners (allowlist, proxy password)
    pub listener_guard: crate::guard::GuardConfig,
    /// TLS client certificates presented to matching hosts (mutual TLS)
    pub client_certs: Vec<crate::upstream::ClientCertRule>,
    /// Chrome TLS (JA3 / JA4) + HTTP/2 fingerprint for every upstream connection
    pub impersonate: crate::impersonate::ImpConfig,
    /// pause macros / session refresh when a CAPTCHA or bot challenge appears and ask you to solve it
    pub captcha_pause: bool,
    /// temporary projects keep an encrypted crash-recovery journal on disk
    pub temp_journal: bool,
    /// invisible proxying: listeners for redirected (proxy-unaware) clients + DNS responder
    pub invisible: crate::invisible::InvisibleConfig,
    /// how hosts are reached when no upstream rule matches: system proxy settings, DNS fallbacks
    pub network: crate::sysnet::NetConfig,
    /// desktop notifications + tray icon (global — never part of a proxy profile)
    pub notifications: crate::notify::NotifyConfig,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            listen_host: "127.0.0.1".into(),
            listen_port: 8080,
            scope: Vec::new(),
            intercept_in_scope_only: true,
            timeout_secs: 30,
            mongo_uri: crate::project::DEFAULT_URI.into(),
            match_replace: Vec::new(),
            http2_upstream: false,
            http2_browser: true,
            passive_checks: true,
            checks_in_scope_only: true,
            live_audit: false,
            js_recon: true,
            vault_detect: true,
            throttle: crate::throttle::ThrottleConfig::default(),
            upstream: Vec::new(),
            windows_auth: Vec::new(),
            listener_guard: crate::guard::GuardConfig::default(),
            client_certs: Vec::new(),
            impersonate: crate::impersonate::ImpConfig::default(),
            captcha_pause: true,
            temp_journal: true,
            invisible: crate::invisible::InvisibleConfig::default(),
            network: Default::default(),
            notifications: Default::default(),
        }
    }
}

/// Handle returned by `add_entry`; updates through it are ignored once the
/// project has been switched (ids can repeat across projects).
#[derive(Clone, Copy)]
pub struct EntryRef {
    pub id: u64,
    epoch: u64,
}

/// What a temporary project holds that closing would lose.
#[derive(Clone, Debug, Serialize)]
pub struct UnsavedWork {
    pub requests: usize,
    pub issues: usize,
    /// project data besides history (kv keys: "repeater", "intruder", …)
    pub parts: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct ProxyStatus {
    pub listening: bool,
    pub addr: String,
    pub error: Option<String>,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum EntryState {
    Pending,
    Intercepted,
    Done,
    Error,
    Dropped,
}

pub struct Entry {
    pub id: u64,
    pub time_ms: u64,
    pub target: Target,
    pub request: Vec<u8>,
    pub response: Option<Vec<u8>>,
    pub status: Option<u16>,
    pub duration_ms: Option<u64>,
    pub state: EntryState,
    pub error: Option<String>,
    pub edited: bool,
    pub highlight: Option<String>,
    pub comment: String,
    /// Live Assistant commentary note for this endpoint (empty = none)
    pub ai_note: String,
    /// bodies moved to the on-disk cache (`request` / `response` are empty meanwhile)
    pub(crate) spill: Option<crate::bodystore::Spilled>,
    /// what the History table needs from the bodies, kept while they are on disk
    pub(crate) meta: Option<BodyMeta>,
    /// bumped by every update, so a background spill never overwrites a newer edit
    pub(crate) ver: u64,
}

/// The parts of a summary that come from the bodies.
#[derive(Clone, Debug)]
pub struct BodyMeta {
    method: String,
    path: String,
    query: String,
    length: Option<usize>,
    mime: String,
    req_type: String,
    body_params: Vec<String>,
}

/// What the request body is ("json", "form", "multipart", "xml", "text", other subtype, "" = none)
/// and its parameter names (bodies up to 512 KB; a multipart request is typed even when larger).
fn request_body_info(raw: &[u8]) -> (String, Vec<String>) {
    let bs = http::split_head(raw);
    if raw.len() <= bs {
        return (String::new(), Vec::new());
    }
    let head = http::Head::parse(&raw[..bs]);
    let ct = head.get("content-type").unwrap_or("").to_ascii_lowercase();
    let mime = ct.split(';').next().unwrap_or("").trim();
    let kind = if mime.contains("json") {
        "json"
    } else if mime == "application/x-www-form-urlencoded" {
        "form"
    } else if mime.starts_with("multipart/") {
        "multipart"
    } else if mime.contains("xml") {
        "xml"
    } else if mime.starts_with("text/") {
        "text"
    } else {
        mime.rsplit('/').next().unwrap_or("")
    };
    let names = if raw.len() - bs <= 512 * 1024 { crate::coverage::body_params(raw).into_iter().map(|p| p.name).collect() } else { Vec::new() };
    (kind.to_string(), names)
}

/// History bodies stay in RAM for the newest entries; older ones go to the disk cache.
const HOT_ENTRIES: usize = 300;
const HOT_BYTES: usize = 64 * 1024 * 1024;
/// at most this many entries are compressed per pass (bounds the memory a pass copies)
const SPILL_BATCH: usize = 1000;

#[derive(Clone, Serialize)]
pub struct Summary {
    pub id: u64,
    pub time_ms: u64,
    pub method: String,
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub query: String,
    pub status: Option<u16>,
    pub length: Option<usize>,
    pub mime: String,
    pub ext: String,
    pub duration_ms: Option<u64>,
    pub state: EntryState,
    pub error: Option<String>,
    pub edited: bool,
    pub highlight: Option<String>,
    pub comment: String,
    /// Live Assistant commentary note for this endpoint (empty = none)
    pub ai_note: String,
    /// Request body kind: "json" | "form" | "multipart" | "xml" | "text" | other subtype | "" (no body)
    pub req_type: String,
    /// Names of the request body's parameters (JSON top-level keys, form fields, multipart parts)
    pub body_params: Vec<String>,
}

impl Summary {
    pub fn full_path(&self) -> String {
        if self.query.is_empty() {
            self.path.clone()
        } else {
            format!("{}?{}", self.path, self.query)
        }
    }
}

impl Entry {
    /// A history entry for a request that was just sent (or imported).
    pub fn new(id: u64, time_ms: u64, target: Target, request: Vec<u8>) -> Self {
        Entry {
            id,
            time_ms,
            target,
            request,
            response: None,
            status: None,
            duration_ms: None,
            state: EntryState::Pending,
            error: None,
            edited: false,
            highlight: None,
            comment: String::new(),
            ai_note: String::new(),
            spill: None,
            meta: None,
            ver: 0,
        }
    }

    /// Method, path and query of the request (also while its bodies are on disk).
    pub fn request_line(&self) -> (String, String, String) {
        match (&self.spill, &self.meta) {
            (Some(_), Some(m)) => (m.method.clone(), m.path.clone(), m.query.clone()),
            _ => http::request_line_parts(&self.request),
        }
    }

    fn body_meta(&self) -> BodyMeta {
        let (method, path, query) = http::request_line_parts(&self.request);
        let (req_type, body_params) = request_body_info(&self.request);
        BodyMeta {
            method,
            path,
            query,
            length: self.response.as_ref().map(|r| r.len()),
            mime: self.response.as_deref().map(http::mime_of).unwrap_or_default(),
            req_type,
            body_params,
        }
    }

    fn body_bytes(&self) -> usize {
        self.request.len() + self.response.as_ref().map_or(0, |r| r.len())
    }

    /// A copy with the bodies read back from the disk cache.
    fn hydrated(&self) -> Entry {
        let (request, response) = match self.spill.as_ref().map(crate::bodystore::get) {
            Some(Ok(b)) => b,
            _ => (Vec::new(), None),
        };
        Entry {
            id: self.id,
            time_ms: self.time_ms,
            target: self.target.clone(),
            request,
            response,
            status: self.status,
            duration_ms: self.duration_ms,
            state: self.state,
            error: self.error.clone(),
            edited: self.edited,
            highlight: self.highlight.clone(),
            comment: self.comment.clone(),
            ai_note: self.ai_note.clone(),
            spill: None,
            meta: None,
            ver: self.ver,
        }
    }

    /// Brings spilled bodies back into memory (before an update).
    fn unspill(&mut self) {
        if let Some(sp) = self.spill.take() {
            if let Ok((rq, rs)) = crate::bodystore::get(&sp) {
                self.request = rq;
                self.response = rs;
            }
            self.meta = None;
        }
    }

    pub fn summary(&self) -> Summary {
        let m = match (&self.spill, &self.meta) {
            (Some(_), Some(m)) => m.clone(),
            _ => self.body_meta(),
        };
        let BodyMeta { method, path, query, length, mime, req_type, body_params } = m;
        Summary {
            id: self.id,
            time_ms: self.time_ms,
            ext: http::extension(&path),
            method,
            tls: self.target.tls,
            host: self.target.host.clone(),
            port: self.target.port,
            path,
            query,
            status: self.status,
            length,
            mime,
            duration_ms: self.duration_ms,
            state: self.state,
            error: self.error.clone(),
            edited: self.edited,
            highlight: self.highlight.clone(),
            comment: self.comment.clone(),
            ai_note: self.ai_note.clone(),
            req_type,
            body_params,
        }
    }
}

#[derive(Clone, Serialize)]
struct TlsError {
    host: String,
    error: String,
}

pub struct Engine {
    pub app: AppHandle,
    pub data_dir: PathBuf,
    pub intercept: Intercept,
    pub intruder: Intruder,
    pub macros: crate::macros::Macros,
    pub checks: Arc<crate::checks::Checks>,
    pub extensions: crate::extensions::Extensions,
    pub authz: Arc<crate::authz::Authz>,
    pub authmatrix: Arc<crate::authmatrix::Matrix>,
    pub coverage: crate::coverage::Coverage,
    /// which project the trash belongs to ("db:<name>" / "temp-<pid>-<ms>")
    pub(crate) project_tag: RwLock<String>,
    /// the temporary project's crash-recovery journal (None: saved project / journal off)
    journal: Mutex<Option<PathBuf>>,
    /// another Belchy window was already running when this one started
    pub secondary: bool,
    started_ms: u64,
    pub oob: Arc<crate::oob::Oob>,
    pub organizer: crate::organizer::Organizer,
    pub js_recon: crate::jsrecon::JsRecon,
    pub wordlists: crate::wordlists::Wordlists,
    pub bypasser: crate::bypass::Bypasser,
    pub ratelimit: Arc<crate::ratelimit::RateLimiter>,
    pub nuclei: Arc<crate::nuclei::Nuclei>,
    pub vault: Arc<crate::vault::Vault>,
    pub live_audit: crate::liveaudit::LiveAudit,
    pub live_notes: crate::livenotes::LiveNotes,
    pub assistant: crate::assistant::Assistant,
    /// AI usage, budget and answer cache of the project
    pub ai_usage: crate::aiuse::AiUsage,
    /// AI privacy gate: rules, the preview prompts and their log
    pub ai_gate: crate::aigate::Gate,
    /// passive IDOR detection across the test accounts' traffic
    pub idor: Arc<crate::idorwatch::IdorWatch>,
    /// single-parameter AI autopilot runs
    pub autopilot: Arc<crate::autopilot::Autopilot>,
    /// AI scan: the model plans OWASP-style tests per in-scope endpoint, Autopilot runs them
    pub ai_scan: Arc<crate::aiscan::AiScan>,
    /// Scanning › web estate discovery runs
    pub estate: Arc<crate::estate::Estate>,
    /// Scanning › URL extraction runs
    pub urlx: Arc<crate::urlx::Urlx>,
    /// closing the main window: the user chose to close (or there is nothing to lose)
    close_allowed: AtomicBool,
    /// a "save before closing?" prompt was sent to the page: when, and whether the page showed it
    close_prompt: Mutex<Option<(Instant, bool)>>,
    ca: RwLock<Arc<CertAuthority>>,
    history: RwLock<Vec<Entry>>,
    next_id: AtomicU64,
    settings: RwLock<Settings>,
    status: RwLock<ProxyStatus>,
    proxy_task: Mutex<Option<tauri::async_runtime::JoinHandle<()>>>,
    events: mpsc::UnboundedSender<Summary>,
    events_rx: Mutex<Option<mpsc::UnboundedReceiver<Summary>>>,
    // ---- project
    project: RwLock<ProjectInfo>,
    /// queue of the active project's database writer (None for temporary projects)
    persist: Mutex<Option<mpsc::UnboundedSender<Op>>>,
    /// bumped on every project switch, invalidates in-flight EntryRefs
    epoch: AtomicU64,
    /// project key/value store (scope, Repeater tabs, Intruder config — JSON strings)
    kv: Mutex<HashMap<String, String>>,
    /// scope from settings.json, used by temporary projects
    global_scope: Mutex<Vec<String>>,
    /// Match & Replace rules from settings.json, used by temporary projects
    global_rules: Mutex<Vec<crate::rewrite::MatchRule>>,
    proxy_started: AtomicBool,
    last_db_error: Mutex<Option<Instant>>,
    /// when something last happened in this project (ms), and up to where its numbers are saved
    activity: AtomicU64,
    stats_at: AtomicU64,
    mongo: tokio::sync::Mutex<Option<(String, mongodb::Client)>>,
}

impl Engine {
    pub fn new(app: AppHandle, data_dir: PathBuf) -> anyhow::Result<Arc<Self>> {
        let ca = CertAuthority::load_or_create(&data_dir)?;
        let mut settings: Settings = std::fs::read_to_string(data_dir.join(SETTINGS_FILE))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        // another project window is running: this one listens on its own free port (kept in
        // memory only — settings.json keeps the main window's port)
        let others = crate::instances::others(&data_dir);
        let secondary = !others.is_empty();
        if secondary {
            let taken: Vec<u16> = others.iter().map(|i| i.port).collect();
            settings.listen_port = crate::instances::free_port(&settings.listen_host, settings.listen_port, &taken);
        }
        crate::throttle::configure(settings.throttle);
        crate::impersonate::apply(&settings.impersonate);
        crate::captcha::set_pause_macros(settings.captcha_pause);
        crate::captcha::init(app.clone());
        crate::scripts::init(app.clone());
        crate::winauth::init(app.clone());
        crate::winauth::configure(&settings.windows_auth);
        crate::guard::init(app.clone());
        crate::guard::configure(&settings.listener_guard);
        for p in crate::upstream::configure(&data_dir, &settings.upstream, &settings.client_certs) {
            eprintln!("client certificate skipped: {p}");
        }
        crate::sysnet::configure(&settings.network, self_ports(&data_dir, settings.listen_port));
        let (tx, rx) = mpsc::unbounded_channel();
        let checks = Arc::new(crate::checks::Checks::new(&data_dir));
        let wordlists = crate::wordlists::Wordlists::new(&data_dir);
        let extensions = crate::extensions::Extensions::new(&data_dir);
        let app_for_oob = app.clone();
        let oob = Arc::new(crate::oob::Oob::new());
        let assistant = crate::assistant::Assistant::new(&data_dir);
        let nuclei = Arc::new(crate::nuclei::Nuclei::new(&data_dir));
        let vault = crate::vault::Vault::new(&data_dir);
        let eng = Arc::new(Self {
            app,
            data_dir,
            intercept: Intercept::new(),
            intruder: Intruder::new(),
            macros: crate::macros::Macros::new(),
            checks,
            extensions,
            authz: Arc::new(crate::authz::Authz::new()),
            authmatrix: Arc::new(crate::authmatrix::Matrix::new()),
            coverage: crate::coverage::Coverage::new(),
            project_tag: RwLock::new(String::new()),
            journal: Mutex::new(None),
            secondary,
            started_ms: now_ms(),
            oob: oob.clone(),
            organizer: crate::organizer::Organizer::new(),
            js_recon: crate::jsrecon::JsRecon::new(),
            wordlists,
            bypasser: crate::bypass::Bypasser::new(),
            ratelimit: Arc::new(crate::ratelimit::RateLimiter::new()),
            nuclei,
            vault,
            live_audit: crate::liveaudit::LiveAudit::new(),
            live_notes: crate::livenotes::LiveNotes::new(),
            ai_usage: crate::aiuse::AiUsage::new(),
            ai_gate: crate::aigate::Gate::default(),
            idor: Arc::new(crate::idorwatch::IdorWatch::new()),
            autopilot: Arc::new(crate::autopilot::Autopilot::new()),
            ai_scan: Arc::new(crate::aiscan::AiScan::new()),
            estate: Arc::new(crate::estate::Estate::new()),
            urlx: Arc::new(crate::urlx::Urlx::new()),
            close_allowed: AtomicBool::new(false),
            close_prompt: Mutex::new(None),
            assistant,
            ca: RwLock::new(Arc::new(ca)),
            history: RwLock::new(Vec::new()),
            next_id: AtomicU64::new(1),
            global_scope: Mutex::new(settings.scope.clone()),
            global_rules: Mutex::new(settings.match_replace.clone()),
            settings: RwLock::new(settings),
            status: RwLock::new(ProxyStatus::default()),
            proxy_task: Mutex::new(None),
            events: tx,
            events_rx: Mutex::new(Some(rx)),
            project: RwLock::new(ProjectInfo { kind: "none".into(), ..Default::default() }),
            persist: Mutex::new(None),
            epoch: AtomicU64::new(0),
            kv: Mutex::new(HashMap::new()),
            proxy_started: AtomicBool::new(false),
            last_db_error: Mutex::new(None),
            activity: AtomicU64::new(0),
            stats_at: AtomicU64::new(0),
            mongo: tokio::sync::Mutex::new(None),
        });
        oob.attach(app_for_oob, eng.checks.clone());
        Ok(eng)
    }

    /// The proxy listener starts once a project has been chosen (see `switch_project`).
    pub fn start(self: &Arc<Self>) {
        // protected builds can read the bundled defaults only once activated (now)
        self.checks.seed_defaults();
        self.wordlists.seed();
        self.spawn_emitter();
        crate::jobs::spawn_emitter(self.app.clone());
        self.spawn_live_audit();
        self.spawn_spiller();
        crate::livenotes::spawn(self.clone());
        crate::aiscan::spawn(self.clone());
        crate::notify::init(&self.app);
        crate::tray::sync(&self.app);
    }

    /// Keeps history bodies out of RAM: every 2 s, older finished entries go to the disk cache
    /// (in a loop while a big project's backlog is being worked through). A saved project's numbers
    /// for the welcome screen are written along the way.
    fn spawn_spiller(self: &Arc<Self>) {
        let eng = Arc::downgrade(self);
        tauri::async_runtime::spawn(async move {
            for tick in 0u64.. {
                tokio::time::sleep(Duration::from_secs(2)).await;
                if tick % 3 == 0 {
                    let Some(e) = eng.upgrade() else { return };
                    let _ = tauri::async_runtime::spawn_blocking(move || e.persist_stats()).await;
                }
                loop {
                    let Some(e) = eng.upgrade() else { return };
                    let n = tauri::async_runtime::spawn_blocking(move || e.spill_pass()).await.unwrap_or(0);
                    if n < SPILL_BATCH {
                        break;
                    }
                }
            }
        });
    }

    /// Drains the live-audit queue in small batches and scans them with the active checks,
    /// throttling itself when several scans are already running so it never runs away.
    fn spawn_live_audit(self: &Arc<Self>) {
        let eng = self.clone();
        tauri::async_runtime::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(1500)).await;
                if !eng.settings().live_audit || eng.checks.active_scans() >= 3 {
                    continue;
                }
                let items = eng.live_audit.drain(12);
                if items.is_empty() {
                    continue;
                }
                let scan_items: Vec<crate::checks::ScanItem> = items.into_iter().map(|(target, request)| crate::checks::ScanItem { target, request }).collect();
                let _ = eng.checks.start_scan(eng.app.clone(), eng.timeout(), scan_items, None, Some(eng.oob.clone()), true);
            }
        });
    }

    /// Stops one job from the list through its tool's own stop.
    pub fn job_stop(&self, key: &str) {
        let Some(j) = crate::jobs::list().into_iter().find(|j| j.key == key && matches!(j.state.as_str(), "running" | "paused")) else { return };
        let n: u64 = j.id.parse().unwrap_or(0);
        match j.kind.as_str() {
            "intruder" | "fuzzer" => self.intruder.stop(n),
            "scan" => self.checks.stop_scan(n),
            "nuclei" => self.nuclei.cancel(),
            "bypass" => self.bypasser.cancel(),
            "ratelimit" => self.ratelimit.cancel(),
            "authmatrix" => self.authmatrix.stop(),
            "autopilot" => self.autopilot.stop(n),
            "aiscan" => self.ai_scan.stop(self, n),
            "assistant" => self.assistant.stop(n),
            "estate" => self.estate.stop(&j.id),
            "urlx" => self.urlx.stop(&j.id),
            "macro" => self.macros.stop(n),
            "jsfetch" | "jsprobe" => self.js_recon.stop(),
            "cases" => crate::testcases::stop(n),
            _ => crate::runctl::cancel(n),
        }
        // last: this also releases a paused run, which must already see its stop
        crate::jobs::mark_stopping(key);
    }

    /// Stops everything, including what is waiting to start (AI scan queue, live-audit queue).
    pub fn jobs_stop_all(&self) {
        let keys = crate::jobs::active_keys();
        if keys.iter().any(|k| k.starts_with("aiscan:")) {
            self.ai_scan.stop_all(self);
        }
        self.live_audit.reset();
        for k in keys {
            self.job_stop(&k);
        }
    }

    /// Batches history updates so heavy traffic doesn't flood the UI.
    fn spawn_emitter(&self) {
        let Some(mut rx) = self.events_rx.lock().take() else { return };
        let app = self.app.clone();
        tauri::async_runtime::spawn(async move {
            while let Some(first) = rx.recv().await {
                let mut batch = vec![first];
                tokio::time::sleep(Duration::from_millis(80)).await;
                while let Ok(s) = rx.try_recv() {
                    batch.push(s);
                    if batch.len() >= 5000 {
                        break;
                    }
                }
                let mut seen = HashSet::new();
                let mut out: Vec<Summary> = batch.into_iter().rev().filter(|s| seen.insert(s.id)).collect();
                out.reverse();
                let _ = app.emit("history:batch", &out);
            }
        });
    }

    // ---- settings --------------------------------------------------------

    pub fn settings(&self) -> Settings {
        self.settings.read().clone()
    }

    /// Saves settings. The scope belongs to the project when one is open in MongoDB;
    /// everything else (listener, timeout, MongoDB URI) is stored in settings.json.
    pub fn set_settings(self: &Arc<Self>, mut s: Settings) -> anyhow::Result<()> {
        crate::winauth::seal_passwords(&mut s.windows_auth);
        crate::guard::seal(&mut s.listener_guard, &self.settings.read().listener_guard);
        let (restart, invisible_changed) = {
            let cur = self.settings.read();
            (self.proxy_started.load(Ordering::SeqCst) && (cur.listen_host != s.listen_host || cur.listen_port != s.listen_port), cur.invisible != s.invisible)
        };
        crate::rewrite::validate(&s.match_replace).map_err(|e| anyhow::anyhow!(e))?;
        if self.project.read().kind == "mongo" {
            self.kv_set("scope".into(), serde_json::to_string(&s.scope)?);
            self.kv_set("match_replace".into(), serde_json::to_string(&s.match_replace)?);
        } else {
            *self.global_scope.lock() = s.scope.clone();
            *self.global_rules.lock() = s.match_replace.clone();
        }
        let mut file = s.clone();
        file.scope = self.global_scope.lock().clone();
        file.match_replace = self.global_rules.lock().clone();
        self.keep_main_listener(&mut file);
        std::fs::write(self.data_dir.join(SETTINGS_FILE), serde_json::to_string_pretty(&file)?)?;
        crate::throttle::configure(s.throttle);
        if crate::impersonate::apply(&s.impersonate) {
            crate::client::clear_pool();
        }
        crate::captcha::set_pause_macros(s.captcha_pause);
        let problems = crate::upstream::configure(&self.data_dir, &s.upstream, &s.client_certs);
        crate::sysnet::configure(&s.network, self_ports(&self.data_dir, s.listen_port));
        crate::client::clear_pool();
        crate::winauth::configure(&s.windows_auth);
        crate::guard::configure(&s.listener_guard);
        if !problems.is_empty() {
            let _ = self.app.emit("upstream:problems", problems);
        }
        let invisible = s.invisible.clone();
        *self.settings.write() = s;
        if restart {
            self.restart_proxy();
        }
        if invisible_changed && self.proxy_started.load(Ordering::SeqCst) {
            crate::invisible::apply(self, invisible);
        }
        // tray on/off, "(modified)" profile marker
        crate::tray::sync(&self.app);
        Ok(())
    }

    /// A secondary project window never writes its own listener (or invisible-proxy listeners)
    /// into settings.json: those belong to the main window.
    fn keep_main_listener(&self, file: &mut Settings) {
        if !self.secondary {
            return;
        }
        if let Some(disk) = std::fs::read_to_string(self.data_dir.join(SETTINGS_FILE)).ok().and_then(|s| serde_json::from_str::<Settings>(&s).ok()) {
            file.listen_host = disk.listen_host;
            file.listen_port = disk.listen_port;
            file.invisible = disk.invisible;
        }
    }

    /// Updates this window's entry in the instance registry (port + open project).
    pub fn publish_instance(&self) {
        let s = self.settings();
        let p = self.project();
        crate::instances::publish(
            &self.data_dir,
            &crate::instances::Instance { pid: std::process::id(), host: s.listen_host, port: s.listen_port, project: p.name, kind: p.kind, uri: p.uri, db: p.db, started_ms: self.started_ms },
        );
    }

    fn save_settings_file(&self) {
        let mut file = self.settings();
        file.scope = self.global_scope.lock().clone();
        file.match_replace = self.global_rules.lock().clone();
        self.keep_main_listener(&mut file);
        if let Ok(json) = serde_json::to_string_pretty(&file) {
            let _ = std::fs::write(self.data_dir.join(SETTINGS_FILE), json);
        }
    }

    pub fn timeout(&self) -> Duration {
        Duration::from_secs(self.settings.read().timeout_secs.clamp(1, 3600))
    }

    pub fn in_scope(&self, host: &str) -> bool {
        crate::scope::in_scope(&self.settings.read().scope, host)
    }

    pub fn should_intercept(&self, t: &Target) -> bool {
        if !self.intercept.enabled() {
            return false;
        }
        let only_scope = self.settings.read().intercept_in_scope_only;
        !only_scope || self.in_scope(&t.host)
    }

    /// Does this request stop in Intercept? (intercept on, in scope, and the project's rules)
    pub fn stops_request(self: &Arc<Self>, t: &Target, request: &[u8]) -> bool {
        if !self.should_intercept(t) {
            return false;
        }
        let rules = self.intercept.rules();
        if rules.idle() {
            return true;
        }
        let stop = rules.stop_request(&crate::stoprules::Msg::new(t, request, None, self.in_scope(&t.host)));
        self.after_rules(&rules, stop, t, request, None);
        stop
    }

    /// The same for a response; `held`: its request stopped here.
    pub fn stops_response(self: &Arc<Self>, t: &Target, request: &[u8], response: &[u8], held: bool) -> bool {
        if !self.should_intercept(t) {
            return false;
        }
        let (rules, all) = (self.intercept.rules(), self.intercept.responses());
        if rules.idle() {
            return all;
        }
        let stop = rules.stop_response(&crate::stoprules::Msg::new(t, request, Some(response), self.in_scope(&t.host)), all, held);
        self.after_rules(&rules, stop, t, request, Some(response));
        stop
    }

    fn after_rules(self: &Arc<Self>, rules: &crate::stoprules::Compiled, stop: bool, t: &Target, request: &[u8], response: Option<&[u8]>) {
        Intercept::tell_counts(&self.app, self);
        // you browse on until it happens: say so when Belchy is in the background
        if stop && rules.only() && !crate::floatbar::is_open(&self.app) {
            let (method, path, _) = http::request_line_parts(request);
            let what = match response {
                Some(r) => format!("The {} answer to {method} {}{path}", http::status_of(r), t.host),
                None => format!("{method} {}{path}", t.host),
            };
            crate::notify::push(&self.app, "intercept", "Intercept stopped what you were waiting for", format!("{what} is waiting for you."));
        }
    }

    /// Held messages the current rules would let pass.
    pub fn held_unmatched(&self) -> Vec<u64> {
        let rules = self.intercept.rules();
        if rules.idle() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for (iid, entry, kind, t, raw) in self.intercept.held() {
            let scoped = self.in_scope(&t.host);
            let keep = if kind == crate::intercept::Kind::Request {
                rules.wants(&crate::stoprules::Msg::new(&t, &raw, None, scoped))
            } else {
                let req = self.with_entry(entry, |e| e.request.clone()).unwrap_or_default();
                rules.wants(&crate::stoprules::Msg::new(&t, &req, Some(&raw), scoped))
            };
            if !keep {
                out.push(iid);
            }
        }
        out
    }

    /// How often a rule would have matched the newest `limit` messages in History:
    /// (matches, looked at, the newest matches).
    pub fn try_stop_rule(&self, f: &crate::stoprules::Filter, limit: usize) -> (usize, usize, Vec<(u64, String)>) {
        let scoped_only = self.settings.read().intercept_in_scope_only;
        let ids: Vec<u64> = {
            let h = self.history.read();
            let scope = &self.settings.read().scope;
            h.iter().rev().filter(|e| !scoped_only || crate::scope::in_scope(scope, &e.target.host)).take(limit).map(|e| e.id).collect()
        };
        let (mut n, mut seen, mut last) = (0, 0, Vec::new());
        for id in ids {
            let hit = self.with_entry(id, |e| {
                let m = crate::stoprules::Msg::new(&e.target, &e.request, if f.response { e.response.as_deref() } else { None }, self.in_scope(&e.target.host));
                f.is_match(&m).then(|| {
                    let (method, path, _) = http::request_line_parts(&e.request);
                    format!("{method} {path}")
                })
            });
            let Some(hit) = hit else { continue };
            seen += 1;
            if let Some(label) = hit {
                n += 1;
                if last.len() < 3 {
                    last.push((id, label));
                }
            }
        }
        (n, seen, last)
    }

    /// Requests addressed to Belchy itself (cert download page, or loops back to the listener).
    pub fn is_internal(&self, t: &Target, direct: bool) -> bool {
        let h = t.host.to_ascii_lowercase();
        if crate::proxy::INTERNAL_HOSTS.contains(&h.as_str()) {
            return true;
        }
        let s = self.settings.read();
        direct
            && t.port == s.listen_port
            && (h == "127.0.0.1" || h == "localhost" || h == "::1" || h == "0.0.0.0" || h == s.listen_host.to_ascii_lowercase())
    }

    // ---- CA --------------------------------------------------------------

    pub fn ca(&self) -> Arc<CertAuthority> {
        self.ca.read().clone()
    }

    pub fn regenerate_ca(&self) -> anyhow::Result<()> {
        let ca = CertAuthority::create(&self.data_dir)?;
        *self.ca.write() = Arc::new(ca);
        Ok(())
    }

    /// CA certificate files (DER + PEM) rewritten to match the active CA, plus its fingerprints.
    pub fn ca_files(&self) -> crate::trust::CaFiles {
        let ca = self.ca();
        let der = self.data_dir.join(ca::DER_FILE);
        let pem = self.data_dir.join(ca::CERT_FILE);
        let _ = std::fs::write(&der, &ca.cert_der);
        let _ = std::fs::write(&pem, &ca.cert_pem);
        crate::trust::CaFiles {
            der,
            pem,
            pem_text: ca.cert_pem.clone(),
            fingerprint: ca.fingerprint(),
            sha1: ca.sha1_hex(),
        }
    }

    pub fn report_tls_error(&self, host: &str, error: &str) {
        let _ = self.app.emit(
            "proxy:tls-error",
            TlsError {
                host: host.to_string(),
                error: error.to_string(),
            },
        );
    }

    // ---- proxy lifecycle -------------------------------------------------

    pub fn status(&self) -> ProxyStatus {
        self.status.read().clone()
    }

    fn set_status(&self, s: ProxyStatus) {
        *self.status.write() = s.clone();
        let _ = self.app.emit("proxy:status", s);
    }

    pub fn restart_proxy(self: &Arc<Self>) {
        if let Some(h) = self.proxy_task.lock().take() {
            h.abort();
        }
        let s = self.settings();
        let me = self.clone();
        let handle = tauri::async_runtime::spawn(async move {
            let addr = format!("{}:{}", s.listen_host, s.listen_port);
            let mut last_err = String::new();
            // the previous listener is released asynchronously after abort(), so retry briefly
            for _ in 0..20 {
                match tokio::net::TcpListener::bind((s.listen_host.as_str(), s.listen_port)).await {
                    Ok(listener) => {
                        me.set_status(ProxyStatus {
                            listening: true,
                            addr: addr.clone(),
                            error: None,
                        });
                        me.publish_instance();
                        me.window_title(); // the port is part of it
                        crate::proxy::accept_loop(listener, me.clone()).await;
                        return;
                    }
                    Err(e) => {
                        last_err = e.to_string();
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
            me.set_status(ProxyStatus {
                listening: false,
                addr,
                error: Some(last_err),
            });
        });
        *self.proxy_task.lock() = Some(handle);
    }

    // ---- history ---------------------------------------------------------

    pub fn add_entry(&self, target: Target, request: Vec<u8>) -> EntryRef {
        let epoch = self.epoch.load(Ordering::SeqCst);
        let (id, summary) = {
            let mut h = self.history.write();
            let id = self.next_id.fetch_add(1, Ordering::SeqCst);
            let e = Entry::new(id, now_ms(), target, request);
            let s = e.summary();
            h.push(e);
            (id, s)
        };
        let _ = self.events.send(summary);
        self.persist(Op::Upsert(id));
        EntryRef { id, epoch }
    }

    /// Updates an entry created by the proxy, unless the project changed since.
    pub fn update_ref(&self, r: EntryRef, f: impl FnOnce(&mut Entry)) {
        if r.epoch == self.epoch.load(Ordering::SeqCst) {
            self.update_entry(r.id, f);
        }
    }

    pub fn update_entry(&self, id: u64, f: impl FnOnce(&mut Entry)) {
        let summary = {
            let mut h = self.history.write();
            match h.binary_search_by_key(&id, |e| e.id) {
                Ok(i) => {
                    h[i].unspill();
                    f(&mut h[i]);
                    h[i].ver += 1;
                    h[i].summary()
                }
                Err(_) => return,
            }
        };
        let _ = self.events.send(summary);
        self.persist(Op::Upsert(id));
    }

    /// Runs `f` on an entry with its bodies (read back from the disk cache when needed).
    /// The issue at one address with its raw exchange, from the issue itself or from History.
    pub fn issue_raw(&self, id: u64) -> Option<(crate::checks::Issue, Vec<u8>, Option<Vec<u8>>)> {
        let (issue, _, kept) = self.checks.issue_at(id)?;
        let (req, resp) = match kept {
            Some((q, r)) => (q.to_vec(), r.map(|r| r.to_vec())),
            None => issue.entry_id.and_then(|e| self.with_entry(e, |e| (e.request.clone(), e.response.clone()))).unwrap_or_default(),
        };
        Some((issue, req, resp))
    }

    pub fn with_entry<R>(&self, id: u64, f: impl FnOnce(&Entry) -> R) -> Option<R> {
        let h = self.history.read();
        let i = h.binary_search_by_key(&id, |e| e.id).ok()?;
        if h[i].spill.is_some() {
            let full = h[i].hydrated();
            drop(h);
            return Some(f(&full));
        }
        Some(f(&h[i]))
    }

    /// Moves the bodies of older, finished entries to the disk cache. Returns how many entries
    /// it spilled (the caller runs it again soon when it hit the batch limit).
    pub fn spill_pass(&self) -> usize {
        let epoch = self.epoch.load(Ordering::SeqCst);
        let gen = crate::bodystore::generation();
        // 1. pick candidates (newest first: the hot window stays in memory)
        let picked: Vec<(u64, u64, Vec<u8>, Option<Vec<u8>>, BodyMeta)> = {
            let h = self.history.read();
            let (mut kept, mut bytes) = (0usize, 0usize);
            let mut out = Vec::new();
            for e in h.iter().rev() {
                if e.spill.is_some() {
                    continue;
                }
                let busy = matches!(e.state, EntryState::Pending | EntryState::Intercepted);
                let size = e.body_bytes();
                if busy || (kept < HOT_ENTRIES && bytes + size <= HOT_BYTES) {
                    kept += 1;
                    bytes += size;
                    continue;
                }
                out.push((e.id, e.ver, e.request.clone(), e.response.clone(), e.body_meta()));
                if out.len() >= SPILL_BATCH {
                    break;
                }
            }
            out
        };
        if picked.is_empty() {
            return 0;
        }
        // 2. compress + write without holding the history lock
        let stored: Vec<(u64, u64, crate::bodystore::Spilled, BodyMeta)> = picked
            .into_iter()
            .filter_map(|(id, ver, rq, rs, meta)| crate::bodystore::put(&rq, rs.as_deref()).map(|sp| (id, ver, sp, meta)))
            .collect();
        // 3. drop the in-memory copies of entries that didn't change meanwhile
        let mut h = self.history.write();
        if epoch != self.epoch.load(Ordering::SeqCst) {
            return 0;
        }
        let mut n = 0;
        for (id, ver, sp, meta) in stored {
            if sp.gen != gen {
                continue;
            }
            if let Ok(i) = h.binary_search_by_key(&id, |e| e.id) {
                let e = &mut h[i];
                if e.ver == ver && e.spill.is_none() && !matches!(e.state, EntryState::Pending | EntryState::Intercepted) {
                    e.request = Vec::new();
                    e.response = None;
                    e.meta = Some(meta);
                    e.spill = Some(sp);
                    n += 1;
                }
            }
        }
        n
    }

    /// Memory used by history bodies: (entries, bodies in RAM, bodies on disk, cache file size)
    pub fn history_memory(&self) -> (usize, u64, u64, u64) {
        let h = self.history.read();
        let ram: u64 = h.iter().map(|e| e.body_bytes() as u64).sum();
        let (disk, file) = crate::bodystore::stats();
        (h.len(), ram, disk, file)
    }

    /// History ids whose request and/or response contains `needle` (History filter `req:` / `resp:` / `body:`).
    /// Responses are searched decoded (gzip, chunked…); only the given ids are read, at most `limit` hits.
    pub fn grep(&self, ids: &[u64], needle: &str, regex: bool, part: &str, limit: usize) -> anyhow::Result<Vec<u64>> {
        let re = if regex { Some(regex::RegexBuilder::new(needle).case_insensitive(true).size_limit(1 << 20).build()?) } else { None };
        let low = needle.to_lowercase();
        let hit = |bytes: &[u8]| -> bool {
            let text = String::from_utf8_lossy(&bytes[..bytes.len().min(8 << 20)]);
            match &re {
                Some(r) => r.is_match(&text),
                None => text.to_lowercase().contains(&low),
            }
        };
        let decoded = |raw: &[u8]| -> Vec<u8> {
            let bs = http::split_head(raw);
            let head = http::Head::parse(&raw[..bs]);
            let (body, _) = http::decode_body(&head, &raw[bs..]);
            let mut out = raw[..bs].to_vec();
            out.extend_from_slice(&body);
            out
        };
        let mut out = Vec::new();
        for &id in ids {
            let found = self.with_entry(id, |e| {
                (part != "resp" && hit(&decoded(&e.request))) || (part != "req" && e.response.as_deref().map(|r| hit(&decoded(r))).unwrap_or(false))
            });
            if found == Some(true) {
                out.push(id);
                if out.len() >= limit {
                    break;
                }
            }
        }
        Ok(out)
    }

    pub fn summaries(&self) -> Vec<Summary> {
        self.history.read().iter().map(|e| e.summary()).collect()
    }

    pub fn delete_entries(&self, ids: &[u64]) {
        let set: HashSet<u64> = ids.iter().copied().collect();
        let removed: Vec<Entry> = {
            let mut h = self.history.write();
            let (gone, keep): (Vec<Entry>, Vec<Entry>) = std::mem::take(&mut *h).into_iter().partition(|e| set.contains(&e.id));
            *h = keep;
            gone
        };
        self.to_trash("delete", removed);
        let _ = self.app.emit("history:deleted", ids);
        self.persist(Op::Delete(ids.to_vec()));
    }

    pub fn clear_history(&self) -> u64 {
        let removed = std::mem::take(&mut *self.history.write());
        // into the trash first: the cache file holding older bodies is replaced right after
        self.to_trash("clear", removed);
        crate::bodystore::reset();
        let next = self.next_id.load(Ordering::SeqCst);
        let _ = self.app.emit("history:cleared", next);
        self.persist(Op::Clear);
        next
    }

    /// Writes removed entries (bodies read back from the disk cache) to a trash batch.
    fn to_trash(&self, kind: &str, removed: Vec<Entry>) {
        if removed.is_empty() {
            return;
        }
        let full: Vec<Entry> = removed.into_iter().map(|e| if e.spill.is_some() { e.hydrated() } else { e }).collect();
        match crate::trash::put(&self.data_dir, &self.project_tag.read(), kind, &full) {
            Ok(b) => {
                let _ = self.app.emit("trash:added", &b);
            }
            Err(e) => self.report_db_error(&format!("Could not move the deleted requests to the trash: {e}")),
        }
    }

    pub fn trash_list(&self) -> Vec<crate::trash::Batch> {
        crate::trash::list(&self.data_dir, &self.project_tag.read())
    }

    /// Puts a trash batch back into the history (entries keep their ids). Returns how many.
    pub fn trash_restore(&self, id: &str) -> Result<usize, String> {
        let entries = crate::trash::take(&self.data_dir, &self.project_tag.read(), id)?;
        let mut restored = Vec::new();
        {
            let mut h = self.history.write();
            for e in entries {
                if let Err(pos) = h.binary_search_by_key(&e.id, |x| x.id) {
                    restored.push(e.id);
                    h.insert(pos, e);
                }
            }
        }
        // as one event of its own: the UI ignores updates for rows it has seen deleted
        let rows: Vec<Summary> = restored.iter().filter_map(|id| self.with_entry(*id, |e| e.summary())).collect();
        let _ = self.app.emit("history:restored", &rows);
        for (id, s) in restored.iter().zip(rows) {
            let _ = self.events.send(s); // pages that follow new traffic
            self.persist(Op::Upsert(*id));
        }
        if let Some(max) = restored.iter().max() {
            self.next_id.fetch_max(max + 1, Ordering::SeqCst);
        }
        Ok(restored.len())
    }

    pub fn trash_remove(&self, id: &str) {
        crate::trash::remove(&self.data_dir, &self.project_tag.read(), id);
    }

    pub fn trash_empty(&self) {
        crate::trash::empty(&self.data_dir, &self.project_tag.read());
    }

    pub fn next_id(&self) -> u64 {
        self.next_id.load(Ordering::SeqCst)
    }

    // ---- projects --------------------------------------------------------

    fn persist(&self, op: Op) {
        if !matches!(op, Op::Kv(..)) {
            self.activity.store(now_ms(), Ordering::SeqCst);
        }
        if let Some(tx) = self.persist.lock().as_ref() {
            let _ = tx.send(op);
        }
    }

    /// Writes new, changed and deleted issues to a saved project.
    pub fn persist_issues(&self) {
        // under the lock: an issue of this project never ends up in the next one
        let tx = self.persist.lock();
        let c = self.checks.take_changes();
        if let (false, Some(tx)) = (c.is_empty(), tx.as_ref()) {
            self.activity.store(now_ms(), Ordering::SeqCst);
            let _ = tx.send(Op::Issues(Box::new(c)));
        }
    }

    /// The numbers the welcome screen shows for a saved project; written when something happened
    /// since the last time.
    pub fn persist_stats(&self) {
        let at = self.activity.load(Ordering::SeqCst);
        if self.project.read().kind != "mongo" || self.stats_at.swap(at, Ordering::SeqCst) == at {
            return;
        }
        let mut hosts: HashMap<String, usize> = HashMap::new();
        let requests = {
            let h = self.history.read();
            for e in h.iter() {
                match hosts.get_mut(&e.target.host) {
                    Some(n) => *n += 1,
                    None => {
                        hosts.insert(e.target.host.clone(), 1);
                    }
                }
            }
            h.len() as i64
        };
        let host = hosts.iter().max_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(a.0))).map(|(h, _)| h.clone()).unwrap_or_default();
        let stats = project::Stats { requests, hosts: hosts.len() as i64, host, issues: self.checks.tally(), activity_ms: at as i64 };
        if let Some(tx) = self.persist.lock().as_ref() {
            let _ = tx.send(Op::Stats(stats));
        }
    }

    /// Changes the name, client or colour of a saved project (also the open one).
    pub async fn edit_project(&self, uri: &str, db: &str, label: &project::Label) -> anyhow::Result<()> {
        let client = self.mongo_client(uri).await?;
        project::set_label(&client, db, label).await?;
        let info = {
            let mut p = self.project.write();
            if p.db.as_deref() != Some(db) || p.uri.as_deref() != Some(uri.trim()) {
                return Ok(());
            }
            (p.name, p.client, p.color) = (label.name.trim().into(), label.client.trim().into(), label.color.clone());
            p.clone()
        };
        self.window_title();
        self.publish_instance();
        let _ = self.app.emit("project:label", &info);
        Ok(())
    }

    /// The taskbar and Alt+Tab show this title; the port tells several windows apart.
    pub fn window_title(&self) {
        if let Some(w) = self.app.get_webview_window("main") {
            let p = self.project();
            let port = self.settings().listen_port;
            let t = if p.kind == "none" { "Belchy".into() } else if crate::notify::private() { format!("Belchy · :{port}") } else { format!("Belchy — {} · :{port}", p.name) };
            let _ = w.set_title(&t);
        }
    }

    pub fn project(&self) -> ProjectInfo {
        self.project.read().clone()
    }

    pub fn kv_all(&self) -> HashMap<String, String> {
        self.kv.lock().clone()
    }

    pub fn kv_get(&self, key: &str) -> Option<String> {
        self.kv.lock().get(key).cloned()
    }

    pub fn kv_set(&self, key: String, value: String) {
        self.kv.lock().insert(key.clone(), value.clone());
        self.persist(Op::Kv(key, value));
    }

    /// What closing would lose: a temporary project's requests, issues and saved tool state.
    /// None for saved projects, and for temporary ones with nothing worth keeping.
    pub fn unsaved_work(&self) -> Option<UnsavedWork> {
        if self.project().kind != "temp" {
            return None;
        }
        let requests = self.history.read().len();
        let issues = self.checks.issue_count();
        // settings-like keys are not work (temporary projects use the global scope / rules)
        const NOT_WORK: &[&str] = &["ai.usage", "ai.cache", "idor.cfg", "aiscan.config", "scope", "match_replace", "oob", "authz", "authmatrix", crate::stoprules::KV];
        let mut parts: Vec<String> = self.kv.lock().iter().filter(|(k, v)| !NOT_WORK.contains(&k.as_str()) && crate::proofs::is_work(k, v) && crate::testcases::is_work(k, v)).map(|(k, _)| k.clone()).collect();
        parts.sort();
        if requests == 0 && issues == 0 && parts.is_empty() {
            return None;
        }
        Some(UnsavedWork { requests, issues, parts })
    }

    /// The main window is being closed. True = let it close; false = held, the page was asked
    /// to "save before closing?". A page that never showed the prompt (hung) doesn't block a
    /// second attempt.
    pub fn on_close_requested(&self) -> bool {
        if self.close_allowed.load(Ordering::SeqCst) {
            return true;
        }
        let Some(work) = self.unsaved_work() else { return true };
        let mut prompt = self.close_prompt.lock();
        if let Some((at, shown)) = *prompt {
            if !shown && at.elapsed() > Duration::from_secs(4) {
                return true; // the page didn't react to the first prompt: don't trap the user
            }
        }
        if prompt.is_none() {
            *prompt = Some((Instant::now(), false));
        }
        drop(prompt);
        let _ = self.app.emit("app:close-requested", &work);
        false
    }

    /// The page shows the prompt.
    pub fn close_prompt_shown(&self) {
        if let Some(p) = self.close_prompt.lock().as_mut() {
            p.1 = true;
        }
    }

    /// The user cancelled closing.
    pub fn close_cancelled(&self) {
        *self.close_prompt.lock() = None;
    }

    /// The user chose to close (after saving, or anyway): close the main window for real.
    pub fn close_now(&self) {
        self.close_allowed.store(true, Ordering::SeqCst);
        if let Some(w) = self.app.get_webview_window("main") {
            let _ = w.close();
        }
    }

    /// Stores the AI usage counters (and the answer cache when it changed) in the project.
    pub fn persist_ai_usage(&self) {
        self.kv_set("ai.usage".into(), self.ai_usage.usage_json());
        if self.ai_usage.take_cache_dirty() {
            self.kv_set("ai.cache".into(), self.ai_usage.cache_json());
        }
    }

    /// Reports a database write failure to the UI (at most every 20 s).
    pub fn report_db_error(&self, msg: &str) {
        let mut last = self.last_db_error.lock();
        if last.map(|t| t.elapsed() < Duration::from_secs(20)).unwrap_or(false) {
            return;
        }
        *last = Some(Instant::now());
        let _ = self.app.emit("project:error", msg.to_string());
    }

    /// Returns a connected client for `uri` (cached), remembering the URI in settings.
    pub async fn mongo_client(&self, uri: &str) -> anyhow::Result<mongodb::Client> {
        let uri = uri.trim();
        let mut cache = self.mongo.lock().await;
        if let Some((u, c)) = cache.as_ref() {
            if u == uri && project::ping(c).await.is_ok() {
                return Ok(c.clone());
            }
        }
        let client = project::connect(uri).await?;
        *cache = Some((uri.to_string(), client.clone()));
        if self.settings.read().mongo_uri != uri {
            self.settings.write().mongo_uri = uri.to_string();
            self.save_settings_file();
        }
        Ok(client)
    }

    /// Makes `info` the active project. `entries: None` keeps the current history (Save as).
    fn switch_project(
        self: &Arc<Self>,
        info: ProjectInfo,
        entries: Option<Vec<Entry>>,
        kv: HashMap<String, String>,
        issues: Option<project::SavedIssues>,
        persist: Option<mpsc::UnboundedSender<Op>>,
    ) -> ProjectInfo {
        self.persist_issues();
        self.persist_stats();
        // leaving a temporary project on purpose: its recovery journal and its trash go with it
        let old_journal = self.journal.lock().take();
        {
            let mut tag = self.project_tag.write();
            if tag.starts_with("temp-") {
                crate::trash::empty(&self.data_dir, &tag);
            }
            *tag = match &info.db {
                Some(db) => format!("db:{}|{}", info.uri.clone().unwrap_or_default(), db),
                None => format!("temp-{}-{}", std::process::id(), now_ms()),
            };
        }
        self.epoch.fetch_add(1, Ordering::SeqCst);
        crate::jobs::dismiss(&[]);
        self.intercept.release_all(&self.app);
        if let Some(entries) = entries {
            let max = entries.last().map(|e| e.id).unwrap_or(0);
            self.next_id.fetch_max(max + 1, Ordering::SeqCst);
            *self.history.write() = entries;
            crate::bodystore::reset();
        }
        let scope = if info.kind == "mongo" {
            kv.get("scope").and_then(|s| serde_json::from_str(s).ok()).unwrap_or_default()
        } else {
            self.global_scope.lock().clone()
        };
        let rules = if info.kind == "mongo" {
            kv.get("match_replace").and_then(|s| serde_json::from_str(s).ok()).unwrap_or_default()
        } else {
            self.global_rules.lock().clone()
        };
        {
            let mut s = self.settings.write();
            s.scope = scope;
            s.match_replace = rules;
        }
        // access-control + OOB config belong to the project (like scope / match_replace)
        // what Intercept stops belongs to the project too: a new one starts with everything
        let stop: crate::stoprules::Rules = kv.get(crate::stoprules::KV).and_then(|s| serde_json::from_str(s).ok()).unwrap_or_default();
        self.intercept.set_rules(&self.app, &stop, true);
        self.authz.set_config_json(kv.get("authz"));
        self.authz.clear();
        self.authmatrix.load(kv.get("authmatrix"), kv.get("authmatrix.allowed"));
        self.coverage.load(kv.get("coverage.marks"), kv.get("coverage.touch"));
        self.ai_gate.reset_session();
        self.oob.set_config_json(kv.get("oob"));
        self.oob.clear();
        self.organizer.load(kv.get("organizer").map(|s| s.as_str()));
        self.js_recon.load(kv.get("jsrecon").map(|s| s.as_str()));
        self.live_audit.reset();
        self.live_notes.reset_from(&self.history.read());
        self.ai_usage.load(kv.get("ai.usage"), kv.get("ai.cache"));
        self.ai_usage.price_missing(&self.assistant.config().prices);
        self.idor.load(kv.get("idor.cfg"), kv.get("idor.state"));
        self.autopilot.load(kv.get("autopilot.runs"));
        self.ai_scan.load(kv.get("aiscan.config"), kv.get("aiscan.items"));
        self.estate.load(kv.get("estate.runs"));
        self.urlx.load(kv.get("urlx.runs"));
        *self.kv.lock() = kv;
        {
            let mut tx = self.persist.lock();
            match issues {
                Some(i) => self.checks.load_issues(i, info.kind == "mongo"),
                None => self.checks.keep_issues(),
            }
            // dropping the previous sender lets the old writer finish its queue and stop
            *tx = persist;
        }
        if let Some(p) = old_journal {
            std::thread::spawn(move || crate::journal::discard(&p));
        }
        *self.project.write() = info.clone();
        // nothing happened yet in the project just opened
        let now = self.activity.load(Ordering::SeqCst);
        self.stats_at.store(now, Ordering::SeqCst);
        self.window_title();
        self.publish_instance();
        let _ = self.app.emit("project:changed", &info);
        if !self.proxy_started.swap(true, Ordering::SeqCst) {
            self.restart_proxy();
            crate::invisible::apply(self, self.settings().invisible);
        }
        info
    }

    pub fn open_temporary(self: &Arc<Self>) -> ProjectInfo {
        let info = ProjectInfo { kind: "temp".into(), name: "Temporary project".into(), ..Default::default() };
        let (persist, path) = self.temp_journal(None);
        let info = self.switch_project(info, Some(Vec::new()), HashMap::new(), Some(Default::default()), persist);
        *self.journal.lock() = path;
        info
    }

    /// A crash-recovery journal for a temporary project (unless switched off in Settings).
    fn temp_journal(self: &Arc<Self>, replaces: Option<PathBuf>) -> (Option<mpsc::UnboundedSender<Op>>, Option<PathBuf>) {
        if !self.settings().temp_journal {
            return (None, None);
        }
        match crate::journal::start(&self.data_dir, Arc::downgrade(self), replaces) {
            Ok((tx, path)) => (Some(tx), Some(path)),
            Err(e) => {
                self.report_db_error(&format!("Could not start the crash-recovery journal: {e}"));
                (None, None)
            }
        }
    }

    /// Reopens a temporary project from the journal a crashed run left behind.
    pub fn open_recovered(self: &Arc<Self>, file: &str) -> Result<ProjectInfo, String> {
        let (r, old) = crate::journal::recover(&self.data_dir, file)?;
        let when = chrono_like(r.started_ms);
        let info = ProjectInfo { kind: "temp".into(), name: format!("Recovered project ({when})"), ..Default::default() };
        let info = self.switch_project(info, Some(r.entries), r.kv, Some(Default::default()), None);
        // a fresh journal with the recovered state; the crashed one is deleted once that is written
        let (persist, path) = self.temp_journal(Some(old.clone()));
        if persist.is_none() {
            crate::journal::discard(&old);
        }
        *self.persist.lock() = persist;
        *self.journal.lock() = path;
        Ok(info)
    }

    /// Belchy is closing normally: the temporary project's journal isn't needed any more.
    /// Belchy is closing normally: a temporary project's trash goes with it.
    pub fn close_trash(&self) {
        let tag = self.project_tag.read().clone();
        if tag.starts_with("temp-") {
            crate::trash::empty(&self.data_dir, &tag);
        }
    }

    pub fn close_journal(&self) {
        if let Some(p) = self.journal.lock().take() {
            *self.persist.lock() = None;
            crate::journal::discard(&p);
        }
    }

    pub async fn open_mongo(self: &Arc<Self>, uri: &str, db_name: &str) -> anyhow::Result<ProjectInfo> {
        project::check_db_name(db_name)?;
        let client = self.mongo_client(uri).await?;
        let db = client.database(db_name);
        let (label, entries, kv, issues) = project::load(&db).await?;
        let writer = project::spawn_writer(db, Arc::downgrade(self));
        let info = ProjectInfo { kind: "mongo".into(), name: label.name, client: label.client, color: label.color, db: Some(db_name.into()), uri: Some(uri.trim().into()) };
        Ok(self.switch_project(info, Some(entries), kv, Some(issues), Some(writer)))
    }

    pub async fn create_mongo(self: &Arc<Self>, uri: &str, label: &project::Label) -> anyhow::Result<ProjectInfo> {
        let client = self.mongo_client(uri).await?;
        let db_name = project::create(&client, label).await?;
        self.open_mongo(uri, &db_name).await
    }

    /// Saves the current (e.g. temporary) project into a new MongoDB project and switches to it.
    pub async fn save_as_mongo(self: &Arc<Self>, uri: &str, label: &project::Label) -> anyhow::Result<ProjectInfo> {
        let client = self.mongo_client(uri).await?;
        let db_name = project::create(&client, label).await?;
        let db = client.database(&db_name);
        let mut kv = self.kv_all();
        kv.insert("scope".into(), serde_json::to_string(&self.settings().scope)?);
        kv.insert("match_replace".into(), serde_json::to_string(&self.settings().match_replace)?);
        kv.insert("authz".into(), serde_json::to_string(&self.authz.config())?);
        kv.insert("authmatrix".into(), serde_json::to_string(&self.authmatrix.config())?);
        kv.insert("authmatrix.allowed".into(), self.authmatrix.allowed_json());
        kv.insert("coverage.marks".into(), self.coverage.marks_json());
        kv.insert("coverage.touch".into(), self.coverage.touches_json());
        kv.insert("oob".into(), serde_json::to_string(&self.oob.config())?);
        kv.insert("organizer".into(), self.organizer.to_json());
        kv.insert("jsrecon".into(), self.js_recon.to_json());
        kv.insert("ai.usage".into(), self.ai_usage.usage_json());
        kv.insert("ai.cache".into(), self.ai_usage.cache_json());
        kv.insert("idor.cfg".into(), self.idor.config_json());
        kv.insert("idor.state".into(), self.idor.state_json());
        kv.insert("autopilot.runs".into(), self.autopilot.runs_json());
        kv.insert("aiscan.config".into(), self.ai_scan.config_json());
        kv.insert("aiscan.items".into(), self.ai_scan.items_json());
        kv.insert("estate.runs".into(), self.estate.index_json());
        kv.insert("urlx.runs".into(), self.urlx.index_json());
        project::write_all(&db, self, &kv).await?;
        let writer = project::spawn_writer(db, Arc::downgrade(self));
        let info = ProjectInfo { kind: "mongo".into(), name: label.name.trim().into(), client: label.client.trim().into(), color: label.color.clone(), db: Some(db_name), uri: Some(uri.trim().into()) };
        let info = self.switch_project(info, None, kv, None, Some(writer));
        self.activity.store(now_ms(), Ordering::SeqCst);
        self.persist_issues();
        self.persist_stats();
        Ok(info)
    }

    /// Blocks until queued project writes are stored (used on exit).
    pub fn flush_blocking(&self, timeout: Duration) {
        self.persist_issues();
        self.persist_stats();
        let tx = self.persist.lock().clone();
        if let Some(tx) = tx {
            let (ack, mut rx) = oneshot::channel();
            if tx.send(Op::Flush(ack)).is_ok() {
                // poll the ack: this runs from window events, i.e. possibly inside the async
                // runtime, where `block_on` would panic (and the app would exit unflushed)
                let start = Instant::now();
                loop {
                    match rx.try_recv() {
                        Err(oneshot::error::TryRecvError::Empty) if start.elapsed() < timeout => std::thread::sleep(Duration::from_millis(10)),
                        _ => break,
                    }
                }
            }
        }
    }
}
