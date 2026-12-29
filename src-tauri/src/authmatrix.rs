//! Auth matrix: one run replays the in-scope history as every chosen test account (their sessions
//! come from the Accounts vault) and once with no session, and lays the results out as a table —
//! request × identity. A low-privilege identity that gets the same answer as the original session
//! is flagged: that is broken access control (IDOR / missing function-level checks).
//!
//! Unlike the live Access Control page (one other user, as you browse), this works after the fact
//! on what is already in the history, for any number of accounts. Replays go out through
//! `client::send` directly: they are never captured as history, and never reach the browser.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use tauri::Emitter;

use crate::authz::{self, Verdict};
use crate::checks::Severity;
use crate::client;
use crate::engine::{Engine, EntryState};
use crate::http::{self, MessageView, Target};

/// rows kept (each holds every identity's replay)
const KEEP: usize = 3000;
const STATIC_EXT: &[&str] = &["css", "js", "mjs", "png", "jpg", "jpeg", "gif", "svg", "ico", "woff", "woff2", "ttf", "otf", "eot", "map", "webp", "avif", "mp4", "webm", "mp3"];

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// should be able to reach what the original session reached: shown, never flagged
    High,
    /// should NOT reach the original session's resources: a matching reply is flagged
    #[default]
    Low,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct MatrixIdentity {
    /// vault account id
    pub account: String,
    pub level: Level,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
pub struct MatrixConfig {
    pub identities: Vec<MatrixIdentity>,
    /// also replay with no session at all
    pub unauth: bool,
    /// only requests whose URL contains this (case-insensitive)
    pub filter: String,
    /// also replay POST / PUT / PATCH / DELETE (they can change data as the other user)
    pub include_unsafe: bool,
    pub skip_static: bool,
    /// a reply containing this (and the original not) means access was denied
    pub enforced_indicator: String,
    pub max_requests: usize,
    pub concurrency: usize,
}

impl Default for MatrixConfig {
    fn default() -> Self {
        Self { identities: Vec::new(), unauth: true, filter: String::new(), include_unsafe: false, skip_static: true, enforced_indicator: String::new(), max_requests: 300, concurrency: 4 }
    }
}

/// One identity column of the matrix.
#[derive(Serialize, Clone, Debug)]
pub struct Column {
    /// vault account id, or "unauth"
    pub key: String,
    pub label: String,
    pub role: String,
    pub level: Level,
}

#[derive(Serialize, Clone, Debug)]
pub struct Cell {
    pub verdict: Verdict,
    pub status: Option<u16>,
    pub length: Option<usize>,
    /// you marked this identity as allowed to reach this endpoint
    pub allowed: bool,
    pub error: Option<String>,
}

#[derive(Serialize, Clone, Debug)]
pub struct MRow {
    pub id: u64,
    pub history_id: u64,
    pub method: String,
    pub url: String,
    pub target: Target,
    pub orig_status: u16,
    pub orig_length: usize,
    /// one per column, in column order
    pub cells: Vec<Cell>,
    /// worst verdict over the flaggable cells (low-privilege + unauthenticated, not marked allowed)
    pub flag: Verdict,
}

#[derive(Serialize, Clone, Default, Debug)]
pub struct Progress {
    pub running: bool,
    pub done: usize,
    pub total: usize,
    pub started: u64,
    pub finished: u64,
    pub error: Option<String>,
}

#[derive(Serialize)]
pub struct MatrixState {
    pub columns: Vec<Column>,
    pub rows: Vec<MRow>,
    pub progress: Progress,
}

#[derive(Serialize)]
pub struct CellView {
    pub row: MRow,
    pub request: MessageView,
    pub response: Option<MessageView>,
}

struct RowData {
    row: MRow,
    original: (Vec<u8>, Vec<u8>),
    replays: Vec<Option<(Vec<u8>, Vec<u8>)>>,
}

/// A request picked from the history for the run.
struct Candidate {
    history_id: u64,
    target: Target,
    request: Vec<u8>,
    response: Vec<u8>,
}

/// What every replay of one run needs.
struct Plan {
    columns: Vec<Column>,
    /// per column: the header lines to set (empty for "unauth")
    sessions: Vec<Vec<String>>,
    /// header names removed from the original before an identity's headers are applied
    strip: Vec<String>,
    indicator: String,
}

pub struct Matrix {
    config: RwLock<MatrixConfig>,
    columns: RwLock<Vec<Column>>,
    rows: Mutex<Vec<RowData>>,
    progress: Mutex<Progress>,
    running: AtomicBool,
    cancel: AtomicBool,
    /// "METHOD url-without-query|column key" you marked as allowed
    allowed: RwLock<HashSet<String>>,
    next: AtomicU64,
}

impl Default for Matrix {
    fn default() -> Self {
        Self::new()
    }
}

impl Matrix {
    pub fn new() -> Self {
        Self {
            config: RwLock::new(MatrixConfig::default()),
            columns: RwLock::new(Vec::new()),
            rows: Mutex::new(Vec::new()),
            progress: Mutex::new(Progress::default()),
            running: AtomicBool::new(false),
            cancel: AtomicBool::new(false),
            allowed: RwLock::new(HashSet::new()),
            next: AtomicU64::new(1),
        }
    }

    pub fn config(&self) -> MatrixConfig {
        self.config.read().clone()
    }

    pub fn set_config(&self, c: MatrixConfig) {
        *self.config.write() = c;
    }

    /// Project switch: its config + allowed marks (or defaults), and no results.
    pub fn load(&self, config: Option<&String>, allowed: Option<&String>) {
        *self.config.write() = config.and_then(|s| serde_json::from_str(s).ok()).unwrap_or_default();
        *self.allowed.write() = allowed.and_then(|s| serde_json::from_str::<Vec<String>>(s).ok()).unwrap_or_default().into_iter().collect();
        self.cancel.store(true, Ordering::SeqCst);
        self.clear();
    }

    pub fn allowed_json(&self) -> String {
        let mut v: Vec<&String> = Vec::new();
        let a = self.allowed.read();
        v.extend(a.iter());
        v.sort();
        serde_json::to_string(&v).unwrap_or_else(|_| "[]".into())
    }

    pub fn clear(&self) {
        self.rows.lock().clear();
        self.columns.write().clear();
        if !self.running.load(Ordering::SeqCst) {
            *self.progress.lock() = Progress::default();
        }
    }

    pub fn state(&self) -> MatrixState {
        MatrixState { columns: self.columns.read().clone(), rows: self.rows.lock().iter().map(|d| d.row.clone()).collect(), progress: self.progress.lock().clone() }
    }

    pub fn stop(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }

    /// The original (`col` = None) or one identity's request/response for a row.
    pub fn cell(&self, row_id: u64, col: Option<usize>) -> Option<CellView> {
        let rows = self.rows.lock();
        let d = rows.iter().find(|d| d.row.id == row_id)?;
        let (req, resp) = match col {
            None => (&d.original.0, Some(&d.original.1)),
            Some(i) => match d.replays.get(i)? {
                Some((rq, rs)) => (rq, Some(rs)),
                None => return Some(CellView { row: d.row.clone(), request: http::view(b""), response: None }),
            },
        };
        Some(CellView { row: d.row.clone(), request: http::view(req), response: resp.map(|r| http::view(r)) })
    }

    /// Marks (or unmarks) a column as allowed to reach a row's endpoint; returns the updated row.
    pub fn set_allowed(&self, row_id: u64, col: usize, allowed: bool) -> Option<MRow> {
        let columns = self.columns.read().clone();
        let column = columns.get(col)?;
        let mut rows = self.rows.lock();
        // the mark is per endpoint: every row for it (other query strings) follows
        let endpoint = rows.iter().find(|d| d.row.id == row_id).map(|d| allow_key(&d.row.method, &d.row.url, ""))?;
        {
            let key = format!("{endpoint}{}", column.key);
            let mut a = self.allowed.write();
            if allowed {
                a.insert(key);
            } else {
                a.remove(&key);
            }
        }
        let mut out = None;
        for d in rows.iter_mut() {
            if allow_key(&d.row.method, &d.row.url, "") != endpoint {
                continue;
            }
            if let Some(c) = d.row.cells.get_mut(col) {
                c.allowed = allowed;
            }
            d.row.flag = row_flag(&d.row.cells, &columns);
            if d.row.id == row_id {
                out = Some(d.row.clone());
            }
        }
        out
    }

    /// The matrix as CSV (one line per request, one column per identity).
    pub fn csv(&self) -> String {
        let columns = self.columns.read().clone();
        let mut out = String::new();
        let mut head = vec!["Method".to_string(), "URL".into(), "Original".into()];
        head.extend(columns.iter().map(|c| if c.role.is_empty() { c.label.clone() } else { format!("{} ({})", c.label, c.role) }));
        head.push("Flag".into());
        out.push_str(&head.iter().map(|s| csv_field(s)).collect::<Vec<_>>().join(","));
        out.push_str("\r\n");
        for d in self.rows.lock().iter() {
            let r = &d.row;
            let mut line = vec![r.method.clone(), r.url.clone(), format!("{} ({} B)", r.orig_status, r.orig_length)];
            for (c, col) in r.cells.iter().zip(columns.iter()) {
                line.push(cell_text(c, col));
            }
            line.push(verdict_word(r.flag).into());
            out.push_str(&line.iter().map(|s| csv_field(s)).collect::<Vec<_>>().join(","));
            out.push_str("\r\n");
        }
        out
    }

    /// Starts a run over the in-scope history (or just `ids`). Returns how many requests it replays.
    pub fn start(self: &Arc<Self>, eng: Arc<Engine>, ids: Option<Vec<u64>>) -> Result<usize, String> {
        if self.running.load(Ordering::SeqCst) {
            return Err("The matrix is already running — stop it first.".into());
        }
        let cfg = self.config();
        let plan = build_plan(&eng, &cfg)?;
        let candidates = collect(&eng, &cfg, ids.as_deref(), &plan);
        if candidates.is_empty() {
            return Err(match ids {
                Some(_) => "None of those requests can be replayed (they need a 2xx/3xx response; OPTIONS/HEAD are skipped, and POST/PUT/PATCH/DELETE only with “Include state-changing requests”).".into(),
                None => "No in-scope requests to replay. Add the target to the scope and browse it as the high-privilege user first (only 2xx/3xx responses are replayed; static files and state-changing methods are skipped by default).".into(),
            });
        }
        let total = candidates.len();
        self.cancel.store(false, Ordering::SeqCst);
        self.running.store(true, Ordering::SeqCst);
        self.rows.lock().clear();
        *self.columns.write() = plan.columns.clone();
        *self.progress.lock() = Progress { running: true, done: 0, total, started: crate::engine::now_ms(), finished: 0, error: None };
        let _ = eng.app.emit("authmatrix:start", &self.state());
        let me = self.clone();
        tauri::async_runtime::spawn(async move { me.run(eng, cfg, plan, candidates).await });
        Ok(total)
    }

    async fn run(self: Arc<Self>, eng: Arc<Engine>, cfg: MatrixConfig, plan: Plan, candidates: Vec<Candidate>) {
        let total = candidates.len();
        let job = crate::jobs::begin(crate::jobs::Start {
            kind: "authmatrix",
            id: "1".into(),
            title: format!("Auth matrix · {} {}", plan.columns.len(), if plan.columns.len() == 1 { "identity" } else { "identities" }),
            target: candidates.first().map(|c| c.target.origin()).unwrap_or_default(),
            view: "authmatrix",
            total: total as u64,
            ..Default::default()
        });
        let hold = job.handle();
        let plan = Arc::new(plan);
        let timeout = eng.timeout();
        let sem = Arc::new(tokio::sync::Semaphore::new(cfg.concurrency.clamp(1, 16)));
        let mut set = tokio::task::JoinSet::new();
        for c in candidates {
            let permit = match sem.clone().acquire_owned().await {
                Ok(p) => p,
                Err(_) => break,
            };
            hold.gate(|| self.cancel.load(Ordering::SeqCst)).await;
            if self.cancel.load(Ordering::SeqCst) {
                break;
            }
            let (me, eng, plan) = (self.clone(), eng.clone(), plan.clone());
            set.spawn(async move {
                let _permit = permit;
                if me.cancel.load(Ordering::SeqCst) {
                    return;
                }
                me.test_one(&eng, &plan, c, timeout).await;
            });
        }
        while set.join_next().await.is_some() {}
        let progress = {
            let mut p = self.progress.lock();
            p.running = false;
            p.finished = crate::engine::now_ms();
            p.clone()
        };
        self.running.store(false, Ordering::SeqCst);
        job.end(self.cancel.load(Ordering::SeqCst) && progress.done < total, None);
        let _ = eng.app.emit("authmatrix:done", &progress);
    }

    async fn test_one(&self, eng: &Arc<Engine>, plan: &Plan, c: Candidate, timeout: Duration) {
        let (method, path, query) = http::request_line_parts(&c.request);
        let url = format!("{}{}{}", c.target.origin(), path, if query.is_empty() { String::new() } else { format!("?{query}") });
        let orig_status = http::status_of(&c.response);
        let orig_len = authz::decoded_len(&c.response);
        let base = strip_headers(&c.request, &plan.strip);
        let hold = crate::jobs::handle("authmatrix", 1);
        let mut cells = Vec::with_capacity(plan.columns.len());
        let mut replays = Vec::with_capacity(plan.columns.len());
        for (i, col) in plan.columns.iter().enumerate() {
            hold.gate(|| self.cancel.load(Ordering::SeqCst)).await;
            if self.cancel.load(Ordering::SeqCst) {
                return;
            }
            let lines: Vec<String> = plan.sessions[i].iter().map(|l| crate::vault::expand(l)).collect();
            let req = if lines.is_empty() { base.clone() } else { authz::set_headers(&base, &lines) };
            crate::throttle::wait(&c.target.host).await;
            let allowed = self.allowed.read().contains(&allow_key(&method, &url, &col.key));
            match client::send(&c.target, &req, timeout).await {
                Ok(ex) => {
                    let len = authz::decoded_len(&ex.response);
                    let verdict = authz::compare(orig_status, orig_len, ex.status, len, &plan.indicator, &c.response, &ex.response);
                    cells.push(Cell { verdict, status: Some(ex.status), length: Some(len), allowed, error: None });
                    replays.push(Some((req, ex.response)));
                }
                Err(e) => {
                    cells.push(Cell { verdict: Verdict::Unclear, status: None, length: None, allowed, error: Some(format!("{e:#}")) });
                    replays.push(Some((req, Vec::new())));
                }
            }
        }
        eng.coverage.touch(eng, "Auth matrix", &c.target, &c.request);
        let flag = row_flag(&cells, &plan.columns);
        let row = MRow { id: self.next.fetch_add(1, Ordering::SeqCst), history_id: c.history_id, method: method.clone(), url: url.clone(), target: c.target.clone(), orig_status, orig_length: orig_len, cells, flag };

        // an issue for each low-privilege identity that got through
        for (i, (cell, col)) in row.cells.iter().zip(plan.columns.iter()).enumerate() {
            if col.level == Level::Low && cell.verdict == Verdict::Bypassed && !cell.allowed {
                if let Some(Some((req, resp))) = replays.get(i) {
                    let who = if col.key == "unauth" { "an unauthenticated user".to_string() } else if col.role.is_empty() { format!("“{}”", col.label) } else { format!("“{}” ({})", col.label, col.role) };
                    eng.checks.add_external(
                        &eng.app,
                        "auth-matrix",
                        &format!("Broken access control — reachable by {who}"),
                        Severity::High,
                        &format!("Auth matrix: {method} {url} answered {who} the same way as the original session ({} , {} bytes vs {} bytes). The endpoint does not check that this identity may access it.", cell.status.unwrap_or(0), cell.length.unwrap_or(0), orig_len),
                        c.target.clone(),
                        req.clone(),
                        Some(resp.clone()),
                    );
                }
            }
        }

        {
            let mut rows = self.rows.lock();
            rows.push(RowData { row: row.clone(), original: (c.request, c.response), replays });
            if rows.len() > KEEP {
                rows.remove(0);
            }
        }
        let progress = {
            let mut p = self.progress.lock();
            p.done += 1;
            p.clone()
        };
        hold.progress(progress.done, progress.total);
        hold.found(self.rows.lock().iter().filter(|r| r.row.cells.iter().zip(plan.columns.iter()).any(|(c, col)| col.level == Level::Low && c.verdict == Verdict::Bypassed && !c.allowed)).count());
        hold.label(&format!("{method} {url}"));
        let _ = eng.app.emit("authmatrix:row", serde_json::json!({ "row": row, "progress": progress }));
    }
}

/// Columns + sessions for the configured identities (errors name the account to fix).
fn build_plan(eng: &Engine, cfg: &MatrixConfig) -> Result<Plan, String> {
    if cfg.identities.is_empty() && !cfg.unauth {
        return Err("Pick at least one account (or turn on “Unauthenticated”).".into());
    }
    let mut columns = Vec::new();
    let mut sessions = Vec::new();
    if !cfg.identities.is_empty() && eng.vault.status().locked {
        return Err("The Accounts vault is locked — unlock it on the Accounts page first.".into());
    }
    let mut seen = HashSet::new();
    for ident in &cfg.identities {
        if !seen.insert(ident.account.clone()) {
            continue;
        }
        let a = eng.vault.get(&ident.account).ok_or("One of the chosen accounts no longer exists in the vault — pick the accounts again.")?;
        if a.session.is_empty() {
            return Err(format!(
                "“{}” has no session yet. Log in as {} through the proxy (Belchy captures it), or right-click one of its requests in History › Use session for account.",
                a.label, a.label
            ));
        }
        columns.push(Column { key: a.id.clone(), label: a.label.clone(), role: a.role.clone(), level: ident.level });
        sessions.push(a.session.clone());
    }
    if cfg.unauth {
        columns.push(Column { key: "unauth".into(), label: "Unauthenticated".into(), role: String::new(), level: Level::Low });
        sessions.push(Vec::new());
    }
    // remove the original's credentials, and every header any identity sets
    let mut strip: Vec<String> = vec!["cookie".into(), "authorization".into()];
    for s in &sessions {
        for l in s {
            if let Some((k, _)) = l.split_once(':') {
                let k = k.trim().to_ascii_lowercase();
                if !strip.contains(&k) {
                    strip.push(k);
                }
            }
        }
    }
    Ok(Plan { columns, sessions, strip, indicator: cfg.enforced_indicator.clone() })
}

/// History requests to replay: in scope (or the given ids), answered 2xx/3xx, newest copy of each
/// endpoint (method + path + parameter names), oldest first, at most `max_requests`. A request
/// sent as one of the low-privilege identities (e.g. from a second browser window logged in as
/// that user) is never used as the original: its own replay would trivially match it.
fn collect(eng: &Engine, cfg: &MatrixConfig, ids: Option<&[u64]>, plan: &Plan) -> Vec<Candidate> {
    let wanted: Option<HashSet<u64>> = ids.map(|v| v.iter().copied().collect());
    let filter = cfg.filter.trim().to_ascii_lowercase();
    let low: Vec<Credentials> = plan.columns.iter().zip(plan.sessions.iter()).filter(|(c, s)| c.level == Level::Low && !s.is_empty()).map(|(_, s)| Credentials::of_lines(s)).collect();
    let mut summaries = eng.summaries();
    summaries.sort_by(|a, b| b.id.cmp(&a.id)); // newest first: keep the freshest copy
    let mut seen = HashSet::new();
    let mut out: Vec<Candidate> = Vec::new();
    let max = cfg.max_requests.clamp(1, 5000);
    for s in summaries {
        if out.len() >= max {
            break;
        }
        if let Some(w) = &wanted {
            if !w.contains(&s.id) {
                continue;
            }
        } else if !eng.in_scope(&s.host) {
            continue;
        }
        if s.state != EntryState::Done || !matches!(s.status, Some(200..=399)) {
            continue;
        }
        let m = s.method.to_ascii_uppercase();
        if matches!(m.as_str(), "OPTIONS" | "HEAD" | "CONNECT" | "TRACE") {
            continue;
        }
        if !cfg.include_unsafe && !matches!(m.as_str(), "GET") {
            continue;
        }
        if cfg.skip_static && wanted.is_none() && STATIC_EXT.contains(&s.ext.to_ascii_lowercase().as_str()) {
            continue;
        }
        let origin = Target { host: s.host.clone(), port: s.port, tls: s.tls }.origin();
        let url = format!("{origin}{}", s.full_path());
        if !filter.is_empty() && !url.to_ascii_lowercase().contains(&filter) {
            continue;
        }
        let key = endpoint_key(&m, &origin, &s.path, &s.query);
        if seen.contains(&key) {
            continue;
        }
        let Some(Some(c)) = eng.with_entry(s.id, |e| e.response.as_ref().map(|r| Candidate { history_id: s.id, target: e.target.clone(), request: e.request.clone(), response: r.clone() })) else { continue };
        if low.iter().any(|l| l.used_by(&c.request)) {
            continue; // sent as a low-privilege user: an older copy (as you) may still qualify
        }
        seen.insert(key);
        out.push(c);
    }
    out.reverse();
    out
}

/// An identity's credentials, to recognise requests sent with them.
struct Credentials {
    cookies: Vec<(String, String)>,
    other: Vec<(String, String)>,
}

impl Credentials {
    fn of_lines(lines: &[String]) -> Self {
        let mut cookies = Vec::new();
        let mut other = Vec::new();
        for l in lines {
            let l = crate::vault::expand(l);
            let Some((k, v)) = l.split_once(':') else { continue };
            let k = k.trim().to_ascii_lowercase();
            if k == "cookie" {
                cookies.extend(v.split(';').filter_map(|c| c.trim().split_once('=').map(|(n, x)| (n.trim().to_string(), x.trim().to_string()))));
            } else {
                other.push((k, v.trim().to_string()));
            }
        }
        Credentials { cookies, other }
    }

    /// Does `request` carry these credentials (all the session cookies, or the same token header)?
    fn used_by(&self, request: &[u8]) -> bool {
        let head = http::Head::parse(&request[..http::split_head(request)]);
        let jar: Vec<(String, String)> = head
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("cookie"))
            .flat_map(|(_, v)| v.split(';').filter_map(|c| c.trim().split_once('=').map(|(n, x)| (n.trim().to_string(), x.trim().to_string()))).collect::<Vec<_>>())
            .collect();
        let by_cookie = !self.cookies.is_empty() && self.cookies.iter().all(|c| jar.contains(c));
        let by_header = self.other.iter().any(|(k, v)| head.get(k).map_or(false, |x| x.trim() == v));
        by_cookie || by_header
    }
}

/// method + origin + path + sorted parameter names: `/item?id=1` and `/item?id=2` are one endpoint
fn endpoint_key(method: &str, origin: &str, path: &str, query: &str) -> String {
    let mut names: Vec<&str> = query.split('&').filter(|p| !p.is_empty()).map(|p| p.split('=').next().unwrap_or("")).collect();
    names.sort_unstable();
    names.dedup();
    format!("{method} {origin}{path}?{}", names.join("&"))
}

/// The key an "allowed" mark is stored under (query string ignored).
fn allow_key(method: &str, url: &str, column: &str) -> String {
    let base = url.split(['?', '#']).next().unwrap_or(url);
    format!("{} {base}|{column}", method.to_ascii_uppercase())
}

fn row_flag(cells: &[Cell], columns: &[Column]) -> Verdict {
    let mut flag = Verdict::Skipped;
    for (c, col) in cells.iter().zip(columns.iter()) {
        if col.level != Level::Low || c.allowed {
            continue;
        }
        flag = authz::worst(flag, c.verdict);
    }
    // every low identity was blocked (or there were none)
    if flag == Verdict::Skipped && cells.iter().zip(columns.iter()).any(|(_, col)| col.level == Level::Low) {
        Verdict::Enforced
    } else {
        flag
    }
}

/// Removes the named headers (lower-case names) from a request; the body stays as it was.
pub(crate) fn strip_headers(request: &[u8], names: &[String]) -> Vec<u8> {
    let sep = authz::find_head_end(request);
    let head = String::from_utf8_lossy(&request[..sep.0]);
    let lines: Vec<String> = head
        .split('\n')
        .map(|l| l.trim_end_matches('\r').to_string())
        .enumerate()
        .filter(|(i, l)| *i == 0 || !l.split_once(':').map_or(false, |(k, _)| names.iter().any(|n| n == &k.trim().to_ascii_lowercase())))
        .map(|(_, l)| l)
        .collect();
    authz::rebuild(lines, &request[sep.0..])
}

fn verdict_word(v: Verdict) -> &'static str {
    match v {
        Verdict::Bypassed => "Bypassed",
        Verdict::Unclear => "Check",
        Verdict::Enforced => "Enforced",
        Verdict::Skipped => "",
    }
}

fn cell_text(c: &Cell, col: &Column) -> String {
    let status = c.status.map(|s| s.to_string()).unwrap_or_else(|| "error".into());
    let len = c.length.map(|l| format!(" ({l} B)")).unwrap_or_default();
    if c.allowed {
        return format!("Allowed {status}{len}");
    }
    if col.level == Level::High {
        return format!("{status}{len}");
    }
    format!("{} {status}{len}", verdict_word(c.verdict))
}

fn csv_field(s: &str) -> String {
    // a leading = + - @ would run as a formula in a spreadsheet
    let s = if s.starts_with(['=', '+', '-', '@']) { format!("'{s}") } else { s.to_string() };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn col(key: &str, level: Level) -> Column {
        Column { key: key.into(), label: key.into(), role: String::new(), level }
    }
    fn cell(v: Verdict, allowed: bool) -> Cell {
        Cell { verdict: v, status: Some(200), length: Some(10), allowed, error: None }
    }

    #[test]
    fn flags_only_low_identities() {
        let cols = vec![col("admin", Level::High), col("bob", Level::Low), col("unauth", Level::Low)];
        // the admin seeing it is expected; bob too → flagged
        assert_eq!(row_flag(&[cell(Verdict::Bypassed, false), cell(Verdict::Bypassed, false), cell(Verdict::Enforced, false)], &cols), Verdict::Bypassed);
        // only the high identity matches → fine
        assert_eq!(row_flag(&[cell(Verdict::Bypassed, false), cell(Verdict::Enforced, false), cell(Verdict::Enforced, false)], &cols), Verdict::Enforced);
        // bob marked as allowed → not flagged any more
        assert_eq!(row_flag(&[cell(Verdict::Bypassed, false), cell(Verdict::Bypassed, true), cell(Verdict::Enforced, false)], &cols), Verdict::Enforced);
        assert_eq!(row_flag(&[cell(Verdict::Bypassed, false), cell(Verdict::Unclear, false), cell(Verdict::Enforced, false)], &cols), Verdict::Unclear);
    }

    #[test]
    fn endpoints_ignore_parameter_values() {
        assert_eq!(endpoint_key("GET", "https://a", "/item", "id=1&x=2"), endpoint_key("GET", "https://a", "/item", "x=9&id=7"));
        assert_ne!(endpoint_key("GET", "https://a", "/item", "id=1"), endpoint_key("GET", "https://a", "/item", ""));
        assert_ne!(endpoint_key("GET", "https://a", "/item", ""), endpoint_key("POST", "https://a", "/item", ""));
        assert_eq!(allow_key("get", "https://a/item?id=1", "bob"), allow_key("GET", "https://a/item?id=2", "bob"));
    }

    #[test]
    fn strips_credentials_keeps_body() {
        let req = b"POST /a HTTP/1.1\r\nHost: lab\r\nCookie: s=ADMIN\r\nX-Api-Key: k1\r\nAccept: */*\r\nContent-Length: 3\r\n\r\nabc".to_vec();
        let out = String::from_utf8(strip_headers(&req, &["cookie".into(), "x-api-key".into()])).unwrap();
        assert!(!out.contains("ADMIN") && !out.contains("k1") && out.contains("Accept: */*") && out.ends_with("\r\n\r\nabc"));
        let bob = String::from_utf8(authz::set_headers(out.as_bytes(), &["Cookie: s=BOB".into()])).unwrap();
        assert!(bob.contains("Cookie: s=BOB") && bob.ends_with("\r\n\r\nabc"));
    }

    #[test]
    fn recognises_requests_sent_as_an_identity() {
        let bob = Credentials::of_lines(&["Cookie: sid=BOB; theme=dark".into()]);
        assert!(bob.used_by(b"GET / HTTP/1.1
Cookie: theme=dark; sid=BOB; x=1

"));
        assert!(!bob.used_by(b"GET / HTTP/1.1
Cookie: sid=ADMIN; theme=dark

"));
        assert!(!bob.used_by(b"GET / HTTP/1.1

"));
        let api = Credentials::of_lines(&["Authorization: Bearer abc".into()]);
        assert!(api.used_by(b"GET / HTTP/1.1
Authorization: Bearer abc

"));
        assert!(!api.used_by(b"GET / HTTP/1.1
Authorization: Bearer other

"));
    }

    #[test]
    fn csv_is_spreadsheet_safe() {
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        assert_eq!(csv_field("=cmd()"), "'=cmd()");
        assert_eq!(csv_field("plain"), "plain");
    }
}
