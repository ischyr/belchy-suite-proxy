//! Intruder: templated request fuzzing with §payload§ positions.
//! Attack types: sniper, battering ram, pitchfork, cluster bomb.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};
use tokio::sync::mpsc;

use crate::client;
use crate::http::{self, MessageView, Target};

const MAX_REQUESTS: usize = 5_000_000;

#[derive(Deserialize)]
pub struct AttackConfig {
    pub target: Target,
    pub template: String,
    pub attack: String,
    pub payloads: Vec<Vec<String>>,
    pub concurrency: usize,
    pub delay_ms: u64,
    pub url_encode: bool,
    pub update_cl: bool,
    /// extra attempts when a request fails at the network/TLS level
    #[serde(default = "default_retries")]
    pub retries: usize,
    /// Session handling: run a macro before every N requests (e.g. log in with valid
    /// credentials to reset a failed-login counter). Forces one request at a time.
    #[serde(default)]
    pub macro_hook: Option<MacroHook>,
    /// Fuzzer: per-payload vulnerability category + detections against a baseline
    #[serde(default)]
    pub fuzz: Option<FuzzConfig>,
    /// human-in-the-loop CAPTCHA handling
    #[serde(default)]
    pub captcha: CaptchaOpts,
}

#[derive(Deserialize, Clone)]
#[serde(default)]
pub struct CaptchaOpts {
    /// pause the whole run when a CAPTCHA / bot challenge appears and ask you to solve it
    pub pause: bool,
    /// page that shows the CAPTCHA for `{{captcha}}` (default: the request's own URL, GET)
    pub page_url: Option<String>,
}

impl Default for CaptchaOpts {
    fn default() -> Self {
        CaptchaOpts { pause: true, page_url: None }
    }
}

#[derive(Deserialize)]
pub struct FuzzConfig {
    /// category of each payload in payload set 1 (same order)
    pub tags: Vec<String>,
    #[serde(default = "default_threshold")]
    pub time_threshold_ms: u64,
    /// extra "found" regex (custom category, or for every category)
    #[serde(default)]
    pub custom_regex: Option<String>,
    /// wordlist files appended after the payloads above, read from disk on demand
    #[serde(default)]
    pub files: Vec<FuzzFile>,
    /// keep (store, show) only results where a detection fired; forced on for big runs
    #[serde(default)]
    pub findings_only: bool,
}

#[derive(Deserialize)]
pub struct FuzzFile {
    pub path: String,
    /// detection category applied to every line of the file
    pub tag: String,
}

/// Runs bigger than this keep only findings: storing every request/response would exhaust memory.
const FINDINGS_ONLY_ABOVE: usize = 200_000;
/// Upper bound for findings-only runs (nothing but hits is kept).
const MAX_REQUESTS_FINDINGS: usize = 100_000_000;

/// A payload set: inline payloads, optionally followed by wordlist files.
enum PayloadSet {
    Mem(Vec<String>),
    Chain(Vec<String>, Vec<Arc<crate::payloadfile::FileList>>),
}

impl PayloadSet {
    fn len(&self) -> usize {
        match self {
            PayloadSet::Mem(v) => v.len(),
            PayloadSet::Chain(v, files) => v.len() + files.iter().map(|f| f.len).sum::<usize>(),
        }
    }

    fn get(&self, mut i: usize) -> String {
        match self {
            PayloadSet::Mem(v) => v.get(i).cloned().unwrap_or_default(),
            PayloadSet::Chain(v, files) => {
                if i < v.len() {
                    return v[i].clone();
                }
                i -= v.len();
                for f in files {
                    if i < f.len {
                        return f.get(i);
                    }
                    i -= f.len;
                }
                String::new()
            }
        }
    }
}

fn default_threshold() -> u64 {
    4000
}

#[derive(Deserialize)]
pub struct MacroHook {
    #[serde(rename = "macro")]
    pub def: crate::macros::MacroDef,
    /// run the macro after every `every` attack requests (0 = only before the first one)
    pub every: usize,
    /// also run it once before the first request
    #[serde(default)]
    pub before_first: bool,
    /// put the macro's cookies into the attack requests
    #[serde(default = "yes")]
    pub update_cookies: bool,
    /// keep the session cookie jar updated from attack responses too
    #[serde(default)]
    pub track_responses: bool,
}

fn yes() -> bool {
    true
}

fn default_retries() -> usize {
    2
}

#[derive(Serialize, Clone, Default)]
pub struct ResultRow {
    pub idx: usize,
    pub position: Option<usize>,
    pub payloads: Vec<String>,
    pub status: Option<u16>,
    /// full response size in bytes (as sent on the wire)
    pub length: Option<usize>,
    /// response completed, ms
    pub ms: u64,
    /// response received (first byte), ms
    pub ttfb_ms: Option<u64>,
    pub error: Option<String>,
    pub timeout: bool,
    /// decoded (de-chunked / decompressed) body size
    pub body_len: Option<usize>,
    pub words: Option<usize>,
    pub lines: Option<usize>,
    pub mime: String,
    pub title: Option<String>,
    pub location: Option<String>,
    /// summary of the macro that ran right before this request, e.g. "✓ 200 302" or "✗ …"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub macro_run: Option<String>,
    /// Fuzzer: vulnerability category of the payload
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    /// Fuzzer: what the response showed (SQL error, file contents, delay, …)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finding: Option<String>,
}

/// One stored request/response pair of an attack.
struct ResultData {
    request: Vec<u8>,
    response: Option<Vec<u8>>,
}

/// Grep – Match (count occurrences) or Grep – Extract (first capture group) rule.
#[derive(Deserialize, Clone)]
pub struct GrepRule {
    pub pattern: String,
    #[serde(default)]
    pub regex: bool,
    #[serde(default)]
    pub case_sensitive: bool,
    #[serde(default)]
    pub extract: bool,
    /// "response" (default) | "body" | "headers" | "request" | "any"
    #[serde(default)]
    pub scope: String,
}

#[derive(Serialize)]
pub struct GrepRow {
    pub idx: usize,
    /// per rule: match count (number) or extracted text (string / null)
    pub values: Vec<serde_json::Value>,
}

fn title_re() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| regex::RegexBuilder::new(r"<title[^>]*>([\s\S]*?)</title>").case_insensitive(true).build().unwrap())
}

/// Splits a raw response into its header text and decoded body text.
fn response_texts(resp: &[u8]) -> (String, String) {
    let bs = http::split_head(resp);
    let head = http::Head::parse(&resp[..bs]);
    let (body, _) = http::decode_body(&head, &resp[bs..]);
    (String::from_utf8_lossy(&resp[..bs]).into_owned(), String::from_utf8_lossy(&body).into_owned())
}

/// Fills the analysis columns (words, lines, title, …) for a response.
fn analyse(row: &mut ResultRow, resp: &[u8]) {
    let bs = http::split_head(resp);
    let head = http::Head::parse(&resp[..bs]);
    let (body, _) = http::decode_body(&head, &resp[bs..]);
    let text = String::from_utf8_lossy(&body);
    row.body_len = Some(body.len());
    row.words = Some(text.split_whitespace().count());
    row.lines = Some(if text.is_empty() { 0 } else { text.lines().count() });
    row.mime = http::mime_of(resp);
    row.location = head.get("location").map(|s| s.chars().take(300).collect());
    let snippet = &text[..text.len().min(64 * 1024)];
    row.title = title_re().captures(snippet).map(|c| {
        let t: String = c[1].split_whitespace().collect::<Vec<_>>().join(" ");
        t.chars().take(150).collect()
    });
}

fn is_timeout(err: &str) -> bool {
    let e = err.to_ascii_lowercase();
    e.contains("timed out") || e.contains("timeout")
}

#[derive(Serialize, Clone)]
struct Progress {
    id: u64,
    rows: Vec<ResultRow>,
    done: usize,
    total: usize,
    finished: bool,
}

#[derive(Serialize)]
pub struct StartInfo {
    pub id: u64,
    pub total: usize,
    pub name: String,
    /// only results with a detection are kept (Fuzzer, big runs)
    pub findings_only: bool,
}

/// Full state of an attack (used by the separate attack window).
#[derive(Serialize)]
pub struct AttackInfo {
    pub id: u64,
    pub name: String,
    pub target: Target,
    pub total: usize,
    pub done: usize,
    pub finished: bool,
    pub rows: Vec<ResultRow>,
}

#[derive(Serialize)]
pub struct ResultView {
    pub request: MessageView,
    pub response: Option<MessageView>,
}

#[derive(Clone, Copy)]
enum AttackKind {
    Sniper,
    Battering,
    Pitchfork,
    Cluster,
}

struct Plan {
    parts: Vec<String>,
    defaults: Vec<String>,
    kind: AttackKind,
    sets: Vec<PayloadSet>,
    total: usize,
    /// Fuzzer: category of each payload index in set 1 (inline tags, then one tag per file)
    tags: Vec<String>,
    file_tags: Vec<(usize, String)>, // (number of lines, tag) per file, after the inline payloads
}

impl Plan {
    /// Fuzzer category of payload `j` of set 1.
    fn tag_of(&self, j: usize) -> String {
        if j < self.tags.len() {
            return self.tags[j].clone();
        }
        let mut rest = j - self.tags.len();
        for (n, tag) in &self.file_tags {
            if rest < *n {
                return tag.clone();
            }
            rest -= n;
        }
        String::new()
    }

    fn new(cfg: &AttackConfig) -> Result<Plan, String> {
        let pieces: Vec<&str> = cfg.template.split('§').collect();
        if pieces.len() % 2 == 0 {
            return Err("Unbalanced § markers in the request template".into());
        }
        let n = (pieces.len() - 1) / 2;
        if n == 0 {
            return Err("No payload positions. Select a value and click \"Add §\".".into());
        }
        let parts: Vec<String> = pieces.iter().step_by(2).map(|s| s.to_string()).collect();
        let defaults: Vec<String> = pieces.iter().skip(1).step_by(2).map(|s| s.to_string()).collect();
        let kind = match cfg.attack.as_str() {
            "sniper" => AttackKind::Sniper,
            "battering" => AttackKind::Battering,
            "pitchfork" => AttackKind::Pitchfork,
            "cluster" => AttackKind::Cluster,
            other => return Err(format!("Unknown attack type: {other}")),
        };
        let mut sets: Vec<PayloadSet> = cfg.payloads.iter().cloned().map(PayloadSet::Mem).collect();
        let mut tags = Vec::new();
        let mut file_tags = Vec::new();
        if let Some(f) = &cfg.fuzz {
            tags = f.tags.clone();
            if !f.files.is_empty() {
                let mut lists = Vec::new();
                for ff in &f.files {
                    let l = crate::payloadfile::FileList::open(Path::new(&ff.path))?;
                    file_tags.push((l.len, ff.tag.clone()));
                    lists.push(l);
                }
                let inline = cfg.payloads.first().cloned().unwrap_or_default();
                if sets.is_empty() {
                    sets.push(PayloadSet::Mem(Vec::new()));
                }
                sets[0] = PayloadSet::Chain(inline, lists);
            }
        }
        let limit = if cfg.fuzz.is_some() { MAX_REQUESTS_FINDINGS } else { MAX_REQUESTS };
        let set_len = |i: usize| sets.get(i).map_or(0, |s| s.len());
        let total = match kind {
            AttackKind::Sniper => n.checked_mul(set_len(0)).unwrap_or(usize::MAX),
            AttackKind::Battering => set_len(0),
            AttackKind::Pitchfork => (0..n).map(set_len).min().unwrap_or(0),
            AttackKind::Cluster => {
                let mut t: usize = 1;
                for i in 0..n {
                    t = t
                        .checked_mul(set_len(i))
                        .filter(|t| *t <= limit)
                        .ok_or_else(|| format!("Cluster bomb would exceed {limit} requests"))?;
                }
                t
            }
        };
        if total == 0 {
            return Err("No payloads configured (every required payload set needs at least one entry)".into());
        }
        if total > limit {
            return Err(format!("Attack would send {total} requests (limit {limit}). Use fewer positions or a smaller list."));
        }
        Ok(Plan {
            parts,
            defaults,
            kind,
            sets,
            total,
            tags,
            file_tags,
        })
    }

    /// The template with every position at its original value (the Fuzzer's baseline).
    fn original(&self) -> String {
        let mut text = String::new();
        for (i, part) in self.parts.iter().enumerate() {
            text.push_str(part);
            if let Some(d) = self.defaults.get(i) {
                text.push_str(d);
            }
        }
        text
    }

    fn build(&self, idx: usize, url_encode: bool) -> (Option<usize>, Vec<String>, String) {
        let enc = |p: &str| {
            if url_encode {
                crate::tools::url_encode(p, false)
            } else {
                p.to_string()
            }
        };
        let n = self.defaults.len();
        let mut values = self.defaults.clone();
        let mut used = Vec::new();
        let mut position = None;
        match self.kind {
            AttackKind::Sniper => {
                let set = &self.sets[0];
                let pos = idx / set.len();
                let p = set.get(idx % set.len());
                values[pos] = enc(&p);
                used.push(p);
                position = Some(pos + 1);
            }
            AttackKind::Battering => {
                let p = self.sets[0].get(idx);
                for v in values.iter_mut() {
                    *v = enc(&p);
                }
                used.push(p);
            }
            AttackKind::Pitchfork => {
                for (i, v) in values.iter_mut().enumerate() {
                    let p = self.sets[i].get(idx);
                    *v = enc(&p);
                    used.push(p);
                }
            }
            AttackKind::Cluster => {
                let mut rem = idx;
                for (i, v) in values.iter_mut().enumerate() {
                    let s = &self.sets[i];
                    let p = s.get(rem % s.len());
                    rem /= s.len();
                    *v = enc(&p);
                    used.push(p);
                }
            }
        }
        let mut text = String::new();
        for i in 0..n {
            text.push_str(&self.parts[i]);
            text.push_str(&values[i]);
        }
        text.push_str(&self.parts[n]);
        (position, used, text)
    }
}

struct Attack {
    name: String,
    target: Target,
    total: usize,
    cancel: AtomicBool,
    finished: AtomicBool,
    /// requests completed (in findings-only runs more than rows.len())
    done: AtomicUsize,
    rows: Mutex<Vec<ResultRow>>,
    results: Mutex<HashMap<usize, Arc<ResultData>>>,
}

fn attack_label(kind: &str) -> &'static str {
    match kind {
        "sniper" => "Sniper",
        "battering" => "Battering ram",
        "pitchfork" => "Pitchfork",
        "cluster" => "Cluster bomb",
        _ => "Attack",
    }
}

pub struct Intruder {
    next: AtomicU64,
    attacks: Mutex<HashMap<u64, Arc<Attack>>>,
}

impl Intruder {
    pub fn new() -> Self {
        Self {
            next: AtomicU64::new(0),
            attacks: Mutex::new(HashMap::new()),
        }
    }

    /// The attack's display name (for notifications).
    pub fn attack_name(&self, id: u64) -> Option<String> {
        self.attacks.lock().get(&id).map(|a| a.name.clone())
    }

    pub fn start(&self, app: AppHandle, timeout: Duration, cfg: AttackConfig, oob: Option<Arc<crate::oob::Oob>>) -> Result<StartInfo, String> {
        let plan = Arc::new(Plan::new(&cfg)?);
        let total = plan.total;
        let id = self.next.fetch_add(1, Ordering::SeqCst) + 1;
        let name = format!("#{id} {} · {}", attack_label(&cfg.attack), cfg.target.host);
        let attack = Arc::new(Attack {
            name: name.clone(),
            target: cfg.target.clone(),
            total,
            cancel: AtomicBool::new(false),
            finished: AtomicBool::new(false),
            done: AtomicUsize::new(0),
            rows: Mutex::new(Vec::new()),
            results: Mutex::new(HashMap::new()),
        });
        // big Fuzzer runs keep only the hits (rows + stored request/response)
        let findings_only = cfg.fuzz.as_ref().map_or(false, |f| f.findings_only || total > FINDINGS_ONLY_ABOVE);
        if cfg.fuzz.is_none() && total > MAX_REQUESTS {
            return Err(format!("Attack would exceed {MAX_REQUESTS} requests"));
        }

        let custom_re = match cfg.fuzz.as_ref().and_then(|f| f.custom_regex.as_ref()).filter(|r| !r.trim().is_empty()) {
            Some(r) => Some(regex::RegexBuilder::new(r).case_insensitive(true).build().map_err(|e| format!("Detection regex: {e}"))?),
            None => None,
        };
        if let Some(f) = &cfg.fuzz {
            if cfg.attack != "sniper" || f.tags.len() != cfg.payloads.first().map_or(0, |p| p.len()) {
                return Err("Fuzzer: every payload needs a category (sniper attack)".into());
            }
        }
        let custom_re = Arc::new(custom_re);
        let baseline: Arc<tokio::sync::OnceCell<Option<crate::fuzz::Baseline>>> = Arc::new(tokio::sync::OnceCell::new());
        if let Some(h) = &cfg.macro_hook {
            h.def.validate().map_err(|e| format!("Macro “{}”: {e}", h.def.name))?;
            if h.every == 0 && !h.before_first {
                return Err("Macro: choose how often it runs (every N requests and/or before the first request)".into());
            }
        }
        // registered only once everything is valid
        self.attacks.lock().insert(id, attack.clone());
        // Some(row) = keep it; None = counted but not kept (findings-only runs)
        let (tx, mut rx) = mpsc::unbounded_channel::<Option<ResultRow>>();
        let next = Arc::new(AtomicUsize::new(0));
        // a macro has to run *between* attack requests in order → one request at a time
        let workers = if cfg.macro_hook.is_some() { 1 } else { cfg.concurrency.clamp(1, 200).min(total) };
        let cfg = Arc::new(cfg);
        let cap = Arc::new(crate::captcha::RunCaptcha::new(format!("Intruder #{id}")));

        let kind = if cfg.fuzz.is_some() { "fuzzer" } else { "intruder" };
        let job = crate::jobs::begin(crate::jobs::Start {
            kind,
            id: id.to_string(),
            title: format!("{} #{id} · {}", if cfg.fuzz.is_some() { "Fuzzer" } else { "Intruder" }, attack_label(&cfg.attack)),
            target: cfg.target.origin(),
            view: kind,
            total: total as u64,
            ..Default::default()
        });

        for _ in 0..workers {
            let hold = job.handle();
            let (plan, attack, next, tx, cfg, cap) = (plan.clone(), attack.clone(), next.clone(), tx.clone(), cfg.clone(), cap.clone());
            let (baseline, custom_re, oob) = (baseline.clone(), custom_re.clone(), oob.clone());
            tauri::async_runtime::spawn(async move {
                // Fuzzer: one baseline request (the unmodified template), shared by every worker
                if cfg.fuzz.is_some() {
                    baseline
                        .get_or_init(|| async {
                            let raw = http::text_to_message(&plan.original(), cfg.update_cl, true);
                            crate::throttle::wait(&cfg.target.host).await;
                            let started = Instant::now();
                            client::send(&cfg.target, &raw, timeout).await.ok().map(|ex| crate::fuzz::baseline(&ex.response, started.elapsed().as_millis() as u64))
                        })
                        .await;
                }
                // session handling state (cookie jar + variables) shared with the macro runs
                let mut session = crate::macros::Session::default();
                loop {
                    hold.gate(|| attack.cancel.load(Ordering::SeqCst)).await;
                    if attack.cancel.load(Ordering::SeqCst) {
                        break;
                    }
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    if i >= plan.total {
                        break;
                    }
                    let (position, payloads, mut text) = plan.build(i, cfg.url_encode);
                    // {{oob}} → a fresh callback URL per request, correlated to this Fuzzer payload
                    if let Some(oob) = &oob {
                        // url-encoding (on by default) turns {{oob}} into %7B%7Boob%7D%7D — undo that first
                        if cfg.url_encode && text.to_ascii_uppercase().contains("%7B%7BOOB%7D%7D") {
                            let mut s = String::with_capacity(text.len());
                            let (mut rest, needle) = (text.as_str(), "%7b%7boob%7d%7d");
                            while let Some(i) = rest.to_ascii_lowercase().find(needle) {
                                s.push_str(&rest[..i]);
                                s.push_str("{{oob}}");
                                rest = &rest[i + needle.len()..];
                            }
                            s.push_str(rest);
                            text = s;
                        }
                        if crate::oob::Oob::has_token(&text) {
                            let (_, p, _) = http::request_line_parts(text.as_bytes());
                            let label = format!("Fuzzer {} ({})", cfg.target.origin(), payloads.first().map(|s| s.as_str()).unwrap_or(""));
                            text = oob.expand(&text, &label, &format!("{}{p}", cfg.target.origin()), Some(cfg.target.clone()), None).0;
                        }
                    }
                    let mut macro_run = None;
                    if let Some(hook) = &cfg.macro_hook {
                        let due = (i == 0 && hook.before_first) || (hook.every > 0 && i > 0 && i % hook.every == 0);
                        if due {
                            let mut statuses: Vec<String> = Vec::new();
                            let r = crate::macros::run_flow(&hook.def, timeout, &mut session, &attack.cancel, Some(&hold), |row, _| {
                                statuses.push(row.status.map_or_else(|| "ERR".to_string(), |s| s.to_string()));
                            })
                            .await;
                            macro_run = Some(match r {
                                Ok(0) => format!("✓ {}", statuses.join(" ")),
                                Ok(n) => format!("⚠ {n} failed · {}", statuses.join(" ")),
                                Err(e) => format!("✗ {e}"),
                            });
                            if attack.cancel.load(Ordering::SeqCst) {
                                break;
                            }
                        }
                        text = session.substitute(&text, &[("n", (i + 1).to_string())]);
                        if hook.update_cookies {
                            text = crate::macros::apply_cookies(&text, &session.cookies_for(&cfg.target.host));
                        }
                    }
                    // {{captcha}}: show the page's CAPTCHA and put the answer in this request
                    if crate::captcha::has_placeholder(&text) {
                        let (_, p, q) = http::request_line_parts(text.as_bytes());
                        let page = cfg.captcha.page_url.clone().filter(|u| !u.trim().is_empty()).unwrap_or_else(|| format!("{}{p}{}", cfg.target.origin(), if q.is_empty() { String::new() } else { format!("?{q}") }));
                        match cap.solve_value(&cfg.target, &page, &text, timeout, &attack.cancel).await {
                            Ok((v, cookies)) => text = crate::macros::apply_cookies(&crate::captcha::substitute(&text, &v), &cookies),
                            Err(_) if attack.cancel.load(Ordering::SeqCst) => break,
                            Err(_) => {}
                        }
                    }
                    let build = |ov: &crate::captcha::Overrides| {
                        let t = if ov.gen > 0 { crate::captcha::apply_overrides(&text, ov) } else { text.clone() };
                        http::text_to_message(&crate::hackvertor::apply(&t), cfg.update_cl, true)
                    };
                    let mut ov = cap.current();
                    let mut raw = build(&ov);
                    let mut started;
                    let mut result;
                    let mut solves = 0;
                    loop {
                        if cfg.captcha.pause {
                            cap.wait_turn().await; // a CAPTCHA prompt is open: hold every worker
                            let now = cap.current();
                            if now.gen != ov.gen {
                                ov = now;
                                raw = build(&ov);
                            }
                        }
                        crate::throttle::wait(&cfg.target.host).await;
                        started = Instant::now();
                        result = client::send(&cfg.target, &raw, timeout).await;
                        for attempt in 1..=cfg.retries.min(10) {
                            if result.is_ok() || attack.cancel.load(Ordering::SeqCst) {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(250 * attempt as u64)).await;
                            result = client::send(&cfg.target, &raw, timeout).await;
                        }
                        let Ok(ex) = &result else { break };
                        if !cfg.captcha.pause || solves >= 3 {
                            break;
                        }
                        let (_, p, q) = http::request_line_parts(&raw);
                        let url = format!("{}{p}{}", cfg.target.origin(), if q.is_empty() { String::new() } else { format!("?{q}") });
                        match cap.check(&cfg.target, &url, &ex.response, ov.gen, &attack.cancel, false).await {
                            crate::captcha::Outcome::Keep => break,
                            crate::captcha::Outcome::Retry => {
                                solves += 1;
                                ov = cap.current();
                                raw = build(&ov);
                            }
                            crate::captcha::Outcome::Stop => {
                                attack.cancel.store(true, Ordering::SeqCst);
                                break;
                            }
                        }
                    }
                    let set_len = plan.sets.first().map_or(1, |s| s.len().max(1));
                    let (row, data) = match result {
                        Ok(ex) => {
                            let mut row = ResultRow {
                                idx: i,
                                position,
                                payloads,
                                status: Some(ex.status),
                                length: Some(ex.response.len()),
                                ms: ex.duration.as_millis() as u64,
                                ttfb_ms: Some(ex.ttfb.as_millis() as u64),
                                macro_run: macro_run.clone(),
                                ..Default::default()
                            };
                            analyse(&mut row, &ex.response);
                            if let Some(f) = &cfg.fuzz {
                                let tag = plan.tag_of(i % set_len);
                                let payload = row.payloads.first().cloned().unwrap_or_default();
                                row.finding = crate::fuzz::detect(&tag, &payload, &ex.response, row.ms, baseline.get().and_then(|b| b.as_ref()), f.time_threshold_ms, (*custom_re).as_ref());
                                row.tag = Some(tag);
                            }
                            if cfg.macro_hook.as_ref().map_or(false, |h| h.track_responses) {
                                session.absorb_set_cookies(&cfg.target.host, &ex.response);
                            }
                            (row, ResultData { request: raw, response: Some(ex.response) })
                        }
                        Err(e) => {
                            let error = format!("{e:#}");
                            let row = ResultRow {
                                idx: i,
                                position,
                                payloads,
                                ms: started.elapsed().as_millis() as u64,
                                timeout: is_timeout(&error),
                                error: Some(error),
                                macro_run: macro_run.clone(),
                                tag: cfg.fuzz.as_ref().map(|_| plan.tag_of(i % set_len)),
                                ..Default::default()
                            };
                            (row, ResultData { request: raw, response: None })
                        }
                    };
                    let keep = !findings_only || row.finding.is_some();
                    if keep {
                        attack.results.lock().insert(i, Arc::new(data));
                    }
                    if tx.send(keep.then_some(row)).is_err() {
                        break;
                    }
                    if cfg.delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(cfg.delay_ms)).await;
                    }
                }
            });
        }
        drop(tx);

        let rec = attack.clone();
        tauri::async_runtime::spawn(async move {
            let mut done = 0usize;
            let mut emitted = 0usize;
            let mut found = 0usize;
            let jh = job.handle();
            let mut buf: Vec<ResultRow> = Vec::new();
            let mut tick = tokio::time::interval(Duration::from_millis(150));
            loop {
                tokio::select! {
                    r = rx.recv() => match r {
                        Some(msg) => {
                            done += 1;
                            rec.done.store(done, Ordering::Relaxed);
                            if let Some(row) = msg {
                                found += row.finding.is_some() as usize;
                                rec.rows.lock().push(row.clone());
                                buf.push(row);
                            }
                        }
                        None => {
                            rec.finished.store(true, Ordering::SeqCst);
                            jh.progress(done, total);
                            jh.found(found);
                            job.end(done < total && rec.cancel.load(Ordering::SeqCst), None);
                            let _ = app.emit("intruder:progress", Progress { id, rows: std::mem::take(&mut buf), done, total, finished: true });
                            break;
                        }
                    },
                    _ = tick.tick() => {
                        // also report progress when nothing was kept (findings-only runs)
                        if !buf.is_empty() || done != emitted {
                            emitted = done;
                            jh.progress(done, total);
                            jh.found(found);
                            let _ = app.emit("intruder:progress", Progress { id, rows: std::mem::take(&mut buf), done, total, finished: false });
                        }
                    }
                }
            }
        });

        Ok(StartInfo { id, total, name, findings_only })
    }

    pub fn info(&self, id: u64) -> Option<AttackInfo> {
        let a = self.attacks.lock().get(&id)?.clone();
        let rows = a.rows.lock().clone();
        Some(AttackInfo {
            id,
            name: a.name.clone(),
            target: a.target.clone(),
            total: a.total,
            done: a.done.load(Ordering::Relaxed).max(rows.len()),
            finished: a.finished.load(Ordering::SeqCst),
            rows,
        })
    }

    pub fn stop(&self, id: u64) {
        if let Some(a) = self.attacks.lock().get(&id) {
            a.cancel.store(true, Ordering::SeqCst);
        }
    }

    pub fn get(&self, id: u64, idx: usize) -> Option<ResultView> {
        let attack = self.attacks.lock().get(&id)?.clone();
        let data = attack.results.lock().get(&idx).cloned()?;
        Some(ResultView {
            request: http::view(&data.request),
            response: data.response.as_deref().map(http::view),
        })
    }

    /// Evaluates grep rules against stored results (all of them, or only `idxs`).
    /// Responses are decoded (chunked / gzip / deflate / br) before matching.
    pub fn grep(&self, id: u64, rules: &[GrepRule], idxs: Option<Vec<usize>>) -> Result<Vec<GrepRow>, String> {
        let attack = self.attacks.lock().get(&id).cloned().ok_or("Unknown attack")?;
        let compiled = rules
            .iter()
            .map(|r| {
                let pat = if r.regex { r.pattern.clone() } else { regex::escape(&r.pattern) };
                regex::RegexBuilder::new(&pat)
                    .case_insensitive(!r.case_sensitive)
                    .size_limit(1 << 22)
                    .build()
                    .map_err(|e| format!("Invalid regex “{}”: {e}", r.pattern))
            })
            .collect::<Result<Vec<_>, _>>()?;

        let mut ids: Vec<usize> = match idxs {
            Some(v) => v,
            None => attack.results.lock().keys().copied().collect(),
        };
        ids.sort_unstable();
        let mut out = Vec::with_capacity(ids.len());
        for idx in ids {
            // clone the Arc and release the lock so running workers are never blocked
            let Some(data) = attack.results.lock().get(&idx).cloned() else { continue };
            let req_text = String::from_utf8_lossy(&data.request).into_owned();
            let (head, body) = data.response.as_deref().map(response_texts).unwrap_or_default();
            let mut values = Vec::with_capacity(rules.len());
            for (rule, re) in rules.iter().zip(&compiled) {
                let combined;
                let text: &str = match rule.scope.as_str() {
                    "body" => &body,
                    "headers" => &head,
                    "request" => &req_text,
                    "any" => {
                        combined = format!("{req_text}\n{head}{body}");
                        &combined
                    }
                    _ => {
                        combined = format!("{head}{body}");
                        &combined
                    }
                };
                values.push(if rule.extract {
                    re.captures(text)
                        .and_then(|c| c.get(1).or_else(|| c.get(0)))
                        .map(|m| serde_json::Value::from(m.as_str().trim().chars().take(200).collect::<String>()))
                        .unwrap_or(serde_json::Value::Null)
                } else {
                    serde_json::Value::from(re.find_iter(text).take(100_000).count())
                });
            }
            out.push(GrepRow { idx, values });
        }
        Ok(out)
    }
}
