//! Macros (like Burp Pro): recorded request flows that can be run on their own or before
//! Intruder requests.
//!
//! A macro has a list of **requests** and a **flow** of steps. Each step runs one or more of
//! the requests, in order, `repeat` times; the whole flow can loop. Example — bypass an IP
//! block that resets after a successful login:
//!
//! ```text
//! step 1: [wrong login]           × 3
//! step 2: [valid login]           × 1      ← resets the failed-attempts counter
//! step 3: [wrong login, /account] × 3
//! ```
//!
//! Between requests a **session** carries state:
//!  * a cookie jar — `Set-Cookie` from responses updates the `Cookie` header of later requests;
//!  * variables — regex extractions from responses (e.g. a CSRF token) replace `{{name}}` in
//!    later requests. Built-ins: `{{i}}` (repeat number in the step), `{{loop}}`, `{{n}}`.
//!
//! A request can also run a **custom action** (see `scripts.rs`) before it is sent (to edit the
//! request, e.g. sign it) and after its response (to extract variables or `fail()` the run).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};

use crate::client;
use crate::http::{self, Head, MessageView, Target};

/// Hard cap on requests per macro run, so a typo in a repeat count can't run forever.
const MAX_RUN_REQUESTS: u64 = 100_000;
const KEEP_RUNS: usize = 12;

fn one() -> u32 {
    1
}
fn yes() -> bool {
    true
}

/// "Derive a parameter from the response": first capture group (or the whole match) → variable.
#[derive(Deserialize, Serialize, Clone, Debug, Default)]
pub struct Extract {
    pub var: String,
    pub pattern: String,
    /// "response" (default) | "body" | "headers"
    #[serde(default)]
    pub scope: String,
}

#[derive(Deserialize, Serialize, Clone, Debug)]
pub struct MacroRequest {
    pub id: String,
    #[serde(default)]
    pub name: String,
    pub target: Target,
    pub text: String,
    #[serde(default)]
    pub extract: Vec<Extract>,
    /// custom action run just before sending (may replace the request / set variables)
    #[serde(default)]
    pub before: Option<crate::scripts::Hook>,
    /// custom action run on the response (may set variables / stop the run)
    #[serde(default)]
    pub after: Option<crate::scripts::Hook>,
}

#[derive(Deserialize, Serialize, Clone, Debug)]
pub struct Step {
    /// request ids, run in this order
    pub requests: Vec<String>,
    #[serde(default = "one")]
    pub repeat: u32,
}

#[derive(Deserialize, Serialize, Clone, Debug)]
pub struct MacroDef {
    #[serde(default)]
    pub name: String,
    pub requests: Vec<MacroRequest>,
    pub steps: Vec<Step>,
    /// run the whole flow this many times
    #[serde(default = "one")]
    pub loops: u32,
    #[serde(default = "yes")]
    pub cookie_jar: bool,
    #[serde(default = "yes")]
    pub update_cl: bool,
    #[serde(default)]
    pub stop_on_error: bool,
    #[serde(default)]
    pub delay_ms: u64,
    /// variables the run starts with (Repeater / custom-action session variables)
    #[serde(default)]
    pub vars: HashMap<String, String>,
}

impl MacroDef {
    /// Number of requests one run sends.
    pub fn total(&self) -> u64 {
        let per_loop: u64 = self.steps.iter().map(|s| s.repeat as u64 * s.requests.len() as u64).sum();
        per_loop.saturating_mul(self.loops.max(1) as u64)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.steps.iter().all(|s| s.requests.is_empty() || s.repeat == 0) {
            return Err("The flow is empty: add a step with at least one request.".into());
        }
        for s in &self.steps {
            for id in &s.requests {
                if !self.requests.iter().any(|r| &r.id == id) {
                    return Err(format!("A step uses a request that no longer exists ({id})."));
                }
            }
        }
        for r in &self.requests {
            if r.target.host.trim().is_empty() {
                return Err(format!("Request “{}” has no target host.", r.name));
            }
            for x in &r.extract {
                if x.var.trim().is_empty() || x.pattern.is_empty() {
                    continue;
                }
                regex::Regex::new(&x.pattern).map_err(|e| format!("Invalid regex for {{{{{}}}}}: {e}", x.var))?;
            }
            for h in [&r.before, &r.after].into_iter().flatten() {
                if h.code.trim().is_empty() {
                    return Err(format!("The custom action “{}” on request “{}” is empty.", h.name, r.name));
                }
            }
        }
        if self.total() > MAX_RUN_REQUESTS {
            return Err(format!("This flow would send {} requests (limit {MAX_RUN_REQUESTS}).", self.total()));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------- session

/// Cookie jar + variables shared by the requests of a run (or an Intruder attack).
#[derive(Default, Clone, Serialize)]
pub struct Session {
    /// host → ordered (name, value)
    pub cookies: HashMap<String, Vec<(String, String)>>,
    pub vars: HashMap<String, String>,
    /// browser cookies / User-Agent picked up after a CAPTCHA was solved (kept across runs)
    #[serde(skip)]
    pub captcha: crate::captcha::Overrides,
}

impl Session {
    fn jar_key(host: &str) -> String {
        host.trim().trim_end_matches('.').to_ascii_lowercase()
    }

    /// Cookies that apply to `host` (exact host, plus parent domains it is a subdomain of).
    pub fn cookies_for(&self, host: &str) -> Vec<(String, String)> {
        let host = Self::jar_key(host);
        let mut out: Vec<(String, String)> = Vec::new();
        let mut keys: Vec<&String> = self.cookies.keys().filter(|k| host == **k || host.ends_with(&format!(".{k}"))).collect();
        keys.sort_by_key(|k| k.len()); // more specific hosts override parent domains
        for k in keys {
            for (n, v) in &self.cookies[k] {
                match out.iter_mut().find(|(on, _)| on == n) {
                    Some(slot) => slot.1 = v.clone(),
                    None => out.push((n.clone(), v.clone())),
                }
            }
        }
        out
    }

    /// Sets one cookie for `host` (replacing a same-name one).
    pub fn set_cookie(&mut self, host: &str, name: &str, value: &str) {
        let jar = self.cookies.entry(Self::jar_key(host)).or_default();
        jar.retain(|(n, _)| n != name);
        jar.push((name.to_string(), value.to_string()));
    }

    /// Stores the `Set-Cookie` headers of a response (expired / deleted cookies are removed).
    pub fn absorb_set_cookies(&mut self, host: &str, response: &[u8]) {
        let head = Head::parse(&response[..http::split_head(response)]);
        for (k, v) in &head.headers {
            if !k.eq_ignore_ascii_case("set-cookie") {
                continue;
            }
            let mut parts = v.split(';');
            let Some((name, value)) = parts.next().and_then(|nv| nv.split_once('=')) else { continue };
            let (name, value) = (name.trim().to_string(), value.trim().to_string());
            if name.is_empty() {
                continue;
            }
            let mut domain = None;
            let mut expired = false;
            for attr in parts {
                let (an, av) = attr.split_once('=').map_or((attr.trim(), ""), |(a, b)| (a.trim(), b.trim()));
                if an.eq_ignore_ascii_case("domain") && !av.is_empty() {
                    domain = Some(av.trim_start_matches('.').to_string());
                } else if an.eq_ignore_ascii_case("max-age") && av.parse::<i64>().map_or(false, |n| n <= 0) {
                    expired = true;
                } else if an.eq_ignore_ascii_case("expires") && av.contains("1970") {
                    expired = true;
                }
            }
            let key = Self::jar_key(domain.as_deref().unwrap_or(host));
            let jar = self.cookies.entry(key).or_default();
            jar.retain(|(n, _)| n != &name);
            if !expired {
                jar.push((name, value));
            }
        }
    }

    /// Replaces `{{var}}` placeholders (unknown names are left untouched).
    pub fn substitute(&self, text: &str, builtins: &[(&str, String)]) -> String {
        if !text.contains("{{") {
            return text.to_string();
        }
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(start) = rest.find("{{") {
            out.push_str(&rest[..start]);
            let after = &rest[start + 2..];
            match after.find("}}") {
                Some(end) if end <= 64 && !after[..end].contains('\n') => {
                    let name = after[..end].trim();
                    let value = builtins.iter().find(|(n, _)| *n == name).map(|(_, v)| v.as_str()).or_else(|| self.vars.get(name).map(|s| s.as_str()));
                    match value {
                        Some(v) => out.push_str(v),
                        None => out.push_str(&rest[start..start + 2 + end + 2]),
                    }
                    rest = &after[end + 2..];
                }
                _ => {
                    out.push_str("{{");
                    rest = after;
                }
            }
        }
        out.push_str(rest);
        out
    }
}

/// Puts the jar's cookies into the request's `Cookie` header (same-name cookies are replaced,
/// new ones appended; a `Cookie` header is added after `Host` when there is none).
pub fn apply_cookies(text: &str, cookies: &[(String, String)]) -> String {
    if cookies.is_empty() {
        return text.to_string();
    }
    let (head, body, sep) = match text.find("\n\n") {
        Some(i) => (&text[..i], &text[i + 2..], "\n\n"),
        None => (text.trim_end_matches('\n'), "", "\n\n"),
    };
    let mut lines: Vec<String> = head.split('\n').map(|l| l.trim_end_matches('\r').to_string()).collect();
    let pos = lines.iter().skip(1).position(|l| l.split_once(':').map_or(false, |(k, _)| k.trim().eq_ignore_ascii_case("cookie"))).map(|p| p + 1);
    match pos {
        Some(i) => {
            let value = lines[i].split_once(':').map(|x| x.1).unwrap_or("").trim().to_string();
            let mut pairs: Vec<(String, String)> = value
                .split(';')
                .filter(|p| !p.trim().is_empty())
                .map(|p| match p.split_once('=') {
                    Some((n, v)) => (n.trim().to_string(), v.trim().to_string()),
                    None => (p.trim().to_string(), String::new()),
                })
                .collect();
            for (n, v) in cookies {
                match pairs.iter_mut().find(|(pn, _)| pn == n) {
                    Some(slot) => slot.1 = v.clone(),
                    None => pairs.push((n.clone(), v.clone())),
                }
            }
            let joined = pairs.iter().map(|(n, v)| format!("{n}={v}")).collect::<Vec<_>>().join("; ");
            let name = lines[i].split_once(':').map(|x| x.0.to_string()).unwrap_or_else(|| "Cookie".into());
            lines[i] = format!("{name}: {joined}");
        }
        None => {
            let joined = cookies.iter().map(|(n, v)| format!("{n}={v}")).collect::<Vec<_>>().join("; ");
            let host_line = lines.iter().position(|l| l.to_ascii_lowercase().starts_with("host:"));
            let at = host_line.map_or(lines.len(), |i| i + 1);
            lines.insert(at.max(1), format!("Cookie: {joined}"));
        }
    }
    format!("{}{sep}{body}", lines.join("\n"))
}

pub(crate) fn extract_vars(rules: &[Extract], response: &[u8]) -> Vec<(String, Option<String>)> {
    if rules.is_empty() {
        return Vec::new();
    }
    let bs = http::split_head(response);
    let head = Head::parse(&response[..bs]);
    let (body, _) = http::decode_body(&head, &response[bs..]);
    let head_text = String::from_utf8_lossy(&response[..bs]);
    let body_text = String::from_utf8_lossy(&body);
    rules
        .iter()
        .filter(|r| !r.var.trim().is_empty() && !r.pattern.is_empty())
        .map(|r| {
            let hay = match r.scope.as_str() {
                "body" => body_text.to_string(),
                "headers" => head_text.to_string(),
                _ => format!("{head_text}{body_text}"),
            };
            let v = regex::Regex::new(&r.pattern).ok().and_then(|re| {
                re.captures(&hay).and_then(|c| c.get(1).or_else(|| c.get(0))).map(|m| m.as_str().to_string())
            });
            (r.var.trim().to_string(), v)
        })
        .collect()
}

// ---------------------------------------------------------------------------- running

/// One executed request of a run.
#[derive(Serialize, Clone, Default)]
pub struct StepRow {
    pub idx: usize,
    pub loop_no: u32,
    pub step: usize,
    pub iter: u32,
    pub request_id: String,
    pub name: String,
    pub method: String,
    pub url: String,
    pub status: Option<u16>,
    pub length: Option<usize>,
    pub ms: u64,
    pub error: Option<String>,
    /// variables extracted from this response (name, value or null when the regex didn't match)
    pub vars: Vec<(String, Option<String>)>,
    /// cookies set by this response
    pub set_cookies: Vec<String>,
    /// output of the request's custom actions (`log()` / `show()`, failures)
    pub script: Vec<String>,
}

/// What a request's custom action sees (the same fields Repeater passes, plus the run position).
fn hook_ctx(def: &MacroDef, req: &MacroRequest, phase: &str, text: &str, session: &Session, pos: (u32, usize, u32, usize)) -> serde_json::Value {
    let (loop_no, step, iter, n) = pos;
    let (_, p, q) = http::request_line_parts(text.as_bytes());
    serde_json::json!({
        "source": "macro",
        "phase": phase,
        "macro": def.name,
        "name": req.name,
        "request": text,
        "target": req.target,
        "url": format!("{}{p}{}", req.target.origin(), if q.is_empty() { String::new() } else { format!("?{q}") }),
        "vars": session.vars,
        "loop": loop_no,
        "step": step,
        "iter": iter,
        "n": n,
    })
}

/// Runs one custom action of a macro request. `Err` stops the run (stopped, script error or
/// `fail()`); the variables it set are put in the session either way.
async fn run_hook(hook: &crate::scripts::Hook, ctx: serde_json::Value, session: &mut Session, cancel: &AtomicBool, log: &mut Vec<String>) -> Result<Option<String>, String> {
    let out = crate::scripts::run(hook, ctx, cancel).await?;
    log.extend(out.log.iter().map(|l| l.chars().take(2000).collect::<String>()));
    for (k, v) in &out.vars {
        session.vars.insert(k.clone(), v.clone());
    }
    if let Some(e) = out.error {
        log.push(format!("error: {e}"));
        return Err(format!("Custom action “{}” failed: {e}", hook.name));
    }
    if let Some(f) = out.fail {
        log.push(format!("fail: {f}"));
        return Err(format!("Stopped by “{}”: {f}", hook.name));
    }
    Ok(out.request)
}

pub struct Exchange {
    pub request: Vec<u8>,
    pub response: Option<Vec<u8>>,
}

/// Runs a macro flow with `session`, calling `on_row` after every request.
/// Returns the number of failed requests, or an error when stopped early.
pub async fn run_flow(
    def: &MacroDef,
    timeout: Duration,
    session: &mut Session,
    cancel: &AtomicBool,
    job: Option<&crate::jobs::Handle>,
    mut on_row: impl FnMut(StepRow, Exchange),
) -> Result<usize, String> {
    def.validate()?;
    let by_id: HashMap<&str, &MacroRequest> = def.requests.iter().map(|r| (r.id.as_str(), r)).collect();
    let mut idx = 0usize;
    let mut failed = 0usize;
    let pause = crate::captcha::pause_macros();
    let cap = crate::captcha::RunCaptcha::new(format!("Macro “{}”", def.name));
    *cap.overrides.lock() = session.captcha.clone();
    // the last page that showed a CAPTCHA (where `{{captcha}}` is solved)
    let mut captcha_page: Option<String> = None;
    for (k, v) in &def.vars {
        session.vars.entry(k.clone()).or_insert_with(|| v.clone());
    }
    for loop_no in 1..=def.loops.max(1) {
        for (si, step) in def.steps.iter().enumerate() {
            for iter in 1..=step.repeat {
                for rid in &step.requests {
                    if let Some(j) = job {
                        j.gate(|| cancel.load(Ordering::SeqCst)).await;
                    }
                    if cancel.load(Ordering::SeqCst) {
                        return Err("Stopped".into());
                    }
                    let Some(req) = by_id.get(rid.as_str()) else { continue };
                    let builtins = [("i", iter.to_string()), ("loop", loop_no.to_string()), ("n", (idx + 1).to_string())];
                    // {{variables}}, vault secrets, then Hackvertor tags (`<@url>{{csrf}}<@/url>`)
                    let mut text = crate::hackvertor::apply(&crate::vault::expand(&session.substitute(&req.text, &builtins)));
                    if def.cookie_jar {
                        text = apply_cookies(&text, &session.cookies_for(&req.target.host));
                    }
                    if pause && crate::captcha::has_placeholder(&text) {
                        let (_, p, q) = http::request_line_parts(text.as_bytes());
                        let page = captcha_page.clone().unwrap_or_else(|| format!("{}{p}{}", req.target.origin(), if q.is_empty() { String::new() } else { format!("?{q}") }));
                        let (v, cookies) = cap.solve_value(&req.target, &page, &text, timeout, cancel).await?;
                        text = crate::macros::apply_cookies(&crate::captcha::substitute(&text, &v), &cookies);
                        if def.cookie_jar {
                            for (n, v) in &cookies {
                                session.set_cookie(&req.target.host, n, v);
                            }
                        }
                    }
                    let ov = cap.current();
                    if ov.gen > 0 {
                        text = crate::captcha::apply_overrides(&text, &ov);
                    }
                    let pos = (loop_no, si + 1, iter, idx + 1);
                    let mut script_log: Vec<String> = Vec::new();
                    if let Some(hook) = &req.before {
                        let ctx = hook_ctx(def, req, "before", &text, session, pos);
                        if let Some(t) = run_hook(hook, ctx, session, cancel, &mut script_log).await? {
                            text = t;
                        }
                    }
                    let mut raw = http::text_to_message(&text, def.update_cl, true);
                    let (method, path, query) = http::request_line_parts(&raw);
                    let url = format!("{}{}{}", req.target.origin(), path, if query.is_empty() { String::new() } else { format!("?{query}") });
                    let started = Instant::now();
                    let mut hook_stop: Option<String> = None;
                    let mut row = StepRow {
                        idx,
                        loop_no,
                        step: si + 1,
                        iter,
                        request_id: req.id.clone(),
                        name: if req.name.is_empty() { format!("{method} {path}") } else { req.name.clone() },
                        method,
                        url,
                        ..Default::default()
                    };
                    crate::throttle::wait(&req.target.host).await;
                    let mut sent = client::send(&req.target, &raw, timeout).await;
                    // a bot challenge: pause, let the tester pass it in the browser, resend once
                    if pause {
                        if let Ok(ex) = &sent {
                            match crate::captcha::detect(&ex.response).map(|d| d.kind) {
                                Some(crate::captcha::Kind::Challenge) => match cap.check(&req.target, &row.url.clone(), &ex.response, cap.current().gen, cancel, true).await {
                                    crate::captcha::Outcome::Retry => {
                                        text = crate::captcha::apply_overrides(&text, &cap.current());
                                        raw = http::text_to_message(&text, def.update_cl, true);
                                        sent = client::send(&req.target, &raw, timeout).await;
                                    }
                                    crate::captcha::Outcome::Stop => return Err("Stopped".into()),
                                    crate::captcha::Outcome::Keep => {}
                                },
                                Some(_) => captcha_page = Some(row.url.clone()),
                                None => {}
                            }
                        }
                        session.captcha = cap.current();
                    }
                    let response = match sent {
                        Ok(ex) => {
                            row.status = Some(ex.status);
                            row.length = Some(ex.response.len());
                            row.ms = ex.duration.as_millis() as u64;
                            if def.cookie_jar {
                                let head = Head::parse(&ex.response[..http::split_head(&ex.response)]);
                                row.set_cookies = head
                                    .headers
                                    .iter()
                                    .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
                                    .filter_map(|(_, v)| v.split(';').next().map(|s| s.trim().chars().take(120).collect()))
                                    .collect();
                                session.absorb_set_cookies(&req.target.host, &ex.response);
                            }
                            row.vars = extract_vars(&req.extract, &ex.response);
                            for (k, v) in &row.vars {
                                if let Some(v) = v {
                                    session.vars.insert(k.clone(), v.clone());
                                }
                            }
                            if let Some(hook) = &req.after {
                                let mut ctx = hook_ctx(def, req, "after", &text, session, pos);
                                ctx["response"] = serde_json::Value::String(http::view(&ex.response).pretty);
                                ctx["status"] = serde_json::json!(ex.status);
                                ctx["ms"] = serde_json::json!(row.ms);
                                let before: HashMap<String, String> = session.vars.clone();
                                let r = run_hook(hook, ctx, session, cancel, &mut script_log).await;
                                // variables the script set show up next to the regex extractions
                                for (k, v) in &session.vars {
                                    if before.get(k) != Some(v) && !row.vars.iter().any(|(n, _)| n == k) {
                                        row.vars.push((k.clone(), Some(v.clone())));
                                    }
                                }
                                if let Err(e) = r {
                                    hook_stop = Some(e);
                                }
                            }
                            Some(ex.response)
                        }
                        Err(e) => {
                            failed += 1;
                            row.ms = started.elapsed().as_millis() as u64;
                            row.error = Some(format!("{e:#}"));
                            None
                        }
                    };
                    let errored = row.error.is_some();
                    row.script = script_log;
                    on_row(row, Exchange { request: raw, response });
                    idx += 1;
                    if let Some(e) = hook_stop {
                        return Err(e);
                    }
                    if errored && def.stop_on_error {
                        return Err("Stopped: a request failed (Stop on error is on)".into());
                    }
                    if def.delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(def.delay_ms)).await;
                    }
                }
            }
        }
    }
    Ok(failed)
}

// ---------------------------------------------------------------------------- standalone runs

struct Run {
    cancel: AtomicBool,
    finished: AtomicBool,
    rows: Mutex<Vec<StepRow>>,
    data: Mutex<Vec<Arc<Exchange>>>,
}

#[derive(Serialize, Clone)]
struct Progress {
    id: u64,
    rows: Vec<StepRow>,
    done: usize,
    total: u64,
    finished: bool,
    error: Option<String>,
    vars: Option<HashMap<String, String>>,
    cookies: Option<HashMap<String, Vec<(String, String)>>>,
}

#[derive(Serialize)]
pub struct RunStart {
    pub id: u64,
    pub total: u64,
}

#[derive(Serialize)]
pub struct StepView {
    pub request: MessageView,
    pub response: Option<MessageView>,
}

pub struct Macros {
    next: AtomicU64,
    runs: Mutex<Vec<(u64, Arc<Run>)>>,
}

impl Macros {
    pub fn new() -> Self {
        Self { next: AtomicU64::new(1), runs: Mutex::new(Vec::new()) }
    }

    pub fn run(&self, app: AppHandle, timeout: Duration, def: MacroDef) -> Result<RunStart, String> {
        def.validate()?;
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        let total = def.total();
        let run = Arc::new(Run {
            cancel: AtomicBool::new(false),
            finished: AtomicBool::new(false),
            rows: Mutex::new(Vec::new()),
            data: Mutex::new(Vec::new()),
        });
        {
            let mut runs = self.runs.lock();
            runs.push((id, run.clone()));
            let n = runs.len();
            if n > KEEP_RUNS {
                runs.drain(..n - KEEP_RUNS);
            }
        }
        tauri::async_runtime::spawn(async move {
            let mut session = Session::default();
            let mut buf: Vec<StepRow> = Vec::new();
            let mut last_emit = Instant::now();
            let job = crate::jobs::begin(crate::jobs::Start {
                kind: "macro",
                id: id.to_string(),
                title: format!("Macro “{}”", def.name),
                target: def.requests.first().map(|r| r.target.origin()).unwrap_or_default(),
                view: "macros",
                total: total as u64,
                ..Default::default()
            });
            let jh = job.handle();
            let result = run_flow(&def, timeout, &mut session, &run.cancel, Some(&jh), |row, ex| {
                run.rows.lock().push(row.clone());
                run.data.lock().push(Arc::new(ex));
                buf.push(row);
                jh.progress(run.rows.lock().len(), total as usize);
                if last_emit.elapsed() >= Duration::from_millis(120) {
                    last_emit = Instant::now();
                    let done = run.rows.lock().len();
                    let _ = app.emit("macro:progress", Progress { id, rows: std::mem::take(&mut buf), done, total, finished: false, error: None, vars: None, cookies: None });
                }
            })
            .await;
            run.finished.store(true, Ordering::SeqCst);
            let stopped = result.is_err() && run.cancel.load(Ordering::SeqCst);
            job.end(stopped, if stopped { None } else { result.as_ref().err().cloned() });
            let done = run.rows.lock().len();
            let _ = app.emit(
                "macro:progress",
                Progress {
                    id,
                    rows: buf,
                    done,
                    total,
                    finished: true,
                    error: result.err(),
                    vars: Some(session.vars.clone()),
                    cookies: Some(session.cookies.clone()),
                },
            );
        });
        Ok(RunStart { id, total })
    }

    pub fn stop(&self, id: u64) {
        if let Some((_, r)) = self.runs.lock().iter().find(|(rid, _)| *rid == id) {
            r.cancel.store(true, Ordering::SeqCst);
        }
    }

    pub fn get(&self, id: u64, idx: usize) -> Option<StepView> {
        let run = self.runs.lock().iter().find(|(rid, _)| *rid == id).map(|(_, r)| r.clone())?;
        let ex = run.data.lock().get(idx).cloned()?;
        Some(StepView { request: http::view(&ex.request), response: ex.response.as_deref().map(http::view) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn substitute_vars_and_builtins() {
        let mut s = Session::default();
        s.vars.insert("csrf".into(), "T0K3N".into());
        let out = s.substitute("a={{csrf}}&b={{ i }}&c={{missing}}&d={{&e={{x\n}}", &[("i", "3".into())]);
        assert_eq!(out, "a=T0K3N&b=3&c={{missing}}&d={{&e={{x\n}}");
    }

    #[test]
    fn cookie_jar_round_trip() {
        let mut s = Session::default();
        let resp = b"HTTP/1.1 302 Found\r\nSet-Cookie: session=abc; Path=/; HttpOnly\r\nSet-Cookie: theme=dark\r\nSet-Cookie: old=x; Max-Age=0\r\nSet-Cookie: wide=1; Domain=.lab.test\r\n\r\n";
        s.cookies.insert("app.lab.test".into(), vec![("old".into(), "y".into())]);
        s.absorb_set_cookies("app.lab.test", resp);
        let c = s.cookies_for("app.lab.test");
        assert_eq!(c, vec![("wide".to_string(), "1".to_string()), ("session".into(), "abc".into()), ("theme".into(), "dark".into())]);
        assert!(s.cookies_for("other.test").is_empty());
        // replace + append into an existing Cookie header, keep the body
        let req = "POST /login HTTP/1.1\nHost: app.lab.test\nCookie: session=OLD; keep=1\n\nuser=a";
        assert_eq!(apply_cookies(req, &c), "POST /login HTTP/1.1\nHost: app.lab.test\nCookie: session=abc; keep=1; wide=1; theme=dark\n\nuser=a");
        // add a Cookie header after Host when missing
        let req = "GET / HTTP/1.1\nHost: app.lab.test\nAccept: */*\n\n";
        assert_eq!(apply_cookies(req, &c[1..2]), "GET / HTTP/1.1\nHost: app.lab.test\nCookie: session=abc\nAccept: */*\n\n");
    }

    #[test]
    fn extraction() {
        let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Id: 42\r\n\r\n<input name=\"csrf\" value=\"zz9\">";
        let rules = vec![
            Extract { var: "csrf".into(), pattern: r#"name="csrf" value="([^"]+)""#.into(), scope: "body".into() },
            Extract { var: "id".into(), pattern: r"X-Id: (\d+)".into(), scope: "headers".into() },
            Extract { var: "none".into(), pattern: "nomatch".into(), scope: String::new() },
        ];
        let v = extract_vars(&rules, resp);
        assert_eq!(v, vec![("csrf".into(), Some("zz9".into())), ("id".into(), Some("42".into())), ("none".into(), None)]);
    }

    #[test]
    fn validation_and_totals() {
        let t = Target { host: "h".into(), port: 80, tls: false };
        let r = |id: &str| MacroRequest { id: id.into(), name: id.into(), target: t.clone(), text: "GET / HTTP/1.1\nHost: h\n\n".into(), extract: vec![], before: None, after: None };
        let def = MacroDef {
            name: "m".into(),
            requests: vec![r("a"), r("b"), r("login")],
            steps: vec![Step { requests: vec!["a".into(), "b".into()], repeat: 5 }, Step { requests: vec!["login".into()], repeat: 1 }],
            loops: 2,
            cookie_jar: true,
            update_cl: true,
            stop_on_error: false,
            delay_ms: 0,
            vars: HashMap::new(),
        };
        assert_eq!(def.total(), 22);
        assert!(def.validate().is_ok());
        let mut bad = def.clone();
        bad.steps[0].requests.push("ghost".into());
        assert!(bad.validate().is_err());
        let mut huge = def.clone();
        huge.steps[0].repeat = 1_000_000;
        assert!(huge.validate().is_err());
    }
}
