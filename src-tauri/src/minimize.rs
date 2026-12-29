//! Request minimizer — strips headers, cookies, query and body parameters until only what the
//! server actually needs is left, while the response stays "the same".
//!
//! * The request is split into removable elements: headers (Host / framing headers excluded),
//!   individual cookies, query parameters, and form / top-level JSON body parameters (any other
//!   body is one element).
//! * "The same" = same status, same redirect target, a body at least `threshold` similar
//!   (word-multiset similarity, lowered automatically when the page varies by itself between two
//!   identical requests), and — when given — a must-contain marker still present.
//! * Each group is reduced with a halving search: try dropping the whole group; if the response
//!   changes, split it in halves and recurse, down to single elements. k needed elements out of n
//!   cost about 2·k·log2(n) requests instead of n.
//! * A final re-send of the minimal request verifies the result.
//!
//! The cookies that turn out to be required are the session cookies; everything else in the
//! Cookie header was noise. Runs are cancellable through `crate::runctl`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::Emitter;

use crate::engine::Engine;
use crate::http::{self, Head, Target};

const MAX_ELEMENTS: usize = 400;
const MAX_COMPARE: usize = 512 * 1024;

#[derive(Deserialize, Clone)]
#[serde(default)]
pub struct MinOpts {
    pub headers: bool,
    pub cookies: bool,
    pub query: bool,
    pub body: bool,
    /// "auto" (status + redirect + body similarity) | "status" (status + redirect only)
    pub mode: String,
    /// required body similarity in auto mode, 0.5–1.0
    pub threshold: f64,
    /// the response must still contain this text (case-insensitive); empty = not used
    pub must_contain: String,
    /// pause between requests
    pub delay_ms: u64,
}

impl Default for MinOpts {
    fn default() -> Self {
        Self { headers: true, cookies: true, query: true, body: true, mode: "auto".into(), threshold: 0.9, must_contain: String::new(), delay_ms: 0 }
    }
}

// ---------------------------------------------------------------------------- request model

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
pub enum Kind {
    Header,
    Cookie,
    Query,
    Body,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Header => "header",
            Kind::Cookie => "cookie",
            Kind::Query => "query",
            Kind::Body => "body",
        }
    }
}

pub type Key = (Kind, usize);

#[derive(Clone, Debug)]
enum Body {
    None,
    Form(Vec<String>),
    Json(serde_json::Map<String, serde_json::Value>, Vec<u8>),
    Raw(Vec<u8>),
}

#[derive(Clone, Debug)]
pub struct Parsed {
    method: String,
    path: String,
    version: String,
    query: Vec<String>,
    /// every original header, in order
    headers: Vec<(String, String)>,
    cookies: Vec<(String, String)>,
    body: Body,
    had_cl: bool,
}

const FRAMING: [&str; 3] = ["host", "content-length", "transfer-encoding"];

pub fn parse(raw: &[u8]) -> Parsed {
    let bs = http::split_head(raw);
    let head = Head::parse(&raw[..bs]);
    let first = raw.iter().position(|&b| b == b'\n').map(|i| &raw[..i]).unwrap_or(raw);
    let first = String::from_utf8_lossy(first);
    let mut it = first.split_whitespace();
    let method = it.next().unwrap_or("GET").to_string();
    let _ = it.next();
    let version = it.next().unwrap_or("HTTP/1.1").to_string();
    let (_, path, q) = http::request_line_parts(raw);
    let query = q.split('&').filter(|p| !p.is_empty()).map(|s| s.to_string()).collect();
    let mut cookies = Vec::new();
    for (k, v) in &head.headers {
        if k.eq_ignore_ascii_case("cookie") {
            for c in v.split(';') {
                let c = c.trim();
                if c.is_empty() {
                    continue;
                }
                let (n, val) = c.split_once('=').unwrap_or((c, ""));
                cookies.push((n.trim().to_string(), val.to_string()));
            }
        }
    }
    let mut body_bytes = raw[bs..].to_vec();
    if head.chunked() {
        if let Some(d) = http::dechunk(&body_bytes) {
            body_bytes = d;
        }
    }
    let ct = head.get("content-type").unwrap_or("").to_ascii_lowercase();
    let body = if body_bytes.is_empty() {
        Body::None
    } else if ct.contains("x-www-form-urlencoded") {
        Body::Form(String::from_utf8_lossy(&body_bytes).split('&').filter(|p| !p.is_empty()).map(|s| s.to_string()).collect())
    } else if ct.contains("json") || body_bytes.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{') {
        match serde_json::from_slice::<serde_json::Value>(&body_bytes) {
            Ok(serde_json::Value::Object(m)) => Body::Json(m, body_bytes),
            _ => Body::Raw(body_bytes),
        }
    } else {
        Body::Raw(body_bytes)
    };
    Parsed {
        method,
        path: if path.is_empty() { "/".into() } else { path },
        version,
        query,
        headers: head.headers.clone(),
        cookies,
        body,
        had_cl: head.get("content-length").is_some(),
    }
}

#[derive(Serialize, Clone, Debug)]
pub struct Elem {
    pub kind: String,
    pub index: usize,
    pub name: String,
    /// value preview
    pub value: String,
    /// "required" | "removed" | "kept" (not tested: its group was switched off)
    pub state: String,
}

fn preview(s: &str) -> String {
    if s.chars().count() > 80 {
        format!("{}…", s.chars().take(80).collect::<String>())
    } else {
        s.to_string()
    }
}

impl Parsed {
    /// Removable elements per kind, in order: (key, name, value preview).
    pub fn elements(&self) -> Vec<(Key, String, String)> {
        let mut v = Vec::new();
        for (i, (k, val)) in self.headers.iter().enumerate() {
            let lk = k.to_ascii_lowercase();
            if FRAMING.contains(&lk.as_str()) || lk == "cookie" {
                continue;
            }
            v.push(((Kind::Header, i), k.clone(), preview(val)));
        }
        for (i, (n, val)) in self.cookies.iter().enumerate() {
            v.push(((Kind::Cookie, i), n.clone(), preview(val)));
        }
        for (i, p) in self.query.iter().enumerate() {
            let (n, val) = p.split_once('=').unwrap_or((p, ""));
            v.push(((Kind::Query, i), n.to_string(), preview(val)));
        }
        match &self.body {
            Body::Form(ps) => {
                for (i, p) in ps.iter().enumerate() {
                    let (n, val) = p.split_once('=').unwrap_or((p, ""));
                    v.push(((Kind::Body, i), n.to_string(), preview(val)));
                }
            }
            Body::Json(m, _) => {
                for (i, (k, val)) in m.iter().enumerate() {
                    v.push(((Kind::Body, i), k.clone(), preview(&val.to_string())));
                }
            }
            Body::Raw(b) => v.push(((Kind::Body, 0), "(whole body)".into(), preview(&String::from_utf8_lossy(&b[..b.len().min(120)])))),
            Body::None => {}
        }
        v
    }

    /// The request with `removed` elements left out. Content-Length is recomputed; a chunked body
    /// is re-sent with a plain Content-Length.
    pub fn build(&self, removed: &HashSet<Key>) -> Vec<u8> {
        let q: Vec<&str> = self.query.iter().enumerate().filter(|(i, _)| !removed.contains(&(Kind::Query, *i))).map(|(_, s)| s.as_str()).collect();
        let target = if q.is_empty() { self.path.clone() } else { format!("{}?{}", self.path, q.join("&")) };
        let mut out = format!("{} {} {}\r\n", self.method, target, self.version);
        let kept_cookies: Vec<String> = self
            .cookies
            .iter()
            .enumerate()
            .filter(|(i, _)| !removed.contains(&(Kind::Cookie, *i)))
            .map(|(_, (n, v))| if v.is_empty() && !n.is_empty() { n.clone() } else { format!("{n}={v}") })
            .collect();
        let mut cookie_done = false;
        for (i, (k, v)) in self.headers.iter().enumerate() {
            let lk = k.to_ascii_lowercase();
            match lk.as_str() {
                "host" => out.push_str(&format!("{k}: {v}\r\n")),
                "content-length" | "transfer-encoding" => {}
                "cookie" => {
                    if !cookie_done && !kept_cookies.is_empty() {
                        out.push_str(&format!("{k}: {}\r\n", kept_cookies.join("; ")));
                    }
                    cookie_done = true;
                }
                _ => {
                    if !removed.contains(&(Kind::Header, i)) {
                        out.push_str(&format!("{k}: {v}\r\n"));
                    }
                }
            }
        }
        let body: Vec<u8> = match &self.body {
            Body::None => Vec::new(),
            Body::Form(ps) => ps.iter().enumerate().filter(|(i, _)| !removed.contains(&(Kind::Body, *i))).map(|(_, s)| s.as_str()).collect::<Vec<_>>().join("&").into_bytes(),
            Body::Json(m, raw) => {
                if (0..m.len()).any(|i| removed.contains(&(Kind::Body, i))) {
                    let kept: serde_json::Map<String, serde_json::Value> = m.iter().enumerate().filter(|(i, _)| !removed.contains(&(Kind::Body, *i))).map(|(_, (k, v))| (k.clone(), v.clone())).collect();
                    serde_json::Value::Object(kept).to_string().into_bytes()
                } else {
                    raw.clone()
                }
            }
            Body::Raw(b) => {
                if removed.contains(&(Kind::Body, 0)) {
                    Vec::new()
                } else {
                    b.clone()
                }
            }
        };
        if !body.is_empty() || self.had_cl || matches!(self.method.to_ascii_uppercase().as_str(), "POST" | "PUT" | "PATCH") {
            out.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        out.push_str("\r\n");
        let mut v = out.into_bytes();
        v.extend_from_slice(&body);
        v
    }
}

// ---------------------------------------------------------------------------- response comparison

#[derive(Clone)]
pub(crate) struct Resp {
    pub status: u16,
    pub location: Option<String>,
    pub text: Vec<u8>,
    pub len: usize,
    pub head: String,
}

pub(crate) fn resp_of(raw: &[u8]) -> Resp {
    let bs = http::split_head(raw);
    let head = Head::parse(&raw[..bs]);
    let (body, _) = http::decode_body(&head, &raw[bs..]);
    let loc = head.get("location").map(|l| l.split('?').next().unwrap_or("").trim().to_string());
    Resp { status: head.status(), location: loc, len: body.len(), text: body[..body.len().min(MAX_COMPARE)].to_vec(), head: String::from_utf8_lossy(&raw[..bs]).trim_end().to_string() }
}

fn tokens(b: &[u8]) -> HashMap<&[u8], i32> {
    let mut m = HashMap::new();
    for t in b.split(|c| !(c.is_ascii_alphanumeric() || *c == b'_' || *c >= 0x80)).filter(|t| !t.is_empty()) {
        *m.entry(t).or_insert(0) += 1;
    }
    m
}

/// Word-multiset similarity of two bodies (1.0 = same words, same counts).
pub fn similarity(a: &[u8], b: &[u8]) -> f64 {
    if a == b {
        return 1.0;
    }
    let (ta, tb) = (tokens(a), tokens(b));
    let na: i32 = ta.values().sum();
    let nb: i32 = tb.values().sum();
    if na + nb == 0 {
        // no words at all: compare lengths
        let (x, y) = (a.len().max(1) as f64, b.len().max(1) as f64);
        return x.min(y) / x.max(y);
    }
    let common: i32 = ta.iter().map(|(k, c)| (*c).min(*tb.get(k).unwrap_or(&0))).sum();
    2.0 * common as f64 / (na + nb) as f64
}

fn contains_ci(hay: &[u8], needle: &str) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
}

/// Is `r` equivalent to the baseline? Returns (same, similarity, reason when not).
fn same(base: &Resp, r: &Resp, opts: &MinOpts, threshold: f64) -> (bool, f64, String) {
    let sim = similarity(&base.text, &r.text);
    if r.status != base.status {
        return (false, sim, format!("status {} ≠ {}", r.status, base.status));
    }
    if r.location != base.location {
        return (false, sim, "different redirect target".into());
    }
    if !opts.must_contain.is_empty() && !contains_ci(&r.text, &opts.must_contain) && !contains_ci(r.head.as_bytes(), &opts.must_contain) {
        return (false, sim, format!("“{}” missing", opts.must_contain));
    }
    if opts.mode != "status" && sim < threshold {
        return (false, sim, format!("body {:.0}% similar", sim * 100.0));
    }
    (true, sim, String::new())
}

// ---------------------------------------------------------------------------- the halving reducer

/// Decides which chunk of elements to try removing next. Pure state machine (unit-testable).
///
/// A chunk whose removal changes the response is split in two. If the first half then turns out
/// to be removable, the second half needs no request of its own: removing it now is the same as
/// removing the whole chunk again, which already failed — so it is split (or marked required)
/// straight away. With one required element among n that costs ~log2(n) requests, not 2·log2(n).
pub struct Reducer {
    /// (chunk, is the first half of a chunk that failed)
    queue: VecDeque<(Vec<Key>, bool)>,
    pub removed: HashSet<Key>,
    pub required: HashSet<Key>,
    /// requests saved by the inference above
    pub inferred: usize,
    current: Option<(Vec<Key>, bool)>,
}

impl Reducer {
    /// `groups`: each group is tried whole first, then halved.
    pub fn new(groups: Vec<Vec<Key>>) -> Self {
        Self { queue: groups.into_iter().filter(|g| !g.is_empty()).map(|g| (g, false)).collect(), removed: HashSet::new(), required: HashSet::new(), inferred: 0, current: None }
    }

    /// The next chunk to try removing (on top of everything already removed).
    pub fn next(&mut self) -> Option<Vec<Key>> {
        let c = self.queue.pop_front()?;
        let keys = c.0.clone();
        self.current = Some(c);
        Some(keys)
    }

    /// A chunk known to be needed (in part): split it, or mark a single element required.
    fn failed(&mut self, c: Vec<Key>) {
        if c.len() == 1 {
            self.required.insert(c[0]);
        } else {
            let mid = c.len() / 2;
            self.queue.push_front((c[mid..].to_vec(), false));
            self.queue.push_front((c[..mid].to_vec(), true));
        }
    }

    /// Outcome of trying `next()`: `still_same` = the response did not change without the chunk.
    pub fn report(&mut self, still_same: bool) {
        let Some((c, first_half)) = self.current.take() else { return };
        if still_same {
            self.removed.extend(c);
            if first_half {
                if let Some((sibling, _)) = self.queue.pop_front() {
                    self.inferred += 1;
                    self.failed(sibling);
                }
            }
        } else {
            self.failed(c);
        }
    }
}

// ---------------------------------------------------------------------------- the run

#[derive(Serialize, Clone, Default)]
pub struct Step {
    pub idx: usize,
    /// "baseline" | "try" | "verify"
    pub action: String,
    /// human label, e.g. "4 headers", "cookie session"
    pub label: String,
    pub kinds: Vec<String>,
    pub names: Vec<String>,
    pub status: Option<u16>,
    pub length: usize,
    pub similarity: f64,
    /// response equivalent to the baseline (the chunk can go)
    pub same: bool,
    pub ms: u64,
    pub note: String,
    pub request: String,
    pub response_head: String,
}

#[derive(Serialize, Clone, Default)]
pub struct MinReport {
    pub steps: Vec<Step>,
    pub elements: Vec<Elem>,
    /// minimal request as editor text (LF line endings in the head)
    pub minimal: String,
    pub original_bytes: usize,
    pub minimal_bytes: usize,
    pub requests: usize,
    pub baseline_status: u16,
    /// similarity of two identical baseline requests (how much the page varies by itself)
    pub stability: f64,
    pub threshold: f64,
    pub session_cookies: Vec<String>,
    pub required: Vec<String>,
    pub removed: usize,
    pub verified: bool,
    pub stopped: bool,
    pub note: String,
}

fn to_text(raw: &[u8]) -> String {
    let bs = http::split_head(raw);
    let head = String::from_utf8_lossy(&raw[..bs]).replace("\r\n", "\n");
    head + &String::from_utf8_lossy(&raw[bs..])
}

fn chunk_label(p: &Parsed, chunk: &[Key]) -> (String, Vec<String>, Vec<String>) {
    let all = p.elements();
    let names: Vec<String> = chunk.iter().filter_map(|k| all.iter().find(|(x, _, _)| x == k).map(|(_, n, _)| n.clone())).collect();
    let kinds: Vec<String> = chunk.iter().map(|(k, _)| k.name().to_string()).collect();
    let label = if chunk.len() == 1 {
        format!("{} {}", chunk[0].0.name(), names.first().cloned().unwrap_or_default())
    } else {
        let k = chunk[0].0;
        let noun = match k {
            Kind::Header => "headers",
            Kind::Cookie => "cookies",
            Kind::Query => "query params",
            Kind::Body => "body params",
        };
        format!("{} {noun}", chunk.len())
    };
    (label, kinds, names)
}

struct Sent {
    resp: Option<Resp>,
    ms: u64,
    error: Option<String>,
}

async fn send(target: &Target, raw: &[u8], timeout: Duration) -> Sent {
    match crate::client::send(target, raw, timeout).await {
        Ok(ex) => Sent { resp: Some(resp_of(&ex.response)), ms: ex.duration.as_millis() as u64, error: None },
        Err(e) => Sent { resp: None, ms: 0, error: Some(format!("{e:#}")) },
    }
}

pub async fn run(eng: &Engine, target: &Target, raw: &[u8], id: u64, opts: MinOpts) -> MinReport {
    let job = crate::jobs::begin(crate::jobs::Start { kind: "minimize", id: id.to_string(), title: "Request minimizer".into(), target: target.origin(), view: "minimize", ..Default::default() });
    let report = run_inner(eng, target, raw, id, &opts, &job.handle()).await;
    job.end(report.stopped, None);
    crate::runctl::finish(id);
    let _ = eng.app.emit("minimize:done", (id, &report));
    report
}

async fn run_inner(eng: &Engine, target: &Target, raw: &[u8], id: u64, opts: &MinOpts, job: &crate::jobs::Handle) -> MinReport {
    let app = &eng.app;
    let timeout = eng.timeout();
    let p = parse(raw);
    let mut rep = MinReport::default();
    let elems = p.elements();
    let none = HashSet::new();
    let original = p.build(&none);
    rep.original_bytes = original.len();
    let emit = |rep: &mut MinReport, mut s: Step| {
        s.idx = rep.steps.len();
        let _ = app.emit("minimize:row", (id, &s));
        rep.steps.push(s);
    };
    let pause = || async {
        if opts.delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(opts.delay_ms.min(10_000))).await;
        }
    };

    // --- baseline twice: the reference response + how much it varies by itself ---
    let b1 = send(target, &original, timeout).await;
    rep.requests += 1;
    let Some(base) = b1.resp.clone() else {
        let e = b1.error.unwrap_or_default();
        emit(&mut rep, Step { action: "baseline".into(), label: "original request".into(), ms: b1.ms, note: format!("error: {e}"), request: to_text(&original), ..Default::default() });
        rep.note = format!("The original request failed: {e}");
        return rep;
    };
    emit(&mut rep, Step { action: "baseline".into(), label: "original request".into(), status: Some(base.status), length: base.len, similarity: 1.0, same: true, ms: b1.ms, request: to_text(&original), response_head: base.head.clone(), ..Default::default() });
    pause().await;
    let b2 = send(target, &original, timeout).await;
    rep.requests += 1;
    let stability = b2.resp.as_ref().map(|r| if r.status == base.status { similarity(&base.text, &r.text) } else { 0.0 }).unwrap_or(0.0);
    rep.stability = stability;
    rep.baseline_status = base.status;
    // a page that varies by itself (timestamps, CSRF tokens, ads) gets a little slack
    let threshold = opts.threshold.clamp(0.5, 1.0).min((stability - 0.03).max(0.5));
    rep.threshold = threshold;
    emit(&mut rep, Step { action: "baseline".into(), label: "original again (stability)".into(), status: b2.resp.as_ref().map(|r| r.status), length: b2.resp.as_ref().map(|r| r.len).unwrap_or(0), similarity: stability, same: stability > 0.0, ms: b2.ms, note: format!("page varies {:.0}% between identical requests", (1.0 - stability).max(0.0) * 100.0), request: to_text(&original), response_head: b2.resp.as_ref().map(|r| r.head.clone()).unwrap_or_default(), ..Default::default() });
    if b2.resp.as_ref().map(|r| r.status) != Some(base.status) {
        rep.note = "Two identical requests got different status codes — the endpoint is not stable enough to minimise (rate limit, one-time token, or state change?).".into();
        return rep;
    }
    if !opts.must_contain.is_empty() && !contains_ci(&base.text, &opts.must_contain) && !contains_ci(base.head.as_bytes(), &opts.must_contain) {
        rep.note = format!("The original response does not contain “{}”, so nothing could keep it. Pick text that is in the response.", opts.must_contain);
        return rep;
    }

    // --- reduce each enabled group ---
    let on = |k: Kind| match k {
        Kind::Header => opts.headers,
        Kind::Cookie => opts.cookies,
        Kind::Query => opts.query,
        Kind::Body => opts.body,
    };
    let mut groups: Vec<Vec<Key>> = Vec::new();
    for k in [Kind::Header, Kind::Cookie, Kind::Query, Kind::Body] {
        if on(k) {
            groups.push(elems.iter().map(|(key, _, _)| *key).filter(|key| key.0 == k).take(MAX_ELEMENTS).collect());
        }
    }
    let mut red = Reducer::new(groups);
    while let Some(chunk) = red.next() {
        job.progress(rep.requests as usize, 0);
        job.gate(|| crate::runctl::cancelled(id)).await;
        if crate::runctl::cancelled(id) {
            rep.stopped = true;
            break;
        }
        pause().await;
        let mut trial = red.removed.clone();
        trial.extend(chunk.iter().copied());
        let req = p.build(&trial);
        let s = send(target, &req, timeout).await;
        rep.requests += 1;
        let (ok, sim, why) = match &s.resp {
            Some(r) => same(&base, r, opts, threshold),
            None => (false, 0.0, format!("error: {}", s.error.clone().unwrap_or_default())),
        };
        let (label, kinds, names) = chunk_label(&p, &chunk);
        job.label(&label);
        let verdict = if ok {
            "not needed — removed".to_string()
        } else if chunk.len() == 1 {
            format!("REQUIRED ({why})")
        } else {
            format!("response changed ({why}) — splitting")
        };
        emit(&mut rep, Step { idx: 0, action: "try".into(), label, kinds, names, status: s.resp.as_ref().map(|r| r.status), length: s.resp.as_ref().map(|r| r.len).unwrap_or(0), similarity: sim, same: ok, ms: s.ms, note: verdict, request: to_text(&req), response_head: s.resp.as_ref().map(|r| r.head.clone()).unwrap_or_default() });
        red.report(ok);
    }

    // --- result + verification ---
    let minimal = p.build(&red.removed);
    rep.minimal = to_text(&minimal);
    rep.minimal_bytes = minimal.len();
    rep.removed = red.removed.len();
    if !rep.stopped && !red.removed.is_empty() {
        pause().await;
        let v = send(target, &minimal, timeout).await;
        rep.requests += 1;
        let (ok, sim, why) = match &v.resp {
            Some(r) => same(&base, r, opts, threshold),
            None => (false, 0.0, format!("error: {}", v.error.clone().unwrap_or_default())),
        };
        rep.verified = ok;
        let min_text = rep.minimal.clone();
        emit(&mut rep, Step { action: "verify".into(), label: "minimal request".into(), status: v.resp.as_ref().map(|r| r.status), length: v.resp.as_ref().map(|r| r.len).unwrap_or(0), similarity: sim, same: ok, ms: v.ms, note: if ok { "same response — minimal request confirmed".into() } else { format!("differs ({why}) — the target may be unstable; re-run") }, request: min_text, response_head: v.resp.as_ref().map(|r| r.head.clone()).unwrap_or_default(), ..Default::default() });
    } else if red.removed.is_empty() && !rep.stopped {
        rep.verified = true;
    }
    for (key, name, value) in &elems {
        let state = if red.required.contains(key) {
            "required"
        } else if red.removed.contains(key) {
            "removed"
        } else {
            "kept"
        };
        rep.elements.push(Elem { kind: key.0.name().into(), index: key.1, name: name.clone(), value: value.clone(), state: state.into() });
    }
    rep.session_cookies = rep.elements.iter().filter(|e| e.kind == "cookie" && e.state == "required").map(|e| e.name.clone()).collect();
    rep.required = rep.elements.iter().filter(|e| e.state == "required").map(|e| format!("{} {}", e.kind, e.name)).collect();
    if rep.stopped {
        rep.note = format!("Stopped by user after {} requests — the request shown has only the removals confirmed so far.", rep.requests);
    } else if rep.note.is_empty() {
        let pct = if rep.original_bytes > 0 { 100 - rep.minimal_bytes * 100 / rep.original_bytes } else { 0 };
        rep.note = format!("Removed {} of {} elements ({}% smaller) in {} requests.", rep.removed, elems.len(), pct, rep.requests);
    }
    rep
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQ: &[u8] = b"POST /api/cart?utm_source=x&id=7 HTTP/1.1\r\nHost: shop.test\r\nUser-Agent: UA\r\nAccept: */*\r\nCookie: _ga=1; session=abc; theme=dark\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 13\r\n\r\nqty=1&promo=x";

    #[test]
    fn elements_cover_every_part() {
        let p = parse(REQ);
        let e = p.elements();
        let names: Vec<String> = e.iter().map(|(k, n, _)| format!("{}:{n}", k.0.name())).collect();
        assert_eq!(names, vec!["header:User-Agent", "header:Accept", "header:Content-Type", "cookie:_ga", "cookie:session", "cookie:theme", "query:utm_source", "query:id", "body:qty", "body:promo"]);
    }

    #[test]
    fn build_round_trips_and_removes() {
        let p = parse(REQ);
        let full = String::from_utf8(p.build(&HashSet::new())).unwrap();
        assert!(full.starts_with("POST /api/cart?utm_source=x&id=7 HTTP/1.1\r\nHost: shop.test\r\n"), "{full}");
        assert!(full.contains("Cookie: _ga=1; session=abc; theme=dark\r\n"));
        assert!(full.ends_with("Content-Length: 13\r\n\r\nqty=1&promo=x"), "{full}");
        let rm: HashSet<Key> = [(Kind::Header, 1), (Kind::Cookie, 0), (Kind::Cookie, 2), (Kind::Query, 0), (Kind::Body, 1)].into_iter().collect();
        let min = String::from_utf8(p.build(&rm)).unwrap();
        assert!(min.starts_with("POST /api/cart?id=7 HTTP/1.1\r\n"), "{min}");
        assert!(!min.contains("User-Agent"));
        assert!(min.contains("Cookie: session=abc\r\n"));
        assert!(min.ends_with("Content-Length: 5\r\n\r\nqty=1"), "{min}");
        // all cookies gone → no Cookie header at all
        let rm2: HashSet<Key> = (0..3).map(|i| (Kind::Cookie, i)).collect();
        assert!(!String::from_utf8(p.build(&rm2)).unwrap().contains("Cookie"));
    }

    #[test]
    fn json_bodies_drop_keys_but_keep_untouched_bytes() {
        let raw = b"PUT /u HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\nContent-Length: 30\r\n\r\n{ \"name\": \"a\",  \"role\": \"x\" }";
        let p = parse(raw);
        assert_eq!(p.elements().iter().filter(|e| e.0 .0 == Kind::Body).count(), 2);
        let same_bytes = p.build(&HashSet::new());
        assert!(same_bytes.ends_with(b"{ \"name\": \"a\",  \"role\": \"x\" }"));
        let rm: HashSet<Key> = [(Kind::Body, 1)].into_iter().collect();
        let s = String::from_utf8(p.build(&rm)).unwrap();
        assert!(s.ends_with("Content-Length: 12\r\n\r\n{\"name\":\"a\"}"), "{s}");
    }

    #[test]
    fn chunked_bodies_are_reframed() {
        let raw = b"POST /x HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let s = String::from_utf8(parse(raw).build(&HashSet::new())).unwrap();
        assert!(!s.to_ascii_lowercase().contains("transfer-encoding"));
        assert!(s.ends_with("Content-Length: 5\r\n\r\nhello"), "{s}");
    }

    #[test]
    fn similarity_behaves() {
        assert_eq!(similarity(b"same", b"same"), 1.0);
        let a = b"<html><body>Welcome alice, balance 42. csrf=abc123</body></html>";
        let b = b"<html><body>Welcome alice, balance 42. csrf=zzz999</body></html>";
        assert!(similarity(a, b) > 0.85);
        let c = b"<html><body>Please log in</body></html>";
        assert!(similarity(a, c) < 0.6);
        assert_eq!(similarity(b"", b""), 1.0);
    }

    /// Drives the reducer with a pure oracle: the response stays the same only while every key in
    /// `needed` is still present.
    fn reduce(groups: Vec<Vec<Key>>, needed: &[Key]) -> (Reducer, usize) {
        let mut r = Reducer::new(groups);
        let mut tries = 0;
        while let Some(c) = r.next() {
            tries += 1;
            let mut trial = r.removed.clone();
            trial.extend(c.iter().copied());
            let ok = needed.iter().all(|k| !trial.contains(k));
            r.report(ok);
        }
        (r, tries)
    }

    #[test]
    fn reducer_finds_exactly_the_needed_elements() {
        let cookies: Vec<Key> = (0..16).map(|i| (Kind::Cookie, i)).collect();
        let headers: Vec<Key> = (0..10).map(|i| (Kind::Header, i)).collect();
        let needed = [(Kind::Cookie, 11)];
        let (r, tries) = reduce(vec![headers.clone(), cookies.clone()], &needed);
        assert_eq!(r.required, needed.iter().copied().collect());
        assert_eq!(r.removed.len(), 25);
        // one try for the headers + halving to one cookie out of 16 (the old reducer needed 10)
        assert!(tries <= 7, "{tries}");
        assert!(r.inferred > 0);
        // two needed cookies, nothing else
        let (r2, _) = reduce(vec![cookies.clone()], &[(Kind::Cookie, 0), (Kind::Cookie, 15)]);
        assert_eq!(r2.required.len(), 2);
        assert_eq!(r2.removed.len(), 14);
        // the needed one is the very last element of each half
        for n in [2usize, 3, 5, 7, 9, 31] {
            let g: Vec<Key> = (0..n).map(|i| (Kind::Query, i)).collect();
            for need in 0..n {
                let (r, _) = reduce(vec![g.clone()], &[(Kind::Query, need)]);
                assert_eq!(r.required, [(Kind::Query, need)].into_iter().collect(), "n={n} need={need}");
                assert_eq!(r.removed.len(), n - 1);
            }
        }
        // nothing needed: one request per group
        let (r3, t3) = reduce(vec![headers, cookies], &[]);
        assert!(r3.required.is_empty());
        assert_eq!(t3, 2);
    }

    #[test]
    fn sameness_rules() {
        let base = resp_of(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nWelcome alice your orders");
        let o = MinOpts::default();
        assert!(same(&base, &resp_of(b"HTTP/1.1 200 OK\r\n\r\nWelcome alice your orders"), &o, 0.9).0);
        assert!(!same(&base, &resp_of(b"HTTP/1.1 302 Found\r\nLocation: /login\r\n\r\n"), &o, 0.9).0);
        assert!(!same(&base, &resp_of(b"HTTP/1.1 200 OK\r\n\r\nPlease log in"), &o, 0.9).0);
        let st = MinOpts { mode: "status".into(), ..Default::default() };
        assert!(same(&base, &resp_of(b"HTTP/1.1 200 OK\r\n\r\nPlease log in"), &st, 0.9).0);
        let mc = MinOpts { mode: "status".into(), must_contain: "ALICE".into(), ..Default::default() };
        assert!(!same(&base, &resp_of(b"HTTP/1.1 200 OK\r\n\r\nPlease log in"), &mc, 0.9).0);
        assert!(same(&base, &resp_of(b"HTTP/1.1 200 OK\r\n\r\nhi alice"), &mc, 0.9).0);
    }
}
