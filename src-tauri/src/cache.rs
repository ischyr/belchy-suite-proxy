//! Web cache poisoning & cache deception testers — safe-by-default.
//!
//! Two related classes of bug where a shared cache stores the wrong thing:
//!
//! * **Cache poisoning**: a request header the back-end *reflects* but the cache does *not* key on
//!   (an "unkeyed input" — `X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Original-URL`, …). If an
//!   attacker-controlled value lands in a cacheable response, every later visitor is served the
//!   attacker's value (a hijacked link, a redirect, an injected script source).
//! * **Cache deception**: a path-confusion trick (`/account/foo.css`, `/account;foo.css`,
//!   `/account%2ffoo.css`) that makes the cache treat a dynamic, authenticated page as a static
//!   asset and store it at a public URL, so the next unauthenticated visitor reads another user's
//!   page.
//!
//! **Safety.** Every probe appends a unique cache-buster (`__cb=<random>`) or uses a unique random
//! filename, so a probe only ever creates or reads *its own* cache entry — never the real URL a
//! genuine user would hit. Confirmation is done by re-requesting *that same unique entry*
//! (poisoning: without the injected header; deception: without our own cookies) and checking the
//! planted marker survived; the only data ever exposed to our unauthenticated re-fetch is our own
//! test session's page. Nothing is run until the user presses Run, and when the OOB listener is on
//! the injected host/URL also carries a collaborator token so a *server-side* fetch of it is
//! correlated as blind poisoning.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};

use crate::checks::{Confidence, RichIssue, Severity};
use crate::engine::Engine;
use crate::http::{self, Head, Target};

const TIMEOUT: Duration = Duration::from_secs(15);
/// cache-buster query key (double underscore so it is unlikely to collide with a real parameter)
const CB: &str = "__cb";

// ---------------------------------------------------------------------------- shared wire types

#[derive(Serialize, Clone, Default)]
pub struct ProbeRow {
    /// unique row id (VTable needs one)
    pub idx: u64,
    /// "baseline" | "probe" | "confirm"
    pub stage: String,
    /// header name (poisoning) or path-confusion variant (deception)
    pub label: String,
    /// "host" | "url" | "scheme" | "port" (poisoning) · variant style (deception)
    pub kind: String,
    pub status: Option<u16>,
    pub ms: u64,
    /// short human cache state, e.g. "HIT age=12", "miss", "cacheable", "no-store"
    pub cache: String,
    pub reflected: bool,
    pub persisted: bool,
    pub note: String,
    /// exact request bytes (evidence)
    pub request: String,
    /// response status line + headers (evidence)
    pub response_head: String,
}

#[derive(Serialize, Clone)]
pub struct Finding {
    /// header name or deception variant
    pub label: String,
    pub kind: String,
    /// "vulnerable" | "reflected" | "cacheable" | "safe" | "error"
    pub verdict: String,
    pub detail: String,
    pub issue: Option<u64>,
}

#[derive(Serialize, Clone, Default)]
pub struct PoisonReport {
    pub cached: bool,
    pub cacheable: bool,
    pub cache_detail: String,
    pub rows: Vec<ProbeRow>,
    pub findings: Vec<Finding>,
    pub vulnerable: bool,
    pub issues: usize,
    pub note: String,
    /// the user pressed Stop — findings cover only what ran
    pub stopped: bool,
}

#[derive(Serialize, Clone, Default)]
pub struct DeceptionReport {
    /// did the base request look authenticated / personalised?
    pub authenticated: bool,
    pub markers: usize,
    pub rows: Vec<ProbeRow>,
    pub findings: Vec<Finding>,
    pub vulnerable: bool,
    pub issues: usize,
    pub note: String,
    pub stopped: bool,
}

// ---------------------------------------------------------------------------- request assembly

/// Parsed view of the base request we build probes from.
struct BaseReq {
    method: String,
    path: String,
    query: String,
    host: String,
    /// original header lines (name, value), preserved in order
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn parse_base(raw: &[u8]) -> BaseReq {
    let bs = http::split_head(raw);
    let head = Head::parse(&raw[..bs]);
    let (method, path, query) = http::request_line_parts(raw);
    let host = head.get("host").unwrap_or("").to_string();
    BaseReq {
        method: if method.is_empty() { "GET".into() } else { method },
        path: if path.is_empty() { "/".into() } else { path },
        query,
        host,
        headers: head.headers,
        body: raw[bs..].to_vec(),
    }
}

/// Merges the base query with an extra `__cb=` buster (and any other extra query pieces).
fn merge_query(base_query: &str, extra: &[(String, String)]) -> String {
    let mut parts: Vec<String> = Vec::new();
    if !base_query.is_empty() {
        parts.push(base_query.to_string());
    }
    for (k, v) in extra {
        parts.push(format!("{k}={v}"));
    }
    parts.join("&")
}

/// Builds an exact request from the base: a chosen path + query, extra/overridden headers, dropped
/// headers, optional body. Host is always re-emitted; Accept-Encoding is dropped so responses stay
/// plaintext (easy reflection search); Connection: close keeps each probe on its own socket.
fn build_request(
    b: &BaseReq,
    path: &str,
    query: &str,
    set: &[(&str, &str)],
    drop: &[&str],
    include_body: bool,
) -> Vec<u8> {
    let target = if query.is_empty() { path.to_string() } else { format!("{path}?{query}") };
    let mut out = format!("{} {} HTTP/1.1\r\n", b.method, target);
    out.push_str(&format!("Host: {}\r\n", b.host));
    let managed = ["host", "content-length", "connection", "transfer-encoding", "accept-encoding"];
    for (k, v) in &b.headers {
        let lk = k.to_ascii_lowercase();
        if managed.contains(&lk.as_str()) {
            continue;
        }
        if drop.iter().any(|d| d.eq_ignore_ascii_case(k)) {
            continue;
        }
        if set.iter().any(|(sk, _)| sk.eq_ignore_ascii_case(k)) {
            continue; // overridden below
        }
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    for (k, v) in set {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    let body = if include_body { &b.body[..] } else { &[][..] };
    if include_body && !body.is_empty() {
        out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    out.push_str("Connection: close\r\n\r\n");
    let mut v = out.into_bytes();
    v.extend_from_slice(body);
    v
}

// ---------------------------------------------------------------------------- sending & cache read

struct Sent {
    status: Option<u16>,
    ms: u64,
    /// full response bytes (headers + body); empty on error
    response: Vec<u8>,
    error: Option<String>,
}

async fn send(target: &Target, request: &[u8]) -> Sent {
    match crate::client::send(target, request, TIMEOUT).await {
        Ok(ex) => Sent { status: Some(ex.status), ms: ex.duration.as_millis() as u64, response: ex.response, error: None },
        Err(e) => Sent { status: None, ms: 0, response: Vec::new(), error: Some(format!("{e:#}")) },
    }
}

struct CacheSignals {
    /// a cache sits in front and this response was served from it
    hit: bool,
    /// the response may be stored by a shared cache
    cacheable: bool,
    age: Option<i64>,
    /// short human summary for the row
    short: String,
    /// names of the cache indicators seen (for the detail text)
    indicators: Vec<String>,
}

fn header_val<'a>(head: &'a Head, name: &str) -> Option<&'a str> {
    head.get(name)
}

/// Reads caching signals from a response's headers.
fn cache_signals(response: &[u8]) -> CacheSignals {
    if response.is_empty() {
        return CacheSignals { hit: false, cacheable: false, age: None, short: String::new(), indicators: vec![] };
    }
    let head = Head::parse(&response[..http::split_head(response)]);
    let mut indicators = Vec::new();
    let age = header_val(&head, "age").and_then(|v| v.trim().parse::<i64>().ok());
    if let Some(a) = age {
        indicators.push(format!("Age: {a}"));
    }
    // status headers emitted by common caches / CDNs
    let status_headers = ["x-cache", "x-cache-status", "cf-cache-status", "x-proxy-cache", "x-drupal-cache", "x-nc", "x-vercel-cache", "cdn-cache"];
    let mut hit = age.map(|a| a > 0).unwrap_or(false);
    for h in status_headers {
        if let Some(v) = header_val(&head, h) {
            indicators.push(format!("{h}: {v}"));
            let lv = v.to_ascii_lowercase();
            if lv.contains("hit") {
                hit = true;
            }
        }
    }
    if let Some(v) = header_val(&head, "x-cache-hits") {
        indicators.push(format!("x-cache-hits: {v}"));
        if v.split(',').any(|n| n.trim().parse::<i64>().map(|x| x > 0).unwrap_or(false)) {
            hit = true;
        }
    }
    for h in ["via", "x-served-by", "x-varnish", "fastly-debug-digest", "x-fastly-request-id"] {
        if let Some(v) = header_val(&head, h) {
            indicators.push(format!("{h}: {v}"));
        }
    }
    let cc = header_val(&head, "cache-control").unwrap_or("").to_ascii_lowercase();
    let has_cache_layer = !indicators.is_empty();
    let max_age = cc
        .split(',')
        .find_map(|d| d.trim().strip_prefix("max-age=").or_else(|| d.trim().strip_prefix("s-maxage=")))
        .and_then(|n| n.trim().parse::<i64>().ok());
    let stored = cc.contains("public") || cc.contains("s-maxage") || max_age.map(|m| m > 0).unwrap_or(false);
    let blocked = cc.contains("no-store") || cc.contains("private");
    // cacheable by a shared cache: not explicitly forbidden, and either explicitly stored or a
    // cache layer is already sitting in front of the response
    let cacheable = !blocked && (stored || has_cache_layer);
    let short = if hit {
        match age {
            Some(a) => format!("HIT age={a}"),
            None => "HIT".into(),
        }
    } else if blocked {
        if cc.contains("no-store") { "no-store".into() } else { "private".into() }
    } else if cacheable {
        "cacheable".into()
    } else if has_cache_layer {
        "miss".into()
    } else {
        "no cache".into()
    };
    CacheSignals { hit, cacheable, age, short, indicators }
}

/// The status line + header block of a response, for the evidence pane (body omitted — can be big).
fn response_head_text(response: &[u8]) -> String {
    if response.is_empty() {
        return String::new();
    }
    let bs = http::split_head(response);
    String::from_utf8_lossy(&response[..bs]).trim_end().to_string()
}

/// (status, Location) — the parts of a response a forwarded-scheme/proto header can change.
fn redir_sig(response: &[u8]) -> (u16, Option<String>) {
    if response.is_empty() {
        return (0, None);
    }
    let head = Head::parse(&response[..http::split_head(response)]);
    (head.status(), head.get("location").map(|s| s.to_string()))
}

fn contains(response: &[u8], needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    response.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
}

// ---------------------------------------------------------------------------- markers / randomness

fn rand_hex(n: usize) -> String {
    const A: &[u8] = b"0123456789abcdef";
    static SEQ: AtomicU64 = AtomicU64::new(0x1234_5678_9abc_def0);
    let mut x = (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos() as u64)
        ^ SEQ.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            A[(x % A.len() as u64) as usize] as char
        })
        .collect()
}

/// A unique, searchable marker and the host to attach it to. When the OOB listener is on, the
/// marker is a planted collaborator token and the host is the callback host, so a server-side fetch
/// of the injected value is also correlated out-of-band; otherwise it is a random label on a
/// non-resolving `.test` host used purely for reflection detection.
fn marker(eng: &Engine, target: &Target, source_url: &str, request: &[u8]) -> (String, String, bool) {
    if let Some((_, token)) = eng.oob.plant("Cache poisoning", source_url, Some(target.clone()), Some(request.to_vec())) {
        let host = eng.oob.status().callback_host;
        (token, host, true)
    } else {
        (format!("bchy{}", rand_hex(10)), "canary.belchy.test".to_string(), false)
    }
}

// ---------------------------------------------------------------------------- cache poisoning

/// Which unkeyed-input classes to probe, plus extra header names. Every field is optional.
#[derive(Deserialize, Default, Clone)]
#[serde(default)]
pub struct PoisonOpts {
    /// forwarding / rewrite headers (X-Forwarded-Host, X-Original-URL, …) — default on
    pub headers: Option<bool>,
    /// tracking / callback query parameters CDNs often leave out of the key — default on
    pub params: Option<bool>,
    /// preference cookies (lang, currency, …) and the request's own non-auth cookies — default on
    pub cookies: Option<bool>,
    /// extra header names to try (e.g. a framework-specific one)
    pub extra_headers: Vec<String>,
}

/// One unkeyed-input candidate.
#[derive(Clone, Debug, PartialEq)]
enum Input {
    /// header name + how its value is built / detected: host | fwd | url | port | scheme | custom
    Header(String, &'static str),
    /// query parameter name
    Param(String),
    /// cookie name
    Cookie(String),
}

impl Input {
    fn label(&self) -> String {
        match self {
            Input::Header(n, _) => n.clone(),
            Input::Param(n) => format!("?{n}="),
            Input::Cookie(n) => format!("Cookie {n}="),
        }
    }
    fn kind(&self) -> &'static str {
        match self {
            Input::Header(_, k) => k,
            Input::Param(_) => "param",
            Input::Cookie(_) => "cookie",
        }
    }
    fn class(&self) -> &'static str {
        match self {
            Input::Header(..) => "header",
            Input::Param(_) => "parameter",
            Input::Cookie(_) => "cookie",
        }
    }
}

/// Forwarding / rewrite header candidates. `kind` drives how the injected value is built and
/// detected: `host`/`fwd`/`url`/`port` are confirmed by a reflected marker; `scheme` by a changed
/// redirect/status.
fn header_candidates() -> Vec<(&'static str, &'static str)> {
    vec![
        ("X-Forwarded-Host", "host"),
        ("X-Host", "host"),
        ("X-Forwarded-Server", "host"),
        ("X-Original-Host", "host"),
        ("X-HTTP-Host-Override", "host"),
        ("Forwarded", "fwd"),
        ("X-Original-URL", "url"),
        ("X-Rewrite-URL", "url"),
        ("X-Forwarded-Prefix", "url"),
        ("X-Forwarded-Port", "port"),
        ("X-Forwarded-Scheme", "scheme"),
        ("X-Forwarded-Proto", "scheme"),
    ]
}

/// Query parameters that caches and CDNs commonly strip from (or never add to) the cache key —
/// marketing/tracking ids and JSONP callbacks — but that the application may still reflect.
const PARAM_CANDIDATES: &[&str] = &["utm_source", "utm_medium", "utm_campaign", "utm_content", "utm_term", "fbclid", "gclid", "msclkid", "callback", "ref"];

/// Preference cookies that often change the page but are rarely part of the cache key.
const COOKIE_CANDIDATES: &[&str] = &["lang", "language", "locale", "currency", "country", "region", "theme"];

/// A cookie that looks like authentication / anti-CSRF state — never tampered with.
fn is_auth_cookie(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.starts_with("__host-")
        || n.starts_with("__secure-")
        || ["sess", "sid", "auth", "token", "jwt", "csrf", "xsrf", "login", "remember", "secret", "key", "saml", "oidc"].iter().any(|k| n.contains(k))
}

fn cookie_names(cookie_header: &str) -> Vec<String> {
    cookie_header
        .split(';')
        .filter_map(|p| p.split_once('=').map(|(k, _)| k.trim().to_string()))
        .filter(|k| !k.is_empty())
        .collect()
}

/// The request's Cookie header with `name` set to `value` (replaced if present, else appended).
fn cookie_with(orig: Option<&str>, name: &str, value: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut done = false;
    for p in orig.unwrap_or("").split(';') {
        let p = p.trim();
        if p.is_empty() {
            continue;
        }
        match p.split_once('=') {
            Some((k, _)) if k.trim() == name => {
                parts.push(format!("{name}={value}"));
                done = true;
            }
            _ => parts.push(p.to_string()),
        }
    }
    if !done {
        parts.push(format!("{name}={value}"));
    }
    parts.join("; ")
}

/// The query string without any `name=` (or bare `name`) pair.
fn query_without(query: &str, name: &str) -> String {
    query
        .split('&')
        .filter(|p| !p.is_empty() && p.split('=').next() != Some(name))
        .collect::<Vec<_>>()
        .join("&")
}

/// A header name is safe to send as-is (RFC 7230 token, no separators / CR / LF).
fn valid_header_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 64 && n.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

/// The full, ordered candidate list for the chosen options.
fn poison_inputs(b: &BaseReq, opts: &PoisonOpts) -> Vec<Input> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    if opts.headers.unwrap_or(true) {
        for (n, k) in header_candidates() {
            seen.insert(n.to_ascii_lowercase());
            out.push(Input::Header(n.into(), k));
        }
    }
    for n in opts.extra_headers.iter().map(|s| s.trim().trim_end_matches(':').trim()) {
        let managed = ["host", "content-length", "transfer-encoding", "connection", "cookie"];
        if valid_header_name(n) && !managed.contains(&n.to_ascii_lowercase().as_str()) && seen.insert(n.to_ascii_lowercase()) && out.len() < 64 {
            out.push(Input::Header(n.into(), "custom"));
        }
    }
    if opts.params.unwrap_or(true) {
        for n in PARAM_CANDIDATES {
            out.push(Input::Param((*n).into()));
        }
    }
    if opts.cookies.unwrap_or(true) {
        let orig = b.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("cookie")).map(|(_, v)| v.as_str()).unwrap_or("");
        let mut cs: Vec<String> = COOKIE_CANDIDATES.iter().map(|s| s.to_string()).collect();
        cs.extend(cookie_names(orig).into_iter().filter(|n| !is_auth_cookie(n)));
        let mut seen_c = std::collections::HashSet::new();
        for c in cs.into_iter().filter(|c| seen_c.insert(c.to_ascii_lowercase())).take(16) {
            out.push(Input::Cookie(c));
        }
    }
    out
}

/// Lower-cased header names listed in the response's Vary header.
fn vary_of(response: &[u8]) -> Vec<String> {
    if response.is_empty() {
        return vec![];
    }
    let head = Head::parse(&response[..http::split_head(response)]);
    head.headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("vary"))
        .flat_map(|(_, v)| v.split(',').map(|x| x.trim().to_ascii_lowercase()).filter(|x| !x.is_empty()).collect::<Vec<_>>())
        .collect()
}

/// Is this input part of the cache key by way of `Vary`?
fn keyed_by_vary(input: &Input, vary: &[String]) -> bool {
    match input {
        Input::Header(n, _) => vary.iter().any(|v| v == "*" || v.eq_ignore_ascii_case(n)),
        Input::Cookie(_) => vary.iter().any(|v| v == "*" || v == "cookie"),
        Input::Param(_) => vary.iter().any(|v| v == "*"),
    }
}

fn emit_row(app: &AppHandle, event: &str, id: u64, rows: &mut Vec<ProbeRow>, mut r: ProbeRow) {
    r.idx = rows.len() as u64;
    let _ = app.emit(event, (id, &r));
    rows.push(r);
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

pub async fn poison_run(eng: &Engine, target: &Target, base_request: &[u8], id: u64, opts: PoisonOpts) -> PoisonReport {
    let job = crate::jobs::begin(crate::jobs::Start { kind: "cachepoison", id: id.to_string(), title: "Cache poisoning".into(), target: target.origin(), view: "cache", unit: "inputs", ..Default::default() });
    let report = poison_inner(eng, target, base_request, id, &opts, &job.handle()).await;
    job.end(report.stopped, None);
    crate::runctl::finish(id);
    let _ = eng.app.emit("cachepoison:done", (id, &report));
    report
}

async fn poison_inner(eng: &Engine, target: &Target, base_request: &[u8], id: u64, opts: &PoisonOpts, job: &crate::jobs::Handle) -> PoisonReport {
    let app = &eng.app;
    let b = parse_base(base_request);
    let mut report = PoisonReport::default();
    report.note = "Each probe appends a unique cache-buster so only its own cache entry is ever touched. An input that is reflected into the response and survives a clean re-request (served from cache) is an exploitable unkeyed input.".into();
    let ev = "cachepoison:row";

    // --- baseline + cache detection: same cache-buster twice ---
    let cb0 = rand_hex(12);
    let q0 = merge_query(&b.query, &[(CB.to_string(), cb0.clone())]);
    let req0 = build_request(&b, &b.path, &q0, &[], &[], true);
    let s1 = send(target, &req0).await;
    if let Some(e) = &s1.error {
        emit_row(app, ev, id, &mut report.rows, ProbeRow { stage: "baseline".into(), label: "reach".into(), kind: "host".into(), status: None, ms: s1.ms, cache: String::new(), note: format!("error: {e}"), request: text(&req0), ..Default::default() });
        report.note = format!("Could not reach {}: {e}", target.host);
        return report;
    }
    let c1 = cache_signals(&s1.response);
    emit_row(app, ev, id, &mut report.rows, ProbeRow { stage: "baseline".into(), label: "first request".into(), kind: "host".into(), status: s1.status, ms: s1.ms, cache: c1.short.clone(), note: "primes the cache for this buster".into(), request: text(&req0), response_head: response_head_text(&s1.response), ..Default::default() });

    let s2 = send(target, &req0).await;
    let c2 = cache_signals(&s2.response);
    report.cached = c2.hit || (c2.age.unwrap_or(0) > c1.age.unwrap_or(0)) || c1.hit;
    report.cacheable = c1.cacheable || c2.cacheable || report.cached;
    let vary = vary_of(&s1.response);
    let mut cd = Vec::new();
    cd.extend(c1.indicators.iter().cloned());
    cd.extend(c2.indicators.iter().cloned().filter(|i| !c1.indicators.contains(i)));
    if !vary.is_empty() {
        cd.push(format!("Vary: {}", vary.join(", ")));
    }
    report.cache_detail = if cd.is_empty() { "No cache headers were seen (Age / X-Cache / Cache-Control). The response may still be cached by an upstream CDN.".into() } else { cd.join(" · ") };
    emit_row(app, ev, id, &mut report.rows, ProbeRow { stage: "baseline".into(), label: "second request".into(), kind: "host".into(), status: s2.status, ms: s2.ms, cache: c2.short.clone(), note: if report.cached { "served from cache — caching confirmed".into() } else if report.cacheable { "looks cacheable".into() } else { "no clear caching".into() }, request: text(&req0), response_head: response_head_text(&s2.response), ..Default::default() });

    let base_sig = redir_sig(&s1.response);
    let orig_cookie = b.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("cookie")).map(|(_, v)| v.clone());

    // --- probe each unkeyed-input candidate ---
    let inputs = poison_inputs(&b, opts);
    let total = inputs.len();
    for (k, input) in inputs.into_iter().enumerate() {
        job.progress(k, total);
        job.found(report.findings.iter().filter(|f| f.verdict == "vulnerable").count());
        job.gate(|| crate::runctl::cancelled(id)).await;
        if crate::runctl::cancelled(id) {
            report.stopped = true;
            break;
        }
        let label = input.label();
        job.label(&label);
        let kind = input.kind();
        let cb = rand_hex(12);
        let q = merge_query(&b.query, &[(CB.to_string(), cb)]);
        let source_url = format!("{}{} (cache poisoning: {label})", target.origin(), b.path);
        // scheme candidates don't carry a searchable marker (detected by a changed redirect/status)
        let (mk, host, oob) = if kind == "scheme" { (String::new(), String::new(), false) } else { marker(eng, target, &source_url, &req0) };
        let value = match kind {
            "host" | "custom" | "param" | "cookie" => format!("{mk}.{host}"),
            "fwd" => format!("host={mk}.{host}"),
            "url" => format!("/{mk}"),
            "port" => (40000 + (rand_hex(6).bytes().fold(0u32, |a, x| a.wrapping_mul(31).wrapping_add(x as u32)) % 20000)).to_string(),
            _ => "http".to_string(), // scheme
        };
        // the unique string to search for in responses (the token, or the numeric port value)
        let search = if kind == "port" { value.clone() } else { mk.clone() };
        // the injected request and its clean twin (same cache-buster, input removed)
        let (inj_req, clean_req) = match &input {
            Input::Header(n, _) => (build_request(&b, &b.path, &q, &[(n.as_str(), value.as_str())], &[], true), build_request(&b, &b.path, &q, &[], &[], true)),
            Input::Param(n) => {
                let qb = query_without(&q, n);
                (build_request(&b, &b.path, &merge_query(&qb, &[(n.clone(), value.clone())]), &[], &[], true), build_request(&b, &b.path, &qb, &[], &[], true))
            }
            Input::Cookie(n) => {
                let ck = cookie_with(orig_cookie.as_deref(), n, &value);
                (build_request(&b, &b.path, &q, &[("Cookie", ck.as_str())], &[], true), build_request(&b, &b.path, &q, &[], &[], true))
            }
        };
        let keyed = keyed_by_vary(&input, &vary);
        let inj = send(target, &inj_req).await;
        if let Some(e) = &inj.error {
            report.findings.push(Finding { label: label.clone(), kind: kind.into(), verdict: "error".into(), detail: e.clone(), issue: None });
            emit_row(app, ev, id, &mut report.rows, ProbeRow { stage: "probe".into(), label: label.clone(), kind: kind.into(), status: None, ms: inj.ms, note: format!("error: {e}"), request: text(&inj_req), ..Default::default() });
            continue;
        }
        let ci = cache_signals(&inj.response);
        let (reflected, how) = match kind {
            "scheme" => (redir_sig(&inj.response) != base_sig, "the forwarded scheme changed the response (status / redirect target)"),
            _ => (contains(&inj.response, &search), "the injected value was reflected into the response"),
        };
        if !reflected {
            report.findings.push(Finding { label: label.clone(), kind: kind.into(), verdict: "safe".into(), detail: format!("The {} {label} was not reflected into the response and did not change it.", input.class()), issue: None });
            emit_row(app, ev, id, &mut report.rows, ProbeRow { stage: "probe".into(), label: label.clone(), kind: kind.into(), status: inj.status, ms: inj.ms, cache: ci.short.clone(), note: "not reflected".into(), request: text(&inj_req), response_head: response_head_text(&inj.response), ..Default::default() });
            continue;
        }
        emit_row(app, ev, id, &mut report.rows, ProbeRow { stage: "probe".into(), label: label.clone(), kind: kind.into(), status: inj.status, ms: inj.ms, cache: ci.short.clone(), reflected: true, note: format!("reflected{}{}{}", if oob { " · OOB token planted" } else { "" }, if ci.cacheable { " · response cacheable" } else { "" }, if keyed { " · keyed by Vary" } else { "" }), request: text(&inj_req), response_head: response_head_text(&inj.response), ..Default::default() });

        // --- confirm persistence: re-request the SAME buster WITHOUT the input ---
        let clean = send(target, &clean_req).await;
        let cc = cache_signals(&clean.response);
        let persisted = clean.error.is_none()
            && match kind {
                "scheme" => redir_sig(&clean.response) == redir_sig(&inj.response) && redir_sig(&clean.response) != base_sig,
                _ => contains(&clean.response, &search),
            };
        emit_row(app, ev, id, &mut report.rows, ProbeRow { stage: "confirm".into(), label: label.clone(), kind: kind.into(), status: clean.status, ms: clean.ms, cache: cc.short.clone(), reflected: persisted, persisted, note: if persisted { "poisoned value served to a clean request — confirmed".into() } else { "clean request was not poisoned".into() }, request: text(&clean_req), response_head: response_head_text(&clean.response), ..Default::default() });

        let class = input.class();
        let (verdict, detail) = if persisted {
            ("vulnerable", format!("The {class} {label} is an unkeyed input: {how}, and the poisoned response was then served to a request that did NOT send it (served from the cache). An attacker can poison the cached response for every visitor of this URL."))
        } else if keyed {
            ("reflected", format!("The {class} {label} is reflected, but the response lists it in Vary, so it is part of the cache key — a poisoned copy is only served to requests that send the same value."))
        } else if ci.cacheable {
            ("reflected", format!("The {class} {label} is reflected into a response that looks cacheable, but a clean re-request was not served the poisoned copy here. Confirm the real cache key (Vary, query handling) — this can still be exploitable."))
        } else {
            ("reflected", format!("The {class} {label} is reflected into the response, but the response does not appear to be cached, so it is not poisonable as-is."))
        };
        let mut issue = None;
        if persisted {
            let (name, description, remediation) = match &input {
                Input::Header(n, _) => (
                    format!("Web cache poisoning via {n}"),
                    "A request header that the application reflects into its response is not part of the cache key (an \"unkeyed input\"). A cached response therefore stores an attacker-controlled value, which is then served to every other visitor of the same URL — enabling stored XSS, open redirects, resource hijacking or denial of service depending on where the value lands.",
                    "Add the reflected header to the cache key (Vary), or stop reflecting request headers into responses, or mark affected responses no-store. Normalise/strip X-Forwarded-* and X-Original-URL style headers at the edge before they reach the origin.",
                ),
                Input::Param(n) => (
                    format!("Web cache poisoning via unkeyed parameter {n}"),
                    "A query parameter that the application reflects into its response is excluded from the cache key (caches and CDNs commonly drop tracking parameters such as utm_* or callbacks from the key). An attacker's request carrying the parameter poisons the cached page that every other visitor of the plain URL receives.",
                    "Either include the parameter in the cache key or stop reflecting it. When the edge strips tracking parameters from the key, strip them from the request forwarded to the origin as well, so the origin can never reflect them.",
                ),
                Input::Cookie(n) => (
                    format!("Web cache poisoning via unkeyed cookie {n}"),
                    "A cookie value that the application reflects into its response is not part of the cache key. An attacker sets the cookie on their own request; the response carrying their value is cached and then served to every visitor of the URL.",
                    "Add the cookie to the cache key (Vary: Cookie or a cache-key rule for that cookie), stop reflecting it, or mark responses that depend on it private / no-store.",
                ),
            };
            let rich = RichIssue {
                check_id: "web-cache-poisoning".into(),
                name,
                severity: Severity::High,
                confidence: Confidence::Firm,
                source: "active".into(),
                detail: detail.clone(),
                description: description.into(),
                remediation: remediation.into(),
                param: Some(label.clone()),
                payload: Some(match &input {
                    Input::Header(n, _) => format!("{n}: {value}"),
                    Input::Param(n) => format!("{n}={value}"),
                    Input::Cookie(n) => format!("Cookie: {n}={value}"),
                }),
                dedupe: format!("cache-poison:{}:{}:{}", target.host, class, label),
            };
            issue = eng.checks.add_rich(app, rich, target.clone(), inj_req.clone(), Some(inj.response.clone()));
            report.issues += 1;
        }
        report.findings.push(Finding { label: label.clone(), kind: kind.into(), verdict: verdict.into(), detail, issue });
    }

    report.vulnerable = report.findings.iter().any(|f| f.verdict == "vulnerable");
    if report.stopped {
        report.note = format!("Stopped by user after {} candidates.", report.findings.len());
    }
    report
}

// ---------------------------------------------------------------------------- cache deception

/// Path-confusion variants. `{p}` is the authenticated path, `{r}` a unique random label so each
/// probe maps to its own (public) cache entry. `style` is shown in the row.
fn deception_variants(path: &str, r: &str) -> Vec<(String, &'static str)> {
    let p = path.trim_end_matches('/');
    let p = if p.is_empty() { "/" } else { p };
    // the path without its leading slash, for static-directory traversal variants
    let rel = p.trim_start_matches('/');
    vec![
        // extension rules: the cache stores anything that *looks* static
        (format!("{p}/{r}.css"), "appended .css segment"),
        (format!("{p}/{r}.js"), "appended .js segment"),
        (format!("{p}/{r}.png"), "appended .png segment"),
        (format!("{p}/{r}.ico"), "appended .ico segment"),
        (format!("{p}.{r}.css"), "dotted extension suffix"),
        // delimiter discrepancies: the origin stops reading the path at a character the cache keeps
        (format!("{p};{r}.css"), "path parameter (;)"),
        (format!("{p}%3b{r}.css"), "encoded semicolon (%3b)"),
        (format!("{p}%2f{r}.css"), "encoded slash (%2f)"),
        (format!("{p}%00{r}.css"), "null byte (%00)"),
        (format!("{p}%23{r}.css"), "encoded fragment (%23)"),
        (format!("{p}%3f{r}.css"), "encoded query (%3f)"),
        (format!("{p}%0a{r}.css"), "encoded newline (%0a)"),
        (format!("{p}!{r}.css"), "exclamation delimiter (!)"),
        // normalisation discrepancies: the cache keys on a static-directory prefix, the origin
        // resolves the dot-segments back to the authenticated page
        (format!("/static/{r}/..%2f..%2f{rel}"), "static dir + encoded traversal"),
        (format!("/assets/{r}/..%2f..%2f{rel}"), "assets dir + encoded traversal"),
        (format!("{p}%2f%2e%2e%2f{r}.css"), "encoded dot-segment after path"),
    ]
}

/// Distinctive tokens that appear in the authenticated body but not the unauthenticated one —
/// used to recognise the authenticated page when it is served from a public cache entry.
fn markers_of(authed: &[u8], unauth: &[u8]) -> Vec<String> {
    fn tokens(body: &[u8]) -> std::collections::HashSet<String> {
        let text = String::from_utf8_lossy(body);
        let mut out = std::collections::HashSet::new();
        let mut cur = String::new();
        for ch in text.chars() {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '@' || ch == '.' {
                cur.push(ch);
            } else {
                if cur.len() >= 6 && cur.len() <= 80 {
                    out.insert(cur.clone());
                }
                cur.clear();
            }
        }
        if cur.len() >= 6 && cur.len() <= 80 {
            out.insert(cur);
        }
        out
    }
    let a = tokens(authed);
    let u = tokens(unauth);
    let mut only: Vec<String> = a.difference(&u).cloned().collect();
    // prefer tokens that look personal / secret (mail, long hex/ids, csrf-ish)
    only.sort_by_key(|t| {
        let interesting = t.contains('@') || t.len() >= 16 || t.chars().any(|c| c.is_ascii_digit());
        (!interesting, std::cmp::Reverse(t.len()))
    });
    only.truncate(24);
    only
}

/// Fraction of the markers present in a response body.
fn match_ratio(response: &[u8], markers: &[String]) -> f32 {
    if markers.is_empty() {
        return 0.0;
    }
    let hit = markers.iter().filter(|m| contains(response, m)).count();
    hit as f32 / markers.len() as f32
}

pub async fn deception_run(eng: &Engine, target: &Target, base_request: &[u8], id: u64) -> DeceptionReport {
    let job = crate::jobs::begin(crate::jobs::Start { kind: "cachedecept", id: id.to_string(), title: "Cache deception".into(), target: target.origin(), view: "cache", unit: "paths", ..Default::default() });
    let report = deception_inner(eng, target, base_request, id, &job.handle()).await;
    job.end(report.stopped, None);
    crate::runctl::finish(id);
    let _ = eng.app.emit("cachedecept:done", (id, &report));
    report
}

async fn deception_inner(eng: &Engine, target: &Target, base_request: &[u8], id: u64, job: &crate::jobs::Handle) -> DeceptionReport {
    let app = &eng.app;
    let b = parse_base(base_request);
    let mut report = DeceptionReport::default();
    report.note = "Each probe stores a dynamic page at a unique random public path, then re-requests that same path with no cookies. A page that still contains your authenticated data proves the cache served private content to an unauthenticated visitor. Only your own test session's page is ever exposed this way.".into();

    // --- authenticated vs unauthenticated baseline on the real path ---
    let authed = send(target, &build_request(&b, &b.path, &b.query, &[], &[], true)).await;
    if let Some(e) = &authed.error {
        report.note = format!("Could not reach {}: {e}", target.host);
        emit_row(app, "cachedecept:row", id, &mut report.rows, ProbeRow { stage: "baseline".into(), label: "authenticated".into(), kind: "base".into(), status: None, ms: authed.ms, note: format!("error: {e}"), request: String::from_utf8_lossy(&build_request(&b, &b.path, &b.query, &[], &[], true)).into_owned(), ..Default::default() });
        return report;
    }
    let unauth = send(target, &build_request(&b, &b.path, &b.query, &[], &["cookie", "authorization"], true)).await;
    let markers = markers_of(&authed.response, &unauth.response);
    report.markers = markers.len();
    report.authenticated = markers.len() >= 3;
    let ac = cache_signals(&authed.response);
    emit_row(app, "cachedecept:row", id, &mut report.rows, ProbeRow { stage: "baseline".into(), label: "authenticated page".into(), kind: "base".into(), status: authed.status, ms: authed.ms, cache: ac.short.clone(), note: format!("{} distinguishing markers found", markers.len()), request: String::from_utf8_lossy(&build_request(&b, &b.path, &b.query, &[], &[], true)).into_owned(), response_head: response_head_text(&authed.response), ..Default::default() });
    emit_row(app, "cachedecept:row", id, &mut report.rows, ProbeRow { stage: "baseline".into(), label: "same page, no cookies".into(), kind: "base".into(), status: unauth.status, ms: unauth.ms, cache: cache_signals(&unauth.response).short, note: if report.authenticated { "differs from the authenticated page (good — it is personalised)".into() } else { "looks the same with and without cookies — this page may not be authenticated/personalised".into() }, request: String::from_utf8_lossy(&build_request(&b, &b.path, &b.query, &[], &["cookie", "authorization"], true)).into_owned(), response_head: response_head_text(&unauth.response), ..Default::default() });

    if !report.authenticated {
        report.note = "The page looks the same with and without your cookies, so there is no private content for a cache to leak. Send a request to a personalised page (your account, dashboard, profile) to test cache deception.".into();
        return report;
    }

    // --- path-confusion variants ---
    let variants = deception_variants(&b.path, &rand_hex(10));
    let total = variants.len();
    for (k, (vpath, style)) in variants.into_iter().enumerate() {
        job.progress(k, total);
        job.found(report.issues as usize);
        job.label(&vpath);
        job.gate(|| crate::runctl::cancelled(id)).await;
        if crate::runctl::cancelled(id) {
            report.stopped = true;
            report.note = format!("Stopped by user after {} variants.", report.findings.len());
            break;
        }
        // seed: request the deception URL WITH our cookies (as a logged-in victim would)
        let seed = send(target, &build_request(&b, &vpath, "", &[], &[], true)).await;
        if let Some(e) = &seed.error {
            report.findings.push(Finding { label: vpath.clone(), kind: style.into(), verdict: "error".into(), detail: e.clone(), issue: None });
            emit_row(app, "cachedecept:row", id, &mut report.rows, ProbeRow { stage: "probe".into(), label: vpath.clone(), kind: style.into(), status: None, ms: seed.ms, note: format!("error: {e}"), request: vpath.clone(), ..Default::default() });
            continue;
        }
        let sc = cache_signals(&seed.response);
        let seed_ratio = match_ratio(&seed.response, &markers);
        let looks_authed = seed_ratio >= 0.5;
        emit_row(app, "cachedecept:row", id, &mut report.rows, ProbeRow { stage: "probe".into(), label: vpath.clone(), kind: style.into(), status: seed.status, ms: seed.ms, cache: sc.short.clone(), reflected: looks_authed, note: format!("served {}% of the authenticated content{}", (seed_ratio * 100.0) as u32, if sc.cacheable || sc.hit { " · cacheable" } else { "" }), request: String::from_utf8_lossy(&build_request(&b, &vpath, "", &[], &[], true)).into_owned(), response_head: response_head_text(&seed.response), ..Default::default() });

        if !looks_authed {
            report.findings.push(Finding { label: vpath.clone(), kind: style.into(), verdict: "safe".into(), detail: format!("The {style} path did not return the authenticated page (status {}).", seed.status.map(|s| s.to_string()).unwrap_or_else(|| "?".into())), issue: None });
            continue;
        }

        // confirm: re-request the SAME deception URL WITHOUT cookies
        let pub_ = send(target, &build_request(&b, &vpath, "", &[], &["cookie", "authorization"], true)).await;
        let pub_ratio = match_ratio(&pub_.response, &markers);
        let leaked = pub_.error.is_none() && pub_ratio >= 0.5;
        let pc = cache_signals(&pub_.response);
        emit_row(app, "cachedecept:row", id, &mut report.rows, ProbeRow { stage: "confirm".into(), label: vpath.clone(), kind: style.into(), status: pub_.status, ms: pub_.ms, cache: pc.short.clone(), reflected: leaked, persisted: leaked, note: if leaked { format!("UNAUTH request got {}% of the authenticated content — served from cache", (pub_ratio * 100.0) as u32) } else { "unauthenticated request did not get the private page".into() }, request: String::from_utf8_lossy(&build_request(&b, &vpath, "", &[], &["cookie", "authorization"], true)).into_owned(), response_head: response_head_text(&pub_.response), ..Default::default() });

        let (verdict, detail) = if leaked {
            ("vulnerable", format!("A request to {vpath} ({style}) returned the authenticated page, and re-requesting that same URL with NO cookies still returned it — the cache stored a private page at a public URL. An attacker who lures a victim to such a URL (or guesses it) can read the victim's authenticated page from the cache."))
        } else if sc.cacheable || sc.hit {
            ("cacheable", format!("{vpath} ({style}) returned the authenticated page and the response looks cacheable, but an unauthenticated re-request did not get it here. Verify the cache rules — this is close to exploitable."))
        } else {
            ("reflected", format!("{vpath} ({style}) returned the authenticated page but it does not appear to be cached, so it is not deceivable as-is."))
        };
        let mut issue = None;
        if leaked {
            let evidence = build_request(&b, &vpath, "", &[], &["cookie", "authorization"], true);
            let rich = RichIssue {
                check_id: "web-cache-deception".into(),
                name: "Web cache deception".into(),
                severity: Severity::High,
                confidence: Confidence::Firm,
                source: "active".into(),
                detail: detail.clone(),
                description: "The cache was tricked, by path confusion, into storing a dynamic authenticated page as if it were a static asset. The private page is then served from the cache to anyone who requests that URL, with no authentication — exposing other users' data (and any tokens in the page).".into(),
                remediation: "Cache by content type and real cacheability, not by file extension or URL suffix. Make the origin return a cache-control: no-store / private on authenticated responses, and have the cache honour it. Reject or normalise path-parameter (;) and encoded-slash tricks at the edge, and never cache a response whose request carried session cookies.".into(),
                param: None,
                payload: Some(vpath.clone()),
                dedupe: format!("cache-deception:{}:{}", target.host, style),
            };
            issue = eng.checks.add_rich(app, rich, target.clone(), evidence, Some(pub_.response.clone()));
            report.issues += 1;
        }
        report.findings.push(Finding { label: vpath.clone(), kind: style.into(), verdict: verdict.into(), detail, issue });
    }

    report.vulnerable = report.findings.iter().any(|f| f.verdict == "vulnerable");
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQ: &[u8] = b"GET /account?tab=1 HTTP/1.1\r\nHost: shop.example\r\nCookie: session=abc\r\nAccept-Encoding: gzip\r\nUser-Agent: x\r\n\r\n";

    #[test]
    fn parse_and_build_roundtrip() {
        let b = parse_base(REQ);
        assert_eq!((b.method.as_str(), b.path.as_str(), b.query.as_str(), b.host.as_str()), ("GET", "/account", "tab=1", "shop.example"));
        let out = build_request(&b, &b.path, &merge_query(&b.query, &[(CB.into(), "zz".into())]), &[("X-Forwarded-Host", "evil.test")], &[], true);
        let s = String::from_utf8(out).unwrap();
        assert!(s.starts_with("GET /account?tab=1&__cb=zz HTTP/1.1\r\n"), "{s:?}");
        assert!(s.contains("Host: shop.example\r\n"));
        assert!(s.contains("X-Forwarded-Host: evil.test\r\n"));
        assert!(s.contains("User-Agent: x\r\n"));
        assert!(s.contains("Connection: close\r\n"));
        // Accept-Encoding is dropped so responses stay plaintext
        assert!(!s.to_ascii_lowercase().contains("accept-encoding"), "{s:?}");
    }

    #[test]
    fn dropping_cookies_strips_auth() {
        let b = parse_base(REQ);
        let s = String::from_utf8(build_request(&b, &b.path, "", &[], &["cookie", "authorization"], true)).unwrap();
        assert!(!s.to_ascii_lowercase().contains("cookie"), "{s:?}");
        assert!(s.contains("Host: shop.example"));
    }

    #[test]
    fn cache_signals_read_hit_and_cacheable() {
        let hit = b"HTTP/1.1 200 OK\r\nAge: 42\r\nX-Cache: HIT\r\nCache-Control: public, max-age=60\r\n\r\nbody";
        let s = cache_signals(hit);
        assert!(s.hit && s.cacheable && s.age == Some(42));
        assert!(s.short.contains("HIT"));
        let nostore = b"HTTP/1.1 200 OK\r\nCache-Control: no-store\r\n\r\nbody";
        let s2 = cache_signals(nostore);
        assert!(!s2.hit && !s2.cacheable && s2.short == "no-store");
        let plain = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nbody";
        assert!(!cache_signals(plain).cacheable);
    }

    #[test]
    fn deception_variants_are_unique_and_confusing() {
        let v = deception_variants("/account/", "r1");
        assert!(v.iter().any(|(p, _)| p == "/account/r1.css"));
        assert!(v.iter().any(|(p, _)| p == "/account;r1.css"));
        assert!(v.iter().any(|(p, _)| p == "/account%2fr1.css"));
        assert!(v.iter().any(|(p, _)| p == "/account.r1.css"));
        assert!(v.iter().any(|(p, _)| p == "/account%23r1.css"));
        assert!(v.iter().any(|(p, _)| p == "/static/r1/..%2f..%2faccount"));
        // every variant carries the unique label, so a probe only ever touches its own cache entry
        assert!(v.iter().all(|(p, _)| p.contains("r1")));
        // …and every one is distinct
        let set: std::collections::HashSet<_> = v.iter().map(|(p, _)| p.clone()).collect();
        assert_eq!(set.len(), v.len());
        // root path still yields well-formed variants
        assert!(deception_variants("/", "r2").iter().all(|(p, _)| p.starts_with('/') && p.contains("r2")));
    }

    #[test]
    fn poison_inputs_cover_headers_params_cookies() {
        let b = parse_base(b"GET /p?utm_source=x&a=1 HTTP/1.1\r\nHost: h\r\nCookie: lang=en; sessionid=s3cr3t; theme=dark; prefs=1\r\n\r\n");
        let all = poison_inputs(&b, &PoisonOpts::default());
        assert!(all.contains(&Input::Header("X-Forwarded-Host".into(), "host")));
        assert!(all.contains(&Input::Param("utm_content".into())));
        assert!(all.contains(&Input::Cookie("lang".into())));
        // the request's own non-auth cookie is tried; the session cookie never is
        assert!(all.contains(&Input::Cookie("prefs".into())));
        assert!(!all.iter().any(|i| matches!(i, Input::Cookie(n) if n == "sessionid")));
        // duplicates collapse (lang/theme are both candidates and present in the request)
        assert_eq!(all.iter().filter(|i| matches!(i, Input::Cookie(n) if n == "theme")).count(), 1);
        // options switch classes off; extra headers are validated and de-duplicated
        let o = PoisonOpts { headers: Some(false), params: Some(false), cookies: Some(false), extra_headers: vec!["X-Custom-IP".into(), "bad header".into(), "x-custom-ip".into(), "Host".into(), "X-Evil:".into()] };
        let only = poison_inputs(&b, &o);
        assert_eq!(only, vec![Input::Header("X-Custom-IP".into(), "custom"), Input::Header("X-Evil".into(), "custom")]);
    }

    #[test]
    fn cookie_and_query_rewrites() {
        assert_eq!(cookie_with(Some("a=1; lang=en; b=2"), "lang", "X"), "a=1; lang=X; b=2");
        assert_eq!(cookie_with(Some("a=1"), "lang", "X"), "a=1; lang=X");
        assert_eq!(cookie_with(None, "lang", "X"), "lang=X");
        assert_eq!(query_without("utm_source=x&a=1&utm_source", "utm_source"), "a=1");
        assert_eq!(query_without("", "a"), "");
        assert!(is_auth_cookie("PHPSESSID") && is_auth_cookie("__Host-id") && is_auth_cookie("csrftoken"));
        assert!(!is_auth_cookie("lang") && !is_auth_cookie("currency"));
    }

    #[test]
    fn vary_keys_inputs() {
        let v = vary_of(b"HTTP/1.1 200 OK\r\nVary: Accept-Encoding, X-Forwarded-Host\r\nVary: Cookie\r\n\r\n");
        assert!(keyed_by_vary(&Input::Header("x-forwarded-host".into(), "host"), &v));
        assert!(!keyed_by_vary(&Input::Header("X-Host".into(), "host"), &v));
        assert!(keyed_by_vary(&Input::Cookie("lang".into()), &v));
        assert!(!keyed_by_vary(&Input::Param("utm_source".into()), &v));
        assert!(keyed_by_vary(&Input::Param("utm_source".into()), &["*".to_string()]));
    }

    #[test]
    fn markers_isolate_authenticated_tokens() {
        let authed = b"<html>Welcome user@corp.com csrf=9f8a7b6c5d4e3f2a1b0c logout</html>";
        let unauth = b"<html>Please log in to continue</html>";
        let m = markers_of(authed, unauth);
        assert!(m.iter().any(|t| t.contains("user@corp.com")));
        assert!(m.iter().any(|t| t.contains("9f8a7b6c5d4e3f2a1b0c")));
        // a response that echoes the authed body matches; the unauth one does not
        assert!(match_ratio(authed, &m) > 0.9);
        assert!(match_ratio(unauth, &m) < 0.5);
    }

    #[test]
    fn contains_is_case_insensitive() {
        assert!(contains(b"X-Thing: AbCdEf here", "abcdef"));
        assert!(!contains(b"nothing", "abcdef"));
    }
}
