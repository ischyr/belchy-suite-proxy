//! Rate-limit tester. Phase 1 fires N copies of a request (burst / concurrency / fixed rate)
//! and watches every response for limiting: 429, a status change away from the baseline
//! (403/503/401/420/509), Retry-After, "too many requests"/CAPTCHA wording, connection
//! errors after successes, and latency climbing (throttling by delay). Advertised limits
//! (X-RateLimit-* / RateLimit-*) are parsed too: advertised-but-not-enforced is a finding.
//! Phase 2 (only when a limit was hit) retries through classic bypasses — spoofed client-IP
//! headers, path case / trailing slash / encoded char, cache-buster, random User-Agent — each
//! sandwiched between two CONTROL requests so a window that simply expired isn't mistaken
//! for a bypass. `§0000§` markers become a zero-padded counter (OTP / code brute-force).
//! The per-host throttle is deliberately NOT applied: measuring the server's limit is the point.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};

use crate::http::{self, Head, MessageView, Target};

const MAX_REQUESTS: u32 = 5000;
const BYPASS_TRIES: usize = 5;
const KEYWORDS: &[&str] = &["too many requests", "rate limit", "rate-limit", "ratelimit", "slow down", "try again later", "try again in", "captcha", "temporarily blocked", "temporarily locked", "limit exceeded", "exceeded", "throttl", "too many attempts"];

#[derive(Deserialize, Clone, Debug)]
#[serde(default)]
pub struct RlConfig {
    pub requests: u32,
    pub concurrency: u32,
    /// target requests/second (0 = as fast as possible)
    pub rps: f64,
    /// stop phase 1 this many requests after the limit first triggers (0 = never stop early)
    pub after_limit: u32,
    pub bypass: bool,
    pub report: bool,
}

impl Default for RlConfig {
    fn default() -> Self {
        Self { requests: 100, concurrency: 10, rps: 0.0, after_limit: 10, bypass: true, report: true }
    }
}

#[derive(Serialize, Clone, Debug)]
pub struct RlRow {
    pub idx: usize,
    /// send order within the phase
    pub seq: usize,
    /// probe | control | bypass
    pub phase: String,
    pub technique: Option<String>,
    pub status: Option<u16>,
    pub length: Option<usize>,
    pub ms: u64,
    pub limited: bool,
    pub signal: Option<String>,
    pub remaining: Option<String>,
    pub error: Option<String>,
}

#[derive(Serialize, Clone, Debug)]
pub struct Bypass {
    pub technique: String,
    /// works | blocked | inconclusive
    pub result: String,
    pub detail: String,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct RlSummary {
    pub sent: usize,
    pub duration_ms: u64,
    pub achieved_rps: f64,
    pub limited: bool,
    /// requests that got through before the first limited response (the effective quota)
    pub limited_after: Option<usize>,
    pub signals: Vec<String>,
    pub retry_after: Option<String>,
    pub advertised: Vec<String>,
    pub latency_note: Option<String>,
    pub sensitive: bool,
    pub bypasses: Vec<Bypass>,
    /// none | info | low | medium | high
    pub severity: String,
    pub verdict: String,
    pub stopped: bool,
}

#[derive(Serialize, Clone)]
struct RlEvent {
    id: u64,
    total: usize,
    row: Option<RlRow>,
    summary: Option<RlSummary>,
    done: bool,
}

#[derive(Serialize)]
pub struct RlStart {
    pub id: u64,
    pub total: usize,
}

#[derive(Serialize)]
pub struct RlView {
    pub row: RlRow,
    pub target: Target,
    pub request: MessageView,
    pub response: Option<MessageView>,
}

struct Item {
    row: RlRow,
    target: Target,
    request: Vec<u8>,
    response: Option<Vec<u8>>,
}

#[derive(Default)]
pub struct RateLimiter {
    items: Mutex<Vec<Item>>,
    gen: AtomicU64,
}

// ---------------------------------------------------------------------------- request shaping

/// `§0000§` → zero-padded counter starting at the marker's value; `§abc§` → `abc<n>`.
pub fn substitute(text: &str, n: u64) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(a) = rest.find('§') {
        let after = &rest[a + '§'.len_utf8()..];
        let Some(b) = after.find('§') else { break };
        out.push_str(&rest[..a]);
        let inner = &after[..b];
        if !inner.is_empty() && inner.bytes().all(|c| c.is_ascii_digit()) {
            let start: u64 = inner.parse().unwrap_or(0);
            out.push_str(&format!("{:0width$}", start + n, width = inner.len()));
        } else {
            out.push_str(&format!("{inner}{n}"));
        }
        rest = &after[b + '§'.len_utf8()..];
    }
    out.push_str(rest);
    out
}

struct Rng(u64);
impl Rng {
    fn new() -> Self {
        Rng(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(7) | 1)
    }
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn ip(&mut self) -> String {
        let v = self.next();
        format!("{}.{}.{}.{}", 11 + (v % 200), (v >> 8) % 256, (v >> 16) % 256, 1 + (v >> 24) % 253)
    }
}

const IP_HEADERS: &[&str] = &["X-Forwarded-For", "X-Real-IP", "X-Client-IP", "X-Originating-IP", "X-Remote-IP", "X-Remote-Addr", "True-Client-IP", "CF-Connecting-IP", "Forwarded"];
const PATH_TRICKS: &[&str] = &["Path case", "Trailing slash", "Encoded character", "Cache-buster parameter", "Random User-Agent"];

fn set_header(text: &str, name: &str, value: &str) -> String {
    let (head, body) = match text.find("\n\n") {
        Some(i) => (&text[..i], &text[i..]),
        None => (text.trim_end_matches('\n'), "\n\n"),
    };
    let mut lines: Vec<String> = head.lines().map(String::from).collect();
    let lname = name.to_ascii_lowercase();
    if let Some(l) = lines.iter_mut().skip(1).find(|l| l.split(':').next().map_or(false, |n| n.trim().eq_ignore_ascii_case(&lname))) {
        *l = format!("{name}: {value}");
    } else {
        lines.push(format!("{name}: {value}"));
    }
    format!("{}{}", lines.join("\n"), body)
}

/// Rewrites the request-line path; returns None when the trick doesn't apply.
fn with_path(text: &str, f: impl Fn(&str, &str) -> Option<(String, String)>) -> Option<String> {
    let nl = text.find('\n').unwrap_or(text.len());
    let line = &text[..nl];
    let mut parts = line.splitn(3, ' ');
    let (m, t, v) = (parts.next()?, parts.next()?, parts.next().unwrap_or("HTTP/1.1"));
    let (path, query) = t.split_once('?').map(|(p, q)| (p, format!("?{q}"))).unwrap_or((t, String::new()));
    let (np, nq) = f(path, &query)?;
    Some(format!("{m} {np}{nq} {v}{}", &text[nl..]))
}

fn apply_technique(text: &str, tech: &str, rng: &mut Rng) -> Option<String> {
    if IP_HEADERS.contains(&tech) {
        let ip = rng.ip();
        let v = if tech == "Forwarded" { format!("for={ip}") } else { ip };
        return Some(set_header(text, tech, &v));
    }
    match tech {
        "Path case" => with_path(text, |p, q| {
            let i = p.rfind(|c: char| c.is_ascii_lowercase())?;
            let seg_start = p[..i].rfind('/').map(|s| s + 1).unwrap_or(0);
            let j = p[seg_start..].find(|c: char| c.is_ascii_lowercase()).map(|k| seg_start + k)?;
            Some((format!("{}{}{}", &p[..j], p[j..j + 1].to_ascii_uppercase(), &p[j + 1..]), q.to_string()))
        }),
        "Trailing slash" => with_path(text, |p, q| Some((if p.len() > 1 && p.ends_with('/') { p.trim_end_matches('/').to_string() } else { format!("{p}/") }, q.to_string()))),
        "Encoded character" => with_path(text, |p, q| {
            let j = p.rfind(|c: char| c.is_ascii_alphabetic())?;
            Some((format!("{}%{:02X}{}", &p[..j], p.as_bytes()[j], &p[j + 1..]), q.to_string()))
        }),
        "Cache-buster parameter" => with_path(text, |p, q| {
            let v = rng_free_token();
            Some((p.to_string(), if q.is_empty() { format!("?_rl={v}") } else { format!("{q}&_rl={v}") }))
        }),
        "Random User-Agent" => {
            let ver = 100 + rng.next() % 40;
            Some(set_header(text, "User-Agent", &format!("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{ver}.0.{}.{} Safari/537.36", rng.next() % 9000, rng.next() % 200)))
        }
        _ => None,
    }
}

fn rng_free_token() -> String {
    format!("{:x}", Rng::new().next())
}

/// Login / OTP / reset / coupon-style endpoints where missing limits matter most.
pub fn is_sensitive(request: &str) -> bool {
    let l = request.to_ascii_lowercase();
    let line = l.lines().next().unwrap_or("");
    let body = l.split("\n\n").nth(1).unwrap_or("");
    const PATH: &[&str] = &["login", "signin", "sign-in", "logon", "auth", "token", "otp", "2fa", "mfa", "verify", "verification", "password", "passwd", "reset", "forgot", "recover", "register", "signup", "sign-up", "coupon", "voucher", "promo", "redeem", "gift", "invite", "sms", "pin", "code", "checkout", "transfer"];
    const BODY: &[&str] = &["password", "passwd", "otp", "\"code\"", "code=", "pin=", "\"pin\"", "token", "coupon", "voucher"];
    PATH.iter().any(|w| line.contains(w)) || BODY.iter().any(|w| body.contains(w))
}

// ---------------------------------------------------------------------------- detection

#[derive(Default)]
struct Baseline {
    status: Option<u16>,
    keyword: bool,
}

struct Observed {
    status: Option<u16>,
    length: Option<usize>,
    limited: bool,
    signal: Option<String>,
    remaining: Option<String>,
    retry_after: Option<String>,
    advertised: Vec<String>,
}

fn observe(base: &Baseline, resp: Option<&[u8]>, error: Option<&str>, ok_before: bool) -> Observed {
    let mut o = Observed { status: None, length: None, limited: false, signal: None, remaining: None, retry_after: None, advertised: Vec::new() };
    let Some(raw) = resp else {
        if ok_before {
            o.signal = Some(format!("connection error after successes ({})", error.unwrap_or("?").chars().take(60).collect::<String>()));
        }
        return o;
    };
    let bs = http::split_head(raw);
    let head = Head::parse(&raw[..bs]);
    let status = head.status();
    let (body, _) = http::decode_body(&head, &raw[bs..]);
    o.status = Some(status);
    o.length = Some(body.len());
    for (n, v) in &head.headers {
        let l = n.to_ascii_lowercase();
        if l.starts_with("x-ratelimit") || l.starts_with("ratelimit") || l.starts_with("x-rate-limit") || l == "retry-after" {
            o.advertised.push(format!("{n}: {v}"));
            if l.contains("remaining") {
                o.remaining = Some(v.clone());
            }
            if l == "retry-after" {
                o.retry_after = Some(v.clone());
            }
        }
    }
    let text = String::from_utf8_lossy(&body[..body.len().min(64 * 1024)]).to_ascii_lowercase();
    let kw = KEYWORDS.iter().find(|k| text.contains(*k));
    let base_ok = base.status.map_or(true, |s| s < 400);
    if status == 429 {
        o.limited = true;
        o.signal = Some("429 Too Many Requests".into());
    } else if o.retry_after.is_some() && (status >= 400 || base.status != Some(status)) {
        o.limited = true;
        o.signal = Some(format!("Retry-After with status {status}"));
    } else if base_ok && base.status.map_or(false, |b| b != status) && matches!(status, 401 | 403 | 420 | 503 | 509) {
        o.limited = true;
        o.signal = Some(format!("status changed {} → {status}", base.status.unwrap_or(0)));
    } else if let (Some(k), false) = (kw, base.keyword) {
        if base.status.is_some() {
            o.limited = true;
            o.signal = Some(format!("response says “{k}”"));
        }
    }
    o
}

fn median(mut v: Vec<u64>) -> u64 {
    if v.is_empty() {
        return 0;
    }
    v.sort_unstable();
    v[v.len() / 2]
}

// ---------------------------------------------------------------------------- runner

impl RateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn begin(&self) -> u64 {
        let id = self.gen.fetch_add(1, Ordering::SeqCst) + 1;
        self.items.lock().clear();
        id
    }

    pub fn cancel(&self) {
        self.gen.fetch_add(1, Ordering::SeqCst);
    }

    fn live(&self, id: u64) -> bool {
        self.gen.load(Ordering::SeqCst) == id
    }

    fn push(&self, app: &AppHandle, id: u64, total: usize, mut item: Item) -> usize {
        let mut items = self.items.lock();
        let idx = items.len();
        item.row.idx = idx;
        let row = item.row.clone();
        if items.len() < 6000 {
            items.push(item);
        }
        drop(items);
        let h = crate::jobs::handle("ratelimit", id);
        h.progress(idx + 1, total.max(idx + 1));
        h.label(match row.phase.as_str() {
            "bypass" | "control" => "trying bypasses",
            _ => "looking for the limit",
        });
        let _ = app.emit("ratelimit:row", RlEvent { id, total, row: Some(row), summary: None, done: false });
        idx
    }

    pub fn get(&self, idx: usize) -> Option<RlView> {
        let items = self.items.lock();
        let it = items.get(idx)?;
        Some(RlView { row: it.row.clone(), target: it.target.clone(), request: http::view(&it.request), response: it.response.as_deref().map(http::view) })
    }

    /// Evidence for issues: (request, response) of a stored row.
    fn evidence(&self, idx: usize) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
        self.items.lock().get(idx).map(|i| (i.request.clone(), i.response.clone()))
    }

    pub async fn run(self: Arc<Self>, eng: Arc<crate::engine::Engine>, target: Target, request: String, cfg: RlConfig, id: u64) {
        let app = eng.app.clone();
        let timeout = eng.timeout();
        let n = cfg.requests.clamp(1, MAX_REQUESTS) as usize;
        let conc = cfg.concurrency.clamp(1, 100) as usize;
        let job = crate::jobs::begin(crate::jobs::Start {
            kind: "ratelimit",
            id: id.to_string(),
            title: "Rate-limit test".into(),
            target: target.origin(),
            view: "ratelimit",
            total: n as u64,
            no_pause: Some("A pause would change the rate being measured"),
            ..Default::default()
        });
        let mut sum = RlSummary { sensitive: is_sensitive(&request), ..Default::default() };
        let started = Instant::now();

        // ---- phase 1: probe
        let sem = Arc::new(tokio::sync::Semaphore::new(conc));
        let mut set: tokio::task::JoinSet<(usize, Vec<u8>, Result<crate::client::Exchange, String>, u64)> = tokio::task::JoinSet::new();
        let mut base = Baseline::default();
        let mut ok_seen = false;
        let mut first_limited: Option<usize> = None;
        let mut ok_count = 0usize;
        let mut limited_rows = 0usize;
        let mut lat_ok: Vec<(usize, u64)> = Vec::new();
        let mut first_idx: Option<usize> = None;
        let mut last_ok_idx: Option<usize> = None;
        let mut first_limited_idx: Option<usize> = None;
        let mut signals: Vec<String> = Vec::new();
        let mut stop_at: Option<usize> = None;
        let mut sent = 0usize;
        let process = |s: &Self, seq: usize, raw: Vec<u8>, res: Result<crate::client::Exchange, String>, ms: u64,
                           base: &mut Baseline, ok_seen: &mut bool, sum: &mut RlSummary| {
            let (resp, err) = match res {
                Ok(ex) => (Some(ex.response), None),
                Err(e) => (None, Some(e)),
            };
            if base.status.is_none() {
                if let Some(r) = resp.as_deref() {
                    let st = http::status_of(r);
                    if st != 429 {
                        let bs = http::split_head(r);
                        let head = Head::parse(&r[..bs]);
                        let (body, _) = http::decode_body(&head, &r[bs..]);
                        let t = String::from_utf8_lossy(&body[..body.len().min(64 * 1024)]).to_ascii_lowercase();
                        base.status = Some(st);
                        base.keyword = KEYWORDS.iter().any(|k| t.contains(k));
                    }
                }
            }
            let o = observe(base, resp.as_deref(), err.as_deref(), *ok_seen);
            if !o.limited && resp.is_some() {
                *ok_seen = true;
            }
            for a in &o.advertised {
                let key = a.split(':').next().unwrap_or("").to_ascii_lowercase();
                if !sum.advertised.iter().any(|x| x.to_ascii_lowercase().starts_with(&key)) && sum.advertised.len() < 8 {
                    sum.advertised.push(a.clone());
                }
            }
            if o.retry_after.is_some() && sum.retry_after.is_none() {
                sum.retry_after = o.retry_after.clone();
            }
            let row = RlRow { idx: 0, seq, phase: "probe".into(), technique: None, status: o.status, length: o.length, ms, limited: o.limited, signal: o.signal.clone(), remaining: o.remaining.clone(), error: err.clone() };
            let idx = s.push(&app, id, n, Item { row, target: target.clone(), request: raw, response: resp });
            (idx, o.limited, o.signal, err.is_none() && !o.limited)
        };

        let mut i = 0usize;
        while i < n {
            if !self.live(id) {
                sum.stopped = true;
                break;
            }
            if stop_at.map_or(false, |s| i >= s) {
                break;
            }
            if cfg.rps > 0.0 {
                let due = started + Duration::from_secs_f64(i as f64 / cfg.rps);
                let now = Instant::now();
                if due > now {
                    tokio::time::sleep(due - now).await;
                }
            }
            let permit = sem.clone().acquire_owned().await.expect("semaphore");
            let text = substitute(&request, i as u64);
            let raw = http::text_to_message(&text, true, true);
            let t = target.clone();
            let seq = i;
            set.spawn(async move {
                let st = Instant::now();
                let r = crate::client::send(&t, &raw, timeout).await.map_err(|e| format!("{e:#}"));
                drop(permit);
                (seq, raw, r, st.elapsed().as_millis() as u64)
            });
            sent += 1;
            i += 1;
            while let Some(Ok((seq, raw, res, ms))) = set.try_join_next() {
                let (idx, lim, sig, ok) = process(&*self, seq, raw, res, ms, &mut base, &mut ok_seen, &mut sum);
                first_idx.get_or_insert(idx);
                if ok {
                    lat_ok.push((seq, ms));
                    last_ok_idx = Some(idx);
                    ok_count += 1;
                }
                if lim {
                    limited_rows += 1;
                    // the quota: how many requests had got through when the first block arrived
                    if first_limited.is_none() {
                        first_limited = Some(ok_count);
                        first_limited_idx = Some(idx);
                    }
                    if cfg.after_limit > 0 && stop_at.is_none() {
                        stop_at = Some(i + cfg.after_limit as usize);
                    }
                    if let Some(s) = sig {
                        if !signals.contains(&s) {
                            signals.push(s);
                        }
                    }
                }
            }
        }
        while let Some(j) = set.join_next().await {
            let Ok((seq, raw, res, ms)) = j else { continue };
            if !self.live(id) {
                continue;
            }
            let (idx, lim, sig, ok) = process(&*self, seq, raw, res, ms, &mut base, &mut ok_seen, &mut sum);
            first_idx.get_or_insert(idx);
            if ok {
                lat_ok.push((seq, ms));
                last_ok_idx = Some(idx);
                ok_count += 1;
            }
            if lim {
                limited_rows += 1;
                if first_limited.is_none() {
                    first_limited = Some(ok_count);
                    first_limited_idx = Some(idx);
                }
                if let Some(s) = sig {
                    if !signals.contains(&s) {
                        signals.push(s);
                    }
                }
            }
        }
        let elapsed = started.elapsed();
        sum.sent = sent;
        sum.duration_ms = elapsed.as_millis() as u64;
        sum.achieved_rps = if elapsed.as_secs_f64() > 0.0 { (sent as f64 / elapsed.as_secs_f64() * 10.0).round() / 10.0 } else { 0.0 };
        sum.limited = limited_rows > 0;
        sum.limited_after = first_limited;
        sum.signals = signals;
        // throttling by delay: late successes much slower than early ones
        lat_ok.sort_by_key(|x| x.0);
        if lat_ok.len() >= 20 {
            let k = lat_ok.len() / 5;
            let early = median(lat_ok[..k].iter().map(|x| x.1).collect());
            let late = median(lat_ok[lat_ok.len() - k..].iter().map(|x| x.1).collect());
            if late > early.max(1) * 3 && late > 300 {
                sum.latency_note = Some(format!("Responses slowed from ~{early} ms to ~{late} ms — the server may be throttling by delay"));
            }
        }

        // ---- phase 2: bypasses (only when limited and still within the window)
        let mut bypass_works: Option<(String, usize)> = None;
        if sum.limited && cfg.bypass && self.live(id) {
            let mut rng = Rng::new();
            let techniques: Vec<&str> = IP_HEADERS.iter().chain(PATH_TRICKS.iter()).copied().collect();
            let total = n + techniques.len() * (BYPASS_TRIES + 2);
            let mut counter = sent as u64;
            let mut seq = 0usize;
            'tech: for tech in techniques {
                if !self.live(id) {
                    sum.stopped = true;
                    break;
                }
                // control: the original must still be limited
                let c1 = self.one(&app, id, total, &target, &substitute(&request, counter), "control", None, seq, timeout, &base).await;
                counter += 1;
                seq += 1;
                if !c1 {
                    sum.bypasses.push(Bypass { technique: tech.into(), result: "inconclusive".into(), detail: "the limit had already expired (control request succeeded) — the window is shorter than the bypass test".into() });
                    break 'tech;
                }
                let mut passed = 0usize;
                let mut tried = 0usize;
                let mut last_pass_idx = None;
                for _ in 0..BYPASS_TRIES {
                    let Some(text) = apply_technique(&substitute(&request, counter), tech, &mut rng) else { break };
                    counter += 1;
                    tried += 1;
                    let (ok, idx) = self.one_idx(&app, id, total, &target, &text, "bypass", Some(tech), seq, timeout, &base).await;
                    seq += 1;
                    if ok {
                        passed += 1;
                        last_pass_idx = Some(idx);
                    }
                }
                if tried == 0 {
                    continue;
                }
                let c2 = self.one(&app, id, total, &target, &substitute(&request, counter), "control", None, seq, timeout, &base).await;
                counter += 1;
                seq += 1;
                let (result, detail) = if passed * 2 > tried && c2 {
                    ("works", format!("{passed}/{tried} requests got through while the original stayed limited"))
                } else if passed * 2 > tried {
                    ("inconclusive", format!("{passed}/{tried} got through, but the limit also expired for the original"))
                } else {
                    ("blocked", format!("{passed}/{tried} got through"))
                };
                if result == "works" && bypass_works.is_none() {
                    bypass_works = Some((tech.to_string(), last_pass_idx.unwrap_or(0)));
                }
                sum.bypasses.push(Bypass { technique: tech.into(), result: result.into(), detail });
            }
        }

        // ---- verdict + issues
        let what = if sum.sensitive { "a sensitive endpoint (login / OTP / reset / coupon-style)" } else { "this endpoint" };
        if !sum.limited && sum.stopped {
            // too few requests to conclude anything
            sum.severity = "info".into();
            sum.verdict = format!("Stopped after {} of {n} requests. No limit triggered up to then, which proves nothing yet: run the test to the end.", sum.sent);
        } else if !sum.limited {
            sum.severity = if sum.sensitive { "medium".into() } else { "info".into() };
            sum.verdict = format!(
                "No rate limiting observed: {} requests in {:.1} s (~{} req/s) all went through on {what}.{}",
                sum.sent,
                sum.duration_ms as f64 / 1000.0,
                sum.achieved_rps,
                if sum.advertised.is_empty() { String::new() } else { " The server ADVERTISES a limit in its headers but did not enforce it.".into() }
            );
        } else if let Some((tech, _)) = &bypass_works {
            sum.severity = if sum.sensitive { "high".into() } else { "medium".into() };
            sum.verdict = format!("Rate limited after {} requests went through, but the limit can be BYPASSED with {tech}.", sum.limited_after.unwrap_or(0));
        } else {
            sum.severity = "none".into();
            sum.verdict = format!(
                "Rate limited after {} requests went through ({}).{}",
                sum.limited_after.unwrap_or(0),
                sum.signals.join(", "),
                if cfg.bypass { " No bypass worked." } else { "" }
            );
        }
        if cfg.report && !sum.stopped {
            let path = request.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("/").to_string();
            if !sum.limited {
                if let Some((req, resp)) = last_ok_idx.or(first_idx).and_then(|i| self.evidence(i)) {
                    let sev = if sum.sensitive { crate::checks::Severity::Medium } else { crate::checks::Severity::Info };
                    let detail = format!("{}\nAdvertised limit headers: {}", sum.verdict, if sum.advertised.is_empty() { "none".into() } else { sum.advertised.join(" · ") });
                    eng.checks.add_external(&app, "Rate-limit tester", &format!("No rate limiting on {path}"), sev, &detail, target.clone(), req, resp);
                }
            } else if let Some((tech, idx)) = &bypass_works {
                if let Some((req, resp)) = self.evidence(*idx) {
                    let sev = if sum.sensitive { crate::checks::Severity::High } else { crate::checks::Severity::Medium };
                    let detail = format!("{}\nThe original request was blocked ({}), while requests using {tech} kept succeeding.", sum.verdict, sum.signals.join(", "));
                    eng.checks.add_external(&app, "Rate-limit tester", &format!("Rate limit bypass via {tech}"), sev, &detail, target.clone(), req, resp);
                }
            }
            let _ = first_limited_idx;
        }
        job.handle().found(((!sum.limited && !sum.stopped) || bypass_works.is_some()) as usize);
        job.end(sum.stopped, None);
        if self.live(id) || sum.stopped {
            let _ = app.emit("ratelimit:row", RlEvent { id, total: n, row: None, summary: Some(sum), done: true });
        }
    }

    /// Sends one request in phase 2 and records it; true when it was NOT limited.
    #[allow(clippy::too_many_arguments)]
    async fn one(&self, app: &AppHandle, id: u64, total: usize, target: &Target, text: &str, phase: &str, tech: Option<&str>, seq: usize, timeout: Duration, base: &Baseline) -> bool {
        // for controls, "limited" is what we want to see — return true when the control IS limited
        let (ok, _) = self.one_idx(app, id, total, target, text, phase, tech, seq, timeout, base).await;
        if phase == "control" {
            !ok
        } else {
            ok
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn one_idx(&self, app: &AppHandle, id: u64, total: usize, target: &Target, text: &str, phase: &str, tech: Option<&str>, seq: usize, timeout: Duration, base: &Baseline) -> (bool, usize) {
        let raw = http::text_to_message(text, true, true);
        let st = Instant::now();
        let r = crate::client::send(target, &raw, timeout).await;
        let ms = st.elapsed().as_millis() as u64;
        let (resp, err) = match r {
            Ok(ex) => (Some(ex.response), None),
            Err(e) => (None, Some(format!("{e:#}"))),
        };
        let o = observe(base, resp.as_deref(), err.as_deref(), true);
        let ok = resp.is_some() && !o.limited;
        let row = RlRow { idx: 0, seq, phase: phase.into(), technique: tech.map(String::from), status: o.status, length: o.length, ms, limited: o.limited, signal: o.signal, remaining: o.remaining, error: err };
        let idx = self.push(app, id, total, Item { row, target: target.clone(), request: raw, response: resp });
        (ok, idx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_markers() {
        assert_eq!(substitute("code=§0000§&x=1", 7), "code=0007&x=1");
        assert_eq!(substitute("§1000§-§ab§", 5), "1005-ab5");
        assert_eq!(substitute("no markers", 3), "no markers");
        assert_eq!(substitute("dangling § here", 1), "dangling § here");
    }

    #[test]
    fn techniques_rewrite_requests() {
        let mut rng = Rng::new();
        let req = "POST /api/login?x=1 HTTP/1.1\nHost: a\nUser-Agent: t\n\nu=a";
        assert!(apply_technique(req, "X-Forwarded-For", &mut rng).unwrap().contains("\nX-Forwarded-For: "));
        assert!(apply_technique(req, "Forwarded", &mut rng).unwrap().contains("\nForwarded: for="));
        assert!(apply_technique(req, "Path case", &mut rng).unwrap().starts_with("POST /api/Login?x=1 HTTP/1.1"));
        assert!(apply_technique(req, "Trailing slash", &mut rng).unwrap().starts_with("POST /api/login/?x=1 HTTP/1.1"));
        assert!(apply_technique(req, "Encoded character", &mut rng).unwrap().starts_with("POST /api/logi%6E?x=1 HTTP/1.1"));
        assert!(apply_technique(req, "Cache-buster parameter", &mut rng).unwrap().starts_with("POST /api/login?x=1&_rl="));
        let ua = apply_technique(req, "Random User-Agent", &mut rng).unwrap();
        assert!(ua.contains("User-Agent: Mozilla/5.0") && !ua.contains("User-Agent: t\n") && ua.ends_with("\n\nu=a"));
    }

    #[test]
    fn detects_limit_signals() {
        let base = Baseline { status: Some(200), keyword: false };
        let r = |s: &str| observe(&base, Some(s.as_bytes()), None, true);
        assert!(r("HTTP/1.1 429 Too Many Requests\r\n\r\n").limited);
        assert!(r("HTTP/1.1 403 Forbidden\r\n\r\nno").limited);
        assert!(r("HTTP/1.1 200 OK\r\n\r\nPlease slow down and try again later").limited);
        let ra = r("HTTP/1.1 503 Service Unavailable\r\nRetry-After: 30\r\n\r\n");
        assert!(ra.limited && ra.retry_after.as_deref() == Some("30"));
        let ok = r("HTTP/1.1 200 OK\r\nX-RateLimit-Remaining: 41\r\n\r\nhello");
        assert!(!ok.limited && ok.remaining.as_deref() == Some("41") && ok.advertised.len() == 1);
        // a 403 endpoint isn't "limited" just because it's 403
        let base403 = Baseline { status: Some(403), keyword: false };
        assert!(!observe(&base403, Some(b"HTTP/1.1 403 Forbidden\r\n\r\n"), None, true).limited);
    }

    #[test]
    fn flags_sensitive_endpoints() {
        assert!(is_sensitive("POST /api/v1/login HTTP/1.1\n\nu=a"));
        assert!(is_sensitive("POST /verify HTTP/1.1\n\n{\"code\":\"1234\"}"));
        assert!(!is_sensitive("GET /static/app.css HTTP/1.1\n\n"));
    }
}
