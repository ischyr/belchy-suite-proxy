//! Human-in-the-loop CAPTCHA / bot-challenge solving for automated tools.
//!
//! When an Intruder run or a macro gets a CAPTCHA or a bot-protection challenge back, the run
//! pauses and the UI shows a prompt. The tester then either
//!  * passes the challenge in the proxied browser: Belchy harvests that browser's cookies
//!    (cf_clearance, datadome, _px…) and User-Agent for the host and the run continues with them;
//!  * types the text of an image CAPTCHA shown in the prompt; or
//!  * solves a reCAPTCHA / hCaptcha / Turnstile widget on a solver page Belchy serves *on the
//!    target's own origin* through the proxy (`https://target/__belchy/captcha?id=N`), so the
//!    site key accepts the domain. The token is handed straight back to the run.
//!
//! Prompts are serialised (one at a time), and a solution is shared: workers that hit the same
//! challenge while a prompt is open wait for it instead of asking again.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};
use tokio::sync::oneshot;

use crate::http::{self, Head, Target};

static PAUSE_MACROS: AtomicBool = AtomicBool::new(true);

pub fn set_pause_macros(on: bool) {
    PAUSE_MACROS.store(on, Ordering::SeqCst);
}

pub fn pause_macros() -> bool {
    PAUSE_MACROS.load(Ordering::SeqCst)
}

// =========================================================================== detection

#[derive(Clone, Debug, Serialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// an interstitial bot-protection challenge (Cloudflare, DataDome, Akamai…): pass it in a browser
    Challenge,
    /// a reCAPTCHA / hCaptcha / Turnstile widget on the page: solve it for a token
    Widget,
    /// a classic image CAPTCHA: type the text
    Image,
}

#[derive(Clone, Debug, Serialize)]
pub struct Detection {
    pub kind: Kind,
    pub provider: String,
    pub sitekey: Option<String>,
    /// image CAPTCHA source (relative to the page)
    pub image: Option<String>,
    /// what was matched (for the prompt, and to compare with the run's first response)
    pub marker: String,
}

fn re(s: &str) -> regex::Regex {
    regex::RegexBuilder::new(s).case_insensitive(true).size_limit(1 << 20).build().expect("captcha regex")
}

fn sitekey_re() -> &'static regex::Regex {
    static R: OnceLock<regex::Regex> = OnceLock::new();
    R.get_or_init(|| re(r#"data-sitekey\s*=\s*["']([A-Za-z0-9_\-.]{10,100})["']"#))
}

fn js_sitekey_re() -> &'static regex::Regex {
    static R: OnceLock<regex::Regex> = OnceLock::new();
    R.get_or_init(|| re(r#"sitekey["']?\s*[:=]\s*["']([A-Za-z0-9_\-.]{10,100})["']"#))
}

fn img_re() -> &'static regex::Regex {
    static R: OnceLock<regex::Regex> = OnceLock::new();
    R.get_or_init(|| re(r#"<img\b[^>]*\bsrc\s*=\s*["']([^"']*(?:captcha|kaptcha|securimage|verifycode|verify_code|checkcode|validatecode|imagecode)[^"']*)["']"#))
}

/// Decoded (de-chunked / decompressed) body as text, at most 512 KB looked at.
fn body_text(head: &Head, raw: &[u8]) -> String {
    let start = http::split_head(raw);
    let (b, _) = http::decode_body(head, &raw[start..]);
    String::from_utf8_lossy(&b[..b.len().min(512 * 1024)]).into_owned()
}

/// Looks for a CAPTCHA / bot challenge in a response.
pub fn detect(response: &[u8]) -> Option<Detection> {
    if response.is_empty() {
        return None;
    }
    let head = Head::parse(&response[..http::split_head(response)]);
    let status = http::status_of(response);
    let hdr = |n: &str| head.get(n).unwrap_or("").to_ascii_lowercase();
    let ctype = hdr("content-type");
    let textual = ctype.is_empty() || ctype.contains("html") || ctype.contains("text") || ctype.contains("json") || ctype.contains("javascript");
    let body = if textual { body_text(&head, response) } else { String::new() };
    let lower = body.to_ascii_lowercase();
    let challenge = |provider: &str, marker: &str| Some(Detection { kind: Kind::Challenge, provider: provider.into(), sitekey: None, image: None, marker: marker.into() });

    // ---- bot-protection interstitials
    if hdr("cf-mitigated") == "challenge" {
        return challenge("Cloudflare", "cf-mitigated: challenge");
    }
    let cf = hdr("server").contains("cloudflare") || head.get("cf-ray").is_some();
    if cf && (status == 403 || status == 503 || status == 429) && (lower.contains("/cdn-cgi/challenge-platform/") || lower.contains("just a moment") || lower.contains("cf-chl") || lower.contains("attention required")) {
        return challenge("Cloudflare", "Cloudflare challenge page");
    }
    if (status == 403 || status == 405) && (head.get("x-datadome").is_some() || lower.contains("captcha-delivery.com")) {
        return challenge("DataDome", "DataDome block page");
    }
    if (status == 403 || status == 429) && (lower.contains("px-captcha") || lower.contains("_pxcaptcha") || lower.contains("perimeterx") || lower.contains("/px/captcha")) {
        return challenge("HUMAN (PerimeterX)", "PerimeterX press-and-hold");
    }
    if lower.contains("/_sec/cp_challenge") || lower.contains("sec-if-cpt-container") || (status == 403 && lower.contains("akamai") && lower.contains("reference&#32;&#35;")) {
        return challenge("Akamai Bot Manager", "Akamai challenge");
    }
    let aws = hdr("x-amzn-waf-action");
    if aws == "captcha" || aws == "challenge" || (status == 405 && lower.contains("awswafintegration")) {
        return challenge("AWS WAF", &format!("x-amzn-waf-action: {}", if aws.is_empty() { "challenge" } else { &aws }));
    }
    if lower.contains("_incapsula_resource") && (lower.contains("captcha") || lower.contains("request unsuccessful")) {
        return challenge("Imperva", "Incapsula challenge");
    }
    if (status == 403 || status == 429) && lower.contains("sucuri") && lower.contains("captcha") {
        return challenge("Sucuri", "Sucuri CAPTCHA");
    }

    // ---- CAPTCHA widgets
    let key = sitekey_re().captures(&body).or_else(|| js_sitekey_re().captures(&body)).map(|c| c[1].to_string());
    let widget = |provider: &str, marker: &str| Some(Detection { kind: Kind::Widget, provider: provider.into(), sitekey: key.clone(), image: None, marker: marker.into() });
    if lower.contains("challenges.cloudflare.com/turnstile") || lower.contains("cf-turnstile") {
        return widget("Turnstile", "Cloudflare Turnstile");
    }
    if lower.contains("hcaptcha.com/1/api.js") || lower.contains("class=\"h-captcha") || lower.contains("js.hcaptcha.com") {
        return widget("hCaptcha", "hCaptcha");
    }
    if lower.contains("/recaptcha/enterprise.js") {
        return widget("reCAPTCHA Enterprise", "reCAPTCHA Enterprise");
    }
    if lower.contains("google.com/recaptcha/api.js") || lower.contains("recaptcha.net/recaptcha/api.js") || lower.contains("class=\"g-recaptcha") {
        return widget("reCAPTCHA", "reCAPTCHA");
    }
    if lower.contains("friendlycaptcha") || lower.contains("frc-captcha") {
        return widget("Friendly Captcha", "Friendly Captcha");
    }
    // ---- image CAPTCHA
    if let Some(c) = img_re().captures(&body) {
        let src = c[1].replace("&amp;", "&");
        return Some(Detection { kind: Kind::Image, provider: "Image CAPTCHA".into(), sitekey: None, image: Some(src), marker: "image CAPTCHA".into() });
    }
    // JSON APIs that ask for a CAPTCHA (e.g. {"error":"captcha_required"})
    if ctype.contains("json") && (lower.contains("captcha_required") || lower.contains("\"captcha\":true") || lower.contains("captcha required")) {
        return challenge("API", "API asks for a CAPTCHA");
    }
    None
}

// =========================================================================== browser harvest

/// The latest cookies + User-Agent the proxied browser used for each host.
#[derive(Clone, Default, Serialize)]
pub struct Harvest {
    pub cookies: Vec<(String, String)>,
    pub user_agent: Option<String>,
    #[serde(skip)]
    pub at: Option<Instant>,
}

fn harvest() -> &'static Mutex<HashMap<String, Harvest>> {
    static H: OnceLock<Mutex<HashMap<String, Harvest>>> = OnceLock::new();
    H.get_or_init(|| Mutex::new(HashMap::new()))
}

fn merge(list: &mut Vec<(String, String)>, name: &str, value: &str) {
    match list.iter_mut().find(|(n, _)| n == name) {
        Some(slot) => slot.1 = value.to_string(),
        None => list.push((name.to_string(), value.to_string())),
    }
}

/// Called by the proxy for every exchange of the browser.
pub fn observe(host: &str, request: &[u8], response: &[u8]) {
    let rh = Head::parse(&request[..http::split_head(request)]);
    let mut g = harvest().lock();
    let h = g.entry(host.to_ascii_lowercase()).or_default();
    if let Some(c) = rh.get("cookie") {
        // the browser's Cookie header is the full current jar for this host
        let mut fresh: Vec<(String, String)> = Vec::new();
        for p in c.split(';') {
            if let Some((n, v)) = p.split_once('=') {
                merge(&mut fresh, n.trim(), v.trim());
            }
        }
        h.cookies = fresh;
    }
    if let Some(ua) = rh.get("user-agent") {
        h.user_agent = Some(ua.to_string());
    }
    if !response.is_empty() {
        let sh = Head::parse(&response[..http::split_head(response)]);
        for (k, v) in &sh.headers {
            if k.eq_ignore_ascii_case("set-cookie") {
                if let Some((n, val)) = v.split(';').next().and_then(|nv| nv.split_once('=')) {
                    merge(&mut h.cookies, n.trim(), val.trim());
                }
            }
        }
    }
    h.at = Some(Instant::now());
}

/// What the browser has for `host` (also cookies set on its parent domains).
pub fn harvested(host: &str) -> Harvest {
    let host = host.to_ascii_lowercase();
    let g = harvest().lock();
    let mut out = g.get(&host).cloned().unwrap_or_default();
    for (k, v) in g.iter() {
        if k != &host && host.ends_with(&format!(".{k}")) {
            for (n, val) in &v.cookies {
                if !out.cookies.iter().any(|(on, _)| on == n) {
                    out.cookies.push((n.clone(), val.clone()));
                }
            }
        }
    }
    out
}

/// Applies browser cookies and User-Agent to an editable (text) request.
pub fn apply_overrides(text: &str, o: &Overrides) -> String {
    let mut t = crate::macros::apply_cookies(text, &o.cookies);
    if let Some(ua) = &o.user_agent {
        t = set_header(&t, "User-Agent", ua);
    }
    t
}

fn set_header(text: &str, name: &str, value: &str) -> String {
    let (head, rest) = match text.find("\n\n") {
        Some(i) => (&text[..i], &text[i..]),
        None => (text.trim_end_matches('\n'), "\n\n"),
    };
    let mut lines: Vec<String> = head.split('\n').map(|l| l.trim_end_matches('\r').to_string()).collect();
    let line = format!("{name}: {value}");
    match lines.iter().skip(1).position(|l| l.split_once(':').map_or(false, |(k, _)| k.trim().eq_ignore_ascii_case(name))) {
        Some(i) => lines[i + 1] = line,
        None => lines.push(line),
    }
    format!("{}{rest}", lines.join("\n"))
}

/// Cookies / UA a run applies to its requests after a challenge was passed in the browser.
#[derive(Clone, Default, Debug)]
pub struct Overrides {
    pub cookies: Vec<(String, String)>,
    pub user_agent: Option<String>,
    /// bumped on every solution (workers compare it to see whether a newer one exists)
    pub gen: u64,
}

// =========================================================================== prompts

#[derive(Clone, Serialize)]
pub struct Prompt {
    pub id: u64,
    /// "Intruder #3", "Macro “Login”"
    pub source: String,
    pub kind: Kind,
    pub provider: String,
    pub host: String,
    /// the page the CAPTCHA / challenge is on
    pub url: String,
    pub status: u16,
    pub sitekey: Option<String>,
    /// image CAPTCHA as a data: URL
    pub image: Option<String>,
    /// solver page for widgets (through the proxy, on the target origin)
    pub solver_url: Option<String>,
    /// the run needs a typed value / token (a `{{captcha}}` placeholder) rather than cookies
    pub wants_value: bool,
    pub marker: String,
    pub created: u64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(tag = "action", content = "value", rename_all = "lowercase")]
pub enum Answer {
    /// continue with the cookies / UA the proxied browser has for the host now
    Cookies,
    /// a token or the CAPTCHA text
    Value(String),
    /// keep this response and carry on (ask again next time)
    Skip,
    /// stop asking for the rest of this run
    Ignore,
    /// stop the run
    Stop,
}

struct Pending {
    prompt: Prompt,
    tx: oneshot::Sender<Answer>,
}

struct Service {
    app: Option<AppHandle>,
    pending: HashMap<u64, Pending>,
}

static NEXT: AtomicU64 = AtomicU64::new(1);

fn service() -> &'static Mutex<Service> {
    static S: OnceLock<Mutex<Service>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(Service { app: None, pending: HashMap::new() }))
}

/// One prompt on screen at a time.
fn gate() -> &'static tokio::sync::Mutex<()> {
    static G: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    G.get_or_init(|| tokio::sync::Mutex::new(()))
}

pub fn init(app: AppHandle) {
    service().lock().app = Some(app);
}

fn emit<S: Serialize + Clone>(event: &str, payload: S) {
    let app = service().lock().app.clone();
    if let Some(app) = app {
        let _ = app.emit(event, payload);
    }
}

pub fn pending() -> Vec<Prompt> {
    let mut v: Vec<Prompt> = service().lock().pending.values().map(|p| p.prompt.clone()).collect();
    v.sort_by_key(|p| p.id);
    v
}

pub fn resolve(id: u64, answer: Answer) -> bool {
    let p = service().lock().pending.remove(&id);
    match p {
        Some(p) => {
            let _ = p.tx.send(answer);
            emit("captcha:closed", id);
            true
        }
        None => false,
    }
}

/// What a run asks the tester about.
pub struct Ask<'a> {
    pub source: String,
    pub target: &'a Target,
    pub url: String,
    pub response: &'a [u8],
    pub detection: Detection,
    pub wants_value: bool,
    /// cookies used to fetch the CAPTCHA image (the session the CAPTCHA belongs to)
    pub cookie_header: Option<String>,
}

/// Shows a prompt and waits for the answer (or the run's cancel flag → `Stop`).
pub async fn ask(a: Ask<'_>, cancel: &AtomicBool) -> Answer {
    let _turn = gate().lock().await;
    if cancel.load(Ordering::SeqCst) {
        return Answer::Stop;
    }
    let id = NEXT.fetch_add(1, Ordering::SeqCst);
    let image = match (&a.detection.kind, &a.detection.image) {
        (Kind::Image, Some(src)) => fetch_image(a.target, &a.url, src, a.cookie_header.as_deref()).await,
        _ => None,
    };
    let solver_url = (a.detection.kind == Kind::Widget && a.detection.sitekey.is_some()).then(|| format!("{}/__belchy/captcha?id={id}", a.target.origin()));
    let prompt = Prompt {
        id,
        source: a.source,
        kind: a.detection.kind.clone(),
        provider: a.detection.provider.clone(),
        host: a.target.host.clone(),
        url: a.url,
        status: http::status_of(a.response),
        sitekey: a.detection.sitekey.clone(),
        image,
        solver_url,
        wants_value: a.wants_value,
        marker: a.detection.marker.clone(),
        created: crate::engine::now_ms(),
    };
    let (tx, mut rx) = oneshot::channel();
    service().lock().pending.insert(id, Pending { prompt: prompt.clone(), tx });
    emit("captcha:prompt", prompt);
    let mut tick = tokio::time::interval(Duration::from_millis(400));
    loop {
        tokio::select! {
            r = &mut rx => return r.unwrap_or(Answer::Stop),
            _ = tick.tick() => {
                if cancel.load(Ordering::SeqCst) {
                    resolve(id, Answer::Stop);
                    return Answer::Stop;
                }
            }
        }
    }
}

/// Fetches the CAPTCHA image with the session's cookies → data: URL.
async fn fetch_image(t: &Target, page_url: &str, src: &str, cookies: Option<&str>) -> Option<String> {
    if src.starts_with("data:") {
        return Some(src.to_string());
    }
    let abs = resolve_url(page_url, src)?;
    let (target, path) = http::parse_absolute(&abs)?;
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: image/avif,image/webp,image/apng,image/*,*/*;q=0.8\r\nReferer: {page_url}\r\n", authority(&target), crate::impersonate::CHROME_UA);
    if let Some(c) = cookies.filter(|c| !c.is_empty() && target.host == t.host) {
        req.push_str(&format!("Cookie: {c}\r\n"));
    }
    req.push_str("\r\n");
    let ex = crate::client::send(&target, req.as_bytes(), Duration::from_secs(15)).await.ok()?;
    let head = Head::parse(&ex.response[..http::split_head(&ex.response)]);
    let (body, _) = http::decode_body(&head, &ex.response[http::split_head(&ex.response)..]);
    if ex.status != 200 || body.is_empty() || body.len() > 2 * 1024 * 1024 {
        return None;
    }
    let ctype = head.get("content-type").unwrap_or("image/png").split(';').next().unwrap_or("image/png").trim().to_string();
    use base64::Engine as _;
    Some(format!("data:{ctype};base64,{}", base64::engine::general_purpose::STANDARD.encode(&body)))
}

fn authority(t: &Target) -> String {
    if t.port == if t.tls { 443 } else { 80 } {
        t.host.clone()
    } else {
        format!("{}:{}", t.host, t.port)
    }
}

/// Resolves `src` against `base` (absolute, protocol-relative, root-relative or relative).
pub fn resolve_url(base: &str, src: &str) -> Option<String> {
    let src = src.trim();
    if src.starts_with("http://") || src.starts_with("https://") {
        return Some(src.to_string());
    }
    let scheme_end = base.find("://")? + 3;
    if let Some(rest) = src.strip_prefix("//") {
        return Some(format!("{}{rest}", &base[..scheme_end]));
    }
    let host_end = base[scheme_end..].find('/').map(|i| i + scheme_end).unwrap_or(base.len());
    let origin = &base[..host_end];
    if src.starts_with('/') {
        return Some(format!("{origin}{src}"));
    }
    let path = &base[host_end..];
    let path = path.split(['?', '#']).next().unwrap_or("/");
    let dir = match path.rfind('/') {
        Some(i) => &path[..=i],
        None => "/",
    };
    Some(format!("{origin}{dir}{src}"))
}

// =========================================================================== solver page (served by the proxy)

pub const SOLVER_PATH: &str = "/__belchy/captcha";

/// The proxy calls this for `/__belchy/captcha…` on any host; returns the response to send.
pub fn serve(path: &str, request: &[u8]) -> Vec<u8> {
    let (p, q) = path.split_once('?').unwrap_or((path, ""));
    let id: u64 = q.split('&').find_map(|kv| kv.strip_prefix("id=")).and_then(|v| v.parse().ok()).unwrap_or(0);
    let prompt = service().lock().pending.get(&id).map(|p| p.prompt.clone());
    let html = |code: u16, body: String| http::simple_response(code, if code == 200 { "OK" } else { "Not Found" }, "text/html; charset=utf-8", body.as_bytes(), &[("Cache-Control", "no-store")]);
    if p.ends_with("/token") {
        let body = &request[http::split_head(request)..];
        let token = String::from_utf8_lossy(body).trim().to_string();
        let ok = !token.is_empty() && resolve(id, Answer::Value(token));
        let msg = if ok { "ok" } else { "This CAPTCHA prompt is no longer open." };
        return http::simple_response(if ok { 200 } else { 404 }, if ok { "OK" } else { "Not Found" }, "text/plain; charset=utf-8", msg.as_bytes(), &[("Cache-Control", "no-store")]);
    }
    let Some(pr) = prompt else {
        return html(404, page("Belchy", "<p>This CAPTCHA prompt is no longer open. You can close this tab.</p>", ""));
    };
    let key = pr.sitekey.clone().unwrap_or_default().replace(['"', '<', '>', '&', '\''], "");
    let (script, div) = match pr.provider.as_str() {
        "hCaptcha" => ("https://js.hcaptcha.com/1/api.js", format!(r#"<div class="h-captcha" data-sitekey="{key}" data-callback="belchyDone"></div>"#)),
        "Turnstile" => ("https://challenges.cloudflare.com/turnstile/v0/api.js", format!(r#"<div class="cf-turnstile" data-sitekey="{key}" data-callback="belchyDone"></div>"#)),
        "reCAPTCHA Enterprise" => ("https://www.google.com/recaptcha/enterprise.js", format!(r#"<div class="g-recaptcha" data-sitekey="{key}" data-callback="belchyDone"></div>"#)),
        "Friendly Captcha" => ("https://cdn.jsdelivr.net/npm/friendly-challenge@0.9.18/widget.module.min.js", format!(r#"<div class="frc-captcha" data-sitekey="{key}" data-callback="belchyDone"></div>"#)),
        _ => ("https://www.google.com/recaptcha/api.js", format!(r#"<div class="g-recaptcha" data-sitekey="{key}" data-callback="belchyDone"></div>"#)),
    };
    let module = if pr.provider == "Friendly Captcha" { " type=\"module\"" } else { "" };
    let body = format!(
        r#"<p class="m">{src} needs a {prov} answer for <b>{host}</b>. Solve it below; the token goes straight back to Belchy.</p>
{div}
<p id="st" class="m"></p>
<script>
function belchyDone(token) {{
  document.getElementById('st').textContent = 'Sending the token to Belchy…';
  fetch('{solver}/token?id={id}', {{ method: 'POST', headers: {{ 'Content-Type': 'text/plain' }}, body: token }})
    .then(r => r.text()).then(t => {{ document.getElementById('st').textContent = t === 'ok' ? 'Done: the run continues. You can close this tab.' : t; }})
    .catch(e => {{ document.getElementById('st').textContent = 'Could not reach Belchy: ' + e; }});
}}
</script>"#,
        src = esc(&pr.source),
        prov = esc(&pr.provider),
        host = esc(&pr.host),
        solver = SOLVER_PATH,
    );
    html(200, page(&format!("{} · Belchy", pr.provider), &body, &format!(r#"<script src="{script}" async defer{module}></script>"#)))
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn page(title: &str, body: &str, head: &str) -> String {
    format!(
        r#"<!doctype html><html><head><meta charset="utf-8"><title>{t}</title>{head}
<style>body{{font:14px system-ui,sans-serif;margin:32px;color:#1d2330;background:#f6f7f9}}.m{{color:#555;max-width:640px}}</style></head>
<body><h3 style="margin:0 0 12px">Belchy · CAPTCHA</h3>{body}</body></html>"#,
        t = esc(title)
    )
}

// =========================================================================== run integration

/// Per-run state: detection baseline, browser overrides and the "ignore" switch.
pub struct RunCaptcha {
    pub source: String,
    /// markers present in the run's first response (a login page that always shows a widget
    /// shouldn't pause on every request; challenges always do)
    baseline: Mutex<Option<Option<String>>>,
    pub overrides: Mutex<Overrides>,
    ignore: AtomicBool,
    /// the run waits here while a prompt is open, so other workers don't hammer the host
    pause: tokio::sync::RwLock<()>,
}

pub enum Outcome {
    /// no CAPTCHA (or ignored / skipped): keep the response
    Keep,
    /// send the request again with the new overrides
    Retry,
    /// stop the run
    Stop,
}

impl RunCaptcha {
    pub fn new(source: String) -> Self {
        RunCaptcha { source, baseline: Mutex::new(None), overrides: Mutex::new(Overrides::default()), ignore: AtomicBool::new(false), pause: tokio::sync::RwLock::new(()) }
    }

    /// Workers call this before sending: returns at once unless a prompt is open.
    pub async fn wait_turn(&self) {
        drop(self.pause.read().await);
    }

    pub fn current(&self) -> Overrides {
        self.overrides.lock().clone()
    }

    /// Looks at a response; asks the tester when it carries a new CAPTCHA / challenge.
    /// `sent_gen` is the overrides generation the request was sent with.
    pub async fn check(&self, target: &Target, url: &str, response: &[u8], sent_gen: u64, cancel: &AtomicBool, challenges_only: bool) -> Outcome {
        let det = detect(response).filter(|d| !challenges_only || d.kind == Kind::Challenge);
        {
            let mut b = self.baseline.lock();
            if b.is_none() {
                *b = Some(det.as_ref().filter(|d| d.kind != Kind::Challenge).map(|d| d.marker.clone()));
            }
        }
        let Some(det) = det else { return Outcome::Keep };
        if self.ignore.load(Ordering::SeqCst) {
            return Outcome::Keep;
        }
        if det.kind != Kind::Challenge && self.baseline.lock().as_ref().and_then(|m| m.clone()).as_deref() == Some(det.marker.as_str()) {
            return Outcome::Keep; // the page always carries it (e.g. a widget on every login response)
        }
        let _w = self.pause.write().await;
        // solved by another worker while this request was in flight → just resend
        if self.overrides.lock().gen != sent_gen {
            return Outcome::Retry;
        }
        if self.ignore.load(Ordering::SeqCst) {
            return Outcome::Keep;
        }
        let ans = ask(Ask { source: self.source.clone(), target, url: url.to_string(), response, detection: det, wants_value: false, cookie_header: None }, cancel).await;
        match ans {
            Answer::Cookies => {
                let h = harvested(&target.host);
                let mut o = self.overrides.lock();
                o.cookies = h.cookies;
                o.user_agent = h.user_agent;
                o.gen += 1;
                Outcome::Retry
            }
            Answer::Value(_) | Answer::Skip => Outcome::Keep,
            Answer::Ignore => {
                self.ignore.store(true, Ordering::SeqCst);
                Outcome::Keep
            }
            Answer::Stop => Outcome::Stop,
        }
    }

    /// `{{captcha}}` in a request: fetch the page, show its CAPTCHA, return the answer and the
    /// cookies the page set (a CAPTCHA belongs to the session it was issued to: the request that
    /// carries the answer must send them too).
    pub async fn solve_value(&self, target: &Target, page_url: &str, request_text: &str, timeout: Duration, cancel: &AtomicBool) -> Result<(String, Vec<(String, String)>), String> {
        let _w = self.pause.write().await;
        let (pt, path) = http::parse_absolute(page_url).ok_or_else(|| format!("CAPTCHA page URL is not absolute: {page_url}"))?;
        // the request's own Cookie / User-Agent, so the CAPTCHA belongs to the same session
        let head_end = request_text.find("\n\n").unwrap_or(request_text.len());
        let hdr = |name: &str| {
            request_text[..head_end].lines().skip(1).find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case(name)).map(|(_, v)| v.trim().to_string()))
        };
        let cookie = hdr("cookie");
        let ua = hdr("user-agent").unwrap_or_else(|| crate::impersonate::CHROME_UA.to_string());
        let mut req = format!("GET {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {ua}\r\nAccept: text/html,application/xhtml+xml,*/*;q=0.8\r\n", authority(&pt));
        if let Some(c) = &cookie {
            req.push_str(&format!("Cookie: {c}\r\n"));
        }
        req.push_str("\r\n");
        let ex = crate::client::send(&pt, req.as_bytes(), timeout).await.map_err(|e| format!("fetching the CAPTCHA page: {e:#}"))?;
        let det = detect(&ex.response).unwrap_or(Detection { kind: Kind::Image, provider: "CAPTCHA".into(), sitekey: None, image: None, marker: "no CAPTCHA found on the page".into() });
        let mut set: Vec<(String, String)> = Vec::new();
        let sh = Head::parse(&ex.response[..http::split_head(&ex.response)]);
        for (k, v) in &sh.headers {
            if k.eq_ignore_ascii_case("set-cookie") {
                if let Some((n, val)) = v.split(';').next().and_then(|nv| nv.split_once('=')) {
                    merge(&mut set, n.trim(), val.trim());
                }
            }
        }
        let mut jar: Vec<(String, String)> = cookie.as_deref().unwrap_or("").split(';').filter_map(|p| p.split_once('=')).map(|(n, v)| (n.trim().to_string(), v.trim().to_string())).collect();
        for (n, v) in &set {
            merge(&mut jar, n, v);
        }
        let cookie_header = (!jar.is_empty()).then(|| jar.iter().map(|(n, v)| format!("{n}={v}")).collect::<Vec<_>>().join("; "));
        let ans = ask(Ask { source: self.source.clone(), target, url: page_url.to_string(), response: &ex.response, detection: det, wants_value: true, cookie_header }, cancel).await;
        match ans {
            Answer::Value(v) => Ok((v, set)),
            Answer::Stop => Err("Stopped".into()),
            _ => Ok((String::new(), set)),
        }
    }
}

/// Swaps `{{captcha}}` (also URL-encoded as %7B%7Bcaptcha%7D%7D) for `value`.
pub fn substitute(text: &str, value: &str) -> String {
    let mut out = text.replace("{{captcha}}", value);
    for enc in ["%7B%7Bcaptcha%7D%7D", "%7b%7bcaptcha%7d%7d"] {
        out = out.replace(enc, &urlenc(value));
    }
    out
}

pub fn has_placeholder(text: &str) -> bool {
    text.contains("{{captcha}}") || text.to_ascii_lowercase().contains("%7b%7bcaptcha%7d%7d")
}

fn urlenc(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(status: &str, headers: &str, body: &str) -> Vec<u8> {
        format!("HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
    }

    #[test]
    fn detects_challenges_and_widgets() {
        let cf = resp("403 Forbidden", "Server: cloudflare\r\ncf-mitigated: challenge\r\nContent-Type: text/html\r\n", "<title>Just a moment...</title>");
        let d = detect(&cf).unwrap();
        assert_eq!((d.kind, d.provider.as_str()), (Kind::Challenge, "Cloudflare"));
        let cf2 = resp("503 Service Unavailable", "Server: cloudflare\r\nContent-Type: text/html\r\n", "<script src=\"/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1\"></script>");
        assert_eq!(detect(&cf2).unwrap().provider, "Cloudflare");
        let dd = resp("403 Forbidden", "X-DataDome: protected\r\nContent-Type: text/html\r\n", "<script src=\"https://ct.captcha-delivery.com/c.js\"></script>");
        assert_eq!(detect(&dd).unwrap().provider, "DataDome");
        let aws = resp("405 Method Not Allowed", "x-amzn-waf-action: captcha\r\n", "");
        assert_eq!(detect(&aws).unwrap().provider, "AWS WAF");
        let rc = resp("200 OK", "Content-Type: text/html\r\n", "<script src=\"https://www.google.com/recaptcha/api.js\"></script><div class=\"g-recaptcha\" data-sitekey=\"6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI\"></div>");
        let d = detect(&rc).unwrap();
        assert_eq!((d.kind, d.sitekey.as_deref()), (Kind::Widget, Some("6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI")));
        let hc = resp("200 OK", "Content-Type: text/html\r\n", "<div class=\"h-captcha\" data-sitekey=\"10000000-ffff-ffff-ffff-000000000001\"></div><script src=\"https://js.hcaptcha.com/1/api.js\"></script>");
        assert_eq!(detect(&hc).unwrap().provider, "hCaptcha");
        let ts = resp("200 OK", "Content-Type: text/html\r\n", "<div class=\"cf-turnstile\" data-sitekey=\"1x00000000000000000000AA\"></div>");
        assert_eq!(detect(&ts).unwrap().provider, "Turnstile");
        let img = resp("200 OK", "Content-Type: text/html\r\n", "<form><img src=\"/captcha.php?r=1&amp;x=2\" alt=\"\"><input name=\"code\"></form>");
        let d = detect(&img).unwrap();
        assert_eq!((d.kind, d.image.as_deref()), (Kind::Image, Some("/captcha.php?r=1&x=2")));
        assert!(detect(&resp("200 OK", "Content-Type: text/html\r\n", "<h1>Welcome</h1>")).is_none());
        // a 403 from Cloudflare without challenge markup is just a 403
        assert!(detect(&resp("403 Forbidden", "Server: cloudflare\r\nContent-Type: text/html\r\n", "<h1>Forbidden</h1>")).is_none());
    }

    #[test]
    fn urls_and_placeholders() {
        assert_eq!(resolve_url("https://a.com/x/login?y=1", "cap.php").as_deref(), Some("https://a.com/x/cap.php"));
        assert_eq!(resolve_url("https://a.com/x/login", "/c.png").as_deref(), Some("https://a.com/c.png"));
        assert_eq!(resolve_url("https://a.com/x", "//cdn.b.com/c.png").as_deref(), Some("https://cdn.b.com/c.png"));
        assert_eq!(substitute("code={{captcha}}&a=%7B%7Bcaptcha%7D%7D", "a b"), "code=a b&a=a%20b");
        assert!(has_placeholder("x=%7b%7bCAPTCHA%7d%7d".to_ascii_lowercase().as_str()));
        let t = apply_overrides("GET / HTTP/1.1\nHost: a\nUser-Agent: curl/8\n\n", &Overrides { cookies: vec![("cf_clearance".into(), "abc".into())], user_agent: Some("Mozilla/5.0 X".into()), gen: 1 });
        assert!(t.contains("Cookie: cf_clearance=abc") && t.contains("User-Agent: Mozilla/5.0 X") && !t.contains("curl"), "{t}");
    }

    #[test]
    fn harvests_browser_cookies() {
        observe("shop.example.org", b"GET / HTTP/1.1\r\nHost: shop.example.org\r\nCookie: a=1; b=2\r\nUser-Agent: Mozilla/5.0 Test\r\n\r\n", b"HTTP/1.1 200 OK\r\nSet-Cookie: cf_clearance=zz; Path=/; HttpOnly\r\n\r\n");
        let h = harvested("shop.example.org");
        assert_eq!(h.cookies, vec![("a".into(), "1".into()), ("b".into(), "2".into()), ("cf_clearance".into(), "zz".into())]);
        assert_eq!(h.user_agent.as_deref(), Some("Mozilla/5.0 Test"));
    }
}
