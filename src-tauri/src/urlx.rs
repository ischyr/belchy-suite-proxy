//! Scanning › URL extraction: every URL of a web application, from two directions.
//!
//! * **Crawl (active)** — katana / gospider style: starts at the seed URLs, follows links,
//!   forms, redirects and `Link` headers, reads robots.txt and sitemap.xml, and mines
//!   JavaScript (inline and files) for endpoints. Optionally renders pages in headless
//!   Chrome (through Belchy's proxy) to catch links built by scripts and the XHR / fetch
//!   calls a page makes. Requests go through Belchy's client: upstream proxy, client
//!   certificates, Windows sign-in and throttling all apply; scope exclusions are honoured.
//! * **Archived URLs (passive)** — gau / urlfinder style: asks the Wayback Machine, Common
//!   Crawl, AlienVault OTX, URLScan and VirusTotal what they have seen for the domain, without
//!   touching the target (optionally checks which of those still answer).
//!
//! Runs live in `<data>/urlx/<id>/` (results + responses); the project keeps the list
//! (kv `urlx.runs`); API keys for the sources are app-wide (`<data>/urlx/keys.json`).

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tauri::Emitter;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, Semaphore};

use crate::engine::{Engine, EntryState};
use crate::http::{self, Head, Target};

const UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
/// all URLs of one run (passive sources can return millions)
const MAX_URLS: usize = 250_000;
const MAX_FORMS: usize = 5_000;
/// distinct query strings followed per path (calendars, endless filters)
const MAX_VARIANTS: u32 = 15;
const KEEP_RESPONSE: usize = 256 * 1024;
const MAX_PARSE: usize = 4 * 1024 * 1024;
const MAX_RENDERS: usize = 300;

pub const SOURCES: &[(&str, &str, bool)] = &[
    // id, host the domain is sent to, needs an API key
    ("wayback", "web.archive.org", false),
    ("commoncrawl", "index.commoncrawl.org", false),
    ("otx", "otx.alienvault.com", false),
    ("urlscan", "urlscan.io", false),
    ("virustotal", "www.virustotal.com", true),
];

// ============================================================================ records

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
pub struct UrlxConfig {
    pub name: String,
    /// URLs or domains, one per line
    pub seeds: String,
    // ---- crawl (active)
    pub crawl: bool,
    pub depth: u32,
    pub max_pages: u32,
    pub concurrency: u32,
    /// requests per second for the whole run (0: no limit besides Belchy's throttle)
    pub rate: u32,
    pub timeout_ms: u32,
    /// "host" | "domain" | "project"
    pub scope: String,
    /// fetch JavaScript files and mine them for endpoints
    pub js: bool,
    /// robots.txt and sitemap.xml
    pub known_files: bool,
    /// render pages in headless Chrome (links built by scripts, XHR / fetch calls)
    pub headless: bool,
    /// extra request headers (Cookie:, Authorization:…), one per line
    pub headers: String,
    pub skip_logout: bool,
    /// regex: URLs never requested
    pub exclude: String,
    /// add the crawler's requests to History (and run the passive checks on them)
    pub record_history: bool,
    // ---- archived URLs (passive)
    pub passive: bool,
    pub sources: Vec<String>,
    pub subdomains: bool,
    pub passive_limit: u32,
    /// check which archived URLs still answer (requests to the target)
    pub probe: bool,
    pub authorized: bool,
}

impl Default for UrlxConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            seeds: String::new(),
            crawl: true,
            depth: 3,
            max_pages: 1000,
            concurrency: 8,
            rate: 20,
            timeout_ms: 10_000,
            scope: "domain".into(),
            js: true,
            known_files: true,
            headless: false,
            headers: String::new(),
            skip_logout: true,
            exclude: String::new(),
            record_history: true,
            passive: true,
            sources: vec!["wayback".into(), "commoncrawl".into(), "otx".into(), "urlscan".into()],
            subdomains: true,
            passive_limit: 20_000,
            probe: false,
            authorized: false,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Found {
    pub id: u64,
    pub url: String,
    pub method: String,
    /// seed | html | js | form | redirect | header | robots | sitemap | dom | xhr | wayback | commoncrawl | otx | urlscan | virustotal
    pub source: String,
    /// the page / script / source it was found in
    pub from: String,
    pub depth: u32,
    /// 0: not requested
    pub status: u16,
    pub ctype: String,
    pub length: usize,
    pub title: String,
    pub params: Vec<String>,
    pub in_scope: bool,
    /// why it wasn't requested ("out of scope", "static file", "looks like a logout link"…)
    pub note: String,
    /// History entry (when recorded)
    pub entry: Option<u64>,
    /// request body seen in the headless browser (XHR / fetch POSTs)
    pub body: String,
    pub time: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct FormInfo {
    pub id: u64,
    pub action: String,
    pub method: String,
    pub inputs: Vec<String>,
    pub from: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct SourceStat {
    pub name: String,
    /// waiting | running | done | error | skipped
    pub state: String,
    pub count: usize,
    pub error: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct UrlxSummary {
    pub id: String,
    pub name: String,
    pub started: u64,
    pub ended: u64,
    /// running | done | stopped | error
    pub state: String,
    /// what it is doing now ("crawling", "archives", "checking archived URLs")
    pub phase: String,
    pub error: Option<String>,
    pub seeds: String,
    pub urls: usize,
    pub fetched: usize,
    pub queued: usize,
    pub rendered: usize,
    pub forms: usize,
    pub sources: Vec<SourceStat>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct UrlxRun {
    pub summary: UrlxSummary,
    pub config: UrlxConfig,
    pub urls: Vec<Found>,
    pub forms: Vec<FormInfo>,
}

#[derive(Serialize)]
pub struct UrlxPlan {
    /// the start URLs
    pub seeds: Vec<String>,
    /// the domains asked about in the archives
    pub domains: Vec<String>,
    /// seed hosts outside the project scope (active parts need the user's confirmation)
    pub out_of_scope: Vec<String>,
    /// where the domain names are sent (passive sources)
    pub third_parties: Vec<String>,
    pub warnings: Vec<String>,
    pub headless_ok: bool,
}

// ============================================================================ URLs

/// A parsed absolute http(s) URL.
#[derive(Clone, Debug, PartialEq)]
struct U {
    t: Target,
    /// origin-form: path + query, no fragment
    path: String,
}

impl U {
    fn parse(s: &str) -> Option<U> {
        let s = s.trim();
        let s = s.split('#').next().unwrap_or(s);
        let low = s.get(..8).unwrap_or(s).to_ascii_lowercase();
        if !(low.starts_with("http://") || low.starts_with("https://")) {
            return None;
        }
        let (mut t, path) = http::parse_absolute(s)?;
        t.host = t.host.trim_end_matches('.').to_ascii_lowercase();
        if t.host.is_empty() || t.host.contains(['@', ' ', '"', '\'', '<', '>', '\\']) {
            return None;
        }
        let path = if path.is_empty() { "/".into() } else if path.starts_with('/') { path } else { format!("/{path}") };
        if path.contains([' ', '\n', '\r', '"', '<', '>']) {
            return None;
        }
        Some(U { t, path })
    }

    fn authority(&self) -> String {
        let default = if self.t.tls { 443 } else { 80 };
        if self.t.port == default {
            self.t.host.clone()
        } else {
            format!("{}:{}", self.t.host, self.t.port)
        }
    }

    fn to_string(&self) -> String {
        format!("{}://{}{}", self.t.scheme(), self.authority(), self.path)
    }

    fn path_only(&self) -> &str {
        self.path.split('?').next().unwrap_or(&self.path)
    }

    fn query(&self) -> &str {
        self.path.split_once('?').map(|(_, q)| q).unwrap_or("")
    }

    /// Resolves a reference found in a page at `self` (base). None for non-web schemes.
    fn join(&self, raw: &str) -> Option<U> {
        let r = unescape_html(raw.trim());
        let r = r.trim();
        if r.is_empty() || r.starts_with('#') || r.len() > 2000 {
            return None;
        }
        let low = r.get(..12).unwrap_or(r).to_ascii_lowercase();
        if let Some(i) = low.find(':') {
            let scheme = &low[..i];
            if !scheme.is_empty() && scheme.chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.') && !low.starts_with("http") {
                return None; // javascript:, mailto:, tel:, data:, blob:, about:…
            }
        }
        if low.starts_with("http://") || low.starts_with("https://") {
            return U::parse(r);
        }
        if let Some(rest) = r.strip_prefix("//") {
            return U::parse(&format!("{}://{rest}", self.t.scheme()));
        }
        let origin = format!("{}://{}", self.t.scheme(), self.authority());
        if r.starts_with('/') {
            return U::parse(&format!("{origin}{}", normalize_dots(r)));
        }
        if r.starts_with('?') {
            return U::parse(&format!("{origin}{}{r}", self.path_only()));
        }
        let base = self.path_only();
        let dir = &base[..base.rfind('/').map(|i| i + 1).unwrap_or(0)];
        U::parse(&format!("{origin}{}", normalize_dots(&format!("{}{r}", if dir.is_empty() { "/" } else { dir }))))
    }
}

/// Removes `.` and `..` segments of a path (keeps the query).
fn normalize_dots(p: &str) -> String {
    let (path, q) = match p.split_once('?') {
        Some((a, b)) => (a, Some(b)),
        None => (p, None),
    };
    let mut out: Vec<&str> = Vec::new();
    let trailing = path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..");
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    let mut s = format!("/{}", out.join("/"));
    if trailing && !s.ends_with('/') {
        s.push('/');
    }
    if let Some(q) = q {
        s.push('?');
        s.push_str(q);
    }
    s
}

fn unescape_html(s: &str) -> String {
    if !s.contains('&') && !s.contains("\\u002f") && !s.contains("\\/") {
        return s.to_string();
    }
    s.replace("&amp;", "&")
        .replace("&#38;", "&")
        .replace("&#x2f;", "/")
        .replace("&#x2F;", "/")
        .replace("&#47;", "/")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("\\u002f", "/")
        .replace("\\u002F", "/")
        .replace("\\/", "/")
}

fn param_names(query: &str) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for part in query.split('&') {
        let name = part.split('=').next().unwrap_or("").trim();
        if !name.is_empty() && name.len() <= 100 && !v.iter().any(|x| x == name) {
            v.push(name.to_string());
        }
    }
    v
}

const STATIC_EXT: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "bmp", "tif", "tiff", "avif", "woff", "woff2", "ttf", "otf", "eot", "mp4", "webm", "mp3", "wav", "ogg", "avi", "mov", "flv", "css", "map", "pdf", "zip", "gz", "tgz", "rar", "7z", "exe", "msi", "dmg", "iso", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "swf",
];

fn ext_of(path: &str) -> String {
    let p = path.split('?').next().unwrap_or(path);
    let last = p.rsplit('/').next().unwrap_or("");
    match last.rsplit_once('.') {
        Some((_, e)) if !e.is_empty() && e.len() <= 5 => e.to_ascii_lowercase(),
        _ => String::new(),
    }
}

fn is_js_path(path: &str) -> bool {
    matches!(ext_of(path).as_str(), "js" | "mjs" | "jsx" | "ts")
}

fn logout_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)(log-?out|sign-?out|log-?off|sign-?off|/exit\b|end-?session|destroy|revoke|delete-?account)").unwrap())
}

/// The domain asked about in the archives: the host without a leading `www.`.
fn base_domain(host: &str) -> String {
    host.strip_prefix("www.").unwrap_or(host).to_string()
}

fn parse_seeds(text: &str) -> Result<Vec<U>, String> {
    let mut out: Vec<U> = Vec::new();
    for raw in text.split(['\n', ',', ' ']).map(|s| s.trim()).filter(|s| !s.is_empty() && !s.starts_with('#')) {
        let low = raw.to_ascii_lowercase();
        let full = if low.starts_with("http://") || low.starts_with("https://") { raw.to_string() } else { format!("https://{}", raw.trim_start_matches("*.")) };
        let u = U::parse(&full).ok_or_else(|| format!("not a URL or host name: {raw}"))?;
        if !out.contains(&u) {
            out.push(u);
        }
    }
    Ok(out)
}

// ============================================================================ extraction

fn re(cell: &'static OnceLock<Regex>, pat: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pat).unwrap())
}

fn attr_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r#"(?i)[\s"'/](href|src|action|formaction|data-src|data-href|data-url|data-action|data-endpoint|poster|background|codebase|cite|longdesc|manifest|ping|content)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'<>`]+))"#)
}

fn form_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"(?is)<form\b([^>]*)>(.*?)</form>")
}

fn input_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r#"(?i)<(?:input|select|textarea|button)\b[^>]*?\bname\s*=\s*["']?([^"'\s>]+)"#)
}

fn one_attr(tag: &str, name: &str) -> Option<String> {
    let r = Regex::new(&format!(r#"(?i)\b{name}\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'<>]+))"#)).ok()?;
    let c = r.captures(tag)?;
    c.get(1).or(c.get(2)).or(c.get(3)).map(|m| m.as_str().to_string())
}

fn script_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"(?is)<script\b[^>]*>(.*?)</script>")
}

fn comment_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"(?s)<!--(.*?)-->")
}

fn base_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r#"(?i)<base\b[^>]*\bhref\s*=\s*["']([^"']+)["']"#)
}

fn refresh_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r#"(?i)url\s*=\s*['"]?([^'">\s;]+)"#)
}

fn title_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"(?is)<title[^>]*>(.*?)</title>")
}

/// LinkFinder-style patterns for endpoints in JavaScript / JSON / comments.
fn js_res() -> &'static [Regex] {
    static R: OnceLock<Vec<Regex>> = OnceLock::new();
    R.get_or_init(|| {
        [
            // quoted absolute or scheme-relative URL
            r#"["'`]((?:https?:)?//[A-Za-z0-9][A-Za-z0-9.\-]*(?::\d+)?(?:/[^"'`\s<>(){}|\\^]*)?)["'`]"#,
            // quoted root-relative path
            r#"["'`](/[A-Za-z0-9_\-.~%@!$&*+,;=:/]*[A-Za-z0-9_\-~%/](?:\?[^"'`\s<>]{0,300})?)["'`]"#,
            // relative path with a server-side extension
            r#"["'`]((?:\.{1,2}/)?[A-Za-z0-9_\-]+(?:/[A-Za-z0-9_\-.~%]+)*\.(?:php\d?|aspx?|ashx|asmx|jsp|jspx|do|action|cgi|pl|cfm|json|xml|html?)(?:\?[^"'`\s<>]{0,300})?)["'`]"#,
            // relative API-looking path
            r#"["'`]((?:api|v\d+|rest|graphql|gql|internal|admin|auth|oauth2?|account|accounts|user|users|service|services|ajax|rpc)/[A-Za-z0-9_\-.~%/{}:]*(?:\?[^"'`\s<>]{0,300})?)["'`]"#,
        ]
        .iter()
        .filter_map(|p| Regex::new(p).ok())
        .collect()
    })
}

fn abs_url_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r#"https?://[A-Za-z0-9][A-Za-z0-9.\-]*(?::\d+)?(?:/[^\s"'`<>(){}|\\^]*)?"#)
}

fn mime_like(s: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"^/?(?:text|application|image|audio|video|multipart|font|model|message)/[A-Za-z0-9.+\-*]+$").is_match(s)
}

/// Filters strings that look like paths but aren't (dates, MIME types, regexes, templates).
fn plausible(s: &str) -> bool {
    if s.len() < 2 || s.len() > 1000 || s.contains("${") || s.contains("{{") || s.contains(' ') || s.contains('\\') || mime_like(s) {
        return false;
    }
    if s == "//" || s.starts_with("/*") || s.starts_with("//*") || s.contains("/*") {
        return false;
    }
    // "M/D/YYYY", "dd/mm/yy"
    if s.chars().all(|c| c.is_ascii_alphabetic() && "dmyhsDMYHS".contains(c) || c == '/' || c == '-' || c == '.') && s.len() <= 12 {
        return false;
    }
    true
}

/// Endpoints in a script (or JSON / an HTML comment): (raw, resolved).
fn mine_js(text: &str, base: &U, out: &mut Vec<(String, U)>) {
    let mut n = 0;
    for (i, r) in js_res().iter().enumerate() {
        for c in r.captures_iter(text) {
            n += 1;
            if n > 5000 {
                return;
            }
            let Some(m) = c.get(1) else { continue };
            let raw = m.as_str();
            if !plausible(raw) {
                continue;
            }
            // relative API paths in scripts are relative to the site root, not to the script
            let resolved = if i >= 2 && !raw.starts_with('.') { base.join(&format!("/{raw}")) } else { base.join(raw) };
            if let Some(u) = resolved {
                out.push((raw.to_string(), u));
            }
        }
    }
    static MAP: OnceLock<Regex> = OnceLock::new();
    if let Some(c) = re(&MAP, r"(?m)//[#@]\s*sourceMappingURL=(\S+)").captures(text) {
        if let Some(u) = c.get(1).and_then(|m| base.join(m.as_str())) {
            out.push((c[1].to_string(), u));
        }
    }
}

struct Extracted {
    links: Vec<(String, U, &'static str)>,
    forms: Vec<(U, String, Vec<String>)>,
    title: String,
}

fn extract_html(text: &str, page: &U, js: bool) -> Extracted {
    let mut ex = Extracted { links: Vec::new(), forms: Vec::new(), title: String::new() };
    if let Some(c) = title_re().captures(text) {
        ex.title = unescape_html(c[1].trim()).split_whitespace().collect::<Vec<_>>().join(" ").chars().take(200).collect();
    }
    let base = base_re().captures(text).and_then(|c| page.join(&c[1])).unwrap_or_else(|| page.clone());
    for (i, c) in attr_re().captures_iter(text).enumerate() {
        if i > 20_000 {
            break;
        }
        let v = c.get(2).or(c.get(3)).or(c.get(4)).map(|m| m.as_str()).unwrap_or("");
        let v = if c[1].eq_ignore_ascii_case("content") {
            // <meta http-equiv="refresh" content="0; url=/next">, <meta property="og:url" content="https://…">
            let low = v.trim_start().to_ascii_lowercase();
            if low.starts_with("http://") || low.starts_with("https://") || low.starts_with('/') && !low.starts_with("//") {
                v.trim().to_string()
            } else {
                match refresh_re().captures(v) {
                    Some(r) if low.contains("url") => r[1].to_string(),
                    _ => continue,
                }
            }
        } else {
            v.to_string()
        };
        if let Some(u) = base.join(&v) {
            ex.links.push((v, u, "html"));
        }
    }
    for c in form_re().captures_iter(text).take(500) {
        let tag = &c[1];
        let action = one_attr(tag, "action").unwrap_or_default();
        let method = one_attr(tag, "method").unwrap_or_else(|| "GET".into()).to_ascii_uppercase();
        let Some(u) = (if action.trim().is_empty() { Some(page.clone()) } else { base.join(&action) }) else { continue };
        let mut inputs: Vec<String> = Vec::new();
        for i in input_re().captures_iter(&c[2]) {
            let n = unescape_html(&i[1]);
            if !inputs.contains(&n) {
                inputs.push(n);
            }
        }
        ex.forms.push((u, if method == "POST" { "POST".into() } else { method }, inputs));
    }
    if js {
        let mut found = Vec::new();
        for c in script_re().captures_iter(text).take(300) {
            mine_js(&c[1], &base, &mut found);
        }
        ex.links.extend(found.into_iter().map(|(r, u)| (r, u, "js")));
    }
    for c in comment_re().captures_iter(text).take(300) {
        for m in abs_url_re().find_iter(&c[1]).take(50) {
            if let Some(u) = U::parse(m.as_str()) {
                ex.links.push((m.as_str().to_string(), u, "html"));
            }
        }
    }
    ex
}

fn extract_robots(text: &str, origin: &U) -> Vec<(String, U, &'static str)> {
    let mut out = Vec::new();
    for line in text.lines().take(5000) {
        let line = line.split('#').next().unwrap_or("").trim();
        let Some((k, v)) = line.split_once(':') else { continue };
        let k = k.trim().to_ascii_lowercase();
        let v = v.trim();
        if v.is_empty() {
            continue;
        }
        if k == "sitemap" {
            if let Some(u) = origin.join(v) {
                out.push((v.to_string(), u, "sitemap"));
            }
        } else if k == "allow" || k == "disallow" {
            // wildcards and anchors aren't paths
            let p = v.split(['*', '$']).next().unwrap_or("");
            if p.len() > 1 {
                if let Some(u) = origin.join(p) {
                    out.push((v.to_string(), u, "robots"));
                }
            }
        }
    }
    out
}

fn extract_sitemap(text: &str, at: &U) -> Vec<(String, U, &'static str)> {
    static R: OnceLock<Regex> = OnceLock::new();
    let r = re(&R, r"(?is)<loc>\s*(?:<!\[CDATA\[)?\s*(.*?)\s*(?:\]\]>)?\s*</loc>");
    r.captures_iter(text).take(50_000).filter_map(|c| at.join(&c[1]).map(|u| (c[1].to_string(), u, "sitemap"))).collect()
}

fn extract_headers(head: &Head, at: &U) -> Vec<(String, U, &'static str)> {
    let mut out = Vec::new();
    for (k, v) in &head.headers {
        let k = k.to_ascii_lowercase();
        match k.as_str() {
            "location" | "content-location" => {
                if let Some(u) = at.join(v) {
                    out.push((v.clone(), u, if k == "location" { "redirect" } else { "header" }));
                }
            }
            "refresh" => {
                if let Some(c) = refresh_re().captures(v) {
                    if let Some(u) = at.join(&c[1]) {
                        out.push((v.clone(), u, "redirect"));
                    }
                }
            }
            "link" => {
                static R: OnceLock<Regex> = OnceLock::new();
                for c in re(&R, r"<([^>]+)>").captures_iter(v) {
                    if let Some(u) = at.join(&c[1]) {
                        out.push((c[1].to_string(), u, "header"));
                    }
                }
            }
            _ => {}
        }
    }
    out
}

// ============================================================================ headless Chrome (DevTools protocol)

/// A minimal WebSocket client for Chrome's DevTools endpoint on 127.0.0.1.
mod ws {
    use super::*;

    pub async fn connect(port: u16, path: &str) -> Result<TcpStream, String> {
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.map_err(|e| e.to_string())?;
        let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: QmVsY2h5LWhlYWRsZXNzIQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
        s.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if s.read(&mut b).await.map_err(|e| e.to_string())? == 0 || head.len() > 8192 {
                return Err("DevTools handshake failed".into());
            }
            head.push(b[0]);
        }
        if !head.starts_with(b"HTTP/1.1 101") {
            return Err(format!("DevTools refused the connection: {}", String::from_utf8_lossy(&head[..head.len().min(80)])));
        }
        Ok(s)
    }

    pub fn frame(text: &str) -> Vec<u8> {
        let p = text.as_bytes();
        let mut f = vec![0x81u8];
        let mask = [0x5a, 0x13, 0xc7, 0x2e];
        if p.len() < 126 {
            f.push(0x80 | p.len() as u8);
        } else if p.len() <= 0xffff {
            f.push(0x80 | 126);
            f.extend_from_slice(&(p.len() as u16).to_be_bytes());
        } else {
            f.push(0x80 | 127);
            f.extend_from_slice(&(p.len() as u64).to_be_bytes());
        }
        f.extend_from_slice(&mask);
        f.extend(p.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        f
    }

    /// One whole text message (continuation frames joined); None when the socket closed.
    pub async fn read<R: AsyncReadExt + Unpin>(r: &mut R) -> Option<String> {
        let mut msg: Vec<u8> = Vec::new();
        loop {
            let mut h = [0u8; 2];
            r.read_exact(&mut h).await.ok()?;
            let fin = h[0] & 0x80 != 0;
            let op = h[0] & 0x0f;
            let masked = h[1] & 0x80 != 0;
            let mut len = (h[1] & 0x7f) as u64;
            if len == 126 {
                let mut x = [0u8; 2];
                r.read_exact(&mut x).await.ok()?;
                len = u16::from_be_bytes(x) as u64;
            } else if len == 127 {
                let mut x = [0u8; 8];
                r.read_exact(&mut x).await.ok()?;
                len = u64::from_be_bytes(x);
            }
            if len > 256 * 1024 * 1024 {
                return None;
            }
            let mut mask = [0u8; 4];
            if masked {
                r.read_exact(&mut mask).await.ok()?;
            }
            let mut p = vec![0u8; len as usize];
            r.read_exact(&mut p).await.ok()?;
            if masked {
                for (i, b) in p.iter_mut().enumerate() {
                    *b ^= mask[i % 4];
                }
            }
            match op {
                0x8 => return None,
                0x9 | 0xA => continue,
                _ => msg.extend_from_slice(&p),
            }
            if fin {
                return Some(String::from_utf8_lossy(&msg).into_owned());
            }
        }
    }
}

pub struct Browser {
    out: mpsc::UnboundedSender<String>,
    pending: Mutex<HashMap<u64, oneshot::Sender<Value>>>,
    sessions: Mutex<HashMap<String, mpsc::UnboundedSender<Value>>>,
    next: AtomicU64,
    child: Mutex<Option<tokio::process::Child>>,
    profile: PathBuf,
}

/// What a page did in the browser.
pub struct Rendered {
    pub requests: Vec<(String, String, String, String)>, // (url, method, type, body)
    pub links: Vec<String>,
    pub html: String,
}

impl Browser {
    pub async fn launch(profile: PathBuf, proxy: Option<String>) -> Result<Arc<Browser>, String> {
        let exe = crate::browser::chromium_path().ok_or("Headless crawling needs Chrome, Edge or Chromium")?;
        let _ = std::fs::remove_dir_all(&profile);
        std::fs::create_dir_all(&profile).map_err(|e| e.to_string())?;
        let mut cmd = tokio::process::Command::new(exe);
        cmd.arg("--headless=new")
            .arg("--disable-gpu")
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .arg("--disable-background-networking")
            .arg("--disable-component-update")
            .arg("--disable-sync")
            .arg("--disable-extensions")
            .arg("--disable-default-apps")
            .arg("--disable-features=OptimizationHints,MediaRouter,Translate,InterestFeedContentSuggestions")
            .arg("--mute-audio")
            .arg("--ignore-certificate-errors")
            .arg("--remote-debugging-port=0")
            .arg(format!("--user-data-dir={}", profile.display()));
        match &proxy {
            Some(p) => {
                cmd.arg(format!("--proxy-server={p}")).arg("--proxy-bypass-list=<-loopback>");
            }
            None => {
                cmd.arg("--no-proxy-server");
            }
        }
        if crate::trust::is_root() {
            cmd.arg("--no-sandbox");
        }
        cmd.arg("about:blank").stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).kill_on_drop(true);
        #[cfg(windows)]
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        let child = cmd.spawn().map_err(|e| format!("could not start the headless browser: {e}"))?;
        // Chrome writes the port it picked (and the browser endpoint) into the profile
        let file = profile.join("DevToolsActivePort");
        let t0 = Instant::now();
        let (port, path) = loop {
            if let Ok(s) = std::fs::read_to_string(&file) {
                let mut l = s.lines();
                if let (Some(p), Some(path)) = (l.next().and_then(|p| p.trim().parse::<u16>().ok()), l.next()) {
                    break (p, path.trim().to_string());
                }
            }
            if t0.elapsed() > Duration::from_secs(20) {
                return Err("the headless browser did not start".into());
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        };
        let sock = ws::connect(port, &path).await?;
        let (mut rd, mut wr) = sock.into_split();
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        let me = Arc::new(Browser { out: tx, pending: Mutex::new(HashMap::new()), sessions: Mutex::new(HashMap::new()), next: AtomicU64::new(1), child: Mutex::new(Some(child)), profile });
        tokio::spawn(async move {
            while let Some(m) = rx.recv().await {
                if wr.write_all(&ws::frame(&m)).await.is_err() {
                    break;
                }
            }
        });
        let weak = Arc::downgrade(&me);
        tokio::spawn(async move {
            while let Some(m) = ws::read(&mut rd).await {
                let Some(b) = weak.upgrade() else { break };
                let Ok(v) = serde_json::from_str::<Value>(&m) else { continue };
                if let Some(id) = v.get("id").and_then(|x| x.as_u64()) {
                    if let Some(s) = b.pending.lock().remove(&id) {
                        let _ = s.send(v);
                    }
                } else if let Some(sid) = v.get("sessionId").and_then(|x| x.as_str()) {
                    if let Some(s) = b.sessions.lock().get(sid) {
                        let _ = s.send(v);
                    }
                }
            }
            if let Some(b) = weak.upgrade() {
                b.pending.lock().clear();
            }
        });
        Ok(me)
    }

    async fn call(&self, method: &str, params: Value, session: Option<&str>) -> Result<Value, String> {
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().insert(id, tx);
        let mut msg = json!({ "id": id, "method": method, "params": params });
        if let Some(s) = session {
            msg["sessionId"] = json!(s);
        }
        self.out.send(msg.to_string()).map_err(|_| "the headless browser closed".to_string())?;
        let v = tokio::time::timeout(Duration::from_secs(30), rx).await.map_err(|_| format!("{method} timed out"))?.map_err(|_| "the headless browser closed".to_string())?;
        if let Some(e) = v.get("error") {
            return Err(format!("{method}: {}", e.get("message").and_then(|m| m.as_str()).unwrap_or("error")));
        }
        Ok(v.get("result").cloned().unwrap_or(Value::Null))
    }

    /// Opens `url` in a new tab, waits for it to settle, and reports what it requested and links to.
    pub async fn render(&self, url: &str, headers: &[(String, String)], max_wait: Duration) -> Result<Rendered, String> {
        let t = self.call("Target.createTarget", json!({ "url": "about:blank" }), None).await?;
        let target = t.get("targetId").and_then(|x| x.as_str()).ok_or("no tab")?.to_string();
        let res = self.render_in(&target, url, headers, max_wait).await;
        let _ = self.call("Target.closeTarget", json!({ "targetId": target }), None).await;
        res
    }

    async fn render_in(&self, target: &str, url: &str, headers: &[(String, String)], max_wait: Duration) -> Result<Rendered, String> {
        let a = self.call("Target.attachToTarget", json!({ "targetId": target, "flatten": true }), None).await?;
        let sid = a.get("sessionId").and_then(|x| x.as_str()).ok_or("no session")?.to_string();
        let (tx, mut rx) = mpsc::unbounded_channel();
        self.sessions.lock().insert(sid.clone(), tx);
        let s = Some(sid.as_str());
        let out = async {
            self.call("Network.enable", json!({}), s).await?;
            self.call("Page.enable", json!({}), s).await?;
            if !headers.is_empty() {
                let h: serde_json::Map<String, Value> = headers.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
                self.call("Network.setExtraHTTPHeaders", json!({ "headers": h }), s).await?;
            }
            // never let a page open dialogs that block it
            let _ = self.call("Page.addScriptToEvaluateOnNewDocument", json!({ "source": "window.alert=window.confirm=window.prompt=function(){return true};window.print=function(){};" }), s).await;
            self.call("Page.navigate", json!({ "url": url }), s).await?;
            let mut requests: Vec<(String, String, String, String)> = Vec::new();
            let t0 = Instant::now();
            let mut loaded: Option<Instant> = None;
            let mut last_req = Instant::now();
            loop {
                let quiet = last_req.elapsed() > Duration::from_millis(900);
                if t0.elapsed() > max_wait || loaded.map_or(false, |l| quiet && l.elapsed() > Duration::from_millis(1200)) {
                    break;
                }
                match tokio::time::timeout(Duration::from_millis(250), rx.recv()).await {
                    Ok(Some(ev)) => {
                        let m = ev.get("method").and_then(|x| x.as_str()).unwrap_or("");
                        let p = ev.get("params").cloned().unwrap_or(Value::Null);
                        if m == "Network.requestWillBeSent" {
                            last_req = Instant::now();
                            let r = &p["request"];
                            requests.push((
                                r["url"].as_str().unwrap_or("").to_string(),
                                r["method"].as_str().unwrap_or("GET").to_string(),
                                p["type"].as_str().unwrap_or("").to_string(),
                                r["postData"].as_str().unwrap_or("").chars().take(4000).collect(),
                            ));
                        } else if m == "Page.loadEventFired" {
                            loaded = Some(Instant::now());
                        }
                    }
                    Ok(None) => break,
                    Err(_) => {}
                }
            }
            let js = r#"(() => { const s = new Set(); const add = (v) => { if (v && typeof v === 'string') s.add(v); };
                document.querySelectorAll('[href],[src],[action],[formaction],[data-src],[data-href],[data-url]').forEach((e) => { add(e.href && e.href.baseVal === undefined ? e.href : e.getAttribute('href')); add(e.src); add(e.action); add(e.getAttribute('formaction')); add(e.getAttribute('data-src')); add(e.getAttribute('data-href')); add(e.getAttribute('data-url')); });
                return JSON.stringify({ links: [...s].slice(0, 20000), html: document.documentElement ? document.documentElement.outerHTML.slice(0, 3000000) : '' }); })()"#;
            let v = self.call("Runtime.evaluate", json!({ "expression": js, "returnByValue": true }), s).await?;
            let txt = v["result"]["value"].as_str().unwrap_or("{}");
            let parsed: Value = serde_json::from_str(txt).unwrap_or(Value::Null);
            let links = parsed["links"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
            let html = parsed["html"].as_str().unwrap_or("").to_string();
            Ok(Rendered { requests, links, html })
        }
        .await;
        self.sessions.lock().remove(&sid);
        out
    }

    pub async fn close(&self) {
        let _ = self.call("Browser.close", json!({}), None).await;
        let child = self.child.lock().take();
        if let Some(mut c) = child {
            let _ = tokio::time::timeout(Duration::from_secs(3), c.wait()).await;
            let _ = c.kill().await;
        }
        let p = self.profile.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(800));
            let _ = std::fs::remove_dir_all(p);
        });
    }
}

// ============================================================================ passive sources

async fn fetch_text(url: &str, headers: &[(&str, String)], timeout: Duration) -> Result<(u16, String), String> {
    let u = U::parse(url).ok_or("bad URL")?;
    let mut req = format!("GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {UA}\r\nAccept: application/json, text/plain, */*\r\nAccept-Encoding: gzip, deflate\r\nConnection: close\r\n", u.path, u.authority());
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    let ex = crate::client::send(&u.t, req.as_bytes(), timeout).await.map_err(|e| format!("{e:#}"))?;
    let bs = http::split_head(&ex.response).min(ex.response.len());
    let head = Head::parse(&ex.response[..bs]);
    let (body, _) = http::decode_body(&head, &ex.response[bs..]);
    Ok((ex.status, String::from_utf8_lossy(&body).into_owned()))
}

/// `fetch_text` with retries: archive APIs answer 429 / 5xx or time out when they are busy.
async fn fetch_retry(url: &str, headers: &[(&str, String)], timeout: Duration, cancel: &AtomicBool) -> Result<(u16, String), String> {
    let mut last = String::new();
    for (i, wait) in [0u64, 3, 8].iter().enumerate() {
        if *wait > 0 {
            for _ in 0..*wait * 4 {
                if cancel.load(Ordering::SeqCst) {
                    return Err("stopped".into());
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
        match fetch_text(url, headers, timeout).await {
            Ok((st, _)) if matches!(st, 429 | 500 | 502 | 503 | 504) && i < 2 => last = format!("HTTP {st}"),
            Ok((st, _)) if matches!(st, 429 | 500 | 502 | 503 | 504) => {
                return Err(format!("the service is busy (HTTP {st}) — try again later"));
            }
            Ok(r) => return Ok(r),
            // A name-resolution / connect failure means no internet (or the archive is blocked on
            // this network). Don't burn retries + back-off on it — skip the source immediately.
            Err(e) if is_offline_err(&e) => return Err("unreachable — no internet on this network (skipped)".into()),
            Err(e) => last = e,
        }
    }
    Err(if last.to_ascii_lowercase().contains("timed out") || last.to_ascii_lowercase().contains("timeout") { "the service did not answer in time — try again later".into() } else { last })
}

/// A DNS / connect error (as opposed to a timeout or busy response) — i.e. the host can't be
/// reached at all, which on an engagement usually just means there's no internet.
fn is_offline_err(e: &str) -> bool {
    let e = e.to_ascii_lowercase();
    ["lookup", "no such host", "name resolution", "resolve", "refused", "unreachable", "no route", "did not properly respond", "network is down", "dns", "failed to connect"]
        .iter()
        .any(|s| e.contains(s))
}

fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'*' | b'/' | b':' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// URLs one source has for `domain`.
async fn source_urls(name: &str, domain: &str, subs: bool, limit: usize, keys: &Keys, cancel: &AtomicBool) -> Result<Vec<String>, String> {
    let to = Duration::from_secs(90);
    let mut out: Vec<String> = Vec::new();
    match name {
        "wayback" => {
            let q = if subs { format!("*.{domain}/*") } else { format!("{domain}/*") };
            let (st, body) = fetch_retry(&format!("https://web.archive.org/cdx/search/cdx?url={}&fl=original&collapse=urlkey&limit={limit}", enc(&q)), &[], to, cancel).await?;
            if st != 200 {
                return Err(format!("HTTP {st}"));
            }
            out.extend(body.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()));
        }
        "commoncrawl" => {
            let (st, body) = fetch_retry("https://index.commoncrawl.org/collinfo.json", &[], to, cancel).await?;
            if st != 200 {
                return Err(format!("HTTP {st} (index list)"));
            }
            let idx: Value = serde_json::from_str(&body).map_err(|_| "unexpected index list")?;
            let api = idx.get(0).and_then(|x| x["cdx-api"].as_str()).ok_or("no index")?.to_string();
            let q = if subs { format!("*.{domain}/*") } else { format!("{domain}/*") };
            let (st, body) = fetch_retry(&format!("{api}?url={}&output=json&fl=url&limit={limit}", enc(&q)), &[], to, cancel).await?;
            if st == 404 {
                return Ok(out); // "No Captures found"
            }
            if st != 200 {
                return Err(format!("HTTP {st}"));
            }
            for l in body.lines() {
                if let Ok(v) = serde_json::from_str::<Value>(l) {
                    if let Some(u) = v["url"].as_str() {
                        out.push(u.to_string());
                    }
                }
            }
        }
        "otx" => {
            let kind = if subs { "domain" } else { "hostname" };
            for page in 1..=50 {
                if cancel.load(Ordering::SeqCst) || out.len() >= limit {
                    break;
                }
                let (st, body) = fetch_retry(&format!("https://otx.alienvault.com/api/v1/indicators/{kind}/{domain}/url_list?limit=500&page={page}"), &[], to, cancel).await?;
                if st != 200 {
                    if out.is_empty() {
                        return Err(format!("HTTP {st}"));
                    }
                    break;
                }
                let v: Value = serde_json::from_str(&body).map_err(|_| "unexpected answer")?;
                for e in v["url_list"].as_array().into_iter().flatten() {
                    if let Some(u) = e["url"].as_str() {
                        out.push(u.to_string());
                    }
                }
                if !v["has_next"].as_bool().unwrap_or(false) {
                    break;
                }
            }
        }
        "urlscan" => {
            let mut hdr: Vec<(&str, String)> = Vec::new();
            if !keys.urlscan.is_empty() {
                hdr.push(("API-Key", keys.urlscan.clone()));
            }
            let q = if subs { format!("domain:{domain}") } else { format!("page.domain:{domain}") };
            let mut after = String::new();
            for _ in 0..10 {
                if cancel.load(Ordering::SeqCst) || out.len() >= limit {
                    break;
                }
                let mut url = format!("https://urlscan.io/api/v1/search/?q={}&size=1000", enc(&q));
                if !after.is_empty() {
                    url.push_str(&format!("&search_after={}", enc(&after)));
                }
                let (st, body) = fetch_retry(&url, &hdr, to, cancel).await?;
                if st != 200 {
                    if out.is_empty() {
                        return Err(if st == 429 { "rate limited (an API key raises the limit)".into() } else { format!("HTTP {st}") });
                    }
                    break;
                }
                let v: Value = serde_json::from_str(&body).map_err(|_| "unexpected answer")?;
                let res = v["results"].as_array().cloned().unwrap_or_default();
                for r in &res {
                    for k in [&r["page"]["url"], &r["task"]["url"]] {
                        if let Some(u) = k.as_str() {
                            out.push(u.to_string());
                        }
                    }
                }
                if !v["has_more"].as_bool().unwrap_or(false) || res.is_empty() {
                    break;
                }
                after = res.last().and_then(|r| r["sort"].as_array()).map(|a| a.iter().map(|x| x.to_string().trim_matches('"').to_string()).collect::<Vec<_>>().join(",")).unwrap_or_default();
                if after.is_empty() {
                    break;
                }
            }
        }
        "virustotal" => {
            if keys.virustotal.is_empty() {
                return Err("needs an API key".into());
            }
            let (st, body) = fetch_retry(&format!("https://www.virustotal.com/vtapi/v2/domain/report?apikey={}&domain={domain}", enc(&keys.virustotal)), &[], to, cancel).await?;
            if st != 200 {
                return Err(if st == 403 { "the API key was refused".into() } else { format!("HTTP {st}") });
            }
            let v: Value = serde_json::from_str(&body).map_err(|_| "unexpected answer")?;
            for e in v["undetected_urls"].as_array().into_iter().flatten() {
                if let Some(u) = e.get(0).and_then(|x| x.as_str()) {
                    out.push(u.to_string());
                }
            }
            for e in v["detected_urls"].as_array().into_iter().flatten() {
                if let Some(u) = e["url"].as_str() {
                    out.push(u.to_string());
                }
            }
        }
        _ => return Err("unknown source".into()),
    }
    out.truncate(limit);
    Ok(out)
}

#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(default)]
pub struct Keys {
    pub urlscan: String,
    pub virustotal: String,
}

fn keys_path(data: &Path) -> PathBuf {
    data.join("urlx").join("keys.json")
}

pub fn load_keys(data: &Path) -> Keys {
    std::fs::read_to_string(keys_path(data)).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

pub fn save_keys(data: &Path, k: &Keys) -> Result<(), String> {
    let p = keys_path(data);
    let _ = std::fs::create_dir_all(p.parent().unwrap());
    std::fs::write(p, serde_json::to_string_pretty(k).unwrap_or_default()).map_err(|e| e.to_string())
}

// ============================================================================ plan

fn scope_has_includes(eng: &Engine) -> bool {
    eng.settings().scope.iter().any(|p| {
        let t = p.trim();
        !t.is_empty() && !t.starts_with('!') && !t.starts_with('-')
    })
}

fn scope_excluded(eng: &Engine, host: &str) -> bool {
    let ex: Vec<String> = eng.settings().scope.iter().filter_map(|p| p.trim().strip_prefix('!').or_else(|| p.trim().strip_prefix('-')).map(|x| x.trim().to_string())).collect();
    !ex.is_empty() && crate::scope::in_scope(&ex, host)
}

pub fn plan(eng: &Engine, cfg: &UrlxConfig) -> Result<UrlxPlan, String> {
    let seeds = parse_seeds(&cfg.seeds)?;
    if seeds.is_empty() {
        return Err("Enter at least one URL or domain".into());
    }
    if seeds.len() > 500 {
        return Err("At most 500 start URLs per run".into());
    }
    if !cfg.crawl && !cfg.passive {
        return Err("Turn on the crawler, the archives, or both".into());
    }
    if !cfg.exclude.trim().is_empty() {
        Regex::new(cfg.exclude.trim()).map_err(|e| format!("Exclude pattern: {e}"))?;
    }
    let mut domains: Vec<String> = Vec::new();
    for s in &seeds {
        let d = base_domain(&s.t.host);
        if !domains.contains(&d) && d.parse::<std::net::IpAddr>().is_err() {
            domains.push(d);
        }
    }
    let active = cfg.crawl || (cfg.passive && cfg.probe);
    let mut out_of_scope = Vec::new();
    if active {
        for s in &seeds {
            let h = s.t.host.clone();
            if !(scope_has_includes(eng) && eng.in_scope(&h)) && !out_of_scope.contains(&h) {
                out_of_scope.push(h);
            }
        }
    }
    let mut third_parties = Vec::new();
    let mut warnings = Vec::new();
    if cfg.passive {
        for (id, host, _) in SOURCES {
            if cfg.sources.iter().any(|s| s == id) {
                third_parties.push(host.to_string());
            }
        }
        if cfg.sources.is_empty() {
            warnings.push("No archive source selected.".into());
        }
        if domains.is_empty() {
            warnings.push("Archives are searched by domain name — IP addresses are skipped.".into());
        }
        let keys = load_keys(&eng.data_dir);
        if cfg.sources.iter().any(|s| s == "virustotal") && keys.virustotal.is_empty() {
            warnings.push("VirusTotal needs an API key (Source keys) — it will be skipped.".into());
        }
    }
    let headless_ok = crate::browser::chromium_path().is_some();
    if cfg.crawl && cfg.headless && !headless_ok {
        warnings.push("Headless crawling needs Chrome, Edge or Chromium — pages will be read without it.".into());
    }
    Ok(UrlxPlan { seeds: seeds.iter().map(|s| s.to_string()).collect(), domains, out_of_scope, third_parties, warnings, headless_ok })
}

// ============================================================================ the runner

fn dir_of(data: &Path, id: &str) -> PathBuf {
    data.join("urlx").join(id)
}

pub struct Urlx {
    index: Mutex<Vec<UrlxSummary>>,
    runs: Mutex<HashMap<String, Arc<Mutex<UrlxRun>>>>,
    cancels: Mutex<HashMap<String, Arc<AtomicBool>>>,
}

impl Default for Urlx {
    fn default() -> Self {
        Self::new()
    }
}

struct Job {
    u: U,
    id: u64,
    depth: u32,
    /// probe only: status, no extraction
    probe: bool,
}

/// One run's working state.
struct Crawl {
    eng: Arc<Engine>,
    data: Arc<Mutex<UrlxRun>>,
    cfg: UrlxConfig,
    seeds: Vec<U>,
    domains: Vec<String>,
    exclude: Option<Regex>,
    headers: Vec<(String, String)>,
    seen: Mutex<HashSet<String>>,
    variants: Mutex<HashMap<String, u32>>,
    form_seen: Mutex<HashSet<String>>,
    queue: Mutex<VecDeque<Job>>,
    inflight: AtomicU64,
    fetched: AtomicU64,
    budget: AtomicU64,
    next_id: AtomicU64,
    fresh: Mutex<Vec<Found>>,
    fresh_forms: Mutex<Vec<FormInfo>>,
    cancel: Arc<AtomicBool>,
    job: crate::jobs::Handle,
    slot: tokio::sync::Mutex<Instant>,
    dir: PathBuf,
    browser: Mutex<Option<Arc<Browser>>>,
    renders: AtomicU64,
    render_sem: Semaphore,
}

impl Crawl {
    fn in_scope(&self, u: &U) -> bool {
        let h = &u.t.host;
        if scope_excluded(&self.eng, h) {
            return false;
        }
        match self.cfg.scope.as_str() {
            "host" => self.seeds.iter().any(|s| &s.t.host == h),
            "project" => scope_has_includes(&self.eng) && self.eng.in_scope(h),
            _ => self.seeds.iter().any(|s| &s.t.host == h) || self.domains.iter().any(|d| h == d || h.ends_with(&format!(".{d}"))),
        }
    }

    /// Records a URL once; returns its id and whether it should be requested.
    fn add(&self, u: &U, method: &str, source: &str, from: &str, depth: u32, body: &str) -> Option<(u64, bool)> {
        let key = format!("{method} {}", u.to_string());
        if !self.seen.lock().insert(key) {
            return None;
        }
        if self.data.lock().urls.len() >= MAX_URLS {
            return None;
        }
        let in_scope = self.in_scope(u);
        let shape = format!("{}{}", u.authority(), u.path_only());
        let variants = {
            let mut v = self.variants.lock();
            let n = v.entry(shape).or_insert(0);
            *n += 1;
            *n
        };
        let ext = ext_of(u.path_only());
        let passive = matches!(source, "wayback" | "commoncrawl" | "otx" | "urlscan" | "virustotal");
        let mut note = String::new();
        let mut fetch = false;
        if !in_scope {
            note = "out of scope".into();
        } else if method != "GET" {
            note = "seen in the browser (not replayed)".into();
        } else if STATIC_EXT.contains(&ext.as_str()) {
            note = "static file".into();
        } else if is_js_path(u.path_only()) && !self.cfg.js {
            note = "JavaScript (mining is off)".into();
        } else if self.cfg.skip_logout && logout_re().is_match(&u.path) {
            note = "looks like a logout link — not requested".into();
        } else if self.exclude.as_ref().map_or(false, |r| r.is_match(&u.to_string())) {
            note = "matches the exclude pattern".into();
        } else if !u.query().is_empty() && variants > MAX_VARIANTS {
            note = format!("more than {MAX_VARIANTS} variants of this path");
        } else if passive {
            note = if self.cfg.probe { String::new() } else { "archived".into() };
            fetch = self.cfg.probe;
        } else if depth > self.cfg.depth && !is_js_path(u.path_only()) {
            note = "beyond the depth limit".into();
        } else {
            fetch = self.cfg.crawl;
        }
        let mut f = Found {
            url: u.to_string(),
            method: method.into(),
            source: source.into(),
            from: from.into(),
            depth,
            in_scope,
            note,
            params: param_names(u.query()),
            body: body.into(),
            time: crate::engine::now_ms(),
            ..Default::default()
        };
        let id = {
            let mut d = self.data.lock();
            if d.urls.len() >= MAX_URLS {
                return None;
            }
            f.id = self.next_id.fetch_add(1, Ordering::SeqCst);
            d.urls.push(f.clone());
            f.id
        };
        self.fresh.lock().push(f);
        Some((id, fetch))
    }

    fn enqueue(&self, u: U, id: u64, depth: u32, probe: bool) {
        let mut b = self.budget.load(Ordering::SeqCst);
        loop {
            if b == 0 {
                self.update(id, |f| f.note = "page limit reached".into());
                return;
            }
            match self.budget.compare_exchange(b, b - 1, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => break,
                Err(now) => b = now,
            }
        }
        self.queue.lock().push_back(Job { u, id, depth, probe });
    }

    fn discover(&self, u: U, source: &str, from: &str, depth: u32) {
        if let Some((id, fetch)) = self.add(&u, "GET", source, from, depth, "") {
            if fetch {
                self.enqueue(u, id, depth, false);
            }
        }
    }

    fn update(&self, id: u64, f: impl FnOnce(&mut Found)) {
        let mut d = self.data.lock();
        // ids grow with the list: a binary search finds it
        if let Ok(i) = d.urls.binary_search_by_key(&id, |x| x.id) {
            f(&mut d.urls[i]);
            let c = d.urls[i].clone();
            drop(d);
            let mut fr = self.fresh.lock();
            match fr.iter_mut().find(|x| x.id == id) {
                Some(x) => *x = c,
                None => fr.push(c),
            }
        }
    }

    fn add_form(&self, action: &U, method: &str, inputs: Vec<String>, from: &str) {
        let key = format!("{method} {} {}", action.to_string(), inputs.join(","));
        if !self.form_seen.lock().insert(key) || self.data.lock().forms.len() >= MAX_FORMS {
            return;
        }
        let f = FormInfo { id: self.next_id.fetch_add(1, Ordering::SeqCst), action: action.to_string(), method: method.into(), inputs, from: from.into() };
        self.data.lock().forms.push(f.clone());
        self.fresh_forms.lock().push(f);
    }

    async fn pace(&self) {
        if self.cfg.rate == 0 {
            return;
        }
        let gap = Duration::from_micros(1_000_000 / self.cfg.rate.max(1) as u64);
        let wait = {
            let mut slot = self.slot.lock().await;
            let now = Instant::now();
            let at = (*slot).max(now);
            *slot = at + gap;
            at.saturating_duration_since(now)
        };
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }

    fn request_text(&self, u: &U) -> String {
        let mut r = format!("GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {UA}\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.9\r\nAccept-Encoding: gzip, deflate\r\n", u.path, u.authority());
        for (k, v) in &self.headers {
            r.push_str(&format!("{k}: {v}\r\n"));
        }
        r.push_str("\r\n");
        crate::vault::expand(&r)
    }

    async fn fetch(&self, job: Job) {
        self.pace().await;
        crate::throttle::wait(&job.u.t.host).await;
        self.hold().await;
        if self.cancel.load(Ordering::SeqCst) {
            return;
        }
        let raw = self.request_text(&job.u).into_bytes();
        let url = job.u.to_string();
        let entry = if self.cfg.record_history {
            let e = self.eng.add_entry(job.u.t.clone(), raw.clone());
            let name = self.data.lock().summary.name.clone();
            self.eng.update_ref(e, move |x| x.comment = format!("URL extraction · {name}"));
            Some(e)
        } else {
            None
        };
        let timeout = Duration::from_millis(self.cfg.timeout_ms as u64);
        let res = crate::client::send(&job.u.t, &raw, timeout).await;
        self.fetched.fetch_add(1, Ordering::SeqCst);
        let ex = match res {
            Ok(ex) => ex,
            Err(e) => {
                let msg = format!("{e:#}");
                if let Some(r) = entry {
                    let m = msg.clone();
                    self.eng.update_ref(r, move |x| {
                        x.state = EntryState::Error;
                        x.error = Some(m);
                    });
                }
                // a bare domain seed: try plain HTTP when HTTPS doesn't answer
                let src = {
                    let d = self.data.lock();
                    d.urls.binary_search_by_key(&job.id, |x| x.id).ok().map(|i| d.urls[i].source.clone()).unwrap_or_default()
                };
                if src == "seed" && job.u.t.tls && job.u.t.port == 443 {
                    if let Some(u2) = U::parse(&format!("http://{}{}", job.u.t.host, job.u.path)) {
                        if let Some((id, _)) = self.add(&u2, "GET", "seed", "", 0, "") {
                            self.enqueue(u2, id, 0, false);
                        }
                    }
                }
                self.update(job.id, |f| f.note = format!("error: {}", crate::assistant::clip(&msg, 120)));
                return;
            }
        };
        let response = ex.response;
        let status = ex.status;
        let ms = ex.duration.as_millis() as u64;
        if let Some(r) = entry {
            let resp2 = response.clone();
            self.eng.update_ref(r, move |x| {
                x.response = Some(resp2);
                x.status = Some(status);
                x.duration_ms = Some(ms);
                x.state = EntryState::Done;
            });
            self.analyze(&job.u.t, &raw, &response, ms, r.id);
        }
        let _ = std::fs::write(self.dir.join("resp").join(format!("{}.bin", job.id)), &response[..response.len().min(KEEP_RESPONSE)]);
        let bs = http::split_head(&response).min(response.len());
        let head = Head::parse(&response[..bs]);
        let ctype = head.get("content-type").unwrap_or("").split(';').next().unwrap_or("").trim().to_ascii_lowercase();
        let (body, _) = http::decode_body(&head, &response[bs..]);
        let text = String::from_utf8_lossy(&body[..body.len().min(MAX_PARSE)]).into_owned();
        let is_html = ctype.contains("html") || (ctype.is_empty() && text.trim_start().starts_with('<') && text.to_ascii_lowercase().contains("<html"));
        let title = if is_html { title_re().captures(&text).map(|c| unescape_html(c[1].trim()).split_whitespace().collect::<Vec<_>>().join(" ").chars().take(200).collect()).unwrap_or_default() } else { String::new() };
        let entry_id = entry.map(|e| e.id);
        let blen = body.len();
        let ct2 = ctype.clone();
        self.update(job.id, move |f| {
            f.status = status;
            f.ctype = ct2;
            f.length = blen;
            f.title = title;
            f.entry = entry_id;
        });
        if job.probe {
            return;
        }
        let from = url.as_str();
        let next = job.depth + 1;
        for (_, u, src) in extract_headers(&head, &job.u) {
            self.discover(u, src, from, if src == "redirect" { job.depth } else { next });
        }
        let path_l = job.u.path_only().to_ascii_lowercase();
        if path_l.ends_with("/robots.txt") {
            for (_, u, src) in extract_robots(&text, &job.u) {
                self.discover(u, src, from, 1);
            }
        } else if path_l.contains("sitemap") && (ctype.contains("xml") || text.trim_start().starts_with("<?xml") || text.contains("<urlset") || text.contains("<sitemapindex")) {
            for (_, u, _) in extract_sitemap(&text, &job.u) {
                let sm = u.path_only().to_ascii_lowercase().ends_with(".xml");
                self.discover(u, "sitemap", from, if sm { job.depth } else { 1 });
            }
        } else if is_html {
            let ex = extract_html(&text, &job.u, self.cfg.js);
            for (_, u, src) in ex.links {
                self.discover(u, src, from, next);
            }
            for (action, method, inputs) in ex.forms {
                self.add_form(&action, &method, inputs.clone(), from);
                // a GET form is a URL with its parameters
                if method == "GET" && !inputs.is_empty() {
                    let q = inputs.iter().map(|i| format!("{i}=")).collect::<Vec<_>>().join("&");
                    let sep = if action.path.contains('?') { "&" } else { "?" };
                    if let Some(u) = U::parse(&format!("{}{sep}{q}", action.to_string())) {
                        self.discover(u, "form", from, next);
                    }
                } else if method == "POST" {
                    let _ = self.add(&action, "POST", "form", from, next, &inputs.iter().map(|i| format!("{i}=")).collect::<Vec<_>>().join("&"));
                }
            }
            if self.cfg.headless && status < 400 {
                self.render(&job.u, from, next).await;
            }
        } else if self.cfg.js && (ctype.contains("javascript") || ctype.contains("ecmascript") || is_js_path(job.u.path_only())) {
            let mut found = Vec::new();
            mine_js(&text, &job.u, &mut found);
            for (_, u) in found {
                self.discover(u, "js", from, next);
            }
        } else if ctype.contains("json") {
            for m in abs_url_re().find_iter(&unescape_html(&text)).take(2000) {
                if let Some(u) = U::parse(m.as_str()) {
                    self.discover(u, "json", from, next);
                }
            }
        }
    }

    /// Passive checks, JS recon and the other observers, as for proxied traffic.
    fn analyze(&self, t: &Target, rq: &[u8], rs: &[u8], ms: u64, id: u64) {
        let s = self.eng.settings();
        let scoped = !s.checks_in_scope_only || self.eng.in_scope(&t.host);
        if s.passive_checks && scoped {
            let (eng2, t, rq, rs) = (self.eng.clone(), t.clone(), rq.to_vec(), rs.to_vec());
            tauri::async_runtime::spawn_blocking(move || eng2.checks.passive(&eng2.app, &t, &rq, &rs, ms, id));
        }
        if s.js_recon && scoped {
            let (eng2, t, rq, rs) = (self.eng.clone(), t.clone(), rq.to_vec(), rs.to_vec());
            tauri::async_runtime::spawn_blocking(move || eng2.js_recon.analyze(&eng2, &t, &rq, &rs));
        }
    }

    async fn render(&self, u: &U, from_page: &str, next: u32) {
        if self.renders.load(Ordering::SeqCst) as usize >= MAX_RENDERS {
            return;
        }
        let Ok(_permit) = self.render_sem.acquire().await else { return };
        self.hold().await;
        if self.cancel.load(Ordering::SeqCst) {
            return;
        }
        let browser = self.browser.lock().clone();
        let Some(b) = browser else { return };
        self.renders.fetch_add(1, Ordering::SeqCst);
        let Ok(r) = b.render(&u.to_string(), &self.headers, Duration::from_secs(15)).await else { return };
        let _ = from_page;
        let page = u.to_string();
        for (url, method, kind, body) in r.requests {
            let Some(x) = U::parse(&url) else { continue };
            let src = match kind.as_str() {
                "XHR" | "Fetch" | "EventSource" | "WebSocket" => "xhr",
                "Document" => "dom",
                _ => "dom",
            };
            if method == "GET" {
                // what the browser already requested is only recorded (and followed if it's a page)
                if let Some((id, fetch)) = self.add(&x, "GET", src, &page, next, "") {
                    if fetch && src == "dom" && x != *u {
                        self.enqueue(x, id, next, false);
                    } else if fetch {
                        // not sent twice: the page's own call is in History (the browser goes through Belchy)
                        self.update(id, |f| f.note = "requested by the page in the headless browser — see History".into());
                    }
                }
            } else {
                let _ = self.add(&x, &method, src, &page, next, &body);
            }
        }
        for l in r.links {
            if let Some(x) = u.join(&l) {
                self.discover(x, "dom", &page, next);
            }
        }
        // scripts and links the page built at run time
        let ex = extract_html(&r.html, u, self.cfg.js);
        for (_, x, _) in ex.links {
            self.discover(x, "dom", &page, next);
        }
        for (action, method, inputs) in ex.forms {
            self.add_form(&action, &method, inputs, &page);
        }
    }

    /// Waits while the run is paused (Jobs list).
    async fn hold(&self) {
        self.job.gate(|| self.cancel.load(Ordering::SeqCst)).await;
    }

    async fn worker(self: Arc<Self>) {
        loop {
            self.hold().await;
            if self.cancel.load(Ordering::SeqCst) {
                return;
            }
            self.inflight.fetch_add(1, Ordering::SeqCst);
            let job = self.queue.lock().pop_front();
            match job {
                Some(j) => {
                    self.fetch(j).await;
                    self.inflight.fetch_sub(1, Ordering::SeqCst);
                }
                None => {
                    let left = self.inflight.fetch_sub(1, Ordering::SeqCst) - 1;
                    if left == 0 && self.queue.lock().is_empty() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(60)).await;
                }
            }
        }
    }

    async fn run_workers(self: &Arc<Self>) {
        let n = self.cfg.concurrency.clamp(1, 64);
        let hs: Vec<_> = (0..n).map(|_| tokio::spawn(self.clone().worker())).collect();
        for h in hs {
            let _ = h.await;
        }
    }

    fn set_source(&self, name: &str, f: impl FnOnce(&mut SourceStat)) {
        let mut d = self.data.lock();
        if let Some(s) = d.summary.sources.iter_mut().find(|s| s.name == name) {
            f(s);
        }
    }

    async fn passive(self: &Arc<Self>) {
        let keys = load_keys(&self.eng.data_dir);
        let limit = self.cfg.passive_limit.clamp(100, 200_000) as usize;
        let mut hs = Vec::new();
        for src in self.cfg.sources.clone() {
            let me = self.clone();
            let keys = keys.clone();
            hs.push(tokio::spawn(async move {
                me.set_source(&src, |s| s.state = "running".into());
                let mut total = 0usize;
                let mut errors: Vec<String> = Vec::new();
                for d in me.domains.clone() {
                    me.hold().await;
                    if me.cancel.load(Ordering::SeqCst) {
                        break;
                    }
                    match source_urls(&src, &d, me.cfg.subdomains, limit, &keys, &me.cancel).await {
                        Ok(list) => {
                            for raw in list {
                                if let Some(u) = U::parse(&raw) {
                                    if me.add(&u, "GET", &src, &format!("{src}: {d}"), 0, "").is_some() {
                                        total += 1;
                                    }
                                }
                            }
                        }
                        Err(e) => errors.push(if me.domains.len() > 1 { format!("{d}: {e}") } else { e }),
                    }
                    me.set_source(&src, |s| s.count = total);
                }
                let skipped = total == 0 && errors.iter().all(|e| e.contains("needs an API key") || e.contains("unreachable"));
                me.set_source(&src, |s| {
                    s.count = total;
                    s.error = errors.join("; ");
                    s.state = if skipped { "skipped".into() } else if !errors.is_empty() && total == 0 { "error".into() } else { "done".into() };
                });
            }));
        }
        for h in hs {
            let _ = h.await;
        }
    }

    /// Requests the in-scope archived URLs once per shape (status, type, title — no crawling).
    fn queue_probes(&self) {
        let list: Vec<(u64, String)> = {
            let d = self.data.lock();
            d.urls.iter().filter(|f| f.status == 0 && f.note.is_empty() && matches!(f.source.as_str(), "wayback" | "commoncrawl" | "otx" | "urlscan" | "virustotal")).map(|f| (f.id, f.url.clone())).collect()
        };
        let mut shapes: HashSet<String> = HashSet::new();
        let mut skipped: Vec<u64> = Vec::new();
        for (id, url) in list {
            let Some(u) = U::parse(&url) else { continue };
            let mut names = param_names(u.query());
            names.sort();
            let shape = format!("{}{}?{}", u.authority(), shape_path(u.path_only()), names.join("&"));
            if shapes.insert(shape) && self.budget.load(Ordering::SeqCst) > 0 {
                self.enqueue(u, id, 0, true);
            } else {
                skipped.push(id);
            }
        }
        for id in skipped {
            self.update(id, |f| f.note = "archived (a similar URL was checked)".into());
        }
    }

    fn flush(&self, run: &str) {
        let urls = std::mem::take(&mut *self.fresh.lock());
        let forms = std::mem::take(&mut *self.fresh_forms.lock());
        if !urls.is_empty() || !forms.is_empty() {
            let _ = self.eng.app.emit("urlx:urls", json!({ "run": run, "urls": urls, "forms": forms }));
        }
    }

    fn refresh_summary(&self) -> UrlxSummary {
        let mut d = self.data.lock();
        d.summary.urls = d.urls.len();
        d.summary.forms = d.forms.len();
        d.summary.fetched = self.fetched.load(Ordering::SeqCst) as usize;
        d.summary.queued = self.queue.lock().len() + self.inflight.load(Ordering::SeqCst) as usize;
        d.summary.rendered = self.renders.load(Ordering::SeqCst) as usize;
        d.summary.clone()
    }
}

/// `/item/123/edit` → `/item/{n}/edit` (numbers, UUIDs and long hex ids collapse).
fn shape_path(p: &str) -> String {
    p.split('/')
        .map(|s| {
            if !s.is_empty() && (s.chars().all(|c| c.is_ascii_digit()) || (s.len() >= 16 && s.chars().all(|c| c.is_ascii_hexdigit() || c == '-'))) {
                "{n}"
            } else {
                s
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

impl Urlx {
    pub fn new() -> Self {
        Self { index: Mutex::new(Vec::new()), runs: Mutex::new(HashMap::new()), cancels: Mutex::new(HashMap::new()) }
    }

    pub fn load(&self, json: Option<&String>) {
        for (_, c) in self.cancels.lock().drain() {
            c.store(true, Ordering::SeqCst);
        }
        let mut idx: Vec<UrlxSummary> = json.and_then(|s| serde_json::from_str(s).ok()).unwrap_or_default();
        for r in idx.iter_mut().filter(|r| r.state == "running") {
            r.state = "stopped".into();
        }
        *self.index.lock() = idx;
        self.runs.lock().clear();
    }

    pub fn index_json(&self) -> String {
        serde_json::to_string(&*self.index.lock()).unwrap_or_default()
    }

    pub fn list(&self) -> Vec<UrlxSummary> {
        let mut v = self.index.lock().clone();
        v.reverse();
        v
    }

    fn data(&self, eng: &Engine, id: &str) -> Option<Arc<Mutex<UrlxRun>>> {
        if let Some(r) = self.runs.lock().get(id) {
            return Some(r.clone());
        }
        let txt = std::fs::read_to_string(dir_of(&eng.data_dir, id).join("run.json")).ok()?;
        let mut d: UrlxRun = serde_json::from_str(&txt).ok()?;
        if let Some(s) = self.index.lock().iter().find(|s| s.id == id) {
            d.summary.state = s.state.clone();
        }
        let a = Arc::new(Mutex::new(d));
        self.runs.lock().insert(id.to_string(), a.clone());
        Some(a)
    }

    pub fn run(&self, eng: &Engine, id: &str) -> Option<UrlxRun> {
        self.data(eng, id).map(|d| d.lock().clone())
    }

    pub fn response(&self, eng: &Engine, id: &str, item: u64) -> Option<Vec<u8>> {
        std::fs::read(dir_of(&eng.data_dir, id).join("resp").join(format!("{item}.bin"))).ok()
    }

    pub fn stop(&self, id: &str) {
        if let Some(c) = self.cancels.lock().get(id) {
            c.store(true, Ordering::SeqCst);
        }
    }

    pub fn delete(&self, eng: &Engine, id: &str) {
        self.stop(id);
        self.runs.lock().remove(id);
        self.index.lock().retain(|s| s.id != id);
        eng.kv_set("urlx.runs".into(), self.index_json());
        let d = dir_of(&eng.data_dir, id);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(800));
            let _ = std::fs::remove_dir_all(d);
        });
    }

    fn save(&self, eng: &Engine, data: &Arc<Mutex<UrlxRun>>) {
        let (id, json, summary) = {
            let d = data.lock();
            (d.summary.id.clone(), serde_json::to_string(&*d).unwrap_or_default(), d.summary.clone())
        };
        let dir = dir_of(&eng.data_dir, &id);
        let _ = std::fs::create_dir_all(&dir);
        let tmp = dir.join("run.json.tmp");
        if std::fs::write(&tmp, json).is_ok() {
            let _ = std::fs::rename(&tmp, dir.join("run.json"));
        }
        {
            let mut idx = self.index.lock();
            match idx.iter_mut().find(|s| s.id == id) {
                Some(s) => *s = summary,
                None => idx.push(summary),
            }
        }
        eng.kv_set("urlx.runs".into(), self.index_json());
    }

    pub fn start(self: &Arc<Self>, eng: &Arc<Engine>, mut cfg: UrlxConfig) -> Result<String, String> {
        let p = plan(eng, &cfg)?;
        if !p.out_of_scope.is_empty() && !cfg.authorized {
            return Err(format!("These hosts are not in the project scope: {}. Confirm that you are authorized to test them.", p.out_of_scope.join(", ")));
        }
        if self.cancels.lock().len() >= 3 {
            return Err("Three extractions are already running — wait for one to finish.".into());
        }
        cfg.depth = cfg.depth.clamp(1, 10);
        cfg.max_pages = cfg.max_pages.clamp(10, 50_000);
        cfg.concurrency = cfg.concurrency.clamp(1, 64);
        cfg.rate = cfg.rate.min(1000);
        cfg.timeout_ms = cfg.timeout_ms.clamp(2000, 60_000);
        let seeds = parse_seeds(&cfg.seeds)?;
        let id = format!("{}-{:04x}", crate::engine::now_ms(), crate::engine::now_ms() as u16 ^ 0x5a5a);
        let name = if cfg.name.trim().is_empty() { p.seeds.iter().take(2).map(|s| s.trim_end_matches('/').trim_start_matches("https://").trim_start_matches("http://").to_string()).collect::<Vec<_>>().join(", ") } else { cfg.name.trim().to_string() };
        let sources = if cfg.passive {
            cfg.sources
                .iter()
                .filter(|s| SOURCES.iter().any(|(id, _, _)| id == s))
                .map(|s| match p.domains.is_empty() {
                    true => SourceStat { name: s.clone(), state: "skipped".into(), error: "the archives are searched by domain name — only IP addresses were given".into(), ..Default::default() },
                    false => SourceStat { name: s.clone(), state: "waiting".into(), ..Default::default() },
                })
                .collect()
        } else {
            Vec::new()
        };
        let summary = UrlxSummary { id: id.clone(), name, started: crate::engine::now_ms(), state: "running".into(), phase: "starting".into(), seeds: cfg.seeds.clone(), sources, ..Default::default() };
        let data = Arc::new(Mutex::new(UrlxRun { summary, config: cfg.clone(), urls: Vec::new(), forms: Vec::new() }));
        self.runs.lock().insert(id.clone(), data.clone());
        let cancel = Arc::new(AtomicBool::new(false));
        self.cancels.lock().insert(id.clone(), cancel.clone());
        self.save(eng, &data);
        let _ = eng.app.emit("urlx:progress", &data.lock().summary);
        let headers: Vec<(String, String)> = cfg
            .headers
            .lines()
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
            .filter(|(k, _)| !k.is_empty() && !k.eq_ignore_ascii_case("host") && !k.eq_ignore_ascii_case("content-length"))
            .collect();
        let dir = dir_of(&eng.data_dir, &id);
        let _ = std::fs::create_dir_all(dir.join("resp"));
        let job = {
            let s = data.lock().summary.clone();
            crate::jobs::begin(crate::jobs::Start { kind: "urlx", id: s.id, title: "URL extraction".into(), target: s.name, view: "scanning", unit: "pages", ..Default::default() })
        };
        let crawl = Arc::new(Crawl {
            eng: eng.clone(),
            data: data.clone(),
            exclude: if cfg.exclude.trim().is_empty() { None } else { Regex::new(cfg.exclude.trim()).ok() },
            domains: p.domains.clone(),
            seeds,
            headers,
            seen: Mutex::new(HashSet::new()),
            variants: Mutex::new(HashMap::new()),
            form_seen: Mutex::new(HashSet::new()),
            queue: Mutex::new(VecDeque::new()),
            inflight: AtomicU64::new(0),
            fetched: AtomicU64::new(0),
            budget: AtomicU64::new(cfg.max_pages as u64),
            next_id: AtomicU64::new(1),
            fresh: Mutex::new(Vec::new()),
            fresh_forms: Mutex::new(Vec::new()),
            cancel: cancel.clone(),
            job: job.handle(),
            slot: tokio::sync::Mutex::new(Instant::now()),
            dir,
            browser: Mutex::new(None),
            renders: AtomicU64::new(0),
            render_sem: Semaphore::new(3),
            cfg,
        });
        let me = self.clone();
        let eng = eng.clone();
        tauri::async_runtime::spawn(async move {
            let err = me.go(&eng, &crawl).await.err();
            let id = crawl.data.lock().summary.id.clone();
            crawl.flush(&id);
            let browser = crawl.browser.lock().take();
            if let Some(b) = browser {
                b.close().await;
            }
            me.cancels.lock().remove(&id);
            crawl.refresh_summary();
            {
                let mut d = crawl.data.lock();
                d.summary.ended = crate::engine::now_ms();
                d.summary.queued = 0;
                d.summary.phase = String::new();
                for s in d.summary.sources.iter_mut().filter(|s| s.state == "waiting" || s.state == "running") {
                    s.state = "stopped".into();
                }
                d.summary.state = if let Some(e) = &err {
                    d.summary.error = Some(e.clone());
                    "error".into()
                } else if cancel.load(Ordering::SeqCst) {
                    "stopped".into()
                } else {
                    "done".into()
                };
            }
            me.save(&eng, &crawl.data);
            job.end(cancel.load(Ordering::SeqCst), err.clone());
            let _ = eng.app.emit("urlx:progress", &crawl.data.lock().summary);
        });
        Ok(id)
    }

    async fn go(&self, eng: &Arc<Engine>, c: &Arc<Crawl>) -> Result<(), String> {
        let id = c.data.lock().summary.id.clone();
        // progress ticker: new URLs every 300 ms, the summary every 600 ms, a save every 6 s
        let ticker = {
            let c = c.clone();
            let eng = eng.clone();
            let id = id.clone();
            tokio::spawn(async move {
                let mut n = 0u32;
                loop {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    c.flush(&id);
                    n += 1;
                    if n % 2 == 0 {
                        let s = c.refresh_summary();
                        c.job.progress(s.fetched, s.fetched + s.queued);
                        c.job.found(s.urls);
                        c.job.label(&s.phase);
                        let _ = eng.app.emit("urlx:progress", &s);
                    }
                    if n % 20 == 0 {
                        eng.urlx.save(&eng, &c.data);
                    }
                }
            })
        };
        let passive = if c.cfg.passive && !c.cfg.sources.is_empty() && !c.domains.is_empty() {
            let c2 = c.clone();
            Some(tokio::spawn(async move { c2.passive().await }))
        } else {
            None
        };
        if c.cfg.crawl {
            c.data.lock().summary.phase = "crawling".into();
            if c.cfg.headless {
                let s = eng.settings();
                let st = eng.status();
                let host = if s.listen_host == "0.0.0.0" || s.listen_host == "::" { "127.0.0.1".to_string() } else { s.listen_host.clone() };
                let proxy = st.listening.then(|| format!("http://{host}:{}", s.listen_port));
                match Browser::launch(c.dir.join("hl-profile"), proxy).await {
                    Ok(b) => *c.browser.lock() = Some(b),
                    Err(e) => c.data.lock().summary.error = Some(format!("Headless browser: {e} — pages were read without it")),
                }
            }
            let seeds = c.seeds.clone();
            for s in &seeds {
                c.discover(s.clone(), "seed", "", 0);
                if c.cfg.known_files {
                    let origin = s.join("/").unwrap_or_else(|| s.clone());
                    for p in ["/robots.txt", "/sitemap.xml", "/sitemap_index.xml"] {
                        if let Some(u) = origin.join(p) {
                            c.discover(u, if p == "/robots.txt" { "robots" } else { "sitemap" }, "", 1);
                        }
                    }
                }
            }
            c.run_workers().await;
        }
        if let Some(p) = passive {
            c.data.lock().summary.phase = "archives".into();
            let _ = p.await;
        }
        if c.cfg.passive && c.cfg.probe && !c.cancel.load(Ordering::SeqCst) {
            c.data.lock().summary.phase = "checking archived URLs".into();
            c.queue_probes();
            c.run_workers().await;
        }
        ticker.abort();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(s: &str) -> U {
        U::parse(s).unwrap()
    }

    #[test]
    fn urls_resolve() {
        let b = u("https://app.test/a/b/page.php?x=1#frag");
        assert_eq!(b.to_string(), "https://app.test/a/b/page.php?x=1");
        assert_eq!(b.join("../c/d").unwrap().to_string(), "https://app.test/a/c/d");
        assert_eq!(b.join("next.php?y=2").unwrap().to_string(), "https://app.test/a/b/next.php?y=2");
        assert_eq!(b.join("/root").unwrap().to_string(), "https://app.test/root");
        assert_eq!(b.join("//cdn.test/x.js").unwrap().to_string(), "https://cdn.test/x.js");
        assert_eq!(b.join("?q=1").unwrap().to_string(), "https://app.test/a/b/page.php?q=1");
        assert_eq!(b.join("http://other.test:8080/z").unwrap().to_string(), "http://other.test:8080/z");
        assert_eq!(b.join("/a?x=1&amp;y=2").unwrap().to_string(), "https://app.test/a?x=1&y=2");
        for bad in ["javascript:void(0)", "mailto:a@b", "tel:123", "data:text/html,x", "#top", ""] {
            assert!(b.join(bad).is_none(), "{bad}");
        }
        assert_eq!(u("https://APP.test:443/").to_string(), "https://app.test/");
        assert_eq!(param_names("a=1&b=&a=2&c"), vec!["a", "b", "c"]);
        assert_eq!(shape_path("/item/123/x/0b8e8d7c-3d55-4a1c-9e1f-6f5d1e7c9a01"), "/item/{n}/x/{n}");
        let seeds = parse_seeds("example.com\nhttps://app.example.com/start\n# c").unwrap();
        assert_eq!(seeds[0].to_string(), "https://example.com/");
        assert_eq!(base_domain("www.example.com"), "example.com");
    }

    #[test]
    fn html_extraction() {
        let page = u("https://app.test/shop/index.html");
        let html = r#"<html><head><title> Shop &amp; Co </title><base href="/shop/">
            <meta http-equiv="refresh" content="5; url=/moved">
            <link rel="stylesheet" href="/s.css"><script src="/static/app.js"></script></head>
            <body><a href="cart.php?id=3">c</a><a href='https://app.test/acct/'>a</a><a href=javascript:void(0)>x</a>
            <form action="/login" method="post"><input name="user"><input type=password name="pass"><button name="go">Go</button></form>
            <form><input name="q"></form>
            <!-- old: https://legacy.app.test/admin/ -->
            <script>fetch('/api/v2/orders?status=open'); const u = "api/users/me"; var t = "text/html"; var d = "MM/DD/YYYY";</script></body></html>"#;
        let ex = extract_html(html, &page, true);
        assert_eq!(ex.title, "Shop & Co");
        let urls: Vec<String> = ex.links.iter().map(|(_, u, _)| u.to_string()).collect();
        for want in ["https://app.test/shop/cart.php?id=3", "https://app.test/acct/", "https://app.test/static/app.js", "https://app.test/moved", "https://app.test/api/v2/orders?status=open", "https://app.test/api/users/me", "https://legacy.app.test/admin/"] {
            assert!(urls.contains(&want.to_string()), "missing {want} in {urls:?}");
        }
        assert!(!urls.iter().any(|x| x.contains("text/html") || x.contains("MM/DD")), "{urls:?}");
        assert_eq!(ex.forms.len(), 2);
        assert_eq!(ex.forms[0].0.to_string(), "https://app.test/login");
        assert_eq!(ex.forms[0].1, "POST");
        assert_eq!(ex.forms[0].2, vec!["user", "pass", "go"]);
        assert_eq!(ex.forms[1].0.to_string(), page.to_string());
    }

    #[test]
    fn js_robots_sitemap() {
        let base = u("https://app.test/static/js/main.js");
        let mut out = Vec::new();
        mine_js(r#"const A="https://api.app.test/v1/";axios.get(`/graphql`);x.open("POST","/rest/items/"+id);load("../views/a.html");y="./partials/b.json?x=1";
            //# sourceMappingURL=main.js.map"#, &base, &mut out);
        let got: Vec<String> = out.iter().map(|(_, u)| u.to_string()).collect();
        for want in ["https://api.app.test/v1/", "https://app.test/graphql", "https://app.test/rest/items/", "https://app.test/static/views/a.html", "https://app.test/static/js/partials/b.json?x=1", "https://app.test/static/js/main.js.map"] {
            assert!(got.contains(&want.to_string()), "missing {want} in {got:?}");
        }
        let r = extract_robots("User-agent: *\nDisallow: /admin/\nDisallow: /*.php$\nAllow: /public\nSitemap: https://app.test/sm.xml\n", &u("https://app.test/robots.txt"));
        let rs: Vec<String> = r.iter().map(|(_, u, s)| format!("{s} {}", u.to_string())).collect();
        assert_eq!(rs, vec!["robots https://app.test/admin/", "robots https://app.test/public", "sitemap https://app.test/sm.xml"]);
        let sm = extract_sitemap("<urlset><url><loc> https://app.test/a </loc></url><url><loc><![CDATA[https://app.test/b?x=1]]></loc></url></urlset>", &u("https://app.test/sm.xml"));
        assert_eq!(sm.iter().map(|(_, u, _)| u.to_string()).collect::<Vec<_>>(), vec!["https://app.test/a", "https://app.test/b?x=1"]);
        let head = Head::parse(b"HTTP/1.1 302 Found\r\nLocation: /next\r\nLink: </style.css>; rel=preload, <https://app.test/api/>; rel=\"api\"\r\n\r\n");
        let hs: Vec<String> = extract_headers(&head, &u("https://app.test/x")).iter().map(|(_, u, s)| format!("{s} {}", u.to_string())).collect();
        assert_eq!(hs, vec!["redirect https://app.test/next", "header https://app.test/style.css", "header https://app.test/api/"]);
        assert!(logout_re().is_match("/account/logout") && logout_re().is_match("/signout?x") && !logout_re().is_match("/login"));
    }
}
