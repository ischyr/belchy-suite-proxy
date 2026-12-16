//! Parameter inventory: every input seen across the captured traffic — query, form body, JSON
//! (flattened, `user.address.city`, `items[].id`), multipart fields, cookies, ID-like path
//! segments, custom request headers — plus JSON keys that only ever appear in RESPONSES
//! (mass-assignment / hidden-parameter candidates). For each: inferred value types, sample
//! values, the endpoints using it, whether a value is reflected in the response, and heuristic
//! "interesting" flags (IDOR, redirect/SSRF, file, debug, privilege, secret, pricing, injection).
//!
//! Derived on demand from History (nothing is stored), on a blocking thread.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::OnceLock;

use regex::Regex;
use serde::Serialize;
use serde_json::Value;

use crate::engine::Engine;
use crate::http::{self, Head, Target};

const MAX_ENTRIES: usize = 60_000;
const MAX_SAMPLES: usize = 8;
const MAX_DISTINCT: usize = 500;
const MAX_ENDPOINTS: usize = 40;
const MAX_JSON_BODY: usize = 2 * 1024 * 1024;

#[derive(Serialize, Clone)]
pub struct ParamEndpoint {
    pub method: String,
    pub origin: String,
    pub path: String,
    /// latest history id that used the parameter here
    pub id: u64,
    pub status: Option<u16>,
    pub count: u32,
}

#[derive(Serialize, Clone)]
pub struct ParamInfo {
    pub name: String,
    /// query | body | json | multipart | cookie | path | header | response
    pub location: String,
    pub types: Vec<String>,
    pub samples: Vec<String>,
    pub distinct: usize,
    pub count: u32,
    pub endpoints: Vec<ParamEndpoint>,
    pub endpoint_count: usize,
    pub hosts: Vec<String>,
    pub flags: Vec<String>,
    pub reflected: bool,
    pub last_id: u64,
}

#[derive(Serialize)]
pub struct Inventory {
    pub params: Vec<ParamInfo>,
    pub entries: usize,
    pub truncated: bool,
}

#[derive(Default)]
struct Acc {
    types: BTreeMap<&'static str, u32>,
    samples: Vec<String>,
    distinct: HashSet<String>,
    count: u32,
    endpoints: HashMap<String, ParamEndpoint>,
    hosts: BTreeSet<String>,
    reflected: bool,
    last_id: u64,
}

struct Seen {
    location: &'static str,
    name: String,
    value: String,
}

fn seen(location: &'static str, name: impl Into<String>, value: impl Into<String>) -> Seen {
    Seen { location, name: name.into(), value: value.into() }
}

// ---------------------------------------------------------------------------- decoding helpers

pub fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                let hex = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok());
                match hex {
                    Some(v) => {
                        out.push(v);
                        i += 2;
                    }
                    None => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn pairs(s: &str) -> impl Iterator<Item = (String, String)> + '_ {
    s.split('&').filter(|p| !p.is_empty()).map(|p| {
        let (k, v) = p.split_once('=').unwrap_or((p, ""));
        (pct_decode(k), pct_decode(v))
    })
}

/// Flattens JSON into (path, scalar text) leaves: `a.b`, `items[].id`.
fn flatten(v: &Value, prefix: &str, out: &mut Vec<(String, String)>, depth: usize) {
    if depth > 12 || out.len() > 2000 {
        return;
    }
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                let p = if prefix.is_empty() { k.clone() } else { format!("{prefix}.{k}") };
                flatten(x, &p, out, depth + 1);
            }
        }
        Value::Array(a) => {
            let p = format!("{prefix}[]");
            if a.is_empty() && !prefix.is_empty() {
                out.push((p.clone(), String::new()));
            }
            for x in a.iter().take(20) {
                flatten(x, &p, out, depth + 1);
            }
        }
        Value::String(s) => out.push((prefix.to_string(), s.clone())),
        Value::Null => out.push((prefix.to_string(), "null".into())),
        other => out.push((prefix.to_string(), other.to_string())),
    }
}

fn re(cell: &'static OnceLock<Regex>, pat: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pat).expect("param regex"))
}

/// Best-guess type of one value.
pub fn infer(v: &str) -> &'static str {
    static UUID: OnceLock<Regex> = OnceLock::new();
    static EMAIL: OnceLock<Regex> = OnceLock::new();
    static JWT: OnceLock<Regex> = OnceLock::new();
    static B64: OnceLock<Regex> = OnceLock::new();
    static DATE: OnceLock<Regex> = OnceLock::new();
    let t = v.trim();
    if t.is_empty() {
        return "empty";
    }
    let lower = t.to_ascii_lowercase();
    if matches!(lower.as_str(), "true" | "false" | "yes" | "no" | "on" | "off") {
        return "bool";
    }
    if lower == "null" {
        return "null";
    }
    if let Some(digits) = t.strip_prefix('-').or(Some(t)) {
        if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
            return if (digits.len() == 10 && digits.starts_with('1')) || (digits.len() == 13 && digits.starts_with('1')) { "timestamp" } else { "int" };
        }
        if digits.bytes().filter(|&b| b == b'.').count() == 1 && digits.bytes().all(|b| b.is_ascii_digit() || b == b'.') && digits.len() > 1 {
            return "float";
        }
    }
    if re(&UUID, r"^(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$").is_match(t) {
        return "uuid";
    }
    if re(&JWT, r"^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$").is_match(t) {
        return "jwt";
    }
    if re(&EMAIL, r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$").is_match(t) {
        return "email";
    }
    if lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("//") {
        return "url";
    }
    if t.starts_with('{') || t.starts_with('[') {
        return "json";
    }
    if t.contains('<') && t.contains('>') {
        return "markup";
    }
    if re(&DATE, r"^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2})?.*)?$").is_match(t) {
        return "date";
    }
    if (t.starts_with('/') || t.contains("../") || t.contains("..\\") || t.contains('\\')) && !t.contains(' ') {
        return "path";
    }
    if t.len() >= 16 && t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return "hex";
    }
    if t.len() >= 16 && t.len() % 4 == 0 && re(&B64, r"^[A-Za-z0-9+/_-]+={0,2}$").is_match(t) && t.bytes().any(|b| b.is_ascii_digit()) && t.bytes().any(|b| b.is_ascii_uppercase()) {
        return "base64";
    }
    if t.contains('.') && !t.contains(' ') && t.rsplit('.').next().map_or(false, |e| (2..=4).contains(&e.len()) && e.bytes().all(|b| b.is_ascii_alphanumeric())) && t.contains('/') {
        return "path";
    }
    "string"
}

/// Heuristic flags from the parameter name, its value types and whether it's reflected.
pub fn flags_for(name: &str, location: &str, types: &[String], reflected: bool) -> Vec<String> {
    static IDOR: OnceLock<Regex> = OnceLock::new();
    let leaf = name.rsplit(['.', '/']).next().unwrap_or(name).trim_end_matches("[]");
    let n = leaf.to_ascii_lowercase().replace(['-', '_'], "");
    let has = |t: &str| types.iter().any(|x| x == t);
    let any = |list: &[&str]| list.iter().any(|w| n == *w || n.contains(w));
    let exact = |list: &[&str]| list.iter().any(|w| n == *w);
    let mut f = Vec::new();
    // id-shaped names always count; entity names (user, order…) only when their values are ids
    let entity = re(&IDOR, r"(?i)^(user|account|acct|customer|client|order|invoice|doc|document|profile|member|owner|tenant|org|organization|team|project|ticket|message|report|record|file|item|product|cart|address|payment|transaction|booking|reservation|group|post|comment)s?$");
    let id_like = matches!(n.as_str(), "id" | "uid" | "guid" | "uuid" | "oid" | "pk")
        || (leaf.len() > 2 && (leaf.ends_with("Id") || leaf.ends_with("ID") || leaf.to_ascii_lowercase().ends_with("_id") || leaf.to_ascii_lowercase().ends_with("-id")))
        || n.strip_suffix("id").map_or(false, |p| entity.is_match(p));
    let numeric = has("int") || has("uuid") || has("hex");
    if id_like || (numeric && (entity.is_match(&n) || location == "path")) {
        f.push("idor");
    }
    if exact(&["redirect", "redirecturi", "redirecturl", "return", "returnurl", "returnto", "next", "continue", "dest", "destination", "goto", "back", "rurl", "forward", "success", "successurl", "callbackurl", "redir"]) {
        f.push("redirect");
    }
    if has("url") || any(&["url", "uri", "webhook", "endpoint", "proxy", "feed", "host", "domain", "callback", "fetch", "remote"]) {
        f.push("ssrf");
    }
    if has("path") || any(&["file", "path", "dir", "folder", "template", "include", "download", "attachment", "filename", "document", "image", "img", "load", "lang", "locale"]) || exact(&["page", "view", "doc"]) {
        f.push("file");
    }
    if any(&["debug", "test", "dev", "beta", "preview", "internal", "verbose", "trace", "showerror", "feature", "flag", "env", "mode", "admin"]) {
        f.push("debug");
    }
    if any(&["role", "admin", "privilege", "permission", "perm", "group", "access", "level", "isstaff", "superuser", "verified", "approved", "plan", "tier", "status"]) {
        f.push("privilege");
    }
    if has("jwt") || exact(&["pass", "pin", "pw"]) || any(&["token", "session", "secret", "password", "passwd", "pwd", "passcode", "apikey", "otp", "csrf", "xsrf", "nonce", "auth", "signature", "sig", "hash", "key"]) || location == "cookie" && n.len() > 3 && any(&["sess", "sid", "auth", "token"]) {
        f.push("secret");
    }
    if any(&["price", "amount", "total", "qty", "quantity", "discount", "coupon", "voucher", "balance", "cost", "credit", "points", "fee", "currency", "refund"]) {
        f.push("pricing");
    }
    if exact(&["q", "s", "query", "search", "filter", "sort", "order", "orderby", "sortby", "where", "sql", "cmd", "exec", "command", "expr", "eval", "ip", "ping", "format", "fields", "columns", "select", "keyword", "term"]) {
        f.push("injection");
    }
    if reflected {
        f.push("reflected");
    }
    if location == "response" {
        f.push("response-only");
    }
    let mut out: Vec<String> = f.into_iter().map(String::from).collect();
    out.dedup();
    out
}

// ---------------------------------------------------------------------------- extraction

const STD_HEADERS: &[&str] = &[
    "host", "user-agent", "accept", "accept-language", "accept-encoding", "connection", "content-type", "content-length", "cookie", "origin", "referer",
    "cache-control", "pragma", "upgrade-insecure-requests", "te", "priority", "dnt", "keep-alive", "upgrade", "transfer-encoding", "if-none-match",
    "if-modified-since", "if-match", "if-unmodified-since", "if-range", "range", "expect", "x-requested-with", "content-encoding", "purpose", "x-forwarded-proto",
];

fn is_id_segment(s: &str) -> bool {
    static UUIDISH: OnceLock<Regex> = OnceLock::new();
    !s.is_empty()
        && (s.bytes().all(|b| b.is_ascii_digit())
            || re(&UUIDISH, r"^(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$").is_match(s)
            || (s.len() >= 16 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            || (s.len() >= 20 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') && s.bytes().any(|b| b.is_ascii_digit()) && s.bytes().any(|b| b.is_ascii_alphabetic())))
}

fn request_params(request: &[u8]) -> Vec<Seen> {
    static MULTI: OnceLock<Regex> = OnceLock::new();
    let mut out = Vec::new();
    let bs = http::split_head(request);
    let head = Head::parse(&request[..bs]);
    let body = &request[bs..];
    let (_, path, query) = http::request_line_parts(request);
    for (k, v) in pairs(&query) {
        out.push(seen("query", k, v));
    }
    // ID-like path segments, named after the segment before them (users/:id)
    let segs: Vec<&str> = path.split('/').collect();
    for (i, s) in segs.iter().enumerate() {
        let dec = pct_decode(s);
        if is_id_segment(&dec) {
            let prev = segs[..i].iter().rev().find(|p| !p.is_empty() && !is_id_segment(p)).copied().unwrap_or("");
            out.push(seen("path", format!("{}{}:id", prev, if prev.is_empty() { "" } else { "/" }), dec));
        }
    }
    for (name, value) in &head.headers {
        let l = name.to_ascii_lowercase();
        if l == "cookie" {
            for c in value.split(';') {
                let c = c.trim();
                if let Some((k, v)) = c.split_once('=') {
                    out.push(seen("cookie", k.trim(), v.trim()));
                }
            }
        } else if !STD_HEADERS.contains(&l.as_str()) && !l.starts_with("sec-") && !l.starts_with(':') {
            out.push(seen("header", name.clone(), value.clone()));
        }
    }
    if body.is_empty() {
        return out;
    }
    let ct = head.get("content-type").unwrap_or("").to_ascii_lowercase();
    let (decoded, _) = http::decode_body(&head, body);
    let text = String::from_utf8_lossy(&decoded);
    let trimmed = text.trim_start();
    if ct.contains("json") || ((trimmed.starts_with('{') || trimmed.starts_with('[')) && !ct.contains("form")) {
        if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
            let mut leaves = Vec::new();
            flatten(&v, "", &mut leaves, 0);
            for (k, v) in leaves {
                if !k.is_empty() {
                    out.push(seen("json", k, v));
                }
            }
        }
    } else if ct.contains("multipart") {
        let rx = re(&MULTI, r#"(?is)content-disposition:[^\r\n]*?\bname="([^"]*)"(?:[^\r\n]*?filename="([^"]*)")?[^\r\n]*\r?\n(?:[^\r\n]+\r?\n)*\r?\n(.{0,200})"#);
        for c in rx.captures_iter(&text) {
            let name = c.get(1).map_or("", |m| m.as_str()).to_string();
            let value = match c.get(2) {
                Some(f) => format!("(file) {}", f.as_str()),
                None => c.get(3).map_or("", |m| m.as_str()).split("\r\n").next().unwrap_or("").split('\n').next().unwrap_or("").to_string(),
            };
            out.push(seen("multipart", name, value));
        }
    } else if ct.contains("x-www-form-urlencoded") || (ct.is_empty() && trimmed.contains('=') && !trimmed.contains(' ') && !trimmed.contains('\n')) {
        for (k, v) in pairs(trimmed.trim_end()) {
            out.push(seen("body", k, v));
        }
    }
    out
}

/// JSON keys from a response body (names only matter; values become samples).
fn response_keys(response: &[u8]) -> (Vec<(String, String)>, Vec<u8>) {
    let bs = http::split_head(response);
    let head = Head::parse(&response[..bs]);
    let (decoded, _) = http::decode_body(&head, &response[bs..]);
    let mut leaves = Vec::new();
    let ct = head.get("content-type").unwrap_or("").to_ascii_lowercase();
    if ct.contains("json") && decoded.len() <= MAX_JSON_BODY {
        if let Ok(v) = serde_json::from_slice::<Value>(&decoded) {
            flatten(&v, "", &mut leaves, 0);
        }
    }
    (leaves, decoded)
}

fn reflection_candidate(v: &str) -> bool {
    let t = v.trim();
    t.len() >= 4 && !matches!(t.to_ascii_lowercase().as_str(), "true" | "false" | "null" | "none") && !(t.len() < 6 && t.bytes().all(|b| b.is_ascii_digit()))
}

fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(n).collect::<String>())
    }
}

/// Every request input as (location, name, value) — for compact summaries (live notes).
pub fn request_inputs(request: &[u8]) -> Vec<(String, String, String)> {
    request_params(request).into_iter().map(|p| (p.location.to_string(), p.name, p.value)).collect()
}

/// Flattened JSON keys of a response body (empty when it isn't JSON).
pub fn response_json_keys(response: &[u8]) -> Vec<String> {
    response_keys(response).0.into_iter().map(|(k, _)| k).filter(|k| !k.is_empty()).collect()
}

// ---------------------------------------------------------------------------- build

pub fn build(eng: &Engine, scope_only: bool, host_filter: Option<&str>) -> Inventory {
    let hf = host_filter.map(|h| h.to_ascii_lowercase()).filter(|h| !h.is_empty());
    let summaries = eng.summaries();
    let truncated = summaries.len() > MAX_ENTRIES;
    let mut req_map: HashMap<(&'static str, String), Acc> = HashMap::new();
    let mut resp_map: HashMap<String, Acc> = HashMap::new();
    let mut entries = 0usize;
    for s in summaries.iter().rev().take(MAX_ENTRIES) {
        if scope_only && !eng.in_scope(&s.host) {
            continue;
        }
        if let Some(h) = &hf {
            if !s.host.to_ascii_lowercase().contains(h.as_str()) {
                continue;
            }
        }
        let Some((target, request, response)) = eng.with_entry(s.id, |e| (e.target.clone(), e.request.clone(), e.response.clone())) else { continue };
        entries += 1;
        let origin = target.origin();
        let params = request_params(&request);
        let (resp_leaves, resp_body) = match &response {
            Some(r) => response_keys(r),
            None => (Vec::new(), Vec::new()),
        };
        let ep_key = |loc: &str| format!("{} {}{}", s.method, origin, if loc == "path" { normalize_path(&s.path) } else { s.path.clone() });
        for p in params {
            let reflected = !resp_body.is_empty() && reflection_candidate(&p.value) && memchr::memmem::find(&resp_body, p.value.as_bytes()).is_some();
            let acc = req_map.entry((p.location, p.name.clone())).or_default();
            add(acc, &p.value, s.id, s.status, &s.method, &origin, if p.location == "path" { normalize_path(&s.path) } else { s.path.clone() }, ep_key(p.location), &target, reflected);
        }
        for (k, v) in resp_leaves {
            if k.is_empty() {
                continue;
            }
            let acc = resp_map.entry(k).or_default();
            add(acc, &v, s.id, s.status, &s.method, &origin, s.path.clone(), ep_key("response"), &target, false);
        }
    }
    // response keys are only interesting when no request ever sends a parameter with that leaf name
    let sent_leaves: HashSet<String> = req_map.keys().map(|(_, n)| leaf(n).to_ascii_lowercase()).collect();
    let mut params: Vec<ParamInfo> = req_map.into_iter().map(|((loc, name), acc)| finish(name, loc, acc)).collect();
    params.extend(resp_map.into_iter().filter(|(k, _)| !sent_leaves.contains(&leaf(k).to_ascii_lowercase())).map(|(k, acc)| finish(k, "response", acc)));
    params.sort_by(|a, b| b.flags.len().cmp(&a.flags.len()).then(b.count.cmp(&a.count)).then(a.name.cmp(&b.name)));
    Inventory { params, entries, truncated }
}

fn leaf(name: &str) -> &str {
    name.rsplit('.').next().unwrap_or(name).trim_end_matches("[]")
}

/// /users/123/orders/9 → /users/:id/orders/:id so one endpoint row covers every id.
pub fn normalize_path(p: &str) -> String {
    p.split('/').map(|s| if is_id_segment(&pct_decode(s)) { ":id" } else { s }).collect::<Vec<_>>().join("/")
}

#[allow(clippy::too_many_arguments)]
fn add(acc: &mut Acc, value: &str, id: u64, status: Option<u16>, method: &str, origin: &str, path: String, ep_key: String, target: &Target, reflected: bool) {
    acc.count += 1;
    *acc.types.entry(infer(value)).or_default() += 1;
    if acc.distinct.len() < MAX_DISTINCT && acc.distinct.insert(value.to_string()) && acc.samples.len() < MAX_SAMPLES {
        acc.samples.push(clip(value, 160));
    }
    acc.hosts.insert(target.host.clone());
    acc.reflected |= reflected;
    acc.last_id = acc.last_id.max(id);
    let len = acc.endpoints.len();
    match acc.endpoints.get_mut(&ep_key) {
        Some(e) => {
            e.count += 1;
            if id > e.id {
                e.id = id;
                e.status = status;
            }
        }
        None if len < 2000 => {
            acc.endpoints.insert(ep_key, ParamEndpoint { method: method.to_string(), origin: origin.to_string(), path, id, status, count: 1 });
        }
        None => {}
    }
}

fn finish(name: String, location: &'static str, acc: Acc) -> ParamInfo {
    let mut types: Vec<(&str, u32)> = acc.types.into_iter().collect();
    types.sort_by(|a, b| b.1.cmp(&a.1));
    let types: Vec<String> = types.into_iter().map(|(t, _)| t.to_string()).collect();
    let flags = flags_for(&name, location, &types, acc.reflected);
    let endpoint_count = acc.endpoints.len();
    let mut endpoints: Vec<ParamEndpoint> = acc.endpoints.into_values().collect();
    endpoints.sort_by(|a, b| b.count.cmp(&a.count).then(b.id.cmp(&a.id)));
    endpoints.truncate(MAX_ENDPOINTS);
    ParamInfo {
        name,
        location: location.to_string(),
        types,
        samples: acc.samples,
        distinct: acc.distinct.len(),
        count: acc.count,
        endpoints,
        endpoint_count,
        hosts: acc.hosts.into_iter().collect(),
        flags,
        reflected: acc.reflected,
        last_id: acc.last_id,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infers_types() {
        assert_eq!(infer("123"), "int");
        assert_eq!(infer("1700000000"), "timestamp");
        assert_eq!(infer("3f2504e0-4f89-11d3-9a0c-0305e82c3301"), "uuid");
        assert_eq!(infer("a@b.io"), "email");
        assert_eq!(infer("https://x.y/z"), "url");
        assert_eq!(infer("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig"), "jwt");
        assert_eq!(infer("../../etc/passwd"), "path");
        assert_eq!(infer("true"), "bool");
        assert_eq!(infer("hello world"), "string");
        assert_eq!(infer("2024-03-01T10:00:00Z"), "date");
    }

    #[test]
    fn extracts_every_location() {
        let req = b"POST /api/users/42/orders?redirect=https%3A%2F%2Fevil.test&q=shoes HTTP/1.1\r\nHost: a.test\r\nCookie: session=abc; theme=dark\r\nX-Tenant-Id: 7\r\nContent-Type: application/json\r\n\r\n{\"user\":{\"role\":\"user\",\"id\":5},\"items\":[{\"price\":9.5}]}";
        let p = request_params(req);
        let has = |loc: &str, name: &str| p.iter().any(|s| s.location == loc && s.name == name);
        assert!(has("query", "redirect") && has("query", "q"));
        assert!(p.iter().any(|s| s.name == "redirect" && s.value == "https://evil.test"));
        assert!(has("path", "users/:id"));
        assert!(has("cookie", "session") && has("cookie", "theme"));
        assert!(has("header", "X-Tenant-Id"));
        assert!(has("json", "user.role") && has("json", "user.id") && has("json", "items[].price"));
        assert!(!has("header", "Host"));
    }

    #[test]
    fn flags_interesting_params() {
        let f = |n: &str, loc: &str, t: &[&str]| flags_for(n, loc, &t.iter().map(|s| s.to_string()).collect::<Vec<_>>(), false);
        assert!(f("user_id", "query", &["int"]).contains(&"idor".to_string()));
        assert!(f("redirect_uri", "query", &["url"]).contains(&"redirect".to_string()));
        assert!(f("redirect_uri", "query", &["url"]).contains(&"ssrf".to_string()));
        assert!(f("template", "body", &["string"]).contains(&"file".to_string()));
        assert!(f("debug", "query", &["bool"]).contains(&"debug".to_string()));
        assert!(f("user.role", "json", &["string"]).contains(&"privilege".to_string()));
        assert!(f("items[].price", "json", &["float"]).contains(&"pricing".to_string()));
        assert!(f("q", "query", &["string"]).contains(&"injection".to_string()));
        assert!(f("theme", "cookie", &["string"]).is_empty());
        // usernames aren't object ids; numeric entity values and *id names are
        assert!(!f("user", "body", &["string"]).contains(&"idor".to_string()));
        assert!(f("user", "query", &["int"]).contains(&"idor".to_string()));
        assert!(f("userid", "query", &["string"]).contains(&"idor".to_string()));
        assert!(f("orderId", "json", &["string"]).contains(&"idor".to_string()));
        assert!(!f("valid", "query", &["bool"]).contains(&"idor".to_string()));
        assert!(!f("paid", "query", &["bool"]).contains(&"idor".to_string()));
        assert!(f("pass", "body", &["string"]).contains(&"secret".to_string()));
        assert_eq!(normalize_path("/users/42/orders/9"), "/users/:id/orders/:id");
    }

    #[test]
    fn decodes_percent() {
        assert_eq!(pct_decode("a%20b+c%2F"), "a b c/");
        assert_eq!(pct_decode("100%"), "100%");
        assert_eq!(pct_decode("%zz"), "%zz");
    }
}
