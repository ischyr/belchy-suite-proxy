//! API spec from traffic: builds an OpenAPI 3.0 document from the history — endpoints with
//! templated paths (`/users/{userId}`), path / query / header parameters with inferred types,
//! JSON request and response schemas merged across samples, auth schemes (bearer / basic / API key
//! / session cookie), and redacted examples. Each operation keeps the history ids it came from, so
//! the UI can feed them to Repeater, the Fuzzer or the Auth matrix.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::engine::{Engine, EntryState};
use crate::http::{self, Head, Target};

const STATIC_EXT: &[&str] = &["css", "js", "mjs", "png", "jpg", "jpeg", "gif", "svg", "ico", "woff", "woff2", "ttf", "otf", "eot", "map", "webp", "avif", "mp4", "webm", "mp3", "pdf", "zip"];
/// samples read per operation for parameter / schema inference
const MAX_SAMPLES: usize = 25;
const MAX_ENTRIES: usize = 50_000;
const MAX_EXAMPLE: usize = 4096;

#[derive(Deserialize, Clone, Debug)]
#[serde(default)]
pub struct SpecOptions {
    /// hosts to include (empty = every host; with `in_scope_only`, every in-scope host)
    pub hosts: Vec<String>,
    pub in_scope_only: bool,
    /// keep HTML pages and other non-API responses (by default only JSON / XML / form APIs and
    /// non-GET requests are kept)
    pub include_pages: bool,
    pub title: String,
}

impl Default for SpecOptions {
    fn default() -> Self {
        Self { hosts: Vec::new(), in_scope_only: true, include_pages: false, title: String::new() }
    }
}

#[derive(Serialize, Clone)]
pub struct Endpoint {
    pub key: String,
    pub method: String,
    pub server: String,
    pub path: String,
    pub samples: usize,
    pub statuses: Vec<u16>,
    pub params: usize,
    pub auth: Vec<String>,
    pub body: Option<String>,
    /// history ids of the samples (newest last), for Repeater / Fuzzer / Auth matrix
    pub history_ids: Vec<u64>,
    /// this endpoint's OpenAPI operation object
    pub operation: Value,
}

#[derive(Serialize)]
pub struct SpecResult {
    pub endpoints: Vec<Endpoint>,
    pub servers: Vec<String>,
    pub json: String,
    pub yaml: String,
    pub entries_used: usize,
}

// ---- path templating ---------------------------------------------------------------------------

fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36 && b.iter().enumerate().all(|(i, c)| if [8, 13, 18, 23].contains(&i) { *c == b'-' } else { c.is_ascii_hexdigit() })
}

/// What kind of value a path segment is, when it looks like an identifier rather than a name.
fn segment_kind(s: &str) -> Option<&'static str> {
    if s.is_empty() {
        return None;
    }
    if s.bytes().all(|c| c.is_ascii_digit()) {
        return Some("integer");
    }
    if is_uuid(s) {
        return Some("uuid");
    }
    if s.len() >= 16 && s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Some("hash");
    }
    if s.contains('@') && s.contains('.') {
        return Some("email");
    }
    let has_digit = s.bytes().any(|c| c.is_ascii_digit());
    let has_alpha = s.bytes().any(|c| c.is_ascii_alphabetic());
    // with a short prefix: cus_NffrFeUfNV2Hib, o_7d79d4a5c9, INV-100234
    if let Some((p, t)) = s.split_once(['_', '-']) {
        let digits = t.bytes().filter(u8::is_ascii_digit).count();
        let mixed = s.as_bytes()[p.len()] == b'_' && t.len() >= 8 && digits > 0 && digits < t.len();
        if (1..=8).contains(&p.len()) && p.bytes().all(|c| c.is_ascii_alphabetic()) && t.bytes().all(|c| c.is_ascii_alphanumeric()) && (mixed || digits == t.len() && digits >= 5) {
            return Some("prefixed");
        }
    }
    if s.len() >= 20 && has_digit && has_alpha && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_') {
        return Some("token");
    }
    // date-like: 2024-01-31
    if s.len() == 10 && s.as_bytes()[4] == b'-' && s.as_bytes()[7] == b'-' && s.bytes().filter(|c| c.is_ascii_digit()).count() == 8 {
        return Some("date");
    }
    None
}

/// "users" → "userId", "categories" → "categoryId", "v1"/"" → "id".
fn param_name(prev: &str, kind: &str) -> String {
    let p = prev.trim_end_matches(".json");
    let version = p.len() >= 2 && p.starts_with(['v', 'V']) && p[1..].chars().all(|c| c.is_ascii_digit());
    let base = if p.is_empty() || version || p.chars().all(|c| c.is_ascii_digit()) || segment_kind(p).is_some() || p.starts_with('{') {
        String::new()
    } else if let Some(s) = p.strip_suffix("ies") {
        format!("{s}y")
    } else if p.ends_with("ses") || p.ends_with("xes") {
        p[..p.len() - 2].to_string()
    } else if let Some(s) = p.strip_suffix('s') {
        s.to_string()
    } else {
        p.to_string()
    };
    let base: String = base.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
    let suffix = match kind {
        "email" => "Email",
        "date" => "Date",
        "token" | "hash" => "Key",
        _ => "Id",
    };
    if base.is_empty() {
        suffix.to_ascii_lowercase()
    } else {
        format!("{base}{suffix}")
    }
}

/// `/api/users/42/orders` → (`/api/users/{userId}/orders`, [("userId", "integer", "42")]).
pub fn template(path: &str) -> (String, Vec<(String, String, String)>) {
    let mut out = Vec::new();
    let mut params = Vec::new();
    let segs: Vec<&str> = path.split('/').collect();
    for (i, s) in segs.iter().enumerate() {
        match segment_kind(s) {
            Some(kind) if i > 0 => {
                let mut name = param_name(if i > 0 { segs[i - 1] } else { "" }, kind);
                while params.iter().any(|(n, _, _): &(String, String, String)| *n == name) {
                    name.push('2');
                }
                out.push(format!("{{{name}}}"));
                params.push((name, kind.to_string(), s.to_string()));
            }
            _ => out.push(s.to_string()),
        }
    }
    let t = out.join("/");
    (if t.is_empty() { "/".into() } else { t }, params)
}

// ---- value + schema inference ------------------------------------------------------------------

fn scalar_type(v: &str) -> (&'static str, Option<&'static str>) {
    let t = v.trim();
    if t.is_empty() {
        return ("string", None);
    }
    if t.parse::<i64>().is_ok() {
        return ("integer", None);
    }
    if t.parse::<f64>().is_ok() && t.contains('.') {
        return ("number", None);
    }
    if t.eq_ignore_ascii_case("true") || t.eq_ignore_ascii_case("false") {
        return ("boolean", None);
    }
    if is_uuid(t) {
        return ("string", Some("uuid"));
    }
    if t.len() >= 10 && t.as_bytes().get(4) == Some(&b'-') && t.as_bytes().get(7) == Some(&b'-') && t[..4].bytes().all(|c| c.is_ascii_digit()) {
        return ("string", Some(if t.len() > 10 { "date-time" } else { "date" }));
    }
    if t.contains('@') && t.contains('.') && !t.contains(' ') {
        return ("string", Some("email"));
    }
    if t.starts_with("http://") || t.starts_with("https://") {
        return ("string", Some("uri"));
    }
    ("string", None)
}

/// Merged type of several sample values (integer + number → number; anything else mixed → string).
fn merged_scalar(values: &[String]) -> (String, Option<String>) {
    let mut ty: Option<&str> = None;
    let mut fmt: Option<Option<&str>> = None;
    for v in values {
        let (t, f) = scalar_type(v);
        ty = Some(match (ty, t) {
            (None, t) => t,
            (Some(a), b) if a == b => a,
            (Some("integer"), "number") | (Some("number"), "integer") => "number",
            _ => "string",
        });
        fmt = Some(match fmt {
            None => f,
            Some(prev) if prev == f => prev,
            _ => None,
        });
    }
    (ty.unwrap_or("string").to_string(), fmt.flatten().map(str::to_string))
}

/// A JSON schema inferred from sample values, merged as more samples arrive.
#[derive(Clone, Debug, Default)]
struct Schema {
    types: BTreeSet<&'static str>,
    format: Option<String>,
    props: BTreeMap<String, Schema>,
    /// how many object samples had each property
    prop_seen: BTreeMap<String, usize>,
    objects: usize,
    items: Option<Box<Schema>>,
}

impl Schema {
    fn add(&mut self, v: &Value, depth: usize) {
        if depth > 10 {
            return;
        }
        match v {
            Value::Null => {
                self.types.insert("null");
            }
            Value::Bool(_) => {
                self.types.insert("boolean");
            }
            Value::Number(n) => {
                self.types.insert(if n.is_i64() || n.is_u64() { "integer" } else { "number" });
            }
            Value::String(s) => {
                self.types.insert("string");
                let f = scalar_type(s).1.map(str::to_string);
                self.format = if self.types.len() == 1 && (self.format.is_none() && self.objects == 0) || self.format == f { f } else { None };
            }
            Value::Array(a) => {
                self.types.insert("array");
                let items = self.items.get_or_insert_with(Default::default);
                for x in a.iter().take(20) {
                    items.add(x, depth + 1);
                }
            }
            Value::Object(o) => {
                self.types.insert("object");
                self.objects += 1;
                for (k, x) in o.iter().take(200) {
                    self.props.entry(k.clone()).or_default().add(x, depth + 1);
                    *self.prop_seen.entry(k.clone()).or_insert(0) += 1;
                }
            }
        }
    }

    fn to_json(&self) -> Value {
        let mut types: Vec<&str> = self.types.iter().copied().filter(|t| *t != "null").collect();
        if types.contains(&"integer") && types.contains(&"number") {
            types.retain(|t| *t != "integer");
        }
        let nullable = self.types.contains("null");
        let mut m = Map::new();
        match types.as_slice() {
            [] => {}
            [t] => {
                m.insert("type".into(), json!(t));
            }
            many => {
                m.insert("oneOf".into(), Value::Array(many.iter().map(|t| json!({ "type": t })).collect()));
            }
        }
        if nullable {
            m.insert("nullable".into(), json!(true));
        }
        if types == ["string"] {
            if let Some(f) = &self.format {
                m.insert("format".into(), json!(f));
            }
        }
        if types.contains(&"object") {
            let props: Map<String, Value> = self.props.iter().map(|(k, s)| (k.clone(), s.to_json())).collect();
            m.insert("properties".into(), Value::Object(props));
            let req: Vec<&String> = self.prop_seen.iter().filter(|(_, n)| **n == self.objects).map(|(k, _)| k).collect();
            if !req.is_empty() {
                m.insert("required".into(), json!(req));
            }
        }
        if types.contains(&"array") {
            m.insert("items".into(), self.items.as_ref().map(|i| i.to_json()).unwrap_or_else(|| json!({})));
        }
        Value::Object(m)
    }
}

/// The schema of one example value.
pub fn infer(v: &Value) -> Value {
    let mut s = Schema::default();
    s.add(v, 0);
    s.to_json()
}

/// Masks secrets in an example: values of password / token / secret / key / session fields.
fn redact(v: &Value) -> Value {
    fn sensitive(k: &str) -> bool {
        let k = k.to_ascii_lowercase();
        ["password", "passwd", "pwd", "secret", "token", "apikey", "api_key", "authorization", "cookie", "session", "otp", "pin", "cvv", "card_number", "ssn"].iter().any(|s| k.contains(s))
    }
    match v {
        Value::Object(o) => Value::Object(o.iter().take(100).map(|(k, x)| (k.clone(), if sensitive(k) && !x.is_object() && !x.is_array() { json!("***") } else { redact(x) })).collect()),
        Value::Array(a) => Value::Array(a.iter().take(5).map(redact).collect()),
        Value::String(s) if s.len() > 300 => json!(format!("{}…", &s[..s.char_indices().nth(300).map_or(s.len(), |(i, _)| i)])),
        _ => v.clone(),
    }
}

fn masked_value(name: &str, v: &str) -> String {
    let n = name.to_ascii_lowercase();
    if ["password", "pass", "pwd", "secret", "token", "key", "auth", "session", "otp", "code"].iter().any(|s| n.contains(s)) {
        "***".into()
    } else {
        v.chars().take(200).collect()
    }
}

// ---- collecting operations ---------------------------------------------------------------------

#[derive(Default)]
struct Op {
    method: String,
    server: String,
    path: String,
    path_params: Vec<(String, String, Vec<String>)>,
    query: BTreeMap<String, Vec<String>>,
    query_seen: BTreeMap<String, usize>,
    headers: BTreeMap<String, Vec<String>>,
    samples: usize,
    ids: Vec<u64>,
    /// content type → (schema, example, form fields)
    bodies: BTreeMap<String, (Schema, Option<Value>, BTreeMap<String, Vec<String>>)>,
    responses: BTreeMap<u16, BTreeMap<String, (Schema, Option<Value>)>>,
    security: BTreeSet<String>,
    unauthenticated: usize,
}

const SESSION_COOKIES: &[&str] = &["session", "sid", "sess", "jsessionid", "phpsessid", "connect.sid", "asp.net_sessionid", "auth", "token", "jwt"];
const STD_HEADERS: &[&str] = &[
    "host", "user-agent", "accept", "accept-language", "accept-encoding", "connection", "content-type", "content-length", "cookie", "authorization", "origin", "referer", "cache-control",
    "pragma", "upgrade-insecure-requests", "te", "priority", "dnt", "if-none-match", "if-modified-since", "x-requested-with", "proxy-connection", "keep-alive", "range", "expect", "transfer-encoding",
];

/// Security schemes this request used: (scheme name, OpenAPI definition).
fn auth_of(head: &Head, query: &[(String, String)]) -> Vec<(String, Value)> {
    let mut out = Vec::new();
    if let Some(a) = head.get("authorization") {
        let a = a.trim();
        if a.len() > 7 && a[..7].eq_ignore_ascii_case("bearer ") {
            let jwt = a[7..].split('.').count() == 3;
            out.push(("bearerAuth".into(), if jwt { json!({ "type": "http", "scheme": "bearer", "bearerFormat": "JWT" }) } else { json!({ "type": "http", "scheme": "bearer" }) }));
        } else if a.len() > 6 && a[..6].eq_ignore_ascii_case("basic ") {
            out.push(("basicAuth".into(), json!({ "type": "http", "scheme": "basic" })));
        } else {
            out.push(("authorizationHeader".into(), json!({ "type": "apiKey", "in": "header", "name": "Authorization" })));
        }
    }
    for (k, _) in &head.headers {
        let l = k.to_ascii_lowercase();
        if matches!(l.as_str(), "x-api-key" | "api-key" | "apikey" | "x-auth-token" | "x-access-token" | "x-csrf-token" | "x-xsrf-token") {
            let name = if l.contains("csrf") || l.contains("xsrf") { "csrfToken".to_string() } else { format!("apiKey_{}", l.replace('-', "_")) };
            out.push((name, json!({ "type": "apiKey", "in": "header", "name": k })));
        }
    }
    if let Some(c) = head.get("cookie") {
        for part in c.split(';') {
            if let Some((n, _)) = part.trim().split_once('=') {
                let l = n.trim().to_ascii_lowercase();
                if SESSION_COOKIES.iter().any(|s| l == *s || l.contains(s)) {
                    out.push((format!("cookie_{}", n.trim().replace(|c: char| !c.is_ascii_alphanumeric(), "_")), json!({ "type": "apiKey", "in": "cookie", "name": n.trim() })));
                }
            }
        }
    }
    for (k, _) in query {
        let l = k.to_ascii_lowercase();
        if matches!(l.as_str(), "api_key" | "apikey" | "access_token" | "key" | "token") {
            out.push((format!("query_{l}"), json!({ "type": "apiKey", "in": "query", "name": k })));
        }
    }
    out
}

fn base_mime(ct: &str) -> String {
    ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase()
}

fn is_api_mime(m: &str) -> bool {
    m.contains("json") || m.contains("xml") || m == "application/x-www-form-urlencoded" || m.starts_with("multipart/") || m.contains("grpc") || m.contains("protobuf")
}

fn body_of(raw: &[u8]) -> (Head, Vec<u8>) {
    let bs = http::split_head(raw);
    let head = Head::parse(&raw[..bs]);
    let (b, _) = http::decode_body(&head, &raw[bs..]);
    (head, b)
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Response",
    }
}

pub fn build(eng: &Engine, opts: &SpecOptions) -> SpecResult {
    let wanted: Vec<String> = opts.hosts.iter().map(|h| h.trim().to_ascii_lowercase()).filter(|h| !h.is_empty()).collect();
    let mut summaries = eng.summaries();
    summaries.retain(|s| {
        s.state == EntryState::Done
            && s.status.is_some()
            && !crate::apisend::is_probe(&s.comment)
            && !matches!(s.method.to_ascii_uppercase().as_str(), "OPTIONS" | "CONNECT" | "HEAD" | "TRACE")
            && !STATIC_EXT.contains(&s.ext.to_ascii_lowercase().as_str())
            && (if wanted.is_empty() { !opts.in_scope_only || eng.in_scope(&s.host) } else { wanted.contains(&s.host.to_ascii_lowercase()) })
    });
    summaries.sort_by_key(|s| s.id);
    if summaries.len() > MAX_ENTRIES {
        let cut = summaries.len() - MAX_ENTRIES;
        summaries.drain(..cut);
    }

    let mut ops: BTreeMap<String, Op> = BTreeMap::new();
    let mut schemes: BTreeMap<String, Value> = BTreeMap::new();
    let mut used = 0;
    for s in &summaries {
        let server = Target { host: s.host.clone(), port: s.port, tls: s.tls }.origin();
        let (tpl, pparams) = template(&s.path);
        let key = format!("{} {server}{tpl}", s.method.to_ascii_uppercase());
        // read the bodies only for the first samples of each operation
        let seen = ops.get(&key).map_or(0, |o| o.samples);
        let op = ops.entry(key.clone()).or_insert_with(|| Op { method: s.method.to_ascii_uppercase(), server: server.clone(), path: tpl.clone(), ..Default::default() });
        op.samples += 1;
        op.ids.push(s.id);
        if op.ids.len() > 50 {
            op.ids.remove(0);
        }
        for (i, (name, kind, value)) in pparams.into_iter().enumerate() {
            match op.path_params.get_mut(i) {
                Some(p) => {
                    if p.2.len() < 20 {
                        p.2.push(value);
                    }
                }
                None => op.path_params.push((name, kind, vec![value])),
            }
        }
        if seen >= MAX_SAMPLES {
            continue;
        }
        let Some((req, resp)) = eng.with_entry(s.id, |e| (e.request.clone(), e.response.clone())) else { continue };
        used += 1;
        let query: Vec<(String, String)> = s.query.split('&').filter(|p| !p.is_empty()).map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (crate::params::pct_decode(k), crate::params::pct_decode(v))
        }).collect();
        for (k, v) in &query {
            op.query.entry(k.clone()).or_default().push(v.clone());
        }
        for k in query.iter().map(|(k, _)| k.clone()).collect::<BTreeSet<_>>() {
            *op.query_seen.entry(k).or_insert(0) += 1;
        }
        let (rhead, rbody) = body_of(&req);
        for (k, v) in &rhead.headers {
            let l = k.to_ascii_lowercase();
            if !STD_HEADERS.contains(&l.as_str()) && !l.starts_with("sec-") && !l.starts_with(':') && !matches!(l.as_str(), "x-api-key" | "api-key" | "apikey" | "x-auth-token" | "x-access-token" | "x-csrf-token" | "x-xsrf-token") {
                op.headers.entry(k.clone()).or_default().push(v.clone());
            }
        }
        let auth = auth_of(&rhead, &query);
        if auth.is_empty() {
            op.unauthenticated += 1;
        }
        for (name, def) in auth {
            op.security.insert(name.clone());
            schemes.entry(name).or_insert(def);
        }
        if !rbody.is_empty() {
            let mime = base_mime(rhead.get("content-type").unwrap_or("application/octet-stream"));
            let entry = op.bodies.entry(mime.clone()).or_default();
            if mime.contains("json") {
                if let Ok(v) = serde_json::from_slice::<Value>(&rbody) {
                    entry.0.add(&v, 0);
                    if entry.1.is_none() {
                        entry.1 = Some(redact(&v));
                    }
                }
            } else if mime == "application/x-www-form-urlencoded" {
                for p in String::from_utf8_lossy(&rbody).split('&').filter(|p| !p.is_empty()) {
                    let (k, v) = p.split_once('=').unwrap_or((p, ""));
                    let k = crate::params::pct_decode(&k.replace('+', " "));
                    entry.2.entry(k.clone()).or_default().push(masked_value(&k, &crate::params::pct_decode(&v.replace('+', " "))));
                }
            } else if mime.starts_with("multipart/") {
                let text = String::from_utf8_lossy(&rbody);
                for part in text.split("Content-Disposition:").skip(1) {
                    let name = part.split("name=\"").nth(1).and_then(|r| r.split('"').next()).unwrap_or("").to_string();
                    if name.is_empty() {
                        continue;
                    }
                    let file = part.contains("filename=");
                    entry.2.entry(name).or_default().push(if file { "\u{0}file".into() } else { String::new() });
                }
            } else if entry.1.is_none() {
                let t = String::from_utf8_lossy(&rbody[..rbody.len().min(MAX_EXAMPLE)]).into_owned();
                entry.1 = Some(json!(t));
            }
        }
        if let (Some(resp), Some(status)) = (resp, s.status) {
            let (head, body) = body_of(&resp);
            let mime = base_mime(head.get("content-type").unwrap_or(""));
            let by = op.responses.entry(status).or_default();
            if body.is_empty() || mime.is_empty() {
                by.entry(String::new()).or_default();
            } else {
                let e = by.entry(mime.clone()).or_default();
                if mime.contains("json") {
                    if let Ok(v) = serde_json::from_slice::<Value>(&body) {
                        e.0.add(&v, 0);
                        if e.1.is_none() {
                            e.1 = Some(redact(&v));
                        }
                    }
                } else if e.1.is_none() && (mime.contains("xml") || mime.starts_with("text/")) {
                    e.1 = Some(json!(String::from_utf8_lossy(&body[..body.len().min(600)]).into_owned()));
                }
            }
        }
    }

    // drop page loads unless asked: keep operations that look like an API
    if !opts.include_pages {
        ops.retain(|_, o| {
            o.method != "GET" || o.responses.values().flat_map(|m| m.keys()).any(|m| is_api_mime(m)) || o.path.contains("/api") || !o.bodies.is_empty()
        });
    }

    // ---- the OpenAPI document
    let servers: Vec<String> = ops.values().map(|o| o.server.clone()).collect::<BTreeSet<_>>().into_iter().collect();
    let multi = servers.len() > 1;
    let mut paths: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    let mut endpoints = Vec::new();
    let mut op_ids: HashMap<String, usize> = HashMap::new();
    for (key, o) in &ops {
        let mut params = Vec::new();
        for (name, kind, values) in &o.path_params {
            let schema = match kind.as_str() {
                "integer" => json!({ "type": "integer" }),
                "uuid" => json!({ "type": "string", "format": "uuid" }),
                "email" => json!({ "type": "string", "format": "email" }),
                "date" => json!({ "type": "string", "format": "date" }),
                _ => json!({ "type": "string" }),
            };
            params.push(json!({ "name": name, "in": "path", "required": true, "schema": schema, "example": values.first().cloned().unwrap_or_default() }));
        }
        // a query parameter is required when every sample that was read had it
        let reads = o.samples.min(MAX_SAMPLES).max(1);
        for (name, values) in &o.query {
            let (ty, fmt) = merged_scalar(values);
            let mut schema = json!({ "type": ty });
            if let Some(f) = fmt {
                schema["format"] = json!(f);
            }
            let required = o.query_seen.get(name).copied().unwrap_or(0) >= reads;
            params.push(json!({ "name": name, "in": "query", "required": required, "schema": schema, "example": masked_value(name, values.first().map(String::as_str).unwrap_or("")) }));
        }
        for (name, values) in &o.headers {
            params.push(json!({ "name": name, "in": "header", "required": false, "schema": { "type": "string" }, "example": masked_value(name, values.first().map(String::as_str).unwrap_or("")) }));
        }
        let mut op = Map::new();
        op.insert("summary".into(), json!(format!("{} {}", o.method, o.path)));
        let base_id: String = format!("{}{}", o.method.to_ascii_lowercase(), o.path.split('/').filter(|s| !s.is_empty()).map(|s| {
            let s = s.trim_matches(['{', '}']);
            let mut c = s.chars().filter(|c| c.is_ascii_alphanumeric());
            match c.next() { Some(f) => f.to_ascii_uppercase().to_string() + &c.collect::<String>(), None => String::new() }
        }).collect::<String>());
        let n = op_ids.entry(base_id.clone()).or_insert(0);
        *n += 1;
        op.insert("operationId".into(), json!(if *n > 1 { format!("{base_id}{n}") } else { base_id }));
        let tag = o.path.split('/').find(|s| !s.is_empty() && !s.starts_with('{') && !matches!(*s, "api" | "v1" | "v2" | "v3" | "rest")).unwrap_or("default");
        op.insert("tags".into(), json!([tag]));
        if !params.is_empty() {
            op.insert("parameters".into(), Value::Array(params));
        }
        if !o.bodies.is_empty() {
            let mut content = Map::new();
            for (mime, (schema, example, form)) in &o.bodies {
                let mut c = Map::new();
                if !form.is_empty() {
                    let props: Map<String, Value> = form.iter().map(|(k, vals)| {
                        let v = if vals.iter().any(|x| x == "\u{0}file") { json!({ "type": "string", "format": "binary" }) } else {
                            let (ty, _) = merged_scalar(vals);
                            json!({ "type": ty, "example": vals.first().cloned().unwrap_or_default() })
                        };
                        (k.clone(), v)
                    }).collect();
                    c.insert("schema".into(), json!({ "type": "object", "properties": props }));
                } else if !schema.types.is_empty() {
                    c.insert("schema".into(), schema.to_json());
                } else {
                    c.insert("schema".into(), json!({ "type": "string" }));
                }
                if let Some(ex) = example {
                    c.insert("example".into(), ex.clone());
                }
                content.insert(if mime.is_empty() { "application/octet-stream".into() } else { mime.clone() }, Value::Object(c));
            }
            op.insert("requestBody".into(), json!({ "required": true, "content": content }));
        }
        let mut responses = Map::new();
        for (status, by) in &o.responses {
            let mut r = Map::new();
            r.insert("description".into(), json!(reason(*status)));
            let content: Map<String, Value> = by.iter().filter(|(m, _)| !m.is_empty()).map(|(mime, (schema, example))| {
                let mut c = Map::new();
                c.insert("schema".into(), if schema.types.is_empty() { json!({ "type": "string" }) } else { schema.to_json() });
                if let Some(ex) = example {
                    c.insert("example".into(), ex.clone());
                }
                (mime.clone(), Value::Object(c))
            }).collect();
            if !content.is_empty() {
                r.insert("content".into(), Value::Object(content));
            }
            responses.insert(status.to_string(), Value::Object(r));
        }
        if responses.is_empty() {
            responses.insert("default".into(), json!({ "description": "Response" }));
        }
        op.insert("responses".into(), Value::Object(responses));
        if !o.security.is_empty() {
            let mut sec: Vec<Value> = o.security.iter().map(|s| json!({ s.clone(): [] })).collect();
            if o.unauthenticated > 0 {
                sec.push(json!({})); // also called without credentials
            }
            op.insert("security".into(), Value::Array(sec));
        } else {
            op.insert("security".into(), json!([]));
        }
        op.insert("x-belchy-samples".into(), json!(o.samples));
        op.insert("x-belchy-history".into(), json!(o.ids.iter().rev().take(10).collect::<Vec<_>>()));
        let operation = Value::Object(op.clone());
        let item = paths.entry(if multi { format!("{}{}", o.server, o.path) } else { o.path.clone() }).or_default();
        if multi {
            item.insert("servers".into(), json!([{ "url": o.server }]));
        }
        item.insert(o.method.to_ascii_lowercase(), Value::Object(op));
        let mut statuses: Vec<u16> = o.responses.keys().copied().collect();
        statuses.sort_unstable();
        endpoints.push(Endpoint {
            key: key.clone(),
            method: o.method.clone(),
            server: o.server.clone(),
            path: o.path.clone(),
            samples: o.samples,
            statuses,
            params: o.path_params.len() + o.query.len() + o.headers.len(),
            auth: o.security.iter().cloned().collect(),
            body: o.bodies.keys().next().cloned(),
            history_ids: o.ids.clone(),
            operation,
        });
    }
    // with several servers the path keys carry the origin; OpenAPI wants "/…" keys, so use the
    // origin-less path and keep per-path servers (suffix duplicates)
    let mut final_paths = Map::new();
    for (k, v) in paths {
        let mut key = if multi { k.splitn(4, '/').nth(3).map(|p| format!("/{p}")).unwrap_or(k.clone()) } else { k.clone() };
        while final_paths.contains_key(&key) {
            key.push_str("#");
        }
        final_paths.insert(key, Value::Object(v));
    }
    let title = if opts.title.trim().is_empty() { format!("API of {}", servers.first().map(|s| s.as_str()).unwrap_or("the target")) } else { opts.title.trim().to_string() };
    let doc = json!({
        "openapi": "3.0.3",
        "info": {
            "title": title,
            "version": "observed",
            "description": format!("Generated by Belchy from {} observed requests. Paths, parameters and schemas are inferred from traffic; secrets in examples are masked.", used),
        },
        "servers": servers.iter().map(|s| json!({ "url": s })).collect::<Vec<_>>(),
        "paths": final_paths,
        "components": { "securitySchemes": schemes },
    });
    let json_text = serde_json::to_string_pretty(&doc).unwrap_or_default();
    let yaml = serde_yaml::to_string(&doc).unwrap_or_default();
    SpecResult { endpoints, servers, json: json_text, yaml, entries_used: used }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templating() {
        assert_eq!(template("/api/users/42/orders").0, "/api/users/{userId}/orders");
        assert_eq!(template("/api/categories/7").0, "/api/categories/{categoryId}");
        assert_eq!(template("/files/3f2504e0-4f89-11d3-9a0c-0305e82c3301").0, "/files/{fileId}");
        assert_eq!(template("/blog/2024-01-31/hello-world").0, "/blog/{blogDate}/hello-world");
        assert_eq!(template("/customers/cus_NffrFeUfNV2Hib/invoices/INV-100234").0, "/customers/{customerId}/invoices/{invoiceId}");
        assert_eq!(template("/orders/o_7d79d4a5c9").0, "/orders/{orderId}");
        for same in ["/docs/win_x86", "/blog/news-2024", "/reports/report_2024q1", "/api/sign-in", "/a/user_settings"] {
            assert_eq!(template(same).0, same);
        }
        assert_eq!(template("/v1/42/42").0, "/v1/{id}/{id2}");
        assert_eq!(template("/").0, "/");
        assert_eq!(template("/products/blue-shirt").0, "/products/blue-shirt"); // slugs stay literal
    }

    #[test]
    fn types_and_schemas() {
        assert_eq!(merged_scalar(&["1".into(), "22".into()]).0, "integer");
        assert_eq!(merged_scalar(&["1".into(), "2.5".into()]).0, "number");
        assert_eq!(merged_scalar(&["1".into(), "abc".into()]).0, "string");
        assert_eq!(merged_scalar(&["2024-01-02".into()]).1.as_deref(), Some("date"));
        let mut s = Schema::default();
        s.add(&json!({"id": 1, "name": "a", "tags": ["x"], "email": "a@b.co"}), 0);
        s.add(&json!({"id": 2, "name": "b", "tags": [], "nick": null}), 0);
        let j = s.to_json();
        assert_eq!(j["properties"]["id"]["type"], "integer");
        assert_eq!(j["properties"]["tags"]["items"]["type"], "string");
        let req: Vec<String> = serde_json::from_value(j["required"].clone()).unwrap();
        assert_eq!(req, vec!["id", "name", "tags"]); // email / nick only in one sample
        assert_eq!(redact(&json!({"password": "hunter2", "user": "x"}))["password"], "***");
    }
}
