//! Custom security checks written in YAML (like Burp's BChecks).
//!
//! A check is one YAML file:
//!
//! ```yaml
//! id: sql-error-based
//! name: SQL injection (error-based)
//! type: active               # passive: looks at proxied traffic · active: sends requests
//! run_for: parameter         # parameter (each insertion point) · request · host
//! severity: high             # info | low | medium | high | critical
//! confidence: firm           # tentative | firm | certain
//! payloads: ["'", "\""]
//! insert: append             # replace | append | prepend (the parameter's value)
//! match:                     # every matcher must hold (condition: any → one is enough)
//!   - where: response.body
//!     regex: '(?i)you have an error in your sql syntax'
//!     absent_in_baseline: true   # …and the original response did not match
//! report: "{{payload}} in {{param}} produced a database error"
//! ```
//!
//! Fields a matcher can look at: `response.body` (decoded), `response.headers`,
//! `response.header.<name>`, `response.status`, `response.time` (ms), `response.length`,
//! `request.method`, `request.url`, `request.path`, `request.query`, `request.body`,
//! `request.headers`, `request.header.<name>`. Operators: `contains`, `not_contains`, `regex`,
//! `not_regex`, `equals`, `not_equals`, `greater_than`, `less_than`, `exists`.
//! `request.params` holds the decoded parameters, `fact.<name>` an answer from `facts.rs`; `valid`
//! after a regex adds a test for the matched text (a checksum, a real key).
//! Variables: `{{payload}}`, `{{random}}`, `{{param}}`, `{{original}}`, `{{host}}`, `{{match}}`.

use std::borrow::Cow;
use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager};

use crate::facts::{Cx, Ex};
use crate::findings::{Added, Bytes, Findings, Key, PlaceRow};
use crate::passivepack::{Once, Packs};

use crate::client;
use crate::http::{self, Head, MessageView, Target};

const MAX_SCAN_REQUESTS: usize = 200_000;

// ---------------------------------------------------------------------------- definition

#[derive(Deserialize, Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Default)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    #[default]
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Tentative,
    #[default]
    Firm,
    Certain,
}

#[derive(Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Passive,
    Active,
}

#[derive(Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum RunFor {
    Request,
    Parameter,
    Host,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "lowercase")]
pub enum Insert {
    #[default]
    Replace,
    Append,
    Prepend,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "lowercase")]
pub enum Cond {
    #[default]
    All,
    Any,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(untagged)]
pub enum Scalar {
    Num(f64),
    Bool(bool),
    Str(String),
}

impl Scalar {
    fn text(&self) -> String {
        match self {
            Scalar::Num(n) if n.fract() == 0.0 => format!("{}", *n as i64),
            Scalar::Num(n) => n.to_string(),
            Scalar::Bool(b) => b.to_string(),
            Scalar::Str(s) => s.clone(),
        }
    }
}

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Matcher {
    #[serde(alias = "in")]
    pub r#where: String,
    #[serde(default)]
    pub contains: Option<String>,
    #[serde(default)]
    pub not_contains: Option<String>,
    #[serde(default)]
    pub regex: Option<String>,
    #[serde(default)]
    pub not_regex: Option<String>,
    #[serde(default)]
    pub equals: Option<Scalar>,
    #[serde(default)]
    pub not_equals: Option<Scalar>,
    #[serde(default)]
    pub greater_than: Option<f64>,
    #[serde(default)]
    pub less_than: Option<f64>,
    #[serde(default)]
    pub exists: Option<bool>,
    /// only counts when the original (unmodified) request's response does not match too
    #[serde(default)]
    pub absent_in_baseline: bool,
    #[serde(default)]
    pub case_sensitive: bool,
    /// a test the text a regex matched has to pass, e.g. a checksum (names: `facts::VALIDATORS`)
    #[serde(default)]
    pub valid: Option<String>,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct ReqTemplate {
    #[serde(default = "get")]
    pub method: String,
    pub path: String,
    /// extra / replacement headers, "Name: value"
    #[serde(default)]
    pub headers: Vec<String>,
    #[serde(default)]
    pub body: Option<String>,
}

fn get() -> String {
    "GET".into()
}

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct CheckDef {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub remediation: String,
    #[serde(default)]
    pub severity: Severity,
    #[serde(default)]
    pub confidence: Confidence,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(rename = "type")]
    pub kind: Kind,
    #[serde(default)]
    pub run_for: Option<RunFor>,
    #[serde(default)]
    pub payloads: Vec<String>,
    #[serde(default)]
    pub insert: Insert,
    /// also insert payloads into these request headers (parameter checks)
    #[serde(default)]
    pub headers: Vec<String>,
    #[serde(default)]
    pub request: Option<ReqTemplate>,
    #[serde(rename = "match")]
    pub matchers: Vec<Matcher>,
    #[serde(default)]
    pub condition: Cond,
    #[serde(default)]
    pub report: String,
    /// passive checks: `match` gives one issue per distinct value found; `page` and `host` one per
    /// host. Every issue lists all addresses.
    #[serde(default)]
    pub once: Option<String>,
    /// passive checks: ids of more general checks that stay quiet when this one fires
    #[serde(default)]
    pub over: Vec<String>,
}

impl CheckDef {
    pub fn run_for(&self) -> RunFor {
        self.run_for.unwrap_or(if self.kind == Kind::Active { RunFor::Parameter } else { RunFor::Request })
    }
}

#[derive(Debug)]
struct CompiledMatcher {
    m: Matcher,
    /// precompiled when the pattern has no {{variables}}
    re: Option<Regex>,
}

#[derive(Debug)]
pub struct Compiled {
    pub def: CheckDef,
    matchers: Vec<CompiledMatcher>,
}

const FIELDS: &[&str] = &[
    "response.body",
    "response.headers",
    "response.status",
    "response.time",
    "response.length",
    "request.method",
    "request.url",
    "request.path",
    "request.query",
    "request.body",
    "request.headers",
    // every query and form parameter, decoded, one name=value per line
    "request.params",
];

fn build_regex(p: &str, case_sensitive: bool) -> Result<Regex, String> {
    RegexBuilder::new(p).case_insensitive(!case_sensitive).size_limit(1 << 24).build().map_err(|e| e.to_string())
}

/// Result of compiling a (draft) check and, for passive checks, running it on known evidence.
#[derive(Serialize, Clone, Debug)]
pub struct CheckTest {
    pub id: String,
    pub name: String,
    pub kind: Kind,
    /// passive checks: did it fire on the evidence? (None for active checks — they need to send requests)
    pub matched: Option<bool>,
}

/// Compiles `source` and, when it is a passive check and evidence is given, evaluates it on that
/// request/response the same way proxied traffic is checked.
pub fn verify_against(source: &str, evidence: Option<(&Target, &[u8], Option<&[u8]>)>) -> Result<CheckTest, String> {
    let c = compile(source)?;
    let matched = match (c.def.kind, evidence) {
        (Kind::Passive, Some((t, req, resp))) => {
            let ctx = EvalCtx::new(t, req, resp, 0);
            let vars = Vars { host: t.origin(), ..Default::default() };
            Some(evaluate(&c, &ctx, None, &vars).is_some())
        }
        _ => None,
    };
    Ok(CheckTest { id: c.def.id.clone(), name: c.def.name.clone(), kind: c.def.kind, matched })
}

/// Parses and validates one YAML check.
pub fn compile(source: &str) -> Result<Compiled, String> {
    let def: CheckDef = serde_yaml::from_str(source).map_err(|e| format!("YAML: {e}"))?;
    if def.id.trim().is_empty() || !def.id.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
        return Err("id: use letters, digits, - _ . only".into());
    }
    if def.name.trim().is_empty() {
        return Err("name is required".into());
    }
    if def.matchers.is_empty() {
        return Err("match: add at least one matcher".into());
    }
    if def.kind == Kind::Passive && !def.payloads.is_empty() {
        return Err("payloads: passive checks never send requests; use type: active".into());
    }
    if def.kind == Kind::Active && def.run_for() == RunFor::Parameter && def.payloads.is_empty() {
        return Err("payloads: a parameter check needs at least one payload".into());
    }
    if def.kind == Kind::Active && def.run_for() == RunFor::Host && def.request.is_none() {
        return Err("request: a host check needs a request (method + path) to send".into());
    }
    if def.once.as_deref().is_some_and(|o| crate::passivepack::Once::parse(o).is_none()) {
        return Err("once: use page, host or match".into());
    }
    let mut matchers = Vec::new();
    for (i, m) in def.matchers.iter().enumerate() {
        let n = i + 1;
        let w = m.r#where.to_ascii_lowercase();
        let known = FIELDS.contains(&w.as_str()) || w.starts_with("response.header.") || w.starts_with("request.header.") || w.starts_with("fact.");
        if !known {
            return Err(format!("match #{n}: unknown field “{}” (e.g. response.body, response.status, response.header.location)", m.r#where));
        }
        let ops = [m.contains.is_some(), m.not_contains.is_some(), m.regex.is_some(), m.not_regex.is_some(), m.equals.is_some(), m.not_equals.is_some(), m.greater_than.is_some(), m.less_than.is_some(), m.exists.is_some()]
            .iter()
            .filter(|x| **x)
            .count();
        if ops != 1 {
            return Err(format!("match #{n}: use exactly one operator (contains, not_contains, regex, not_regex, equals, not_equals, greater_than, less_than, exists)"));
        }
        let pat = m.regex.as_ref().or(m.not_regex.as_ref());
        let re = match pat {
            Some(p) if !p.contains("{{") => Some(build_regex(p, m.case_sensitive).map_err(|e| format!("match #{n}: invalid regex: {e}"))?),
            _ => None,
        };
        if let Some(v) = &m.valid {
            if m.regex.is_none() {
                return Err(format!("match #{n}: valid only works together with regex"));
            }
            if !crate::facts::VALIDATORS.contains(&v.as_str()) {
                return Err(format!("match #{n}: unknown test “{v}” (one of: {})", crate::facts::VALIDATORS.join(", ")));
            }
        }
        matchers.push(CompiledMatcher { m: Matcher { r#where: w, ..m.clone() }, re });
    }
    Ok(Compiled { def, matchers })
}

// ---------------------------------------------------------------------------- evaluation

/// Variables available in payloads, matchers and the report.
#[derive(Default, Clone)]
pub struct Vars {
    pub payload: String,
    pub random: String,
    pub param: String,
    pub original: String,
    pub host: String,
    pub matched: String,
}

fn expand(s: &str, v: &Vars) -> String {
    if !s.contains("{{") {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 16);
    let mut rest = s;
    while let Some(i) = rest.find("{{") {
        out.push_str(&rest[..i]);
        let after = &rest[i + 2..];
        match after.find("}}") {
            Some(j) if j <= 32 => {
                let value = match after[..j].trim() {
                    "payload" => Some(v.payload.as_str()),
                    "random" => Some(v.random.as_str()),
                    "param" => Some(v.param.as_str()),
                    "original" => Some(v.original.as_str()),
                    "host" => Some(v.host.as_str()),
                    "match" => Some(v.matched.as_str()),
                    _ => None,
                };
                match value {
                    Some(x) => out.push_str(x),
                    None => out.push_str(&rest[i..i + 4 + j]), // unknown: keep as written ({{7*7}} payloads)
                }
                rest = &after[j + 2..];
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

fn severity_of(s: &str) -> Severity {
    match s {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" => Severity::Medium,
        "low" => Severity::Low,
        _ => Severity::Info,
    }
}

fn random_token() -> String {
    const A: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut x = (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos() as u64) ^ 0x9E37_79B9_7F4A_7C15;
    (0..8)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            A[(x % A.len() as u64) as usize] as char
        })
        .collect()
}

/// One request/response pair with lazily decoded parts.
pub struct EvalCtx<'a> {
    pub target: &'a Target,
    pub request: &'a [u8],
    pub response: Option<&'a [u8]>,
    pub time_ms: u64,
    body: OnceCell<String>,
    ex: OnceCell<Ex<'a>>,
    /// the exchange as the passive checks already parsed it
    shared: Option<&'a Ex<'a>>,
}

impl<'a> EvalCtx<'a> {
    pub fn new(target: &'a Target, request: &'a [u8], response: Option<&'a [u8]>, time_ms: u64) -> Self {
        Self { target, request, response, time_ms, body: OnceCell::new(), ex: OnceCell::new(), shared: None }
    }

    fn ex(&self) -> &Ex<'_> {
        match self.shared {
            Some(x) => x,
            None => self.ex.get_or_init(|| Ex::from_raw(self.target, self.request, self.response.unwrap_or_default())),
        }
    }

    fn resp_body(&self) -> Option<&str> {
        let r = self.response?;
        if let Some(x) = self.shared {
            return Some(&x.body);
        }
        Some(self.body.get_or_init(|| {
            let bs = http::split_head(r);
            let head = Head::parse(&r[..bs]);
            let (b, _) = http::decode_body(&head, &r[bs..]);
            String::from_utf8_lossy(&b[..b.len().min(8 * 1024 * 1024)]).into_owned()
        }))
    }

    fn header_values(raw: &[u8], name: &str) -> Option<String> {
        let head = Head::parse(&raw[..http::split_head(raw)]);
        let v: Vec<&str> = head.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str()).collect();
        if v.is_empty() {
            None
        } else {
            Some(v.join("\n"))
        }
    }

    pub fn field(&self, name: &str) -> Option<Cow<'_, str>> {
        if let Some(h) = name.strip_prefix("response.header.") {
            return Self::header_values(self.response?, h).map(Cow::Owned);
        }
        if let Some(h) = name.strip_prefix("request.header.") {
            return Self::header_values(self.request, h).map(Cow::Owned);
        }
        if name == "response.body" {
            return self.resp_body().map(Cow::Borrowed);
        }
        if let Some(f) = name.strip_prefix("fact.") {
            let v = Cx::new(self.ex()).fact(f);
            return (!v.is_empty()).then(|| Cow::Owned(v.join("\n")));
        }
        let req_split = http::split_head(self.request);
        Some(Cow::Owned(match name {
            "request.params" => Cx::new(self.ex()).field(name)?.into_owned(),
            "response.headers" => {
                let r = self.response?;
                String::from_utf8_lossy(&r[..http::split_head(r)]).into_owned()
            }
            "response.status" => http::status_of(self.response?).to_string(),
            "response.time" => self.time_ms.to_string(),
            "response.length" => self.resp_body()?.len().to_string(),
            "request.method" => http::request_line_parts(self.request).0,
            "request.url" => {
                let (_, p, q) = http::request_line_parts(self.request);
                format!("{}{}{}", self.target.origin(), p, if q.is_empty() { String::new() } else { format!("?{q}") })
            }
            "request.path" => http::request_line_parts(self.request).1,
            "request.query" => http::request_line_parts(self.request).2,
            "request.body" => String::from_utf8_lossy(&self.request[req_split..]).into_owned(),
            "request.headers" => String::from_utf8_lossy(&self.request[..req_split]).into_owned(),
            _ => return None,
        }))
    }
}

/// Positive match of one matcher's operator on a value; returns the matched text for {{match}}.
fn op_match(cm: &CompiledMatcher, value: Option<&str>, vars: &Vars) -> (bool, Option<String>) {
    let m = &cm.m;
    let ci = |s: &str| if m.case_sensitive { s.to_string() } else { s.to_lowercase() };
    let regex_for = |p: &str| -> Option<Regex> { cm.re.clone().or_else(|| build_regex(&expand(p, vars), m.case_sensitive).ok()) };
    if let Some(needle) = &m.contains {
        let n = expand(needle, vars);
        return match value {
            Some(v) if !n.is_empty() && ci(v).contains(&ci(&n)) => (true, Some(n)),
            _ => (false, None),
        };
    }
    if let Some(needle) = &m.not_contains {
        let n = expand(needle, vars);
        return (value.map_or(true, |v| !ci(v).contains(&ci(&n))), None);
    }
    if let Some(p) = &m.regex {
        let Some(re) = regex_for(p) else { return (false, None) };
        if let Some(test) = &m.valid {
            let hit = value.and_then(|v| re.captures_iter(v).take(200).find_map(|c| crate::facts::valid(test, c.get(1).or_else(|| c.get(0))?.as_str().trim())));
            return (hit.is_some(), hit);
        }
        return match value.and_then(|v| re.captures(v)) {
            Some(c) => (true, c.get(1).or_else(|| c.get(0)).map(|x| x.as_str().chars().take(200).collect())),
            None => (false, None),
        };
    }
    if let Some(p) = &m.not_regex {
        let Some(re) = regex_for(p) else { return (false, None) };
        return (value.map_or(true, |v| !re.is_match(v)), None);
    }
    if let Some(e) = &m.equals {
        let t = expand(&e.text(), vars);
        return (value.map_or(false, |v| ci(v.trim()) == ci(&t)), value.map(|v| v.trim().to_string()));
    }
    if let Some(e) = &m.not_equals {
        let t = expand(&e.text(), vars);
        return (value.map_or(true, |v| ci(v.trim()) != ci(&t)), None);
    }
    let num = value.and_then(|v| v.trim().parse::<f64>().ok());
    if let Some(g) = m.greater_than {
        return (num.map_or(false, |n| n > g), num.map(|n| n.to_string()));
    }
    if let Some(l) = m.less_than {
        return (num.map_or(false, |n| n < l), num.map(|n| n.to_string()));
    }
    if let Some(e) = m.exists {
        // a fact that holds says what it found
        let what = value.filter(|_| e && m.r#where.starts_with("fact.")).map(|v| v.lines().next().unwrap_or("").to_string());
        return (value.is_some() == e, what);
    }
    (false, None)
}

fn positive_op(m: &Matcher) -> bool {
    m.contains.is_some() || m.regex.is_some() || m.equals.is_some() || m.greater_than.is_some() || m.less_than.is_some() || m.exists == Some(true)
}

/// Evaluates all matchers. Returns Some(matched text) when the check fires.
pub fn evaluate(c: &Compiled, ctx: &EvalCtx, baseline: Option<&EvalCtx>, vars: &Vars) -> Option<String> {
    // {{match}} = the first regex capture group the author marked with ( … ); otherwise the
    // first positive match. Lets cheap guards (content-type, method) come first in the list
    // without their text becoming the evidence.
    let mut grouped: Option<String> = None;
    let mut matched = None;
    let mut any = false;
    for cm in &c.matchers {
        let v = ctx.field(&cm.m.r#where);
        let (mut ok, mt) = op_match(cm, v.as_deref(), vars);
        if ok && cm.m.absent_in_baseline && positive_op(&cm.m) {
            if let Some(b) = baseline {
                let bv = b.field(&cm.m.r#where);
                if op_match(cm, bv.as_deref(), vars).0 {
                    ok = false;
                }
            }
        }
        if ok {
            any = true;
            let has_group = cm.m.regex.is_some() && cm.re.as_ref().is_some_and(|r| r.captures_len() > 1);
            if has_group && grouped.is_none() {
                grouped = mt.clone();
            }
            if matched.is_none() {
                matched = mt;
            }
        }
        match c.def.condition {
            Cond::All if !ok => return None,
            Cond::Any if ok => return Some(grouped.or(matched).unwrap_or_default()),
            _ => {}
        }
    }
    if c.def.condition == Cond::All || any {
        Some(grouped.or(matched).unwrap_or_default())
    } else {
        None
    }
}

// ---------------------------------------------------------------------------- insertion points

#[derive(Clone, Debug, PartialEq)]
pub enum PointKind {
    Query,
    Body,
    Cookie,
    Json,
    /// text value of an XML element (SOAP / XML APIs)
    Xml,
    Header,
}

#[derive(Clone, Debug)]
pub struct Point {
    pub kind: PointKind,
    pub name: String,
    /// value range in the request text
    pub start: usize,
    pub end: usize,
}

fn pairs(out: &mut Vec<Point>, s: &str, base: usize, sep: char, kind: PointKind) {
    let mut pos = 0;
    for part in s.split(sep) {
        let start = base + pos;
        pos += part.len() + 1;
        let lead = part.len() - part.trim_start().len();
        let p = &part[lead..];
        if p.is_empty() {
            continue;
        }
        if let Some(e) = p.find('=') {
            let vs = start + lead + e + 1;
            let ve = start + part.trim_end().len();
            out.push(Point { kind: kind.clone(), name: p[..e].to_string(), start: vs, end: ve.max(vs) });
        }
    }
}

/// JSON string / number values with their key names (positional scan, nested objects included).
fn json_points(out: &mut Vec<Point>, body: &str, base: usize) {
    let b = body.as_bytes();
    let mut i = 0;
    let mut last_key: Option<String> = None;
    while i < b.len() && out.len() < 200 {
        match b[i] {
            b'"' => {
                let s = i;
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                let e = i.min(b.len());
                i += 1;
                let mut j = i;
                while j < b.len() && b[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < b.len() && b[j] == b':' {
                    last_key = Some(body[s + 1..e].to_string());
                } else if let Some(k) = last_key.take() {
                    out.push(Point { kind: PointKind::Json, name: k, start: base + s + 1, end: base + e });
                }
            }
            c if c == b'-' || c.is_ascii_digit() => {
                let s = i;
                while i < b.len() && (b[i].is_ascii_digit() || b".eE+-".contains(&b[i])) {
                    i += 1;
                }
                if let Some(k) = last_key.take() {
                    out.push(Point { kind: PointKind::Json, name: k, start: base + s, end: base + i });
                }
            }
            b',' | b'{' | b'[' => {
                last_key = None;
                i += 1;
            }
            _ => i += 1,
        }
    }
}

/// Text values of leaf XML elements (`<name>value</name>`), e.g. SOAP parameters.
fn xml_points(out: &mut Vec<Point>, body: &str, base: usize) {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"<(?:[A-Za-z_][\w.\-]*:)?([A-Za-z_][\w.\-]*)(?:\s[^<>]*)?>([^<]+)</").unwrap());
    for c in re.captures_iter(body).take(200) {
        let v = c.get(2).unwrap();
        if v.as_str().trim().is_empty() {
            continue;
        }
        out.push(Point { kind: PointKind::Xml, name: c[1].to_string(), start: base + v.start(), end: base + v.end() });
    }
}

/// Query, body (urlencoded / JSON) and cookie values of a request (as text).
pub fn insertion_points(text: &str) -> Vec<Point> {
    let mut out = Vec::new();
    let line_end = text.find('\n').unwrap_or(text.len());
    let first = text[..line_end].trim_end_matches('\r');
    let mut parts = first.splitn(3, ' ');
    let method_len = parts.next().map_or(0, |m| m.len());
    if let Some(target) = parts.next() {
        if let Some(q) = target.find('?') {
            let qs_end = target[q + 1..].find('#').map_or(target.len(), |h| q + 1 + h);
            pairs(&mut out, &target[q + 1..qs_end], method_len + 1 + q + 1, '&', PointKind::Query);
        }
    }
    let sep = text.find("\r\n\r\n").map(|i| (i, 4)).or_else(|| text.find("\n\n").map(|i| (i, 2)));
    let head_end = sep.map_or(text.len(), |s| s.0);
    let mut pos = line_end + 1;
    let mut ctype = String::new();
    while pos < head_end {
        let end = text[pos..head_end].find('\n').map_or(head_end, |i| pos + i);
        let line = text[pos..end].trim_end_matches('\r');
        if let Some((k, v)) = line.split_once(':') {
            let vstart = pos + k.len() + 1 + (v.len() - v.trim_start().len());
            if k.trim().eq_ignore_ascii_case("cookie") {
                pairs(&mut out, &text[vstart..pos + line.len()], vstart, ';', PointKind::Cookie);
            } else if k.trim().eq_ignore_ascii_case("content-type") {
                ctype = v.trim().to_ascii_lowercase();
            }
        }
        pos = end + 1;
    }
    if let Some((i, n)) = sep {
        let bstart = i + n;
        let body = &text[bstart..];
        let trimmed = body.trim_end();
        if ctype.contains("xml") || trimmed.starts_with('<') {
            xml_points(&mut out, body, bstart);
        } else if ctype.contains("json") || trimmed.starts_with('{') || trimmed.starts_with('[') {
            json_points(&mut out, body, bstart);
        } else if ctype.contains("x-www-form-urlencoded") || (!trimmed.contains('\n') && trimmed.contains('=') && !ctype.contains("multipart")) {
            pairs(&mut out, trimmed, bstart, '&', PointKind::Body);
        }
    }
    out
}

fn encode_for(kind: &PointKind, v: &str) -> String {
    match kind {
        PointKind::Query | PointKind::Body | PointKind::Cookie => crate::tools::url_encode(v, false),
        PointKind::Json => serde_json::to_string(v).map(|s| s[1..s.len() - 1].to_string()).unwrap_or_default(),
        PointKind::Xml => v.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;"),
        PointKind::Header => v.replace(['\r', '\n'], ""),
    }
}

/// The request text with `payload` put into `p`.
pub fn with_payload(text: &str, p: &Point, payload: &str, insert: Insert) -> String {
    let original = &text[p.start..p.end];
    let enc = encode_for(&p.kind, payload);
    let value = match insert {
        Insert::Replace => enc,
        Insert::Append => format!("{original}{enc}"),
        Insert::Prepend => format!("{enc}{original}"),
    };
    format!("{}{}{}", &text[..p.start], value, &text[p.end..])
}

/// Sets (or adds) a header to `value` in the request text.
fn with_header(text: &str, name: &str, value: &str) -> String {
    let sep = text.find("\r\n\r\n").or_else(|| text.find("\n\n")).unwrap_or(text.len());
    let (head, rest) = text.split_at(sep);
    let nl = if head.contains("\r\n") { "\r\n" } else { "\n" };
    let mut lines: Vec<String> = head.split('\n').map(|l| l.trim_end_matches('\r').to_string()).collect();
    let v = value.replace(['\r', '\n'], "");
    match lines.iter().skip(1).position(|l| l.split_once(':').map_or(false, |(k, _)| k.trim().eq_ignore_ascii_case(name))) {
        Some(i) => lines[i + 1] = format!("{name}: {v}"),
        None => lines.insert(1, format!("{name}: {v}")),
    }
    format!("{}{}", lines.join(nl), rest)
}

/// The value range of header `name` in the request text.
fn header_point(text: &str, name: &str) -> Option<Point> {
    let head_end = text.find("\n\n").or_else(|| text.find("\r\n\r\n")).unwrap_or(text.len());
    let mut pos = text.find('\n')? + 1;
    while pos < head_end {
        let end = text[pos..head_end].find('\n').map_or(head_end, |i| pos + i);
        let line = text[pos..end].trim_end_matches('\r');
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                let start = pos + k.len() + 1 + (v.len() - v.trim_start().len());
                return Some(Point { kind: PointKind::Header, name: name.to_string(), start, end: pos + line.len() });
            }
        }
        pos = end + 1;
    }
    None
}

fn header_value(text: &str, name: &str) -> String {
    let head = Head::parse(text.as_bytes());
    head.get(name).unwrap_or("").to_string()
}

/// Request for a `request:` template on the target's host (keeps Host / Cookie / UA of the original).
fn template_request(t: &ReqTemplate, original: &str, vars: &Vars) -> String {
    let path = expand(&t.path, vars);
    let mut lines = vec![format!("{} {} HTTP/1.1", expand(&t.method, vars), path)];
    for keep in ["Host", "User-Agent", "Cookie", "Authorization"] {
        let v = header_value(original, keep);
        if !v.is_empty() {
            lines.push(format!("{keep}: {v}"));
        }
    }
    let mut text = format!("{}\r\n\r\n{}", lines.join("\r\n"), t.body.as_ref().map(|b| expand(b, vars)).unwrap_or_default());
    for h in &t.headers {
        if let Some((k, v)) = expand(h, vars).split_once(':') {
            text = with_header(&text, k.trim(), v.trim());
        }
    }
    text
}

// ---------------------------------------------------------------------------- issues

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Issue {
    pub id: u64,
    pub check_id: String,
    pub name: String,
    pub severity: Severity,
    pub confidence: Confidence,
    /// passive | active | extension name
    pub source: String,
    pub host: String,
    pub url: String,
    pub param: Option<String>,
    pub payload: Option<String>,
    pub detail: String,
    pub description: String,
    pub remediation: String,
    pub time: u64,
    pub entry_id: Option<u64>,
    /// how many addresses this issue was seen at (the fields above describe one of them)
    pub addresses: usize,
    /// there are more addresses than Belchy lists
    pub more: bool,
    pub target: Target,
}

/// An issue described by another engine (see `Checks::add_rich`).
pub struct RichIssue {
    pub check_id: String,
    pub name: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub source: String,
    pub detail: String,
    pub description: String,
    pub remediation: String,
    pub param: Option<String>,
    pub payload: Option<String>,
    pub dedupe: String,
}

/// An issue with the exchange that proves it. Shared: one exchange often raises several issues.
struct IssueData {
    issue: Issue,
    request: Bytes,
    response: Option<Bytes>,
}

#[derive(Serialize)]
pub struct IssueView {
    pub issue: Issue,
    /// the issue in the list this address belongs to
    pub row: u64,
    pub request: MessageView,
    pub response: Option<MessageView>,
}

/// Summary of a check file for the UI.
#[derive(Serialize, Clone)]
pub struct CheckInfo {
    pub file: String,
    pub id: String,
    pub name: String,
    pub kind: Option<Kind>,
    pub severity: Option<Severity>,
    pub run_for: Option<RunFor>,
    pub tags: Vec<String>,
    pub enabled: bool,
    pub error: Option<String>,
    pub source: String,
    /// "file", "native", "pack" (built-in, from a check pack) or the extension id that contributed it
    pub origin: String,
    /// category of a built-in pack check
    pub pack: String,
    pub description: String,
}

struct CheckFile {
    file: String,
    source: String,
    compiled: Result<Arc<Compiled>, String>,
    origin: String,
}

#[derive(Serialize, Clone)]
struct ScanProgress {
    id: u64,
    done: usize,
    total: usize,
    finished: bool,
    issues: usize,
    label: String,
    error: Option<String>,
}

#[derive(Serialize)]
pub struct ScanStart {
    pub id: u64,
    pub total: usize,
    pub checks: usize,
}

#[derive(Deserialize)]
pub struct ScanItem {
    pub target: Target,
    pub request: String,
}

pub struct Checks {
    dir: PathBuf,
    files: RwLock<Vec<CheckFile>>,
    disabled: RwLock<HashSet<String>>,
    /// the built-in passive checks (hundreds, see passivepack.rs); empty until the licence unlocks them
    packs: RwLock<Arc<Packs>>,
    found: Mutex<Findings>,
    /// issues with new addresses the UI hasn't been told about yet
    grown: Mutex<HashSet<u64>>,
    seen: Mutex<HashSet<String>>,
    next_issue: AtomicU64,
    scans: Mutex<HashMap<u64, Arc<AtomicBool>>>,
    next_scan: AtomicU64,
    /// every request active scans sent (newest last), for the live Scan log
    log: Mutex<std::collections::VecDeque<LogItem>>,
    log_next: AtomicU64,
    /// rows not yet sent to the UI, and when the last batch went
    log_pending: Mutex<(Vec<ScanLogRow>, Option<Instant>)>,
}

const STATE_FILE: &str = "_state.json";
const LOG_KEEP: usize = 3000;
const LOG_REQ_MAX: usize = 64 * 1024;
const LOG_RESP_MAX: usize = 256 * 1024;

/// One request an active scan sent (the Scan log row).
#[derive(Serialize, Clone)]
pub struct ScanLogRow {
    pub id: u64,
    pub scan: u64,
    pub time: u64,
    pub check: String,
    /// insertion point ("q (query)"), empty for request-level checks
    pub param: String,
    pub payload: String,
    pub method: String,
    pub url: String,
    pub status: Option<u16>,
    pub length: Option<usize>,
    pub ms: u64,
    pub error: Option<String>,
    /// the issue this request raised
    pub issue: Option<u64>,
    pub target: Target,
}

struct LogItem {
    row: ScanLogRow,
    request: Vec<u8>,
    response: Option<Vec<u8>>,
}

#[derive(Serialize)]
pub struct ScanLogItem {
    pub row: ScanLogRow,
    pub request: MessageView,
    pub response: Option<MessageView>,
}

impl Checks {
    pub fn new(data_dir: &std::path::Path) -> Self {
        let dir = data_dir.join("checks");
        let _ = std::fs::create_dir_all(&dir);
        // Seed any bundled default check that has never been written before. A
        // manifest of already-seeded ids means user-deleted defaults don't come
        // back, while new defaults shipped in a later build are added on the next
        // startup (existing files are never overwritten, so user edits survive).
        Self::seed_into(&dir);
        let disabled: HashSet<String> = std::fs::read_to_string(dir.join(STATE_FILE)).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
        let c = Self {
            dir,
            files: RwLock::new(Vec::new()),
            disabled: RwLock::new(disabled),
            packs: RwLock::new(Arc::new(Packs::new(Vec::new()))),
            found: Mutex::new(Findings::default()),
            grown: Mutex::new(HashSet::new()),
            seen: Mutex::new(HashSet::new()),
            next_issue: AtomicU64::new(1),
            scans: Mutex::new(HashMap::new()),
            next_scan: AtomicU64::new(1),
            log: Mutex::new(std::collections::VecDeque::new()),
            log_next: AtomicU64::new(1),
            log_pending: Mutex::new((Vec::new(), None)),
        };
        c.reload();
        c
    }

    pub fn dir(&self) -> PathBuf {
        self.dir.clone()
    }

    /// Writes bundled default checks that were never written before. Returns whether it wrote any.
    fn seed_into(dir: &std::path::Path) -> bool {
        let seeded_path = dir.join("_defaults.json");
        let hashes_path = dir.join("_defaults_hash.json");
        let mut seeded: HashSet<String> = std::fs::read_to_string(&seeded_path).ok().and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok()).map(|v| v.into_iter().collect()).unwrap_or_default();
        // id → hash of the content Belchy wrote: a file still matching it was never edited
        let mut hashes: HashMap<String, String> = std::fs::read_to_string(&hashes_path).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
        let mut changed = false;
        let mut hashes_changed = false;
        for (name, src) in default_checks() {
            let path = dir.join(format!("{name}.yaml"));
            let new_hash = content_hash(&src);
            if seeded.insert(name.clone()) {
                changed = true;
                if !path.exists() {
                    let _ = std::fs::write(&path, src.trim_start());
                    hashes.insert(name.clone(), new_hash);
                    hashes_changed = true;
                }
                continue;
            }
            // an installed default the user never edited follows the bundled fixes
            let Ok(current) = std::fs::read_to_string(&path) else { continue };
            let have = content_hash(&current);
            if have == new_hash {
                if hashes.get(&name) != Some(&new_hash) {
                    hashes.insert(name.clone(), new_hash);
                    hashes_changed = true;
                }
                continue;
            }
            let untouched = hashes.get(&name) == Some(&have) || RETIRED_DEFAULTS.iter().any(|(id, h)| *id == name && *h == have);
            if untouched && std::fs::write(&path, src.trim_start()).is_ok() {
                hashes.insert(name.clone(), new_hash);
                hashes_changed = true;
                changed = true;
            }
        }
        if changed {
            let mut ids: Vec<&String> = seeded.iter().collect();
            ids.sort();
            let _ = std::fs::write(&seeded_path, serde_json::to_string(&ids).unwrap_or_default());
        }
        if hashes_changed {
            let _ = std::fs::write(&hashes_path, serde_json::to_string_pretty(&hashes).unwrap_or_default());
        }
        changed
    }

    /// After activation (protected builds can read the defaults only then): seed + reload.
    pub fn seed_defaults(&self) {
        Self::seed_into(&self.dir);
        self.reload();
    }

    /// Re-reads every `*.yaml` in the checks folder (extension checks are kept).
    pub fn reload(&self) {
        if self.packs.read().checks.is_empty() {
            let files = crate::protect::assets_under("packs/");
            if !files.is_empty() {
                *self.packs.write() = Arc::new(Packs::load(&files));
            }
        }
        let mut list: Vec<CheckFile> = Vec::new();
        if let Ok(rd) = std::fs::read_dir(&self.dir) {
            let mut paths: Vec<_> = rd.flatten().map(|e| e.path()).filter(|p| p.extension().map_or(false, |x| x == "yaml" || x == "yml")).collect();
            paths.sort();
            for p in paths {
                let source = std::fs::read_to_string(&p).unwrap_or_default();
                let compiled = compile(&source).map(Arc::new);
                list.push(CheckFile { file: p.file_name().unwrap_or_default().to_string_lossy().into_owned(), source, compiled, origin: "file".into() });
            }
        }
        let mut files = self.files.write();
        let ext: Vec<CheckFile> = files.drain(..).filter(|f| f.origin != "file").collect();
        list.extend(ext);
        *files = list;
    }

    pub fn list(&self) -> Vec<CheckInfo> {
        let disabled = self.disabled.read();
        let mut out: Vec<CheckInfo> = self
            .files
            .read()
            .iter()
            .map(|f| match &f.compiled {
                Ok(c) => CheckInfo {
                    file: f.file.clone(),
                    id: c.def.id.clone(),
                    name: c.def.name.clone(),
                    kind: Some(c.def.kind),
                    severity: Some(c.def.severity),
                    run_for: Some(c.def.run_for()),
                    tags: c.def.tags.clone(),
                    enabled: !disabled.contains(&c.def.id),
                    error: None,
                    source: f.source.clone(),
                    origin: f.origin.clone(),
                    pack: String::new(),
                    description: c.def.description.clone(),
                },
                Err(e) => CheckInfo { file: f.file.clone(), id: f.file.trim_end_matches(".yaml").into(), name: f.file.clone(), kind: None, severity: None, run_for: None, tags: Vec::new(), enabled: false, error: Some(e.clone()), source: f.source.clone(), origin: f.origin.clone(), pack: String::new(), description: String::new() },
            })
            .collect();
        // a check of the user's own with the same id replaces the built-in one
        let own: HashSet<String> = out.iter().map(|c| c.id.clone()).collect();
        for c in self.packs.read().checks.iter().filter(|c| !own.contains(&c.id)) {
            out.push(CheckInfo {
                file: format!("{}.pack", c.id),
                id: c.id.clone(),
                name: c.name.clone(),
                kind: Some(Kind::Passive),
                severity: Some(severity_of(&c.severity)),
                run_for: None,
                tags: c.tags.clone(),
                enabled: !disabled.contains(&c.id),
                error: None,
                source: String::new(), // sent when it is opened (`pack_source`)
                origin: "pack".into(),
                pack: c.pack.clone(),
                description: c.description.clone(),
            });
        }
        drop(disabled);
        out.extend(self.native_infos());
        out
    }

    /// A built-in pack check in the format of the checks folder.
    pub fn pack_source(&self, id: &str) -> Option<String> {
        self.packs.read().get(id).map(crate::passivepack::to_yaml)
    }

    /// Validates and saves a check; `previous_file` is removed when the id (file name) changed.
    pub fn save(&self, source: &str, previous_file: Option<&str>) -> Result<CheckInfo, String> {
        let c = compile(source)?;
        let file = format!("{}.yaml", c.def.id);
        if let Some(prev) = previous_file {
            if prev != file && self.files.read().iter().any(|f| f.file == file && f.origin == "file") {
                return Err(format!("A check with the id “{}” already exists", c.def.id));
            }
        }
        std::fs::write(self.dir.join(&file), source).map_err(|e| format!("Could not save: {e}"))?;
        if let Some(prev) = previous_file {
            if prev != file && !prev.contains(['/', '\\']) {
                let _ = std::fs::remove_file(self.dir.join(prev));
            }
        }
        self.reload();
        self.list().into_iter().find(|i| i.file == file && i.origin == "file").ok_or_else(|| "saved, but could not reload".into())
    }

    pub fn delete(&self, file: &str) -> Result<(), String> {
        if file.contains(['/', '\\']) || !(file.ends_with(".yaml") || file.ends_with(".yml")) {
            return Err("invalid file name".into());
        }
        std::fs::remove_file(self.dir.join(file)).map_err(|e| e.to_string())?;
        self.reload();
        Ok(())
    }

    pub fn set_enabled(&self, ids: &[String], enabled: bool) {
        {
            let mut d = self.disabled.write();
            for id in ids {
                if enabled {
                    d.remove(id);
                } else {
                    d.insert(id.to_string());
                }
            }
        }
        if let Ok(s) = serde_json::to_string(&*self.disabled.read()) {
            let _ = std::fs::write(self.dir.join(STATE_FILE), s);
        }
    }

    /// Enable or disable every check (YAML + native) at once — the Audit cockpit's
    /// "turn everything on" control, so a live audit really covers the whole library.
    pub fn set_all_enabled(&self, enabled: bool) {
        {
            let mut d = self.disabled.write();
            d.clear();
            if !enabled {
                for f in self.files.read().iter() {
                    if let Ok(c) = f.compiled.as_ref() {
                        d.insert(c.def.id.clone());
                    }
                }
                for m in NATIVE {
                    d.insert(m.id.to_string());
                }
                d.extend(self.packs.read().checks.iter().map(|c| c.id.clone()));
            }
        }
        if let Ok(s) = serde_json::to_string(&*self.disabled.read()) {
            let _ = std::fs::write(self.dir.join(STATE_FILE), s);
        }
    }

    /// Replaces the checks contributed by one extension. Returns per-check errors.
    pub fn set_extension_checks(&self, ext: &str, sources: &[String]) -> Vec<String> {
        let mut errors = Vec::new();
        let mut files = self.files.write();
        files.retain(|f| f.origin != ext);
        for (i, s) in sources.iter().enumerate() {
            let compiled = compile(s).map(Arc::new);
            if let Err(e) = &compiled {
                errors.push(format!("check {}: {e}", i + 1));
            }
            files.push(CheckFile { file: format!("{ext}#{}", i + 1), source: s.clone(), compiled, origin: ext.to_string() });
        }
        errors
    }

    fn enabled(&self, kind: Kind) -> Vec<Arc<Compiled>> {
        let disabled = self.disabled.read();
        self.files
            .read()
            .iter()
            .filter_map(|f| f.compiled.as_ref().ok())
            .filter(|c| c.def.kind == kind && !disabled.contains(&c.def.id))
            .cloned()
            .collect()
    }

    // ---- issues

    /// Adds a finding: a new issue, or one more address of an issue that is already in the list.
    /// False when this address is known.
    fn add_issue(&self, app: &AppHandle, data: IssueData, key: impl Into<Key>) -> bool {
        self.add_finding(app, data.issue, Some((data.request, data.response)), key.into())
    }

    fn add_finding(&self, app: &AppHandle, mut issue: Issue, evidence: Option<(Bytes, Option<Bytes>)>, key: Key) -> bool {
        let added = self.found.lock().add(issue.clone(), evidence, key);
        match added {
            Added::Known => return false,
            Added::New => {
                let _ = app.emit("issues:new", vec![issue]);
            }
            Added::Address { row } => {
                // an active test that works at one more place is news; one more page without a header isn't
                if issue.source != "passive" {
                    issue.addresses = 0;
                    let _ = app.emit("issues:address", vec![issue]);
                }
                self.tell_grown(app, row);
            }
        }
        if let Some(eng) = app.try_state::<Arc<crate::engine::Engine>>() {
            eng.persist_issues();
        }
        true
    }

    /// Tells the UI about issues with new addresses, at most a few times a second.
    fn tell_grown(&self, app: &AppHandle, row: u64) {
        {
            let mut g = self.grown.lock();
            g.insert(row);
            if g.len() > 1 {
                return; // a message is already on its way
            }
        }
        let app = app.clone();
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let Some(eng) = app.try_state::<Arc<crate::engine::Engine>>() else { return };
            let ids = std::mem::take(&mut *eng.checks.grown.lock());
            let rows: Vec<serde_json::Value> = {
                let f = eng.checks.found.lock();
                ids.into_iter().filter_map(|id| f.count(id).map(|(n, more)| serde_json::json!({ "id": id, "addresses": n, "more": more }))).collect()
            };
            let _ = app.emit("issues:grown", rows);
        });
    }

    fn make_issue(&self, c: &Compiled, source: &str, target: &Target, request: &[u8], vars: &Vars, entry_id: Option<u64>) -> Issue {
        let (_, p, q) = http::request_line_parts(request);
        let detail = if c.def.report.is_empty() { String::new() } else { expand(&c.def.report, vars) };
        Issue {
            id: self.next_issue.fetch_add(1, Ordering::SeqCst),
            check_id: c.def.id.clone(),
            name: c.def.name.clone(),
            severity: c.def.severity,
            confidence: c.def.confidence,
            source: source.to_string(),
            host: target.host.clone(),
            url: format!("{}{}{}", target.origin(), p, if q.is_empty() { String::new() } else { format!("?{q}") }),
            param: (!vars.param.is_empty()).then(|| vars.param.clone()),
            payload: (!vars.payload.is_empty()).then(|| vars.payload.clone()),
            detail,
            description: c.def.description.clone(),
            remediation: c.def.remediation.clone(),
            time: crate::engine::now_ms(),
            entry_id,
            addresses: 1,
            more: false,
            target: target.clone(),
        }
    }

    /// An issue reported by an extension.
    #[allow(clippy::too_many_arguments)]
    /// Raises an issue from outside the check engine; returns its id.
    pub fn add_external(&self, app: &AppHandle, source: &str, name: &str, severity: Severity, detail: &str, target: Target, request: Vec<u8>, response: Option<Vec<u8>>) -> u64 {
        let (_, p, q) = http::request_line_parts(&request);
        let url = format!("{}{}{}", target.origin(), p, if q.is_empty() { String::new() } else { format!("?{q}") });
        let issue = Issue {
            id: self.next_issue.fetch_add(1, Ordering::SeqCst),
            check_id: format!("ext:{source}"),
            name: name.to_string(),
            severity,
            confidence: Confidence::Tentative,
            source: source.to_string(),
            host: target.host.clone(),
            url: url.clone(),
            param: None,
            payload: None,
            detail: detail.to_string(),
            description: String::new(),
            remediation: String::new(),
            time: crate::engine::now_ms(),
            entry_id: None,
            addresses: 1,
            more: false,
            target,
        };
        let key = format!("ext|{source}|{name}|{url}|{detail}");
        let id = issue.id;
        self.add_issue(app, IssueData { issue, request: Arc::new(request), response: response.map(Arc::new) }, key);
        id
    }

    /// Raises a fully described issue from another engine (Nuclei). Returns its id, or None
    /// when the same finding (`dedupe`) was already reported.
    pub fn add_rich(&self, app: &AppHandle, r: RichIssue, target: Target, request: Vec<u8>, response: Option<Vec<u8>>) -> Option<u64> {
        let (_, p, q) = http::request_line_parts(&request);
        let issue = Issue {
            id: self.next_issue.fetch_add(1, Ordering::SeqCst),
            check_id: r.check_id,
            name: r.name,
            severity: r.severity,
            confidence: r.confidence,
            source: r.source,
            host: target.host.clone(),
            url: format!("{}{}{}", target.origin(), p, if q.is_empty() { String::new() } else { format!("?{q}") }),
            param: r.param,
            payload: r.payload,
            detail: r.detail,
            description: r.description,
            remediation: r.remediation,
            time: crate::engine::now_ms(),
            entry_id: None,
            addresses: 1,
            more: false,
            target,
        };
        let id = issue.id;
        self.add_issue(app, IssueData { issue, request: Arc::new(request), response: response.map(Arc::new) }, r.dedupe).then_some(id)
    }

    /// The issue list, one row per finding and host.
    pub fn issues(&self) -> Vec<Issue> {
        self.found.lock().rows()
    }

    pub fn issue_count(&self) -> usize {
        self.found.lock().len()
    }

    /// Every address of every issue, each as an issue of its own.
    pub fn issues_flat(&self) -> Vec<Issue> {
        self.found.lock().flat()
    }

    /// Every address of every issue: (URL, severity, method when the exchange was kept).
    pub fn issue_urls(&self, host: &str) -> Vec<(String, Severity, Option<String>, Option<u64>)> {
        let f = self.found.lock();
        f.flat().into_iter().filter(|i| i.host == host || i.target.host == host).map(|i| {
            let m = f.get(i.id).and_then(|x| x.2).map(|e| crate::http::request_line_parts(&e.0).0).filter(|m| !m.is_empty());
            (i.url, i.severity, m, i.entry_id)
        }).collect()
    }

    /// The addresses of an issue.
    pub fn issue_places(&self, row: u64) -> Vec<PlaceRow> {
        self.found.lock().places(row)
    }

    pub fn search_issues(&self, q: &str) -> Vec<u64> {
        self.found.lock().search(q)
    }

    /// The issue at one address: its row, and its raw request/response where they were kept (the
    /// rest is in History, see `Engine::issue_raw`).
    pub(crate) fn issue_at(&self, id: u64) -> Option<(Issue, u64, Option<(Bytes, Option<Bytes>)>)> {
        self.found.lock().get(id)
    }

    /// True when a check with this id is already loaded (file, extension or built-in).
    pub fn id_exists(&self, id: &str) -> bool {
        self.list().iter().any(|c| c.id == id)
    }

    pub fn delete_issues(&self, ids: &[u64]) {
        self.found.lock().delete(ids);
    }

    pub fn delete_places(&self, app: &AppHandle, ids: &[u64]) {
        let changed = self.found.lock().delete_places(ids);
        for row in changed {
            self.tell_grown(app, row);
        }
    }

    /// Issues per severity: critical, high, medium, low, info.
    pub fn tally(&self) -> [u32; 5] {
        self.found.lock().tally()
    }

    /// What a saved project still has to write.
    pub(crate) fn take_changes(&self) -> crate::findings::Changes {
        self.found.lock().take_changes()
    }

    /// The current issues go into a project that was just created from them.
    pub(crate) fn keep_issues(&self) {
        self.found.lock().track_all();
    }

    /// The issues of the project being opened (none for a temporary one).
    pub(crate) fn load_issues(&self, saved: crate::project::SavedIssues, track: bool) {
        self.seen.lock().clear();
        let top = self.found.lock().load(saved.rows, saved.places, saved.marks, track);
        self.next_issue.fetch_max(top + 1, Ordering::SeqCst);
    }

    pub fn clear_issues(&self) {
        self.found.lock().clear();
        self.seen.lock().clear();
    }

    // ---- passive

    /// What a passive finding belongs to: one issue per check and host, or per value that was found.
    fn passive_key(id: &str, once: Once, origin: &str, path: &str, matched: &str) -> Key {
        let what = if once == Once::Match { format!("p|{id}|{origin}|{matched}") } else { format!("p|{id}|{origin}") };
        Key::passive(what, path)
    }

    fn pack_issue(&self, c: &crate::passivepack::Check, target: &Target, request: &[u8], vars: Vars, entry_id: u64) -> Issue {
        let (_, p, q) = http::request_line_parts(request);
        Issue {
            id: self.next_issue.fetch_add(1, Ordering::SeqCst),
            check_id: c.id.clone(),
            name: c.name.clone(),
            severity: severity_of(&c.severity),
            confidence: match c.confidence.as_str() {
                "certain" => Confidence::Certain,
                "firm" => Confidence::Firm,
                _ => Confidence::Tentative,
            },
            source: "passive".into(),
            host: target.host.clone(),
            url: format!("{}{}{}", target.origin(), p, if q.is_empty() { String::new() } else { format!("?{q}") }),
            param: None,
            payload: None,
            detail: expand(&c.report, &vars),
            description: c.description.clone(),
            remediation: c.fix.clone(),
            time: crate::engine::now_ms(),
            entry_id: Some(entry_id),
            addresses: 1,
            more: false,
            target: target.clone(),
        }
    }

    /// Runs the enabled passive checks on one proxied exchange.
    pub fn passive(&self, app: &AppHandle, target: &Target, request: &[u8], response: &[u8], time_ms: u64, entry_id: u64) {
        let ex = Ex::from_raw(target, request, response);
        let mut checks = self.enabled(Kind::Passive);
        // checks that silence others go first (the sort keeps the order of the rest)
        checks.sort_by_key(|c| c.def.over.is_empty());
        let vars_for = |matched: String| Vars { host: target.origin(), matched, ..Default::default() };
        let (_, path, _) = http::request_line_parts(request);
        // one copy of the exchange for all issues it raises
        let evidence: OnceCell<(Bytes, Option<Bytes>)> = OnceCell::new();
        let raise = |key: Key, issue: &dyn Fn() -> Issue| {
            // most pages only repeat what is known: find out before building anything
            let Some(keep) = self.found.lock().wants(&key) else { return };
            let ev = keep.then(|| evidence.get_or_init(|| (Arc::new(request.to_vec()), Some(Arc::new(response.to_vec())))).clone());
            self.add_finding(app, issue(), ev, key);
        };
        // the built-in packs first: a precise finding silences the general checks it names
        let mut quiet: HashSet<String> = HashSet::new();
        let packs = self.packs.read().clone();
        if !packs.checks.is_empty() {
            let mut off = self.disabled.read().clone();
            off.extend(self.files.read().iter().filter_map(|f| f.compiled.as_ref().ok()).map(|c| c.def.id.clone()));
            for hit in packs.run(&Cx::new(&ex), &off) {
                let c = hit.check;
                quiet.extend(c.over.iter().cloned());
                let key = Self::passive_key(&c.id, c.once, &target.origin(), &path, &hit.evidence);
                raise(key, &|| self.pack_issue(c, target, request, vars_for(hit.evidence.clone()), entry_id));
            }
        }
        if !checks.is_empty() {
            let mut ctx = EvalCtx::new(target, request, Some(response), time_ms);
            ctx.shared = Some(&ex);
            for c in checks {
                if quiet.contains(&c.def.id) {
                    continue;
                }
                if let Some(m) = evaluate(&c, &ctx, None, &vars_for(String::new())) {
                    let vars = vars_for(m);
                    quiet.extend(c.def.over.iter().cloned());
                    let once = match (c.def.once.as_deref().and_then(Once::parse), c.def.run_for()) {
                        (Some(o), _) => o,
                        (None, RunFor::Host) => Once::Host,
                        _ => Once::Page,
                    };
                    let key = Self::passive_key(&c.def.id, once, &target.origin(), &path, &vars.matched);
                    raise(key, &|| self.make_issue(&c, "passive", target, request, &vars, Some(entry_id)));
                }
            }
        }
        // native (Rust) passive checks
        let body = LazyBody::with(response, &ex.body);
        {
            let disabled = self.disabled.read();
            if !disabled.contains("native-csp") {
                drop(disabled);
                self.csp_check(app, entry_id, target, request, response);
            }
        }
        if !self.disabled.read().contains("native-outdated-component") {
            self.outdated_check(app, entry_id, target, request, response, &body);
        }
        if !self.disabled.read().contains("native-jwt") {
            self.jwt_check(app, entry_id, target, request, response, &body);
        }
        if !self.disabled.read().contains("native-card-numbers") {
            self.card_check(app, entry_id, target, request, response, &body);
        }
        if !self.disabled.read().contains("native-third-party-scripts") {
            self.script_sri_check(app, entry_id, target, request, response, &body);
        }
    }

    // ---- active

    pub fn stop_scan(&self, id: u64) {
        if let Some(c) = self.scans.lock().get(&id) {
            c.store(true, Ordering::SeqCst);
        }
    }

    /// Number of scans currently running (used to pace the live-audit queue).
    pub fn active_scans(&self) -> usize {
        self.scans.lock().len()
    }

    /// Cancel every running scan (Stop all).
    pub fn stop_all(&self) {
        for c in self.scans.lock().values() {
            c.store(true, Ordering::SeqCst);
        }
    }

    /// Starts an active scan of `items` with the enabled active checks (or `only` these ids).
    pub fn start_scan(self: &Arc<Self>, app: AppHandle, timeout: Duration, items: Vec<ScanItem>, only: Option<Vec<String>>, oob: Option<Arc<crate::oob::Oob>>, live: bool) -> Result<ScanStart, String> {
        let mut checks = self.enabled(Kind::Active);
        if let Some(ids) = &only {
            let all: Vec<Arc<Compiled>> = self.files.read().iter().filter_map(|f| f.compiled.as_ref().ok()).filter(|c| c.def.kind == Kind::Active).cloned().collect();
            checks = all.into_iter().filter(|c| ids.contains(&c.def.id)).collect();
        }
        let natives = self.native_enabled(&only);
        if checks.is_empty() && natives.is_empty() {
            return Err("No active checks are enabled. Enable some on the Checks page.".into());
        }
        if items.is_empty() {
            return Err("Nothing to scan".into());
        }
        // count the work up front for the progress bar
        let mut total = 0usize;
        for it in &items {
            let text = it.request.replace("\r\n", "\n");
            let points = insertion_points(&text).len();
            total += 1; // baseline
            for c in &checks {
                total += match c.def.run_for() {
                    RunFor::Parameter => (points + c.def.headers.len()) * c.def.payloads.len(),
                    _ => c.def.payloads.len().max(1),
                };
            }
            for m in &natives {
                total += native_estimate(m.id);
            }
        }
        if total > MAX_SCAN_REQUESTS {
            return Err(format!("This scan would send {total} requests (limit {MAX_SCAN_REQUESTS}). Select fewer requests or checks."));
        }
        let id = self.next_scan.fetch_add(1, Ordering::SeqCst);
        let cancel = Arc::new(AtomicBool::new(false));
        self.scans.lock().insert(id, cancel.clone());
        let me = self.clone();
        let n_checks = checks.len() + natives.len();
        let job = crate::jobs::begin(crate::jobs::Start {
            kind: "scan",
            id: id.to_string(),
            title: if live { "Live audit".into() } else { format!("Active scan #{id}") },
            target: if items.len() == 1 { items[0].target.origin() } else { format!("{} and {} more", items[0].target.origin(), items.len() - 1) },
            view: "checks",
            total: total as u64,
            live,
            ..Default::default()
        });
        tauri::async_runtime::spawn(async move {
            let mut done = 0usize;
            let mut found = 0usize;
            let mut last = Instant::now();
            let jh = job.handle();
            let emit = |done: usize, found: usize, finished: bool, label: String, error: Option<String>| {
                jh.progress(done, total);
                jh.found(found);
                jh.label(&label);
                let _ = app.emit("checks:progress", ScanProgress { id, done, total, finished, issues: found, label, error });
            };
            emit(0, 0, false, "Starting".into(), None);
            'items: for it in items {
                let target = it.target.clone();
                let text = it.request.replace("\r\n", "\n");
                let raw = http::text_to_message(&text, true, true);
                jh.gate(|| cancel.load(Ordering::SeqCst)).await;
                if cancel.load(Ordering::SeqCst) {
                    break 'items;
                }
                // baseline: the request as it is
                crate::throttle::wait(&target.host).await;
                let started = Instant::now();
                let (base, _) = me.logged_send(&app, id, "Baseline", "", "", &target, &raw, timeout).await;
                let base = base.ok();
                let base_ms = started.elapsed().as_millis() as u64;
                done += 1;
                let base_resp = base.as_ref().map(|b| b.response.clone());
                for c in &checks {
                    let vars = Vars { host: target.origin(), random: random_token(), ..Default::default() };
                    let mut variants: Vec<(String, Vars)> = Vec::new();
                    match c.def.run_for() {
                        RunFor::Parameter => {
                            // (text the point belongs to, point): header points live in a copy
                            // of the request where that header is guaranteed to exist
                            let mut targets: Vec<(String, Point)> = insertion_points(&text).into_iter().map(|p| (text.clone(), p)).collect();
                            for hname in &c.def.headers {
                                let with = with_header(&text, hname, &header_value(&text, hname));
                                if let Some(p) = header_point(&with, hname) {
                                    targets.push((with, p));
                                }
                            }
                            for (base_text, p) in &targets {
                                for pl in &c.def.payloads {
                                    let mut v = vars.clone();
                                    v.param = format!("{} ({})", p.name, kind_label(&p.kind));
                                    v.original = base_text[p.start..p.end].to_string();
                                    v.payload = expand(pl, &v);
                                    variants.push((with_payload(base_text, p, &v.payload, c.def.insert), v));
                                }
                            }
                        }
                        RunFor::Request | RunFor::Host => {
                            if c.def.run_for() == RunFor::Host && !me.seen.lock().insert(format!("host-run|{}|{}", c.def.id, target.origin())) {
                                done += c.def.payloads.len().max(1);
                                continue;
                            }
                            let pls: Vec<String> = if c.def.payloads.is_empty() { vec![String::new()] } else { c.def.payloads.clone() };
                            for pl in pls {
                                let mut v = vars.clone();
                                v.payload = expand(&pl, &v);
                                let t = match &c.def.request {
                                    Some(tpl) => template_request(tpl, &text, &v),
                                    None => text.clone(),
                                };
                                variants.push((t, v));
                            }
                        }
                    }
                    // one finding per insertion point is enough
                    let mut reported: HashSet<String> = HashSet::new();
                    for (vtext, v) in variants {
                        jh.gate(|| cancel.load(Ordering::SeqCst)).await;
                        if cancel.load(Ordering::SeqCst) {
                            break 'items;
                        }
                        done += 1;
                        if reported.contains(&v.param) {
                            continue;
                        }
                        // {{oob}} in a check payload → a fresh callback URL, correlated to this check
                        let vtext = match &oob {
                            Some(o) if crate::oob::Oob::has_token(&vtext) => o.expand(&vtext, &format!("Check {}", c.def.id), &v.host, Some(target.clone()), None).0,
                            _ => vtext,
                        };
                        let vraw = http::text_to_message(&vtext, true, true);
                        crate::throttle::wait(&target.host).await;
                        let started = Instant::now();
                        let (resp, log_id) = me.logged_send(&app, id, &c.def.name, &v.param, &v.payload, &target, &vraw, timeout).await;
                        let ms = started.elapsed().as_millis() as u64;
                        if let Ok(ex) = resp {
                            let ctx = EvalCtx::new(&target, &vraw, Some(&ex.response), ms);
                            let bctx = base_resp.as_ref().map(|b| EvalCtx::new(&target, &raw, Some(b.as_slice()), base_ms));
                            if let Some(m) = evaluate(c, &ctx, bctx.as_ref(), &v) {
                                let mut v2 = v.clone();
                                v2.matched = m;
                                let issue = me.make_issue(c, "active", &target, &vraw, &v2, None);
                                let issue_id = issue.id;
                                let key = format!("a|{}|{}|{}", c.def.id, issue.url.split('?').next().unwrap_or(""), v2.param);
                                if me.add_issue(&app, IssueData { issue, request: Arc::new(vraw.clone()), response: Some(Arc::new(ex.response.clone())) }, key) {
                                    found += 1;
                                    me.mark_log(&app, log_id, issue_id);
                                }
                                reported.insert(v.param.clone());
                            }
                        }
                        if last.elapsed() > Duration::from_millis(150) {
                            last = Instant::now();
                            emit(done, found, false, c.def.name.clone(), None);
                        }
                    }
                }
                // native (Rust) checks: each runs its own request campaign against this item
                for m in &natives {
                    jh.gate(|| cancel.load(Ordering::SeqCst)).await;
                    if cancel.load(Ordering::SeqCst) {
                        break 'items;
                    }
                    me.run_native(&app, m, &target, &text, base_resp.as_deref(), timeout, &cancel, &mut done, &mut found, &mut last, total, id).await;
                    emit(done.min(total), found, false, m.name.to_string(), None);
                }
            }
            let stopped = cancel.load(Ordering::SeqCst);
            me.flush_log(&app, true);
            emit(done.min(total), found, true, if stopped { "Stopped".into() } else { "Finished".into() }, None);
            me.scans.lock().remove(&id);
            job.end(stopped, None);
        });
        Ok(ScanStart { id, total, checks: n_checks })
    }
}

/// Earlier bundled versions of default checks that had a flaw (id, sha256 of the content). An
/// installed copy still exactly like one of them is replaced by the current version on startup;
/// a copy the user edited is never touched.
const RETIRED_DEFAULTS: &[(&str, &str)] = &[
    // matched its own reflected `$where` payload
    ("nosql-injection", "9e5af3bc58da52d894553b9c5b5ba7983fc2ff42fbb5a5306f39266b8a8ed058"),
    // matched its own reflected metadata URLs (iam/security-credentials, computeMetadata, instance-identity)
    ("ssrf-metadata", "e70974b40e3c1897feff2ca68a290cf68acd0987a03bf656b0b23892a1562f09"),
];

/// Hash of a check file's content, independent of leading whitespace and line endings.
fn content_hash(src: &str) -> String {
    use sha2::{Digest, Sha256};
    let norm = src.trim_start().replace("\r\n", "\n");
    Sha256::digest(norm.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn kind_label(k: &PointKind) -> &'static str {
    match k {
        PointKind::Query => "query",
        PointKind::Body => "body",
        PointKind::Cookie => "cookie",
        PointKind::Json => "JSON",
        PointKind::Xml => "XML",
        PointKind::Header => "header",
    }
}

// ---------------------------------------------------------------------------- built-in examples

/// The built-in example checks (`assets/protected/checks/NN-<id>.yaml`), written to the checks
/// folder once; edit or delete them freely. Protected builds can read them only once activated.
fn default_checks() -> Vec<(String, String)> {
    crate::protect::assets_under("checks/")
        .into_iter()
        .map(|(file, src)| {
            let stem = file.trim_end_matches(".yaml");
            let id = stem.split_once('-').map_or(stem, |(_, id)| id).to_string();
            (id, src)
        })
        .collect()
}

// ---------------------------------------------------------------------------- native (Rust) checks
//
// A few checks need iterative, stateful logic the YAML matcher engine can't express
// (bulk param guessing, time-based desync probes). They are written in Rust but behave
// like any other active check: they show up in the Checks list, can be toggled, run in
// the active scan, and raise the same Issues. `run_for` is effectively "request".

/// Waits while the scan is paused (Jobs list); a stop releases it.
async fn hold(scan_id: u64, cancel: &AtomicBool) {
    crate::jobs::handle("scan", scan_id).gate(|| cancel.load(Ordering::SeqCst)).await;
}

pub struct NativeMeta {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub remediation: &'static str,
    pub severity: Severity,
    pub confidence: Confidence,
    pub kind: Kind,
    pub tags: &'static [&'static str],
}

pub const NATIVE: &[NativeMeta] = &[
    NativeMeta {
        id: "native-csp",
        name: "Content-Security-Policy weaknesses",
        description: "Parses the response's Content-Security-Policy and flags missing or bypassable directives (unsafe-inline, unsafe-eval, wildcard/scheme sources, missing object-src / base-uri / default-src, or no policy at all).",
        remediation: "Serve a strict CSP: a nonce/hash-based script-src without 'unsafe-inline', object-src 'none', base-uri 'none', a default-src fallback, and frame-ancestors to stop framing.",
        severity: Severity::Low,
        confidence: Confidence::Firm,
        kind: Kind::Passive,
        tags: &["headers", "csp"],
    },
    NativeMeta {
        id: "native-hidden-params",
        name: "Hidden parameters",
        description: "Guesses query parameters the application honours but does not advertise. Reflected hidden parameters are frequent injection points (XSS, SSRF, open redirect) and unkeyed ones can enable web cache poisoning.",
        remediation: "Remove debug/legacy parameters, and treat every parameter — documented or not — as untrusted input.",
        severity: Severity::Low,
        confidence: Confidence::Firm,
        kind: Kind::Active,
        tags: &["discovery", "params"],
    },
    NativeMeta {
        id: "native-hidden-headers",
        name: "Hidden / proxy request headers",
        description: "Sends common proxy and framework request headers (X-Forwarded-Host, X-Original-URL, X-Forwarded-For, …) and reports the ones the application reflects or reacts to. These enable host-header attacks, open redirects, SSRF and cache poisoning.",
        remediation: "Ignore untrusted forwarding headers at the application, or strip them at the edge and only trust ones your own infrastructure sets.",
        severity: Severity::Low,
        confidence: Confidence::Firm,
        kind: Kind::Active,
        tags: &["discovery", "headers"],
    },
    NativeMeta {
        id: "native-backup-files",
        name: "Backup / source file exposed",
        description: "Appends common backup and editor-swap suffixes (.bak, ~, .old, .save, .swp, .orig …) to each requested file and reports copies that download. These often leak source code, credentials or configuration.",
        remediation: "Remove backup and temporary files from the web root; deny-list these extensions at the server; never edit files in place on a live server.",
        severity: Severity::Medium,
        confidence: Confidence::Tentative,
        kind: Kind::Active,
        tags: &["discovery", "files", "info-disclosure"],
    },
    NativeMeta {
        id: "native-outdated-component",
        name: "Outdated / disclosed software version",
        description: "Reads the server and framework versions the response discloses (Server, X-Powered-By, X-AspNet-Version, X-Generator and common JavaScript libraries) and flags versions that are end-of-life or far behind, against a bundled offline list. Works with no internet.",
        remediation: "Upgrade the component to a supported release, and stop disclosing exact versions in headers or markup.",
        severity: Severity::Low,
        confidence: Confidence::Tentative,
        kind: Kind::Passive,
        tags: &["info-disclosure", "components", "outdated"],
    },
    NativeMeta {
        id: "native-request-smuggling",
        name: "HTTP request smuggling (CL.TE / TE.CL / H2)",
        description: "Sends safe, self-contained time-delay probes to detect front-end/back-end desync (CL.TE, TE.CL and an HTTP/2 downgrade variant). A hang relative to a control request indicates the two servers disagree on request boundaries.",
        remediation: "Make the front-end and back-end agree on request length: reject ambiguous Content-Length/Transfer-Encoding, disable upstream HTTP/1.1 reuse, or normalise requests at the edge.",
        severity: Severity::High,
        confidence: Confidence::Tentative,
        kind: Kind::Active,
        tags: &["smuggling", "desync"],
    },
    NativeMeta {
        id: "native-jwt",
        name: "JWT weaknesses",
        description: "Decodes every JSON Web Token seen in traffic (Authorization header, cookies, Set-Cookie and response bodies) and flags unsigned tokens (alg none), tokens that never expire or live for more than 30 days, sensitive data in the readable claims, and headers that point at a signing key (jku / x5u / jwk) an attacker may be able to swap.",
        remediation: "Reject alg none and pin the expected algorithm server-side; give access tokens a short lifetime (minutes to hours) with refresh tokens for longer sessions; keep personal or secret data out of claims (they are only base64, not encrypted); ignore jku / x5u / jwk from the token and use a fixed key set.",
        severity: Severity::Low,
        confidence: Confidence::Firm,
        kind: Kind::Passive,
        tags: &["jwt", "auth", "session"],
    },
    NativeMeta {
        id: "native-card-numbers",
        name: "Payment card numbers in a response",
        description: "Finds credit / debit card numbers in responses: digit runs that pass the Luhn checksum and match a real card network prefix and length (Visa, Mastercard, Amex, Discover, JCB, Diners, UnionPay). Published test card numbers are reported separately at Info.",
        remediation: "Never return full card numbers — show only the last four digits; keep card data inside the PCI scope (a tokenising payment provider) and out of APIs, logs and pages.",
        severity: Severity::Medium,
        confidence: Confidence::Tentative,
        kind: Kind::Passive,
        tags: &["info-disclosure", "pci", "privacy"],
    },
    NativeMeta {
        id: "native-third-party-scripts",
        name: "Third-party script without Subresource Integrity",
        description: "An HTML page loads JavaScript from another site without an integrity attribute. Whoever controls that host (or compromises it) runs code in this application with the user's session — the supply-chain path behind many card-skimming attacks.",
        remediation: "Self-host third-party libraries, or add integrity=\"sha384-…\" and crossorigin=\"anonymous\" to each <script>; restrict script sources with a CSP. Loaders that change constantly (tag managers, analytics) can't use SRI — review that you trust them.",
        severity: Severity::Low,
        confidence: Confidence::Tentative,
        kind: Kind::Passive,
        tags: &["supply-chain", "javascript", "sri"],
    },
];

fn native_source(m: &NativeMeta) -> String {
    format!(
        "# {} — built-in check\n#\n# {}\n#\n# Severity: {:?}   Confidence: {:?}\n#\n# Remediation: {}\n#\n# This is a native Rust check: it can be enabled or disabled, but not edited.",
        m.name, m.description, m.severity, m.confidence, m.remediation
    )
}

fn native_estimate(id: &str) -> usize {
    match id {
        "native-hidden-params" => param_wordlist().len().div_ceil(24) + param_impact().len(),
        "native-hidden-headers" => header_wordlist().len(),
        "native-request-smuggling" => 8,
        "native-backup-files" => 9,
        _ => 0,
    }
}

#[derive(Clone, Copy)]
enum HdrCat {
    Host,
    Url,
    Ip,
    Misc,
}

// request-header names worth probing, with the kind of canary value to send
// (assets/protected/native/headers.txt: "Name<TAB>Host|Url|Ip|Misc")
fn header_wordlist() -> Vec<(String, HdrCat)> {
    crate::protect::asset("native/headers.txt")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let (name, cat) = l.split_once('\t')?;
            let cat = match cat.trim() {
                "Host" => HdrCat::Host,
                "Url" => HdrCat::Url,
                "Ip" => HdrCat::Ip,
                _ => HdrCat::Misc,
            };
            Some((name.trim().to_string(), cat))
        })
        .collect()
}

// common hidden query parameters (reflection pass)
fn param_wordlist() -> Vec<String> {
    word_lines("native/params.txt")
}

// higher-impact params, probed individually so a non-reflected behaviour change can be pinned down
fn param_impact() -> Vec<String> {
    word_lines("native/impact.txt")
}

fn word_lines(asset: &str) -> Vec<String> {
    crate::protect::asset(asset).unwrap_or_default().lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect()
}

fn decoded_body(raw: &[u8]) -> String {
    let bs = http::split_head(raw);
    let head = Head::parse(&raw[..bs]);
    let (b, _) = http::decode_body(&head, &raw[bs..]);
    String::from_utf8_lossy(&b[..b.len().min(4 * 1024 * 1024)]).into_owned()
}

fn resp_header(raw: &[u8], name: &str) -> Option<String> {
    let head = Head::parse(&raw[..http::split_head(raw)]);
    head.get(name).map(|s| s.to_string())
}

// ---------------------------------------------------------------------------- native passive detectors
//
// Pure functions (no AppHandle) so they are unit-tested directly; the `*_check` methods on
// `Checks` only gate on content type, call these, and raise issues.

/// The decoded response body, decoded at most once and only if a check asks for it.
struct LazyBody<'a> {
    raw: &'a [u8],
    cell: OnceCell<Cow<'a, str>>,
}

impl<'a> LazyBody<'a> {
    #[cfg(test)]
    fn new(raw: &'a [u8]) -> Self {
        Self { raw, cell: OnceCell::new() }
    }
    /// A body that was decoded already.
    fn with(raw: &'a [u8], body: &'a str) -> Self {
        Self { raw, cell: OnceCell::from(Cow::Borrowed(body)) }
    }
    /// At most `max` bytes of the body (cut on a char boundary).
    fn get(&self, max: usize) -> &str {
        let b = self.cell.get_or_init(|| Cow::Owned(decoded_body(self.raw)));
        let mut end = b.len().min(max);
        while !b.is_char_boundary(end) {
            end -= 1;
        }
        &b[..end]
    }
}

fn b64url_json(part: &str) -> Option<serde_json::Value> {
    use base64::Engine;
    let b = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(part.trim_end_matches('=')).ok()?;
    serde_json::from_slice(&b).ok()
}

fn jwt_re() -> &'static Regex {
    static R: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    R.get_or_init(|| Regex::new(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*").unwrap())
}

/// (where it was seen, token) for each distinct JWT in the exchange — at most 8.
fn jwts_in(request: &[u8], response: &[u8], body: &LazyBody) -> Vec<(String, String)> {
    let re = jwt_re();
    let mut out: Vec<(String, String)> = Vec::new();
    let mut push = |w: String, t: &str| {
        if out.len() < 8 && !out.iter().any(|(_, x)| x == t) {
            out.push((w, t.to_string()));
        }
    };
    let rq = Head::parse(&request[..http::split_head(request)]);
    for (n, v) in &rq.headers {
        let l = n.to_ascii_lowercase();
        if l == "authorization" || l == "cookie" || l.starts_with("x-") {
            for m in re.find_iter(v) {
                let w = if l == "cookie" {
                    let before = &v[..m.start()];
                    let name = before.rsplit(';').next().unwrap_or("").trim().trim_end_matches('=');
                    format!("request cookie {name}")
                } else {
                    format!("request header {n}")
                };
                push(w, m.as_str());
            }
        }
    }
    let rs = Head::parse(&response[..http::split_head(response)]);
    for (n, v) in &rs.headers {
        if n.eq_ignore_ascii_case("set-cookie") {
            let name = v.split('=').next().unwrap_or("").trim();
            for m in re.find_iter(v) {
                push(format!("Set-Cookie {name}"), m.as_str());
            }
        }
    }
    let ct = rs.get("content-type").unwrap_or("").to_ascii_lowercase();
    let binary = ["image/", "font/", "video/", "audio/", "application/octet-stream", "application/pdf", "application/zip"].iter().any(|p| ct.starts_with(p));
    if !binary {
        for m in re.find_iter(body.get(1 << 20)) {
            push("response body".into(), m.as_str());
        }
    }
    out
}

type NativeHit = (&'static str, Severity, Confidence, String);

/// Claim names (lower-case, punctuation removed) that should never ride in a readable token.
const SENSITIVE_CLAIMS: &[&str] = &[
    "password", "passwd", "pwd", "secret", "clientsecret", "apikey", "privatekey", "ssn", "socialsecuritynumber", "nationalid", "cnp", "creditcard", "cardnumber", "ccnumber", "cvv", "cvc", "pin", "iban", "dob", "dateofbirth",
];

fn sensitive_claims(v: &serde_json::Value, prefix: &str, depth: usize, out: &mut Vec<String>) {
    let Some(o) = v.as_object() else { return };
    for (k, val) in o {
        let norm: String = k.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase();
        let path = if prefix.is_empty() { k.clone() } else { format!("{prefix}.{k}") };
        let filled = match val {
            serde_json::Value::String(s) => !s.trim().is_empty(),
            serde_json::Value::Number(_) => true,
            _ => false,
        };
        if filled && SENSITIVE_CLAIMS.contains(&norm.as_str()) {
            out.push(path.clone());
        }
        if depth < 2 && val.is_object() {
            sensitive_claims(val, &path, depth + 1, out);
        }
    }
}

/// Weaknesses of one JWT. `now` = unix seconds.
fn jwt_findings(token: &str, now: i64) -> Vec<NativeHit> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return vec![];
    }
    let (Some(h), Some(p)) = (b64url_json(parts[0]), b64url_json(parts[1])) else { return vec![] };
    let (Some(ho), Some(po)) = (h.as_object(), p.as_object()) else { return vec![] };
    let alg = ho.get("alg").and_then(|a| a.as_str()).unwrap_or("");
    let mut f: Vec<NativeHit> = Vec::new();
    if alg.eq_ignore_ascii_case("none") {
        let nosig = if parts[2].is_empty() { " and carries no signature" } else { "" };
        f.push(("alg-none", Severity::High, Confidence::Firm, format!("The token header says alg \"{alg}\" — the token is not signed{nosig}. If the server accepts it, anyone can forge any claims (try it on the JWT page).")));
    }
    let num = |k: &str| po.get(k).and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|x| x as i64)));
    match num("exp") {
        None => f.push(("no-exp", Severity::Low, Confidence::Firm, "The token has no exp claim, so it never expires: a token that leaks (logs, browser history, XSS) stays valid until the signing key is changed.".into())),
        Some(exp) => {
            let (start, from) = match num("iat").or_else(|| num("nbf")) {
                Some(s) => (s, "exp − iat"),
                None => (now, "from now"),
            };
            let life = exp - start;
            if life > 30 * 86_400 {
                f.push(("long-lived", Severity::Low, Confidence::Tentative, format!("The token stays valid for about {} days ({from}). A leaked long-lived token gives an attacker the session for that long.", life / 86_400)));
            }
        }
    }
    let mut sens = Vec::new();
    sensitive_claims(&p, "", 0, &mut sens);
    if !sens.is_empty() {
        f.push(("sensitive-claims", Severity::Medium, Confidence::Firm, format!("The token carries sensitive data in readable claims: {}. JWT claims are only base64-encoded, not encrypted — anyone holding the token can read them.", sens.join(", "))));
    }
    let keyhdr: Vec<&str> = ["jku", "x5u", "jwk", "x5c"].into_iter().filter(|k| ho.contains_key(*k)).collect();
    if !keyhdr.is_empty() {
        f.push(("key-header", Severity::Low, Confidence::Tentative, format!("The token header carries {} — it tells the server where to find the verification key. If the server follows it, an attacker can sign tokens with their own key (JWT page → jwk / jku injection).", keyhdr.join(", "))));
    }
    f
}

/// Published test card numbers (Stripe, Adyen, Braintree, PayPal docs …).
const TEST_CARDS: &[&str] = &[
    "4111111111111111", "4242424242424242", "4012888888881881", "4000056655665556", "4222222222222", "4000000000000002", "4000000000009995", "5555555555554444", "5105105105105100", "5200828282828210", "5454545454545454", "2223003122003222", "2222400070000005", "378282246310005", "371449635398431", "378734493671000", "6011111111111117", "6011000990139424", "6011000400000000", "3530111333300000", "3566002020360505", "30569309025904", "38520000023237", "36227206271667", "6200000000000005", "4917610000000000", "4444333322221111",
];

fn card_re() -> &'static Regex {
    static R: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    R.get_or_init(|| Regex::new(r"\b(\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{1,7}|\d{4}[ -]\d{6}[ -]\d{4,5}|\d{15,16})\b").unwrap())
}

fn luhn(d: &str) -> bool {
    let mut sum = 0u32;
    for (i, c) in d.bytes().rev().enumerate() {
        let mut x = (c - b'0') as u32;
        if i % 2 == 1 {
            x *= 2;
            if x > 9 {
                x -= 9;
            }
        }
        sum += x;
    }
    sum % 10 == 0
}

/// The card network for a digit string with a valid prefix *and* length for that network.
fn card_network(d: &str) -> Option<&'static str> {
    let n = |k: usize| d.get(..k).and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
    let len = d.len();
    if d.starts_with('4') && [13, 16, 19].contains(&len) {
        Some("Visa")
    } else if ((51..=55).contains(&n(2)) || (2221..=2720).contains(&n(4))) && len == 16 {
        Some("Mastercard")
    } else if (n(2) == 34 || n(2) == 37) && len == 15 {
        Some("American Express")
    } else if (d.starts_with("6011") || (644..=649).contains(&n(3)) || d.starts_with("65")) && (16..=19).contains(&len) {
        Some("Discover")
    } else if (3528..=3589).contains(&n(4)) && (16..=19).contains(&len) {
        Some("JCB")
    } else if ((300..=305).contains(&n(3)) || [36, 38, 39].contains(&n(2))) && (14..=19).contains(&len) {
        Some("Diners Club")
    } else if d.starts_with("62") && (16..=19).contains(&len) {
        Some("UnionPay")
    } else {
        None
    }
}

/// Card numbers in `text`: (masked number, network, is a published test card). At most 10.
fn card_numbers(text: &str) -> Vec<(String, &'static str, bool)> {
    let mut out: Vec<(String, &'static str, bool)> = Vec::new();
    let mut seen = HashSet::new();
    let bytes = text.as_bytes();
    // a separator glued to another digit run means a longer number (decimal, date, version, phone)
    let glued = |i: Option<usize>, j: Option<usize>| matches!((i.map(|i| bytes[i]), j.map(|j| bytes[j])), (Some(b'.' | b'-' | b'/' | b',' | b':'), Some(b'0'..=b'9')));
    for m in card_re().find_iter(text) {
        let (s, e) = (m.start(), m.end());
        if glued(s.checked_sub(1), s.checked_sub(2)) || glued((e < bytes.len()).then_some(e), (e + 1 < bytes.len()).then_some(e + 1)) {
            continue;
        }
        let raw = m.as_str();
        if raw.contains(' ') && raw.contains('-') {
            continue;
        }
        let d: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
        if d.bytes().all(|b| b == d.as_bytes()[0]) || !luhn(&d) {
            continue;
        }
        let Some(net) = card_network(&d) else { continue };
        if !seen.insert(d.clone()) {
            continue;
        }
        let masked = format!("{}{}{}", &d[..6], "•".repeat(d.len() - 10), &d[d.len() - 4..]);
        out.push((masked, net, TEST_CARDS.contains(&d.as_str())));
        if out.len() >= 10 {
            break;
        }
    }
    out
}

/// Script loaders whose content changes constantly, so SRI is impossible — reported at Info.
const DYNAMIC_LOADERS: &[&str] = &[
    "googletagmanager.com", "google-analytics.com", "gstatic.com", "google.com", "googleapis.com", "js.stripe.com", "connect.facebook.net", "hotjar.com", "licdn.com", "segment.com", "hs-scripts.com", "hs-analytics.net", "bing.com", "clarity.ms", "cookielaw.org", "onetrust.com", "challenges.cloudflare.com", "paypal.com", "recaptcha.net", "hcaptcha.com", "doubleclick.net", "intercom.io", "intercomcdn.com", "newrelic.com", "nr-data.net", "sentry-cdn.com",
];

/// "Site" of a host for same-party comparison: the last two labels, or three under a
/// two-letter country code with a short second level (example.co.uk, example.com.ro).
fn site_of(host: &str) -> String {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    let h = h.rsplit_once(':').filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit())).map_or(h.as_str(), |(a, _)| a).to_string();
    if h.parse::<std::net::IpAddr>().is_ok() || h.starts_with('[') {
        return h;
    }
    let labels: Vec<&str> = h.split('.').collect();
    let n = labels.len();
    if n >= 3 && labels[n - 1].len() == 2 && labels[n - 2].len() <= 3 {
        labels[n - 3..].join(".")
    } else if n >= 2 {
        labels[n - 2..].join(".")
    } else {
        h
    }
}

/// External `<script src>` without `integrity`: (script host, full src, is a dynamic loader). One per host.
fn third_party_scripts(page_host: &str, html: &str) -> Vec<(String, String, bool)> {
    static TAG: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    static SRC: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    static INTEG: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let tag = TAG.get_or_init(|| Regex::new(r"(?i)<script\b([^>]*)>").unwrap());
    let src = SRC.get_or_init(|| Regex::new(r#"(?i)\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#).unwrap());
    let integ = INTEG.get_or_init(|| Regex::new(r"(?i)\bintegrity\s*=\s*[^\s>]").unwrap());
    let page_site = site_of(page_host);
    let mut out: Vec<(String, String, bool)> = Vec::new();
    for t in tag.captures_iter(html) {
        let attrs = &t[1];
        let Some(s) = src.captures(attrs) else { continue };
        let url = s.get(1).or_else(|| s.get(2)).or_else(|| s.get(3)).map_or("", |m| m.as_str()).trim();
        let lower = url.to_ascii_lowercase();
        let rest = if let Some(r) = lower.strip_prefix("https://").or_else(|| lower.strip_prefix("http://")) {
            r
        } else if let Some(r) = lower.strip_prefix("//") {
            r
        } else {
            continue; // relative = same origin
        };
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        let host = authority.rsplit('@').next().unwrap_or("");
        let host = host.rsplit_once(':').filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit())).map_or(host, |(a, _)| a);
        if host.is_empty() || site_of(host) == page_site || integ.is_match(attrs) {
            continue;
        }
        if out.iter().any(|(h, _, _)| h == host) {
            continue;
        }
        let dynamic = DYNAMIC_LOADERS.iter().any(|d| host == *d || host.ends_with(&format!(".{d}")));
        out.push((host.to_string(), url.chars().take(300).collect(), dynamic));
        if out.len() >= 20 {
            break;
        }
    }
    out
}

/// Heuristic: does the response look cacheable by a shared cache? (web-cache-poisoning hint)
fn looks_cacheable(raw: &[u8]) -> bool {
    let head = Head::parse(&raw[..http::split_head(raw)]);
    let cc = head.get("cache-control").unwrap_or("").to_ascii_lowercase();
    if cc.contains("no-store") || cc.contains("private") || cc.contains("no-cache") {
        return false;
    }
    cc.contains("public") || cc.contains("max-age") || head.get("age").is_some() || head.get("x-cache").map_or(false, |v| v.to_ascii_lowercase().contains("hit"))
}

/// Evaluates a Content-Security-Policy string; returns (worst severity, weakness list).
/// One offline "outdated component" rule. `body` = match the decoded body (else the header block).
/// This is the bundled, internet-free version/EOL list used by `native-outdated-component`.
struct OutRule {
    id: &'static str,
    sev: Severity,
    body: bool,
    pat: &'static str,
    note: &'static str,
}

const OUTDATED: &[OutRule] = &[
    OutRule { id: "apache-2.0-2.2", sev: Severity::Low, body: false, pat: r"(?i)server:[^\r\n]*apache/2\.[02]\.", note: "Apache httpd 2.0/2.2 is end-of-life. Upgrade to a supported 2.4.x release." },
    OutRule { id: "php-eol", sev: Severity::Low, body: false, pat: r"(?i)(?:x-powered-by|server):[^\r\n]*php/[4-7]\.", note: "PHP 7.x and earlier are end-of-life. Upgrade to a supported PHP 8.x release." },
    OutRule { id: "openssl-eol", sev: Severity::Low, body: false, pat: r"(?i)server:[^\r\n]*openssl/(?:0\.|1\.0)", note: "OpenSSL 0.9.x/1.0.x are end-of-life and have known CVEs. Upgrade to 3.x (or a supported 1.1.1 build)." },
    OutRule { id: "iis-eol", sev: Severity::Low, body: false, pat: r"(?i)server:[^\r\n]*microsoft-iis/[1-6]\.", note: "IIS 6.0 or older is end-of-life. Upgrade to a supported Windows Server / IIS." },
    OutRule { id: "tomcat-eol", sev: Severity::Low, body: false, pat: r"(?i)server:[^\r\n]*tomcat/[1-8]\.", note: "Apache Tomcat 8.x or older is end-of-life. Upgrade to a supported 9/10/11 release." },
    OutRule { id: "aspnet-version", sev: Severity::Info, body: false, pat: r"(?i)x-aspnet-version:\s*[0-9.]+", note: "The exact ASP.NET version is disclosed in a response header; it aids targeted attacks and may be an unsupported build. Remove the X-AspNet-Version header." },
    OutRule { id: "jquery-old", sev: Severity::Low, body: true, pat: r"(?i)jquery[/-][12]\.\d+\.\d+", note: "jQuery 1.x/2.x is outdated and has known XSS issues (e.g. CVE-2020-11022/11023). Upgrade to jQuery 3.x." },
    OutRule { id: "angularjs-eol", sev: Severity::Low, body: true, pat: r"(?i)angular\.js/1\.\d", note: "AngularJS 1.x reached end-of-life in January 2022 and receives no security fixes. Migrate to modern Angular." },
    OutRule { id: "bootstrap-old", sev: Severity::Info, body: true, pat: r"(?i)bootstrap[/-][23]\.\d+\.\d+", note: "Bootstrap 2.x/3.x is outdated (3.x had XSS CVEs). Upgrade to a supported 5.x release." },
    OutRule { id: "wordpress-old", sev: Severity::Low, body: true, pat: r#"(?i)<meta[^>]+name=["']generator["'][^>]+content=["']wordpress [0-5]\.\d+"#, note: "The WordPress core version disclosed here is several majors behind. Update WordPress and remove the generator meta tag." },
];

fn outdated_rules() -> &'static Vec<(&'static OutRule, Regex)> {
    static R: std::sync::OnceLock<Vec<(&'static OutRule, Regex)>> = std::sync::OnceLock::new();
    R.get_or_init(|| OUTDATED.iter().filter_map(|r| Regex::new(r.pat).ok().map(|re| (r, re))).collect())
}

fn evaluate_csp(policy: &str) -> (Severity, Vec<String>) {
    let mut dirs: HashMap<String, Vec<String>> = HashMap::new();
    for part in policy.split(';') {
        let mut it = part.split_whitespace();
        if let Some(name) = it.next() {
            dirs.insert(name.to_ascii_lowercase(), it.map(|s| s.to_ascii_lowercase()).collect());
        }
    }
    let script = dirs.get("script-src").or_else(|| dirs.get("default-src"));
    let has_nonce_or_hash = script.map_or(false, |v| v.iter().any(|s| s.starts_with("'nonce-") || s.starts_with("'sha")));
    let strict_dynamic = script.map_or(false, |v| v.iter().any(|s| s == "'strict-dynamic'"));

    let mut f: Vec<(Severity, String)> = Vec::new();
    match script {
        Some(sc) => {
            if sc.iter().any(|s| s == "'unsafe-inline'") && !has_nonce_or_hash && !strict_dynamic {
                f.push((Severity::High, "script-src allows 'unsafe-inline' with no nonce/hash — inline-script XSS is not mitigated".into()));
            }
            if sc.iter().any(|s| s == "'unsafe-eval'") {
                f.push((Severity::Medium, "script-src allows 'unsafe-eval'".into()));
            }
            if sc.iter().any(|s| s == "*" || s == "http:" || s == "https:" || s == "data:") {
                f.push((Severity::Medium, "script-src uses a wildcard or scheme source (*, http:, https: or data:) — scripts can load from anywhere".into()));
            }
        }
        None => f.push((Severity::Medium, "no script-src or default-src — script sources are unrestricted".into())),
    }
    let object = dirs.get("object-src").or_else(|| dirs.get("default-src"));
    if object.map_or(true, |v| !v.iter().any(|s| s == "'none'")) {
        f.push((Severity::Low, "object-src is not 'none' — plugin/embedded content (a classic XSS vector) is allowed".into()));
    }
    if !dirs.contains_key("base-uri") {
        f.push((Severity::Low, "base-uri is not set — a <base> tag injection can hijack relative URLs".into()));
    }
    if !dirs.contains_key("default-src") {
        f.push((Severity::Low, "no default-src fallback — directives you did not set are unrestricted".into()));
    }
    if !dirs.contains_key("frame-ancestors") {
        f.push((Severity::Low, "frame-ancestors is not set — the page can be framed (clickjacking) unless X-Frame-Options is also sent".into()));
    }
    let sev = f.iter().map(|(s, _)| *s).max().unwrap_or(Severity::Info);
    (sev, f.into_iter().map(|(_, m)| m).collect())
}

/// Adds query parameters to a request's request line, preserving any existing query and fragment.
fn with_query_params(text: &str, params: &[(String, String)]) -> String {
    let eol = text.find('\n').unwrap_or(text.len());
    let line = text[..eol].trim_end_matches('\r');
    let mut parts = line.splitn(3, ' ');
    let method = parts.next().unwrap_or("GET");
    let target = parts.next().unwrap_or("/");
    let ver = parts.next().unwrap_or("HTTP/1.1");
    let (path_q, frag) = match target.find('#') {
        Some(i) => (&target[..i], &target[i..]),
        None => (target, ""),
    };
    let enc: String = params.iter().map(|(k, v)| format!("{}={}", crate::tools::url_encode(k, false), crate::tools::url_encode(v, false))).collect::<Vec<_>>().join("&");
    let sep = if path_q.contains('?') {
        if path_q.ends_with('?') || path_q.ends_with('&') {
            ""
        } else {
            "&"
        }
    } else {
        "?"
    };
    format!("{method} {path_q}{sep}{enc}{frag} {ver}{}", &text[eol..])
}

/// Builds raw HTTP/1.1 request bytes with headers and body sent exactly as given
/// (no Content-Length recomputation — needed for the smuggling probes).
fn raw_h1(method: &str, path: &str, host: &str, extra: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut s = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n");
    for (k, v) in extra {
        s.push_str(k);
        s.push_str(": ");
        s.push_str(v);
        s.push_str("\r\n");
    }
    s.push_str("\r\n");
    let mut out = s.into_bytes();
    out.extend_from_slice(body);
    out
}

impl Checks {
    /// Sends a scan request and records it in the Scan log (streamed to the UI in small batches).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn logged_send(&self, app: &AppHandle, scan: u64, check: &str, param: &str, payload: &str, target: &Target, raw: &[u8], timeout: Duration) -> (anyhow::Result<client::Exchange>, u64) {
        let t0 = Instant::now();
        let res = client::send(target, raw, timeout).await;
        let (method, p, q) = http::request_line_parts(raw);
        let id = self.log_next.fetch_add(1, Ordering::SeqCst);
        let (status, length, error, response) = match &res {
            Ok(ex) => {
                let bs = http::split_head(&ex.response);
                (Some(ex.status), Some(ex.response.len().saturating_sub(bs)), None, Some(ex.response[..ex.response.len().min(LOG_RESP_MAX)].to_vec()))
            }
            Err(e) => (None, None, Some(format!("{e:#}")), None),
        };
        let row = ScanLogRow {
            id,
            scan,
            time: crate::engine::now_ms(),
            check: check.to_string(),
            param: param.to_string(),
            payload: payload.chars().take(300).collect(),
            method,
            url: format!("{}{}{}", target.origin(), p, if q.is_empty() { String::new() } else { format!("?{q}") }),
            status,
            length,
            ms: t0.elapsed().as_millis() as u64,
            error,
            issue: None,
            target: target.clone(),
        };
        {
            let mut log = self.log.lock();
            log.push_back(LogItem { row: row.clone(), request: raw[..raw.len().min(LOG_REQ_MAX)].to_vec(), response });
            while log.len() > LOG_KEEP {
                log.pop_front();
            }
        }
        self.log_pending.lock().0.push(row);
        self.flush_log(app, false);
        (res, id)
    }

    /// Sends the waiting Scan log rows (at most every 200 ms unless `now`).
    fn flush_log(&self, app: &AppHandle, now: bool) {
        let rows = {
            let mut p = self.log_pending.lock();
            if p.0.is_empty() || (!now && p.1.map_or(false, |t| t.elapsed() < Duration::from_millis(200))) {
                return;
            }
            p.1 = Some(Instant::now());
            std::mem::take(&mut p.0)
        };
        let _ = app.emit("checks:log", rows);
    }

    fn mark_log(&self, app: &AppHandle, row: u64, issue: u64) {
        let mut found = false;
        if let Some(it) = self.log.lock().iter_mut().rev().find(|i| i.row.id == row) {
            it.row.issue = Some(issue);
            found = true;
        }
        for r in self.log_pending.lock().0.iter_mut().filter(|r| r.id == row) {
            r.issue = Some(issue);
        }
        if found {
            let _ = app.emit("checks:log-issue", serde_json::json!({ "id": row, "issue": issue }));
        }
    }

    pub fn log_rows(&self) -> Vec<ScanLogRow> {
        self.log.lock().iter().map(|i| i.row.clone()).collect()
    }

    pub fn log_item(&self, id: u64) -> Option<ScanLogItem> {
        let log = self.log.lock();
        let it = log.iter().find(|i| i.row.id == id)?;
        Some(ScanLogItem { row: it.row.clone(), request: http::view(&it.request), response: it.response.as_deref().map(http::view) })
    }

    pub fn log_clear(&self) {
        self.log.lock().clear();
        self.log_pending.lock().0.clear();
    }
}

/// Sends a request and returns how long it took and whether it completed.
async fn timed_send(target: &Target, request: &[u8], timeout: Duration) -> (Duration, bool) {
    let t0 = Instant::now();
    let ok = client::send(target, request, timeout).await.is_ok();
    (t0.elapsed(), ok)
}

impl Checks {
    fn native_infos(&self) -> Vec<CheckInfo> {
        let disabled = self.disabled.read();
        NATIVE
            .iter()
            .map(|m| CheckInfo {
                file: format!("{}.native", m.id),
                id: m.id.to_string(),
                name: m.name.to_string(),
                kind: Some(m.kind),
                severity: Some(m.severity),
                run_for: Some(RunFor::Request),
                tags: m.tags.iter().map(|s| s.to_string()).collect(),
                enabled: !disabled.contains(m.id),
                error: None,
                source: native_source(m),
                origin: "native".into(),
                pack: String::new(),
                description: m.description.to_string(),
            })
            .collect()
    }

    fn native_enabled(&self, only: &Option<Vec<String>>) -> Vec<&'static NativeMeta> {
        let disabled = self.disabled.read();
        NATIVE
            .iter()
            .filter(|m| m.kind == Kind::Active)
            .filter(|m| match only {
                Some(ids) => ids.iter().any(|i| i == m.id),
                None => !disabled.contains(m.id),
            })
            .collect()
    }

    /// Raises an issue from a native check (its own dedupe key, severity and confidence).
    #[allow(clippy::too_many_arguments)]
    fn report_native(&self, app: &AppHandle, entry_id: Option<u64>, m: &NativeMeta, severity: Severity, confidence: Confidence, target: &Target, request: &[u8], response: Option<&[u8]>, param: Option<String>, detail: String, key: impl Into<Key>) -> bool {
        let key = key.into();
        // only passive findings name their group: they may be known already, or need no copy of the exchange
        let keep = if key.group.is_none() { true } else if let Some(k) = self.found.lock().wants(&key) { k || entry_id.is_none() } else { return false };
        let (_, p, q) = http::request_line_parts(request);
        let url = format!("{}{}{}", target.origin(), p, if q.is_empty() { String::new() } else { format!("?{q}") });
        let issue = Issue {
            id: self.next_issue.fetch_add(1, Ordering::SeqCst),
            check_id: m.id.to_string(),
            name: m.name.to_string(),
            severity,
            confidence,
            source: if m.kind == Kind::Passive { "passive".into() } else { "active".into() },
            host: target.host.clone(),
            url,
            param,
            payload: None,
            detail,
            description: m.description.to_string(),
            remediation: m.remediation.to_string(),
            time: crate::engine::now_ms(),
            entry_id,
            addresses: 1,
            more: false,
            target: target.clone(),
        };
        let evidence = keep.then(|| (Arc::new(request.to_vec()), response.map(|r| Arc::new(r.to_vec()))));
        self.add_finding(app, issue, evidence, key)
    }

    /// Passive CSP evaluation on an HTML response (native passive check "native-csp").
    fn csp_check(&self, app: &AppHandle, entry_id: u64, target: &Target, request: &[u8], response: &[u8]) {
        let head = Head::parse(&response[..http::split_head(response)]);
        if !head.get("content-type").unwrap_or("").to_ascii_lowercase().contains("text/html") {
            return;
        }
        let meta = match NATIVE.iter().find(|m| m.id == "native-csp") {
            Some(m) => m,
            None => return,
        };
        let (_, path, _) = http::request_line_parts(request);
        // pages with the same weaknesses are one issue
        let key = |what: &str| Key::passive(format!("p|native-csp|{}|{what}", target.origin()), &path);
        match head.get("content-security-policy") {
            None => {
                let detail = "This HTML response has no Content-Security-Policy header, so the browser places no restriction on where scripts, styles, frames or objects load from. A strict CSP is a key defence-in-depth control against XSS and clickjacking.".to_string();
                self.report_native(app, Some(entry_id), meta, Severity::Low, Confidence::Firm, target, request, Some(response), None, detail, key("none"));
            }
            Some(policy) => {
                let (sev, findings) = evaluate_csp(policy);
                if findings.is_empty() {
                    return;
                }
                let detail = format!("The Content-Security-Policy on this response has weaknesses that reduce its protection:\n\n• {}\n\nPolicy: {}", findings.join("\n• "), policy);
                self.report_native(app, Some(entry_id), meta, sev.max(Severity::Low), Confidence::Firm, target, request, Some(response), None, detail, key(&findings.join("|")));
            }
        }
    }

    /// Passive: flag outdated / end-of-life component versions disclosed in headers or markup,
    /// against the bundled offline list. No internet needed.
    fn outdated_check(&self, app: &AppHandle, entry_id: u64, target: &Target, request: &[u8], response: &[u8], body: &LazyBody) {
        let meta = match NATIVE.iter().find(|m| m.id == "native-outdated-component") {
            Some(m) => m,
            None => return,
        };
        let head_end = http::split_head(response);
        let head_txt = String::from_utf8_lossy(&response[..head_end]);
        let ctype = Head::parse(&response[..head_end]).get("content-type").unwrap_or("").to_ascii_lowercase();
        let want_body = ctype.contains("html") || ctype.contains("javascript");
        let body = if want_body { body.get(4 << 20) } else { "" };
        let (_, path, _) = http::request_line_parts(request);
        for (rule, re) in outdated_rules() {
            if rule.body && !want_body {
                continue;
            }
            let hay: &str = if rule.body { body } else { &head_txt };
            if let Some(m0) = re.find(hay) {
                let detail = format!("{}\n\nSeen: {}", rule.note, m0.as_str().trim());
                let key = Key::passive(format!("p|native-outdated|{}|{}", target.origin(), rule.id), &path);
                let _ = self.report_native(app, Some(entry_id), meta, rule.sev, Confidence::Tentative, target, request, Some(response), Some(rule.id.to_string()), detail, key);
            }
        }
    }

    /// Passive: weaknesses of JWTs seen anywhere in the exchange (native "native-jwt").
    /// One issue per origin and kind of weakness, so a token sent on every request is reported once.
    fn jwt_check(&self, app: &AppHandle, entry_id: u64, target: &Target, request: &[u8], response: &[u8], body: &LazyBody) {
        let Some(meta) = NATIVE.iter().find(|m| m.id == "native-jwt") else { return };
        let now = (crate::engine::now_ms() / 1000) as i64;
        let (_, path, _) = http::request_line_parts(request);
        for (seen, tok) in jwts_in(request, response, body) {
            let alg = tok.split('.').next().and_then(b64url_json).and_then(|h| h["alg"].as_str().map(String::from)).unwrap_or_else(|| "?".into());
            let short: String = tok.chars().take(24).collect();
            for (kind, sev, conf, msg) in jwt_findings(&tok, now) {
                let detail = format!("{msg}\n\nSeen in: {seen}\nAlgorithm: {alg}\nToken: {short}… (open it on the JWT page to decode or edit)");
                let key = Key::passive(format!("p|native-jwt|{}|{kind}", target.origin()), &path);
                let _ = self.report_native(app, Some(entry_id), meta, sev, conf, target, request, Some(response), Some(seen.clone()), detail, key);
            }
        }
    }

    /// Passive: payment card numbers (Luhn + network prefix/length) in text responses.
    fn card_check(&self, app: &AppHandle, entry_id: u64, target: &Target, request: &[u8], response: &[u8], body: &LazyBody) {
        let ct = resp_header(response, "content-type").unwrap_or_default().to_ascii_lowercase();
        if !["json", "html", "xml", "text/plain", "csv"].iter().any(|t| ct.contains(t)) {
            return;
        }
        let Some(meta) = NATIVE.iter().find(|m| m.id == "native-card-numbers") else { return };
        let cards = card_numbers(body.get(2 << 20));
        if cards.is_empty() {
            return;
        }
        let list = |test: bool| cards.iter().filter(|c| c.2 == test).map(|(m, n, _)| format!("{m} ({n})")).collect::<Vec<_>>();
        let (real, test) = (list(false), list(true));
        let (_, path, _) = http::request_line_parts(request);
        if !real.is_empty() {
            let detail = format!("The response contains {} number(s) that pass the card checksum and match a card network's prefix and length:\n\n• {}\n\nConfirm they are real card numbers (not order or account ids that happen to validate) — full card numbers should never reach a client.", real.len(), real.join("\n• "));
            let _ = self.report_native(app, Some(entry_id), meta, Severity::Medium, Confidence::Tentative, target, request, Some(response), None, detail, Key::passive(format!("p|native-card|{}", target.origin()), &path));
        } else {
            let detail = format!("The response contains published test card numbers:\n\n• {}\n\nHarmless in themselves, but they show a test / sandbox payment configuration — check this isn't production.", test.join("\n• "));
            let _ = self.report_native(app, Some(entry_id), meta, Severity::Info, Confidence::Firm, target, request, Some(response), None, detail, Key::passive(format!("p|native-card-test|{}", target.origin()), &path));
        }
    }

    /// Passive: external scripts loaded without Subresource Integrity (one issue per origin + script host).
    fn script_sri_check(&self, app: &AppHandle, entry_id: u64, target: &Target, request: &[u8], response: &[u8], body: &LazyBody) {
        let ct = resp_header(response, "content-type").unwrap_or_default().to_ascii_lowercase();
        if !ct.contains("text/html") {
            return;
        }
        let Some(meta) = NATIVE.iter().find(|m| m.id == "native-third-party-scripts") else { return };
        let (_, path, _) = http::request_line_parts(request);
        for (host, url, dynamic) in third_party_scripts(&target.host, body.get(2 << 20)) {
            let (sev, note) = if dynamic {
                (Severity::Info, "\n\nThis is a tag manager / analytics / payment loader whose code changes on purpose, so SRI can't be used — make sure you trust the vendor and restrict it with a CSP.")
            } else {
                (Severity::Low, "\n\nAdd integrity=\"sha384-…\" crossorigin=\"anonymous\", or self-host the file.")
            };
            let detail = format!("The page loads a script from {host} without an integrity attribute:\n\n{url}{note}");
            let key = Key::passive(format!("p|native-3p-script|{}|{host}", target.origin()), &path);
            let _ = self.report_native(app, Some(entry_id), meta, sev, Confidence::Firm, target, request, Some(response), Some(host), detail, key);
        }
    }

    /// Active: append backup / editor-swap suffixes to the requested file and report copies that
    /// download. Only runs on file-like paths; a made-up sibling is the "missing" baseline so a
    /// catch-all 200 or SPA fallback doesn't look like a hit.
    #[allow(clippy::too_many_arguments)]
    async fn run_backup_files(&self, app: &AppHandle, m: &NativeMeta, target: &Target, text: &str, _base: Option<&[u8]>, timeout: Duration, cancel: &AtomicBool, done: &mut usize, found: &mut usize, last: &mut Instant, total: usize, scan_id: u64) {
        let line = text.lines().next().unwrap_or("");
        let raw_path = line.split_whitespace().nth(1).unwrap_or("/");
        let path = raw_path.split(['?', '#']).next().unwrap_or("/");
        let last_seg = path.rsplit('/').next().unwrap_or("");
        // only files (a name, ideally with an extension); skip the root and bare directories
        if path == "/" || last_seg.is_empty() || !last_seg.contains('.') {
            *done += native_estimate("native-backup-files");
            return;
        }
        if !self.seen.lock().insert(format!("backup|{}|{}", target.origin(), path)) {
            *done += native_estimate("native-backup-files");
            return;
        }
        let build = |newpath: &str| -> Vec<u8> {
            let mut lines = vec![format!("GET {newpath} HTTP/1.1")];
            for keep in ["Host", "User-Agent", "Cookie", "Authorization", "Accept"] {
                let v = header_value(text, keep);
                if !v.is_empty() {
                    lines.push(format!("{keep}: {v}"));
                }
            }
            http::text_to_message(&format!("{}\r\n\r\n", lines.join("\r\n")), true, true)
        };
        // baseline: a sibling that cannot exist
        let nope = format!("{path}.belchy{}", random_token());
        crate::throttle::wait(&target.host).await;
        let (nope_ex, _) = self.logged_send(app, scan_id, m.name, "", "", target, &build(&nope), timeout).await;
        Self::tick(app, scan_id, total, done, *found, last, m.name);
        let (nope_status, nope_len) = nope_ex.as_ref().map(|e| (http::status_of(&e.response), decoded_body(&e.response).len() as i64)).unwrap_or((404, 0));

        const SUFFIXES: &[&str] = &[".bak", "~", ".old", ".save", ".swp", ".orig", ".copy", ".1"];
        for suf in SUFFIXES {
            hold(scan_id, cancel).await;
            if cancel.load(Ordering::SeqCst) {
                return;
            }
            let bpath = format!("{path}{suf}");
            let raw = build(&bpath);
            crate::throttle::wait(&target.host).await;
            let (ex, _) = self.logged_send(app, scan_id, m.name, "", suf, target, &raw, timeout).await;
            Self::tick(app, scan_id, total, done, *found, last, m.name);
            if let Ok(ex) = ex {
                let status = http::status_of(&ex.response);
                let bbody = decoded_body(&ex.response);
                let len = bbody.len() as i64;
                let is_html = bbody.trim_start().get(..15).map(|s| s.to_ascii_lowercase()).map(|s| s.starts_with("<!doctype html") || s.starts_with("<html")).unwrap_or(false);
                // hit: downloads (2xx), is not the SPA/catch-all (differs from the missing-sibling
                // baseline), has content, and doesn't look like a rendered HTML page.
                let catch_all = nope_status == status && (len - nope_len).abs() <= (nope_len / 20).max(32);
                if (200..300).contains(&status) && len > 0 && !catch_all && !is_html {
                    let detail = format!("A backup or temporary copy of {path} downloaded from {bpath} (HTTP {status}, {len} bytes). Backup and editor-swap files often contain source code, credentials or configuration. (A made-up sibling returned HTTP {nope_status}.)");
                    if self.report_native(app, None, m, Severity::Medium, Confidence::Tentative, target, &raw, Some(ex.response.as_slice()), Some(bpath.clone()), detail, format!("native|{}|{}{}|{}", m.id, target.origin(), path, suf)) {
                        *found += 1;
                    }
                }
            }
        }
    }

    fn tick(app: &AppHandle, scan_id: u64, total: usize, done: &mut usize, found: usize, last: &mut Instant, label: &str) {
        *done += 1;
        if last.elapsed() > Duration::from_millis(150) {
            *last = Instant::now();
            let h = crate::jobs::handle("scan", scan_id);
            h.progress((*done).min(total), total);
            h.label(label);
            let _ = app.emit("checks:progress", ScanProgress { id: scan_id, done: (*done).min(total), total, finished: false, issues: found, label: label.to_string(), error: None });
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_native(&self, app: &AppHandle, m: &NativeMeta, target: &Target, text: &str, base: Option<&[u8]>, timeout: Duration, cancel: &AtomicBool, done: &mut usize, found: &mut usize, last: &mut Instant, total: usize, scan_id: u64) {
        match m.id {
            "native-hidden-params" => self.run_hidden_params(app, m, target, text, base, timeout, cancel, done, found, last, total, scan_id).await,
            "native-hidden-headers" => self.run_hidden_headers(app, m, target, text, base, timeout, cancel, done, found, last, total, scan_id).await,
            "native-request-smuggling" => self.run_request_smuggling(app, m, target, text, timeout, cancel, done, found, last, total, scan_id).await,
            "native-backup-files" => self.run_backup_files(app, m, target, text, base, timeout, cancel, done, found, last, total, scan_id).await,
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_hidden_params(&self, app: &AppHandle, m: &NativeMeta, target: &Target, text: &str, base: Option<&[u8]>, timeout: Duration, cancel: &AtomicBool, done: &mut usize, found: &mut usize, last: &mut Instant, total: usize, scan_id: u64) {
        let base_body = base.map(decoded_body).unwrap_or_default();
        let base_status = base.map(http::status_of).unwrap_or(0);
        let base_len = base_body.len() as i64;
        let path = text.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("/");
        let base_key = format!("{}{}", target.origin(), path.split('?').next().unwrap_or("/"));

        // reflection pass: many params per request, each with a unique canary value
        for chunk in param_wordlist().chunks(24) {
            hold(scan_id, cancel).await;
            if cancel.load(Ordering::SeqCst) {
                return;
            }
            let probes: Vec<(String, String)> = chunk.iter().map(|n| (n.to_string(), format!("zqp{}", random_token()))).collect();
            let req = with_query_params(text, &probes);
            let raw = http::text_to_message(&req, true, true);
            crate::throttle::wait(&target.host).await;
            let (ex, _) = self.logged_send(app, scan_id, m.name, "", "", target, &raw, timeout).await;
            Self::tick(app, scan_id, total, done, *found, last, m.name);
            if let Ok(ex) = ex {
                let body = decoded_body(&ex.response);
                let cacheable = looks_cacheable(&ex.response);
                for (name, canary) in &probes {
                    if body.contains(canary.as_str()) && !base_body.contains(canary.as_str()) {
                        let detail = format!(
                            "The parameter “{name}” is not in the original request, but adding it to the query string made its value appear in the response — a hidden, reflected parameter. These are common injection points (XSS, SSRF, open redirect){}.",
                            if cacheable { ", and the response looks cacheable, so this may also enable web cache poisoning" } else { "" }
                        );
                        if self.report_native(app, None, m, Severity::Medium, Confidence::Firm, target, &raw, Some(ex.response.as_slice()), Some(format!("{name} (query)")), detail, format!("native|{}|refl|{base_key}|{name}", m.id)) {
                            *found += 1;
                        }
                    }
                }
            }
        }

        // behaviour pass: high-impact params one at a time, looking for a status/size change
        for name in param_impact() {
            hold(scan_id, cancel).await;
            if cancel.load(Ordering::SeqCst) {
                return;
            }
            let probe = vec![(name.to_string(), format!("zqp{}", random_token()))];
            let req = with_query_params(text, &probe);
            let raw = http::text_to_message(&req, true, true);
            crate::throttle::wait(&target.host).await;
            let (ex, _) = self.logged_send(app, scan_id, m.name, "", "", target, &raw, timeout).await;
            Self::tick(app, scan_id, total, done, *found, last, m.name);
            if let Ok(ex) = ex {
                let status = http::status_of(&ex.response);
                let len = decoded_body(&ex.response).len() as i64;
                if base_status != 0 && status != base_status {
                    let detail = format!("Adding the parameter “{name}” changed the response status from {base_status} to {status}. The application appears to act on this hidden parameter.");
                    if self.report_native(app, None, m, Severity::Low, Confidence::Firm, target, &raw, Some(ex.response.as_slice()), Some(format!("{name} (query)")), detail, format!("native|{}|beh|{base_key}|{name}", m.id)) {
                        *found += 1;
                    }
                } else if base_len > 0 && (len - base_len).abs() > (base_len / 3).max(256) {
                    let detail = format!("Adding the parameter “{name}” changed the response size from {base_len} to {len} bytes, so the application may act on this hidden parameter. Confirm manually (dynamic pages vary on their own).");
                    if self.report_native(app, None, m, Severity::Info, Confidence::Tentative, target, &raw, Some(ex.response.as_slice()), Some(format!("{name} (query)")), detail, format!("native|{}|beh|{base_key}|{name}", m.id)) {
                        *found += 1;
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_hidden_headers(&self, app: &AppHandle, m: &NativeMeta, target: &Target, text: &str, base: Option<&[u8]>, timeout: Duration, cancel: &AtomicBool, done: &mut usize, found: &mut usize, last: &mut Instant, total: usize, scan_id: u64) {
        let base_body = base.map(decoded_body).unwrap_or_default();
        let base_status = base.map(http::status_of).unwrap_or(0);
        let path = text.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("/");
        let base_key = format!("{}{}", target.origin(), path.split('?').next().unwrap_or("/"));
        for (name, cat) in header_wordlist() {
            hold(scan_id, cancel).await;
            if cancel.load(Ordering::SeqCst) {
                return;
            }
            let tok = random_token();
            let value = match cat {
                HdrCat::Host => format!("zqh{tok}.example.net"),
                HdrCat::Url => format!("/zqh{tok}"),
                HdrCat::Ip => format!("127.0.0.1, zqh{tok}"),
                HdrCat::Misc => format!("zqh{tok}"),
            };
            let req = with_header(text, &name, &value);
            let raw = http::text_to_message(&req, true, true);
            crate::throttle::wait(&target.host).await;
            let (ex, _) = self.logged_send(app, scan_id, m.name, "", "", target, &raw, timeout).await;
            Self::tick(app, scan_id, total, done, *found, last, m.name);
            if let Ok(ex) = ex {
                let body = decoded_body(&ex.response);
                let status = http::status_of(&ex.response);
                let headers_blob = String::from_utf8_lossy(&ex.response[..http::split_head(&ex.response)]).into_owned();
                let in_loc = resp_header(&ex.response, "location").map_or(false, |l| l.contains(&value));
                let reflected = (body.contains(&value) || headers_blob.contains(&value)) && !base_body.contains(&value);
                let cacheable = looks_cacheable(&ex.response);
                if reflected {
                    let sev = if in_loc { Severity::High } else { Severity::Medium };
                    let place = if in_loc { "the Location header (possible open redirect or host-header injection)" } else { "the response" };
                    let detail = format!(
                        "The request header “{name}” is reflected into {place}{}. Attacker-controllable request headers reflected into responses enable host-header attacks, open redirects, SSRF and cache poisoning.",
                        if cacheable { ", and the response looks cacheable (web cache poisoning risk)" } else { "" }
                    );
                    if self.report_native(app, None, m, sev, Confidence::Firm, target, &raw, Some(ex.response.as_slice()), Some((*name).to_string()), detail, format!("native|{}|refl|{base_key}|{name}", m.id)) {
                        *found += 1;
                    }
                } else if base_status != 0 && status != base_status {
                    let detail = format!("Setting the request header “{name}” changed the response status from {base_status} to {status}, so the application (or an upstream cache/proxy) acts on this header.");
                    if self.report_native(app, None, m, Severity::Low, Confidence::Tentative, target, &raw, Some(ex.response.as_slice()), Some((*name).to_string()), detail, format!("native|{}|beh|{base_key}|{name}", m.id)) {
                        *found += 1;
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_request_smuggling(&self, app: &AppHandle, m: &NativeMeta, target: &Target, text: &str, timeout: Duration, cancel: &AtomicBool, done: &mut usize, found: &mut usize, last: &mut Instant, total: usize, scan_id: u64) {
        let host = {
            let h = header_value(text, "Host");
            if h.is_empty() {
                target.host.clone()
            } else {
                h
            }
        };
        let path = text.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("/").to_string();
        let base_key = format!("{}{}", target.origin(), path.split('?').next().unwrap_or("/"));
        let probe_to = Duration::from_secs(10);
        let delay = Duration::from_secs(5);
        let common: [(&str, &str); 2] = [("Content-Type", "application/x-www-form-urlencoded"), ("Connection", "close")];

        // control: a valid, fully-terminated chunked request — fast on any server
        let mut ctrl_h = common.to_vec();
        ctrl_h.push(("Transfer-Encoding", "chunked"));
        let control = raw_h1("POST", &path, &host, &ctrl_h, b"0\r\n\r\n");
        crate::throttle::wait(&target.host).await;
        let (tc, ok) = timed_send(target, &control, timeout.min(probe_to)).await;
        Self::tick(app, scan_id, total, done, *found, last, m.name);
        // need a fast, working baseline to compare against
        if !ok || tc >= Duration::from_secs(3) {
            // still charge the remaining budget so the progress bar stays honest
            *done += native_estimate(m.id).saturating_sub(1);
            return;
        }

        let clte = {
            let mut hd = common.to_vec();
            hd.push(("Transfer-Encoding", "chunked"));
            hd.push(("Content-Length", "4"));
            raw_h1("POST", &path, &host, &hd, b"1\r\nA\r\nX")
        };
        let tecl = {
            let mut hd = common.to_vec();
            hd.push(("Transfer-Encoding", "chunked"));
            hd.push(("Content-Length", "6"));
            raw_h1("POST", &path, &host, &hd, b"0\r\n\r\nX")
        };
        for (label, payload) in [("CL.TE", &clte), ("TE.CL", &tecl)] {
            hold(scan_id, cancel).await;
            if cancel.load(Ordering::SeqCst) {
                return;
            }
            crate::throttle::wait(&target.host).await;
            let (t1, _) = timed_send(target, payload, probe_to).await;
            Self::tick(app, scan_id, total, done, *found, last, m.name);
            if t1 >= tc + delay {
                // confirm a positive before reporting (timing is noisy)
                crate::throttle::wait(&target.host).await;
                let (t2, _) = timed_send(target, payload, probe_to).await;
                Self::tick(app, scan_id, total, done, *found, last, m.name);
                if t2 >= tc + delay {
                    let detail = format!(
                        "The {label} time-delay payload made the server hang for ~{:.0}s, while a normal request returned in ~{}ms. That delay indicates the front-end and back-end disagree on request length — an HTTP request smuggling ({label}) vulnerability. Verify manually; only test systems you are authorised to.",
                        t1.as_secs_f64(),
                        tc.as_millis()
                    );
                    if self.report_native(app, None, m, Severity::High, Confidence::Tentative, target, payload, None, None, detail, format!("native|{}|{label}|{base_key}", m.id)) {
                        *found += 1;
                    }
                }
            }
        }

        // HTTP/2 downgrade variant (TLS only — needs ALPN h2). Best-effort: a quick error is a non-finding.
        hold(scan_id, cancel).await;
        if target.tls && !cancel.load(Ordering::SeqCst) {
            let h2 = format!("POST {path} HTTP/2\r\nHost: {host}\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nA\r\n");
            crate::throttle::wait(&target.host).await;
            let (t1, _) = timed_send(target, h2.as_bytes(), probe_to).await;
            Self::tick(app, scan_id, total, done, *found, last, m.name);
            if t1 >= tc + delay {
                crate::throttle::wait(&target.host).await;
                let (t2, _) = timed_send(target, h2.as_bytes(), probe_to).await;
                Self::tick(app, scan_id, total, done, *found, last, m.name);
                if t2 >= tc + delay {
                    let detail = format!(
                        "An HTTP/2 request carrying a Transfer-Encoding header made the server hang for ~{:.0}s (control ~{}ms). The server may unsafely downgrade HTTP/2 to HTTP/1.1 (H2.TE desync). Confirm manually.",
                        t1.as_secs_f64(),
                        tc.as_millis()
                    );
                    if self.report_native(app, None, m, Severity::High, Confidence::Tentative, target, h2.as_bytes(), None, None, detail, format!("native|{}|H2.TE|{base_key}", m.id)) {
                        *found += 1;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t() -> Target {
        Target { host: "lab.test".into(), port: 80, tls: false }
    }

    #[test]
    fn all_default_checks_compile() {
        let all = default_checks();
        assert_eq!(all.len(), 87);
        for (name, src) in all {
            if let Err(e) = compile(&src) {
                panic!("{name}: {e}");
            }
        }
    }

    /// The newer default checks: each fires on a sample it should, and stays quiet on a near-miss.
    #[test]
    fn new_default_checks_fire_and_stay_quiet() {
        let all = default_checks();
        let get = |id: &str| compile(&all.iter().find(|(n, _)| n == id).unwrap_or_else(|| panic!("no check {id}")).1).unwrap();
        let http = Target { host: "lab.test".into(), port: 80, tls: false };
        let https = Target { host: "lab.test".into(), port: 443, tls: true };
        let v = Vars::default();
        let fires = |id: &str, target: &Target, req: &str, resp: &str| {
            let c = get(id);
            let ctx = EvalCtx::new(target, req.as_bytes(), Some(resp.as_bytes()), 10);
            evaluate(&c, &ctx, None, &v)
        };
        let html = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
        let ok_req = "GET / HTTP/1.1\r\nHost: lab.test\r\n\r\n";
        let cases: &[(&str, &Target, &str, &str, bool)] = &[
            ("session-id-in-url", &http, "GET /cart;jsessionid=A1B2C3D4E5F6A7B8 HTTP/1.1\r\nHost: x\r\n\r\n", html, true),
            ("session-id-in-url", &http, "GET /cart?sid=12 HTTP/1.1\r\nHost: x\r\n\r\n", html, false),
            ("credentials-in-url", &http, "GET /login?user=a&password=hunter2 HTTP/1.1\r\nHost: x\r\n\r\n", html, true),
            ("credentials-in-url", &http, "GET /search?q=password HTTP/1.1\r\nHost: x\r\n\r\n", html, false),
            ("jwt-in-url", &http, "GET /cb?t=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl HTTP/1.1\r\nHost: x\r\n\r\n", html, true),
            ("jwt-in-url", &http, ok_req, html, false),
            ("basic-auth-over-http", &http, "GET / HTTP/1.1\r\nHost: x\r\nAuthorization: Basic YWRtaW46YWRtaW4=\r\n\r\n", html, true),
            ("basic-auth-over-http", &https, "GET / HTTP/1.1\r\nHost: x\r\nAuthorization: Basic YWRtaW46YWRtaW4=\r\n\r\n", html, false),
            ("password-over-http", &http, "POST /login HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=a&password=x", html, true),
            ("password-over-http", &https, "POST /login HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=a&password=x", html, false),
            ("mixed-content", &https, ok_req, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<script src=\"http://cdn.example/app.js\"></script>", true),
            ("mixed-content", &https, ok_req, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<script src=\"https://cdn.example/app.js\"></script><a href=\"http://x\">x</a>", false),
            ("framework-debug-page", &http, ok_req, "HTTP/1.1 500 Error\r\nContent-Type: text/html\r\n\r\nYou're seeing this error because you have <code>DEBUG = True</code> in your Django settings", true),
            ("framework-debug-page", &http, ok_req, "HTTP/1.1 500 Error\r\nContent-Type: text/html\r\n\r\nSomething went wrong", false),
            ("framework-debug-page", &http, ok_req, "HTTP/1.1 500 Error\r\nContent-Type: text/html\r\n\r\n<h1>Server Error in '/' Application.</h1>", true),
            ("sql-error-passive", &http, ok_req, "HTTP/1.1 500 Error\r\nContent-Type: text/html\r\n\r\nSQLSTATE[42000]: Syntax error", true),
            ("sql-error-passive", &http, ok_req, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nWe use SQL a lot", false),
            ("aspnet-version-headers", &http, ok_req, "HTTP/1.1 200 OK\r\nX-AspNet-Version: 4.0.30319\r\n\r\n", true),
            ("aspnet-version-headers", &http, ok_req, "HTTP/1.1 200 OK\r\nServer: x\r\n\r\n", false),
            ("json-as-html", &http, ok_req, "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n{\"user\": \"<b>x</b>\"}", true),
            ("json-as-html", &http, ok_req, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"user\": \"x\"}", false),
            ("phpinfo-exposed", &http, ok_req, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<title>PHP 8.2.1 - phpinfo()</title><h1>PHP Version 8.2.1</h1>", true),
            ("phpinfo-exposed", &http, ok_req, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<h1>Welcome</h1>", false),
            ("spring-actuator-env", &http, ok_req, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"activeProfiles\":[],\"propertySources\":[]}", true),
            ("risky-methods-allowed", &http, ok_req, "HTTP/1.1 200 OK\r\nAllow: GET, POST, PUT, DELETE\r\n\r\n", true),
            ("risky-methods-allowed", &http, ok_req, "HTTP/1.1 200 OK\r\nAllow: GET, POST, OPTIONS\r\n\r\n", false),
            ("openapi-exposed", &http, ok_req, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"openapi\":\"3.0.1\",\"info\":{}}", true),
        ];
        for (id, target, req, resp, expect) in cases {
            let got = fires(id, target, req, resp);
            assert_eq!(got.is_some(), *expect, "{id}: expected {} for {req:?} / {resp:?} — got {got:?}", if *expect { "a finding" } else { "nothing" });
        }
    }

    /// The passive pack 56–86: (id, https?, request, response, expected {{match}} or None = must stay quiet).
    #[test]
    fn passive_pack_fires_and_stays_quiet() {
        // a fake webhook, split so secret scanners do not flag the test source
        const SLACK_HOOK: &str = concat!("https://hooks.slack", ".com/services/T0ABCDEF1/B0ABCDEF2/abcdefghijklmnopqrstuvwx");
        let all = default_checks();
        let get = |id: &str| compile(&all.iter().find(|(n, _)| n == id).unwrap_or_else(|| panic!("no check {id}")).1).unwrap_or_else(|e| panic!("{id}: {e}"));
        let http = Target { host: "lab.test".into(), port: 80, tls: false };
        let https = Target { host: "lab.test".into(), port: 443, tls: true };
        let v = Vars::default();
        const H: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
        const J: &str = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n";
        const JS: &str = "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\n";
        const G: &str = "GET / HTTP/1.1\r\nHost: lab.test\r\n\r\n";
        let form = "POST /account/email HTTP/1.1\r\nHost: x\r\nCookie: sid=abc\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nemail=a%40b.c";
        let cases: Vec<(&str, bool, String, String, Option<&str>)> = vec![
            ("csrf-no-token", false, form.into(), H.into(), Some("POST")),
            ("csrf-no-token", false, form.replace("email=", "csrf_token=1&email="), H.into(), None),
            ("csrf-no-token", false, form.replace("Cookie: sid=abc\r\n", "Cookie: sid=abc\r\nX-Requested-With: XMLHttpRequest\r\n"), H.into(), None),
            ("csrf-no-token", false, form.replace("application/x-www-form-urlencoded", "application/json"), H.into(), None),
            ("csrf-no-token", false, form.replace("Cookie: sid=abc\r\n", ""), H.into(), None),
            ("password-form-get", false, G.into(), format!("{H}<form method=\"get\" action=\"/login\"><input name=u><input type=\"password\" name=p></form>"), Some("<form method=\"get\" action=\"/login\">")),
            ("password-form-get", false, G.into(), format!("{H}<form method=\"get\" action=\"/s\"><input name=q></form><form method=post><input type=password></form>"), None),
            ("form-action-http", true, G.into(), format!("{H}<form action=\"http://lab.test/login\" method=post>"), Some("http://lab.test/login")),
            ("form-action-http", true, G.into(), format!("{H}<form action=\"https://lab.test/login\">"), None),
            ("form-action-http", false, G.into(), format!("{H}<form action=\"http://lab.test/login\">"), None),
            ("websocket-plaintext", true, G.into(), format!("{JS}const s = new WebSocket(\"ws://lab.test/live\");"), Some("ws://lab.test/live")),
            ("websocket-plaintext", true, G.into(), format!("{JS}const s = new WebSocket(\"wss://lab.test/live\");"), None),
            ("source-code-disclosure", false, G.into(), "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n<?php\n$db = mysqli_connect('db','root','pw');".into(), Some("<?php\n")),
            ("source-code-disclosure", false, G.into(), "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n#!/usr/bin/env python3\nimport os".into(), Some("#!/usr/bin/env python3")),
            ("source-code-disclosure", false, G.into(), format!("{H}<p>Use &lt;?php echo 1; ?&gt; in templates</p>"), None),
            ("full-path-disclosure", false, G.into(), format!("{H}Warning: include(): failed in /var/www/html/app/index.php on line 12"), Some("/var/www/html/app/index.php")),
            ("full-path-disclosure", false, G.into(), format!("{H}Exception at C:\\inetpub\\wwwroot\\site\\Default.aspx.cs line 4"), Some("C:\\inetpub\\wwwroot\\site\\Default.aspx.cs")),
            ("full-path-disclosure", false, G.into(), format!("{H}<p>Our docs live at /docs/var/www</p>"), None),
            ("sensitive-html-comment", false, G.into(), format!("{H}<!-- test account: admin / password Winter2024 -->"), Some(" test account: admin / password Winter2024 ")),
            ("sensitive-html-comment", false, G.into(), format!("{H}<!-- main navigation --><!-- [if IE]> -->"), None),
            ("db-connection-string", false, G.into(), format!("{J}{{\"db\":\"postgres://app:S3cretPw@db.internal:5432/prod\"}}"), Some("postgres://app:S3cretPw@db.internal:5432/prod")),
            ("db-connection-string", false, G.into(), format!("{J}{{\"cs\":\"Server=sql01;Database=shop;User Id=sa;Password=Pa55w0rd;\"}}"), Some("Server=sql01;Database=shop;User Id=sa;Password=Pa55w0rd")),
            ("db-connection-string", false, G.into(), format!("{J}{{\"db\":\"postgres://db.internal:5432/prod\"}}"), None),
            ("saas-api-tokens", false, G.into(), format!("{JS}var k=\"glpat-abcdefghij0123456789\";"), Some("glpat-abcdefghij0123456789")),
            ("saas-api-tokens", false, G.into(), format!("{JS}post(\"{SLACK_HOOK}\")"), Some(SLACK_HOOK)),
            ("saas-api-tokens", false, G.into(), format!("{JS}const npm=\"npm_abcdefghijklmnopqrstuvwxyz0123456789\";"), Some("npm_abcdefghijklmnopqrstuvwxyz0123456789")),
            ("saas-api-tokens", false, G.into(), format!("{JS}var glpat = 'docs'; var key = 'key-short';"), None),
            ("password-in-response", false, G.into(), format!("{J}{{\"id\":7,\"email\":\"a@b.c\",\"password\":\"hunter22\"}}"), Some("\"password\":\"hunter22\"")),
            ("password-in-response", false, G.into(), format!("{J}{{\"hash\":\"$2b$12$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234\"}}"), Some("$2b$12$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234")),
            ("password-in-response", false, G.into(), format!("{J}{{\"password\":\"\",\"passwordPolicy\":\"min 8\",\"password2\":\"********\"}}"), None),
            ("authz-in-cookie", false, G.into(), "HTTP/1.1 200 OK\r\nSet-Cookie: sid=x; HttpOnly\r\nSet-Cookie: role=user; Path=/\r\n\r\n".into(), Some("role=user")),
            ("authz-in-cookie", false, G.into(), "HTTP/1.1 200 OK\r\nSet-Cookie: sid=x; Path=/admin\r\n\r\n".into(), None),
            ("email-in-url", false, "GET /reset?email=alice%40corp.example HTTP/1.1\r\nHost: x\r\n\r\n".into(), H.into(), Some("alice%40corp.example")),
            ("email-in-url", false, "GET /reset?step=2 HTTP/1.1\r\nHost: x\r\n\r\n".into(), H.into(), None),
            ("oauth-no-state", false, "GET /authorize?response_type=code&client_id=web&redirect_uri=https%3A%2F%2Fa HTTP/1.1\r\nHost: x\r\n\r\n".into(), H.into(), Some("code")),
            ("oauth-no-state", false, "GET /authorize?response_type=code&client_id=web&state=xyz HTTP/1.1\r\nHost: x\r\n\r\n".into(), H.into(), None),
            ("oauth-implicit-flow", false, "GET /authorize?client_id=web&response_type=token&state=1 HTTP/1.1\r\nHost: x\r\n\r\n".into(), H.into(), Some("token")),
            ("oauth-implicit-flow", false, "GET /authorize?client_id=web&response_type=id_token%20token HTTP/1.1\r\nHost: x\r\n\r\n".into(), H.into(), Some("id_token%20token")),
            ("oauth-implicit-flow", false, "GET /authorize?client_id=web&response_type=code&state=1 HTTP/1.1\r\nHost: x\r\n\r\n".into(), H.into(), None),
            ("oauth-code-no-pkce", false, "GET /authorize?response_type=code&client_id=web&state=1 HTTP/1.1\r\nHost: x\r\n\r\n".into(), H.into(), Some("code")),
            ("oauth-code-no-pkce", false, "GET /authorize?response_type=code&client_id=web&state=1&code_challenge=abc&code_challenge_method=S256 HTTP/1.1\r\nHost: x\r\n\r\n".into(), H.into(), None),
            ("dom-xss-source-sink", false, G.into(), format!("{JS}el.innerHTML = decodeURIComponent(location.hash.slice(1));"), Some(".innerHTML = decodeURIComponent(location.hash")),
            ("dom-xss-source-sink", false, G.into(), format!("{JS}document.write('<p>' + document.referrer + '</p>');"), Some("document.write('<p>' + document.referrer")),
            ("dom-xss-source-sink", false, G.into(), format!("{JS}el.textContent = location.hash; el.innerHTML = '<b>hi</b>';"), None),
            ("postmessage-no-origin", false, G.into(), format!("{JS}window.addEventListener('message', function(e){{ eval(e.data) }});"), Some("addEventListener('message'")),
            ("postmessage-no-origin", false, G.into(), format!("{JS}window.addEventListener('message', e => {{ if (e.origin !== 'https://a') return; go(e.data) }});"), None),
            ("cloud-storage-reference", false, G.into(), format!("{H}<img src=\"https://acme-uploads.s3.amazonaws.com/a.png\">"), Some("acme-uploads.s3.amazonaws.com/a.png")),
            ("cloud-storage-reference", false, G.into(), format!("{H}<img src=\"https://cdn.acme.example/a.png\">"), None),
            ("admin-console-exposed", false, G.into(), format!("{H}<html><head><title>phpMyAdmin</title>"), Some("phpMyAdmin")),
            ("admin-console-exposed", false, G.into(), format!("{H}<title>Acme shop</title>"), None),
            ("default-server-page", false, G.into(), format!("{H}<title>Welcome to nginx!</title>"), Some("Welcome to nginx!")),
            ("default-server-page", false, G.into(), format!("{H}<title>Acme</title>"), None),
            ("viewstate-unencrypted", false, G.into(), format!("{H}<input type=\"hidden\" name=\"__VIEWSTATE\" id=\"__VIEWSTATE\" value=\"/wEPDwUKMTY1NDU2MTA1MmRkq\" />"), Some("/wEPDwUKMTY1NDU2MTA1MmRkq")),
            ("viewstate-unencrypted", false, G.into(), format!("{H}<input type=\"hidden\" name=\"__VIEWSTATE\" value=\"x2Qk3nV0aWQ9\" />"), None),
            ("serialized-object-response", false, G.into(), "HTTP/1.1 200 OK\r\nSet-Cookie: prefs=rO0ABXNyABFqYXZh; Path=/\r\n\r\n".into(), Some("rO0ABXNyABF")),
            ("serialized-object-response", false, G.into(), format!("{H}O:4:\"User\":2:{{s:4:\"name\";s:3:\"bob\";}}"), Some("O:4:\"User\":2:{s:4:\"")),
            ("serialized-object-response", false, G.into(), format!("{H}plain page"), None),
            ("hsts-short-max-age", true, G.into(), "HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=86400\r\n\r\n".into(), Some("86400")),
            ("hsts-short-max-age", true, G.into(), "HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=31536000; includeSubDomains\r\n\r\n".into(), None),
            ("cacheable-authenticated", false, "GET /api/me HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer abc\r\n\r\n".into(), "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: public, max-age=600\r\n\r\n{}".into(), Some("public")),
            ("cacheable-authenticated", false, "GET /api/me HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer abc\r\n\r\n".into(), "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: private, max-age=600\r\n\r\n{}".into(), None),
            ("account-enumeration-message", false, "POST /api/login HTTP/1.1\r\nHost: x\r\n\r\nu=a&p=b".into(), format!("{J}{{\"error\":\"User does not exist\"}}"), Some("User does not exist")),
            ("account-enumeration-message", false, "POST /api/login HTTP/1.1\r\nHost: x\r\n\r\nu=a&p=b".into(), format!("{J}{{\"error\":\"Invalid username or password\"}}"), None),
            ("jsonp-endpoint", false, "GET /api/user?callback=cb123 HTTP/1.1\r\nHost: x\r\n\r\n".into(), format!("{JS}/**/ cb123({{\"name\":\"bob\"}});"), Some("cb123")),
            ("jsonp-endpoint", false, "GET /api/user?callback=cb123 HTTP/1.1\r\nHost: x\r\n\r\n".into(), format!("{J}{{\"name\":\"bob\"}}"), None),
            ("source-map-exposed", false, G.into(), format!("{JS}!function(){{}}();\n//# sourceMappingURL=app.3f9a.js.map"), Some("app.3f9a.js.map")),
            ("source-map-exposed", false, G.into(), format!("{JS}!function(){{}}();"), None),
            ("debug-toolbar-enabled", false, G.into(), "HTTP/1.1 200 OK\r\nX-Debug-Token-Link: https://lab/_profiler/abc123\r\n\r\n".into(), Some("https://lab/_profiler/abc123")),
            ("debug-toolbar-enabled", false, G.into(), format!("{H}<div id=\"djDebug\" class=\"djdt-hidden\">"), Some("id=\"djDebug\"")),
            ("debug-toolbar-enabled", false, G.into(), format!("{H}<div id=\"app\">"), None),
            ("graphql-field-suggestions", false, "POST /graphql HTTP/1.1\r\nHost: x\r\n\r\n{}".into(), format!("{J}{{\"errors\":[{{\"message\":\"Cannot query field \\\"pasword\\\" on type \\\"User\\\". Did you mean \\\"password\\\"?\"}}]}}"), Some("Cannot query field \\\"pasword\\\" on type \\\"User\\\". Did you mean \\\"password\\\"?")),
            ("graphql-field-suggestions", false, "POST /graphql HTTP/1.1\r\nHost: x\r\n\r\n{}".into(), format!("{J}{{\"errors\":[{{\"message\":\"Cannot query field \\\"x\\\" on type \\\"User\\\".\"}}]}}"), None),
            ("cors-allow-headers-wildcard", false, G.into(), "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: https://a.example\r\nAccess-Control-Allow-Credentials: true\r\nAccess-Control-Allow-Headers: *\r\n\r\n".into(), Some("*")),
            ("cors-allow-headers-wildcard", false, G.into(), "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: https://a.example\r\nAccess-Control-Allow-Headers: Authorization\r\n\r\n".into(), None),
            ("cookie-samesite-none-insecure", true, G.into(), "HTTP/1.1 200 OK\r\nSet-Cookie: track=1; Path=/; SameSite=None\r\n\r\n".into(), Some("track")),
            ("cookie-samesite-none-insecure", true, G.into(), "HTTP/1.1 200 OK\r\nSet-Cookie: track=1; Path=/; SameSite=None; Secure\r\n\r\n".into(), None),
            ("cookie-samesite-none-insecure", true, G.into(), "HTTP/1.1 200 OK\r\nSet-Cookie: track=1; Secure; SameSite=None\r\n\r\n".into(), None),
        ];
        let mut ids: HashSet<&str> = HashSet::new();
        let mut bad = Vec::new();
        for (id, tls, req, resp, want) in &cases {
            ids.insert(id);
            let c = get(id);
            let target = if *tls { &https } else { &http };
            let got = evaluate(&c, &EvalCtx::new(target, req.as_bytes(), Some(resp.as_bytes()), 5), None, &v);
            if got.as_deref() != *want {
                bad.push(format!("{id}: want {want:?}, got {got:?}\n    req {req:?}\n    resp {resp:?}"));
            }
        }
        assert!(bad.is_empty(), "{} failing sample(s):\n{}", bad.len(), bad.join("\n"));
        // all 31 checks of the pack are covered, each with a positive and a negative sample
        assert_eq!(ids.len(), 31, "{ids:?}");
        for id in &ids {
            assert!(cases.iter().any(|c| c.0 == *id && c.4.is_some()) && cases.iter().any(|c| c.0 == *id && c.4.is_none()), "{id} needs both samples");
        }
    }

    #[test]
    fn native_jwt_findings() {
        use base64::Engine;
        let enc = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
        let now = 1_800_000_000i64;
        let tok = |h: &str, p: &str, sig: &str| format!("{}.{}.{sig}", enc(h), enc(p));
        let kinds = |t: &str| jwt_findings(t, now).into_iter().map(|f| f.0).collect::<Vec<_>>();
        let good = tok(r#"{"alg":"HS256","typ":"JWT"}"#, &format!(r#"{{"sub":"1","iat":{now},"exp":{}}}"#, now + 3600), "c2ln");
        assert!(kinds(&good).is_empty(), "{:?}", kinds(&good));
        assert_eq!(kinds(&tok(r#"{"alg":"none"}"#, &format!(r#"{{"sub":"1","exp":{}}}"#, now + 60), "")), vec!["alg-none"]);
        assert_eq!(kinds(&tok(r#"{"alg":"RS256"}"#, r#"{"sub":"1"}"#, "c2ln")), vec!["no-exp"]);
        assert_eq!(kinds(&tok(r#"{"alg":"RS256"}"#, &format!(r#"{{"iat":{now},"exp":{}}}"#, now + 90 * 86_400), "c2ln")), vec!["long-lived"]);
        let f = jwt_findings(&tok(r#"{"alg":"HS256","jku":"https://x/k.json"}"#, &format!(r#"{{"exp":{},"user":{{"name":"a","Password":"pw1"}},"pin":""}}"#, now + 60), "c2ln"), now);
        assert_eq!(f.iter().map(|x| x.0).collect::<Vec<_>>(), vec!["sensitive-claims", "key-header"]);
        assert!(f[0].3.contains("user.Password") && !f[0].3.contains("pin"), "{}", f[0].3);
        // extraction: header, cookie, Set-Cookie and body; duplicates collapse
        let req = format!("GET / HTTP/1.1\r\nAuthorization: Bearer {good}\r\nCookie: a=1; session={good}\r\n\r\n");
        let other = tok(r#"{"alg":"none"}"#, r#"{"sub":"2"}"#, "");
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: id={other}; Path=/\r\n\r\n{{\"t\":\"{other}\"}}");
        let found = jwts_in(req.as_bytes(), resp.as_bytes(), &LazyBody::new(resp.as_bytes()));
        assert_eq!(found.iter().map(|(w, _)| w.as_str()).collect::<Vec<_>>(), vec!["request header Authorization", "Set-Cookie id"]);
        let req2 = format!("GET / HTTP/1.1\r\nCookie: a=1; session={good}\r\n\r\n");
        assert_eq!(jwts_in(req2.as_bytes(), b"HTTP/1.1 204 No Content\r\n\r\n", &LazyBody::new(b"HTTP/1.1 204 No Content\r\n\r\n"))[0].0, "request cookie session");
    }

    #[test]
    fn native_card_numbers() {
        // a real-format Visa (Luhn-valid, not a published test number), spaced and plain
        let c = card_numbers(r#"{"card":"4539 1488 0343 6467","other":"5425233430109903"}"#);
        assert_eq!(c.iter().map(|x| (x.0.as_str(), x.1, x.2)).collect::<Vec<_>>(), vec![("453914••••••6467", "Visa", false), ("542523••••••9903", "Mastercard", false)]);
        let t = card_numbers("test with 4111111111111111 or 378282246310005");
        assert!(t.iter().all(|x| x.2) && t.len() == 2, "{t:?}");
        // near misses: bad checksum, unknown prefix, part of a longer number / decimal / mixed separators, ms timestamps, repeated digits
        for quiet in ["4539148803436468", "9999999999999995", "id 45391488034364670", "45391488034364.67", "1700000000000", "4539-1488 0343-6467", "4444444444444444", "v1.4539148803436467"] {
            assert!(card_numbers(quiet).is_empty(), "{quiet}: {:?}", card_numbers(quiet));
        }
        assert!(luhn("79927398713") && !luhn("79927398710"));
    }

    #[test]
    fn native_third_party_scripts() {
        let html = r#"<script src="/app.js"></script>
            <script src="https://static.lab.test/v.js"></script>
            <script async src="https://cdn.jsdelivr.net/npm/lodash@4/lodash.min.js"></script>
            <script src="https://cdn.jsdelivr.net/npm/other.js"></script>
            <script src='//unpkg.com/vue@3' integrity="sha384-abc" crossorigin></script>
            <script src=https://www.googletagmanager.com/gtag/js?id=G-1></script>
            <script type="application/ld+json">{"src":"https://evil.example/x.js"}</script>"#;
        let s = third_party_scripts("www.lab.test", html);
        assert_eq!(s.iter().map(|x| (x.0.as_str(), x.2)).collect::<Vec<_>>(), vec![("cdn.jsdelivr.net", false), ("www.googletagmanager.com", true)]);
        assert_eq!(site_of("shop.example.co.uk"), "example.co.uk");
        assert_eq!(site_of("a.b.example.com:8443"), "example.com");
        assert_eq!(site_of("10.0.0.5"), "10.0.0.5");
    }

    #[test]
    fn match_prefers_capture_group() {
        let c = compile("id: x\nname: y\ntype: passive\nmatch:\n  - where: response.header.content-type\n    contains: html\n  - where: response.body\n    regex: 'token=(\\w+)'\nreport: '{{match}}'").unwrap();
        let t = t();
        let r = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>token=abc123</p>";
        assert_eq!(evaluate(&c, &EvalCtx::new(&t, b"GET / HTTP/1.1\r\n\r\n", Some(r), 1), None, &Vars::default()).unwrap(), "abc123");
    }

    #[test]
    fn validation_messages() {
        assert!(compile("id: x\nname: y\ntype: active\nmatch: []").unwrap_err().contains("at least one matcher"));
        assert!(compile("id: x\nname: y\ntype: passive\nmatch:\n  - where: response.nope\n    contains: a").unwrap_err().contains("unknown field"));
        assert!(compile("id: x\nname: y\ntype: passive\nmatch:\n  - where: response.body\n    contains: a\n    regex: b").unwrap_err().contains("exactly one operator"));
        assert!(compile("id: x\nname: y\ntype: passive\nmatchh: []").unwrap_err().contains("YAML"));
        assert!(compile("id: x\nname: y\ntype: active\nrun_for: parameter\nmatch:\n  - where: response.body\n    contains: a").unwrap_err().contains("payloads"));
    }

    #[test]
    fn untouched_defaults_follow_fixes() {
        let dir = std::env::temp_dir().join(format!("belchy-seed-{}", random_token()));
        std::fs::create_dir_all(&dir).unwrap();
        let defaults = default_checks();
        if defaults.is_empty() {
            return; // protected build, not activated
        }
        assert!(Checks::seed_into(&dir));
        let (id, src) = defaults.iter().find(|(id, _)| id == "nosql-injection").cloned().expect("nosql default");
        let src = src.replace("\r\n", "\n");
        let path = dir.join(format!("{id}.yaml"));
        // the old, flawed version (with CRLF line endings, as an editor may save it) is upgraded
        let old = src.replace("failed to parse|unknown operator", "failed to parse|\\$where|unknown operator");
        assert_ne!(content_hash(&old), content_hash(&src));
        std::fs::write(&path, old.replace('\n', "\r\n")).unwrap();
        let retired = RETIRED_DEFAULTS.iter().any(|(i, h)| *i == id && *h == content_hash(&old));
        Checks::seed_into(&dir);
        if retired {
            assert_eq!(content_hash(&std::fs::read_to_string(&path).unwrap()), content_hash(&src), "untouched old default upgraded");
        }
        // an edited copy is left alone
        let edited = format!("{src}\n# my note\n");
        std::fs::write(&path, &edited).unwrap();
        Checks::seed_into(&dir);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), edited);
        // a copy still as Belchy wrote it follows a later fix
        std::fs::write(&path, src.trim_start()).unwrap();
        Checks::seed_into(&dir);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn xml_insertion_points() {
        let t = "POST /svc HTTP/1.1\nHost: x\nContent-Type: text/xml\n\n<s:Envelope xmlns:s=\"urn:s\"><s:Body><m:login xmlns:m=\"urn:m\"><user>bob</user><pass a=\"1\">x&amp;y</pass><empty></empty></m:login></s:Body></s:Envelope>";
        let p = insertion_points(t);
        let names: Vec<&str> = p.iter().map(|x| x.name.as_str()).collect();
        assert_eq!(names, vec!["user", "pass"]);
        let out = with_payload(t, &p[0], "' OR <1>", Insert::Replace);
        assert!(out.contains("<user>' OR &lt;1&gt;</user>"), "{out}");
    }

    #[test]
    fn insertion_points_and_payloads() {
        let text = "POST /a?id=5&q=x HTTP/1.1\nHost: lab\nCookie: s=abc; t=1\nContent-Type: application/x-www-form-urlencoded\n\nuser=bob&pw=1";
        let pts = insertion_points(text);
        let names: Vec<String> = pts.iter().map(|p| format!("{}:{}={}", kind_label(&p.kind), p.name, &text[p.start..p.end])).collect();
        assert_eq!(names, vec!["query:id=5", "query:q=x", "cookie:s=abc", "cookie:t=1", "body:user=bob", "body:pw=1"]);
        let out = with_payload(text, &pts[0], "1' or <x>", Insert::Append);
        assert!(out.starts_with("POST /a?id=51%27%20or%20%3Cx%3E&q=x HTTP/1.1"), "{out}");
        let json = "POST /j HTTP/1.1\nContent-Type: application/json\n\n{\"user\": {\"name\": \"bob\", \"age\": 30}, \"ok\": true}";
        let jp = insertion_points(json);
        assert_eq!(jp.iter().map(|p| format!("{}={}", p.name, &json[p.start..p.end])).collect::<Vec<_>>(), vec!["name=bob", "age=30"]);
        assert!(with_payload(json, &jp[0], "a\"b", Insert::Replace).contains("\"name\": \"a\\\"b\""));
    }

    #[test]
    fn evaluate_with_baseline_and_vars() {
        let c = compile(&default_checks()[1].1).unwrap(); // sql-error-based
        let req = b"GET /?id=1' HTTP/1.1\r\nHost: lab\r\n\r\n";
        let err = b"HTTP/1.1 500 Oops\r\nContent-Type: text/html\r\n\r\n<b>You have an error in your SQL syntax</b> near ''";
        let ok = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nfine";
        let target = t();
        let v = Vars { payload: "'".into(), param: "id".into(), ..Default::default() };
        let ctx = EvalCtx::new(&target, req, Some(err), 10);
        let base_ok = EvalCtx::new(&target, req, Some(ok), 10);
        let base_err = EvalCtx::new(&target, req, Some(err), 10);
        assert_eq!(evaluate(&c, &ctx, Some(&base_ok), &v).unwrap().to_lowercase(), "you have an error in your sql syntax");
        assert!(evaluate(&c, &ctx, Some(&base_err), &v).is_none(), "already in the baseline → no issue");
        // reflected input with {{payload}} variable
        let x = compile(&default_checks()[0].1).unwrap();
        let v = Vars { payload: "blchyab12<\"'>".into(), ..Default::default() };
        let refl = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>blchyab12<\"'></p>";
        assert!(evaluate(&x, &EvalCtx::new(&target, req, Some(refl), 1), None, &v).is_some());
        let enc = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>blchyab12&lt;&quot;</p>";
        assert!(evaluate(&x, &EvalCtx::new(&target, req, Some(enc), 1), None, &v).is_none());
    }

    #[test]
    fn passive_cookie_and_any_condition() {
        let target = t();
        let req = b"GET / HTTP/1.1\r\nHost: lab\r\n\r\n";
        let c = compile(&default_checks()[7].1).unwrap();
        let bad = b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=1; Path=/\r\n\r\n";
        let good = b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=1; Path=/; HttpOnly\r\n\r\n";
        let none = b"HTTP/1.1 200 OK\r\n\r\n";
        let v = Vars::default();
        assert!(evaluate(&c, &EvalCtx::new(&target, req, Some(bad), 1), None, &v).is_some());
        assert!(evaluate(&c, &EvalCtx::new(&target, req, Some(good), 1), None, &v).is_none());
        assert!(evaluate(&c, &EvalCtx::new(&target, req, Some(none), 1), None, &v).is_none());
        let s = compile(&default_checks()[8].1).unwrap();
        let r = b"HTTP/1.1 200 OK\r\nX-Powered-By: PHP/8.1.2\r\n\r\n";
        assert_eq!(evaluate(&s, &EvalCtx::new(&target, req, Some(r), 1), None, &v).unwrap(), "PHP/8.1.2");
    }

    #[test]
    fn csp_evaluation() {
        let (sev, f) = evaluate_csp("default-src 'self'; script-src 'self' 'unsafe-inline' https:; object-src 'self'");
        assert_eq!(sev, Severity::High);
        assert!(f.iter().any(|m| m.contains("unsafe-inline")));
        let (_, strong) = evaluate_csp("default-src 'none'; script-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'");
        assert!(strong.is_empty(), "{strong:?}");
        let (sev2, _) = evaluate_csp("default-src 'none'; script-src 'nonce-abc' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'");
        assert!(sev2 <= Severity::Low, "a nonce should neutralise 'unsafe-inline'");
    }

    #[test]
    fn templates_keep_session_headers() {
        let tpl = ReqTemplate { method: "GET".into(), path: "/.git/{{payload}}".into(), headers: vec!["X-Test: 1".into()], body: None };
        let orig = "POST /x HTTP/1.1\nHost: lab.test\nCookie: s=1\nContent-Type: text/plain\n\nbody";
        let v = Vars { payload: "config".into(), ..Default::default() };
        let out = template_request(&tpl, orig, &v);
        assert!(out.starts_with("GET /.git/config HTTP/1.1\r\n"), "{out}");
        assert!(out.contains("Host: lab.test") && out.contains("Cookie: s=1") && out.contains("X-Test: 1") && !out.contains("Content-Type"));
    }
}
