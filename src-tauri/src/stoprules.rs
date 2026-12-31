//! "Stop only what I'm waiting for": rules that decide which messages Intercept holds.
//!
//! A rule is a line in the History filter language (`method:POST path:/checkout body:price`, see
//! ui/js/hfilter.js), limited to what is known while a message passes. A *stop* rule holds what it
//! matches, a *never stop* rule lets it pass and always wins. Without `only`, everything stops
//! except what a never-stop rule names, like Intercept always worked.
//!
//! Rules about the answer (`status:`, `mime:`, `resp:`) are looked at when the response arrives;
//! all others when the request does. The proxy path runs these for every request, so terms that
//! need a decoded body come last and bodies are decoded at most once.

use std::cell::OnceCell;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

use regex::bytes::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

use crate::http::{self, Head, Target};

/// project data key
pub const KV: &str = "intercept.rules";
const MAX_RULES: usize = 100;
/// how much of a body is searched
const BODY_LIMIT: usize = 8 << 20;
const STATIC_EXT: &[&str] = &["png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "avif", "bmp", "css", "woff", "woff2", "ttf", "otf", "eot", "mp4", "webm", "mp3", "map"];

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Rule {
    pub enabled: bool,
    /// "stop" | "skip" (never stop)
    pub action: String,
    pub filter: String,
}

impl Default for Rule {
    fn default() -> Self {
        Self { enabled: true, action: "stop".into(), filter: String::new() }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Rules {
    /// hold only what a stop rule matches (false = everything)
    pub only: bool,
    pub list: Vec<Rule>,
}

/// One message on its way through the proxy.
pub struct Msg<'a> {
    pub target: &'a Target,
    pub request: &'a [u8],
    pub response: Option<&'a [u8]>,
    pub in_scope: bool,
    method: String,
    path: String,
    query: String,
    req_body: OnceCell<Vec<u8>>,
    resp_body: OnceCell<Vec<u8>>,
    params: OnceCell<Vec<String>>,
}

fn decoded(raw: &[u8]) -> Vec<u8> {
    let bs = http::split_head(raw);
    let body = &raw[bs..];
    if body.is_empty() {
        return Vec::new();
    }
    let mut b = http::decode_body(&Head::parse(&raw[..bs]), body).0;
    b.truncate(BODY_LIMIT);
    b
}

impl<'a> Msg<'a> {
    pub fn new(target: &'a Target, request: &'a [u8], response: Option<&'a [u8]>, in_scope: bool) -> Self {
        let (method, path, query) = http::request_line_parts(request);
        Self { target, request, response, in_scope, method, path, query, req_body: OnceCell::new(), resp_body: OnceCell::new(), params: OnceCell::new() }
    }

    fn head(&self) -> Head {
        Head::parse(&self.request[..http::split_head(self.request)])
    }
    fn host_port(&self) -> String {
        let t = self.target;
        if t.port == if t.tls { 443 } else { 80 } { t.host.clone() } else { format!("{}:{}", t.host, t.port) }
    }
    fn url(&self) -> String {
        let q = if self.query.is_empty() { String::new() } else { format!("?{}", self.query) };
        format!("{}://{}{}{q}", self.target.scheme(), self.host_port(), self.path)
    }
    fn req_body(&self) -> &[u8] {
        self.req_body.get_or_init(|| decoded(self.request))
    }
    fn resp_body(&self) -> &[u8] {
        self.resp_body.get_or_init(|| self.response.map(decoded).unwrap_or_default())
    }
    fn has_body(&self) -> bool {
        http::split_head(self.request) < self.request.len()
    }
    /// parameter names in the address and the body
    fn params(&self) -> &[String] {
        self.params.get_or_init(|| {
            let mut out: Vec<String> = self.query.split('&').filter_map(|p| p.split('=').next()).filter(|n| !n.is_empty()).map(plain).collect();
            if self.request.len() <= 512 * 1024 {
                out.extend(crate::coverage::body_params(self.request).into_iter().map(|p| p.name));
            }
            out
        })
    }
    /// json · form · multipart · xml · text · other subtype · "" (no body)
    fn body_type(&self) -> String {
        if !self.has_body() {
            return String::new();
        }
        let ct = self.head().get("content-type").unwrap_or("").to_ascii_lowercase();
        let m = ct.split(';').next().unwrap_or("").trim();
        match m {
            _ if m.contains("json") => "json",
            "application/x-www-form-urlencoded" => "form",
            _ if m.starts_with("multipart/") => "multipart",
            _ if m.contains("xml") => "xml",
            _ if m.starts_with("text/") => "text",
            _ => m.rsplit('/').next().unwrap_or(""),
        }
        .to_string()
    }
}

/// `+` and %xx in a parameter name
fn plain(s: &str) -> String {
    let b = s.replace('+', " ").into_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = (b[i] == b'%').then(|| b.get(i + 1..i + 3)).flatten().and_then(|h| std::str::from_utf8(h).ok()).and_then(|h| u8::from_str_radix(h, 16).ok());
        match hex {
            Some(v) => {
                out.push(v);
                i += 3;
            }
            None => {
                out.push(b[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[derive(Debug)]
enum Test {
    Method(Vec<String>),
    Host(Vec<Regex>),
    Path(Vec<Regex>),
    Query(Vec<Regex>),
    Url(Vec<Regex>),
    /// text without a key: method and address
    Word(Regex),
    Ext(Vec<String>),
    Type(Vec<String>),
    Flag(Vec<&'static str>),
    Param(Vec<Regex>),
    Req(Regex),
    Body(Regex),
    Status(Vec<(u16, u16)>),
    Mime(Vec<Regex>),
    Resp(Regex),
}

impl Test {
    /// cheap tests first, decoded bodies last
    fn cost(&self) -> u8 {
        match self {
            Test::Method(_) | Test::Host(_) | Test::Path(_) | Test::Ext(_) | Test::Query(_) | Test::Status(_) => 0,
            Test::Url(_) | Test::Word(_) | Test::Mime(_) => 1,
            Test::Type(_) | Test::Flag(_) => 2,
            Test::Param(_) => 3,
            Test::Req(_) | Test::Body(_) | Test::Resp(_) => 4,
        }
    }
    fn about_response(&self) -> bool {
        matches!(self, Test::Status(_) | Test::Mime(_) | Test::Resp(_))
    }
    fn is_match(&self, m: &Msg) -> bool {
        let any = |v: &[Regex], s: &str| v.iter().any(|r| r.is_match(s.as_bytes()));
        match self {
            Test::Method(v) => v.iter().any(|x| x.eq_ignore_ascii_case(&m.method)),
            Test::Host(v) => any(v, &m.target.host) || any(v, &m.host_port()),
            Test::Path(v) => any(v, &m.path),
            Test::Query(v) => any(v, &m.query),
            Test::Url(v) => any(v, &m.url()),
            Test::Word(r) => r.is_match(format!("{} {}", m.method, m.url()).as_bytes()),
            Test::Ext(v) => {
                let e = http::extension(&m.path);
                v.iter().any(|x| x.eq_ignore_ascii_case(&e))
            }
            Test::Type(v) => {
                let t = m.body_type();
                v.iter().any(|x| if x == "none" { !m.has_body() } else { *x == t })
            }
            Test::Flag(v) => v.iter().any(|f| match *f {
                "static" => STATIC_EXT.contains(&http::extension(&m.path).to_ascii_lowercase().as_str()),
                "inscope" => m.in_scope,
                "https" => m.target.tls,
                "http" => !m.target.tls,
                "query" => !m.query.is_empty(),
                "body" => m.has_body(),
                "params" => !m.query.is_empty() || !m.params().is_empty(),
                "upload" => m.body_type() == "multipart",
                _ => false,
            }),
            Test::Param(v) => m.params().iter().any(|p| any(v, p)),
            Test::Req(r) => r.is_match(&m.request[..http::split_head(m.request)]) || r.is_match(m.req_body()),
            Test::Body(r) => r.is_match(m.req_body()) || (m.response.is_some() && r.is_match(m.resp_body())),
            Test::Status(v) => m.response.is_some_and(|r| {
                let s = http::status_of(r);
                v.iter().any(|(a, b)| (*a..=*b).contains(&s))
            }),
            Test::Mime(v) => m.response.is_some_and(|r| any(v, &http::mime_of(r)) || any(v, Head::parse(&r[..http::split_head(r)]).get("content-type").unwrap_or(""))),
            Test::Resp(r) => m.response.is_some_and(|raw| r.is_match(&raw[..http::split_head(raw)])) || r.is_match(m.resp_body()),
        }
    }
}

/// A compiled line of the filter language: every term must match.
#[derive(Debug)]
pub struct Filter {
    terms: Vec<(bool, Test)>,
    /// only the response can answer it
    pub response: bool,
    /// the rule in words
    pub text: String,
}

struct Token {
    neg: bool,
    key: Option<String>,
    value: String,
    text: String,
}

/// The same tokens as hfilter.js: `[-][key:]value`, quotes keep spaces, `/…/` is a regex.
fn tokenize(q: &str) -> Vec<Token> {
    let c: Vec<char> = q.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < c.len() {
        if c[i].is_whitespace() {
            i += 1;
            continue;
        }
        let start = i;
        let neg = (c[i] == '-' || c[i] == '!') && c.get(i + 1).is_some_and(|x| !x.is_whitespace());
        if neg {
            i += 1;
        }
        let mut k = i;
        while k < c.len() && (c[k].is_ascii_alphabetic() || c[k] == '_') {
            k += 1;
        }
        let mut key = None;
        if k > i && c.get(k) == Some(&':') {
            key = Some(c[i..k].iter().collect::<String>().to_ascii_lowercase());
            i = k + 1;
        }
        let mut value = String::new();
        if c.get(i) == Some(&'"') {
            i += 1;
            while i < c.len() && c[i] != '"' {
                value.push(c[i]);
                i += 1;
            }
            i += 1;
        } else {
            while i < c.len() && !c[i].is_whitespace() {
                value.push(c[i]);
                i += 1;
            }
        }
        let end = i.min(c.len());
        // a pasted address: http://shop.test/checkout
        if matches!(key.as_deref(), Some("http" | "https")) && value.starts_with("//") {
            value = format!("{}:{value}", key.take().unwrap_or_default());
            key = Some("url".into());
        }
        out.push(Token { neg, key, value, text: c[start..end].iter().collect() });
    }
    out
}

/// `/…/` with no other bare slash inside, as in hfilter.js: `path:/a/b/` stays text
fn regex_of(v: &str) -> Option<&str> {
    let inner = v.strip_prefix('/')?.strip_suffix('/')?;
    if inner.is_empty() {
        return None;
    }
    let mut esc = false;
    for ch in inner.chars() {
        if ch == '/' && !esc {
            return None;
        }
        esc = ch == '\\' && !esc;
    }
    (!esc).then_some(inner)
}

fn build(pat: &str) -> Result<Regex, String> {
    RegexBuilder::new(pat).case_insensitive(true).size_limit(1 << 20).build().map_err(|e| {
        let e = e.to_string();
        if e.contains("look-around") || e.contains("backreferences") { "look-ahead, look-behind and back-references don't work here".into() } else { format!("bad regular expression: {}", e.lines().last().unwrap_or("").trim_start_matches("error: ")) }
    })
}

/// text · `*` glob · /regex/ — always ignoring case
fn matcher(v: &str, anchored: bool) -> Result<Regex, String> {
    if let Some(r) = regex_of(v) {
        return build(r);
    }
    let glob = v.split('*').map(regex::escape).collect::<Vec<_>>().join(".*");
    build(&if anchored { format!("^{glob}$") } else { glob })
}

fn statuses(v: &str) -> Result<(u16, u16), String> {
    let bad = || format!("not a status: {v}");
    let n = |s: &str| s.trim().parse::<u16>().map_err(|_| bad());
    let low = v.to_ascii_lowercase();
    if let Some(d) = low.strip_suffix("xx").or_else(|| low.strip_suffix('x')).filter(|d| d.len() == 1) {
        let d = n(d)?;
        return Ok((d * 100, d * 100 + 99));
    }
    if let Some(x) = v.strip_prefix(">=") {
        return Ok((n(x)?, 999));
    }
    if let Some(x) = v.strip_prefix("<=") {
        return Ok((100, n(x)?));
    }
    if let Some(x) = v.strip_prefix('>') {
        return Ok((n(x)?.saturating_add(1), 999));
    }
    if let Some(x) = v.strip_prefix('<') {
        return Ok((100, n(x)?.saturating_sub(1)));
    }
    if let Some((a, b)) = v.split_once('-') {
        return Ok((n(a)?, n(b)?));
    }
    let x = n(v.trim_start_matches('='))?;
    Ok((x, x))
}

const FLAGS: &[(&str, &str, &str)] = &[
    ("static", "static files", "no static files"),
    ("inscope", "in scope", "out of scope"),
    ("https", "over HTTPS", "not over HTTPS"),
    ("http", "over plain HTTP", "not over plain HTTP"),
    ("query", "with a query", "without a query"),
    ("body", "with a body", "without a body"),
    ("params", "with parameters", "without parameters"),
    ("upload", "with a file upload", "without a file upload"),
];

impl Filter {
    pub fn compile(q: &str) -> Result<Filter, String> {
        let mut terms: Vec<(bool, Test)> = Vec::new();
        let mut words: Vec<String> = Vec::new();
        let mut methods: Option<String> = None;
        for t in tokenize(q) {
            let fail = |e: String| format!("{}: {e}", t.text);
            let v = t.value.clone();
            let key = match t.key.as_deref() {
                Some("m") => "method",
                Some("h") => "host",
                Some("p") => "path",
                Some("s") => "status",
                Some("ct") => "type",
                Some("response") => "resp",
                Some("request") => "req",
                Some("has") => "is",
                Some(k) => k,
                None => "",
            };
            if v.trim().is_empty() {
                if key.is_empty() {
                    continue;
                }
                return Err(fail("needs a value".into()));
            }
            // commas are alternatives, except inside a regex and in text searched as a whole
            let alts: Vec<String> = if regex_of(&v).is_some() { vec![v.clone()] } else { v.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect() };
            if alts.is_empty() {
                return Err(fail("needs a value".into()));
            }
            let each = |anchored: bool| alts.iter().map(|a| matcher(a, anchored)).collect::<Result<Vec<_>, _>>().map_err(fail);
            let or = alts.join(" or ");
            let mut say = |what: &str, value: &str| words.push(format!("{what} {} {value}", if t.neg { "doesn't contain" } else { "contains" }));
            let test = match key {
                "" if v.eq_ignore_ascii_case("static") && t.text.trim_start_matches(['-', '!']) == v => {
                    words.push(if t.neg { "no static files" } else { "static files" }.into());
                    Test::Flag(vec!["static"])
                }
                "" => {
                    say("method or address", &v);
                    Test::Word(build(&regex::escape(&v)).map_err(fail)?)
                }
                "method" => {
                    let list: Vec<String> = alts.iter().map(|a| a.to_ascii_uppercase()).collect();
                    let l = list.join(" or ");
                    if t.neg || methods.is_some() {
                        words.push(format!("method is {}{l}", if t.neg { "not " } else { "" }));
                    } else {
                        methods = Some(l);
                    }
                    Test::Method(list)
                }
                "host" => {
                    say("host", &or);
                    Test::Host(alts.iter().map(|a| matcher(a, a.contains('*') && regex_of(a).is_none())).collect::<Result<_, _>>().map_err(fail)?)
                }
                "path" => {
                    say("path", &or);
                    Test::Path(each(false)?)
                }
                "query" => {
                    say("query", &or);
                    Test::Query(each(false)?)
                }
                "url" => {
                    say("address", &or);
                    Test::Url(each(false)?)
                }
                "param" => {
                    words.push(format!("{} parameter {or}", if t.neg { "no" } else { "has" }));
                    Test::Param(each(true)?)
                }
                "ext" => {
                    words.push(format!("file type is {}{or}", if t.neg { "not " } else { "" }));
                    Test::Ext(alts.iter().map(|a| a.trim_start_matches('.').to_string()).collect())
                }
                "type" => {
                    words.push(format!("body type is {}{or}", if t.neg { "not " } else { "" }));
                    Test::Type(alts.iter().map(|a| a.to_ascii_lowercase()).collect())
                }
                "is" => {
                    let mut f = Vec::new();
                    for a in &alts {
                        let a = a.to_ascii_lowercase();
                        let a = if a == "scope" { "inscope" } else if a == "file" { "upload" } else { a.as_str() };
                        let Some((id, yes, no)) = FLAGS.iter().find(|x| x.0 == a) else {
                            return Err(fail(format!("“{a}” isn't known while a message is passing. Try {}", FLAGS.iter().map(|x| x.0).collect::<Vec<_>>().join(", "))));
                        };
                        words.push((if t.neg { *no } else { *yes }).to_string());
                        f.push(*id);
                    }
                    if f.len() > 1 {
                        let l = words.split_off(words.len() - f.len());
                        words.push(l.join(if t.neg { " and " } else { " or " }));
                    }
                    Test::Flag(f)
                }
                "status" => {
                    words.push(format!("status is {}{or}", if t.neg { "not " } else { "" }));
                    Test::Status(alts.iter().map(|a| statuses(a)).collect::<Result<_, _>>().map_err(fail)?)
                }
                "mime" => {
                    say("response type", &or);
                    Test::Mime(each(false)?)
                }
                "req" | "resp" | "body" => {
                    let shown = if regex_of(&v).is_some() { v.clone() } else { format!("“{v}”") };
                    say(match key { "req" => "request", "resp" => "response", _ => "body" }, &shown);
                    let r = match regex_of(&v) {
                        Some(r) => build(r),
                        None => build(&regex::escape(&v)),
                    }
                    .map_err(fail)?;
                    match key {
                        "req" => Test::Req(r),
                        "resp" => Test::Resp(r),
                        _ => Test::Body(r),
                    }
                }
                "len" | "size" | "length" | "time" | "dur" | "ms" | "after" | "before" | "since" | "until" | "id" | "comment" | "note" | "color" | "hl" | "highlight" => {
                    return Err(fail(format!("“{key}:” only works in the History filter")));
                }
                _ => return Err(fail(format!("unknown word “{key}:”. Use method, host, path, url, query, param, type, ext, body, req, is, has, status, mime or resp"))),
            };
            terms.push((t.neg, test));
        }
        if terms.is_empty() {
            return Err("Write what to look for, for example method:POST path:/checkout".into());
        }
        terms.sort_by_key(|(_, t)| t.cost());
        let response = terms.iter().any(|(_, t)| t.about_response());
        let who = match (&methods, response) {
            (Some(m), false) => format!("{m} requests"),
            (Some(m), true) => format!("Responses to {m} requests"),
            (None, false) => "Requests".into(),
            (None, true) => "Responses".into(),
        };
        let text = std::iter::once(who).chain(words).collect::<Vec<_>>().join(" · ");
        Ok(Filter { terms, response, text })
    }

    pub fn is_match(&self, m: &Msg) -> bool {
        (!self.response || m.response.is_some()) && self.terms.iter().all(|(neg, t)| t.is_match(m) != *neg)
    }
}

struct Entry {
    rule: Rule,
    filter: Result<Filter, String>,
    hits: AtomicU64,
}

impl Entry {
    fn live(&self, skip: bool) -> Option<&Filter> {
        if !self.rule.enabled || (self.rule.action == "skip") != skip {
            return None;
        }
        self.filter.as_ref().ok()
    }
}

/// The rules of a project, compiled, with how often each one decided something.
#[derive(Default)]
pub struct Compiled {
    only: bool,
    list: Vec<Entry>,
    passed: AtomicU64,
}

#[derive(Serialize, Clone, Debug)]
pub struct RuleView {
    #[serde(flatten)]
    rule: Rule,
    text: String,
    response: bool,
    error: Option<String>,
    hits: u64,
}

#[derive(Serialize, Clone, Debug)]
pub struct RulesView {
    only: bool,
    list: Vec<RuleView>,
    /// requests let through by the rules
    passed: u64,
}

impl Compiled {
    /// `old`: unchanged rules keep their counters.
    pub fn new(r: &Rules, old: Option<&Compiled>) -> Compiled {
        let list = r
            .list
            .iter()
            .take(MAX_RULES)
            .map(|rule| {
                let hits = old.and_then(|o| o.list.iter().find(|e| e.rule.filter == rule.filter && e.rule.action == rule.action)).map(|e| e.hits.load(SeqCst)).unwrap_or(0);
                Entry { filter: Filter::compile(&rule.filter), rule: rule.clone(), hits: AtomicU64::new(hits) }
            })
            .collect();
        Compiled { only: r.only, list, passed: AtomicU64::new(old.map(|o| o.passed.load(SeqCst)).unwrap_or(0)) }
    }

    pub fn only(&self) -> bool {
        self.only
    }

    /// nothing to decide: everything stops
    pub fn idle(&self) -> bool {
        !self.only && !self.list.iter().any(|e| e.live(true).is_some())
    }

    /// The first live rule that matches. `about`: only rules about the response (true) or the request (false).
    fn first(&self, m: &Msg, skip: bool, about: Option<bool>) -> Option<&Entry> {
        self.list.iter().find(|e| e.live(skip).is_some_and(|f| about.is_none_or(|a| a == f.response) && f.is_match(m)))
    }

    /// Hold this request?
    pub fn stop_request(&self, m: &Msg) -> bool {
        self.decide(m, |c| if c.only { c.first(m, false, Some(false)).map(Some) } else { Some(None) })
    }

    /// Hold this response? `all`: "Intercept responses" is on; `held`: its request was held.
    /// A rule about the response works without that switch.
    pub fn stop_response(&self, m: &Msg, all: bool, held: bool) -> bool {
        self.decide(m, |c| {
            if !c.only {
                return all.then_some(None);
            }
            c.first(m, false, Some(true)).or_else(|| if all { c.first(m, false, Some(false)) } else { None }).map(Some).or((all && held).then_some(None))
        })
    }

    fn decide<'c>(&'c self, m: &Msg, stop: impl Fn(&'c Compiled) -> Option<Option<&'c Entry>>) -> bool {
        let Some(by) = stop(self) else {
            if m.response.is_none() {
                self.passed.fetch_add(1, SeqCst);
            }
            return false;
        };
        if let Some(e) = self.first(m, true, None) {
            e.hits.fetch_add(1, SeqCst);
            if m.response.is_none() {
                self.passed.fetch_add(1, SeqCst);
            }
            return false;
        }
        if let Some(e) = by {
            e.hits.fetch_add(1, SeqCst);
        }
        true
    }

    /// Would these rules hold it? (no counting)
    pub fn wants(&self, m: &Msg) -> bool {
        self.first(m, true, None).is_none() && (!self.only || self.first(m, false, None).is_some())
    }

    pub fn rules(&self) -> Rules {
        Rules { only: self.only, list: self.list.iter().map(|e| e.rule.clone()).collect() }
    }

    pub fn view(&self) -> RulesView {
        let list = self
            .list
            .iter()
            .map(|e| {
                let (text, response, error) = match &e.filter {
                    Ok(f) => (f.text.clone(), f.response, None),
                    Err(x) => (String::new(), false, Some(x.clone())),
                };
                RuleView { rule: e.rule.clone(), text, response, error, hits: e.hits.load(SeqCst) }
            })
            .collect();
        RulesView { only: self.only, list, passed: self.passed.load(SeqCst) }
    }
}

/// Checked before saving: a broken rule is refused with its reason.
pub fn validate(r: &Rules) -> Result<(), String> {
    if r.list.len() > MAX_RULES {
        return Err(format!("At most {MAX_RULES} rules"));
    }
    for x in &r.list {
        if !matches!(x.action.as_str(), "stop" | "skip") {
            return Err(format!("unknown action “{}”", x.action));
        }
        Filter::compile(&x.filter)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t() -> Target {
        Target { host: "shop.test".into(), port: 443, tls: true }
    }
    const CHECKOUT: &[u8] = b"POST /checkout/pay?step=2 HTTP/1.1\r\nHost: shop.test\r\nCookie: session=abc\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 22\r\n\r\nitem=7&price=49.00&a=b";
    const JS: &[u8] = b"GET /static/app.css HTTP/1.1\r\nHost: shop.test\r\n\r\n";
    const JSON: &[u8] = b"PUT /api/users/7 HTTP/1.1\r\nHost: shop.test\r\nContent-Type: application/json\r\n\r\n{\"role\":\"user\",\"Price\":1}";
    const FORBIDDEN: &[u8] = b"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n{\"error\":\"not allowed\"}";

    fn req(f: &str, raw: &[u8]) -> bool {
        Filter::compile(f).unwrap_or_else(|e| panic!("{f}: {e}")).is_match(&Msg::new(&t(), raw, None, true))
    }
    fn resp(f: &str, raw: &[u8], r: &[u8]) -> bool {
        Filter::compile(f).unwrap().is_match(&Msg::new(&t(), raw, Some(r), true))
    }

    #[test]
    fn requests() {
        for yes in ["method:POST", "method:put,post", "path:/checkout", "path:/CHECK*pay", "path:/check|cart/", "url:step=2", "query:step", "param:price", "param:PRI*", "param:step", "type:form", "body:price", "body:\"price=49.00\"", "req:cookie:", "req:\"session=abc\"", "checkout", "POST", "host:shop", "host:*.test", "-host:api", "is:https", "has:body", "has:params", "-is:static", "-static", "method:POST path:/checkout body:price", "https://shop.test/checkout", "ext:js,php -type:json path:/x,/checkout/ host:shop -body:nope".trim_start_matches("ext:js,php ")] {
            assert!(req(yes, CHECKOUT), "{yes}");
        }
        for no in ["method:GET", "path:/cart", "body:shop.test", "param:pric", "param:rice", "type:json", "is:static", "is:http", "ext:css", "-body:price", "-method:POST", "path:/checkout method:GET", "status:200", "resp:price", "-status:200", "host:hop.test*", "has:upload"] {
            assert!(!req(no, CHECKOUT), "{no}");
        }
        assert!(req("is:static", JS) && req("ext:.css", JS) && req("static", JS) && !req("has:body", JS) && req("type:none", JS));
        assert!(req("body:price", JSON) && req("param:role", JSON) && req("type:json", JSON) && !req("body:content-type", JSON));
        assert!(req("path:/^\\/api\\/users\\/\\d+$/", JSON) && req("path:/api/users/*", JSON));
    }

    #[test]
    fn a_compressed_body_is_read() {
        use std::io::Write;
        let mut g = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        g.write_all(b"{\"price\":1}").unwrap();
        let z = g.finish().unwrap();
        let mut raw = format!("POST /x HTTP/1.1\r\nHost: a\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n", z.len()).into_bytes();
        raw.extend(z);
        assert!(req("body:price", &raw) && !req("body:cost", &raw));
    }

    #[test]
    fn responses() {
        for yes in ["status:403", "status:4xx", "status:>=400", "status:200,403", "status:400-410", "mime:json", "resp:\"not allowed\"", "resp:forbidden", "body:error", "body:price status:403", "-status:200", "method:POST status:403"] {
            assert!(resp(yes, CHECKOUT, FORBIDDEN), "{yes}");
        }
        for no in ["status:200", "status:<400", "mime:html", "resp:price", "status:5xx", "method:GET status:403"] {
            assert!(!resp(no, CHECKOUT, FORBIDDEN), "{no}");
        }
        assert!(Filter::compile("status:403").unwrap().response && !Filter::compile("body:price").unwrap().response);
    }

    #[test]
    fn errors_say_why() {
        for (f, why) in [("", "Write what"), ("path:", "needs a value"), ("foo:bar", "unknown word"), ("after:10:00", "only works in the History"), ("is:pinned", "isn't known while"), ("path:/a(/", "bad regular"), ("path:/(?=x)/", "look-ahead"), ("status:abc", "not a status"), ("method:,", "needs a value")] {
            let e = Filter::compile(f).unwrap_err();
            assert!(e.contains(why), "{f}: {e}");
        }
        assert!(validate(&Rules { only: true, list: vec![Rule { action: "drop".into(), filter: "a".into(), enabled: true }] }).is_err());
    }

    #[test]
    fn in_words() {
        for (f, w) in [
            ("method:POST path:/checkout body:price", "POST requests · path contains /checkout · body contains “price”"),
            ("method:POST,PUT -host:cdn", "POST or PUT requests · host doesn't contain cdn"),
            ("status:5xx", "Responses · status is 5xx"),
            ("method:POST status:403", "Responses to POST requests · status is 403"),
            ("is:static,upload", "Requests · static files or with a file upload"),
            ("-method:GET has:body param:id", "Requests · method is not GET · with a body · has parameter id"),
        ] {
            assert_eq!(Filter::compile(f).unwrap().text, w);
        }
    }

    fn rules(only: bool, list: &[(&str, &str)]) -> Compiled {
        Compiled::new(&Rules { only, list: list.iter().map(|(a, f)| Rule { enabled: true, action: a.to_string(), filter: f.to_string() }).collect() }, None)
    }

    #[test]
    fn what_stops() {
        let t = t();
        let (pay, js, api) = (Msg::new(&t, CHECKOUT, None, true), Msg::new(&t, JS, None, true), Msg::new(&t, JSON, None, true));
        // no rules: as before
        let c = rules(false, &[]);
        assert!(c.idle() && c.stop_request(&js));
        // never-stop rules work in both modes and win
        let c = rules(false, &[("skip", "is:static"), ("stop", "path:/checkout")]);
        assert!(!c.idle() && c.stop_request(&pay) && c.stop_request(&api) && !c.stop_request(&js));
        let c = rules(true, &[("stop", "method:POST,PUT"), ("skip", "path:/api")]);
        assert!(c.stop_request(&pay) && !c.stop_request(&api) && !c.stop_request(&js));
        let v = c.view();
        assert_eq!((v.passed, v.list[0].hits, v.list[1].hits), (2, 1, 1));
        // no rule on: nothing stops
        assert!(!rules(true, &[]).stop_request(&pay));
        let mut off = Rules { only: true, list: vec![Rule { filter: "method:POST".into(), enabled: false, ..Default::default() }] };
        assert!(!Compiled::new(&off, None).stop_request(&pay));
        // counters survive a change of another rule
        off.list = vec![Rule { filter: "method:POST,PUT".into(), ..Default::default() }, Rule { filter: "checkout".into(), ..Default::default() }];
        assert_eq!(Compiled::new(&off, Some(&c)).view().list.iter().map(|x| x.hits).collect::<Vec<_>>(), [1, 0]);
    }

    #[test]
    fn what_stops_of_the_answers() {
        let t = t();
        let r = Msg::new(&t, CHECKOUT, Some(FORBIDDEN), true);
        let js = Msg::new(&t, JS, Some(b"HTTP/1.1 200 OK\r\n\r\nx"), true);
        // a rule about the answer needs no switch, and never holds the request
        let c = rules(true, &[("stop", "status:403")]);
        assert!(c.stop_response(&r, false, false) && !c.stop_response(&js, true, false) && !c.stop_request(&Msg::new(&t, CHECKOUT, None, true)));
        // a rule about the request holds the answer only with the switch
        let c = rules(true, &[("stop", "path:/checkout")]);
        assert!(!c.stop_response(&r, false, true) && c.stop_response(&r, true, true) && !c.stop_response(&js, true, false));
        // the request was edited and no longer matches: its answer still belongs to it
        assert!(c.stop_response(&js, true, true));
        // everything, except
        let c = rules(false, &[("skip", "status:200")]);
        assert!(c.stop_response(&r, true, false) && !c.stop_response(&js, true, false) && !c.stop_response(&r, false, false));
        assert!(c.wants(&r) && !c.wants(&js));
    }
}
