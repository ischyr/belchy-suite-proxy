//! Comparer › field by field: two to twenty answers (or requests) next to each other, one row per
//! field. JSON is matched by its path (list entries by their ID, not by their position), headers,
//! cookies and parameters by name, pages and other text by what stands before and after.
//!
//! A cell is a value, "not there", or "does not apply": an HTML error page among four JSON answers
//! doesn't make every JSON field a difference.

use crate::http::{self, Head};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

pub const MAX_COLUMNS: usize = 20;
/// rows sent to the page, of the ones that differ and of the equal ones
const MAX_ROWS: usize = 5000;
/// one value in a cell; comparing always uses the whole value
const MAX_VALUE: usize = 4000;
const MAX_TOKENS: usize = 30_000;
const TEXT_TIME: Duration = Duration::from_secs(4);

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct Item {
    /// the message as it was on the wire
    pub b64: Option<String>,
    /// or its text, with the body decoded already
    pub text: Option<String>,
    pub request: bool,
    /// how long the answer took
    pub ms: Option<u64>,
}

#[derive(Clone, PartialEq, Debug)]
enum Cell {
    Value(String),
    Missing,
    /// the field can't exist in this answer (another kind of body)
    Na,
}

#[derive(Serialize, Debug)]
pub struct Shown {
    /// null = not there
    pub v: Option<String>,
    /// does not apply
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub na: bool,
    /// 0 = the most common value of the row, 1 = the next one …
    pub c: u8,
    /// characters of the whole value, when it was cut
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cut: Option<usize>,
}

#[derive(Serialize, Debug)]
pub struct Row {
    pub id: usize,
    /// answer | params | headers | cookies | body
    pub group: &'static str,
    pub name: String,
    /// one per column; a single one when all are equal
    pub cells: Vec<Shown>,
    pub same: bool,
    /// different values, "not there" included
    pub kinds: usize,
    /// why it is expected to change every time
    pub noise: Option<&'static str>,
}

#[derive(Serialize, Debug, Default)]
pub struct Column {
    /// JSON | HTML | XML | Text | Form | Binary | Empty
    pub kind: &'static str,
    pub size: usize,
    /// columns with the same number are equal, apart from what changes every time
    pub class: usize,
}

#[derive(Serialize, Debug, Default)]
pub struct Compared {
    pub columns: Vec<Column>,
    pub rows: Vec<Row>,
    pub differ: usize,
    pub equal: usize,
    /// something was too long to compare to the end
    pub cut: bool,
}

struct Line {
    group: &'static str,
    name: String,
    cells: Vec<Cell>,
}

enum Body {
    Json(Value),
    Text { kind: &'static str, tokens: Vec<Token>, whole: String },
    Form(Vec<(String, String)>),
    Binary(String),
    Empty,
}

struct Parsed {
    top: Vec<(String, String)>,
    params: Vec<(String, String)>,
    headers: Vec<(String, String)>,
    cookies: Vec<(String, String)>,
    body: Body,
    size: usize,
}

// ---------------------------------------------------------------------------- one message

/// Same names together, in the order they came.
fn join(list: Vec<(String, String)>, fold: bool) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    for (k, v) in list {
        let key = if fold { k.to_ascii_lowercase() } else { k.clone() };
        match at.get(&key) {
            Some(&i) => {
                out[i].1.push_str(", ");
                out[i].1.push_str(&v);
            }
            None => {
                at.insert(key, out.len());
                out.push((k, v));
            }
        }
    }
    out
}

fn pairs(q: &str) -> Vec<(String, String)> {
    let plain = |s: &str| crate::tools::url_decode(&s.replace('+', " "));
    q.split('&').filter(|p| !p.is_empty()).map(|p| p.split_once('=').unwrap_or((p, ""))).map(|(k, v)| (plain(k), plain(v))).collect()
}

fn parse(item: &Item) -> Result<Parsed, String> {
    use base64::Engine as _;
    let raw = match (&item.b64, &item.text) {
        (Some(b), _) => base64::engine::general_purpose::STANDARD.decode(b).map_err(|_| "This message can't be read")?,
        (None, Some(t)) => t.as_bytes().to_vec(),
        _ => return Err("This message can't be read".into()),
    };
    let bs = http::split_head(&raw);
    let head = Head::parse(&raw[..bs]);
    let body = if item.b64.is_some() { http::decode_body(&head, &raw[bs..]).0 } else { raw[bs..].to_vec() };
    let first = head.first.trim();
    let mut top = Vec::new();
    let mut params = Vec::new();
    if item.request {
        let (method, path, query) = http::request_line_parts(&raw);
        top.push(("Method".into(), method));
        top.push(("Path".into(), path));
        params = join(pairs(&query), false);
    } else {
        let mut it = first.splitn(2, ' ');
        let version = it.next().unwrap_or("");
        top.push(("Status".into(), it.next().unwrap_or("").trim().to_string()));
        top.push(("HTTP version".into(), version.to_string()));
        if let Some(ms) = item.ms {
            top.push(("Response time".into(), format!("{ms} ms")));
        }
    }
    let (mut headers, mut cookies) = (Vec::new(), Vec::new());
    for (k, v) in &head.headers {
        match k.to_ascii_lowercase().as_str() {
            "set-cookie" => {
                let (name, rest) = v.split_once('=').unwrap_or((v, ""));
                cookies.push((name.trim().to_string(), rest.trim().to_string()));
            }
            "cookie" => cookies.extend(v.split(';').filter_map(|c| c.trim().split_once('=')).map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))),
            // the size is a row of its own
            "content-length" => {}
            _ => headers.push((k.clone(), v.trim().to_string())),
        }
    }
    let ct = head.get("content-type").unwrap_or("").to_ascii_lowercase();
    let size = body.len();
    Ok(Parsed { top, params, headers: join(headers, true), cookies: join(cookies, false), body: read_body(&body, &ct), size })
}

fn read_body(body: &[u8], ct: &str) -> Body {
    if body.iter().all(|b| b.is_ascii_whitespace()) {
        return Body::Empty;
    }
    let start = body.iter().position(|b| !b.is_ascii_whitespace()).unwrap_or(0);
    // )]}', and friends: put before JSON so that another site can't load it as a script
    let guard = [&b")]}',"[..], b")]}'", b"while(1);", b"for(;;);"].iter().find(|g| body[start..].starts_with(g)).map_or(0, |g| g.len());
    let rest = &body[start + guard..];
    if ct.contains("json") || guard > 0 || matches!(rest.first(), Some(b'{' | b'[')) {
        if let Ok(v) = serde_json::from_slice::<Value>(rest) {
            return Body::Json(v);
        }
    }
    let odd = body.iter().take(4096).filter(|&&b| b == 0 || (b < 32 && !matches!(b, 9 | 10 | 12 | 13 | 27))).count();
    if odd > 0 {
        use sha2::Digest;
        return Body::Binary(sha2::Sha256::digest(body).iter().take(8).map(|b| format!("{b:02x}")).collect());
    }
    let text = String::from_utf8_lossy(body).into_owned();
    if ct.contains("x-www-form-urlencoded") {
        return Body::Form(join(pairs(text.trim()), false));
    }
    let t = text.trim_start();
    let marked = t.starts_with('<') && t.contains('>') && !ct.contains("javascript") && !ct.contains("css");
    if ct.contains("html") || (marked && !ct.contains("xml") && !t.starts_with("<?xml")) {
        Body::Text { kind: "HTML", tokens: markup(&text), whole: text }
    } else if marked {
        Body::Text { kind: "XML", tokens: markup(&text), whole: text }
    } else {
        let tokens = text.lines().enumerate().filter(|(_, l)| !l.trim().is_empty()).map(|(i, l)| Token { text: l.trim_end().to_string(), place: format!("line {}", i + 1) }).collect();
        Body::Text { kind: "Text", tokens, whole: text }
    }
}

/// A piece of a page: some text, or a tag with attributes.
struct Token {
    text: String,
    /// where it is, for the first column
    place: String,
}

fn clip(s: &str, n: usize) -> String {
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.chars().count() <= n { s } else { format!("{}…", s.chars().take(n).collect::<String>().trim_end()) }
}

/// Text and tags with attributes. Tags without any only say how the page looks.
fn markup(text: &str) -> Vec<Token> {
    static TAG: OnceLock<Regex> = OnceLock::new();
    static NAME: OnceLock<Regex> = OnceLock::new();
    let tag = TAG.get_or_init(|| Regex::new(r#"(?s)<!--.*?-->|<[/!?]?[A-Za-z](?:"[^"]*"|'[^']*'|[^>"'])*>"#).expect("tag"));
    let named = NAME.get_or_init(|| Regex::new(r#"(?i)\b(?:name|id|property)\s*=\s*["']?([^"'\s>]+)"#).expect("name"));
    let mut out: Vec<Token> = Vec::new();
    let (mut at, mut inside, mut last) = (0, String::new(), String::new());
    // script and style hold lines, not tags
    let mut code: Option<String> = None;
    let words = |s: &str, inside: &str, last: &mut String, code: bool, out: &mut Vec<Token>| {
        let mut add = |t: &str, last: &mut String| {
            let t = if code { t.trim().to_string() } else { t.split_whitespace().collect::<Vec<_>>().join(" ") };
            if t.is_empty() {
                return;
            }
            let place = match (inside, last.is_empty()) {
                ("", true) => "text".to_string(),
                (i, true) => format!("<{i}>"),
                (i, false) => format!("<{}> after “{last}”", if i.is_empty() { "text" } else { i }),
            };
            if !code {
                *last = clip(&t, 28);
            }
            out.push(Token { text: t, place });
        };
        if code { s.lines().for_each(|l| add(l, last)) } else { add(s, last) }
    };
    for m in tag.find_iter(text) {
        let t = m.as_str();
        let name: String = t.trim_start_matches(['<', '/', '!', '?']).chars().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | ':' | '_')).collect::<String>().to_ascii_lowercase();
        if let Some(c) = &code {
            if !(t.starts_with("</") && *c == name) {
                continue;
            }
        }
        words(&text[at..m.start()], &inside, &mut last, code.is_some(), &mut out);
        at = m.end();
        if t.starts_with("</") {
            code = None;
            inside.clear();
            continue;
        }
        if t.starts_with("<!--") {
            out.push(Token { text: t.to_string(), place: "comment".into() });
            continue;
        }
        if matches!(name.as_str(), "script" | "style") && !t.ends_with("/>") {
            code = Some(name.clone());
        }
        if !t.starts_with("<!") && t.contains('=') {
            let place = match named.captures(t) {
                Some(c) => format!("<{name}> {}", clip(&c[1], 40)),
                None if last.is_empty() => format!("<{name}>"),
                None => format!("<{name}> after “{last}”"),
            };
            out.push(Token { text: t.split_whitespace().collect::<Vec<_>>().join(" "), place });
        }
        inside = name;
    }
    words(&text[at..], &inside, &mut last, code.is_some(), &mut out);
    out
}

// ---------------------------------------------------------------------------- JSON

fn step(path: &str, key: &str) -> String {
    let plain = !key.is_empty() && key.chars().all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '$' | '@'));
    match (path.is_empty(), plain) {
        (true, true) => key.to_string(),
        (false, true) => format!("{path}.{key}"),
        _ => format!("{path}[{}]", Value::String(key.into())),
    }
}

fn plain(v: &Value) -> String {
    match v {
        // "12" and 12 are not the same
        Value::String(s) if s.is_empty() || s.trim() != s || matches!(s.as_str(), "null" | "true" | "false") || s.parse::<f64>().is_ok() => Value::String(s.clone()).to_string(),
        Value::String(s) => s.clone(),
        v => v.to_string(),
    }
}

fn holds(v: &Value) -> bool {
    match v {
        Value::Object(o) => !o.is_empty(),
        Value::Array(a) => a.iter().any(|x| x.is_object() || x.is_array()),
        _ => false,
    }
}

/// The key that tells the entries of these lists apart.
fn id_key(lists: &[&Vec<Value>]) -> Option<String> {
    let first = lists.iter().find_map(|l| l.first())?.as_object()?;
    let known = ["id", "_id", "uuid", "guid", "key", "code", "slug", "sku", "number", "email", "username", "login", "name"];
    let own = |k: &&String| k.ends_with("_id") || k.ends_with("Id") || k.ends_with("ID");
    let find = |k: &str| first.keys().find(|x| x.eq_ignore_ascii_case(k)).cloned();
    known.iter().filter_map(|k| find(k)).chain(first.keys().filter(own).cloned()).find(|k| {
        lists.iter().all(|l| {
            let mut seen = HashSet::new();
            l.iter().all(|e| e.get(k).filter(|v| v.is_string() || v.is_number()).is_some_and(|v| seen.insert(v.to_string())))
        })
    })
}

/// `None` = the column has another kind of body or lacks what holds this.
fn walk(path: &str, nodes: &[Option<Option<&Value>>], out: &mut Vec<Line>, depth: usize) {
    let here: Vec<&Value> = nodes.iter().filter_map(|n| n.flatten()).collect();
    if here.is_empty() {
        return;
    }
    let name = if path.is_empty() { "(whole body)".to_string() } else { path.to_string() };
    let gone = nodes.iter().any(|n| matches!(n, Some(None)));
    let row = |out: &mut Vec<Line>| {
        out.push(Line {
            group: "body",
            name: name.clone(),
            cells: nodes.iter().map(|n| match n {
                Some(Some(v)) => Cell::Value(plain(v)),
                Some(None) => Cell::Missing,
                None => Cell::Na,
            }).collect(),
        })
    };
    let objects = here.iter().all(|v| v.is_object());
    let lists = here.iter().all(|v| v.is_array());
    if depth > 60 || !(objects || lists) || !here.iter().any(|v| holds(v)) {
        return row(out);
    }
    // missing as a whole: one row says so, and only the ones that have it are compared inside
    let inner: Vec<Option<Option<&Value>>> = nodes.iter().map(|n| n.filter(|x| x.is_some())).collect();
    if gone {
        row(out);
        if here.len() < 2 {
            return;
        }
    }
    if objects {
        let mut seen = HashSet::new();
        for k in here.iter().filter_map(|v| v.as_object()).flat_map(|o| o.keys()) {
            if seen.insert(k) {
                let next: Vec<_> = inner.iter().map(|n| n.map(|v| v.and_then(|v| v.get(k)))).collect();
                walk(&step(path, k), &next, out, depth + 1);
            }
        }
        return;
    }
    let all: Vec<&Vec<Value>> = here.iter().filter_map(|v| v.as_array()).collect();
    out.push(Line {
        group: "body",
        name: format!("{name} (entries)"),
        cells: inner.iter().map(|n| n.flatten().and_then(|v| v.as_array()).map_or(Cell::Na, |a| Cell::Value(a.len().to_string()))).collect(),
    });
    if let Some(key) = id_key(&all) {
        // where each entry is, per list
        let maps: Vec<HashMap<String, usize>> = inner.iter().map(|n| n.flatten().and_then(|v| v.as_array()).map(|a| a.iter().enumerate().map(|(i, e)| (e[&key].to_string(), i)).collect()).unwrap_or_default()).collect();
        let mut seen = HashSet::new();
        for id in all.iter().flat_map(|a| a.iter()).map(|e| &e[&key]) {
            let id_s = id.to_string();
            if !seen.insert(id_s.clone()) {
                continue;
            }
            let next: Vec<Option<Option<&Value>>> = inner.iter().zip(&maps).map(|(n, m)| n.map(|v| m.get(&id_s).and_then(|i| v.and_then(|v| v.get(*i))))).collect();
            walk(&format!("{path}[{key}={}]", clip(id.as_str().unwrap_or(&id_s), 40)), &next, out, depth + 1);
        }
    } else {
        for i in 0..all.iter().map(|a| a.len()).max().unwrap_or(0) {
            let next: Vec<_> = inner.iter().map(|n| n.map(|v| v.and_then(|v| v.get(i)))).collect();
            walk(&format!("{path}[{i}]"), &next, out, depth + 1);
        }
    }
}

// ---------------------------------------------------------------------------- text

/// Rows of what stands between the pieces that all of these texts share.
fn texts(cols: &[Option<&Vec<Token>>], out: &mut Vec<Line>) -> bool {
    use similar::{capture_diff_slices_deadline, Algorithm, DiffOp};
    let end = Instant::now() + TEXT_TIME;
    let used: Vec<usize> = (0..cols.len()).filter(|&i| cols[i].is_some()).collect();
    let words: Vec<Vec<&str>> = used.iter().map(|&i| cols[i].map(|t| t.iter().take(MAX_TOKENS).map(|t| t.text.as_str()).collect()).unwrap_or_default()).collect();
    let mut cut = used.iter().any(|&i| cols[i].is_some_and(|t| t.len() > MAX_TOKENS));
    // for each shared piece, its position in every text so far
    let mut shared: Vec<Vec<usize>> = (0..words[0].len()).map(|i| vec![i]).collect();
    for w in &words[1..] {
        let a: Vec<&str> = shared.iter().map(|s| words[0][s[0]]).collect();
        let mut next = Vec::new();
        for op in capture_diff_slices_deadline(Algorithm::Myers, &a, w, Some(end)) {
            if let DiffOp::Equal { old_index, new_index, len } = op {
                for k in 0..len {
                    let mut s = shared[old_index + k].clone();
                    s.push(new_index + k);
                    next.push(s);
                }
            }
        }
        shared = next;
    }
    cut |= Instant::now() >= end;
    let mut from = vec![0usize; words.len()];
    for s in shared.iter().map(Some).chain([None]) {
        let to: Vec<usize> = (0..words.len()).map(|c| s.map_or(words[c].len(), |s| s[c])).collect();
        let n: Vec<usize> = (0..words.len()).map(|c| to[c] - from[c]).collect();
        let most = n.iter().copied().max().unwrap_or(0);
        let mut row = |get: &dyn Fn(usize) -> Option<String>, lead: (usize, usize)| {
            let mut cells = vec![Cell::Na; cols.len()];
            for (c, &i) in used.iter().enumerate() {
                cells[i] = get(c).map_or(Cell::Missing, Cell::Value);
            }
            let place = cols[used[lead.0]].and_then(|t| t.get(lead.1)).map(|t| t.place.clone()).unwrap_or_default();
            out.push(Line { group: "body", name: place, cells });
        };
        if most > 0 {
            let lead = n.iter().position(|&x| x == most).unwrap_or(0);
            // the same number of pieces everywhere (or none at all): they belong together one by one
            if n.iter().all(|&x| x == most || x == 0) {
                for k in 0..most {
                    row(&|c| (n[c] > 0).then(|| words[c][from[c] + k].to_string()), (lead, from[lead] + k));
                }
            } else {
                row(&|c| (n[c] > 0).then(|| words[c][from[c]..to[c]].join("\n")), (lead, from[lead]));
            }
        }
        if let Some(s) = s {
            row(&|c| Some(words[c][s[c]].to_string()), (0, s[0]));
            from = s.iter().map(|i| i + 1).collect();
        }
    }
    cut
}

// ---------------------------------------------------------------------------- what changes every time

fn noise(group: &str, name: &str, cells: &[Cell]) -> Option<&'static str> {
    static TOKEN: OnceLock<Regex> = OnceLock::new();
    static TRACE: OnceLock<Regex> = OnceLock::new();
    static WHEN: OnceLock<Regex> = OnceLock::new();
    static DATE: OnceLock<Regex> = OnceLock::new();
    let low = name.to_ascii_lowercase();
    if group == "answer" {
        return (name == "Response time").then_some("time");
    }
    if group == "headers" && matches!(low.as_str(), "date" | "age" | "expires" | "last-modified" | "etag" | "server-timing" | "x-runtime" | "x-response-time" | "x-ratelimit-remaining" | "x-ratelimit-reset" | "ratelimit-remaining" | "ratelimit-reset" | "ratelimit" | "nel" | "report-to" | "alt-svc" | "x-timer" | "x-served-by" | "x-cache-hits" | "keep-alive") {
        return Some("time");
    }
    // the last part of a JSON path, or the name in <input> name
    let leaf = low.rsplit(['.', ' ', '[']).next().unwrap_or(&low).trim_end_matches(']');
    let trace = TRACE.get_or_init(|| Regex::new(r"(?i)(request|trace|correlation|span|transaction|amz|amzn)[-_]?.{0,8}id|^cf-ray$|^x-amz-|^x-cache$|^traceparent$|^via$|^x-varnish$").expect("trace"));
    if trace.is_match(leaf) {
        return Some("request ID");
    }
    let token = TOKEN.get_or_init(|| Regex::new(r"(?i)csrf|xsrf|nonce|requestverificationtoken|authenticity_token|__viewstate|__eventvalidation|captcha").expect("token"));
    let values = || cells.iter().filter_map(|c| if let Cell::Value(v) = c { Some(v.as_str()) } else { None });
    if token.is_match(leaf) || (group == "body" && low.starts_with('<') && values().count() > 1 && values().all(|v| v.starts_with('<') && token.is_match(v))) {
        return Some("one-time token");
    }
    if cells.contains(&Cell::Missing) {
        return None; // a date that only one answer has is a difference
    }
    let when = WHEN.get_or_init(|| Regex::new(r"(?i)(time|date|stamp|_at|^(at|iat|exp|nbf|ts|now|expires|updated|created|generated|until|since))$|[a-z]At$").expect("when"));
    let date = DATE.get_or_init(|| Regex::new(r"^(\d{4}-\d\d-\d\d[T ]\d\d:\d\d(:\d\d(\.\d+)?)? ?(Z|UTC|[+-]\d\d:?\d\d)?|[A-Z][a-z]{2}, \d{1,2} [A-Z][a-z]{2} \d{4} [\d:]{8} \w+)$").expect("date"));
    let last = name.rsplit(['.', ' ']).next().unwrap_or(name);
    let clock = |v: &str| date.is_match(v) || when.is_match(last) && matches!(v.split('.').next().unwrap_or("").len(), 10 | 13) && v.parse::<f64>().is_ok_and(|n| (1.0e9..4.2e9).contains(&n) || (1.0e12..4.2e12).contains(&n));
    let mut any = false;
    (values().all(|v| { any = true; clock(v) }) && any).then_some("time")
}

// ---------------------------------------------------------------------------- the comparison

fn named(group: &'static str, cols: &[&Vec<(String, String)>], fold: bool, out: &mut Vec<Line>) {
    let key = |s: &str| if fold { s.to_ascii_lowercase() } else { s.to_string() };
    let maps: Vec<HashMap<String, &String>> = cols.iter().map(|c| c.iter().map(|(k, v)| (key(k), v)).collect()).collect();
    let mut seen = HashSet::new();
    for (k, _) in cols.iter().flat_map(|c| c.iter()) {
        if seen.insert(key(k)) {
            out.push(Line { group, name: k.clone(), cells: maps.iter().map(|m| m.get(&key(k)).map_or(Cell::Missing, |v| Cell::Value((*v).clone()))).collect() });
        }
    }
}

fn kind(b: &Body) -> &'static str {
    match b {
        Body::Json(_) => "JSON",
        Body::Text { kind, .. } => kind,
        Body::Form(_) => "Form",
        Body::Binary(_) => "Binary",
        Body::Empty => "Empty",
    }
}

fn bodies(cols: &[Parsed], out: &mut Vec<Line>) -> bool {
    out.push(Line { group: "body", name: "Kind of body".into(), cells: cols.iter().map(|c| Cell::Value(kind(&c.body).into())).collect() });
    let of = |f: &dyn Fn(&Body) -> Option<String>| -> Vec<Cell> { cols.iter().map(|c| f(&c.body).map_or(Cell::Na, Cell::Value)).collect() };
    let count = |k: &str| cols.iter().filter(|c| kind(&c.body) == k).count();
    let alone = |k: &str| cols.len() > 1 && count(k) == 1;
    let mut cut = false;

    if alone("JSON") {
        out.push(Line { group: "body", name: "JSON body".into(), cells: of(&|b| if let Body::Json(v) = b { Some(serde_json::to_string_pretty(v).unwrap_or_default()) } else { None }) });
    } else {
        let nodes: Vec<Option<Option<&Value>>> = cols.iter().map(|c| if let Body::Json(v) = &c.body { Some(Some(v)) } else { None }).collect();
        walk("", &nodes, out, 0);
    }
    for k in ["HTML", "XML", "Text"] {
        if alone(k) {
            out.push(Line { group: "body", name: format!("{k} body"), cells: of(&|b| match b { Body::Text { kind, whole, .. } if *kind == k => Some(whole.clone()), _ => None }) });
        } else if count(k) > 1 {
            let t: Vec<Option<&Vec<Token>>> = cols.iter().map(|c| match &c.body { Body::Text { kind, tokens, .. } if *kind == k => Some(tokens), _ => None }).collect();
            let before = out.len();
            cut |= texts(&t, out);
            // equal text in other tags: say so instead of "equal"
            let wholes: Vec<Cell> = of(&|b| match b { Body::Text { kind, whole, .. } if *kind == k => Some(whole.clone()), _ => None });
            if spread(&wholes).1 > 1 && out[before..].iter().all(|l| spread(&l.cells).1 < 2) {
                out.push(Line { group: "body", name: "Layout only (tags or spaces)".into(), cells: wholes });
            }
        }
    }
    let forms: Vec<Vec<(String, String)>> = cols.iter().filter_map(|c| if let Body::Form(f) = &c.body { Some(f.clone()) } else { None }).collect();
    if !forms.is_empty() {
        let mut part = Vec::new();
        named("body", &forms.iter().collect::<Vec<_>>(), false, &mut part);
        for l in part {
            let mut it = l.cells.into_iter();
            let cells = cols.iter().map(|c| if matches!(c.body, Body::Form(_)) { it.next().unwrap_or(Cell::Missing) } else { Cell::Na }).collect();
            out.push(Line { cells, ..l });
        }
    }
    if count("Binary") > 0 {
        out.push(Line { group: "body", name: "SHA-256 (start)".into(), cells: of(&|b| if let Body::Binary(h) = b { Some(h.clone()) } else { None }) });
    }
    cut
}

/// For each cell the number of its value (0 = the most common), and how many values there are.
fn spread(cells: &[Cell]) -> (Vec<u8>, usize) {
    let mut found: Vec<(&Cell, usize)> = Vec::new();
    for c in cells.iter().filter(|c| **c != Cell::Na) {
        match found.iter_mut().find(|(v, _)| *v == c) {
            Some(f) => f.1 += 1,
            None => found.push((c, 1)),
        }
    }
    found.sort_by_key(|f| std::cmp::Reverse(f.1)); // stable: the left one goes first
    (cells.iter().map(|c| found.iter().position(|(v, _)| *v == c).unwrap_or(0) as u8).collect(), found.len())
}

fn show(c: &Cell, class: u8) -> Shown {
    match c {
        Cell::Value(v) => {
            let end = v.char_indices().nth(MAX_VALUE).map(|(i, _)| i);
            Shown { v: Some(v[..end.unwrap_or(v.len())].to_string()), na: false, c: class, cut: end.map(|_| v.chars().count()) }
        }
        Cell::Missing => Shown { v: None, na: false, c: class, cut: None },
        Cell::Na => Shown { v: None, na: true, c: 0, cut: None },
    }
}

pub fn compare(items: &[Item]) -> Result<Compared, String> {
    if items.len() < 2 {
        return Err("Choose at least two to compare".into());
    }
    if items.len() > MAX_COLUMNS {
        return Err(format!("At most {MAX_COLUMNS} can be compared at once"));
    }
    let cols = items.iter().map(parse).collect::<Result<Vec<_>, _>>()?;
    let mut lines = Vec::new();
    named("answer", &cols.iter().map(|c| &c.top).collect::<Vec<_>>(), false, &mut lines);
    lines.push(Line { group: "answer", name: "Body size".into(), cells: cols.iter().map(|c| Cell::Value(format!("{} B", c.size))).collect() });
    named("params", &cols.iter().map(|c| &c.params).collect::<Vec<_>>(), false, &mut lines);
    named("headers", &cols.iter().map(|c| &c.headers).collect::<Vec<_>>(), true, &mut lines);
    named("cookies", &cols.iter().map(|c| &c.cookies).collect::<Vec<_>>(), false, &mut lines);
    let cut = bodies(&cols, &mut lines);

    let mut out = Compared { cut, ..Default::default() };
    let mut classes = vec![Vec::new(); cols.len()];
    for (id, l) in lines.iter().enumerate() {
        let (class, kinds) = spread(&l.cells);
        let same = kinds < 2;
        let why = if same { None } else { noise(l.group, &l.name, &l.cells) };
        // the size only repeats what the other rows say, and it moves with every date
        if !same && why.is_none() && l.name != "Body size" {
            for (c, k) in class.iter().enumerate() {
                classes[c].push((id, if l.cells[c] == Cell::Na { u8::MAX } else { *k }));
            }
        }
        let n = if same { &mut out.equal } else { &mut out.differ };
        *n += 1;
        if *n > MAX_ROWS {
            continue;
        }
        let cells = if same { l.cells.iter().find(|c| **c != Cell::Na).map(|c| vec![show(c, 0)]).unwrap_or_default() } else { l.cells.iter().zip(&class).map(|(c, k)| show(c, *k)).collect() };
        out.rows.push(Row { id, group: l.group, name: l.name.clone(), cells, same, kinds, noise: why });
    }
    let mut groups: Vec<&Vec<(usize, u8)>> = Vec::new();
    for (c, p) in cols.iter().enumerate() {
        let class = groups.iter().position(|g| **g == classes[c]).unwrap_or_else(|| {
            groups.push(&classes[c]);
            groups.len() - 1
        });
        out.columns.push(Column { kind: kind(&p.body), size: p.size, class });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ans(status: &str, ct: &str, body: &str) -> Item {
        Item { text: Some(format!("HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nDate: Wed, 30 Dec 2026 10:00:0{} GMT\r\n\r\n{body}", body.len() % 10)), ..Default::default() }
    }
    fn json(body: &str) -> Item {
        ans("200 OK", "application/json", body)
    }
    fn differ(c: &Compared) -> Vec<String> {
        c.rows.iter().filter(|r| !r.same && r.noise.is_none() && r.name != "Body size").map(|r| format!("{}={}", r.name, r.cells.iter().map(|c| if c.na { "n/a".into() } else { c.v.clone().unwrap_or("-".into()) }).collect::<Vec<_>>().join("|"))).collect()
    }

    #[test]
    fn json_fields_by_path() {
        let c = compare(&[
            json(r#"{"id":1,"user":{"name":"ann","role":"user"},"tags":["a","b"],"n":1}"#),
            json(r#"{"user":{"role":"admin","name":"ann"},"id":1,"tags":["a"],"n":"1"}"#),
            json(r#"{"id":1,"user":{"name":"ann","role":"user","secret":"x"},"tags":["a","b"],"n":1}"#),
        ]).unwrap();
        assert_eq!(differ(&c), ["user.role=user|admin|user", "user.secret=-|-|x", r#"tags=["a","b"]|["a"]|["a","b"]"#, r#"n=1|"1"|1"#]);
        let role = c.rows.iter().find(|r| r.name == "user.role").unwrap();
        assert_eq!(role.cells.iter().map(|c| c.c).collect::<Vec<_>>(), [0, 1, 0]);
        assert!(c.rows.iter().any(|r| r.same && r.name == "user.name" && r.cells.len() == 1));
        assert_eq!(c.columns.iter().map(|c| c.class).collect::<Vec<_>>(), [0, 1, 2]);
    }

    #[test]
    fn list_entries_by_id_not_place() {
        let c = compare(&[
            json(r#"{"items":[{"id":5,"price":10},{"id":6,"price":20}]}"#),
            json(r#"{"items":[{"id":4,"price":1},{"id":5,"price":10},{"id":6,"price":25}]}"#),
        ]).unwrap();
        assert_eq!(differ(&c), ["items (entries)=2|3", "items[id=6].price=20|25", r#"items[id=4]=-|{"id":4,"price":1}"#]);
        // no ID: by place
        let c = compare(&[json(r#"[{"a":1},{"a":2}]"#), json(r#"[{"a":1},{"a":3}]"#)]).unwrap();
        assert_eq!(differ(&c), ["[1].a=2|3"]);
        // the same ID twice is no ID
        let c = compare(&[json(r#"[{"id":1,"a":1},{"id":1,"a":2}]"#), json(r#"[{"id":1,"a":1},{"id":1,"a":3}]"#)]).unwrap();
        assert_eq!(differ(&c), ["[1].a=2|3"]);
    }

    #[test]
    fn another_kind_of_body_does_not_apply() {
        let c = compare(&[json(r#"{"a":1,"b":{"c":2}}"#), json(r#"{"a":2,"b":{"c":2}}"#), ans("403 Forbidden", "text/html", "<h1>No</h1>"), ans("204 No Content", "text/plain", "")]).unwrap();
        assert_eq!(differ(&c), ["Status=200 OK|200 OK|403 Forbidden|204 No Content", "Content-Type=application/json|application/json|text/html|text/plain", "Kind of body=JSON|JSON|HTML|Empty", "a=1|2|n/a|n/a"]);
        assert!(c.rows.iter().any(|r| r.name == "HTML body" && r.same));
        // one JSON answer among pages is shown as a whole
        let c = compare(&[json(r#"{"a":1}"#), ans("200 OK", "text/html", "<p>x</p>")]).unwrap();
        assert!(c.rows.iter().any(|r| r.name == "JSON body"));
    }

    #[test]
    fn pages_by_their_text() {
        let page = |user: &str, extra: &str, tok: &str| ans("200 OK", "text/html", &format!("<html><head><title>Shop</title></head><body><form><input type=\"hidden\" name=\"csrf\" value=\"{tok}\"></form><h1>Hello</h1><b>{user}</b>{extra}<p>Bye</p><script>\nvar a = 1;\nvar u = \"{user}\";\n</script></body></html>"));
        let c = compare(&[page("Ann", "", "t1"), page("Bob", "<a href=\"/admin\">Admin</a>", "t2"), page("Ann", "", "t3")]).unwrap();
        assert_eq!(differ(&c), ["<b> after “Hello”=Ann|Bob\n<a href=\"/admin\">\nAdmin|Ann", "<script> after “Bye”=var u = \"Ann\";|var u = \"Bob\";|var u = \"Ann\";"]);
        assert!(c.rows.iter().any(|r| r.name == "<input> csrf" && r.noise == Some("one-time token")));
        assert_eq!(c.columns.iter().map(|c| c.class).collect::<Vec<_>>(), [0, 1, 0]);
        let c = compare(&[ans("200 OK", "text/html", "<p>a</p>"), ans("200 OK", "text/html", "<div>a</div>")]).unwrap();
        assert_eq!(differ(&c).len(), 1, "{:?}", differ(&c));
    }

    #[test]
    fn headers_cookies_and_requests() {
        let r = |h: &str| Item { text: Some(format!("HTTP/1.1 200 OK\nServer: a\n{h}\n\n")), ms: Some(h.len() as u64), ..Default::default() };
        let c = compare(&[r("Set-Cookie: sid=1; HttpOnly\nX-A: 1\nX-A: 2"), r("set-cookie: sid=1\nx-a: 1, 2\nX-Request-Id: q")]).unwrap();
        assert_eq!(differ(&c), ["sid=1; HttpOnly|1"]);
        assert_eq!(c.rows.iter().filter(|r| r.noise.is_some()).map(|r| r.name.as_str()).collect::<Vec<_>>(), ["Response time", "X-Request-Id"]);
        let q = |t: &str| Item { text: Some(t.into()), request: true, ..Default::default() };
        let c = compare(&[
            q("POST /a?x=1&y=2 HTTP/1.1\nHost: h\nCookie: s=1; t=2\nContent-Type: application/x-www-form-urlencoded\n\nq=1&w=a%20b"),
            q("PUT /a?x=1&y=3 HTTP/1.1\nHost: h\nCookie: s=9; t=2\nContent-Type: application/x-www-form-urlencoded\n\nq=1&w=a+c"),
        ]).unwrap();
        assert_eq!(differ(&c), ["Method=POST|PUT", "y=2|3", "s=1|9", "w=a b|a c"]);
    }

    #[test]
    fn dates_are_expected_to_change_and_ids_are_not() {
        let c = compare(&[json(r#"{"created_at":"2026-12-30T10:00:00Z","exp":1798600000,"id":1798600001,"csrfToken":"a","phone":"1798600001"}"#), json(r#"{"created_at":"2026-12-30T10:00:07Z","exp":1798600009,"id":1798600002,"csrfToken":"b","phone":"1798600007"}"#)]).unwrap();
        assert_eq!(c.rows.iter().filter(|r| r.group == "body" && r.noise.is_some()).map(|r| r.name.as_str()).collect::<Vec<_>>(), ["created_at", "exp", "csrfToken"]);
        assert!(differ(&c).iter().any(|d| d.starts_with("id=")));
        // a date that only one of them has is a difference
        let c = compare(&[json(r#"{"a":1,"deleted_at":"2026-12-30T10:00:00Z"}"#), json(r#"{"a":1}"#)]).unwrap();
        assert_eq!(differ(&c), ["deleted_at=2026-12-30T10:00:00Z|-"]);
    }

    #[test]
    fn limits_and_odd_input() {
        assert!(compare(&[json("{}")]).is_err());
        assert!(compare(&(0..21).map(|_| json("{}")).collect::<Vec<_>>()).is_err());
        let long = "x".repeat(MAX_VALUE + 10);
        let c = compare(&[json(&format!(r#"{{"a":"{long}1"}}"#)), json(&format!(r#"{{"a":"{long}2"}}"#))]).unwrap();
        let a = c.rows.iter().find(|r| r.name == "a").unwrap();
        assert!(!a.same && a.cells[0].cut == Some(MAX_VALUE + 11));
        let c = compare(&[Item { text: Some(String::new()), ..Default::default() }, ans("200 OK", "image/png", "\0\u{1}abc")]).unwrap();
        assert_eq!(c.columns[1].kind, "Binary");
        // 20 big lists stay quick
        let big = |n: usize| json(&format!("[{}]", (0..3000).map(|i| format!(r#"{{"id":{i},"v":{},"w":{{"x":1}}}}"#, if i % 100 == n { 1 } else { 0 })).collect::<Vec<_>>().join(",")));
        let t = Instant::now();
        let c = compare(&(0..20).map(big).collect::<Vec<_>>()).unwrap();
        assert_eq!(c.differ, 600 + 0);
        assert!(t.elapsed() < Duration::from_secs(8), "{:?}", t.elapsed());
    }
}
