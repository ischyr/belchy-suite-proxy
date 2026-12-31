//! The client's own API file (OpenAPI 3, Swagger 2 or a Postman collection) and how it compares
//! with the traffic: documented but never called, called but not documented, and answers that
//! don't match the document. Nothing here sends a request.
//!
//! The document's address is only a hint. Clients hand over a file that says `api.example.com/v1`
//! while the test runs on `staging.example.com/backend/v1`, so the base address is looked for in
//! the traffic itself: the prefix under which the most documented paths are found wins.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::engine::{Engine, EntryState, Summary};
use crate::http::{self, Head, Target};

pub const KV: &str = "apidoc.file";
/// A project database can't hold more than 16 MB in one value.
const MAX_FILE: usize = 12 * 1024 * 1024;
/// Answers read per documented endpoint.
const MAX_SAMPLES: usize = 30;

// ---------------------------------------------------------------------------- the document

#[derive(Serialize, Clone, Debug, Default)]
pub struct Param {
    pub name: String,
    /// path · query · header · cookie
    #[serde(rename = "in")]
    pub loc: String,
    pub required: bool,
    pub schema: Value,
    pub example: Option<Value>,
    pub about: String,
    /// a saved or recorded request had it, with the example as its value
    #[serde(skip)]
    pub sent: bool,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct Body {
    pub mime: String,
    pub required: bool,
    pub schema: Value,
    pub example: Option<Value>,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct Reply {
    /// content type → schema (Null when the document gives none)
    pub content: Vec<(String, Value)>,
    pub about: String,
}

/// Where a login goes: ("header", "authorization"), ("cookie", "sid"), ("query", "api_key").
#[derive(Serialize, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Cred {
    pub loc: String,
    pub name: String,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct DocOp {
    /// "GET /orders/{id}"
    pub key: String,
    pub method: String,
    pub path: String,
    pub summary: String,
    pub params: Vec<Param>,
    pub body: Option<Body>,
    /// "200", "4XX", "default" → what comes back
    pub replies: BTreeMap<String, Reply>,
    /// Some(true) needs a login, Some(false) is public, None: the document doesn't say
    pub login: Option<bool>,
    pub creds: Vec<Cred>,
    pub deprecated: bool,
    /// its tag, or its folder in a collection
    pub group: String,
    pub about: String,
}

#[derive(Clone, Debug, Default)]
pub struct ApiDoc {
    pub format: String,
    pub title: String,
    pub version: String,
    /// "https://api.example.com/v1", or "/v1" when the document has no host
    pub servers: Vec<String>,
    pub ops: Vec<DocOp>,
    pub warnings: Vec<String>,
    /// for `$ref`
    pub root: Value,
    /// The document lists every answer. False for Postman, whose saved answers are only examples.
    pub strict: bool,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct DocInfo {
    pub name: String,
    pub source: String,
    pub format: String,
    pub title: String,
    pub version: String,
    pub servers: Vec<String>,
    pub endpoints: usize,
    pub login: usize,
    pub warnings: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Stored {
    pub name: String,
    /// where it came from: a URL or a file name
    pub source: String,
    pub text: String,
}

pub fn info(s: &Stored, d: &ApiDoc) -> DocInfo {
    DocInfo {
        name: s.name.clone(),
        source: s.source.clone(),
        format: d.format.clone(),
        title: d.title.clone(),
        version: d.version.clone(),
        servers: d.servers.clone(),
        endpoints: d.ops.len(),
        login: d.ops.iter().filter(|o| o.login == Some(true)).count(),
        warnings: d.warnings.clone(),
    }
}

/// Reads a file and keeps it with the project.
pub fn store(eng: &Engine, name: &str, source: &str, text: String) -> Result<DocInfo, String> {
    if text.len() > MAX_FILE {
        return Err(format!("This file is {} MB. The largest API file Belchy can keep with a project is {} MB.", text.len() / 1024 / 1024, MAX_FILE / 1024 / 1024));
    }
    let s = Stored { name: name.into(), source: source.into(), text };
    let d = parse(&s.text, &s.source)?;
    let i = info(&s, &d);
    let raw = serde_json::to_string(&s).map_err(|e| e.to_string())?;
    let mut l = files(eng);
    // the file opened before there was a list
    if l.is_empty() {
        if let Some((s, d)) = current(eng) {
            let f = Filed::of(&s, &info(&s, &d));
            eng.kv_set(file_key(&f.id), eng.kv_get(KV).unwrap_or_default());
            l.push(f);
        }
    }
    let f = Filed::of(&s, &i);
    eng.kv_set(file_key(&f.id), raw.clone());
    l.retain(|x| x.id != f.id);
    l.push(f);
    eng.kv_set(KV_FILES.into(), serde_json::to_string(&l).map_err(|e| e.to_string())?);
    eng.kv_set(KV.into(), raw);
    Ok(i)
}

const KV_FILES: &str = "apidoc.files";

fn file_key(id: &str) -> String {
    format!("apidoc.file.{id}")
}

/// One of the API files of a project; the one in use is the same text under `KV`.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Filed {
    pub id: String,
    pub name: String,
    pub title: String,
    pub endpoints: usize,
    pub current: bool,
}

impl Filed {
    fn of(s: &Stored, i: &DocInfo) -> Filed {
        use sha2::Digest;
        let h = sha2::Sha256::digest(format!("{}\n{}\n{}", s.source, i.title, i.servers.join(" ")).as_bytes());
        Filed { id: h.iter().take(6).map(|b| format!("{b:02x}")).collect(), name: s.name.clone(), title: if i.title.is_empty() { s.name.clone() } else { i.title.clone() }, endpoints: i.endpoints, current: false }
    }
}

pub fn files(eng: &Engine) -> Vec<Filed> {
    let now = eng.kv_get(KV).unwrap_or_default();
    let mut l: Vec<Filed> = eng.kv_get(KV_FILES).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    for f in &mut l {
        f.current = now.len() > 2 && eng.kv_get(&file_key(&f.id)).as_deref() == Some(now.as_str());
    }
    l
}

/// Where the login typed for the file in use is kept. Each file has its own, so the login of one API
/// never goes to the server of another.
pub fn login_key(eng: &Engine) -> String {
    let id = files(eng).into_iter().find(|f| f.current).map(|f| f.id).unwrap_or_default();
    format!("apidoc.login.{id}")
}

pub fn use_file(eng: &Engine, id: &str) -> Result<DocInfo, String> {
    let raw = eng.kv_get(&file_key(id)).filter(|s| s.len() > 2).ok_or("This file is no longer in the project")?;
    eng.kv_set(KV.into(), raw);
    current(eng).map(|(s, d)| info(&s, &d)).ok_or_else(|| "This file can't be read any more".into())
}

/// Takes the file in use out of the project; the one opened before it is used again.
pub fn remove(eng: &Engine) {
    let mut l = files(eng);
    if let Some(i) = l.iter().position(|f| f.current) {
        eng.kv_set(file_key(&l[i].id), String::new());
        l.remove(i);
    }
    eng.kv_set(KV_FILES.into(), serde_json::to_string(&l).unwrap_or_default());
    let next = l.last().and_then(|f| eng.kv_get(&file_key(&f.id))).unwrap_or_default();
    eng.kv_set(KV.into(), next);
}

/// The document as JSON, whatever it is written in.
pub fn to_json(text: &str) -> Option<Value> {
    let t = text.trim_start_matches('\u{feff}').trim();
    if t.starts_with('<') {
        return None;
    }
    if t.starts_with('{') || t.starts_with('[') { serde_json::from_str(t).ok() } else { serde_yaml::from_str(t).ok().map(yaml_to_json) }
}

/// The project's document, parsed once.
pub fn current(eng: &Engine) -> Option<(Stored, Arc<ApiDoc>)> {
    type Cache = Mutex<Option<(String, Stored, Arc<ApiDoc>)>>;
    static CACHE: OnceLock<Cache> = OnceLock::new();
    let raw = eng.kv_get(KV).filter(|s| s.len() > 2)?;
    let c = CACHE.get_or_init(Default::default);
    if let Some((k, s, d)) = c.lock().ok()?.as_ref() {
        if *k == raw {
            return Some((s.clone(), d.clone()));
        }
    }
    let s: Stored = serde_json::from_str(&raw).ok()?;
    let d = Arc::new(parse(&s.text, &s.source).ok()?);
    *c.lock().ok()? = Some((raw, s.clone(), d.clone()));
    Some((s, d))
}

// ---------------------------------------------------------------------------- reading files

/// YAML with keys that aren't text (`200:` under responses) as JSON.
fn yaml_to_json(y: serde_yaml::Value) -> Value {
    use serde_yaml::Value as Y;
    match y {
        Y::Null => Value::Null,
        Y::Bool(b) => json!(b),
        Y::Number(n) => n.as_i64().map(|v| json!(v)).or_else(|| n.as_u64().map(|v| json!(v))).or_else(|| n.as_f64().map(|v| json!(v))).unwrap_or(Value::Null),
        Y::String(s) => json!(s),
        Y::Sequence(a) => Value::Array(a.into_iter().map(yaml_to_json).collect()),
        Y::Mapping(m) => Value::Object(
            m.into_iter()
                .filter_map(|(k, v)| {
                    let k = match k {
                        Y::String(s) => s,
                        Y::Number(n) => n.to_string(),
                        Y::Bool(b) => b.to_string(),
                        _ => return None,
                    };
                    Some((k, yaml_to_json(v)))
                })
                .collect(),
        ),
        Y::Tagged(t) => yaml_to_json(t.value),
    }
}

pub fn parse(text: &str, source: &str) -> Result<ApiDoc, String> {
    let t = text.trim_start_matches('\u{feff}').trim();
    if t.is_empty() {
        return Err("The file is empty".into());
    }
    if t.starts_with('<') {
        return Err("This is an HTML or XML page, not an API file. For a WSDL use the SOAP page; for a documentation page, look for its openapi.json or swagger.json.".into());
    }
    let root: Value = if t.starts_with('{') || t.starts_with('[') {
        serde_json::from_str(t).map_err(|e| format!("This file is not valid JSON: {e}"))?
    } else {
        yaml_to_json(serde_yaml::from_str(t).map_err(|e| format!("This file is neither JSON nor valid YAML: {e}"))?)
    };
    if let Some(v) = root.get("openapi").and_then(|v| v.as_str().map(str::to_string).or_else(|| v.as_f64().map(|f| f.to_string()))) {
        return openapi(root, &v, source);
    }
    if root.get("swagger").is_some() {
        return swagger(root, source);
    }
    // the Postman API wraps the collection once more
    if let Some(c) = crate::apiimport::insomnia(&root) {
        return postman(c).map(|d| ApiDoc { format: "Insomnia export".into(), ..d });
    }
    if root.get("log").and_then(|l| l.get("entries")).is_some() {
        let (c, others) = crate::apiimport::har(&root).ok_or("This recording (HAR) has no API calls in it, only pages, pictures and scripts")?;
        let mut d = postman(c)?;
        d.format = "HAR recording".into();
        if !others.is_empty() {
            d.warnings.push(format!("Only the calls to {} were taken. Also in the recording: {}", d.servers[0], others.iter().take(5).cloned().collect::<Vec<_>>().join(", ")));
        }
        return Ok(d);
    }
    if root.get("__schema").or_else(|| root.get("data").and_then(|d| d.get("__schema"))).is_some() {
        return Err("This is a GraphQL schema. GraphQL has one address and no endpoint list: use GraphQL Raider on the Extensions page.".into());
    }
    let coll = if root.get("collection").and_then(|c| c.get("item")).is_some() { root["collection"].clone() } else { root };
    if coll.get("item").is_some_and(Value::is_array) && coll.get("info").is_some() {
        return postman(coll);
    }
    if coll.get("values").is_some_and(Value::is_array) && coll.get("name").is_some() {
        return Err("This is a Postman environment (variables only). Choose the collection file.".into());
    }
    Err("Not an API file Belchy knows. It reads OpenAPI 3, Swagger 2, Postman and Insomnia collections and HAR recordings (JSON or YAML).".into())
}

/// Follows `$ref` inside the document.
pub fn deref<'a>(root: &'a Value, v: &'a Value) -> &'a Value {
    let mut cur = v;
    for _ in 0..20 {
        let Some(r) = cur.get("$ref").and_then(Value::as_str) else { return cur };
        let Some(ptr) = r.strip_prefix('#') else { return &Value::Null };
        match root.pointer(&crate::params::pct_decode(ptr)) {
            Some(n) => cur = n,
            None => return &Value::Null,
        }
    }
    &Value::Null
}

fn str_of(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or("").to_string()
}

const METHODS: &[&str] = &["get", "post", "put", "patch", "delete", "head", "options"];

/// Document address → absolute when the file itself came from a URL.
fn absolute(url: &str, source: &str) -> String {
    let url = url.trim().trim_end_matches('/');
    if url.contains("://") {
        return url.to_string();
    }
    if let Some(rest) = url.strip_prefix("//") {
        return format!("https://{rest}");
    }
    let path = if url.is_empty() || url.starts_with('/') { url.to_string() } else { format!("/{url}") };
    match http::parse_absolute(source) {
        Some((t, _)) => format!("{}{path}", t.origin()),
        None => path,
    }
}

fn example_of(v: &Value, root: &Value) -> Option<Value> {
    v.get("example").cloned().or_else(|| {
        let ex = v.get("examples")?;
        let first = ex.as_array().and_then(|a| a.first()).or_else(|| ex.as_object().and_then(|o| o.values().next()))?;
        let first = deref(root, first);
        Some(first.get("value").cloned().unwrap_or_else(|| first.clone()))
    })
}

/// The content type to send: JSON first.
fn best_mime(content: &Map<String, Value>) -> Option<(&String, &Value)> {
    content.iter().find(|(m, _)| m.contains("json")).or_else(|| content.iter().find(|(m, _)| m.contains("urlencoded"))).or_else(|| content.iter().next())
}

fn creds_of(root: &Value, schemes: &Value, reqs: &[Value]) -> Vec<Cred> {
    let mut out: Vec<Cred> = Vec::new();
    for r in reqs {
        for name in r.as_object().into_iter().flat_map(|o| o.keys()) {
            let Some(s) = schemes.get(name).map(|s| deref(root, s)) else { continue };
            let c = match s.get("type").and_then(Value::as_str) {
                Some("apiKey") => Cred { loc: str_of(s, "in"), name: str_of(s, "name").to_ascii_lowercase() },
                Some("mutualTLS") => Cred { loc: "certificate".into(), name: "client certificate".into() },
                _ => Cred { loc: "header".into(), name: "authorization".into() },
            };
            if !out.contains(&c) {
                out.push(c);
            }
        }
    }
    out
}

/// Does this operation need a login? `security: []` means no; an empty choice `{}` means optional.
fn login_of(op: &Value, root: &Value) -> (Option<bool>, Vec<Value>) {
    let Some(list) = op.get("security").or_else(|| root.get("security")).and_then(Value::as_array) else { return (None, Vec::new()) };
    if list.is_empty() {
        return (Some(false), Vec::new());
    }
    if list.iter().any(|r| r.as_object().is_some_and(|o| o.is_empty())) {
        return (None, list.clone());
    }
    (Some(true), list.clone())
}

fn param_list<'a>(root: &'a Value, item: &'a Value, op: &'a Value) -> Vec<&'a Value> {
    let mut out: Vec<&Value> = Vec::new();
    for src in [op, item] {
        for p in src.get("parameters").and_then(Value::as_array).into_iter().flatten() {
            let p = deref(root, p);
            // the operation's own parameter replaces the one shared by the path
            if !out.iter().any(|o| o.get("name") == p.get("name") && o.get("in") == p.get("in")) {
                out.push(p);
            }
        }
    }
    out
}

fn external_refs(v: &Value, n: &mut usize) {
    match v {
        Value::Object(o) => {
            if o.get("$ref").and_then(Value::as_str).is_some_and(|r| !r.starts_with('#')) {
                *n += 1;
            }
            o.values().for_each(|x| external_refs(x, n));
        }
        Value::Array(a) => a.iter().for_each(|x| external_refs(x, n)),
        _ => {}
    }
}

fn finish(mut d: ApiDoc) -> Result<ApiDoc, String> {
    if d.ops.is_empty() {
        return Err("The file has no endpoints in it".into());
    }
    let mut n = 0;
    external_refs(&d.root, &mut n);
    if n > 0 {
        d.warnings.push(format!("{n} part{} of this document {} in other files, which were not loaded. Ask for one bundled file to compare those too.", if n == 1 { "" } else { "s" }, if n == 1 { "is" } else { "are" }));
    }
    d.servers.dedup();
    Ok(d)
}

/// One OpenAPI 3 operation (also used for the document Belchy builds from traffic).
pub fn openapi_op(root: &Value, path: &str, method: &str, item: &Value, op: &Value) -> DocOp {
    let schemes = root.pointer("/components/securitySchemes").unwrap_or(&Value::Null);
    let (login, reqs) = login_of(op, root);
    let params = param_list(root, item, op)
        .into_iter()
        .map(|p| {
            let schema = p.get("schema").cloned().or_else(|| p.get("content").and_then(Value::as_object).and_then(best_mime).and_then(|(_, c)| c.get("schema").cloned())).unwrap_or(Value::Null);
            Param { name: str_of(p, "name"), loc: str_of(p, "in"), required: p.get("required").and_then(Value::as_bool).unwrap_or(false) || p.get("in").and_then(Value::as_str) == Some("path"), schema, example: example_of(p, root), about: str_of(p, "description"), sent: false }
        })
        .filter(|p| !p.name.is_empty())
        .collect();
    let body = op.get("requestBody").map(|b| deref(root, b)).and_then(|b| {
        let (mime, c) = best_mime(b.get("content")?.as_object()?)?;
        Some(Body { mime: mime.clone(), required: b.get("required").and_then(Value::as_bool).unwrap_or(false), schema: c.get("schema").cloned().unwrap_or(Value::Null), example: example_of(c, root) })
    });
    let replies = op
        .get("responses")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .map(|(code, r)| {
            let r = deref(root, r);
            let content = r.get("content").and_then(Value::as_object).into_iter().flatten().map(|(m, c)| (m.to_ascii_lowercase(), c.get("schema").cloned().unwrap_or(Value::Null))).collect();
            (code.to_ascii_uppercase().replace("DEFAULT", "default"), Reply { content, about: str_of(r, "description") })
        })
        .collect();
    let m = method.to_ascii_uppercase();
    let mut summary = str_of(op, "summary");
    if summary.is_empty() {
        summary = str_of(op, "operationId");
    }
    DocOp { key: format!("{m} {path}"), method: m, path: path.to_string(), summary, params, body, replies, login, creds: creds_of(root, schemes, &reqs), deprecated: op.get("deprecated").and_then(Value::as_bool).unwrap_or(false), group: tag_of(op), about: str_of(op, "description") }
}

fn tag_of(op: &Value) -> String {
    op.get("tags").and_then(Value::as_array).and_then(|t| t.first()).and_then(Value::as_str).unwrap_or("").to_string()
}

fn openapi(root: Value, version: &str, source: &str) -> Result<ApiDoc, String> {
    let mut d = ApiDoc { format: format!("OpenAPI {version}"), title: str_of(&root["info"], "title"), version: str_of(&root["info"], "version"), strict: true, ..Default::default() };
    let server_url = |s: &Value| {
        let mut u = str_of(s, "url");
        for (k, v) in s.get("variables").and_then(Value::as_object).into_iter().flatten() {
            u = u.replace(&format!("{{{k}}}"), v.get("default").and_then(Value::as_str).unwrap_or(""));
        }
        absolute(&u, source)
    };
    d.servers = root.get("servers").and_then(Value::as_array).into_iter().flatten().map(server_url).collect();
    for (path, item) in root.get("paths").and_then(Value::as_object).into_iter().flatten() {
        let item = deref(&root, item);
        // Belchy's own export marks a second server's copy of a path with "#"
        let path = path.trim_end_matches('#');
        for m in METHODS {
            if let Some(op) = item.get(*m) {
                d.ops.push(openapi_op(&root, path, m, item, op));
            }
        }
        for s in item.get("servers").and_then(Value::as_array).into_iter().flatten() {
            let u = server_url(s);
            if !d.servers.contains(&u) {
                d.servers.push(u);
            }
        }
    }
    if d.servers.is_empty() {
        d.servers.push(absolute("", source));
    }
    let mut seen = HashSet::new();
    d.ops.retain(|o| seen.insert(o.key.clone()));
    d.root = root;
    finish(d)
}

fn swagger(root: Value, source: &str) -> Result<ApiDoc, String> {
    let mut d = ApiDoc { format: "Swagger 2.0".into(), title: str_of(&root["info"], "title"), version: str_of(&root["info"], "version"), strict: true, ..Default::default() };
    let base = str_of(&root, "basePath");
    let host = str_of(&root, "host");
    let schemes: Vec<&str> = root.get("schemes").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).filter(|s| s.starts_with("http")).collect();
    if host.is_empty() {
        d.servers.push(absolute(&base, source));
    } else {
        for s in if schemes.is_empty() { vec!["https"] } else { schemes } {
            d.servers.push(format!("{s}://{host}{}", base.trim_end_matches('/')));
        }
    }
    let list = |v: Option<&Value>, or: Option<&Value>| -> Vec<String> { v.or(or).and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(|s| s.to_ascii_lowercase()).collect() };
    let defs = root.get("securityDefinitions").cloned().unwrap_or(Value::Null);
    for (path, item) in root.get("paths").and_then(Value::as_object).into_iter().flatten() {
        let item = deref(&root, item);
        for m in METHODS {
            let Some(op) = item.get(*m) else { continue };
            let (login, reqs) = login_of(op, &root);
            let consumes = list(op.get("consumes"), root.get("consumes"));
            let produces = list(op.get("produces"), root.get("produces"));
            let mut o = DocOp { key: format!("{} {path}", m.to_ascii_uppercase()), method: m.to_ascii_uppercase(), path: path.clone(), summary: str_of(op, "summary"), login, creds: creds_of(&root, &defs, &reqs), deprecated: op.get("deprecated").and_then(Value::as_bool).unwrap_or(false), ..Default::default() };
            if o.summary.is_empty() {
                o.summary = str_of(op, "operationId");
            }
            o.group = tag_of(op);
            o.about = str_of(op, "description");
            let mut form = Map::new();
            let mut form_req = Vec::new();
            let mut file = false;
            for p in param_list(&root, item, op) {
                let name = str_of(p, "name");
                let required = p.get("required").and_then(Value::as_bool).unwrap_or(false);
                match p.get("in").and_then(Value::as_str) {
                    Some("body") => {
                        let mime = consumes.iter().find(|c| c.contains("json")).or(consumes.first()).cloned().unwrap_or_else(|| "application/json".into());
                        o.body = Some(Body { mime, required, schema: p.get("schema").cloned().unwrap_or(Value::Null), example: p.get("x-example").cloned() });
                    }
                    Some("formData") => {
                        file |= p.get("type").and_then(Value::as_str) == Some("file");
                        if required {
                            form_req.push(json!(name));
                        }
                        form.insert(name, p.clone());
                    }
                    Some(loc) => o.params.push(Param { name, loc: loc.into(), required: required || loc == "path", schema: p.clone(), example: p.get("x-example").cloned(), about: str_of(p, "description"), sent: false }),
                    None => {}
                }
            }
            if !form.is_empty() {
                let mime = if file || consumes.iter().any(|c| c.starts_with("multipart/")) { "multipart/form-data" } else { "application/x-www-form-urlencoded" };
                o.body = Some(Body { mime: mime.into(), required: !form_req.is_empty(), schema: json!({ "type": "object", "properties": form, "required": form_req }), example: None });
            }
            for (code, r) in op.get("responses").and_then(Value::as_object).into_iter().flatten() {
                let r = deref(&root, r);
                let content = match r.get("schema") {
                    Some(s) => if produces.is_empty() { vec!["application/json".to_string()] } else { produces.clone() }.into_iter().map(|m| (m, s.clone())).collect(),
                    None => Vec::new(),
                };
                o.replies.insert(code.to_ascii_uppercase().replace("DEFAULT", "default"), Reply { content, about: str_of(r, "description") });
            }
            d.ops.push(o);
        }
    }
    d.root = root;
    finish(d)
}

// ---- Postman

fn pm_fill(s: &str, vars: &HashMap<String, String>) -> String {
    let mut out = s.to_string();
    for _ in 0..3 {
        if !out.contains("{{") {
            break;
        }
        for (k, v) in vars {
            out = out.replace(&format!("{{{{{k}}}}}"), v);
        }
    }
    out
}

/// "text or list of parts" as Postman writes hosts and paths.
fn pm_parts(v: Option<&Value>, sep: &str) -> Vec<String> {
    match v {
        Some(Value::Array(a)) => a.iter().map(|p| p.as_str().map(str::to_string).unwrap_or_else(|| str_of(p, "value"))).collect(),
        Some(Value::String(s)) => s.split(sep).filter(|p| !p.is_empty()).map(str::to_string).collect(),
        _ => Vec::new(),
    }
}

fn pm_auth(a: Option<&Value>, inherited: &(Option<bool>, Vec<Cred>)) -> (Option<bool>, Vec<Cred>) {
    let Some(a) = a.filter(|a| !a.is_null()) else { return inherited.clone() };
    let get = |k: &str| -> String {
        let l = a.get("apikey");
        l.and_then(Value::as_array).into_iter().flatten().find(|x| x.get("key").and_then(Value::as_str) == Some(k)).map(|x| str_of(x, "value")).or_else(|| l.map(|l| str_of(l, k))).unwrap_or_default()
    };
    match a.get("type").and_then(Value::as_str) {
        Some("noauth") => (Some(false), Vec::new()),
        Some("apikey") => (Some(true), vec![Cred { loc: if get("in") == "query" { "query".into() } else { "header".into() }, name: get("key").to_ascii_lowercase() }]),
        Some(_) => (Some(true), vec![Cred { loc: "header".into(), name: "authorization".into() }]),
        None => inherited.clone(),
    }
}

fn postman(root: Value) -> Result<ApiDoc, String> {
    let mut d = ApiDoc { format: "Postman collection".into(), title: str_of(&root["info"], "name"), strict: false, ..Default::default() };
    let vars: HashMap<String, String> = root
        .get("variable")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| {
            let val = v.get("value")?;
            Some((v.get("key").or_else(|| v.get("id"))?.as_str()?.to_string(), val.as_str().map(str::to_string).unwrap_or_else(|| val.to_string())))
        })
        .filter(|(_, v)| !v.is_empty())
        .collect();
    let mut unknown_host: BTreeSet<String> = BTreeSet::new();
    #[allow(clippy::type_complexity)]
    fn walk(items: &[Value], auth: &(Option<bool>, Vec<Cred>), folder: &str, f: &mut dyn FnMut(&Value, &(Option<bool>, Vec<Cred>), &str), depth: usize) {
        for it in items {
            let a = pm_auth(it.get("auth"), auth);
            if let Some(sub) = it.get("item").and_then(Value::as_array) {
                if depth < 20 {
                    walk(sub, &a, it.get("name").and_then(Value::as_str).unwrap_or(folder), f, depth + 1);
                }
            } else if it.get("request").is_some() {
                f(it, &a, folder);
            }
        }
    }
    let top = pm_auth(root.get("auth"), &(None, Vec::new()));
    let items = root["item"].as_array().cloned().unwrap_or_default();
    let mut ops: Vec<DocOp> = Vec::new();
    let mut servers: Vec<String> = Vec::new();
    walk(
        &items,
        &top,
        "",
        &mut |it, auth, folder| {
            let r = &it["request"];
            let (login, creds) = pm_auth(r.get("auth"), auth);
            let method = r.get("method").and_then(Value::as_str).unwrap_or("GET").to_ascii_uppercase();
            let url = if r.is_string() { r } else { &r["url"] };
            // the raw text is always there; the split-up form only adds what the variables stand for
            let raw = pm_fill(url.as_str().unwrap_or(url.get("raw").and_then(Value::as_str).unwrap_or("")), &vars);
            let raw = if raw.is_empty() { format!("{}/{}", pm_parts(url.get("host"), ".").join("."), pm_parts(url.get("path"), "/").join("/")) } else { raw };
            let (addr, q) = raw.split_once('?').map(|(a, q)| (a.to_string(), q.to_string())).unwrap_or((raw.clone(), String::new()));
            let q = q.split('#').next().unwrap_or("").to_string();
            let no_scheme = addr.split_once("://").map(|(_, r)| r).unwrap_or(&addr);
            let (host, path) = no_scheme.split_once('/').map(|(h, p)| (h.to_string(), format!("/{p}"))).unwrap_or((no_scheme.to_string(), "/".into()));
            if host.contains("{{") {
                unknown_host.insert(host.clone());
            } else if !host.is_empty() {
                let scheme = if addr.starts_with("http://") { "http" } else { "https" };
                let s = format!("{scheme}://{host}");
                if !servers.contains(&s) {
                    servers.push(s);
                }
            }
            // `:id` and `{{id}}` are path variables; numbers and UUIDs are examples of one
            let named: Vec<String> = path
                .split('/')
                .map(|s| match (s.strip_prefix(':'), s.strip_prefix("{{").and_then(|x| x.strip_suffix("}}"))) {
                    (Some(n), _) if !n.is_empty() => format!("{{{n}}}"),
                    (_, Some(n)) => format!("{{{}}}", n.trim_start_matches('$')),
                    _ => s.replace("{{", "{").replace("}}", "}"),
                })
                .collect();
            let (path, found) = crate::apispec::template(&named.join("/"));
            let mut o = DocOp { method: method.clone(), summary: str_of(it, "name"), login, creds, group: folder.into(), about: r.get("description").and_then(|d| d.as_str().or_else(|| d.get("content").and_then(Value::as_str))).unwrap_or("").into(), ..Default::default() };
            let given: HashMap<String, String> = url.get("variable").and_then(Value::as_array).into_iter().flatten().map(|v| (str_of(v, "key"), pm_fill(&str_of(v, "value"), &vars))).collect();
            for seg in path.split('/') {
                if let Some(n) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                    let ex = found.iter().find(|(f, _, _)| f == n).map(|f| f.2.clone()).or_else(|| given.get(n).cloned()).or_else(|| vars.get(n).cloned()).filter(|v| !v.is_empty() && !v.contains("{{"));
                    o.params.push(Param { name: n.into(), loc: "path".into(), required: true, schema: json!({ "type": "string" }), example: ex.map(Value::String), ..Default::default() });
                }
            }
            for p in q.split('&').filter(|p| !p.is_empty()) {
                let (k, v) = p.split_once('=').unwrap_or((p, ""));
                o.params.push(Param { name: crate::params::pct_decode(k), loc: "query".into(), required: false, schema: json!({ "type": "string" }), sent: !v.is_empty() && !v.contains("{{"), example: Some(json!(crate::params::pct_decode(v))).filter(|v| v != "" && !v.as_str().unwrap_or("").contains("{{")), ..Default::default() });
            }
            // a parameter that is switched off in the collection is still documented
            for p in url.get("query").and_then(Value::as_array).into_iter().flatten() {
                let k = str_of(p, "key");
                if !k.is_empty() && !o.params.iter().any(|x| x.loc == "query" && x.name == k) {
                    o.params.push(Param { name: k, loc: "query".into(), schema: json!({ "type": "string" }), ..Default::default() });
                }
            }
            let headers: Vec<(String, String)> = r.get("header").and_then(Value::as_array).into_iter().flatten().filter(|h| h.get("disabled") != Some(&json!(true))).map(|h| (str_of(h, "key"), pm_fill(&str_of(h, "value"), &vars))).collect();
            for (k, v) in &headers {
                let l = k.to_ascii_lowercase();
                if l == "authorization" || l == "x-api-key" {
                    o.login = Some(true);
                    o.creds.push(Cred { loc: "header".into(), name: l });
                } else if !matches!(l.as_str(), "content-type" | "accept" | "host" | "content-length" | "connection" | "accept-encoding" | "cookie" | "") {
                    let known = !v.trim().is_empty() && !v.contains("{{") && !v.contains(['\r', '\n']);
                    o.params.push(Param { name: k.clone(), loc: "header".into(), schema: json!({ "type": "string" }), sent: known, example: known.then(|| json!(v)), ..Default::default() });
                }
            }
            let b = &r["body"];
            o.body = match b.get("mode").and_then(Value::as_str) {
                Some("raw") => {
                    let t = pm_fill(&str_of(b, "raw"), &vars);
                    let ct = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-type")).map(|(_, v)| v.clone());
                    match pm_json(&t) {
                        Some(v) => Some(Body { mime: ct.unwrap_or_else(|| "application/json".into()), required: true, schema: open_schema(crate::apispec::infer(&v)), example: Some(v) }),
                        None if t.trim().is_empty() => None,
                        None => Some(Body { mime: ct.unwrap_or_else(|| "text/plain".into()), required: true, schema: Value::Null, example: Some(json!(t)) }),
                    }
                }
                Some(m @ ("urlencoded" | "formdata")) => {
                    let mut props = Map::new();
                    let mut ex = Map::new();
                    for f in b.get(m).and_then(Value::as_array).into_iter().flatten() {
                        let k = str_of(f, "key");
                        let v = pm_fill(&str_of(f, "value"), &vars);
                        props.insert(k.clone(), json!({ "type": "string", "format": if f.get("type") == Some(&json!("file")) { "binary" } else { "" } }));
                        if f.get("disabled") != Some(&json!(true)) && f.get("type") != Some(&json!("file")) {
                            ex.insert(k, json!(v));
                        }
                    }
                    Some(Body { mime: if m == "urlencoded" { "application/x-www-form-urlencoded".into() } else { "multipart/form-data".into() }, required: true, schema: json!({ "type": "object", "properties": props }), example: Some(Value::Object(ex)) })
                }
                Some("graphql") => {
                    let g = &b["graphql"];
                    let v = json!({ "query": str_of(g, "query"), "variables": g.get("variables").and_then(Value::as_str).and_then(|s| serde_json::from_str::<Value>(s).ok()).unwrap_or(json!({})) });
                    Some(Body { mime: "application/json".into(), required: true, schema: open_schema(crate::apispec::infer(&v)), example: Some(v) })
                }
                _ => None,
            };
            for s in it.get("response").and_then(Value::as_array).into_iter().flatten() {
                let Some(code) = s.get("code").and_then(Value::as_u64) else { continue };
                let rep = o.replies.entry(code.to_string()).or_default();
                if let Some(v) = s.get("body").and_then(Value::as_str).and_then(|b| serde_json::from_str::<Value>(b).ok()) {
                    if rep.content.is_empty() {
                        rep.content.push(("application/json".into(), crate::apispec::infer(&v)));
                    }
                }
            }
            o.key = format!("{method} {path}");
            o.path = path;
            // the same request saved several times: keep the first, learn from the others
            match ops.iter_mut().find(|x| x.key == o.key) {
                Some(had) => {
                    for (c, r) in o.replies {
                        had.replies.entry(c).or_insert(r);
                    }
                    for p in o.params {
                        if !had.params.iter().any(|x| x.name == p.name && x.loc == p.loc) {
                            had.params.push(p);
                        }
                    }
                }
                None => ops.push(o),
            }
        },
        0,
    );
    d.ops = ops;
    d.servers = servers;
    if !unknown_host.is_empty() {
        let l: Vec<&str> = unknown_host.iter().map(String::as_str).take(3).collect();
        d.warnings.push(format!("The address {} is a Postman variable that is not in this file. Belchy looks for it in your traffic; if it guesses wrong, type the API address.", l.join(", ")));
    }
    if d.servers.is_empty() {
        d.servers.push(String::new());
    }
    d.root = root;
    finish(d)
}

/// A Postman body, where `{{amount}}` may stand without quotes.
fn pm_json(t: &str) -> Option<Value> {
    if let Ok(v) = serde_json::from_str::<Value>(t) {
        return (v.is_object() || v.is_array()).then_some(v);
    }
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"([:\[,]\s*)\{\{[^{}]*\}\}").unwrap());
    serde_json::from_str::<Value>(&re.replace_all(t, "${1}1")).ok().filter(|v| v.is_object() || v.is_array())
}

/// An example shows which fields exist, not which are needed.
fn open_schema(mut s: Value) -> Value {
    if let Some(o) = s.as_object_mut() {
        o.remove("required");
    }
    s
}

// ---------------------------------------------------------------------------- matching paths

pub struct Matcher {
    /// (operation, method, pattern), the most literal first
    list: Vec<(usize, String, Regex)>,
}

impl Matcher {
    pub fn new(ops: &[DocOp]) -> Matcher {
        let mut l: Vec<(usize, String, Regex, usize)> = ops
            .iter()
            .enumerate()
            .filter_map(|(i, o)| {
                let mut re = String::from("^");
                let mut lit = 0;
                let mut rest = o.path.trim_end_matches('/');
                while let Some(a) = rest.find('{') {
                    let Some(b) = rest[a..].find('}') else { break };
                    re.push_str(&regex::escape(&rest[..a]));
                    lit += a;
                    re.push_str("([^/]+)");
                    rest = &rest[a + b + 1..];
                }
                re.push_str(&regex::escape(rest));
                lit += rest.len();
                re.push_str("/?$");
                Some((i, o.method.clone(), Regex::new(&re).ok()?, lit))
            })
            .collect();
        l.sort_by(|a, b| b.3.cmp(&a.3));
        Matcher { list: l.into_iter().map(|(i, m, r, _)| (i, m, r)).collect() }
    }

    pub fn find(&self, method: &str, path: &str) -> Option<usize> {
        self.list.iter().find(|(_, m, r)| m.eq_ignore_ascii_case(method) && r.is_match(path)).map(|x| x.0)
    }

    /// Operations on this path, whatever the method.
    pub fn any(&self, path: &str) -> Vec<usize> {
        self.list.iter().filter(|(_, _, r)| r.is_match(path)).map(|x| x.0).collect()
    }

    /// The values of `{…}` in the path, in order.
    pub fn values(&self, op: usize, path: &str) -> Vec<String> {
        self.list.iter().find(|x| x.0 == op).and_then(|(_, _, r)| r.captures(path)).map(|c| c.iter().skip(1).flatten().map(|m| m.as_str().to_string()).collect()).unwrap_or_default()
    }
}

/// Where the API really is: origin + the prefix in front of the documented paths.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Base {
    pub origin: String,
    pub path: String,
}

impl Base {
    pub fn parse(s: &str) -> Option<Base> {
        let s = s.trim().trim_end_matches('/');
        if s.is_empty() {
            return None;
        }
        let s = if s.contains("://") { s.to_string() } else { format!("https://{s}") };
        let (t, p) = http::parse_absolute(&s)?;
        (!t.host.is_empty()).then(|| Base { origin: t.origin(), path: p.split('?').next().unwrap_or("").trim_end_matches('/').to_string() })
    }

    pub fn target(&self) -> Option<Target> {
        http::parse_absolute(&self.origin).map(|(t, _)| t)
    }

    /// The path inside the API, or None when it lies outside.
    pub fn strip<'a>(&self, path: &'a str) -> Option<&'a str> {
        let r = path.strip_prefix(self.path.as_str())?;
        if r.is_empty() {
            return Some("/");
        }
        r.starts_with('/').then_some(r)
    }
}

/// A path is only evidence when some part of it is written out in the document.
fn telling(o: &DocOp) -> bool {
    o.path.split('/').any(|s| s.len() > 1 && !s.starts_with('{'))
}

/// Finds the API in the traffic. `seen`: origin → its (method, path) pairs.
pub fn find_bases(doc: &ApiDoc, m: &Matcher, user: &str, seen: &BTreeMap<String, BTreeSet<(String, String)>>) -> Vec<Base> {
    if let Some(b) = Base::parse(user) {
        return vec![b];
    }
    let given: Vec<(String, String)> = doc
        .servers
        .iter()
        .map(|s| match Base::parse(s).filter(|_| s.contains("://")) {
            Some(b) => (b.origin, b.path),
            None => (String::new(), s.trim_end_matches('/').to_string()),
        })
        .collect();
    let mut found: Vec<(Base, usize, bool)> = Vec::new();
    for (origin, paths) in seen {
        let documented = given.iter().any(|(o, _)| o == origin);
        let mut prefixes: Vec<String> = given.iter().filter(|(o, _)| o == origin || o.is_empty()).chain(given.iter()).map(|(_, p)| p.clone()).collect();
        prefixes.push(String::new());
        let mut common: HashMap<String, usize> = HashMap::new();
        for (_, p) in paths {
            let mut at = 0;
            for _ in 0..3 {
                let Some(n) = p[at + 1..].find('/') else { break };
                at += 1 + n;
                *common.entry(p[..at].to_string()).or_default() += 1;
                if at + 1 >= p.len() {
                    break;
                }
            }
        }
        let mut common: Vec<(String, usize)> = common.into_iter().collect();
        common.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.len().cmp(&b.0.len())).then(a.0.cmp(&b.0)));
        prefixes.extend(common.into_iter().take(60).map(|c| c.0));
        let mut done = HashSet::new();
        let mut best: Option<(Base, usize)> = None;
        for p in prefixes {
            if !done.insert(p.clone()) {
                continue;
            }
            let b = Base { origin: origin.clone(), path: p };
            let hits: HashSet<usize> = paths.iter().filter_map(|(me, pa)| b.strip(pa).and_then(|r| m.find(me, r))).filter(|i| telling(&doc.ops[*i])).collect();
            // on a tie the first one wins: the document's own prefix
            if hits.len() > best.as_ref().map_or(0, |x| x.1) {
                best = Some((b, hits.len()));
            }
        }
        match best {
            Some((b, n)) => found.push((b, n, documented)),
            None if documented => found.push((Base { origin: origin.clone(), path: given.iter().find(|(o, _)| o == origin).map(|x| x.1.clone()).unwrap_or_default() }, 0, true)),
            None => {}
        }
    }
    // the document's own host was seen: the others are other websites
    if found.iter().any(|x| x.2 && x.1 > 0) {
        found.retain(|x| x.2);
    }
    let top = found.iter().map(|x| x.1).max().unwrap_or(0);
    found.retain(|x| x.2 || x.1 * 5 >= top.max(1));
    found.sort_by(|a, b| b.1.cmp(&a.1));
    found.into_iter().map(|x| x.0).collect()
}

// ---------------------------------------------------------------------------- schemas

#[derive(Default, Debug, Clone)]
pub struct Flat {
    pub types: BTreeSet<String>,
    pub nullable: bool,
    pub props: Vec<(String, Vec<Value>)>,
    pub required: Vec<String>,
    /// the document allows fields it doesn't name
    pub open: bool,
    pub items: Option<Value>,
    pub enums: Vec<Value>,
    /// several shapes are possible
    pub choice: bool,
    pub write_only: bool,
}

impl Flat {
    pub fn is_empty(&self) -> bool {
        self.types.is_empty() && self.props.is_empty() && self.items.is_none() && self.enums.is_empty()
    }
}

/// allOf merged, oneOf / anyOf joined.
pub fn flatten(root: &Value, schema: &Value) -> Flat {
    let mut f = Flat::default();
    flat_into(root, schema, &mut f, 0, false);
    if f.types.is_empty() && !f.props.is_empty() {
        f.types.insert("object".into());
    }
    f
}

fn flat_into(root: &Value, schema: &Value, f: &mut Flat, depth: usize, in_choice: bool) {
    let s = deref(root, schema);
    if depth > 12 {
        return;
    }
    match s.get("type") {
        Some(Value::String(t)) => {
            f.types.insert(t.to_ascii_lowercase());
        }
        Some(Value::Array(a)) => {
            for t in a.iter().filter_map(Value::as_str) {
                if t == "null" {
                    f.nullable = true;
                } else {
                    f.types.insert(t.to_ascii_lowercase());
                }
            }
        }
        _ => {}
    }
    if f.types.remove("null") {
        f.nullable = true;
    }
    f.nullable |= s.get("nullable") == Some(&json!(true)) || s.get("x-nullable") == Some(&json!(true));
    f.write_only |= s.get("writeOnly") == Some(&json!(true));
    for (k, v) in s.get("properties").and_then(Value::as_object).into_iter().flatten() {
        match f.props.iter_mut().find(|(n, _)| n == k) {
            Some((_, l)) => {
                if !l.contains(v) {
                    l.push(v.clone());
                }
            }
            None => f.props.push((k.clone(), vec![v.clone()])),
        }
    }
    match s.get("additionalProperties") {
        Some(Value::Bool(true)) => f.open = true,
        Some(Value::Object(_)) => f.open = true,
        _ => {}
    }
    if s.get("patternProperties").is_some() {
        f.open = true;
    }
    if !in_choice {
        f.required.extend(s.get("required").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(str::to_string));
    }
    if let Some(i) = s.get("items").filter(|i| i.is_object()) {
        f.items.get_or_insert_with(|| i.clone());
    }
    if let Some(e) = s.get("enum").and_then(Value::as_array) {
        f.nullable |= e.contains(&Value::Null);
        f.enums.extend(e.iter().cloned());
    }
    if let Some(c) = s.get("const") {
        f.enums.push(c.clone());
    }
    for x in s.get("allOf").and_then(Value::as_array).into_iter().flatten() {
        flat_into(root, x, f, depth + 1, in_choice);
    }
    for k in ["oneOf", "anyOf"] {
        for x in s.get(k).and_then(Value::as_array).into_iter().flatten() {
            f.choice = true;
            flat_into(root, x, f, depth + 1, true);
        }
    }
}

pub fn joined(list: &[Value]) -> Value {
    if list.len() == 1 {
        list[0].clone()
    } else {
        json!({ "anyOf": list })
    }
}

const SECRET: &[&str] = &["password", "passwd", "pwd", "hash", "salt", "secret", "token", "apikey", "privatekey", "ssn", "cnp", "iban", "cardnumber", "cvv", "otp", "totp", "recoverycode", "securityanswer", "resetcode"];
const INNER: &[&str] = &["role", "isadmin", "admin", "permission", "internal", "salary", "debug", "stack", "deleted", "tenantid", "ipaddress", "lastip", "phone", "birth", "address", "email", "notes", "cost", "margin", "balance", "createdby", "owner"];

/// 2 = a secret, 1 = worth a look, 0 = nothing special.
pub fn sensitivity(name: &str) -> u8 {
    let n: String = name.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase();
    // ids and counters that only sound like it ("tokenType", "addressCount")
    if n.ends_with("count") || n.ends_with("type") || n.ends_with("expires") || n.ends_with("expiresin") || n.ends_with("expiresat") || n.starts_with("has") {
        return 0;
    }
    if SECRET.iter().any(|w| n.contains(w)) || n == "pin" {
        2
    } else if INNER.iter().any(|w| n.contains(w)) {
        1
    } else {
        0
    }
}

fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) => if n.is_f64() && n.as_f64().is_some_and(|f| f.fract() != 0.0) { "number" } else { "integer" },
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn short(v: &Value) -> String {
    let s = match v {
        Value::String(s) => s.clone(),
        _ => v.to_string(),
    };
    if s.chars().count() > 60 {
        s.chars().take(60).collect::<String>() + "…"
    } else {
        s
    }
}

/// One way a value doesn't fit its schema: (kind, path, what the document says, what was seen, level)
pub type Misfit = (&'static str, String, String, String, &'static str);

/// `only_extra`: requests, and examples: only fields the document doesn't name.
pub fn misfits(root: &Value, schema: &Value, v: &Value, path: &str, only_extra: bool, out: &mut Vec<Misfit>, depth: usize) {
    if depth > 12 || out.len() > 400 {
        return;
    }
    let f = flatten(root, schema);
    if f.is_empty() {
        return;
    }
    let at = |p: &str| if p.is_empty() { "the whole answer".to_string() } else { p.to_string() };
    if v.is_null() {
        if !f.nullable && !only_extra && !f.types.is_empty() && !f.types.contains("null") {
            out.push(("type", at(path), join_types(&f), "null".into(), "low"));
        }
        return;
    }
    let ty = type_name(v);
    let fits = f.types.is_empty() || f.types.contains(ty) || (ty == "integer" && f.types.contains("number")) || (f.types.contains("file") && ty == "string");
    if !fits {
        if !only_extra {
            out.push(("type", at(path), join_types(&f), format!("{ty}: {}", short(v)), "low"));
        }
        return;
    }
    if !only_extra && !f.enums.is_empty() && !f.choice && !v.is_object() && !v.is_array() && !f.enums.contains(v) {
        out.push(("value", at(path), f.enums.iter().take(8).map(short).collect::<Vec<_>>().join(", "), short(v), "low"));
    }
    match v {
        Value::Object(o) => {
            for (k, x) in o {
                let p = if path.is_empty() { k.clone() } else { format!("{path}.{k}") };
                match f.props.iter().find(|(n, _)| n == k) {
                    Some((_, l)) => {
                        let s = joined(l);
                        if !only_extra && !x.is_null() && flatten(root, &s).write_only {
                            out.push(("secret", p.clone(), "write-only: never sent back".into(), short(x), "high"));
                        }
                        misfits(root, &s, x, &p, only_extra, out, depth + 1);
                    }
                    None if !f.props.is_empty() && !f.open => {
                        let lv = match sensitivity(k) {
                            2 => "high",
                            1 => "medium",
                            _ => "low",
                        };
                        out.push(("extra", p, "not in the document".into(), format!("{}: {}", type_name(x), short(x)), if only_extra && lv == "high" { "medium" } else { lv }));
                    }
                    None => {}
                }
            }
            if !only_extra {
                for r in &f.required {
                    if !o.contains_key(r) && !f.props.iter().any(|(n, l)| n == r && flatten(root, &joined(l)).write_only) {
                        out.push(("missing", if path.is_empty() { r.clone() } else { format!("{path}.{r}") }, "always there".into(), "missing".into(), "low"));
                    }
                }
            }
        }
        Value::Array(a) => {
            if let Some(i) = &f.items {
                let mut seen: HashSet<(&'static str, String)> = HashSet::new();
                for x in a.iter().take(50) {
                    let mut sub = Vec::new();
                    misfits(root, i, x, &format!("{path}[]"), only_extra, &mut sub, depth + 1);
                    out.extend(sub.into_iter().filter(|m| seen.insert((m.0, m.1.clone()))));
                }
            }
        }
        _ => {}
    }
}

fn join_types(f: &Flat) -> String {
    f.types.iter().cloned().collect::<Vec<_>>().join(" or ")
}

// ---------------------------------------------------------------------------- comparing

#[derive(Deserialize, Clone, Debug)]
#[serde(default)]
pub struct CompareOptions {
    pub hosts: Vec<String>,
    pub in_scope_only: bool,
    pub include_pages: bool,
    /// the API address, when the guess from the traffic is wrong
    pub base: String,
}

impl Default for CompareOptions {
    fn default() -> Self {
        Self { hosts: Vec::new(), in_scope_only: true, include_pages: false, base: String::new() }
    }
}

#[derive(Serialize, Clone, Debug)]
pub struct NeverCalled {
    pub key: String,
    pub method: String,
    pub path: String,
    pub summary: String,
    pub login: Option<bool>,
    pub deprecated: bool,
    /// parameters and body fields that are required
    pub needs: usize,
}

#[derive(Serialize, Clone, Debug)]
pub struct Undocumented {
    pub key: String,
    pub method: String,
    pub origin: String,
    pub path: String,
    pub samples: usize,
    pub statuses: Vec<u16>,
    pub ids: Vec<u64>,
    pub why: String,
    pub login: bool,
}

#[derive(Serialize, Clone, Debug)]
pub struct Diff {
    pub key: String,
    /// extra · secret · status · login · type · missing · value · format · sent · deprecated · gone
    pub kind: String,
    pub level: String,
    pub method: String,
    pub path: String,
    /// "200 · items[].ssn"
    pub place: String,
    pub doc: String,
    pub seen: String,
    pub count: usize,
    pub id: u64,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct Compared {
    pub bases: Vec<Base>,
    pub documented: usize,
    pub called: usize,
    pub answers: usize,
    /// requests in the chosen hosts that are not part of this API
    pub elsewhere: usize,
    pub never: Vec<NeverCalled>,
    pub extra: Vec<Undocumented>,
    pub diffs: Vec<Diff>,
    /// documented as needing a login, and a GET with a working login was seen (for the live test)
    pub login_tests: Vec<u64>,
    pub note: String,
}

/// What the page works with: API-like requests of the chosen hosts, oldest first.
pub fn traffic(eng: &Engine, hosts: &[String], in_scope_only: bool) -> Vec<Summary> {
    let wanted: Vec<String> = hosts.iter().map(|h| h.trim().to_ascii_lowercase()).filter(|h| !h.is_empty()).collect();
    let mut s = eng.summaries();
    s.retain(|s| {
        s.state == EntryState::Done
            && s.status.is_some()
            && !crate::apisend::is_probe(&s.comment)
            && !matches!(s.method.to_ascii_uppercase().as_str(), "OPTIONS" | "CONNECT" | "HEAD" | "TRACE")
            && (if wanted.is_empty() { !in_scope_only || eng.in_scope(&s.host) } else { wanted.contains(&s.host.to_ascii_lowercase()) })
    });
    s.sort_by_key(|s| s.id);
    s
}

pub fn origin_of(s: &Summary) -> String {
    Target { host: s.host.clone(), port: s.port, tls: s.tls }.origin()
}

/// origin → (method, path) of these requests
pub fn seen_paths(rows: &[Summary]) -> BTreeMap<String, BTreeSet<(String, String)>> {
    let mut m: BTreeMap<String, BTreeSet<(String, String)>> = BTreeMap::new();
    for s in rows {
        if s.path.starts_with('/') {
            let set = m.entry(origin_of(s)).or_default();
            if set.len() < 20_000 {
                set.insert((s.method.to_ascii_uppercase(), s.path.clone()));
            }
        }
    }
    m
}

pub struct Msg {
    pub req: Head,
    pub req_body: Vec<u8>,
    pub resp: Head,
    pub body: Vec<u8>,
}

pub fn message(eng: &Engine, id: u64) -> Option<Msg> {
    let (q, r) = eng.with_entry(id, |e| (e.request.clone(), e.response.clone()))?;
    let (req, req_body) = split(&q);
    let (resp, body) = r.map(|r| split(&r)).unwrap_or((Head { first: String::new(), headers: Vec::new() }, Vec::new()));
    Some(Msg { req, req_body, resp, body })
}

pub fn split(raw: &[u8]) -> (Head, Vec<u8>) {
    let bs = http::split_head(raw);
    let head = Head::parse(&raw[..bs]);
    let (b, _) = http::decode_body(&head, &raw[bs..]);
    (head, b)
}

const SESSION_WORDS: &[&str] = &["sess", "sid", "auth", "token", "jwt", "login", "remember", "identity"];

/// (the documented login was sent, anything that could be a login was sent)
fn sent_login(op: &DocOp, head: &Head, query: &str) -> (bool, bool) {
    let cookies: Vec<String> = head.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case("cookie")).flat_map(|(_, v)| v.split(';')).filter_map(|c| c.split_once('=').map(|(n, _)| n.trim().to_ascii_lowercase())).collect();
    let q: Vec<String> = query.split('&').filter_map(|p| p.split('=').next()).map(|s| s.to_ascii_lowercase()).collect();
    let documented = op.creds.iter().any(|c| match c.loc.as_str() {
        "header" => head.get(&c.name).is_some_and(|v| !v.trim().is_empty()),
        "cookie" => cookies.contains(&c.name),
        "query" => q.contains(&c.name),
        _ => true, // a client certificate can't be seen in the request
    });
    let any = documented
        || head.headers.iter().any(|(k, v)| !v.trim().is_empty() && ["authorization", "x-api-key", "api-key", "apikey", "x-auth-token", "x-access-token", "x-session-token"].contains(&k.to_ascii_lowercase().as_str()))
        || cookies.iter().any(|c| SESSION_WORDS.iter().any(|w| c.contains(w)))
        || q.iter().any(|k| ["access_token", "api_key", "apikey", "token"].contains(&k.as_str()));
    (documented, any)
}

fn mime_of(h: &Head) -> String {
    h.get("content-type").unwrap_or("").split(';').next().unwrap_or("").trim().to_ascii_lowercase()
}

pub fn reply_for<'a>(op: &'a DocOp, status: u16) -> Option<(&'a str, &'a Reply)> {
    let s = status.to_string();
    let class = format!("{}XX", s.chars().next().unwrap_or('0'));
    [s, class, "default".to_string()].iter().find_map(|k| op.replies.get_key_value(k)).map(|(k, r)| (k.as_str(), r))
}

const API_EXT_SKIP: &[&str] = &["css", "js", "mjs", "png", "jpg", "jpeg", "gif", "svg", "ico", "woff", "woff2", "ttf", "otf", "eot", "map", "webp", "avif", "mp4", "webm", "mp3"];

fn api_like(s: &Summary) -> bool {
    let m = s.mime.to_ascii_lowercase();
    !API_EXT_SKIP.contains(&s.ext.to_ascii_lowercase().as_str()) && (!s.method.eq_ignore_ascii_case("GET") || m.contains("json") || m.contains("xml") || m.contains("grpc") || m.contains("protobuf") || s.path.contains("/api"))
}

#[derive(Default)]
struct Diffs(BTreeMap<(String, String, String), Diff>);

impl Diffs {
    #[allow(clippy::too_many_arguments)]
    fn add(&mut self, op: &DocOp, kind: &str, level: &str, place: &str, doc: &str, seen: &str, id: u64) {
        let e = self.0.entry((op.key.clone(), kind.into(), place.into())).or_insert_with(|| Diff { key: op.key.clone(), kind: kind.into(), level: level.into(), method: op.method.clone(), path: op.path.clone(), place: place.into(), doc: doc.into(), seen: seen.into(), count: 0, id });
        e.count += 1;
        e.id = id;
    }
}

pub fn compare(eng: &Engine, doc: &ApiDoc, o: &CompareOptions) -> Compared {
    let rows = traffic(eng, &o.hosts, o.in_scope_only);
    compare_rows(doc, o, &rows, &|id| message(eng, id))
}

fn compare_rows(doc: &ApiDoc, o: &CompareOptions, rows: &[Summary], read: &dyn Fn(u64) -> Option<Msg>) -> Compared {
    let m = Matcher::new(&doc.ops);
    let bases = find_bases(doc, &m, &o.base, &seen_paths(rows));
    let mut out = Compared { documented: doc.ops.len(), ..Default::default() };
    let mut samples: BTreeMap<usize, Vec<&Summary>> = BTreeMap::new();
    let mut extra: BTreeMap<String, Undocumented> = BTreeMap::new();
    for s in rows {
        let origin = origin_of(s);
        let Some(b) = bases.iter().find(|b| b.origin == origin) else {
            out.elsewhere += 1;
            continue;
        };
        let inner = b.strip(&s.path);
        if let Some(i) = inner.and_then(|p| m.find(&s.method, p)) {
            samples.entry(i).or_default().push(s);
            continue;
        }
        // paths that don't exist are not an API: Belchy's own guesses end up here
        if !(o.include_pages || api_like(s)) || matches!(s.status, Some(404 | 405 | 410 | 501)) || API_EXT_SKIP.contains(&s.ext.to_ascii_lowercase().as_str()) {
            out.elsewhere += 1;
            continue;
        }
        let (tpl, _) = crate::apispec::template(&s.path);
        let method = s.method.to_ascii_uppercase();
        let e = extra.entry(format!("{method} {origin}{tpl}")).or_insert_with(|| {
            let same: Vec<String> = inner.map(|p| m.any(p)).unwrap_or_default().iter().map(|i| doc.ops[*i].method.clone()).collect();
            let why = if !same.is_empty() {
                format!("the document has this path with {} only", same.join(", "))
            } else if let Some(v) = other_version(&m, doc, inner.unwrap_or(&s.path), &method) {
                format!("documented as {v}")
            } else if inner.is_none() {
                format!("outside {}", b.path)
            } else {
                "not in the document".into()
            };
            Undocumented { key: format!("{method} {origin}{tpl}"), method: method.clone(), origin: origin.clone(), path: tpl.clone(), samples: 0, statuses: Vec::new(), ids: Vec::new(), why, login: false }
        });
        e.samples += 1;
        if let Some(st) = s.status {
            if !e.statuses.contains(&st) {
                e.statuses.push(st);
            }
        }
        e.ids.push(s.id);
        if e.ids.len() > 30 {
            e.ids.remove(0);
        }
        if !e.login && e.samples <= 5 {
            e.login = read(s.id).is_some_and(|x| sent_login(&DocOp::default(), &x.req, &s.query).1);
        }
    }

    let mut d = Diffs::default();
    for (i, list) in &samples {
        let op = &doc.ops[*i];
        // everything counts for the status, the newest ones are read
        let skip = list.len().saturating_sub(MAX_SAMPLES);
        let mut test: Option<u64> = None;
        for s in &list[skip..] {
            let Some(x) = read(s.id) else { continue };
            out.answers += 1;
            let st = s.status.unwrap_or(0);
            let ok = (200..300).contains(&st);
            let (documented, any) = sent_login(op, &x.req, &s.query);
            let _ = documented;
            if op.login == Some(true) && ok {
                if !any {
                    d.add(op, "login", "high", &st.to_string(), "needs a login", "answered without one", s.id);
                } else if op.method == "GET" {
                    test = Some(s.id);
                }
            }
            if op.login == Some(false) && st == 401 && !any {
                d.add(op, "login", "low", "401", "public", "wants a login", s.id);
            }
            if op.deprecated && ok {
                d.add(op, "deprecated", "low", &st.to_string(), "deprecated", "still answers", s.id);
            }
            // ---- what was sent
            for (k, v) in s.query.split('&').filter(|p| !p.is_empty()).map(|p| p.split_once('=').unwrap_or((p, ""))) {
                let k = crate::params::pct_decode(k);
                let bare = k.split('[').next().unwrap_or(&k);
                if k == "_" || op.params.iter().any(|p| p.loc == "query" && (p.name == k || p.name.split('[').next() == Some(bare))) || op.creds.iter().any(|c| c.loc == "query" && c.name.eq_ignore_ascii_case(&k)) {
                    continue;
                }
                d.add(op, "sent", if sensitivity(&k) > 0 { "medium" } else { "low" }, &format!("?{k}"), "parameter not in the document", &short(&json!(crate::params::pct_decode(v))), s.id);
            }
            if let (Some(b), true) = (&op.body, mime_of(&x.req).contains("json")) {
                if let Ok(v) = serde_json::from_slice::<Value>(&x.req_body) {
                    let mut l = Vec::new();
                    misfits(&doc.root, &b.schema, &v, "", true, &mut l, 0);
                    for (_, p, _, seen, lv) in l {
                        d.add(op, "sent", lv, &format!("body · {p}"), "field not in the document", &seen, s.id);
                    }
                }
            }
            // ---- what came back
            if op.replies.is_empty() || st == 304 {
                continue;
            }
            let Some((code, rep)) = reply_for(op, st) else {
                if doc.strict {
                    let lv = if ok || st >= 500 { "medium" } else { "low" };
                    let l: Vec<&str> = op.replies.keys().map(String::as_str).collect();
                    d.add(op, "status", lv, &st.to_string(), &format!("answers with {}", l.join(", ")), &format!("{st}{}", x.resp.first.splitn(3, ' ').nth(2).map(|r| format!(" {r}")).unwrap_or_default()), s.id);
                }
                continue;
            };
            if rep.content.is_empty() || x.body.is_empty() {
                continue;
            }
            let mime = mime_of(&x.resp);
            let schema = rep.content.iter().find(|(m, _)| *m == mime).or_else(|| rep.content.iter().find(|(m, _)| m == "*/*" || (m.contains("json") && mime.contains("json"))));
            let Some((_, schema)) = schema else {
                if doc.strict && !mime.is_empty() {
                    d.add(op, "format", "low", &st.to_string(), &rep.content.iter().map(|x| x.0.as_str()).collect::<Vec<_>>().join(", "), &mime, s.id);
                }
                continue;
            };
            if !mime.contains("json") {
                continue;
            }
            if let Ok(v) = serde_json::from_slice::<Value>(&x.body) {
                let mut l = Vec::new();
                misfits(&doc.root, schema, &v, "", !doc.strict, &mut l, 0);
                for (kind, p, says, seen, lv) in l {
                    let _ = code;
                    d.add(op, kind, lv, &format!("{st} · {p}"), if doc.strict { &says } else { "not in the saved example" }, &seen, s.id);
                }
            }
        }
        if let Some(id) = test {
            out.login_tests.push(id);
        }
        if !op.path.contains('{') && list.iter().all(|s| matches!(s.status, Some(404 | 405 | 410 | 501))) {
            d.add(op, "gone", "low", &list[0].status.unwrap_or(0).to_string(), "exists", "the server doesn’t know it", list[list.len() - 1].id);
        }
    }
    out.called = samples.len();
    out.never = doc
        .ops
        .iter()
        .enumerate()
        .filter(|(i, _)| !samples.contains_key(i))
        .map(|(_, op)| {
            let body = op.body.as_ref().map(|b| flatten(&doc.root, &b.schema).required.len()).unwrap_or(0);
            NeverCalled { key: op.key.clone(), method: op.method.clone(), path: op.path.clone(), summary: op.summary.clone(), login: op.login, deprecated: op.deprecated, needs: op.params.iter().filter(|p| p.required).count() + body }
        })
        .collect();
    out.extra = extra.into_values().collect();
    let rank = |l: &str| match l {
        "high" => 0,
        "medium" => 1,
        _ => 2,
    };
    out.diffs = d.0.into_values().collect();
    out.diffs.sort_by(|a, b| rank(&a.level).cmp(&rank(&b.level)).then(b.count.cmp(&a.count)));
    if bases.is_empty() {
        out.note = if rows.is_empty() {
            "There is no traffic to compare with yet. Browse the application through Belchy, or call the endpoints from here.".into()
        } else {
            format!("None of the {} requests in History fits this document. If the API runs under another address, type it above; if its host is not in scope, turn “In-scope only” off.", rows.len())
        };
    }
    out.bases = bases;
    out
}

/// "/v1/orders" when only "/v2/orders" is documented.
fn other_version(m: &Matcher, doc: &ApiDoc, path: &str, method: &str) -> Option<String> {
    let segs: Vec<&str> = path.split('/').collect();
    let at = segs.iter().position(|s| s.len() >= 2 && s.starts_with(['v', 'V']) && s[1..].chars().all(|c| c.is_ascii_digit()))?;
    for n in 0..10 {
        let v = format!("v{n}");
        if v.eq_ignore_ascii_case(segs[at]) {
            continue;
        }
        let mut s = segs.clone();
        s[at] = &v;
        if let Some(i) = m.find(method, &s.join("/")) {
            return Some(doc.ops[i].path.clone());
        }
    }
    None
}

// ---------------------------------------------------------------------------- values and requests

fn num(s: u64) -> String {
    format!("{:08x}", (s.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32) as u32)
}

/// A believable value for a field, from its name, type and format. `n` makes it unique.
pub fn guess(name: &str, ty: &str, format: &str, n: u64) -> Value {
    let l: String = name.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase();
    let has = |w: &[&str]| w.iter().any(|x| l.contains(x));
    let day = |plus: i64| {
        let t = time::OffsetDateTime::from_unix_timestamp(crate::vault::now_secs() as i64 + plus * 86_400).unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
        format!("{:04}-{:02}-{:02}", t.year(), u8::from(t.month()), t.day())
    };
    let later = has(&["end", "until", "expir", "due", "to", "checkout", "delivery"]);
    let plus = if later { 14 } else { 7 };
    match format.to_ascii_lowercase().as_str() {
        "email" | "idn-email" => return json!(format!("test.{}@example.com", num(n))),
        "uuid" | "guid" => return json!(format!("{}-0000-4000-8000-{:012x}", num(n), n & 0xffff_ffff_ffff)),
        "date" => return json!(if has(&["birth", "dob"]) { "1990-01-15".into() } else { day(plus) }),
        "date-time" | "datetime" | "timestamp" => return json!(format!("{}T10:00:00Z", if has(&["birth", "dob"]) { "1990-01-15".to_string() } else { day(plus) })),
        "time" => return json!("10:00:00"),
        "uri" | "url" | "uri-reference" => return json!("https://example.com/"),
        "ipv4" | "ip" => return json!("192.0.2.10"),
        "ipv6" => return json!("2001:db8::10"),
        "hostname" => return json!("example.com"),
        "byte" | "base64" => return json!("dGVzdA=="),
        "binary" => return json!("test"),
        "password" => return json!(format!("Test-{}!aA1", num(n))),
        "phone" => return json!("+40721000111"),
        _ => {}
    }
    match ty {
        "integer" => return json!(if has(&["year"]) { 2030 } else if has(&["age"]) { 30 } else if has(&["limit", "size", "perpage"]) { 10 } else { 1 }),
        "number" => return json!(if has(&["lat"]) { 44.43 } else if has(&["lon", "lng"]) { 26.1 } else { 10.0 }),
        "boolean" => return json!(!has(&["disable", "delete", "remove", "force"])),
        "array" => return json!([]),
        "object" => return json!({}),
        _ => {}
    }
    let s = |v: &str| json!(v);
    if has(&["email", "mail"]) {
        json!(format!("test.{}@example.com", num(n)))
    } else if has(&["password", "passwd", "pwd", "passphrase"]) {
        json!(format!("Test-{}!aA1", num(n)))
    } else if has(&["username", "login", "nickname", "handle"]) {
        json!(format!("test{}", num(n)))
    } else if has(&["firstname", "givenname"]) {
        s("Alex")
    } else if has(&["lastname", "surname", "familyname"]) {
        s("Popescu")
    } else if has(&["phone", "mobile", "telephone"]) || l == "tel" {
        s("+40721000111")
    } else if has(&["url", "website", "link", "callback", "webhook", "redirect"]) {
        s("https://example.com/")
    } else if has(&["uuid", "guid"]) {
        guess("", "", "uuid", n)
    } else if l.ends_with("date") || l.ends_with("at") && l.len() > 4 && has(&["created", "start", "expires", "scheduled", "updated"]) || has(&["birth", "dob", "deadline"]) {
        json!(if has(&["birth", "dob"]) { "1990-01-15".into() } else { day(plus) })
    } else if has(&["currency"]) {
        s("EUR")
    } else if has(&["country"]) {
        s("RO")
    } else if has(&["language", "locale"]) || l == "lang" {
        s("en")
    } else if has(&["timezone"]) {
        s("Europe/Bucharest")
    } else if has(&["zip", "postal", "postcode"]) {
        s("010101")
    } else if has(&["city", "town"]) {
        s("Bucharest")
    } else if has(&["street", "address"]) {
        s("Test Street 1")
    } else if has(&["price", "amount", "total", "cost"]) {
        json!(10)
    } else if has(&["quantity", "count", "number", "size", "limit"]) || l == "qty" || l == "age" || l == "page" {
        json!(if l == "age" { 30 } else { 1 })
    } else if l == "id" || l.ends_with("id") && name.len() > 2 && (name.ends_with("Id") || name.ends_with("_id") || name.ends_with("ID") || name.ends_with("-id")) {
        json!(1)
    } else if l.ends_with("ids") {
        json!([1])
    } else if l.starts_with("is") && l.len() > 4 && name.chars().nth(2).is_some_and(|c| c.is_ascii_uppercase() || c == '_') || has(&["enabled", "active", "accept", "agree"]) || l == "terms" || l == "tos" {
        json!(true)
    } else if has(&["items", "tags", "list", "lines"]) {
        json!([])
    } else if has(&["name", "title", "slug", "reference", "code", "sku"]) {
        json!(format!("test-{}", num(n)))
    } else {
        s("test")
    }
}

/// A value that fits the schema: the document's own example first.
pub fn sample(root: &Value, schema: &Value, name: &str, n: u64, depth: usize) -> Value {
    sample_of(root, schema, name, n, depth, false)
}

/// `all`: optional fields too.
pub fn sample_of(root: &Value, schema: &Value, name: &str, n: u64, depth: usize, all: bool) -> Value {
    let s = deref(root, schema);
    if let Some(v) = example_of(s, root).or_else(|| s.get("x-example").cloned()).or_else(|| s.get("default").cloned()).filter(|v| !v.is_null()) {
        return v;
    }
    let f = flatten(root, s);
    if let Some(e) = f.enums.iter().find(|e| !e.is_null()) {
        return e.clone();
    }
    let ty = if f.types.contains("object") { "object" } else { f.types.iter().next().map(String::as_str).unwrap_or("") };
    let format = s.get("format").and_then(Value::as_str).unwrap_or("");
    match ty {
        "object" => {
            let mut o = Map::new();
            for (k, l) in &f.props {
                let p = joined(l);
                let d = deref(root, &p);
                // only what is needed; everything, when the document doesn't say what is
                if !(f.required.contains(k) || (all || f.required.is_empty()) && depth < 3) || d.get("readOnly") == Some(&json!(true)) || d.get("deprecated") == Some(&json!(true)) || depth > 5 {
                    continue;
                }
                o.insert(k.clone(), sample_of(root, &p, k, n, depth + 1, all));
            }
            Value::Object(o)
        }
        "array" => match (&f.items, depth > 5) {
            (Some(i), false) => json!([sample_of(root, i, name.trim_end_matches('s'), n, depth + 1, all)]),
            _ => json!([]),
        },
        t => {
            let v = match guess(name, t, format, n) {
                Value::Array(_) if t == "string" => json!("1"),
                v if t == "string" => json!(text_of(&v)),
                v => v,
            };
            // limits
            let get = |k: &str| s.get(k).and_then(Value::as_f64);
            match v {
                Value::Number(ref x) => {
                    let mut x = x.as_f64().unwrap_or(1.0);
                    if let Some(m) = get("minimum") {
                        x = x.max(if s.get("exclusiveMinimum") == Some(&json!(true)) { m + 1.0 } else { m });
                    }
                    if let Some(m) = get("exclusiveMinimum") {
                        x = x.max(m + 1.0);
                    }
                    if let Some(m) = get("maximum") {
                        x = x.min(m);
                    }
                    if t == "integer" || x.fract() == 0.0 { json!(x as i64) } else { json!(x) }
                }
                Value::String(x) => {
                    let mut x = x;
                    if let Some(m) = get("minLength") {
                        while (x.chars().count() as f64) < m.min(5000.0) {
                            x.push('a');
                        }
                    }
                    if let Some(m) = get("maxLength") {
                        x = x.chars().take(m as usize).collect();
                    }
                    json!(x)
                }
                // no type in the document, and it is asked for as text
                v => v,
            }
        }
    }
}

pub fn text_of(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        _ => v.to_string(),
    }
}

/// The body as it goes on the wire.
pub fn encode_body(mime: &str, v: &Value) -> String {
    if mime.contains("urlencoded") {
        return v.as_object().map(|o| o.iter().map(|(k, x)| format!("{}={}", crate::tools::url_encode(k, false), crate::tools::url_encode(&text_of(x), false))).collect::<Vec<_>>().join("&")).unwrap_or_else(|| text_of(v));
    }
    if mime.starts_with("multipart/") {
        let mut s = String::new();
        for (k, x) in v.as_object().into_iter().flatten() {
            s.push_str(&format!("--{BOUNDARY}\nContent-Disposition: form-data; name=\"{k}\"\n\n{}\n", text_of(x)));
        }
        return s + &format!("--{BOUNDARY}--\n");
    }
    match v {
        Value::String(s) if !mime.contains("json") => s.clone(),
        _ => serde_json::to_string_pretty(v).unwrap_or_default(),
    }
}

pub const BOUNDARY: &str = "----belchy7f3a1c";

pub fn content_type(mime: &str) -> String {
    if mime.starts_with("multipart/") {
        format!("{mime}; boundary={BOUNDARY}")
    } else {
        mime.to_string()
    }
}

/// A request for a documented endpoint. `values`: path / query values already known.
pub fn build_request(root: &Value, op: &DocOp, base: &Base, values: &HashMap<String, String>, body: Option<&Value>, n: u64) -> String {
    let mut path = format!("{}{}", base.path, op.path);
    let mut query = Vec::new();
    let mut headers = Vec::new();
    for p in &op.params {
        let known = values.get(&p.name).cloned();
        let v = || known.clone().unwrap_or_else(|| text_of(&p.example.clone().filter(|v| !v.is_null()).unwrap_or_else(|| sample(root, &p.schema, &p.name, n, 0))));
        match p.loc.as_str() {
            "path" => path = path.replace(&format!("{{{}}}", p.name), &crate::tools::url_encode(&v(), false)),
            "query" if p.required || p.sent || known.is_some() => query.push(format!("{}={}", crate::tools::url_encode(&p.name, false), crate::tools::url_encode(&v(), false))),
            "header" if (p.required || p.sent) && !matches!(p.name.to_ascii_lowercase().as_str(), "authorization" | "accept" | "content-type" | "cookie") => headers.push(format!("{}: {}", p.name, v())),
            _ => {}
        }
    }
    // a variable the document forgot to describe
    while let Some(a) = path.find('{') {
        let Some(b) = path[a..].find('}') else { break };
        let name = path[a + 1..a + b].to_string();
        let v = values.get(&name).cloned().unwrap_or_else(|| "1".into());
        path.replace_range(a..a + b + 1, &crate::tools::url_encode(&v, false));
    }
    if !query.is_empty() {
        path = format!("{path}?{}", query.join("&"));
    }
    let host = base.origin.split("://").nth(1).unwrap_or("");
    let mut t = format!("{} {path} HTTP/1.1\nHost: {host}\nAccept: application/json, */*\n", op.method);
    for h in headers {
        t.push_str(&h);
        t.push('\n');
    }
    let sent = body.cloned().or_else(|| op.body.as_ref().map(|b| b.example.clone().filter(|v| !v.is_null()).unwrap_or_else(|| sample(root, &b.schema, "", n, 0))));
    match (sent, &op.body) {
        (Some(v), Some(b)) if !matches!(op.method.as_str(), "GET" | "HEAD") => {
            t.push_str(&format!("Content-Type: {}\n\n{}", content_type(&b.mime), encode_body(&b.mime, &v)));
        }
        _ => t.push('\n'),
    }
    t
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const YAML: &str = r##"
openapi: 3.0.3
info: { title: Shop, version: "2" }
servers: [{ url: "https://{env}.shop.test/v1", variables: { env: { default: api } } }]
security: [{ bearer: [] }]
paths:
  /orders:
    parameters: [{ name: page, in: query, schema: { type: integer } }]
    get:
      responses:
        200: { description: ok, content: { application/json: { schema: { type: array, items: { $ref: "#/components/schemas/Order" } } } } }
    post:
      requestBody: { required: true, content: { application/json: { schema: { $ref: "#/components/schemas/New" } } } }
      responses: { "201": { description: ok, content: { application/json: { schema: { $ref: "#/components/schemas/Order" } } } } }
  /orders/{id}:
    get:
      responses: { "200": { description: ok, content: { application/json: { schema: { $ref: "#/components/schemas/Order" } } } }, 4XX: { description: no } }
  /orders/export: { get: { deprecated: true, responses: { "200": { description: ok } } } }
  /status: { get: { security: [], responses: { default: { description: any } } } }
components:
  securitySchemes: { bearer: { type: http, scheme: bearer } }
  schemas:
    Base: { type: object, required: [id], properties: { id: { type: integer }, parent: { $ref: "#/components/schemas/Order" } } }
    Order: { allOf: [ { $ref: "#/components/schemas/Base" }, { type: object, properties: { total: { type: number }, state: { type: string, enum: [new, paid] }, pin: { type: string, writeOnly: true }, note: { type: string, nullable: true } } } ] }
    New: { type: object, required: [sku, qty], properties: { sku: { type: string, minLength: 12 }, qty: { type: integer, minimum: 3 }, gift: { type: boolean } } }
"##;

    pub(crate) fn row(id: u64, method: &str, url: &str, status: u16, mime: &str) -> Summary {
        let (t, p) = http::parse_absolute(url).unwrap();
        let (path, query) = p.split_once('?').map(|(a, b)| (a.to_string(), b.to_string())).unwrap_or((p, String::new()));
        let raw = format!("{method} {path} HTTP/1.1\r\nHost: x\r\n\r\n");
        let mut s = crate::engine::Entry::new(id, 0, t, raw.into_bytes()).summary();
        s.path = path;
        s.query = query;
        s.status = Some(status);
        s.mime = mime.into();
        s.state = EntryState::Done;
        s
    }
    fn msg(req_head: &str, req_body: &str, body: &str) -> Msg {
        Msg { req: Head::parse(format!("GET / HTTP/1.1\r\n{req_head}\r\n\r\n").as_bytes()), req_body: req_body.into(), resp: Head::parse(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"), body: body.into() }
    }

    #[test]
    fn reads_openapi_yaml() {
        let d = parse(YAML, "").unwrap();
        assert_eq!(d.servers, vec!["https://api.shop.test/v1"]);
        assert_eq!(d.ops.len(), 5);
        let g = d.ops.iter().find(|o| o.key == "GET /orders").unwrap();
        assert!(g.replies.contains_key("200"), "number keys in YAML");
        assert_eq!(g.params[0].name, "page");
        assert_eq!((g.login, g.creds[0].name.as_str()), (Some(true), "authorization"));
        assert_eq!(d.ops.iter().find(|o| o.path == "/status").unwrap().login, Some(false));
    }

    #[test]
    fn matching_prefers_literal_paths() {
        let d = parse(YAML, "").unwrap();
        let m = Matcher::new(&d.ops);
        let key = |me: &str, p: &str| m.find(me, p).map(|i| d.ops[i].key.clone());
        assert_eq!(key("GET", "/orders/export").as_deref(), Some("GET /orders/export"));
        assert_eq!(key("GET", "/orders/17/").as_deref(), Some("GET /orders/{id}"));
        assert_eq!(key("GET", "/orders/17/items"), None);
        assert_eq!(key("DELETE", "/orders/17"), None);
        assert_eq!(m.values(m.find("GET", "/orders/17").unwrap(), "/orders/17"), vec!["17"]);
    }

    #[test]
    fn finds_the_api_under_another_address() {
        let d = parse(YAML, "").unwrap();
        let m = Matcher::new(&d.ops);
        let rows = [row(1, "GET", "https://staging.test/backend/orders", 200, "json"), row(2, "GET", "https://staging.test/backend/orders/5", 200, "json"), row(3, "GET", "https://cdn.test/a/b", 200, "json")];
        assert_eq!(find_bases(&d, &m, "", &seen_paths(&rows)), vec![Base { origin: "https://staging.test".into(), path: "/backend".into() }]);
        // the documented host wins over look-alikes
        let rows = [row(1, "GET", "https://api.shop.test/v1/orders", 200, "json"), row(2, "GET", "https://staging.test/orders", 200, "json")];
        assert_eq!(find_bases(&d, &m, "", &seen_paths(&rows)), vec![Base { origin: "https://api.shop.test".into(), path: "/v1".into() }]);
        assert_eq!(find_bases(&d, &m, "http://10.0.0.5:8080/x/", &seen_paths(&rows)), vec![Base { origin: "http://10.0.0.5:8080".into(), path: "/x".into() }]);
    }

    #[test]
    fn three_lists() {
        let d = parse(YAML, "").unwrap();
        let u = "https://api.shop.test/v1";
        let rows = [
            row(1, "GET", &format!("{u}/orders?page=2&debug=1"), 200, "json"),
            row(2, "GET", &format!("{u}/orders/7"), 200, "json"),
            row(3, "DELETE", &format!("{u}/orders/7"), 200, "json"),
            row(4, "GET", &format!("{u}/admin/users"), 200, "json"),
            row(5, "GET", &format!("{u}/nothing"), 404, "json"),
            row(6, "GET", &format!("{u}/orders/9"), 500, "json"),
            row(7, "GET", "https://www.shop.test/x.json", 200, "json"),
        ];
        let read = |id: u64| {
            Some(match id {
                1 => msg("Authorization: Bearer x", "", r#"[{"id":1,"total":3,"internalNotes":"x"},{"id":"2","state":"lost"}]"#),
                2 => msg("Cookie: theme=dark", "", r#"{"id":7,"note":null,"pin":"1234","passwordHash":"$2y$","total":null}"#),
                _ => msg("Authorization: Bearer x", "", "{}"),
            })
        };
        let r = compare_rows(&d, &CompareOptions::default(), &rows, &read);
        assert_eq!((r.documented, r.called), (5, 2));
        let never: Vec<&str> = r.never.iter().map(|n| n.key.as_str()).collect();
        assert_eq!(never, vec!["POST /orders", "GET /orders/export", "GET /status"]);
        assert_eq!(r.never[0].needs, 2);
        let extra: Vec<(&str, &str)> = r.extra.iter().map(|e| (e.key.as_str(), e.why.as_str())).collect();
        assert_eq!(extra, vec![("DELETE https://api.shop.test/v1/orders/{orderId}", "the document has this path with GET only"), ("GET https://api.shop.test/v1/admin/users", "not in the document")]);
        let has = |kind: &str, place: &str| r.diffs.iter().find(|d| d.kind == kind && d.place == place).map(|d| d.level.as_str());
        assert_eq!(has("extra", "200 · [].internalNotes"), Some("medium"));
        assert_eq!(has("extra", "200 · passwordHash"), Some("high"));
        assert_eq!(has("secret", "200 · pin"), Some("high"));
        assert_eq!(has("login", "200"), Some("high"));
        assert_eq!(has("type", "200 · [].id"), Some("low"));
        assert_eq!(has("type", "200 · total"), Some("low"));
        assert_eq!(has("value", "200 · [].state"), Some("low"));
        assert_eq!(has("status", "500"), Some("medium"));
        assert_eq!(has("sent", "?debug"), Some("medium"));
        assert!(has("sent", "?page").is_none() && has("type", "200 · note").is_none());
        assert_eq!(r.diffs[0].level, "high");
        assert_eq!(r.login_tests, vec![1]);
        assert_eq!(r.elsewhere, 2);
    }

    #[test]
    fn a_recursive_schema_ends() {
        let d = parse(YAML, "").unwrap();
        let s = json!({ "$ref": "#/components/schemas/Order" });
        let mut v = json!({ "id": 1 });
        for _ in 0..40 {
            v = json!({ "id": 1, "parent": v });
        }
        let mut out = Vec::new();
        misfits(&d.root, &s, &v, "", false, &mut out, 0);
        assert!(out.is_empty(), "{out:?}");
        assert_eq!(sample(&d.root, &json!({ "type": "object", "properties": { "customerId": { "type": "string" }, "orderId": { "type": "integer" } } }), "", 1, 0), json!({ "customerId": "1", "orderId": 1 }));
        let _ = sample(&d.root, &json!({ "type": "object", "properties": { "a": { "$ref": "#/components/schemas/Order" } } }), "", 1, 0);
        assert!(flatten(&json!({ "a": { "$ref": "#/a" } }), &json!({ "$ref": "#/a" })).is_empty());
    }

    #[test]
    fn builds_a_request() {
        let d = parse(YAML, "").unwrap();
        let op = d.ops.iter().find(|o| o.key == "POST /orders").unwrap();
        let b = Base::parse("https://api.shop.test/v1").unwrap();
        let t = build_request(&d.root, op, &b, &HashMap::new(), None, 7);
        assert!(t.starts_with("POST /v1/orders HTTP/1.1\nHost: api.shop.test\n"), "{t}");
        let v: Value = serde_json::from_str(t.split("\n\n").nth(1).unwrap()).unwrap();
        assert!(v["sku"].as_str().unwrap().len() >= 12 && v["qty"] == 3 && v.get("gift").is_none(), "{v}");
        let op = d.ops.iter().find(|o| o.key == "GET /orders/{id}").unwrap();
        let t = build_request(&d.root, op, &b, &HashMap::from([("id".to_string(), "a b/1".to_string())]), None, 7);
        assert!(t.starts_with("GET /v1/orders/a%20b%2F1 HTTP/1.1\n"), "{t}");
    }

    #[test]
    fn reads_swagger_2() {
        let d = parse(r##"{"swagger":"2.0","info":{"title":"P"},"host":"p.test","basePath":"/api","schemes":["http"],"securityDefinitions":{"k":{"type":"apiKey","in":"query","name":"Key"}},
          "paths":{"/pets":{"post":{"security":[{"k":[]}],"parameters":[{"in":"body","name":"b","schema":{"type":"object","properties":{"n":{"type":"string"}}}}],"responses":{"200":{"schema":{"type":"object","properties":{"id":{"type":"integer"}}}}}}},
          "/up":{"post":{"parameters":[{"in":"formData","name":"f","type":"file","required":true}],"responses":{"200":{}}}}}}"##, "").unwrap();
        assert_eq!(d.servers, vec!["http://p.test/api"]);
        assert_eq!(d.ops[0].body.as_ref().unwrap().mime, "application/json");
        assert_eq!(d.ops[0].creds, vec![Cred { loc: "query".into(), name: "key".into() }]);
        assert_eq!(d.ops[1].body.as_ref().unwrap().mime, "multipart/form-data");
        // relative address + the file's own URL
        let d = parse(r#"{"openapi":"3.1.0","servers":[{"url":"/v3"}],"paths":{"/a":{"get":{}}}}"#, "http://127.0.0.1:9000/docs/openapi.json").unwrap();
        assert_eq!(d.servers, vec!["http://127.0.0.1:9000/v3"]);
    }

    #[test]
    fn reads_postman() {
        let d = parse(r#"{"info":{"name":"C","schema":"https://schema.getpostman.com/json/collection/v2.1.0/"},"auth":{"type":"bearer"},"variable":[{"key":"host","value":"https://c.test/api"}],
          "item":[{"name":"F","item":[{"name":"one","request":{"method":"GET","url":{"raw":"{{host}}/users/:userId/orders/42?x=1"}},"response":[{"code":200,"body":"{\"id\":1}"}]}]},
          {"name":"new","request":{"auth":{"type":"noauth"},"method":"POST","url":"{{host}}/users","body":{"mode":"raw","raw":"{\"name\":\"a\",\"age\":{{age}}}"}}},
          {"name":"x","request":{"method":"GET","url":"{{other}}/ping"}}]}"#, "").unwrap();
        let k: Vec<&str> = d.ops.iter().map(|o| o.key.as_str()).collect();
        assert_eq!(k, vec!["GET /api/users/{userId}/orders/{orderId}", "POST /api/users", "GET /ping"]);
        assert_eq!((d.ops[0].login, d.ops[1].login), (Some(true), Some(false)));
        assert_eq!(d.ops[1].body.as_ref().unwrap().example, Some(json!({ "name": "a", "age": 1 })));
        assert_eq!(d.servers, vec!["https://c.test"]);
        assert!(!d.strict && d.warnings[0].contains("{{other}}"));
    }

    #[test]
    fn says_what_the_file_is() {
        for (t, want) in [("<html>", "HTML"), ("{\"log\":{\"entries\":[]}}", "HAR"), ("{\"data\":{\"__schema\":{}}}", "GraphQL"), ("{\"name\":\"e\",\"values\":[]}", "environment"), ("{\"a\":", "not valid JSON"), ("{\"a\":1}", "Not an API file"), ("", "empty"), ("{\"openapi\":\"3.0.0\",\"paths\":{}}", "no endpoints")] {
            let e = parse(t, "").unwrap_err();
            assert!(e.contains(want), "{t} → {e}");
        }
    }
}
