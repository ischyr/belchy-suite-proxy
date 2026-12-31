//! API ▸ Endpoints: the endpoints of the client's API file as a list to try and test. Works without
//! any traffic; what the traffic knows (address, real IDs, last answers) is used when it is there.

use std::collections::HashMap;

use serde::Serialize;
use serde_json::{json, Value};

use crate::apichain::ModelOptions;
use crate::apidoc::{self, ApiDoc, Base, DocOp, Matcher};
use crate::apisend;
use crate::checks::Severity;
use crate::engine::{Engine, Summary};
use crate::http::Target;

/// Comment of the requests that were sent again without a login.
pub const NO_LOGIN: &str = "Documented login · without it";

#[derive(Serialize, Clone, Debug, Default)]
pub struct Row {
    pub key: String,
    pub method: String,
    pub path: String,
    pub group: String,
    pub summary: String,
    pub login: Option<bool>,
    pub deprecated: bool,
    /// parameters it can't do without, and "body"
    pub needs: Vec<String>,
    /// requests in History
    pub called: usize,
    pub last: Option<u64>,
    pub status: u16,
    /// the newest answer 2xx
    pub ok: Option<u64>,
    /// without a login: open · other · closed, empty = not tried
    pub open: String,
    pub open_id: Option<u64>,
    pub issues: usize,
    pub worst: String,
}

/// One way to log in that the document describes.
#[derive(Serialize, Clone, Debug, Default, PartialEq)]
pub struct Scheme {
    pub id: String,
    /// bearer · basic · key
    pub kind: String,
    pub loc: String,
    pub name: String,
    pub about: String,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct View {
    /// "https://api.example.com/v1", empty when nobody knows
    pub base: String,
    pub host: String,
    /// typed · traffic · file
    pub from: String,
    /// the addresses in the file
    pub servers: Vec<String>,
    pub in_scope: bool,
    pub rows: Vec<Row>,
    pub schemes: Vec<Scheme>,
}

/// A line of a schema, indented by `depth`.
#[derive(Serialize, Clone, Debug, Default)]
pub struct Line {
    pub depth: usize,
    pub name: String,
    pub ty: String,
    pub required: bool,
    pub about: String,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct Field {
    pub name: String,
    pub loc: String,
    pub required: bool,
    /// sent unless switched off: a recorded or saved request had it
    pub on: bool,
    pub ty: String,
    pub enums: Vec<String>,
    pub about: String,
    pub value: String,
    /// traffic · file · made
    pub from: String,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct BodyView {
    pub mime: String,
    pub required: bool,
    /// with the fields that are needed, and with all of them
    pub short: String,
    pub full: String,
    /// of the newest request that worked
    pub last: Option<String>,
    pub lines: Vec<Line>,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct ReplyView {
    pub status: String,
    pub mime: String,
    pub about: String,
    pub lines: Vec<Line>,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct Detail {
    pub key: String,
    pub method: String,
    pub path: String,
    pub summary: String,
    pub about: String,
    pub login: Option<bool>,
    pub deprecated: bool,
    pub base: Option<Base>,
    pub target: Option<Target>,
    pub fields: Vec<Field>,
    pub body: Option<BodyView>,
    pub replies: Vec<ReplyView>,
}

/// Where the API runs, and how that is known.
pub fn base_of(d: &ApiDoc, m: &Matcher, user: &str, rows: &[Summary]) -> (Option<Base>, &'static str) {
    if let Some(b) = Base::parse(user) {
        return (Some(b), "typed");
    }
    let seen = apidoc::seen_paths(rows);
    if let Some(b) = apidoc::find_bases(d, m, "", &seen).into_iter().next() {
        return (Some(b), "traffic");
    }
    (d.servers.iter().find(|s| s.contains("://")).and_then(|s| Base::parse(s)), "file")
}

struct Seen {
    /// (operation, History entry, status, comment), oldest first
    calls: Vec<(usize, u64, u16, String)>,
}

fn seen(m: &Matcher, base: &Base, rows: &[Summary]) -> Seen {
    let calls = rows
        .iter()
        .filter(|s| apidoc::origin_of(s) == base.origin)
        .filter_map(|s| {
            let p = s.path.split('?').next().unwrap_or("");
            Some((m.find(&s.method, base.strip(p)?)?, s.id, s.status.unwrap_or(0), s.comment.clone()))
        })
        .collect();
    Seen { calls }
}

fn schemes(d: &ApiDoc) -> Vec<Scheme> {
    let defs = d.root.pointer("/components/securitySchemes").or_else(|| d.root.get("securityDefinitions")).and_then(Value::as_object);
    let str_of = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let mut out: Vec<Scheme> = Vec::new();
    for (id, s) in defs.into_iter().flatten() {
        let s = apidoc::deref(&d.root, s);
        let mut x = Scheme { id: id.clone(), about: str_of(s, "description"), loc: "header".into(), name: "Authorization".into(), kind: "bearer".into() };
        match (str_of(s, "type").as_str(), str_of(s, "scheme").to_ascii_lowercase().as_str()) {
            ("apiKey", _) => {
                x.kind = "key".into();
                x.loc = str_of(s, "in");
                x.name = str_of(s, "name");
            }
            ("basic", _) | ("http", "basic") => x.kind = "basic".into(),
            ("mutualTLS", _) => continue,
            _ => {}
        }
        out.push(x);
    }
    if out.is_empty() {
        // collections name no schemes, but their requests show what they use
        for c in d.ops.iter().flat_map(|o| &o.creds).filter(|c| c.loc != "certificate") {
            let bearer = c.name == "authorization";
            let x = Scheme { id: c.name.clone(), kind: if bearer { "bearer" } else { "key" }.into(), loc: c.loc.clone(), name: if bearer { "Authorization".into() } else { c.name.clone() }, about: String::new() };
            if !out.contains(&x) {
                out.push(x);
            }
        }
    }
    out
}

pub fn view(eng: &Engine, o: &ModelOptions) -> Result<View, String> {
    let (_, d) = apidoc::current(eng).ok_or("Import an API file first")?;
    let m = Matcher::new(&d.ops);
    let rows = apidoc::traffic(eng, &o.hosts, o.in_scope_only);
    let (base, from) = base_of(&d, &m, &o.base, &rows);
    let target = base.as_ref().and_then(Base::target);
    let issues = target.as_ref().map(|t| eng.checks.issue_urls(&t.host)).unwrap_or_default();
    let mut v = build(&d, &m, base.as_ref(), &rows, &issues);
    v.from = from.into();
    v.host = target.as_ref().map(|t| t.host.clone()).unwrap_or_default();
    v.in_scope = target.is_none_or(|t| eng.in_scope(&t.host));
    Ok(v)
}

type Found = (String, Severity, Option<String>, Option<u64>);

fn build(d: &ApiDoc, m: &Matcher, base: Option<&Base>, traffic: &[Summary], issues: &[Found]) -> View {
    let mut rows: Vec<Row> = d
        .ops
        .iter()
        .map(|o| {
            let mut needs: Vec<String> = o.params.iter().filter(|p| p.required).map(|p| p.name.clone()).collect();
            if o.body.as_ref().is_some_and(|b| b.required) {
                needs.push("body".into());
            }
            Row { key: o.key.clone(), method: o.method.clone(), path: o.path.clone(), group: o.group.clone(), summary: o.summary.clone(), login: o.login, deprecated: o.deprecated, needs, ..Default::default() }
        })
        .collect();
    if let Some(b) = base {
        let methods: HashMap<u64, &str> = traffic.iter().map(|s| (s.id, s.method.as_str())).collect();
        for (i, id, status, comment) in seen(m, b, traffic).calls {
            let r = &mut rows[i];
            if let Some(v) = comment.strip_prefix(NO_LOGIN) {
                // its 401 is not the endpoint's answer
                r.open = v.trim_start_matches(" · ").into();
                r.open_id = Some(id);
                continue;
            }
            r.called += 1;
            r.last = Some(id);
            r.status = status;
            if (200..300).contains(&status) {
                r.ok = Some(id);
            }
        }
        let mut worst: HashMap<usize, Severity> = HashMap::new();
        for (url, sev, method, entry) in issues.iter().filter(|x| x.1 > Severity::Info) {
            let Some((t, p)) = crate::http::parse_absolute(url).filter(|(t, _)| t.origin() == b.origin) else { continue };
            let _ = t;
            let Some(p) = b.strip(p.split(['?', '#']).next().unwrap_or("")) else { continue };
            let method = method.as_deref().or_else(|| entry.and_then(|e| methods.get(&e).copied()));
            // an address has several methods: only the one it was found with, when that is known
            let hit: Vec<usize> = match method {
                Some(me) => m.find(me, p).into_iter().collect(),
                None => m.any(p),
            };
            for i in hit {
                rows[i].issues += 1;
                let w = worst.entry(i).or_default();
                *w = (*w).max(*sev);
            }
        }
        for (i, w) in worst {
            rows[i].worst = format!("{w:?}").to_lowercase();
        }
    }
    View { base: base.map(|b| format!("{}{}", b.origin, b.path)).unwrap_or_default(), servers: d.servers.iter().filter(|s| s.contains("://")).cloned().collect(), rows, schemes: schemes(d), ..Default::default() }
}

/// "integer, 1 to 100" · "string (email), up to 40 characters"
fn describe(root: &Value, schema: &Value) -> (String, Vec<String>, String) {
    let s = apidoc::deref(root, schema);
    let f = apidoc::flatten(root, s);
    let mut t = f.types.iter().cloned().collect::<Vec<_>>().join(" or ");
    if f.types.contains("array") {
        if let Some(i) = &f.items {
            let inner = apidoc::flatten(root, i).types.iter().next().cloned().unwrap_or_default();
            t = if inner.is_empty() { t } else { format!("list of {inner}") };
        }
    }
    if let Some(x) = s.get("format").and_then(Value::as_str).filter(|x| !x.is_empty()) {
        t = format!("{t} ({x})");
    }
    let n = |k: &str| s.get(k).filter(|v| v.is_number()).map(|v| v.to_string());
    let range = |lo: Option<String>, hi: Option<String>, unit: &str| match (lo, hi) {
        (Some(a), Some(b)) if a == b => format!(", {a}{unit}"),
        (Some(a), Some(b)) => format!(", {a} to {b}{unit}"),
        (Some(a), None) => format!(", from {a}{unit}"),
        (None, Some(b)) => format!(", up to {b}{unit}"),
        _ => String::new(),
    };
    t.push_str(&range(n("minimum"), n("maximum"), ""));
    t.push_str(&range(n("minLength"), n("maxLength"), " characters"));
    if f.nullable {
        t.push_str(", or null");
    }
    if s.get("readOnly") == Some(&json!(true)) {
        t.push_str(", read-only");
    }
    let about = s.get("description").and_then(Value::as_str).unwrap_or("").trim().to_string();
    (t.trim_start_matches(", ").to_string(), f.enums.iter().filter(|e| !e.is_null()).take(60).map(apidoc::text_of).collect(), about)
}

fn outline(root: &Value, schema: &Value, depth: usize, out: &mut Vec<Line>) {
    if depth > 6 || out.len() > 400 {
        return;
    }
    let f = apidoc::flatten(root, schema);
    if let (Some(i), true) = (&f.items, f.props.is_empty()) {
        if depth == 0 {
            let (ty, ..) = describe(root, schema);
            out.push(Line { depth, name: "[ ]".into(), ty, ..Default::default() });
            return outline(root, i, 1, out);
        }
        return outline(root, i, depth, out);
    }
    if f.props.is_empty() {
        if depth == 0 && !f.is_empty() {
            let (ty, enums, about) = describe(root, schema);
            out.push(Line { ty: with_enums(ty, &enums), about, ..Default::default() });
        }
        return;
    }
    for (k, l) in &f.props {
        let p = apidoc::joined(l);
        let (ty, enums, about) = describe(root, &p);
        out.push(Line { depth, name: k.clone(), ty: with_enums(ty, &enums), required: f.required.contains(k), about });
        outline(root, &p, depth + 1, out);
    }
}

fn with_enums(ty: String, enums: &[String]) -> String {
    if enums.is_empty() {
        return ty;
    }
    let l = enums.iter().take(12).cloned().collect::<Vec<_>>().join(" | ");
    format!("{l}{}", if enums.len() > 12 { " | …" } else { "" })
}

pub fn detail(eng: &Engine, key: &str, o: &ModelOptions) -> Result<Detail, String> {
    let (_, d) = apidoc::current(eng).ok_or("Import an API file first")?;
    let i = d.ops.iter().position(|x| x.key == key).ok_or("This endpoint is not in the file")?;
    let m = Matcher::new(&d.ops);
    let rows = apidoc::traffic(eng, &o.hosts, o.in_scope_only);
    let (base, _) = base_of(&d, &m, &o.base, &rows);
    // real values: of this endpoint's newest request that worked, else of any endpoint with that name
    let mut real: HashMap<(String, String), String> = HashMap::new();
    let mut last = None;
    if let Some(b) = &base {
        let calls = seen(&m, b, &rows).calls;
        for (op, id, status, comment) in calls.iter().rev().filter(|c| (200..300).contains(&c.2)).take(400) {
            if comment.starts_with(NO_LOGIN) {
                continue;
            }
            let _ = status;
            let own = *op == i;
            let names: Vec<String> = d.ops[*op].path.split('/').filter_map(|s| s.strip_prefix('{').and_then(|s| s.strip_suffix('}'))).map(str::to_string).collect();
            if !own && names.is_empty() {
                continue;
            }
            let Some(msg) = apidoc::message(eng, *id) else { continue };
            let url = msg.req.request_parts().1.to_string();
            let (p, q) = url.split_once('?').unwrap_or((&url, ""));
            // "id" means something else in every address
            for (n, v) in names.iter().zip(b.strip(p).map(|p| m.values(*op, p)).unwrap_or_default()).filter(|(n, _)| own || n.len() > 2) {
                real.entry(("path".into(), n.clone())).or_insert(crate::params::pct_decode(&v));
            }
            if own && last.is_none() {
                for (k, v) in q.split('&').filter_map(|x| x.split_once('=')) {
                    real.insert(("query".into(), crate::params::pct_decode(k)), crate::params::pct_decode(v));
                }
                last = String::from_utf8(msg.req_body).ok().filter(|b| !b.trim().is_empty() && b.len() < 200_000);
            }
        }
        // nobody asked for one of these yet: an ID from the newest list ("/customers" for "/customers/{id}")
        for (list, name) in lists_of(&d.ops[i].path) {
            let key = ("path".to_string(), name.to_string());
            if real.contains_key(&key) {
                continue;
            }
            let Some(l) = d.ops.iter().position(|x| x.method == "GET" && x.path.trim_end_matches('/') == list) else { continue };
            let from = calls.iter().rev().find(|c| c.0 == l && (200..300).contains(&c.2) && !c.3.starts_with(NO_LOGIN)).and_then(|c| apidoc::message(eng, c.1));
            let what = crate::apichain::thing(list.rsplit('/').next().unwrap_or(""));
            if let Some(v) = from.and_then(|m| serde_json::from_slice::<Value>(&m.body).ok()).and_then(|v| crate::apichain::extract(&v, "", name, &what)) {
                real.insert(key, apidoc::text_of(&v));
            }
        }
    }
    let mut v = detail_of(&d, &d.ops[i], &real, crate::engine::now_ms());
    if let Some(b) = v.body.as_mut() {
        b.last = last;
    }
    v.target = base.as_ref().and_then(Base::target);
    v.base = base;
    Ok(v)
}

/// The addresses that list what a variable stands for: "/a/{x}/b/{y}" gives ("/a", "x") and ("/a/{x}/b", "y").
fn lists_of(path: &str) -> Vec<(&str, &str)> {
    path.match_indices("/{").filter_map(|(i, _)| Some((&path[..i], path[i + 2..].split_once('}')?.0))).filter(|x| !x.0.is_empty()).collect()
}

fn detail_of(d: &ApiDoc, o: &DocOp, real: &HashMap<(String, String), String>, n: u64) -> Detail {
    let root = &d.root;
    let mut fields: Vec<Field> = o
        .params
        .iter()
        // the login has a place of its own
        .filter(|p| !(p.loc == "header" && matches!(p.name.to_ascii_lowercase().as_str(), "authorization" | "accept" | "content-type")) && !o.creds.iter().any(|c| c.loc == p.loc && c.name.eq_ignore_ascii_case(&p.name)))
        .map(|p| {
            let (ty, enums, about) = describe(root, &p.schema);
            let s = apidoc::deref(root, &p.schema);
            let given = p.example.clone().filter(|v| !v.is_null());
            let known = given.is_some() || ["example", "examples", "default", "x-example"].iter().any(|k| s.get(*k).is_some()) || !enums.is_empty();
            let (value, from) = match real.get(&(p.loc.clone(), p.name.clone())) {
                Some(v) => (v.clone(), "traffic"),
                None => (apidoc::text_of(&given.unwrap_or_else(|| apidoc::sample(root, &p.schema, &p.name, n, 0))), if known { "file" } else { "made" }),
            };
            Field { name: p.name.clone(), loc: p.loc.clone(), required: p.required, on: p.required || p.sent, ty, enums, about: if about.is_empty() { p.about.clone() } else { about }, value, from: from.into() }
        })
        .collect();
    // variables the document forgot to describe
    for name in o.path.split('/').filter_map(|s| s.split_once('{').and_then(|x| x.1.split_once('}')).map(|x| x.0)) {
        if !fields.iter().any(|f| f.loc == "path" && f.name == name) {
            let r = real.get(&("path".to_string(), name.to_string()));
            fields.push(Field { name: name.into(), loc: "path".into(), required: true, on: true, ty: "not described in the file".into(), value: r.cloned().unwrap_or_else(|| "1".into()), from: if r.is_some() { "traffic" } else { "made" }.into(), ..Default::default() });
        }
    }
    let place = |l: &str| ["path", "query", "header", "cookie"].iter().position(|x| *x == l).unwrap_or(9);
    fields.sort_by_key(|f| (place(&f.loc), !f.required));
    let body = o.body.as_ref().map(|b| {
        let ex = b.example.clone().filter(|v| !v.is_null());
        let text = |all: bool| apidoc::encode_body(&b.mime, &ex.clone().filter(|_| !all || b.schema.is_null()).unwrap_or_else(|| apidoc::sample_of(root, &b.schema, "", n, 0, all)));
        let mut lines = Vec::new();
        outline(root, &b.schema, 0, &mut lines);
        BodyView { mime: b.mime.clone(), required: b.required, short: text(false), full: text(true), last: None, lines }
    });
    let replies = o
        .replies
        .iter()
        .map(|(status, r)| {
            let (mime, schema) = r.content.iter().find(|c| c.0.contains("json")).or(r.content.first()).cloned().unwrap_or_default();
            let mut lines = Vec::new();
            outline(root, &schema, 0, &mut lines);
            ReplyView { status: status.clone(), mime, about: r.about.clone(), lines }
        })
        .collect();
    Detail { key: o.key.clone(), method: o.method.clone(), path: o.path.clone(), summary: o.summary.clone(), about: o.about.clone(), login: o.login, deprecated: o.deprecated, fields, body, replies, ..Default::default() }
}

// ---------------------------------------------------------------------------- sending

#[derive(Serialize, Clone, Debug, Default)]
pub struct Tried {
    pub entry: u64,
    pub status: u16,
    pub ms: u64,
    /// ok · refused · notfound · invalid · error
    pub verdict: String,
    pub note: String,
    /// where the answer differs from the file
    pub differs: Vec<Differs>,
    /// the file describes this answer, so `differs` means something
    pub described: bool,
}

#[derive(Serialize, Clone, Debug, Default, PartialEq)]
pub struct Differs {
    pub kind: String,
    pub place: String,
    pub doc: String,
    pub seen: String,
    pub level: String,
}

fn differs(d: &ApiDoc, o: &DocOp, status: u16, body: &[u8]) -> (Vec<Differs>, bool) {
    if !d.strict || o.replies.is_empty() {
        return (Vec::new(), false);
    }
    let Some((_, r)) = apidoc::reply_for(o, status) else {
        let known = o.replies.keys().cloned().collect::<Vec<_>>().join(", ");
        return (vec![Differs { kind: "status".into(), place: "status".into(), doc: known, seen: status.to_string(), level: "low".into() }], true);
    };
    let (Some((_, schema)), Ok(v)) = (r.content.iter().find(|c| c.0.contains("json")), serde_json::from_slice::<Value>(body)) else { return (Vec::new(), false) };
    let mut l = Vec::new();
    apidoc::misfits(&d.root, schema, &v, "", false, &mut l, 0);
    // what gives something away comes first
    l.sort_by_key(|m| match m.4 { "high" => 0, "medium" => 1, _ => 2 });
    (l.into_iter().take(60).map(|m| Differs { kind: m.0.into(), place: m.1, doc: m.2, seen: m.3, level: m.4.into() }).collect(), !schema.is_null())
}

pub async fn send(eng: &Engine, key: &str, target: &Target, text: &str, who: &str) -> Result<Tried, String> {
    apisend::check_scope(eng, target)?;
    let w = apisend::who(eng, target, who)?;
    let text = text.replace("\r\n", "\n");
    let text = if text.contains("\n\n") { text } else { format!("{}\n\n", text.trim_end()) };
    eng.coverage.touch(eng, "API endpoints", target, text.as_bytes());
    let g = apisend::send(eng, target, &text, &w, &format!("API · {key}")).await?;
    let (v, note) = crate::apichain::verdict(g.status, &g.body);
    let (differs, described) = apidoc::current(eng).and_then(|(_, d)| d.ops.iter().find(|o| o.key == key).map(|o| differs(&d, o, g.status, &g.body))).unwrap_or_default();
    Ok(Tried { entry: g.entry, status: g.status, ms: g.ms, verdict: v.into(), note, differs, described })
}

// ---------------------------------------------------------------------------- finding the file

/// Downloads `url` with Belchy's client, following redirects on the same site.
/// Returns (final address, status, text).
async fn get(eng: &Engine, url: &str) -> Result<(String, u16, String), String> {
    let mut url = url.to_string();
    for _ in 0..6 {
        let (target, path) = crate::http::parse_absolute(&url).ok_or("Not a valid http(s) address")?;
        let host = target.origin().split("://").nth(1).unwrap_or("").to_string();
        let text = format!("GET {} HTTP/1.1\nHost: {host}\nAccept: application/json, application/yaml, */*\n\n", path.split('#').next().unwrap_or("/"));
        let who = apisend::who(eng, &target, "latest")?;
        let raw = apisend::dress(&crate::http::text_to_message(&text, true, true), &who);
        let ex = crate::client::send(&target, &raw, eng.timeout()).await.map_err(|e| format!("No answer from {}: {e:#}", target.host))?;
        let (head, body) = apidoc::split(&ex.response);
        if let (300..=399, Some(l)) = (ex.status, head.get("location")) {
            url = crate::apiimport::resolve(&url, l).ok_or("The redirect leads nowhere")?;
            continue;
        }
        return Ok((url, ex.status, String::from_utf8_lossy(&body).into_owned()));
    }
    Err("Too many redirects".into())
}

fn site(url: &str) -> String {
    crate::http::parse_absolute(url).map(|(t, _)| t.origin()).unwrap_or_default()
}

/// Loads an API file from its address, or from the address of its documentation page.
pub async fn import_url(eng: &Engine, url: &str) -> Result<apidoc::DocInfo, String> {
    let mut url = url.trim().to_string();
    if !url.contains("://") {
        url = format!("https://{url}");
    }
    let (at, status, text) = get(eng, &url).await?;
    let first = if status == 200 { apidoc::parse(&text, &at).map(|_| ()) } else { Err(format!("{at} answered {status} instead of the file")) };
    if first.is_ok() {
        return keep(eng, &at, text).await;
    }
    let page = text.trim_start().starts_with('<') || status != 200;
    if !page {
        return Err(first.unwrap_err());
    }
    // a documentation page: where does it take the file from?
    let mut todo: Vec<String> = crate::apiimport::links_in(&text).iter().filter_map(|l| crate::apiimport::resolve(&at, l)).collect();
    let mut elsewhere = Vec::new();
    let mut tried = std::collections::HashSet::from([at.clone()]);
    let origin = site(&at);
    let guesses: Vec<String> = crate::apiimport::USUAL.iter().map(|p| format!("{origin}{p}")).collect();
    let mut guessed = false;
    loop {
        if todo.is_empty() {
            if guessed {
                break;
            }
            guessed = true;
            todo = guesses.clone();
        }
        let u = todo.remove(0);
        if !tried.insert(u.clone()) {
            continue;
        }
        if site(&u) != origin {
            elsewhere.push(u);
            continue;
        }
        let Ok((u2, 200, t)) = get(eng, &u).await else { continue };
        if site(&u2) == origin && apidoc::parse(&t, &u2).is_ok() {
            return keep(eng, &u2, t).await;
        }
        if !guessed {
            // a script or a list of files leads on to the next one
            let more: Vec<String> = crate::apiimport::links_in(&t).iter().filter_map(|l| crate::apiimport::resolve(if u.ends_with(".js") { &at } else { &u }, l)).collect();
            todo.extend(more);
            if tried.len() > 25 {
                todo.clear();
            }
        }
    }
    Err(match elsewhere.first() {
        Some(e) => format!("No API file was found on {origin}. The page points to {e}: load that address instead."),
        None => format!("No API file was found at this address, in the page or at the {} usual places on {origin}. Open the page in your browser through Belchy: files it loads appear under Import › Seen in the traffic.", crate::apiimport::USUAL.len()),
    })
}

/// Stores the file, with the files it refers to when they are on the same site.
async fn keep(eng: &Engine, url: &str, text: String) -> Result<apidoc::DocInfo, String> {
    let path = url.split(['?', '#']).next().unwrap_or("");
    let name = path.rsplit('/').next().filter(|s| !s.is_empty()).unwrap_or("API file").to_string();
    let mut text = text;
    if let Some(root) = apidoc::to_json(&text) {
        let mut b = crate::apiimport::Bundle::new(root, &name);
        while let Some(n) = b.next() {
            let v = match crate::apiimport::resolve(url, &n) {
                Some(u) => get(eng, &u).await.ok().filter(|g| g.1 == 200 && site(&g.0) == site(url)).and_then(|g| apidoc::to_json(&g.2)),
                None => None,
            };
            b.give(&n, v);
        }
        if let Some(v) = b.finish() {
            text = v.to_string();
        }
    }
    apidoc::store(eng, &name, url, text)
}

/// Loads an API file from the disk, with the files it refers to in its own folder.
pub fn import_path(eng: &Engine, path: &str) -> Result<apidoc::DocInfo, String> {
    const MAX: u64 = 60 * 1024 * 1024;
    let p = std::path::Path::new(path);
    let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let size = std::fs::metadata(p).map_err(|e| format!("Can't open {name}: {e}"))?.len();
    if size > MAX {
        return Err(format!("{name} is {} MB: too large for an API file", size / 1024 / 1024));
    }
    let b = std::fs::read(p).map_err(|e| format!("Can't read {name}: {e}"))?;
    let mut text = String::from_utf8_lossy(&b).into_owned();
    if let (Some(root), Some(dir)) = (apidoc::to_json(&text), p.parent().and_then(|d| d.canonicalize().ok())) {
        let mut b = crate::apiimport::Bundle::new(root, &name);
        while let Some(n) = b.next() {
            // links on the disk could still lead out of the folder
            let f = dir.join(&n).canonicalize().ok().filter(|f| f.starts_with(&dir) && std::fs::metadata(f).is_ok_and(|m| m.is_file() && m.len() < MAX));
            b.give(&n, f.and_then(|f| std::fs::read(f).ok()).and_then(|t| apidoc::to_json(&String::from_utf8_lossy(&t))));
        }
        if let Some(v) = b.finish() {
            text = v.to_string();
        }
    }
    apidoc::store(eng, &name, &name, text)
}

/// How many endpoints each group has.
#[cfg(test)]
fn groups(v: &View) -> std::collections::BTreeMap<&str, usize> {
    v.rows.iter().fold(std::collections::BTreeMap::new(), |mut m, r| {
        *m.entry(r.group.as_str()).or_default() += 1;
        m
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn lists_for_the_ids() {
        assert_eq!(super::lists_of("/a/{x}/b/{y}/c"), vec![("/a", "x"), ("/a/{x}/b", "y")]);
        assert!(super::lists_of("/{x}").is_empty() && super::lists_of("/a/{x").is_empty());
    }

    use std::collections::BTreeMap;
    use super::*;

    const DOC: &str = r##"
openapi: 3.0.3
info: { title: Shop }
servers: [{ url: "https://api.shop.test/v1" }]
security: [{ key: [] }]
components:
  securitySchemes: { key: { type: apiKey, in: query, name: api_key }, b: { type: http, scheme: basic }, o: { type: oauth2 } }
  schemas:
    Pet: { type: object, required: [id], properties: { id: { type: integer }, tag: { type: string, enum: [cat, dog] }, owner: { type: object, properties: { mail: { type: string, format: email } } } } }
paths:
  /pets:
    get: { tags: [pets], parameters: [{ name: limit, in: query, schema: { type: integer, minimum: 1, maximum: 50 }, description: How many }, { name: api_key, in: query, schema: { type: string } }], responses: { 200: { description: Fine, content: { application/json: { schema: { type: array, items: { $ref: "#/components/schemas/Pet" } } } } } } }
    post: { tags: [pets], requestBody: { required: true, content: { application/json: { schema: { $ref: "#/components/schemas/Pet" } } } }, responses: { 201: { description: made } } }
  /pets/{petId}:
    get: { responses: { 200: { description: ok, content: { application/json: { schema: { $ref: "#/components/schemas/Pet" } } } } } }
"##;

    fn row(id: u64, method: &str, path: &str, status: u16, comment: &str) -> Summary {
        Summary { comment: comment.into(), ..apidoc::tests::row(id, method, &format!("https://api.shop.test{path}"), status, "application/json") }
    }

    #[test]
    fn endpoints_with_what_is_known() {
        let d = apidoc::parse(DOC, "").unwrap();
        let m = Matcher::new(&d.ops);
        let t: Vec<Summary> = vec![row(1, "GET", "/v1/pets", 200, ""), row(2, "GET", "/v1/pets", 500, ""), row(3, "GET", "/v1/pets", 200, &format!("{NO_LOGIN} · open")), row(4, "GET", "/v1/pets/7", 404, "")];
        let (b, from) = base_of(&d, &m, "", &t);
        assert_eq!((b.as_ref().unwrap().path.as_str(), from), ("/v1", "traffic"));
        assert_eq!(base_of(&d, &m, "", &[]).1, "file");
        assert_eq!(base_of(&d, &m, "http://127.0.0.1:81/x", &t).0.unwrap(), Base { origin: "http://127.0.0.1:81".into(), path: "/x".into() });
        let issues: Vec<Found> = vec![("https://api.shop.test/v1/pets?x=1".into(), Severity::Low, Some("POST".into()), None), ("https://api.shop.test/v1/pets".into(), Severity::High, Some("POST".into()), None), ("https://api.shop.test/v1/pets/9".into(), Severity::Medium, None, None), ("https://api.shop.test/v1/pets".into(), Severity::Info, None, None), ("https://other.test/v1/pets".into(), Severity::High, None, None)];
        let v = build(&d, &m, b.as_ref(), &t, &issues);
        let get = |k: &str| v.rows.iter().find(|r| r.key == k).unwrap();
        let l = get("GET /pets");
        assert_eq!((l.called, l.last, l.status, l.ok, l.open.as_str(), l.open_id, l.issues), (2, Some(2), 500, Some(1), "open", Some(3), 0));
        assert_eq!((get("POST /pets").issues, get("POST /pets").worst.as_str(), get("POST /pets").needs.clone()), (2, "high", vec!["body".to_string()]));
        assert_eq!((get("GET /pets/{petId}").issues, get("GET /pets/{petId}").status), (1, 404));
        assert_eq!(groups(&v), BTreeMap::from([("", 1), ("pets", 2)]));
        let s: Vec<(&str, &str, &str)> = v.schemes.iter().map(|s| (s.kind.as_str(), s.loc.as_str(), s.name.as_str())).collect();
        assert_eq!(s, vec![("key", "query", "api_key"), ("basic", "header", "Authorization"), ("bearer", "header", "Authorization")]);
    }

    #[test]
    fn details_of_an_endpoint() {
        let d = apidoc::parse(DOC, "").unwrap();
        let op = |k: &str| d.ops.iter().find(|o| o.key == k).unwrap();
        let l = detail_of(&d, op("GET /pets"), &HashMap::new(), 1);
        assert_eq!(l.fields.len(), 1, "the key is part of the login: {:?}", l.fields);
        assert_eq!((l.fields[0].ty.as_str(), l.fields[0].about.as_str(), l.fields[0].value.as_str()), ("integer, 1 to 50", "How many", "10"));
        assert_eq!((l.replies[0].about.as_str(), l.replies[0].lines[0].ty.as_str(), l.replies[0].lines[1].name.as_str(), l.replies[0].lines[1].required), ("Fine", "list of object", "id", true));
        assert_eq!(l.replies[0].lines.iter().map(|x| x.depth).collect::<Vec<_>>(), vec![0, 1, 1, 1, 2]);
        let c = detail_of(&d, op("POST /pets"), &HashMap::new(), 1);
        let b = c.body.unwrap();
        assert!(!b.short.contains("tag") && b.full.contains("\"tag\": \"cat\"") && b.full.contains("mail"), "{} {}", b.short, b.full);
        let one = detail_of(&d, op("GET /pets/{petId}"), &HashMap::from([(("path".to_string(), "petId".to_string()), "77".to_string())]), 1);
        assert_eq!((one.fields[0].value.as_str(), one.fields[0].from.as_str(), one.fields[0].required), ("77", "traffic", true));
    }

    #[test]
    fn answers_against_the_file() {
        let d = apidoc::parse(DOC, "").unwrap();
        let o = d.ops.iter().find(|o| o.key == "GET /pets/{petId}").unwrap();
        assert_eq!(differs(&d, o, 200, br#"{"id":1,"tag":"cat"}"#), (vec![], true));
        let (l, _) = differs(&d, o, 200, br#"{"tag":"bird","passwordHash":"x"}"#);
        assert_eq!((l[0].place.as_str(), l[0].level.as_str(), l.len()), ("passwordHash", "high", 3));
        assert_eq!(differs(&d, o, 500, b"").0[0].seen, "500");
    }
}
