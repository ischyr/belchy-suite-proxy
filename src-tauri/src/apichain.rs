//! "Right order": which endpoint gives the ID another one needs, and calling them in that order
//! with real, fresh IDs, so a test doesn't end at "404 not found".
//!
//! A link is learned in two ways. Seen: the value in `/orders/57/pay` stood in an earlier answer
//! of `POST /orders`. By name: `/orders/{id}` sits under `/orders`, so whatever creates or lists
//! orders gives the ID. Seen links win.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tauri::Emitter;

use crate::apidoc::{self, Base, DocOp, Matcher};
use crate::apisend::{self, Got, Who};
use crate::apispec::{self, SpecOptions};
use crate::engine::Engine;
use crate::http::Target;

#[derive(Clone, Debug)]
pub struct Op {
    pub doc: DocOp,
    pub base: Base,
    /// requests in History, oldest first
    pub history: Vec<u64>,
    pub documented: bool,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Link {
    #[serde(skip)]
    pub to: usize,
    pub name: String,
    /// path · query · body
    pub place: String,
    #[serde(skip)]
    pub from: usize,
    /// where the ID stands in that answer ("data.id", "[].id"); empty = to be found
    pub at: String,
    /// how often the traffic showed it
    pub seen: usize,
    /// calling it makes a new object
    pub creates: bool,
}

pub struct Model {
    pub ops: Vec<Op>,
    pub links: Vec<Link>,
    pub root: Value,
    pub note: String,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(default)]
pub struct ModelOptions {
    pub hosts: Vec<String>,
    pub in_scope_only: bool,
    pub base: String,
}

impl Default for ModelOptions {
    fn default() -> Self {
        Self { hosts: Vec::new(), in_scope_only: true, base: String::new() }
    }
}

pub(crate) fn norm(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase()
}

/// "orders" → "order", "orderId" / "order_id" → "order"
pub(crate) fn thing(s: &str) -> String {
    let n = norm(s);
    for end in ["uuid", "guid", "ids", "id", "key", "slug", "number", "code", "ref"] {
        if let Some(b) = n.strip_suffix(end) {
            if b.len() > 1 {
                return singular(b);
            }
        }
    }
    singular(&n)
}

pub(crate) fn singular(n: &str) -> String {
    if n.len() < 4 || n.ends_with("ss") {
        n.to_string()
    } else if let Some(b) = n.strip_suffix("ies") {
        format!("{b}y")
    } else if n.ends_with("ses") || n.ends_with("xes") || n.ends_with("ches") || n.ends_with("shes") {
        n[..n.len() - 2].to_string()
    } else {
        n.strip_suffix('s').unwrap_or(n).to_string()
    }
}

pub(crate) fn id_like(name: &str) -> bool {
    let n = norm(name);
    n == "id" || ["Id", "ID", "_id", "-id", "Uuid", "_uuid", "uuid", "guid", "_ref", "_key"].iter().any(|e| name.ends_with(e)) && n.len() > 2
}

pub(crate) fn segs(path: &str) -> Vec<&str> {
    path.split('/').filter(|s| !s.is_empty()).collect()
}

/// (variable, the path in front of it) for each `{…}` of a path
fn vars(path: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut before = String::new();
    for s in segs(path) {
        if let (Some(a), Some(b)) = (s.find('{'), s.find('}')) {
            if a < b {
                out.push((s[a + 1..b].to_string(), before.clone()));
            }
        }
        before.push('/');
        before.push_str(s);
    }
    out
}

pub(crate) fn last_word(path: &str) -> Option<&str> {
    segs(path).into_iter().rev().find(|s| !s.contains('{'))
}

fn leaf_paths(v: &Value, at: String, out: &mut Vec<(String, String)>, depth: usize) {
    if depth > 6 || out.len() > 600 {
        return;
    }
    match v {
        Value::Object(o) => {
            for (k, x) in o {
                leaf_paths(x, if at.is_empty() { k.clone() } else { format!("{at}.{k}") }, out, depth + 1);
            }
        }
        Value::Array(a) => a.iter().take(60).for_each(|x| leaf_paths(x, format!("{at}[]"), out, depth + 1)),
        Value::String(s) if !s.is_empty() && s.len() < 200 => out.push((at, s.clone())),
        Value::Number(n) => out.push((at, n.to_string())),
        _ => {}
    }
}

/// The ID in an answer: at the known place, else the best-named one near the top.
pub(crate) fn extract(v: &Value, at: &str, name: &str, what: &str) -> Option<Value> {
    fn follow<'a>(v: &'a Value, at: &str) -> Option<&'a Value> {
        let mut cur = v;
        for part in at.split('.') {
            let key = part.trim_end_matches("[]");
            if !key.is_empty() {
                cur = cur.get(key)?;
            }
            for _ in 0..part.matches("[]").count() {
                cur = cur.as_array()?.first()?;
            }
        }
        (cur.is_string() || cur.is_number()).then_some(cur)
    }
    if !at.is_empty() {
        if let Some(x) = follow(v, at) {
            return Some(x.clone());
        }
    }
    let want = [norm(name), format!("{what}id"), "id".into(), format!("{what}uuid"), "uuid".into(), "guid".into(), format!("{what}key"), format!("{what}number"), format!("{what}code"), "slug".into(), "key".into(), "reference".into()];
    // level by level: the outer object's ID, not the ID of something inside it
    let mut level: Vec<&Value> = vec![v];
    for _ in 0..5 {
        for w in &want {
            for x in &level {
                if let Some((_, y)) = x.as_object().and_then(|o| o.iter().find(|(k, y)| norm(k) == *w && (y.is_string() || y.is_number()))) {
                    return Some(y.clone());
                }
            }
        }
        let mut next = Vec::new();
        for x in level {
            match x {
                Value::Object(o) => next.extend(o.values().filter(|y| y.is_object() || y.is_array())),
                Value::Array(a) => next.extend(a.iter().take(1)),
                _ => {}
            }
        }
        level = next;
    }
    None
}

fn ok_status(s: u16) -> bool {
    (200..300).contains(&s)
}

/// Documented and observed endpoints together, with their links.
pub fn build(eng: &Engine, o: &ModelOptions) -> Model {
    let mut ops: Vec<Op> = Vec::new();
    let mut root = Value::Null;
    let mut note = String::new();
    let spec = apispec::build(eng, &SpecOptions { hosts: o.hosts.clone(), in_scope_only: o.in_scope_only, include_pages: false, title: String::new() });
    let doc = apidoc::current(eng);
    let mut matcher = None;
    let mut bases = Vec::new();
    if let Some((_, d)) = &doc {
        let m = Matcher::new(&d.ops);
        let rows = apidoc::traffic(eng, &o.hosts, o.in_scope_only);
        bases = apidoc::find_bases(d, &m, &o.base, &apidoc::seen_paths(&rows));
        let base = bases.first().cloned().or_else(|| d.servers.iter().find(|s| s.contains("://")).and_then(|s| Base::parse(s))).unwrap_or_default();
        if base.origin.is_empty() {
            note = "The document doesn’t say where the API runs, and nothing in the traffic fits it. Type the API address above.".into();
        } else if bases.is_empty() {
            note = format!("Nothing in the traffic fits this document yet. The address comes from the document: {}{}", base.origin, base.path);
        }
        ops.extend(d.ops.iter().map(|x| Op { doc: x.clone(), base: base.clone(), history: Vec::new(), documented: true }));
        root = d.root.clone();
        matcher = Some(m);
    }
    for e in &spec.endpoints {
        if e.statuses.iter().all(|s| matches!(s, 404 | 405 | 410 | 501)) {
            continue;
        }
        // which documented endpoint is this? Asked with a real path, not with the template
        let real = e.history_ids.iter().rev().find_map(|id| eng.with_entry(*id, |x| crate::http::request_line_parts(&x.request).1));
        let known = matcher.as_ref().zip(real).and_then(|(m, p)| bases.iter().filter(|b| b.origin == e.server).find_map(|b| m.find(&e.method, b.strip(&p)?)));
        match known {
            Some(i) => {
                ops[i].history.extend(&e.history_ids);
                ops[i].history.sort_unstable();
            }
            None => {
                let d = apidoc::openapi_op(&Value::Null, &e.path, &e.method, &Value::Null, &e.operation);
                ops.push(Op { doc: d, base: Base { origin: e.server.clone(), path: String::new() }, history: e.history_ids.clone(), documented: false });
            }
        }
    }
    let links = links(&ops, &root, &|id| apidoc::message(eng, id));
    Model { ops, links, root, note }
}

type Read<'a> = &'a dyn Fn(u64) -> Option<apidoc::Msg>;

/// The ID-like inputs of an endpoint: (name, place, path in front of it)
fn inputs(op: &Op, root: &Value) -> Vec<(String, String, String)> {
    let mut v: Vec<(String, String, String)> = vars(&op.doc.path).into_iter().map(|(n, b)| (n, "path".to_string(), b)).collect();
    v.extend(op.doc.params.iter().filter(|p| p.loc == "query" && id_like(&p.name) && norm(&p.name) != "id").map(|p| (p.name.clone(), "query".to_string(), String::new())));
    if let Some(b) = &op.doc.body {
        v.extend(apidoc::flatten(root, &b.schema).props.into_iter().filter(|(k, _)| id_like(k) && norm(k) != "id").map(|(k, _)| (k, "body".to_string(), String::new())));
    }
    v
}

fn links(ops: &[Op], root: &Value, read: Read) -> Vec<Link> {
    let mut out: Vec<Link> = Vec::new();
    let creates = |o: &Op| o.doc.method == "POST" || o.doc.method == "PUT" && !o.doc.path.contains('{');

    // ---- seen in the traffic
    let mut index: HashMap<String, Vec<(usize, String, u64)>> = HashMap::new();
    let mut texts: HashMap<u64, (String, Vec<(String, String)>)> = HashMap::new();
    let mut size = 0;
    for (i, o) in ops.iter().enumerate() {
        for id in o.history.iter().rev().take(10) {
            let Some(m) = read(*id) else { continue };
            let path = m.req.request_parts().1.to_string();
            let mut sent = Vec::new();
            if let Ok(v) = serde_json::from_slice::<Value>(&m.req_body) {
                leaf_paths(&v, String::new(), &mut sent, 0);
            }
            if ok_status(m.resp.status()) && size < 300_000 {
                let mut l = Vec::new();
                if let Ok(v) = serde_json::from_slice::<Value>(&m.body) {
                    leaf_paths(&v, String::new(), &mut l, 0);
                }
                let own: HashSet<&str> = path.split(['/', '?', '&', '=']).collect();
                for (at, val) in l {
                    let key = at.rsplit(['.', ']']).next().unwrap_or("").to_string();
                    // short numbers are everywhere: only when the field is called an ID
                    let telling = val.len() >= 8 && !val.contains(' ') || id_like(&key) || matches!(norm(&key).as_str(), "key" | "slug" | "number" | "code" | "reference" | "ref" | "token");
                    if telling && !own.contains(val.as_str()) && !sent.iter().any(|s| s.1 == val) {
                        index.entry(val).or_default().push((i, at, *id));
                        size += 1;
                    }
                }
            }
            texts.insert(*id, (path, sent));
        }
    }
    for (i, o) in ops.iter().enumerate() {
        let one = Matcher::new(std::slice::from_ref(&o.doc));
        let want = inputs(o, root);
        let mut count: BTreeMap<(String, String, usize, String), usize> = BTreeMap::new();
        for id in o.history.iter().rev().take(10) {
            let Some((path, sent)) = texts.get(id) else { continue };
            let (p, q) = path.split_once('?').unwrap_or((path, ""));
            let vals = o.base.strip(p).map(|p| one.values(0, p)).unwrap_or_default();
            for (k, (name, place, _)) in want.iter().enumerate() {
                let val = match place.as_str() {
                    "path" => vals.get(k).map(|v| crate::params::pct_decode(v)),
                    "query" => q.split('&').filter_map(|x| x.split_once('=')).find(|x| crate::params::pct_decode(x.0) == *name).map(|x| crate::params::pct_decode(x.1)),
                    _ => sent.iter().find(|x| x.0 == *name).map(|x| x.1.clone()),
                };
                let Some(val) = val.filter(|v| !v.is_empty()) else { continue };
                let mut here: HashSet<(usize, String)> = HashSet::new();
                for (from, at, when) in index.get(&val).into_iter().flatten() {
                    let short = val.len() < 6;
                    // "3" in some other list is no proof
                    let fits = !short || {
                        let key = at.rsplit(['.', ']']).next().unwrap_or("");
                        let t = thing(name);
                        norm(key) == norm(name) || last_word(&ops[*from].doc.path).is_some_and(|w| thing(w) == t || t == "id") || thing(key) == t && t != "id"
                    };
                    if *when < *id && *from != i && fits && here.insert((*from, at.clone())) {
                        *count.entry((name.clone(), place.clone(), *from, at.clone())).or_default() += 1;
                    }
                }
            }
        }
        for ((name, place, from, at), seen) in count {
            // one place per answer: the most frequent
            match out.iter_mut().find(|l| l.to == i && l.name == name && l.place == place && l.from == from) {
                Some(l) if l.seen >= seen => {}
                Some(l) => {
                    l.seen = seen;
                    l.at = at;
                }
                None => out.push(Link { to: i, name, place, from, at, seen, creates: creates(&ops[from]) }),
            }
        }
    }

    // ---- by name
    for (i, o) in ops.iter().enumerate() {
        for (name, place, before) in inputs(o, root) {
            let mut found: Vec<usize> = Vec::new();
            let same_api = |x: &Op| x.base.origin == o.base.origin;
            if place == "path" {
                let full = format!("{}{before}", o.base.path);
                let shape = |p: &str| segs(p).iter().map(|s| if s.contains('{') { "{}".to_string() } else { s.to_ascii_lowercase() }).collect::<Vec<_>>();
                let want = shape(&full);
                found = ops.iter().enumerate().filter(|(j, x)| *j != i && same_api(x) && !want.is_empty() && matches!(x.doc.method.as_str(), "GET" | "POST") && shape(&format!("{}{}", x.base.path, x.doc.path)) == want && !want.last().is_some_and(|w| w == "{}")).map(|x| x.0).collect();
            }
            if found.is_empty() {
                let t = thing(&name);
                if t != "id" && t.len() > 1 {
                    found = ops.iter().enumerate().filter(|(j, x)| *j != i && same_api(x) && matches!(x.doc.method.as_str(), "GET" | "POST") && !x.doc.path.trim_end_matches('/').ends_with('}') && last_word(&x.doc.path).is_some_and(|w| thing(w) == t)).map(|x| x.0).collect();
                }
            }
            for from in found {
                // an address that needs the very ID it should give is no help
                if ops[from].doc.path.starts_with(&o.doc.path) && ops[from].doc.path != o.doc.path || out.iter().any(|l| l.to == i && l.name == name && l.place == place && l.from == from) {
                    continue;
                }
                out.push(Link { to: i, name: name.clone(), place: place.clone(), from, at: String::new(), seen: 0, creates: creates(&ops[from]) });
            }
        }
    }
    out
}

impl Model {
    /// Where this input comes from. `fresh`: rather a new object than an existing one.
    fn pick(&self, to: usize, name: &str, place: &str, fresh: bool) -> Option<&Link> {
        let depth = |l: &Link| vars(&self.ops[l.from].doc.path).len();
        self.links.iter().filter(|l| l.to == to && l.name == name && l.place == place && (fresh || !l.creates)).min_by_key(|l| (l.creates != fresh, l.seen == 0, depth(l), usize::MAX - l.seen, l.from))
    }

    /// The order to call them in: create, read, change, delete (inner things before outer ones).
    fn rank(&self, i: usize) -> (u8, usize, usize) {
        let o = &self.ops[i];
        let v = vars(&o.doc.path).len();
        let gives = self.links.iter().any(|l| l.from == i);
        match o.doc.method.as_str() {
            "POST" if gives && !o.doc.path.trim_end_matches('/').ends_with('}') => (0, v, i),
            "GET" | "HEAD" => (1, v, i),
            "DELETE" => (3, 99 - v, i),
            _ => (2, v, i),
        }
    }

    pub fn order(&self) -> Vec<usize> {
        let mut l: Vec<usize> = (0..self.ops.len()).collect();
        l.sort_by_key(|i| self.rank(*i));
        // a create that needs another create's ID comes after it
        let creates: Vec<usize> = l.iter().copied().filter(|i| self.rank(*i).0 == 0).collect();
        let mut done: Vec<usize> = Vec::new();
        fn visit(m: &Model, i: usize, set: &[usize], done: &mut Vec<usize>, path: &mut Vec<usize>) {
            if done.contains(&i) || path.contains(&i) {
                return;
            }
            path.push(i);
            for (name, place, _) in inputs(&m.ops[i], &m.root) {
                if let Some(l) = m.pick(i, &name, &place, true) {
                    if set.contains(&l.from) {
                        visit(m, l.from, set, done, path);
                    }
                }
            }
            path.pop();
            done.push(i);
        }
        for i in &creates {
            visit(self, *i, &creates, &mut done, &mut Vec::new());
        }
        let mut rest: Vec<usize> = l.into_iter().filter(|i| !done.contains(i)).collect();
        // what was created last is deleted first: an order before its customer
        let made = |i: usize| vars(&self.ops[i].doc.path).last().and_then(|v| self.pick(i, &v.0, "path", true)).filter(|l| l.creates).and_then(|l| done.iter().position(|x| *x == l.from));
        rest.sort_by_key(|i| if self.rank(*i).0 == 3 { (1, usize::MAX - made(*i).map_or(0, |p| p + 1)) } else { (0, 0) });
        done.extend(rest);
        done
    }
}

// ---------------------------------------------------------------------------- what the page shows

#[derive(Serialize, Clone, Debug)]
pub struct InputView {
    pub name: String,
    pub place: String,
    /// "POST /orders", empty when nothing gives it
    pub from: String,
    pub at: String,
    pub seen: usize,
    pub creates: bool,
    /// the other endpoints that give it
    pub others: Vec<String>,
}

#[derive(Serialize, Clone, Debug)]
pub struct OpView {
    pub key: String,
    pub method: String,
    pub path: String,
    pub origin: String,
    pub base: String,
    pub summary: String,
    pub documented: bool,
    pub login: Option<bool>,
    pub called: usize,
    pub last: Option<u64>,
    pub inputs: Vec<InputView>,
    /// endpoints that use an ID from this one
    pub gives: usize,
    pub leaves: bool,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct ModelView {
    pub ops: Vec<OpView>,
    pub note: String,
}

fn key_of(o: &Op) -> String {
    format!("{} {}{}{}", o.doc.method, o.base.origin, o.base.path, o.doc.path)
}

fn ends_session(o: &Op) -> bool {
    let p = norm(&o.doc.path);
    ["logout", "signout", "logoff", "revoke"].iter().any(|w| p.contains(w))
}

pub fn view(m: &Model, fresh: bool) -> ModelView {
    let ops = m
        .order()
        .into_iter()
        .map(|i| {
            let o = &m.ops[i];
            let inputs = inputs(o, &m.root)
                .into_iter()
                .filter_map(|(name, place, _)| {
                    let l = m.pick(i, &name, &place, fresh).or_else(|| m.pick(i, &name, &place, true));
                    if l.is_none() && place != "path" {
                        return None;
                    }
                    let show = |l: &Link| format!("{} {}", m.ops[l.from].doc.method, m.ops[l.from].doc.path);
                    Some(InputView {
                        from: l.map(show).unwrap_or_default(),
                        at: l.map(|l| l.at.clone()).unwrap_or_default(),
                        seen: l.map_or(0, |l| l.seen),
                        creates: l.is_some_and(|l| l.creates),
                        others: m.links.iter().filter(|x| x.to == i && x.name == name && x.place == place && Some(*x) != l).map(show).collect(),
                        name,
                        place,
                    })
                })
                .collect();
            OpView {
                key: key_of(o),
                method: o.doc.method.clone(),
                path: o.doc.path.clone(),
                origin: o.base.origin.clone(),
                base: o.base.path.clone(),
                summary: o.doc.summary.clone(),
                documented: o.documented,
                login: o.doc.login,
                called: o.history.len(),
                last: o.history.last().copied(),
                inputs,
                gives: m.links.iter().filter(|l| l.from == i).map(|l| l.to).collect::<HashSet<_>>().len(),
                leaves: ends_session(o),
            }
        })
        .collect();
    ModelView { ops, note: m.note.clone() }
}

// ---------------------------------------------------------------------------- calling

#[derive(Deserialize, Clone, Debug)]
#[serde(default)]
pub struct RunSpec {
    pub options: ModelOptions,
    /// endpoints to call (`OpView::key`)
    pub keys: Vec<String>,
    pub who: String,
    /// make new objects; else only IDs that exist already
    pub fresh: bool,
    /// correct refused requests by reading the errors
    pub learn: bool,
    /// delete what the run created
    pub cleanup: bool,
    pub delay_ms: u64,
    /// requests written by hand on the Endpoints page, by document key ("GET /orders/{id}")
    pub texts: HashMap<String, String>,
}

impl Default for RunSpec {
    fn default() -> Self {
        Self { options: Default::default(), keys: Vec::new(), who: "latest".into(), fresh: true, learn: true, cleanup: false, delay_ms: 0, texts: HashMap::new() }
    }
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct Used {
    pub name: String,
    pub value: String,
    pub from: String,
    /// a real ID from an answer of this run
    pub real: bool,
    /// the ID as the API gave it: "41" and 41 are not the same everywhere
    #[serde(skip)]
    raw: Value,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct CallRow {
    pub n: usize,
    pub key: String,
    pub method: String,
    pub path: String,
    pub url: String,
    /// asked · needed · cleanup
    pub why: String,
    pub used: Vec<Used>,
    /// ok · refused · notfound · invalid · error · skipped
    pub verdict: String,
    pub note: String,
    pub status: u16,
    pub ms: u64,
    pub entry: u64,
    /// requests it took to learn the right body
    pub learned: usize,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct RunReport {
    pub sent: usize,
    pub stopped: bool,
    pub error: Option<String>,
    pub created: usize,
    pub left: usize,
}

struct Answer {
    body: Value,
    location: String,
    row: usize,
}

struct Runner<'a> {
    eng: &'a Engine,
    m: &'a Model,
    spec: &'a RunSpec,
    who: HashMap<String, Who>,
    answers: HashMap<usize, Result<Answer, String>>,
    busy: Vec<usize>,
    rows: Vec<CallRow>,
    id: u64,
    job: Option<crate::jobs::Handle>,
    total: usize,
    sent: usize,
    emit: &'a (dyn Fn(&CallRow) + Sync),
}

const MAX_SENT: usize = 1500;

pub(crate) fn verdict(status: u16, body: &[u8]) -> (&'static str, String) {
    match status {
        401 => ("refused", "wants a login".into()),
        403 => ("refused", "not allowed for this account".into()),
        404 | 410 => ("notfound", "not found".into()),
        405 => ("notfound", "method not allowed".into()),
        429 => ("error", "too many requests: add a delay".into()),
        400..=499 => ("invalid", "the server didn’t accept the input".into()),
        500.. => ("error", "the server failed".into()),
        _ if crate::apiteach::refused(status, body) => ("invalid", "the answer says it failed".into()),
        _ => ("ok", String::new()),
    }
}

impl<'a> Runner<'a> {
    fn cancelled(&self) -> bool {
        crate::runctl::cancelled(self.id)
    }

    fn who(&mut self, t: &Target) -> Result<(), String> {
        if !self.who.contains_key(&t.origin()) {
            apisend::check_scope(self.eng, t)?;
            let w = apisend::who(self.eng, t, &self.spec.who)?;
            self.who.insert(t.origin(), w);
        }
        Ok(())
    }

    /// The ID from another endpoint's answer, calling it when that hasn't happened yet.
    async fn value(&mut self, l: &Link) -> Result<Used, String> {
        let from = &self.m.ops[l.from];
        let label = format!("{} {}", from.doc.method, from.doc.path);
        if self.busy.contains(&l.from) {
            return Err(format!("{label} needs this ID itself"));
        }
        if !self.answers.contains_key(&l.from) {
            self.call(l.from, "needed").await;
        }
        match self.answers.get(&l.from) {
            Some(Ok(a)) => {
                let what = thing(&l.name);
                let what = if what == "id" { last_word(&from.doc.path).map(thing).unwrap_or(what) } else { what };
                let v = extract(&a.body, &l.at, &l.name, &what).or_else(|| {
                    // 201 with nothing but the new address
                    let p = a.location.split(['?', '#']).next().unwrap_or("").trim_end_matches('/');
                    let s = p.rsplit('/').next().unwrap_or("");
                    (l.creates && !s.is_empty() && p.contains('/')).then(|| json!(crate::params::pct_decode(s)))
                });
                match v {
                    Some(v) => Ok(Used { name: l.name.clone(), value: apidoc::text_of(&v), from: format!("step {}: {label}", a.row), real: true, raw: v }),
                    None if a.body.as_array().is_some_and(|x| x.is_empty()) || a.body.as_object().is_some_and(|o| o.values().any(|x| x.as_array().is_some_and(|x| x.is_empty()))) => Err(format!("{label} returned an empty list")),
                    None => Err(format!("no ID in the answer of {label}")),
                }
            }
            Some(Err(e)) => Err(format!("{label}: {e}")),
            None => Err(format!("{label} was not called")),
        }
    }

    fn sample(&self, i: usize) -> Option<(String, String)> {
        let o = &self.m.ops[i];
        // the newest one that worked, else the newest
        let ids: Vec<u64> = o.history.iter().rev().take(10).copied().collect();
        let st = |id: &u64| self.eng.with_entry(*id, |e| e.status.unwrap_or(0)).unwrap_or(0);
        let id = ids.iter().find(|i| ok_status(st(i))).or(ids.first())?;
        self.eng.with_entry(*id, |e| {
            let bs = crate::http::split_head(&e.request);
            let head = crate::http::Head::parse(&e.request[..bs]);
            let (body, _) = crate::http::decode_body(&head, &e.request[bs..]);
            let drop = ["content-length", "transfer-encoding", "content-encoding", "if-none-match", "if-modified-since"];
            let login = ["cookie", "authorization", "x-api-key", "api-key", "apikey", "x-auth-token", "x-access-token"];
            let keep_login = matches!(self.spec.who.as_str(), "" | "asis");
            let mut t = head.first.clone();
            for (k, v) in &head.headers {
                let l = k.to_ascii_lowercase();
                if !drop.contains(&l.as_str()) && (keep_login || !login.contains(&l.as_str())) {
                    t.push_str(&format!("\n{k}: {v}"));
                }
            }
            (t, String::from_utf8(body).unwrap_or_else(|_| "\u{0}".into()))
        })
    }

    /// Builds the request of an endpoint with real IDs in it.
    async fn prepare(&mut self, i: usize) -> Result<(String, Vec<Used>), String> {
        let m = self.m;
        let o = &m.ops[i];
        if let Some(t) = self.spec.texts.get(&o.doc.key).filter(|_| o.documented) {
            return Ok((t.replace("\r\n", "\n"), Vec::new()));
        }
        let mut used: Vec<Used> = Vec::new();
        let sample = self.sample(i);
        let mut real: HashMap<(String, String), Value> = HashMap::new();
        let old: HashMap<String, String> = sample.as_ref().map(|(t, _)| {
            let p = t.split_whitespace().nth(1).unwrap_or("").split('?').next().unwrap_or("").to_string();
            let one = Matcher::new(std::slice::from_ref(&o.doc));
            vars(&o.doc.path).into_iter().map(|v| v.0).zip(o.base.strip(&p).map(|p| one.values(0, p)).unwrap_or_default()).map(|(k, v)| (k, crate::params::pct_decode(&v))).collect()
        }).unwrap_or_default();
        for (name, place, _) in inputs(o, &m.root) {
            let link = m.pick(i, &name, &place, self.spec.fresh).cloned();
            let mut why = String::new();
            if let Some(l) = link {
                match self.value(&l).await {
                    Ok(u) => {
                        real.insert((name.clone(), place.clone()), u.raw.clone());
                        used.push(u);
                        continue;
                    }
                    Err(e) => why = e,
                }
            } else if !self.spec.fresh && m.pick(i, &name, &place, true).is_some() {
                why = "only a new object gives this ID: turn on “Create new objects”".into();
            }
            if place != "path" {
                continue;
            }
            // no real ID: what the traffic or the document has
            let given = old.get(&name).cloned().map(|v| (v, "your traffic")).or_else(|| o.doc.params.iter().find(|p| p.loc == "path" && p.name == name).and_then(|p| p.example.clone().or_else(|| p.schema.get("example").cloned())).map(|v| (apidoc::text_of(&v), "the document’s example")));
            match given {
                Some((v, from)) => {
                    used.push(Used { name: name.clone(), value: v.clone(), from: if why.is_empty() { from.into() } else { format!("{from} ({why})") }, ..Default::default() });
                    real.insert((name, place), json!(v));
                }
                None => return Err(if why.is_empty() { format!("nothing gives {{{name}}}: no endpoint creates or lists it") } else { format!("no {{{name}}}: {why}") }),
            }
        }
        let path_values: HashMap<String, String> = real.iter().filter(|((_, p), _)| p != "body").map(|((n, _), v)| (n.clone(), apidoc::text_of(v))).collect();
        let n = crate::engine::now_ms().wrapping_add(self.sent as u64);
        let body_ids: Vec<(String, Value)> = real.iter().filter(|((_, p), _)| p == "body").map(|((n, _), v)| (n.clone(), v.clone())).collect();
        // a request that was really made beats one built from the document
        if let Some((head, body)) = sample {
            if body == "\u{0}" {
                return Err("its body is binary (an upload): send it from Repeater".into());
            }
            let mut lines: Vec<String> = head.split('\n').map(str::to_string).collect();
            let old_url = lines[0].split_whitespace().nth(1).unwrap_or("/").to_string();
            let mut p = format!("{}{}", o.base.path, o.doc.path);
            for (k, v) in &path_values {
                p = p.replace(&format!("{{{k}}}"), &crate::tools::url_encode(v, false));
            }
            if let Some((_, q)) = old_url.split_once('?') {
                let q: Vec<String> = q.split('&').map(|x| {
                    let k = crate::params::pct_decode(x.split('=').next().unwrap_or(""));
                    match real.get(&(k, "query".to_string())) {
                        Some(v) => format!("{}={}", x.split('=').next().unwrap_or(""), crate::tools::url_encode(&apidoc::text_of(v), false)),
                        None => x.to_string(),
                    }
                }).collect();
                p = format!("{p}?{}", q.join("&"));
            }
            lines[0] = format!("{} {p} HTTP/1.1", o.doc.method);
            let body = replace_fields(&body, &body_ids);
            return Ok((format!("{}\n\n{body}", lines.join("\n")), used));
        }
        let mut t = apidoc::build_request(&m.root, &o.doc, &o.base, &path_values, None, n);
        if !body_ids.is_empty() {
            if let Some((h, b)) = t.split_once("\n\n") {
                t = format!("{h}\n\n{}", replace_fields(b, &body_ids));
            }
        }
        Ok((t, used))
    }

    fn call(&mut self, i: usize, why: &'a str) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            if self.answers.contains_key(&i) {
                // it already ran because something else needed it
                return;
            }
            self.busy.push(i);
            let prep = self.prepare(i).await;
            self.busy.retain(|x| *x != i);
            let o = &self.m.ops[i];
            let mut row = CallRow { key: key_of(o), method: o.doc.method.clone(), path: o.doc.path.clone(), why: why.into(), ..Default::default() };
            let res = match prep {
                Err(e) => {
                    row.verdict = "skipped".into();
                    row.note = e.clone();
                    Err(e)
                }
                Ok((text, used)) => {
                    row.used = used;
                    row.url = text.split_whitespace().nth(1).unwrap_or("").to_string();
                    self.send(i, &mut row, text).await
                }
            };
            row.n = self.rows.len() + 1;
            (self.emit)(&row);
            let n = row.n;
            self.rows.push(row);
            self.answers.insert(i, res.map(|(body, location)| Answer { body, location, row: n }));
        })
    }

    async fn send(&mut self, i: usize, row: &mut CallRow, text: String) -> Result<(Value, String), String> {
        let o = &self.m.ops[i];
        let fail = |row: &mut CallRow, v: &str, e: String| {
            row.verdict = v.into();
            row.note = e.clone();
            Err(e)
        };
        if let Some(j) = &self.job {
            j.gate(|| crate::runctl::cancelled(self.id)).await;
            j.label(&format!("{} {}", o.doc.method, o.doc.path));
        }
        if self.cancelled() {
            return fail(row, "skipped", "stopped".into());
        }
        if self.sent >= MAX_SENT {
            return fail(row, "skipped", format!("the run already sent {MAX_SENT} requests"));
        }
        let Some(target) = o.base.target() else { return fail(row, "skipped", "no API address: type it above".into()) };
        if let Err(e) = self.who(&target) {
            return fail(row, "skipped", e);
        }
        if self.spec.delay_ms > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(self.spec.delay_ms.min(10_000))).await;
        }
        let who = &self.who[&target.origin()];
        self.eng.coverage.touch(self.eng, "API order", &target, text.as_bytes());
        self.sent += 1;
        let Got { status, entry, ms, head, body, .. } = match apisend::send(self.eng, &target, &text, who, &format!("Right order · {}", row.why)).await {
            Ok(g) => g,
            Err(e) => return fail(row, "error", e),
        };
        row.status = status;
        row.entry = entry;
        row.ms = ms;
        let (v, note) = verdict(status, &body);
        row.verdict = v.into();
        row.note = note;
        if v == "ok" {
            return Ok((serde_json::from_slice(&body).unwrap_or(Value::Null), head.get("location").unwrap_or("").to_string()));
        }
        // the server says what is wrong with the body: listen to it
        let writes = matches!(o.doc.method.as_str(), "POST" | "PUT" | "PATCH");
        let ct = text.split("\n\n").next().unwrap_or("").to_ascii_lowercase();
        if self.spec.learn && v == "invalid" && writes && !ct.contains("multipart/") && !crate::apiteach::problems(&head, &body).is_empty() {
            let id = self.id;
            let spec = crate::apiteach::TeachSpec { target: Some(target.clone()), request: text, max: 16, ..Default::default() };
            let cancelled = move || crate::runctl::cancelled(id);
            let quiet = |_: &crate::apiteach::Learned| {};
            let ctx = crate::apiteach::Ctx { eng: self.eng, target: &target, who, comment: "Right order", find: None, cancelled: &cancelled, job: None, on_step: &quiet };
            let l = crate::apiteach::learn(&ctx, &spec).await;
            self.sent += l.steps.len();
            row.learned = l.steps.len();
            row.status = if l.status > 0 { l.status } else { row.status };
            row.entry = if l.entry > 0 { l.entry } else { row.entry };
            if l.ok {
                row.verdict = "ok".into();
                row.note = format!("refused at first, corrected in {} more request{}", l.steps.len(), if l.steps.len() == 1 { "" } else { "s" });
                return Ok((serde_json::from_slice(&l.body).unwrap_or(Value::Null), l.location));
            }
            let said = l.steps.last().and_then(|s| s.said.first().cloned()).unwrap_or_default();
            row.note = if said.is_empty() { l.note } else { format!("refused: {said}") };
        }
        Err(format!("{} {}", row.status, row.note).trim().to_string())
    }
}

fn replace_fields(body: &str, ids: &[(String, Value)]) -> String {
    if ids.is_empty() {
        return body.to_string();
    }
    if let Ok(mut v) = serde_json::from_str::<Value>(body) {
        for (k, x) in ids {
            if let Some(slot) = v.get_mut(k) {
                // keep the type that is there: from real traffic, or from the document
                *slot = match (&*slot, x) {
                    (Value::String(_), x) => json!(apidoc::text_of(x)),
                    (Value::Number(_), Value::String(t)) => t.parse::<i64>().map_or_else(|_| x.clone(), |n| json!(n)),
                    _ => x.clone(),
                };
            }
        }
        return if body.trim_start().contains('\n') { serde_json::to_string_pretty(&v) } else { serde_json::to_string(&v) }.unwrap_or_else(|_| body.to_string());
    }
    body.split('&')
        .map(|p| {
            let k = p.split('=').next().unwrap_or("");
            match ids.iter().find(|x| x.0 == crate::params::pct_decode(k)) {
                Some((_, v)) => format!("{k}={}", crate::tools::url_encode(&apidoc::text_of(v), false)),
                None => p.to_string(),
            }
        })
        .collect::<Vec<_>>()
        .join("&")
}

pub async fn run(eng: &Engine, id: u64, spec: RunSpec) {
    let m = tokio::task::block_in_place(|| build(eng, &spec.options));
    let want: HashSet<&String> = spec.keys.iter().collect();
    let list: Vec<usize> = m.order().into_iter().filter(|i| want.contains(&key_of(&m.ops[*i]))).collect();
    let target = list.first().map(|i| m.ops[*i].base.origin.clone()).unwrap_or_default();
    let job = crate::jobs::begin(crate::jobs::Start { kind: "apichain", id: id.to_string(), title: "Call in the right order".into(), target, view: "apispec", total: list.len() as u64, unit: "endpoints", ..Default::default() });
    let emit = |r: &CallRow| {
        let _ = eng.app.emit("apichain:row", (id, r));
    };
    let mut r = Runner { eng, m: &m, spec: &spec, who: HashMap::new(), answers: HashMap::new(), busy: Vec::new(), rows: Vec::new(), id, job: Some(job.handle()), total: list.len(), sent: 0, emit: &emit };
    let mut rep = RunReport::default();
    if list.is_empty() {
        rep.error = Some("None of these endpoints is known any more: refresh the list".into());
    }
    for (k, i) in list.iter().enumerate() {
        if r.cancelled() {
            rep.stopped = true;
            break;
        }
        if ends_session(&m.ops[*i]) && r.answers.len() + 1 < r.total.max(2) {
            let o = &m.ops[*i];
            let row = CallRow { n: r.rows.len() + 1, key: key_of(o), method: o.doc.method.clone(), path: o.doc.path.clone(), why: "asked".into(), verdict: "skipped".into(), note: "it would end the login: call it on its own".into(), ..Default::default() };
            emit(&row);
            r.rows.push(row);
        } else {
            r.call(*i, "asked").await;
        }
        job.handle().progress(k + 1, list.len());
        job.handle().found(r.rows.iter().filter(|x| x.verdict == "ok").count());
    }
    // ---- put it back
    let made: Vec<usize> = m.order().into_iter().filter(|i| m.rank(*i).0 == 0 && matches!(r.answers.get(i), Some(Ok(_)))).collect();
    rep.created = made.len();
    if spec.cleanup {
        for i in m.order().into_iter().filter(|i| m.ops[*i].doc.method == "DELETE") {
            let Some(l) = vars(&m.ops[i].doc.path).last().and_then(|v| m.pick(i, &v.0, "path", true)).cloned() else { continue };
            if l.creates && made.contains(&l.from) && !matches!(r.answers.get(&i), Some(Ok(_))) {
                r.answers.remove(&i);
                r.call(i, "cleanup").await;
            }
        }
    }
    // by the clean-up, or by a DELETE that was asked for
    let gone = made.iter().filter(|c| (0..m.ops.len()).any(|i| m.ops[i].doc.method == "DELETE" && matches!(r.answers.get(&i), Some(Ok(_))) && vars(&m.ops[i].doc.path).last().and_then(|v| m.pick(i, &v.0, "path", true)).is_some_and(|l| l.from == **c))).count();
    rep.left = rep.created.saturating_sub(gone);
    rep.sent = r.sent;
    rep.stopped |= crate::runctl::cancelled(id);
    job.end(rep.stopped, rep.error.clone());
    crate::runctl::finish(id);
    let _ = eng.app.emit("apichain:done", (id, &rep));
}

// ---------------------------------------------------------------------------- one request

#[derive(Serialize, Clone, Debug, Default)]
pub struct Filled {
    pub request: String,
    pub used: Vec<Used>,
    pub steps: Vec<CallRow>,
    pub note: String,
}

/// Puts real IDs into a request from an editor.
pub async fn fill(eng: &Engine, target: &Target, text: &str, who: &str, fresh: bool) -> Result<Filled, String> {
    apisend::check_scope(eng, target)?;
    let text = text.replace("\r\n", "\n");
    let first = text.lines().next().unwrap_or("").to_string();
    let mut it = first.split_whitespace();
    let (method, url) = (it.next().unwrap_or("GET").to_ascii_uppercase(), it.next().unwrap_or("/").to_string());
    let (path, query) = url.split_once('?').map(|(a, b)| (a.to_string(), Some(b.to_string()))).unwrap_or((url.clone(), None));
    let opts = ModelOptions { hosts: vec![target.host.clone()], in_scope_only: false, base: String::new() };
    let (m, i) = tokio::task::block_in_place(|| {
        let mut m = build(eng, &opts);
        let origin = target.origin();
        let here: Vec<usize> = (0..m.ops.len()).filter(|i| m.ops[*i].base.origin == origin).collect();
        let docs: Vec<DocOp> = here.iter().map(|i| m.ops[*i].doc.clone()).collect();
        let mm = Matcher::new(&docs);
        let mut at = here.iter().map(|i| m.ops[*i].base.clone()).collect::<Vec<_>>();
        at.dedup();
        let hit = at.iter().find_map(|b| b.strip(&path).and_then(|p| mm.find(&method, p)).map(|k| here[k])).filter(|i| m.ops[*i].base.strip(&path).is_some());
        let i = hit.unwrap_or_else(|| {
            // never seen: work out the IDs in it from their looks
            let (tpl, _) = apispec::template(&path);
            m.ops.push(Op { doc: DocOp { key: format!("{method} {tpl}"), method: method.clone(), path: tpl, ..Default::default() }, base: Base { origin, path: String::new() }, history: Vec::new(), documented: false });
            m.links = links(&m.ops, &m.root, &|id| apidoc::message(eng, id));
            m.ops.len() - 1
        });
        (m, i)
    });
    let spec = RunSpec { options: opts, who: who.into(), fresh, ..Default::default() };
    let id = crate::engine::now_ms();
    let quiet = |_: &CallRow| {};
    let mut r = Runner { eng, m: &m, spec: &spec, who: HashMap::new(), answers: HashMap::new(), busy: vec![i], rows: Vec::new(), id, job: None, total: 1, sent: 0, emit: &quiet };
    let mut out = Filled::default();
    let mut path_new = format!("{}{}", m.ops[i].base.path, m.ops[i].doc.path);
    let old = Matcher::new(std::slice::from_ref(&m.ops[i].doc)).values(0, m.ops[i].base.strip(&path).unwrap_or(&path));
    let mut ids = Vec::new();
    let mut missing = Vec::new();
    let mut q_ids: Vec<(String, String)> = Vec::new();
    let want = inputs(&m.ops[i], &m.root);
    for (k, (name, place, _)) in want.iter().enumerate() {
        let got = match m.pick(i, name, place, fresh).cloned() {
            Some(l) => r.value(&l).await,
            None if place == "path" => Err(if !fresh && m.pick(i, name, place, true).is_some() { "only creating one gives this ID".into() } else { "no endpoint is known that gives it".into() }),
            None => continue,
        };
        match (got, place.as_str()) {
            (Ok(u), "path") => {
                path_new = path_new.replace(&format!("{{{name}}}"), &crate::tools::url_encode(&u.value, false));
                out.used.push(u);
            }
            (Ok(u), p) => {
                if p == "query" {
                    q_ids.push((name.clone(), u.value.clone()));
                } else {
                    ids.push((name.clone(), u.raw.clone()));
                }
                out.used.push(u);
            }
            (Err(e), "path") => {
                path_new = path_new.replace(&format!("{{{name}}}"), old.get(k).map(String::as_str).unwrap_or("1"));
                missing.push(format!("{name}: {e}"));
            }
            _ => {}
        }
    }
    out.steps = r.rows.clone();
    let (head, body) = text.split_once("\n\n").unwrap_or((text.trim_end(), ""));
    let q = query.map(|q| {
        let l: Vec<String> = q.split('&').map(|x| {
            let k = x.split('=').next().unwrap_or("");
            q_ids.iter().find(|y| y.0 == crate::params::pct_decode(k)).map(|y| format!("{k}={}", crate::tools::url_encode(&y.1, false))).unwrap_or(x.to_string())
        }).collect();
        format!("?{}", l.join("&"))
    }).unwrap_or_default();
    let new_first = format!("{} {path_new}{q} {}", method, it.next().unwrap_or("HTTP/1.1"));
    out.request = format!("{}\n\n{}", head.replacen(&first, &new_first, 1), replace_fields(body, &ids));
    out.note = if want.is_empty() { "There is no ID in this request to fill in.".into() } else { missing.join(" · ") };
    Ok(out)
}

/// A real ID for a field like `customerId`, from an endpoint that lists customers. Only reads.
pub async fn find_id(eng: &Engine, model: &tokio::sync::OnceCell<Model>, target: &Target, name: String, who: &Who) -> Option<(Value, String)> {
    let m = model.get_or_init(|| async { tokio::task::block_in_place(|| build(eng, &ModelOptions { hosts: vec![target.host.clone()], in_scope_only: false, base: String::new() })) }).await;
    let t = thing(&name);
    if t == "id" || t.len() < 2 {
        return None;
    }
    let from = m.ops.iter().filter(|o| o.doc.method == "GET" && o.base.origin == target.origin() && !o.doc.path.contains('{') && last_word(&o.doc.path).is_some_and(|w| thing(w) == t)).min_by_key(|o| o.history.is_empty())?;
    let text = format!("GET {}{} HTTP/1.1\nHost: {}\nAccept: application/json\n\n", from.base.path, from.doc.path, from.base.origin.split("://").nth(1).unwrap_or(""));
    let g = apisend::send(eng, target, &text, who, "Learn an endpoint · looking for an ID").await.ok()?;
    let v: Value = serde_json::from_slice(&g.body).ok()?;
    ok_status(g.status).then(|| extract(&v, "", &name, &t)).flatten().map(|v| (v, format!("from GET {}", from.doc.path)))
}

// ---------------------------------------------------------------------------- documented logins

#[derive(Serialize, Clone, Debug, Default)]
pub struct LoginRow {
    pub key: String,
    pub method: String,
    pub path: String,
    /// open · other · closed · error
    pub verdict: String,
    pub before: u16,
    pub status: u16,
    pub size: usize,
    pub id: u64,
    pub original: u64,
    pub note: String,
}

/// Sends GET requests that worked once more, without the login the document asks for.
pub async fn check_logins(eng: &Engine, id: u64, ids: Vec<u64>, base: String) {
    let job = crate::jobs::begin(crate::jobs::Start { kind: "apilogin", id: id.to_string(), title: "Documented logins".into(), target: format!("{} endpoints", ids.len()), view: "apispec", total: ids.len() as u64, unit: "requests", ..Default::default() });
    let h = job.handle();
    let doc = apidoc::current(eng).map(|x| x.1);
    let mut open = 0;
    let mut stopped = false;
    for (k, orig) in ids.iter().enumerate() {
        h.gate(|| crate::runctl::cancelled(id)).await;
        if crate::runctl::cancelled(id) {
            stopped = true;
            break;
        }
        let Some((target, raw, resp)) = eng.with_entry(*orig, |e| (e.target.clone(), e.request.clone(), e.response.clone().unwrap_or_default())) else { continue };
        let (method, path, _) = crate::http::request_line_parts(&raw);
        let mut row = LoginRow { method: method.clone(), path: path.clone(), original: *orig, before: crate::http::status_of(&resp), ..Default::default() };
        let mut text = String::from_utf8_lossy(&raw).replace("\r\n", "\n");
        if let Some(d) = &doc {
            let m = Matcher::new(&d.ops);
            let one = std::collections::BTreeMap::from([(target.origin(), std::collections::BTreeSet::from([(method.clone(), path.clone())]))]);
            let hit = apidoc::find_bases(d, &m, &base, &one).iter().find_map(|b| m.find(&method, b.strip(&path)?));
            if let Some(op) = hit.map(|i| &d.ops[i]) {
                row.key = op.key.clone();
                row.path = op.path.clone();
                for c in &op.creds {
                    text = without(&text, c);
                }
            }
        }
        if row.method != "GET" {
            continue;
        }
        let res = match apisend::check_scope(eng, &target) {
            Ok(()) => apisend::send(eng, &target, &text, &Who::Nobody, crate::apitry::NO_LOGIN).await,
            Err(e) => Err(e),
        };
        match res {
            Err(e) => {
                row.verdict = "error".into();
                row.note = e;
            }
            Ok(g) => {
                row.id = g.entry;
                row.status = g.status;
                row.size = g.body.len();
                let new = eng.with_entry(g.entry, |e| e.response.clone().unwrap_or_default()).unwrap_or_default();
                let old_len = crate::authz::decoded_len(&resp);
                let v = crate::authz::compare(row.before, old_len, g.status, g.body.len(), "", &resp, &new);
                (row.verdict, row.note) = match v {
                    crate::authz::Verdict::Bypassed if ok_status(g.status) => ("open".into(), "the same answer without a login".into()),
                    crate::authz::Verdict::Unclear if ok_status(g.status) => ("other".into(), format!("{} without a login, but another answer ({} bytes instead of {old_len})", g.status, g.body.len())),
                    _ => ("closed".into(), format!("{} without a login", g.status)),
                };
                open += (row.verdict == "open") as usize;
                apisend::note(eng, &g, format!("{} · {}", crate::apitry::NO_LOGIN, row.verdict));
            }
        }
        let _ = eng.app.emit("apilogin:row", (id, &row));
        h.progress(k + 1, ids.len());
        h.found(open);
    }
    job.end(stopped, None);
    crate::runctl::finish(id);
    let _ = eng.app.emit("apilogin:done", (id, stopped));
}

/// The request without this credential.
fn without(text: &str, c: &apidoc::Cred) -> String {
    let (head, body) = text.split_once("\n\n").unwrap_or((text, ""));
    let mut lines: Vec<String> = head.split('\n').map(str::to_string).collect();
    match c.loc.as_str() {
        "header" => lines = lines.into_iter().enumerate().filter(|(i, l)| *i == 0 || !l.split(':').next().unwrap_or("").trim().eq_ignore_ascii_case(&c.name)).map(|x| x.1).collect(),
        "query" => {
            let mut it: Vec<String> = lines[0].split(' ').map(str::to_string).collect();
            if let Some(u) = it.get_mut(1) {
                if let Some((p, q)) = u.clone().split_once('?') {
                    let q: Vec<&str> = q.split('&').filter(|x| !x.split('=').next().unwrap_or("").eq_ignore_ascii_case(&c.name)).collect();
                    *u = if q.is_empty() { p.to_string() } else { format!("{p}?{}", q.join("&")) };
                }
            }
            lines[0] = it.join(" ");
        }
        _ => {}
    }
    format!("{}\n\n{body}", lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::Head;

    fn op(key: &str, history: &[u64], body: Option<Value>) -> Op {
        let (m, p) = key.split_once(' ').unwrap();
        Op { doc: DocOp { key: key.into(), method: m.into(), path: p.into(), body: body.map(|s| apidoc::Body { mime: "application/json".into(), schema: s, ..Default::default() }), ..Default::default() }, base: Base { origin: "https://a.test".into(), path: String::new() }, history: history.to_vec(), documented: false }
    }
    fn msg(first: &str, sent: &str, body: &str) -> apidoc::Msg {
        apidoc::Msg { req: Head::parse(format!("{first} HTTP/1.1\r\n\r\n").as_bytes()), req_body: sent.into(), resp: Head::parse(b"HTTP/1.1 200 OK\r\n\r\n"), body: body.into() }
    }
    fn model(ops: Vec<Op>, read: Read) -> Model {
        let links = links(&ops, &Value::Null, read);
        Model { ops, links, root: Value::Null, note: String::new() }
    }
    fn from<'a>(m: &'a Model, key: &str, name: &str, place: &str, fresh: bool) -> Option<(&'a str, &'a str, usize)> {
        let i = m.ops.iter().position(|o| o.doc.key == key).unwrap();
        m.pick(i, name, place, fresh).map(|l| (m.ops[l.from].doc.key.as_str(), l.at.as_str(), l.seen))
    }

    #[test]
    fn links_by_name() {
        let c = json!({ "type": "object", "properties": { "customerId": { "type": "integer" }, "note": { "type": "string" } } });
        let m = model(vec![op("GET /orders/{id}", &[], None), op("POST /orders/{id}/pay", &[], None), op("DELETE /customers/{customerId}", &[], None), op("POST /orders", &[], Some(c)), op("GET /orders", &[], None), op("POST /customers", &[], None), op("GET /misc/{thing}", &[], None), op("DELETE /orders/{id}/items/{itemId}", &[], None), op("POST /orders/{id}/items", &[], None)], &|_| None);
        assert_eq!(from(&m, "GET /orders/{id}", "id", "path", true).unwrap().0, "POST /orders");
        assert_eq!(from(&m, "GET /orders/{id}", "id", "path", false).unwrap().0, "GET /orders");
        assert_eq!(from(&m, "POST /orders/{id}/pay", "id", "path", true).unwrap().0, "POST /orders");
        assert_eq!(from(&m, "POST /orders", "customerId", "body", true).unwrap().0, "POST /customers");
        assert_eq!(from(&m, "DELETE /orders/{id}/items/{itemId}", "itemId", "path", true).unwrap().0, "POST /orders/{id}/items");
        assert!(from(&m, "GET /misc/{thing}", "thing", "path", true).is_none());
        // customers before orders before items; reading before changing before deleting
        let o: Vec<&str> = m.order().into_iter().map(|i| m.ops[i].doc.key.as_str()).collect();
        let at = |k: &str| o.iter().position(|x| *x == k).unwrap();
        assert!(at("POST /customers") < at("POST /orders") && at("POST /orders") < at("POST /orders/{id}/items"), "{o:?}");
        assert!(at("GET /orders/{id}") < at("POST /orders/{id}/pay") && at("POST /orders/{id}/pay") < at("DELETE /orders/{id}/items/{itemId}"));
        assert_eq!(o.last().unwrap(), &"DELETE /customers/{customerId}");
    }

    #[test]
    fn links_from_traffic() {
        // the invoice's ID comes from another endpoint, under another name
        let read = |id: u64| {
            Some(match id {
                1 => msg("POST /checkout", "{\"cart\":1}", r#"{"result":{"invoiceRef":"inv_9f31c2aa"},"total":57}"#),
                2 => msg("GET /billing/inv_9f31c2aa", "", r#"{"ref":"inv_9f31c2aa"}"#),
                3 => msg("GET /stats", "", r#"{"page":7,"rows":57}"#),
                4 => msg("GET /orders/57", "", r#"{"id":57}"#),
                5 => msg("GET /orders", "", r#"{"data":[{"id":57}]}"#),
                6 => msg("GET /orders/57", "", r#"{"id":57}"#),
                _ => return None,
            })
        };
        let m = model(vec![op("GET /billing/{x}", &[2], None), op("POST /checkout", &[1], None), op("GET /stats", &[3], None), op("GET /orders/{id}", &[4, 6], None), op("GET /orders", &[5], None)], &read);
        assert_eq!(from(&m, "GET /billing/{x}", "x", "path", true), Some(("POST /checkout", "result.invoiceRef", 1)));
        // 57 rows in the statistics are not order 57
        assert_eq!(from(&m, "GET /orders/{id}", "id", "path", false), Some(("GET /orders", "data[].id", 1)));
        assert!(!m.links.iter().any(|l| m.ops[l.from].doc.key == "GET /stats"));
    }

    #[test]
    fn finds_the_id_in_an_answer() {
        let x = |v: Value, at: &str, name: &str, what: &str| extract(&v, at, name, what).map(|v| apidoc::text_of(&v));
        assert_eq!(x(json!({ "data": { "id": 5, "customer": { "id": 9 } } }), "", "id", "order").as_deref(), Some("5"));
        assert_eq!(x(json!({ "customer": { "id": 9 }, "orderId": "o1" }), "", "id", "order").as_deref(), Some("o1"));
        assert_eq!(x(json!([{ "uuid": "u" }]), "[].uuid", "id", "order").as_deref(), Some("u"));
        assert_eq!(x(json!({ "items": [{ "_id": "a" }] }), "", "orderId", "order").as_deref(), Some("a"));
        assert_eq!(x(json!({ "items": [] }), "", "id", "order"), None);
        assert_eq!((thing("orders"), thing("order_id"), thing("categories"), thing("address")), ("order".into(), "order".into(), "category".into(), "address".into()));
    }

    #[test]
    fn puts_ids_into_bodies() {
        let ids = [("customerId".to_string(), json!(7))];
        assert_eq!(replace_fields(r#"{"customerId":1,"a":2}"#, &ids), r#"{"customerId":7,"a":2}"#);
        assert_eq!(replace_fields(r#"{"customerId":"1"}"#, &ids), r#"{"customerId":"7"}"#);
        assert_eq!(replace_fields("a=1&customerId=3", &ids), "a=1&customerId=7");
        assert_eq!(replace_fields("plain", &ids), "plain");
        let c = apidoc::Cred { loc: "query".into(), name: "key".into() };
        assert_eq!(without("GET /a?key=1&b=2 HTTP/1.1\nHost: x\n\n", &c), "GET /a?b=2 HTTP/1.1\nHost: x\n\n");
        assert_eq!(without("GET /a?key=1 HTTP/1.1\nX-K: 1\n\n", &c), "GET /a HTTP/1.1\nX-K: 1\n\n");
    }
}
