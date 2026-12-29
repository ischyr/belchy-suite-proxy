//! API crawler: starts with the GET endpoints that are known, reads IDs and links out of the JSON
//! answers, calls what they lead to, and goes on until nothing new appears. It only ever sends GET.
//!
//! `Core` decides what to ask next and learns from the answers; it sends nothing itself, so the
//! tests run it against a made-up API. `run` does the sending.

use std::collections::{HashMap, HashSet, VecDeque};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tauri::Emitter;

use crate::apichain::{self, id_like, last_word, norm, segs, singular, thing, ModelOptions};
use crate::apidoc;
use crate::apisend::{self, Who};
use crate::engine::Engine;
use crate::http::{Head, Target};

#[derive(Deserialize, Clone, Debug)]
#[serde(default)]
pub struct CrawlSpec {
    pub options: ModelOptions,
    pub who: String,
    /// requests per endpoint: with different IDs
    pub per: usize,
    /// requests in all
    pub max: usize,
    /// also try addresses next to the known ones (`/orders` lists 57 → `/orders/57`)
    pub guess: bool,
    /// start with addresses from the page's scripts too
    pub scripts: bool,
    pub delay_ms: u64,
}

impl Default for CrawlSpec {
    fn default() -> Self {
        Self { options: Default::default(), who: "latest".into(), per: 3, max: 500, guess: true, scripts: true, delay_ms: 0 }
    }
}

/// How an address came up.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum How {
    Start,
    Link,
    Id,
    Guess,
}

impl How {
    fn name(self) -> &'static str {
        match self {
            How::Start => "start",
            How::Link => "link",
            How::Id => "id",
            How::Guess => "guess",
        }
    }
}

/// An endpoint: `/api/orders/{orderId}` on one origin.
#[derive(Clone, Debug)]
struct Tpl {
    origin: String,
    path: String,
    /// traffic · document · script · new
    source: &'static str,
    calls: usize,
}

#[derive(Clone, Debug)]
pub struct Ask {
    tpl: usize,
    /// path and query
    pub url: String,
    pub origin: String,
    pub how: How,
    /// "ID 57 from GET /api/orders"
    pub from: String,
    /// for a guess: the same address with a word that can't exist in it
    pub junk: Option<String>,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct CrawlRow {
    pub n: usize,
    /// "GET https://api…/orders/{orderId}"
    pub key: String,
    pub method: String,
    pub origin: String,
    pub path: String,
    pub url: String,
    pub source: String,
    pub how: String,
    pub from: String,
    /// ok · refused · notfound · invalid · error · other (only other methods) · same (answers like a made-up address) · notcalled
    pub verdict: String,
    pub note: String,
    pub status: u16,
    pub ms: u64,
    pub size: usize,
    pub entry: u64,
    /// new IDs and links in the answer
    pub ids: usize,
    pub links: usize,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct CrawlReport {
    pub sent: usize,
    pub stopped: bool,
    pub error: Option<String>,
    /// why it ended, when it wasn't because nothing new appeared
    pub reason: String,
    pub waiting: usize,
}

#[derive(Clone, Debug)]
struct Id {
    what: String,
    value: String,
}

/// An address an answer names with another method (`"cancel": {"href": …, "method": "POST"}`).
#[derive(Clone, Debug, PartialEq)]
pub struct Named {
    pub method: String,
    pub origin: String,
    pub path: String,
    pub url: String,
    pub from: String,
}

pub struct Core {
    tpls: Vec<Tpl>,
    ids: Vec<Id>,
    seen_ids: HashSet<(String, String)>,
    seen_urls: HashSet<String>,
    /// real requests first, then links and IDs, guesses last
    queue: [VecDeque<Ask>; 3],
    named: HashSet<(String, String)>,
    allowed: HashSet<String>,
    per: usize,
    guess: bool,
}

const MAX_TPLS: usize = 3000;
const MAX_IDS: usize = 5000;
const LINK_WORDS: &[&str] = &["href", "url", "uri", "link", "links", "next", "prev", "previous", "self", "first", "last", "nextlink", "location", "endpoint", "path", "resource"];
const STATIC_EXT: &[&str] = &["css", "js", "mjs", "png", "jpg", "jpeg", "gif", "svg", "ico", "woff", "woff2", "ttf", "webp", "avif", "mp4", "webm", "mp3", "pdf", "zip", "html", "htm"];
/// names around a list, not the name of what is in it
const WRAPPERS: &[&str] = &["data", "items", "results", "result", "content", "rows", "records", "list", "values", "value", "embedded", "entries", "hits", "nodes", "edges", "node", "objects", "elements", "response", "payload", "page"];

fn plural(w: &str) -> String {
    if let Some(b) = w.strip_suffix('y').filter(|b| !b.ends_with(['a', 'e', 'i', 'o', 'u'])) {
        format!("{b}ies")
    } else if w.ends_with(['s', 'x']) || w.ends_with("ch") || w.ends_with("sh") {
        format!("{w}es")
    } else {
        format!("{w}s")
    }
}

fn enc(v: &str) -> String {
    crate::tools::url_encode(v, false)
}

pub(crate) fn is_var(s: &str) -> bool {
    s.contains('{')
}

pub(crate) fn version(s: &str) -> bool {
    s.len() > 1 && s.starts_with(['v', 'V']) && s[1..].chars().all(|c| c.is_ascii_digit() || c == '.')
}

/// Does this real path fit the template?
pub(crate) fn fits(tpl: &str, path: &str) -> bool {
    let (t, p) = (segs(tpl), segs(path));
    t.len() == p.len()
        && t.iter().zip(&p).all(|(a, b)| match (a.find('{'), a.rfind('}')) {
            (Some(i), Some(j)) if i < j => b.len() > i + a.len() - j - 1 && b.starts_with(&a[..i]) && b.ends_with(&a[j + 1..]),
            _ => a == b,
        })
}

pub(crate) fn shape(p: &str) -> Vec<String> {
    segs(p).iter().map(|s| if is_var(s) { "{}".into() } else { s.to_ascii_lowercase() }).collect()
}

struct Found {
    /// (what it identifies, value, at the top or in the list itself, not in something inside it)
    ids: Vec<(String, String, bool)>,
    links: Vec<String>,
    /// method, address
    named: Vec<(String, String)>,
}

fn read(v: &Value, own: &str) -> Found {
    let mut f = Found { ids: Vec::new(), links: Vec::new(), named: Vec::new() };
    walk(v, own, own, "", 0, &mut f);
    f
}

fn link_like(key: &str, s: &str) -> bool {
    if s.len() > 800 || s.len() < 2 || s.contains([' ', '\n', '<', '>', '"']) || s.starts_with("//") {
        return false;
    }
    let k = norm(key);
    let named = LINK_WORDS.iter().any(|w| k == *w || k.ends_with(w));
    let l = s.to_ascii_lowercase();
    if l.starts_with("http://") || l.starts_with("https://") {
        return true;
    }
    s.starts_with('/') && (named || l.contains("/api/") || l.starts_with("/v1/") || l.starts_with("/v2/") || l.starts_with("/v3/"))
}

fn walk(v: &Value, what: &str, own: &str, key: &str, depth: usize, f: &mut Found) {
    if depth > 9 || f.ids.len() > 4000 || f.links.len() > 4000 {
        return;
    }
    match v {
        Value::Array(a) => {
            for x in a.iter().take(200) {
                match x {
                    // "itemIds": [4, 9]
                    Value::Number(_) | Value::String(_) if norm(key).ends_with("ids") && norm(key).len() > 3 => scalar(&singular(&norm(key)), x, what, own, f),
                    Value::String(s) if link_like(key, s) => f.links.push(s.clone()),
                    _ => walk(x, what, own, key, depth + 1, f),
                }
            }
        }
        Value::Object(o) => {
            // HAL and friends say which method a link wants
            let href = o.iter().find(|(k, _)| matches!(norm(k).as_str(), "href" | "url" | "uri")).and_then(|(_, v)| v.as_str());
            let method = o.iter().find(|(k, _)| matches!(norm(k).as_str(), "method" | "type" | "verb" | "httpmethod")).and_then(|(_, v)| v.as_str()).map(str::to_ascii_uppercase);
            if let (Some(h), Some(m)) = (href, method.filter(|m| matches!(m.as_str(), "POST" | "PUT" | "PATCH" | "DELETE"))) {
                f.named.push((m, h.to_string()));
                return;
            }
            for (k, x) in o.iter().take(400) {
                match x {
                    Value::String(s) if link_like(k, s) => f.links.push(s.clone()),
                    Value::String(_) | Value::Number(_) => scalar(k, x, what, own, f),
                    Value::Object(_) | Value::Array(_) => {
                        let n = norm(k);
                        let inner = if WRAPPERS.contains(&n.as_str()) || n.is_empty() || n == "links" { what.to_string() } else { singular(&n) };
                        walk(x, &inner, own, k, depth + 1, f);
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

fn scalar(k: &str, x: &Value, what: &str, own: &str, f: &mut Found) {
    let n = norm(k);
    let generic = matches!(n.as_str(), "id" | "uuid" | "guid" | "slug" | "key" | "number" | "code" | "reference" | "ref");
    if !generic && !id_like(k) {
        return;
    }
    let val = apidoc::text_of(x);
    if val.is_empty() || val.len() > 120 || val.contains([' ', '/', '\n']) || val == "0" {
        return;
    }
    // a word such as "EUR" or "active" in `code` is no ID of anything
    if generic && !matches!(n.as_str(), "id" | "uuid" | "guid" | "slug") && !val.bytes().any(|c| c.is_ascii_digit()) {
        return;
    }
    let w = if generic { what.to_string() } else { thing(k) };
    f.ids.push((w, val, generic && what == own));
}

impl Core {
    pub fn new(allowed: HashSet<String>, per: usize, guess: bool) -> Core {
        Core { tpls: Vec::new(), ids: Vec::new(), seen_ids: HashSet::new(), seen_urls: HashSet::new(), queue: Default::default(), named: HashSet::new(), allowed, per: per.clamp(1, 50), guess }
    }

    pub fn know(&mut self, origin: &str, path: &str, source: &'static str) -> usize {
        let want = shape(path);
        if let Some(i) = self.tpls.iter().position(|t| t.origin == origin && shape(&t.path) == want) {
            return i;
        }
        self.tpls.push(Tpl { origin: origin.into(), path: path.into(), source, calls: 0 });
        self.tpls.len() - 1
    }

    /// The endpoint a real path belongs to: the most literal one that fits, else a new one.
    fn place(&mut self, origin: &str, path: &str, source: &'static str) -> usize {
        let best = self.tpls.iter().enumerate().filter(|(_, t)| t.origin == origin && fits(&t.path, path)).min_by_key(|(_, t)| segs(&t.path).iter().filter(|s| is_var(s)).count()).map(|x| x.0);
        best.unwrap_or_else(|| self.know(origin, &crate::apispec::template(path).0, source))
    }

    pub fn ask(&mut self, tpl: usize, url: String, how: How, from: String, junk: Option<String>) -> bool {
        let t = &self.tpls[tpl];
        if self.tpls.len() > MAX_TPLS || url.contains('{') || !self.seen_urls.insert(format!("{}{url}", t.origin)) {
            return false;
        }
        let a = Ask { tpl, origin: t.origin.clone(), url, how, from, junk };
        self.queue[match how { How::Start => 0, How::Link | How::Id => 1, How::Guess => 2 }].push_back(a);
        true
    }

    /// The next address to call. Endpoints that had their share are passed over.
    pub fn next(&mut self) -> Option<Ask> {
        for q in &mut self.queue {
            while let Some(a) = q.pop_front() {
                let t = &mut self.tpls[a.tpl];
                if t.calls < self.per {
                    t.calls += 1;
                    return Some(a);
                }
            }
        }
        None
    }

    pub fn waiting(&self) -> usize {
        let mut left: HashMap<usize, usize> = HashMap::new();
        for a in self.queue.iter().flatten() {
            *left.entry(a.tpl).or_default() += 1;
        }
        left.into_iter().map(|(t, n)| n.min(self.per.saturating_sub(self.tpls[t].calls))).sum()
    }

    pub fn row(&self, a: &Ask) -> CrawlRow {
        let t = &self.tpls[a.tpl];
        CrawlRow { key: format!("GET {}{}", t.origin, t.path), method: "GET".into(), origin: t.origin.clone(), path: t.path.clone(), url: a.url.clone(), source: t.source.into(), how: a.how.name().into(), from: a.from.clone(), ..Default::default() }
    }

    fn resolve(&self, a: &Ask, l: &str) -> Option<(String, String)> {
        let l = l.split('#').next().unwrap_or("");
        // "…/orders{?page,size}": the optional part goes
        let l = match l.find("{?").or_else(|| l.find("{&")) { Some(i) => &l[..i], None => l };
        let (o, p) = if l.starts_with('/') { (a.origin.clone(), l.to_string()) } else { let (t, p) = crate::http::parse_absolute(l)?; (t.origin(), p) };
        let ext = p.split('?').next().unwrap_or("").rsplit('/').next().and_then(|n| n.rsplit_once('.')).map(|x| x.1.to_ascii_lowercase()).unwrap_or_default();
        (self.allowed.contains(&o) && !STATIC_EXT.contains(&ext.as_str()) && p.starts_with('/')).then_some((o, p))
    }

    /// Learns from a good answer. Returns how many new IDs and links it held, and the addresses it
    /// names for other methods.
    pub fn learn(&mut self, a: &Ask, head: &Head, body: &[u8]) -> (usize, usize, Vec<Named>) {
        let me = self.tpls[a.tpl].path.clone();
        let label = format!("GET {me}");
        let url_path = a.url.split('?').next().unwrap_or("").to_string();
        // the thing this endpoint is about: orders → order
        let own = last_word(&me).filter(|w| !version(w)).map(thing).unwrap_or_default();
        let json = serde_json::from_slice::<Value>(body).ok();
        let mut f = json.as_ref().map(|v| read(v, &own)).unwrap_or(Found { ids: Vec::new(), links: Vec::new(), named: Vec::new() });
        if let Some(l) = head.get("location") {
            f.links.push(l.to_string());
        }
        for part in head.get("link").unwrap_or("").split(',') {
            if let (Some(i), Some(j)) = (part.find('<'), part.find('>')) {
                if i < j {
                    f.links.push(part[i + 1..j].to_string());
                }
            }
        }
        let (mut ids, mut links, mut named) = (0, 0, Vec::new());
        // ---- links
        for l in f.links {
            let Some((o, p)) = self.resolve(a, &l) else { continue };
            let path = p.split('?').next().unwrap_or("").to_string();
            let t = self.place(&o, &path, "new");
            if self.ask(t, p, How::Link, format!("link in {label}"), None) {
                links += 1;
            }
        }
        for (m, l) in f.named {
            let Some((o, p)) = self.resolve(a, &l) else { continue };
            let path = crate::apispec::template(p.split('?').next().unwrap_or("")).0;
            if self.named.insert((m.clone(), format!("{o}{path}"))) {
                named.push(Named { method: m, origin: o, path, url: p, from: format!("link in {label}") });
            }
        }
        // ---- IDs
        let list = !segs(&me).last().is_some_and(|s| is_var(s));
        for (what, value, direct) in f.ids {
            let here = direct && list;
            // the same number is another object in another list
            let scope = if here { url_path.clone() } else { String::new() };
            if self.ids.len() >= MAX_IDS || !self.seen_ids.insert((format!("{what}|{scope}"), value.clone())) {
                continue;
            }
            ids += 1;
            let id = Id { what, value };
            self.use_id(a, &me, &url_path, &id, here, &label);
            self.ids.push(id);
        }
        // ---- the list above an object
        if self.guess {
            if let Some((up, last)) = url_path.trim_end_matches('/').rsplit_once('/') {
                let s = segs(up);
                if !last.is_empty() && segs(&me).last().is_some_and(|x| is_var(x)) && s.len() > 1 && !s.last().is_some_and(|w| version(w) || w.eq_ignore_ascii_case("api")) {
                    let tail = segs(&me);
                    if !is_var(tail[tail.len() - 2]) {
                        self.guess_at(&a.origin.clone(), up, s.len() - 1, format!("above {label}"));
                    }
                }
            }
        }
        (ids, links, named)
    }

    /// Asks for `path`, and remembers what it would look like with a made-up word at `seg`.
    fn guess_at(&mut self, origin: &str, path: &str, seg: usize, from: String) {
        let t = self.place(origin, path, "new");
        let mut s: Vec<String> = segs(path).iter().map(|x| x.to_string()).collect();
        if let Some(x) = s.get_mut(seg) {
            *x = "zq7belchynone".into();
        }
        let how = if self.tpls[t].source == "new" { How::Guess } else { How::Id };
        self.ask(t, path.to_string(), how, from, (how == How::Guess).then(|| format!("/{}", s.join("/"))));
    }

    fn use_id(&mut self, a: &Ask, me: &str, url_path: &str, id: &Id, here: bool, label: &str) {
        let from = format!("ID {} from {label}", id.value);
        let real = segs(url_path);
        let mine = shape(me);
        let mut used = false;
        for i in 0..self.tpls.len() {
            if self.tpls[i].origin != a.origin || !self.tpls[i].path.contains('{') || i == a.tpl && !here {
                continue;
            }
            let tp = self.tpls[i].path.clone();
            let ts = segs(&tp);
            let sh = shape(&tp);
            // under this very list: /users/5/orders lists 9 → /users/5/orders/{id}…
            if here && sh.len() > mine.len() && sh[..mine.len()] == mine[..] && is_var(ts[mine.len()]) {
                used |= sh.len() == mine.len() + 1;
                let mut out: Vec<String> = real.iter().map(|s| s.to_string()).collect();
                out.push(fill(ts[mine.len()], &id.value));
                if let Some(url) = self.finish(out, &ts) {
                    self.ask(i, url, How::Id, from.clone(), None);
                }
                continue;
            }
            // by name: customerId → {customerId}, /customers/{id}
            let vars: Vec<usize> = (0..ts.len()).filter(|k| is_var(ts[*k])).collect();
            for k in &vars {
                if id.what.len() > 1 && self.names(&ts, *k) == id.what {
                    // others lead there already when a list gives the place
                    if vars.len() == 1 || *k == vars[0] {
                        let out: Vec<String> = ts[..*k].iter().map(|s| s.to_string()).chain([fill(ts[*k], &id.value)]).collect();
                        if let Some(url) = self.finish(out, &ts) {
                            self.ask(i, url, How::Id, from.clone(), None);
                        }
                    }
                    used |= *k + 1 == ts.len();
                    break;
                }
            }
        }
        if !self.guess || used {
            return;
        }
        if here {
            let path = format!("{}/{}", url_path.trim_end_matches('/'), enc(&id.value));
            let w = if id.what.is_empty() { "id".to_string() } else { format!("{}Id", id.what) };
            let t = self.know(&a.origin, &format!("{}/{{{w}}}", me.trim_end_matches('/')), "new");
            // no made-up twin: another ID answering the same way is what the check would need
            self.ask(t, path, How::Guess, from, None);
        } else if id.what.len() > 2 && !WRAPPERS.contains(&id.what.as_str()) {
            // customerId: 9 in /api/v1/orders → /api/v1/customers/9
            let cut = segs(me).iter().position(|s| !version(s) && !matches!(s.to_ascii_lowercase().as_str(), "api" | "rest" | "internal" | "public" | "services" | "service")).unwrap_or(0);
            let mut p: Vec<String> = real[..cut.min(real.len())].iter().map(|s| s.to_string()).collect();
            p.push(plural(&id.what));
            let known = shape(&format!("/{}/{{}}", p.join("/")));
            if self.tpls.iter().any(|t| t.origin == a.origin && shape(&t.path) == known && t.calls >= self.per) {
                return;
            }
            let t = self.know(&a.origin, &format!("/{}/{{{}Id}}", p.join("/"), id.what), "new");
            let mut junk = p.clone();
            junk[cut] = "zq7belchynone".into();
            self.ask(t, format!("/{}/{}", p.join("/"), enc(&id.value)), How::Guess, from, Some(format!("/{}/{}", junk.join("/"), enc(&id.value))));
        }
    }

    /// What `{…}` at position k stands for.
    fn names(&self, ts: &[&str], k: usize) -> String {
        let n = ts[k].trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-');
        let t = thing(n);
        if matches!(t.as_str(), "id" | "uuid" | "guid" | "key" | "slug" | "param" | "value") || t.is_empty() {
            return if k > 0 && !is_var(ts[k - 1]) { thing(ts[k - 1]) } else { t };
        }
        t
    }

    /// Fills the rest of the template: literal parts, and variables from the IDs known so far.
    fn finish(&self, mut out: Vec<String>, ts: &[&str]) -> Option<String> {
        for k in out.len()..ts.len() {
            if !is_var(ts[k]) {
                out.push(ts[k].to_string());
                continue;
            }
            let w = self.names(ts, k);
            let id = self.ids.iter().rev().find(|i| i.what == w)?;
            out.push(fill(ts[k], &id.value));
        }
        Some(format!("/{}", out.join("/")))
    }
}

/// "{id}.json" with 57 → "57.json"
fn fill(seg: &str, v: &str) -> String {
    match (seg.find('{'), seg.rfind('}')) {
        (Some(a), Some(b)) if a < b => format!("{}{}{}", &seg[..a], enc(v), &seg[b + 1..]),
        _ => seg.to_string(),
    }
}

/// Two answers that say the same thing, apart from the address, numbers and request IDs in them.
pub fn same_answer(a: (u16, &[u8], &str), b: (u16, &[u8], &str)) -> bool {
    fn plain(body: &[u8], url: &str) -> String {
        let mut t = String::from_utf8_lossy(&body[..body.len().min(20_000)]).to_ascii_lowercase();
        let path = url.split('?').next().unwrap_or("").to_ascii_lowercase();
        for x in [url.to_ascii_lowercase(), path.clone(), path.replace('/', "\\/")] {
            if x.len() > 1 {
                t = t.replace(&x, "");
            }
        }
        let mut own: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        own.sort_by_key(|s| usize::MAX - s.len());
        t.split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| !w.is_empty() && !w.bytes().any(|c| c.is_ascii_digit()) && !own.contains(w)).collect::<Vec<_>>().join(" ")
    }
    a.0 == b.0 && plain(a.1, a.2) == plain(b.1, b.2)
}

fn verdict(status: u16, body: &[u8]) -> (&'static str, String) {
    match status {
        405 | 501 => ("other", "answers other methods only".into()),
        300..=399 => ("ok", "sends you on".into()),
        _ => apichain::verdict(status, body),
    }
}

const TOGETHER: usize = 4;

/// Known GET endpoints and where to start: real requests, the document, the scripts.
fn start(eng: &Engine, spec: &CrawlSpec, notes: &mut String) -> Core {
    let m = apichain::build(eng, &spec.options);
    *notes = m.note.clone();
    let ok = |o: &str| crate::http::parse_absolute(o).is_some_and(|(t, _)| eng.in_scope(&t.host));
    let mut allowed: HashSet<String> = m.ops.iter().map(|o| o.base.origin.clone()).filter(|o| ok(o)).collect();
    let base = apidoc::Base::parse(&spec.options.base).filter(|b| ok(&b.origin));
    allowed.extend(base.iter().map(|b| b.origin.clone()));
    let mut c = Core::new(allowed.clone(), spec.per, spec.guess);
    let mut seeds: Vec<(usize, String, String)> = Vec::new();
    for o in m.ops.iter().filter(|o| allowed.contains(&o.base.origin)) {
        let path = format!("{}{}", o.base.path, o.doc.path);
        if o.doc.method != "GET" {
            continue;
        }
        let t = c.know(&o.base.origin, &path, if o.history.is_empty() { "document" } else { "traffic" });
        // requests that worked, newest first
        let real: Vec<String> = o.history.iter().rev().filter_map(|id| eng.with_entry(*id, |e| e.status.is_some_and(|s| (200..400).contains(&s)).then(|| { let (_, p, q) = crate::http::request_line_parts(&e.request); if q.is_empty() { p } else { format!("{p}?{q}") } })).flatten()).take(spec.per).collect();
        if !real.is_empty() {
            seeds.extend(real.into_iter().map(|u| (t, u, "in your traffic".to_string())));
        } else if !path.contains('{') {
            let text = apidoc::build_request(&m.root, &o.doc, &o.base, &HashMap::new(), None, 1);
            seeds.push((t, text.split_whitespace().nth(1).unwrap_or("/").to_string(), if o.documented { "in the API file".into() } else { "in your traffic".into() }));
        }
    }
    if spec.scripts {
        for e in eng.js_recon.list(eng).endpoints {
            if e.status == "never" && matches!(e.method.as_str(), "GET" | "") && e.path.starts_with('/') && allowed.contains(&e.origin) && !segs(&e.path).first().is_some_and(|s| is_var(s)) && !e.path.contains(['$', '*', ' ']) {
                let t = c.know(&e.origin, &e.path, "script");
                if !e.path.contains('{') {
                    seeds.push((t, e.path.clone(), format!("in {}", e.file.rsplit('/').next().unwrap_or("a script"))));
                }
            }
        }
    }
    if let Some(b) = base.filter(|_| seeds.is_empty()) {
        let p = if b.path.is_empty() { "/".to_string() } else { b.path.clone() };
        let t = c.know(&b.origin, &p, "new");
        seeds.push((t, p, "the API address".into()));
    }
    for (t, u, from) in seeds {
        c.ask(t, u, How::Start, from, None);
    }
    c
}

pub async fn run(eng: &Engine, id: u64, spec: CrawlSpec) {
    let mut note = String::new();
    let mut core = tokio::task::block_in_place(|| start(eng, &spec, &mut note));
    let max = spec.max.clamp(1, 20_000);
    let target = core.tpls.first().map(|t| t.origin.clone()).unwrap_or_default();
    let job = crate::jobs::begin(crate::jobs::Start { kind: "apicrawl", id: id.to_string(), title: "API crawler".into(), target, view: "apispec", unit: "requests", ..Default::default() });
    let h = job.handle();
    let mut rep = CrawlReport::default();
    if core.waiting() == 0 {
        rep.error = Some(if note.is_empty() { "Nothing to start with. Browse the API through Belchy, open its API file, or type the API address above.".into() } else { note });
        if !eng.settings().scope.is_empty() {
            rep.error = rep.error.map(|e| format!("{e} Only hosts in your scope are called."));
        }
    }
    let mut who: HashMap<String, Who> = HashMap::new();
    let mut junk: HashMap<String, (u16, Vec<u8>)> = HashMap::new();
    let (mut n, mut good, mut locked, mut dead, mut slow) = (0usize, 0usize, 0usize, 0usize, 0usize);
    let mut found: HashSet<String> = HashSet::new();
    let emit = |r: &CrawlRow| {
        let _ = eng.app.emit("apicrawl:row", (id, r));
    };
    'all: while rep.error.is_none() {
        h.gate(|| crate::runctl::cancelled(id)).await;
        if crate::runctl::cancelled(id) {
            rep.stopped = true;
            break;
        }
        if rep.sent >= max {
            if core.waiting() > 0 {
                rep.reason = format!("the limit of {max} requests is reached");
            }
            break;
        }
        let mut wave: Vec<Ask> = Vec::new();
        while wave.len() < TOGETHER.min(max - rep.sent) {
            let Some(a) = core.next() else { break };
            let why = crate::paramqueue::careful("GET", a.url.split('?').next().unwrap_or(""), &[]);
            if why.is_empty() {
                wave.push(a);
            } else {
                n += 1;
                emit(&CrawlRow { n, verdict: "notcalled".into(), note: why.to_lowercase(), ..core.row(&a) });
            }
        }
        if wave.is_empty() {
            break;
        }
        for a in &wave {
            if who.contains_key(&a.origin) {
                continue;
            }
            let Some((t, _)) = crate::http::parse_absolute(&a.origin) else { continue };
            match apisend::check_scope(eng, &t).and_then(|_| apisend::who(eng, &t, if spec.who.is_empty() { "latest" } else { &spec.who })) {
                Ok(w) => {
                    who.insert(a.origin.clone(), w);
                }
                Err(e) => {
                    rep.error = Some(e);
                    break 'all;
                }
            }
        }
        if spec.delay_ms > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(spec.delay_ms.min(10_000))).await;
        }
        h.label(&format!("GET {}", wave[0].url));
        let answers = futures_util::future::join_all(wave.iter().map(|a| get(eng, &a.origin, &a.url, who.get(&a.origin), format!("API crawler · {}", a.from)))).await;
        for (a, res) in wave.iter().zip(answers) {
            rep.sent += 1;
            n += 1;
            let mut row = core.row(a);
            row.n = n;
            let g = match res {
                Err(e) => {
                    row.verdict = "error".into();
                    row.note = e;
                    dead += 1;
                    emit(&row);
                    continue;
                }
                Ok(g) => g,
            };
            dead = 0;
            row.status = g.status;
            row.ms = g.ms;
            row.size = g.body.len();
            row.entry = g.entry;
            let (v, why) = verdict(g.status, &g.body);
            row.verdict = v.into();
            row.note = why;
            locked = if g.status == 401 { locked + 1 } else { 0 };
            slow = if g.status == 429 { slow + 1 } else { 0 };
            // a guess only counts when a made-up address answers differently
            if let Some(j) = a.junk.as_ref().filter(|_| matches!(v, "ok" | "refused" | "invalid" | "error" | "other") && g.status != 429) {
                let k = format!("{}{j}", a.origin);
                if !junk.contains_key(&k) && rep.sent < max {
                    rep.sent += 1;
                    if let Ok(x) = get(eng, &a.origin, j, who.get(&a.origin), "API crawler · made-up address, to compare".into()).await {
                        junk.insert(k.clone(), (x.status, x.body));
                    }
                }
                if let Some((s, b)) = junk.get(&k) {
                    if same_answer((g.status, &g.body, &a.url), (*s, b, j)) || (v == "ok" && *s == g.status && serde_json::from_slice::<Value>(&g.body).is_err()) {
                        row.verdict = "same".into();
                        row.note = "a made-up address gets the same answer".into();
                        apisend::note(eng, &g, "API crawler · same as a made-up address".into());
                    }
                }
            }
            let mut named = Vec::new();
            if row.verdict == "ok" {
                good += 1;
                (row.ids, row.links, named) = core.learn(a, &g.head, &g.body);
            }
            if row.source != "traffic" && !matches!(row.verdict.as_str(), "same" | "notfound" | "error") {
                found.insert(row.key.clone());
            }
            emit(&row);
            for x in named {
                n += 1;
                found.insert(format!("{} {}{}", x.method, x.origin, x.path));
                emit(&CrawlRow { n, key: format!("{} {}{}", x.method, x.origin, x.path), method: x.method, origin: x.origin, path: x.path, url: x.url, source: "new".into(), how: "link".into(), from: x.from, verdict: "notcalled".into(), note: "named in an answer; only GET is sent".into(), ..Default::default() });
            }
        }
        h.progress(rep.sent, (rep.sent + core.waiting()).min(max));
        h.found(found.len());
        if locked >= 8 && good > 0 {
            rep.error = Some("The last 8 answers were 401, so the login has probably ended. Log in again through the proxy, then start once more.".into());
        } else if dead >= 6 {
            rep.error = Some("The API stopped answering (6 failed requests in a row)".into());
        } else if slow >= 5 {
            rep.error = Some("The API says it gets too many requests (429). Add a delay and start again.".into());
        }
    }
    rep.waiting = core.waiting();
    rep.stopped |= crate::runctl::cancelled(id);
    job.end(rep.stopped, rep.error.clone());
    crate::runctl::finish(id);
    let _ = eng.app.emit("apicrawl:done", (id, &rep));
}

/// One GET, written to History.
pub async fn get(eng: &Engine, origin: &str, url: &str, who: Option<&Who>, comment: String) -> Result<apisend::Got, String> {
    let (t, _): (Target, String) = crate::http::parse_absolute(origin).ok_or("the address is not valid")?;
    let host = origin.split("://").nth(1).unwrap_or("");
    let text = format!("GET {url} HTTP/1.1\nHost: {host}\nAccept: application/json, */*\n\n");
    eng.coverage.touch(eng, "API crawler", &t, text.as_bytes());
    apisend::send(eng, &t, &text, who.unwrap_or(&Who::Nobody), &comment).await
}

#[cfg(test)]
mod tests {
    use super::*;

    const O: &str = "https://api.test";

    fn api(url: &str) -> (u16, &'static str) {
        match url {
            "/api/orders" | "/api/orders?page=1" => (200, r#"{"data":[{"id":57,"customerId":9,"total":10},{"id":58,"customerId":9}],"next":"/api/orders?page=2"}"#),
            "/api/orders?page=2" => (200, r#"{"data":[{"id":59,"customerId":12}]}"#),
            "/api/orders/57" => (200, r#"{"id":57,"_links":{"invoice":{"href":"/api/invoices/INV-1"},"cancel":{"href":"/api/orders/57/cancel","method":"POST"}},"items":[{"sku":"a","productId":"p-77"}]}"#),
            "/api/orders/58" | "/api/orders/59" => (200, r#"{"id":58}"#),
            "/api/customers/9" => (200, r#"{"id":9,"name":"Anna","currency":{"code":"EUR"}}"#),
            "/api/customers" => (200, r#"[{"id":9},{"id":10}]"#),
            "/api/customers/9/notes" => (200, r#"[{"id":"n1"}]"#),
            "/api/customers/9/notes/n1" => (200, r#"{"text":"vip"}"#),
            "/api/invoices/INV-1" => (200, r#"{"number":"INV-1","file":"/files/a.pdf","site":"https://evil.test/x"}"#),
            _ => (404, r#"{"error":"nothing here"}"#),
        }
    }

    /// Runs to the end; returns every address asked for, in order.
    fn crawl(c: &mut Core) -> Vec<String> {
        let head = Head { first: String::new(), headers: Vec::new() };
        let mut out = Vec::new();
        while let Some(a) = c.next() {
            let (s, b) = api(&a.url);
            out.push(format!("{s} {}", a.url));
            if s == 200 {
                let (_, _, n) = c.learn(&a, &head, b.as_bytes());
                out.extend(n.into_iter().map(|x| format!("{} {}", x.method, x.path)));
            }
            assert!(out.len() < 200, "never ends");
        }
        out
    }

    #[test]
    fn follows_ids_and_links_to_the_end() {
        let mut c = Core::new([O.to_string()].into(), 3, true);
        c.know(O, "/api/customers/{id}/notes", "document");
        let t = c.know(O, "/api/orders", "traffic");
        c.ask(t, "/api/orders".into(), How::Start, String::new(), None);
        let l = crawl(&mut c);
        for want in ["200 /api/orders?page=2", "200 /api/orders/57", "200 /api/orders/58", "200 /api/orders/59", "200 /api/invoices/INV-1", "POST /api/orders/{orderId}/cancel", "200 /api/customers/9", "200 /api/customers", "200 /api/customers/9/notes", "200 /api/customers/9/notes/n1", "404 /api/products/p-77"] {
            assert!(l.iter().any(|x| x == want), "{want} is missing in {l:#?}");
        }
        assert!(!l.iter().any(|x| x.contains("evil") || x.contains(".pdf") || x.contains("EUR")), "{l:#?}");
        // new ones are known as endpoints, with their place
        let p: Vec<&str> = c.tpls.iter().map(|t| t.path.as_str()).collect();
        assert!(p.contains(&"/api/orders/{orderId}") && p.contains(&"/api/customers/{customerId}") && p.contains(&"/api/customers/{id}/notes/{noteId}"), "{p:?}");
        assert_eq!(l.iter().collect::<HashSet<_>>().len(), l.len(), "asked twice: {l:#?}");
    }

    #[test]
    fn without_guesses_and_with_a_share_per_endpoint() {
        let mut c = Core::new([O.to_string()].into(), 1, false);
        c.know(O, "/api/orders/{orderId}", "document");
        let t = c.know(O, "/api/orders", "traffic");
        c.ask(t, "/api/orders".into(), How::Start, String::new(), None);
        assert_eq!(crawl(&mut c), ["200 /api/orders", "200 /api/orders/57", "POST /api/orders/{orderId}/cancel", "200 /api/invoices/INV-1"]);
    }

    #[test]
    fn small_things() {
        assert!(fits("/a/{id}.json", "/a/57.json") && !fits("/a/{id}.json", "/a/57.xml") && !fits("/a/{id}", "/a/5/b"));
        assert_eq!((plural("category"), plural("box"), plural("day"), plural("order")), ("categories".into(), "boxes".into(), "days".into(), "orders".into()));
        assert!(same_answer((404, br#"{"message":"Cannot GET /api/a/9","id":"f3a9"}"#, "/api/a/9"), (404, br#"{"message":"Cannot GET /api/zq7belchynone/9","id":"77bc"}"#, "/api/zq7belchynone/9")));
        assert!(!same_answer((404, br#"{"message":"order not found"}"#, "/api/orders/9"), (404, br#"{"message":"Cannot GET /api/zq/9"}"#, "/api/zq/9")));
        assert!(link_like("next", "/x?page=2") && !link_like("title", "/x") && !link_like("description", "see /api/x here") && link_like("title", "https://a.test/x"));
    }
}
