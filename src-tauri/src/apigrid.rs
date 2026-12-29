//! Missing squares: every resource of the API against GET, POST, PUT, PATCH and DELETE. A square is
//! filled by the traffic, by the client's API file, by an `Allow` header, or by a check made here.
//!
//! Two kinds of checks. The safe ones only read: OPTIONS, and GET with an ID that was really used.
//! The writing methods are asked about without changing anything: a made-up ID, and a body that is
//! broken on purpose. What they answer is held against a made-up address, because many servers say
//! "404" or "401" in the same words to everything.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tauri::Emitter;

use crate::apichain::{self, segs, ModelOptions};
use crate::apicrawl::{fits, is_var, same_answer, shape, version};
use crate::apidoc;
use crate::apisend::{self, Got, Who};
use crate::engine::Engine;
use crate::http::{self, Target};

pub const METHODS: [&str; 5] = ["GET", "POST", "PUT", "PATCH", "DELETE"];
const TAG: &str = "Missing squares · ";
/// in the comment of a check: not a request that says which addresses are used
const MADE_UP: &str = "made-up ID; ";
const JUNK: &str = "zq7belchynone";
/// not a JSON document: a server that reads it can only refuse
const BROKEN: &str = "{\"belchy\":";
const TOGETHER: usize = 4;

#[derive(Serialize, Clone, Debug, Default)]
pub struct Cell {
    /// "" (never seen) · seen · doc (only in the API file) · works · refused · exists ·
    /// allowed (an Allow header names it) · notallowed · missing · unclear · error
    pub state: String,
    pub note: String,
    /// captured requests
    pub count: usize,
    pub statuses: Vec<u16>,
    /// newest request in History
    pub last: u64,
    pub documented: bool,
    /// an Allow header: names it / leaves it out
    pub allow: Option<bool>,
    /// why a check here can't be made
    pub why: String,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct Row {
    /// "https://api…/orders/{orderId}"
    pub key: String,
    pub origin: String,
    pub host: String,
    pub path: String,
    /// a real address of this kind: "/orders/57"
    pub real: String,
    pub count: usize,
    /// OPTIONS was sent before: asking again says the same
    pub asked: bool,
    pub cells: Vec<Cell>,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct Grid {
    pub rows: Vec<Row>,
    pub note: String,
}

#[derive(Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct GridSpec {
    pub options: ModelOptions,
    pub who: String,
    /// "safe" (OPTIONS and GET) · "write"
    pub mode: String,
    /// (row key, method); empty: every open square
    pub cells: Vec<(String, String)>,
    pub delay_ms: u64,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct GridHit {
    pub key: String,
    pub path: String,
    pub method: String,
    pub state: String,
    pub note: String,
    pub status: u16,
    pub entry: u64,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct GridReport {
    pub sent: usize,
    pub found: usize,
    pub squares: usize,
    pub stopped: bool,
    pub error: Option<String>,
}

/// One request of the traffic, as far as the table needs it.
struct Seen {
    id: u64,
    method: String,
    origin: String,
    path: String,
    status: u16,
    comment: String,
    allow: Option<String>,
}

fn open(state: &str) -> bool {
    matches!(state, "" | "doc" | "allowed" | "error" | "unclear")
}

fn shape_key(origin: &str, path: &str) -> String {
    format!("{origin}/{}", shape(path).join("/"))
}

/// The state of a square that was only ever seen failing.
fn absent(st: &[u16]) -> Option<&'static str> {
    if st.is_empty() || !st.iter().all(|s| matches!(s, 404 | 405 | 410 | 501)) {
        return None;
    }
    Some(if st.iter().any(|s| matches!(s, 405 | 501)) { "notallowed" } else { "missing" })
}

/// `known`: (origin, path, method, documented)
fn grid(known: &[(String, String, String, bool)], seen: &[Seen]) -> Vec<Row> {
    let mut rows: Vec<Row> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    for (origin, path, method, documented) in known {
        let path = if path.len() > 1 { path.trim_end_matches('/') } else { path };
        let i = *at.entry(shape_key(origin, path)).or_insert_with(|| {
            rows.push(Row { key: format!("{origin}{path}"), origin: origin.clone(), host: origin.split("://").nth(1).unwrap_or("").into(), path: path.into(), cells: vec![Cell::default(); 5], ..Default::default() });
            rows.len() - 1
        });
        if let Some(m) = METHODS.iter().position(|m| m == method) {
            rows[i].cells[m].documented |= *documented;
        }
    }
    let mut placed: HashMap<String, Option<usize>> = HashMap::new();
    let mut real: HashMap<usize, (u8, u64)> = HashMap::new();
    // the newest check of a square: state, note, status, id
    let mut tried: HashMap<(usize, usize), (String, String, u16, u64)> = HashMap::new();
    let mut allow: HashMap<usize, HashSet<String>> = HashMap::new();
    for s in seen {
        let tpl = crate::apispec::template(&s.path).0;
        let tpl = if tpl.len() > 1 { tpl.trim_end_matches('/').to_string() } else { tpl };
        let i = *placed.entry(format!("{} {tpl}", s.origin)).or_insert_with(|| {
            at.get(&shape_key(&s.origin, &tpl)).copied().or_else(|| rows.iter().enumerate().filter(|(_, r)| r.origin == s.origin && fits(&r.path, &s.path)).min_by_key(|(_, r)| segs(&r.path).iter().filter(|x| is_var(x)).count()).map(|x| x.0))
        });
        let Some(i) = i else { continue };
        let ours = s.comment.strip_prefix(TAG);
        // OPTIONS counts when a made-up address was told something else; a 405 has to name them
        if let Some(a) = s.allow.as_ref().filter(|_| s.status == 405 || ours.is_some_and(|c| c.starts_with("Allow"))) {
            allow.insert(i, a.split(',').map(|m| m.trim().to_ascii_uppercase()).filter(|m| !m.is_empty()).collect());
        }
        rows[i].asked |= ours.is_some() && s.method == "OPTIONS";
        let Some(m) = METHODS.iter().position(|m| *m == s.method) else { continue };
        if let Some(c) = ours {
            let (state, note) = c.split_once(" · ").unwrap_or((c, ""));
            if matches!(state, "works" | "refused" | "exists" | "notallowed" | "missing" | "unclear" | "error") {
                tried.insert((i, m), (state.into(), note.strip_prefix(MADE_UP).unwrap_or(note).into(), s.status, s.id));
            }
            if state != "works" || apisend::is_probe(&s.comment) {
                continue;
            }
        } else {
            let c = &mut rows[i].cells[m];
            c.count += 1;
            c.last = s.id;
            if !c.statuses.contains(&s.status) {
                c.statuses.push(s.status);
            }
            rows[i].count += 1;
        }
        // the best address to try others with: one that worked, and wasn't deleted
        let rank = match (s.status, s.method.as_str()) {
            (404 | 410, _) => 0,
            (_, "DELETE") => 1,
            (200..=399, _) => 3,
            _ => 2,
        };
        if rank > 0 && real.get(&i).is_none_or(|r| (rank, s.id) >= *r) {
            real.insert(i, (rank, s.id));
            rows[i].real = s.path.clone();
        }
    }
    borrow_ids(&mut rows);
    for (i, r) in rows.iter_mut().enumerate() {
        let get_known = matches!(absent(&r.cells[0].statuses), None if r.cells[0].count > 0) || tried.get(&(i, 0)).is_some_and(|t| t.0 == "works");
        let deepest = is_var(segs(&r.path).last().unwrap_or(&""));
        let has_var = r.path.contains('{');
        for m in 0..5 {
            let c = &mut r.cells[m];
            c.statuses.sort_unstable();
            c.allow = allow.get(&i).map(|a| a.contains(METHODS[m]));
            let t = tried.get(&(i, m));
            let by_traffic = if c.count > 0 { absent(&c.statuses).unwrap_or("seen") } else { "" };
            let (state, note) = if by_traffic == "seen" {
                ("seen", String::new())
            } else if let Some((s, n, code, id)) = t {
                c.last = *id;
                if !c.statuses.contains(code) {
                    c.statuses.push(*code);
                }
                (s.as_str(), n.clone())
            } else if !by_traffic.is_empty() {
                (by_traffic, "in your traffic".into())
            } else if c.documented {
                ("doc", String::new())
            } else {
                match c.allow {
                    Some(true) => ("allowed", "the server’s Allow header names it".into()),
                    Some(false) => ("notallowed", "the server’s Allow header leaves it out".into()),
                    None => ("", String::new()),
                }
            };
            // an answer that said little, and a header that says it
            let (state, note) = match (state, c.allow) {
                ("unclear", Some(true)) => ("allowed", "the server’s Allow header names it".into()),
                ("unclear", Some(false)) => ("notallowed", "the server’s Allow header leaves it out".into()),
                _ => (state, note),
            };
            c.state = state.into();
            c.note = note;
            c.why = why_not(METHODS[m], &r.path, &r.real, get_known, has_var, deepest).into();
        }
    }
    rows.sort_by(|a, b| a.origin.cmp(&b.origin).then_with(|| shape(&a.path).cmp(&shape(&b.path))));
    rows
}

/// Rows without a real address of their own take the IDs from a neighbour: `/orders/57` gives
/// `/orders/57/items`.
fn borrow_ids(rows: &mut [Row]) {
    let have: Vec<(String, Vec<String>, String)> = rows.iter().filter(|r| !r.real.is_empty() && r.path.contains('{')).map(|r| (r.origin.clone(), shape(&r.path), r.real.clone())).collect();
    for r in rows.iter_mut().filter(|r| r.real.is_empty()) {
        if !r.path.contains('{') {
            r.real = r.path.clone();
            continue;
        }
        let want = shape(&r.path);
        let last = want.iter().rposition(|s| s == "{}").unwrap_or(0);
        if let Some((_, _, real)) = have.iter().find(|(o, s, _)| *o == r.origin && s.len() > last && s[..=last] == want[..=last]) {
            let real = segs(real);
            let out: Vec<&str> = segs(&r.path).into_iter().enumerate().map(|(i, s)| if i <= last { real[i] } else { s }).collect();
            r.real = format!("/{}", out.join("/"));
        }
    }
}

/// Why a square is left alone. Empty: it can be checked.
fn why_not(method: &str, path: &str, real: &str, get_known: bool, has_var: bool, deepest: bool) -> &'static str {
    if method == "GET" {
        let c = crate::paramqueue::careful("GET", path, &[]);
        return if c.is_empty() && real.is_empty() { "No ID known for this address" } else { c };
    }
    // DELETE on /orders/{id} is asked with a made-up ID; the words in the path still count
    let c = crate::paramqueue::careful(if method == "DELETE" { "POST" } else { method }, path, &[]);
    if !c.is_empty() {
        return c;
    }
    if method == "DELETE" && !has_var {
        return "No ID in the address: it could empty the whole list";
    }
    if method == "DELETE" && !deepest {
        return "The address doesn’t end with an ID";
    }
    if !has_var && !get_known {
        return "An address without an ID that may be an action";
    }
    ""
}

pub fn build(eng: &Engine, o: &ModelOptions) -> Grid {
    let m = apichain::build(eng, o);
    let known: Vec<(String, String, String, bool)> = m.ops.iter().filter(|x| !x.base.origin.is_empty()).map(|x| (x.base.origin.clone(), format!("{}{}", x.base.path, x.doc.path), x.doc.method.to_ascii_uppercase(), x.documented)).collect();
    let origins: HashSet<&str> = known.iter().map(|k| k.0.as_str()).collect();
    let mut all = eng.summaries();
    all.sort_by_key(|s| s.id);
    let seen: Vec<Seen> = all
        .into_iter()
        .filter(|s| s.status.is_some() && s.path.starts_with('/'))
        .filter_map(|s| {
            let origin = apidoc::origin_of(&s);
            if !origins.contains(origin.as_str()) || (apisend::is_probe(&s.comment) && !s.comment.starts_with(TAG)) || s.comment.ends_with("to compare") {
                return None;
            }
            let method = s.method.to_ascii_uppercase();
            let status = s.status.unwrap_or(0);
            let allow = (status == 405 || method == "OPTIONS").then(|| eng.with_entry(s.id, |e| e.response.as_ref().and_then(|r| http::Head::parse(&r[..http::split_head(r)]).get("allow").map(str::to_string))).flatten()).flatten();
            Some(Seen { id: s.id, method, origin, path: s.path, status, comment: s.comment, allow })
        })
        .collect();
    Grid { rows: grid(&known, &seen), note: m.note }
}

// ------------------------------------------------------------------------------------ checking

/// The address with an ID in the last variable that can't exist, in the form of the real one.
fn made_up(path: &str, real: &str) -> String {
    let (t, r) = (segs(path), segs(real));
    let last = t.iter().rposition(|s| is_var(s));
    let out: Vec<String> = t
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let known = r.get(i).filter(|_| r.len() == t.len()).copied();
            if !is_var(s) {
                return s.to_string();
            }
            if Some(i) != last {
                if let Some(k) = known {
                    return k.to_string();
                }
            }
            match known {
                Some(k) if k.len() == 36 && k.matches('-').count() == 4 => "00000000-0000-4000-8000-000000000000".into(),
                Some(k) if k.len() >= 16 && k.bytes().all(|c| c.is_ascii_hexdigit()) => "0".repeat(k.len()),
                Some(k) if !k.bytes().all(|c| c.is_ascii_digit()) => JUNK.into(),
                _ => "999999999".into(),
            }
        })
        .collect();
    format!("/{}", out.join("/"))
}

/// The same address with a word nobody uses in place of its last written-out part.
fn elsewhere(path: &str, url: &str) -> Option<String> {
    let t = segs(path);
    let i = t.iter().rposition(|s| !is_var(s) && !version(s) && !matches!(s.to_ascii_lowercase().as_str(), "api" | "rest"))?;
    let mut u: Vec<&str> = segs(url);
    *u.get_mut(i)? = JUNK;
    Some(format!("/{}", u.join("/")))
}

type Answer = (u16, Vec<u8>, String);

/// What the answer says about the method being there. `junk`: a made-up address, same method.
/// `tells`: the API answers a made-up ID in other words than a made-up address.
fn judge(method: &str, real_id: bool, a: &Answer, junk: Option<&Answer>, tells: bool) -> (&'static str, String) {
    let same = junk.is_some_and(|j| same_answer((a.0, &a.1, &a.2), (j.0, &j.1, &j.2)));
    let s = |x: &str| x.to_string();
    match a.0 {
        405 | 501 => ("notallowed", s("the server says this method isn’t allowed")),
        429 => ("error", s("too many requests: add a delay")),
        401 | 403 if same => ("unclear", s("the same refusal as for a made-up address")),
        401 => ("refused", s("it wants a login")),
        403 => ("refused", s("not allowed for this account")),
        404 | 410 if same || junk.is_none() => {
            if method == "GET" || tells {
                ("missing", s("the same answer as for a made-up address"))
            } else {
                ("unclear", s("this API says “not found” to everything in the same words"))
            }
        }
        404 | 410 if method == "GET" && real_id => ("missing", s("no such address")),
        404 | 410 => ("exists", s("it looked for the made-up ID")),
        300..=399 => ("unclear", s("sends you on to another address")),
        _ if same => ("unclear", s("the same answer as for a made-up address")),
        400..=499 => ("exists", s("it read the request and refused the input")),
        500.. => ("exists", s("the server failed on it")),
        _ if method == "GET" => ("works", s("answers")),
        _ => ("works", s("accepted, although the input was made up")),
    }
}

struct Run<'a> {
    eng: &'a Engine,
    id: u64,
    who: HashMap<String, Who>,
    delay: u64,
    sent: AtomicUsize,
    dead: AtomicUsize,
    locked: AtomicUsize,
    slow: AtomicUsize,
    /// answers of made-up addresses, by method and address
    cache: tokio::sync::Mutex<HashMap<String, Option<Answer>>>,
    job: crate::jobs::Handle,
    emit: &'a (dyn Fn(GridHit) + Sync),
}

impl Run<'_> {
    fn over(&self) -> Option<String> {
        if self.dead.load(SeqCst) >= 6 {
            return Some("The API stopped answering (6 failed requests in a row)".into());
        }
        if self.slow.load(SeqCst) >= 5 {
            return Some("The API says it gets too many requests (429). Add a delay and start again.".into());
        }
        if self.locked.load(SeqCst) >= 20 {
            return Some("The last 20 answers were 401. Log in again through the proxy, or pick another account, then start once more.".into());
        }
        None
    }

    fn stop(&self) -> bool {
        crate::runctl::cancelled(self.id) || self.over().is_some()
    }

    async fn send(&self, row: &Row, method: &str, url: &str, comment: &str) -> Option<Got> {
        self.job.gate(|| crate::runctl::cancelled(self.id)).await;
        if self.stop() {
            return None;
        }
        if self.delay > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(self.delay.min(10_000))).await;
        }
        let (t, _) = http::parse_absolute(&row.origin)?;
        let mut text = format!("{method} {url} HTTP/1.1\nHost: {}\nAccept: application/json, */*\n", row.host);
        if matches!(method, "POST" | "PUT" | "PATCH") {
            text.push_str(&format!("Content-Type: application/json\n\n{BROKEN}"));
        } else {
            text.push('\n');
        }
        self.eng.coverage.touch(self.eng, "Missing squares", &t, text.as_bytes());
        self.job.label(&format!("{method} {url}"));
        self.sent.fetch_add(1, SeqCst);
        let r = apisend::send(self.eng, &t, &text, self.who.get(&row.origin).unwrap_or(&Who::Nobody), comment).await;
        let count = |c: &AtomicUsize, hit: bool| if hit { c.fetch_add(1, SeqCst); } else { c.store(0, SeqCst) };
        count(&self.dead, r.is_err());
        count(&self.slow, r.as_ref().is_ok_and(|g| g.status == 429));
        if method != "OPTIONS" {
            count(&self.locked, r.as_ref().is_ok_and(|g| g.status == 401));
        }
        r.ok()
    }

    async fn compare(&self, row: &Row, method: &str, url: &str) -> Option<Answer> {
        let u = elsewhere(&row.path, url)?;
        let k = format!("{method} {}{u}", row.origin);
        // held while sending: two squares never ask the same thing twice
        let mut c = self.cache.lock().await;
        if let Some(a) = c.get(&k) {
            return a.clone();
        }
        let a = self.send(row, method, &u, &format!("{TAG}made-up address, to compare")).await.map(|g| (g.status, g.body, u.clone()));
        c.insert(k, a.clone());
        a
    }

    fn tell(&self, row: &Row, method: &str, g: Option<&Got>, state: &str, note: &str, real: bool) {
        if let Some(g) = g {
            // read again when the table is built, also after a restart
            apisend::note(self.eng, g, format!("{TAG}{state} · {}{note}", if real { "" } else { MADE_UP }));
        }
        (self.emit)(GridHit { key: row.key.clone(), path: row.path.clone(), method: method.into(), state: state.into(), note: note.into(), status: g.map_or(0, |g| g.status), entry: g.map_or(0, |g| g.entry) });
    }

    async fn safe(&self, row: &Row, options: bool, get: bool) {
        if options {
            let url = if row.real.is_empty() { made_up(&row.path, "") } else { row.real.clone() };
            if let Some(g) = self.send(row, "OPTIONS", &url, &format!("{TAG}OPTIONS")).await {
                let allow = g.head.get("allow").map(str::to_string);
                if let Some(a) = allow.filter(|_| g.status < 400) {
                    // a server that allows everything everywhere has said nothing
                    let other = match elsewhere(&row.path, &url) {
                        Some(u) => self.send(row, "OPTIONS", &u, &format!("{TAG}made-up address, to compare")).await,
                        None => None,
                    };
                    let set = |s: &str| s.split(',').map(|m| m.trim().to_ascii_uppercase()).collect::<HashSet<_>>();
                    let same = other.is_some_and(|o| o.status < 400 && o.head.get("allow").is_some_and(|b| set(b) == set(&a)));
                    apisend::note(self.eng, &g, if same { format!("{TAG}OPTIONS · every address gets the same Allow header") } else { format!("{TAG}Allow · {a}") });
                    if !same {
                        for (i, m) in METHODS.iter().enumerate() {
                            if open(&row.cells[i].state) && !(*m == "GET" && get) {
                                let yes = set(&a).contains(*m);
                                self.tell(row, m, None, if yes { "allowed" } else { "notallowed" }, if yes { "the server’s Allow header names it" } else { "the server’s Allow header leaves it out" }, true);
                            }
                        }
                    }
                }
            }
        }
        if get {
            let Some(g) = self.send(row, "GET", &row.real, &format!("{TAG}GET")).await else { return };
            let a = (g.status, g.body.clone(), row.real.clone());
            let j = if matches!(g.status, 405 | 501 | 429) { None } else { self.compare(row, "GET", &row.real).await };
            let (state, note) = judge("GET", true, &a, j.as_ref(), true);
            self.tell(row, "GET", Some(&g), state, &note, true);
        }
    }

    async fn write(&self, row: &Row, methods: &[usize]) {
        let has_var = row.path.contains('{');
        let url = if has_var { made_up(&row.path, &row.real) } else { row.path.clone() };
        // how does it answer when only the ID is wrong?
        let mut tells = true;
        let mut answers = false;
        if has_var && matches!(row.cells[0].state.as_str(), "seen" | "works") {
            if let Some(g) = self.send(row, "GET", &url, &format!("{TAG}GET with a made-up ID, to compare")).await {
                answers = (200..300).contains(&g.status);
                if g.status >= 400 {
                    if let Some(j) = self.compare(row, "GET", &url).await {
                        tells = !same_answer((g.status, &g.body, &url), (j.0, &j.1, &j.2));
                    }
                }
            }
        }
        for i in methods {
            if self.stop() {
                return;
            }
            let m = METHODS[*i];
            if row.cells[*i].allow == Some(false) {
                self.tell(row, m, None, "notallowed", "the server’s Allow header leaves it out", true);
                continue;
            }
            if m == "DELETE" && answers {
                self.tell(row, m, None, "unclear", "not sent: this address answers a made-up ID too", true);
                continue;
            }
            let Some(g) = self.send(row, m, &url, &format!("{TAG}{m}")).await else { continue };
            let a = (g.status, g.body.clone(), url.clone());
            let j = if matches!(g.status, 405 | 501 | 429) { None } else { self.compare(row, m, &url).await };
            let (state, note) = judge(m, false, &a, j.as_ref(), tells);
            self.tell(row, m, Some(&g), state, &note, false);
        }
    }
}

pub async fn run(eng: &Engine, id: u64, spec: GridSpec) {
    let g = tokio::task::block_in_place(|| build(eng, &spec.options));
    let write = spec.mode == "write";
    let picked: HashSet<(String, String)> = spec.cells.iter().cloned().collect();
    let every = picked.is_empty();
    let has = |r: &Row, m: &str| picked.contains(&(r.key.clone(), m.to_string()));
    // (row, OPTIONS, GET, writing methods)
    let mut plan: Vec<(Row, bool, bool, Vec<usize>)> = Vec::new();
    for r in g.rows {
        let ok = |i: usize| r.cells[i].why.is_empty() && if every { open(&r.cells[i].state) && r.cells[i].count == 0 } else { has(&r, METHODS[i]) };
        let methods: Vec<usize> = if write { (1..5).filter(|i| ok(*i)).collect() } else { Vec::new() };
        let get = !write && ok(0);
        let options = !write && crate::paramqueue::careful("GET", &r.path, &[]).is_empty() && !(every && r.asked) && (0..5).any(|i| open(&r.cells[i].state) && r.cells[i].allow.is_none() && (every || has(&r, METHODS[i])));
        if get || options || !methods.is_empty() {
            plan.push((r, options, get, methods));
        }
    }
    let target = plan.first().map(|p| p.0.origin.clone()).unwrap_or_default();
    let total = plan.len();
    let job = crate::jobs::begin(crate::jobs::Start { kind: "apigrid", id: id.to_string(), title: if write { "Missing squares: writing methods".into() } else { "Missing squares".into() }, target, view: "apispec", unit: "resources", total: total as u64, ..Default::default() });
    let h = job.handle();
    let mut rep = GridReport::default();
    if plan.is_empty() {
        rep.error = Some(if g.note.is_empty() { "No open square that can be checked".into() } else { g.note });
    }
    let mut who: HashMap<String, Who> = HashMap::new();
    for (r, ..) in &plan {
        if rep.error.is_some() || who.contains_key(&r.origin) {
            continue;
        }
        let got = http::parse_absolute(&r.origin).ok_or_else(|| format!("{} is not a valid address", r.origin)).and_then(|(t, _): (Target, String)| apisend::check_scope(eng, &t).and_then(|_| apisend::who(eng, &t, if spec.who.is_empty() { "latest" } else { &spec.who })));
        match got {
            Ok(w) => {
                who.insert(r.origin.clone(), w);
            }
            Err(e) => rep.error = Some(e),
        }
    }
    let squares = std::sync::Mutex::new((0usize, 0usize));
    let emit = |x: GridHit| {
        if let Ok(mut s) = squares.lock() {
            s.0 += 1;
            s.1 += matches!(x.state.as_str(), "works" | "exists" | "refused" | "allowed") as usize;
        }
        let _ = eng.app.emit("apigrid:row", (id, &x));
    };
    if rep.error.is_none() {
        let run = Run { eng, id, who, delay: spec.delay_ms, sent: Default::default(), dead: Default::default(), locked: Default::default(), slow: Default::default(), cache: Default::default(), job: h.clone(), emit: &emit };
        let run = &run;
        let mut s = futures_util::stream::iter(plan.into_iter().map(|(r, o, g, m)| async move {
            if !run.stop() {
                if m.is_empty() { run.safe(&r, o, g).await } else { run.write(&r, &m).await }
            }
        }))
        .buffer_unordered(TOGETHER);
        let mut done = 0;
        while s.next().await.is_some() {
            done += 1;
            h.progress(done, total);
            h.found(squares.lock().map(|s| s.1).unwrap_or(0));
        }
        rep.error = run.over();
        rep.sent = run.sent.load(SeqCst);
    }
    (rep.squares, rep.found) = squares.lock().map(|s| *s).unwrap_or_default();
    rep.stopped = crate::runctl::cancelled(id);
    job.end(rep.stopped, rep.error.clone());
    crate::runctl::finish(id);
    let _ = eng.app.emit("apigrid:done", (id, &rep));
}

/// The request for a square, ready for Repeater: the documented one, else with the body another
/// request to this resource had, or the object GET returns.
pub fn request(eng: &Engine, key: &str, method: &str, o: &ModelOptions) -> Result<(Target, String), String> {
    let g = build(eng, o);
    let r = g.rows.iter().find(|r| r.key == key).ok_or("This resource is no longer in the table")?;
    let (t, _) = http::parse_absolute(&r.origin).ok_or("The address is not valid")?;
    let url = if r.real.is_empty() { made_up(&r.path, "") } else { r.real.clone() };
    let m = apichain::build(eng, o);
    let op = m.ops.iter().find(|x| x.documented && x.doc.method == method && x.base.origin == r.origin && shape(&format!("{}{}", x.base.path, x.doc.path)) == shape(&r.path));
    let text = if let Some(op) = op {
        let built = apidoc::build_request(&m.root, &op.doc, &op.base, &HashMap::new(), None, crate::engine::now_ms());
        // the real ID in place of the example
        let line = built.lines().next().unwrap_or("").to_string();
        let old = line.split_whitespace().nth(1).unwrap_or("").to_string();
        let q = old.split_once('?').map(|x| format!("?{}", x.1)).unwrap_or_default();
        built.replacen(&old, &format!("{url}{q}"), 1)
    } else {
        let mut text = format!("{method} {url} HTTP/1.1\nHost: {}\nAccept: application/json, */*\n", r.host);
        if matches!(method, "POST" | "PUT" | "PATCH") {
            let mut body = None;
            for i in [2, 3, 1] {
                if let Some(m) = Some(r.cells[i].last).filter(|id| *id > 0 && r.cells[i].count > 0).and_then(|id| apidoc::message(eng, id)) {
                    body = serde_json::from_slice::<Value>(&m.req_body).ok().filter(|v| v.is_object());
                    if body.is_some() {
                        break;
                    }
                }
            }
            let body = body.or_else(|| Some(r.cells[0].last).filter(|id| *id > 0).and_then(|id| apidoc::message(eng, id)).and_then(|m| serde_json::from_slice::<Value>(&m.body).ok()).filter(|v| v.is_object()));
            let body = body.and_then(|v| serde_json::to_string_pretty(&v).ok()).unwrap_or_else(|| "{}".into());
            text.push_str(&format!("Content-Type: application/json\n\n{body}"));
        } else {
            text.push('\n');
        }
        text
    };
    let raw = apisend::dress(&http::text_to_message(&text, true, true), &apisend::who(eng, &t, "latest")?);
    Ok((t, String::from_utf8_lossy(&raw).replace("\r\n", "\n")))
}

#[cfg(test)]
mod tests {
    use super::*;

    const O: &str = "https://api.test";

    fn k(path: &str, method: &str, doc: bool) -> (String, String, String, bool) {
        (O.into(), path.into(), method.into(), doc)
    }

    fn s(id: u64, method: &str, path: &str, status: u16, comment: &str) -> Seen {
        Seen { id, method: method.into(), origin: O.into(), path: path.into(), status, comment: comment.into(), allow: None }
    }

    fn cell<'a>(rows: &'a [Row], path: &str, m: &str) -> &'a Cell {
        &rows.iter().find(|r| r.path == path).unwrap().cells[METHODS.iter().position(|x| *x == m).unwrap()]
    }

    #[test]
    fn squares() {
        let known = [k("/api/orders", "GET", false), k("/api/orders", "POST", true), k("/api/orders/{orderId}", "PUT", false), k("/api/orders/{id}", "DELETE", true), k("/api/orders/{id}/items", "GET", true)];
        let mut seen = vec![
            s(1, "GET", "/api/orders", 200, ""),
            s(2, "PUT", "/api/orders/57", 200, ""),
            s(3, "PATCH", "/api/orders/57", 405, ""),
            s(4, "POST", "/api/orders/999999999", 404, "Missing squares · exists · made-up ID; there"),
            s(5, "GET", "/api/orders/58", 200, "Missing squares · works · answers"),
            s(6, "OPTIONS", "/api/orders", 204, "Missing squares · Allow · GET, POST, DELETE"),
        ];
        seen[5].allow = Some("GET, POST, DELETE".into());
        let r = grid(&known, &seen);
        assert_eq!(r.iter().map(|r| r.path.as_str()).collect::<Vec<_>>(), ["/api/orders", "/api/orders/{orderId}", "/api/orders/{id}/items"]);
        let st = |p: &str| METHODS.map(|m| cell(&r, p, m).state.clone());
        assert_eq!(st("/api/orders"), ["seen", "doc", "notallowed", "notallowed", "allowed"]);
        assert_eq!(st("/api/orders/{orderId}"), ["works", "exists", "seen", "notallowed", "doc"]);
        assert_eq!(st("/api/orders/{id}/items"), ["doc", "", "", "", ""]);
        // the newest ID that worked, not the made-up one; the neighbour lends it
        assert_eq!(r[1].real, "/api/orders/58");
        assert_eq!(r[2].real, "/api/orders/58/items");
        assert!(!cell(&r, "/api/orders", "DELETE").why.is_empty());
        assert!(cell(&r, "/api/orders/{orderId}", "DELETE").why.is_empty());
        assert!(cell(&r, "/api/orders", "PUT").why.is_empty());
    }

    #[test]
    fn left_alone() {
        assert!(!why_not("POST", "/api/refresh", "/api/refresh", false, false, false).is_empty());
        assert!(!why_not("POST", "/api/orders/{id}/cancel", "/api/orders/5/cancel", true, true, false).is_empty());
        assert!(!why_not("GET", "/api/logout", "/api/logout", true, false, false).is_empty());
        assert!(!why_not("DELETE", "/api/orders/{id}/items", "/api/orders/5/items", true, true, false).is_empty());
        assert!(!why_not("GET", "/api/orders/{id}", "", true, true, true).is_empty());
        assert!(why_not("PATCH", "/api/orders/{id}", "", true, true, true).is_empty());
    }

    #[test]
    fn addresses() {
        assert_eq!(made_up("/a/{x}/b/{y}", "/a/3/b/9"), "/a/3/b/999999999");
        assert_eq!(made_up("/a/{x}", "/a/65f1c0a2b3d4e5f601020304"), "/a/000000000000000000000000");
        assert_eq!(made_up("/a/{x}", "/a/alice"), format!("/a/{JUNK}"));
        assert_eq!(elsewhere("/api/orders/{id}", "/api/orders/9").unwrap(), format!("/api/{JUNK}/9"));
        assert_eq!(elsewhere("/api/v1", "/api/v1"), None);
    }

    #[test]
    fn verdicts() {
        let a = |s: u16, b: &str, u: &str| (s, b.as_bytes().to_vec(), u.to_string());
        let j = a(404, "Cannot PUT /api/zq7belchynone/9", "/api/zq7belchynone/9");
        let v = |m: &str, x: Answer, tells| judge(m, false, &x, Some(&j), tells).0;
        assert_eq!(v("PUT", a(404, "Cannot PUT /api/orders/9", "/api/orders/9"), true), "missing");
        assert_eq!(v("PUT", a(404, "Cannot PUT /api/orders/9", "/api/orders/9"), false), "unclear");
        assert_eq!(v("DELETE", a(404, "{\"error\":\"order not found\"}", "/api/orders/9"), true), "exists");
        assert_eq!(v("PUT", a(400, "Unexpected end of JSON input", "/api/orders/9"), true), "exists");
        assert_eq!(v("PUT", a(403, "no", "/api/orders/9"), true), "refused");
        assert_eq!(v("PUT", a(405, "", "/api/orders/9"), true), "notallowed");
        assert_eq!(v("PUT", a(200, "{}", "/api/orders/9"), true), "works");
        let login = a(401, "login", "/api/zq7belchynone/9");
        assert_eq!(judge("PUT", false, &a(401, "login", "/api/orders/9"), Some(&login), true).0, "unclear");
        assert_eq!(judge("GET", true, &a(404, "{\"error\":\"gone\"}", "/api/orders/9"), Some(&j), true).0, "missing");
    }
}
