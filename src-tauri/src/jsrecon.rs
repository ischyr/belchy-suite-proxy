//! JS analyzer (the Recon page). As in-scope HTML and JavaScript flow through the proxy, every
//! script — and, on request, its source map and the lazy chunks nobody loaded yet — is analysed by
//! `jsparse`: HTTP calls with method / body / query / headers, SPA routes and their guards, GraphQL
//! operations, feature flags and leaked secrets. Each finding keeps its evidence (file, line, code,
//! the role check guarding it) and is matched against History: what the app can call but nobody
//! requested yet is listed as "never requested", fed to the coverage map, and can be probed (safe
//! methods only by default) to see which hidden endpoints really exist.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use parking_lot::Mutex;
use regex::Regex;
use serde::{Deserialize, Serialize};
use tauri::Emitter;

use crate::checks::Severity;
use crate::engine::Engine;
use crate::http::{self, Head, Target};
use crate::jsparse;

const MAX_BODY: usize = 16 * 1024 * 1024;
const MAX_ENDPOINTS: usize = 10_000;
const MAX_ROUTES: usize = 4000;
const MAX_GQL: usize = 4000;
const MAX_FLAGS: usize = 3000;
const MAX_FILES: usize = 6000;
const MAX_SECRETS: usize = 500;
const MAX_REFS: usize = 8000;
const FETCH_PER_RUN: usize = 600;

// ---- stored items ----------------------------------------------------------------------------

#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Evidence {
    /// URL of the script (or source map) it was found in
    pub source: String,
    /// original source file, when it came from a source map
    pub file: String,
    pub line: u32,
    pub snippet: String,
    /// highlight [start, end) in `snippet`
    pub hl: [u32; 2],
    /// a role / permission check right before it
    pub gate: String,
}

#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Probe {
    pub status: u16,
    pub len: usize,
    /// open | exists | auth | redirect | error | missing | same | skipped | failed
    pub kind: String,
    pub verdict: String,
    pub base_status: u16,
    pub base_len: usize,
    pub ms: u64,
    pub at: u64,
    pub request: String,
    pub response: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Endpoint {
    pub id: u64,
    /// as shown: `/api/users/{id}`, `{apiUrl}/profile`, `https://x/y`
    pub value: String,
    /// request path, templated, without the query
    pub path: String,
    pub host: String,
    pub target: Target,
    /// URL of the HTML / JS it was found in
    pub source: String,
    pub time: u64,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub base: String,
    #[serde(default)]
    pub query: Vec<String>,
    /// literal query values from the code (`?limit=50`), used when building the request
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub qvals: Vec<(String, String)>,
    #[serde(default)]
    pub body: Vec<String>,
    #[serde(default)]
    pub body_kind: String,
    #[serde(default)]
    pub headers: Vec<String>,
    #[serde(default)]
    pub via: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub ev: Evidence,
    #[serde(default)]
    pub count: u32,
    #[serde(default)]
    pub probe: Option<Probe>,
    /// a path prefix learnt from History (`/api` for a client whose base is set at runtime)
    #[serde(default)]
    pub prefix: String,
}

#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Route {
    pub id: u64,
    pub path: String,
    pub host: String,
    pub target: Option<Target>,
    pub guards: Vec<String>,
    pub meta: String,
    pub component: String,
    pub via: String,
    pub tags: Vec<String>,
    pub ev: Evidence,
    pub time: u64,
}

#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct GqlOp {
    pub id: u64,
    pub kind: String,
    pub name: String,
    pub vars: Vec<(String, String)>,
    pub fields: Vec<String>,
    pub text: String,
    pub spreads: Vec<String>,
    pub hash: String,
    /// path or absolute URL of the GraphQL endpoint it is sent to
    pub endpoint: String,
    pub host: String,
    pub target: Option<Target>,
    pub tags: Vec<String>,
    pub ev: Evidence,
    pub time: u64,
    pub probe: Option<Probe>,
}

#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Flag {
    pub id: u64,
    pub name: String,
    pub default: String,
    pub provider: String,
    /// endpoints / routes right after the check (what the flag probably unlocks)
    pub near: Vec<String>,
    pub host: String,
    pub tags: Vec<String>,
    pub ev: Evidence,
    pub time: u64,
}

#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct FileRec {
    pub url: String,
    pub host: String,
    /// script | inline | chunk | map
    pub kind: String,
    /// browser | analyzer
    pub loaded_by: String,
    pub size: usize,
    /// source map URL ("" none, "inline")
    pub map: String,
    pub parent: String,
    pub calls: u32,
    pub routes: u32,
    pub gql: u32,
    pub flags: u32,
    /// source maps: original files analysed / skipped (node_modules …)
    pub sources: Vec<String>,
    pub skipped: u32,
    pub time: u64,
}

#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Ref {
    pub url: String,
    /// fallback URL when the first answers 404 (bundler paths are ambiguous)
    pub alt: String,
    /// chunk | map | map-guess
    pub kind: String,
    pub parent: String,
    pub page: Option<Target>,
    /// "" pending | fetched | missing | html | error … | out of scope
    pub state: String,
    pub lazy: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Secret {
    pub id: u64,
    pub kind: String,
    pub value: String,
    pub host: String,
    pub source: String,
    pub time: u64,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct State {
    endpoints: Vec<Endpoint>,
    secrets: Vec<Secret>,
    routes: Vec<Route>,
    gql: Vec<GqlOp>,
    flags: Vec<Flag>,
    files: Vec<FileRec>,
    refs: Vec<Ref>,
    fragments: HashMap<String, String>,
    /// GraphQL endpoints seen per host
    gql_eps: HashMap<String, String>,
}

pub struct JsRecon {
    st: Mutex<State>,
    next: AtomicU64,
    dirty: AtomicBool,
    saved_at: AtomicU64,
    pub fetching: AtomicBool,
    pub probing: AtomicBool,
    cancel: AtomicBool,
}

impl Default for JsRecon {
    fn default() -> Self {
        Self::new()
    }
}

/// Where a script ran: relative URLs resolve against the page, not the CDN serving the file.
pub struct Ctx {
    pub script: Target,
    pub url: String,
    pub page: Target,
    pub file: String,
    pub kind: &'static str,
    pub loaded_by: &'static str,
    pub parent: String,
    pub lazy: bool,
}

#[derive(Default)]
struct Added {
    endpoints: Vec<String>,
    secrets: Vec<Secret>,
}

fn now() -> u64 {
    crate::engine::now_ms()
}

fn union(a: &mut Vec<String>, b: impl IntoIterator<Item = String>) {
    for x in b {
        if !a.contains(&x) {
            a.push(x);
        }
    }
}

impl JsRecon {
    pub fn new() -> Self {
        Self { st: Mutex::new(State::default()), next: AtomicU64::new(1), dirty: AtomicBool::new(false), saved_at: AtomicU64::new(0), fetching: AtomicBool::new(false), probing: AtomicBool::new(false), cancel: AtomicBool::new(false) }
    }

    /// Replaces state from the stored JSON (on project switch).
    pub fn load(&self, json: Option<&str>) {
        let st: State = json.and_then(|s| serde_json::from_str(s).ok()).unwrap_or_default();
        let max = st.endpoints.iter().map(|e| e.id).chain(st.secrets.iter().map(|s| s.id)).chain(st.routes.iter().map(|r| r.id)).chain(st.gql.iter().map(|g| g.id)).chain(st.flags.iter().map(|f| f.id)).max().unwrap_or(0);
        self.next.store(max + 1, Ordering::SeqCst);
        *self.st.lock() = st;
        self.dirty.store(false, Ordering::SeqCst);
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(&*self.st.lock()).unwrap_or_else(|_| "{}".into())
    }

    pub fn reset(&self) {
        *self.st.lock() = State::default();
    }

    pub fn clear(&self) {
        self.reset();
    }

    pub fn endpoints(&self) -> Vec<Endpoint> {
        self.st.lock().endpoints.iter().rev().cloned().collect()
    }

    pub fn secrets(&self) -> Vec<Secret> {
        self.st.lock().secrets.iter().rev().cloned().collect()
    }

    pub fn routes(&self) -> Vec<Route> {
        self.st.lock().routes.clone()
    }

    pub fn gql_ops(&self) -> Vec<GqlOp> {
        self.st.lock().gql.clone()
    }

    fn id(&self) -> u64 {
        self.next.fetch_add(1, Ordering::SeqCst)
    }

    /// Saves to the project at most every 20 s while browsing (and on demand).
    pub fn save(&self, eng: &Engine, force: bool) {
        let t = now();
        if force || t.saturating_sub(self.saved_at.load(Ordering::SeqCst)) > 20_000 {
            self.saved_at.store(t, Ordering::SeqCst);
            self.dirty.store(false, Ordering::SeqCst);
            eng.kv_set("jsrecon".into(), self.to_json());
        } else {
            self.dirty.store(true, Ordering::SeqCst);
        }
    }

    pub fn flush(&self, eng: &Engine) {
        if self.dirty.load(Ordering::SeqCst) {
            self.save(eng, true);
        }
    }

    pub fn stop(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }

    // ---- passive: a proxied response ----------------------------------------------------------

    /// Scans one proxied HTML / JS (or source map) response. Runs on a blocking thread.
    pub fn analyze(&self, eng: &Engine, target: &Target, request: &[u8], response: &[u8]) {
        let split = http::split_head(response);
        let head = Head::parse(&response[..split]);
        let ctype = head.get("content-type").unwrap_or("").to_ascii_lowercase();
        let (_, path, query) = http::request_line_parts(request);
        let url = format!("{}{}{}", target.origin(), path, if query.is_empty() { String::new() } else { format!("?{query}") });
        let is_map = path.ends_with(".map") && (ctype.contains("json") || ctype.is_empty() || ctype.contains("octet"));
        let is_js = ctype.contains("javascript") || ctype.contains("ecmascript") || (ctype.is_empty() && (path.ends_with(".js") || path.ends_with(".mjs")));
        let is_html = ctype.contains("text/html") || ctype.contains("application/xhtml");
        if !is_js && !is_html && !is_map {
            return;
        }
        let status = head.first.split_whitespace().nth(1).and_then(|s| s.parse::<u16>().ok()).unwrap_or(0);
        if !(200..300).contains(&status) {
            return;
        }
        let (body, _) = http::decode_body(&head, &response[split..]);
        if body.is_empty() || body.len() > MAX_BODY {
            return;
        }
        let rh = Head::parse(&request[..http::split_head(request)]);
        // a script runs in the page that loaded it: its relative URLs are the page's
        let page = if is_html {
            target.clone()
        } else {
            rh.get("referer").and_then(|r| parse_absolute(r).map(|(t, _)| t)).unwrap_or_else(|| target.clone())
        };
        let mut added = Added::default();
        if is_map {
            if self.ingest_map(&url, target, &page, &body, false) > 0 {
                let _ = eng.app.emit("jsrecon:changed", ());
                self.save(eng, false);
            }
            return;
        }
        let text = String::from_utf8_lossy(&body);
        if is_js {
            let ctx = Ctx { script: target.clone(), url: url.clone(), page, file: String::new(), kind: "script", loaded_by: "browser", parent: String::new(), lazy: false };
            added = self.ingest(&ctx, &text);
            if let Some(m) = head.get("sourcemap").or_else(|| head.get("x-sourcemap")) {
                self.add_ref(join_url(&url, m), String::new(), "map", &url, &ctx.page, false);
                self.set_file_map(&url, &join_url(&url, m));
            }
        } else if let Some(re) = script_re() {
            for cap in re.captures_iter(&text).take(200) {
                if let Some(m) = cap.get(1) {
                    if m.as_str().trim().is_empty() {
                        continue;
                    }
                    let ctx = Ctx { script: target.clone(), url: url.clone(), page: target.clone(), file: String::new(), kind: "inline", loaded_by: "browser", parent: String::new(), lazy: false };
                    let a = self.ingest(&ctx, m.as_str());
                    added.endpoints.extend(a.endpoints);
                    added.secrets.extend(a.secrets);
                }
            }
        }
        self.raise(eng, target, request, response, &url, &added);
    }

    fn raise(&self, eng: &Engine, target: &Target, request: &[u8], response: &[u8], url: &str, added: &Added) {
        if !added.endpoints.is_empty() {
            let shown: Vec<&String> = added.endpoints.iter().take(40).collect();
            let more = added.endpoints.len().saturating_sub(shown.len());
            let mut detail = format!("{} endpoint(s) referenced in JavaScript ({url}):\n", added.endpoints.len());
            for e in shown {
                detail.push_str("  ");
                detail.push_str(e);
                detail.push('\n');
            }
            if more > 0 {
                detail.push_str(&format!("  … and {more} more (JS analyzer page)"));
            }
            eng.checks.add_external(&eng.app, "JS recon", "Endpoints disclosed in JavaScript", Severity::Info, detail.trim_end(), target.clone(), request.to_vec(), Some(response.to_vec()));
        }
        for s in &added.secrets {
            let detail = format!("{} found in JavaScript ({}):\n{}", s.kind, s.source, s.value);
            eng.checks.add_external(&eng.app, "JS recon", &format!("Secret in JavaScript ({})", s.kind), Severity::Medium, &detail, target.clone(), request.to_vec(), Some(response.to_vec()));
        }
        if !added.endpoints.is_empty() || !added.secrets.is_empty() {
            let _ = eng.app.emit("jsrecon:changed", ());
            self.save(eng, false);
        }
    }

    fn set_file_map(&self, url: &str, map: &str) {
        let mut st = self.st.lock();
        if let Some(f) = st.files.iter_mut().find(|f| f.url == url) {
            f.map = map.to_string();
        }
    }

    fn add_ref(&self, url: String, alt: String, kind: &str, parent: &str, page: &Target, lazy: bool) {
        if url.is_empty() || url.starts_with("data:") {
            return;
        }
        let mut st = self.st.lock();
        if st.refs.iter().any(|r| r.url == url) || st.files.iter().any(|f| f.url == url) || st.refs.len() >= MAX_REFS {
            return;
        }
        st.refs.push(Ref { url, alt, kind: kind.into(), parent: parent.into(), page: Some(page.clone()), state: String::new(), lazy });
    }

    /// Analyses one script (or one original source file of a source map) and merges the results.
    fn ingest(&self, ctx: &Ctx, text: &str) -> Added {
        let a = jsparse::analyze(text);
        let mut added = Added::default();
        let t = now();
        let ev_of = |pos: usize, end: usize| -> Evidence {
            let (line, snippet, hs, he) = jsparse::snippet(text, pos, end);
            Evidence { source: ctx.url.clone(), file: ctx.file.clone(), line, snippet, hl: [hs, he], gate: jsparse::gate_near(text, pos).unwrap_or_default() }
        };
        let lazy_tag = |tags: &mut Vec<String>| {
            if ctx.lazy {
                union(tags, ["lazy".to_string()]);
            }
        };
        // inline source map (data: URL)
        let mut map_url = String::new();
        if let Some(m) = &a.map_url {
            if let Some(b64) = m.split_once("base64,").map(|x| x.1) {
                use base64::Engine as _;
                if let Ok(json) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
                    map_url = "inline".into();
                    if ctx.kind != "source" {
                        self.ingest_map(&format!("{}#inline-map", ctx.url), &ctx.script, &ctx.page, &json, ctx.lazy);
                    }
                }
            } else if ctx.kind != "source" {
                map_url = join_url(&ctx.url, m);
                self.add_ref(map_url.clone(), String::new(), "map", &ctx.url, &ctx.page, ctx.lazy);
            }
        }
        // lazy chunks
        if ctx.kind != "source" {
            for c in &a.chunks {
                let (u, alt) = resolve_chunk(&ctx.url, &ctx.script, c, a.public_path.as_deref());
                if !u.is_empty() && u != ctx.url {
                    self.add_ref(u, alt, "chunk", &ctx.url, &ctx.page, true);
                }
            }
        }

        let mut st = self.st.lock();
        for g in &a.gql_endpoints {
            st.gql_eps.entry(ctx.page.host.clone()).or_insert_with(|| g.clone());
        }
        let mut n_calls = 0u32;
        for c in &a.calls {
            let Some((target, path)) = resolve(&c.url, &ctx.page) else { continue };
            if path.len() > 400 {
                continue;
            }
            let method = c.method.clone();
            let mut tags: Vec<String> = jsparse::name_tags(&path).into_iter().map(String::from).collect();
            if matches!(method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE") {
                tags.push("write".into());
            }
            if c.via == "websocket" || c.via == "sse" {
                tags.push(c.via.clone());
            }
            if target.host != ctx.page.host {
                tags.push("other-host".into());
            }
            let mut ev = ev_of(c.pos, c.end);
            if c.via == "string" {
                ev.gate.clear();
                let segs_of = |p: &str| p.split('/').filter(|s| !s.is_empty()).map(String::from).collect::<Vec<_>>();
                if st.routes.iter().any(|r| r.host == target.host && jsparse::route_matches(&segs_of(&r.path), &path)) {
                    continue;
                }
            }
            if !ev.gate.is_empty() {
                tags.push("gated".into());
            }
            lazy_tag(&mut tags);
            let value = if c.base.is_empty() {
                if target == ctx.page || c.url.starts_with('/') { path.clone() } else { format!("{}{}", target.origin(), path) }
            } else {
                format!("{{{}}}{}", c.base, path)
            };
            n_calls += 1;
            if let Some(e) = st.endpoints.iter_mut().find(|e| e.method == method && e.target == target && e.path == path) {
                e.count += 1;
                union(&mut e.query, c.query.clone());
                for (k, v) in &c.qvals {
                    if !e.qvals.iter().any(|(o, _)| o == k) {
                        e.qvals.push((k.clone(), v.clone()));
                    }
                }
                union(&mut e.body, c.body.clone());
                union(&mut e.headers, c.headers.clone());
                if e.body_kind.is_empty() {
                    e.body_kind = c.body_kind.clone();
                }
                // keep the most telling evidence: a role check, or readable original source
                let better = (!ev.gate.is_empty() && e.ev.gate.is_empty()) || (!ev.file.is_empty() && e.ev.file.is_empty() && (ev.gate.is_empty() == e.ev.gate.is_empty()));
                // a lazily loaded copy doesn't make an endpoint lazy when the browser loaded it too
                if !ctx.lazy {
                    e.tags.retain(|t| t != "lazy");
                }
                union(&mut e.tags, tags.into_iter().filter(|t| t != "lazy" || e.ev.source.is_empty()));
                if better {
                    e.ev = ev;
                }
                continue;
            }
            // an untyped string for a path we already know with a method adds nothing
            if method.is_empty() && st.endpoints.iter().any(|e| e.target == target && e.path == path) {
                continue;
            }
            // …and a method-less entry is replaced by the first real call
            if !method.is_empty() {
                st.endpoints.retain(|e| !(e.method.is_empty() && e.target == target && e.path == path));
            }
            added.endpoints.push(format!("{}{}", if method.is_empty() { String::new() } else { format!("{method} ") }, value));
            let id = self.id();
            st.endpoints.push(Endpoint {
                id,
                value,
                path,
                host: target.host.clone(),
                target,
                source: ctx.url.clone(),
                time: t,
                method,
                base: c.base.clone(),
                query: c.query.clone(),
                qvals: c.qvals.clone(),
                body: c.body.clone(),
                body_kind: c.body_kind.clone(),
                headers: c.headers.clone(),
                via: c.via.clone(),
                tags,
                ev,
                count: 1,
                probe: None,
                prefix: String::new(),
            });
        }
        let n = st.endpoints.len();
        if n > MAX_ENDPOINTS {
            st.endpoints.drain(..n - MAX_ENDPOINTS);
        }

        let mut n_routes = 0u32;
        for r in &a.routes {
            n_routes += 1;
            let mut tags: Vec<String> = jsparse::name_tags(&format!("{} {} {} {}", r.path, r.guards.join(" "), r.meta, r.component)).into_iter().map(String::from).collect();
            let ev = ev_of(r.pos, r.end);
            let guard_admin = Regex::new(r"(?i)admin|role|permission|staff|super|owner|internal").map(|re| re.is_match(&r.guards.join(" ")) || re.is_match(&r.meta)).unwrap_or(false);
            if guard_admin || !ev.gate.is_empty() {
                tags.push("gated".into());
            }
            lazy_tag(&mut tags);
            if let Some(x) = st.routes.iter_mut().find(|x| x.host == ctx.page.host && x.path == r.path) {
                union(&mut x.guards, r.guards.clone());
                union(&mut x.tags, tags);
                if x.meta.is_empty() {
                    x.meta = r.meta.clone();
                }
                if x.component.is_empty() || (!r.component.is_empty() && r.component.contains('/')) {
                    if !r.component.is_empty() {
                        x.component = r.component.clone();
                    }
                }
                continue;
            }
            let rs: Vec<String> = r.path.split('/').filter(|s| !s.is_empty()).map(String::from).collect();
            let host = ctx.page.host.clone();
            st.endpoints.retain(|e| !(e.via == "string" && e.host == host && jsparse::route_matches(&rs, &e.path)));
            let id = self.id();
            st.routes.push(Route { id, path: r.path.clone(), host: ctx.page.host.clone(), target: Some(ctx.page.clone()), guards: r.guards.clone(), meta: r.meta.clone(), component: r.component.clone(), via: r.via.clone(), tags, ev, time: t });
        }
        let n = st.routes.len();
        if n > MAX_ROUTES {
            st.routes.drain(..n - MAX_ROUTES);
        }

        for (name, text) in &a.fragments {
            st.fragments.entry(name.clone()).or_insert_with(|| text.clone());
        }
        let gql_ep = a.gql_endpoints.first().cloned().or_else(|| st.gql_eps.get(&ctx.page.host).cloned()).unwrap_or_else(|| "/graphql".into());
        let mut n_gql = 0u32;
        for g in &a.gql {
            n_gql += 1;
            let mut tags: Vec<String> = jsparse::name_tags(&format!("{} {}", g.name, g.fields.join(" "))).into_iter().map(String::from).collect();
            if g.kind == "mutation" {
                tags.push("write".into());
            }
            let ev = ev_of(g.pos, g.end);
            if !ev.gate.is_empty() {
                tags.push("gated".into());
            }
            lazy_tag(&mut tags);
            if let Some(x) = st.gql.iter_mut().find(|x| x.kind == g.kind && x.name == g.name && (g.name != "(anonymous)" || x.text == g.text)) {
                if x.text.is_empty() && !g.text.is_empty() {
                    x.text = g.text.clone();
                    x.fields = g.fields.clone();
                    x.spreads = g.spreads.clone();
                    x.vars = g.vars.clone();
                    x.ev = ev;
                }
                if x.hash.is_empty() {
                    x.hash = g.hash.clone();
                }
                union(&mut x.tags, tags);
                continue;
            }
            let id = self.id();
            let (target, _) = resolve(&gql_ep, &ctx.page).unwrap_or((ctx.page.clone(), "/graphql".into()));
            st.gql.push(GqlOp {
                id,
                kind: g.kind.clone(),
                name: g.name.clone(),
                vars: g.vars.clone(),
                fields: g.fields.clone(),
                text: g.text.clone(),
                spreads: g.spreads.clone(),
                hash: g.hash.clone(),
                endpoint: gql_ep.clone(),
                host: target.host.clone(),
                target: Some(target),
                tags,
                ev,
                time: t,
                probe: None,
            });
        }
        let n = st.gql.len();
        if n > MAX_GQL {
            st.gql.drain(..n - MAX_GQL);
        }

        let mut n_flags = 0u32;
        for f in &a.flags {
            n_flags += 1;
            // what the check probably unlocks: calls / routes right after it
            let mut near = Vec::new();
            for c in a.calls.iter().filter(|c| c.pos >= f.pos && c.pos < f.pos + 700).take(4) {
                near.push(format!("{}{}", if c.method.is_empty() { String::new() } else { format!("{} ", c.method) }, c.url));
            }
            for r in a.routes.iter().filter(|r| r.pos >= f.pos && r.pos < f.pos + 700).take(3) {
                near.push(format!("route {}", r.path));
            }
            let mut tags: Vec<String> = jsparse::name_tags(&f.name).into_iter().map(String::from).collect();
            if f.default == "false" {
                tags.push("off".into());
            }
            lazy_tag(&mut tags);
            if let Some(x) = st.flags.iter_mut().find(|x| x.name == f.name) {
                union(&mut x.near, near);
                if x.default.is_empty() {
                    x.default = f.default.clone();
                }
                if x.provider.is_empty() || x.provider == "config" {
                    if !f.provider.is_empty() {
                        x.provider = f.provider.clone();
                    }
                }
                union(&mut x.tags, tags);
                continue;
            }
            let id = self.id();
            st.flags.push(Flag { id, name: f.name.clone(), default: f.default.clone(), provider: f.provider.clone(), near, host: ctx.page.host.clone(), tags, ev: ev_of(f.pos, f.end), time: t });
        }
        let n = st.flags.len();
        if n > MAX_FLAGS {
            st.flags.drain(..n - MAX_FLAGS);
        }

        // secrets
        for (kind, re) in secret_res() {
            for m in re.find_iter(text).take(50) {
                let v = m.as_str().to_string();
                if *kind == "Hardcoded credential" && !credential_ok(&v) {
                    continue;
                }
                if st.secrets.iter().any(|s| s.host == ctx.page.host && s.value == v) {
                    continue;
                }
                let s = Secret { id: self.id(), kind: (*kind).to_string(), value: v, host: ctx.page.host.clone(), source: if ctx.file.is_empty() { ctx.url.clone() } else { format!("{} ({})", ctx.url, ctx.file) }, time: t };
                added.secrets.push(s.clone());
                st.secrets.push(s);
            }
        }
        let n = st.secrets.len();
        if n > MAX_SECRETS {
            st.secrets.drain(..n - MAX_SECRETS);
        }

        // the file itself (original sources are listed on their map)
        if ctx.kind != "source" {
            if let Some(f) = st.files.iter_mut().find(|f| f.url == ctx.url) {
                f.calls += n_calls;
                f.routes += n_routes;
                f.gql += n_gql;
                f.flags += n_flags;
                f.size = f.size.max(text.len());
                if f.map.is_empty() {
                    f.map = map_url;
                }
            } else {
                st.files.push(FileRec {
                    url: ctx.url.clone(),
                    host: ctx.script.host.clone(),
                    kind: ctx.kind.into(),
                    loaded_by: ctx.loaded_by.into(),
                    size: text.len(),
                    map: map_url,
                    parent: ctx.parent.clone(),
                    calls: n_calls,
                    routes: n_routes,
                    gql: n_gql,
                    flags: n_flags,
                    sources: Vec::new(),
                    skipped: 0,
                    time: t,
                });
                let n = st.files.len();
                if n > MAX_FILES {
                    st.files.drain(..n - MAX_FILES);
                }
            }
            if let Some(r) = st.refs.iter_mut().find(|r| r.url == ctx.url) {
                r.state = "fetched".into();
            }
        }
        added
    }

    /// A source map: every original file with content (not node_modules) is analysed.
    /// Returns how many files were analysed.
    fn ingest_map(&self, url: &str, script: &Target, page: &Target, json: &[u8], lazy: bool) -> usize {
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(json) else { return 0 };
        let sources = v["sources"].as_array().cloned().unwrap_or_default();
        let contents = v["sourcesContent"].as_array().cloned().unwrap_or_default();
        let root = v["sourceRoot"].as_str().unwrap_or("");
        let mut names = Vec::new();
        let mut skipped = 0u32;
        let mut analysed = 0;
        let mut totals = (0u32, 0u32, 0u32, 0u32);
        for (i, s) in sources.iter().enumerate() {
            let name = clean_source(&format!("{root}{}", s.as_str().unwrap_or("")));
            let content = contents.get(i).and_then(|c| c.as_str()).unwrap_or("");
            if name.contains("node_modules/") || name.starts_with("webpack/") || name.contains("(webpack)") || name.starts_with("vite/") || name.contains("\0") {
                skipped += 1;
                continue;
            }
            if content.is_empty() || content.len() > 4 * 1024 * 1024 {
                names.push(name);
                continue;
            }
            let ctx = Ctx { script: script.clone(), url: url.to_string(), page: page.clone(), file: name.clone(), kind: "source", loaded_by: "analyzer", parent: String::new(), lazy };
            let before = self.counts();
            self.ingest(&ctx, content);
            let after = self.counts();
            totals.0 += after.0.saturating_sub(before.0);
            totals.1 += after.1.saturating_sub(before.1);
            totals.2 += after.2.saturating_sub(before.2);
            totals.3 += after.3.saturating_sub(before.3);
            names.push(name);
            analysed += 1;
        }
        names.truncate(4000);
        let mut st = self.st.lock();
        let script_url = url.trim_end_matches("#inline-map").to_string();
        if let Some(f) = st.files.iter_mut().find(|f| f.url == script_url) {
            if f.map.is_empty() || f.map == "inline" {
                f.map = url.to_string();
            }
        }
        if let Some(f) = st.files.iter_mut().find(|f| f.url == url) {
            f.sources = names;
            f.skipped = skipped;
        } else {
            st.files.push(FileRec { url: url.into(), host: script.host.clone(), kind: "map".into(), loaded_by: "analyzer".into(), size: json.len(), map: String::new(), parent: String::new(), calls: totals.0, routes: totals.1, gql: totals.2, flags: totals.3, sources: names, skipped, time: now() });
        }
        if let Some(r) = st.refs.iter_mut().find(|r| r.url == url) {
            r.state = "fetched".into();
        }
        analysed
    }

    fn counts(&self) -> (u32, u32, u32, u32) {
        let st = self.st.lock();
        (st.endpoints.len() as u32, st.routes.len() as u32, st.gql.len() as u32, st.flags.len() as u32)
    }

    // ---- History matching -------------------------------------------------------------------

    pub fn list(&self, eng: &Engine) -> ListResp {
        self.flush(eng);
        let idx = HistIdx::build(eng);
        let mut st = self.st.lock();
        learn_prefixes(&idx, &mut st.endpoints);
        let endpoints: Vec<EndpointView> = st
            .endpoints
            .iter()
            .rev()
            .map(|e| {
                let full = format!("{}{}", e.prefix, e.path);
                let status = idx.endpoint_status(&e.method, &e.target, &full, !e.base.is_empty());
                EndpointView {
                    id: e.id,
                    method: e.method.clone(),
                    value: if e.prefix.is_empty() { e.value.clone() } else { format!("{}{}", e.prefix, e.value) },
                    path: full,
                    prefix: e.prefix.clone(),
                    host: e.host.clone(),
                    origin: e.target.origin(),
                    query: e.query.clone(),
                    body: e.body.clone(),
                    headers: e.headers.clone(),
                    via: e.via.clone(),
                    tags: e.tags.clone(),
                    file: if e.ev.file.is_empty() { e.ev.source.clone() } else { e.ev.file.clone() },
                    line: e.ev.line,
                    gate: e.ev.gate.clone(),
                    count: e.count,
                    probe: e.probe.as_ref().map(|p| ProbeLite { status: p.status, kind: p.kind.clone(), verdict: p.verdict.clone() }),
                    score: score(status, &e.tags, e.probe.as_ref()),
                    status: status.into(),
                    time: e.time,
                }
            })
            .collect();
        let routes: Vec<RouteView> = st
            .routes
            .iter()
            .map(|r| {
                let origin = r.target.as_ref().map(|t| t.origin()).unwrap_or_default();
                let status = if idx.route_loaded(&origin, &r.path) { "loaded" } else { "never" };
                RouteView { id: r.id, path: r.path.clone(), host: r.host.clone(), origin, guards: r.guards.clone(), meta: r.meta.clone(), component: r.component.clone(), via: r.via.clone(), tags: r.tags.clone(), file: if r.ev.file.is_empty() { r.ev.source.clone() } else { r.ev.file.clone() }, line: r.ev.line, gate: r.ev.gate.clone(), score: score(status, &r.tags, None), status: status.into() }
            })
            .collect();
        let gql: Vec<GqlView> = st
            .gql
            .iter()
            .map(|g| {
                let status = if g.name == "(anonymous)" { "unknown" } else if idx.gql_names.contains(&g.name) { "requested" } else { "never" };
                GqlView {
                    id: g.id,
                    kind: g.kind.clone(),
                    name: g.name.clone(),
                    vars: g.vars.iter().map(|(n, t)| if t.is_empty() { format!("${n}") } else { format!("${n}: {t}") }).collect(),
                    fields: g.fields.clone(),
                    endpoint: g.endpoint.clone(),
                    host: g.host.clone(),
                    has_text: !g.text.is_empty(),
                    hash: g.hash.clone(),
                    tags: g.tags.clone(),
                    file: if g.ev.file.is_empty() { g.ev.source.clone() } else { g.ev.file.clone() },
                    line: g.ev.line,
                    gate: g.ev.gate.clone(),
                    probe: g.probe.as_ref().map(|p| ProbeLite { status: p.status, kind: p.kind.clone(), verdict: p.verdict.clone() }),
                    score: score(status, &g.tags, g.probe.as_ref()),
                    status: status.into(),
                }
            })
            .collect();
        let flags: Vec<FlagView> = st.flags.iter().map(|f| FlagView { id: f.id, name: f.name.clone(), default: f.default.clone(), provider: f.provider.clone(), near: f.near.clone(), host: f.host.clone(), tags: f.tags.clone(), file: if f.ev.file.is_empty() { f.ev.source.clone() } else { f.ev.file.clone() }, line: f.ev.line }).collect();
        let mut files: Vec<FileView> = st
            .files
            .iter()
            .map(|f| FileView { url: f.url.clone(), host: f.host.clone(), kind: f.kind.clone(), loaded_by: f.loaded_by.clone(), size: f.size, map: f.map.clone(), calls: f.calls, routes: f.routes, gql: f.gql, flags: f.flags, sources: f.sources.len() as u32, skipped: f.skipped, state: "analysed".into(), parent: f.parent.clone() })
            .collect();
        for r in st.refs.iter().filter(|r| r.state != "fetched") {
            files.push(FileView { url: r.url.clone(), host: url_host(&r.url), kind: if r.kind == "chunk" { "chunk".into() } else { "map".into() }, loaded_by: String::new(), size: 0, map: String::new(), calls: 0, routes: 0, gql: 0, flags: 0, sources: 0, skipped: 0, state: if r.state.is_empty() { "not fetched".into() } else { r.state.clone() }, parent: r.parent.clone() });
        }
        let pending = st.refs.iter().filter(|r| r.state.is_empty()).count();
        let summary = Summary {
            endpoints: endpoints.len(),
            never: endpoints.iter().filter(|e| e.status == "never").count(),
            privileged: endpoints.iter().filter(|e| e.tags.iter().any(|t| t == "admin" || t == "gated")).count(),
            hidden_privileged: endpoints.iter().filter(|e| e.status == "never" && e.tags.iter().any(|t| t == "admin" || t == "gated")).count(),
            routes: routes.len(),
            routes_never: routes.iter().filter(|r| r.status == "never").count(),
            gql: gql.len(),
            gql_never: gql.iter().filter(|g| g.status == "never").count(),
            flags: flags.len(),
            files: st.files.iter().filter(|f| f.kind != "map").count(),
            maps: st.files.iter().filter(|f| f.kind == "map").count(),
            sources: st.files.iter().map(|f| f.sources.len()).sum(),
            lazy_files: st.files.iter().filter(|f| f.loaded_by == "analyzer" && f.kind == "chunk").count(),
            pending,
            fetching: self.fetching.load(Ordering::SeqCst),
            probing: self.probing.load(Ordering::SeqCst),
        };
        ListResp { endpoints, routes, gql, flags, files, secrets: st.secrets.iter().rev().cloned().collect(), summary }
    }

    /// For the coverage map: endpoints JavaScript calls that nobody requested.
    pub fn unrequested(&self, eng: &Engine) -> Vec<(String, Target, String, Vec<(String, String)>, Vec<String>)> {
        let idx = HistIdx::build(eng);
        let mut st = self.st.lock();
        learn_prefixes(&idx, &mut st.endpoints);
        st.endpoints
            .iter()
            .filter(|e| !e.target.host.contains('{') && (e.via != "string" || api_like(e)) && idx.endpoint_status(&e.method, &e.target, &format!("{}{}", e.prefix, e.path), !e.base.is_empty()) != "requested")
            .map(|e| {
                let mut params: Vec<(String, String)> = e.query.iter().map(|q| (q.clone(), "query".to_string())).collect();
                params.extend(e.body.iter().map(|b| (b.clone(), if e.body_kind == "json" { "json".to_string() } else { "body".to_string() })));
                for seg in e.path.split('/') {
                    if let Some(n) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                        params.push((n.to_string(), "path".into()));
                    }
                }
                (if e.method.is_empty() { "GET".into() } else { e.method.clone() }, e.target.clone(), format!("{}{}", e.prefix, e.path), params, e.tags.clone())
            })
            .collect()
    }

    // ---- detail + requests --------------------------------------------------------------------
}

/// A bare string (not passed to a known client) still counts for coverage when it looks like an
/// API path — `/api/…`, `/v2/…`, `/rest/…`, `/internal/…` — or carries a privileged tag.
fn api_like(e: &Endpoint) -> bool {
    const SEGS: &[&str] = &["api", "rest", "graphql", "rpc", "ajax", "services", "service", "internal", "admin", "backend", "gateway", "odata"];
    e.tags.iter().any(|t| t == "admin" || t == "debug" || t == "sensitive")
        || e.path.split('/').filter(|s| !s.is_empty()).take(3).any(|s| {
            let s = s.to_ascii_lowercase();
            SEGS.contains(&s.as_str()) || (s.len() <= 3 && s.starts_with('v') && s[1..].chars().all(|c| c.is_ascii_digit()) && s.len() > 1)
        })
}

impl JsRecon {

    pub fn detail(&self, eng: &Engine, id: u64) -> Option<Detail> {
        let st = self.st.lock();
        if let Some(e) = st.endpoints.iter().find(|e| e.id == id) {
            let e = e.clone();
            drop(st);
            let (target, text) = endpoint_request(eng, &e);
            return Some(Detail { kind: "endpoint".into(), ev: e.ev.clone(), target, request: text, probe: e.probe.clone(), extra: serde_json::json!({ "via": e.via, "count": e.count, "base": e.base, "body_kind": e.body_kind }) });
        }
        if let Some(r) = st.routes.iter().find(|r| r.id == id) {
            let r = r.clone();
            drop(st);
            let target = r.target.clone().unwrap_or(Target { host: r.host.clone(), port: 443, tls: true });
            let text = build_get(eng, &target, &fill_path(&r.path), "text/html,application/xhtml+xml,*/*;q=0.8");
            return Some(Detail { kind: "route".into(), ev: r.ev.clone(), target, request: text, probe: None, extra: serde_json::json!({ "guards": r.guards, "meta": r.meta, "component": r.component }) });
        }
        if let Some(g) = st.gql.iter().find(|g| g.id == id) {
            let g = g.clone();
            let frags = st.fragments.clone();
            drop(st);
            let (target, text, doc) = gql_request(eng, &g, &frags);
            return Some(Detail { kind: "gql".into(), ev: g.ev.clone(), target, request: text, probe: g.probe.clone(), extra: serde_json::json!({ "document": doc, "hash": g.hash }) });
        }
        if let Some(f) = st.flags.iter().find(|f| f.id == id) {
            return Some(Detail { kind: "flag".into(), ev: f.ev.clone(), target: Target { host: f.host.clone(), port: 443, tls: true }, request: String::new(), probe: None, extra: serde_json::json!({ "near": f.near }) });
        }
        None
    }

    pub fn file_sources(&self, url: &str) -> Vec<String> {
        self.st.lock().files.iter().find(|f| f.url == url).map(|f| f.sources.clone()).unwrap_or_default()
    }

    // ---- active: fetch source maps + chunks ----------------------------------------------------

    /// Fetches pending source maps and lazy chunks (and guesses `<script>.map`), analysing each.
    /// Only hosts in scope — or, with an empty scope, the hosts the app's own pages / scripts use.
    pub async fn fetch(eng: Arc<Engine>, guess_maps: bool) -> Result<FetchSummary, String> {
        let me = &eng.js_recon;
        if me.fetching.swap(true, Ordering::SeqCst) {
            return Err("Already fetching".into());
        }
        me.cancel.store(false, Ordering::SeqCst);
        let job = crate::jobs::begin(crate::jobs::Start { kind: "jsfetch", id: "1".into(), title: "JS source maps and chunks".into(), view: "jsrecon", ..Default::default() });
        let res = Self::fetch_inner(&eng, guess_maps, &job.handle()).await;
        job.end(res.as_ref().map_or(false, |s| s.stopped), res.as_ref().err().cloned());
        me.fetching.store(false, Ordering::SeqCst);
        me.save(&eng, true);
        let _ = eng.app.emit("jsrecon:changed", ());
        res
    }

    async fn fetch_inner(eng: &Arc<Engine>, guess_maps: bool, job: &crate::jobs::Handle) -> Result<FetchSummary, String> {
        let me = &eng.js_recon;
        if guess_maps {
            let files: Vec<(String, Target)> = {
                let st = me.st.lock();
                st.files.iter().filter(|f| (f.kind == "script" || f.kind == "chunk") && f.map.is_empty() && !f.url.contains('?')).filter_map(|f| parse_absolute(&f.url).map(|(t, _)| (f.url.clone(), t))).collect()
            };
            for (u, t) in files {
                me.add_ref(format!("{u}.map"), String::new(), "map-guess", &u, &t, false);
            }
        }
        let mut sum = FetchSummary::default();
        let allowed_hosts: HashSet<String> = {
            let st = me.st.lock();
            st.files.iter().filter(|f| f.loaded_by == "browser").map(|f| f.host.clone()).chain(st.refs.iter().filter_map(|r| r.page.as_ref().map(|p| p.host.clone()))).collect()
        };
        let has_scope = eng.settings().scope.iter().any(|s| !s.trim().is_empty() && !s.trim().starts_with(['!', '-']));
        loop {
            job.gate(|| me.cancel.load(Ordering::SeqCst)).await;
            if me.cancel.load(Ordering::SeqCst) || sum.requests >= FETCH_PER_RUN {
                sum.stopped = me.cancel.load(Ordering::SeqCst);
                break;
            }
            let next = {
                let mut st = me.st.lock();
                let r = st.refs.iter_mut().find(|r| r.state.is_empty());
                r.map(|r| {
                    r.state = "fetching".into();
                    r.clone()
                })
            };
            let Some(r) = next else { break };
            let Some((target, _)) = parse_absolute(&r.url) else {
                me.set_ref_state(&r.url, "bad URL");
                continue;
            };
            let ok_host = if has_scope { eng.in_scope(&target.host) } else { allowed_hosts.contains(&target.host) };
            if !ok_host {
                me.set_ref_state(&r.url, "out of scope");
                sum.out_of_scope += 1;
                continue;
            }
            let pending_total = me.st.lock().refs.iter().filter(|r| r.state.is_empty()).count();
            job.progress(sum.requests as usize, sum.requests as usize + pending_total + 1);
            job.label(&r.url);
            let _ = eng.app.emit("jsrecon:progress", serde_json::json!({ "phase": "fetch", "done": sum.requests, "left": pending_total, "url": r.url }));
            let mut urls = vec![r.url.clone()];
            if !r.alt.is_empty() {
                urls.push(r.alt.clone());
            }
            let mut state = String::from("missing");
            for u in urls {
                let Some((t, path)) = parse_absolute(&u) else { continue };
                let page = r.page.clone().unwrap_or_else(|| t.clone());
                let text = build_get(eng, &t, &path, "*/*");
                let text = if r.parent.is_empty() { text } else { text.replacen("\r\n\r\n", &format!("\r\nReferer: {}\r\n\r\n", r.parent), 1) };
                sum.requests += 1;
                let ex = match crate::client::send(&t, text.as_bytes(), eng.timeout()).await {
                    Ok(ex) => ex,
                    Err(e) => {
                        state = format!("error: {e:#}").chars().take(120).collect();
                        continue;
                    }
                };
                if ex.status != 200 {
                    state = if ex.status == 404 { "missing".into() } else { format!("HTTP {}", ex.status) };
                    continue;
                }
                let bs = http::split_head(&ex.response);
                let head = Head::parse(&ex.response[..bs]);
                let (body, _) = http::decode_body(&head, &ex.response[bs..]);
                let start = String::from_utf8_lossy(&body[..body.len().min(200)]).trim_start().to_ascii_lowercase();
                if start.starts_with("<!doctype") || start.starts_with("<html") || start.starts_with('<') {
                    // SPA fallback: the app's index page for any unknown path
                    state = "html (not there)".into();
                    continue;
                }
                if body.len() > MAX_BODY {
                    state = "too big".into();
                    break;
                }
                let is_map = r.kind.starts_with("map") || start.starts_with("{") && body.windows(9).any(|w| w == b"\"sources\"");
                if is_map {
                    let n = me.ingest_map(&u, &t, &page, &body, r.lazy);
                    sum.maps += 1;
                    sum.sources += n;
                    if u != r.url {
                        me.set_ref_state(&r.url, "fetched");
                    }
                    if let Some(parent) = (!r.parent.is_empty()).then_some(&r.parent) {
                        me.set_file_map(parent, &u);
                    }
                } else {
                    let ctx = Ctx { script: t.clone(), url: u.clone(), page: page.clone(), file: String::new(), kind: "chunk", loaded_by: "analyzer", parent: r.parent.clone(), lazy: r.lazy };
                    let text = String::from_utf8_lossy(&body).into_owned();
                    let added = tauri::async_runtime::spawn_blocking({
                        let eng = eng.clone();
                        move || eng.js_recon.ingest(&ctx, &text).endpoints.len()
                    })
                    .await
                    .unwrap_or(0);
                    sum.chunks += 1;
                    sum.endpoints += added;
                    if u != r.url {
                        me.set_ref_state(&r.url, "fetched");
                    }
                }
                state = "fetched".into();
                break;
            }
            if state != "fetched" {
                sum.failed += 1;
            }
            if r.kind == "map-guess" && state != "fetched" {
                // a guess that missed is just noise: forget it
                let mut st = me.st.lock();
                st.refs.retain(|x| x.url != r.url);
            } else {
                me.set_ref_state(&r.url, &state);
            }
        }
        Ok(sum)
    }

    fn set_ref_state(&self, url: &str, state: &str) {
        let mut st = self.st.lock();
        if let Some(r) = st.refs.iter_mut().find(|r| r.url == url) {
            if r.state != "fetched" {
                r.state = state.to_string();
            }
        }
    }

    // ---- active: probe ------------------------------------------------------------------------

    /// Sends each endpoint (or GraphQL query) once with the session, next to a made-up sibling
    /// path as baseline, and records whether it exists. DELETE is never sent; POST / PUT / PATCH
    /// and GraphQL mutations only with `writes`.
    pub async fn probe(eng: Arc<Engine>, ids: Vec<u64>, writes: bool) -> Result<ProbeSummary, String> {
        let me = &eng.js_recon;
        if me.probing.swap(true, Ordering::SeqCst) {
            return Err("A probe is already running".into());
        }
        me.cancel.store(false, Ordering::SeqCst);
        let job = crate::jobs::begin(crate::jobs::Start { kind: "jsprobe", id: "1".into(), title: "JS endpoint probe".into(), view: "jsrecon", total: ids.len() as u64, unit: "endpoints", ..Default::default() });
        let res = Self::probe_inner(&eng, ids, writes, &job.handle()).await;
        job.end(res.as_ref().map_or(false, |s| s.stopped), res.as_ref().err().cloned());
        me.probing.store(false, Ordering::SeqCst);
        me.save(&eng, true);
        let _ = eng.app.emit("jsrecon:changed", ());
        res
    }

    async fn probe_inner(eng: &Arc<Engine>, ids: Vec<u64>, writes: bool, job: &crate::jobs::Handle) -> Result<ProbeSummary, String> {
        let me = &eng.js_recon;
        let mut sum = ProbeSummary::default();
        let mut baselines: HashMap<String, (u16, usize, String)> = HashMap::new();
        let total = ids.len();
        for (k, id) in ids.into_iter().enumerate() {
            job.progress(k, total);
            job.gate(|| me.cancel.load(Ordering::SeqCst)).await;
            if me.cancel.load(Ordering::SeqCst) {
                sum.stopped = true;
                break;
            }
            let _ = eng.app.emit("jsrecon:progress", serde_json::json!({ "phase": "probe", "done": k, "total": total }));
            let (ep, gq, frags) = {
                let st = me.st.lock();
                (st.endpoints.iter().find(|e| e.id == id).cloned(), st.gql.iter().find(|g| g.id == id).cloned(), st.fragments.clone())
            };
            let skip = |why: &str| Probe { kind: "skipped".into(), verdict: why.into(), at: now(), ..Default::default() };
            if let Some(e) = ep {
                let m = if e.method.is_empty() { "GET".to_string() } else { e.method.clone() };
                let p = if m == "DELETE" {
                    skip("DELETE is never sent automatically — open it in Repeater")
                } else if matches!(m.as_str(), "POST" | "PUT" | "PATCH") && !writes {
                    skip("Write method — not probed (enable “include POST/PUT/PATCH”)")
                } else if e.target.host.contains('{') || e.via == "websocket" {
                    skip("Host is a template / WebSocket — open it in Repeater")
                } else if !eng.in_scope(&e.target.host) {
                    skip("Host out of scope")
                } else {
                    let (t, req) = endpoint_request(eng, &e);
                    // baseline: a made-up sibling of the last path segment, same method
                    let full = format!("{}{}", e.prefix, e.path);
                    let parent = full.rsplit_once('/').map(|x| x.0).unwrap_or("");
                    let bkey = format!("{m} {}{parent}", t.origin());
                    if !baselines.contains_key(&bkey) {
                        let fake = format!("{parent}/belchy{:08x}", (now() as u32).wrapping_mul(2654435761));
                        let breq = replace_path(&req, &fake);
                        let b = match crate::client::send(&t, breq.as_bytes(), eng.timeout()).await {
                            Ok(ex) => (ex.status, body_len(&ex.response), title_of(&ex.response)),
                            Err(_) => (0, 0, String::new()),
                        };
                        sum.requests += 1;
                        baselines.insert(bkey.clone(), b);
                    }
                    let b = baselines.get(&bkey).cloned().unwrap_or_default();
                    sum.requests += 1;
                    match crate::client::send(&t, req.as_bytes(), eng.timeout()).await {
                        Ok(ex) => classify(&req, &ex.response, ex.status, ex.duration.as_millis() as u64, b, false),
                        Err(err) => Probe { kind: "failed".into(), verdict: format!("{err:#}").chars().take(160).collect(), request: req, at: now(), ..Default::default() },
                    }
                };
                tally(&mut sum, &p);
                let mut st = me.st.lock();
                if let Some(x) = st.endpoints.iter_mut().find(|x| x.id == id) {
                    x.probe = Some(p);
                }
            } else if let Some(g) = gq {
                let p = if g.kind == "subscription" {
                    skip("Subscriptions need a WebSocket — open it in Repeater")
                } else if g.kind == "mutation" && !writes {
                    skip("Mutation — not probed (enable “include POST/PUT/PATCH and mutations”)")
                } else if g.text.is_empty() && g.hash.is_empty() {
                    skip("Only the operation name is in the bundle (no query text or persisted id)")
                } else {
                    let (t, req, _) = gql_request(eng, &g, &frags);
                    if !eng.in_scope(&t.host) {
                        skip("Host out of scope")
                    } else {
                        sum.requests += 1;
                        match crate::client::send(&t, req.as_bytes(), eng.timeout()).await {
                            Ok(ex) => classify(&req, &ex.response, ex.status, ex.duration.as_millis() as u64, (0, 0, String::new()), true),
                            Err(err) => Probe { kind: "failed".into(), verdict: format!("{err:#}").chars().take(160).collect(), request: req, at: now(), ..Default::default() },
                        }
                    }
                };
                tally(&mut sum, &p);
                let mut st = me.st.lock();
                if let Some(x) = st.gql.iter_mut().find(|x| x.id == id) {
                    x.probe = Some(p);
                }
            }
            job.progress(k + 1, total);
            if k % 10 == 9 {
                let _ = eng.app.emit("jsrecon:changed", ());
            }
        }
        let _ = eng.app.emit("jsrecon:progress", serde_json::json!({ "phase": "probe", "done": total, "total": total }));
        Ok(sum)
    }
}

/// The client object of a call: `Z.get` → `Z`, `this.http.post` → `this.http`.
fn via_obj(via: &str) -> &str {
    via.rsplit_once('.').map(|x| x.0).unwrap_or(via)
}

/// Clients whose base path is set at runtime: when their calls show up in History only with an
/// extra leading prefix (`/auth/me` sent as `/api/auth/me`), that prefix applies to all of them —
/// so their never-requested calls are matched, built and probed at the right path.
fn learn_prefixes(idx: &HistIdx, eps: &mut [Endpoint]) {
    let mut votes: HashMap<(String, String), HashMap<String, usize>> = HashMap::new();
    for e in eps.iter() {
        if !e.base.is_empty() || !e.path.starts_with('/') || e.via == "string" {
            continue;
        }
        let key = (e.target.origin(), via_obj(&e.via).to_string());
        let v = votes.entry(key).or_default();
        if idx.endpoint_status(&e.method, &e.target, &e.path, false) == "requested" {
            *v.entry(String::new()).or_default() += 1;
        } else if let Some(p) = idx.suffix_prefix(&e.method, &e.target, &e.path) {
            *v.entry(p).or_default() += 1;
        }
    }
    let winners: HashMap<(String, String), String> = votes
        .into_iter()
        .filter_map(|(k, v)| {
            let (best, n) = v.iter().max_by_key(|(p, n)| (**n, p.is_empty()))?;
            let total: usize = v.values().sum();
            (!best.is_empty() && (*n >= 2 || total == 1) && *n * 2 > total).then(|| (k, best.clone()))
        })
        .collect();
    for e in eps.iter_mut() {
        if !e.base.is_empty() || e.via == "string" {
            continue;
        }
        let key = (e.target.origin(), via_obj(&e.via).to_string());
        e.prefix = winners.get(&key).filter(|p| !e.path.starts_with(&format!("{p}/"))).cloned().unwrap_or_default();
    }
}

fn tally(sum: &mut ProbeSummary, p: &Probe) {
    match p.kind.as_str() {
        "open" => sum.open += 1,
        "exists" | "auth" | "error" | "redirect" => sum.exists += 1,
        "skipped" => sum.skipped += 1,
        "failed" => sum.failed += 1,
        _ => sum.missing += 1,
    }
}

fn body_len(raw: &[u8]) -> usize {
    raw.len() - http::split_head(raw).min(raw.len())
}

fn title_of(raw: &[u8]) -> String {
    let bs = http::split_head(raw);
    let head = Head::parse(&raw[..bs]);
    let (body, _) = http::decode_body(&head, &raw[bs..]);
    let t = String::from_utf8_lossy(&body[..body.len().min(64 * 1024)]).to_string();
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r#"(?is)<title[^>]*>(.*?)</title>|"(?:message|error|detail)"\s*:\s*"([^"]{0,120})""#).unwrap());
    re.captures(&t).and_then(|c| c.get(1).or_else(|| c.get(2))).map(|m| m.as_str().trim().to_string()).unwrap_or_default()
}

fn classify(req: &str, raw: &[u8], status: u16, ms: u64, base: (u16, usize, String), graphql: bool) -> Probe {
    let len = body_len(raw);
    let title = title_of(raw);
    let resp: String = String::from_utf8_lossy(&raw[..raw.len().min(48 * 1024)]).into_owned();
    let mut p = Probe { status, len, ms, at: now(), base_status: base.0, base_len: base.1, request: req.to_string(), response: resp, ..Default::default() };
    let (kind, verdict): (&str, String) = if graphql {
        let bs = http::split_head(raw);
        let head = Head::parse(&raw[..bs]);
        let (body, _) = http::decode_body(&head, &raw[bs..]);
        let b = String::from_utf8_lossy(&body).to_string();
        let lower = b.to_ascii_lowercase();
        let msg = serde_json::from_str::<serde_json::Value>(&b).ok().and_then(|v| v["errors"][0]["message"].as_str().map(|s| s.to_string())).unwrap_or_default();
        let data_ok = serde_json::from_str::<serde_json::Value>(&b).ok().map(|v| v.get("data").map_or(false, |d| !d.is_null() && d.as_object().map_or(true, |o| o.values().any(|x| !x.is_null())))).unwrap_or(false);
        if data_ok && msg.is_empty() {
            ("open", "Answered with data for this session".into())
        } else if lower.contains("cannot query field") || lower.contains("unknown operation") || lower.contains("persistedquerynotfound") || lower.contains("unknown type") {
            ("missing", format!("Not in the schema: {msg}"))
        } else if Regex::new(r"(?i)not authori[sz]ed|forbidden|permission|access denied|unauthenticated|not allowed|must be (an )?admin|insufficient").map(|r| r.is_match(&b)).unwrap_or(false) {
            ("auth", format!("Exists — refused for this session: {msg}"))
        } else if lower.contains("variable") || lower.contains("argument") || lower.contains("expected") || data_ok {
            ("exists", format!("Exists — wants other input: {msg}"))
        } else if status >= 500 {
            ("error", format!("Server error {status}: {msg}"))
        } else if status == 404 {
            ("missing", "GraphQL endpoint not found (404)".into())
        } else {
            ("exists", if msg.is_empty() { format!("HTTP {status}") } else { msg })
        }
    } else {
        let same = status == base.0 && base.0 != 0 && (len as i64 - base.1 as i64).unsigned_abs() as usize <= (base.1 / 10).max(64) && title == base.2;
        if same {
            ("same", format!("Same answer as a made-up path ({status}) — probably not there, or a catch-all"))
        } else {
            match status {
                200..=299 => ("open", format!("Answered {status} with this session ({len} bytes){}", if base.0 == 404 { " — a made-up sibling gives 404" } else { "" })),
                401 | 403 => ("auth", format!("Exists — {status} for this session (needs auth or a higher role){}", if base.0 == 404 { "; a made-up sibling gives 404" } else { "" })),
                405 => ("exists", "Exists — method not allowed (try other methods)".into()),
                400 | 409 | 415 | 422 => ("exists", format!("Exists — {status}, wants other input")),
                300..=399 => {
                    let loc = Head::parse(&raw[..http::split_head(raw)]).get("location").unwrap_or("").to_string();
                    ("redirect", format!("Redirects ({status}) to {loc}"))
                }
                404 | 410 => ("missing", format!("Not found ({status})")),
                500..=599 => ("error", format!("Server error {status} — it exists; check the response")),
                _ => ("exists", format!("HTTP {status}")),
            }
        }
    };
    p.kind = kind.into();
    p.verdict = verdict;
    p
}

// ---- views -----------------------------------------------------------------------------------

#[derive(Serialize)]
pub struct ProbeLite {
    pub status: u16,
    pub kind: String,
    pub verdict: String,
}

#[derive(Serialize)]
pub struct EndpointView {
    pub id: u64,
    pub method: String,
    pub value: String,
    pub path: String,
    pub prefix: String,
    pub host: String,
    pub origin: String,
    pub query: Vec<String>,
    pub body: Vec<String>,
    pub headers: Vec<String>,
    pub via: String,
    pub tags: Vec<String>,
    pub file: String,
    pub line: u32,
    pub gate: String,
    pub count: u32,
    pub probe: Option<ProbeLite>,
    pub score: i32,
    /// requested | other-method | never
    pub status: String,
    pub time: u64,
}

#[derive(Serialize)]
pub struct RouteView {
    pub id: u64,
    pub path: String,
    pub host: String,
    pub origin: String,
    pub guards: Vec<String>,
    pub meta: String,
    pub component: String,
    pub via: String,
    pub tags: Vec<String>,
    pub file: String,
    pub line: u32,
    pub gate: String,
    pub score: i32,
    pub status: String,
}

#[derive(Serialize)]
pub struct GqlView {
    pub id: u64,
    pub kind: String,
    pub name: String,
    pub vars: Vec<String>,
    pub fields: Vec<String>,
    pub endpoint: String,
    pub host: String,
    pub has_text: bool,
    pub hash: String,
    pub tags: Vec<String>,
    pub file: String,
    pub line: u32,
    pub gate: String,
    pub probe: Option<ProbeLite>,
    pub score: i32,
    pub status: String,
}

#[derive(Serialize)]
pub struct FlagView {
    pub id: u64,
    pub name: String,
    pub default: String,
    pub provider: String,
    pub near: Vec<String>,
    pub host: String,
    pub tags: Vec<String>,
    pub file: String,
    pub line: u32,
}

#[derive(Serialize)]
pub struct FileView {
    pub url: String,
    pub host: String,
    pub kind: String,
    pub loaded_by: String,
    pub size: usize,
    pub map: String,
    pub calls: u32,
    pub routes: u32,
    pub gql: u32,
    pub flags: u32,
    pub sources: u32,
    pub skipped: u32,
    pub state: String,
    pub parent: String,
}

#[derive(Serialize, Default)]
pub struct Summary {
    pub endpoints: usize,
    pub never: usize,
    pub privileged: usize,
    pub hidden_privileged: usize,
    pub routes: usize,
    pub routes_never: usize,
    pub gql: usize,
    pub gql_never: usize,
    pub flags: usize,
    pub files: usize,
    pub maps: usize,
    pub sources: usize,
    pub lazy_files: usize,
    pub pending: usize,
    pub fetching: bool,
    pub probing: bool,
}

#[derive(Serialize)]
pub struct ListResp {
    pub endpoints: Vec<EndpointView>,
    pub routes: Vec<RouteView>,
    pub gql: Vec<GqlView>,
    pub flags: Vec<FlagView>,
    pub files: Vec<FileView>,
    pub secrets: Vec<Secret>,
    pub summary: Summary,
}

#[derive(Serialize)]
pub struct Detail {
    pub kind: String,
    pub ev: Evidence,
    pub target: Target,
    pub request: String,
    pub probe: Option<Probe>,
    pub extra: serde_json::Value,
}

#[derive(Serialize, Default)]
pub struct FetchSummary {
    pub requests: usize,
    pub chunks: usize,
    pub maps: usize,
    pub sources: usize,
    pub endpoints: usize,
    pub failed: usize,
    pub out_of_scope: usize,
    pub stopped: bool,
}

#[derive(Serialize, Default)]
pub struct ProbeSummary {
    pub requests: usize,
    pub open: usize,
    pub exists: usize,
    pub missing: usize,
    pub skipped: usize,
    pub failed: usize,
    pub stopped: bool,
}

fn score(status: &str, tags: &[String], probe: Option<&Probe>) -> i32 {
    let mut s = match status {
        "never" => 4,
        "other-method" => 2,
        _ => 0,
    };
    for t in tags {
        s += match t.as_str() {
            "admin" => 3,
            "gated" => 3,
            "debug" => 2,
            "lazy" => 2,
            "sensitive" => 1,
            "write" => 1,
            "other-host" => -2,
            _ => 0,
        };
    }
    if let Some(p) = probe {
        s += match p.kind.as_str() {
            "open" => 4,
            "error" => 3,
            "auth" | "exists" => 2,
            "missing" | "same" => -3,
            _ => 0,
        };
    }
    s
}

// ---- History index ---------------------------------------------------------------------------

struct HistIdx {
    /// origin → [(METHOD, segments)]
    by_origin: HashMap<String, Vec<(String, Vec<String>)>>,
    html: HashMap<String, Vec<Vec<String>>>,
    gql_names: HashSet<String>,
}

fn segs(p: &str) -> Vec<String> {
    p.split(['?', '#']).next().unwrap_or(p).split('/').filter(|s| !s.is_empty()).map(|s| s.to_string()).collect()
}

fn seg_match(t: &str, h: &str) -> bool {
    if t == h {
        return true;
    }
    if let Some(name) = t.strip_prefix(':') {
        return !h.is_empty() && !name.is_empty();
    }
    if let (Some(a), Some(b)) = (t.find('{'), t.rfind('}')) {
        let (pre, suf) = (&t[..a], &t[b + 1..]);
        return h.len() > pre.len() + suf.len() && h.starts_with(pre) && h.ends_with(suf);
    }
    false
}

fn path_match(t: &[String], h: &[String], suffix: bool) -> bool {
    if suffix {
        h.len() >= t.len() && t.iter().zip(&h[h.len() - t.len()..]).all(|(a, b)| seg_match(a, b))
    } else {
        t.len() == h.len() && t.iter().zip(h).all(|(a, b)| seg_match(a, b))
    }
}

impl HistIdx {
    fn build(eng: &Engine) -> HistIdx {
        let mut by_origin: HashMap<String, Vec<(String, Vec<String>)>> = HashMap::new();
        let mut html: HashMap<String, Vec<Vec<String>>> = HashMap::new();
        let mut seen: HashSet<(String, String, String)> = HashSet::new();
        let mut gql_ids: Vec<u64> = Vec::new();
        let mut gql_names: HashSet<String> = HashSet::new();
        static OPN: OnceLock<Regex> = OnceLock::new();
        let opn = OPN.get_or_init(|| Regex::new(r#"(?:"operationName"\s*:\s*"|operationName=|\b(?:query|mutation|subscription)\s+)([A-Za-z_]\w*)"#).unwrap());
        for s in eng.summaries() {
            let origin = Target { host: s.host.clone(), port: s.port, tls: s.tls }.origin();
            let m = s.method.to_ascii_uppercase();
            if seen.insert((origin.clone(), m.clone(), s.path.clone())) {
                let sg = segs(&s.path);
                if s.mime.contains("html") {
                    html.entry(origin.clone()).or_default().push(sg.clone());
                }
                by_origin.entry(origin).or_default().push((m.clone(), sg));
            }
            let pl = s.path.to_ascii_lowercase();
            if pl.contains("graphql") || pl.contains("gql") {
                if m == "GET" {
                    for c in opn.captures_iter(&s.query) {
                        gql_names.insert(c[1].to_string());
                    }
                } else {
                    gql_ids.push(s.id);
                }
            }
        }
        for id in gql_ids.into_iter().rev().take(4000) {
            if let Some(names) = eng.with_entry(id, |e| {
                let bs = http::split_head(&e.request);
                let b = String::from_utf8_lossy(&e.request[bs.min(e.request.len())..]).to_string();
                opn.captures_iter(&b).map(|c| c[1].to_string()).collect::<Vec<_>>()
            }) {
                gql_names.extend(names);
            }
        }
        HistIdx { by_origin, html, gql_names }
    }

    fn endpoint_status(&self, method: &str, target: &Target, path: &str, base_unknown: bool) -> &'static str {
        let t = segs(path);
        let mut other = false;
        let check = |list: &Vec<(String, Vec<String>)>, other: &mut bool| -> bool {
            for (m, h) in list {
                if path_match(&t, h, base_unknown) {
                    if method.is_empty() || m == method {
                        return true;
                    }
                    *other = true;
                }
            }
            false
        };
        if base_unknown {
            for list in self.by_origin.values() {
                if check(list, &mut other) {
                    return "requested";
                }
            }
        } else if let Some(list) = self.by_origin.get(&target.origin()) {
            if check(list, &mut other) {
                return "requested";
            }
        }
        if other {
            "other-method"
        } else {
            "never"
        }
    }

    /// `/auth/status` requested as `/api/auth/status`: the extra leading segments.
    fn suffix_prefix(&self, method: &str, target: &Target, path: &str) -> Option<String> {
        let t = segs(path);
        if t.is_empty() {
            return None;
        }
        let list = self.by_origin.get(&target.origin())?;
        list.iter().find_map(|(m, h)| {
            let extra = h.len().checked_sub(t.len())?;
            if (1..=3).contains(&extra) && (method.is_empty() || m == method) && path_match(&t, &h[extra..], false) && h[..extra].iter().all(|s| !s.chars().all(|c| c.is_ascii_digit())) {
                Some(format!("/{}", h[..extra].join("/")))
            } else {
                None
            }
        })
    }

    fn route_loaded(&self, origin: &str, path: &str) -> bool {
        let t = segs(path);
        self.html.get(origin).map_or(false, |l| l.iter().any(|h| path_match(&t, h, false))) || self.by_origin.get(origin).map_or(false, |l| l.iter().any(|(m, h)| m == "GET" && path_match(&t, h, false)))
    }
}

// ---- request building ------------------------------------------------------------------------

/// Session headers of the latest request to this origin in History (Cookie, Authorization, CSRF…).
pub fn session_headers(eng: &Engine, t: &Target) -> Vec<(String, String)> {
    static KEEP: &[&str] = &["cookie", "authorization", "x-csrf-token", "x-xsrf-token", "x-csrftoken", "x-requested-with", "x-api-key", "x-auth-token", "x-access-token", "x-tenant-id", "x-client-id"];
    // An SPA sends the cookie on page loads and the bearer token only on API calls: take the
    // newest value of each session header across the recent requests to this origin.
    let mut sums = eng.summaries();
    sums.sort_by(|a, b| b.id.cmp(&a.id));
    let mut out: Vec<(String, String)> = Vec::new();
    for s in sums.iter().filter(|s| s.host == t.host && s.port == t.port).take(120) {
        let hs = eng
            .with_entry(s.id, |e| {
                let h = Head::parse(&e.request[..http::split_head(&e.request)]);
                h.headers.into_iter().filter(|(k, _)| KEEP.contains(&k.to_ascii_lowercase().as_str())).collect::<Vec<_>>()
            })
            .unwrap_or_default();
        for (k, v) in hs {
            if !out.iter().any(|(o, _)| o.eq_ignore_ascii_case(&k)) {
                out.push((k, v));
            }
        }
        if out.len() >= KEEP.len() {
            break;
        }
    }
    // keep a stable, conventional order: Cookie, Authorization, then the rest
    out.sort_by_key(|(k, _)| match k.to_ascii_lowercase().as_str() {
        "cookie" => 0,
        "authorization" => 1,
        _ => 2,
    });
    out
}

fn host_header(t: &Target) -> String {
    if (t.tls && t.port == 443) || (!t.tls && t.port == 80) {
        t.host.clone()
    } else {
        format!("{}:{}", t.host, t.port)
    }
}

fn fill_value(name: &str) -> &'static str {
    let n = name.to_ascii_lowercase();
    if n.ends_with("id") || n.starts_with("id") || n.contains("num") || n.contains("count") || n.contains("page") || n.contains("index") || n.contains("limit") || n.contains("offset") || n.contains("size") || n == "x" || n.len() == 1 {
        "1"
    } else {
        "test"
    }
}

/// `/users/{id}/files/:name` → `/users/1/files/test`
pub fn fill_path(p: &str) -> String {
    let mut out = String::new();
    let mut rest = p;
    while let Some(a) = rest.find('{') {
        out.push_str(&rest[..a]);
        let Some(b) = rest[a..].find('}') else {
            out.push_str(&rest[a..]);
            rest = "";
            break;
        };
        out.push_str(fill_value(&rest[a + 1..a + b]));
        rest = &rest[a + b + 1..];
    }
    out.push_str(rest);
    out.split('/').map(|s| if let Some(n) = s.strip_prefix(':') { fill_value(n.trim_end_matches('?')).to_string() } else { s.to_string() }).collect::<Vec<_>>().join("/")
}

fn build_get(eng: &Engine, t: &Target, path: &str, accept: &str) -> String {
    let mut s = format!("GET {path} HTTP/1.1\r\nHost: {}\r\nAccept: {accept}\r\n", host_header(t));
    for (k, v) in session_headers(eng, t) {
        s.push_str(&format!("{k}: {v}\r\n"));
    }
    s.push_str("Connection: close\r\n\r\n");
    s
}

fn replace_path(req: &str, path: &str) -> String {
    match req.split_once("\r\n") {
        Some((first, rest)) => {
            let mut parts = first.splitn(3, ' ');
            let m = parts.next().unwrap_or("GET");
            let _ = parts.next();
            let v = parts.next().unwrap_or("HTTP/1.1");
            format!("{m} {path} {v}\r\n{rest}")
        }
        None => req.to_string(),
    }
}

/// The request the code would send: method, filled path + query, session, body skeleton.
pub fn endpoint_request(eng: &Engine, e: &Endpoint) -> (Target, String) {
    let t = e.target.clone();
    let m = if e.method.is_empty() { "GET" } else { e.method.as_str() };
    let mut path = format!("{}{}", e.prefix, fill_path(&e.path));
    if !e.query.is_empty() {
        let q: Vec<String> = e.query.iter().map(|k| match e.qvals.iter().find(|(n, _)| n == k) { Some((_, v)) => format!("{k}={v}"), None => format!("{k}={}", fill_value(k)) }).collect();
        path.push(if path.contains('?') { '&' } else { '?' });
        path.push_str(&q.join("&"));
    }
    let mut s = format!("{m} {path} HTTP/1.1\r\nHost: {}\r\nAccept: application/json, text/plain, */*\r\n", host_header(&t));
    for (k, v) in session_headers(eng, &t) {
        s.push_str(&format!("{k}: {v}\r\n"));
    }
    for h in &e.headers {
        if !s.to_ascii_lowercase().contains(&format!("\r\n{}:", h.to_ascii_lowercase())) && !h.eq_ignore_ascii_case("content-type") {
            s.push_str(&format!("{h}: \r\n"));
        }
    }
    let body = match (e.body_kind.as_str(), m) {
        ("form", _) => Some(("application/x-www-form-urlencoded", e.body.iter().map(|k| format!("{k}=")).collect::<Vec<_>>().join("&"))),
        ("multipart", _) => {
            let b = "----belchy7MA4YWxkTrZu0gW";
            let mut out = String::new();
            for k in if e.body.is_empty() { vec!["file".to_string()] } else { e.body.clone() } {
                out.push_str(&format!("--{b}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n\r\n"));
            }
            out.push_str(&format!("--{b}--\r\n"));
            return (t, format!("{s}Content-Type: multipart/form-data; boundary={b}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}", out.len()));
        }
        ("json", _) | ("", "POST" | "PUT" | "PATCH") | ("raw", _) => {
            let mut o = serde_json::Map::new();
            for k in &e.body {
                o.insert(k.clone(), serde_json::Value::String(String::new()));
            }
            Some(("application/json", serde_json::Value::Object(o).to_string()))
        }
        _ => None,
    };
    match body {
        Some((ct, b)) if !matches!(m, "GET" | "HEAD") || !b.is_empty() && b != "{}" => (t, format!("{s}Content-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len())),
        _ => (t, format!("{s}Connection: close\r\n\r\n")),
    }
}

fn gql_request(eng: &Engine, g: &GqlOp, frags: &HashMap<String, String>) -> (Target, String, String) {
    let page = g.target.clone().unwrap_or(Target { host: g.host.clone(), port: 443, tls: true });
    let (t, path) = resolve(&g.endpoint, &page).unwrap_or((page, "/graphql".into()));
    let vars = jsparse::gql_variables(&g.vars);
    let name = if g.name == "(anonymous)" { None } else { Some(g.name.clone()) };
    let (doc, body) = if !g.text.is_empty() {
        let doc = jsparse::gql_document(&g.text, &g.spreads, frags);
        (doc.clone(), serde_json::json!({ "operationName": name, "query": doc, "variables": vars }))
    } else if g.hash.len() == 64 && g.hash.chars().all(|c| c.is_ascii_hexdigit()) {
        (String::new(), serde_json::json!({ "operationName": name, "variables": vars, "extensions": { "persistedQuery": { "version": 1, "sha256Hash": g.hash } } }))
    } else if !g.hash.is_empty() {
        (String::new(), serde_json::json!({ "doc_id": g.hash, "id": g.hash, "variables": vars }))
    } else {
        let decl: Vec<String> = g.vars.iter().map(|(n, t)| format!("${n}: {}", if t.is_empty() { "String" } else { t })).collect();
        let doc = format!("{} {}{} {{\n  __typename\n}}", g.kind, g.name, if decl.is_empty() { String::new() } else { format!("({})", decl.join(", ")) });
        (doc.clone(), serde_json::json!({ "operationName": name, "query": doc, "variables": vars }))
    };
    let b = body.to_string();
    let mut s = format!("POST {path} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nContent-Type: application/json\r\n", host_header(&t));
    for (k, v) in session_headers(eng, &t) {
        s.push_str(&format!("{k}: {v}\r\n"));
    }
    s.push_str(&format!("Content-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len()));
    (t, s, doc)
}

// ---- URL helpers -----------------------------------------------------------------------------

fn script_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?is)<script\b[^>]*>(.*?)</script>").ok()).as_ref()
}

fn clean_source(s: &str) -> String {
    let mut s = s.to_string();
    for p in ["webpack:///", "webpack://", "file:///", "ng://", "vite://"] {
        if let Some(r) = s.strip_prefix(p) {
            s = r.to_string();
            break;
        }
    }
    // webpack://app-name/./src/x → src/x
    if let Some(i) = s.find("/./") {
        s = s[i + 3..].to_string();
    }
    s.trim_start_matches("./").trim_start_matches('/').to_string()
}

fn url_host(u: &str) -> String {
    parse_absolute(u).map(|(t, _)| t.host).unwrap_or_default()
}

/// Parses an absolute http(s) / ws(s) URL into (Target, origin-form path).
pub fn parse_absolute(url: &str) -> Option<(Target, String)> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^(https?|wss?)://(\[[^\]]+\]|[^/:?#]+)(?::(\d+))?([^#]*)").unwrap());
    let c = re.captures(url)?;
    let tls = matches!(&c[1], "https" | "wss");
    let host = c[2].trim_start_matches('[').trim_end_matches(']').to_string();
    let port = c.get(3).and_then(|m| m.as_str().parse().ok()).unwrap_or(if tls { 443 } else { 80 });
    let mut path = c.get(4).map(|m| m.as_str().to_string()).unwrap_or_default();
    if path.is_empty() {
        path = "/".into();
    }
    if path.starts_with('?') {
        path.insert(0, '/');
    }
    Some((Target { host, port, tls }, path))
}

/// A templated URL from code → (target, path without query), against the page origin.
fn resolve(u: &str, page: &Target) -> Option<(Target, String)> {
    if let Some(rest) = u.strip_prefix("//{") {
        let path = rest.split_once('/').map(|x| format!("/{}", x.1)).unwrap_or_else(|| "/".into());
        return Some((page.clone(), path.split('?').next().unwrap_or("/").to_string()));
    }
    if u.starts_with("//") {
        return resolve(&format!("{}:{u}", page.scheme()), page);
    }
    if u.contains("://") {
        let (t, p) = parse_absolute(u)?;
        return Some((t, p.split('?').next().unwrap_or("/").to_string()));
    }
    if u.starts_with('/') {
        return Some((page.clone(), u.split('?').next().unwrap_or("/").to_string()));
    }
    None
}

/// `rel` against `base` (an absolute URL): ./x, ../x, /x, //host/x, absolute.
pub fn join_url(base: &str, rel: &str) -> String {
    let rel = rel.trim();
    if rel.contains("://") || rel.starts_with("data:") {
        return rel.to_string();
    }
    let Some((t, path)) = parse_absolute(base) else { return rel.to_string() };
    let origin = t.origin();
    if let Some(r) = rel.strip_prefix("//") {
        return format!("{}://{r}", t.scheme());
    }
    if rel.starts_with('/') {
        return format!("{origin}{rel}");
    }
    let dir = path.split(['?', '#']).next().unwrap_or("/");
    let dir = &dir[..dir.rfind('/').map(|i| i + 1).unwrap_or(1)];
    let mut parts: Vec<&str> = dir.split('/').filter(|s| !s.is_empty()).collect();
    for seg in rel.split('/') {
        match seg {
            "." | "" => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    format!("{origin}/{}", parts.join("/"))
}

/// A chunk path from a bundle → (URL, alternative URL to try on 404).
fn resolve_chunk(script_url: &str, script: &Target, c: &str, public_path: Option<&str>) -> (String, String) {
    if c.contains("://") {
        return (c.to_string(), String::new());
    }
    if c.starts_with("./") || c.starts_with("../") {
        return (join_url(script_url, c), String::new());
    }
    let origin = script.origin();
    if c.starts_with('/') {
        return (format!("{origin}{c}"), String::new());
    }
    let dir_rel = join_url(script_url, c);
    if let Some(pp) = public_path {
        if pp.contains("://") {
            return (format!("{}/{}", pp.trim_end_matches('/'), c), dir_rel);
        }
        if pp.starts_with('/') {
            return (format!("{origin}{}/{c}", pp.trim_end_matches('/')), dir_rel);
        }
        if pp.is_empty() || pp == "auto" {
            return (dir_rel, format!("{origin}/{c}"));
        }
    }
    if let Some(i) = script_url.find("/_next/") {
        if c.starts_with("static/") {
            return (format!("{}{}", &script_url[..i + 7], c), dir_rel);
        }
    }
    (format!("{origin}/{c}"), dir_rel)
}

fn credential_ok(m: &str) -> bool {
    // the value part of key: "value"
    let v = m.rsplit(['"', '\'']).nth(1).unwrap_or("");
    v.len() >= 12 && v.chars().any(|c| c.is_ascii_digit()) && v.chars().any(|c| c.is_ascii_alphabetic()) && !v.contains(' ') && !v.contains("{{") && !v.to_ascii_lowercase().contains("password")
}

fn secret_res() -> &'static [(&'static str, Regex)] {
    static RES: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    RES.get_or_init(|| {
        [
            ("AWS access key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
            ("Google API key", r"AIza[0-9A-Za-z_\-]{35}"),
            ("Google OAuth token", r"ya29\.[0-9A-Za-z_\-]{20,}"),
            ("Stripe secret key", r"\b[sr]k_live_[0-9a-zA-Z]{24,}"),
            ("GitHub token", r"\bgh[pousr]_[0-9A-Za-z]{36,}"),
            ("GitLab token", r"glpat-[0-9A-Za-z_\-]{20}"),
            ("Slack token", r"xox[baprs]-[0-9A-Za-z-]{10,}"),
            ("Slack webhook", r"https://hooks\.slack\.com/services/T[0-9A-Z]+/B[0-9A-Z]+/[0-9A-Za-z]+"),
            ("SendGrid key", r"SG\.[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43}"),
            ("Twilio account SID", r"\bAC[0-9a-fA-F]{32}\b"),
            ("Mailgun key", r"\bkey-[0-9a-zA-Z]{32}\b"),
            ("Mapbox secret token", r"\bsk\.eyJ[0-9A-Za-z_\-]{20,}\.[0-9A-Za-z_\-]{10,}"),
            ("Azure storage key", r"AccountKey=[0-9A-Za-z+/=]{60,}"),
            ("Private key", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
            ("JSON Web Token", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
            ("Hardcoded credential", r#"(?i)\b(?:client_?secret|api_?secret|secret_?key|private_?key|access_?token|auth_?token|api_?key|password|passwd)["']?\s*[:=]\s*["'][^"'\s]{12,120}["']"#),
        ]
        .iter()
        .filter_map(|(k, p)| Regex::new(p).ok().map(|re| (*k, re)))
        .collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page() -> Target {
        Target { host: "app.test".into(), port: 443, tls: true }
    }

    fn ctx(url: &str) -> Ctx {
        Ctx { script: Target { host: "cdn.test".into(), port: 443, tls: true }, url: url.into(), page: page(), file: String::new(), kind: "script", loaded_by: "browser", parent: String::new(), lazy: false }
    }

    #[test]
    fn ingest_resolves_against_the_page_and_merges() {
        let r = JsRecon::new();
        let js = r#"fetch("/api/me"); axios.post("/api/admin/users", {email: e, role: r}); if (u.isAdmin) { n.delete(`/api/admin/users/${id}`) }
            const routes = [{ path: "/admin", component: A }]; const q = gql`query AdminStats { stats { users } }`;
            var x = "AKIAIOSFODNN7EXAMPLE"; //# sourceMappingURL=app.js.map"#;
        let added = r.ingest(&ctx("https://cdn.test/static/app.js"), js);
        assert!(added.endpoints.iter().any(|e| e == "POST /api/admin/users"), "{:?}", added.endpoints);
        assert_eq!(added.secrets.len(), 1);
        let st = r.st.lock();
        let del = st.endpoints.iter().find(|e| e.method == "DELETE").unwrap();
        assert_eq!(del.target, page(), "relative URLs resolve against the page, not the CDN");
        assert_eq!(del.path, "/api/admin/users/{id}");
        assert!(del.tags.contains(&"gated".to_string()) && del.tags.contains(&"admin".to_string()) && del.tags.contains(&"write".to_string()), "{:?}", del.tags);
        assert_eq!(del.ev.gate, "isAdmin");
        assert!(del.ev.snippet.contains("n.delete"));
        let post = st.endpoints.iter().find(|e| e.method == "POST").unwrap();
        assert_eq!(post.body, vec!["email", "role"]);
        assert_eq!(st.routes[0].path, "/admin");
        assert_eq!(st.gql[0].name, "AdminStats");
        assert_eq!(st.refs[0].url, "https://cdn.test/static/app.js.map");
        assert_eq!(st.files[0].calls, 3);
        drop(st);
        // same script again: nothing new
        assert!(r.ingest(&ctx("https://cdn.test/static/app.js"), js).endpoints.is_empty());
    }

    #[test]
    fn source_maps_are_analysed_per_original_file() {
        let r = JsRecon::new();
        let map = serde_json::json!({
            "version": 3, "sources": ["webpack://app/./src/pages/admin/Impersonate.tsx", "webpack://app/./node_modules/react/index.js"],
            "sourcesContent": ["export const go = (id: string) => api.post(`/api/admin/impersonate/${id}`, {});", "fetch('/should/not/appear')"]
        });
        let n = r.ingest_map("https://app.test/static/app.js.map", &page(), &page(), map.to_string().as_bytes(), false);
        assert_eq!(n, 1);
        let st = r.st.lock();
        let e = st.endpoints.iter().find(|e| e.path == "/api/admin/impersonate/{id}").expect("endpoint from the original source");
        assert_eq!(e.ev.file, "src/pages/admin/Impersonate.tsx");
        assert!(!st.endpoints.iter().any(|e| e.path.contains("should")));
        let f = st.files.iter().find(|f| f.kind == "map").unwrap();
        assert_eq!(f.sources, vec!["src/pages/admin/Impersonate.tsx"]);
        assert_eq!(f.skipped, 1);
    }

    #[test]
    fn urls_and_chunks_resolve() {
        assert_eq!(join_url("https://a.test/static/js/main.js?v=1", "main.js.map"), "https://a.test/static/js/main.js.map");
        assert_eq!(join_url("https://a.test/assets/index.js", "./Admin-1.js"), "https://a.test/assets/Admin-1.js");
        assert_eq!(join_url("https://a.test/a/b/c.js", "../x.js"), "https://a.test/a/x.js");
        assert_eq!(join_url("https://a.test/a/b.js", "/x.js"), "https://a.test/x.js");
        let s = Target { host: "a.test".into(), port: 443, tls: true };
        assert_eq!(resolve_chunk("https://a.test/static/js/main.js", &s, "static/js/12.ab.chunk.js", Some("/")).0, "https://a.test/static/js/12.ab.chunk.js");
        assert_eq!(resolve_chunk("https://a.test/assets/index.js", &s, "assets/Rep-1.js", None).0, "https://a.test/assets/Rep-1.js");
        assert_eq!(resolve_chunk("https://a.test/_next/static/chunks/main.js", &s, "static/chunks/pages/admin-9.js", None).0, "https://a.test/_next/static/chunks/pages/admin-9.js");
        assert_eq!(fill_path("/users/{userId}/files/:name/{x}"), "/users/1/files/test/1");
        assert_eq!(clean_source("webpack://my-app/./src/a.ts"), "src/a.ts");
    }

    #[test]
    fn history_matching() {
        let idx = HistIdx {
            by_origin: HashMap::from([("https://app.test".to_string(), vec![("GET".to_string(), segs("/api/users/42")), ("POST".to_string(), segs("/api/orders"))])]),
            html: HashMap::new(),
            gql_names: HashSet::new(),
        };
        assert_eq!(idx.endpoint_status("GET", &page(), "/api/users/{id}", false), "requested");
        assert_eq!(idx.endpoint_status("", &page(), "/api/users/{id}", false), "requested");
        assert_eq!(idx.endpoint_status("DELETE", &page(), "/api/users/{id}", false), "other-method");
        assert_eq!(idx.endpoint_status("GET", &page(), "/api/admin/stats", false), "never");
        assert_eq!(idx.endpoint_status("POST", &page(), "/orders", true), "requested"); // unknown base → suffix
        assert!(idx.route_loaded("https://app.test", "/api/users/:id"));
    }

    #[test]
    fn prefixes_are_learnt_from_history() {
        let idx = HistIdx {
            by_origin: HashMap::from([("https://app.test".to_string(), vec![("GET".to_string(), segs("/api/auth/status")), ("POST".to_string(), segs("/api/auth/login")), ("GET".to_string(), segs("/static/x"))])]),
            html: HashMap::new(),
            gql_names: HashSet::new(),
        };
        let mk = |m: &str, p: &str, via: &str| Endpoint { id: 1, value: p.into(), path: p.into(), host: "app.test".into(), target: page(), source: String::new(), time: 0, method: m.into(), base: String::new(), query: vec![], qvals: vec![], body: vec![], body_kind: String::new(), headers: vec![], via: via.into(), tags: vec![], ev: Evidence::default(), count: 1, probe: None, prefix: String::new() };
        let mut eps = vec![mk("GET", "/auth/status", "Z.get"), mk("POST", "/auth/login", "Z.post"), mk("DELETE", "/admin/users/{id}", "Z.del"), mk("GET", "/other", "fetch")];
        learn_prefixes(&idx, &mut eps);
        assert_eq!(eps[0].prefix, "/api");
        assert_eq!(eps[2].prefix, "/api", "a never-requested call of the same client gets it too");
        assert_eq!(eps[3].prefix, "", "another client does not");
        assert_eq!(idx.endpoint_status("POST", &page(), "/api/auth/login", false), "requested");
    }

    #[test]
    fn probe_classification() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"users\":[1,2]}";
        assert_eq!(classify("", ok, 200, 1, (404, 20, String::new()), false).kind, "open");
        let nf = b"HTTP/1.1 404 Not Found\r\n\r\n{\"error\":\"nope\"}";
        assert_eq!(classify("", nf, 404, 1, (404, 16, "nope".into()), false).kind, "same");
        let spa = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><title>App</title></html>";
        assert_eq!(classify("", spa, 200, 1, (200, 31, "App".into()), false).kind, "same");
        let forb = b"HTTP/1.1 403 Forbidden\r\n\r\nno";
        assert_eq!(classify("", forb, 403, 1, (404, 9, String::new()), false).kind, "auth");
        let g = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"errors\":[{\"message\":\"Not authorized: admin only\"}],\"data\":null}";
        assert_eq!(classify("", g, 200, 1, (0, 0, String::new()), true).kind, "auth");
        let g2 = b"HTTP/1.1 400 Bad Request\r\n\r\n{\"errors\":[{\"message\":\"Cannot query field \\\"adminStats\\\" on type \\\"Query\\\".\"}]}";
        assert_eq!(classify("", g2, 400, 1, (0, 0, String::new()), true).kind, "missing");
    }
}
