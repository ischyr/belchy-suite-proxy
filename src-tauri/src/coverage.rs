//! Coverage map: every endpoint seen in the history (paths templated like the API spec), plus
//! endpoints JS recon found but nobody requested yet, each with a status — untested, tested,
//! finding, not applicable. Statuses are worked out automatically (a matching issue → finding;
//! a testing tool sent requests to it → tested, with which tools) and can be set by hand with a
//! note. Per host: coverage = (tested + finding) / (all − not applicable). Exports to Markdown /
//! CSV for the report. Marks and tool activity are saved with the project.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

use crate::engine::{Engine, EntryState};
use crate::http::{self, Head, Target};

const STATIC_EXT: &[&str] = &["css", "js", "mjs", "png", "jpg", "jpeg", "gif", "svg", "ico", "woff", "woff2", "ttf", "otf", "eot", "map", "webp", "avif", "mp4", "webm", "mp3"];
const STATUSES: &[&str] = &["untested", "tested", "finding", "na"];

#[derive(Serialize, Deserialize, Clone, Default, Debug)]
#[serde(default)]
pub struct Mark {
    /// a status set by hand ("" = automatic)
    pub status: String,
    pub note: String,
    pub at: u64,
}

#[derive(Serialize, Deserialize, Clone, Default, Debug)]
#[serde(default)]
pub struct Touch {
    pub tools: BTreeSet<String>,
    pub count: u64,
    pub last: u64,
    /// per tool: how many requests, first and last time (older projects: empty)
    pub per: BTreeMap<String, ToolUse>,
}

#[derive(Serialize, Deserialize, Clone, Default, Debug)]
#[serde(default)]
pub struct ToolUse {
    pub count: u64,
    pub first: u64,
    pub last: u64,
}

#[derive(Default)]
pub struct Coverage {
    marks: RwLock<HashMap<String, Mark>>,
    touches: RwLock<HashMap<String, Touch>>,
    dirty: AtomicBool,
    saved_at: AtomicU64,
}

/// `METHOD origin/templated/path` — the same endpoint across ids and query strings.
pub fn endpoint_key(method: &str, origin: &str, path: &str) -> String {
    let p = path.split(['?', '#']).next().unwrap_or(path);
    format!("{} {origin}{}", method.to_ascii_uppercase(), crate::apispec::template(if p.is_empty() { "/" } else { p }).0)
}

impl Coverage {
    pub fn new() -> Self {
        Self::default()
    }

    /// Project switch: its marks and tool activity.
    pub fn load(&self, marks: Option<&String>, touches: Option<&String>) {
        *self.marks.write() = marks.and_then(|s| serde_json::from_str(s).ok()).unwrap_or_default();
        *self.touches.write() = touches.and_then(|s| serde_json::from_str(s).ok()).unwrap_or_default();
        self.dirty.store(false, Ordering::SeqCst);
    }

    pub fn marks_json(&self) -> String {
        serde_json::to_string(&*self.marks.read()).unwrap_or_else(|_| "{}".into())
    }

    /// Tool activity per endpoint key (Ask the project).
    pub fn touches(&self) -> HashMap<String, Touch> {
        self.touches.read().clone()
    }

    pub fn touches_json(&self) -> String {
        serde_json::to_string(&*self.touches.read()).unwrap_or_else(|_| "{}".into())
    }

    fn save(&self, eng: &Engine, force: bool) {
        let now = crate::engine::now_ms();
        if force || now.saturating_sub(self.saved_at.load(Ordering::SeqCst)) > 3000 {
            self.saved_at.store(now, Ordering::SeqCst);
            self.dirty.store(false, Ordering::SeqCst);
            eng.kv_set("coverage.touch".into(), self.touches_json());
        } else {
            self.dirty.store(true, Ordering::SeqCst);
        }
    }

    /// A testing tool sent `request` to `target` (Repeater, Intruder, scans, Auth matrix …).
    pub fn touch(&self, eng: &Engine, tool: &str, target: &Target, request: &[u8]) {
        let (method, path, _) = http::request_line_parts(request);
        if method.is_empty() || path.is_empty() {
            return;
        }
        let key = endpoint_key(&method, &target.origin(), &path);
        {
            let mut t = self.touches.write();
            let now = crate::engine::now_ms();
            let e = t.entry(key).or_default();
            e.tools.insert(tool.to_string());
            e.count += 1;
            e.last = now;
            let u = e.per.entry(tool.to_string()).or_default();
            u.count += 1;
            if u.first == 0 {
                u.first = now;
            }
            u.last = now;
        }
        self.save(eng, false);
    }

    /// Sets (or clears, with an empty status) a status by hand, and/or the note.
    pub fn set(&self, eng: &Engine, keys: &[String], status: Option<String>, note: Option<String>) -> Result<(), String> {
        if let Some(s) = &status {
            if !s.is_empty() && !STATUSES.contains(&s.as_str()) {
                return Err(format!("unknown status {s:?}"));
            }
        }
        {
            let mut m = self.marks.write();
            for k in keys {
                let e = m.entry(k.clone()).or_default();
                if let Some(s) = &status {
                    e.status = s.clone();
                }
                if let Some(n) = &note {
                    e.note = n.clone();
                }
                e.at = crate::engine::now_ms();
                if e.status.is_empty() && e.note.is_empty() {
                    m.remove(k);
                }
            }
        }
        eng.kv_set("coverage.marks".into(), self.marks_json());
        Ok(())
    }
}

#[derive(Serialize, Clone)]
pub struct Param {
    pub name: String,
    /// "path" | "query" | "body" | "json"
    pub location: String,
}

#[derive(Serialize, Clone)]
pub struct FindingRef {
    pub id: u64,
    pub name: String,
    pub severity: String,
}

#[derive(Serialize, Clone)]
pub struct Row {
    pub key: String,
    pub method: String,
    pub origin: String,
    pub host: String,
    pub path: String,
    pub params: Vec<Param>,
    /// requests to it in the history
    pub seen: usize,
    pub history_ids: Vec<u64>,
    /// "traffic" | "js-recon"
    pub source: String,
    /// JS analyzer tags (admin, gated, write, lazy …) for js-recon rows
    pub tags: Vec<String>,
    pub tools: Vec<String>,
    pub tool_requests: u64,
    pub findings: Vec<FindingRef>,
    /// what Belchy concluded on its own
    pub auto: String,
    /// set by hand ("" = none)
    pub manual: String,
    /// manual, else auto
    pub status: String,
    pub note: String,
}

#[derive(Serialize, Clone, Default)]
pub struct HostSummary {
    pub origin: String,
    pub total: usize,
    pub tested: usize,
    pub finding: usize,
    pub na: usize,
    pub untested: usize,
    /// (tested + finding) / (total − na), 0–100
    pub percent: f64,
}

#[derive(Serialize)]
pub struct Map {
    pub rows: Vec<Row>,
    pub hosts: Vec<HostSummary>,
    pub overall: HostSummary,
}

fn summarize(origin: &str, rows: &[&Row]) -> HostSummary {
    let mut s = HostSummary { origin: origin.to_string(), total: rows.len(), ..Default::default() };
    for r in rows {
        match r.status.as_str() {
            "tested" => s.tested += 1,
            "finding" => s.finding += 1,
            "na" => s.na += 1,
            _ => s.untested += 1,
        }
    }
    let denom = s.total.saturating_sub(s.na);
    s.percent = if denom == 0 { if s.total > 0 { 100.0 } else { 0.0 } } else { ((s.tested + s.finding) as f64 * 1000.0 / denom as f64).round() / 10.0 };
    s
}

pub(crate) fn body_params(raw: &[u8]) -> Vec<Param> {
    let bs = http::split_head(raw);
    let head = Head::parse(&raw[..bs]);
    let (body, _) = http::decode_body(&head, &raw[bs..]);
    if body.is_empty() {
        return Vec::new();
    }
    let ct = head.get("content-type").unwrap_or("").to_ascii_lowercase();
    if ct.contains("json") {
        if let Ok(serde_json::Value::Object(o)) = serde_json::from_slice::<serde_json::Value>(&body) {
            return o.keys().take(60).map(|k| Param { name: k.clone(), location: "json".into() }).collect();
        }
    } else if ct.contains("x-www-form-urlencoded") {
        return String::from_utf8_lossy(&body).split('&').filter(|p| !p.is_empty()).take(60).map(|p| Param { name: crate::params::pct_decode(p.split('=').next().unwrap_or("")), location: "body".into() }).collect();
    } else if ct.starts_with("multipart/") {
        // the part's `name="…"` only — `filename="…"` is a value (the uploaded file's name)
        static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        let re = RE.get_or_init(|| regex::Regex::new(r#"(?i)content-disposition:[^\r\n]*?;\s*name="([^"]*)""#).unwrap());
        let text = String::from_utf8_lossy(&body);
        let mut out: Vec<Param> = Vec::new();
        for c in re.captures_iter(&text) {
            if !out.iter().any(|p| p.name == c[1]) && out.len() < 60 {
                out.push(Param { name: c[1].to_string(), location: "body".into() });
            }
        }
        return out;
    }
    Vec::new()
}

pub fn build(eng: &Engine, in_scope_only: bool) -> Map {
    let cov = &eng.coverage;
    if cov.dirty.load(Ordering::SeqCst) {
        cov.save(eng, true);
    }
    struct Acc {
        method: String,
        origin: String,
        host: String,
        path: String,
        params: BTreeMap<(String, String), ()>,
        seen: usize,
        ids: Vec<u64>,
        source: &'static str,
    }
    let mut acc: BTreeMap<String, Acc> = BTreeMap::new();
    let mut summaries = eng.summaries();
    summaries.sort_by_key(|s| s.id);
    for s in &summaries {
        if (in_scope_only && !eng.in_scope(&s.host)) || STATIC_EXT.contains(&s.ext.to_ascii_lowercase().as_str()) || matches!(s.method.to_ascii_uppercase().as_str(), "CONNECT" | "OPTIONS") {
            continue;
        }
        if s.state == EntryState::Dropped {
            continue;
        }
        let origin = Target { host: s.host.clone(), port: s.port, tls: s.tls }.origin();
        let key = endpoint_key(&s.method, &origin, &s.path);
        let (tpl, pparams) = crate::apispec::template(&s.path);
        let a = acc.entry(key).or_insert_with(|| Acc { method: s.method.to_ascii_uppercase(), origin: origin.clone(), host: s.host.clone(), path: tpl, params: BTreeMap::new(), seen: 0, ids: Vec::new(), source: "traffic" });
        a.seen += 1;
        a.ids.push(s.id);
        if a.ids.len() > 20 {
            a.ids.remove(0);
        }
        for (n, _, _) in pparams {
            a.params.insert((n, "path".into()), ());
        }
        for p in s.query.split('&').filter(|p| !p.is_empty()) {
            a.params.insert((crate::params::pct_decode(p.split('=').next().unwrap_or("")), "query".into()), ());
        }
        // bodies: only the first few samples per endpoint
        if a.seen <= 5 && !matches!(s.method.to_ascii_uppercase().as_str(), "GET" | "HEAD") {
            if let Some(ps) = eng.with_entry(s.id, |e| body_params(&e.request)) {
                for p in ps {
                    a.params.insert((p.name, p.location), ());
                }
            }
        }
    }
    // endpoints the JS analyzer found in code but nobody requested (method-aware)
    let mut js_tags: HashMap<String, Vec<String>> = HashMap::new();
    for (method, target, path, params, tags) in eng.js_recon.unrequested(eng) {
        if in_scope_only && !eng.in_scope(&target.host) {
            continue;
        }
        let origin = target.origin();
        let key = format!("{method} {origin}{path}");
        if acc.contains_key(&key) {
            continue;
        }
        let mut ps = BTreeMap::new();
        for (n, l) in params {
            ps.insert((n, l), ());
        }
        js_tags.insert(key.clone(), tags);
        acc.insert(key, Acc { method, origin, host: target.host.clone(), path, params: ps, seen: 0, ids: Vec::new(), source: "js-recon" });
    }

    // findings → endpoints (by the issue's request when known, else every method on that path)
    let mut findings: HashMap<String, Vec<FindingRef>> = HashMap::new();
    // endpoints with a finding of their own: a header the whole site lacks doesn't make each page one
    let mut notable: HashSet<String> = HashSet::new();
    let mut note = |key: String, fr: &FindingRef, own: bool| {
        if own {
            notable.insert(key.clone());
        }
        let list = findings.entry(key).or_default();
        if !list.iter().any(|f| f.name == fr.name && f.severity == fr.severity) {
            list.push(fr.clone());
        }
    };
    for i in eng.checks.issues_flat() {
        let origin = i.target.origin();
        let path = i.url.strip_prefix(&origin).unwrap_or(&i.url).to_string();
        let path = if path.starts_with('/') { path } else { "/".to_string() };
        let method = i.entry_id.and_then(|id| eng.with_entry(id, |e| e.request_line().0));
        let fr = FindingRef { id: i.id, name: i.name.clone(), severity: format!("{:?}", i.severity).to_ascii_lowercase() };
        let own = i.source != "passive" || i.severity >= crate::checks::Severity::Medium;
        match method {
            Some(m) => note(endpoint_key(&m, &origin, &path), &fr, own),
            None => {
                let tail = endpoint_key("GET", &origin, &path)[4..].to_string();
                for k in acc.keys().filter(|k| k.split_once(' ').map_or(false, |(_, r)| r == tail)) {
                    note(k.clone(), &fr, own);
                }
            }
        }
    }

    let marks = cov.marks.read().clone();
    let touches = cov.touches.read().clone();
    let mut rows: Vec<Row> = acc
        .into_iter()
        .map(|(key, a)| {
            let t = touches.get(&key);
            let tags = js_tags.remove(&key).unwrap_or_default();
            let f = findings.remove(&key).unwrap_or_default();
            let auto = if notable.contains(&key) { "finding" } else if t.map_or(false, |t| t.count > 0) { "tested" } else { "untested" };
            let m = marks.get(&key).cloned().unwrap_or_default();
            let status = if m.status.is_empty() { auto.to_string() } else { m.status.clone() };
            Row {
                key,
                method: a.method,
                origin: a.origin,
                host: a.host,
                path: a.path,
                params: a.params.into_keys().map(|(name, location)| Param { name, location }).collect(),
                seen: a.seen,
                history_ids: a.ids,
                source: a.source.into(),
                tags,
                tools: t.map(|t| t.tools.iter().cloned().collect()).unwrap_or_default(),
                tool_requests: t.map_or(0, |t| t.count),
                findings: f,
                auto: auto.into(),
                manual: m.status,
                status,
                note: m.note,
            }
        })
        .collect();
    rows.sort_by(|a, b| a.origin.cmp(&b.origin).then(a.path.cmp(&b.path)).then(a.method.cmp(&b.method)));
    let mut by_host: BTreeMap<String, Vec<&Row>> = BTreeMap::new();
    for r in &rows {
        by_host.entry(r.origin.clone()).or_default().push(r);
    }
    let hosts: Vec<HostSummary> = by_host.iter().map(|(o, rs)| summarize(o, rs)).collect();
    let all: Vec<&Row> = rows.iter().collect();
    let overall = summarize("All hosts", &all);
    Map { rows, hosts, overall }
}

fn label(status: &str) -> &'static str {
    match status {
        "tested" => "Tested",
        "finding" => "Finding",
        "na" => "N/A",
        _ => "Untested",
    }
}

/// The coverage table for the report: summary per host, then every endpoint.
pub fn markdown(m: &Map, title: &str) -> String {
    let mut out = format!("# {}\n\n", if title.trim().is_empty() { "Test coverage" } else { title.trim() });
    out.push_str(&format!(
        "**Overall coverage: {}%** — {} endpoints: {} tested, {} with findings, {} not applicable, {} untested.\n\n",
        m.overall.percent, m.overall.total, m.overall.tested, m.overall.finding, m.overall.na, m.overall.untested
    ));
    out.push_str("| Host | Coverage | Endpoints | Tested | Findings | N/A | Untested |\n|---|---:|---:|---:|---:|---:|---:|\n");
    for h in &m.hosts {
        out.push_str(&format!("| {} | {}% | {} | {} | {} | {} | {} |\n", h.origin, h.percent, h.total, h.tested, h.finding, h.na, h.untested));
    }
    for h in &m.hosts {
        out.push_str(&format!("\n## {}\n\n| Status | Method | Endpoint | Parameters | How it was tested | Findings | Note |\n|---|---|---|---|---|---|---|\n", h.origin));
        for r in m.rows.iter().filter(|r| r.origin == h.origin) {
            let params = r.params.iter().map(|p| format!("{} ({})", p.name, p.location)).collect::<Vec<_>>().join(", ");
            let tools = if r.tools.is_empty() { if r.source == "js-recon" { "found in JavaScript, not requested".to_string() } else { "browsed only".to_string() } } else { r.tools.join(", ") };
            let f = r.findings.iter().map(|f| format!("{} ({})", f.name, f.severity)).collect::<Vec<_>>().join("; ");
            let cell = |s: &str| s.replace('|', "\\|").replace('\n', " ");
            out.push_str(&format!("| {} | {} | `{}` | {} | {} | {} | {} |\n", label(&r.status), r.method, cell(&r.path), cell(&params), cell(&tools), cell(&f), cell(&r.note)));
        }
    }
    out
}

pub fn csv(m: &Map) -> String {
    let field = |s: &str| {
        let s = if s.starts_with(['=', '+', '-', '@']) { format!("'{s}") } else { s.to_string() };
        if s.contains([',', '"', '\n']) { format!("\"{}\"", s.replace('"', "\"\"")) } else { s }
    };
    let mut out = String::from("Host,Status,Method,Endpoint,Parameters,Tools,Tool requests,Seen,Findings,Source,Note\r\n");
    for r in &m.rows {
        let row = [
            r.origin.clone(),
            label(&r.status).to_string(),
            r.method.clone(),
            r.path.clone(),
            r.params.iter().map(|p| format!("{} ({})", p.name, p.location)).collect::<Vec<_>>().join("; "),
            r.tools.join("; "),
            r.tool_requests.to_string(),
            r.seen.to_string(),
            r.findings.iter().map(|f| f.name.clone()).collect::<Vec<_>>().join("; "),
            r.source.clone(),
            r.note.clone(),
        ];
        out.push_str(&row.iter().map(|s| field(s)).collect::<Vec<_>>().join(","));
        out.push_str("\r\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(status: &str) -> Row {
        Row { key: String::new(), method: "GET".into(), origin: "https://a".into(), host: "a".into(), path: "/".into(), params: vec![], seen: 1, history_ids: vec![], source: "traffic".into(), tags: vec![], tools: vec![], tool_requests: 0, findings: vec![], auto: status.into(), manual: String::new(), status: status.into(), note: String::new() }
    }

    #[test]
    fn multipart_params_are_part_names_not_file_names() {
        let raw = b"POST /up HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=B\r\n\r\n--B\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nx\r\n--B\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"me.png\"\r\n\r\nPNG\r\n--B--\r\n";
        let names: Vec<String> = body_params(raw).into_iter().map(|p| p.name).collect();
        assert_eq!(names, vec!["title", "avatar"]);
    }

    #[test]
    fn keys_and_percentages() {
        assert_eq!(endpoint_key("get", "https://a", "/api/users/42?x=1"), "GET https://a/api/users/{userId}");
        assert_eq!(endpoint_key("GET", "https://a", ""), "GET https://a/");
        let rs = [row("tested"), row("finding"), row("untested"), row("na")];
        let refs: Vec<&Row> = rs.iter().collect();
        let s = summarize("https://a", &refs);
        assert_eq!((s.tested, s.finding, s.untested, s.na), (1, 1, 1, 1));
        assert_eq!(s.percent, 66.7); // 2 of the 3 that apply
        assert_eq!(summarize("x", &[]).percent, 0.0);
        let only_na = [row("na")];
        assert_eq!(summarize("x", &only_na.iter().collect::<Vec<_>>()).percent, 100.0);
    }
}
