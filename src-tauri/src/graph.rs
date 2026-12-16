//! Exploration knowledge graph: one navigable map of the engagement, assembled live from
//! everything Belchy already knows — History, the JS analyzer, findings, identities — instead of
//! scattered tool state. Nodes are assets (hosts, endpoints, params, roles/identities, secrets,
//! routes), facts, heuristic attack hypotheses, and proven vulnerabilities; typed edges show how
//! one discovery spawned / yields the next and which evidence proves a vuln. The attack-path
//! planner and enumeration planner run in the UI over this graph.

use std::collections::{HashMap, HashSet};

use serde::Serialize;

use crate::engine::Engine;

#[derive(Serialize, Clone)]
pub struct Node {
    pub id: String,
    /// goal | host | identity | endpoint | param | secret | route | flag | hypothesis | vuln
    pub kind: String,
    pub label: String,
    pub host: String,
    /// severity for vulns / hypotheses (critical|high|medium|low|info), else ""
    pub sev: String,
    /// coverage status for endpoints: requested | never | other-method | ""
    pub status: String,
    pub tags: Vec<String>,
    /// ranking weight (higher = more interesting); drives layout + planner
    pub score: i32,
    /// a one-line fact / detail
    pub note: String,
    /// for navigation: the target origin+path where it applies
    pub url: String,
    pub method: String,
    pub param: String,
    /// hypothesis class: access | idor | lfi | ssrf | redirect | auth | xss | massassign | gql
    pub class: String,
}

#[derive(Serialize, Clone)]
pub struct Edge {
    pub from: String,
    pub to: String,
    /// contains | has-param | hosts | affects | targets | advances | proves | reaches | found-in
    pub kind: String,
}

#[derive(Serialize, Clone, Default)]
pub struct GraphStats {
    pub hosts: usize,
    pub endpoints: usize,
    pub params: usize,
    pub identities: usize,
    pub secrets: usize,
    pub routes: usize,
    pub hypotheses: usize,
    pub vulns: usize,
}

#[derive(Serialize, Clone)]
pub struct Graph {
    pub goal: String,
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
    pub stats: GraphStats,
}

fn sev_str(s: crate::checks::Severity) -> &'static str {
    use crate::checks::Severity::*;
    match s {
        Critical => "critical",
        High => "high",
        Medium => "medium",
        Low => "low",
        Info => "info",
    }
}
fn sev_score(s: &str) -> i32 {
    match s {
        "critical" => 100,
        "high" => 80,
        "medium" => 55,
        "low" => 30,
        _ => 12,
    }
}

/// Heuristic attack hypotheses for an endpoint, from its path, params and tags.
/// Returns (class, title, severity). Pure — unit-tested.
pub fn hypotheses_for(method: &str, path: &str, tags: &[String], query: &[String], body: &[String], status: &str) -> Vec<(&'static str, &'static str, &'static str)> {
    let p = path.to_ascii_lowercase();
    let has = |set: &[&str], names: &[String]| names.iter().any(|n| set.contains(&n.to_ascii_lowercase().as_str()));
    let path_has = |needles: &[&str]| needles.iter().any(|n| p.contains(n));
    let tagged = |t: &str| tags.iter().any(|x| x == t);
    let params = || query.iter().chain(body.iter());
    let mut out: Vec<(&'static str, &'static str, &'static str)> = Vec::new();

    if (tagged("admin") || tagged("gated")) && status == "never" {
        out.push(("access", "Forced browsing / broken access control", "high"));
    }
    // IDOR: an id-like param or a {id} path segment
    if path.contains('{') || params().any(|n| ["id", "uid", "user", "userid", "account", "accountid", "order", "orderid", "pid", "num", "key", "ref", "doc", "docid", "file_id", "fileid"].contains(&n.to_ascii_lowercase().as_str())) {
        out.push(("idor", "IDOR / insecure object reference", "high"));
    }
    // LFI / traversal: file-ish path or param
    if path_has(&["download", "/file", "attachment", "/doc", "/read", "/view", "export", "/static", "/media", "image"]) || has(&["file", "path", "filename", "filepath", "name", "template", "page", "doc", "dir", "folder", "include", "load"], &query.iter().chain(body).cloned().collect::<Vec<_>>()) {
        out.push(("lfi", "Path traversal / local file inclusion", "high"));
    }
    // SSRF / open redirect: url-ish param
    if params().any(|n| ["url", "uri", "next", "redirect", "redirect_uri", "return", "returnurl", "dest", "destination", "target", "callback", "continue", "feed", "webhook", "host", "domain", "image", "img", "src", "u", "link"].contains(&n.to_ascii_lowercase().as_str())) {
        out.push(("ssrf", "SSRF / open redirect", "high"));
    }
    // Auth surface
    if path_has(&["login", "signin", "sign-in", "auth", "/session", "password", "reset", "forgot", "/otp", "2fa", "mfa", "token", "register", "signup"]) {
        out.push(("auth", "Auth: brute force / enumeration / reset abuse", "medium"));
    }
    // Mass assignment on writes with a body
    if matches!(method, "POST" | "PUT" | "PATCH") && !body.is_empty() {
        out.push(("massassign", "Mass assignment / parameter tampering", "medium"));
    }
    // GraphQL
    if p.contains("graphql") || p.contains("/gql") {
        out.push(("gql", "GraphQL: introspection / field authz", "medium"));
    }
    out
}

#[derive(Serialize, Clone)]
pub struct EnumTask {
    pub kind: &'static str,
    pub title: &'static str,
    /// the Belchy view to run it in
    pub tool: &'static str,
    pub wordlist: &'static str,
    pub why: &'static str,
}
fn task(kind: &'static str, title: &'static str, tool: &'static str, wordlist: &'static str, why: &'static str) -> EnumTask {
    EnumTask { kind, title, tool, wordlist, why }
}

/// Enumeration tasks for a node — tailored by kind + tags + hypothesis class. The UI tracks which
/// are done and wires each to its tool.
pub fn enum_tasks(kind: &str, tags: &[String], class: &str) -> Vec<EnumTask> {
    let mut t: Vec<EnumTask> = Vec::new();
    match kind {
        "host" => {
            t.push(task("dirs", "Directory & file discovery", "scanning", "raft-medium-directories", "Find unlinked paths, admin panels and backups on this host."));
            t.push(task("vhosts", "Virtual-host / subdomain enumeration", "scanning", "subdomains-top1m", "Other apps may share this IP; enumerate vhosts."));
            t.push(task("files", "Backup / source files", "checks", "backup suffixes (.bak/.old/.git/.env)", "Probe backup and VCS files on discovered paths."));
        }
        "endpoint" | "route" => {
            t.push(task("params", "Hidden parameter discovery", "params", "burp-parameter-names", "Guess parameters the endpoint honours but doesn't advertise."));
            t.push(task("methods", "HTTP method fuzzing", "repeater", "GET/POST/PUT/DELETE/PATCH/OPTIONS", "The endpoint may expose more via other verbs."));
            if class == "lfi" {
                t.push(task("values", "Path-traversal values", "intruder", "LFI payloads + web-root candidates (Files)", "Brute the file parameter for local files / source."));
            }
            if class == "idor" {
                t.push(task("ids", "Object-id enumeration", "intruder", "numeric range / observed ids", "Walk ids to reach other users' objects."));
            }
            if class == "auth" {
                t.push(task("users", "Username enumeration", "intruder", "usernames + observed accounts", "Differential responses reveal valid users."));
            }
        }
        "param" => {
            let idish = tags.iter().any(|x| x == "id" || x == "number");
            if idish || class == "idor" {
                t.push(task("ids", "Enumerate id values", "intruder", "numeric range around observed values", "Reach objects you don't own (IDOR)."));
            }
            if class == "lfi" || tags.iter().any(|x| x == "path" || x == "file") {
                t.push(task("files", "File / path wordlist", "intruder", "LFI payloads + web-root candidates", "Read local files via the path parameter."));
            }
            if class == "ssrf" || class == "redirect" {
                t.push(task("hosts", "Internal targets / redirect hosts", "intruder", "SSRF internal + metadata + evil host", "Reach internal services or redirect victims."));
            }
            t.push(task("values", "Value fuzzing", "fuzzer", "fuzzing payloads for the inferred type", "Injection / validation bypass on this input."));
        }
        _ => {}
    }
    t
}

fn authority(host: &str, port: u16, tls: bool) -> String {
    if (tls && port == 443) || (!tls && port == 80) {
        host.to_string()
    } else {
        format!("{host}:{port}")
    }
}

const MAX_ENDPOINTS: usize = 140;

/// Build the whole graph from current engine state. `include_all` keeps every browsed endpoint;
/// otherwise the default view keeps the interesting attack surface (never-requested, privileged,
/// with findings, with hypotheses, auth/admin).
pub fn build(eng: &Engine, include_all: bool, goal: &str) -> Graph {
    let goal = if goal.trim().is_empty() { "Gain admin access and read other users' data".to_string() } else { goal.trim().to_string() };
    let mut nodes: Vec<Node> = Vec::new();
    let mut edges: Vec<Edge> = Vec::new();
    let mut have: HashSet<String> = HashSet::new();
    let push = |nodes: &mut Vec<Node>, have: &mut HashSet<String>, n: Node| {
        if have.insert(n.id.clone()) {
            nodes.push(n);
        }
    };
    let edge = |edges: &mut Vec<Edge>, from: &str, to: &str, kind: &str| {
        edges.push(Edge { from: from.into(), to: to.into(), kind: kind.into() });
    };

    // goal
    let goal_id = "goal:main".to_string();
    push(&mut nodes, &mut have, Node { id: goal_id.clone(), kind: "goal".into(), label: goal.clone(), host: String::new(), sev: String::new(), status: String::new(), tags: vec![], score: 1000, note: "Engagement objective".into(), url: String::new(), method: String::new(), param: String::new(), class: String::new() });

    let host_id = |h: &str| format!("host:{h}");
    let mut hosts: HashSet<String> = HashSet::new();
    let ensure_host = |nodes: &mut Vec<Node>, have: &mut HashSet<String>, hosts: &mut HashSet<String>, h: &str| {
        if !h.is_empty() && hosts.insert(h.to_string()) {
            push(nodes, have, Node { id: host_id(h), kind: "host".into(), label: h.into(), host: h.into(), sev: String::new(), status: String::new(), tags: vec![], score: 40, note: "Host".into(), url: String::new(), method: String::new(), param: String::new(), class: String::new() });
        }
    };

    // identities
    for a in eng.vault.list() {
        let id = format!("id:{}", a.id);
        let mut tags = vec![];
        if !a.role.is_empty() {
            tags.push(a.role.clone());
        }
        push(&mut nodes, &mut have, Node { id: id.clone(), kind: "identity".into(), label: a.label.clone(), host: String::new(), sev: String::new(), status: String::new(), tags, score: 60, note: format!("Test identity{}{}", if a.role.is_empty() { String::new() } else { format!(" · {}", a.role) }, if a.session.is_empty() { String::new() } else { format!(" · {}", a.session.join(", ")) }), url: String::new(), method: String::new(), param: String::new(), class: String::new() });
    }

    // endpoints from the JS analyzer (the richest: status, tags, params)
    let jr = eng.js_recon.list(eng);
    // which endpoints have a finding (by origin+path)
    let issues = eng.checks.issues();
    let mut ep_id_by_key: HashMap<String, String> = HashMap::new();
    let ep_key = |method: &str, origin: &str, path: &str| format!("{method} {origin}{}", path.split(['?', '#']).next().unwrap_or(path));

    let mut kept_eps = 0usize;
    let mut sorted_eps = jr.endpoints;
    sorted_eps.sort_by(|a, b| b.score.cmp(&a.score));
    for e in &sorted_eps {
        let interesting = e.status != "requested" || !e.tags.is_empty() || !e.query.is_empty() || !e.body.is_empty() || e.path.to_ascii_lowercase().contains("admin") || e.path.to_ascii_lowercase().contains("login");
        if !include_all && !interesting && kept_eps >= 40 {
            continue;
        }
        if kept_eps >= MAX_ENDPOINTS {
            break;
        }
        kept_eps += 1;
        ensure_host(&mut nodes, &mut have, &mut hosts, &e.host);
        let key = ep_key(&e.method, &e.origin, &e.path);
        let id = format!("ep:{}", e.id);
        ep_id_by_key.insert(key, id.clone());
        let score = 20 + e.score / 4 + if e.status == "never" { 25 } else { 0 } + if e.tags.iter().any(|t| t == "admin" || t == "gated") { 30 } else { 0 };
        push(&mut nodes, &mut have, Node { id: id.clone(), kind: "endpoint".into(), label: format!("{} {}", e.method, e.value), host: e.host.clone(), sev: String::new(), status: e.status.clone(), tags: e.tags.clone(), score, note: format!("via {}{}", e.via, if e.gate.is_empty() { String::new() } else { format!(" · guard: {}", e.gate) }), url: format!("{}{}", e.origin, e.path), method: e.method.clone(), param: String::new(), class: String::new() });
        edge(&mut edges, &host_id(&e.host), &id, "contains");

        // params
        for (loc, name) in e.query.iter().map(|q| ("query", q.as_str())).chain(e.body.iter().map(|b| ("body", b.as_str()))) {
            let pid = format!("param:{}:{}:{}", e.id, loc, name);
            let ptags: Vec<String> = crate::params::flags_for(name, loc, &[], false);
            push(&mut nodes, &mut have, Node { id: pid.clone(), kind: "param".into(), label: name.to_string(), host: e.host.clone(), sev: String::new(), status: String::new(), tags: ptags, score: 14, note: format!("{loc} parameter"), url: format!("{}{}", e.origin, e.path), method: e.method.clone(), param: name.to_string(), class: String::new() });
            edge(&mut edges, &id, &pid, "has-param");
        }

        // hypotheses
        for (class, title, sev) in hypotheses_for(&e.method, &e.path, &e.tags, &e.query, &e.body, &e.status) {
            let hid = format!("hyp:{class}:{}", e.id);
            push(&mut nodes, &mut have, Node { id: hid.clone(), kind: "hypothesis".into(), label: title.into(), host: e.host.clone(), sev: sev.into(), status: "untested".into(), tags: vec![class.to_string()], score: sev_score(sev), note: format!("Hypothesis on {} {}", e.method, e.path), url: format!("{}{}", e.origin, e.path), method: e.method.clone(), param: String::new(), class: class.into() });
            edge(&mut edges, &hid, &id, "targets");
            if matches!(class, "access" | "idor" | "auth" | "ssrf" | "lfi") {
                edge(&mut edges, &hid, &goal_id, "advances");
            }
        }
    }

    // secrets, routes, flags (facts)
    for s in jr.secrets.iter().take(60) {
        ensure_host(&mut nodes, &mut have, &mut hosts, &s.host);
        let id = format!("secret:{}", s.id);
        push(&mut nodes, &mut have, Node { id: id.clone(), kind: "secret".into(), label: s.kind.clone(), host: s.host.clone(), sev: "high".into(), status: String::new(), tags: vec!["secret".into()], score: 70, note: format!("{} in {}", s.kind, s.source), url: String::new(), method: String::new(), param: String::new(), class: String::new() });
        if !s.host.is_empty() {
            edge(&mut edges, &host_id(&s.host), &id, "found-in");
        }
        edge(&mut edges, &id, &goal_id, "advances");
    }
    for r in jr.routes.iter().filter(|r| r.status == "never" || r.tags.iter().any(|t| t == "admin" || t == "gated")).take(40) {
        ensure_host(&mut nodes, &mut have, &mut hosts, &r.host);
        let id = format!("route:{}", r.id);
        push(&mut nodes, &mut have, Node { id: id.clone(), kind: "route".into(), label: r.path.clone(), host: r.host.clone(), sev: String::new(), status: r.status.clone(), tags: r.tags.clone(), score: 30, note: if r.guards.is_empty() { "SPA route".into() } else { format!("guards: {}", r.guards.join(", ")) }, url: format!("{}{}", r.origin, r.path), method: "GET".into(), param: String::new(), class: String::new() });
        edge(&mut edges, &host_id(&r.host), &id, "contains");
    }

    // vulns (findings)
    for v in issues.iter().take(200) {
        ensure_host(&mut nodes, &mut have, &mut hosts, &v.host);
        let sev = sev_str(v.severity).to_string();
        let id = format!("vuln:{}", v.id);
        let score = sev_score(&sev) + 10;
        push(&mut nodes, &mut have, Node { id: id.clone(), kind: "vuln".into(), label: v.name.clone(), host: v.host.clone(), sev: sev.clone(), status: "proven".into(), tags: vec![v.source.clone()], score, note: v.detail.chars().take(160).collect(), url: v.url.clone(), method: String::new(), param: v.param.clone().unwrap_or_default(), class: String::new() });
        if !v.host.is_empty() {
            edge(&mut edges, &host_id(&v.host), &id, "hosts");
        }
        // link to the endpoint it affects, if present
        let vpath = v.url.split("://").nth(1).and_then(|r| r.split_once('/').map(|(_, p)| format!("/{p}"))).unwrap_or_default();
        let vpath = vpath.split(['?', '#']).next().unwrap_or(&vpath);
        if let Some(epid) = ep_id_by_key.iter().find(|(k, _)| k.ends_with(vpath) && !vpath.is_empty()).map(|(_, v)| v.clone()) {
            edge(&mut edges, &id, &epid, "affects");
            // the finding proves any hypothesis on that endpoint
            let base = epid.trim_start_matches("ep:");
            for n in nodes.iter().filter(|n| n.kind == "hypothesis" && n.id.ends_with(&format!(":{base}"))) {
                edges.push(Edge { from: id.clone(), to: n.id.clone(), kind: "proves".into() });
            }
        }
        if matches!(sev.as_str(), "critical" | "high") {
            edge(&mut edges, &id, &goal_id, "advances");
        }
    }

    // drop dangling edges (endpoints that were capped out)
    let ids: HashSet<&str> = nodes.iter().map(|n| n.id.as_str()).collect();
    edges.retain(|e| ids.contains(e.from.as_str()) && ids.contains(e.to.as_str()));
    // dedup edges
    let mut seen_e = HashSet::new();
    edges.retain(|e| seen_e.insert((e.from.clone(), e.to.clone(), e.kind.clone())));

    let stats = GraphStats {
        hosts: nodes.iter().filter(|n| n.kind == "host").count(),
        endpoints: nodes.iter().filter(|n| n.kind == "endpoint").count(),
        params: nodes.iter().filter(|n| n.kind == "param").count(),
        identities: nodes.iter().filter(|n| n.kind == "identity").count(),
        secrets: nodes.iter().filter(|n| n.kind == "secret").count(),
        routes: nodes.iter().filter(|n| n.kind == "route").count(),
        hypotheses: nodes.iter().filter(|n| n.kind == "hypothesis").count(),
        vulns: nodes.iter().filter(|n| n.kind == "vuln").count(),
    };
    let _ = authority; // (kept for future browsed-endpoint merge)
    Graph { goal, nodes, edges, stats }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hypotheses_cover_the_main_classes() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let admin = hypotheses_for("GET", "/admin/users", &s(&["admin", "gated"]), &s(&["limit"]), &[], "never");
        assert!(admin.iter().any(|(c, _, _)| *c == "access"), "{admin:?}");
        let idor = hypotheses_for("GET", "/api/orders/{id}", &[], &[], &[], "requested");
        assert!(idor.iter().any(|(c, _, _)| *c == "idor"), "{idor:?}");
        let lfi = hypotheses_for("GET", "/download", &[], &s(&["file"]), &[], "never");
        assert!(lfi.iter().any(|(c, _, _)| *c == "lfi"), "{lfi:?}");
        let ssrf = hypotheses_for("GET", "/fetch", &[], &s(&["url"]), &[], "requested");
        assert!(ssrf.iter().any(|(c, _, _)| *c == "ssrf"), "{ssrf:?}");
        let auth = hypotheses_for("POST", "/login", &[], &[], &s(&["user", "pass"]), "requested");
        assert!(auth.iter().any(|(c, _, _)| *c == "auth"), "{auth:?}");
        // a plain read endpoint yields no scary hypotheses
        assert!(hypotheses_for("GET", "/about", &[], &[], &[], "requested").is_empty());
    }

    #[test]
    fn enum_tasks_are_tailored() {
        let host = enum_tasks("host", &[], "");
        assert!(host.iter().any(|t| t.kind == "dirs"));
        let lfi = enum_tasks("param", &["path".into()], "lfi");
        assert!(lfi.iter().any(|t| t.kind == "files"));
        let idor = enum_tasks("param", &["id".into()], "idor");
        assert!(idor.iter().any(|t| t.kind == "ids"));
    }
}
