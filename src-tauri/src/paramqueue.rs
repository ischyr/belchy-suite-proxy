//! Params ▸ Discover ▸ Every captured request: the queue. All requests in History, look-alikes
//! merged (`/orders/57` and `/orders/58` are one), each with the request that represents it best.
//! Requests that should not be repeated hundreds of times are listed too, unticked, with the reason.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::engine::{Engine, EntryState, Summary};
use crate::http::Target;

const SKIP_EXT: &[&str] = &["css", "js", "mjs", "png", "jpg", "jpeg", "gif", "svg", "ico", "woff", "woff2", "ttf", "otf", "eot", "map", "webp", "avif", "bmp", "mp4", "webm", "mp3", "wav", "ogg", "pdf", "zip"];
/// this many pages next to each other with names like `my-first-post` are one kind of page
const MANY: usize = 8;
const MAX_NAMES: usize = 60;

#[derive(Deserialize, Clone, Debug)]
#[serde(default)]
pub struct QueueOptions {
    /// only these hosts; empty: every host in scope
    pub hosts: Vec<String>,
    /// only these History entries, also outside the scope
    pub only: Vec<u64>,
    /// one of each kind instead of every different address
    pub merge: bool,
}

impl Default for QueueOptions {
    fn default() -> Self {
        Self { hosts: Vec::new(), only: Vec::new(), merge: true }
    }
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct QueueRow {
    /// stays the same between runs, so finished ones are recognised
    pub key: String,
    /// the request to work with
    pub id: u64,
    pub method: String,
    pub origin: String,
    pub host: String,
    pub path: String,
    /// parameters its requests carry
    pub names: Vec<String>,
    /// json · form · multipart · … · "" (no body)
    pub body: String,
    pub captured: usize,
    pub status: u16,
    /// repeating it can change data
    pub writes: bool,
    /// why it is not ticked by itself
    pub why: String,
    /// newest request of this kind
    pub last: u64,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct Queue {
    pub rows: Vec<QueueRow>,
    /// requests looked at
    pub captured: usize,
    /// images, scripts, styles
    pub files: usize,
    pub out_of_scope: usize,
    /// host → requests, in scope only
    pub hosts: Vec<(String, usize)>,
    /// a scope is set
    pub scoped: bool,
}

/// "cancelOrder", "send-mail" → their words, lower case
fn words(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut w = String::new();
    let mut low = false;
    for c in s.chars() {
        if !c.is_ascii_alphabetic() || (c.is_ascii_uppercase() && low) {
            if !w.is_empty() {
                out.push(std::mem::take(&mut w));
            }
        }
        if c.is_ascii_alphabetic() {
            w.push(c.to_ascii_lowercase());
        }
        low = c.is_ascii_lowercase();
    }
    if !w.is_empty() {
        out.push(w);
    }
    out
}

/// Why a request should not be repeated without asking. Empty: nothing speaks against it.
/// `extra`: values that choose what the page does (`action=delete`).
pub fn careful(method: &str, path: &str, extra: &[String]) -> &'static str {
    let segs: Vec<Vec<String>> = path.split('/').chain(extra.iter().map(String::as_str)).map(words).collect();
    let flat: Vec<&str> = segs.iter().flatten().map(String::as_str).collect();
    let joined: Vec<String> = segs.iter().map(|s| s.concat()).collect();
    let has = |l: &[&str]| flat.iter().any(|w| l.contains(w));
    if joined.iter().any(|j| ["logout", "signout", "logoff", "signoff"].iter().any(|w| j.contains(w))) || joined.iter().any(|j| matches!(j.as_str(), "endsession" | "revoke" | "revoketoken")) {
        return "Ends the login";
    }
    if method == "DELETE" {
        return "Deletes something";
    }
    if has(&["delete", "remove", "destroy", "purge", "erase", "wipe", "truncate", "deactivate", "unsubscribe"]) {
        return "Deletes something";
    }
    if matches!(method, "GET" | "HEAD" | "OPTIONS") {
        return "";
    }
    if has(&["cancel", "close", "terminate", "reject", "approve", "publish", "reboot", "restart", "shutdown"]) {
        return "Can’t be undone";
    }
    if has(&["pay", "payment", "payments", "checkout", "purchase", "buy", "transfer", "transfers", "refund", "refunds", "charge", "withdraw", "payout", "payouts", "donate", "topup"]) {
        return "Moves money";
    }
    if has(&["send", "email", "mail", "sms", "invite", "invites", "invitation", "invitations", "notify", "contact", "broadcast", "newsletter", "forgot"]) || joined.iter().any(|j| j.contains("resetpassword") || j.contains("passwordreset")) {
        return "Sends messages";
    }
    if has(&["login", "signin", "logon", "otp", "mfa", "authenticate"]) || joined.iter().any(|j| matches!(j.as_str(), "signin" | "logon" | "twofactor")) {
        return "Can lock the account";
    }
    if has(&["register", "signup", "registration"]) || joined.iter().any(|j| j == "signup") {
        return "Creates accounts";
    }
    ""
}

fn is_file(s: &Summary) -> bool {
    let m = s.mime.to_ascii_lowercase();
    SKIP_EXT.contains(&s.ext.to_ascii_lowercase().as_str()) || m.starts_with("image/") || m.starts_with("font/") || m.starts_with("audio/") || m.starts_with("video/") || m.contains("css") || m.contains("javascript") || matches!(m.as_str(), "image" | "script" | "font")
}

/// A value such as `delete` or `editUser`: it picks what the server does. `57` doesn't.
fn picks(v: &str) -> bool {
    v.len() <= 40 && v.starts_with(|c: char| c.is_ascii_alphabetic()) && v.chars().all(|c| c.is_ascii_alphabetic() || matches!(c, '_' | '-' | '.' | '/'))
}

fn is_route(name: &str) -> bool {
    crate::untouched::ROUTES.contains(&name.to_ascii_lowercase().as_str())
}

/// `action=delete`, the GraphQL operation, the JSON-RPC method: one address, different code behind it.
fn routes(eng: &Engine, s: &Summary) -> Vec<String> {
    let mut out: Vec<String> = pairs(&s.query).into_iter().filter(|(k, v)| is_route(k) && picks(v)).map(|(k, v)| format!("{k}={v}")).collect();
    let body = s.body_params.iter().any(|n| is_route(n) || n == "operationName" || n == "query");
    if body && matches!(s.req_type.as_str(), "json" | "form") {
        let b = eng.with_entry(s.id, |e| crate::apidoc::split(&e.request).1).unwrap_or_default();
        out.extend(body_routes(&s.req_type, &b));
    }
    out.sort();
    out.dedup();
    out
}

fn body_routes(kind: &str, body: &[u8]) -> Vec<String> {
    if kind == "form" {
        return pairs(&String::from_utf8_lossy(body)).into_iter().filter(|(k, v)| is_route(k) && picks(v)).map(|(k, v)| format!("{k}={v}")).collect();
    }
    let Ok(Value::Object(o)) = serde_json::from_slice::<Value>(body) else { return Vec::new() };
    // GraphQL: the operation's name, else its first field. A plain query only reads.
    if let Some(q) = o.get("query").and_then(Value::as_str).filter(|q| q.contains('{')) {
        let kind = if q.trim_start().starts_with("mutation") { "mutation " } else { "" };
        let first: String = q.split_once('{').map(|x| x.1.trim_start()).unwrap_or("").chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
        let name = o.get("operationName").and_then(Value::as_str).filter(|n| !n.is_empty()).map(str::to_string).unwrap_or(first);
        return if name.is_empty() { Vec::new() } else { vec![format!("{kind}{name}")] };
    }
    o.iter().filter_map(|(k, v)| v.as_str().filter(|v| (is_route(k) || k == "operationName") && picks(v)).map(|v| format!("{k}={v}"))).collect()
}

fn pairs(q: &str) -> Vec<(String, String)> {
    q.split('&').filter(|x| !x.is_empty()).map(|x| x.split_once('=').unwrap_or((x, ""))).map(|(k, v)| (crate::params::pct_decode(k), crate::params::pct_decode(v))).collect()
}

struct Kind {
    row: QueueRow,
    names: BTreeSet<String>,
    best: (u8, usize, u64),
    page: bool,
    routes: Vec<String>,
}

pub fn build(eng: &Engine, o: &QueueOptions) -> Queue {
    let scoped = !eng.settings().scope.is_empty();
    let wanted: Vec<String> = o.hosts.iter().map(|h| h.trim().to_ascii_lowercase()).filter(|h| !h.is_empty()).collect();
    let mut all = eng.summaries();
    all.sort_by_key(|s| s.id);
    if !o.only.is_empty() {
        let set: HashSet<u64> = o.only.iter().copied().collect();
        all.retain(|s| set.contains(&s.id));
    }
    let mut q = queue(all, &|h| !o.only.is_empty() || eng.in_scope(h), &wanted, o.merge, &|s| routes(eng, s));
    q.scoped = scoped;
    q
}

fn queue(all: Vec<Summary>, in_scope: &dyn Fn(&str) -> bool, wanted: &[String], merge: bool, routes: &dyn Fn(&Summary) -> Vec<String>) -> Queue {
    let mut q = Queue::default();
    let mut hosts: HashMap<String, usize> = HashMap::new();
    let mut known: HashMap<String, bool> = HashMap::new();
    let mut kinds: BTreeMap<String, Kind> = BTreeMap::new();
    for s in all {
        let method = s.method.to_ascii_uppercase();
        if s.state != EntryState::Done || s.status.is_none() || crate::apisend::is_probe(&s.comment) || matches!(method.as_str(), "OPTIONS" | "CONNECT" | "HEAD" | "TRACE") || !s.path.starts_with('/') {
            continue;
        }
        if !*known.entry(s.host.clone()).or_insert_with(|| in_scope(&s.host)) {
            q.out_of_scope += 1;
            continue;
        }
        if is_file(&s) {
            q.files += 1;
            continue;
        }
        *hosts.entry(s.host.clone()).or_default() += 1;
        if !wanted.is_empty() && !wanted.contains(&s.host.to_ascii_lowercase()) {
            continue;
        }
        q.captured += 1;
        let origin = Target { host: s.host.clone(), port: s.port, tls: s.tls }.origin();
        let path = if merge { crate::apispec::template(&s.path).0 } else { s.path.clone() };
        let names: BTreeSet<String> = pairs(&s.query).into_iter().map(|p| p.0).chain(s.body_params.iter().cloned()).collect();
        let r = routes(&s);
        let mut key = format!("{method} {origin}{path}|{}|{}", s.req_type, r.join("&"));
        if !merge {
            key.push_str(&format!("|{}", names.iter().cloned().collect::<Vec<_>>().join(",")));
        }
        let status = s.status.unwrap_or(0);
        let k = kinds.entry(key.clone()).or_insert_with(|| Kind {
            row: QueueRow { key, method: method.clone(), origin, host: s.host.clone(), path, body: s.req_type.clone(), ..Default::default() },
            names: BTreeSet::new(),
            best: (0, 0, 0),
            page: true,
            routes: r,
        });
        // the richest request that worked, the newest of them
        let rank = (match status { 200..=299 => 3, 300..=399 => 2, 400 | 401 | 403 | 409 | 422 => 1, _ => 0 }, names.len(), s.id);
        if k.row.id == 0 || rank >= k.best {
            k.best = rank;
            k.row.id = s.id;
            k.row.status = status;
        }
        k.page &= s.mime.to_ascii_lowercase().contains("html");
        k.names.extend(names);
        k.row.captured += 1;
        k.row.last = s.id;
    }
    let mut list: Vec<Kind> = kinds.into_values().collect();
    if merge {
        list = merge_pages(list);
    }
    q.rows = list
        .into_iter()
        .map(|k| {
            let mut r = k.row;
            r.names = k.names.into_iter().take(MAX_NAMES).collect();
            r.writes = !matches!(r.method.as_str(), "GET") && !k.routes.iter().any(|x| r.body == "json" && !x.contains('=') && !x.starts_with("mutation"));
            r.why = careful(&r.method, &r.path, &k.routes.iter().map(|x| x.rsplit('=').next().unwrap_or("").to_string()).collect::<Vec<_>>()).to_string();
            if r.why.is_empty() && matches!(r.status, 404 | 405 | 410 | 501) {
                r.why = format!("Always answered {}", r.status);
            }
            if !k.routes.is_empty() {
                r.path = format!("{}  {}", r.path, k.routes.join("&"));
            }
            r
        })
        .collect();
    // in the order they were captured
    q.rows.sort_by_key(|r| r.id);
    q.hosts = hosts.into_iter().collect();
    q.hosts.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    q
}

/// `/blog/my-first-post`, `/blog/another-one`, … → `/blog/{page}`
fn merge_pages(list: Vec<Kind>) -> Vec<Kind> {
    let folder = |k: &Kind| -> Option<(String, String)> {
        let (dir, name) = k.row.path.rsplit_once('/')?;
        (k.page && k.row.method == "GET" && k.routes.is_empty() && name.contains(['-', '_']) && !name.contains('{')).then(|| (format!("{}{dir}", k.row.origin), dir.to_string()))
    };
    let mut seen: HashMap<String, HashSet<String>> = HashMap::new();
    for k in &list {
        if let Some((f, _)) = folder(k) {
            seen.entry(f).or_default().insert(k.row.path.clone());
        }
    }
    let mut out: Vec<Kind> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    for mut k in list {
        let Some((f, dir)) = folder(&k).filter(|(f, _)| seen[f].len() >= MANY) else {
            out.push(k);
            continue;
        };
        if let Some(i) = at.get(&f) {
            let o = &mut out[*i];
            o.names.extend(k.names);
            o.row.captured += k.row.captured;
            o.row.last = o.row.last.max(k.row.last);
            if k.best > o.best {
                o.best = k.best;
                o.row.id = k.row.id;
                o.row.status = k.row.status;
            }
            continue;
        }
        k.row.path = format!("{dir}/{{page}}");
        k.row.key = format!("GET {}{}||", k.row.origin, k.row.path);
        at.insert(f, out.len());
        out.push(k);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(id: u64, method: &str, path: &str, query: &str, status: u16, mime: &str, req: &str, names: &[&str]) -> Summary {
        Summary {
            id, time_ms: 0, method: method.into(), tls: true, host: if path.starts_with("/ext") { "other.test".into() } else { "shop.test".into() }, port: 443, path: path.into(), query: query.into(), status: Some(status), length: None, mime: mime.into(),
            ext: path.rsplit('/').next().and_then(|n| n.rsplit_once('.')).map(|x| x.1.to_string()).unwrap_or_default(), duration_ms: None, state: EntryState::Done, error: None, edited: false, highlight: None, comment: String::new(), ai_note: String::new(), req_type: req.into(), body_params: names.iter().map(|x| x.to_string()).collect(),
        }
    }
    fn run(l: Vec<Summary>, merge: bool) -> Queue {
        queue(l, &|h| h == "shop.test", &[], merge, &|s| pairs(&s.query).into_iter().filter(|(k, v)| is_route(k) && picks(v)).map(|(k, v)| format!("{k}={v}")).collect())
    }

    #[test]
    fn look_alikes_are_one() {
        let j = "application/json";
        let l = vec![
            s(1, "GET", "/api/orders/57", "", 200, j, "", &[]),
            s(2, "GET", "/api/orders/58", "expand=items", 200, j, "", &[]),
            s(3, "GET", "/api/orders/59", "", 404, j, "", &[]),
            s(4, "GET", "/api/orders", "page=2", 200, j, "", &[]),
            s(5, "GET", "/api/orders", "", 200, j, "", &[]),
            s(6, "POST", "/api/orders", "", 201, j, "json", &["item", "qty"]),
            s(7, "GET", "/logo.png", "", 200, "image/png", "", &[]),
            s(8, "GET", "/ext/x", "", 200, j, "", &[]),
            s(9, "OPTIONS", "/api/orders", "", 204, "", "", &[]),
            s(10, "GET", "/api/gone", "", 404, j, "", &[]),
        ];
        let q = run(l.clone(), true);
        let show: Vec<String> = q.rows.iter().map(|r| format!("{} {} #{} x{} {:?}", r.method, r.path, r.id, r.captured, r.names)).collect();
        assert_eq!(show, ["GET /api/orders/{orderId} #2 x3 [\"expand\"]", "GET /api/orders #4 x2 [\"page\"]", "POST /api/orders #6 x1 [\"item\", \"qty\"]", "GET /api/gone #10 x1 []"]);
        assert_eq!((q.captured, q.files, q.out_of_scope), (7, 1, 1));
        assert!(q.rows[2].writes && q.rows[2].why.is_empty() && q.rows[3].why == "Always answered 404");
        // every different address
        assert_eq!(run(l, false).rows.len(), 7);
    }

    #[test]
    fn one_address_many_actions() {
        let h = "text/html";
        let q = run(vec![s(1, "GET", "/index.php", "action=list", 200, h, "", &[]), s(2, "GET", "/index.php", "action=edit&id=5", 200, h, "", &[]), s(3, "GET", "/index.php", "action=edit&id=6", 200, h, "", &[]), s(4, "GET", "/index.php", "action=delete&id=6", 200, h, "", &[])], true);
        let l: Vec<(&str, &str)> = q.rows.iter().map(|r| (r.path.as_str(), r.why.as_str())).collect();
        assert_eq!(l, [("/index.php  action=list", ""), ("/index.php  action=edit", ""), ("/index.php  action=delete", "Deletes something")]);
        assert_eq!(body_routes("json", br#"{"operationName":"GetUser","query":"query GetUser{user{id}}"}"#), ["GetUser"]);
        assert_eq!(body_routes("json", br#"{"query":"mutation { setRole(id:1){ok} }"}"#), ["mutation setRole"]);
        assert_eq!(body_routes("form", b"action=save&id=5"), ["action=save"]);
    }

    #[test]
    fn pages_with_names() {
        let l: Vec<Summary> = (0..10).map(|i| s(i + 1, "GET", &format!("/blog/post-about-{}", ["cats", "dogs", "tea", "sun", "rain", "wind", "sea", "ice", "fog", "sky"][i as usize]), "", 200, "text/html", "", &[])).collect();
        let q = run(l, true);
        assert_eq!((q.rows.len(), q.rows[0].path.as_str(), q.rows[0].captured), (1, "/blog/{page}", 10));
        // an API with names like these has different code behind each
        let l: Vec<Summary> = (0..10).map(|i| s(i + 1, "GET", &format!("/rpc/get-{}", ["cats", "dogs", "tea", "sun", "rain", "wind", "sea", "ice", "fog", "sky"][i as usize]), "", 200, "application/json", "", &[])).collect();
        assert_eq!(run(l, true).rows.len(), 10);
    }

    #[test]
    fn left_out_with_a_reason() {
        let c = |m: &str, p: &str| careful(m, p, &[]);
        assert_eq!(c("GET", "/account/logout"), "Ends the login");
        assert_eq!(c("POST", "/api/sign-out"), "Ends the login");
        assert_eq!(c("DELETE", "/api/orders/5"), "Deletes something");
        assert_eq!(c("GET", "/users/deleteUser"), "Deletes something");
        assert_eq!(c("POST", "/api/payments"), "Moves money");
        assert_eq!(c("GET", "/api/payments"), "");
        assert_eq!(c("POST", "/api/invites"), "Sends messages");
        assert_eq!(c("POST", "/login"), "Can lock the account");
        assert_eq!(c("POST", "/api/orders/5/cancel"), "Can’t be undone");
        assert_eq!(c("POST", "/api/orders"), "");
        assert_eq!(c("GET", "/api/removed-items"), "");
        assert_eq!(words("cancelOrder_now-2x"), ["cancel", "order", "now", "x"]);
    }
}
