//! Cookie & token jar: every cookie, bearer / API token and JWT seen across proxied traffic,
//! decoded and de-duplicated, with the requests that **set** each one and the requests that
//! **used** it. Cookies carry their security flags (HttpOnly, Secure, SameSite, Path, expiry)
//! straight from the `Set-Cookie` that defined them, with the common misconfigurations called out.
//! JWTs are detected wherever they appear — in a cookie value, an `Authorization` header or a
//! response body (a login's `access_token`) — so the jar is a one-stop session-material index.

use serde::Serialize;
use std::collections::HashMap;

use crate::engine::Engine;
use crate::http::{self, Head};

/// At most this many backlink ids kept per cookie/token (newest first).
const MAX_REFS: usize = 60;
/// At most this many history entries scanned per build (newest first) — bounds the disk reads.
const MAX_SCAN: usize = 5000;
/// Don't scan past this many bytes of a body for JWTs.
const MAX_BODY_SCAN: usize = 256 * 1024;

/// Cookie names that carry a session / credential (case-insensitive, substring match).
const SENSITIVE: &[&str] = &[
    "session", "sess", "sid", "jsessionid", "phpsessid", "asp.net_sessionid", "connect.sid",
    "auth", "token", "jwt", "csrf", "xsrf", "remember", "access", "refresh", "bearer", "login",
];

#[derive(Serialize, Clone, Default)]
pub struct CookieRow {
    pub host: String,
    pub name: String,
    /// Latest value observed (from a request `Cookie:` or a `Set-Cookie:`).
    pub value: String,
    /// Ever observed in a `Set-Cookie` response (so the flags below are meaningful).
    pub set: bool,
    pub http_only: bool,
    pub secure: bool,
    /// "Strict" | "Lax" | "None" | "" (attribute absent).
    pub same_site: String,
    pub path: String,
    pub domain: String,
    /// `Expires=` or `Max-Age=` text, empty for a session cookie.
    pub expires: String,
    /// No Expires / Max-Age → cleared when the browser closes.
    pub session: bool,
    pub partitioned: bool,
    /// The value decodes as a JWT.
    pub jwt: bool,
    /// Name looks like a session / credential cookie.
    pub sensitive: bool,
    /// Security problems with the flags ("No HttpOnly", "SameSite=None without Secure"…).
    pub issues: Vec<String>,
    /// Response ids whose `Set-Cookie` defined it (newest first).
    pub set_by: Vec<u64>,
    /// Request ids whose `Cookie:` carried it (newest first).
    pub sent_in: Vec<u64>,
    pub seen: u32,
    pub last_id: u64,
}

#[derive(Serialize, Clone, Default)]
pub struct TokenRow {
    pub host: String,
    /// "bearer" | "basic" | "apikey" | "jwt" | "other".
    pub kind: String,
    /// Where it was seen: a header name (`Authorization`, `X-Api-Key`), `Cookie: <name>` or `body`.
    pub source: String,
    pub value: String,
    pub jwt: bool,
    /// JWT `alg` when the value is a JWT.
    pub alg: String,
    /// Decoded username for HTTP Basic.
    pub basic_user: String,
    /// Request ids that sent it (newest first).
    pub used_in: Vec<u64>,
    pub seen: u32,
    pub last_id: u64,
}

#[derive(Serialize, Clone, Default)]
pub struct Stats {
    pub cookies: usize,
    pub tokens: usize,
    pub jwts: usize,
    pub hosts: usize,
    pub scanned: usize,
}

#[derive(Serialize, Clone)]
pub struct Jar {
    pub cookies: Vec<CookieRow>,
    pub tokens: Vec<TokenRow>,
    pub stats: Stats,
}

/// Request headers (besides `Cookie`) that commonly carry a credential.
const AUTH_HEADERS: &[&str] = &[
    "authorization", "x-api-key", "api-key", "apikey", "x-auth-token", "x-access-token",
    "x-session-token", "x-amz-security-token", "x-csrf-token", "x-xsrf-token",
];

fn is_b64url(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'-' || c == b'_'
}

/// A three-part dotted string whose first two parts are non-trivial base64url and start `eyJ`.
pub fn looks_jwt(s: &str) -> bool {
    let p: Vec<&str> = s.split('.').collect();
    p.len() == 3
        && p[0].starts_with("eyJ")
        && p[0].len() > 8
        && p[1].len() > 8
        && p[0].bytes().all(is_b64url)
        && p[1].bytes().all(is_b64url)
        && p[2].bytes().all(is_b64url)
}

/// Best-effort JWT `alg` from the header segment (the UI decodes claims in full).
pub fn jwt_alg(tok: &str) -> Option<String> {
    use base64::Engine as _;
    let seg = tok.split('.').next()?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(seg).ok()?;
    let txt = String::from_utf8_lossy(&bytes);
    let i = txt.find("\"alg\"")?;
    let rest = &txt[i + 5..];
    let q1 = rest.find('"')?;
    let after = &rest[q1 + 1..];
    let q2 = after.find('"')?;
    Some(after[..q2].to_string())
}

fn basic_user(b64: &str) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .map(|s| s.split(':').next().unwrap_or("").to_string())
        .unwrap_or_default()
}

fn sensitive_name(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    SENSITIVE.iter().any(|s| l == *s || l.contains(s))
}

struct ParsedCookie {
    name: String,
    value: String,
    http_only: bool,
    secure: bool,
    same_site: String,
    path: String,
    domain: String,
    expires: String,
    partitioned: bool,
}

/// Parse one `Set-Cookie` value: `name=value; Path=/; HttpOnly; SameSite=Lax; …`.
fn parse_set_cookie(v: &str) -> Option<ParsedCookie> {
    let mut parts = v.split(';');
    let (name, value) = parts.next()?.trim().split_once('=')?;
    let mut c = ParsedCookie {
        name: name.trim().to_string(),
        value: value.trim().to_string(),
        http_only: false,
        secure: false,
        same_site: String::new(),
        path: String::new(),
        domain: String::new(),
        expires: String::new(),
        partitioned: false,
    };
    if c.name.is_empty() {
        return None;
    }
    for attr in parts {
        let attr = attr.trim();
        let (k, av) = match attr.split_once('=') {
            Some((k, av)) => (k.trim(), av.trim()),
            None => (attr, ""),
        };
        match k.to_ascii_lowercase().as_str() {
            "httponly" => c.http_only = true,
            "secure" => c.secure = true,
            "samesite" => c.same_site = av.to_string(),
            "path" => c.path = av.to_string(),
            "domain" => c.domain = av.to_string(),
            "expires" => c.expires = av.to_string(),
            "max-age" => {
                if c.expires.is_empty() {
                    c.expires = format!("Max-Age={av}");
                }
            }
            "partitioned" => c.partitioned = true,
            _ => {}
        }
    }
    Some(c)
}

/// `a=1; b=2; c=3` → [(a,1),(b,2),(c,3)].
fn parse_cookie_header(v: &str) -> Vec<(String, String)> {
    v.split(';')
        .filter_map(|p| {
            let p = p.trim();
            if p.is_empty() {
                return None;
            }
            match p.split_once('=') {
                Some((k, val)) => Some((k.trim().to_string(), val.trim().to_string())),
                None => None,
            }
        })
        .collect()
}

/// Find every distinct JWT embedded in `text` (e.g. a login response's `access_token`).
fn find_jwts(text: &str, out: &mut Vec<String>) {
    let bytes = text.as_bytes();
    let mut i = 0;
    while let Some(off) = text[i..].find("eyJ") {
        let start = i + off;
        let mut end = start;
        while end < bytes.len() && (is_b64url(bytes[end]) || bytes[end] == b'.') {
            end += 1;
        }
        let cand = &text[start..end];
        if looks_jwt(cand) && !out.iter().any(|x| x == cand) {
            out.push(cand.to_string());
        }
        i = end.max(start + 3);
    }
}

fn push_ref(v: &mut Vec<u64>, id: u64) {
    if v.len() < MAX_REFS && !v.contains(&id) {
        v.push(id);
    }
}

/// Build the jar from the whole History (newest first, capped). Pure over the engine state.
pub fn build(eng: &Engine) -> Jar {
    let mut sums = eng.summaries();
    sums.sort_by(|a, b| b.id.cmp(&a.id));

    let mut cookies: HashMap<(String, String), CookieRow> = HashMap::new();
    let mut tokens: HashMap<(String, String, String), TokenRow> = HashMap::new();
    let mut hosts: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut scanned = 0usize;

    for s in sums.iter().take(MAX_SCAN) {
        let host = s.host.clone();
        let id = s.id;
        let Some((req_head, resp_head, req_body, resp_body)) = eng.with_entry(id, |e| {
            let rq_split = http::split_head(&e.request);
            let req_head = Head::parse(&e.request[..rq_split]);
            let (resp_head, resp_body) = match &e.response {
                Some(r) => {
                    let sp = http::split_head(r);
                    (
                        Some(Head::parse(&r[..sp])),
                        String::from_utf8_lossy(&r[sp.min(r.len())..r.len().min(sp + MAX_BODY_SCAN)]).into_owned(),
                    )
                }
                None => (None, String::new()),
            };
            let req_body =
                String::from_utf8_lossy(&e.request[rq_split.min(e.request.len())..e.request.len().min(rq_split + MAX_BODY_SCAN)]).into_owned();
            (req_head, resp_head, req_body, resp_body)
        }) else {
            continue;
        };
        scanned += 1;
        hosts.insert(host.clone());

        // --- request Cookie: header -> cookies sent ---
        for (_, v) in req_head.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case("cookie")) {
            for (name, value) in parse_cookie_header(v) {
                let row = cookies.entry((host.clone(), name.clone())).or_default();
                if row.name.is_empty() {
                    row.host = host.clone();
                    row.name = name.clone();
                    row.sensitive = sensitive_name(&name);
                }
                if row.value.is_empty() {
                    row.value = value.clone();
                    row.jwt = looks_jwt(&value);
                }
                push_ref(&mut row.sent_in, id);
                row.seen += 1;
                row.last_id = row.last_id.max(id);
            }
        }

        // --- request auth / api-key headers -> tokens ---
        for (k, v) in &req_head.headers {
            let kl = k.to_ascii_lowercase();
            if !AUTH_HEADERS.contains(&kl.as_str()) || v.trim().is_empty() {
                continue;
            }
            let (kind, value, basic) = classify_token(&kl, v.trim());
            let key = (host.clone(), kind.clone(), value.clone());
            let row = tokens.entry(key).or_default();
            if row.value.is_empty() {
                row.host = host.clone();
                row.kind = kind;
                row.source = k.clone();
                row.value = value.clone();
                row.basic_user = basic;
                row.jwt = looks_jwt(&value);
                row.alg = if row.jwt { jwt_alg(&value).unwrap_or_default() } else { String::new() };
            }
            push_ref(&mut row.used_in, id);
            row.seen += 1;
            row.last_id = row.last_id.max(id);
        }

        // --- response Set-Cookie: header -> cookie flags ---
        if let Some(rh) = &resp_head {
            for (_, v) in rh.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie")) {
                if let Some(c) = parse_set_cookie(v) {
                    let row = cookies.entry((host.clone(), c.name.clone())).or_default();
                    if row.name.is_empty() {
                        row.host = host.clone();
                        row.name = c.name.clone();
                        row.sensitive = sensitive_name(&c.name);
                    }
                    if row.value.is_empty() && !c.value.is_empty() {
                        row.value = c.value.clone();
                        row.jwt = looks_jwt(&c.value);
                    }
                    // newest Set-Cookie wins for the flags
                    if !row.set {
                        row.set = true;
                        row.http_only = c.http_only;
                        row.secure = c.secure;
                        row.same_site = c.same_site;
                        row.path = c.path;
                        row.domain = c.domain;
                        row.expires = c.expires;
                        row.session = row.expires.is_empty();
                        row.partitioned = c.partitioned;
                    }
                    push_ref(&mut row.set_by, id);
                    row.seen += 1;
                    row.last_id = row.last_id.max(id);
                }
            }
        }

        // --- JWTs embedded in the request / response body (login tokens etc.) ---
        let mut found = Vec::new();
        find_jwts(&req_body, &mut found);
        find_jwts(&resp_body, &mut found);
        for tok in found {
            let key = (host.clone(), "jwt".to_string(), tok.clone());
            let row = tokens.entry(key).or_default();
            if row.value.is_empty() {
                row.host = host.clone();
                row.kind = "jwt".to_string();
                row.source = "body".to_string();
                row.value = tok.clone();
                row.jwt = true;
                row.alg = jwt_alg(&tok).unwrap_or_default();
            }
            push_ref(&mut row.used_in, id);
            row.seen += 1;
            row.last_id = row.last_id.max(id);
        }
    }

    // compute per-cookie flag issues
    let mut cvec: Vec<CookieRow> = cookies.into_values().collect();
    for c in &mut cvec {
        if c.set {
            if c.sensitive && !c.http_only {
                c.issues.push("No HttpOnly — readable by JavaScript (XSS can steal it)".into());
            }
            if c.sensitive && !c.secure {
                c.issues.push("No Secure — can be sent over plain HTTP".into());
            }
            if c.same_site.eq_ignore_ascii_case("none") && !c.secure {
                c.issues.push("SameSite=None without Secure — browsers reject it".into());
            }
            if c.same_site.is_empty() && c.sensitive {
                c.issues.push("No SameSite — defaults to Lax; set it explicitly".into());
            }
        }
    }
    cvec.sort_by(|a, b| {
        b.sensitive
            .cmp(&a.sensitive)
            .then_with(|| b.issues.len().cmp(&a.issues.len()))
            .then_with(|| a.host.cmp(&b.host))
            .then_with(|| a.name.cmp(&b.name))
    });

    let mut tvec: Vec<TokenRow> = tokens.into_values().collect();
    tvec.sort_by(|a, b| {
        b.jwt
            .cmp(&a.jwt)
            .then_with(|| a.host.cmp(&b.host))
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| b.last_id.cmp(&a.last_id))
    });

    let jwts = cvec.iter().filter(|c| c.jwt).count() + tvec.iter().filter(|t| t.jwt).count();
    let stats = Stats {
        cookies: cvec.len(),
        tokens: tvec.len(),
        jwts,
        hosts: hosts.len(),
        scanned,
    };
    Jar { cookies: cvec, tokens: tvec, stats }
}

/// (kind, value, basic_user) from an auth header's lowercase name and raw value.
fn classify_token(header_lc: &str, v: &str) -> (String, String, String) {
    if header_lc == "authorization" {
        if let Some(rest) = v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")) {
            return ("bearer".into(), rest.trim().to_string(), String::new());
        }
        if let Some(rest) = v.strip_prefix("Basic ").or_else(|| v.strip_prefix("basic ")) {
            return ("basic".into(), rest.trim().to_string(), basic_user(rest.trim()));
        }
        // scheme we don't special-case (Negotiate, Digest, raw token…)
        let value = v.split_whitespace().last().unwrap_or(v).to_string();
        return ("other".into(), value, String::new());
    }
    ("apikey".into(), v.to_string(), String::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_set_cookie_flags() {
        let c = parse_set_cookie("sid=abc123; Path=/; HttpOnly; Secure; SameSite=Lax; Domain=app.test").unwrap();
        assert_eq!(c.name, "sid");
        assert_eq!(c.value, "abc123");
        assert!(c.http_only && c.secure);
        assert_eq!(c.same_site, "Lax");
        assert_eq!(c.path, "/");
        assert_eq!(c.domain, "app.test");
        assert!(c.expires.is_empty(), "session cookie has no expiry");

        // a deletion / weak cookie
        let d = parse_set_cookie("token=x; Max-Age=3600").unwrap();
        assert!(!d.http_only && !d.secure);
        assert!(d.same_site.is_empty());
        assert_eq!(d.expires, "Max-Age=3600");
    }

    #[test]
    fn detects_jwt_and_alg() {
        // {"alg":"HS256","typ":"JWT"} . {"sub":"1234567890","name":"x"} . sig
        let tok = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IngifQ.c2ln";
        assert!(looks_jwt(tok));
        assert_eq!(jwt_alg(tok).as_deref(), Some("HS256"));
        assert!(!looks_jwt("not.a.jwt"));
        assert!(!looks_jwt("abc"));

        let mut found = Vec::new();
        find_jwts(&format!("{{\"access_token\":\"{tok}\",\"x\":1}}"), &mut found);
        assert_eq!(found, vec![tok.to_string()]);
    }

    #[test]
    fn classifies_auth_headers() {
        let (k, v, _) = classify_token("authorization", "Bearer abc.def.ghi");
        assert_eq!((k.as_str(), v.as_str()), ("bearer", "abc.def.ghi"));

        // echo -n 'admin:secret' | base64 => YWRtaW46c2VjcmV0
        let (k, _, user) = classify_token("authorization", "Basic YWRtaW46c2VjcmV0");
        assert_eq!(k, "basic");
        assert_eq!(user, "admin");

        let (k, v, _) = classify_token("x-api-key", "k-123");
        assert_eq!((k.as_str(), v.as_str()), ("apikey", "k-123"));
    }

    #[test]
    fn cookie_header_split() {
        let got = parse_cookie_header("a=1; b=2;  c=3 ");
        assert_eq!(got, vec![("a".into(), "1".into()), ("b".into(), "2".into()), ("c".into(), "3".into())]);
    }
}
