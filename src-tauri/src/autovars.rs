//! Automatic macro variables: finds the values in a recorded macro that the server hands out
//! fresh each time (CSRF tokens, nonces, access tokens, ids) and proposes the extract rule +
//! `{{variable}}` that wires each one up, like Burp's macro "parameter derivation".
//!
//! 1. Every token-like value of the macro's requests is a candidate: query / form / JSON values
//!    and headers such as `Authorization` or `X-CSRF-Token` (cookies are the cookie jar's job).
//! 2. Its origin is looked up in the proxy history: the response that contained the recorded
//!    value gives a pattern from the text around it (`name="csrf" value="…"`, `"token":"…"`).
//!    Values not found there fall back to patterns built from the parameter name.
//! 3. The macro is run twice. The patterns are applied to the responses of the requests that
//!    come before the one using the value: the latest response that matches is the source, and
//!    the value is dynamic when it differs between the runs (or from the recording). Values are
//!    wired as they are found, so chains (fresh CSRF token → login → access token) resolve.

use std::collections::{HashMap, HashSet};

use regex::Regex;
use serde::Serialize;

use crate::http::{self, Head};
use crate::macros::{MacroDef, Session};

/// values shorter than this are too likely to be ordinary words / small numbers
const MIN_LEN: usize = 6;

/// One place a value sits in a request.
#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Token {
    /// "query" | "form" | "json" | "header"
    pub kind: String,
    pub name: String,
    /// the value as it appears in the request text
    pub raw: String,
    /// decoded (what a response would contain)
    pub value: String,
}

/// A proposed variable.
#[derive(Clone, Debug, Serialize)]
pub struct Suggestion {
    pub var: String,
    /// the request whose response provides the value (gets the extract rule)
    pub source_request: String,
    pub pattern: String,
    /// "body" | "headers"
    pub scope: String,
    /// the requests and places that use it (where `{{var}}` goes)
    pub uses: Vec<Use>,
    pub recorded: String,
    pub run1: Option<String>,
    pub run2: Option<String>,
    /// changes between runs or since the recording: the macro breaks without wiring it
    pub dynamic: bool,
    /// "history" (pattern from the response that issued the recorded value) | "name"
    pub found_by: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Use {
    pub request: String,
    pub kind: String,
    pub name: String,
    pub raw: String,
    /// the recorded value was URL-encoded in the request (the variable must be encoded too)
    pub encoded: bool,
}

/// A macro request whose text the analysis rewrote (chunked body → Content-Length).
#[derive(Clone, Debug, Serialize)]
pub struct Normalized {
    pub request: String,
    pub text: String,
}

#[derive(Serialize)]
pub struct Report {
    pub suggestions: Vec<Suggestion>,
    /// requests to update before wiring (their values are located in this text)
    pub normalized: Vec<Normalized>,
    /// values that looked like tokens but whose source could not be found in the macro
    pub unresolved: Vec<Use>,
    pub requests_sent: usize,
    pub error: Option<String>,
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                match u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16) {
                    Ok(v) => {
                        out.push(v);
                        i += 2;
                    }
                    Err(_) => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn token_like(v: &str) -> bool {
    v.len() >= MIN_LEN && v.len() <= 4096 && !v.contains("{{") && !v.chars().any(|c| c.is_whitespace()) && v.chars().any(|c| c.is_ascii_alphanumeric())
}

/// A request with a chunked body, re-framed with Content-Length (so values can be swapped
/// without breaking the chunk sizes). `None` when the request isn't chunked.
pub fn unchunk_request(text: &str) -> Option<String> {
    let t = text.replace("\r\n", "\n");
    let i = t.find("\n\n")?;
    let (head, body) = (&t[..i], &t[i + 2..]);
    let is_te = |l: &str| l.split_once(':').map_or(false, |(k, v)| k.trim().eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked"));
    if !head.split('\n').skip(1).any(is_te) {
        return None;
    }
    // chunk sizes in hex, each line ended by \n (the editor text form)
    let mut out = String::new();
    let mut rest = body;
    loop {
        let nl = rest.find('\n')?;
        let size = usize::from_str_radix(rest[..nl].split(';').next()?.trim(), 16).ok()?;
        rest = &rest[nl + 1..];
        if size == 0 {
            break;
        }
        let take = size.min(rest.len());
        out.push_str(&rest[..take]);
        rest = rest[take..].strip_prefix('\n').unwrap_or(&rest[take..]);
    }
    let lines: Vec<&str> = head.split('\n').filter(|l| !is_te(l) && !l.split_once(':').map_or(false, |(k, _)| k.trim().eq_ignore_ascii_case("content-length"))).collect();
    Some(format!("{}\nContent-Length: {}\n\n{}", lines.join("\n"), out.len(), out))
}

const SENSITIVE_HEADER: &[&str] = &["csrf", "xsrf", "token", "nonce", "auth", "api-key", "apikey", "session", "signature", "x-request-id"];

/// Token-like values in a request (editor text).
pub fn request_tokens(text: &str) -> Vec<Token> {
    let t = text.replace("\r\n", "\n");
    let (head, body) = match t.find("\n\n") {
        Some(i) => (&t[..i], &t[i + 2..]),
        None => (t.trim_end_matches('\n'), ""),
    };
    let mut out: Vec<Token> = Vec::new();
    let mut lines = head.split('\n');
    let first = lines.next().unwrap_or("");
    let target = first.split(' ').nth(1).unwrap_or("");
    let add_pairs = |kind: &str, s: &str, out: &mut Vec<Token>| {
        for part in s.split('&') {
            let Some((k, v)) = part.split_once('=') else { continue };
            let value = pct_decode(v);
            if token_like(&value) {
                out.push(Token { kind: kind.into(), name: pct_decode(k), raw: v.to_string(), value });
            }
        }
    };
    if let Some((_, q)) = target.split_once('?') {
        add_pairs("query", q, &mut out);
    }
    let mut content_type = String::new();
    for l in lines {
        let Some((name, value)) = l.split_once(':') else { continue };
        let (name, value) = (name.trim(), value.trim());
        let lname = name.to_ascii_lowercase();
        if lname == "content-type" {
            content_type = value.to_ascii_lowercase();
        }
        if matches!(lname.as_str(), "cookie" | "host" | "content-length" | "user-agent" | "referer" | "origin" | "accept" | "accept-language" | "accept-encoding") {
            continue;
        }
        if lname == "authorization" {
            let tok = value.split_once(' ').map(|(_, t)| t.trim()).unwrap_or(value);
            if token_like(tok) {
                out.push(Token { kind: "header".into(), name: name.to_string(), raw: tok.to_string(), value: tok.to_string() });
            }
        } else if SENSITIVE_HEADER.iter().any(|s| lname.contains(s)) && token_like(value) {
            out.push(Token { kind: "header".into(), name: name.to_string(), raw: value.to_string(), value: value.to_string() });
        }
    }
    let body = body.trim();
    if !body.is_empty() {
        if content_type.contains("json") || body.starts_with('{') || body.starts_with('[') {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(body) {
                json_leaves(&v, "", &mut out);
            }
        } else if content_type.contains("x-www-form-urlencoded") || (!content_type.contains("multipart") && body.contains('=') && !body.contains('\n')) {
            add_pairs("form", body, &mut out);
        }
    }
    // one entry per (kind, name, value)
    let mut seen = HashSet::new();
    out.retain(|t| seen.insert((t.kind.clone(), t.name.clone(), t.value.clone())));
    out
}

fn json_leaves(v: &serde_json::Value, key: &str, out: &mut Vec<Token>) {
    match v {
        serde_json::Value::Object(m) => {
            for (k, x) in m {
                json_leaves(x, k, out);
            }
        }
        serde_json::Value::Array(a) => {
            for x in a {
                json_leaves(x, key, out);
            }
        }
        serde_json::Value::String(s) if token_like(s) => out.push(Token { kind: "json".into(), name: key.into(), raw: s.clone(), value: s.clone() }),
        serde_json::Value::Number(n) if n.to_string().len() >= MIN_LEN => out.push(Token { kind: "json".into(), name: key.into(), raw: n.to_string(), value: n.to_string() }),
        _ => {}
    }
}

/// Decoded head + body of a response, the text extract rules run on.
pub fn response_text(resp: &[u8]) -> (String, String) {
    let bs = http::split_head(resp);
    let head = Head::parse(&resp[..bs]);
    let (body, _) = http::decode_body(&head, &resp[bs..]);
    (String::from_utf8_lossy(&resp[..bs]).into_owned(), String::from_utf8_lossy(&body).into_owned())
}

/// A pattern that captures `value` from `hay` by the text in front of it. `None` when the left
/// context is too generic to be useful.
pub fn derive_pattern(hay: &str, value: &str) -> Option<String> {
    let at = hay.find(value)?;
    let before = &hay[..at];
    // the left context starts at the enclosing tag / JSON member / header / parameter
    let line_start = before.rfind('\n').map_or(0, |i| i + 1);
    let mut start = before.len().saturating_sub(80).max(line_start);
    while !hay.is_char_boundary(start) {
        start += 1;
    }
    let mut left = &before[start..];
    // the nearest tag start / JSON member boundary
    if let Some(i) = left.rfind(['<', '{', ',']) {
        let cand = &left[i..];
        if cand.len() >= 4 {
            left = cand.trim_start_matches(|c| c == ',' || c == '{');
        }
    }
    if let Some(i) = left.rfind(['&', '?', ';']) {
        // form / query / cookie style: `…&csrf=` → `csrf=` (plus a boundary)
        if left[i + 1..].contains('=') && left[i + 1..].len() >= 3 {
            left = &left[i..];
        }
    }
    let left = left.trim_start();
    if left.trim().chars().filter(|c| c.is_ascii_alphanumeric()).count() < 3 {
        return None;
    }
    // the value ends at the next delimiter
    let after = hay[at + value.len()..].chars().next();
    let class = match after {
        Some('"') => r#"[^"\r\n]+"#.to_string(),
        Some('\'') => r"[^'\r\n]+".to_string(),
        Some('<') => r"[^<\r\n]+".to_string(),
        Some('&') => r"[^&\s]+".to_string(),
        Some(';') => r"[^;\s]+".to_string(),
        _ => r#"[^\s"'<>&;,]+"#.to_string(),
    };
    // escape the context, but let whitespace vary (pretty-printed JSON, re-indented HTML)
    let mut pat = String::new();
    let mut ws = false;
    for c in left.chars() {
        if c.is_whitespace() {
            if !ws {
                pat.push_str(r"\s*");
            }
            ws = true;
        } else {
            ws = false;
            pat.push_str(&regex::escape(&c.to_string()));
            // `"key": "v"` / `key = v` may be spaced differently next time
            if c == ':' || c == '=' {
                pat.push_str(r"\s*");
                ws = true;
            }
        }
    }
    Some(format!("{pat}({class})"))
}

/// Patterns that find a value by its parameter name, for values not found in the history.
pub fn name_patterns(name: &str) -> Vec<String> {
    let n = regex::escape(name);
    vec![
        format!(r#"name=["']{n}["'][^>]*?value=["']([^"']+)"#),
        format!(r#"value=["']([^"']+)["'][^>]*?name=["']{n}["']"#),
        format!(r#"<meta[^>]+name=["']{n}["'][^>]+content=["']([^"']+)"#),
        format!(r#""{n}"\s*:\s*"([^"]+)""#),
        format!(r#"(?i)^{n}:\s*(\S+)"#),
        format!(r#"[?&]{n}=([^&"'\s#]+)"#),
    ]
}

fn first_capture(re: &Regex, head: &str, body: &str, scope: &str) -> Option<String> {
    let hay: &str = if scope == "headers" { head } else { body };
    re.captures(hay).and_then(|c| c.get(1)).map(|m| m.as_str().to_string())
}

fn var_name(name: &str, taken: &HashSet<String>) -> String {
    let mut base: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c.to_ascii_lowercase() } else { '_' }).collect();
    base = base.trim_matches('_').to_string();
    if base.is_empty() || base == "authorization" {
        base = "token".into();
    }
    if base.len() > 32 {
        base.truncate(32);
    }
    let mut v = base.clone();
    let mut i = 2;
    while taken.contains(&v) {
        v = format!("{base}{i}");
        i += 1;
    }
    v
}

/// Sends one request (target, wire bytes) and returns the raw response (`None` on failure).
pub type Sender = dyn Fn(crate::http::Target, Vec<u8>) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<Vec<u8>>> + Send>> + Send + Sync;

fn flow_order(def: &MacroDef) -> Vec<String> {
    let mut order: Vec<String> = Vec::new();
    for s in &def.steps {
        for id in &s.requests {
            if !order.contains(id) {
                order.push(id.clone());
            }
        }
    }
    order
}

/// Candidate (pattern, scope, found_by) for a value: from the history response that issued it,
/// then by the parameter's name.
fn candidates(history: &HashMap<String, (String, String)>, tok: &Token) -> Vec<(String, String, &'static str)> {
    let mut c: Vec<(String, String, &'static str)> = Vec::new();
    if let Some((h, b)) = history.get(&tok.value) {
        if let Some(p) = derive_pattern(b, &tok.value) {
            c.push((p, "body".into(), "history"));
        } else if let Some(p) = derive_pattern(h, &tok.value) {
            c.push((p, "headers".into(), "history"));
        }
    }
    for p in name_patterns(&tok.name) {
        if p.starts_with("(?i)^") {
            c.push((p.replacen("(?i)^", "(?im)^", 1), "headers".into(), "name"));
        } else {
            c.push((p, "body".into(), "name"));
        }
    }
    c
}

fn pct_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Runs the macro twice in flow order. Before each request is sent, the values found so far are
/// filled in with this run's fresh copies, so a value that only appears after an earlier one is
/// wired (a login that needs the fresh CSRF token before it returns an access token) is found
/// too. Returns the suggestions, the token-like values without a source, and requests sent.
pub async fn discover(def: &MacroDef, history: &HashMap<String, (String, String)>, send: &Sender) -> (Vec<Suggestion>, Vec<Use>, usize, Vec<Normalized>) {
    let order = flow_order(def);
    // chunked request bodies are re-framed first: swapping a value would break the chunk sizes
    let mut def = def.clone();
    let mut normalized = Vec::new();
    for r in &mut def.requests {
        if let Some(t) = unchunk_request(&r.text) {
            r.text = t.clone();
            normalized.push(Normalized { request: r.id.clone(), text: t });
        }
    }
    let def = &def;
    let by_id: HashMap<&str, &crate::macros::MacroRequest> = def.requests.iter().map(|r| (r.id.as_str(), r)).collect();
    let mut taken: HashSet<String> = def.requests.iter().flat_map(|r| r.extract.iter().map(|x| x.var.clone())).collect();
    let mut suggestions: Vec<Suggestion> = Vec::new();
    let mut unresolved: Vec<Use> = Vec::new();
    let mut handled: HashMap<String, usize> = HashMap::new(); // recorded value → suggestion
    let mut sent = 0usize;

    for run in 0..2 {
        let mut session = Session::default();
        let mut current: HashMap<usize, String> = HashMap::new(); // suggestion → this run's value
        let mut responses: Vec<(String, String, String)> = Vec::new(); // (request id, head, body)
        for (pos, rid) in order.iter().enumerate() {
            let Some(req) = by_id.get(rid.as_str()) else { continue };
            // run 1: which values of this request come from an earlier response of this run?
            if run == 0 && pos > 0 {
                for tok in request_tokens(&req.text) {
                    let use_ = Use { request: rid.clone(), kind: tok.kind.clone(), name: tok.name.clone(), raw: tok.raw.clone(), encoded: tok.raw != tok.value };
                    if let Some(&i) = handled.get(&tok.value) {
                        suggestions[i].uses.push(use_);
                        continue;
                    }
                    let mut found = None;
                    'cand: for (pattern, scope, by) in candidates(history, &tok) {
                        let Ok(re) = Regex::new(&pattern) else { continue };
                        for (src, h, b) in responses.iter().rev() {
                            if let Some(v) = first_capture(&re, h, b, &scope) {
                                found = Some((src.clone(), pattern.clone(), scope.clone(), by, v));
                                break 'cand;
                            }
                        }
                    }
                    match found {
                        Some((src, pattern, scope, by, v)) => {
                            let var = var_name(&tok.name, &taken);
                            taken.insert(var.clone());
                            handled.insert(tok.value.clone(), suggestions.len());
                            current.insert(suggestions.len(), v.clone());
                            suggestions.push(Suggestion { var, source_request: src, pattern, scope, uses: vec![use_], recorded: tok.value.clone(), run1: Some(v), run2: None, dynamic: false, found_by: by.into() });
                        }
                        None => {
                            if (history.contains_key(&tok.value) || name_looks_dynamic(&tok.name)) && !unresolved.iter().any(|u| u.raw == use_.raw) {
                                unresolved.push(use_);
                            }
                        }
                    }
                }
            }
            // this run's values replace the recorded ones
            let mut text = req.text.clone();
            for (i, s) in suggestions.iter().enumerate() {
                let Some(v) = current.get(&i) else { continue };
                for u in s.uses.iter().filter(|u| &u.request == rid) {
                    let val = if u.encoded { pct_encode(v) } else { v.clone() };
                    text = text.replace(&u.raw, &val);
                }
            }
            text = session.substitute(&text, &[]);
            if def.cookie_jar {
                text = crate::macros::apply_cookies(&text, &session.cookies_for(&req.target.host));
            }
            let resp = send(req.target.clone(), http::text_to_message(&text, def.update_cl, true)).await;
            sent += 1;
            let (h, b) = match &resp {
                Some(r) => {
                    if def.cookie_jar {
                        session.absorb_set_cookies(&req.target.host, r);
                    }
                    for (k, v) in crate::macros::extract_vars(&req.extract, r) {
                        if let Some(v) = v {
                            session.vars.insert(k, v);
                        }
                    }
                    response_text(r)
                }
                None => (String::new(), String::new()),
            };
            // run 2: the known sources give this run's values
            if run == 1 {
                for (i, s) in suggestions.iter().enumerate() {
                    if &s.source_request == rid {
                        if let Some(v) = Regex::new(&s.pattern).ok().and_then(|re| first_capture(&re, &h, &b, &s.scope)) {
                            current.insert(i, v);
                        }
                    }
                }
            }
            responses.push((rid.clone(), h, b));
        }
        if run == 1 {
            for (i, s) in suggestions.iter_mut().enumerate() {
                s.run2 = current.get(&i).cloned();
            }
        }
    }
    for s in &mut suggestions {
        s.dynamic = s.run2.as_deref() != s.run1.as_deref() || s.run1.as_deref() != Some(s.recorded.as_str());
    }
    suggestions.sort_by_key(|s| !s.dynamic);
    (suggestions, unresolved, sent, normalized)
}

fn name_looks_dynamic(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    ["csrf", "xsrf", "token", "nonce", "state", "session", "authenticity", "verification", "viewstate", "signature", "code"].iter().any(|k| n.contains(k))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_from_requests() {
        let t = request_tokens("POST /login?next=%2Fhome&rid=ab12cd34 HTTP/1.1\nHost: x\nCookie: s=abcdefgh\nX-CSRF-Token: Zm9vYmFyYmF6\nAuthorization: Bearer eyJhbGciOi.payload.sig\nContent-Type: application/x-www-form-urlencoded\n\nuser=ana&csrf=t0k%2Bn123&pw=hunter2");
        let names: Vec<_> = t.iter().map(|x| format!("{}:{}={}", x.kind, x.name, x.value)).collect();
        assert!(names.contains(&"query:rid=ab12cd34".to_string()), "{names:?}");
        assert!(names.contains(&"header:X-CSRF-Token=Zm9vYmFyYmF6".to_string()));
        assert!(names.contains(&"header:Authorization=eyJhbGciOi.payload.sig".to_string()));
        assert!(names.contains(&"form:csrf=t0k+n123".to_string()));
        assert!(names.contains(&"form:pw=hunter2".to_string()));
        assert!(!names.iter().any(|n| n.contains("abcdefgh")), "cookies are left to the cookie jar");
        let j = request_tokens("POST /api HTTP/1.1\nContent-Type: application/json\n\n{\"nonce\":\"n-998877\",\"n\":[{\"id\":12345678}],\"short\":\"ab\"}");
        assert_eq!(j.iter().map(|x| (x.name.as_str(), x.value.as_str())).collect::<Vec<_>>(), vec![("nonce", "n-998877"), ("id", "12345678")]);
    }

    #[test]
    fn chunked_requests_are_reframed() {
        let t = "POST /login HTTP/1.1\nHost: h\nTransfer-Encoding: chunked\nContent-Type: application/x-www-form-urlencoded\n\n19\nuser=ana&csrf=Abc%3D12345\n0\n\n";
        let u = unchunk_request(t).unwrap();
        assert_eq!(u, "POST /login HTTP/1.1\nHost: h\nContent-Type: application/x-www-form-urlencoded\nContent-Length: 25\n\nuser=ana&csrf=Abc%3D12345");
        assert!(unchunk_request("GET / HTTP/1.1\nHost: h\n\n").is_none());
        let toks = request_tokens(&u);
        assert_eq!(toks.iter().find(|x| x.name == "csrf").unwrap().value, "Abc=12345");
    }

    #[test]
    fn patterns_from_context() {
        let html = "<form>\n  <input type=\"hidden\" name=\"authenticity_token\" value=\"AbC123xyz==\">\n</form>";
        let p = derive_pattern(html, "AbC123xyz==").unwrap();
        let re = Regex::new(&p).unwrap();
        assert_eq!(re.captures("<input type=\"hidden\" name=\"authenticity_token\" value=\"NEWVAL987\">").unwrap()[1].to_string(), "NEWVAL987");
        let json = "{\"user\":{\"id\":7},\"access_token\":\"eyJ0.aaa.bbb\",\"expires\":3600}";
        let p = derive_pattern(json, "eyJ0.aaa.bbb").unwrap();
        let re = Regex::new(&p).unwrap();
        // pretty-printed JSON still matches
        assert_eq!(re.captures("{\n  \"access_token\": \"eyJ0.ccc.ddd\",\n}").unwrap()[1].to_string(), "eyJ0.ccc.ddd");
        let loc = "HTTP/1.1 302 Found\r\nLocation: /cb?code=QWERTY123&state=x\r\n";
        let p = derive_pattern(loc, "QWERTY123").unwrap();
        assert_eq!(Regex::new(&p).unwrap().captures("Location: /cb?code=ZZZ999&state=y").unwrap()[1].to_string(), "ZZZ999");
        assert!(derive_pattern("x", "y").is_none());
    }

    #[test]
    fn discovery_follows_a_login_chain() {
        use crate::http::Target;
        use crate::macros::{MacroRequest, Step};
        use std::sync::{Arc, Mutex};
        let t = Target { host: "h".into(), port: 80, tls: false };
        let mk = |id: &str, text: &str| MacroRequest { id: id.into(), name: id.into(), target: t.clone(), text: text.into(), extract: vec![], before: None, after: None };
        let def = MacroDef {
            name: "login".into(),
            requests: vec![
                mk("r1", "GET /login HTTP/1.1
Host: h

"),
                mk("r2", "POST /login HTTP/1.1
Host: h
Content-Type: application/x-www-form-urlencoded

user=ana&pass=hunter22&csrf=OLD%2B111aaa"),
                mk("r3", "GET /me HTTP/1.1
Host: h
Authorization: Bearer OLDtoken999

"),
            ],
            steps: vec![Step { requests: vec!["r1".into(), "r2".into(), "r3".into()], repeat: 1 }],
            loops: 1,
            cookie_jar: true,
            update_cl: true,
            stop_on_error: false,
            delay_ms: 0,
            vars: HashMap::new(),
        };
        // a fake server: fresh CSRF per page, a token only for the right CSRF, /me needs the token
        #[derive(Default)]
        struct S { n: u32, csrf: String, token: String, me_ok: u32 }
        let st = Arc::new(Mutex::new(S::default()));
        let st2 = st.clone();
        let send: Box<Sender> = Box::new(move |_t, raw: Vec<u8>| {
            let st = st2.clone();
            Box::pin(async move {
                let text = String::from_utf8_lossy(&raw).to_string();
                let mut s = st.lock().unwrap();
                s.n += 1;
                let body = if text.starts_with("GET /login") {
                    s.csrf = format!("C+{}x{}", s.n, s.n * 7919);
                    format!("<form><input type=\"hidden\" name=\"csrf\" value=\"{}\"></form>", s.csrf)
                } else if text.starts_with("POST /login") {
                    let want = format!("csrf={}", pct_encode(&s.csrf));
                    if text.contains(&want) {
                        s.token = format!("TOK{}abc", s.n * 31);
                        format!("{{\"access_token\":\"{}\"}}", s.token)
                    } else {
                        "{\"error\":\"csrf\"}".to_string()
                    }
                } else if text.contains(&format!("Bearer {}", s.token)) && !s.token.is_empty() {
                    s.me_ok += 1;
                    "{\"me\":\"ana\"}".to_string()
                } else {
                    "{\"error\":\"auth\"}".to_string()
                };
                Some(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}", body.len(), body).into_bytes())
            })
        });
        let mut hist = HashMap::new();
        hist.insert("OLDtoken999".to_string(), (String::new(), "{\"access_token\":\"OLDtoken999\",\"x\":1}".to_string()));
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let (s, _unres, sent, _norm) = rt.block_on(discover(&def, &hist, &*send));
        assert_eq!(sent, 6);
        let csrf = s.iter().find(|x| x.var == "csrf").expect("csrf");
        assert_eq!(csrf.source_request, "r1");
        assert!(csrf.dynamic && csrf.uses[0].encoded);
        let tok = s.iter().find(|x| x.source_request == "r2").expect("token from the login response");
        assert_eq!(tok.uses[0].request, "r3");
        assert_eq!(tok.found_by, "history");
        assert!(tok.dynamic);
        assert_eq!(st.lock().unwrap().me_ok, 2, "both analysis runs reached /me with fresh values");
        assert!(!s.iter().any(|x| x.recorded == "hunter22"));
    }
}
