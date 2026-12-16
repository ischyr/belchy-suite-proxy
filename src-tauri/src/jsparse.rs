//! JavaScript analysis behind the JS analyzer: a tolerant lexer (minified bundles, and the TS /
//! JSX sources that source maps carry) plus extractors for
//!   * HTTP calls — fetch, XHR, axios / jQuery / Angular HttpClient style `x.get/post/…`,
//!     option objects `{url, method}`, custom wrappers with an HTTP verb argument, WebSocket /
//!     EventSource — with method, `${id}` / concatenation templates, query, body and header keys,
//!     and URL constants resolved (`const API = "/api/v2"` … `API + "/users"`);
//!   * SPA routes (React Router, Vue Router, Angular, Next.js build manifest) with their guards;
//!   * GraphQL operations (gql tags, plain strings, Relay params, Apollo ASTs) and fragments;
//!   * feature flags (LaunchDarkly / Statsig / GrowthBook / Split / Unleash calls, flag objects,
//!     FEATURE_* constants);
//!   * source-map and lazy-chunk references (webpack chunk maps, Vite / Next chunk paths).
//! Pure: no I/O. Positions are byte offsets into the analysed text.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use regex::Regex;

// ---- lexer -----------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum K {
    Ident,
    Str,
    Tmpl,
    Num,
    Punct,
    Regex,
}

#[derive(Clone, Copy, Debug)]
pub struct Tok {
    pub k: K,
    pub s: usize,
    pub e: usize,
    /// index into `strs` (Str) or `tmpls` (Tmpl)
    pub v: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Part {
    Lit(String),
    Expr(String),
}

pub struct Lexed<'a> {
    pub src: &'a str,
    pub toks: Vec<Tok>,
    pub strs: Vec<String>,
    pub tmpls: Vec<Vec<Part>>,
    pub map_url: Option<String>,
}

impl<'a> Lexed<'a> {
    fn text(&self, i: usize) -> &'a str {
        let t = self.toks[i];
        &self.src[t.s..t.e]
    }
    fn is_p(&self, i: usize, p: &str) -> bool {
        i < self.toks.len() && self.toks[i].k == K::Punct && self.text(i) == p
    }
    fn is_id(&self, i: usize) -> bool {
        i < self.toks.len() && self.toks[i].k == K::Ident
    }
    fn id_is(&self, i: usize, w: &str) -> bool {
        self.is_id(i) && self.text(i) == w
    }
    fn str_val(&self, i: usize) -> Option<&str> {
        let t = self.toks.get(i)?;
        match t.k {
            K::Str => Some(self.strs[t.v as usize].as_str()),
            _ => None,
        }
    }
    /// A string, or a template without `${}`.
    fn const_str(&self, i: usize) -> Option<String> {
        let t = self.toks.get(i)?;
        match t.k {
            K::Str => Some(self.strs[t.v as usize].clone()),
            K::Tmpl => {
                let parts = &self.tmpls[t.v as usize];
                if parts.iter().all(|p| matches!(p, Part::Lit(_))) {
                    Some(parts.iter().map(|p| if let Part::Lit(s) = p { s.as_str() } else { "" }).collect())
                } else {
                    None
                }
            }
            _ => None,
        }
    }
}

fn ident_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'$' || c >= 0x80 || c == b'\\'
}

const REGEX_AFTER_WORDS: &[&str] = &["return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw", "case", "do", "else", "yield", "await"];

fn push_utf8(out: &mut Vec<u8>, c: char) {
    let mut buf = [0u8; 4];
    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
}

fn hex_val(b: &[u8]) -> Option<u32> {
    let s = std::str::from_utf8(b).ok()?;
    u32::from_str_radix(s, 16).ok()
}

/// Decodes one escape at `b[j] == '\\'`; returns the index after it.
fn read_escape(b: &[u8], j: usize, out: &mut Vec<u8>) -> usize {
    let n = b.len();
    if j + 1 >= n {
        return n;
    }
    let c = b[j + 1];
    match c {
        b'n' => out.push(b'\n'),
        b't' => out.push(b'\t'),
        b'r' => out.push(b'\r'),
        b'b' => out.push(8),
        b'f' => out.push(12),
        b'v' => out.push(11),
        b'0' => out.push(0),
        b'\r' => return if j + 2 < n && b[j + 2] == b'\n' { j + 3 } else { j + 2 },
        b'\n' => return j + 2,
        b'x' if j + 3 < n => {
            if let Some(v) = hex_val(&b[j + 2..j + 4]) {
                push_utf8(out, char::from_u32(v).unwrap_or('\u{fffd}'));
                return j + 4;
            }
            out.push(b'x');
        }
        b'u' => {
            if j + 2 < n && b[j + 2] == b'{' {
                if let Some(end) = b[j + 3..].iter().position(|&x| x == b'}').map(|p| j + 3 + p) {
                    if let Some(v) = hex_val(&b[j + 3..end]) {
                        push_utf8(out, char::from_u32(v).unwrap_or('\u{fffd}'));
                        return end + 1;
                    }
                }
            } else if j + 5 < n {
                if let Some(v) = hex_val(&b[j + 2..j + 6]) {
                    // surrogate pair
                    if (0xD800..0xDC00).contains(&v) && j + 11 < n && b[j + 6] == b'\\' && b[j + 7] == b'u' {
                        if let Some(lo) = hex_val(&b[j + 8..j + 12]) {
                            if (0xDC00..0xE000).contains(&lo) {
                                let cp = 0x10000 + ((v - 0xD800) << 10) + (lo - 0xDC00);
                                push_utf8(out, char::from_u32(cp).unwrap_or('\u{fffd}'));
                                return j + 12;
                            }
                        }
                    }
                    push_utf8(out, char::from_u32(v).unwrap_or('\u{fffd}'));
                    return j + 6;
                }
            }
            out.push(b'u');
        }
        _ => {
            // the escaped character itself (may be multi-byte)
            let len = utf8_len(c);
            out.extend_from_slice(&b[j + 1..(j + 1 + len).min(n)]);
            return j + 1 + len;
        }
    }
    j + 2
}

fn utf8_len(c: u8) -> usize {
    match c {
        0xF0..=0xF7 => 4,
        0xE0..=0xEF => 3,
        0xC0..=0xDF => 2,
        _ => 1,
    }
}

/// A quoted string from `i` (the quote). Stops at an unescaped newline (broken / JSX text).
fn read_str(b: &[u8], i: usize) -> (String, usize) {
    let q = b[i];
    let n = b.len();
    let mut j = i + 1;
    let mut out = Vec::new();
    while j < n {
        let c = b[j];
        if c == q {
            return (String::from_utf8_lossy(&out).into_owned(), j + 1);
        }
        if c == b'\n' {
            return (String::from_utf8_lossy(&out).into_owned(), j);
        }
        if c == b'\\' {
            j = read_escape(b, j, &mut out);
            continue;
        }
        out.push(c);
        j += 1;
    }
    (String::from_utf8_lossy(&out).into_owned(), n)
}

/// Index of the `}` that closes a `${` whose body starts at `j`.
fn skip_balanced(b: &[u8], mut j: usize) -> usize {
    let n = b.len();
    let mut depth = 0usize;
    while j < n {
        match b[j] {
            b'"' | b'\'' => {
                j = read_str(b, j).1;
                continue;
            }
            b'`' => {
                j = skip_tmpl(b, j);
                continue;
            }
            b'/' if j + 1 < n && b[j + 1] == b'/' => {
                while j < n && b[j] != b'\n' {
                    j += 1;
                }
                continue;
            }
            b'/' if j + 1 < n && b[j + 1] == b'*' => {
                j = find(b, j + 2, b"*/").map_or(n, |p| p + 2);
                continue;
            }
            b'{' => depth += 1,
            b'}' => {
                if depth == 0 {
                    return j;
                }
                depth -= 1;
            }
            _ => {}
        }
        j += 1;
    }
    n
}

fn skip_tmpl(b: &[u8], i: usize) -> usize {
    let n = b.len();
    let mut j = i + 1;
    while j < n {
        match b[j] {
            b'`' => return j + 1,
            b'\\' => j += 2,
            b'$' if j + 1 < n && b[j + 1] == b'{' => j = skip_balanced(b, j + 2) + 1,
            _ => j += 1,
        }
    }
    n
}

fn find(b: &[u8], from: usize, pat: &[u8]) -> Option<usize> {
    if from >= b.len() {
        return None;
    }
    b[from..].windows(pat.len()).position(|w| w == pat).map(|p| p + from)
}

fn read_tmpl(src: &str, i: usize) -> (Vec<Part>, usize) {
    let b = src.as_bytes();
    let n = b.len();
    let mut j = i + 1;
    let mut parts = Vec::new();
    let mut lit = Vec::new();
    while j < n {
        match b[j] {
            b'`' => {
                if !lit.is_empty() {
                    parts.push(Part::Lit(String::from_utf8_lossy(&lit).into_owned()));
                }
                return (parts, j + 1);
            }
            b'\\' => j = read_escape(b, j, &mut lit),
            b'$' if j + 1 < n && b[j + 1] == b'{' => {
                if !lit.is_empty() {
                    parts.push(Part::Lit(String::from_utf8_lossy(&std::mem::take(&mut lit)).into_owned()));
                }
                let close = skip_balanced(b, j + 2);
                let expr = src.get(j + 2..close.min(n)).unwrap_or("").trim().to_string();
                parts.push(Part::Expr(expr));
                j = close + 1;
            }
            c => {
                lit.push(c);
                j += 1;
            }
        }
    }
    if !lit.is_empty() {
        parts.push(Part::Lit(String::from_utf8_lossy(&lit).into_owned()));
    }
    (parts, n)
}

fn read_regex(b: &[u8], i: usize) -> Option<usize> {
    let n = b.len();
    let mut j = i + 1;
    let mut class = false;
    while j < n {
        match b[j] {
            b'\n' | b'\r' => return None,
            b'\\' => {
                j += 2;
                continue;
            }
            b'[' => class = true,
            b']' => class = false,
            b'/' if !class => {
                j += 1;
                while j < n && b[j].is_ascii_alphabetic() {
                    j += 1;
                }
                return Some(j);
            }
            _ => {}
        }
        j += 1;
    }
    None
}

fn map_comment(text: &str) -> Option<String> {
    let t = text.trim_start_matches('/').trim_start_matches('*').trim_start();
    let t = t.strip_prefix('#').or_else(|| t.strip_prefix('@'))?.trim_start();
    let v = t.strip_prefix("sourceMappingURL=")?;
    let v = v.split_whitespace().next()?.trim_end_matches("*/");
    (!v.is_empty()).then(|| v.to_string())
}

pub fn lex(src: &str) -> Lexed<'_> {
    let b = src.as_bytes();
    let n = b.len();
    let mut lx = Lexed { src, toks: Vec::with_capacity(n / 5), strs: Vec::new(), tmpls: Vec::new(), map_url: None };
    let mut i = 0;
    const P3: &[&[u8]] = &[b"===", b"!==", b"...", b">>>", b"**="];
    const P2: &[&[u8]] = &[b"=>", b"==", b"!=", b"?.", b"&&", b"||", b"??", b"++", b"--", b"+=", b"-=", b"<=", b">=", b"**", b"*=", b"|=", b"&="];
    while i < n {
        let c = b[i];
        match c {
            b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c => i += 1,
            b'/' if i + 1 < n && b[i + 1] == b'/' => {
                let st = i;
                while i < n && b[i] != b'\n' {
                    i += 1;
                }
                if let Some(u) = map_comment(&src[st..i]) {
                    lx.map_url = Some(u);
                }
            }
            b'/' if i + 1 < n && b[i + 1] == b'*' => {
                let st = i;
                i = find(b, i + 2, b"*/").map_or(n, |p| p + 2);
                if let Some(u) = map_comment(&src[st..i]) {
                    lx.map_url = Some(u);
                }
            }
            b'"' | b'\'' => {
                let (v, e) = read_str(b, i);
                lx.strs.push(v);
                lx.toks.push(Tok { k: K::Str, s: i, e, v: (lx.strs.len() - 1) as u32 });
                i = e;
            }
            b'`' => {
                let (parts, e) = read_tmpl(src, i);
                lx.tmpls.push(parts);
                lx.toks.push(Tok { k: K::Tmpl, s: i, e, v: (lx.tmpls.len() - 1) as u32 });
                i = e;
            }
            b'/' => {
                let regex_ok = match lx.toks.last() {
                    None => true,
                    Some(t) => match t.k {
                        K::Punct => !matches!(&src[t.s..t.e], ")" | "]" | "}"),
                        K::Ident => REGEX_AFTER_WORDS.contains(&&src[t.s..t.e]),
                        _ => false,
                    },
                };
                if regex_ok {
                    if let Some(e) = read_regex(b, i) {
                        lx.toks.push(Tok { k: K::Regex, s: i, e, v: 0 });
                        i = e;
                        continue;
                    }
                }
                lx.toks.push(Tok { k: K::Punct, s: i, e: i + 1, v: 0 });
                i += 1;
            }
            b'0'..=b'9' => {
                let st = i;
                while i < n && (b[i].is_ascii_alphanumeric() || b[i] == b'.' || b[i] == b'_') {
                    i += 1;
                }
                lx.toks.push(Tok { k: K::Num, s: st, e: i, v: 0 });
            }
            b'.' if i + 1 < n && b[i + 1].is_ascii_digit() => {
                let st = i;
                i += 1;
                while i < n && (b[i].is_ascii_alphanumeric() || b[i] == b'.' || b[i] == b'_') {
                    i += 1;
                }
                lx.toks.push(Tok { k: K::Num, s: st, e: i, v: 0 });
            }
            _ if ident_byte(c) => {
                let st = i;
                while i < n && ident_byte(b[i]) {
                    i += 1;
                }
                // keep char boundaries (a stray continuation byte run is still one token)
                while i < n && !src.is_char_boundary(i) {
                    i += 1;
                }
                lx.toks.push(Tok { k: K::Ident, s: st, e: i, v: 0 });
            }
            _ => {
                let len = if P3.iter().any(|p| b[i..].starts_with(p)) {
                    3
                } else if P2.iter().any(|p| b[i..].starts_with(p)) {
                    // `a?.5:1` is a ternary, not optional chaining
                    if b[i] == b'?' && b[i + 1] == b'.' && i + 2 < n && b[i + 2].is_ascii_digit() {
                        1
                    } else {
                        2
                    }
                } else {
                    utf8_len(c).max(1)
                };
                let e = (i + len).min(n);
                lx.toks.push(Tok { k: K::Punct, s: i, e, v: 0 });
                i = e;
            }
        }
    }
    lx
}

// ---- results ---------------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct Call {
    /// "" when the code doesn't say (a bare string or an unknown wrapper)
    pub method: String,
    /// templated: `/api/users/{id}/orders?x=1`, absolute `https://…`, never with the base var
    pub url: String,
    /// an unresolved leading variable (`${API_URL}/users` → "API_URL")
    pub base: String,
    pub query: Vec<String>,
    /// literal query values written in the code (`?limit=50`)
    pub qvals: Vec<(String, String)>,
    pub body: Vec<String>,
    /// "json" | "form" | "multipart" | "raw" | ""
    pub body_kind: String,
    pub headers: Vec<String>,
    /// fetch, axios, xhr, $.ajax, http.get, config, string, websocket, …
    pub via: String,
    pub pos: usize,
    pub end: usize,
}

#[derive(Clone, Debug, Default)]
pub struct Route {
    pub path: String,
    pub guards: Vec<String>,
    pub meta: String,
    pub component: String,
    pub via: String,
    pub pos: usize,
    pub end: usize,
}

#[derive(Clone, Debug, Default)]
pub struct Gql {
    /// query | mutation | subscription
    pub kind: String,
    pub name: String,
    pub vars: Vec<(String, String)>,
    pub fields: Vec<String>,
    /// the operation's own text ("" when only an AST / persisted id is in the bundle)
    pub text: String,
    pub spreads: Vec<String>,
    /// persisted-query id / hash when present
    pub hash: String,
    pub pos: usize,
    pub end: usize,
}

#[derive(Clone, Debug, Default)]
pub struct Flag {
    pub name: String,
    /// "true" | "false" | value text | "" (unknown)
    pub default: String,
    pub provider: String,
    pub pos: usize,
    pub end: usize,
}

#[derive(Clone, Debug, Default)]
pub struct Analysis {
    pub calls: Vec<Call>,
    pub routes: Vec<Route>,
    pub gql: Vec<Gql>,
    /// fragment name → text
    pub fragments: Vec<(String, String)>,
    pub flags: Vec<Flag>,
    /// referenced JS files (as written: "./Admin-3fa1.js", "static/js/12.ab.chunk.js", "/x.js", absolute)
    pub chunks: Vec<String>,
    pub map_url: Option<String>,
    /// webpack `__webpack_require__.p`
    pub public_path: Option<String>,
    /// URLs that look like GraphQL endpoints
    pub gql_endpoints: Vec<String>,
    /// URL-ish constants: name → value
    pub base_urls: Vec<(String, String)>,
}

// ---- URL helpers -----------------------------------------------------------------------------

const STATIC_EXT: &[&str] = &[
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".css", ".scss", ".less", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".bmp", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp4",
    ".webm", ".mp3", ".wav", ".avif", ".vue", ".html", ".htm", ".md", ".txt",
];

pub fn is_static(path: &str) -> bool {
    let p = path.split(['?', '#']).next().unwrap_or(path).to_ascii_lowercase();
    STATIC_EXT.iter().any(|ext| p.ends_with(ext))
}

const HTTP_VERBS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

fn verb(s: &str) -> Option<String> {
    let u = s.trim().to_ascii_uppercase();
    HTTP_VERBS.contains(&u.as_str()).then_some(u)
}

/// Is this (templated) string a plausible endpoint? `relative_ok`: call sites may use "api/x".
fn url_ok(u: &str, relative_ok: bool) -> bool {
    let n = u.len();
    if !(2..=400).contains(&n) || u.chars().any(|c| c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\'' | '\\' | '`' | '*' | '|' | '^')) {
        return false;
    }
    if !u.chars().any(|c| c.is_ascii_alphabetic()) {
        return false;
    }
    let path_part = if let Some(rest) = u.strip_prefix("https://").or_else(|| u.strip_prefix("http://")).or_else(|| u.strip_prefix("wss://")).or_else(|| u.strip_prefix("ws://")).or_else(|| u.strip_prefix("//")) {
        let host = rest.split(['/', '?', '#']).next().unwrap_or("");
        if host.is_empty() || !(host.contains('.') || host.contains(':') || host.starts_with("localhost") || host.starts_with('{')) {
            return false;
        }
        rest.get(host.len()..).unwrap_or("").to_string()
    } else if let Some(rest) = u.strip_prefix('/') {
        let c = rest.chars().next().unwrap_or(' ');
        if !(c.is_ascii_alphanumeric() || c == '_' || c == '{' || c == ':' || c == '@' || c == '~' || c == '.' || c == '-' || c == '$') {
            return false;
        }
        // "/{a}{b}" — nothing but placeholders
        let lits: String = strip_placeholders(rest);
        if !lits.chars().any(|c| c.is_ascii_alphabetic()) {
            return false;
        }
        u.to_string()
    } else {
        if !relative_ok {
            return false;
        }
        let c = u.chars().next().unwrap_or(' ');
        if !(c.is_ascii_alphanumeric() || c == '{') || u.contains("://") || u.starts_with('{') && !u.contains('/') {
            return false;
        }
        // "a.b.c" (i18n keys), "text/plain" (MIME types)
        if !u.contains('/') && u.contains('.') {
            return false;
        }
        if MIME_PREFIX.iter().any(|m| u.starts_with(m)) {
            return false;
        }
        u.to_string()
    };
    !is_static(&path_part)
}

const MIME_PREFIX: &[&str] = &["application/", "text/", "image/", "audio/", "video/", "multipart/", "font/"];

fn strip_placeholders(s: &str) -> String {
    let mut out = String::new();
    let mut depth = 0;
    for c in s.chars() {
        match c {
            '{' => depth += 1,
            '}' => depth = (depth as i32 - 1).max(0) as usize,
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

fn sanitize_name(expr: &str) -> String {
    // `user.id` → id, `encodeURIComponent(e.slug)` → slug, `t` → t, `a[0]` → a
    let mut best = "";
    for w in expr.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$')) {
        if !w.is_empty() && !w.chars().next().unwrap().is_ascii_digit() && !matches!(w, "encodeURIComponent" | "encodeURI" | "String" | "escape" | "toString" | "trim" | "join" | "Number") {
            best = w;
        }
    }
    let s: String = best.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(30).collect();
    if s.is_empty() {
        "x".into()
    } else {
        s
    }
}

/// Splits a query string off a templated URL: returns (url without `?…`, query names).
fn split_query(u: &str) -> (String, Vec<String>, Vec<(String, String)>) {
    match u.split_once('?') {
        Some((p, q)) => {
            let mut names = Vec::new();
            let mut vals = Vec::new();
            for kv in q.split('&') {
                let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
                if k.is_empty() || k.starts_with('{') || k.len() > 60 {
                    continue;
                }
                names.push(k.to_string());
                if !v.is_empty() && !v.contains('{') && v.len() <= 100 {
                    vals.push((k.to_string(), v.to_string()));
                }
            }
            (p.to_string(), names, vals)
        }
        None => (u.to_string(), Vec::new(), Vec::new()),
    }
}

// ---- expression evaluation -------------------------------------------------------------------

/// URL-ish constants of one file: `const API = "/api/v2"`, `{apiUrl: "https://…"}`.
fn constants(lx: &Lexed) -> HashMap<String, Option<String>> {
    let mut m: HashMap<String, Option<String>> = HashMap::new();
    let t = &lx.toks;
    for i in 0..t.len().saturating_sub(2) {
        let name = match t[i].k {
            K::Ident => lx.text(i).to_string(),
            K::Str => lx.strs[t[i].v as usize].clone(),
            _ => continue,
        };
        if !(lx.is_p(i + 1, "=") || lx.is_p(i + 1, ":")) {
            continue;
        }
        let Some(v) = lx.const_str(i + 2) else { continue };
        // only the whole value: `A = "x" + y` is not a constant
        if lx.is_p(i + 3, "+") {
            continue;
        }
        let looks = v.starts_with('/') || v.starts_with("http://") || v.starts_with("https://") || v.starts_with("wss://") || v.starts_with("ws://") || v.contains("/api");
        if !looks || v.len() > 300 || v.contains(char::is_whitespace) || name.len() > 60 {
            continue;
        }
        match m.get(&name) {
            Some(Some(old)) if old != &v => {
                m.insert(name, None);
            }
            Some(None) => {}
            _ => {
                m.insert(name, Some(v));
            }
        }
    }
    m
}

/// Range end of the expression starting at `i`: the next top-level `,` `;` `)` `]` `}` (exclusive).
fn expr_end(lx: &Lexed, i: usize, limit: usize) -> usize {
    let mut depth = 0i32;
    let mut j = i;
    while j < limit {
        if lx.toks[j].k == K::Punct {
            match lx.text(j) {
                "(" | "[" | "{" => depth += 1,
                ")" | "]" | "}" => {
                    if depth == 0 {
                        return j;
                    }
                    depth -= 1;
                }
                "," | ";" if depth == 0 => return j,
                _ => {}
            }
        }
        j += 1;
    }
    limit
}

/// Index of the bracket matching the opener at `i` (exclusive end → returns index of closer).
fn matching(lx: &Lexed, i: usize) -> usize {
    let mut depth = 0i32;
    let mut j = i;
    let n = lx.toks.len();
    while j < n {
        if lx.toks[j].k == K::Punct {
            match lx.text(j) {
                "(" | "[" | "{" => depth += 1,
                ")" | "]" | "}" => {
                    depth -= 1;
                    if depth == 0 {
                        return j;
                    }
                }
                _ => {}
            }
        }
        j += 1;
    }
    n
}

/// Arguments of a call whose `(` is at `open`: token ranges.
fn args_of(lx: &Lexed, open: usize) -> (Vec<(usize, usize)>, usize) {
    let close = matching(lx, open);
    let mut args = Vec::new();
    let mut j = open + 1;
    while j < close {
        let e = expr_end(lx, j, close);
        if e > j {
            args.push((j, e));
        }
        j = e + 1;
        if args.len() > 8 {
            break;
        }
    }
    (args, close)
}

fn resolve_name(consts: &HashMap<String, Option<String>>, chain: &str) -> Option<String> {
    if let Some(Some(v)) = consts.get(chain) {
        return Some(v.clone());
    }
    let last = chain.rsplit(['.', '?']).next().unwrap_or(chain);
    consts.get(last).cloned().flatten()
}

/// Evaluates a string expression (`"a" + b + "/c"`, a template, a constant) into parts.
fn eval(lx: &Lexed, i: usize, e: usize, consts: &HashMap<String, Option<String>>) -> Option<Vec<Part>> {
    if i >= e {
        return None;
    }
    // split at top-level '+'
    let mut operands = Vec::new();
    let mut depth = 0i32;
    let mut st = i;
    for j in i..e {
        if lx.toks[j].k == K::Punct {
            match lx.text(j) {
                "(" | "[" | "{" => depth += 1,
                ")" | "]" | "}" => depth -= 1,
                "+" if depth == 0 => {
                    operands.push((st, j));
                    st = j + 1;
                }
                // ternaries, logical ors … are not string building we can follow
                "?" | "||" | "&&" | "??" | "=>" if depth == 0 => return None,
                _ => {}
            }
        }
    }
    operands.push((st, e));
    let mut parts = Vec::new();
    for (a, b) in operands {
        if a >= b {
            return None;
        }
        let t = lx.toks[a];
        if b == a + 1 && t.k == K::Str {
            parts.push(Part::Lit(lx.strs[t.v as usize].clone()));
        } else if b == a + 1 && t.k == K::Tmpl {
            for p in &lx.tmpls[t.v as usize] {
                match p {
                    Part::Lit(s) => parts.push(Part::Lit(s.clone())),
                    Part::Expr(x) => match resolve_name(consts, x.trim()) {
                        Some(v) if is_chain(x) => parts.push(Part::Lit(v)),
                        _ => parts.push(Part::Expr(sanitize_name(x))),
                    },
                }
            }
        } else if t.k == K::Ident && lx.toks[a..b].iter().all(|x| x.k == K::Ident || (x.k == K::Punct && matches!(&lx.src[x.s..x.e], "." | "?."))) {
            let chain: String = lx.src[t.s..lx.toks[b - 1].e].to_string();
            match resolve_name(consts, &chain) {
                Some(v) => parts.push(Part::Lit(v)),
                None => parts.push(Part::Expr(sanitize_name(&chain))),
            }
        } else if lx.is_p(a, "(") && matching(lx, a) == b - 1 {
            parts.extend(eval(lx, a + 1, b - 1, consts)?);
        } else if t.k == K::Num {
            parts.push(Part::Lit(lx.text(a).to_string()));
        } else {
            // a call or anything else: a placeholder named after its last identifier
            let txt = &lx.src[t.s..lx.toks[b - 1].e];
            parts.push(Part::Expr(sanitize_name(txt)));
        }
    }
    parts.iter().any(|p| matches!(p, Part::Lit(s) if !s.is_empty())).then_some(parts)
}

fn is_chain(x: &str) -> bool {
    !x.is_empty() && x.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$' || c == '.' || c == '?')
}

/// Parts → (templated url, unresolved base var). None when it isn't a URL.
fn parts_url(parts: &[Part], relative_ok: bool) -> Option<(String, String)> {
    // `"/api/v2" + rest` — the variable is the rest of the path, not a parameter
    if parts.len() >= 2 {
        if let (Some(Part::Expr(_)), Some(Part::Lit(l))) = (parts.last(), parts.get(parts.len() - 2)) {
            if l.ends_with(|c: char| c.is_ascii_alphanumeric()) {
                return None;
            }
        }
    }
    let mut base = String::new();
    let mut s = String::new();
    for (k, p) in parts.iter().enumerate() {
        match p {
            Part::Lit(l) => s.push_str(l),
            Part::Expr(x) => {
                if k == 0 {
                    // `${API}/users`, `${base}users`
                    let next_lit = parts.get(1).and_then(|p| if let Part::Lit(l) = p { Some(l.as_str()) } else { None }).unwrap_or("");
                    if next_lit.starts_with('/') || next_lit.starts_with('?') || (!next_lit.is_empty() && next_lit.chars().next().unwrap().is_ascii_alphabetic() && next_lit.contains('/')) {
                        base = x.clone();
                        continue;
                    }
                }
                s.push('{');
                s.push_str(x);
                s.push('}');
            }
        }
    }
    let mut s = s.trim().to_string();
    if !base.is_empty() && !s.starts_with('/') {
        s.insert(0, '/');
    }
    if s.starts_with("{") && !base.is_empty() {
        return None;
    }
    if !url_ok(&s, relative_ok || !base.is_empty()) {
        return None;
    }
    if !(s.starts_with('/') || s.contains("://") || s.starts_with("//")) {
        s.insert(0, '/');
    }
    Some((s, base))
}

/// Top-level keys of the object literal at `open` (`{`): (key, value range).
fn object_keys(lx: &Lexed, open: usize) -> Vec<(String, (usize, usize))> {
    let close = matching(lx, open);
    let mut out = Vec::new();
    let mut j = open + 1;
    while j < close {
        let e = expr_end(lx, j, close);
        // key: value | key | "key": value | ...spread | [computed]: value | method() {}
        let key = match lx.toks[j].k {
            K::Ident => Some(lx.text(j).to_string()),
            K::Str => Some(lx.strs[lx.toks[j].v as usize].clone()),
            K::Num => Some(lx.text(j).to_string()),
            _ => None,
        };
        if let Some(k) = key {
            if lx.is_p(j + 1, ":") {
                out.push((k, (j + 2, e)));
            } else if j + 1 == e {
                out.push((k, (j, e))); // shorthand
            }
        }
        j = e + 1;
        if out.len() > 400 {
            break;
        }
    }
    out
}

fn key_val<'a>(keys: &'a [(String, (usize, usize))], names: &[&str]) -> Option<&'a (usize, usize)> {
    keys.iter().find(|(k, _)| names.iter().any(|n| k.eq_ignore_ascii_case(n))).map(|(_, r)| r)
}

/// The body description of an expression: object literal / JSON.stringify(obj) / FormData / URLSearchParams.
fn body_shape(lx: &Lexed, (a, b): (usize, usize)) -> (Vec<String>, String) {
    if a >= b {
        return (Vec::new(), String::new());
    }
    if lx.is_p(a, "{") {
        return (object_keys(lx, a).into_iter().map(|(k, _)| k).take(60).collect(), "json".into());
    }
    let txt = &lx.src[lx.toks[a].s..lx.toks[b - 1].e];
    if txt.starts_with("JSON.stringify(") {
        if lx.is_p(a + 4, "{") {
            return (object_keys(lx, a + 4).into_iter().map(|(k, _)| k).take(60).collect(), "json".into());
        }
        return (Vec::new(), "json".into());
    }
    if txt.starts_with("new URLSearchParams(") {
        if lx.is_p(a + 3, "{") {
            return (object_keys(lx, a + 3).into_iter().map(|(k, _)| k).take(60).collect(), "form".into());
        }
        return (Vec::new(), "form".into());
    }
    if txt.contains("FormData") {
        return (Vec::new(), "multipart".into());
    }
    (Vec::new(), "raw".into())
}

fn obj_key_names(lx: &Lexed, r: Option<&(usize, usize)>) -> Vec<String> {
    match r {
        Some(&(a, _)) if lx.is_p(a, "{") => object_keys(lx, a).into_iter().map(|(k, _)| k).take(40).collect(),
        _ => Vec::new(),
    }
}

/// Applies `{method, body|data|json, params, headers}` of an options object.
fn apply_options(lx: &Lexed, opts: (usize, usize), c: &mut Call) {
    if !lx.is_p(opts.0, "{") {
        return;
    }
    let keys = object_keys(lx, opts.0);
    if let Some(&(a, _)) = key_val(&keys, &["method", "type", "verb", "httpMethod"]) {
        if let Some(v) = lx.str_val(a).and_then(verb) {
            c.method = v;
        }
    }
    if let Some(&r) = key_val(&keys, &["body", "data", "json", "payload", "form", "formData"]) {
        let (k, kind) = body_shape(lx, r);
        c.body = k;
        c.body_kind = kind;
    }
    c.query.extend(obj_key_names(lx, key_val(&keys, &["params", "query", "searchParams", "qs"])));
    c.headers.extend(obj_key_names(lx, key_val(&keys, &["headers"])));
}

// ---- extraction ------------------------------------------------------------------------------

const CALL_VERBS: &[(&str, &str)] = &[
    ("get", "GET"),
    ("post", "POST"),
    ("put", "PUT"),
    ("patch", "PATCH"),
    ("delete", "DELETE"),
    ("del", "DELETE"),
    ("remove", "DELETE"),
    ("head", "HEAD"),
    ("options", "OPTIONS"),
    ("getJSON", "GET"),
    ("getJson", "GET"),
    ("postJSON", "POST"),
    ("postJson", "POST"),
    ("sendBeacon", "POST"),
];

const FLAG_FNS: &[(&str, &str)] = &[
    ("variation", "LaunchDarkly"),
    ("boolVariation", "LaunchDarkly"),
    ("stringVariation", "LaunchDarkly"),
    ("useLDFlag", "LaunchDarkly"),
    ("checkGate", "Statsig"),
    ("useGate", "Statsig"),
    ("getExperiment", "Statsig"),
    ("useExperiment", "Statsig"),
    ("getDynamicConfig", "Statsig"),
    ("isOn", "GrowthBook"),
    ("isOff", "GrowthBook"),
    ("getFeatureValue", "GrowthBook"),
    ("useFeatureIsOn", "GrowthBook"),
    ("useFeatureValue", "GrowthBook"),
    ("evalFeature", "GrowthBook"),
    ("getTreatment", "Split"),
    ("useTreatment", "Split"),
    ("isFeatureEnabled", ""),
    ("isFeatureOn", ""),
    ("isFeatureActive", ""),
    ("featureEnabled", ""),
    ("isFlagEnabled", ""),
    ("flagEnabled", ""),
    ("hasFeature", ""),
    ("hasFeatureFlag", ""),
    ("useFeature", ""),
    ("useFeatureFlag", ""),
    ("useFlag", ""),
    ("getFlag", ""),
    ("getFeatureFlag", ""),
    ("featureFlag", ""),
    ("isEnabled", "Unleash"),
    ("getVariant", "Unleash"),
];

fn http_obj(chain: &[&str]) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"(?i)http|api|axios|client|request|fetch|service|instance|rest|^\$$|^jquery$|ky|got|superagent|agent").unwrap());
    chain.iter().any(|c| re.is_match(c))
}

fn flag_name_ok(s: &str) -> bool {
    (2..=80).contains(&s.len()) && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '/')) && s.chars().any(|c| c.is_ascii_alphabetic())
}

fn flag_key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(?:REACT_APP_|VITE_|NEXT_PUBLIC_|VUE_APP_|NG_APP_|PUBLIC_)?(?:FEATURE|FEATURES|FF|ENABLE|ENABLED|FLAG|TOGGLE)_[A-Z0-9_]{2,}$").unwrap())
}

fn flag_obj_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)feature|flags?$|flags?[A-Z_]|toggles?|experiments?|switches").unwrap())
}

/// `true` / `false` / `!0` / `!1` at [a, b)
fn bool_at(lx: &Lexed, a: usize, b: usize) -> Option<&'static str> {
    if b == a + 1 && lx.is_id(a) {
        return match lx.text(a) {
            "true" => Some("true"),
            "false" => Some("false"),
            _ => None,
        };
    }
    if b == a + 2 && lx.is_p(a, "!") && lx.toks[a + 1].k == K::Num {
        return match lx.text(a + 1) {
            "0" => Some("true"),
            "1" => Some("false"),
            _ => None,
        };
    }
    None
}

const ROUTE_KEYS: &[&str] = &["component", "element", "loadComponent", "loadChildren", "children", "redirectTo", "render", "Component", "lazy", "canActivate", "canLoad", "canMatch", "beforeEnter", "pathMatch", "errorElement", "redirect", "components"];

pub fn analyze(src: &str) -> Analysis {
    let lx = lex(src);
    let consts = constants(&lx);
    let mut out = Analysis { map_url: lx.map_url.clone(), ..Default::default() };
    for (k, v) in &consts {
        if let Some(v) = v {
            if v.starts_with("http") || v.starts_with("ws") || (v.starts_with('/') && v.len() > 1) {
                out.base_urls.push((k.clone(), v.clone()));
            }
        }
    }
    out.base_urls.sort();
    out.base_urls.truncate(200);
    let instances = client_instances(&lx, &consts);
    let t = &lx.toks;
    let n = t.len();
    let mut consumed: HashSet<usize> = HashSet::new();
    let mut seen_calls: HashSet<(String, String)> = HashSet::new();
    let mut push_call = |out: &mut Analysis, mut c: Call, consumed: &mut HashSet<usize>, range: (usize, usize)| {
        for k in range.0..range.1 {
            consumed.insert(k);
        }
        let (u, q, qv) = split_query(&c.url);
        c.url = u;
        for x in q {
            if !c.query.contains(&x) {
                c.query.insert(0, x);
            }
        }
        for (k, v) in qv {
            if !c.qvals.iter().any(|(o, _)| *o == k) {
                c.qvals.push((k, v));
            }
        }
        c.query.dedup();
        c.headers.retain(|h| !h.is_empty() && h.len() < 80);
        if seen_calls.insert((c.method.clone(), c.url.clone())) {
            out.calls.push(c);
        } else if let Some(prev) = out.calls.iter_mut().find(|p| p.method == c.method && p.url == c.url) {
            for q in c.query {
                if !prev.query.contains(&q) {
                    prev.query.push(q);
                }
            }
            for (k, v) in c.qvals {
                if !prev.qvals.iter().any(|(o, _)| *o == k) {
                    prev.qvals.push((k, v));
                }
            }
            for b in c.body {
                if !prev.body.contains(&b) {
                    prev.body.push(b);
                }
            }
        }
    };

    // -- calls + flag calls
    let mut i = 0;
    while i < n {
        // callee chain ending at i, followed by `(` (optionally `?.(` or TS generics `<T>(`)
        let mut open = None;
        let mut chain: Vec<&str> = Vec::new();
        if lx.is_id(i) {
            let mut j = i + 1;
            if lx.is_p(j, "?.") && lx.is_p(j + 1, "(") {
                j += 1;
            } else if lx.is_p(j, "<") {
                // generics: <T>, <T[]>, <{a: b}>
                let mut k = j + 1;
                let mut depth = 1;
                while k < n && k < j + 30 {
                    if lx.is_p(k, "<") {
                        depth += 1;
                    } else if lx.is_p(k, ">") {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    } else if lx.is_p(k, ";") || lx.is_p(k, "(") || lx.is_p(k, ")") {
                        break;
                    }
                    k += 1;
                }
                if depth == 0 && lx.is_p(k + 1, "(") {
                    j = k + 1;
                }
            }
            if lx.is_p(j, "(") {
                open = Some(j);
                chain.push(lx.text(i));
                let mut k = i;
                while k >= 2 && (lx.is_p(k - 1, ".") || lx.is_p(k - 1, "?.")) && lx.is_id(k - 2) {
                    chain.insert(0, lx.text(k - 2));
                    k -= 2;
                }
                // `new X(`
                if k >= 1 && lx.id_is(k - 1, "new") {
                    chain.insert(0, "new");
                }
            }
        } else if lx.is_p(i, ")") && lx.is_p(i + 1, "(") {
            // (0, a.get)(…)  — imported functions in minified bundles
            let mut k = i;
            let mut ch = Vec::new();
            while k >= 1 && lx.is_id(k - 1) {
                ch.insert(0, lx.text(k - 1));
                if k >= 2 && lx.is_p(k - 2, ".") {
                    k -= 2;
                } else {
                    k -= 1;
                    break;
                }
            }
            if !ch.is_empty() && k >= 3 && lx.is_p(k - 1, ",") && lx.toks[k - 2].k == K::Num && lx.is_p(k - 3, "(") {
                chain = ch;
                open = Some(i + 1);
            }
        }
        let Some(open) = open else {
            i += 1;
            continue;
        };
        let name = *chain.last().unwrap_or(&"");
        let is_new = chain.first() == Some(&"new");
        let (args, close) = args_of(&lx, open);
        let arg_url = |k: usize, relative_ok: bool| -> Option<(String, String, (usize, usize))> {
            let &(a, b) = args.get(k)?;
            let parts = eval(&lx, a, b, &consts)?;
            let (u, base) = parts_url(&parts, relative_ok)?;
            Some((u, base, (a, b)))
        };
        let pos = t[i].s;
        let end = t[close.min(n - 1)].e;
        let via = chain.iter().filter(|c| **c != "new").cloned().collect::<Vec<_>>().join(".");
        let mut handled = false;
        if name == "fetch" || (is_new && name == "Request") {
            if let Some((u, base, r)) = arg_url(0, true) {
                let mut c = Call { method: "GET".into(), url: u, base, via: if name == "fetch" { "fetch".into() } else { "Request".into() }, pos, end, ..Default::default() };
                if let Some(&o) = args.get(1) {
                    apply_options(&lx, o, &mut c);
                }
                push_call(&mut out, c, &mut consumed, r);
                handled = true;
            }
        } else if is_new && (name == "WebSocket" || name == "EventSource") {
            if let Some((u, base, r)) = arg_url(0, true) {
                push_call(&mut out, Call { method: "GET".into(), url: u, base, via: if name == "WebSocket" { "websocket".into() } else { "sse".into() }, pos, end, ..Default::default() }, &mut consumed, r);
                handled = true;
            }
        } else if name == "open" && args.len() >= 2 && lx.str_val(args[0].0).and_then(verb).is_some() && args[0].1 == args[0].0 + 1 {
            if let Some((u, base, r)) = arg_url(1, true) {
                let m = lx.str_val(args[0].0).and_then(verb).unwrap_or_default();
                push_call(&mut out, Call { method: m, url: u, base, via: "xhr".into(), pos, end, ..Default::default() }, &mut consumed, r);
                handled = true;
            }
        } else if let Some(&(_, m)) = CALL_VERBS.iter().find(|(v, _)| *v == name) {
            let objs = &chain[..chain.len() - 1];
            let lenient = http_obj(objs);
            let jquery = matches!(chain.first(), Some(&"$") | Some(&"jQuery"));
            let strong = |u: &str, base: &str| u.starts_with('/') && (u.len() > 2) || u.contains("://") || !base.is_empty();
            if let Some((u, base, r)) = arg_url(0, lenient) {
                // `map.get("/x")` is rare; `params.get("q")` never passes url_ok
                let inst = objs.iter().rev().find_map(|o| instances.get(*o));
                if lenient || inst.is_some() || strong(&u, &base) && (u.get(1..).unwrap_or("").contains(|c: char| c == '/' || c == '{') || looks_api(&u)) || u.contains("://") {
                    let (u, base) = apply_instance(inst, u, base);
                    let mut c = Call { method: m.into(), url: u, base, via: via.clone(), pos, end, ..Default::default() };
                    match m {
                        "POST" | "PUT" | "PATCH" => {
                            if let Some(&b) = args.get(1) {
                                let (k, kind) = body_shape(&lx, b);
                                c.body = k;
                                c.body_kind = kind;
                            }
                            if let Some(&o) = args.get(2) {
                                apply_options(&lx, o, &mut c);
                                c.method = m.into();
                            }
                        }
                        _ => {
                            if let Some(&o) = args.get(1) {
                                apply_options(&lx, o, &mut c);
                                c.method = m.into();
                            }
                        }
                    }
                    if jquery && c.body_kind == "json" {
                        c.body_kind = "form".into();
                    }
                    push_call(&mut out, c, &mut consumed, r);
                    handled = true;
                }
            }
        } else if let Some(&(_, prov)) = FLAG_FNS.iter().find(|(f, _)| *f == name) {
            // isEnabled('x') — skip `x.isEnabled()` without a string argument
            if let Some(&(a, b)) = args.first() {
                if b == a + 1 {
                    if let Some(v) = lx.str_val(a) {
                        if flag_name_ok(v) {
                            let default = args.get(1).and_then(|&(a, b)| bool_at(&lx, a, b)).unwrap_or("").to_string();
                            out.flags.push(Flag { name: v.to_string(), default, provider: prov.to_string(), pos, end });
                            handled = true;
                        }
                    }
                }
            }
        }
        // options-object form: axios({url, method}), $.ajax({url, type}), request({…})
        if !handled {
            for (k, &(a, _)) in args.iter().enumerate().take(2) {
                if !lx.is_p(a, "{") {
                    continue;
                }
                let keys = object_keys(&lx, a);
                let Some(&(ua, ub)) = key_val(&keys, &["url", "uri", "endpoint"]) else { continue };
                let Some(parts) = eval(&lx, ua, ub, &consts) else { continue };
                let Some((u, base)) = parts_url(&parts, true) else { continue };
                let mut c = Call { method: String::new(), url: u, base, via: if via.is_empty() { "options".into() } else { via.clone() }, pos, end, ..Default::default() };
                // $.ajax("/x", {type}) handled by the url-in-arg-0 branch below
                apply_options(&lx, (a, 0), &mut c);
                if c.method.is_empty() && matches!(name, "ajax" | "axios" | "request") {
                    c.method = "GET".into();
                }
                if name == "ajax" && c.body_kind == "json" {
                    c.body_kind = "form".into();
                }
                let _ = k;
                push_call(&mut out, c, &mut consumed, (ua, ub));
                handled = true;
                break;
            }
        }
        // custom wrappers: api("DELETE", `/users/${id}`), request("/x", "POST", body)
        if !handled && !chain.is_empty() && args.len() >= 2 && name != "open" {
            let m = args.iter().take(3).find_map(|&(a, b)| if b == a + 1 { lx.str_val(a).and_then(verb) } else { None });
            if let Some(m) = m {
                for k in 0..args.len().min(3) {
                    if let Some((u, base, r)) = arg_url(k, false) {
                        if u.starts_with('/') || u.contains("://") {
                            push_call(&mut out, Call { method: m.clone(), url: u, base, via: via.clone(), pos, end, ..Default::default() }, &mut consumed, r);
                            break;
                        }
                    }
                }
            }
        }
        i += 1;
    }

    // -- object literals: routes, endpoint definitions, Relay / Apollo GraphQL, flag objects
    // stack of open `{` with: token index, path value (for nested routes)
    let next_manifest = src.contains("__BUILD_MANIFEST");
    let mut stack: Vec<(usize, Option<String>)> = Vec::new();
    for j in 0..n {
        if t[j].k != K::Punct {
            continue;
        }
        match lx.text(j) {
            "{" => {
                // remember its path value early so children can be joined to it
                let keys = if is_object_start(&lx, j) { object_keys(&lx, j) } else { Vec::new() };
                let path = key_val(&keys, &["path"]).and_then(|&(a, b)| if b == a + 1 { lx.const_str(a) } else { None });
                let route_like = keys.iter().any(|(k, _)| ROUTE_KEYS.contains(&k.as_str()));
                stack.push((j, if route_like { path } else { None }));
                if keys.is_empty() {
                    continue;
                }
                object_rules(&lx, j, &keys, &stack, &consts, next_manifest, &mut out, &mut consumed, &mut push_call);
            }
            "}" => {
                stack.pop();
            }
            _ => {}
        }
    }

    // -- strings: GraphQL documents, chunk refs, endpoints not part of a call
    for j in 0..n {
        let tk = t[j];
        if tk.k != K::Str && tk.k != K::Tmpl {
            continue;
        }
        let tagged_gql = j >= 1 && lx.is_id(j - 1) && matches!(lx.text(j - 1), "gql" | "graphql" | "Gql" | "GQL") && tk.k == K::Tmpl;
        let text: String = match tk.k {
            K::Str => lx.strs[tk.v as usize].clone(),
            _ => lx.tmpls[tk.v as usize].iter().map(|p| if let Part::Lit(s) = p { s.as_str() } else { "" }).collect(),
        };
        if looks_graphql(&text) || tagged_gql && text.trim_start().starts_with('{') {
            let (ops, frags) = parse_graphql(&text);
            for mut g in ops {
                g.pos = tk.s;
                g.end = tk.e;
                out.gql.push(g);
            }
            out.fragments.extend(frags);
            continue;
        }
        if tk.k == K::Str && is_chunk_ref(&text) {
            out.chunks.push(text.clone());
            continue;
        }
        if consumed.contains(&j) || is_base_const(&lx, j) {
            continue;
        }
        if text.to_ascii_lowercase().contains("graphql") && url_ok(&text, false) {
            out.gql_endpoints.push(text.clone());
        }
        // a concatenation that starts here: "/api/users/" + id
        let (a, b) = if lx.is_p(j + 1, "+") { (j, expr_end(&lx, j, n)) } else { (j, j + 1) };
        let parts = match eval(&lx, a, b, &consts) {
            Some(p) => p,
            None => continue,
        };
        let Some((u, base)) = parts_url(&parts, false) else { continue };
        for k in a..b {
            consumed.insert(k);
        }
        if u == "/" {
            continue;
        }
        push_call(&mut out, Call { method: String::new(), url: u, base, via: "string".into(), pos: tk.s, end: t[b.saturating_sub(1).max(a)].e, ..Default::default() }, &mut consumed, (a, b));
    }

    // webpack runtime: publicPath + chunk filename maps
    static PP: OnceLock<Regex> = OnceLock::new();
    let pp = PP.get_or_init(|| Regex::new(r#"\b[A-Za-z_$][\w$]*\.p\s*=\s*"([^"]*)""#).unwrap());
    out.public_path = pp.captures(src).map(|c| c[1].to_string());
    out.chunks.extend(webpack_chunks(src));
    out.chunks.sort();
    out.chunks.dedup();
    out.chunks.truncate(3000);
    // bare strings that are SPA navigations, XML namespaces / doc links, or prefixes
    let route_segs: Vec<Vec<String>> = out.routes.iter().map(|r| r.path.split('/').filter(|s| !s.is_empty()).map(String::from).collect()).collect();
    out.calls.retain(|c| {
        if c.via != "string" {
            return true;
        }
        if c.url.len() > 1 && c.url.ends_with('/') || is_doc_url(&c.url) {
            return false;
        }
        !route_segs.iter().any(|r| route_matches(r, &c.url))
    });
    for c in &out.calls {
        if c.url.to_ascii_lowercase().contains("graphql") {
            out.gql_endpoints.push(c.url.clone());
        }
    }
    out.gql_endpoints.sort();
    out.gql_endpoints.dedup();
    // de-dup routes and flags (same name / path appear many times in bundles)
    let mut seen = HashSet::new();
    out.routes.retain(|r| seen.insert(r.path.clone()));
    let mut seen = HashSet::new();
    out.flags.retain(|f| seen.insert(f.name.clone()));
    let mut seen = HashSet::new();
    out.gql.retain(|g| seen.insert((g.kind.clone(), g.name.clone(), g.text.is_empty())));
    // an AST-only op when the text is also there: keep the text one
    let with_text: HashSet<String> = out.gql.iter().filter(|g| !g.text.is_empty()).map(|g| g.name.clone()).collect();
    out.gql.retain(|g| !g.text.is_empty() || !with_text.contains(&g.name) || g.name == "(anonymous)");
    let mut seen = HashSet::new();
    out.fragments.retain(|(n, _)| seen.insert(n.clone()));
    out
}

/// `const API = "/api/v2"`, `{baseUrl: "https://…"}` — a prefix, not an endpoint of its own.
fn is_base_const(lx: &Lexed, j: usize) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"(?i)^(?:api|base|root|prefix|host|server|domain|origin|backend|gateway)(?:_?(?:url|uri|path|endpoint|base))?$|base|prefix|root$|host$|origin$|domain$|gateway").unwrap());
    if j < 2 || !(lx.is_p(j - 1, "=") || lx.is_p(j - 1, ":")) || lx.is_p(j + 1, "+") {
        return false;
    }
    let name = match lx.toks[j - 2].k {
        K::Ident => lx.text(j - 2),
        K::Str => lx.strs[lx.toks[j - 2].v as usize].as_str(),
        _ => return false,
    };
    re.is_match(name)
}

/// `x = axios.create({baseURL: "/api"})`, `axios.defaults.baseURL = "…"`: instance → base
/// (None when the base is set from something we can't evaluate).
fn client_instances(lx: &Lexed, consts: &HashMap<String, Option<String>>) -> HashMap<String, Option<String>> {
    let mut m = HashMap::new();
    let n = lx.toks.len();
    for j in 2..n.saturating_sub(2) {
        if lx.id_is(j, "create") && lx.is_p(j - 1, ".") && lx.is_p(j + 1, "(") && lx.is_p(j + 2, "{") {
            let keys = object_keys(lx, j + 2);
            let Some(&(a, b)) = key_val(&keys, &["baseURL", "baseUrl", "prefixUrl", "prefixURL", "baseURI"]) else { continue };
            let base = eval(lx, a, b, consts).and_then(|p| if p.iter().all(|x| matches!(x, Part::Lit(_))) { Some(p.iter().map(|x| if let Part::Lit(s) = x { s.as_str() } else { "" }).collect::<String>()) } else { None });
            // name: `NAME = a.b.create(` / `NAME: a.create(`
            let mut k = j - 1;
            while k >= 2 && lx.is_id(k - 1) && (lx.is_p(k - 2, ".") || lx.is_p(k - 2, "?.")) {
                k -= 2;
            }
            if k >= 3 && lx.is_id(k - 1) && (lx.is_p(k - 2, "=") || lx.is_p(k - 2, ":")) && lx.is_id(k - 3) {
                m.insert(lx.text(k - 3).to_string(), base);
            }
        }
        // X.defaults.baseURL = "…"
        if lx.id_is(j, "defaults") && lx.is_p(j + 1, ".") && j + 4 < n && matches!(lx.text(j + 2), "baseURL" | "baseUrl") && lx.is_p(j + 3, "=") && lx.is_p(j - 1, ".") && lx.is_id(j - 2) {
            if let Some(v) = lx.const_str(j + 4) {
                m.insert(lx.text(j - 2).to_string(), Some(v));
            }
        }
    }
    m
}

fn apply_instance(inst: Option<&Option<String>>, u: String, base: String) -> (String, String) {
    match inst {
        Some(Some(b)) if u.starts_with('/') && !u.starts_with("//") && base.is_empty() => {
            let b = b.trim_end_matches('/');
            let joined = format!("{b}{u}");
            if url_ok(&joined, false) {
                (joined, base)
            } else {
                (u, base)
            }
        }
        Some(None) if base.is_empty() && u.starts_with('/') => (u, "baseURL".into()),
        _ => (u, base),
    }
}

/// Segments of a route path match a (templated) URL: `:id` ↔ anything, `{x}` ↔ `:id`.
pub fn route_matches(route: &[String], url: &str) -> bool {
    let u: Vec<&str> = url.split(['?', '#']).next().unwrap_or(url).split('/').filter(|s| !s.is_empty()).collect();
    u.len() == route.len() && route.iter().zip(&u).all(|(r, s)| r == s || r.starts_with(':') || (s.starts_with('{') && s.ends_with('}')))
}

fn is_doc_url(u: &str) -> bool {
    const HOSTS: &[&str] = &[
        "www.w3.org", "w3.org", "xmlns.com", "purl.org", "schemas.xmlsoap.org", "schemas.microsoft.com", "schemas.openxmlformats.org", "json-schema.org", "ns.adobe.com", "reactjs.org", "react.dev", "fb.me", "developer.mozilla.org",
        "github.com", "momentjs.com", "vuejs.org", "angular.io", "angular.dev", "lodash.com", "fonts.googleapis.com", "fonts.gstatic.com", "www.apache.org", "opensource.org", "creativecommons.org", "tc39.es", "nodejs.org",
        "babeljs.io", "mui.com", "tailwindcss.com", "d3js.org", "example.com", "www.example.com", "example.org", "jquery.com", "getbootstrap.com", "redux.js.org", "mths.be", "feross.org", "npms.io", "www.npmjs.com",
        "tools.ietf.org", "datatracker.ietf.org", "html.spec.whatwg.org", "url.spec.whatwg.org", "go.microsoft.com", "aka.ms", "bit.ly", "svelte.dev", "nextjs.org", "vitejs.dev", "webpack.js.org", "sentry.io/for",
    ];
    let rest = u.split("://").nth(1).or_else(|| u.strip_prefix("//"));
    match rest {
        Some(r) => {
            let host = r.split(['/', '?', '#', ':']).next().unwrap_or("").to_ascii_lowercase();
            HOSTS.iter().any(|h| host == *h || host.ends_with(&format!(".{h}")))
        }
        None => false,
    }
}

fn looks_api(u: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)(^|/)(api|v\d+|rest|graphql|gql|rpc|ajax|services?|internal|admin|auth|oauth|backend|bff)(/|$|\?)").unwrap()).is_match(u)
}

/// `{` that starts an object literal (not a block): after `(` `,` `:` `=` `[` `return` `?` `=>`(…) etc.
fn is_object_start(lx: &Lexed, j: usize) -> bool {
    if j == 0 {
        return false;
    }
    let p = j - 1;
    match lx.toks[p].k {
        K::Punct => matches!(lx.text(p), "(" | "," | ":" | "=" | "[" | "?" | "||" | "&&" | "??"),
        K::Ident => matches!(lx.text(p), "return" | "yield" | "await" | "typeof" | "void"),
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn object_rules(
    lx: &Lexed,
    j: usize,
    keys: &[(String, (usize, usize))],
    stack: &[(usize, Option<String>)],
    consts: &HashMap<String, Option<String>>,
    next_manifest: bool,
    out: &mut Analysis,
    consumed: &mut HashSet<usize>,
    push_call: &mut impl FnMut(&mut Analysis, Call, &mut HashSet<usize>, (usize, usize)),
) {
    let t = &lx.toks;
    let close = matching(lx, j);
    let pos = t[j].s;
    let end = t[close.min(t.len() - 1)].e;
    let has = |names: &[&str]| keys.iter().any(|(k, _)| names.contains(&k.as_str()));

    // routes
    if let Some(&(a, b)) = key_val(keys, &["path"]) {
        if b == a + 1 && has(ROUTE_KEYS) {
            if let Some(p) = lx.const_str(a) {
                consumed.insert(a);
                if !matches!(p.as_str(), "*" | "**" | "/*" | "(.*)" | "/:pathMatch(.*)*" | ":pathMatch(.*)*") {
                    // join with the enclosing route's path (children)
                    let mut full = p.clone();
                    if !p.starts_with('/') {
                        if let Some(parent) = stack[..stack.len().saturating_sub(1)].iter().rev().find_map(|(_, pp)| pp.clone()) {
                            full = format!("{}/{}", parent.trim_end_matches('/'), p);
                        }
                    }
                    let mut full = format!("/{}", full.trim_start_matches('/'));
                    while full.contains("//") {
                        full = full.replace("//", "/");
                    }
                    if full.len() > 1 {
                        full = full.trim_end_matches('/').to_string();
                    }
                    let mut guards = Vec::new();
                    for gk in ["canActivate", "canLoad", "canMatch", "canActivateChild"] {
                        if let Some(&(ga, gb)) = key_val(keys, &[gk]) {
                            for x in ga..gb {
                                if lx.is_id(x) && !matches!(lx.text(x), "inject" | "new" | "function" | "return") {
                                    let g = lx.text(x).to_string();
                                    if g.len() > 2 && !guards.contains(&g) {
                                        guards.push(g);
                                    }
                                }
                            }
                        }
                    }
                    if has(&["beforeEnter"]) {
                        guards.push("beforeEnter".into());
                    }
                    let meta = key_val(keys, &["meta", "data", "roles", "permissions", "authorities", "requiresAuth", "auth"]).map(|&(a, b)| snippet_tokens(lx, a, b, 160)).unwrap_or_default();
                    let component = ["component", "loadComponent", "loadChildren", "element", "lazy", "Component", "components"]
                        .iter()
                        .find_map(|k| key_val(keys, &[k]))
                        .map(|&(a, b)| {
                            // a lazy import path says the most: () => import("./pages/AdminUsers")
                            (a..b).find_map(|x| lx.str_val(x).filter(|s| s.starts_with('.') || s.starts_with('@') || s.contains('/')).map(|s| s.to_string())).unwrap_or_else(|| (a..b).find(|&x| lx.is_id(x) && !matches!(lx.text(x), "jsx" | "jsxs" | "createElement" | "import" | "then" | "function" | "return" | "_jsx" | "h")).map(|x| lx.text(x).to_string()).unwrap_or_default())
                        })
                        .unwrap_or_default();
                    out.routes.push(Route { path: full, guards, meta, component, via: "router".into(), pos, end });
                }
                return;
            }
        }
    }
    // Next.js build manifest: {"/admin/users": ["static/chunks/…"], …}
    if next_manifest && keys.len() >= 2 && keys.iter().filter(|(k, _)| k.starts_with('/')).count() >= 2 {
        for (k, (a, _)) in keys {
            if k.starts_with('/') && !k.starts_with("/_") && lx.is_p(*a, "[") {
                out.routes.push(Route { path: k.clone(), via: "next".into(), pos, end, ..Default::default() });
            }
        }
    }
    // endpoint definitions: {url: "/x", method: "POST", body}
    if let Some(&(ua, ub)) = key_val(keys, &["url", "endpoint", "uri", "path"]) {
        if let Some(&(ma, mb)) = key_val(keys, &["method", "type", "verb", "httpMethod"]) {
            if mb == ma + 1 {
                if let Some(m) = lx.str_val(ma).and_then(verb) {
                    if !consumed.contains(&ua) {
                        if let Some(parts) = eval(lx, ua, ub, consts) {
                            if let Some((u, base)) = parts_url(&parts, true) {
                                let mut c = Call { method: m, url: u, base, via: "config".into(), pos, end, ..Default::default() };
                                if let Some(&r) = key_val(keys, &["body", "data", "json", "payload"]) {
                                    let (k, kind) = body_shape(lx, r);
                                    c.body = k;
                                    c.body_kind = kind;
                                }
                                c.query.extend(obj_key_names(lx, key_val(keys, &["params", "query"])));
                                c.headers.extend(obj_key_names(lx, key_val(keys, &["headers"])));
                                push_call(out, c, consumed, (ua, ub));
                            }
                        }
                    }
                }
            }
        }
    }
    // Relay: params: {id, name, operationKind, text}
    if let (Some(&(ka, kb)), Some(&(na, nb))) = (key_val(keys, &["operationKind"]), key_val(keys, &["name"])) {
        if kb == ka + 1 && nb == na + 1 {
            if let (Some(kind), Some(name)) = (lx.str_val(ka), lx.str_val(na)) {
                let text = key_val(keys, &["text"]).and_then(|&(a, b)| if b == a + 1 { lx.str_val(a).map(|s| s.to_string()) } else { None }).unwrap_or_default();
                let hash = key_val(keys, &["id"]).or_else(|| key_val(keys, &["cacheID"])).and_then(|&(a, b)| if b == a + 1 { lx.str_val(a).map(|s| s.to_string()) } else { None }).unwrap_or_default();
                if text.is_empty() && matches!(kind, "query" | "mutation" | "subscription") {
                    out.gql.push(Gql { kind: kind.into(), name: name.into(), hash, pos, end, ..Default::default() });
                }
            }
        }
    }
    // Apollo precompiled AST: {kind: "OperationDefinition", operation: "mutation", name: {kind:"Name", value:"X"}}
    if let Some(&(ka, kb)) = key_val(keys, &["kind"]) {
        if kb == ka + 1 && lx.str_val(ka) == Some("OperationDefinition") {
            let kind = key_val(keys, &["operation"]).and_then(|&(a, _)| lx.str_val(a)).unwrap_or("query").to_string();
            let name = key_val(keys, &["name"])
                .and_then(|&(a, b)| (a..b).find(|&x| lx.id_is(x, "value") && lx.is_p(x + 1, ":")).and_then(|x| lx.str_val(x + 2)))
                .unwrap_or("(anonymous)")
                .to_string();
            let vars = key_val(keys, &["variableDefinitions"])
                .map(|&(a, b)| {
                    let mut v = Vec::new();
                    let mut x = a;
                    while x + 2 < b {
                        // variable:{kind:"Variable",name:{kind:"Name",value:"id"}}
                        if lx.id_is(x, "variable") {
                            if let Some(y) = (x..b.min(x + 20)).find(|&y| lx.id_is(y, "value") && lx.is_p(y + 1, ":")) {
                                if let Some(s) = lx.str_val(y + 2) {
                                    v.push((s.to_string(), String::new()));
                                }
                            }
                        }
                        x += 1;
                    }
                    v
                })
                .unwrap_or_default();
            out.gql.push(Gql { kind, name, vars, pos, end, ..Default::default() });
        }
    }
    // flag objects: featureFlags = {newCheckout: !1, adminBeta: false}
    let obj_name = if j >= 2 && (lx.is_p(j - 1, "=") || lx.is_p(j - 1, ":")) {
        match t[j - 2].k {
            K::Ident => lx.text(j - 2).to_string(),
            K::Str => lx.strs[t[j - 2].v as usize].clone(),
            _ => String::new(),
        }
    } else {
        String::new()
    };
    let flaggy = !obj_name.is_empty() && flag_obj_re().is_match(&obj_name);
    for (k, (a, b)) in keys {
        let b_val = bool_at(lx, *a, *b);
        if flaggy && b_val.is_some() && flag_name_ok(k) {
            out.flags.push(Flag { name: k.clone(), default: b_val.unwrap().into(), provider: "config".into(), pos: t[*a].s, end: t[(*b).max(*a + 1) - 1].e });
        } else if flag_key_re().is_match(k) {
            let default = b_val.map(|s| s.to_string()).or_else(|| if *b == *a + 1 { lx.const_str(*a) } else { None }).unwrap_or_default();
            out.flags.push(Flag { name: k.clone(), default, provider: "env".into(), pos: t[*a].s, end: t[(*b).max(*a + 1) - 1].e });
        }
    }
}

fn snippet_tokens(lx: &Lexed, a: usize, b: usize, max: usize) -> String {
    if a >= b {
        return String::new();
    }
    let s = &lx.src[lx.toks[a].s..lx.toks[b - 1].e];
    let s: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.len() > max {
        format!("{}…", &s[..fl(&s, max)])
    } else {
        s
    }
}

fn is_chunk_ref(s: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^(?:https?://[^\s/]+)?(?:\.{1,2}/|/)?[\w\-.@~]+(?:/[\w\-.@~]+)*\.m?js(?:\?[\w=.\-&]*)?$").unwrap());
    // the last segment needs a name: ".chunk.js" / ".js" are suffixes glued on at runtime
    let last = s.split('?').next().unwrap_or(s).rsplit('/').next().unwrap_or("");
    s.len() < 300 && re.is_match(s) && !s.starts_with("node_modules") && !last.starts_with('.') && s.contains(|c: char| c == '/' || c == '-' || c == '.' && s.matches('.').count() > 1)
}

fn webpack_chunks(src: &str) -> Vec<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    static ENTRY: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r#""([^"\n]{0,120})"\s*\+\s*(?:\(\s*\{([^{}]*)\}\s*\[\s*[\w$]+\s*\]\s*\|\|\s*[\w$]+\s*\)|[\w$]+)\s*\+\s*"([^"\n]{0,10})"\s*\+\s*\{([^{}]+)\}\s*\[\s*[\w$]+\s*\]\s*\+\s*"([^"\n]{0,60})""#).unwrap()
    });
    let entry = ENTRY.get_or_init(|| Regex::new(r#"(?:^|[{,])\s*("?[\w$\-./]+"?)\s*:\s*"([^"]*)""#).unwrap());
    let mut out = Vec::new();
    for c in re.captures_iter(src).take(20) {
        let prefix = &c[1];
        let sep = &c[3];
        let suffix = &c[5];
        if suffix.ends_with(".css") || !suffix.contains("js") {
            continue;
        }
        let names: HashMap<String, String> = c.get(2).map(|m| entry.captures_iter(m.as_str()).map(|e| (e[1].trim_matches('"').to_string(), e[2].to_string())).collect()).unwrap_or_default();
        for e in entry.captures_iter(&c[4]).take(5000) {
            let id = e[1].trim_matches('"').to_string();
            let hash = &e[2];
            let nm = names.get(&id).cloned().unwrap_or_else(|| id.clone());
            out.push(format!("{prefix}{nm}{sep}{hash}{suffix}"));
        }
    }
    out
}

fn looks_graphql(s: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*(?:#[^\n]*\n\s*)*(?:query|mutation|subscription|fragment)\b[\s\S]*\{[\s\S]*\}\s*$").unwrap()).is_match(s) && s.len() < 200_000
}

// ---- GraphQL ---------------------------------------------------------------------------------

/// Parses a GraphQL document: operations and fragments (name → text).
pub fn parse_graphql(doc: &str) -> (Vec<Gql>, Vec<(String, String)>) {
    let b = doc.as_bytes();
    let n = b.len();
    let mut ops = Vec::new();
    let mut frags = Vec::new();
    let mut i = 0;
    while i < n {
        let c = b[i];
        if c == b'#' {
            while i < n && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c.is_ascii_whitespace() || c == b',' {
            i += 1;
            continue;
        }
        let st = i;
        if c == b'{' {
            let e = gql_block_end(b, i);
            let text = doc[st..e].to_string();
            ops.push(Gql { kind: "query".into(), name: "(anonymous)".into(), fields: root_fields(&text), spreads: spreads(&text), text, ..Default::default() });
            i = e;
            continue;
        }
        if c.is_ascii_alphabetic() {
            let mut j = i;
            while j < n && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                j += 1;
            }
            let kw = &doc[i..j];
            // header up to the selection set (skip parens: variable defaults may hold braces)
            let mut k = j;
            let mut paren = 0;
            while k < n {
                match b[k] {
                    b'(' => paren += 1,
                    b')' => paren -= 1,
                    b'{' if paren <= 0 => break,
                    b'"' => {
                        k += 1;
                        while k < n && b[k] != b'"' {
                            k += 1;
                        }
                    }
                    _ => {}
                }
                k += 1;
            }
            if k >= n {
                break;
            }
            let e = gql_block_end(b, k);
            let header = &doc[j..k];
            let text = doc[st..e].to_string();
            match kw {
                "query" | "mutation" | "subscription" => {
                    let name = header.trim_start().split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next().unwrap_or("").to_string();
                    static VR: OnceLock<Regex> = OnceLock::new();
                    let vr = VR.get_or_init(|| Regex::new(r"\$([A-Za-z_]\w*)\s*:\s*([\w!\[\] ]+?)\s*(?:[=,)\$@]|$)").unwrap());
                    let vars = vr.captures_iter(header).map(|c| (c[1].to_string(), c[2].replace(' ', ""))).collect();
                    ops.push(Gql {
                        kind: kw.into(),
                        name: if name.is_empty() { "(anonymous)".into() } else { name },
                        vars,
                        fields: root_fields(&doc[k..e]),
                        spreads: spreads(&doc[k..e]),
                        text,
                        ..Default::default()
                    });
                }
                "fragment" => {
                    let name = header.split_whitespace().next().unwrap_or("").to_string();
                    if !name.is_empty() {
                        frags.push((name, text));
                    }
                }
                _ => {}
            }
            i = e;
            continue;
        }
        i += 1;
    }
    (ops, frags)
}

fn gql_block_end(b: &[u8], open: usize) -> usize {
    let n = b.len();
    let mut depth = 0;
    let mut i = open;
    while i < n {
        match b[i] {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return i + 1;
                }
            }
            b'"' => {
                i += 1;
                while i < n && b[i] != b'"' {
                    if b[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
            }
            b'#' => {
                while i < n && b[i] != b'\n' {
                    i += 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    n
}

/// The first-level field names of a selection set `{ a b: c(x: 1) { … } ...F }` → [a, c].
fn root_fields(sel: &str) -> Vec<String> {
    let b = sel.as_bytes();
    let n = b.len();
    let Some(start) = sel.find('{') else { return Vec::new() };
    let mut i = start + 1;
    let mut depth = 1;
    let mut paren = 0;
    let mut out: Vec<String> = Vec::new();
    while i < n && depth > 0 {
        let c = b[i];
        match c {
            b'{' => depth += 1,
            b'}' => depth -= 1,
            b'(' => paren += 1,
            b')' => paren -= 1,
            b'"' => {
                i += 1;
                while i < n && b[i] != b'"' {
                    i += 1;
                }
            }
            b'.' if depth == 1 && paren == 0 => {
                // spread / inline fragment: skip the name
                while i < n && (b[i] == b'.' || b[i].is_ascii_whitespace()) {
                    i += 1;
                }
                while i < n && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                continue;
            }
            b'@' => {
                while i + 1 < n && (b[i + 1].is_ascii_alphanumeric() || b[i + 1] == b'_') {
                    i += 1;
                }
            }
            _ if depth == 1 && paren == 0 && (c.is_ascii_alphabetic() || c == b'_') => {
                let st = i;
                while i < n && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                let w = &sel[st..i];
                let mut k = i;
                while k < n && b[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k < n && b[k] == b':' {
                    // alias: the field name follows
                    i = k + 1;
                    continue;
                }
                if w != "on" && !out.iter().any(|x| x == w) {
                    out.push(w.to_string());
                }
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    out.truncate(40);
    out
}

fn spreads(sel: &str) -> Vec<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"\.\.\.\s*([A-Za-z_]\w*)").unwrap());
    let mut v: Vec<String> = re.captures_iter(sel).map(|c| c[1].to_string()).filter(|s| s != "on").collect();
    v.sort();
    v.dedup();
    v
}

/// The operation text plus every fragment it needs (transitively).
pub fn gql_document(op_text: &str, spreads_of_op: &[String], fragments: &HashMap<String, String>) -> String {
    let mut doc = op_text.to_string();
    let mut want: Vec<String> = spreads_of_op.to_vec();
    let mut have: HashSet<String> = HashSet::new();
    while let Some(f) = want.pop() {
        if !have.insert(f.clone()) {
            continue;
        }
        if let Some(text) = fragments.get(&f) {
            doc.push_str("\n\n");
            doc.push_str(text);
            want.extend(spreads(text));
        }
    }
    doc
}

/// Placeholder variables for a GraphQL operation from its declared types.
pub fn gql_variables(vars: &[(String, String)]) -> serde_json::Value {
    let mut m = serde_json::Map::new();
    for (name, ty) in vars {
        let base = ty.trim_end_matches('!');
        let v = if base.starts_with('[') {
            serde_json::json!([])
        } else {
            match base {
                "Int" => serde_json::json!(1),
                "Float" => serde_json::json!(1.0),
                "Boolean" => serde_json::json!(false),
                "ID" => serde_json::json!("1"),
                "String" | "" => serde_json::json!(""),
                _ => serde_json::json!({}),
            }
        };
        m.insert(name.clone(), v);
    }
    serde_json::Value::Object(m)
}

// ---- evidence --------------------------------------------------------------------------------

pub fn fl(s: &str, mut i: usize) -> usize {
    i = i.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn ce(s: &str, mut i: usize) -> usize {
    i = i.min(s.len());
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

/// Code around [pos, end): at most two lines either side (minified: ±160 bytes). Returns
/// (1-based line, text, highlight start, highlight end) with offsets into the text.
pub fn snippet(src: &str, pos: usize, end: usize) -> (u32, String, u32, u32) {
    let line = src[..fl(src, pos)].bytes().filter(|&c| c == b'\n').count() as u32 + 1;
    let end = end.max(pos).min(src.len());
    let end = if end - pos > 400 { pos + 400 } else { end };
    let mut a = pos;
    let mut lines = 0;
    while a > 0 && pos - a < 240 {
        if src.as_bytes()[a - 1] == b'\n' {
            lines += 1;
            if lines > 2 {
                break;
            }
        }
        a -= 1;
    }
    let mut b = end;
    let mut lines = 0;
    while b < src.len() && b - end < 200 {
        if src.as_bytes()[b] == b'\n' {
            lines += 1;
            if lines > 2 {
                break;
            }
        }
        b += 1;
    }
    let a = fl(src, a);
    let b = ce(src, b);
    let text = &src[a..b];
    // drop common indentation is not worth it; trim trailing spaces
    let hs = fl(src, pos) - a;
    let he = ce(src, end) - a;
    (line, text.to_string(), hs as u32, he as u32)
}

fn gate_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(concat!(
            r#"(?i)\b(?:is_?(?:super_?)?admin|is_?super_?user|is_?staff|is_?root|is_?moderator|is_?owner|is_?internal|has_?(?:any_?)?roles?|has_?permissions?|check_?permissions?|user_?can|is_?allowed|require_?admin|admin_?only|(?:admin|role|permission|auth)_?guard)\b"#,
            r#"|\brole[s]?\s*(?:===?|!==?)\s*["'](?:admin|super_?admin|owner|staff|root|moderator|support|internal|manager)["']"#,
            r#"|\broles?\??\.(?:includes|indexOf|some|has)\(\s*["'][\w-]*(?:admin|staff|owner|root|manager)"#,
            r#"|["'](?:ROLE_ADMIN|ROLE_SUPER\w*|SUPER_?ADMIN|ADMINISTRATOR|admin:\w+|\w+:admin)["']"#,
            r#"|\bcan\(\s*["'](?:manage|delete|update|create|admin)["']"#
        ))
        .unwrap()
    })
}

/// A role / permission check shortly before `pos` (the call is probably only reachable for it).
pub fn gate_near(src: &str, pos: usize) -> Option<String> {
    let a = fl(src, pos.saturating_sub(350));
    let b = ce(src, (pos + 60).min(src.len()));
    let window = &src[a..b];
    let at = pos - a;
    // closest check first; it must actually control the call, not just sit nearby
    let ms: Vec<_> = gate_re().find_iter(window).collect();
    let m = ms.iter().rev().find(|m| if m.end() <= at { guards(&window[m.end()..at]) } else { m.start() >= at && same_object(&window[at..m.start()]) })?;
    let s = m.as_str();
    Some(if s.len() > 80 { s[..fl(s, 80)].to_string() } else { s.to_string() })
}

/// Walks code between a check and the call it might guard (`if (isAdmin) { … fetch(`,
/// `isAdmin && fetch(`, `isAdmin ? a.get(` …). A `;` or `,` at the outermost level reached so far
/// ends the guarded statement; leaving the block opened after the condition ends it too.
fn guards(between: &str) -> bool {
    let b = between.as_bytes();
    let (mut depth, mut min, mut opened_above_min) = (0i32, 0i32, false);
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            q @ (b'"' | b'\'' | b'`') => {
                i += 1;
                while i < b.len() && b[i] != q {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
            }
            b'(' | b'[' | b'{' => {
                depth += 1;
                if depth > min {
                    opened_above_min = true;
                }
            }
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth < min {
                    if opened_above_min && b[i] == b'}' {
                        return false;
                    }
                    min = depth;
                } else if depth == min && b[i] == b'}' && opened_above_min {
                    // the block that followed the condition closed: the call is after it
                    return false;
                }
            }
            b';' | b',' if depth == min => return false,
            _ => {}
        }
        i += 1;
    }
    true
}

/// The check comes after the item: only when both are in the same object / call.
fn same_object(between: &str) -> bool {
    let b = between.as_bytes();
    let mut depth = 0i32;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            q @ (b'"' | b'\'' | b'`') => {
                i += 1;
                while i < b.len() && b[i] != q {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
            }
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            b';' => return false,
            _ => {}
        }
        i += 1;
    }
    true
}

// ---- tags ------------------------------------------------------------------------------------

/// Tags from a path / operation name: admin, debug, sensitive.
pub fn name_tags(s: &str) -> Vec<&'static str> {
    static ADMIN: OnceLock<Regex> = OnceLock::new();
    static DEBUG: OnceLock<Regex> = OnceLock::new();
    static SENS: OnceLock<Regex> = OnceLock::new();
    let admin = ADMIN.get_or_init(|| Regex::new(r"(?i)admin|superuser|super_?user|\bstaff|internal|backoffice|back-office|impersonat|sudo|sysadmin|moderat|\bmanage(?:ment|r)?\b|/manage|privileg|\broot\b|/ops/|tenants?/|elevat|grant|promote").unwrap());
    let debug = DEBUG.get_or_init(|| Regex::new(r"(?i)debug|actuator|swagger|openapi|api-docs|graphiql|playground|metrics|/health|/trace|heapdump|phpinfo|/env\b|/test/|/dev/|/internal/|__").unwrap());
    let sens = SENS.get_or_init(|| Regex::new(r"(?i)role|permission|token|secret|api[-_]?key|password|passwd|reset|export|import|backup|config|setting|billing|payment|invoice|webhook|audit|logs?\b|tenant|invite|delete|remove|upload|credential|2fa|mfa|otp|session|sso|saml|oauth|refund|transfer|withdraw|balance").unwrap());
    let mut v = Vec::new();
    if admin.is_match(s) {
        v.push("admin");
    }
    if debug.is_match(s) {
        v.push("debug");
    }
    if sens.is_match(s) {
        v.push("sensitive");
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn calls(src: &str) -> Vec<(String, String)> {
        analyze(src).calls.into_iter().map(|c| (c.method, c.url)).collect()
    }

    #[test]
    fn lexer_handles_strings_templates_regex_and_comments() {
        let lx = lex(r#"a = "x\"y" + 'zA' + `t${b + "}"}u` / 2; r = /ab"c/g.test(s); // c "d"
            /* "e" */ f(`/p/${x}`)"#);
        let strs: Vec<&str> = lx.strs.iter().map(|s| s.as_str()).collect();
        assert_eq!(strs, vec!["x\"y", "zA"]);
        assert_eq!(lx.tmpls[0], vec![Part::Lit("t".into()), Part::Expr("b + \"}\"".into()), Part::Lit("u".into())]);
        assert!(lx.toks.iter().any(|t| t.k == K::Regex));
        assert_eq!(lx.tmpls.len(), 2);
    }

    #[test]
    fn source_map_comment() {
        assert_eq!(lex("var a=1;\n//# sourceMappingURL=main.3f.js.map").map_url.as_deref(), Some("main.3f.js.map"));
        assert_eq!(lex("x\n/*# sourceMappingURL=data:application/json;base64,eyJ9 */").map_url.as_deref(), Some("data:application/json;base64,eyJ9"));
    }

    #[test]
    fn fetch_axios_xhr_jquery_angular() {
        let src = r#"
            fetch("/api/v1/me");
            fetch(`/api/users/${user.id}/orders?page=${p}`, { method: "POST", body: JSON.stringify({ sku: s, qty: 1 }), headers: { "X-CSRF-Token": t } });
            axios.delete("/api/admin/users/" + id);
            n.post("/api/orders", { items: i, coupon: c });
            this.http.put<User>(`${environment.apiUrl}/profile`, body);
            $.ajax({ url: "/legacy/save.php", type: "POST", data: { a: 1 } });
            x.open("PATCH", "/api/items/" + k, !0);
            (0, r.get)("/api/feature-list");
            new WebSocket("wss://rt.example.com/socket");
            params.get("q"); headers.get("content-type"); map.get(key);
        "#;
        let c = calls(src);
        let has = |m: &str, u: &str| c.iter().any(|(a, b)| a == m && b == u);
        assert!(has("GET", "/api/v1/me"), "{c:?}");
        assert!(has("POST", "/api/users/{id}/orders"), "{c:?}");
        assert!(has("DELETE", "/api/admin/users/{id}"), "{c:?}");
        assert!(has("POST", "/api/orders"), "{c:?}");
        assert!(has("PUT", "/profile"), "{c:?}");
        assert!(has("POST", "/legacy/save.php"), "{c:?}");
        assert!(has("PATCH", "/api/items/{k}"), "{c:?}");
        assert!(has("GET", "/api/feature-list"), "{c:?}");
        assert!(has("GET", "wss://rt.example.com/socket"), "{c:?}");
        assert!(!c.iter().any(|(_, u)| u.contains("content-type") || u == "/q"), "{c:?}");
        let a = analyze(src);
        let o = a.calls.iter().find(|x| x.url == "/api/users/{id}/orders").unwrap();
        assert_eq!(o.body, vec!["sku", "qty"]);
        assert_eq!(o.body_kind, "json");
        assert_eq!(o.query, vec!["page"]);
        assert_eq!(o.headers, vec!["X-CSRF-Token"]);
        let p = a.calls.iter().find(|x| x.url == "/profile").unwrap();
        assert_eq!(p.base, "apiUrl");
    }

    #[test]
    fn constants_resolve_and_wrappers() {
        let src = r#"
            const API = "/api/v2"; var o = { adminBase: "https://admin.example.com/internal" };
            function api(m, u, b) { return fetch(API + u, { method: m, body: b }) }
            api("DELETE", `/users/${id}`);
            request(API + "/reports/export", "POST");
            n.get(o.adminBase + "/impersonate");
            const routes = { list: { url: "/api/v2/tickets", method: "GET" }, close: { url: `/api/v2/tickets/${t}/close`, method: "post" } };
            let s = "/api/v2/hidden/thing", z = "/api/v2/users/" + uid + "/role";
        "#;
        let c = calls(src);
        let has = |m: &str, u: &str| c.iter().any(|(a, b)| a == m && b == u);
        assert!(has("DELETE", "/users/{id}"), "{c:?}");
        assert!(has("POST", "/api/v2/reports/export"), "{c:?}");
        assert!(has("GET", "https://admin.example.com/internal/impersonate"), "{c:?}");
        assert!(has("GET", "/api/v2/tickets"), "{c:?}");
        assert!(has("POST", "/api/v2/tickets/{t}/close"), "{c:?}");
        assert!(has("", "/api/v2/hidden/thing"), "{c:?}");
        assert!(has("", "/api/v2/users/{uid}/role"), "{c:?}");
        // the constant itself is not reported twice as an endpoint string
        assert!(!c.iter().any(|(_, u)| u == "/api/v2"), "{c:?}");
    }

    #[test]
    fn routes_with_children_and_guards() {
        let src = r#"
            const r = [{ path: "/", element: jsx(Home, {}) },
              { path: "/admin", element: jsx(AdminLayout, {}), children: [
                  { path: "users", element: jsx(Users, {}) },
                  { path: "users/:id/impersonate", lazy: () => import("./pages/admin/Impersonate") } ] }];
            const ng = [{ path: 'billing', canActivate: [AuthGuard, AdminRoleGuard], loadChildren: () => import('./billing/billing.module').then(m => m.BillingModule) }];
            const vue = [{ path: '/reports', component: Reports, meta: { requiresAuth: true, roles: ['admin'] } }, { path: '*', component: NotFound }];
        "#;
        let a = analyze(src);
        let paths: Vec<&str> = a.routes.iter().map(|r| r.path.as_str()).collect();
        assert!(paths.contains(&"/admin"), "{paths:?}");
        assert!(paths.contains(&"/admin/users"), "{paths:?}");
        assert!(paths.contains(&"/admin/users/:id/impersonate"), "{paths:?}");
        assert!(paths.contains(&"/billing"), "{paths:?}");
        assert!(paths.contains(&"/reports"), "{paths:?}");
        assert!(!paths.contains(&"*") && !paths.contains(&"/*"), "{paths:?}");
        let b = a.routes.iter().find(|r| r.path == "/billing").unwrap();
        assert_eq!(b.guards, vec!["AuthGuard", "AdminRoleGuard"]);
        assert_eq!(b.component, "./billing/billing.module");
        assert!(a.routes.iter().find(|r| r.path == "/reports").unwrap().meta.contains("admin"));
        assert_eq!(a.routes.iter().find(|r| r.path == "/admin/users/:id/impersonate").unwrap().component, "./pages/admin/Impersonate");
        // routes are not also reported as endpoint strings
        assert!(!a.calls.iter().any(|c| c.url == "/admin"), "{:?}", a.calls);
    }

    #[test]
    fn graphql_ops_fragments_relay_ast() {
        let src = r#"
            const F = gql`fragment UserParts on User { id email role }`;
            const Q = gql`query GetUser($id: ID!, $full: Boolean) { user(id: $id) { ...UserParts } viewer { id } }`;
            const M = "mutation PromoteUser($id: ID!, $role: Role!) { setRole(userId: $id, role: $role) { ok } }";
            var p = { params: { cacheID: "c1", id: "a1b2c3", metadata: {}, name: "AdminAuditLogQuery", operationKind: "query", text: null } };
            var d = { kind: "Document", definitions: [{ kind: "OperationDefinition", operation: "mutation", name: { kind: "Name", value: "DeleteTenant" }, variableDefinitions: [{ kind: "VariableDefinition", variable: { kind: "Variable", name: { kind: "Name", value: "tenantId" } } }] }] };
            fetch("/graphql", { method: "POST" });
        "#;
        let a = analyze(src);
        let names: Vec<(&str, &str)> = a.gql.iter().map(|g| (g.kind.as_str(), g.name.as_str())).collect();
        assert!(names.contains(&("query", "GetUser")), "{names:?}");
        assert!(names.contains(&("mutation", "PromoteUser")), "{names:?}");
        assert!(names.contains(&("query", "AdminAuditLogQuery")), "{names:?}");
        assert!(names.contains(&("mutation", "DeleteTenant")), "{names:?}");
        let g = a.gql.iter().find(|g| g.name == "GetUser").unwrap();
        assert_eq!(g.vars, vec![("id".to_string(), "ID!".to_string()), ("full".to_string(), "Boolean".to_string())]);
        assert_eq!(g.fields, vec!["user", "viewer"]);
        assert_eq!(g.spreads, vec!["UserParts"]);
        let frags: HashMap<String, String> = a.fragments.iter().cloned().collect();
        let doc = gql_document(&g.text, &g.spreads, &frags);
        assert!(doc.contains("fragment UserParts on User"), "{doc}");
        assert_eq!(a.gql.iter().find(|g| g.name == "AdminAuditLogQuery").unwrap().hash, "a1b2c3");
        assert_eq!(a.gql.iter().find(|g| g.name == "DeleteTenant").unwrap().vars[0].0, "tenantId");
        assert_eq!(gql_variables(&g.vars), serde_json::json!({"id": "1", "full": false}));
    }

    #[test]
    fn feature_flags() {
        let src = r#"
            if (ld.variation("admin-bulk-export", false)) {}
            const featureFlags = { newCheckout: !0, betaAdminPanel: !1, label: "x" };
            const env = { REACT_APP_FEATURE_IMPERSONATION: "false", REACT_APP_API: "/api" };
            useFlag("show-debug-tools"); statsig.checkGate("internal_tools");
        "#;
        let a = analyze(src);
        let f: HashMap<&str, (&str, &str)> = a.flags.iter().map(|f| (f.name.as_str(), (f.default.as_str(), f.provider.as_str()))).collect();
        assert_eq!(f.get("admin-bulk-export"), Some(&("false", "LaunchDarkly")));
        assert_eq!(f.get("newCheckout"), Some(&("true", "config")));
        assert_eq!(f.get("betaAdminPanel"), Some(&("false", "config")));
        assert_eq!(f.get("REACT_APP_FEATURE_IMPERSONATION"), Some(&("false", "env")));
        assert!(f.contains_key("show-debug-tools") && f.contains_key("internal_tools"));
        assert!(!f.contains_key("label"));
    }

    #[test]
    fn chunks_and_webpack_runtime() {
        let src = r#"o.p="/",o.u=e=>"static/js/"+({412:"admin"}[e]||e)+"."+{412:"9f8e7d",77:"1a2b3c"}[e]+".chunk.js",o.miniCssF=e=>"static/css/"+e+"."+{9:"aa"}[e]+".css";
            const A = () => import("./AdminPage-3fa1b2.js"); __vite__mapDeps(["assets/Reports-77aa.js","assets/index.css"]);"#;
        let a = analyze(src);
        assert_eq!(a.public_path.as_deref(), Some("/"));
        assert!(a.chunks.contains(&"static/js/admin.9f8e7d.chunk.js".to_string()), "{:?}", a.chunks);
        assert!(a.chunks.contains(&"static/js/77.1a2b3c.chunk.js".to_string()), "{:?}", a.chunks);
        assert!(a.chunks.contains(&"./AdminPage-3fa1b2.js".to_string()), "{:?}", a.chunks);
        assert!(a.chunks.contains(&"assets/Reports-77aa.js".to_string()), "{:?}", a.chunks);
        assert!(!a.chunks.iter().any(|c| c.ends_with(".css")));
        assert!(!a.chunks.iter().any(|c| c.rsplit('/').next().unwrap().starts_with('.')), "{:?}", a.chunks);
    }

    #[test]
    fn jsx_and_ts_sources_do_not_derail_the_lexer() {
        let src = "export function Admin(): JSX.Element {\n  const { data } = useQuery<User[]>(['u'], () => api.get<User[]>(`/admin/users`));\n  return <div className=\"x\">Don't panic / it's fine</div>;\n}\nexport const del = (id: string) => api.delete(`/admin/users/${id}`);\n";
        let c = calls(src);
        assert!(c.contains(&("GET".into(), "/admin/users".into())), "{c:?}");
        assert!(c.contains(&("DELETE".into(), "/admin/users/{id}".into())), "{c:?}");
    }

    #[test]
    fn gates_snippets_tags() {
        let src = "if(e.user.isAdmin){fetch(\"/api/admin/stats\")}";
        let pos = src.find("fetch").unwrap();
        assert_eq!(gate_near(src, pos).as_deref(), Some("isAdmin"));
        assert_eq!(gate_near("x;fetch('/api/me')", 2), None);
        assert!(gate_near(r#"if(u.role==="admin")post("/x")"#, 20).is_some());
        // a check only counts while it controls the call
        let at = |s: &str, needle: &str| gate_near(s, s.find(needle).unwrap());
        assert_eq!(at(r#"if(hasRole("admin")){a();b(),fetch("/x")}"#, "fetch").as_deref(), Some("hasRole"));
        assert_eq!(at("isAdmin&&n.get(\"/x\")", "n.get").as_deref(), Some("isAdmin"));
        assert_eq!(at("if(isAdmin){a()}fetch(\"/x\")", "fetch"), None, "after the guarded block");
        assert_eq!(at("if(isAdmin)a();fetch(\"/x\")", "fetch"), None, "next statement");
        assert_eq!(at("r=[{path:\"/admin\",canActivate:[AdminGuard]}];const Q=gql`query A { a }`", "gql"), None, "a route guard nearby");
        assert_eq!(at("x=u.isAdmin,y=fetch(\"/x\")", "fetch"), None, "minified sequence");
        let (line, text, hs, he) = snippet("a\nb\nc\nfetch('/x')\nd\ne\nf\ng", 6, 17);
        assert_eq!(line, 4);
        assert_eq!(&text[hs as usize..he as usize], "fetch('/x')");
        assert_eq!(name_tags("/api/admin/users/{id}/impersonate"), vec!["admin"]);
        assert!(name_tags("/actuator/env").contains(&"debug"));
        assert!(name_tags("/api/users/{id}/role").contains(&"sensitive"));
    }

    /// JSPARSE_FILE=path cargo test jsparse_file -- --ignored --nocapture
    #[test]
    #[ignore]
    fn jsparse_file() {
        let p = std::env::var("JSPARSE_FILE").expect("JSPARSE_FILE");
        let src = std::fs::read_to_string(&p).unwrap();
        let t0 = std::time::Instant::now();
        let a = analyze(&src);
        let ms = t0.elapsed().as_millis();
        println!("{} bytes in {ms} ms: {} calls, {} routes, {} gql, {} flags, {} chunks, map {:?}", src.len(), a.calls.len(), a.routes.len(), a.gql.len(), a.flags.len(), a.chunks.len(), a.map_url);
        for c in a.calls.iter().take(400) {
            println!("  CALL {:6} {:60} base={} q={:?} body={:?} via={} gate={:?}", c.method, c.url, c.base, c.query, c.body, c.via, gate_near(&src, c.pos));
        }
        for r in &a.routes {
            println!("  ROUTE {} guards={:?} comp={} meta={}", r.path, r.guards, r.component, r.meta);
        }
        for f in &a.flags {
            println!("  FLAG {} = {} ({})", f.name, f.default, f.provider);
        }
        for c in a.chunks.iter().take(30) {
            println!("  CHUNK {c}");
        }
    }

    #[test]
    fn client_instances_and_navigation_noise() {
        let src = r#"const api = axios.create({ baseURL: "/api/v3", timeout: 5000 }); const ext = axios.create({ baseURL: process.env.X });
            api.get("/me"); api.delete(`/admin/users/${id}`); ext.post("/hooks", {}); axios.defaults.baseURL = "https://core.example.com";
            const r = [{ path: "/engagements/:id", element: x }]; nav("/engagements/" + id); u = "http://www.w3.org/2000/svg"; p = "/auth/";"#;
        let a = analyze(src);
        let c: Vec<(String, String, String)> = a.calls.iter().map(|c| (c.method.clone(), c.url.clone(), c.base.clone())).collect();
        assert!(c.contains(&("GET".into(), "/api/v3/me".into(), String::new())), "{c:?}");
        assert!(c.contains(&("DELETE".into(), "/api/v3/admin/users/{id}".into(), String::new())), "{c:?}");
        assert!(c.contains(&("POST".into(), "/hooks".into(), "baseURL".into())), "{c:?}");
        assert!(!c.iter().any(|(_, u, _)| u.contains("w3.org") || u == "/auth/" || u.starts_with("/engagements")), "{c:?}");
    }

    #[test]
    fn noise_is_rejected() {
        let src = r#"t("errors.not_found"); x = "application/json"; d = "MM/DD/YYYY"; y = "/"; z = "a/b c"; i18n = "/en"; c = "/static/logo.png";"#;
        let c = calls(src);
        assert!(c.iter().all(|(_, u)| u == "/en"), "{c:?}");
    }
}
