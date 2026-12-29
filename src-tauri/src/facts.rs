//! What the passive checks can ask about an exchange beyond plain text matching.
//!
//! * `Ex` / `Cx`: one exchange, parsed once and shared by every check that looks at it.
//! * facts (`fact.<name>`): questions about the whole exchange: a cookie without the attribute its
//!   name promises, a parameter that comes back inside a script, a session kept after logout, …
//! * validators (`valid: <name>`): questions about one matched value: does this IBAN pass its
//!   checksum, was this token signed with a well-known secret, is this key real or a placeholder?

use std::borrow::Cow;
use std::cell::OnceCell;

use base64::Engine;
use hmac::{Hmac, Mac};
use regex::Regex;
use serde_json::Value;

use crate::http::{self, Head, Target};

const MAX_BODY: usize = 4 * 1024 * 1024;

/// One exchange, decoded.
#[derive(Default)]
pub struct Ex<'a> {
    pub host: String,
    pub tls: bool,
    pub method: String,
    pub path: String,
    pub query: String,
    pub status: u16,
    pub req: Vec<(String, String)>,
    pub req_body: Cow<'a, str>,
    pub resp: Vec<(String, String)>,
    pub body: Cow<'a, str>,
}

impl<'a> Ex<'a> {
    pub fn from_raw(target: &Target, request: &'a [u8], response: &[u8]) -> Ex<'a> {
        let (method, path, query) = http::request_line_parts(request);
        let rq = http::split_head(request);
        let rs = http::split_head(response);
        let head = Head::parse(&response[..rs]);
        // pictures and videos are skipped, unless text hides behind such a content type
        let media = is_media(head.get("content-type").unwrap_or(""));
        let body = if media && response[rs..].iter().take(512).any(|c| *c == 0 || *c >= 0xf5) {
            String::new()
        } else {
            let (b, _) = http::decode_body(&head, &response[rs..]);
            String::from_utf8_lossy(&b[..b.len().min(MAX_BODY)]).into_owned()
        };
        Ex {
            host: target.host.clone(),
            tls: target.tls,
            method,
            path,
            query,
            status: http::status_of(response),
            req: Head::parse(&request[..rq]).headers,
            req_body: String::from_utf8_lossy(&request[rq..request.len().min(rq + (1 << 20))]),
            resp: head.headers,
            body: body.into(),
        }
    }
}

fn is_media(ct: &str) -> bool {
    let ct = ct.trim_start().to_ascii_lowercase();
    (ct.starts_with("image/") && !ct.contains("svg")) || ct.starts_with("audio/") || ct.starts_with("video/") || ct.starts_with("font/") || ct.contains("font-woff")
}

struct SetCookie<'x> {
    name: &'x str,
    value: &'x str,
    attrs: Vec<(String, &'x str)>,
}

impl SetCookie<'_> {
    fn attr(&self, n: &str) -> Option<&str> {
        self.attrs.iter().find(|a| a.0 == n).map(|a| a.1)
    }
    /// the cookie is being removed, not set
    fn deleted(&self) -> bool {
        self.value.is_empty() || self.value == "deleted" || self.attr("max-age").is_some_and(|m| m.starts_with('0') || m.starts_with('-')) || self.attr("expires").is_some_and(|e| e.contains("1970") || e.contains("-70"))
    }
    /// how long it lives, in days (Max-Age only: it wins over Expires)
    fn days(&self) -> Option<u64> {
        if let Some(m) = self.attr("max-age") {
            return m.parse::<u64>().ok().map(|s| s / 86_400);
        }
        let e = self.attr("expires")?;
        let year: i64 = rx!(r"(?:-|\s)(\d{4}|\d{2})\s+\d\d:").captures(e)?[1].parse().ok()?;
        let year = if year < 100 { 2000 + year } else { year };
        let now = 1970 + (crate::engine::now_ms() / 31_556_952_000) as i64;
        (year > now + 1).then(|| ((year - now - 1) * 365) as u64)
    }
}

#[macro_export]
macro_rules! rx {
    ($p:expr) => {{
        static R: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        R.get_or_init(|| regex::Regex::new($p).unwrap())
    }};
}
use rx;

pub struct Cx<'a> {
    ex: &'a Ex<'a>,
    params: OnceCell<Vec<(String, String)>>,
    reflected: OnceCell<Vec<(String, String, Vec<usize>)>>,
}

impl<'a> Cx<'a> {
    pub fn new(ex: &'a Ex<'a>) -> Self {
        Cx { ex, params: OnceCell::new(), reflected: OnceCell::new() }
    }

    pub fn is_text(&self) -> bool {
        !self.ex.body.is_empty()
    }

    pub fn body(&self) -> &str {
        &self.ex.body
    }

    fn rh(&self, n: &str) -> Option<&str> {
        self.ex.resp.iter().find(|h| h.0.eq_ignore_ascii_case(n)).map(|h| h.1.as_str())
    }
    fn qh(&self, n: &str) -> Option<&str> {
        self.ex.req.iter().find(|h| h.0.eq_ignore_ascii_case(n)).map(|h| h.1.as_str())
    }
    fn html(&self) -> bool {
        self.rh("content-type").is_some_and(|c| c.to_ascii_lowercase().contains("html"))
    }

    /// Every query and form parameter, decoded.
    fn params(&self) -> &[(String, String)] {
        self.params.get_or_init(|| {
            let form = self.qh("content-type").map_or(true, |c| c.contains("form-urlencoded")) && self.ex.req_body.len() < 200_000;
            let body = if form { self.ex.req_body.as_ref() } else { "" };
            self.ex.query.split('&').chain(body.trim().split('&')).filter(|s| !s.is_empty()).take(300).map(|kv| {
                let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
                (decode(k), decode(v))
            }).collect()
        })
    }

    /// Cookies the browser sent.
    fn cookies(&self) -> Vec<(&str, &str)> {
        self.ex.req.iter().filter(|h| h.0.eq_ignore_ascii_case("cookie")).flat_map(|h| h.1.split(';')).filter_map(|c| c.trim().split_once('=')).collect()
    }

    fn set_cookies(&self) -> Vec<SetCookie<'_>> {
        self.ex.resp.iter().filter(|h| h.0.eq_ignore_ascii_case("set-cookie")).filter_map(|h| {
            let mut p = h.1.split(';');
            let (name, value) = p.next()?.split_once('=')?;
            let attrs = p.map(|a| {
                let (k, v) = a.split_once('=').unwrap_or((a, ""));
                (k.trim().to_ascii_lowercase(), v.trim())
            }).collect();
            Some(SetCookie { name: name.trim(), value: value.trim(), attrs })
        }).collect()
    }

    /// A named part of the exchange, as `where:` in a check spells it.
    pub fn field(&self, name: &str) -> Option<Cow<'_, str>> {
        let ex = self.ex;
        let one = |list: &'a [(String, String)], n: &str| -> Option<Cow<'_, str>> {
            let v: Vec<&str> = list.iter().filter(|h| h.0.eq_ignore_ascii_case(n)).map(|h| h.1.as_str()).collect();
            match v.len() {
                0 => None,
                1 => Some(Cow::Borrowed(v[0])),
                _ => Some(Cow::Owned(v.join("\n"))),
            }
        };
        let all = |list: &[(String, String)]| Cow::Owned(list.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join("\n"));
        if let Some(h) = name.strip_prefix("response.header.") {
            return one(&ex.resp, h);
        }
        if let Some(h) = name.strip_prefix("request.header.") {
            return one(&ex.req, h);
        }
        Some(match name {
            "response.body" => Cow::Borrowed(ex.body.as_ref()),
            "response.headers" => all(&ex.resp),
            "response.status" => Cow::Owned(ex.status.to_string()),
            "response.length" => Cow::Owned(ex.body.len().to_string()),
            "request.method" => Cow::Borrowed(&ex.method),
            "request.path" => Cow::Borrowed(&ex.path),
            "request.query" => Cow::Borrowed(&ex.query),
            "request.params" => Cow::Owned(self.params().iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("\n")),
            "request.url" => Cow::Owned(format!("{}://{}{}{}{}", if ex.tls { "https" } else { "http" }, ex.host, ex.path, if ex.query.is_empty() { "" } else { "?" }, ex.query)),
            "request.body" => Cow::Borrowed(ex.req_body.as_ref()),
            "request.headers" => all(&ex.req),
            _ => return None,
        })
    }

    // ------------------------------------------------------------------ reflection

    /// Parameters whose value comes back in the body: name, value, positions.
    fn reflected(&self) -> &[(String, String, Vec<usize>)] {
        self.reflected.get_or_init(|| {
            let body = self.body();
            if body.len() > 1_500_000 {
                return Vec::new();
            }
            self.params().iter().filter(|(_, v)| distinct(v)).take(40).filter_map(|(k, v)| {
                let at: Vec<usize> = memchr::memmem::find_iter(body.as_bytes(), v.as_bytes()).take(25).collect();
                (!at.is_empty()).then(|| (k.clone(), v.clone(), at))
            }).collect()
        })
    }

    /// Reflections whose place in the page satisfies `test(text before, text after, value)`.
    fn reflects(&self, test: impl Fn(&str, &str, &str) -> bool) -> Vec<String> {
        if !self.html() {
            return Vec::new();
        }
        let b = self.body();
        self.reflected().iter().filter(|(_, v, at)| {
            at.iter().any(|&i| {
                let mut from = i.saturating_sub(4000);
                while !b.is_char_boundary(from) {
                    from += 1;
                }
                let mut to = (i + v.len() + 300).min(b.len());
                while !b.is_char_boundary(to) {
                    to -= 1;
                }
                test(&b[from..i], &b[i + v.len()..to], v)
            })
        }).map(|(k, v, _)| format!("{k} = {}", clip(v, 80))).collect()
    }

    // ------------------------------------------------------------------ facts

    /// What was found (evidence for the report); nothing when the fact doesn't hold.
    pub fn fact(&self, name: &str) -> Vec<String> {
        let ex = self.ex;
        let html = || self.html();
        let set = || self.set_cookies().into_iter().filter(|c| !c.deleted()).collect::<Vec<_>>();
        let sess = || set().into_iter().filter(|c| is_session(c.name)).collect::<Vec<_>>();
        let names = |v: Vec<SetCookie>| v.iter().map(|c| c.name.to_string()).collect::<Vec<_>>();
        let one = |b: bool, s: String| if b { vec![s] } else { Vec::new() };
        match name {
            // ---- cookies
            "cookie-secure-prefix" => names(set().into_iter().filter(|c| c.name.to_ascii_lowercase().starts_with("__secure-") && c.attr("secure").is_none()).collect()),
            "cookie-host-prefix" => names(set().into_iter().filter(|c| c.name.to_ascii_lowercase().starts_with("__host-") && (c.attr("secure").is_none() || c.attr("path") != Some("/") || c.attr("domain").is_some())).collect()),
            "cookie-parent-domain" => sess().iter().filter_map(|c| {
                let d = c.attr("domain")?.trim_start_matches('.').to_ascii_lowercase();
                (!d.is_empty() && ex.host.to_ascii_lowercase().ends_with(&format!(".{d}"))).then(|| format!("{} for .{d}", c.name))
            }).collect(),
            "cookie-long-session" => sess().iter().filter_map(|c| c.days().filter(|d| *d > 30).map(|d| format!("{} ({d} days)", c.name))).collect(),
            "cookie-duplicate" => {
                let all = set();
                let mut v: Vec<String> = all.iter().enumerate().filter(|(i, c)| all[..*i].iter().any(|o| o.name == c.name && o.value != c.value && o.attr("path") == c.attr("path") && o.attr("domain") == c.attr("domain"))).map(|(_, c)| c.name.to_string()).collect();
                v.dedup();
                v
            }
            "cookie-session-http" => if ex.tls { Vec::new() } else { names(sess()) },
            "cookie-weak-id" => sess().iter().filter(|c| c.value.len() < 12 && c.value.len() > 2 && !c.value.contains('%')).map(|c| format!("{}={}", c.name, c.value)).collect(),
            "cookie-from-param" => set().iter().filter_map(|c| {
                let v = decode(c.value);
                self.params().iter().find(|p| distinct(&p.1) && (v == p.1 || (p.1.len() > 7 && v.contains(&p.1)))).map(|p| format!("{} is set from the parameter {}", c.name, p.0))
            }).collect(),
            "login-keeps-session" => {
                let login = ex.method == "POST" && self.params().iter().any(|p| is_password(&p.0) && !p.1.is_empty()) && matches!(ex.status, 302 | 303);
                let ok = self.rh("location").is_some_and(|l| !rx!(r"(?i)login|signin|sign-in|error|fail|denied|invalid").is_match(l));
                if login && ok {
                    let new = self.set_cookies();
                    self.cookies().iter().filter(|c| is_session(c.0) && !new.iter().any(|n| n.name == c.0)).map(|c| c.0.to_string()).collect()
                } else {
                    Vec::new()
                }
            }
            "logout-keeps-session" => {
                let out = rx!(r"(?i)/(?:log|sign)[-_]?(?:out|off)(?:\.\w+)?/?$").is_match(&ex.path) && (200..400).contains(&ex.status) && self.rh("clear-site-data").is_none();
                if out {
                    let new = self.set_cookies();
                    self.cookies().iter().filter(|c| is_session(c.0) && !new.iter().any(|n| n.name == c.0)).map(|c| c.0.to_string()).collect()
                } else {
                    Vec::new()
                }
            }
            "cookie-known-hash" => set().iter().filter_map(|c| known_hash(c.value).map(|w| format!("{} is the hash of “{w}”", c.name))).collect(),
            // ---- a parameter comes back in the page
            "reflect-html" => self.reflects(|_, _, v| v.contains('<') && v.contains('>')),
            "reflect-quote-attribute" => self.reflects(|b, _, v| {
                let q = tail_attr(b).map(|a| a.1);
                q.is_some_and(|q| v.contains(q)) && !v.contains('<')
            }),
            "reflect-script" => self.reflects(|b, a, _| in_element(b, a, "script")),
            "reflect-style" => self.reflects(|b, a, _| in_element(b, a, "style")),
            "reflect-comment" => self.reflects(|b, a, _| b.rfind("<!--").is_some_and(|i| !b[i..].contains("-->")) && a.contains("-->")),
            "reflect-event" => self.reflects(|b, _, _| tail_attr(b).is_some_and(|a| a.0.starts_with("on"))),
            "reflect-link" => self.reflects(|b, _, v| url_like(v) && starts_attr(b, &["href", "formaction", "xlink:href"])),
            "reflect-source" => self.reflects(|b, _, v| url_like(v) && starts_attr(b, &["src", "data", "srcdoc", "action"])),
            "reflect-meta-refresh" => self.reflects(|b, _, v| url_like(v) && b.rfind('<').is_some_and(|i| rx!(r#"(?i)^<meta[^>]*refresh[^>]*url\s*=\s*['"]?$"#).is_match(&b[i..]))),
            "reflect-unquoted" => self.reflects(|b, _, v| !v.contains(' ') && rx!(r"(?i)<[a-z][^<>]*\s[a-z-]+=$").is_match(b)),
            "reflect-template" => self.reflects(|b, a, _| b.rfind("{{").is_some_and(|i| !b[i..].contains("}}") && b.len() - i < 200) && a.contains("}}")),
            "reflect-password" => self.params().iter().filter(|p| is_password(&p.0) && p.1.len() >= 6 && distinct(&p.1) && self.body().contains(p.1.as_str())).map(|p| p.0.clone()).collect(),
            "reflect-user-agent" => one(html() && self.qh("user-agent").is_some_and(|u| u.len() > 10 && self.body().contains(u)), "User-Agent".into()),
            "reflect-referer" => one(html() && self.qh("referer").is_some_and(|r| r.len() > 12 && !r.contains(ex.host.as_str()) && self.body().contains(r)), "Referer".into()),
            "reflect-cookie" => if html() { self.cookies().iter().filter(|c| distinct(c.1) && c.1.len() >= 8 && self.body().contains(c.1)).map(|c| c.0.to_string()).collect() } else { Vec::new() },
            "session-in-body" => self.cookies().iter().filter(|c| is_session(c.0) && c.1.len() >= 16 && self.body().contains(c.1)).map(|c| c.0.to_string()).collect(),
            "reflect-header" => {
                let v: Vec<String> = self.params().iter().filter(|p| distinct(&p.1) && p.1.len() >= 6).filter_map(|p| ex.resp.iter().find(|h| !["location", "set-cookie", "content-security-policy", "content-security-policy-report-only", "link", "access-control-allow-origin", "report-to"].contains(&h.0.to_ascii_lowercase().as_str()) && h.1.contains(p.1.as_str())).map(|h| format!("{} in {}", p.0, h.0))).collect();
                v
            }
            "redirect-from-param" => {
                let Some(l) = self.rh("location").filter(|_| (300..400).contains(&ex.status)) else { return Vec::new() };
                self.params().iter().filter(|p| p.1.len() > 3 && l.starts_with(p.1.as_str()) && (rx!(r"^(?i:https?:)?//").is_match(&p.1))).map(|p| format!("{} = {}", p.0, clip(&p.1, 100))).collect()
            }
            "redirect-path-from-param" => {
                let Some(l) = self.rh("location").filter(|_| (300..400).contains(&ex.status)) else { return Vec::new() };
                self.params().iter().filter(|p| p.1.len() > 1 && p.1.starts_with('/') && !p.1.starts_with("//") && (l == p.1 || l.ends_with(p.1.as_str()))).map(|p| format!("{} = {}", p.0, clip(&p.1, 100))).collect()
            }
            "param-in-error" => if ex.status >= 500 { self.reflected().iter().map(|r| format!("{} = {}", r.0, clip(&r.1, 80))).collect() } else { Vec::new() },
            // ---- headers
            "long-redirect" => one((300..400).contains(&ex.status) && self.rh("location").is_some() && ex.body.len() > 1500 && rx!(r"(?i)<form|<table|<input|\{\s*\x22\w+\x22\s*:").is_match(&ex.body), format!("{} characters behind the redirect", ex.body.len())),
            "duplicate-header" => {
                const ONCE: &[&str] = &["strict-transport-security", "x-frame-options", "x-content-type-options", "referrer-policy", "access-control-allow-origin", "content-type", "x-xss-protection", "location"];
                ONCE.iter().filter(|n| {
                    let v: Vec<&str> = ex.resp.iter().filter(|h| h.0.eq_ignore_ascii_case(n)).map(|h| h.1.trim()).collect();
                    v.len() > 1 && v.iter().any(|x| *x != v[0])
                }).map(|s| s.to_string()).collect()
            }
            "type-mismatch" => {
                let ct = self.rh("content-type").unwrap_or("").to_ascii_lowercase();
                let b = ex.body.trim_start();
                let start = b.get(..15).unwrap_or(b).to_ascii_lowercase();
                let page = start.starts_with("<!doctype html") || start.starts_with("<html");
                one(page && ["json", "javascript", "css", "text/plain", "octet-stream"].iter().any(|t| ct.contains(t)), format!("an HTML page sent as {ct}"))
            }
            "cors-reflected-credentials" => match (self.qh("origin"), self.rh("access-control-allow-origin")) {
                (Some(o), Some(a)) if a.eq_ignore_ascii_case(o) && o != "null" && self.rh("access-control-allow-credentials").is_some_and(|c| c.eq_ignore_ascii_case("true")) && !same_site(o.split("//").last().unwrap_or(""), &ex.host) => vec![o.to_string()],
                _ => Vec::new(),
            },
            "cors-no-vary" => match (self.qh("origin"), self.rh("access-control-allow-origin")) {
                (Some(o), Some(a)) if a.eq_ignore_ascii_case(o) && o != "null" && !self.field("response.header.vary").is_some_and(|v| v.to_ascii_lowercase().contains("origin") || v.contains('*')) => vec![a.to_string()],
                _ => Vec::new(),
            },
            "cors-origin-differs" => match self.rh("access-control-allow-origin") {
                Some(a) if a.contains("//") && !same_site(a.split("//").last().unwrap_or(""), &ex.host) && self.qh("origin").is_none() && self.rh("access-control-allow-credentials").is_some_and(|c| c.eq_ignore_ascii_case("true")) => vec![a.to_string()],
                _ => Vec::new(),
            },
            "csp-unknown-directive" => self.csp().iter().map(|d| d.0.clone()).filter(|d| !CSP.contains(&d.as_str())).collect(),
            "csp-duplicate-directive" => {
                let c = self.csp();
                c.iter().enumerate().filter(|(i, d)| c[..*i].iter().any(|o| o.0 == d.0)).map(|(_, d)| d.0.clone()).collect()
            }
            // what decides about scripts: script-src, or default-src without one
            "csp-data-script" => {
                let c = self.csp();
                let d = c.iter().find(|d| d.0 == "script-src").or_else(|| c.iter().find(|d| d.0 == "default-src"));
                d.filter(|d| d.1.iter().any(|s| s == "data:")).map(|d| format!("{} {}", d.0, d.1.join(" "))).into_iter().collect()
            }
            "csp-no-form-action" => one(self.csp().iter().any(|d| d.0 == "script-src" || d.0 == "default-src") && !self.csp().iter().any(|d| d.0 == "form-action") && ex.body.to_ascii_lowercase().contains("<form"), "form-action".into()),
            "csp-unquoted-keyword" => self.csp().iter().flat_map(|d| d.1.iter()).filter(|s| ["self", "none", "unsafe-inline", "unsafe-eval", "strict-dynamic"].contains(&s.as_str()) || s.starts_with("nonce-") || s.starts_with("sha256-")).cloned().collect(),
            "csp-none-with-others" => self.csp().iter().filter(|d| d.1.len() > 1 && d.1.iter().any(|s| s == "'none'")).map(|d| d.0.clone()).collect(),
            "csp-short-nonce" => self.csp().iter().flat_map(|d| d.1.iter()).filter(|s| s.starts_with("'nonce-") && s.len() < "'nonce-'".len() + 16).cloned().collect(),
            // ---- HTML
            "no-charset" => {
                let ct = self.rh("content-type").unwrap_or("").to_ascii_lowercase();
                let mut head = ex.body.len().min(4096);
                while !ex.body.is_char_boundary(head) {
                    head -= 1;
                }
                one(ct.starts_with("text/html") && !ct.contains("charset") && ex.body.len() > 200 && !rx!(r"(?i)<meta[^>]+charset").is_match(&ex.body[..head]) && !ex.body.starts_with('\u{feff}'), "text/html without a charset".into())
            }
            "relative-stylesheet" => {
                if !html() || rx!(r"(?i)<base\s").is_match(&ex.body) || !ex.path.trim_matches('/').contains('/') {
                    return Vec::new();
                }
                let quirks = !ex.body.trim_start().get(..15).is_some_and(|s| s.eq_ignore_ascii_case("<!doctype html>") || s.eq_ignore_ascii_case("<!doctype html "));
                let m = rx!(r#"(?i)<link[^>]+rel=["']?stylesheet[^>]*href=["']?((?:\.\./|[a-z0-9_-]+/)*[\w.-]+\.css)|<link[^>]+href=["']((?:\.\./|[a-z0-9_-]+/)*[\w.-]+\.css)["'][^>]*rel=["']?stylesheet"#).captures(&ex.body);
                match m {
                    Some(c) if quirks => vec![c.get(1).or(c.get(2)).unwrap().as_str().to_string()],
                    _ => Vec::new(),
                }
            }
            "password-form-other-site" => self.forms().iter().filter(|f| f.1.to_ascii_lowercase().contains("type=\"password\"") && !f.0.is_empty() && !same_site(&f.0, &ex.host)).map(|f| f.0.clone()).collect(),
            "form-other-site" => self.forms().iter().filter(|f| rx!(r#"(?i)method=["']?post"#).is_match(&f.1) && !f.1.to_ascii_lowercase().contains("type=\"password\"") && !f.0.is_empty() && !same_site(&f.0, &ex.host)).map(|f| f.0.clone()).collect(),
            "foreign-iframe" => self.foreign(rx!(r#"(?i)<iframe\b([^>]*?)\ssrc=["']?(?:https?:)?//([^/"'\s>:?]+)([^>]*)>"#), |a| !a.contains("sandbox")),
            "foreign-stylesheet" => self.foreign(rx!(r#"(?i)<link\b([^>]*?)\shref=["']?(?:https?:)?//([^/"'\s>:?]+)([^>]*)>"#), |a| a.contains("stylesheet") && !a.contains("integrity")),
            "foreign-base" => self.foreign(rx!(r#"(?i)<base\b([^>]*?)\shref=["']?(?:https?:)?//([^/"'\s>:?]+)([^>]*)>"#), |_| true),
            "password-autocomplete" => {
                if !html() {
                    return Vec::new();
                }
                rx!(r#"(?i)<input\b[^>]*type=["']?password[^>]*>"#).find_iter(&ex.body).filter(|m| !rx!(r#"(?i)autocomplete=["']?(?:off|new-password|current-password|one-time-code)"#).is_match(m.as_str())).take(3).map(|m| clip(m.as_str(), 160)).collect()
            }
            "referer-leak" => {
                let secret = self.params().iter().find(|p| p.1.len() >= 8 && rx!(r"(?i)token|key|code|secret|session|auth|ticket|sig(?:nature)?|hash|otp|invite").is_match(&p.0));
                let leaks = html() && self.rh("referrer-policy").is_none() && !rx!(r#"(?i)<meta[^>]+name=["']?referrer"#).is_match(&ex.body);
                match (secret, ex.query.is_empty()) {
                    (Some(p), false) if leaks => rx!(r#"(?i)\s(?:src|href)=["']?(?:https?:)?//([^/"'\s>:?]+)"#).captures_iter(&ex.body).map(|c| c[1].to_string()).find(|h| !same_site(h, &ex.host)).map(|h| format!("{} may reach {h}", p.0)).into_iter().collect(),
                    _ => Vec::new(),
                }
            }
            "http-login-link" => rx!(r#"(?i)\shref=["'](http://[^"'>]*(?:login|signin|sign-in|account|checkout|register)[^"'>]*)"#).captures_iter(&ex.body).filter(|c| ex.tls && c[1].to_ascii_lowercase().contains(&ex.host.to_ascii_lowercase())).take(3).map(|c| c[1].to_string()).collect(),
            // ---- tokens
            "expired-jwt-accepted" => {
                let now = (crate::engine::now_ms() / 1000) as i64;
                let t = self.qh("authorization").and_then(|a| a.strip_prefix("Bearer ").or(a.strip_prefix("bearer ")));
                match t.and_then(jwt) {
                    Some((_, p)) if (200..300).contains(&ex.status) => p["exp"].as_i64().filter(|e| *e > 0 && *e + 300 < now).map(|e| format!("the token expired {} minutes earlier", (now - e) / 60)).into_iter().collect(),
                    _ => Vec::new(),
                }
            }
            "id-token-as-access" => match self.qh("authorization").and_then(|a| a.strip_prefix("Bearer ")).and_then(jwt) {
                Some((_, p)) if (200..300).contains(&ex.status) && p["nonce"].is_string() && p["aud"].is_string() && p["scope"].is_null() && p["scp"].is_null() && (p["at_hash"].is_string() || p["email_verified"].is_boolean()) => vec![format!("aud {}", p["aud"].as_str().unwrap_or(""))],
                _ => Vec::new(),
            },
            "weak-login-accepted" => {
                if ex.method != "POST" || !(200..400).contains(&ex.status) || rx!(r"(?i)invalid|incorrect|wrong|fail|denied|error|not match|try again|unauthori").is_match(&ex.body[..floor(&ex.body, 200_000)]) || self.rh("location").is_some_and(|l| rx!(r"(?i)login|signin|error|fail").is_match(l)) {
                    return Vec::new();
                }
                let set = self.set_cookies().iter().any(|c| !c.deleted()) || ex.body.contains("token");
                self.login().filter(|(u, p)| set && weak_login(u, p)).map(|(u, p)| format!("{u} / {p}")).into_iter().collect()
            }
            _ => Vec::new(),
        }
    }

    /// User name and password of a login request (form or JSON).
    fn login(&self) -> Option<(String, String)> {
        let user = |n: &str| rx!(r"(?i)^(?:user(?:_?name)?|login|email|j_username|log|uid|account)$").is_match(n);
        let pass = |n: &str| is_password(n);
        if let Ok(Value::Object(o)) = serde_json::from_str::<Value>(&self.ex.req_body) {
            let get = |t: &dyn Fn(&str) -> bool| o.iter().find(|(k, _)| t(k)).and_then(|(_, v)| v.as_str()).map(String::from);
            return Some((get(&user)?, get(&pass)?));
        }
        let get = |t: &dyn Fn(&str) -> bool| self.params().iter().find(|p| t(&p.0)).map(|p| p.1.clone());
        Some((get(&user)?, get(&pass)?))
    }

    fn csp(&self) -> Vec<(String, Vec<String>)> {
        self.rh("content-security-policy").map(|p| p.split(';').filter_map(|d| {
            let mut w = d.split_whitespace();
            Some((w.next()?.to_ascii_lowercase(), w.map(|s| s.to_ascii_lowercase()).collect()))
        }).collect()).unwrap_or_default()
    }

    /// Host a form posts to ("" for this one) and the form's markup.
    fn forms(&self) -> Vec<(String, String)> {
        if !self.html() {
            return Vec::new();
        }
        rx!(r#"(?is)<form\b([^>]*)>.*?</form>"#).captures_iter(&self.ex.body).take(20).map(|c| {
            let host = rx!(r#"(?i)\baction=["']?(?:https?:)?//([^/"'\s>:?]+)"#).captures(&c[1]).map(|h| h[1].to_string()).unwrap_or_default();
            (host, c[0].replace("type=password", "type=\"password\"").replace("type='password'", "type=\"password\""))
        }).collect()
    }

    /// Hosts of other sites an element points to, when its attributes satisfy `test`.
    fn foreign(&self, re: &Regex, test: impl Fn(&str) -> bool) -> Vec<String> {
        if !self.html() {
            return Vec::new();
        }
        let mut out: Vec<String> = Vec::new();
        for c in re.captures_iter(&self.ex.body).take(200) {
            let h = c[2].to_ascii_lowercase();
            if !same_site(&h, &self.ex.host) && test(&format!("{} {}", &c[1], &c[3]).to_ascii_lowercase()) && !out.contains(&h) {
                out.push(h);
            }
        }
        out
    }
}

const CSP: &[&str] = &[
    "default-src", "script-src", "script-src-elem", "script-src-attr", "style-src", "style-src-elem", "style-src-attr", "img-src", "font-src", "connect-src", "media-src", "object-src", "frame-src", "child-src", "worker-src", "manifest-src", "prefetch-src", "fenced-frame-src", "base-uri", "form-action", "frame-ancestors",
    "navigate-to", "sandbox", "report-uri", "report-to", "upgrade-insecure-requests", "block-all-mixed-content", "require-trusted-types-for", "trusted-types", "require-sri-for", "plugin-types", "referrer", "reflected-xss", "webrtc", "script-src-v2",
];

fn floor(s: &str, n: usize) -> usize {
    let mut n = n.min(s.len());
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    n
}

fn clip(s: &str, n: usize) -> String {
    let t: String = s.chars().take(n).collect();
    if t.len() < s.len() { format!("{t}…") } else { t }
}

fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() + 0 && s.get(i + 1..i + 3).is_some_and(|h| u8::from_str_radix(h, 16).is_ok()) => {
                out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
                i += 2;
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Unusual enough that finding it in the page means it came from the request.
fn distinct(v: &str) -> bool {
    let n = v.len();
    if !(5..=2000).contains(&n) {
        return false;
    }
    let odd = v.bytes().any(|c| !c.is_ascii_alphanumeric());
    let digits = v.bytes().filter(|c| c.is_ascii_digit()).count();
    // plain words and small numbers ("search", "12345") are on most pages anyway
    odd && n >= 6 || (digits > 0 && digits < n && n >= 6) || n >= 14
}

fn is_session(n: &str) -> bool {
    rx!(r"(?i)^(?:__(?:host|secure)-)?(?:php_?sessid|j_?sessionid|asp\.net_sessionid|aspsessionid\w*|connect\.sid|laravel_session|cf(?:id|token)|_?(?:[a-z0-9]+[-_.])*sess(?:ion)?(?:[-_.]?(?:id|key|token))?|sid|ssid|auth(?:_?token)?|access_?token|\.aspxauth|\.aspnetcore\.(?:cookies|session)|remember_?me(?:_?token)?|jwt)$").is_match(n)
}

fn is_password(n: &str) -> bool {
    rx!(r"(?i)^(?:(?:user|new|old|current|login|j)_?)?(?:password|passwd|pwd|pass)\d?$").is_match(n)
}

fn url_like(v: &str) -> bool {
    v.starts_with("//") || v.contains("://") || v.starts_with('/') || v.to_ascii_lowercase().starts_with("javascript:")
}

/// Same registrable domain (last two labels, three for co.uk and friends).
pub fn same_site(a: &str, b: &str) -> bool {
    fn site(h: &str) -> String {
        let h = h.split(['/', ':', '?']).next().unwrap_or("").trim_end_matches('.').to_ascii_lowercase();
        let p: Vec<&str> = h.split('.').collect();
        if h.parse::<std::net::Ipv4Addr>().is_ok() || p.len() < 3 {
            return h;
        }
        let two = p[p.len() - 2].len() <= 3 && p[p.len() - 1].len() == 2;
        p[p.len() - if two { 3 } else { 2 }..].join(".")
    }
    site(a) == site(b)
}

/// Text ends inside a quoted attribute value: its name and the quote.
fn tail_attr(before: &str) -> Option<(String, char)> {
    let i = before.rfind('<')?;
    let tag = &before[i..];
    let c = rx!(r#"(?s)^<[a-zA-Z][^\s>]*(?:\s+[^\s=>"']+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'>]+))?)*\s+([^\s=>"']+)\s*=\s*(?:(")[^"]*|(')[^']*)$"#).captures(tag)?;
    Some((c[1].to_ascii_lowercase(), if c.get(2).is_some() { '"' } else { '\'' }))
}

/// Text ends right at the start of one of these attributes' values.
fn starts_attr(before: &str, names: &[&str]) -> bool {
    let c = rx!(r#"(?i)<[a-z][^<>]*\s([a-z:]+)\s*=\s*["']?$"#).captures(before);
    c.is_some_and(|c| names.contains(&c[1].to_ascii_lowercase().as_str()))
}

fn in_element(before: &str, after: &str, tag: &str) -> bool {
    let (b, a) = (before.to_ascii_lowercase(), after.to_ascii_lowercase());
    let Some(open) = b.rfind(&format!("<{tag}")) else { return false };
    let close = format!("</{tag}");
    // inside the text of the element, not in its own attributes
    !b[open..].contains(&close) && b[open..].contains('>') && (a.contains(&close) || !a.contains('<'))
}

fn weak_login(u: &str, p: &str) -> bool {
    const P: &[&str] = &["admin", "password", "123456", "12345678", "123456789", "1234", "12345", "qwerty", "letmein", "welcome", "welcome1", "changeme", "root", "toor", "test", "guest", "demo", "secret", "admin123", "admin1", "password1", "passw0rd", "p@ssw0rd", "tomcat", "s3cret", "manager", "default", "administrator"];
    let l = p.to_ascii_lowercase();
    P.contains(&l.as_str()) || (!p.is_empty() && p == u)
}

fn known_hash(v: &str) -> Option<String> {
    use md5::Digest;
    let v = v.to_ascii_lowercase();
    if !matches!(v.len(), 32 | 40) || !v.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let words = ["admin", "administrator", "user", "guest", "test", "root", "true", "false", "yes", "no", "demo", "password"].iter().map(|s| s.to_string()).chain((0..5000).map(|n| n.to_string()));
    for w in words {
        let h = if v.len() == 32 { hex(&md5::Md5::digest(&w)) } else { hex(&sha1::Sha1::digest(&w)) };
        if h == v {
            return Some(w);
        }
    }
    None
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn b64(s: &str) -> Option<Vec<u8>> {
    let s: String = s.trim_end_matches('=').chars().map(|c| match c { '-' => '+', '_' => '/', c => c }).collect();
    base64::engine::general_purpose::STANDARD_NO_PAD.decode(&s).ok().or_else(|| {
        let cfg = base64::engine::GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true).with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent);
        base64::engine::GeneralPurpose::new(&base64::alphabet::STANDARD, cfg).decode(s).ok()
    })
}

fn jwt(t: &str) -> Option<(Value, Value)> {
    let mut p = t.trim().split('.');
    let h = serde_json::from_slice(&b64(p.next()?)?).ok()?;
    let c = serde_json::from_slice(&b64(p.next()?)?).ok()?;
    p.next()?;
    Some((h, c))
}

// ---------------------------------------------------------------------------- validators

/// Secrets from tutorials, framework defaults and sample configurations.
pub(crate) const KNOWN: &[&str] = &[
    "secret", "your-256-bit-secret", "your-384-bit-secret", "your-512-bit-secret", "secretkey", "secret-key", "secret_key", "SECRET", "SECRET_KEY", "mysecret", "mysecretkey", "my-secret-key", "supersecret", "super-secret", "supersecretkey", "super_secret_key", "super-secret-key", "your-secret-key", "your_secret_key", "yoursecretkey",
    "jwt_secret", "jwtsecret", "jwt-secret", "JWT_SECRET", "jwt", "shhhhh", "shhhhhhared-secret", "keyboard cat", "keyboardcat", "changeme", "change-me", "changeit", "ChangeMe", "password", "123456", "12345678", "test", "testing", "dev", "development", "devkey", "dev-secret", "default", "admin", "key", "private", "token", "example_key", "topsecret",
    "s3cr3t", "somesecret", "some-secret", "session_secret", "session-secret", "cookie_secret", "cats", "qwerty", "passw0rd", "hello", "123", "1234", "a-string-secret-at-least-256-bits-long", "super-secret-jwt-token-with-at-least-32-characters-long", "CHANGE_ME", "CHANGEME", "not-a-secret", "thisisasecret", "ThisIsMySecret",
    "_5#y2L\"F4Q8z\\n\\xec]/", "_5#y2L\"F4Q8z\n\u{ec}]/", "192b9bdd22ab9ed4d12e236c78afcb9a393ec15f71bbf5dc987d54727823bcbf", "temporary_key", "YOUR_SECRET_KEY", "your_jwt_secret", "your-jwt-secret", "a_secret_key", "flask-secret", "flask_secret", "hmac_secret", "hmac-secret", "secret123", "iamasecret", "gradio", "superset",
];

fn mac256(k: &[u8], m: &[u8]) -> Vec<u8> {
    let mut h = <Hmac<sha2::Sha256> as Mac>::new_from_slice(k).unwrap();
    h.update(m);
    h.finalize().into_bytes().to_vec()
}
fn mac1(k: &[u8], m: &[u8]) -> Vec<u8> {
    let mut h = <Hmac<sha1::Sha1> as Mac>::new_from_slice(k).unwrap();
    h.update(m);
    h.finalize().into_bytes().to_vec()
}

fn luhn(d: &str) -> bool {
    let s: u32 = d.bytes().rev().filter(|c| c.is_ascii_digit()).enumerate().map(|(i, c)| {
        let n = (c - b'0') as u32;
        if i % 2 == 0 { n } else if n > 4 { n * 2 - 9 } else { n * 2 }
    }).sum();
    s % 10 == 0
}

fn digits(s: &str) -> Vec<i64> {
    s.bytes().filter(|c| c.is_ascii_digit()).map(|c| (c - b'0') as i64).collect()
}

fn weighted(d: &[i64], w: &[i64]) -> i64 {
    d.iter().zip(w).map(|(a, b)| a * b).sum()
}

fn mod97(s: &str) -> i64 {
    s.bytes().fold(0, |r, c| match c {
        b'0'..=b'9' => (r * 10 + (c - b'0') as i64) % 97,
        b'A'..=b'Z' => (r * 100 + (c - b'A' + 10) as i64) % 97,
        _ => r,
    })
}

/// Bits per character.
fn entropy(s: &str) -> f64 {
    let mut n = [0usize; 256];
    s.bytes().for_each(|c| n[c as usize] += 1);
    n.iter().filter(|c| **c > 0).map(|c| *c as f64 / s.len() as f64).map(|p| -p * p.log2()).sum()
}

fn placeholder(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    rx!(r"(?i)your|example|placeholder|change[-_ ]?me|changeit|insert|replace|dummy|sample|xxxx|\*\*\*|\.\.\.|<|>|\$\{|\{\{|%\w+%|process\.env|undefined|null|redacted|hidden|removed|todo|fixme|lorem|default|test[-_ ]?key|foobar|^[a-z]+$").is_match(s) || l.bytes().all(|c| Some(c) == l.bytes().next())
}

pub const VALIDATORS: &[&str] = &[
    "secret", "password", "fixed-login", "json", "bigip", "flask", "flask-known-secret", "express-known-secret", "jwt-known-secret", "jwt-service-role", "jwt-kubernetes", "jwt-kid", "jwt-local-issuer", "jwt-symmetric-oidc", "jwt-refresh", "ntlm", "basic-weak", "basic-any", "luhn", "iban", "ro-cnp", "es-dni", "it-cf", "fr-nir", "de-steuer", "nl-bsn", "be-rn", "pl-pesel", "pt-nif", "fi-hetu", "ch-ahv", "br-cpf", "br-cnpj", "in-aadhaar", "au-tfn", "cn-id",
    "tr-tckn", "bg-egn", "hr-oib", "cz-rc", "us-npi", "uk-nhs", "us-aba", "vin", "imei", "btc", "mrz", "long-number", "gps",
];

/// The evidence to show when `v` passes; None when it is not what it looks like.
pub fn valid(name: &str, v: &str) -> Option<String> {
    let ok = |b: bool| b.then(|| v.to_string());
    let d = digits(v);
    let n = d.len();
    let same = !d.is_empty() && d.iter().all(|x| *x == d[0]);
    match name {
        "secret" => ok(v.len() >= 8 && !placeholder(v) && entropy(v) > 2.8 && v.bytes().any(|c| c.is_ascii_digit() || !c.is_ascii_alphanumeric())),
        // password === 'string' compares a type, not a password
        "fixed-login" => ok(!rx!(r#"["'](?:string|number|object|boolean|function|undefined|null|true|false|password|text|required|empty|invalid|hidden)["']$"#).is_match(v)),
        "password" => ok(v.len() >= 4 && !placeholder(v) && !v.contains(['(', ')', ' ', '{', '}', '[', ']', '+', ';']) && !rx!(r"(?i)^(?:password|passwd|pass|pwd|true|false|none|text|required|string|current|new|off|on)\b").is_match(v)),
        "json" => {
            let b = b64(&decode(v))?;
            let j: Value = serde_json::from_slice(&b).ok()?;
            (j.is_object() || j.is_array()).then(|| clip(&j.to_string(), 200))
        }
        // BIG-IP keeps the server's address in the cookie, as little-endian numbers
        "bigip" => {
            let mut p = v.split('.');
            let (ip, port): (u32, u16) = (p.next()?.parse().ok()?, p.next()?.parse().ok()?);
            (ip > 0xffffff || ip & 0xff == 10).then(|| format!("{}:{}", std::net::Ipv4Addr::from(ip.swap_bytes()), port.swap_bytes()))
        }
        "flask" => {
            let mut b = b64(v.trim_start_matches('.').split('.').next()?)?;
            if v.starts_with('.') {
                use std::io::Read;
                let mut o = Vec::new();
                flate2::read::ZlibDecoder::new(&b[..]).take(20_000).read_to_end(&mut o).ok()?;
                b = o;
            }
            let j: Value = serde_json::from_slice(&b).ok()?;
            j.is_object().then(|| clip(&j.to_string(), 200))
        }
        "flask-known-secret" => {
            valid("flask", v)?;
            let (msg, sig) = v.rsplit_once('.')?;
            let sig = b64(sig)?;
            KNOWN.iter().find(|k| mac1(&mac1(k.as_bytes(), b"cookie-session"), msg.as_bytes()) == sig).map(|k| k.to_string())
        }
        "express-known-secret" => {
            let v = decode(v);
            let (id, sig) = v.strip_prefix("s:").unwrap_or(&v).split_once('.')?;
            let sig = b64(sig)?;
            KNOWN.iter().find(|k| mac256(k.as_bytes(), id.as_bytes()) == sig).map(|k| k.to_string())
        }
        "jwt-known-secret" => {
            let (h, _) = jwt(v)?;
            let (msg, sig) = v.rsplit_once('.')?;
            let sig = b64(sig)?;
            (h["alg"] == "HS256").then_some(())?;
            KNOWN.iter().find(|k| mac256(k.as_bytes(), msg.as_bytes()) == sig).map(|k| k.to_string())
        }
        "jwt-service-role" => {
            let (_, p) = jwt(v)?;
            (p["role"] == "service_role").then(|| format!("role service_role, project {}", p["ref"].as_str().unwrap_or("?")))
        }
        "jwt-kubernetes" => {
            let (_, p) = jwt(v)?;
            let sa = p["kubernetes.io/serviceaccount/service-account.name"].as_str().map(String::from).or_else(|| p["sub"].as_str().filter(|s| s.starts_with("system:serviceaccount:")).map(String::from))?;
            Some(sa)
        }
        "jwt-kid" => {
            let (h, _) = jwt(v)?;
            let k = h["kid"].as_str()?;
            (rx!(r"\.\./|^/|\\|'|\.(?:pem|key|pub|crt)$|://|\s").is_match(k)).then(|| k.to_string())
        }
        "jwt-local-issuer" => {
            let (_, p) = jwt(v)?;
            let i = p["iss"].as_str()?;
            rx!(r"(?i)localhost|127\.0\.0\.1|\b10\.\d+\.\d+\.\d+|192\.168\.|\.local\b|\.internal\b|staging|\bdev[-.]").is_match(i).then(|| i.to_string())
        }
        "jwt-symmetric-oidc" => {
            let (h, p) = jwt(v)?;
            (h["alg"].as_str()?.starts_with("HS") && p["iss"].as_str().is_some_and(|i| i.starts_with("https://")) && !p["aud"].is_null()).then(|| format!("{} for {}", h["alg"].as_str().unwrap_or(""), p["iss"].as_str().unwrap_or("")))
        }
        "jwt-refresh" => {
            let (_, p) = jwt(v)?;
            let r = |k: &str| p[k].as_str().is_some_and(|s| s.eq_ignore_ascii_case("refresh") || s.eq_ignore_ascii_case("refresh_token"));
            (r("typ") || r("type") || r("token_type") || r("token_use")).then(|| clip(v, 40))
        }
        // the names in an NTLM challenge: computer, domain, forest
        "ntlm" => {
            let b = b64(v)?;
            (b.starts_with(b"NTLMSSP\0") && b.len() > 48 && b[8] == 2).then_some(())?;
            let u16le = |o: usize| b.get(o..o + 2).map(|x| u16::from_le_bytes([x[0], x[1]]) as usize);
            let (len, mut at) = (u16le(40)?, u16le(44)?);
            let end = (at + len).min(b.len());
            let mut out = Vec::new();
            while at + 4 <= end {
                let (t, l) = (u16le(at)?, u16le(at + 2)?);
                let raw = b.get(at + 4..at + 4 + l)?;
                let label = match t { 1 => "computer", 2 => "domain", 3 => "DNS name", 4 => "DNS domain", 5 => "forest", _ => "" };
                if !label.is_empty() {
                    let s: Vec<u16> = raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                    out.push(format!("{label} {}", String::from_utf16_lossy(&s)));
                }
                at += 4 + l;
                if t == 0 {
                    break;
                }
            }
            (!out.is_empty()).then(|| out.join(", "))
        }
        "basic-any" | "basic-weak" => {
            let t = String::from_utf8(b64(v)?).ok()?;
            let (u, p) = t.split_once(':')?;
            (!t.chars().any(char::is_control) && (name == "basic-any" || weak_login(u, p))).then(|| t.clone())
        }
        "luhn" => ok(!same && luhn(v)),
        "iban" => {
            let s: String = v.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
            let len = match s.get(..2)? {
                "AT" | "BA" | "EE" | "KZ" | "LT" | "LU" | "XK" => 20, "BE" => 16, "BG" | "BH" | "CR" | "DE" | "GB" | "GE" | "IE" | "ME" | "RS" | "VA" => 22, "CH" | "HR" | "LI" | "LV" => 21, "CY" | "HU" | "LB" | "PL" | "BY" | "AL" | "DO" | "GT" | "SV" => 28, "CZ" | "ES" | "MD" | "PK" | "RO" | "SA" | "SE" | "SK" | "TN" | "AD" | "VG" => 24,
                "DK" | "FI" | "FO" | "GL" | "NL" => 18, "FR" | "GR" | "IT" | "MC" | "SM" | "MR" => 27, "NO" => 15, "SI" | "MK" => 19, "PT" => 25, "TR" => 26, "AE" | "IL" => 23, "BR" | "PS" | "QA" | "UA" | "AZ" | "IS" | "KW" | "JO" | "MT" | "MU" | "TL" => s.len(), _ => return None,
            };
            let turned = format!("{}{}", s.get(4..)?, &s[..4]);
            ok(s.len() == len && len >= 15 && mod97(&turned) == 1)
        }
        "ro-cnp" => {
            let c = weighted(&d, &[2, 7, 9, 1, 4, 6, 3, 5, 8, 2, 7, 9]) % 11;
            ok(n == 13 && (1..=8).contains(&d[0]) && (1..=12).contains(&(d[3] * 10 + d[4])) && d[12] == if c == 10 { 1 } else { c })
        }
        "es-dni" => {
            let u = v.to_ascii_uppercase();
            let num = u.replacen('X', "0", 1).replacen('Y', "1", 1).replacen('Z', "2", 1);
            let num = if u.starts_with(['X', 'Y', 'Z']) { num } else { u.clone() };
            let v2: usize = num.get(..8)?.parse().ok()?;
            ok(u.chars().last() == b"TRWAGMYFPDXBNJZSQVHLCKE".get(v2 % 23).map(|c| *c as char))
        }
        "it-cf" => {
            const ODD: [u32; 26] = [1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23];
            let u = v.to_ascii_uppercase();
            let b = u.as_bytes();
            (b.len() == 16).then_some(())?;
            let i = |c: u8| if c.is_ascii_digit() { (c - b'0') as usize } else { (c - b'A') as usize };
            let s: u32 = b[..15].iter().enumerate().map(|(k, c)| if k % 2 == 0 { ODD[i(*c)] } else { i(*c) as u32 }).sum();
            ok(b[15] == b'A' + (s % 26) as u8)
        }
        "fr-nir" => {
            let k: String = v.chars().filter(char::is_ascii_digit).collect();
            (k.len() == 15).then_some(())?;
            let (a, b): (u64, u64) = (k[..13].parse().ok()?, k[13..].parse().ok()?);
            ok(97 - a % 97 == b)
        }
        "de-steuer" => {
            (n == 11 && d[0] != 0).then_some(())?;
            let mut p = 10;
            for x in &d[..10] {
                let mut s = (x + p) % 10;
                if s == 0 { s = 10 }
                p = s * 2 % 11;
            }
            let c = 11 - p;
            let mut most = [0; 10];
            d[..10].iter().for_each(|x| most[*x as usize] += 1);
            ok(d[10] == c % 10 && (2..=3).contains(most.iter().max()?))
        }
        "nl-bsn" => ok(n == 9 && !same && (weighted(&d[..8], &[9, 8, 7, 6, 5, 4, 3, 2]) - d[8]) % 11 == 0),
        "be-rn" => {
            let k: String = v.chars().filter(char::is_ascii_digit).collect();
            (k.len() == 11).then_some(())?;
            let (a, b): (u64, u64) = (k[..9].parse().ok()?, k[9..].parse().ok()?);
            ok(97 - a % 97 == b || 97 - (2_000_000_000 + a) % 97 == b)
        }
        "pl-pesel" => ok(n == 11 && !same && (10 - weighted(&d, &[1, 3, 7, 9, 1, 3, 7, 9, 1, 3]) % 10) % 10 == d[10]),
        "pt-nif" => {
            (n == 9 && !same).then_some(())?;
            let c = 11 - weighted(&d, &[9, 8, 7, 6, 5, 4, 3, 2]) % 11;
            ok(d[8] == if c >= 10 { 0 } else { c })
        }
        "fi-hetu" => {
            let k = format!("{}{}", v.get(..6)?, v.get(7..10)?);
            ok(v.as_bytes().get(10) == b"0123456789ABCDEFHJKLMNPRSTUVWXY".get(k.parse::<usize>().ok()? % 31))
        }
        "ch-ahv" => ok(n == 13 && v.starts_with("756") && (10 - weighted(&d, &[1, 3, 1, 3, 1, 3, 1, 3, 1, 3, 1, 3]) % 10) % 10 == d[12]),
        "br-cpf" | "br-cnpj" => {
            let (len, w): (usize, &[i64]) = if name == "br-cpf" { (11, &[11, 10, 9, 8, 7, 6, 5, 4, 3, 2]) } else { (14, &[6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]) };
            (n == len && !same).then_some(())?;
            let c = |k: usize| { let r = weighted(&d[..k], &w[len - 1 - k..]) % 11; if r < 2 { 0 } else { 11 - r } };
            ok(d[len - 2] == c(len - 2) && d[len - 1] == c(len - 1))
        }
        "in-aadhaar" => {
            const D: [[usize; 10]; 10] = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6], [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1], [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4], [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]];
            const P: [[usize; 10]; 8] = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2], [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1], [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]];
            ok(n == 12 && d[0] > 1 && d.iter().rev().enumerate().fold(0, |c, (i, x)| D[c][P[i % 8][*x as usize]]) == 0)
        }
        "au-tfn" => ok(n == 9 && !same && weighted(&d, &[1, 4, 3, 7, 5, 8, 6, 9, 10]) % 11 == 0),
        "cn-id" => {
            (v.len() == 18).then_some(())?;
            let s = weighted(&digits(&v[..17]), &[7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]) % 11;
            ok(v.to_ascii_uppercase().as_bytes()[17] == b"10X98765432"[s as usize])
        }
        "tr-tckn" => {
            (n == 11 && d[0] != 0).then_some(())?;
            let odd = d[0] + d[2] + d[4] + d[6] + d[8];
            let even = d[1] + d[3] + d[5] + d[7];
            ok(d[9] == (odd * 7 - even).rem_euclid(10) && d[10] == d[..10].iter().sum::<i64>() % 10)
        }
        "bg-egn" => ok(n == 10 && !same && weighted(&d, &[2, 4, 8, 5, 10, 9, 7, 3, 6]) % 11 % 10 == d[9]),
        "hr-oib" => {
            (n == 11 && !same).then_some(())?;
            let mut a = 10;
            for x in &d[..10] {
                a = (a + x) % 10;
                if a == 0 { a = 10 }
                a = a * 2 % 11;
            }
            ok((11 - a) % 10 == d[10])
        }
        "cz-rc" => {
            let k: u64 = v.chars().filter(char::is_ascii_digit).collect::<String>().parse().ok()?;
            ok(n == 10 && k % 11 == 0)
        }
        "us-npi" => ok(n == 10 && matches!(d[0], 1 | 2) && luhn(&format!("80840{v}"))),
        "uk-nhs" => {
            (n == 10 && !same).then_some(())?;
            let c = 11 - weighted(&d, &[10, 9, 8, 7, 6, 5, 4, 3, 2]) % 11;
            ok(c != 10 && d[9] == c % 11)
        }
        "us-aba" => ok(n == 9 && !same && weighted(&d, &[3, 7, 1, 3, 7, 1, 3, 7, 1]) % 10 == 0),
        "vin" => {
            const W: [i64; 17] = [8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2];
            let u = v.to_ascii_uppercase();
            (u.len() == 17).then_some(())?;
            let s: i64 = u.bytes().zip(W).map(|(c, w)| w * match c { b'0'..=b'9' => (c - b'0') as i64, b'A'..=b'H' => (c - b'A' + 1) as i64, b'J'..=b'R' => (c - b'J' + 1) as i64, _ => (c - b'S' + 2) as i64 }).sum::<i64>() % 11;
            ok(u.as_bytes()[8] == if s == 10 { b'X' } else { b'0' + s as u8 })
        }
        "imei" => ok(n == 15 && !same && luhn(v)),
        // base58check, or bech32 by its alphabet and length
        "btc" => {
            if v.starts_with("bc1") {
                return ok(v[3..].bytes().all(|c| b"qpzry9x8gf2tvdw0s3jn54khce6mua7l".contains(&c)) && matches!(v.len(), 42 | 62));
            }
            use sha2::Digest;
            let mut out = [0u8; 25];
            for c in v.bytes() {
                let mut x = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".iter().position(|a| *a == c)?;
                for b in out.iter_mut().rev() {
                    x += *b as usize * 58;
                    *b = x as u8;
                    x >>= 8;
                }
                (x == 0).then_some(())?;
            }
            ok(sha2::Sha256::digest(sha2::Sha256::digest(&out[..21]))[..4] == out[21..])
        }
        // passport: the document number and its check digit
        "mrz" => {
            let l = v.lines().last()?.trim();
            let c: i64 = l.get(..9)?.bytes().zip([7, 3, 1].iter().cycle()).map(|(c, w)| w * match c { b'0'..=b'9' => (c - b'0') as i64, b'A'..=b'Z' => (c - b'A' + 10) as i64, _ => 0 }).sum();
            (l.as_bytes().get(9)? == &(b'0' + (c % 10) as u8)).then(|| l[..10].to_string())
        }
        "long-number" => ok(!same && n >= 6),
        "gps" => ok(v.split(',').count() >= 2 || !v.is_empty()),
        _ => None,
    }
}

/// Secret names used by the tests to build signed examples.
#[cfg(test)]
pub fn sign_for_tests(kind: &str, msg: &str, key: &str) -> String {
    let e = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    match kind {
        "jwt" => {
            let (h, p) = msg.split_once('|').unwrap();
            let m = format!("{}.{}", e.encode(h), e.encode(p));
            format!("{m}.{}", e.encode(mac256(key.as_bytes(), m.as_bytes())))
        }
        "flask" => {
            let m = format!("{}.ZxYwVu", e.encode(msg));
            format!("{m}.{}", e.encode(mac1(&mac1(key.as_bytes(), b"cookie-session"), m.as_bytes())))
        }
        "express" => format!("s%3A{msg}.{}", base64::engine::general_purpose::STANDARD_NO_PAD.encode(mac256(key.as_bytes(), msg.as_bytes())).replace('+', "%2B").replace('/', "%2F")),
        "b64" => base64::engine::general_purpose::STANDARD.encode(msg),
        "b64u" => e.encode(msg),
        _ => panic!("{kind}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksums() {
        for (n, good, bad) in [
            ("fixed-login", "pwd == \"s3sam0\"", "password === 'string'"),
            ("iban", "RO49AAAA1B31007593840000", "RO49AAAA1B31007593840001"),
            ("iban", "DE89 3704 0044 0532 0130 00", "DE89 3704 0044 0532 0130 01"),
            ("iban", "GB82WEST12345698765432", "GB82WEST12345698765433"),
            ("es-dni", "12345678Z", "12345678A"),
            ("es-dni", "X1234567L", "X1234567A"),
            ("it-cf", "RSSMRA85T10A562S", "RSSMRA85T10A562T"),
            ("nl-bsn", "111222333", "111222334"),
            ("pl-pesel", "44051401359", "44051401358"),
            ("fi-hetu", "131052-308T", "131052-308U"),
            ("ch-ahv", "756.9217.0769.85", "756.9217.0769.86"),
            ("br-cpf", "529.982.247-25", "529.982.247-26"),
            ("br-cnpj", "11.222.333/0001-81", "11.222.333/0001-82"),
            ("au-tfn", "123456782", "123456783"),
            ("cn-id", "11010519491231002X", "110105194912310021"),
            ("tr-tckn", "10000000146", "10000000147"),
            ("us-npi", "1234567893", "1234567894"),
            ("uk-nhs", "9434765919", "9434765918"),
            ("us-aba", "021000021", "021000022"),
            ("vin", "1M8GDM9AXKP042788", "1M8GDM9A1KP042788"),
            ("btc", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb"),
            ("de-steuer", "86095742719", "86095742718"),
            ("hr-oib", "69435151530", "69435151531"),
            ("fr-nir", "255081416802538", "255081416802539"),
            ("pt-nif", "123456789", "123456780"),
            ("bg-egn", "7523169263", "7523169264"),
        ] {
            assert!(VALIDATORS.contains(&n));
            assert!(valid(n, good).is_some(), "{n} {good}");
            assert!(valid(n, bad).is_none(), "{n} {bad}");
        }
    }

    #[test]
    fn decoding() {
        assert_eq!(valid("bigip", "1677787402.36895.0000").as_deref(), Some("10.1.1.100:8080"));
        assert!(valid("secret", "your-secret-key-here").is_none());
        assert!(valid("secret", "k9$Lm2!xQ7vB").is_some());
        assert!(same_site("cdn.shop.co.uk", "www.shop.co.uk"));
        assert!(!same_site("a.co.uk", "b.co.uk"));
        assert!(!same_site("cdn.example", "shop.example"));
        assert_eq!(known_hash("21232f297a57a5a743894a0e4a801fc3").as_deref(), Some("admin"));
    }
}
