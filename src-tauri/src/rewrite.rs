//! Match & Replace: rules that rewrite proxied traffic on the fly (like Burp's proxy rules).
//!
//! Rule types work on one part of a message:
//!  * `req_header` / `resp_header` — each header line ("Name: value") on its own, so `^` / `$`
//!    anchor to the line. An empty *match* adds *replace* as a new header; a line that ends up
//!    empty is removed (match `^Content-Security-Policy:.*$`, replace with nothing).
//!  * `req_first` / `resp_first` — the request line / status line.
//!  * `req_body` / `resp_body` — the body, decoded first (chunked / gzip / deflate / br). When a
//!    body rule changes something the message is re-framed with a Content-Length and no
//!    Content-Encoding / Transfer-Encoding.
//!
//! Literal matches are case-sensitive; regexes use Rust syntax (`(?i)` for case-insensitive)
//! and `$1` in *replace* refers to capture groups.

use regex::bytes::{NoExpand as BytesNoExpand, Regex as BytesRegex};
use regex::{NoExpand, Regex};
use serde::{Deserialize, Serialize};

use crate::http::{self, Head};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct MatchRule {
    pub enabled: bool,
    /// req_header | req_body | req_first | resp_header | resp_body | resp_first
    pub kind: String,
    #[serde(rename = "match")]
    pub pattern: String,
    pub replace: String,
    pub regex: bool,
    pub comment: String,
}

impl Default for MatchRule {
    fn default() -> Self {
        Self { enabled: true, kind: "req_header".into(), pattern: String::new(), replace: String::new(), regex: false, comment: String::new() }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    Request,
    Response,
}

impl MatchRule {
    fn applies(&self, dir: Dir) -> bool {
        self.enabled && self.kind.starts_with(if dir == Dir::Request { "req_" } else { "resp_" })
    }
    fn part(&self) -> &str {
        self.kind.split_once('_').map(|x| x.1).unwrap_or("")
    }
}

/// Checks every rule's regex (used when saving settings).
pub fn validate(rules: &[MatchRule]) -> Result<(), String> {
    for (i, r) in rules.iter().enumerate() {
        if !matches!(r.kind.as_str(), "req_header" | "req_body" | "req_first" | "resp_header" | "resp_body" | "resp_first") {
            return Err(format!("Match & Replace rule {}: unknown type “{}”", i + 1, r.kind));
        }
        if r.regex && !r.pattern.is_empty() {
            Regex::new(&r.pattern).map_err(|e| format!("Match & Replace rule {}: invalid regex: {e}", i + 1))?;
        }
    }
    Ok(())
}

fn replace_text(rule: &MatchRule, text: &str) -> String {
    if rule.regex {
        match Regex::new(&rule.pattern) {
            Ok(re) => re.replace_all(text, rule.replace.as_str()).into_owned(),
            Err(_) => text.to_string(),
        }
    } else if rule.pattern.is_empty() {
        text.to_string()
    } else {
        Regex::new(&regex::escape(&rule.pattern)).map(|re| re.replace_all(text, NoExpand(&rule.replace)).into_owned()).unwrap_or_else(|_| text.to_string())
    }
}

fn replace_bytes(rule: &MatchRule, body: &[u8]) -> Vec<u8> {
    if rule.pattern.is_empty() {
        return body.to_vec();
    }
    let pat = if rule.regex { rule.pattern.clone() } else { regex::escape(&rule.pattern) };
    match BytesRegex::new(&pat) {
        Ok(re) if rule.regex => re.replace_all(body, rule.replace.as_bytes()).into_owned(),
        Ok(re) => re.replace_all(body, BytesNoExpand(rule.replace.as_bytes())).into_owned(),
        Err(_) => body.to_vec(),
    }
}

/// Applies the rules for one direction. Returns the rewritten message, or None when nothing
/// changed (so callers can keep the original bytes untouched).
pub fn apply(rules: &[MatchRule], dir: Dir, raw: &[u8]) -> Option<Vec<u8>> {
    let active: Vec<&MatchRule> = rules.iter().filter(|r| r.applies(dir)).collect();
    if active.is_empty() {
        return None;
    }
    let split = http::split_head(raw);
    let head_text = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut lines: Vec<String> = head_text.split('\n').map(|l| l.trim_end_matches('\r').to_string()).filter(|l| !l.is_empty()).collect();
    if lines.is_empty() {
        return None;
    }
    let original_lines = lines.clone();

    // head: first line + header lines
    for r in &active {
        match r.part() {
            "first" => lines[0] = replace_text(r, &lines[0]),
            "header" => {
                if r.pattern.is_empty() {
                    if !r.replace.trim().is_empty() {
                        lines.push(r.replace.clone());
                    }
                } else {
                    let first = lines[0].clone();
                    let mut out = vec![first];
                    for l in lines.iter().skip(1) {
                        let nl = replace_text(r, l);
                        // a replacement may produce several lines ("A: 1\r\nB: 2") or none
                        for piece in nl.split(['\n']).map(|p| p.trim_end_matches('\r')) {
                            if !piece.trim().is_empty() {
                                out.push(piece.to_string());
                            }
                        }
                    }
                    lines = out;
                }
            }
            _ => {}
        }
    }

    // body
    let body_rules: Vec<&&MatchRule> = active.iter().filter(|r| r.part() == "body").collect();
    let mut body_changed = false;
    let mut body = raw[split..].to_vec();
    if !body_rules.is_empty() && !body.is_empty() {
        let head = Head::parse(&raw[..split]);
        let (decoded, _) = http::decode_body(&head, &body);
        let mut b = decoded.clone();
        for r in body_rules {
            b = replace_bytes(r, &b);
        }
        if b != decoded {
            body = b;
            body_changed = true;
        }
    }

    if lines == original_lines && !body_changed {
        return None;
    }
    if body_changed {
        // re-frame: identity encoding, exact Content-Length
        lines.retain(|l| {
            let name = l.split_once(':').map(|(k, _)| k.trim().to_ascii_lowercase()).unwrap_or_default();
            !matches!(name.as_str(), "content-length" | "transfer-encoding" | "content-encoding")
        });
        lines.push(format!("Content-Length: {}", body.len()));
    }
    let mut out = lines.join("\r\n").into_bytes();
    out.extend_from_slice(b"\r\n\r\n");
    out.extend_from_slice(&body);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(kind: &str, pattern: &str, replace: &str, regex: bool) -> MatchRule {
        MatchRule { enabled: true, kind: kind.into(), pattern: pattern.into(), replace: replace.into(), regex, comment: String::new() }
    }
    fn s(v: Vec<u8>) -> String {
        String::from_utf8(v).unwrap()
    }

    #[test]
    fn swap_cookie_add_and_remove_headers() {
        let req = b"GET / HTTP/1.1\r\nHost: a\r\nCookie: session=ME; theme=dark\r\nIf-None-Match: \"x\"\r\n\r\n";
        let rules = vec![
            rule("req_header", r"session=[^;]*", "session=OTHER", true),
            rule("req_header", "", "X-Forwarded-For: 127.0.0.1", false),
            rule("req_header", r"^If-None-Match:.*$", "", true),
            rule("resp_header", "", "X-Never: applied", false), // other direction
        ];
        let out = s(apply(&rules, Dir::Request, req).unwrap());
        assert_eq!(out, "GET / HTTP/1.1\r\nHost: a\r\nCookie: session=OTHER; theme=dark\r\nX-Forwarded-For: 127.0.0.1\r\n\r\n");
    }

    #[test]
    fn remove_csp_and_rewrite_compressed_body() {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(b"<script>var admin = false;</script>").unwrap();
        let z = gz.finish().unwrap();
        let mut resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Security-Policy: default-src 'self'\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n", z.len()).into_bytes();
        resp.extend_from_slice(&z);
        let rules = vec![rule("resp_header", "(?i)^content-security-policy:.*$", "", true), rule("resp_body", "admin = false", "admin = true", false)];
        let out = s(apply(&rules, Dir::Response, &resp).unwrap());
        assert_eq!(out, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 34\r\n\r\n<script>var admin = true;</script>");
    }

    #[test]
    fn untouched_when_nothing_matches_and_disabled_rules_skip() {
        let req = b"GET /a HTTP/1.1\r\nHost: a\r\n\r\n";
        let mut r = rule("req_first", "/a", "/b", false);
        assert_eq!(s(apply(&[r.clone()], Dir::Request, req).unwrap()), "GET /b HTTP/1.1\r\nHost: a\r\n\r\n");
        r.enabled = false;
        assert!(apply(&[r], Dir::Request, req).is_none());
        assert!(apply(&[rule("req_body", "zzz", "y", false)], Dir::Request, req).is_none());
    }

    #[test]
    fn regex_groups_and_literal_dollar() {
        let req = b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 13\r\n\r\nuser=alice&x=";
        let out = s(apply(&[rule("req_body", r"user=(\w+)", "user=$1-admin", true)], Dir::Request, req).unwrap());
        assert!(out.ends_with("Content-Length: 19\r\n\r\nuser=alice-admin&x="), "{out}");
        let out = s(apply(&[rule("req_body", "x=", "x=$1", false)], Dir::Request, req).unwrap());
        assert!(out.ends_with("user=alice&x=$1"), "{out}");
    }

    #[test]
    fn validation() {
        assert!(validate(&[rule("req_header", "(", "", true)]).is_err());
        assert!(validate(&[rule("nope", "", "", false)]).is_err());
        assert!(validate(&[rule("resp_body", "(", "", false)]).is_ok());
    }
}
