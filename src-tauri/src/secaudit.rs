//! Passive half of the Security headers page: the security-relevant response headers History
//! already holds for a host — every Set-Cookie it sent, the CSP of each page (to spot nonce reuse
//! and pages without a policy), HSTS, CORS and framing headers — without sending anything.

use serde::Serialize;

use crate::engine::Engine;
use crate::http::{self, Head};

/// Headers worth keeping (lower case).
const KEEP: &[&str] = &[
    "set-cookie",
    "content-security-policy",
    "content-security-policy-report-only",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-embedder-policy",
    "cross-origin-resource-policy",
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-xss-protection",
    "content-type",
];

#[derive(Serialize, Clone)]
pub struct Seen {
    pub id: u64,
    pub url: String,
    pub status: u16,
    pub tls: bool,
    pub headers: Vec<(String, String)>,
    /// first 64 KB of an HTML body (for <meta> CSP and inline scripts / nonces)
    pub html: Option<String>,
}

/// Up to `limit` recent responses of one origin (`host`, and `port` when given) from History, newest first.
/// Same host on another port is another origin: its CSP and cookies are not this one's.
pub fn host_responses(eng: &Engine, host: &str, port: Option<u16>, limit: usize) -> Vec<Seen> {
    let host = host.to_ascii_lowercase();
    let ids: Vec<(u64, bool)> = eng
        .summaries()
        .into_iter()
        .rev()
        .filter(|s| s.status.is_some() && s.host.eq_ignore_ascii_case(&host) && port.map_or(true, |p| s.port == p))
        .take(limit.min(2000))
        .map(|s| (s.id, s.tls))
        .collect();
    let mut out = Vec::new();
    for (id, tls) in ids {
        let Some(Some((resp, url))) = eng.with_entry(id, |e| e.response.clone().map(|r| (r, format!("{}{}", e.target.origin(), e.summary().full_path())))) else { continue };
        let bs = http::split_head(&resp).min(resp.len());
        let head = Head::parse(&resp[..bs]);
        let status = std::str::from_utf8(&resp[..bs.min(20)]).ok().and_then(|l| l.split_whitespace().nth(1)).and_then(|s| s.parse().ok()).unwrap_or(0);
        let headers: Vec<(String, String)> = head.headers.iter().filter(|(k, _)| KEEP.contains(&k.to_ascii_lowercase().as_str())).map(|(k, v)| (k.to_ascii_lowercase(), v.clone())).collect();
        let html = head.get("content-type").filter(|c| c.to_ascii_lowercase().contains("html")).map(|_| {
            let (body, _) = http::decode_body(&head, &resp[bs..]);
            String::from_utf8_lossy(&body[..body.len().min(64 * 1024)]).into_owned()
        });
        out.push(Seen { id, url, status, tls, headers, html });
    }
    out
}

/// Origins (host, https?, port) in History with how many responses each has (for the host list).
pub fn hosts(eng: &Engine) -> Vec<(String, bool, u16, usize)> {
    let mut map: std::collections::BTreeMap<(String, bool, u16), usize> = std::collections::BTreeMap::new();
    for s in eng.summaries() {
        if s.status.is_some() {
            *map.entry((s.host.to_ascii_lowercase(), s.tls, s.port)).or_insert(0) += 1;
        }
    }
    map.into_iter().map(|((h, tls, port), n)| (h, tls, port, n)).collect()
}
