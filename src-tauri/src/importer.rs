//! Imports traffic into History from
//!  * Burp Suite "Save items" XML (Proxy history / Target → right-click → Save items), with
//!    base64-encoded or raw request/response, comments kept;
//!  * HAR 1.2 (browser DevTools "Save all as HAR", ZAP, Charles, Fiddler…), with timestamps.
//! Optionally runs the passive checks and JS recon on what was imported, like live traffic.

use std::path::Path;

use anyhow::{anyhow, bail, Result};
use base64::Engine as _;
use memchr::memmem;
use serde::Serialize;
use serde_json::Value;
use tauri::Emitter;

use crate::engine::{Engine, EntryState};
use crate::http::{self, Target};

#[derive(Serialize, Debug, Default, Clone)]
pub struct ImportStats {
    pub format: String,
    pub imported: usize,
    pub skipped: usize,
    pub analyzed: usize,
}

/// One parsed exchange, ready to be added to History.
#[derive(Debug, Clone)]
pub struct Item {
    pub target: Target,
    pub request: Vec<u8>,
    pub response: Option<Vec<u8>>,
    pub comment: String,
    pub time_ms: Option<u64>,
    pub duration_ms: Option<u64>,
}

pub fn parse(bytes: &[u8]) -> Result<(String, Vec<Item>, usize)> {
    let start = bytes.iter().position(|b| !b.is_ascii_whitespace() && *b != 0xEF && *b != 0xBB && *b != 0xBF).unwrap_or(0);
    match bytes.get(start) {
        Some(b'<') => {
            let (items, skipped) = parse_burp(bytes)?;
            Ok(("Burp XML".into(), items, skipped))
        }
        Some(b'{') => {
            let (items, skipped) = parse_har(&bytes[start..])?;
            Ok(("HAR".into(), items, skipped))
        }
        _ => bail!("Unrecognised file — expected a Burp Suite XML export (Save items) or a HAR file"),
    }
}

// ---------------------------------------------------------------------------- Burp XML

fn xml_unescape(s: &[u8]) -> Vec<u8> {
    let t = String::from_utf8_lossy(s);
    if !t.contains('&') {
        return s.to_vec();
    }
    t.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&#13;", "\r").replace("&#10;", "\n").replace("&amp;", "&").into_bytes()
}

/// (attributes, content) of the first `<name …>…</name>` in `item`; CDATA unwrapped.
fn tag<'a>(item: &'a [u8], name: &str) -> Option<(&'a [u8], Vec<u8>)> {
    let open = format!("<{name}");
    let close = format!("</{name}>");
    let mut from = 0;
    let start = loop {
        let i = from + memmem::find(&item[from..], open.as_bytes())?;
        match item.get(i + open.len()) {
            Some(b'>') | Some(b' ') | Some(b'\t') | Some(b'\r') | Some(b'\n') | Some(b'/') => break i,
            _ => from = i + open.len(),
        }
    };
    let gt = start + memmem::find(&item[start..], b">")?;
    let attrs = &item[start + open.len()..gt];
    if attrs.ends_with(b"/") {
        return Some((attrs, Vec::new()));
    }
    let body_start = gt + 1;
    let rest = &item[body_start..];
    if rest.starts_with(b"<![CDATA[") {
        let inner = &rest[9..];
        let end = memmem::find(inner, format!("]]>{close}").as_bytes()).or_else(|| memmem::find(inner, b"]]>"))?;
        return Some((attrs, inner[..end].to_vec()));
    }
    let end = memmem::find(rest, close.as_bytes())?;
    Some((attrs, xml_unescape(&rest[..end])))
}

fn text(item: &[u8], name: &str) -> String {
    tag(item, name).map(|(_, c)| String::from_utf8_lossy(&c).trim().to_string()).unwrap_or_default()
}

fn message(item: &[u8], name: &str) -> Result<Option<Vec<u8>>> {
    let Some((attrs, content)) = tag(item, name) else { return Ok(None) };
    if content.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(None);
    }
    let b64 = String::from_utf8_lossy(attrs).replace(' ', "").contains("base64=\"true\"");
    if b64 {
        let clean: Vec<u8> = content.into_iter().filter(|b| !b.is_ascii_whitespace()).collect();
        let raw = base64::engine::general_purpose::STANDARD.decode(&clean).map_err(|e| anyhow!("bad base64 in <{name}>: {e}"))?;
        Ok(Some(raw))
    } else {
        Ok(Some(content))
    }
}

pub fn parse_burp(bytes: &[u8]) -> Result<(Vec<Item>, usize)> {
    if memmem::find(&bytes[..bytes.len().min(65536)], b"<items").is_none() {
        bail!("Not a Burp Suite XML export (no <items> element)");
    }
    let mut items = Vec::new();
    let mut skipped = 0;
    let mut pos = 0;
    let opener = memmem::Finder::new(b"<item>");
    let closer = memmem::Finder::new(b"</item>");
    while let Some(i) = opener.find(&bytes[pos..]) {
        let start = pos + i + 6;
        let Some(j) = closer.find(&bytes[start..]) else { break };
        let item = &bytes[start..start + j];
        pos = start + j + 7;
        match burp_item(item) {
            Ok(Some(it)) => items.push(it),
            Ok(None) | Err(_) => skipped += 1,
        }
    }
    Ok((items, skipped))
}

fn burp_item(item: &[u8]) -> Result<Option<Item>> {
    let Some(request) = message(item, "request")? else { return Ok(None) };
    let protocol = text(item, "protocol").to_ascii_lowercase();
    let mut host = text(item, "host");
    let mut port: u16 = text(item, "port").parse().unwrap_or(0);
    let mut tls = protocol == "https";
    let url = text(item, "url");
    if let Some((t, _)) = http::parse_absolute(&url) {
        if host.is_empty() {
            host = t.host.clone();
        }
        if port == 0 {
            port = t.port;
        }
        if protocol.is_empty() {
            tls = t.tls;
        }
    }
    if host.is_empty() {
        return Ok(None);
    }
    if port == 0 {
        port = if tls { 443 } else { 80 };
    }
    let response = message(item, "response")?;
    Ok(Some(Item { target: Target { host, port, tls }, request, response, comment: text(item, "comment"), time_ms: None, duration_ms: None }))
}

// ---------------------------------------------------------------------------- HAR

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// ISO 8601 (`2024-03-01T10:00:00.123+02:00` / `…Z`) → Unix ms.
pub fn parse_iso8601(s: &str) -> Option<u64> {
    let b = s.trim().as_bytes();
    let num = |a: usize, n: usize| -> Option<i64> { std::str::from_utf8(b.get(a..a + n)?).ok()?.parse().ok() };
    let (y, mo, d, h, mi, se) = (num(0, 4)?, num(5, 2)?, num(8, 2)?, num(11, 2)?, num(14, 2)?, num(17, 2)?);
    let mut i = 19;
    let mut ms = 0i64;
    if b.get(i) == Some(&b'.') {
        let st = i + 1;
        i = st;
        while b.get(i).map_or(false, |c| c.is_ascii_digit()) {
            i += 1;
        }
        let frac = std::str::from_utf8(&b[st..i]).ok()?;
        let f3 = format!("{:0<3}", &frac[..frac.len().min(3)]);
        ms = f3.parse().ok()?;
    }
    let offset_min = match b.get(i) {
        Some(b'+') | Some(b'-') => {
            let sign = if b[i] == b'-' { -1 } else { 1 };
            let oh = num(i + 1, 2)?;
            let om = if b.get(i + 3) == Some(&b':') { num(i + 4, 2)? } else { num(i + 3, 2).unwrap_or(0) };
            sign * (oh * 60 + om)
        }
        _ => 0,
    };
    let secs = days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + se - offset_min * 60;
    u64::try_from(secs * 1000 + ms).ok()
}

fn har_version(v: &str) -> &'static str {
    let l = v.to_ascii_lowercase();
    if l.starts_with("h2") || l.contains("http/2") {
        "HTTP/2"
    } else if l.contains("1.0") {
        "HTTP/1.0"
    } else {
        "HTTP/1.1"
    }
}

fn har_headers(v: &Value) -> Vec<(String, String)> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|h| Some((h["name"].as_str()?.to_string(), h["value"].as_str().unwrap_or("").to_string())))
                .filter(|(n, _)| !n.starts_with(':'))
                .collect()
        })
        .unwrap_or_default()
}

pub fn parse_har(bytes: &[u8]) -> Result<(Vec<Item>, usize)> {
    let v: Value = serde_json::from_slice(bytes).map_err(|e| anyhow!("invalid HAR JSON: {e}"))?;
    let entries = v["log"]["entries"].as_array().ok_or_else(|| anyhow!("HAR has no log.entries"))?;
    let mut items = Vec::new();
    let mut skipped = 0;
    for e in entries {
        match har_entry(e) {
            Some(it) => items.push(it),
            None => skipped += 1,
        }
    }
    Ok((items, skipped))
}

fn har_entry(e: &Value) -> Option<Item> {
    let rq = &e["request"];
    let url = rq["url"].as_str()?;
    let (target, path) = http::parse_absolute(url)?;
    let method = rq["method"].as_str().unwrap_or("GET");
    let version = har_version(rq["httpVersion"].as_str().unwrap_or(""));
    let headers = har_headers(&rq["headers"]);
    let body = rq["postData"]["text"].as_str().unwrap_or("");
    let mut req = format!("{method} {path} {version}\r\n");
    if !headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("host")) {
        let default = if target.tls { 443 } else { 80 };
        req.push_str(&format!("Host: {}{}\r\n", target.host, if target.port == default { String::new() } else { format!(":{}", target.port) }));
    }
    for (n, v) in &headers {
        if n.eq_ignore_ascii_case("content-length") {
            continue;
        }
        req.push_str(&format!("{n}: {v}\r\n"));
    }
    if !body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    req.push_str(body);

    let rs = &e["response"];
    let status = rs["status"].as_u64().unwrap_or(0);
    let response = if status > 0 {
        let content = &rs["content"];
        let text = content["text"].as_str().unwrap_or("");
        let body: Vec<u8> = if content["encoding"].as_str() == Some("base64") {
            base64::engine::general_purpose::STANDARD.decode(text.trim()).unwrap_or_else(|_| text.as_bytes().to_vec())
        } else {
            text.as_bytes().to_vec()
        };
        // HAR bodies are already decoded: drop the transfer/content codings and fix the length
        let mut head = format!("{} {} {}\r\n", har_version(rs["httpVersion"].as_str().unwrap_or("")).replace("HTTP/2", "HTTP/1.1"), status, rs["statusText"].as_str().unwrap_or(""));
        for (n, v) in har_headers(&rs["headers"]) {
            let l = n.to_ascii_lowercase();
            if matches!(l.as_str(), "content-encoding" | "transfer-encoding" | "content-length") {
                continue;
            }
            head.push_str(&format!("{n}: {v}\r\n"));
        }
        head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
        let mut raw = head.into_bytes();
        raw.extend_from_slice(&body);
        Some(raw)
    } else {
        None
    };
    Some(Item {
        target,
        request: req.into_bytes(),
        response,
        comment: e["comment"].as_str().unwrap_or("").to_string(),
        time_ms: e["startedDateTime"].as_str().and_then(parse_iso8601),
        duration_ms: e["time"].as_f64().filter(|t| *t >= 0.0).map(|t| t as u64),
    })
}

// ---------------------------------------------------------------------------- into History

pub fn import_file(eng: &Engine, path: &Path, analyze: bool) -> Result<ImportStats> {
    let bytes = std::fs::read(path).map_err(|e| anyhow!("could not read {}: {e}", path.display()))?;
    let (format, items, skipped) = parse(&bytes)?;
    drop(bytes);
    let total = items.len();
    let settings = eng.settings();
    let mut stats = ImportStats { format, imported: 0, skipped, analyzed: 0 };
    for (n, it) in items.into_iter().enumerate() {
        let entry = eng.add_entry(it.target.clone(), it.request.clone());
        let status = it.response.as_deref().map(http::status_of);
        let (resp, comment, time_ms, duration) = (it.response.clone(), it.comment.clone(), it.time_ms, it.duration_ms);
        eng.update_ref(entry, move |e| {
            if let Some(t) = time_ms {
                e.time_ms = t;
            }
            e.comment = comment;
            e.duration_ms = duration;
            match resp {
                Some(r) => {
                    e.response = Some(r);
                    e.status = status;
                    e.state = EntryState::Done;
                }
                None => {
                    e.state = EntryState::Error;
                    e.error = Some("No response in the imported file".into());
                }
            }
        });
        stats.imported += 1;
        if analyze {
            if let Some(resp) = &it.response {
                let in_scope = !settings.checks_in_scope_only || eng.in_scope(&it.target.host);
                if in_scope {
                    if settings.passive_checks {
                        eng.checks.passive(&eng.app, &it.target, &it.request, resp, it.duration_ms.unwrap_or(0), entry.id);
                    }
                    if settings.js_recon {
                        eng.js_recon.analyze(&eng, &it.target, &it.request, resp);
                    }
                    stats.analyzed += 1;
                }
                // 2FA enrolments (otpauth URIs / QR codes) → offer to save them to the vault
                if settings.vault_detect {
                    eng.vault.scan(&eng.app, &it.target, &it.request, resp, entry.id);
                }
            }
        }
        if n % 250 == 0 || n + 1 == total {
            let _ = eng.app.emit("import:progress", serde_json::json!({ "done": n + 1, "total": total }));
        }
    }
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BURP: &str = r#"<?xml version="1.0"?>
<!DOCTYPE items [<!ELEMENT items (item*)>]>
<items burpVersion="2024.1" exportTime="Mon Nov 23 10:00:00 EET 2026">
  <item>
    <time>Mon Nov 23 09:59:00 EET 2026</time>
    <url><![CDATA[https://shop.test/api/users/1?x=1]]></url>
    <host ip="10.0.0.1">shop.test</host>
    <port>443</port>
    <protocol>https</protocol>
    <method><![CDATA[GET]]></method>
    <path><![CDATA[/api/users/1?x=1]]></path>
    <extension>null</extension>
    <request base64="true"><![CDATA[R0VUIC9hcGkvdXNlcnMvMT94PTEgSFRUUC8xLjENCkhvc3Q6IHNob3AudGVzdA0KDQo=]]></request>
    <status>200</status>
    <responselength>40</responselength>
    <mimetype>JSON</mimetype>
    <response base64="true"><![CDATA[SFRUUC8xLjEgMjAwIE9LDQpDb250ZW50LVR5cGU6IGFwcGxpY2F0aW9uL2pzb24NCg0KeyJpZCI6MX0=]]></response>
    <comment>found it &amp; noted</comment>
  </item>
  <item>
    <url><![CDATA[http://shop.test:8080/login]]></url>
    <host ip="10.0.0.1">shop.test</host>
    <port>8080</port>
    <protocol>http</protocol>
    <request base64="false"><![CDATA[POST /login HTTP/1.1
Host: shop.test:8080
Content-Length: 7

a=1&b=2]]></request>
    <status></status>
    <response base64="false"></response>
    <comment></comment>
  </item>
</items>"#;

    #[test]
    fn parses_burp_xml() {
        let (fmt, items, skipped) = parse(BURP.as_bytes()).unwrap();
        assert_eq!(fmt, "Burp XML");
        assert_eq!((items.len(), skipped), (2, 0));
        let a = &items[0];
        assert_eq!((a.target.host.as_str(), a.target.port, a.target.tls), ("shop.test", 443, true));
        assert!(a.request.starts_with(b"GET /api/users/1?x=1 HTTP/1.1"));
        assert_eq!(http::status_of(a.response.as_ref().unwrap()), 200);
        assert_eq!(a.comment, "found it & noted");
        let b = &items[1];
        assert_eq!((b.target.port, b.target.tls), (8080, false));
        assert!(b.request.ends_with(b"a=1&b=2"));
        assert!(b.response.is_none());
    }

    #[test]
    fn parses_har() {
        let har = r#"{"log":{"version":"1.2","entries":[
          {"startedDateTime":"2024-03-01T10:00:00.250Z","time":42.7,"comment":"c",
           "request":{"method":"POST","url":"https://api.test/v1/items?id=3","httpVersion":"h2",
             "headers":[{"name":":authority","value":"api.test"},{"name":"Content-Type","value":"application/json"},{"name":"content-length","value":"99"}],
             "postData":{"mimeType":"application/json","text":"{\"a\":1}"}},
           "response":{"status":201,"statusText":"Created","httpVersion":"h2",
             "headers":[{"name":"content-encoding","value":"gzip"},{"name":"content-type","value":"application/json"}],
             "content":{"size":8,"mimeType":"application/json","text":"eyJvayI6MX0=","encoding":"base64"}}},
          {"request":{"method":"GET","url":"data:text/plain,hi"},"response":{"status":200}}
        ]}}"#;
        let (fmt, items, skipped) = parse(har.as_bytes()).unwrap();
        assert_eq!((fmt.as_str(), items.len(), skipped), ("HAR", 1, 1));
        let it = &items[0];
        let req = String::from_utf8_lossy(&it.request);
        assert!(req.starts_with("POST /v1/items?id=3 HTTP/2\r\nHost: api.test\r\n"));
        assert!(req.contains("Content-Length: 7\r\n") && !req.contains("99") && req.ends_with("{\"a\":1}"));
        let resp = String::from_utf8_lossy(it.response.as_ref().unwrap());
        assert!(resp.starts_with("HTTP/1.1 201 Created") && !resp.to_lowercase().contains("gzip") && resp.ends_with("{\"ok\":1}"));
        assert_eq!(it.time_ms, Some(1709287200250));
        assert_eq!(it.duration_ms, Some(42));
    }

    #[test]
    fn iso8601_offsets() {
        assert_eq!(parse_iso8601("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_iso8601("1970-01-01T02:00:00+02:00"), Some(0));
        assert_eq!(parse_iso8601("2024-03-01T10:00:00.5-01:00"), Some(1709290800500));
    }

    #[test]
    fn rejects_unknown_files() {
        assert!(parse(b"hello").is_err());
        assert!(parse(b"<html></html>").is_err());
    }
}

