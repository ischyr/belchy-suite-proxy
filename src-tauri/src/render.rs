//! Response "Render" view (like Burp's Render tab) — a LIVE render.
//!
//! The UI hands us a captured response; we decode its body (chunked / gzip / deflate / br),
//! keep it for a short while and serve it from the private `belchy-render` URI scheme, which the
//! viewer loads inside an `<iframe>`:
//!   * scripts, styles, forms and images run (the page renders as a browser would);
//!   * the document lives in the isolated `belchy-render` origin, which is NOT the Belchy app's
//!     origin, so a page cannot read or control Belchy or its IPC; the iframe also withholds
//!     `allow-top-navigation`, so a page cannot redirect the Belchy window;
//!   * relative links / images / styles resolve against the original request URL via `<base href>`;
//!   * sub-resources load directly from the site, not through the proxy.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use base64::Engine as _;
use serde::Serialize;
use tauri::http::{header, Response, StatusCode};

use crate::http::{decode_body, split_head, Head};

pub const SCHEME: &str = "belchy-render";
const KEEP: usize = 24;

struct Doc {
    id: u64,
    content_type: String,
    body: Vec<u8>,
}

static DOCS: Mutex<VecDeque<Doc>> = Mutex::new(VecDeque::new());
static SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Serialize)]
pub struct Prepared {
    /// document id, served at `belchy-render://localhost/<id>`
    pub id: u64,
    /// html | image | text | empty | binary
    pub kind: &'static str,
    pub content_type: String,
    pub bytes: usize,
}

fn starts_with_ci(hay: &[u8], needle: &[u8]) -> bool {
    hay.len() >= needle.len() && hay[..needle.len()].eq_ignore_ascii_case(needle)
}

fn sniff(body: &[u8]) -> &'static str {
    let t = body.iter().position(|b| !b.is_ascii_whitespace()).map(|i| &body[i..]).unwrap_or(&[]);
    if body.starts_with(b"\x89PNG") {
        "image/png"
    } else if body.starts_with(b"GIF8") {
        "image/gif"
    } else if body.starts_with(b"\xFF\xD8\xFF") {
        "image/jpeg"
    } else if body.len() > 12 && &body[..4] == b"RIFF" && &body[8..12] == b"WEBP" {
        "image/webp"
    } else if starts_with_ci(t, b"<svg") {
        "image/svg+xml"
    } else if t.first() == Some(&b'<') {
        "text/html"
    } else if t.iter().take(4096).any(|&b| b == 0) {
        "application/octet-stream"
    } else {
        "text/plain"
    }
}

fn charset_of(ct: &str) -> Option<&str> {
    ct.split(';').skip(1).find_map(|p| {
        let (k, v) = p.split_once('=')?;
        k.trim().eq_ignore_ascii_case("charset").then(|| v.trim().trim_matches('"'))
    })
}

fn find_ci(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w.eq_ignore_ascii_case(needle))
}

fn attr_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('"', "&quot;").replace('<', "&lt;").replace('>', "&gt;")
}

/// Adds `<base href="url">` so relative resources load from the real site. Placed right after
/// `<head>` (or after the doctype) so the page doesn't drop into quirks mode.
pub(crate) fn inject_base(body: Vec<u8>, url: &str) -> Vec<u8> {
    let scan = &body[..body.len().min(64 * 1024)];
    if find_ci(scan, b"<base").is_some() {
        return body;
    }
    let tag = format!("<base href=\"{}\">", attr_escape(url));
    let tag_end = |from: usize| scan[from..].iter().position(|&b| b == b'>').map(|i| from + i + 1);
    let at = find_ci(scan, b"<head")
        .filter(|&i| matches!(scan.get(i + 5), Some(b'>') | Some(b' ') | Some(b'\t') | Some(b'\n') | Some(b'\r')))
        .and_then(tag_end)
        .or_else(|| {
            let t = scan.iter().position(|b| !b.is_ascii_whitespace())?;
            starts_with_ci(&scan[t..], b"<!doctype").then(|| tag_end(t)).flatten()
        })
        .unwrap_or(0);
    let mut out = Vec::with_capacity(body.len() + tag.len());
    out.extend_from_slice(&body[..at]);
    out.extend_from_slice(tag.as_bytes());
    out.extend_from_slice(&body[at..]);
    out
}

/// Decodes a raw HTTP response (base64) and stores its body for the render view.
pub fn prepare(b64: &str, url: Option<&str>) -> Result<Prepared, String> {
    let raw = base64::engine::general_purpose::STANDARD.decode(b64.trim()).map_err(|e| format!("bad message data: {e}"))?;
    let bs = split_head(&raw);
    let head = Head::parse(&raw[..bs]);
    let (body, _) = decode_body(&head, &raw[bs..]);

    let declared = head.get("content-type").map(|s| s.trim().to_string()).unwrap_or_default();
    let mime = declared.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    let mime = if mime.is_empty() { sniff(&body).to_string() } else { mime };
    let charset = charset_of(&declared).unwrap_or("utf-8").to_string();

    let (kind, content_type) = if body.iter().all(|b| b.is_ascii_whitespace()) {
        ("empty", String::from("text/plain"))
    } else if mime.contains("html") {
        ("html", format!("text/html; charset={charset}"))
    } else if mime.starts_with("image/") {
        ("image", mime.clone())
    } else if mime.starts_with("text/")
        || mime.contains("json")
        || mime.contains("xml")
        || mime.contains("javascript")
        || mime.contains("ecmascript")
        || mime.contains("x-www-form-urlencoded")
    {
        // shown as plain text (never interpreted)
        ("text", format!("text/plain; charset={charset}"))
    } else if sniff(&body) == "text/html" {
        ("html", format!("text/html; charset={charset}"))
    } else if sniff(&body).starts_with("image/") {
        ("image", sniff(&body).to_string())
    } else {
        ("binary", mime.clone())
    };

    let body = match (kind, url) {
        ("html", Some(u)) if u.starts_with("http://") || u.starts_with("https://") => inject_base(body, u),
        _ => body,
    };
    let bytes = body.len();
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    if matches!(kind, "html" | "image" | "text") {
        let mut docs = DOCS.lock().unwrap_or_else(|e| e.into_inner());
        docs.push_back(Doc { id, content_type: content_type.clone(), body });
        while docs.len() > KEEP {
            docs.pop_front();
        }
    }
    Ok(Prepared { id, kind, content_type: if kind == "binary" { mime } else { content_type }, bytes })
}

/// Handler for `belchy-render://localhost/<id>` (`http://belchy-render.localhost/<id>` on Windows).
pub fn serve(path: &str) -> Response<Cow<'static, [u8]>> {
    let id: Option<u64> = path.trim_matches('/').split('/').next().and_then(|s| s.parse().ok());
    let docs = DOCS.lock().unwrap_or_else(|e| e.into_inner());
    let doc = id.and_then(|id| docs.iter().find(|d| d.id == id));
    // No restrictive CSP and no nosniff: this is a live render, so the page (and its scripts/
    // styles) run as the site served them. Isolation is provided by the separate render origin
    // and the iframe sandbox flags, not by stripping the page's capabilities.
    let builder = Response::builder()
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::REFERRER_POLICY, "no-referrer");
    let res = match doc {
        Some(d) => builder.status(StatusCode::OK).header(header::CONTENT_TYPE, d.content_type.as_str()).body(Cow::Owned(d.body.clone())),
        None => builder
            .status(StatusCode::NOT_FOUND)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(Cow::Borrowed(&b"This render has expired - select the item again."[..])),
    };
    res.unwrap_or_else(|_| Response::new(Cow::Borrowed(&b""[..])))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(s: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(s)
    }

    fn body_of(id: u64) -> Vec<u8> {
        serve(&format!("/{id}")).into_body().into_owned()
    }

    #[test]
    fn html_gets_base_after_head() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=iso-8859-1\r\n\r\n<!doctype html><html><HEAD><title>x</title></HEAD><body><img src=a.png></body></html>";
        let p = prepare(&b64(raw), Some("https://lab.test/dir/page?q=\"x\"")).unwrap();
        assert_eq!(p.kind, "html");
        assert_eq!(p.content_type, "text/html; charset=iso-8859-1");
        let body = String::from_utf8(body_of(p.id)).unwrap();
        assert!(body.starts_with("<!doctype html><html><HEAD><base href=\"https://lab.test/dir/page?q=&quot;x&quot;\"><title>"), "{body}");
    }

    #[test]
    fn html_without_head_and_existing_base() {
        let p = prepare(&b64(b"HTTP/1.1 200 OK\r\n\r\n<!DOCTYPE html>\n<p>hi</p>"), Some("http://a/b")).unwrap();
        assert_eq!(p.kind, "html");
        assert_eq!(String::from_utf8(body_of(p.id)).unwrap(), "<!DOCTYPE html><base href=\"http://a/b\">\n<p>hi</p>");
        let p = prepare(&b64(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<head><base href=/x/></head>"), Some("http://a/b")).unwrap();
        assert_eq!(String::from_utf8(body_of(p.id)).unwrap(), "<head><base href=/x/></head>");
        // javascript: urls are never used as a base
        let p = prepare(&b64(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>x</p>"), Some("javascript:alert(1)")).unwrap();
        assert_eq!(String::from_utf8(body_of(p.id)).unwrap(), "<p>x</p>");
    }

    #[test]
    fn gzip_chunked_body_is_decoded() {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(b"<html><body>zipped</body></html>").unwrap();
        let z = gz.finish().unwrap();
        let mut raw = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n", z.len()).into_bytes();
        raw.extend_from_slice(&z);
        raw.extend_from_slice(b"\r\n0\r\n\r\n");
        let p = prepare(&b64(&raw), None).unwrap();
        assert_eq!(String::from_utf8(body_of(p.id)).unwrap(), "<html><body>zipped</body></html>");
    }

    #[test]
    fn kinds() {
        let k = |raw: &[u8]| prepare(&b64(raw), None).unwrap().kind;
        assert_eq!(k(b"HTTP/1.1 302 Found\r\nLocation: /x\r\nContent-Length: 0\r\n\r\n"), "empty");
        assert_eq!(k(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"a\":1}"), "text");
        assert_eq!(k(b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n\x89PNG...."), "image");
        assert_eq!(k(b"HTTP/1.1 200 OK\r\n\r\n\x89PNG\r\n\x1a\n...."), "image");
        assert_eq!(k(b"HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\n\r\n%PDF-1.4"), "binary");
        assert_eq!(k(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n  <html>x</html>"), "html");
    }

    #[test]
    fn live_render_serves_scripts_verbatim_without_csp() {
        let p = prepare(&b64(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<script>alert(1)</script>"), None).unwrap();
        let r = serve(&format!("/{}", p.id));
        // no Belchy-injected CSP that would block scripts — the page runs as served
        assert!(r.headers().get(header::CONTENT_SECURITY_POLICY).is_none());
        assert_eq!(String::from_utf8(r.into_body().into_owned()).unwrap(), "<script>alert(1)</script>");
        assert_eq!(serve("/999999999").status(), StatusCode::NOT_FOUND);
    }
}
