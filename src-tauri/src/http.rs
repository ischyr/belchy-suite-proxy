//! Minimal, lenient HTTP/1.x handling that works on raw bytes.
//!
//! A security proxy must preserve what was actually sent on the wire (header
//! order, casing, odd spacing), so we parse just enough to find message
//! boundaries and never re-serialize a message from a parsed model.

use std::io::{self, Read};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_HEAD: usize = 256 * 1024;
pub const MAX_BODY: usize = 1024 * 1024 * 1024;
const MAX_DECODED: u64 = 256 * 1024 * 1024;
const VIEW_LIMIT: usize = 4 * 1024 * 1024;
const B64_LIMIT: usize = 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub tls: bool,
}

impl Target {
    pub fn scheme(&self) -> &'static str {
        if self.tls {
            "https"
        } else {
            "http"
        }
    }

    pub fn origin(&self) -> String {
        let default = if self.tls { 443 } else { 80 };
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == default {
            format!("{}://{}", self.scheme(), host)
        } else {
            format!("{}://{}:{}", self.scheme(), host, self.port)
        }
    }
}

/// Parsed view of a message head. `first` is the request/status line.
pub struct Head {
    pub first: String,
    pub headers: Vec<(String, String)>,
}

impl Head {
    pub fn parse(bytes: &[u8]) -> Head {
        let text = String::from_utf8_lossy(bytes);
        let mut lines = text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l));
        let first = lines.next().unwrap_or("").to_string();
        let mut headers = Vec::new();
        for line in lines {
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
        Head { first, headers }
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn has_token(&self, name: &str, token: &str) -> bool {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .any(|(_, v)| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
    }

    pub fn chunked(&self) -> bool {
        self.has_token("transfer-encoding", "chunked")
    }

    pub fn content_length(&self) -> Option<usize> {
        self.get("content-length").and_then(|v| v.trim().parse().ok())
    }

    pub fn status(&self) -> u16 {
        self.first
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0)
    }

    /// (method, request-target, version)
    pub fn request_parts(&self) -> (&str, &str, &str) {
        let mut it = self.first.split_whitespace();
        (
            it.next().unwrap_or(""),
            it.next().unwrap_or(""),
            it.next().unwrap_or(""),
        )
    }
}

pub struct Message {
    pub raw: Vec<u8>,
    pub head: Head,
    pub body_start: usize,
    pub close_delimited: bool,
}

fn eof(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, msg.to_string())
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

async fn read_line<R: AsyncBufRead + Unpin>(
    r: &mut R,
    out: &mut Vec<u8>,
    limit: usize,
) -> io::Result<usize> {
    let mut total = 0usize;
    loop {
        let (take, done) = {
            let buf = r.fill_buf().await?;
            if buf.is_empty() {
                return Ok(total);
            }
            match buf.iter().position(|&b| b == b'\n') {
                Some(i) => {
                    out.extend_from_slice(&buf[..=i]);
                    (i + 1, true)
                }
                None => {
                    out.extend_from_slice(buf);
                    (buf.len(), false)
                }
            }
        };
        r.consume(take);
        total += take;
        if done {
            return Ok(total);
        }
        if total > limit {
            return Err(invalid("line too long"));
        }
    }
}

/// Reads a message head including the terminating blank line.
/// Returns `None` on a clean EOF before any byte was read.
pub async fn read_head<R: AsyncBufRead + Unpin>(r: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut buf = Vec::with_capacity(1024);
    loop {
        let start = buf.len();
        let n = read_line(r, &mut buf, MAX_HEAD).await?;
        if n == 0 {
            return if buf.is_empty() {
                Ok(None)
            } else {
                Err(eof("connection closed in the middle of a message head"))
            };
        }
        let line = &buf[start..];
        if line == b"\r\n" || line == b"\n" {
            if start == 0 {
                // tolerate stray CRLFs between messages
                buf.clear();
                continue;
            }
            return Ok(Some(buf));
        }
        if buf.len() > MAX_HEAD {
            return Err(invalid("message head too large"));
        }
    }
}

async fn read_chunked<R: AsyncBufRead + Unpin>(r: &mut R, out: &mut Vec<u8>) -> io::Result<()> {
    loop {
        let start = out.len();
        if read_line(r, out, 64 * 1024).await? == 0 {
            return Err(eof("connection closed inside chunked body"));
        }
        let line = String::from_utf8_lossy(&out[start..]).to_string();
        let size_str = line.trim().split(';').next().unwrap_or("").trim().to_string();
        let size = usize::from_str_radix(&size_str, 16).map_err(|_| invalid("bad chunk size"))?;
        if size == 0 {
            // trailers until blank line
            loop {
                let s = out.len();
                if read_line(r, out, 64 * 1024).await? == 0 {
                    return Ok(());
                }
                let t = &out[s..];
                if t == b"\r\n" || t == b"\n" {
                    return Ok(());
                }
            }
        }
        if out.len() + size > MAX_BODY {
            return Err(invalid("body too large"));
        }
        let s = out.len();
        out.resize(s + size, 0);
        r.read_exact(&mut out[s..]).await?;
        read_line(r, out, 1024).await?; // CRLF after chunk data
    }
}

async fn read_exact_body<R: AsyncBufRead + Unpin>(
    r: &mut R,
    out: &mut Vec<u8>,
    n: usize,
) -> io::Result<()> {
    if n > MAX_BODY {
        return Err(invalid("body too large"));
    }
    let start = out.len();
    out.resize(start + n, 0);
    r.read_exact(&mut out[start..]).await?;
    Ok(())
}

async fn read_to_close<R: AsyncBufRead + Unpin>(r: &mut R, out: &mut Vec<u8>) -> io::Result<()> {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match r.read(&mut buf).await {
            Ok(0) => return Ok(()),
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if out.len() > MAX_BODY {
                    return Err(invalid("body too large"));
                }
            }
            // TLS peers frequently close without close_notify
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        }
    }
}

/// Reads one request from a client of the proxy. A request with `Expect: 100-continue` gets
/// an interim `100 Continue` before its body is read. Without it the client waits about a second
/// (curl, .NET, Java) before sending the body anyway.
pub async fn read_request_from_client<S: AsyncBufRead + AsyncWrite + Unpin>(r: &mut S) -> io::Result<Option<Message>> {
    let Some(mut raw) = read_head(r).await? else {
        return Ok(None);
    };
    let head = Head::parse(&raw);
    let body_start = raw.len();
    let has_body = head.chunked() || head.content_length().map_or(false, |n| n > 0);
    if has_body && head.has_token("expect", "100-continue") {
        r.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
        r.flush().await?;
    }
    if head.chunked() {
        read_chunked(r, &mut raw).await?;
    } else if let Some(n) = head.content_length() {
        read_exact_body(r, &mut raw, n).await?;
    }
    Ok(Some(Message {
        raw,
        head,
        body_start,
        close_delimited: false,
    }))
}

pub async fn read_response<R: AsyncBufRead + Unpin>(r: &mut R, method: &str) -> io::Result<Message> {
    loop {
        let Some(mut raw) = read_head(r).await? else {
            return Err(eof("server closed the connection without sending a response"));
        };
        let head = Head::parse(&raw);
        let status = head.status();
        // skip interim responses (100 Continue, 103 Early Hints...)
        if (100..200).contains(&status) && status != 101 {
            continue;
        }
        let body_start = raw.len();
        let mut close_delimited = false;
        let no_body = method.eq_ignore_ascii_case("HEAD")
            || status == 204
            || status == 304
            || (100..200).contains(&status);
        if no_body {
        } else if head.chunked() {
            read_chunked(r, &mut raw).await?;
        } else if let Some(n) = head.content_length() {
            read_exact_body(r, &mut raw, n).await?;
        } else {
            read_to_close(r, &mut raw).await?;
            close_delimited = true;
        }
        return Ok(Message {
            raw,
            head,
            body_start,
            close_delimited,
        });
    }
}

// ---------------------------------------------------------------------------
// Helpers on raw messages
// ---------------------------------------------------------------------------

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Index where the body starts (just after the blank line).
pub fn split_head(raw: &[u8]) -> usize {
    let crlf = find(raw, b"\r\n\r\n").map(|i| i + 4);
    let lf = find(raw, b"\n\n").map(|i| i + 2);
    match (crlf, lf) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => raw.len(),
    }
}

pub fn status_of(raw: &[u8]) -> u16 {
    let end = raw.iter().position(|&b| b == b'\n').unwrap_or(raw.len());
    Head::parse(&raw[..end]).status()
}

/// (method, path, query) from a raw request.
pub fn request_line_parts(raw: &[u8]) -> (String, String, String) {
    let end = raw.iter().position(|&b| b == b'\n').unwrap_or(raw.len());
    let line = String::from_utf8_lossy(&raw[..end]);
    let mut it = line.split_whitespace();
    let method = it.next().unwrap_or("").to_string();
    let mut target = it.next().unwrap_or("").to_string();
    if let Some((_, origin)) = parse_absolute(&target) {
        target = origin;
    }
    match target.split_once('?') {
        Some((p, q)) => (method, p.to_string(), q.to_string()),
        None => (method, target, String::new()),
    }
}

pub fn split_host_port(authority: &str, default_port: u16) -> (String, u16) {
    let a = authority.trim();
    if let Some(rest) = a.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = &rest[..end];
            let port = rest[end + 1..]
                .strip_prefix(':')
                .and_then(|p| p.parse().ok())
                .unwrap_or(default_port);
            return (host.to_string(), port);
        }
    }
    match a.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h.to_string(), p.parse().unwrap_or(default_port)),
        _ => (a.to_string(), default_port),
    }
}

/// Parses an absolute-form request target (`http://host:port/path?q`).
pub fn parse_absolute(uri: &str) -> Option<(Target, String)> {
    let lower = uri.get(..8).unwrap_or(uri).to_ascii_lowercase();
    let (tls, rest) = if lower.starts_with("https://") {
        (true, &uri[8..])
    } else if lower.starts_with("http://") {
        (false, &uri[7..])
    } else {
        return None;
    };
    let split = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(split);
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = split_host_port(authority, if tls { 443 } else { 80 });
    if host.is_empty() {
        return None;
    }
    let path = if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    Some((Target { host, port, tls }, path))
}

/// Replaces the request line and drops some headers, keeping every other byte.
pub fn rewrite_request_head(raw: &[u8], body_start: usize, first: &str, drop: &[&str]) -> Vec<u8> {
    let head = String::from_utf8_lossy(&raw[..body_start]);
    let mut out = String::with_capacity(body_start + 32);
    out.push_str(first);
    out.push_str("\r\n");
    for line in head.split('\n').skip(1) {
        let l = line.trim_end_matches('\r');
        if l.is_empty() {
            continue;
        }
        if let Some((k, _)) = l.split_once(':') {
            if drop.iter().any(|d| k.trim().eq_ignore_ascii_case(d)) {
                continue;
            }
        }
        out.push_str(l);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    let mut v = out.into_bytes();
    v.extend_from_slice(&raw[body_start..]);
    v
}

/// Converts editor text (LF line endings) back into a wire message.
/// Header lines get CRLF; the body is kept as typed. Optionally fixes Content-Length.
pub fn text_to_message(text: &str, update_cl: bool, is_request: bool) -> Vec<u8> {
    let crlf = text.find("\r\n\r\n").map(|i| (i, 4));
    let lf = text.find("\n\n").map(|i| (i, 2));
    let sep = match (crlf, lf) {
        (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
        (a, b) => a.or(b),
    };
    let (head_part, body_part) = match sep {
        Some((i, n)) => (&text[..i], &text[i + n..]),
        None => (text.trim_end_matches(['\r', '\n']), ""),
    };
    let mut lines: Vec<String> = head_part.lines().map(|s| s.to_string()).collect();
    let head = Head::parse(head_part.as_bytes());
    let mut body = body_part.as_bytes().to_vec();

    let multipart = head
        .get("content-type")
        .map(|c| c.to_ascii_lowercase().contains("multipart"))
        .unwrap_or(false);
    if is_request && multipart && !body.windows(2).any(|w| w == b"\r\n") {
        let mut fixed = Vec::with_capacity(body.len() + 64);
        for &b in &body {
            if b == b'\n' {
                fixed.push(b'\r');
            }
            fixed.push(b);
        }
        body = fixed;
    }

    if update_cl && !head.chunked() {
        let pos = lines.iter().skip(1).position(|l| {
            l.split_once(':')
                .map(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
                .unwrap_or(false)
        });
        match pos {
            Some(i) => lines[i + 1] = format!("Content-Length: {}", body.len()),
            None if !body.is_empty() => lines.push(format!("Content-Length: {}", body.len())),
            None => {}
        }
    }

    let mut out = lines.join("\r\n").into_bytes();
    out.extend_from_slice(b"\r\n\r\n");
    out.extend_from_slice(&body);
    out
}

/// Editor text of a message whose head says `Transfer-Encoding: chunked`, with the body decoded
/// and the chunked framing dropped (`text_to_message` then sets Content-Length). The editor turns
/// CRLF into LF, which breaks chunk framing once the text is edited; this keeps an edited message
/// valid. None when the message isn't chunked or the body doesn't decode as chunks.
pub fn unchunk_text(text: &str) -> Option<String> {
    let (i, n) = match (text.find("\r\n\r\n"), text.find("\n\n")) {
        (Some(a), Some(b)) if a <= b => (a, 4),
        (_, Some(b)) => (b, 2),
        (Some(a), None) => (a, 4),
        (None, None) => return None,
    };
    let (head, body) = (&text[..i], &text[i + n..]);
    let nl = if n == 4 { "\r\n" } else { "\n" };
    let is_te = |l: &str| l.split_once(':').map_or(false, |(k, v)| k.trim().eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked"));
    if !head.split(nl).skip(1).any(is_te) {
        return None;
    }
    let decoded = String::from_utf8(dechunk(body.as_bytes())?).ok()?;
    let lines: Vec<&str> = head
        .split(nl)
        .enumerate()
        .filter(|(k, l)| *k == 0 || !(is_te(l) || l.split_once(':').map_or(false, |(h, _)| h.trim().eq_ignore_ascii_case("content-length"))))
        .map(|(_, l)| l)
        .collect();
    Some(format!("{}{nl}{nl}{decoded}", lines.join(nl)))
}

pub fn simple_response(code: u16, reason: &str, ctype: &str, body: &[u8], extra: &[(&str, &str)]) -> Vec<u8> {
    let mut s = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n",
        body.len()
    );
    for (k, v) in extra {
        s.push_str(&format!("{k}: {v}\r\n"));
    }
    s.push_str("\r\n");
    let mut out = s.into_bytes();
    out.extend_from_slice(body);
    out
}

pub fn mime_of(raw: &[u8]) -> String {
    let head = Head::parse(&raw[..split_head(raw)]);
    let ct = head.get("content-type").unwrap_or("").to_ascii_lowercase();
    let ct = ct.split(';').next().unwrap_or("").trim().to_string();
    let m = if ct.is_empty() {
        ""
    } else if ct.contains("json") {
        "json"
    } else if ct.contains("html") {
        "html"
    } else if ct.contains("javascript") || ct.contains("ecmascript") {
        "script"
    } else if ct.contains("css") {
        "css"
    } else if ct.contains("xml") {
        "xml"
    } else if ct.starts_with("image/") {
        "image"
    } else if ct.contains("font") {
        "font"
    } else if ct.starts_with("text/") {
        "text"
    } else {
        return ct.split('/').nth(1).unwrap_or(&ct).chars().take(16).collect();
    };
    m.to_string()
}

pub fn extension(path: &str) -> String {
    let last = path.rsplit('/').next().unwrap_or("");
    match last.rsplit_once('.') {
        Some((_, ext)) if !ext.is_empty() && ext.len() <= 8 && ext.chars().all(|c| c.is_ascii_alphanumeric()) => {
            ext.to_ascii_lowercase()
        }
        _ => String::new(),
    }
}

// ---------------------------------------------------------------------------
// Body decoding for display
// ---------------------------------------------------------------------------

pub fn dechunk(body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(body.len());
    let mut i = 0;
    loop {
        let nl = body[i..].iter().position(|&b| b == b'\n')? + i;
        let line = std::str::from_utf8(&body[i..nl]).ok()?.trim();
        let size = usize::from_str_radix(line.split(';').next()?.trim(), 16).ok()?;
        i = nl + 1;
        if size == 0 {
            return Some(out);
        }
        if i + size > body.len() {
            return None;
        }
        out.extend_from_slice(&body[i..i + size]);
        i += size;
        if body.get(i) == Some(&b'\r') {
            i += 1;
        }
        if body.get(i) == Some(&b'\n') {
            i += 1;
        }
    }
}

fn read_all(r: impl Read) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    r.take(MAX_DECODED).read_to_end(&mut out).ok()?;
    Some(out)
}

pub fn decode_body(head: &Head, body: &[u8]) -> (Vec<u8>, Vec<String>) {
    let mut notes = Vec::new();
    let mut data = body.to_vec();
    if head.chunked() {
        if let Some(d) = dechunk(body) {
            data = d;
            notes.push("chunked".to_string());
        }
    }
    if let Some(enc) = head.get("content-encoding") {
        let enc = enc.trim().to_ascii_lowercase();
        let decoded = match enc.as_str() {
            "gzip" | "x-gzip" => read_all(flate2::read::MultiGzDecoder::new(&data[..])),
            "deflate" => read_all(flate2::read::ZlibDecoder::new(&data[..]))
                .or_else(|| read_all(flate2::read::DeflateDecoder::new(&data[..]))),
            "br" => read_all(brotli_decompressor::Decompressor::new(&data[..], 4096)),
            _ => None,
        };
        if let Some(d) = decoded {
            data = d;
            notes.push(enc);
        }
    }
    (data, notes)
}

fn truncate_string(mut s: String, max: usize) -> (String, bool) {
    if s.len() <= max {
        return (s, false);
    }
    let mut i = max;
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    s.truncate(i);
    (s, true)
}

fn prettify(head: &Head, body: &[u8]) -> String {
    let ct = head.get("content-type").unwrap_or("").to_ascii_lowercase();
    let first = body.iter().find(|b| !b.is_ascii_whitespace()).copied();
    let looks_json = ct.contains("json") || matches!(first, Some(b'{') | Some(b'['));
    if looks_json && body.len() < 32 * 1024 * 1024 {
        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) {
            if let Ok(s) = serde_json::to_string_pretty(&v) {
                return s;
            }
        }
    }
    String::from_utf8_lossy(body).into_owned()
}

#[derive(Serialize)]
pub struct MessageView {
    pub raw: String,
    pub pretty: String,
    pub b64: String,
    pub size: usize,
    pub truncated: bool,
    pub notes: Vec<String>,
}

pub fn view(raw: &[u8]) -> MessageView {
    let bs = split_head(raw);
    let head = Head::parse(&raw[..bs]);
    let (decoded, notes) = decode_body(&head, &raw[bs..]);
    let head_text = String::from_utf8_lossy(&raw[..bs]).into_owned();
    let (pretty, t1) = truncate_string(head_text + &prettify(&head, &decoded), VIEW_LIMIT);
    let (raw_text, t2) = truncate_string(String::from_utf8_lossy(&raw[..raw.len().min(VIEW_LIMIT)]).into_owned(), VIEW_LIMIT);
    MessageView {
        raw: raw_text,
        pretty,
        b64: base64::engine::general_purpose::STANDARD.encode(&raw[..raw.len().min(B64_LIMIT)]),
        size: raw.len(),
        truncated: t1 || t2 || raw.len() > VIEW_LIMIT,
        notes,
    }
}
