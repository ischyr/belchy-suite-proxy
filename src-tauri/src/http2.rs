//! A small HTTP/2 client written for testing rather than browsing.
//!
//! Requests are edited as HTTP/1-style text with `HTTP/2` as the version, the way Burp shows
//! them. On the wire we send exactly what that text says:
//!  * `Host` becomes `:authority` (unless an explicit `:authority:` line is given, in which case
//!    `Host` is sent too — a common smuggling probe);
//!  * lines starting with `:` set pseudo-headers (`:path: /x`, `:method: GET`, …);
//!  * header names are lower-cased; values are sent untouched, so `transfer-encoding: chunked`
//!    or a wrong `content-length` reach the server for H2.TE / H2.CL desync tests;
//!  * only `connection`, `keep-alive`, `proxy-connection` and `upgrade` are dropped by default,
//!    because servers reject them outright.
//!
//! Header blocks are encoded as HPACK literals (no indexing, no Huffman) so nothing is
//! normalised; responses are decoded with `loona-hpack`. Repeater / Intruder open one connection
//! per request; the Chrome-impersonation path keeps sessions alive and reuses them (see client.rs).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};

use crate::client::{self, BoxIo};
use crate::http::Target;

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const MAX_FRAME: usize = 16_384;
const OUR_WINDOW: u32 = 0x7fff_ffff;

const DATA: u8 = 0x0;
const HEADERS: u8 = 0x1;
const RST_STREAM: u8 = 0x3;
const SETTINGS: u8 = 0x4;
const PUSH_PROMISE: u8 = 0x5;
const PING: u8 = 0x6;
const GOAWAY: u8 = 0x7;
const WINDOW_UPDATE: u8 = 0x8;
const CONTINUATION: u8 = 0x9;

const END_STREAM: u8 = 0x1;
const ACK: u8 = 0x1;
const END_HEADERS: u8 = 0x4;
const PADDED: u8 = 0x8;
const PRIORITY: u8 = 0x20;

/// Headers servers refuse on HTTP/2 (RFC 9113 §8.2.2).
const CONNECTION_SPECIFIC: &[&str] = &["connection", "keep-alive", "proxy-connection", "upgrade", "http2-settings"];

/// True when an edited request asks for HTTP/2 (`GET / HTTP/2`).
pub fn wants_h2(request: &[u8]) -> bool {
    let end = request.iter().position(|&b| b == b'\n').unwrap_or(request.len());
    let line = String::from_utf8_lossy(&request[..end]);
    line.split_whitespace().nth(2).map_or(false, |v| v.eq_ignore_ascii_case("HTTP/2") || v.eq_ignore_ascii_case("HTTP/2.0"))
}

pub struct H2Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub ttfb: Duration,
    pub duration: Duration,
}

impl H2Response {
    /// HTTP/1-style rendering for the viewers: `HTTP/2 200 OK`, headers, body.
    pub fn to_view(&self) -> Vec<u8> {
        let mut out = format!("HTTP/2 {} {}\r\n", self.status, reason(self.status)).into_bytes();
        for (k, v) in &self.headers {
            out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&self.body);
        out
    }

    /// HTTP/1.1 rendering for a browser behind the proxy: framed by Content-Length.
    pub fn to_http11(&self) -> Vec<u8> {
        let mut out = format!("HTTP/1.1 {} {}\r\n", self.status, reason(self.status)).into_bytes();
        for (k, v) in &self.headers {
            if k.eq_ignore_ascii_case("content-length") || k.eq_ignore_ascii_case("transfer-encoding") || k.eq_ignore_ascii_case("connection") {
                continue;
            }
            out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
        }
        let bodyless = self.status < 200 || self.status == 204 || self.status == 304;
        if !bodyless {
            out.extend_from_slice(format!("content-length: {}\r\n", self.body.len()).as_bytes());
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&self.body);
        out
    }
}

pub fn reason(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        421 => "Misdirected Request",
        422 => "Unprocessable Content",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    }
}

// ---------------------------------------------------------------------------- request → header list

/// Splits a raw HTTP/1-style request into an HTTP/2 header list and body.
pub fn build_request(target: &Target, raw: &[u8], strip_connection: bool) -> Result<(Vec<(String, String)>, Vec<u8>)> {
    let split = crate::http::split_head(raw);
    let head = String::from_utf8_lossy(&raw[..split]);
    let body = raw[split..].to_vec();
    let mut lines = head.split('\n').map(|l| l.trim_end_matches('\r')).filter(|l| !l.is_empty());
    let first = lines.next().ok_or_else(|| anyhow!("empty request"))?;
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let mut path = parts.next().unwrap_or("/").to_string();
    let mut scheme = target.scheme().to_string();
    // absolute-form request lines (from a proxy) carry scheme + authority
    let mut authority_from_line = None;
    if let Some((t, origin)) = crate::http::parse_absolute(&path) {
        scheme = t.scheme().to_string();
        authority_from_line = Some(authority_of(&t));
        path = origin;
    }

    let mut pseudo: Vec<(String, String)> = Vec::new();
    let mut regular: Vec<(String, String)> = Vec::new();
    let mut host = None;
    for line in lines {
        // ":path: /x" — pseudo-header override (split after the second colon)
        let (name, value) = if let Some(rest) = line.strip_prefix(':') {
            match rest.split_once(':') {
                Some((n, v)) => (format!(":{}", n.trim()), v.trim_start().to_string()),
                None => continue,
            }
        } else {
            match line.split_once(':') {
                Some((n, v)) => (n.trim().to_string(), v.trim_start().to_string()),
                None => continue,
            }
        };
        let lower = name.to_ascii_lowercase();
        if lower.starts_with(':') {
            pseudo.push((lower, value));
        } else if lower == "host" {
            host = Some(value);
        } else if strip_connection && CONNECTION_SPECIFIC.contains(&lower.as_str()) {
            continue;
        } else {
            regular.push((lower, value));
        }
    }
    let explicit_authority = pseudo.iter().any(|(n, _)| n == ":authority");
    let authority = authority_from_line.or_else(|| host.clone()).unwrap_or_else(|| authority_of(target));
    let mut out: Vec<(String, String)> = Vec::new();
    for (n, v) in [(":method", method), (":path", path), (":authority", authority), (":scheme", scheme)] {
        match pseudo.iter().position(|(pn, _)| pn == n) {
            Some(i) => out.push(pseudo.remove(i)),
            None => out.push((n.to_string(), v)),
        }
    }
    out.extend(pseudo); // any other / repeated pseudo-headers, as written
    if explicit_authority {
        if let Some(h) = host {
            regular.insert(0, ("host".into(), h));
        }
    }
    out.extend(regular);
    Ok((out, body))
}

fn authority_of(t: &Target) -> String {
    let host = if t.host.contains(':') { format!("[{}]", t.host) } else { t.host.clone() };
    if t.port == if t.tls { 443 } else { 80 } {
        host
    } else {
        format!("{host}:{}", t.port)
    }
}

// ---------------------------------------------------------------------------- HPACK (encode side)

fn hpack_int(out: &mut Vec<u8>, mut value: usize, prefix_bits: u8, first_byte_flags: u8) {
    let max = (1usize << prefix_bits) - 1;
    if value < max {
        out.push(first_byte_flags | value as u8);
        return;
    }
    out.push(first_byte_flags | max as u8);
    value -= max;
    while value >= 128 {
        out.push((value % 128) as u8 | 0x80);
        value /= 128;
    }
    out.push(value as u8);
}

fn hpack_str(out: &mut Vec<u8>, s: &[u8]) {
    hpack_int(out, s.len(), 7, 0x00); // H = 0: raw octets
    out.extend_from_slice(s);
}

/// Every header as "literal without indexing — new name", so nothing is normalised.
pub fn encode_headers(headers: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (n, v) in headers {
        out.push(0x00);
        hpack_str(&mut out, n.as_bytes());
        hpack_str(&mut out, v.as_bytes());
    }
    out
}

// ---------------------------------------------------------------------------- frames

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut f = Vec::with_capacity(9 + len);
    f.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8, kind, flags]);
    f.extend_from_slice(&(stream & 0x7fff_ffff).to_be_bytes());
    f.extend_from_slice(payload);
    f
}

struct Frame {
    kind: u8,
    flags: u8,
    stream: u32,
    payload: Vec<u8>,
}

async fn read_frame(r: &mut BufReader<BoxIo>) -> Result<Frame> {
    let mut h = [0u8; 9];
    r.read_exact(&mut h).await.context("connection closed by the server")?;
    if &h[..5] == b"HTTP/" {
        // an HTTP/1 server answering our connection preface (typically "400 Bad Request")
        bail!("the server answered in HTTP/1.x: it does not support HTTP/2 here. Send the request as HTTP/1.1.");
    }
    let len = (h[0] as usize) << 16 | (h[1] as usize) << 8 | h[2] as usize;
    if len > 16 * 1024 * 1024 {
        bail!("server sent an oversized HTTP/2 frame ({len} bytes)");
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).await.context("connection closed in the middle of a frame")?;
    Ok(Frame { kind: h[3], flags: h[4], stream: u32::from_be_bytes([h[5], h[6], h[7], h[8]]) & 0x7fff_ffff, payload })
}

fn error_name(code: u32) -> &'static str {
    match code {
        0x0 => "NO_ERROR",
        0x1 => "PROTOCOL_ERROR",
        0x2 => "INTERNAL_ERROR",
        0x3 => "FLOW_CONTROL_ERROR",
        0x4 => "SETTINGS_TIMEOUT",
        0x5 => "STREAM_CLOSED",
        0x6 => "FRAME_SIZE_ERROR",
        0x7 => "REFUSED_STREAM",
        0x8 => "CANCEL",
        0x9 => "COMPRESSION_ERROR",
        0xa => "CONNECT_ERROR",
        0xb => "ENHANCE_YOUR_CALM",
        0xc => "INADEQUATE_SECURITY",
        0xd => "HTTP_1_1_REQUIRED",
        _ => "UNKNOWN_ERROR",
    }
}

/// Removes padding / priority fields from a HEADERS payload.
fn header_fragment(f: &Frame) -> Result<&[u8]> {
    let mut p = &f.payload[..];
    let mut pad = 0usize;
    if f.flags & PADDED != 0 {
        pad = *p.first().ok_or_else(|| anyhow!("malformed padded frame"))? as usize;
        p = &p[1..];
    }
    if f.kind == HEADERS && f.flags & PRIORITY != 0 {
        if p.len() < 5 {
            bail!("malformed HEADERS priority");
        }
        p = &p[5..];
    }
    if pad > p.len() {
        bail!("malformed padding");
    }
    Ok(&p[..p.len() - pad])
}

fn data_payload(f: &Frame) -> Result<&[u8]> {
    if f.flags & PADDED == 0 {
        return Ok(&f.payload);
    }
    let pad = *f.payload.first().ok_or_else(|| anyhow!("malformed padded DATA"))? as usize;
    let p = &f.payload[1..];
    if pad > p.len() {
        bail!("malformed DATA padding");
    }
    Ok(&p[..p.len() - pad])
}

fn decode_block(decoder: &mut loona_hpack::Decoder<'static>, block: &[u8]) -> Result<Vec<(String, String)>> {
    // the decoder can panic on hostile input: never let a server take the app down
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| decoder.decode(block)));
    match res {
        Ok(Ok(list)) => Ok(list
            .into_iter()
            .map(|(n, v)| (String::from_utf8_lossy(&n).into_owned(), String::from_utf8_lossy(&v).into_owned()))
            .collect()),
        Ok(Err(e)) => bail!("server sent an undecodable header block ({e:?})"),
        Err(_) => bail!("server sent a malformed header block"),
    }
}

/// Connection state of an HTTP/2 session (one request in flight at a time).
struct Conn {
    r: BufReader<BoxIo>,
    decoder: loona_hpack::Decoder<'static>,
    conn_window: i64,
    stream_window: i64,
    peer_initial: i64,
    peer_max_frame: usize,
    /// the stream of the request in flight
    stream: u32,
    /// received DATA not yet given back with WINDOW_UPDATE (Chrome profile: finite windows)
    unacked: usize,
    /// the server sent GOAWAY: finish the stream in flight, then never reuse the connection
    goaway: bool,
}

impl Conn {
    async fn write(&mut self, bytes: &[u8]) -> Result<()> {
        self.r.get_mut().write_all(bytes).await.context("failed to write to the server")?;
        Ok(())
    }

    /// Handles connection-level frames; returns frames for our stream to the caller.
    async fn next_stream_frame(&mut self) -> Result<Option<Frame>> {
        let f = read_frame(&mut self.r).await?;
        match f.kind {
            SETTINGS if f.flags & ACK == 0 => {
                for s in f.payload.chunks_exact(6) {
                    let id = u16::from_be_bytes([s[0], s[1]]);
                    let v = u32::from_be_bytes([s[2], s[3], s[4], s[5]]);
                    match id {
                        0x4 => {
                            self.stream_window += v as i64 - self.peer_initial;
                            self.peer_initial = v as i64;
                        }
                        0x5 => self.peer_max_frame = (v as usize).clamp(MAX_FRAME, 16 * 1024 * 1024),
                        _ => {}
                    }
                }
                self.write(&frame(SETTINGS, ACK, 0, &[])).await?;
                Ok(None)
            }
            PING if f.flags & ACK == 0 => {
                self.write(&frame(PING, ACK, 0, &f.payload)).await?;
                Ok(None)
            }
            WINDOW_UPDATE => {
                if f.payload.len() >= 4 {
                    let inc = (u32::from_be_bytes([f.payload[0], f.payload[1], f.payload[2], f.payload[3]]) & 0x7fff_ffff) as i64;
                    if f.stream == 0 {
                        self.conn_window += inc;
                    } else if f.stream == self.stream {
                        self.stream_window += inc;
                    }
                }
                Ok(None)
            }
            GOAWAY => {
                let last = if f.payload.len() >= 8 { u32::from_be_bytes([f.payload[0], f.payload[1], f.payload[2], f.payload[3]]) & 0x7fff_ffff } else { 0 };
                let code = if f.payload.len() >= 8 { u32::from_be_bytes([f.payload[4], f.payload[5], f.payload[6], f.payload[7]]) } else { 0 };
                let debug = String::from_utf8_lossy(f.payload.get(8..).unwrap_or(&[])).into_owned();
                self.goaway = true;
                if last < self.stream || code != 0 {
                    bail!("server closed the HTTP/2 connection: GOAWAY {}{}", error_name(code), if debug.is_empty() { String::new() } else { format!(" ({debug})") });
                }
                Ok(None)
            }
            PUSH_PROMISE => bail!("server sent PUSH_PROMISE although push is disabled"),
            _ if f.stream == self.stream => Ok(Some(f)),
            _ => Ok(None), // PRIORITY, SETTINGS ACK, other streams
        }
    }
}

/// Chrome's HTTP/2 fingerprint (Akamai `1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p`).
const CHROME_SETTINGS: [(u16, u32); 4] = [(0x1, 65_536), (0x2, 0), (0x4, 6_291_456), (0x6, 262_144)];
const CHROME_CONN_WINDOW_INC: u32 = 15_663_105;

/// One HTTP/2 connection that can carry several requests one after another (stream 1, 3, 5…).
/// With `chrome` set it speaks with Chrome's SETTINGS, window sizes, stream priority and
/// pseudo-header order, so HTTP/2 fingerprinting (Akamai / Cloudflare) sees a browser.
pub struct Session {
    c: Conn,
    next_stream: u32,
    chrome: bool,
    greeted: bool,
}

impl Session {
    pub fn new(io: BoxIo, chrome: bool) -> Session {
        Session {
            c: Conn {
                r: BufReader::with_capacity(64 * 1024, io),
                decoder: loona_hpack::Decoder::new(),
                conn_window: 65_535,
                stream_window: 65_535,
                peer_initial: 65_535,
                peer_max_frame: MAX_FRAME,
                stream: 0,
                unacked: 0,
                goaway: false,
            },
            next_stream: 1,
            chrome,
            greeted: false,
        }
    }

    /// True while another request may be sent on this connection.
    pub fn reusable(&self) -> bool {
        !self.c.goaway && self.next_stream < 0x7fff_0000
    }

    pub fn into_io(self) -> BufReader<BoxIo> {
        self.c.r
    }

    /// Sends one request on the next stream and reads its response.
    pub async fn request(&mut self, target: &Target, raw: &[u8], timeout: Duration, strip_connection: bool, start: Instant) -> Result<H2Response> {
        let (mut headers, body) = build_request(target, raw, strip_connection)?;
        if self.chrome {
            chrome_pseudo_order(&mut headers);
        }
        let block = encode_headers(&headers);
        let sid = self.next_stream;
        self.next_stream += 2;
        let c = &mut self.c;
        c.stream = sid;
        c.stream_window = c.peer_initial;

        let mut hello = Vec::new();
        if !self.greeted {
            self.greeted = true;
            hello.extend_from_slice(PREFACE);
            let mut settings = Vec::new();
            if self.chrome {
                for (id, v) in CHROME_SETTINGS {
                    settings.extend_from_slice(&id.to_be_bytes());
                    settings.extend_from_slice(&v.to_be_bytes());
                }
                hello.extend(frame(SETTINGS, 0, 0, &settings));
                hello.extend(frame(WINDOW_UPDATE, 0, 0, &CHROME_CONN_WINDOW_INC.to_be_bytes()));
            } else {
                // no push, huge receive window (never needs replenishing for one response)
                settings.extend_from_slice(&[0x00, 0x02, 0, 0, 0, 0]); // ENABLE_PUSH = 0
                settings.extend_from_slice(&[0x00, 0x04]);
                settings.extend_from_slice(&OUR_WINDOW.to_be_bytes()); // INITIAL_WINDOW_SIZE
                hello.extend(frame(SETTINGS, 0, 0, &settings));
                hello.extend(frame(WINDOW_UPDATE, 0, 0, &(OUR_WINDOW - 65_535).to_be_bytes()));
            }
        }

        // HEADERS (+ CONTINUATION); Chrome marks every request exclusive on stream 0, weight 256
        let prio: &[u8] = if self.chrome { &[0x80, 0, 0, 0, 255] } else { &[] };
        let room = MAX_FRAME - prio.len();
        let first_len = block.len().min(room);
        let mut chunks: Vec<&[u8]> = vec![&block[..first_len]];
        chunks.extend(block[first_len..].chunks(MAX_FRAME));
        for (i, chunk) in chunks.iter().enumerate() {
            let last = i == chunks.len() - 1;
            let mut flags = if last { END_HEADERS } else { 0 };
            if i == 0 && body.is_empty() {
                flags |= END_STREAM;
            }
            if i == 0 && !prio.is_empty() {
                let mut p = prio.to_vec();
                p.extend_from_slice(chunk);
                hello.extend(frame(HEADERS, flags | PRIORITY, sid, &p));
            } else {
                hello.extend(frame(if i == 0 { HEADERS } else { CONTINUATION }, flags, sid, chunk));
            }
        }
        let deadline = start + timeout;
        let left = || deadline.saturating_duration_since(Instant::now());
        tokio::time::timeout(left(), c.write(&hello)).await.map_err(|_| anyhow!("timed out sending the request"))??;

        // DATA, respecting the server's flow-control windows
        let mut sent = 0usize;
        let mut early: Vec<Frame> = Vec::new();
        while sent < body.len() {
            let avail = c.conn_window.min(c.stream_window).min(c.peer_max_frame as i64);
            if avail <= 0 {
                match tokio::time::timeout(left(), c.next_stream_frame()).await.map_err(|_| anyhow!("timed out waiting for the server's flow-control window"))?? {
                    Some(f) => {
                        let ends = (f.kind == DATA || f.kind == HEADERS) && f.flags & END_STREAM != 0;
                        let rst = f.kind == RST_STREAM;
                        early.push(f);
                        if ends || rst {
                            break; // the server answered before reading the whole body
                        }
                    }
                    None => {}
                }
                continue;
            }
            let n = (avail as usize).min(body.len() - sent);
            let end = sent + n == body.len();
            let f = frame(DATA, if end { END_STREAM } else { 0 }, sid, &body[sent..sent + n]);
            tokio::time::timeout(left(), c.write(&f)).await.map_err(|_| anyhow!("timed out sending the body"))??;
            c.conn_window -= n as i64;
            c.stream_window -= n as i64;
            sent += n;
        }
        if sent < body.len() {
            // answered early: the rest of the body will never be sent on this stream
            c.goaway = true;
        }
        c.r.get_mut().flush().await.ok();

        // read the response
        let mut status = None;
        let mut resp_headers: Vec<(String, String)> = Vec::new();
        let mut resp_body = Vec::new();
        let mut ttfb = None;
        let mut block_buf: Vec<u8> = Vec::new();
        let mut block_ends_stream = false;
        let mut early = early.into_iter();
        loop {
            let f = match early.next() {
                Some(f) => f,
                None => match tokio::time::timeout(left(), c.next_stream_frame())
                    .await
                    .map_err(|_| anyhow!("timed out after {}s waiting for the response", timeout.as_secs()))??
                {
                    Some(f) => f,
                    None => continue,
                },
            };
            match f.kind {
                HEADERS | CONTINUATION => {
                    if ttfb.is_none() {
                        ttfb = Some(start.elapsed());
                    }
                    if f.kind == HEADERS {
                        block_buf.clear();
                        block_ends_stream = f.flags & END_STREAM != 0;
                    }
                    block_buf.extend_from_slice(header_fragment(&f)?);
                    if f.flags & END_HEADERS == 0 {
                        continue;
                    }
                    let list = decode_block(&mut c.decoder, &block_buf)?;
                    let st = list.iter().find(|(n, _)| n == ":status").and_then(|(_, v)| v.parse::<u16>().ok());
                    match (status, st) {
                        (None, Some(s)) if (100..200).contains(&s) && s != 101 => {} // 100 Continue etc.
                        (None, Some(s)) => {
                            status = Some(s);
                            resp_headers.extend(list.into_iter().filter(|(n, _)| !n.starts_with(':')));
                        }
                        (None, None) => bail!("server sent response headers without :status"),
                        (Some(_), _) => resp_headers.extend(list.into_iter().filter(|(n, _)| !n.starts_with(':'))), // trailers
                    }
                    if block_ends_stream && status.is_some() {
                        break;
                    }
                }
                DATA => {
                    if ttfb.is_none() {
                        ttfb = Some(start.elapsed());
                    }
                    resp_body.extend_from_slice(data_payload(&f)?);
                    let ends = f.flags & END_STREAM != 0;
                    if self.chrome {
                        // give the window back like a browser does, so large bodies never stall
                        c.unacked += f.payload.len();
                        if c.unacked >= 1 << 20 {
                            let inc = (c.unacked as u32).to_be_bytes();
                            let mut wu = frame(WINDOW_UPDATE, 0, 0, &inc);
                            if !ends {
                                wu.extend(frame(WINDOW_UPDATE, 0, sid, &inc));
                            }
                            c.unacked = 0;
                            c.write(&wu).await?;
                        }
                    }
                    if ends {
                        break;
                    }
                }
                RST_STREAM => {
                    let code = if f.payload.len() >= 4 { u32::from_be_bytes([f.payload[0], f.payload[1], f.payload[2], f.payload[3]]) } else { 0 };
                    if status.is_some() && code == 0 {
                        break;
                    }
                    bail!("server reset the stream: RST_STREAM {}", error_name(code));
                }
                _ => {}
            }
        }
        let status = status.ok_or_else(|| anyhow!("no response from the server"))?;
        Ok(H2Response { status, headers: resp_headers, body: resp_body, ttfb: ttfb.unwrap_or_else(|| start.elapsed()), duration: start.elapsed() })
    }
}

/// Chrome sends the pseudo-headers as :method, :authority, :scheme, :path.
fn chrome_pseudo_order(h: &mut [(String, String)]) {
    if h.len() >= 4 && h[0].0 == ":method" && h[1].0 == ":path" && h[2].0 == ":authority" && h[3].0 == ":scheme" {
        h[1..4].rotate_left(1);
    }
}

/// Sends one HTTP/2 request on a fresh connection. `io` must already have negotiated h2
/// (TLS with ALPN "h2") or be a cleartext connection for prior-knowledge h2c.
pub async fn exchange(io: BoxIo, target: &Target, raw: &[u8], timeout: Duration, strip_connection: bool, start: Instant) -> Result<(H2Response, BufReader<BoxIo>)> {
    let mut s = Session::new(io, crate::impersonate::enabled());
    let r = s.request(target, raw, timeout, strip_connection, start).await?;
    Ok((r, s.into_io()))
}

/// Connects (TLS with ALPN "h2", or prior-knowledge h2c on plain HTTP) and sends one request.
pub async fn send(target: &Target, raw: &[u8], timeout: Duration, strip_connection: bool) -> Result<(H2Response, BufReader<BoxIo>)> {
    let start = Instant::now();
    let (io, alpn) = client::connect_alpn(target, timeout, client::Alpn::H2).await?;
    if target.tls && alpn.as_deref() != Some("h2") {
        bail!("{} does not support HTTP/2 (TLS ALPN chose {}). Send it as HTTP/1.1 instead.", target.host, alpn.as_deref().unwrap_or("nothing"));
    }
    exchange(io, target, raw, timeout, strip_connection, start).await
}

#[derive(Default)]
struct StreamAcc {
    status: Option<u16>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    ttfb: Option<Duration>,
    block: Vec<u8>,
    block_ends: bool,
    done: bool,
    err: Option<String>,
}

/// HTTP/2 **single-packet attack**: sends every request on one connection, withholding each
/// stream's terminating (END_STREAM) frame, then releases all the terminators in one write so
/// the requests complete on the server at the same instant — removing network jitter from a
/// race-condition test. `gap` is how long the HEADERS/body are allowed to settle before release.
pub async fn single_packet(target: &Target, raws: &[Vec<u8>], timeout: Duration, gap: Duration) -> Result<Vec<std::result::Result<H2Response, String>>> {
    let start = Instant::now();
    let (io, alpn) = client::connect_alpn(target, timeout, client::Alpn::H2).await?;
    if target.tls && alpn.as_deref() != Some("h2") {
        bail!("{} does not support HTTP/2 (TLS ALPN chose {}). The single-packet attack needs HTTP/2.", target.host, alpn.as_deref().unwrap_or("nothing"));
    }
    let mut c = Conn {
        r: BufReader::with_capacity(64 * 1024, io),
        decoder: loona_hpack::Decoder::new(),
        conn_window: 65_535,
        stream_window: 65_535,
        peer_initial: 65_535,
        peer_max_frame: MAX_FRAME,
        stream: 0,
        unacked: 0,
        goaway: false,
    };

    // preface + our SETTINGS (no push, huge receive window) + connection window
    let mut hello = PREFACE.to_vec();
    let mut settings = Vec::new();
    settings.extend_from_slice(&[0x00, 0x02, 0, 0, 0, 0]); // ENABLE_PUSH = 0
    settings.extend_from_slice(&[0x00, 0x04]);
    settings.extend_from_slice(&OUR_WINDOW.to_be_bytes()); // INITIAL_WINDOW_SIZE
    hello.extend(frame(SETTINGS, 0, 0, &settings));
    hello.extend(frame(WINDOW_UPDATE, 0, 0, &(OUR_WINDOW - 65_535).to_be_bytes()));

    // per stream: HEADERS (+ body DATA) WITHOUT END_STREAM; its END_STREAM terminator is held back
    let mut stream_ids: Vec<u32> = Vec::with_capacity(raws.len());
    let mut build_errs: Vec<Option<String>> = Vec::with_capacity(raws.len());
    let mut terminators: Vec<u8> = Vec::new();
    for (i, raw) in raws.iter().enumerate() {
        let sid = (i as u32) * 2 + 1; // odd client stream ids: 1, 3, 5, …
        stream_ids.push(sid);
        match build_request(target, raw, true) {
            Ok((headers, body)) => {
                build_errs.push(None);
                let block = encode_headers(&headers);
                let chunks: Vec<&[u8]> = if block.is_empty() { vec![&[][..]] } else { block.chunks(MAX_FRAME).collect() };
                for (j, chunk) in chunks.iter().enumerate() {
                    let last = j == chunks.len() - 1;
                    let flags = if last { END_HEADERS } else { 0 };
                    hello.extend(frame(if j == 0 { HEADERS } else { CONTINUATION }, flags, sid, chunk));
                }
                // body DATA without END_STREAM (small race requests fit the initial window)
                for chunk in body.chunks(MAX_FRAME) {
                    hello.extend(frame(DATA, 0, sid, chunk));
                }
                // the held-back terminator: an empty DATA frame carrying END_STREAM
                terminators.extend(frame(DATA, END_STREAM, sid, &[]));
            }
            Err(e) => build_errs.push(Some(format!("{e:#}"))),
        }
    }

    let deadline = start + timeout;
    let left = || deadline.saturating_duration_since(Instant::now());
    // send everything except the terminators and flush, so they are already buffered server-side
    tokio::time::timeout(left(), c.write(&hello)).await.map_err(|_| anyhow!("timed out sending the requests"))??;
    c.r.get_mut().flush().await.ok();
    if !gap.is_zero() {
        tokio::time::sleep(gap.min(left())).await;
    }
    // the race: release every terminator in a single write (one TCP segment)
    tokio::time::timeout(left(), c.write(&terminators)).await.map_err(|_| anyhow!("timed out releasing the requests"))??;
    c.r.get_mut().flush().await.ok();

    // collect the responses, keyed by stream id
    let mut accs: HashMap<u32, StreamAcc> = HashMap::new();
    let mut remaining = 0usize;
    for (i, sid) in stream_ids.iter().enumerate() {
        if build_errs[i].is_none() {
            accs.insert(*sid, StreamAcc::default());
            remaining += 1;
        }
    }
    while remaining > 0 {
        let f = match tokio::time::timeout(left(), read_frame(&mut c.r)).await {
            Ok(Ok(f)) => f,
            Ok(Err(e)) => return Err(e),
            Err(_) => break, // overall timeout: whatever we have is returned below
        };
        match f.kind {
            SETTINGS if f.flags & ACK == 0 => {
                c.write(&frame(SETTINGS, ACK, 0, &[])).await.ok();
                continue;
            }
            PING if f.flags & ACK == 0 => {
                c.write(&frame(PING, ACK, 0, &f.payload)).await.ok();
                continue;
            }
            WINDOW_UPDATE | SETTINGS | PRIORITY => continue,
            GOAWAY => break,
            PUSH_PROMISE => continue,
            _ => {}
        }
        let Some(acc) = accs.get_mut(&f.stream) else { continue };
        if acc.done {
            continue;
        }
        match f.kind {
            HEADERS | CONTINUATION => {
                if acc.ttfb.is_none() {
                    acc.ttfb = Some(start.elapsed());
                }
                if f.kind == HEADERS {
                    acc.block.clear();
                    acc.block_ends = f.flags & END_STREAM != 0;
                }
                match header_fragment(&f) {
                    Ok(frag) => acc.block.extend_from_slice(frag),
                    Err(e) => { acc.err = Some(format!("{e:#}")); acc.done = true; remaining -= 1; continue; }
                }
                if f.flags & END_HEADERS == 0 {
                    continue;
                }
                match decode_block(&mut c.decoder, &acc.block) {
                    Ok(list) => {
                        let st = list.iter().find(|(n, _)| n == ":status").and_then(|(_, v)| v.parse::<u16>().ok());
                        match (acc.status, st) {
                            (None, Some(s)) if (100..200).contains(&s) && s != 101 => {}
                            (None, Some(s)) => {
                                acc.status = Some(s);
                                acc.headers.extend(list.into_iter().filter(|(n, _)| !n.starts_with(':')));
                            }
                            (None, None) => { acc.err = Some("response headers without :status".into()); }
                            (Some(_), _) => acc.headers.extend(list.into_iter().filter(|(n, _)| !n.starts_with(':'))),
                        }
                    }
                    Err(e) => acc.err = Some(format!("{e:#}")),
                }
                if (acc.block_ends && acc.status.is_some()) || acc.err.is_some() {
                    acc.done = true;
                    remaining -= 1;
                }
            }
            DATA => {
                if acc.ttfb.is_none() {
                    acc.ttfb = Some(start.elapsed());
                }
                match data_payload(&f) {
                    Ok(p) => acc.body.extend_from_slice(p),
                    Err(e) => acc.err = Some(format!("{e:#}")),
                }
                if f.flags & END_STREAM != 0 || acc.err.is_some() {
                    acc.done = true;
                    remaining -= 1;
                }
            }
            RST_STREAM => {
                let code = if f.payload.len() >= 4 { u32::from_be_bytes([f.payload[0], f.payload[1], f.payload[2], f.payload[3]]) } else { 0 };
                if acc.status.is_none() || code != 0 {
                    acc.err = Some(format!("RST_STREAM {}", error_name(code)));
                }
                acc.done = true;
                remaining -= 1;
            }
            _ => {}
        }
    }

    let mut out = Vec::with_capacity(raws.len());
    for (i, sid) in stream_ids.iter().enumerate() {
        if let Some(e) = &build_errs[i] {
            out.push(Err(e.clone()));
            continue;
        }
        match accs.remove(sid) {
            Some(a) if a.status.is_some() && a.err.is_none() => out.push(Ok(H2Response {
                status: a.status.unwrap(),
                headers: a.headers,
                body: a.body,
                ttfb: a.ttfb.unwrap_or_else(|| start.elapsed()),
                duration: start.elapsed(),
            })),
            Some(a) => out.push(Err(a.err.unwrap_or_else(|| "no response".into()))),
            None => out.push(Err("no response".into())),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t() -> Target {
        Target { host: "lab.test".into(), port: 443, tls: true }
    }

    #[test]
    fn detects_h2_request_line() {
        assert!(wants_h2(b"GET / HTTP/2\r\nHost: a\r\n\r\n"));
        assert!(wants_h2(b"POST /x HTTP/2.0\r\n\r\n"));
        assert!(!wants_h2(b"GET / HTTP/1.1\r\n\r\n"));
    }

    #[test]
    fn builds_pseudo_headers_and_strips_connection() {
        let raw = b"POST /login?x=1 HTTP/2\r\nHost: lab.test\r\nConnection: keep-alive\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nX-Up: A\r\n\r\nbody";
        let (h, body) = build_request(&t(), raw, true).unwrap();
        let names: Vec<_> = h.iter().map(|(n, v)| format!("{n}={v}")).collect();
        assert_eq!(names, vec![":method=POST", ":path=/login?x=1", ":authority=lab.test", ":scheme=https", "content-type=text/plain", "transfer-encoding=chunked", "x-up=A"]);
        assert_eq!(body, b"body");
    }

    #[test]
    fn pseudo_overrides_keep_host() {
        let raw = b"GET / HTTP/2\r\nHost: evil.test\r\n:authority: lab.test\r\n:path: /admin\r\n\r\n";
        let (h, _) = build_request(&t(), raw, true).unwrap();
        let names: Vec<_> = h.iter().map(|(n, v)| format!("{n}={v}")).collect();
        assert_eq!(names, vec![":method=GET", ":path=/admin", ":authority=lab.test", ":scheme=https", "host=evil.test"]);
    }

    #[test]
    fn hpack_literals_round_trip() {
        let long = "v".repeat(300);
        let headers = vec![(":method".to_string(), "GET".to_string()), ("x-long".to_string(), long.clone())];
        let block = encode_headers(&headers);
        let mut d = loona_hpack::Decoder::new();
        let out = decode_block(&mut d, &block).unwrap();
        assert_eq!(out, headers);
    }

    #[test]
    fn renders_views() {
        let r = H2Response { status: 200, headers: vec![("content-type".into(), "text/html".into()), ("content-length".into(), "99".into())], body: b"hi".to_vec(), ttfb: Duration::ZERO, duration: Duration::ZERO };
        assert_eq!(r.to_view(), b"HTTP/2 200 OK\r\ncontent-type: text/html\r\ncontent-length: 99\r\n\r\nhi");
        assert_eq!(r.to_http11(), b"HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: 2\r\n\r\nhi");
    }
}
