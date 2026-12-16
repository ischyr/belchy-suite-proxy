//! Race-condition testing — send a group of requests with controlled timing, the way Burp's
//! Repeater tab groups do:
//!  * sequential, separate connections (a baseline);
//!  * sequential on a single kept-alive connection;
//!  * parallel — the "single-packet attack": HTTP/2 streams on one connection with their
//!    terminating frames released together, or (for HTTP/1) a last-byte-synchronised burst.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::sync::Barrier;

use crate::client;
use crate::http::{self, MessageView, Target};

#[derive(Deserialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    SeqSingle,
    SeqSeparate,
    Parallel,
}

#[derive(Deserialize, Clone)]
pub struct RaceItem {
    pub target: Target,
    pub text: String,
    #[serde(default)]
    pub name: String,
}

#[derive(Serialize)]
pub struct RaceResult {
    pub idx: usize,
    pub name: String,
    pub status: Option<u16>,
    pub length: Option<usize>,
    pub ms: Option<u64>,
    pub error: Option<String>,
    pub request: MessageView,
    pub response: Option<MessageView>,
}

fn same_target(a: &Target, b: &Target) -> bool {
    a.host == b.host && a.port == b.port && a.tls == b.tls
}

/// Rewrites the request-line version to HTTP/1.1 (for connection modes that speak HTTP/1).
fn force_h1(text: &str) -> String {
    let nl = text.find('\n').unwrap_or(text.len());
    let (first, rest) = text.split_at(nl);
    let trimmed = first.trim_end_matches('\r');
    let mut parts: Vec<&str> = trimmed.split(' ').collect();
    if parts.len() >= 3 {
        let last = parts.len() - 1;
        if parts[last].eq_ignore_ascii_case("HTTP/2") || parts[last].eq_ignore_ascii_case("HTTP/2.0") {
            parts[last] = "HTTP/1.1";
        }
    }
    format!("{}{}", parts.join(" "), rest)
}

/// Forces HTTP/1.1 and keep-alive (drops any `Connection:` header) so a single connection can
/// carry the whole group — single-connection mode must not close after the first request.
fn force_keepalive(text: &str) -> String {
    let h1 = force_h1(text);
    let mut out = String::with_capacity(h1.len());
    for (i, line) in h1.split_inclusive('\n').enumerate() {
        let l = line.trim_end_matches(['\r', '\n']);
        if i > 0 && l.to_ascii_lowercase().starts_with("connection:") {
            continue; // HTTP/1.1 defaults to keep-alive once the header is gone
        }
        out.push_str(line);
    }
    out
}

fn ok_result(idx: usize, name: &str, wire: &[u8], status: u16, resp: &[u8], ms: u64) -> RaceResult {
    RaceResult {
        idx,
        name: name.to_string(),
        status: Some(status),
        length: Some(resp.len()),
        ms: Some(ms),
        error: None,
        request: http::view(wire),
        response: Some(http::view(resp)),
    }
}

fn err_result(idx: usize, name: &str, wire: &[u8], err: String) -> RaceResult {
    RaceResult { idx, name: name.to_string(), status: None, length: None, ms: None, error: Some(err), request: http::view(wire), response: None }
}

pub async fn send_group(items: Vec<RaceItem>, mode: Mode, timeout: Duration) -> Vec<RaceResult> {
    match mode {
        Mode::SeqSeparate => seq_separate(items, timeout).await,
        Mode::SeqSingle => seq_single(items, timeout).await,
        Mode::Parallel => parallel(items, timeout).await,
    }
}

/// Each request on its own fresh connection, one after another.
async fn seq_separate(items: Vec<RaceItem>, timeout: Duration) -> Vec<RaceResult> {
    let mut out = Vec::with_capacity(items.len());
    for (idx, it) in items.iter().enumerate() {
        let wire = http::text_to_message(&crate::hackvertor::apply(&it.text), true, true);
        let started = Instant::now();
        match client::send(&it.target, &wire, timeout).await {
            Ok(ex) => out.push(ok_result(idx, &it.name, &wire, ex.status, &ex.response, started.elapsed().as_millis() as u64)),
            Err(e) => out.push(err_result(idx, &it.name, &wire, format!("{e:#}"))),
        }
    }
    out
}

/// All requests back-to-back on one kept-alive HTTP/1.1 connection (to the first target).
async fn seq_single(items: Vec<RaceItem>, timeout: Duration) -> Vec<RaceResult> {
    if items.is_empty() {
        return Vec::new();
    }
    let target = items[0].target.clone();
    let wires: Vec<Vec<u8>> = items.iter().map(|it| http::text_to_message(&force_keepalive(&crate::hackvertor::apply(&it.text)), true, true)).collect();
    let io = match client::connect(&target, timeout).await {
        Ok(io) => io,
        Err(e) => return items.iter().enumerate().map(|(idx, it)| err_result(idx, &it.name, &wires[idx], format!("{e:#}"))).collect(),
    };
    let mut r = BufReader::with_capacity(64 * 1024, io);
    let mut out = Vec::with_capacity(items.len());
    for (idx, it) in items.iter().enumerate() {
        let wire = &wires[idx];
        let started = Instant::now();
        let res: Result<(u16, Vec<u8>)> = async {
            r.get_mut().write_all(wire).await?;
            r.get_mut().flush().await?;
            let (method, _, _) = http::request_line_parts(wire);
            let msg = tokio::time::timeout(timeout, http::read_response(&mut r, &method)).await.map_err(|_| anyhow::anyhow!("timed out waiting for the response"))??;
            Ok((msg.head.status(), msg.raw))
        }
        .await;
        match res {
            Ok((status, resp)) => out.push(ok_result(idx, &it.name, wire, status, &resp, started.elapsed().as_millis() as u64)),
            Err(e) => {
                // the connection is unusable after an error; the rest fail too
                out.push(err_result(idx, &it.name, wire, format!("{e:#}")));
                for (j, it2) in items.iter().enumerate().skip(idx + 1) {
                    out.push(err_result(j, &it2.name, &wires[j], "connection closed by an earlier request".into()));
                }
                break;
            }
        }
    }
    out
}

/// Parallel, synchronised send — HTTP/2 single-packet when possible, else HTTP/1 last-byte sync.
async fn parallel(items: Vec<RaceItem>, timeout: Duration) -> Vec<RaceResult> {
    if items.is_empty() {
        return Vec::new();
    }
    let all_h2 = items.iter().all(|it| crate::http2::wants_h2(it.text.as_bytes()));
    let same = items.iter().all(|it| same_target(&it.target, &items[0].target));
    if all_h2 && same {
        return parallel_h2(items, timeout).await;
    }
    parallel_h1(items, timeout).await
}

/// HTTP/2 single-packet attack on one connection.
async fn parallel_h2(items: Vec<RaceItem>, timeout: Duration) -> Vec<RaceResult> {
    let raws: Vec<Vec<u8>> = items.iter().map(|it| http::text_to_message(&crate::hackvertor::apply(&it.text), true, true)).collect();
    match crate::http2::single_packet(&items[0].target, &raws, timeout, Duration::from_millis(100)).await {
        Ok(results) => items
            .iter()
            .enumerate()
            .map(|(idx, it)| match &results[idx] {
                Ok(r) => {
                    let view = r.to_view();
                    ok_result(idx, &it.name, &raws[idx], r.status, &view, r.ttfb.as_millis() as u64)
                }
                Err(e) => err_result(idx, &it.name, &raws[idx], e.clone()),
            })
            .collect(),
        Err(e) => items.iter().enumerate().map(|(idx, it)| err_result(idx, &it.name, &raws[idx], format!("{e:#}"))).collect(),
    }
}

/// HTTP/1.1 last-byte-synchronised burst: every connection writes all but the final byte, waits
/// at a barrier, then releases the last byte together.
async fn parallel_h1(items: Vec<RaceItem>, timeout: Duration) -> Vec<RaceResult> {
    let n = items.len();
    let barrier = Arc::new(Barrier::new(n));
    let mut handles = Vec::with_capacity(n);
    for (idx, it) in items.into_iter().enumerate() {
        let barrier = barrier.clone();
        let wire = http::text_to_message(&force_h1(&crate::hackvertor::apply(&it.text)), true, true);
        handles.push(tokio::spawn(async move {
            let res = race_one_h1(&it.target, &wire, &barrier, timeout).await;
            match res {
                Ok((status, resp, ms)) => ok_result(idx, &it.name, &wire, status, &resp, ms),
                Err(e) => {
                    // never leave the barrier waiting if we bail early
                    err_result(idx, &it.name, &wire, format!("{e:#}"))
                }
            }
        }));
    }
    let mut out: Vec<RaceResult> = Vec::with_capacity(n);
    for h in handles {
        if let Ok(r) = h.await {
            out.push(r);
        }
    }
    out.sort_by_key(|r| r.idx);
    out
}

async fn race_one_h1(target: &Target, wire: &[u8], barrier: &Barrier, timeout: Duration) -> Result<(u16, Vec<u8>, u64)> {
    let io = tokio::time::timeout(timeout, client::connect(target, timeout)).await.map_err(|_| anyhow::anyhow!("timed out connecting"))??;
    let mut r = BufReader::with_capacity(64 * 1024, io);
    // write everything but the final byte, so the server has the whole request bar one byte
    let split = wire.len().saturating_sub(1);
    r.get_mut().write_all(&wire[..split]).await?;
    r.get_mut().flush().await?;
    // all connections arrive here; the barrier releases them together
    barrier.wait().await;
    let started = Instant::now();
    r.get_mut().write_all(&wire[split..]).await?;
    r.get_mut().flush().await?;
    let (method, _, _) = http::request_line_parts(wire);
    let msg = tokio::time::timeout(timeout, http::read_response(&mut r, &method)).await.map_err(|_| anyhow::anyhow!("timed out waiting for the response"))??;
    Ok((msg.head.status(), msg.raw, started.elapsed().as_millis() as u64))
}
