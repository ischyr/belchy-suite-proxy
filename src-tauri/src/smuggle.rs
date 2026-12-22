//! HTTP request-smuggling probes — guided CL.TE / TE.CL / CL.CL detection using the **safe
//! timing technique** only (PortSwigger's "time delay" method).
//!
//! A front-end and back-end that disagree on where a request ends (because they trust different
//! framing headers — `Content-Length` vs `Transfer-Encoding`, or two `Content-Length`s) can be
//! made to desync. The *dangerous* confirmation method injects a prefix into the next request on a
//! shared connection, which can corrupt **another user's** traffic. We never do that. Instead each
//! probe is crafted so that, **if** the target is vulnerable, the back-end is left waiting for bytes
//! that never arrive and hangs until its own socket timeout — an observable delay on *our own*
//! connection, with no cross-user impact.
//!
//! Safety guarantees: every probe uses a **fresh connection that is closed immediately after**, so
//! a buffered partial request can never merge with real traffic; a delaying payload (TEST) is always
//! paired with an equivalent well-framed payload (CONTROL) that must stay fast, so network jitter or
//! a slow server is not mistaken for a desync; and nothing is run until the user presses Run.

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::checks::{Confidence, RichIssue, Severity};
use crate::engine::Engine;
use crate::http::{self, Head, Target};

/// Default per-probe read timeout. A desync hang lasts until the back-end's socket timeout (usually
/// well over 5 s); we cap our wait here so a real hang is caught but we never block forever.
const READ_TIMEOUT_S: u64 = 10;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);

/// User-tunable knobs (all optional — the UI may send none).
#[derive(Deserialize, Default, Clone)]
#[serde(default)]
pub struct SmuggleOpts {
    /// how long to wait for a hung probe, seconds (clamped 4–30). A probe counts as delayed when it
    /// is at least half of this slower than the baseline.
    pub timeout_s: Option<u64>,
    /// also try the extended Transfer-Encoding obfuscations (obs-fold, vertical tab, quoted, …)
    pub extended: Option<bool>,
}

impl SmuggleOpts {
    fn read_timeout(&self) -> Duration {
        Duration::from_secs(self.timeout_s.unwrap_or(READ_TIMEOUT_S).clamp(4, 30))
    }
    /// extra first-byte time over the baseline that counts as a hang
    fn delay_ms(&self) -> u64 {
        self.read_timeout().as_millis() as u64 / 2
    }
}

/// Transfer-Encoding header obfuscations. A desync happens when one server honours the header and
/// the other doesn't — which, in the wild, almost always needs the header slightly malformed so one
/// parser skips it. These are exactly the bytes a normal HTTP client would refuse to send.
fn te_obfuscations(extended: bool) -> Vec<(&'static str, String)> {
    let mut v = vec![
        ("plain", "Transfer-Encoding: chunked".to_string()),
        ("space-before-colon", "Transfer-Encoding : chunked".to_string()),
        ("tab-after-colon", "Transfer-Encoding:\tchunked".to_string()),
        ("duplicate", "Transfer-Encoding: chunked\r\nTransfer-Encoding: identity".to_string()),
    ];
    if extended {
        v.extend([
            // header value continued on the next line (obsolete line folding, RFC 7230 §3.2.4)
            ("obs-fold", "Transfer-Encoding:\r\n chunked".to_string()),
            ("vertical-tab", "Transfer-Encoding:\x0bchunked".to_string()),
            ("quoted", "Transfer-Encoding: \"chunked\"".to_string()),
            ("junk-then-chunked", "Transfer-Encoding: x\r\nTransfer-Encoding: chunked".to_string()),
            ("comma-list", "Transfer-Encoding: identity, chunked".to_string()),
            ("trailing-space-name", "Transfer-Encoding\t: chunked".to_string()),
            ("leading-space-line", " Transfer-Encoding: chunked".to_string()),
            ("mixed-case-value", "Transfer-Encoding: cHuNkEd".to_string()),
        ]);
    }
    v
}

#[derive(Serialize, Clone)]
pub struct ProbeRow {
    /// "CL.TE" | "TE.CL" | "CL.CL"
    pub family: String,
    /// obfuscation label, or the CL.CL description
    pub variant: String,
    /// "baseline" | "test" | "control"
    pub kind: String,
    /// time to first response byte, milliseconds (or the read timeout when it hung)
    pub ms: u64,
    pub timed_out: bool,
    pub status: Option<u16>,
    pub note: Option<String>,
    pub error: Option<String>,
    /// the exact bytes sent (for the evidence panel)
    pub request: String,
}

#[derive(Serialize, Clone)]
pub struct FamilyVerdict {
    pub family: String,
    /// the obfuscation that triggered it (empty when safe)
    pub variant: String,
    /// "vulnerable" | "inconclusive" | "safe" | "error"
    pub verdict: String,
    pub test_ms: u64,
    pub control_ms: u64,
    pub detail: String,
    /// issue id raised, if any
    pub issue: Option<u64>,
}

#[derive(Serialize, Clone, Default)]
pub struct SmuggleReport {
    pub baseline_ms: u64,
    pub threshold_ms: u64,
    pub rows: Vec<ProbeRow>,
    pub verdicts: Vec<FamilyVerdict>,
    pub vulnerable: bool,
    pub issues: usize,
    pub note: String,
    /// the user pressed Stop — the verdicts cover only what ran
    pub stopped: bool,
    pub timeout_ms: u64,
}

struct ProbeResult {
    ms: u64,
    timed_out: bool,
    status: Option<u16>,
    error: Option<String>,
}

/// Opens a fresh connection, writes the exact bytes, times the first response byte, then closes.
async fn probe(target: &Target, bytes: &[u8], read_timeout: Duration) -> ProbeResult {
    let mut io = match crate::client::connect(target, CONNECT_TIMEOUT).await {
        Ok(io) => io,
        Err(e) => return ProbeResult { ms: 0, timed_out: false, status: None, error: Some(format!("{e:#}")) },
    };
    if let Err(e) = io.write_all(bytes).await {
        return ProbeResult { ms: 0, timed_out: false, status: None, error: Some(format!("write failed: {e}")) };
    }
    let _ = io.flush().await;
    let start = Instant::now();
    let mut buf = [0u8; 2048];
    let res = tokio::time::timeout(read_timeout, io.read(&mut buf)).await;
    let ms = start.elapsed().as_millis() as u64;
    // dropping `io` here closes the socket — a hung/partial request cannot linger or be reused
    match res {
        Err(_) => ProbeResult { ms: read_timeout.as_millis() as u64, timed_out: true, status: None, error: None },
        Ok(Ok(0)) => ProbeResult { ms, timed_out: false, status: None, error: Some("connection closed with no response".into()) },
        Ok(Ok(n)) => ProbeResult { ms, timed_out: false, status: http::status_of(&buf[..n]).into(), error: None },
        Ok(Err(e)) => ProbeResult { ms, timed_out: false, status: None, error: Some(format!("read failed: {e}")) },
    }
}

fn status_opt(s: u16) -> Option<u16> {
    if s == 0 {
        None
    } else {
        Some(s)
    }
}

/// POST request line + Host header, from the base request (method forced to POST so the body is read).
fn prelude(base: &[u8]) -> (String, String) {
    let (_, path, query) = http::request_line_parts(base);
    let path = if path.is_empty() { "/".to_string() } else { path };
    let target = if query.is_empty() { path } else { format!("{path}?{query}") };
    let head = Head::parse(&base[..http::split_head(base)]);
    let host = head.get("host").unwrap_or("").to_string();
    (target, host)
}

fn head_lines(reqline: &str, host: &str, extra: &str) -> String {
    format!("{reqline} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/x-www-form-urlencoded\r\n{extra}")
}

// ---- payload builders (bytes are exact; \r\n everywhere) --------------------------------------

fn cl_te_test(reqline: &str, host: &str, te: &str) -> Vec<u8> {
    // CL=4 → a CL front-end forwards only `1\r\nA`; a TE back-end reads chunk "A" then hangs
    format!("{}{}\r\nContent-Length: 4\r\n\r\n1\r\nA\r\nX", head_lines(reqline, host, ""), te).into_bytes()
}
fn cl_te_control(reqline: &str, host: &str, te: &str) -> Vec<u8> {
    // well-framed: a complete single chunk then the 0 terminator → both interpretations finish fast
    format!("{}{}\r\nContent-Length: 11\r\n\r\n1\r\nA\r\n0\r\n\r\n", head_lines(reqline, host, ""), te).into_bytes()
}
fn te_cl_test(reqline: &str, host: &str, te: &str) -> Vec<u8> {
    // TE front-end ends the body at the 0-chunk and keeps `X`; a CL=6 back-end waits for the 6th byte
    format!("{}{}\r\nContent-Length: 6\r\n\r\n0\r\n\r\nX", head_lines(reqline, host, ""), te).into_bytes()
}
fn te_cl_control(reqline: &str, host: &str, te: &str) -> Vec<u8> {
    // CL=5 exactly matches the 0-chunk terminator `0\r\n\r\n` → completes fast
    format!("{}{}\r\nContent-Length: 5\r\n\r\n0\r\n\r\n", head_lines(reqline, host, ""), te).into_bytes()
}
fn cl_cl_test(reqline: &str, host: &str) -> Vec<u8> {
    // two Content-Lengths: if one server honours 5 and the other 6, the 6-reader waits for a 6th byte
    format!("{}Content-Length: 5\r\nContent-Length: 6\r\n\r\n12345", head_lines(reqline, host, "")).into_bytes()
}
fn cl_cl_control(reqline: &str, host: &str) -> Vec<u8> {
    format!("{}Content-Length: 5\r\n\r\n12345", head_lines(reqline, host, "")).into_bytes()
}
fn baseline(reqline: &str, host: &str) -> Vec<u8> {
    format!("{}Content-Length: 0\r\nConnection: close\r\n\r\n", head_lines(reqline, host, "")).into_bytes()
}

fn stopped_verdict(fam: &str) -> FamilyVerdict {
    FamilyVerdict { family: fam.into(), variant: String::new(), verdict: "stopped".into(), test_ms: 0, control_ms: 0, detail: format!("Not (fully) tested — the run was stopped before {fam} finished."), issue: None }
}

fn row(app: &AppHandle, id: u64, rows: &mut Vec<ProbeRow>, r: ProbeRow) {
    let _ = app.emit("smuggle:row", (id, &r));
    rows.push(r);
}

/// Runs the full probe set against `target`, using `base_request` only for the request line + Host.
/// Emits each probe as a `smuggle:row` event and returns the finished report.
pub async fn run(eng: &Engine, target: &Target, base_request: &[u8], id: u64, opts: SmuggleOpts) -> SmuggleReport {
    let job = crate::jobs::begin(crate::jobs::Start { kind: "smuggle", id: id.to_string(), title: "Request smuggling".into(), target: target.origin(), view: "smuggle", unit: "probes", ..Default::default() });
    let report = run_inner(eng, target, base_request, id, &opts, &job.handle()).await;
    job.handle().found(report.issues as usize);
    job.end(report.stopped, None);
    crate::runctl::finish(id);
    let _ = eng.app.emit("smuggle:done", (id, &report));
    report
}

async fn run_inner(eng: &Engine, target: &Target, base_request: &[u8], id: u64, opts: &SmuggleOpts, job: &crate::jobs::Handle) -> SmuggleReport {
    let app = &eng.app;
    let rt = opts.read_timeout();
    let stop = || crate::runctl::cancelled(id);
    let (path, host) = prelude(base_request);
    let reqline = format!("POST {path}");
    let mut report = SmuggleReport::default();
    report.timeout_ms = rt.as_millis() as u64;
    report.note = "Safe timing-only method: deliberately mis-framed requests on fresh, immediately-closed connections. A long delay on a TEST that a matching CONTROL does not share indicates a desync.".into();

    // --- baseline: two well-formed requests, take the faster (stricter threshold) ---
    let mut base_ms = u64::MAX;
    for _ in 0..2 {
        let bytes = baseline(&reqline, &host);
        let pr = probe(target, &bytes, rt).await;
        if let Some(e) = &pr.error {
            // can't even reach the host: stop early with the error on record
            row(app, id, &mut report.rows, ProbeRow { family: "baseline".into(), variant: "well-formed".into(), kind: "baseline".into(), ms: pr.ms, timed_out: pr.timed_out, status: pr.status.and_then(status_opt), note: None, error: Some(e.clone()), request: String::from_utf8_lossy(&bytes).into_owned() });
            report.note = format!("Could not reach {}: {e}", target.host);
            return report;
        }
        base_ms = base_ms.min(pr.ms);
        row(app, id, &mut report.rows, ProbeRow { family: "baseline".into(), variant: "well-formed".into(), kind: "baseline".into(), ms: pr.ms, timed_out: false, status: pr.status.and_then(status_opt), note: None, error: None, request: String::from_utf8_lossy(&bytes).into_owned() });
    }
    if base_ms == u64::MAX {
        base_ms = 0;
    }
    let threshold = base_ms + opts.delay_ms();
    report.baseline_ms = base_ms;
    report.threshold_ms = threshold;

    // --- CL.TE and TE.CL across the TE obfuscations ---
    let per_family = te_obfuscations(opts.extended.unwrap_or(false)).len();
    for (fam, test_fn, ctl_fn) in [
        ("CL.TE", cl_te_test as fn(&str, &str, &str) -> Vec<u8>, cl_te_control as fn(&str, &str, &str) -> Vec<u8>),
        ("TE.CL", te_cl_test as fn(&str, &str, &str) -> Vec<u8>, te_cl_control as fn(&str, &str, &str) -> Vec<u8>),
    ] {
        let mut found: Option<FamilyVerdict> = None;
        for (k, (label, te)) in te_obfuscations(opts.extended.unwrap_or(false)).into_iter().enumerate() {
            job.progress(if fam == "CL.TE" { k } else { per_family + k }, per_family * 2 + 1);
            job.label(&format!("{fam} · {label}"));
            job.gate(stop).await;
            if stop() {
                break;
            }
            let test_bytes = test_fn(&reqline, &host, &te);
            let pr = probe(target, &test_bytes, rt).await;
            let delayed = pr.error.is_none() && (pr.timed_out || pr.ms >= threshold);
            row(app, id, &mut report.rows, ProbeRow { family: fam.into(), variant: label.into(), kind: "test".into(), ms: pr.ms, timed_out: pr.timed_out, status: pr.status.and_then(status_opt), note: delayed.then(|| "delayed — confirming".into()), error: pr.error.clone(), request: String::from_utf8_lossy(&test_bytes).into_owned() });
            if !delayed {
                continue;
            }
            // confirm: the matching well-framed CONTROL must stay fast
            let ctl_bytes = ctl_fn(&reqline, &host, &te);
            let cr = probe(target, &ctl_bytes, rt).await;
            let control_fast = cr.error.is_none() && !cr.timed_out && cr.ms < threshold;
            row(app, id, &mut report.rows, ProbeRow { family: fam.into(), variant: label.into(), kind: "control".into(), ms: cr.ms, timed_out: cr.timed_out, status: cr.status.and_then(status_opt), note: Some(if control_fast { "fast (confirms desync)".into() } else { "also slow (inconclusive)".into() }), error: cr.error.clone(), request: String::from_utf8_lossy(&ctl_bytes).into_owned() });
            if control_fast {
                found = Some(FamilyVerdict { family: fam.into(), variant: label.to_string(), verdict: "vulnerable".into(), test_ms: pr.ms, control_ms: cr.ms, detail: format!("The {fam} TEST (Transfer-Encoding obfuscation: {label}) hung for {} ms while the equivalent well-framed CONTROL answered in {} ms — the back-end was left waiting for body bytes the front-end withheld.", pr.ms, cr.ms), issue: None });
                break; // one confirmed obfuscation per family is enough
            } else if found.is_none() {
                found = Some(FamilyVerdict { family: fam.into(), variant: label.to_string(), verdict: "inconclusive".into(), test_ms: pr.ms, control_ms: cr.ms, detail: format!("The {fam} TEST delayed but so did its CONTROL — likely a slow endpoint rather than a desync. Re-run to confirm.").into(), issue: None });
            }
        }
        if found.is_none() && stop() {
            report.verdicts.push(stopped_verdict(fam));
            continue;
        }
        report.verdicts.push(found.unwrap_or(FamilyVerdict { family: fam.into(), variant: String::new(), verdict: "safe".into(), test_ms: 0, control_ms: 0, detail: format!("No timing desync detected for {fam}."), issue: None }));
    }

    // --- CL.CL (duplicate Content-Length) ---
    job.progress(per_family * 2, per_family * 2 + 1);
    job.label("CL.CL");
    job.gate(stop).await;
    if stop() {
        report.verdicts.push(stopped_verdict("CL.CL"));
    } else {
        let test_bytes = cl_cl_test(&reqline, &host);
        let pr = probe(target, &test_bytes, rt).await;
        let delayed = pr.error.is_none() && (pr.timed_out || pr.ms >= threshold);
        let dup_rejected = matches!(pr.status, Some(s) if s == 400 || s == 501);
        row(app, id, &mut report.rows, ProbeRow { family: "CL.CL".into(), variant: "duplicate Content-Length".into(), kind: "test".into(), ms: pr.ms, timed_out: pr.timed_out, status: pr.status.and_then(status_opt), note: Some(if delayed { "delayed — confirming".into() } else if dup_rejected { "rejected (good)".into() } else { "accepted duplicate".into() }), error: pr.error.clone(), request: String::from_utf8_lossy(&test_bytes).into_owned() });

        let verdict = if delayed {
            let ctl_bytes = cl_cl_control(&reqline, &host);
            let cr = probe(target, &ctl_bytes, rt).await;
            let control_fast = cr.error.is_none() && !cr.timed_out && cr.ms < threshold;
            row(app, id, &mut report.rows, ProbeRow { family: "CL.CL".into(), variant: "single Content-Length".into(), kind: "control".into(), ms: cr.ms, timed_out: cr.timed_out, status: cr.status.and_then(status_opt), note: Some(if control_fast { "fast (confirms desync)".into() } else { "also slow (inconclusive)".into() }), error: cr.error.clone(), request: String::from_utf8_lossy(&ctl_bytes).into_owned() });
            if control_fast {
                FamilyVerdict { family: "CL.CL".into(), variant: "duplicate Content-Length".into(), verdict: "vulnerable".into(), test_ms: pr.ms, control_ms: cr.ms, detail: format!("Two Content-Length headers (5 and 6) caused a {} ms hang while a single Content-Length answered in {} ms — the servers disagree on which Content-Length to trust.", pr.ms, cr.ms), issue: None }
            } else {
                FamilyVerdict { family: "CL.CL".into(), variant: "duplicate Content-Length".into(), verdict: "inconclusive".into(), test_ms: pr.ms, control_ms: cr.ms, detail: "The duplicate-Content-Length TEST delayed but so did its CONTROL — inconclusive.".into(), issue: None }
            }
        } else if dup_rejected {
            FamilyVerdict { family: "CL.CL".into(), variant: String::new(), verdict: "safe".into(), test_ms: pr.ms, control_ms: 0, detail: "The server rejected a request with two Content-Length headers (good).".into(), issue: None }
        } else if pr.error.is_none() {
            FamilyVerdict { family: "CL.CL".into(), variant: "duplicate Content-Length".into(), verdict: "inconclusive".into(), test_ms: pr.ms, control_ms: 0, detail: format!("The server accepted two Content-Length headers (replied {}) instead of rejecting the request — review how the framing is resolved end to end.", pr.status.map(|s| s.to_string()).unwrap_or_else(|| "?".into())), issue: None }
        } else {
            FamilyVerdict { family: "CL.CL".into(), variant: String::new(), verdict: "error".into(), test_ms: 0, control_ms: 0, detail: pr.error.clone().unwrap_or_default(), issue: None }
        };
        report.verdicts.push(verdict);
    }

    // --- raise issues for confirmed desyncs ---
    for v in report.verdicts.iter_mut() {
        if v.verdict != "vulnerable" {
            continue;
        }
        let evidence = report
            .rows
            .iter()
            .find(|r| r.family == v.family && r.kind == "test" && (v.variant.is_empty() || r.variant == v.variant))
            .map(|r| r.request.clone())
            .unwrap_or_default();
        let rich = RichIssue {
            check_id: "http-request-smuggling".into(),
            name: format!("HTTP request smuggling ({})", v.family),
            severity: Severity::High,
            confidence: Confidence::Firm,
            source: "active".into(),
            detail: v.detail.clone(),
            description: "The front-end and back-end servers disagree on where this request ends (Content-Length vs Transfer-Encoding, or duplicate Content-Length), detected via a timing delay. An attacker can prepend bytes to another user's request on a shared connection to bypass front-end controls, poison the cache, or capture other users' requests.".into(),
            remediation: "Make the whole chain agree on message framing: reject requests that carry both Content-Length and Transfer-Encoding, reject duplicate Content-Length, prefer HTTP/2 end-to-end, and disable connection reuse between the front-end and back-end where possible.".into(),
            param: None,
            payload: Some(v.variant.clone()),
            dedupe: format!("smuggle:{}:{}", target.host, v.family),
        };
        v.issue = eng.checks.add_rich(app, rich, target.clone(), evidence.into_bytes(), None);
        report.issues += 1;
    }
    report.vulnerable = report.verdicts.iter().any(|v| v.verdict == "vulnerable");
    if stop() {
        report.stopped = true;
        report.note = format!("Stopped by user after {} probes — the verdicts cover only the families that ran.", report.rows.len());
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQ: &[u8] = b"POST /api/login?x=1 HTTP/1.1\r\nHost: target.example\r\nContent-Length: 3\r\n\r\na=b";

    #[test]
    fn prelude_pulls_path_and_host() {
        let (path, host) = prelude(REQ);
        assert_eq!(path, "/api/login?x=1");
        assert_eq!(host, "target.example");
        // a request with no request-target becomes "/"
        let (p2, _) = prelude(b"GET\r\nHost: h\r\n\r\n");
        assert_eq!(p2, "/");
    }

    #[test]
    fn cl_te_payload_is_exactly_framed() {
        let b = cl_te_test("POST /", "h", "Transfer-Encoding: chunked");
        let s = String::from_utf8(b).unwrap();
        assert!(s.starts_with("POST / HTTP/1.1\r\nHost: h\r\n"));
        assert!(s.contains("Transfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n"));
        assert!(s.ends_with("1\r\nA\r\nX"), "body must truncate under CL=4: {s:?}");
    }

    #[test]
    fn te_cl_payload_leaves_a_dangling_byte() {
        let b = te_cl_test("POST /", "h", "Transfer-Encoding: chunked");
        let s = String::from_utf8(b).unwrap();
        assert!(s.contains("Content-Length: 6\r\n\r\n0\r\n\r\nX"), "{s:?}");
        // the body after the header blank line is `0\r\n\r\nX` = 6 bytes; CL claims 6, but a TE
        // front-end ends the body at the 0-chunk (5 bytes) and keeps the trailing X
        let body = &s[s.find("\r\n\r\n").unwrap() + 4..];
        assert_eq!(body, "0\r\n\r\nX");
        assert_eq!(body.len(), 6);
    }

    #[test]
    fn cl_cl_has_two_content_lengths() {
        let s = String::from_utf8(cl_cl_test("POST /", "h")).unwrap();
        assert_eq!(s.matches("Content-Length:").count(), 2);
        assert!(s.ends_with("Content-Length: 5\r\nContent-Length: 6\r\n\r\n12345"));
    }

    #[test]
    fn obfuscations_are_malformed_on_purpose() {
        let o = te_obfuscations(false);
        assert_eq!(o.len(), 4);
        assert!(o.iter().any(|(l, _)| *l == "space-before-colon"));
        assert!(o.iter().any(|(_, v)| v.contains('\t')));
        assert!(o.iter().any(|(_, v)| v.matches("Transfer-Encoding").count() == 2));
        let x = te_obfuscations(true);
        assert!(x.len() > o.len());
        assert!(x.iter().any(|(_, v)| v.contains("\r\n chunked")), "obs-fold");
        assert!(x.iter().any(|(_, v)| v.contains('\x0b')), "vertical tab");
        // every variant still names chunked, so a TE-honouring parser would apply it
        assert!(x.iter().all(|(_, v)| v.to_ascii_lowercase().contains("chunked")));
        let labels: std::collections::HashSet<_> = x.iter().map(|(l, _)| *l).collect();
        assert_eq!(labels.len(), x.len(), "labels unique");
    }

    #[test]
    fn opts_clamp_timeout() {
        assert_eq!(SmuggleOpts::default().read_timeout(), Duration::from_secs(10));
        assert_eq!(SmuggleOpts::default().delay_ms(), 5000);
        let o = SmuggleOpts { timeout_s: Some(1), extended: None };
        assert_eq!(o.read_timeout(), Duration::from_secs(4));
        let o = SmuggleOpts { timeout_s: Some(999), extended: None };
        assert_eq!(o.read_timeout(), Duration::from_secs(30));
    }
}
