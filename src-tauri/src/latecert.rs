//! Sites that ask for the client certificate LATER — only when a protected page is requested —
//! instead of when the connection opens:
//!   * TLS 1.2 renegotiation: after the request arrives, the server restarts the handshake and
//!     asks for the certificate (IIS "require client certificate" on a folder, Apache
//!     `SSLVerifyClient require` inside a `<Location>`).
//!   * TLS 1.3 post-handshake auth: the same Apache setup over TLS 1.3 answers 403 to clients that
//!     don't announce post-handshake auth, but renegotiates over TLS 1.2.
//!
//! rustls does neither, so Belchy:
//!   1. watches rustls connections on the wire: a handshake record arriving after the handshake
//!      finished is the server renegotiating (`Sniff`);
//!   2. on a 403 it hasn't seen before, checks once over TLS 1.2 whether that page renegotiates
//!      (`probe`) — that catches the TLS 1.3 case;
//!   3. then switches the host to Windows' SChannel (which renegotiates and presents the Windows
//!      store / smartcard / USB-token certificate), asks which certificate to use if none is
//!      configured, and retries the request.

use std::collections::{HashMap, HashSet};
use std::pin::Pin;
use std::sync::{Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use tauri::Emitter;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::client::BoxIo;
use crate::http::Target;

#[derive(Default)]
struct St {
    /// renegotiations seen per host (rustls refused them)
    renegotiations: HashMap<String, u64>,
    /// hosts handled by the renegotiation-capable stack (this session)
    late: HashSet<String>,
    /// (host → paths) already checked after a 403
    probed: HashMap<String, HashSet<String>>,
}

fn st() -> &'static Mutex<St> {
    static S: OnceLock<Mutex<St>> = OnceLock::new();
    S.get_or_init(Default::default)
}

pub fn renegotiations(host: &str) -> u64 {
    st().lock().unwrap().renegotiations.get(host).copied().unwrap_or(0)
}

fn note_renegotiation(host: &str) {
    *st().lock().unwrap().renegotiations.entry(host.to_string()).or_default() += 1;
}

/// Is `host` served by the renegotiation-capable stack?
pub fn enabled(host: &str) -> bool {
    st().lock().unwrap().late.contains(host)
}

/// Serve `host` with the renegotiation-capable stack from now on.
pub fn enable(host: &str) {
    st().lock().unwrap().late.insert(host.to_string());
    crate::client::clear_pool(); // drop pooled rustls connections to it
}

/// Hosts switched this session (for Settings).
pub fn hosts() -> Vec<String> {
    let mut v: Vec<String> = st().lock().unwrap().late.iter().cloned().collect();
    v.sort();
    v
}

/// A renegotiation on the SChannel connection failed (e.g. the server refused the certificate).
#[cfg_attr(not(windows), allow(dead_code))]
pub fn note_error(host: &str, err: &str) {
    if let Some(app) = APP.get() {
        let _ = app.emit("clientcert:error", format!("{host}: certificate renegotiation failed — {err}"));
    }
}

static APP: OnceLock<tauri::AppHandle> = OnceLock::new();
pub fn init(app: tauri::AppHandle) {
    let _ = APP.set(app);
}

// ---------------------------------------------------------------------------- wire sniffer

/// Passes bytes through untouched while following the TLS record headers the server sends.
/// TLS 1.2: after the server's ChangeCipherSpec the only handshake record is its Finished; a
/// further one is a renegotiation (HelloRequest / new handshake). TLS 1.3 encrypts handshake
/// messages as type-23 records, so this never fires there.
pub struct Sniff {
    inner: BoxIo,
    host: String,
    hdr: [u8; 5],
    hdr_len: usize,
    body_left: usize,
    ccs: bool,
    hs_after_ccs: u32,
    noted: bool,
}

impl Sniff {
    pub fn new(inner: BoxIo, host: &str) -> Self {
        Sniff { inner, host: host.to_string(), hdr: [0; 5], hdr_len: 0, body_left: 0, ccs: false, hs_after_ccs: 0, noted: false }
    }

    fn scan(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.body_left > 0 {
                let n = self.body_left.min(data.len());
                self.body_left -= n;
                data = &data[n..];
                continue;
            }
            let n = (5 - self.hdr_len).min(data.len());
            self.hdr[self.hdr_len..self.hdr_len + n].copy_from_slice(&data[..n]);
            self.hdr_len += n;
            data = &data[n..];
            if self.hdr_len == 5 {
                self.hdr_len = 0;
                self.body_left = u16::from_be_bytes([self.hdr[3], self.hdr[4]]) as usize;
                match self.hdr[0] {
                    20 => self.ccs = true,
                    22 if self.ccs => {
                        self.hs_after_ccs += 1;
                        if self.hs_after_ccs >= 2 && !self.noted {
                            self.noted = true;
                            note_renegotiation(&self.host);
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

impl AsyncRead for Sniff {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &r {
            let new = buf.filled()[before..].to_vec();
            self.scan(&new);
        }
        r
    }
}

impl AsyncWrite for Sniff {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------- probe

/// The request target (path, without the query) of a raw request.
fn path_of(request: &[u8]) -> String {
    let line = request.split(|b| *b == b'\n').next().unwrap_or(&[]);
    let target = String::from_utf8_lossy(line).split_whitespace().nth(1).unwrap_or("/").to_string();
    let target = if let Some(i) = target.find("://") {
        // absolute-form: keep only the path
        target[i + 3..].find('/').map(|p| target[i + 3 + p..].to_string()).unwrap_or_else(|| "/".into())
    } else {
        target
    };
    target.split('?').next().unwrap_or("/").to_string()
}

/// One TLS 1.2 connection (rustls, sniffed) asking for `path`: does the server renegotiate?
async fn probe(t: &Target, path: &str) -> bool {
    let before = renegotiations(&t.host);
    let work = async {
        let io = crate::upstream::dial(&t.host, t.port, Duration::from_secs(8)).await.ok()?;
        let io: BoxIo = Box::new(Sniff::new(io, &t.host));
        let name = rustls::pki_types::ServerName::try_from(t.host.clone()).ok()?;
        let mut tls = crate::client::tls12_probe_connector().connect(name, io).await.ok()?;
        let host = if t.port == 443 { t.host.clone() } else { format!("{}:{}", t.host, t.port) };
        let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (Belchy client-certificate check)\r\nAccept: */*\r\nConnection: close\r\n\r\n");
        tls.write_all(req.as_bytes()).await.ok()?;
        let mut sink = vec![0u8; 16 * 1024];
        while let Ok(n) = tls.read(&mut sink).await {
            if n == 0 {
                break;
            }
        }
        Some(())
    };
    let _ = tokio::time::timeout(Duration::from_secs(10), work).await;
    renegotiations(&t.host) > before
}

fn should_probe(host: &str, path: &str) -> bool {
    let mut s = st().lock().unwrap();
    let paths = s.probed.entry(host.to_string()).or_default();
    // a handful of distinct pages per host is plenty; never the same page twice
    if paths.len() >= 20 || paths.contains(path) {
        return false;
    }
    paths.insert(path.to_string());
    true
}

/// Called after an exchange over the normal stack: did this host ask for the certificate later?
/// If so, switch it to the renegotiation-capable stack, make sure a certificate is chosen, and
/// return true so the caller retries the request (the server refused it before running it).
pub async fn should_retry(t: &Target, request: &[u8], status: Option<u16>, renegotiations_before: u64) -> bool {
    if !t.tls || enabled(&t.host) {
        return false;
    }
    let mut late = renegotiations(&t.host) > renegotiations_before;
    if !late && status == Some(403) {
        let path = path_of(request);
        if should_probe(&t.host, &path) {
            late = probe(t, &path).await;
        }
    }
    if !late {
        return false;
    }
    if !cfg!(windows) {
        if let Some(app) = APP.get() {
            let _ = app.emit("clientcert:error", format!("{} asks for the client certificate on specific pages (TLS renegotiation). That needs Belchy on Windows.", t.host));
        }
        return false;
    }
    enable(&t.host);
    if let Some(app) = APP.get() {
        let _ = app.emit("clientcert:late", t.host.clone());
    }
    // a certificate is needed now: the configured one, or ask (like the browser does)
    if crate::upstream::client_identity(&t.host).is_none() && crate::certprompt::ask(&t.host, Vec::new()).await != crate::certprompt::Outcome::Use {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_of_request_targets() {
        assert_eq!(path_of(b"GET /secure/a?x=1 HTTP/1.1\r\nHost: h\r\n\r\n"), "/secure/a");
        assert_eq!(path_of(b"POST https://h:8443/pay?y HTTP/1.1\r\n\r\n"), "/pay");
        assert_eq!(path_of(b"GET http://h HTTP/1.1\r\n\r\n"), "/");
    }

    #[test]
    fn sniffer_flags_a_renegotiation_but_not_a_normal_handshake() {
        // records: ServerHello(22) CCS(20) Finished(22) AppData(23) then a HelloRequest(22)
        fn rec(t: u8, len: usize) -> Vec<u8> {
            let mut v = vec![t, 3, 3, (len >> 8) as u8, len as u8];
            v.extend(std::iter::repeat(0u8).take(len));
            v
        }
        let (a, _b) = tokio::io::duplex(64);
        let mut s = Sniff::new(Box::new(a), "renego.test");
        let mut wire = Vec::new();
        for (t, l) in [(22u8, 60usize), (20, 1), (22, 40), (23, 100)] {
            wire.extend(rec(t, l));
        }
        // fed in odd-sized pieces, like a socket would
        for chunk in wire.chunks(7) {
            s.scan(chunk);
        }
        assert_eq!(renegotiations("renego.test"), 0, "a normal handshake is not a renegotiation");
        s.scan(&rec(22, 4));
        assert_eq!(renegotiations("renego.test"), 1);
    }
}
