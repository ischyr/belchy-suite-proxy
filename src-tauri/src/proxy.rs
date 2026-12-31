//! The intercepting proxy listener: plain HTTP forwarding, CONNECT tunnels
//! with on-the-fly TLS interception, request/response interception and
//! WebSocket (101 upgrade) passthrough. Inside TLS tunnels browsers may speak HTTP/2
//! (ALPN h2): each stream then goes through the same pipeline as an HTTP/1.1 request.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::Result;
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::client::{self, BoxIo};
use crate::engine::{Engine, EntryState};
use crate::http::{self, Target};
use crate::intercept::{Decision, Kind};

const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
pub const INTERNAL_HOSTS: [&str; 2] = ["belchy", "belchy.local"];

pub async fn accept_loop(listener: TcpListener, eng: Arc<Engine>) {
    let label = format!("proxy :{}", listener.local_addr().map(|a| a.port()).unwrap_or(0));
    loop {
        match listener.accept().await {
            Ok((sock, peer)) => {
                // other machines: allowlist / blocklist (refused connections are just closed)
                if !crate::guard::admit(peer, &label) {
                    drop(sock);
                    continue;
                }
                let _ = sock.set_nodelay(true);
                let eng = eng.clone();
                let auth = crate::guard::needs_auth(peer).then(|| (peer, label.clone()));
                tokio::spawn(async move {
                    match auth {
                        Some(a) => {
                            let _ = crate::guard::AUTH.scope(a, serve(Box::new(sock), eng, None)).await;
                        }
                        None => {
                            let _ = serve(Box::new(sock), eng, None).await;
                        }
                    }
                });
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(25)).await,
        }
    }
}

/// A stream that replays already-read bytes before reading from `inner`.
struct Rewind {
    prefix: Vec<u8>,
    pos: usize,
    inner: BoxIo,
}

impl AsyncRead for Rewind {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = buf.remaining().min(self.prefix.len() - self.pos);
            let start = self.pos;
            buf.put_slice(&self.prefix[start..start + n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Rewind {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

type BoxFut = Pin<Box<dyn Future<Output = Result<()>> + Send>>;

fn serve_boxed(io: BoxIo, eng: Arc<Engine>, tunnel: Option<Target>) -> BoxFut {
    Box::pin(serve(io, eng, tunnel))
}

/// Serves HTTP/1.x requests on a client connection. `tunnel` is set when we are
/// inside a CONNECT tunnel (the target is then fixed).
async fn serve(io: BoxIo, eng: Arc<Engine>, tunnel: Option<Target>) -> Result<()> {
    serve_with(io, eng, tunnel, 80).await
}

/// A connection redirected to an invisible listener (the client doesn't know about the proxy):
/// raw TLS → the target is the ClientHello's SNI; plain HTTP → the Host header. `port` is where the
/// client was going (the listener's upstream port).
pub async fn serve_invisible(io: BoxIo, eng: Arc<Engine>, port: u16, fallback_host: String) -> Result<()> {
    let mut inner = io;
    let mut prefix = Vec::new();
    let mut b = [0u8; 4096];
    match tokio::time::timeout(IDLE_TIMEOUT, inner.read(&mut b)).await {
        Ok(Ok(n)) if n > 0 => prefix.extend_from_slice(&b[..n]),
        _ => return Ok(()),
    }
    if prefix[0] != 0x16 {
        crate::invisible::note_target(&String::from_utf8_lossy(&prefix).lines().find_map(|l| l.strip_prefix("Host:").or_else(|| l.strip_prefix("host:")).map(|h| http::split_host_port(h.trim(), port).0)).unwrap_or_default());
        return Box::pin(serve_with(Box::new(Rewind { prefix, pos: 0, inner }), eng, None, port)).await;
    }
    // the whole first TLS record (the ClientHello) is needed to read the SNI
    while crate::invisible::tls_record_missing(&prefix) > 0 && prefix.len() < 64 * 1024 {
        match tokio::time::timeout(Duration::from_secs(10), inner.read(&mut b)).await {
            Ok(Ok(n)) if n > 0 => prefix.extend_from_slice(&b[..n]),
            _ => return Ok(()),
        }
    }
    let host = match crate::invisible::sni_of(&prefix).filter(|h| !h.is_empty()) {
        Some(h) => h,
        None if !fallback_host.trim().is_empty() => fallback_host.trim().to_ascii_lowercase(),
        None => {
            // at most one notice a minute: a device may retry constantly
            static LAST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let now = crate::engine::now_ms();
            if now.saturating_sub(LAST.swap(now, std::sync::atomic::Ordering::SeqCst)) > 60_000 {
                use tauri::Emitter;
                let _ = eng.app.emit("proxy:notice", format!("Invisible listener on port {port}: a TLS client connected without a server name (SNI), so Belchy can't tell which host it wants. Set a fallback host for that listener in Settings › Invisible proxy."));
            }
            return Ok(());
        }
    };
    crate::invisible::note_target(&host);
    let io = Rewind { prefix, pos: 0, inner };
    let cfg = eng.ca().server_config(&host, eng.settings().http2_browser)?;
    match TlsAcceptor::from(cfg).accept(io).await {
        Ok(tls) if tls.get_ref().1.alpn_protocol() == Some(&b"h2"[..]) => serve_h2(Box::new(tls), eng, Target { host, port, tls: true }).await,
        Ok(tls) => serve_boxed(Box::new(tls), eng, Some(Target { host, port, tls: true })).await,
        Err(e) => {
            eng.report_tls_error(&host, &e.to_string());
            Ok(())
        }
    }
}

/// `origin_port`: the port for origin-form requests whose Host header has none.
async fn serve_with(io: BoxIo, eng: Arc<Engine>, tunnel: Option<Target>, origin_port: u16) -> Result<()> {
    let mut r = BufReader::with_capacity(64 * 1024, io);
    loop {
        let msg = match tokio::time::timeout(IDLE_TIMEOUT, http::read_request_from_client(&mut r)).await {
            Err(_) => return Ok(()),
            Ok(Ok(Some(m))) => m,
            Ok(Ok(None)) => return Ok(()),
            Ok(Err(e)) => return Err(e.into()),
        };
        let (method, uri, version) = {
            let (m, u, v) = msg.head.request_parts();
            (m.to_string(), u.to_string(), v.to_string())
        };

        if tunnel.is_none() && method.eq_ignore_ascii_case("CONNECT") {
            if !authorized(&msg.head) {
                deny_auth(&mut r, msg.body_start < msg.raw.len()).await?;
                continue;
            }
            return connect_tunnel(r, eng, &uri).await;
        }

        let (target, origin) = match (&tunnel, http::parse_absolute(&uri)) {
            (Some(t), Some((_, o))) => (t.clone(), o),
            (Some(t), None) => (t.clone(), uri.clone()),
            (None, Some(x)) => x,
            (None, None) => {
                // origin-form sent straight to the listener (invisible proxying / browsing to us)
                let host_hdr = msg.head.get("host").unwrap_or("").to_string();
                let (h, p) = http::split_host_port(&host_hdr, origin_port);
                (Target { host: h, port: p, tls: false }, uri.clone())
            }
        };

        if target.host.is_empty() || eng.is_internal(&target, tunnel.is_none()) {
            let close = serve_internal(&mut r, &eng, &origin).await?;
            if close || msg.head.has_token("connection", "close") {
                let _ = r.get_mut().shutdown().await;
                return Ok(());
            }
            continue;
        }

        if tunnel.is_none() && !authorized(&msg.head) {
            deny_auth(&mut r, false).await?;
            if msg.head.has_token("connection", "close") {
                return Ok(());
            }
            continue;
        }

        let first = if version.is_empty() {
            format!("{method} {origin}")
        } else {
            format!("{method} {origin} {version}")
        };
        let request = http::rewrite_request_head(
            &msg.raw,
            msg.body_start,
            &first,
            &["proxy-connection", "proxy-authorization", "expect"],
        );
        let client_close = msg.head.has_token("connection", "close")
            || (version.eq_ignore_ascii_case("HTTP/1.0") && !msg.head.has_token("connection", "keep-alive"));

        let close = exchange(&mut Client::H1(&mut r), &eng, target, request).await?;
        if close || client_close {
            let _ = r.get_mut().shutdown().await;
            return Ok(());
        }
    }
}

/// Proxy authentication (Settings › Listener security): true when this connection needs none, or
/// the request carries the right `Proxy-Authorization`.
fn authorized(head: &http::Head) -> bool {
    let Ok((peer, label)) = crate::guard::AUTH.try_with(|a| a.clone()) else { return true };
    if crate::guard::credentials_ok(head.get("proxy-authorization")) {
        return true;
    }
    crate::guard::auth_failed(peer, &label);
    false
}

async fn deny_auth(r: &mut BufReader<BoxIo>, _had_body: bool) -> Result<()> {
    let body = "Belchy requires a proxy username and password from this device.";
    let resp = format!(
        "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Belchy\"\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nProxy-Connection: keep-alive\r\n\r\n{body}",
        body.len()
    );
    r.get_mut().write_all(resp.as_bytes()).await?;
    Ok(())
}

async fn connect_tunnel(mut r: BufReader<BoxIo>, eng: Arc<Engine>, authority: &str) -> Result<()> {
    let (host, port) = http::split_host_port(authority, 443);
    r.get_mut()
        .write_all(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: Belchy\r\n\r\n")
        .await?;
    r.get_mut().flush().await?;

    let mut prefix = r.buffer().to_vec();
    let mut inner = r.into_inner();
    if prefix.is_empty() {
        let mut b = [0u8; 1];
        match tokio::time::timeout(IDLE_TIMEOUT, inner.read(&mut b)).await {
            Ok(Ok(1)) => prefix.push(b[0]),
            _ => return Ok(()),
        }
    }
    let is_tls = prefix[0] == 0x16; // TLS handshake record
    let io = Rewind { prefix, pos: 0, inner };

    if is_tls {
        let cfg = eng.ca().server_config(&host, eng.settings().http2_browser)?;
        match TlsAcceptor::from(cfg).accept(io).await {
            Ok(tls) if tls.get_ref().1.alpn_protocol() == Some(&b"h2"[..]) => serve_h2(Box::new(tls), eng, Target { host, port, tls: true }).await,
            Ok(tls) => serve_boxed(Box::new(tls), eng, Some(Target { host, port, tls: true })).await,
            Err(e) => {
                eng.report_tls_error(&host, &e.to_string());
                Ok(())
            }
        }
    } else {
        serve_boxed(Box::new(io), eng, Some(Target { host, port, tls: false })).await
    }
}

// ---------------------------------------------------------------------------- HTTP/2 clients

/// Where a proxied exchange sends its response: an HTTP/1.1 connection, or one HTTP/2 stream.
enum Client<'a> {
    H1(&'a mut BufReader<BoxIo>),
    H2 { respond: Option<h2::server::SendResponse<Bytes>>, head: bool },
}

impl Client<'_> {
    /// Sends an HTTP/1.1-formatted response (re-framed as an HTTP/2 response on a stream).
    async fn deliver(&mut self, msg: &[u8]) -> io::Result<()> {
        match self {
            Client::H1(r) => {
                r.get_mut().write_all(msg).await?;
                r.get_mut().flush().await
            }
            Client::H2 { respond, head } => match respond.take() {
                Some(mut tx) => h2_send(&mut tx, msg, *head),
                None => Ok(()),
            },
        }
    }
}

/// Serves an HTTP/2 connection from the browser: every stream becomes a proxied exchange.
async fn serve_h2(io: BoxIo, eng: Arc<Engine>, target: Target) -> Result<()> {
    let mut conn = h2::server::Builder::new()
        .max_concurrent_streams(256)
        .initial_window_size(1 << 20)
        .initial_connection_window_size(8 << 20)
        .max_frame_size(1 << 16)
        .handshake::<_, Bytes>(io)
        .await?;
    // accept() also drives the connection (frames of the streams answered meanwhile)
    while let Some(next) = conn.accept().await {
        let Ok((req, respond)) = next else { break };
        let (eng, target) = (eng.clone(), target.clone());
        tokio::spawn(async move {
            let _ = h2_stream(req, respond, eng, target).await;
        });
    }
    Ok(())
}

/// Request bodies larger than this are cut (the browser upload is still drained).
const H2_MAX_BODY: usize = 64 * 1024 * 1024;

async fn h2_stream(req: ::http::Request<h2::RecvStream>, respond: h2::server::SendResponse<Bytes>, eng: Arc<Engine>, target: Target) -> Result<()> {
    let (parts, mut body) = req.into_parts();
    let mut data = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk?;
        let _ = body.flow_control().release_capacity(chunk.len());
        if data.len() < H2_MAX_BODY {
            data.extend_from_slice(&chunk);
        }
    }
    let request = h2_request_as_http11(&parts, &data, &target);
    let mut client = Client::H2 { respond: Some(respond), head: parts.method == ::http::Method::HEAD };
    let res = exchange(&mut client, &eng, target, request).await;
    // nothing was sent (response dropped while intercepted, or a failure): cancel the stream
    if let Client::H2 { respond: Some(mut tx), .. } = client {
        tx.send_reset(h2::Reason::CANCEL);
    }
    res.map(|_| ())
}

/// The HTTP/1.1 request a browser's HTTP/2 stream stands for (what history and the tools see).
fn h2_request_as_http11(parts: &::http::request::Parts, body: &[u8], target: &Target) -> Vec<u8> {
    let path = parts.uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    let def_port = if target.tls { 443 } else { 80 };
    let authority = parts
        .uri
        .authority()
        .map(|a| a.as_str().to_string())
        .or_else(|| parts.headers.get("host").and_then(|h| h.to_str().ok()).map(String::from))
        .unwrap_or_else(|| if target.port == def_port { target.host.clone() } else { format!("{}:{}", target.host, target.port) });
    let mut s = format!("{} {} HTTP/1.1\r\nHost: {}\r\n", parts.method, path, authority);
    let mut cookies: Vec<String> = Vec::new();
    let mut has_cl = false;
    for (name, value) in parts.headers.iter() {
        let n = name.as_str();
        match n {
            "host" | "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade" => continue,
            // HTTP/2 lets the browser split cookies over several fields; HTTP/1.1 wants one
            "cookie" => {
                cookies.push(String::from_utf8_lossy(value.as_bytes()).into_owned());
                continue;
            }
            "content-length" => has_cl = true,
            _ => {}
        }
        s.push_str(n);
        s.push_str(": ");
        s.push_str(&String::from_utf8_lossy(value.as_bytes()));
        s.push_str("\r\n");
    }
    if !cookies.is_empty() {
        s.push_str(&format!("cookie: {}\r\n", cookies.join("; ")));
    }
    let needs_body = !body.is_empty() || matches!(parts.method.as_str(), "POST" | "PUT" | "PATCH");
    if needs_body && !has_cl {
        s.push_str(&format!("content-length: {}\r\n", body.len()));
    }
    s.push_str("\r\n");
    let mut out = s.into_bytes();
    out.extend_from_slice(body);
    out
}

/// Sends an HTTP/1.1-formatted response on an HTTP/2 stream (connection headers dropped, a
/// chunked body de-chunked, Content-Length re-computed).
fn h2_send(tx: &mut h2::server::SendResponse<Bytes>, msg: &[u8], head_request: bool) -> io::Result<()> {
    let split = http::split_head(msg);
    let head = http::Head::parse(&msg[..split]);
    let status = head.status();
    let raw_body = &msg[split..];
    let body: Vec<u8> = if head.chunked() { http::dechunk(raw_body).unwrap_or_else(|| raw_body.to_vec()) } else { raw_body.to_vec() };
    let no_body = head_request || status == 204 || status == 304 || (100..200).contains(&status);
    let mut b = ::http::Response::builder().status(::http::StatusCode::from_u16(status).unwrap_or(::http::StatusCode::BAD_GATEWAY));
    for (k, v) in &head.headers {
        let lk = k.trim().to_ascii_lowercase();
        if matches!(lk.as_str(), "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade" | "te" | "http2-settings") {
            continue;
        }
        // a HEAD response keeps the length of the body it would have had
        if lk == "content-length" && !head_request {
            continue;
        }
        if let (Ok(name), Ok(value)) = (::http::header::HeaderName::from_bytes(lk.as_bytes()), ::http::header::HeaderValue::from_bytes(v.trim().as_bytes())) {
            b = b.header(name, value);
        }
    }
    if !no_body {
        b = b.header("content-length", body.len());
    }
    let resp = b.body(()).map_err(io::Error::other)?;
    let end = no_body || body.is_empty();
    let mut stream = tx.send_response(resp, end).map_err(io::Error::other)?;
    if !end {
        stream.send_data(Bytes::from(body), true).map_err(io::Error::other)?;
    }
    Ok(())
}

/// Records, optionally intercepts, forwards one request and relays the response.
/// Returns true when the client connection must be closed afterwards.
async fn exchange(client: &mut Client<'_>, eng: &Arc<Engine>, target: Target, request: Vec<u8>) -> Result<bool> {
    let (rules, h2_upstream) = {
        let s = eng.settings();
        (s.match_replace, s.http2_upstream)
    };
    // Match & Replace on the request, before it is recorded and intercepted
    let (request, rewritten) = match crate::rewrite::apply(&rules, crate::rewrite::Dir::Request, &request) {
        Some(r) => (r, true),
        None => (request, false),
    };
    let (method, path, query) = http::request_line_parts(&request);
    // CAPTCHA solver page, served on the target's own origin (never forwarded or recorded)
    if path.starts_with(crate::captcha::SOLVER_PATH) {
        let full = if query.is_empty() { path.clone() } else { format!("{path}?{query}") };
        let _ = client.deliver(&crate::captcha::serve(&full, &request)).await;
        return Ok(false);
    }
    let entry = eng.add_entry(target.clone(), request.clone());
    if rewritten {
        eng.update_ref(entry, |e| e.edited = true);
    }
    let id = entry.id;
    let mut request = request;

    let held = eng.stops_request(&target, &request);
    if held {
        eng.update_ref(entry,|e| e.state = EntryState::Intercepted);
        let decision = eng
            .intercept
            .wait(&eng.app, id, Kind::Request, target.clone(), request.clone(), method.clone(), path.clone())
            .await;
        match decision {
            Decision::Forward(Some(edited)) => {
                request = edited;
                let req = request.clone();
                eng.update_ref(entry,move |e| {
                    e.request = req;
                    e.edited = true;
                    e.state = EntryState::Pending;
                });
            }
            Decision::Forward(None) => eng.update_ref(entry,|e| e.state = EntryState::Pending),
            Decision::Drop => {
                eng.update_ref(entry,|e| e.state = EntryState::Dropped);
                let resp = http::simple_response(
                    502,
                    "Dropped",
                    "text/plain; charset=utf-8",
                    b"Request dropped by Belchy\n",
                    &[("Connection", "close")],
                );
                let _ = client.deliver(&resp).await;
                return Ok(true);
            }
        }
    }

    // HTTP/2 upstream (not for protocol upgrades such as WebSockets, which need HTTP/1.1)
    let upgrade = http::Head::parse(&request[..http::split_head(&request)]).get("upgrade").is_some();
    let sent = if h2_upstream && !upgrade {
        client::send_auto(&target, &request, eng.timeout()).await
    } else {
        client::send(&target, &request, eng.timeout()).await.map(|ex| (ex, false))
    };
    let ex = match sent {
        Ok((ex, used_h2)) => {
            if used_h2 || ex.http1_for_client.is_some() {
                // history shows the request as it went out, so Repeater re-sends it over HTTP/2
                let req = as_http2_request(&request);
                eng.update_ref(entry, move |e| e.request = req);
            }
            ex
        }
        Err(e) => {
            let msg = format!("{e:#}");
            let stored = msg.clone();
            eng.update_ref(entry,move |en| {
                en.state = EntryState::Error;
                en.error = Some(stored);
            });
            let low = msg.to_ascii_lowercase();
            let hint = if low.contains("no such host") || low.contains("lookup") || low.contains("could not connect") || low.contains("timed out connecting") || low.contains("upstream proxy") {
                "\n\nIf this site opens in a browser without Belchy, Belchy can probably reach it the same way:\nSettings > Network > Check a URL shows the proxy settings, the route and every DNS server it tried.\nOn networks with a proxy, PAC script or internal DNS, keep \"Follow this computer's proxy settings\" and\n\"Ask every network adapter's DNS server\" on; or add an upstream rule / a host override (host=IP).\n"
            } else {
                ""
            };
            let body = format!("Belchy could not complete the request to {}\n\n{}\n{hint}", target.origin(), msg);
            let resp = http::simple_response(
                502,
                "Bad Gateway",
                "text/plain; charset=utf-8",
                body.as_bytes(),
                &[("Connection", "close")],
            );
            let _ = client.deliver(&resp).await;
            return Ok(true);
        }
    };

    let client::Exchange {
        mut response,
        mut status,
        duration,
        close,
        upstream,
        http1_for_client,
        ..
    } = ex;
    let is_h2 = http1_for_client.is_some();
    let mut edited_response = false;
    if let Some(rw) = crate::rewrite::apply(&rules, crate::rewrite::Dir::Response, &response) {
        response = rw;
        status = http::status_of(&response);
        edited_response = true;
    }

    if eng.stops_response(&target, &request, &response, held) {
        eng.update_ref(entry,|e| e.state = EntryState::Intercepted);
        let decision = eng
            .intercept
            .wait(&eng.app, id, Kind::Response, target.clone(), response.clone(), method.clone(), path.clone())
            .await;
        match decision {
            Decision::Forward(Some(edited)) => {
                response = edited;
                status = http::status_of(&response);
                edited_response = true;
            }
            Decision::Forward(None) => {}
            Decision::Drop => {
                eng.update_ref(entry,|e| e.state = EntryState::Dropped);
                return Ok(true);
            }
        }
    }

    // the browser speaks HTTP/1.1: re-frame an HTTP/2 response (also after edits / rules)
    let to_client = if is_h2 { http2_view_to_http11(&response) } else { response.clone() };
    let write_res = client.deliver(&to_client).await;
    let ms = duration.as_millis() as u64;
    // passive YAML checks run off the proxy path, on a blocking thread
    let passive = {
        let s = eng.settings();
        s.passive_checks && (!s.checks_in_scope_only || eng.in_scope(&target.host))
    };
    if passive {
        let (eng2, t, rq, rs) = (eng.clone(), target.clone(), request.clone(), response.clone());
        tauri::async_runtime::spawn_blocking(move || eng2.checks.passive(&eng2.app, &t, &rq, &rs, ms, id));
    }
    // passive JavaScript recon: mine HTML/JS for endpoints + secrets (also off the proxy path)
    let recon = {
        let s = eng.settings();
        s.js_recon && (!s.checks_in_scope_only || eng.in_scope(&target.host))
    };
    if recon {
        let (eng2, t, rq, rs) = (eng.clone(), target.clone(), request.clone(), response.clone());
        tauri::async_runtime::spawn_blocking(move || eng2.js_recon.analyze(&eng2, &t, &rq, &rs));
    }
    // the browser's cookies / UA per host: runs paused by a CAPTCHA continue with them
    crate::captcha::observe(&target.host, &request, &response);
    // test-account vault: offer to save 2FA secrets enrolled through the proxied browser
    if eng.settings().vault_detect {
        let (eng2, t, rq, rs) = (eng.clone(), target.clone(), request.clone(), response.clone());
        tauri::async_runtime::spawn_blocking(move || eng2.vault.scan(&eng2.app, &t, &rq, &rs, id));
    }
    // Auth matrix sessions: logging in as a vault account through the proxy captures its session
    if eng.vault.follows_logins() {
        let (eng2, t, rq, rs) = (eng.clone(), target.clone(), request.clone(), response.clone());
        tauri::async_runtime::spawn_blocking(move || {
            if let Some(a) = eng2.vault.capture_session(&t, &rq, &rs) {
                use tauri::Emitter;
                let _ = eng2.app.emit("vault:session", serde_json::json!({ "id": a.id, "label": a.label, "host": t.host }));
                let _ = eng2.app.emit("vault:changed", eng2.vault.status());
            }
        });
    }
    // live Assistant commentary: queue new in-scope endpoints for a short AI note (History column)
    if eng.assistant.live_enabled() && crate::livenotes::scope_ok(&eng) && eng.in_scope(&target.host) {
        eng.live_notes.observe(&eng, id, &target, &request, Some(&response));
    }
    // AI scan (Auto): new in-scope endpoints get an AI-planned, OWASP-style test pass
    if eng.ai_scan.config().auto && eng.in_scope(&target.host) && crate::license::allows(crate::license::Feature::Assistant) {
        eng.ai_scan.observe(&eng, id, &target, &request, &response);
    }
    // IDOR watch: does one test account's traffic carry another account's data? (no requests sent)
    if eng.idor.enabled() && eng.in_scope(&target.host) && crate::license::allows(crate::license::Feature::AuthMatrix) {
        let (eng2, t, rq, rs) = (eng.clone(), target.clone(), request.clone(), response.clone());
        tauri::async_runtime::spawn_blocking(move || eng2.idor.observe(&eng2, id, &t, &rq, &rs));
    }
    // live audit: queue new in-scope requests for active scanning as you browse
    if eng.settings().live_audit && eng.in_scope(&target.host) {
        eng.live_audit.enqueue(&target, &request);
    }
    // access-control testing (Autorize-style): replay this request as the other identities
    if !is_h2 && eng.authz.wants(&method, &path, eng.in_scope(&target.host)) {
        let authz = eng.authz.clone();
        let (app, checks, t, rq, rs, to) = (eng.app.clone(), eng.checks.clone(), target.clone(), request.clone(), response.clone(), eng.timeout());
        tauri::async_runtime::spawn(async move { authz.test(app, checks, t, rq, rs, to).await });
    }
    eng.update_ref(entry,move |e| {
        e.response = Some(response);
        e.status = Some(status);
        e.duration_ms = Some(ms);
        e.state = EntryState::Done;
        if edited_response {
            e.edited = true;
        }
    });
    write_res?;

    if status == 101 {
        if let (Some(upstream), Client::H1(r)) = (upstream, client) {
            tunnel_upgrade(r, upstream).await;
        }
        return Ok(true);
    }
    Ok(close)
}

/// `GET /x HTTP/1.1` → `GET /x HTTP/2` (rest of the message unchanged).
fn as_http2_request(raw: &[u8]) -> Vec<u8> {
    let end = raw.iter().position(|&b| b == b'\n').unwrap_or(raw.len());
    let line = String::from_utf8_lossy(&raw[..end]);
    let line = line.trim_end_matches('\r');
    let mut parts: Vec<&str> = line.split(' ').collect();
    if parts.len() >= 3 {
        let last = parts.len() - 1;
        parts[last] = "HTTP/2";
    }
    let mut out = parts.join(" ").into_bytes();
    out.extend_from_slice(b"\r");
    out.extend_from_slice(&raw[end..]);
    out
}

/// Renders an `HTTP/2 200 OK` view as HTTP/1.1 for the browser, framed by Content-Length.
fn http2_view_to_http11(view: &[u8]) -> Vec<u8> {
    let split = http::split_head(view);
    let head = String::from_utf8_lossy(&view[..split]);
    let mut lines = head.split('\n').map(|l| l.trim_end_matches('\r')).filter(|l| !l.is_empty());
    let first = lines.next().unwrap_or("HTTP/2 502");
    let status = http::status_of(view);
    let rest = first.splitn(2, ' ').nth(1).unwrap_or("502");
    let mut out = format!("HTTP/1.1 {rest}\r\n");
    for l in lines {
        let name = l.split_once(':').map(|(k, _)| k.trim().to_ascii_lowercase()).unwrap_or_default();
        if matches!(name.as_str(), "content-length" | "transfer-encoding" | "connection" | "keep-alive") {
            continue;
        }
        out.push_str(l);
        out.push_str("\r\n");
    }
    let body = &view[split..];
    if !(status < 200 || status == 204 || status == 304) {
        out.push_str(&format!("content-length: {}\r\n", body.len()));
    }
    out.push_str("\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

/// After a 101 Switching Protocols, blindly pipe bytes both ways (WebSockets).
async fn tunnel_upgrade(client: &mut BufReader<BoxIo>, mut upstream: BufReader<BoxIo>) {
    let client_left = client.buffer().to_vec();
    let upstream_left = upstream.buffer().to_vec();
    if !client_left.is_empty() && upstream.get_mut().write_all(&client_left).await.is_err() {
        return;
    }
    if !upstream_left.is_empty() && client.get_mut().write_all(&upstream_left).await.is_err() {
        return;
    }
    let _ = tokio::io::copy_bidirectional(client.get_mut(), upstream.get_mut()).await;
}

/// http://belchy/ — landing page with CA certificate download, plus
/// /show/<id> which replays a stored response ("Show response in browser").
/// Returns true when the connection must be closed afterwards.
async fn serve_internal(r: &mut BufReader<BoxIo>, eng: &Engine, path: &str) -> Result<bool> {
    // a generated CSRF PoC ("Test in browser"): served from a cross-site origin, like an attacker's page
    if let Some(rest) = path.strip_prefix("/csrf/") {
        r.get_mut().write_all(&crate::csrfpoc::page(rest)).await?;
        r.get_mut().flush().await?;
        return Ok(true);
    }
    if let Some(rest) = path.strip_prefix("/show/") {
        let id: u64 = rest.split(['?', '/', '#']).next().unwrap_or("").parse().unwrap_or(0);
        let resp = eng.with_entry(id, |e| e.response.clone()).flatten().unwrap_or_else(|| {
            http::simple_response(404, "Not Found", "text/plain", b"No stored response for this item\n", &[])
        });
        r.get_mut().write_all(&resp).await?;
        r.get_mut().flush().await?;
        // the stored response may be close-delimited, so always end the connection
        return Ok(true);
    }
    let ca = eng.ca();
    let resp = if path.starts_with("/api/status") {
        // read by the Belchy Firefox extension (status, scope sync). No CORS header: web pages
        // can't read it; extensions with host permissions can.
        let s = eng.settings();
        let body = serde_json::json!({
            "app": "Belchy",
            "version": env!("CARGO_PKG_VERSION"),
            "listen_host": s.listen_host,
            "listen_port": s.listen_port,
            "scope": s.scope,
            "intercept": eng.intercept.enabled(),
            "ca_sha256": ca.fingerprint(),
        });
        http::simple_response(200, "OK", "application/json", body.to_string().as_bytes(), &[("Cache-Control", "no-store")])
    } else if path.starts_with("/firefox-ca") {
        // served inline (no attachment): Firefox opens its "Trust this CA to identify websites" dialog
        http::simple_response(200, "OK", "application/x-x509-ca-cert", &ca.cert_der, &[("Cache-Control", "no-store")])
    } else if path.starts_with("/cert") {
        http::simple_response(
            200,
            "OK",
            "application/x-x509-ca-cert",
            &ca.cert_der,
            &[("Content-Disposition", "attachment; filename=\"belchy-ca.cer\"")],
        )
    } else if path.starts_with("/pem") {
        http::simple_response(
            200,
            "OK",
            "application/x-pem-file",
            ca.cert_pem.as_bytes(),
            &[("Content-Disposition", "attachment; filename=\"belchy-ca.pem\"")],
        )
    } else {
        let html = format!(
            r#"<!doctype html><html><head><meta charset="utf-8"><title>Belchy</title>
<style>body{{background:#1f2022;color:#e2e3e6;font:15px/1.6 "Segoe UI",system-ui,sans-serif;display:flex;justify-content:center;padding:60px 20px}}
.card{{max-width:640px;background:#2b2d30;border:1px solid #3d3f44;border-radius:14px;padding:32px 36px;border-top:3px solid #ff6a35}}
h1{{margin:0 0 6px;font-size:24px}}h1 span{{color:#f5be55}}p{{color:#a8abb2}}
a.btn{{display:inline-block;margin:8px 10px 8px 0;padding:10px 18px;border-radius:8px;background:#ff6a35;color:#fff;text-decoration:none;font-weight:650}}
a.alt{{background:#36383c;color:#e2e3e6}}code{{font-family:Consolas,monospace;font-size:12px;color:#f5be55;word-break:break-all}}</style></head>
<body><div class="card"><h1><span>Belchy</span> is intercepting this browser</h1>
<p>Download the Belchy CA certificate and import it into your browser's <b>Authorities</b> (trusted root) store to intercept HTTPS without warnings.</p>
<a class="btn" href="/cert">Download CA certificate (.cer)</a><a class="btn alt" href="/pem">PEM format</a>
<p>SHA-256 fingerprint:<br><code>{}</code></p></div></body></html>"#,
            ca.fingerprint()
        );
        http::simple_response(200, "OK", "text/html; charset=utf-8", html.as_bytes(), &[])
    };
    r.get_mut().write_all(&resp).await?;
    r.get_mut().flush().await?;
    Ok(false)
}
