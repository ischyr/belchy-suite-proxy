//! Test lab for Windows authentication: a tiny HTTP server (and CONNECT proxy) that demands
//! Negotiate / NTLM and checks the answers with the Windows security layer (AcceptSecurityContext)
//! — so a handshake with the current Windows sign-in really succeeds, and a wrong account fails.
//!
//!   cargo run --example ntlm_lab -- <port> [server|proxy] [negotiate|ntlm]
//!
//! server: every path except /open and /stats needs sign-in; an authenticated connection stays
//!         authenticated (like IIS). 200 body: "hello <DOMAIN\user> <path>".
//! proxy:  CONNECT needs Proxy-Authorization, then tunnels to the target.
//! /stats  (server): JSON {handshakes, ok, denied, browser_legs} — browser_legs counts requests whose
//!         Authorization came from the client itself (the proxy should answer for it).

#[cfg(not(windows))]
fn main() {
    eprintln!("ntlm_lab needs Windows");
}

#[cfg(windows)]
fn main() {
    lab::main()
}

#[cfg(windows)]
mod lab {
    use std::ffi::c_void;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicU64, Ordering};

    use base64::Engine as _;
    use windows_sys::Win32::Security::Authentication::Identity::*;
    use windows_sys::Win32::Security::Credentials::SecHandle;

    static HANDSHAKES: AtomicU64 = AtomicU64::new(0);
    static OK: AtomicU64 = AtomicU64::new(0);
    static DENIED: AtomicU64 = AtomicU64::new(0);
    static CLIENT_TOKENS: AtomicU64 = AtomicU64::new(0);

    const B64: base64::engine::general_purpose::GeneralPurpose = base64::engine::general_purpose::STANDARD;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    struct Server {
        cred: SecHandle,
        ctx: SecHandle,
        have: bool,
        pkg: String,
    }

    enum Step {
        Continue(Vec<u8>),
        Done(String),
        Denied(i32),
    }

    impl Server {
        fn new(pkg: &str) -> Server {
            let mut cred: SecHandle = unsafe { std::mem::zeroed() };
            let p = wide(pkg);
            let st = unsafe { AcquireCredentialsHandleW(null(), p.as_ptr(), 1, null(), null(), None, null(), &mut cred, null_mut()) };
            assert_eq!(st, 0, "AcquireCredentialsHandle inbound");
            Server { cred, ctx: unsafe { std::mem::zeroed() }, have: false, pkg: pkg.to_string() }
        }

        fn step(&mut self, token: &[u8]) -> Step {
            let mut tok = token.to_vec();
            let mut inb = [SecBuffer { cbBuffer: tok.len() as u32, BufferType: 2, pvBuffer: tok.as_mut_ptr() as *mut c_void }];
            let ind = SecBufferDesc { ulVersion: 0, cBuffers: 1, pBuffers: inb.as_mut_ptr() };
            let mut outb = [SecBuffer { cbBuffer: 0, BufferType: 2, pvBuffer: null_mut() }];
            let mut outd = SecBufferDesc { ulVersion: 0, cBuffers: 1, pBuffers: outb.as_mut_ptr() };
            let mut attrs = 0u32;
            let st = unsafe { AcceptSecurityContext(&self.cred, if self.have { &self.ctx } else { null() }, &ind, 0x100 | 0x800, 0x10, &mut self.ctx, &mut outd, &mut attrs, null_mut()) };
            let mut out = Vec::new();
            if !outb[0].pvBuffer.is_null() {
                out = unsafe { std::slice::from_raw_parts(outb[0].pvBuffer as *const u8, outb[0].cbBuffer as usize) }.to_vec();
                unsafe { FreeContextBuffer(outb[0].pvBuffer) };
            }
            match st {
                0x0009_0312 => {
                    self.have = true;
                    Step::Continue(out)
                }
                0 => {
                    self.have = true;
                    let mut names: SecPkgContext_NamesW = unsafe { std::mem::zeroed() };
                    let mut who = String::from("?");
                    if unsafe { QueryContextAttributesW(&self.ctx, 1, &mut names as *mut _ as *mut c_void) } == 0 && !names.sUserName.is_null() {
                        let mut n = 0;
                        while unsafe { *names.sUserName.add(n) } != 0 {
                            n += 1;
                        }
                        who = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(names.sUserName, n) });
                        unsafe { FreeContextBuffer(names.sUserName as *mut c_void) };
                    }
                    Step::Done(who)
                }
                e => Step::Denied(e),
            }
        }
    }

    impl Drop for Server {
        fn drop(&mut self) {
            unsafe {
                if self.have {
                    DeleteSecurityContext(&self.ctx);
                }
                FreeCredentialsHandle(&self.cred);
            }
        }
    }

    fn read_req(s: &mut TcpStream) -> Option<(String, Vec<(String, String)>, Vec<u8>)> {
        let mut buf = Vec::new();
        let mut b = [0u8; 1];
        while !buf.ends_with(b"\r\n\r\n") {
            if s.read(&mut b).ok()? == 0 {
                return None;
            }
            buf.push(b[0]);
        }
        let text = String::from_utf8_lossy(&buf).to_string();
        let mut lines = text.split("\r\n");
        let first = lines.next()?.to_string();
        let headers: Vec<(String, String)> = lines.filter_map(|l| l.split_once(':').map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))).collect();
        let len: usize = headers.iter().find(|(k, _)| k == "content-length").and_then(|(_, v)| v.parse().ok()).unwrap_or(0);
        let mut body = vec![0u8; len];
        s.read_exact(&mut body).ok()?;
        Some((first, headers, body))
    }

    fn respond(s: &mut TcpStream, status: &str, extra: &[String], body: &str, close: bool) {
        let mut r = format!("HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n", body.len());
        for e in extra {
            r.push_str(e);
            r.push_str("\r\n");
        }
        r.push_str(if close { "Connection: close\r\n\r\n" } else { "Connection: keep-alive\r\n\r\n" });
        r.push_str(body);
        let _ = s.write_all(r.as_bytes());
    }

    fn offers(hdr: &str, schemes: &[&str]) -> Vec<String> {
        schemes.iter().map(|s| format!("{hdr}: {s}")).collect()
    }

    /// Runs one handshake leg from an `Authorization` / `Proxy-Authorization` value.
    fn leg(ctx: &mut Option<Server>, value: &str) -> Option<Step> {
        let (scheme, tok) = value.split_once(' ')?;
        let pkg = if scheme.eq_ignore_ascii_case("negotiate") { "Negotiate" } else if scheme.eq_ignore_ascii_case("ntlm") { "NTLM" } else { return None };
        let tok = B64.decode(tok.trim()).ok()?;
        if ctx.as_ref().map_or(true, |c| c.pkg != pkg) || tok.get(8) == Some(&1) {
            *ctx = Some(Server::new(pkg));
            HANDSHAKES.fetch_add(1, Ordering::SeqCst);
        }
        Some(ctx.as_mut().unwrap().step(&tok))
    }

    fn server_conn(mut s: TcpStream, schemes: Vec<&'static str>) {
        let mut ctx: Option<Server> = None;
        let mut user: Option<String> = None;
        while let Some((first, headers, _)) = read_req(&mut s) {
            let path = first.split_whitespace().nth(1).unwrap_or("/").to_string();
            if path == "/stats" {
                let j = format!("{{\"handshakes\":{},\"ok\":{},\"denied\":{},\"client_tokens\":{}}}", HANDSHAKES.load(Ordering::SeqCst), OK.load(Ordering::SeqCst), DENIED.load(Ordering::SeqCst), CLIENT_TOKENS.load(Ordering::SeqCst));
                respond(&mut s, "200 OK", &[], &j, false);
                continue;
            }
            if path == "/open" {
                respond(&mut s, "200 OK", &[], "open", false);
                continue;
            }
            let ua = headers.iter().find(|(k, _)| k == "user-agent").map(|(_, v)| v.clone()).unwrap_or_default();
            if let Some((_, a)) = headers.iter().find(|(k, _)| k == "authorization") {
                // a token the browser made itself (the test client marks itself)
                if ua.contains("lab-client-auth") {
                    CLIENT_TOKENS.fetch_add(1, Ordering::SeqCst);
                }
                match leg(&mut ctx, a) {
                    Some(Step::Continue(out)) => {
                        let sch = ctx.as_ref().unwrap().pkg.clone();
                        respond(&mut s, "401 Unauthorized", &[format!("WWW-Authenticate: {sch} {}", B64.encode(out))], "continue", false);
                        continue;
                    }
                    Some(Step::Done(who)) => {
                        OK.fetch_add(1, Ordering::SeqCst);
                        user = Some(who);
                    }
                    Some(Step::Denied(e)) => {
                        DENIED.fetch_add(1, Ordering::SeqCst);
                        ctx = None;
                        respond(&mut s, "401 Unauthorized", &offers("WWW-Authenticate", &schemes), &format!("denied 0x{:08x}", e as u32), false);
                        continue;
                    }
                    None => {}
                }
            }
            match &user {
                Some(u) => respond(&mut s, "200 OK", &[], &format!("hello {u} {path}"), false),
                None => respond(&mut s, "401 Unauthorized", &offers("WWW-Authenticate", &schemes), "sign in", false),
            }
        }
    }

    fn proxy_conn(mut s: TcpStream, schemes: Vec<&'static str>) {
        let mut ctx: Option<Server> = None;
        while let Some((first, headers, _)) = read_req(&mut s) {
            let mut parts = first.split_whitespace();
            let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or("").to_string());
            if method != "CONNECT" {
                respond(&mut s, "407 Proxy Authentication Required", &offers("Proxy-Authenticate", &schemes), "this lab proxy only tunnels (CONNECT)", true);
                return;
            }
            let authed = match headers.iter().find(|(k, _)| k == "proxy-authorization").and_then(|(_, a)| leg(&mut ctx, a)) {
                Some(Step::Continue(out)) => {
                    let sch = ctx.as_ref().unwrap().pkg.clone();
                    respond(&mut s, "407 Proxy Authentication Required", &[format!("Proxy-Authenticate: {sch} {}", B64.encode(out))], "continue", false);
                    continue;
                }
                Some(Step::Done(_)) => true,
                Some(Step::Denied(_)) => {
                    DENIED.fetch_add(1, Ordering::SeqCst);
                    false
                }
                None => false,
            };
            if !authed {
                // like many corporate proxies: the first 407 closes the connection
                respond(&mut s, "407 Proxy Authentication Required", &offers("Proxy-Authenticate", &schemes), "proxy sign-in required", true);
                return;
            }
            OK.fetch_add(1, Ordering::SeqCst);
            let Ok(up) = TcpStream::connect(&target) else {
                respond(&mut s, "502 Bad Gateway", &[], "no route", true);
                return;
            };
            let _ = s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n");
            let (mut a, mut b) = (s.try_clone().unwrap(), up.try_clone().unwrap());
            let (mut c, mut d) = (up, s);
            std::thread::spawn(move || {
                let _ = std::io::copy(&mut a, &mut b);
                let _ = b.shutdown(std::net::Shutdown::Write);
            });
            let _ = std::io::copy(&mut c, &mut d);
            let _ = d.shutdown(std::net::Shutdown::Write);
            return;
        }
    }

    pub fn main() {
        let args: Vec<String> = std::env::args().collect();
        let port: u16 = args.get(1).and_then(|p| p.parse().ok()).unwrap_or(18400);
        let mode = args.get(2).cloned().unwrap_or_else(|| "server".into());
        let schemes: Vec<&'static str> = if args.get(3).map(|s| s.as_str()) == Some("ntlm") { vec!["NTLM"] } else { vec!["Negotiate", "NTLM"] };
        let l = TcpListener::bind(("127.0.0.1", port)).expect("bind");
        println!("ntlm_lab {mode} on 127.0.0.1:{port} offering {}", schemes.join(", "));
        for s in l.incoming().flatten() {
            let sch = schemes.clone();
            let proxy = mode == "proxy";
            std::thread::spawn(move || if proxy { proxy_conn(s, sch) } else { server_conn(s, sch) });
        }
    }
}
