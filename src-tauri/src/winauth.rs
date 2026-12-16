//! Windows authentication (Kerberos / NTLM, "Negotiate") for intranet sites and corporate proxies.
//!
//! NTLM authenticates a TCP *connection* with a 3-leg handshake, so it breaks behind any proxy
//! that pools upstream connections — the browser's legs land on different connections. Belchy
//! therefore answers the challenge itself: when a site matching a rule says 401 with
//! `WWW-Authenticate: Negotiate` / `NTLM`, the request is re-sent on a dedicated connection with
//! the handshake done through the Windows security layer (SSPI) — with the user's own Windows
//! sign-in, or credentials entered in Settings. Hosts known to need it are authenticated up front.
//! The same handshake answers a corporate proxy's 407 on CONNECT (see `upstream`).
// on Linux / macOS the handshake helpers are unused: rules are kept, the sign-in reports "needs Windows"
#![cfg_attr(not(windows), allow(dead_code))]

use std::collections::HashSet;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Result};
use base64::Engine as _;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};

use crate::client::Exchange;
use crate::http::{self, Head, Target};

const B64: base64::engine::general_purpose::GeneralPurpose = base64::engine::general_purpose::STANDARD;

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct WinAuthRule {
    pub enabled: bool,
    /// host patterns, comma separated (scope syntax: `*.corp.local, intranet, !public.corp.local`)
    pub hosts: String,
    /// "current" = this Windows sign-in, "credentials" = the account below
    pub mode: String,
    pub domain: String,
    pub username: String,
    /// only ever sent by the UI to set a new password; never stored or returned
    #[serde(skip_serializing_if = "String::is_empty")]
    pub password: String,
    /// the password, protected with the Windows account (DPAPI), base64
    pub password_enc: String,
    /// "auto" | "negotiate" | "ntlm"
    pub scheme: String,
}

static RULES: RwLock<Vec<WinAuthRule>> = RwLock::new(Vec::new());
/// hosts that asked for Windows authentication: later requests authenticate up front
static NEEDS: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
static APP: OnceLock<tauri::AppHandle> = OnceLock::new();
static LAST_ERR: Mutex<Option<(String, Instant)>> = Mutex::new(None);

fn needs() -> &'static Mutex<HashSet<String>> {
    NEEDS.get_or_init(|| Mutex::new(HashSet::new()))
}

pub fn init(app: tauri::AppHandle) {
    let _ = APP.set(app);
}

/// Protects a newly entered password before the rule is saved (settings.json never holds it).
pub fn seal_passwords(rules: &mut [WinAuthRule]) {
    for r in rules.iter_mut() {
        if !r.password.is_empty() {
            r.password_enc = protect(&r.password);
            r.password.clear();
        }
    }
}

fn protect(pw: &str) -> String {
    #[cfg(windows)]
    {
        crate::vault::dpapi_with(pw.as_bytes(), true, b"belchy-winauth").map(|b| B64.encode(b)).unwrap_or_default()
    }
    #[cfg(not(windows))]
    {
        B64.encode(pw.as_bytes())
    }
}

fn unprotect(enc: &str) -> Option<String> {
    let b = B64.decode(enc.as_bytes()).ok()?;
    #[cfg(windows)]
    let b = crate::vault::dpapi_with(&b, false, b"belchy-winauth").ok()?;
    String::from_utf8(b).ok()
}

pub fn configure(rules: &[WinAuthRule]) {
    *RULES.write() = rules.to_vec();
    needs().lock().clear();
}

pub fn rule_for(host: &str) -> Option<WinAuthRule> {
    RULES.read().iter().find(|r| {
        r.enabled && {
            let pats: Vec<String> = r.hosts.split(',').map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect();
            !pats.is_empty() && crate::scope::in_scope(&pats, host)
        }
    }).cloned()
}

/// (user, domain, password) for an explicit-credentials rule; None = the current Windows sign-in.
fn identity(r: &WinAuthRule) -> Result<Option<(String, String, String)>> {
    if r.mode != "credentials" {
        return Ok(None);
    }
    let (mut domain, mut user) = (r.domain.trim().to_string(), r.username.trim().to_string());
    if let Some((d, u)) = user.clone().split_once('\\') {
        domain = d.to_string();
        user = u.to_string();
    }
    if user.is_empty() {
        bail!("the Windows authentication rule has no username");
    }
    let pw = unprotect(&r.password_enc).ok_or_else(|| anyhow!("the stored password can't be read (set it again)"))?;
    Ok(Some((user, domain, pw)))
}

/// The schemes offered in a 401 / 407 (`WWW-Authenticate` / `Proxy-Authenticate` values).
pub fn offers(head: &Head, header: &str) -> Vec<String> {
    head.headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(header))
        .flat_map(|(_, v)| v.split(',').map(|s| s.trim().split_whitespace().next().unwrap_or("").to_ascii_lowercase()))
        .filter(|s| s == "negotiate" || s == "ntlm")
        .collect()
}

/// The token in `<scheme> <base64>` of a challenge header.
pub fn challenge(head: &Head, header: &str, scheme: &str) -> Option<Vec<u8>> {
    head.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(header)).find_map(|(_, v)| {
        let v = v.trim();
        let (s, tok) = v.split_once(' ')?;
        if s.eq_ignore_ascii_case(scheme) {
            B64.decode(tok.trim().as_bytes()).ok()
        } else {
            None
        }
    })
}

/// SSPI package for a rule and what the server offered.
pub fn package_for(rule_scheme: &str, offered: &[String]) -> &'static str {
    match rule_scheme {
        "ntlm" => "NTLM",
        "negotiate" => "Negotiate",
        _ => {
            if offered.is_empty() || offered.iter().any(|o| o == "negotiate") {
                "Negotiate"
            } else {
                "NTLM"
            }
        }
    }
}

fn note_error(host: &str, msg: &str) {
    let mut g = LAST_ERR.lock();
    if g.as_ref().map_or(false, |(h, t)| h == host && t.elapsed() < Duration::from_secs(60)) {
        return;
    }
    *g = Some((host.to_string(), Instant::now()));
    if let Some(app) = APP.get() {
        use tauri::Emitter;
        let _ = app.emit("winauth:error", format!("Windows sign-in to {host} failed: {msg}"));
    }
}

/// Sets / replaces a header line ("Name: value") in a raw HTTP/1.1 request.
fn with_header(request: &[u8], name: &str, value: &str) -> Vec<u8> {
    let bs = http::split_head(request);
    let head = String::from_utf8_lossy(&request[..bs]).to_string();
    let mut lines: Vec<String> = head.trim_end_matches(['\r', '\n']).split('\n').map(|l| l.trim_end_matches('\r').to_string()).collect();
    lines.retain(|l| !l.split_once(':').map_or(false, |(k, _)| k.trim().eq_ignore_ascii_case(name)));
    // the connection must stay open between the handshake legs
    lines.retain(|l| !l.split_once(':').map_or(false, |(k, _)| k.trim().eq_ignore_ascii_case("connection")));
    lines.push(format!("{name}: {value}"));
    lines.push("Connection: keep-alive".into());
    // Windows sign-in is HTTP/1.1 only (servers answer HTTP_1_1_REQUIRED on HTTP/2)
    if let Some(first) = lines.first_mut() {
        let mut p: Vec<&str> = first.splitn(3, ' ').collect();
        if p.len() == 3 && p[2].to_ascii_uppercase().starts_with("HTTP/2") {
            p[2] = "HTTP/1.1";
            *first = p.join(" ");
        }
    }
    let mut out = lines.join("\r\n").into_bytes();
    out.extend_from_slice(b"\r\n\r\n");
    out.extend_from_slice(&request[bs..]);
    out
}

/// Does the client already try Windows auth itself (its legs would break behind the proxy)?
fn client_attempts(request: &[u8]) -> bool {
    let bs = http::split_head(request);
    Head::parse(&request[..bs]).get("authorization").map_or(false, |a| {
        let a = a.trim_start().to_ascii_lowercase();
        a.starts_with("negotiate ") || a.starts_with("ntlm ")
    })
}

/// Before sending: a host known to need Windows auth (or a client already trying it) is
/// authenticated right away. None = send normally.
pub async fn preemptive(t: &Target, request: &[u8], timeout: Duration) -> Option<Result<Exchange>> {
    let rule = rule_for(&t.host)?;
    if !needs().lock().contains(&t.host.to_ascii_lowercase()) && !client_attempts(request) {
        return None;
    }
    Some(authenticated(t, request, timeout, &rule, &[]).await)
}

/// After sending: a 401 asking for Negotiate / NTLM from a host with a rule → authenticate and
/// send again. Anything else is returned as it was.
pub async fn after(t: &Target, request: &[u8], timeout: Duration, res: Result<Exchange>) -> Result<Exchange> {
    let Ok(ex) = &res else { return res };
    if ex.status == 407 {
        // plain HTTP forwarded to an upstream proxy that wants Windows sign-in
        let head = Head::parse(&ex.response[..http::split_head(&ex.response)]);
        if !offers(&head, "proxy-authenticate").is_empty() {
            note_error(&t.host, "the upstream proxy asks for Windows sign-in (407) — tick Win on its rule in Settings › Upstream proxies");
        }
        return res;
    }
    if ex.status != 401 {
        return res;
    }
    let Some(rule) = rule_for(&t.host) else { return res };
    let head = Head::parse(&ex.response[..http::split_head(&ex.response)]);
    let offered = offers(&head, "www-authenticate");
    if offered.is_empty() {
        return res;
    }
    needs().lock().insert(t.host.to_ascii_lowercase());
    match authenticated(t, request, timeout, &rule, &offered).await {
        Ok(ex) => Ok(ex),
        Err(e) => {
            note_error(&t.host, &format!("{e:#}"));
            res
        }
    }
}

async fn authenticated(t: &Target, request: &[u8], timeout: Duration, rule: &WinAuthRule, offered: &[String]) -> Result<Exchange> {
    #[cfg(not(windows))]
    {
        let _ = (t, request, timeout, rule, offered);
        bail!("Windows authentication (Kerberos / NTLM) needs Belchy on Windows");
    }
    #[cfg(windows)]
    {
        let package = package_for(&rule.scheme, offered);
        let mut ctx = sspi::Client::new(package, &format!("HTTP/{}", t.host), identity(rule)?)?;
        let start = Instant::now();
        let tok1 = ctx.step(None)?;
        let io = crate::client::connect(t, timeout).await?;
        let r = tokio::io::BufReader::with_capacity(64 * 1024, io);
        let mut ex = crate::client::send_h1(r, &with_header(request, "Authorization", &format!("{package} {}", B64.encode(&tok1))), timeout, start).await?;
        let mut legs = 1;
        // NTLM: 401 + challenge → answer on the same connection (Kerberos usually succeeds at once)
        while ex.status == 401 && legs < 3 {
            let head = Head::parse(&ex.response[..http::split_head(&ex.response)]);
            let Some(ch) = challenge(&head, "www-authenticate", package) else { break };
            if ex.close {
                bail!("the server closed the connection in the middle of the handshake");
            }
            let tok = ctx.step(Some(&ch))?;
            if tok.is_empty() {
                break;
            }
            let r = ex.upstream.take().ok_or_else(|| anyhow!("connection lost during the handshake"))?;
            ex = crate::client::send_h1(r, &with_header(request, "Authorization", &format!("{package} {}", B64.encode(&tok))), timeout, start).await?;
            legs += 1;
        }
        if ex.status == 401 {
            note_error(&t.host, "the server refused the credentials (401) — check the account in Settings › Windows authentication");
        }
        // the connection is authenticated as this account: never hand it to other requests
        ex.close = true;
        Ok(ex)
    }
}

#[derive(Serialize, Debug)]
pub struct TestResult {
    /// status without Windows sign-in
    pub before: u16,
    /// schemes the server offered on that 401
    pub offered: Vec<String>,
    /// status with it (0 = not attempted)
    pub after: u16,
    pub package: String,
    pub account: String,
    pub error: Option<String>,
}

/// Settings "Test": GET the URL without, then with Windows sign-in for this (possibly unsaved) rule.
pub async fn test(mut rule: WinAuthRule, url: &str, timeout: Duration) -> Result<TestResult> {
    seal_passwords(std::slice::from_mut(&mut rule));
    let (t, path) = http::parse_absolute(url.trim()).ok_or_else(|| anyhow!("enter a full URL (https://intranet/…)"))?;
    let host_hdr = if (t.tls && t.port == 443) || (!t.tls && t.port == 80) { t.host.clone() } else { format!("{}:{}", t.host, t.port) };
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) Belchy\r\nAccept: */*\r\nConnection: close\r\n\r\n").into_bytes();
    let io = crate::client::connect(&t, timeout).await?;
    let ex = crate::client::send_h1(tokio::io::BufReader::new(io), &req, timeout, Instant::now()).await?;
    let head = Head::parse(&ex.response[..http::split_head(&ex.response)]);
    let offered = offers(&head, "www-authenticate");
    let account = if rule.mode == "credentials" {
        let u = rule.username.trim();
        if u.contains('\\') || rule.domain.trim().is_empty() { u.to_string() } else { format!("{}\\{u}", rule.domain.trim()) }
    } else {
        format!("{}\\{} (this Windows sign-in)", std::env::var("USERDOMAIN").unwrap_or_default(), std::env::var("USERNAME").unwrap_or_default())
    };
    let mut out = TestResult { before: ex.status, package: package_for(&rule.scheme, &offered).into(), offered, after: 0, account, error: None };
    if out.before != 401 || out.offered.is_empty() {
        return Ok(out);
    }
    match authenticated(&t, &req, timeout, &rule, &out.offered.clone()).await {
        Ok(ex) => out.after = ex.status,
        Err(e) => out.error = Some(format!("{e:#}")),
    }
    Ok(out)
}

/// The handshake for a corporate proxy's 407 on CONNECT: returns the Proxy-Authorization values
/// to send, one per leg, through `exchange` (which sends a CONNECT with that header and returns
/// the reply head + whether the proxy keeps the connection).
#[cfg(windows)]
pub fn proxy_client(proxy_host: &str, offered: &[String], explicit: Option<(String, String, String)>) -> Result<(sspi::Client, &'static str)> {
    let package = package_for("auto", offered);
    Ok((sspi::Client::new(package, &format!("HTTP/{proxy_host}"), explicit)?, package))
}

/// (user, domain, password) from an upstream proxy rule's username / password (empty = current sign-in).
pub fn explicit(username: &str, password: &str) -> Option<(String, String, String)> {
    if username.trim().is_empty() {
        return None;
    }
    let (d, u) = username.split_once('\\').map(|(d, u)| (d.to_string(), u.to_string())).unwrap_or((String::new(), username.to_string()));
    Some((u, d, password.to_string()))
}

#[cfg(windows)]
pub mod sspi {
    //! The client side of SSPI (Negotiate / NTLM) — synchronous, no handle lives across an await.
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};

    use anyhow::{bail, Result};
    use windows_sys::Win32::Security::Authentication::Identity::*;
    use windows_sys::Win32::Security::Credentials::SecHandle;

    const SEC_E_OK: i32 = 0;
    const SEC_I_CONTINUE_NEEDED: i32 = 0x0009_0312;
    const SEC_I_COMPLETE_NEEDED: i32 = 0x0009_0313;
    const SEC_I_COMPLETE_AND_CONTINUE: i32 = 0x0009_0314;
    const SECPKG_CRED_OUTBOUND_: u32 = 2;
    const ISC_REQ_ALLOCATE_MEMORY_: u32 = 0x100;
    const ISC_REQ_CONNECTION_: u32 = 0x800;
    const SECURITY_NATIVE_DREP_: u32 = 0x10;
    const SECBUFFER_TOKEN_: u32 = 2;
    const SEC_WINNT_AUTH_IDENTITY_UNICODE: u32 = 2;

    /// SEC_WINNT_AUTH_IDENTITY_W
    #[repr(C)]
    struct AuthIdentity {
        user: *mut u16,
        user_len: u32,
        domain: *mut u16,
        domain_len: u32,
        password: *mut u16,
        password_len: u32,
        flags: u32,
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub struct Client {
        cred: SecHandle,
        ctx: SecHandle,
        have_ctx: bool,
        target: Vec<u16>,
    }

    impl Client {
        pub fn new(package: &str, spn: &str, explicit: Option<(String, String, String)>) -> Result<Client> {
            let pkg = wide(package);
            let mut cred: SecHandle = unsafe { std::mem::zeroed() };
            let st = match explicit {
                None => unsafe { AcquireCredentialsHandleW(null(), pkg.as_ptr(), SECPKG_CRED_OUTBOUND_, null(), null(), None, null(), &mut cred, null_mut()) },
                Some((user, domain, password)) => {
                    let (mut u, mut d, mut p): (Vec<u16>, Vec<u16>, Vec<u16>) = (user.encode_utf16().collect(), domain.encode_utf16().collect(), password.encode_utf16().collect());
                    let id = AuthIdentity { user: u.as_mut_ptr(), user_len: u.len() as u32, domain: d.as_mut_ptr(), domain_len: d.len() as u32, password: p.as_mut_ptr(), password_len: p.len() as u32, flags: SEC_WINNT_AUTH_IDENTITY_UNICODE };
                    let st = unsafe { AcquireCredentialsHandleW(null(), pkg.as_ptr(), SECPKG_CRED_OUTBOUND_, null(), &id as *const _ as *const c_void, None, null(), &mut cred, null_mut()) };
                    p.iter_mut().for_each(|c| *c = 0);
                    st
                }
            };
            if st != SEC_E_OK {
                bail!("Windows could not get credentials for {package} (0x{:08x})", st as u32);
            }
            Ok(Client { cred, ctx: unsafe { std::mem::zeroed() }, have_ctx: false, target: wide(spn) })
        }

        /// One handshake leg: the server's token in (None for the first), ours out.
        pub fn step(&mut self, input: Option<&[u8]>) -> Result<Vec<u8>> {
            let mut in_buf = input.map(|b| b.to_vec()).unwrap_or_default();
            let mut inb = [SecBuffer { cbBuffer: in_buf.len() as u32, BufferType: SECBUFFER_TOKEN_, pvBuffer: in_buf.as_mut_ptr() as *mut c_void }];
            let in_desc = SecBufferDesc { ulVersion: 0, cBuffers: 1, pBuffers: inb.as_mut_ptr() };
            let mut outb = [SecBuffer { cbBuffer: 0, BufferType: SECBUFFER_TOKEN_, pvBuffer: null_mut() }];
            let mut out_desc = SecBufferDesc { ulVersion: 0, cBuffers: 1, pBuffers: outb.as_mut_ptr() };
            let mut attrs = 0u32;
            let first = !self.have_ctx;
            let st = unsafe {
                InitializeSecurityContextW(
                    &self.cred,
                    if first { null() } else { &self.ctx },
                    self.target.as_ptr(),
                    ISC_REQ_ALLOCATE_MEMORY_ | ISC_REQ_CONNECTION_,
                    0,
                    SECURITY_NATIVE_DREP_,
                    if input.is_some() { &in_desc } else { null() },
                    0,
                    &mut self.ctx,
                    &mut out_desc,
                    &mut attrs,
                    null_mut(),
                )
            };
            self.have_ctx = true;
            let mut token = Vec::new();
            if !outb[0].pvBuffer.is_null() {
                token = unsafe { std::slice::from_raw_parts(outb[0].pvBuffer as *const u8, outb[0].cbBuffer as usize) }.to_vec();
                unsafe { FreeContextBuffer(outb[0].pvBuffer) };
            }
            match st {
                SEC_E_OK | SEC_I_CONTINUE_NEEDED => Ok(token),
                SEC_I_COMPLETE_NEEDED | SEC_I_COMPLETE_AND_CONTINUE => {
                    unsafe { CompleteAuthToken(&self.ctx, &out_desc) };
                    Ok(token)
                }
                e => bail!("the Windows security layer refused the handshake (0x{:08x}) — wrong account, or the server's challenge was rejected", e as u32),
            }
        }
    }

    impl Drop for Client {
        fn drop(&mut self) {
            unsafe {
                if self.have_ctx {
                    DeleteSecurityContext(&self.ctx);
                }
                FreeCredentialsHandle(&self.cred);
            }
        }
    }

    // SecHandle is two pointer-sized integers: the handles may move between threads (never used
    // concurrently — one handshake owns its Client).
    unsafe impl Send for Client {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsing_and_rules() {
        let h = Head::parse(b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate\r\nWWW-Authenticate: NTLM\r\nWWW-Authenticate: Basic realm=\"x\"\r\n\r\n");
        assert_eq!(offers(&h, "www-authenticate"), vec!["negotiate", "ntlm"]);
        assert_eq!(package_for("auto", &offers(&h, "www-authenticate")), "Negotiate");
        assert_eq!(package_for("auto", &["ntlm".to_string()]), "NTLM");
        assert_eq!(package_for("ntlm", &["negotiate".to_string()]), "NTLM");
        let c = Head::parse(b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM TlRMTVNTUAACAAAA\r\n\r\n");
        assert_eq!(challenge(&c, "www-authenticate", "NTLM").unwrap()[..7], *b"NTLMSSP");
        let r = with_header(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\nAuthorization: Negotiate old\r\n\r\nbody", "Authorization", "NTLM abc");
        let s = String::from_utf8(r).unwrap();
        assert!(s.contains("Authorization: NTLM abc") && !s.contains("old") && s.contains("Connection: keep-alive") && !s.contains("close") && s.ends_with("\r\n\r\nbody"));
        assert!(client_attempts(b"GET / HTTP/1.1\r\nAuthorization: Negotiate YII=\r\n\r\n"));
        assert!(!client_attempts(b"GET / HTTP/1.1\r\nAuthorization: Bearer x\r\n\r\n"));
        configure(&[WinAuthRule { enabled: true, hosts: "*.corp.local, intranet".into(), mode: "current".into(), scheme: "auto".into(), ..Default::default() }]);
        assert!(rule_for("sp.corp.local").is_some() && rule_for("intranet").is_some() && rule_for("example.com").is_none());
        configure(&[]);
        assert_eq!(explicit("CORP\\alice", "pw"), Some(("alice".into(), "CORP".into(), "pw".into())));
        assert_eq!(explicit("", "pw"), None);
    }

    #[test]
    fn passwords_are_sealed() {
        let mut r = vec![WinAuthRule { password: "S3cret!".into(), ..Default::default() }];
        seal_passwords(&mut r);
        assert!(r[0].password.is_empty() && !r[0].password_enc.is_empty() && !r[0].password_enc.contains("S3cret"));
        assert_eq!(unprotect(&r[0].password_enc).as_deref(), Some("S3cret!"));
        // the plain password is never serialized
        assert!(!serde_json::to_string(&r[0]).unwrap().contains("\"password\""));
    }

    #[cfg(windows)]
    #[test]
    fn sspi_first_leg_produces_a_token() {
        // NTLM's first message (NEGOTIATE) needs no server: it starts with "NTLMSSP\0" type 1
        let mut c = sspi::Client::new("NTLM", "HTTP/localhost", None).unwrap();
        let t = c.step(None).unwrap();
        assert_eq!(&t[..8], b"NTLMSSP\0");
        assert_eq!(t[8], 1);
    }
}
