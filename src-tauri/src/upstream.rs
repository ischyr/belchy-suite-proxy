//! Outbound connection routing: upstream proxy chaining and TLS client certificates, per host.
//!
//! * **Upstream rules** (`Settings.upstream`, first enabled match wins): HTTP proxy, SOCKS5, or
//!   Direct (to carve out exceptions). TLS / h2 / WebSocket / race connections are TUNNELLED
//!   (HTTP `CONNECT`, or SOCKS5 CONNECT with the host NAME so the proxy resolves DNS — Tor
//!   `.onion` works). Plain-HTTP requests through an HTTP proxy are FORWARDED in absolute form
//!   (`GET http://host/path`), because corporate proxies usually refuse `CONNECT` to port 80.
//! * **Client certificates** (`Settings.client_certs`): a PEM chain + key stored under
//!   `<data>/client-certs/`, presented in the TLS handshake to matching hosts (mutual TLS).
//!   `.p12` / `.pfx` bundles are converted with the `openssl` CLI when it is installed.

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use parking_lot::RwLock;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::client::BoxIo;

// ---------------------------------------------------------------------------- settings

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum ProxyKind {
    #[default]
    Http,
    Socks5,
    /// connect directly (an exception to a broader proxy rule)
    Direct,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct UpstreamRule {
    pub enabled: bool,
    /// host patterns, comma separated, scope syntax (`*.corp.local, intranet, !public.corp.local`); empty = every host
    pub hosts: String,
    pub kind: ProxyKind,
    pub proxy_host: String,
    pub proxy_port: u16,
    pub username: String,
    pub password: String,
    /// answer the proxy's 407 with Windows sign-in (Negotiate / NTLM): the current Windows
    /// account, or `DOMAIN\\user` + password above. Plain HTTP then goes through CONNECT too
    /// (NTLM authenticates a connection, not a request).
    pub windows_auth: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ClientCertRule {
    pub id: String,
    pub enabled: bool,
    /// host patterns, comma separated (scope syntax)
    pub hosts: String,
    pub label: String,
    /// leaf certificate details, for display
    pub subject: String,
    pub issuer: String,
    pub not_after: String,
    pub fingerprint: String,
    /// PEM file (chain + key) under `<data>/client-certs/`
    pub file: String,
    /// identity backend: "" / "pem" = the PEM `file`; "windows" = a CNG/token cert by `thumbprint`;
    /// "pkcs11" = a token via `module` + `key_id` (unlocked separately with a PIN)
    #[serde(default)]
    pub source: String,
    /// Windows store SHA-1 thumbprint (hex), when source = "windows"
    #[serde(default)]
    pub thumbprint: String,
    /// PKCS#11 module path, when source = "pkcs11"
    #[serde(default)]
    pub module: String,
    /// PKCS#11 object id (hex), when source = "pkcs11"
    #[serde(default)]
    pub key_id: String,
    /// PKCS#11 token serial number (empty: the first token found)
    #[serde(default)]
    pub token: String,
    /// force TLS 1.2 for this identity (RSA tokens that only sign PKCS#1 v1.5, not PSS)
    #[serde(default)]
    pub tls12_only: bool,
    /// the site asks for the certificate only on some pages (TLS renegotiation) — Windows only
    #[serde(default)]
    pub late_cert: bool,
}

/// A loaded client identity: certificate chain + a rustls signing key. The key may be a software
/// key (from a PEM), or backed by a smartcard / USB token whose private key never leaves the device
/// (Windows CNG, or PKCS#11 — see `tokenauth`). All three present the same `CertifiedKey` to rustls.
#[derive(Clone)]
pub struct Identity {
    pub id: String,
    pub chain: Vec<CertificateDer<'static>>,
    pub ck: Arc<rustls::sign::CertifiedKey>,
    /// "pem" | "windows" | "pkcs11", for display
    pub kind: &'static str,
    /// restrict this identity's upstream handshakes to TLS 1.2 — needed for RSA tokens that only
    /// do PKCS#1 v1.5 signatures, since TLS 1.3 client auth requires RSA-PSS
    pub force_tls12: bool,
    /// hardware-backed keys (smartcard / USB token): log the token in once, before handshakes, so
    /// the PIN dialog appears once and no TLS handshake blocks while the user types it
    pub unlock: Option<Arc<dyn crate::tokenauth::TokenUnlock>>,
    /// Windows-store certificate (SHA-1 thumbprint): what SChannel presents on renegotiation
    #[cfg_attr(not(windows), allow(dead_code))]
    pub thumbprint: Option<String>,
    /// the site asks for the certificate on specific pages (renegotiation) → use SChannel
    pub late_cert: bool,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity").field("id", &self.id).field("kind", &self.kind).field("chain_len", &self.chain.len()).finish_non_exhaustive()
    }
}

/// A one-certificate client resolver (always presents this identity when the server asks).
#[derive(Debug)]
struct SingleResolver(Arc<rustls::sign::CertifiedKey>);

impl rustls::client::ResolvesClientCert for SingleResolver {
    fn resolve(&self, _root_hint_subjects: &[&[u8]], _sigschemes: &[rustls::SignatureScheme]) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.0.clone())
    }
    fn has_certs(&self) -> bool {
        true
    }
}

/// The rustls client-cert resolver for this identity (software or token-backed, uniformly).
pub fn resolver(id: &Identity) -> Arc<dyn rustls::client::ResolvesClientCert> {
    Arc::new(SingleResolver(id.ck.clone()))
}

/// Build a `CertifiedKey` from a chain and any rustls signing key (shared by PEM + token loaders).
pub fn certified_key(chain: Vec<CertificateDer<'static>>, key: Arc<dyn rustls::sign::SigningKey>) -> Arc<rustls::sign::CertifiedKey> {
    Arc::new(rustls::sign::CertifiedKey::new(chain, key))
}

struct State {
    rules: Vec<UpstreamRule>,
    certs: Vec<(ClientCertRule, Arc<Identity>)>,
    /// identities chosen in the "identify yourself" prompt with "remember for this session":
    /// kept in memory only (never written to settings.json), and kept across settings saves
    session: Vec<(ClientCertRule, Arc<Identity>)>,
}

fn state() -> &'static RwLock<State> {
    static S: OnceLock<RwLock<State>> = OnceLock::new();
    S.get_or_init(|| RwLock::new(State { rules: Vec::new(), certs: Vec::new(), session: Vec::new() }))
}

/// Use `identity` for `rule.hosts` until Belchy exits (the prompt's "for this session").
pub fn add_session_identity(rule: ClientCertRule, identity: Identity) {
    let mut s = state().write();
    s.session.retain(|(r, _)| r.hosts != rule.hosts);
    s.session.push((rule, Arc::new(identity)));
    drop(s);
    crate::client::clear_pool();
}

/// Session-only client certificates (for the Settings list).
pub fn session_rules() -> Vec<ClientCertRule> {
    state().read().session.iter().map(|(r, _)| r.clone()).collect()
}

/// The PEM text of session-only certificates that came from a file: kept in memory, so the key
/// is not left on disk unless the user saves the certificate.
fn session_pems() -> &'static std::sync::Mutex<std::collections::HashMap<String, String>> {
    static P: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, String>>> = std::sync::OnceLock::new();
    P.get_or_init(Default::default)
}

pub fn keep_session_pem(id: &str, pem: String) {
    session_pems().lock().unwrap().insert(id.to_string(), pem);
}

/// Takes a session-only certificate out of the session, to be saved: writes its file again.
pub fn take_session_rule(data_dir: &Path, id: &str) -> Result<ClientCertRule> {
    let rule = state().read().session.iter().find(|(r, _)| r.id == id).map(|(r, _)| r.clone()).ok_or_else(|| anyhow!("it is no longer in this session"))?;
    if !rule.file.is_empty() {
        let pem = session_pems().lock().unwrap().get(id).cloned().ok_or_else(|| anyhow!("its key is no longer in memory; import the file again"))?;
        let dir = cert_dir(data_dir);
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join(&rule.file), pem)?;
    }
    remove_session_identity(id);
    Ok(rule)
}

/// Forget a session-only client certificate (by rule id).
pub fn remove_session_identity(id: &str) {
    session_pems().lock().unwrap().remove(id);
    state().write().session.retain(|(r, _)| r.id != id);
    crate::client::clear_pool();
}

/// The loaded identity of a client-cert rule (persisted or session), by rule id.
pub fn identity_by_id(id: &str) -> Option<Arc<Identity>> {
    let s = state().read();
    s.certs.iter().chain(s.session.iter()).find(|(r, _)| r.id == id).map(|(_, i)| i.clone())
}

pub fn cert_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("client-certs")
}

/// Applies the upstream rules and loads the enabled client certificates. Bad certificate files
/// are skipped (and reported) instead of failing the whole settings save.
pub fn configure(data_dir: &Path, rules: &[UpstreamRule], certs: &[ClientCertRule]) -> Vec<String> {
    let mut problems = Vec::new();
    let mut loaded = Vec::new();
    for c in certs.iter().filter(|c| c.enabled) {
        let loaded_id = match c.source.as_str() {
            // cached per certificate: re-saving settings must not reopen the token (and re-ask the PIN)
            "windows" => crate::tokenauth::windows_identity_cached(&c.id, &c.thumbprint),
            // not logged in (yet, or any more) is no problem: Settings shows it, and a site that
            // asks for the certificate opens the prompt
            "pkcs11" => match crate::tokenauth::pkcs11_unlocked(c) {
                Some(id) => Ok(id),
                None => continue,
            },
            _ => {
                let path = cert_dir(data_dir).join(&c.file);
                std::fs::read_to_string(&path).map_err(anyhow::Error::from).and_then(|pem| parse_identity(&c.id, &pem))
            }
        };
        match loaded_id {
            Ok(mut id) => {
                // honour the rule's TLS-1.2 override on top of any per-token auto-detection
                id.force_tls12 = id.force_tls12 || c.tls12_only;
                id.late_cert = c.late_cert;
                loaded.push((c.clone(), Arc::new(id)));
            }
            Err(e) => problems.push(format!("{}: {e:#}", if c.label.is_empty() { &c.id } else { &c.label })),
        }
    }
    let mut s = state().write();
    s.rules = rules.to_vec();
    s.certs = loaded;
    drop(s);
    crate::client::clear_pool();
    problems
}

fn patterns(spec: &str) -> Vec<String> {
    spec.split([',', '\n', ' ']).map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect()
}

fn matches(spec: &str, host: &str) -> bool {
    let p = patterns(spec);
    // scope semantics: no include rule = every host (exclusions still apply)
    crate::scope::in_scope(&p, host)
}

/// First enabled rule matching `host`; None when it goes direct (no rule, or a Direct rule).
pub fn pick<'a>(rules: &'a [UpstreamRule], host: &str) -> Option<&'a UpstreamRule> {
    let r = rules.iter().find(|r| r.enabled && matches(&r.hosts, host))?;
    (r.kind != ProxyKind::Direct && !r.proxy_host.trim().is_empty()).then_some(r)
}

/// The first enabled Settings rule matching `host`, Direct ones included (None: no rule matches,
/// so the system proxy settings apply).
pub fn explicit_rule(host: &str) -> Option<UpstreamRule> {
    state().read().rules.iter().find(|r| r.enabled && matches(&r.hosts, host)).cloned()
}

/// A rule for one system-proxy hop: Windows sign-in answers a 407 (as the browser does) unless
/// the setting carries a user and password.
fn system_rule(h: &crate::sysnet::Hop) -> Option<UpstreamRule> {
    use crate::sysnet::Hop;
    match h {
        Hop::Direct => None,
        Hop::Http { host, port, creds } => Some(UpstreamRule {
            enabled: true,
            kind: ProxyKind::Http,
            proxy_host: host.clone(),
            proxy_port: *port,
            username: creds.as_ref().map(|c| c.0.clone()).unwrap_or_default(),
            password: creds.as_ref().map(|c| c.1.clone()).unwrap_or_default(),
            windows_auth: creds.is_none(),
            ..Default::default()
        }),
        Hop::Socks { host, port } => Some(UpstreamRule { enabled: true, kind: ProxyKind::Socks5, proxy_host: host.clone(), proxy_port: *port, ..Default::default() }),
    }
}

/// The upstream proxy that applies to `host`, if any: a Settings rule, else (when decided
/// already) the first proxy of the system settings.
pub fn route(host: &str) -> Option<UpstreamRule> {
    route_tls(host, true)
}

fn route_tls(host: &str, tls: bool) -> Option<UpstreamRule> {
    if explicit_rule(host).is_some() {
        return pick(&state().read().rules, host).cloned();
    }
    if !crate::sysnet::system_proxy_on() {
        return None;
    }
    crate::sysnet::cached(host, tls).and_then(|d| d.hops.first().and_then(system_rule))
}

/// Decides the system route for `host` before a request needs it (WPAD / PAC can take a moment).
pub async fn prepare(host: &str, tls: bool) {
    if explicit_rule(host).is_none() && crate::sysnet::system_proxy_on() {
        let _ = crate::sysnet::route(host, tls).await;
    }
}

/// A short id of how `host` is reached (pool keys include it so routes never mix).
pub fn route_id(host: &str) -> String {
    let proxy = route(host).map(|r| format!("{:?}:{}:{}:{}", r.kind, r.proxy_host, r.proxy_port, r.username)).unwrap_or_default();
    let cert = client_identity(host).map(|i| i.id.clone()).unwrap_or_default();
    format!("{proxy}|{cert}")
}

pub fn client_identity(host: &str) -> Option<Arc<Identity>> {
    let s = state().read();
    // Settings rules first, then certificates chosen in the prompt for this session
    s.certs.iter().chain(s.session.iter()).find(|(c, _)| matches(&c.hosts, host)).map(|(_, i)| i.clone())
}

// ---------------------------------------------------------------------------- dialing

fn authority(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn basic(r: &UpstreamRule) -> Option<String> {
    (!r.username.is_empty()).then(|| format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", r.username, r.password))))
}

async fn tcp(host: &str, port: u16, timeout: Duration) -> Result<TcpStream> {
    // invisible proxying: host overrides, and names redirected to Belchy resolved to the real server
    let addrs = crate::invisible::resolve(host, port).await;
    let connect = async {
        match &addrs {
            Some(a) => TcpStream::connect(a.as_slice()).await,
            None => TcpStream::connect((host, port)).await,
        }
    };
    let first = tokio::time::timeout(timeout, connect).await.map_err(|_| anyhow!("timed out connecting to {}", authority(host, port)))?;
    let s = match first {
        Ok(s) => s,
        // the normal lookup failed: ask each adapter's DNS server, then the extra servers
        Err(e) if addrs.is_none() && crate::sysnet::is_dns_error(&e) && host.parse::<std::net::IpAddr>().is_err() => match crate::sysnet::resolve_fallback_boxed(host.to_string()).await {
            Ok(ips) => {
                let list: Vec<std::net::SocketAddr> = ips.iter().map(|ip| std::net::SocketAddr::new(*ip, port)).collect();
                tokio::time::timeout(timeout, TcpStream::connect(list.as_slice()))
                    .await
                    .map_err(|_| anyhow!("timed out connecting to {} ({})", authority(host, port), ips[0]))?
                    .with_context(|| format!("could not connect to {} ({}, found by the DNS fallback)", authority(host, port), ips[0]))?
            }
            Err(tried) => bail!("could not connect to {}: {e} — {tried}", authority(host, port)),
        },
        Err(e) => return Err(anyhow::Error::from(e).context(format!("could not connect to {}", authority(host, port)))),
    };
    let _ = s.set_nodelay(true);
    Ok(s)
}

/// Opens a raw byte stream to `host:port`, tunnelled through the matching upstream proxy.
pub async fn dial(host: &str, port: u16, timeout: Duration) -> Result<BoxIo> {
    if explicit_rule(host).is_some() || !crate::sysnet::system_proxy_on() {
        return dial_via(route(host).as_ref(), host, port, timeout).await;
    }
    // the system settings: each proxy in turn (PAC "PROXY a; PROXY b"), then DIRECT if listed
    let d = crate::sysnet::route(host, port != 80).await;
    let mut errors: Vec<String> = Vec::new();
    let mut proxies_unreachable = true;
    for hop in &d.hops {
        let res = match system_rule(hop) {
            None => dial_via(None, host, port, timeout).await,
            Some(rule) => dial_via(Some(&rule), host, port, timeout).await,
        };
        match res {
            Ok(io) => return Ok(io),
            Err(e) => {
                let msg = format!("{e:#}");
                if !msg.contains("unreachable") && !matches!(hop, crate::sysnet::Hop::Direct) {
                    proxies_unreachable = false; // the proxy answered and refused: don't go around it
                }
                errors.push(format!("{}: {msg}", hop.label()));
            }
        }
    }
    let had_direct = d.hops.iter().any(|h| matches!(h, crate::sysnet::Hop::Direct));
    if !had_direct && proxies_unreachable && crate::sysnet::direct_fallback() {
        match dial_via(None, host, port, timeout).await {
            Ok(io) => return Ok(io),
            Err(e) => errors.push(format!("DIRECT (fallback): {e:#}")),
        }
    }
    if errors.len() == 1 && had_direct && d.hops.len() == 1 {
        bail!("{} [route: {}]", errors[0].trim_start_matches("DIRECT: "), d.how);
    }
    bail!("{} [route: {}]", errors.join(" · "), d.how)
}

/// Like `dial`, through an explicit rule (None = direct). Used by the Settings "Test" button.
pub async fn dial_via(rule: Option<&UpstreamRule>, host: &str, port: u16, timeout: Duration) -> Result<BoxIo> {
    let Some(rule) = rule.filter(|r| r.kind != ProxyKind::Direct && !r.proxy_host.trim().is_empty()).cloned() else {
        return Ok(Box::new(tcp(host, port, timeout).await?));
    };
    let via = authority(&rule.proxy_host, rule.proxy_port);
    let mut s = tcp(&rule.proxy_host, rule.proxy_port, timeout).await.with_context(|| format!("upstream proxy {via} unreachable"))?;
    let hs = async {
        match rule.kind {
            ProxyKind::Http => http_connect(&mut s, &rule, host, port).await,
            ProxyKind::Socks5 => socks5_connect(&mut s, &rule, host, port).await,
            ProxyKind::Direct => Ok(()),
        }
    };
    tokio::time::timeout(timeout, hs)
        .await
        .map_err(|_| anyhow!("upstream proxy {via} did not answer in time"))?
        .with_context(|| format!("via upstream proxy {via}"))?;
    Ok(Box::new(s))
}

/// Plain HTTP through an HTTP proxy is forwarded in absolute form (no CONNECT).
pub struct Forward {
    pub proxy_host: String,
    pub proxy_port: u16,
    pub auth: Option<String>,
    /// from the system proxy settings: a 407 asking for Windows sign-in is retried through a
    /// CONNECT tunnel (the sign-in authenticates connections, not single requests)
    pub system: bool,
    /// the other HTTP proxies of the system route, tried in order when this one is unreachable
    pub alternatives: Vec<(String, u16)>,
}

pub fn http_forward(host: &str) -> Option<Forward> {
    if explicit_rule(host).is_some() || !crate::sysnet::system_proxy_on() {
        let r = route(host).filter(|r| r.kind == ProxyKind::Http && !r.windows_auth)?;
        return Some(Forward { auth: basic(&r), proxy_host: r.proxy_host, proxy_port: r.proxy_port, system: false, alternatives: Vec::new() });
    }
    let r = route_tls(host, false).filter(|r| r.kind == ProxyKind::Http)?;
    let alternatives = crate::sysnet::cached(host, false)
        .map(|d| d.hops.iter().skip(1).filter_map(|h| match h {
            crate::sysnet::Hop::Http { host, port, .. } => Some((host.clone(), *port)),
            _ => None,
        }).collect())
        .unwrap_or_default();
    Some(Forward { auth: basic(&r), proxy_host: r.proxy_host, proxy_port: r.proxy_port, system: true, alternatives })
}

pub async fn connect_forward(f: &Forward, timeout: Duration) -> Result<BoxIo> {
    let mut errors = Vec::new();
    for (h, p) in std::iter::once((f.proxy_host.clone(), f.proxy_port)).chain(f.alternatives.iter().cloned()) {
        let via = authority(&h, p);
        match tcp(&h, p, timeout).await {
            Ok(s) => return Ok(Box::new(s)),
            Err(e) => errors.push(format!("upstream proxy {via} unreachable: {e:#}")),
        }
    }
    bail!("{}", errors.join(" · "))
}

/// `GET /p HTTP/1.1` → `GET http://host[:port]/p HTTP/1.1`, plus Proxy-Authorization.
pub fn absolute_form(request: &[u8], host: &str, port: u16, auth: Option<&str>) -> Vec<u8> {
    let line_end = request.iter().position(|&b| b == b'\n').map(|i| i + 1).unwrap_or(request.len());
    let line = String::from_utf8_lossy(&request[..line_end]);
    let mut parts = line.trim_end().splitn(3, ' ');
    let (method, target, version) = (parts.next().unwrap_or("GET"), parts.next().unwrap_or("/"), parts.next().unwrap_or("HTTP/1.1"));
    let abs = if target.starts_with("http://") || target.starts_with("https://") {
        target.to_string()
    } else {
        let hp = if port == 80 { host.to_string() } else { authority(host, port) };
        format!("http://{hp}{}{target}", if target.starts_with('/') { "" } else { "/" })
    };
    let mut out = format!("{method} {abs} {version}\r\n").into_bytes();
    if let Some(a) = auth {
        out.extend_from_slice(format!("Proxy-Authorization: {a}\r\n").as_bytes());
    }
    out.extend_from_slice(&request[line_end..]);
    out
}

async fn read_head(s: &mut TcpStream) -> Result<Vec<u8>> {
    // byte by byte so nothing past the head (the tunnelled TLS) is consumed
    let mut head = Vec::with_capacity(256);
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") && !head.ends_with(b"\n\n") {
        if s.read(&mut b).await? == 0 {
            bail!("the proxy closed the connection during CONNECT");
        }
        head.push(b[0]);
        if head.len() > 16 * 1024 {
            bail!("oversized CONNECT reply");
        }
    }
    Ok(head)
}

fn head_code(head: &[u8]) -> (u16, String) {
    let first = String::from_utf8_lossy(head).lines().next().unwrap_or("").trim().to_string();
    (first.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0), first)
}

async fn http_connect(s: &mut TcpStream, r: &UpstreamRule, host: &str, port: u16) -> Result<()> {
    let auth = authority(host, port);
    let mut req = format!("CONNECT {auth} HTTP/1.1\r\nHost: {auth}\r\nProxy-Connection: keep-alive\r\n");
    if let Some(b) = basic(r).filter(|_| !r.windows_auth) {
        req.push_str(&format!("Proxy-Authorization: {b}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await?;
    let head = read_head(s).await?;
    let (code, first) = head_code(&head);
    match code {
        200..=299 => Ok(()),
        407 => {
            let h = crate::http::Head::parse(&head);
            let offered = crate::winauth::offers(&h, "proxy-authenticate");
            if offered.is_empty() {
                bail!("the proxy requires authentication (407) — set a username and password on the rule");
            }
            if !r.windows_auth {
                bail!("the proxy asks for Windows sign-in ({}) — tick Win on its rule in Settings › Upstream proxies", offered.join(" / "));
            }
            // the 407 may carry a body and a closing connection: run the handshake on a fresh one
            *s = tcp(&r.proxy_host, r.proxy_port, Duration::from_secs(15)).await?;
            windows_connect(s, r, &auth, &offered).await
        }
        _ => bail!("CONNECT {auth} refused: {first}"),
    }
}

/// CONNECT with the Negotiate / NTLM handshake answered through Windows (SSPI).
#[cfg(windows)]
async fn windows_connect(s: &mut TcpStream, r: &UpstreamRule, auth: &str, offered: &[String]) -> Result<()> {
    let (mut ctx, package) = crate::winauth::proxy_client(&r.proxy_host, offered, crate::winauth::explicit(&r.username, &r.password))?;
    let mut token = ctx.step(None)?;
    for _leg in 0..3 {
        let req = format!(
            "CONNECT {auth} HTTP/1.1\r\nHost: {auth}\r\nProxy-Connection: keep-alive\r\nProxy-Authorization: {package} {}\r\n\r\n",
            base64::engine::general_purpose::STANDARD.encode(&token)
        );
        s.write_all(req.as_bytes()).await?;
        let head = read_head(s).await?;
        let (code, first) = head_code(&head);
        if (200..300).contains(&code) {
            return Ok(());
        }
        if code != 407 {
            bail!("CONNECT {auth} refused: {first}");
        }
        let h = crate::http::Head::parse(&head);
        let Some(ch) = crate::winauth::challenge(&h, "proxy-authenticate", package) else {
            bail!("the proxy refused the Windows sign-in (407){}", if r.username.is_empty() { " for this Windows account" } else { " — check DOMAIN\\user and password on the rule" });
        };
        // skip the 407's body before answering on the same connection
        let len: usize = h.get("content-length").and_then(|v| v.trim().parse().ok()).unwrap_or(0);
        if len > 0 {
            let mut body = vec![0u8; len.min(1 << 20)];
            s.read_exact(&mut body).await.context("reading the proxy's 407 body")?;
        }
        token = ctx.step(Some(&ch))?;
    }
    bail!("the proxy kept asking for Windows sign-in")
}

#[cfg(not(windows))]
async fn windows_connect(_s: &mut TcpStream, _r: &UpstreamRule, _auth: &str, _offered: &[String]) -> Result<()> {
    bail!("the proxy asks for Windows sign-in (NTLM / Kerberos) — that needs Belchy on Windows")
}

async fn socks5_connect(s: &mut TcpStream, r: &UpstreamRule, host: &str, port: u16) -> Result<()> {
    let creds = !r.username.is_empty();
    s.write_all(if creds { &[5, 2, 0, 2][..] } else { &[5, 1, 0][..] }).await?;
    let mut rep = [0u8; 2];
    s.read_exact(&mut rep).await.context("no SOCKS5 greeting reply")?;
    if rep[0] != 5 {
        bail!("not a SOCKS5 proxy");
    }
    match rep[1] {
        0 => {}
        2 if creds => {
            let (u, p) = (r.username.as_bytes(), r.password.as_bytes());
            if u.len() > 255 || p.len() > 255 {
                bail!("SOCKS5 username/password too long");
            }
            let mut m = vec![1, u.len() as u8];
            m.extend_from_slice(u);
            m.push(p.len() as u8);
            m.extend_from_slice(p);
            s.write_all(&m).await?;
            let mut ok = [0u8; 2];
            s.read_exact(&mut ok).await?;
            if ok[1] != 0 {
                bail!("SOCKS5 authentication failed");
            }
        }
        0xFF => bail!("the SOCKS5 proxy accepts none of our auth methods{}", if creds { "" } else { " — it probably needs a username/password" }),
        m => bail!("the SOCKS5 proxy chose unsupported auth method {m}"),
    }
    let mut req = vec![5, 1, 0];
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    match bare.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => {
            req.push(1);
            req.extend_from_slice(&ip.octets());
        }
        Ok(std::net::IpAddr::V6(ip)) => {
            req.push(4);
            req.extend_from_slice(&ip.octets());
        }
        // a name: the proxy resolves it (remote DNS — what Tor needs, and .onion works)
        Err(_) => {
            if bare.len() > 255 {
                bail!("host name too long for SOCKS5");
            }
            req.push(3);
            req.push(bare.len() as u8);
            req.extend_from_slice(bare.as_bytes());
        }
    }
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head).await.context("no SOCKS5 connect reply")?;
    if head[1] != 0 {
        let why = match head[1] {
            1 => "general failure",
            2 => "connection not allowed by ruleset",
            3 => "network unreachable",
            4 => "host unreachable",
            5 => "connection refused",
            6 => "TTL expired",
            7 => "command not supported",
            8 => "address type not supported",
            _ => "unknown error",
        };
        bail!("SOCKS5 proxy could not reach {}: {why}", authority(host, port));
    }
    let skip = match head[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await?;
            l[0] as usize
        }
        _ => bail!("bad SOCKS5 reply"),
    };
    let mut rest = vec![0u8; skip + 2];
    s.read_exact(&mut rest).await?;
    Ok(())
}

// ---------------------------------------------------------------------------- client certificates

/// Parses a PEM bundle: one or more CERTIFICATE blocks (leaf first) and one private key.
pub fn parse_identity(id: &str, pem_text: &str) -> Result<Identity> {
    let blocks = pem::parse_many(pem_text.as_bytes()).map_err(|e| anyhow!("not valid PEM: {e}"))?;
    let mut chain = Vec::new();
    let mut key: Option<PrivateKeyDer<'static>> = None;
    for b in blocks {
        match b.tag() {
            "CERTIFICATE" => chain.push(CertificateDer::from(b.contents().to_vec())),
            "PRIVATE KEY" => key = Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(b.contents().to_vec()))),
            "RSA PRIVATE KEY" => key = Some(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(b.contents().to_vec()))),
            "EC PRIVATE KEY" => key = Some(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(b.contents().to_vec()))),
            "ENCRYPTED PRIVATE KEY" => bail!("the private key is protected: enter its password"),
            _ => {}
        }
    }
    if chain.is_empty() {
        bail!("no CERTIFICATE found");
    }
    let key = key.ok_or_else(|| anyhow!("no private key found — add the key file (PEM) too"))?;
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key)
        .map_err(|e| anyhow!("the private key does not work with this certificate: {e}"))?;
    // the certificate of this key goes first, wherever it was in the file
    if let Some(mine) = signing_key.public_key().and_then(|k| spki_key(k.as_ref())) {
        match chain.iter().position(|c| cert_key(c).is_none_or(|k| k == mine)) {
            Some(i) => chain[..=i].rotate_right(1),
            None => bail!("the private key belongs to another certificate, not to “{}”", describe(&chain[0]).0),
        }
    }
    let ck = certified_key(chain.clone(), signing_key);
    Ok(Identity { id: id.to_string(), chain, ck, kind: "pem", force_tls12: false, unlock: None, thumbprint: None, late_cert: false })
}

/// Opens a password-protected private key inside PEM text. Text without one comes back unchanged.
pub fn open_pem(text: &str, password: &str) -> Result<String> {
    if text.contains("Proc-Type: 4,ENCRYPTED") {
        bail!("the private key is protected the old OpenSSL way. Convert it first: openssl pkey -in key.pem -out key-plain.pem");
    }
    if !text.contains("BEGIN ENCRYPTED PRIVATE KEY") {
        return Ok(text.to_string());
    }
    if password.is_empty() {
        bail!("the private key is protected: enter its password");
    }
    let mut out = String::new();
    for b in pem::parse_many(text.as_bytes()).map_err(|e| anyhow!("not valid PEM: {e}"))? {
        if b.tag() == "ENCRYPTED PRIVATE KEY" {
            let k = pkcs8::EncryptedPrivateKeyInfoRef::try_from(b.contents()).map_err(|e| anyhow!("the private key can't be read: {e}"))?;
            let plain = k.decrypt(password).map_err(|_| anyhow!("wrong password for the private key"))?;
            out.push_str(&pem::encode(&pem::Pem::new("PRIVATE KEY", plain.as_bytes())));
        } else {
            out.push_str(&pem::encode(&b));
        }
    }
    Ok(out)
}

/// The bare public key inside a SubjectPublicKeyInfo.
fn spki_key(der: &[u8]) -> Option<Vec<u8>> {
    use x509_parser::prelude::*;
    SubjectPublicKeyInfo::from_der(der).ok().map(|(_, k)| k.subject_public_key.data.to_vec())
}

fn cert_key(der: &[u8]) -> Option<Vec<u8>> {
    use x509_parser::prelude::*;
    X509Certificate::from_der(der).ok().map(|(_, c)| c.public_key().subject_public_key.data.to_vec())
}

/// Leaf certificate details (subject CN, issuer CN, notAfter, SHA-256 fingerprint).
pub fn describe(leaf: &[u8]) -> (String, String, String, String) {
    use sha2::Digest;
    let fp = sha2::Sha256::digest(leaf).iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":");
    let (subject, issuer, not_after) = x509_summary(leaf).unwrap_or_default();
    (subject, issuer, not_after, fp)
}

/// One DER TLV: (tag, body, rest).
fn der_tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *b.first()?;
    let l0 = *b.get(1)? as usize;
    let (len, hdr) = if l0 < 0x80 {
        (l0, 2)
    } else {
        let n = l0 & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | *b.get(2 + i)? as usize;
        }
        (len, 2 + n)
    };
    let body = b.get(hdr..hdr + len)?;
    Some((tag, body, &b[hdr + len..]))
}

/// The readable part of an X.501 Name (RDNSequence contents): CN, else O, else OU.
fn der_name(seq: &[u8]) -> String {
    let mut parts: Vec<(Vec<u8>, String)> = Vec::new();
    let mut rest = seq;
    while let Some((_, set, r)) = der_tlv(rest) {
        rest = r;
        let mut srest = set;
        while let Some((_, atv, r2)) = der_tlv(srest) {
            srest = r2;
            if let Some((_, oid, after)) = der_tlv(atv) {
                if let Some((_, val, _)) = der_tlv(after) {
                    parts.push((oid.to_vec(), String::from_utf8_lossy(val).into_owned()));
                }
            }
        }
    }
    const CN: &[u8] = &[0x55, 0x04, 0x03];
    const O: &[u8] = &[0x55, 0x04, 0x0A];
    const OU: &[u8] = &[0x55, 0x04, 0x0B];
    for want in [CN, O, OU] {
        if let Some((_, v)) = parts.iter().find(|(o, _)| o == want) {
            return v.clone();
        }
    }
    String::new()
}

fn der_time(t: &[u8], tag: u8) -> String {
    let s = String::from_utf8_lossy(t);
    let (y, rest) = if tag == 0x17 {
        let yy: u32 = s.get(0..2).and_then(|x| x.parse().ok()).unwrap_or(0);
        (if yy >= 50 { 1900 + yy } else { 2000 + yy }, s.get(2..).unwrap_or(""))
    } else {
        (s.get(0..4).and_then(|x| x.parse().ok()).unwrap_or(0), s.get(4..).unwrap_or(""))
    };
    format!("{y}-{}-{}", rest.get(0..2).unwrap_or("??"), rest.get(2..4).unwrap_or("??"))
}

/// The fields of a certificate shown in the client-certificate picker.
#[derive(Default, Clone, Debug, Serialize)]
pub struct CertFields {
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    /// serial number, hex with colons (like the browser's dialog)
    pub serial: String,
    /// "RSA" | "EC" | ""
    pub key_type: String,
    /// RSA modulus bits, or the EC curve size (0 = unknown)
    pub key_bits: u32,
}

/// Minimal DER walk of a certificate.
pub fn x509_fields(der: &[u8]) -> Option<CertFields> {
    let (_, cert, _) = der_tlv(der)?;
    let (_, tbs, _) = der_tlv(cert)?;
    let mut rest = tbs;
    let (tag, _, r) = der_tlv(rest)?;
    if tag == 0xA0 {
        rest = r; // explicit version
    }
    let (_, serial, r) = der_tlv(rest)?;
    let (_, _, r) = der_tlv(r)?; // signature algorithm
    let (_, issuer, r) = der_tlv(r)?;
    let (_, validity, r) = der_tlv(r)?;
    let (_, subject, r) = der_tlv(r)?;
    let (_, spki, _) = der_tlv(r)?;
    let (btag, nb, vr) = der_tlv(validity)?;
    let (atag, na, _) = der_tlv(vr)?;
    let serial = serial.iter().skip_while(|b| **b == 0).map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":");
    // SubjectPublicKeyInfo = SEQUENCE { AlgorithmIdentifier { OID, params }, BIT STRING key }
    let (mut key_type, mut key_bits) = ("", 0u32);
    if let Some((_, alg, after_alg)) = der_tlv(spki) {
        if let Some((_, oid, params)) = der_tlv(alg) {
            match oid {
                [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01] => {
                    key_type = "RSA";
                    // BIT STRING (unused-bits byte) → SEQUENCE { INTEGER modulus, INTEGER exponent }
                    key_bits = der_tlv(after_alg)
                        .and_then(|(_, bits, _)| der_tlv(bits.get(1..)?))
                        .and_then(|(_, seq, _)| der_tlv(seq))
                        .map(|(_, n, _)| (n.iter().skip_while(|b| **b == 0).count() * 8) as u32)
                        .unwrap_or(0);
                }
                [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01] => {
                    key_type = "EC";
                    key_bits = match der_tlv(params).map(|(_, curve, _)| curve) {
                        Some([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]) => 256,
                        Some([0x2B, 0x81, 0x04, 0x00, 0x22]) => 384,
                        Some([0x2B, 0x81, 0x04, 0x00, 0x23]) => 521,
                        _ => 0,
                    };
                }
                _ => {}
            }
        }
    }
    Some(CertFields {
        subject: der_name(subject),
        issuer: der_name(issuer),
        not_before: der_time(nb, btag),
        not_after: der_time(na, atag),
        serial,
        key_type: key_type.to_string(),
        key_bits,
    })
}

/// (subject, issuer, notAfter)
fn x509_summary(der: &[u8]) -> Option<(String, String, String)> {
    x509_fields(der).map(|f| (f.subject, f.issuer, f.not_after))
}

/// Readable form of a Distinguished Name as the server sends it in a CertificateRequest
/// (acceptable CAs). Accepts the Name with or without its outer SEQUENCE.
pub fn dn_display(dn: &[u8]) -> String {
    match der_tlv(dn) {
        // a full Name: SEQUENCE { SET … } spanning the whole buffer
        Some((0x30, body, rest)) if rest.is_empty() => der_name(body),
        _ => der_name(dn),
    }
}

fn openssl_exe() -> PathBuf {
    #[cfg(windows)]
    {
        let on_path = std::env::var_os("PATH").map_or(false, |p| std::env::split_paths(&p).any(|d| d.join("openssl.exe").is_file()));
        if !on_path {
            let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
            for cand in [r"Git\usr\bin\openssl.exe", r"Git\mingw64\bin\openssl.exe", r"OpenSSL-Win64\bin\openssl.exe", r"OpenSSL\bin\openssl.exe"] {
                let p = Path::new(&pf).join(cand);
                if p.is_file() {
                    return p;
                }
            }
        }
    }
    PathBuf::from("openssl")
}

/// Reads a PKCS#12 bundle (.p12 / .pfx) into PEM: the private key and its certificate chain, leaf
/// first. Bundles the built-in reader doesn't know go to the `openssl` command, if there is one.
pub fn p12_to_pem(bytes: &[u8], password: &str) -> Result<String> {
    match p12_native(bytes, password) {
        Ok(pem) => Ok(pem),
        Err(e) if e.to_string().contains("password") => Err(e),
        Err(e) => p12_openssl(bytes, password).map_err(|e2| if e2.to_string().contains("password") { e2 } else { anyhow!("this .p12 can't be read: {e:#}") }),
    }
}

fn p12_native(bytes: &[u8], password: &str) -> Result<String> {
    use p12_keystore::{error::Error, Pkcs12Archive};
    let a = Pkcs12Archive::from_pkcs12(bytes, password).map_err(|e| match e {
        Error::MacError(_) | Error::UnpadError => anyhow!("wrong .p12 password"),
        e => anyhow!("{e}"),
    })?;
    let certs: Vec<&[u8]> = a.certs.iter().map(|c| c.cert.as_der()).collect();
    let Some(k) = a.keys.first() else { bail!("there is no private key in it") };
    // the certificate of this key: same id, else the one that isn't an issuer of another
    let leaf = a
        .certs
        .iter()
        .position(|c| k.local_key_id.as_ref().is_some_and(|id| c.local_key_id.as_ref() == Some(&id.0)))
        .or_else(|| (0..certs.len()).find(|i| !certs.iter().enumerate().any(|(j, c)| j != *i && names(c).1 == names(certs[*i]).0)))
        .ok_or_else(|| anyhow!("there is no certificate in it"))?;
    // then its issuers, one after the other
    let mut chain = vec![leaf];
    while let Some(next) = (0..certs.len()).find(|i| !chain.contains(i) && names(certs[*i]).0 == names(certs[chain[chain.len() - 1]]).1) {
        chain.push(next);
    }
    let mut out = pem::encode(&pem::Pem::new("PRIVATE KEY", k.key.as_der()));
    for i in chain {
        out.push_str(&pem::encode(&pem::Pem::new("CERTIFICATE", certs[i])));
    }
    Ok(out)
}

/// The raw subject and issuer names of a certificate.
fn names(der: &[u8]) -> (Vec<u8>, Vec<u8>) {
    use x509_parser::prelude::*;
    X509Certificate::from_der(der).map(|(_, c)| (c.subject().as_raw().to_vec(), c.issuer().as_raw().to_vec())).unwrap_or_default()
}

fn p12_openssl(bytes: &[u8], password: &str) -> Result<String> {
    let tmp = std::env::temp_dir().join(format!("belchy-p12-{}.p12", std::process::id()));
    std::fs::write(&tmp, bytes)?;
    // PATH first, then where Git for Windows / Shining Light OpenSSL usually live
    let exe = openssl_exe();
    let run = |legacy: bool| {
        let mut c = std::process::Command::new(&exe);
        c.arg("pkcs12").arg("-in").arg(&tmp).arg("-nodes").arg("-passin").arg("env:BELCHY_P12_PASS").env("BELCHY_P12_PASS", password);
        if legacy {
            c.arg("-legacy");
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        c.output()
    };
    let missing = || anyhow!("Converting .p12/.pfx needs the `openssl` command, which wasn't found. Convert it yourself with `openssl pkcs12 -in cert.p12 -out cert.pem -nodes` and import the PEM.");
    let first = run(false);
    let result = match first {
        Err(_) => Err(missing()),
        Ok(o) if o.status.success() => Ok(String::from_utf8_lossy(&o.stdout).into_owned()),
        Ok(o) => {
            let err1 = String::from_utf8_lossy(&o.stderr).to_lowercase();
            if err1.contains("mac verify") || err1.contains("invalid password") || err1.contains("bad decrypt") {
                Err(anyhow!("wrong .p12 password"))
            } else {
                // RC2/3DES bundles need -legacy on OpenSSL 3; keep the first error if that can't help
                match run(true) {
                    Ok(o2) if o2.status.success() => Ok(String::from_utf8_lossy(&o2.stdout).into_owned()),
                    Ok(o2) => {
                        let err2 = String::from_utf8_lossy(&o2.stderr).to_lowercase();
                        let msg = if err2.contains("provider") || err2.is_empty() { err1 } else { err2 };
                        if msg.contains("mac verify") || msg.contains("password") {
                            Err(anyhow!("wrong .p12 password"))
                        } else {
                            Err(anyhow!("openssl could not read the .p12: {}", msg.lines().next().unwrap_or("unknown error")))
                        }
                    }
                    Err(_) => Err(missing()),
                }
            }
        }
    };
    let _ = std::fs::remove_file(&tmp);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_to_absolute_form() {
        let r = absolute_form(b"GET /a?b=1 HTTP/1.1\r\nHost: x.test\r\n\r\n", "x.test", 80, Some("Basic dTpw"));
        assert_eq!(String::from_utf8_lossy(&r), "GET http://x.test/a?b=1 HTTP/1.1\r\nProxy-Authorization: Basic dTpw\r\nHost: x.test\r\n\r\n");
        let r = absolute_form(b"POST /p HTTP/1.1\r\n\r\nbody", "x.test", 8080, None);
        assert!(r.starts_with(b"POST http://x.test:8080/p HTTP/1.1\r\n\r\nbody"));
    }

    #[test]
    fn first_enabled_match_wins() {
        let rule = |hosts: &str, kind, enabled| UpstreamRule { enabled, hosts: hosts.into(), kind, proxy_host: "p".into(), proxy_port: 1, ..Default::default() };
        let rules = [rule("*.direct.test", ProxyKind::Direct, true), rule("off.test", ProxyKind::Http, false), rule("intranet, *.corp.test, !pub.corp.test", ProxyKind::Http, true), rule("", ProxyKind::Socks5, true)];
        assert!(pick(&rules, "a.direct.test").is_none());
        assert_eq!(pick(&rules, "off.test").map(|r| r.kind), Some(ProxyKind::Socks5));
        assert_eq!(pick(&rules, "x.corp.test").map(|r| r.kind), Some(ProxyKind::Http));
        assert_eq!(pick(&rules, "intranet").map(|r| r.kind), Some(ProxyKind::Http));
        assert_eq!(pick(&rules, "pub.corp.test").map(|r| r.kind), Some(ProxyKind::Socks5));
        assert!(pick(&[], "example.com").is_none());
    }

    /// .p12 made by the library's writer: modern and old encryption, the chain in the wrong order.
    #[test]
    fn reads_p12_without_openssl() {
        use p12_keystore::{Certificate, EncryptionAlgorithm as E, KeyStore, KeyStoreEntry, PrivateKey, PrivateKeyChain};
        let mk = |cn: &str| {
            let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            p.distinguished_name = rcgen::DistinguishedName::new();
            p.distinguished_name.push(rcgen::DnType::CommonName, cn);
            (p, rcgen::KeyPair::generate().unwrap())
        };
        let (mut cap, cak) = mk("Test CA");
        cap.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = cap.self_signed(&cak).unwrap();
        let (p, k) = mk("Jane");
        let leaf = p.signed_by(&k, &ca, &cak).unwrap();
        for alg in [E::PbeWithHmacSha256AndAes256, E::PbeWithShaAnd3KeyTripleDesCbc, E::PbeWithShaAnd40BitRc4Cbc] {
            for pass in ["s3cret ü", ""] {
                let mut ks = KeyStore::new();
                let c = |d: &[u8]| Certificate::from_der(d).unwrap();
                ks.add_entry("jane", KeyStoreEntry::PrivateKeyChain(PrivateKeyChain::new(vec![1u8, 2], PrivateKey::from_der(&k.serialize_der()).unwrap(), [c(leaf.der()), c(ca.der())])));
                let bytes = ks.writer(pass).encryption_algorithm(alg).write().unwrap();
                let id = parse_identity("t", &p12_native(&bytes, pass).unwrap()).unwrap();
                let cn: Vec<String> = id.chain.iter().map(|c| describe(c).0).collect();
                assert_eq!(cn, ["Jane", "Test CA"], "{alg:?}");
                assert_eq!(p12_native(&bytes, "wrong").unwrap_err().to_string(), "wrong .p12 password", "{alg:?}");
            }
        }
        assert!(p12_native(b"nonsense", "x").is_err());
    }

    #[test]
    fn parses_pem_identity_and_describes_it() {
        let mut params = rcgen::CertificateParams::new(vec!["client.test".to_string()]).unwrap();
        params.distinguished_name.push(rcgen::DnType::CommonName, "Belchy Test Client");
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let pem = format!("{}{}", cert.pem(), key.serialize_pem());
        let id = parse_identity("t", &pem).unwrap();
        assert_eq!(id.chain.len(), 1);
        let (subject, issuer, not_after, fp) = describe(&id.chain[0]);
        assert_eq!(subject, "Belchy Test Client");
        assert_eq!(issuer, "Belchy Test Client");
        assert!(not_after.len() == 10 && not_after.starts_with(char::is_numeric), "{not_after}");
        assert_eq!(fp.len(), 95);
        assert!(parse_identity("t", &cert.pem()).unwrap_err().to_string().contains("no private key"));
        assert!(parse_identity("t", "nope").is_err());
        // someone else's key, and the issuer's certificate first in the file
        let (other, okey) = (rcgen::CertificateParams::new(vec!["other.test".to_string()]).unwrap(), rcgen::KeyPair::generate().unwrap());
        let other = other.self_signed(&okey).unwrap();
        assert!(parse_identity("t", &format!("{}{}", cert.pem(), okey.serialize_pem())).unwrap_err().to_string().contains("belongs to another certificate"));
        let id = parse_identity("t", &format!("{}{}{}", other.pem(), cert.pem(), key.serialize_pem())).unwrap();
        assert_eq!((id.chain.len(), describe(&id.chain[0]).0), (2, "Belchy Test Client".to_string()));
        // a protected key (made with openssl pkcs8 -topk8, password "abc")
        let enc = &pem::encode(&pem::Pem::new("ENCRYPTED PRIVATE KEY", base64::engine::general_purpose::STANDARD.decode("MIH0MF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBAiUiSpWfILILBa3i1nJW5OAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQCmUd1cJh1Crm6HQjXggUbwSBkJrtKEgwGS4xD6Dt58Q1X4k71SPE3C53lmTGb5jp5SabCSJrzJA8HcrzMTCQiNds8aM8LWdKh3XavxAHlzUr1OBuo1CIN24QuU3/sqITsRICTvuUO7BnXNer/nCr7a1SiYAl0lGaK8mCpAjuVZtETsZahJvLCA5dS7oEddHfSHfHFwh+SLbXUmwR4OURh23w4Q==").unwrap()));
        assert!(open_pem(enc, "").unwrap_err().to_string().contains("enter its password"));
        assert!(open_pem(enc, "x").unwrap_err().to_string().contains("wrong password"));
        assert!(open_pem(enc, "abc").unwrap().contains("BEGIN PRIVATE KEY"));
    }
}
