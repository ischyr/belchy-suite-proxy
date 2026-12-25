//! Out-of-band interaction detection (like Burp Collaborator). Belchy runs its own HTTP listener;
//! `{{oob}}` in a Repeater request, a Fuzzer payload or a YAML check expands to a unique callback
//! URL on that listener. When the target fetches it — blind SSRF, blind command injection, XXE,
//! log4j-style lookups — the hit is correlated back to the request that planted it and raised as
//! an issue. This catches bugs that never show anything in the response itself.
//!
//! The listener is self-hosted, so it works against localhost and internal labs with no external
//! service and nothing leaving the machine. It observes HTTP(S) callbacks (not DNS-only ones): set
//! the callback host to an address the target can reach (your LAN IP or a domain pointing at you).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::checks::Severity;
use crate::http::Target;

const KEEP: usize = 1000;

/// The machine's primary LAN IPv4 — the source address the OS would use for off-host traffic,
/// i.e. the address a target on the same network reaches us on. Dependency-free and **offline**:
/// a connected UDP socket sends no packet; the kernel just picks the egress interface for the
/// default route. The destination (TEST-NET-1, reserved, never routed) is only used to select
/// that route, so nothing leaves the machine. Cached — the primary IP rarely changes mid-session.
pub fn detected_lan_ip() -> Option<String> {
    static IP: OnceLock<Option<String>> = OnceLock::new();
    IP.get_or_init(|| {
        let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
        sock.connect("192.0.2.1:9").ok()?;
        match sock.local_addr().ok()?.ip() {
            std::net::IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => Some(ip.to_string()),
            _ => None,
        }
    })
    .clone()
}

#[derive(Deserialize, Serialize, Clone, Debug)]
#[serde(default)]
pub struct OobConfig {
    pub enabled: bool,
    /// address to bind the listener on (0.0.0.0 to accept from other hosts)
    pub listen_host: String,
    pub listen_port: u16,
    /// host used in {{oob}} URLs — what the target will call back to (your reachable IP / domain).
    /// Empty falls back to the listen host.
    pub callback_host: String,
}

impl Default for OobConfig {
    fn default() -> Self {
        Self { enabled: false, listen_host: "0.0.0.0".into(), listen_port: 8899, callback_host: String::new() }
    }
}

#[derive(Serialize, Clone)]
pub struct Interaction {
    pub id: u64,
    pub token: String,
    pub protocol: String,
    pub remote: String,
    pub method: String,
    pub path: String,
    pub time: u64,
    /// which request planted the token
    pub tool: String,
    pub source_url: String,
}

#[derive(Clone)]
struct Planted {
    tool: String,
    url: String,
    target: Option<Target>,
    request: Option<Vec<u8>>,
    time: u64,
}

#[derive(Serialize, Clone)]
pub struct OobStatus {
    pub enabled: bool,
    pub listening: bool,
    pub error: Option<String>,
    /// an example payload, for the "copy" button
    pub example: String,
    /// the host targets call back to (resolved: explicit, auto LAN IP, or 127.0.0.1)
    pub callback_host: String,
    /// the detected LAN IPv4, if any — shown so you can confirm targets can reach it
    pub lan_ip: Option<String>,
    /// true when callback_host was auto-detected rather than set by hand
    pub auto_lan: bool,
}

#[derive(Serialize, Clone)]
pub struct SelfTest {
    pub ok: bool,
    /// the ip:port the self-test connected to
    pub tested: String,
    /// the host:port that goes in {{oob}} payloads
    pub callback: String,
    pub detail: String,
}

pub struct Oob {
    config: RwLock<OobConfig>,
    tokens: Mutex<HashMap<String, Planted>>,
    interactions: Mutex<Vec<Interaction>>,
    next: AtomicU64,
    /// (bound address, cancel sender) of the running listener
    listener: Mutex<Option<(String, tokio::sync::watch::Sender<bool>)>>,
    error: Mutex<Option<String>>,
    app: RwLock<Option<AppHandle>>,
    checks: RwLock<Option<Arc<crate::checks::Checks>>>,
    /// documents served at `/<token>/….dtd` (DTDs for blind XXE), with the time they were added
    hosted: Mutex<HashMap<String, (String, u64)>>,
}

fn token() -> String {
    const A: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    static SEQ: AtomicU64 = AtomicU64::new(0x9E37_79B9_7F4A_7C15);
    let mut x = (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos() as u64) ^ SEQ.fetch_add(0x2545_F491_4F6C_DD1D, Ordering::Relaxed);
    (0..16)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            A[(x % A.len() as u64) as usize] as char
        })
        .collect()
}

impl Oob {
    pub fn new() -> Self {
        Self {
            config: RwLock::new(OobConfig::default()),
            tokens: Mutex::new(HashMap::new()),
            interactions: Mutex::new(Vec::new()),
            next: AtomicU64::new(1),
            listener: Mutex::new(None),
            error: Mutex::new(None),
            app: RwLock::new(None),
            checks: RwLock::new(None),
            hosted: Mutex::new(HashMap::new()),
        }
    }

    pub fn attach(&self, app: AppHandle, checks: Arc<crate::checks::Checks>) {
        *self.app.write() = Some(app);
        *self.checks.write() = Some(checks);
    }

    pub fn config(&self) -> OobConfig {
        self.config.read().clone()
    }

    fn callback_authority(c: &OobConfig) -> String {
        let host = Self::callback_host(c);
        if c.listen_port == 80 {
            host
        } else {
            format!("{host}:{}", c.listen_port)
        }
    }

    /// What goes in `{{oob}}` URLs: the explicit callback host if set, otherwise the LAN IP a
    /// target on the same network can reach (auto-detected), falling back to 127.0.0.1 for a
    /// local-only lab. This matters on an engagement: a remote target can't reach 127.0.0.1.
    fn callback_host(c: &OobConfig) -> String {
        let t = c.callback_host.trim();
        if !t.is_empty() {
            return t.to_string();
        }
        if c.listen_host == "0.0.0.0" || c.listen_host.is_empty() {
            detected_lan_ip().unwrap_or_else(|| "127.0.0.1".to_string())
        } else {
            c.listen_host.clone()
        }
    }

    pub fn status(&self) -> OobStatus {
        let c = self.config.read().clone();
        let auto = c.callback_host.trim().is_empty() && (c.listen_host == "0.0.0.0" || c.listen_host.is_empty());
        OobStatus {
            enabled: c.enabled,
            listening: self.listener.lock().is_some(),
            error: self.error.lock().clone(),
            example: format!("http://{}/{}", Self::callback_authority(&c), "<token>"),
            callback_host: Self::callback_host(&c),
            lan_ip: detected_lan_ip(),
            // true when the callback host was auto-detected (not set by the user)
            auto_lan: auto && detected_lan_ip().is_some(),
        }
    }

    /// Confirms the listener actually answers on the LAN IP:port a target would call back to.
    /// Proves the bind + local firewall allow inbound here; it can't prove the target's network
    /// routes to you (NAT/segmentation), so the detail says to check that too.
    pub async fn self_test(self: &Arc<Self>) -> SelfTest {
        let c = self.config.read().clone();
        let callback = Self::callback_authority(&c);
        if !c.enabled || self.listener.lock().is_none() {
            return SelfTest { ok: false, tested: String::new(), callback, detail: "Turn the OOB listener on first.".into() };
        }
        let ip = detected_lan_ip().unwrap_or_else(|| "127.0.0.1".into());
        let tested = format!("{ip}:{}", c.listen_port);
        let token = format!("belchyselftest{}", token());
        let req = format!("GET /{token} HTTP/1.1\r\nHost: {ip}\r\nUser-Agent: belchy-selftest\r\nConnection: close\r\n\r\n");
        let probe = async {
            let mut s = tokio::net::TcpStream::connect(&tested).await?;
            s.write_all(req.as_bytes()).await?;
            let mut buf = vec![0u8; 256];
            let n = s.read(&mut buf).await?;
            Ok::<String, std::io::Error>(String::from_utf8_lossy(&buf[..n]).into_owned())
        };
        let (ok, detail) = match tokio::time::timeout(std::time::Duration::from_secs(3), probe).await {
            Ok(Ok(reply)) if reply.contains("200 OK") => (true, format!("The listener answered on {tested}. A target that can route to {callback} will reach you — make sure the host firewall allows inbound TCP {}.", c.listen_port)),
            Ok(Ok(_)) => (false, "Connected, but the reply wasn't the listener's — something else may hold the port.".to_string()),
            _ => (false, format!("Could not reach {tested}. The listener may be bound to localhost only, or a firewall is blocking inbound TCP {}. Set the bind host to 0.0.0.0 and allow the port.", c.listen_port)),
        };
        SelfTest { ok, tested, callback, detail }
    }

    /// Applies a new config, (re)starting or stopping the listener as needed.
    pub fn set_config(self: &Arc<Self>, c: OobConfig) {
        let restart = {
            let cur = self.config.read();
            cur.listen_host != c.listen_host || cur.listen_port != c.listen_port || cur.enabled != c.enabled
        };
        *self.config.write() = c.clone();
        if restart {
            self.stop();
            if c.enabled {
                self.clone().start();
            }
        }
        if let Some(app) = self.app.read().clone() {
            let _ = app.emit("oob:status", self.status());
        }
    }

    pub fn set_config_json(self: &Arc<Self>, json: Option<&String>) {
        let c = json.and_then(|s| serde_json::from_str(s).ok()).unwrap_or_default();
        self.set_config(c);
    }

    fn stop(&self) {
        if let Some((_, tx)) = self.listener.lock().take() {
            let _ = tx.send(true);
        }
    }

    fn start(self: Arc<Self>) {
        let c = self.config.read().clone();
        let addr = format!("{}:{}", if c.listen_host.is_empty() { "0.0.0.0" } else { &c.listen_host }, c.listen_port);
        let (tx, mut rx) = tokio::sync::watch::channel(false);
        *self.error.lock() = None;
        let me = self.clone();
        tauri::async_runtime::spawn(async move {
            let listener = match TcpListener::bind(&addr).await {
                Ok(l) => l,
                Err(e) => {
                    *me.error.lock() = Some(format!("Could not start the OOB listener on {addr}: {e}"));
                    me.listener.lock().take();
                    if let Some(app) = me.app.read().clone() {
                        let _ = app.emit("oob:status", me.status());
                    }
                    return;
                }
            };
            *me.listener.lock() = Some((addr.clone(), tx));
            if let Some(app) = me.app.read().clone() {
                let _ = app.emit("oob:status", me.status());
            }
            loop {
                tokio::select! {
                    _ = rx.changed() => break,
                    r = listener.accept() => {
                        if let Ok((stream, peer)) = r {
                            let me2 = me.clone();
                            tauri::async_runtime::spawn(async move { me2.handle(stream, peer.ip().to_string()).await; });
                        }
                    }
                }
            }
        });
    }

    async fn handle(&self, mut stream: tokio::net::TcpStream, remote: String) {
        let mut buf = vec![0u8; 8192];
        let n = match tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => n,
            _ => return,
        };
        let raw = String::from_utf8_lossy(&buf[..n]);
        let first = raw.lines().next().unwrap_or("");
        let mut it = first.split_whitespace();
        let method = it.next().unwrap_or("").to_string();
        let path = it.next().unwrap_or("/").to_string();
        // token = first path segment, or the left-most label of the Host header (subdomain style)
        let from_path = path.trim_start_matches('/').split(['/', '?']).next().unwrap_or("").to_string();
        // a document hosted for this token (the DTD of a blind XXE probe)
        let doc = {
            let rest = path.trim_start_matches('/').get(from_path.len()..).unwrap_or("");
            let rest = rest.split('?').next().unwrap_or("");
            if rest.ends_with(".dtd") { self.hosted.lock().get(&from_path).map(|(d, _)| d.clone()) } else { None }
        };
        let reply = match doc {
            Some(d) => format!("HTTP/1.1 200 OK\r\nContent-Type: application/xml-dtd\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{d}", d.len()),
            None => "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_string(),
        };
        let _ = stream.write_all(reply.as_bytes()).await;
        let _ = stream.shutdown().await;
        if from_path.starts_with("belchyselftest") {
            return; // the reachability self-test — don't record it as an interaction
        }
        let host_hdr = raw.lines().find(|l| l.to_ascii_lowercase().starts_with("host:")).map(|l| l[5..].trim().to_string()).unwrap_or_default();
        let from_host = host_hdr.split(':').next().unwrap_or("").split('.').next().unwrap_or("").to_string();
        self.record("http", &method, &path, &remote, &[from_path, from_host]);
    }

    /// Records an interaction and, if its token is known, raises an issue.
    fn record(&self, protocol: &str, method: &str, path: &str, remote: &str, candidate_tokens: &[String]) {
        let planted = {
            let tokens = self.tokens.lock();
            candidate_tokens.iter().find_map(|t| tokens.get(t).map(|p| (t.clone(), p.clone())))
        };
        let (token, tool, url, target, request) = match planted {
            Some((t, p)) => (t, p.tool, p.url, p.target, p.request),
            None => {
                // an interaction we didn't plant (scanner noise, or a token that aged out)
                (candidate_tokens.iter().find(|t| !t.is_empty()).cloned().unwrap_or_default(), "unknown".into(), String::new(), None, None)
            }
        };
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        let inter = Interaction {
            id,
            token: token.clone(),
            protocol: protocol.into(),
            remote: remote.into(),
            method: method.into(),
            path: path.chars().take(4000).collect(),
            time: crate::engine::now_ms(),
            tool: tool.clone(),
            source_url: url.clone(),
        };
        {
            let mut list = self.interactions.lock();
            list.push(inter.clone());
            let n = list.len();
            if n > KEEP {
                list.drain(..n - KEEP);
            }
        }
        if let (Some(app), Some(checks)) = (self.app.read().clone(), self.checks.read().clone()) {
            let _ = app.emit("oob:hit", &inter);
            if !url.is_empty() {
                let detail = format!(
                    "An out-of-band {} interaction arrived from {remote} for a payload planted by {tool}.\nThe target reached the Belchy OOB listener, which proves blind interaction (SSRF, blind command injection, XXE or similar).\nPlanted in: {url}\nCallback: {method} {path}",
                    protocol.to_uppercase()
                );
                let tgt = target.unwrap_or(Target { host: remote.to_string(), port: 0, tls: false });
                let req = request.unwrap_or_else(|| format!("{method} {path} (out-of-band callback from {remote})\n").into_bytes());
                checks.add_external(&app, "oob", "Out-of-band interaction (blind SSRF / RCE)", Severity::High, &detail, tgt, req, None);
            }
        }
    }

    pub fn interactions(&self) -> Vec<Interaction> {
        self.interactions.lock().clone()
    }

    pub fn clear(&self) {
        self.interactions.lock().clear();
    }

    /// Registers a fresh token for `tool`/`url` and returns the full callback URL.
    pub fn new_payload(&self, tool: &str, url: &str, target: Option<Target>, request: Option<Vec<u8>>) -> String {
        let c = self.config.read().clone();
        let tok = token();
        self.tokens.lock().insert(tok.clone(), Planted { tool: tool.into(), url: url.into(), target, request, time: crate::engine::now_ms() });
        let mut tokens = self.tokens.lock();
        if tokens.len() > 20_000 {
            // drop the oldest planted tokens
            let mut by_time: Vec<(String, u64)> = tokens.iter().map(|(k, v)| (k.clone(), v.time)).collect();
            by_time.sort_by_key(|(_, t)| *t);
            for (k, _) in by_time.into_iter().take(5000) {
                tokens.remove(&k);
            }
        }
        format!("http://{}/{}", Self::callback_authority(&c), tok)
    }

    /// What `{{oob}}` would look like, without planting a token (None when OOB is off).
    pub fn sample_url(&self) -> Option<String> {
        let c = self.config.read().clone();
        c.enabled.then(|| format!("http://{}/{}", Self::callback_authority(&c), token()))
    }

    /// Replaces every `{{oob}}` in `text` with a fresh payload URL (when OOB is on).
    /// Returns the text and whether any token was planted.
    pub fn expand(&self, text: &str, tool: &str, url: &str, target: Option<Target>, request: Option<Vec<u8>>) -> (String, bool) {
        if !self.config.read().enabled || !text.contains("{{oob}}") {
            return (text.to_string(), false);
        }
        let mut out = String::with_capacity(text.len() + 32);
        let mut rest = text;
        let mut planted = false;
        while let Some(i) = rest.find("{{oob}}") {
            out.push_str(&rest[..i]);
            out.push_str(&self.new_payload(tool, url, target.clone(), request.clone()));
            planted = true;
            rest = &rest[i + 7..];
        }
        out.push_str(rest);
        (out, planted)
    }

    /// Plants a token when OOB is on. Returns (callback `host:port/token` without scheme, token).
    pub fn plant(&self, tool: &str, url: &str, target: Option<Target>, request: Option<Vec<u8>>) -> Option<(String, String)> {
        if !self.config.read().enabled {
            return None;
        }
        let full = self.new_payload(tool, url, target, request);
        let rest = full.trim_start_matches("http://").to_string();
        let tok = rest.rsplit('/').next().unwrap_or("").to_string();
        Some((rest, tok))
    }

    /// Serves `content` at `/<token>/<name>.dtd` (blind XXE: the target loads it as an external DTD).
    pub fn host(&self, token: &str, content: String) {
        let now = crate::engine::now_ms();
        let mut h = self.hosted.lock();
        h.retain(|_, (_, t)| now.saturating_sub(*t) < 6 * 3600 * 1000);
        if h.len() > 5000 {
            h.clear();
        }
        h.insert(token.to_string(), (content, now));
    }

    /// Interactions recorded for one planted token.
    pub fn hits(&self, token: &str) -> Vec<Interaction> {
        self.interactions.lock().iter().filter(|i| i.token == token).cloned().collect()
    }

    pub fn has_token(text: &str) -> bool {
        text.contains("{{oob}}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payloads_and_expansion() {
        let o = Oob::new();
        o.config.write().enabled = true;
        o.config.write().callback_host = "attacker.test".into();
        o.config.write().listen_port = 8899;
        let p = o.new_payload("Repeater", "http://victim/x", None, None);
        assert!(p.starts_with("http://attacker.test:8899/") && p.len() > 30);
        let tok = p.rsplit('/').next().unwrap().to_string();
        assert!(o.tokens.lock().contains_key(&tok));
        // expansion plants a distinct token per occurrence and records a hit for it
        let (text, planted) = o.expand("ping {{oob}} and {{oob}}", "Fuzzer", "http://victim/y", None, None);
        assert!(planted && !text.contains("{{oob}}") && text.matches("attacker.test").count() == 2);
        assert_eq!(o.tokens.lock().len(), 3);
    }

    #[test]
    fn expansion_off_when_disabled() {
        let o = Oob::new();
        let (text, planted) = o.expand("ping {{oob}}", "Repeater", "u", None, None);
        assert_eq!((text.as_str(), planted), ("ping {{oob}}", false));
    }

    #[test]
    fn port_80_omitted_and_fallback_host() {
        // empty callback host + 0.0.0.0 bind → the detected LAN IP (or 127.0.0.1 if none), port 80 omitted
        let mut c = OobConfig { enabled: true, listen_host: "0.0.0.0".into(), listen_port: 80, callback_host: String::new() };
        assert_eq!(Oob::callback_authority(&c), detected_lan_ip().unwrap_or_else(|| "127.0.0.1".into()));
        // an explicit callback host wins, and a non-zero port is appended
        c.listen_port = 8080;
        c.callback_host = "oob.example.test".into();
        assert_eq!(Oob::callback_authority(&c), "oob.example.test:8080");
        // a specific bind host is used verbatim when no callback host is set
        c.callback_host = String::new();
        c.listen_host = "10.0.0.5".into();
        assert_eq!(Oob::callback_authority(&c), "10.0.0.5:8080");
    }

    #[tokio::test]
    async fn listener_records_a_hit_by_path_token() {
        let o = Arc::new(Oob::new());
        o.config.write().listen_host = "127.0.0.1".into();
        o.config.write().listen_port = 0; // any free port — but we need to know it, so bind manually
        // bind on an ephemeral port and drive handle() directly instead of start()
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        o.config.write().listen_port = port;
        o.config.write().callback_host = "127.0.0.1".into();
        let url = o.new_payload("Repeater", "http://victim/ssrf", None, None);
        let tok = url.rsplit('/').next().unwrap().to_string();
        let o2 = o.clone();
        let h = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            o2.handle(stream, peer.ip().to_string()).await;
        });
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(format!("GET /{tok}?x=1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").as_bytes()).await.unwrap();
        let mut buf = [0u8; 64];
        let n = s.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));
        h.await.unwrap();
        let hits = o.interactions();
        assert_eq!(hits.len(), 1);
        assert_eq!((hits[0].token.as_str(), hits[0].tool.as_str(), hits[0].source_url.as_str()), (tok.as_str(), "Repeater", "http://victim/ssrf"));
    }

    #[tokio::test]
    async fn listener_serves_a_hosted_dtd() {
        let o = Arc::new(Oob::new());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        o.config.write().listen_port = port;
        o.config.write().callback_host = "127.0.0.1".into();
        let url = o.new_payload("XXE", "http://victim/upload", None, None);
        let tok = url.rsplit('/').next().unwrap().to_string();
        o.host(&tok, "<!ENTITY % x \"y\">".into());
        let o2 = o.clone();
        let h = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            o2.handle(stream, peer.ip().to_string()).await;
        });
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(format!("GET /{tok}/x.dtd HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").as_bytes()).await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        h.await.unwrap();
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("application/xml-dtd") && text.ends_with("<!ENTITY % x \"y\">"), "{text}");
        assert_eq!(o.hits(&tok).len(), 1);
    }
}
