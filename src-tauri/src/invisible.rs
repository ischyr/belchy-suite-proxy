//! Invisible proxying: intercept clients that ignore proxy settings (thick clients, IoT, mobile
//! SDKs). Their traffic is redirected to Belchy at the network level — a hosts-file entry, a
//! firewall / NAT rule, or Belchy's own DNS responder — and arrives as plain HTTP (target from the
//! Host header) or as raw TLS (target from the ClientHello's SNI). Either way it then goes through
//! the normal interception path (history, intercept, match & replace, checks).
//!
//! Because the redirect makes the target's name point at this machine, Belchy itself resolves
//! such names through an upstream DNS server (or a host override) when it connects upstream.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};

use crate::engine::Engine;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct InvListener {
    /// address to listen on, e.g. "0.0.0.0:443"
    pub bind: String,
    /// port to connect to upstream (the port the client originally wanted)
    pub upstream_port: u16,
    /// target host for TLS clients that send no SNI (empty = refuse them)
    pub fallback_host: String,
}

impl Default for InvListener {
    fn default() -> Self {
        Self { bind: "0.0.0.0:443".into(), upstream_port: 443, fallback_host: String::new() }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct InvisibleConfig {
    pub enabled: bool,
    pub listeners: Vec<InvListener>,
    /// answer DNS queries (point a device's DNS at Belchy)
    pub dns_enabled: bool,
    pub dns_bind: String,
    /// IP the intercepted names resolve to (empty = this machine's LAN address)
    pub dns_answer_ip: String,
    /// host names to intercept (comma / newline separated, wildcards like *.example.com)
    pub dns_hosts: String,
    /// where everything else is forwarded, and how Belchy finds the real server of a redirected name
    pub upstream_dns: String,
    /// "host=ip" lines: always connect to this address for that host
    pub overrides: Vec<String>,
}

impl Default for InvisibleConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listeners: vec![InvListener::default(), InvListener { bind: "0.0.0.0:80".into(), upstream_port: 80, fallback_host: String::new() }],
            dns_enabled: false,
            dns_bind: "0.0.0.0:53".into(),
            dns_answer_ip: String::new(),
            dns_hosts: String::new(),
            upstream_dns: "1.1.1.1".into(),
            overrides: Vec::new(),
        }
    }
}

#[derive(Serialize, Clone, Default)]
pub struct ListenerStatus {
    pub bind: String,
    pub upstream_port: u16,
    pub ok: bool,
    pub error: Option<String>,
    pub connections: u64,
}

#[derive(Serialize, Clone)]
pub struct SeenName {
    pub name: String,
    pub count: u64,
    pub last_ms: u64,
    pub intercepted: bool,
}

#[derive(Serialize, Clone, Default)]
pub struct InvStatus {
    pub enabled: bool,
    pub listeners: Vec<ListenerStatus>,
    pub dns_ok: bool,
    pub dns_error: Option<String>,
    pub answer_ip: String,
    pub lan_ip: String,
    pub seen: Vec<SeenName>,
}

static CONFIG: RwLock<Option<InvisibleConfig>> = RwLock::new(None);
static TASKS: Mutex<Vec<tauri::async_runtime::JoinHandle<()>>> = Mutex::new(Vec::new());
static STATUS: RwLock<Option<InvStatus>> = RwLock::new(None);
static SEEN: Mutex<BTreeMap<String, (u64, u64, bool)>> = Mutex::new(BTreeMap::new());

fn with_status(f: impl FnOnce(&mut InvStatus)) {
    let mut g = STATUS.write();
    f(g.get_or_insert_with(InvStatus::default));
}

/// This machine's LAN address (the source address it would use to reach the internet).
pub fn lan_ip() -> Option<IpAddr> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("8.8.8.8:80").ok()?;
    Some(s.local_addr().ok()?.ip())
}

/// Is this address one of this machine's own (where a redirect would loop back to Belchy)?
fn is_local(ip: IpAddr) -> bool {
    ip.is_loopback() || ip.is_unspecified() || std::net::UdpSocket::bind((ip, 0)).is_ok()
}

fn patterns(list: &str) -> Vec<String> {
    list.split([',', '\n', ' ']).map(|p| p.trim().to_ascii_lowercase()).filter(|p| !p.is_empty()).collect()
}

/// (Re)starts the listeners and the DNS responder for a new configuration.
pub fn apply(eng: &Arc<Engine>, c: InvisibleConfig) {
    for t in TASKS.lock().drain(..) {
        t.abort();
    }
    *CONFIG.write() = Some(c.clone());
    let answer = c.dns_answer_ip.trim().parse::<IpAddr>().ok().or_else(lan_ip).map(|i| i.to_string()).unwrap_or_else(|| "127.0.0.1".into());
    *STATUS.write() = Some(InvStatus {
        enabled: c.enabled,
        listeners: c.listeners.iter().map(|l| ListenerStatus { bind: l.bind.clone(), upstream_port: l.upstream_port, ..Default::default() }).collect(),
        answer_ip: answer,
        lan_ip: lan_ip().map(|i| i.to_string()).unwrap_or_default(),
        ..Default::default()
    });
    if !c.enabled {
        return;
    }
    if eng.secondary {
        // one set of invisible listeners per machine: they run in the main Belchy window
        with_status(|s| for l in s.listeners.iter_mut() { l.error = Some("runs in the main Belchy window (the one opened first)".into()); });
        return;
    }
    let mut tasks = TASKS.lock();
    for (i, l) in c.listeners.iter().enumerate() {
        let (eng, l) = (eng.clone(), l.clone());
        tasks.push(tauri::async_runtime::spawn(async move {
            // the previous listener is released asynchronously after abort(): retry briefly
            let mut err = String::new();
            for _ in 0..20 {
                match tokio::net::TcpListener::bind(l.bind.as_str()).await {
                    Ok(listener) => {
                        with_status(|s| if let Some(x) = s.listeners.get_mut(i) { x.ok = true; x.error = None; });
                        loop {
                            let Ok((sock, peer)) = listener.accept().await else {
                                tokio::time::sleep(Duration::from_millis(25)).await;
                                continue;
                            };
                            // other machines: allowlist / blocklist (Settings › Listener security)
                            if !crate::guard::admit(peer, &format!("invisible {}", l.bind)) {
                                continue;
                            }
                            let _ = sock.set_nodelay(true);
                            with_status(|s| if let Some(x) = s.listeners.get_mut(i) { x.connections += 1; });
                            let (eng, l) = (eng.clone(), l.clone());
                            tokio::spawn(async move {
                                let _ = crate::proxy::serve_invisible(Box::new(sock), eng, l.upstream_port, l.fallback_host).await;
                            });
                        }
                    }
                    Err(e) => {
                        err = e.to_string();
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
            let hint = if err.contains("10013") || err.contains("permission") || err.contains("Permission") {
                " — another program uses this port, or it needs administrator rights"
            } else if err.contains("10048") || err.contains("in use") {
                " — another program is already listening there"
            } else {
                ""
            };
            with_status(|s| if let Some(x) = s.listeners.get_mut(i) { x.ok = false; x.error = Some(format!("{err}{hint}")); });
        }));
    }
    if c.dns_enabled {
        tasks.push(tauri::async_runtime::spawn(dns_server(c)));
    }
}

pub fn status() -> InvStatus {
    let mut s = STATUS.read().clone().unwrap_or_default();
    let mut seen: Vec<SeenName> = SEEN.lock().iter().map(|(n, (count, last, inter))| SeenName { name: n.clone(), count: *count, last_ms: *last, intercepted: *inter }).collect();
    seen.sort_by(|a, b| b.last_ms.cmp(&a.last_ms));
    seen.truncate(300);
    s.seen = seen;
    s
}

pub fn clear_seen() {
    SEEN.lock().clear();
}

fn note_seen(name: &str, intercepted: bool) {
    let mut g = SEEN.lock();
    if g.len() > 5000 && !g.contains_key(name) {
        return;
    }
    let e = g.entry(name.to_string()).or_insert((0, 0, false));
    e.0 += 1;
    e.1 = crate::engine::now_ms();
    e.2 = intercepted;
}

// ---- TLS: the target from the ClientHello ------------------------------------------------------

/// Bytes still needed for the first TLS record to be complete (0 = complete or not TLS).
pub fn tls_record_missing(buf: &[u8]) -> usize {
    if buf.len() < 5 {
        return 5 - buf.len();
    }
    let need = 5 + u16::from_be_bytes([buf[3], buf[4]]) as usize;
    need.saturating_sub(buf.len())
}

/// The server name (SNI) a TLS ClientHello asks for.
pub fn sni_of(b: &[u8]) -> Option<String> {
    let rd16 = |o: usize| b.get(o..o + 2).map(|x| u16::from_be_bytes([x[0], x[1]]) as usize);
    if b.first() != Some(&0x16) || b.get(5) != Some(&0x01) {
        return None;
    }
    let mut p = 5 + 4 + 2 + 32; // record header, handshake header, version, random
    p += 1 + *b.get(p)? as usize; // session id
    p += 2 + rd16(p)?; // cipher suites
    p += 1 + *b.get(p)? as usize; // compression methods
    let ext_end = p + 2 + rd16(p)?;
    p += 2;
    while p + 4 <= ext_end.min(b.len()) {
        let (ty, len) = (rd16(p)?, rd16(p + 2)?);
        if ty == 0 {
            // server_name: list length, then (type 0 = host name, length, name)
            let mut q = p + 4 + 2;
            while q + 3 <= p + 4 + len {
                let (nt, nl) = (*b.get(q)?, rd16(q + 1)?);
                if nt == 0 {
                    let name = std::str::from_utf8(b.get(q + 3..q + 3 + nl)?).ok()?;
                    return Some(name.trim_end_matches('.').to_ascii_lowercase());
                }
                q += 3 + nl;
            }
        }
        p += 4 + len;
    }
    None
}

/// Records a host reached through an invisible listener (shown under "seen").
pub fn note_target(host: &str) {
    note_seen(host, true);
}

// ---- upstream resolution (no loops back to Belchy) ---------------------------------------------

/// Where to connect for `host:port`, when invisible proxying changes it: a host override, or the
/// real address from the upstream DNS server when the name points back at this machine. None =
/// resolve normally.
pub async fn resolve(host: &str, port: u16) -> Option<Vec<SocketAddr>> {
    let c = CONFIG.read().clone()?;
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    for o in &c.overrides {
        if let Some((name, ip)) = o.split_once('=') {
            if name.trim().eq_ignore_ascii_case(&h) {
                if let Ok(ip) = ip.trim().parse::<IpAddr>() {
                    return Some(vec![SocketAddr::new(ip, port)]);
                }
            }
        }
    }
    if !c.enabled || h.parse::<IpAddr>().is_ok() || h == "localhost" {
        return None;
    }
    let system: Vec<SocketAddr> = tokio::net::lookup_host((h.as_str(), port)).await.ok()?.collect();
    if system.is_empty() || !system.iter().any(|a| is_local(a.ip())) {
        return None;
    }
    // the redirect points this name at us: ask the upstream DNS server for the real one
    let server = c.upstream_dns.trim();
    let server: SocketAddr = if server.contains(':') { server.parse().ok()? } else { SocketAddr::new(server.parse().ok()?, 53) };
    let ips = dns_lookup(server, &h).await;
    (!ips.is_empty()).then(|| ips.into_iter().map(|ip| SocketAddr::new(IpAddr::V4(ip), port)).collect())
}

// ---- a minimal DNS (RFC 1035) client + responder -----------------------------------------------

fn dns_query(id: u16, name: &str) -> Vec<u8> {
    let mut q = id.to_be_bytes().to_vec();
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]); // RD, 1 question
    for label in name.split('.').filter(|l| !l.is_empty()) {
        q.push(label.len().min(63) as u8);
        q.extend_from_slice(&label.as_bytes()[..label.len().min(63)]);
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]); // root, type A, class IN
    q
}

/// Skips a (possibly compressed) name; returns the offset after it.
fn skip_name(b: &[u8], mut p: usize) -> Option<usize> {
    loop {
        let len = *b.get(p)? as usize;
        if len == 0 {
            return Some(p + 1);
        }
        if len & 0xc0 == 0xc0 {
            return Some(p + 2);
        }
        p += 1 + len;
    }
}

fn read_name(b: &[u8], p: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut q = p;
    loop {
        let len = *b.get(q)? as usize;
        if len == 0 {
            return Some((labels.join(".").to_ascii_lowercase(), q + 1));
        }
        if len & 0xc0 != 0 {
            return None; // questions are not compressed
        }
        labels.push(String::from_utf8_lossy(b.get(q + 1..q + 1 + len)?).into_owned());
        q += 1 + len;
    }
}

fn parse_a_answers(b: &[u8]) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    let rd16 = |o: usize| b.get(o..o + 2).map(|x| u16::from_be_bytes([x[0], x[1]]) as usize);
    let (Some(qd), Some(an)) = (rd16(4), rd16(6)) else { return out };
    let mut p = 12;
    for _ in 0..qd {
        let Some(n) = skip_name(b, p) else { return out };
        p = n + 4;
    }
    for _ in 0..an {
        let Some(n) = skip_name(b, p) else { return out };
        let (Some(ty), Some(len)) = (rd16(n), rd16(n + 8)) else { return out };
        if ty == 1 && len == 4 {
            if let Some(ip) = b.get(n + 10..n + 14) {
                out.push(Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]));
            }
        }
        p = n + 10 + len;
    }
    out
}

async fn dns_lookup(server: SocketAddr, name: &str) -> Vec<Ipv4Addr> {
    let Ok(sock) = tokio::net::UdpSocket::bind("0.0.0.0:0").await else { return Vec::new() };
    let id = (crate::engine::now_ms() & 0xffff) as u16;
    if sock.send_to(&dns_query(id, name), server).await.is_err() {
        return Vec::new();
    }
    let mut buf = [0u8; 1500];
    match tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut buf)).await {
        Ok(Ok(n)) if n >= 12 && buf[..2] == id.to_be_bytes() => parse_a_answers(&buf[..n]),
        _ => Vec::new(),
    }
}

/// The reply to a query for an intercepted name: A → the answer IP, anything else → no records
/// (so clients fall back to IPv4 and to us).
fn dns_answer(q: &[u8], qend: usize, qtype: u16, ip: Ipv4Addr) -> Vec<u8> {
    let mut r = q[..2].to_vec();
    r.extend_from_slice(&[0x81, 0x80]); // response, recursion desired + available, NOERROR
    r.extend_from_slice(&[0, 1]);
    r.extend_from_slice(&[0, if qtype == 1 { 1 } else { 0 }]);
    r.extend_from_slice(&[0, 0, 0, 0]);
    r.extend_from_slice(&q[12..qend]);
    if qtype == 1 {
        r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4]);
        r.extend_from_slice(&ip.octets());
    }
    r
}

async fn dns_server(c: InvisibleConfig) {
    let sock = match tokio::net::UdpSocket::bind(c.dns_bind.as_str()).await {
        Ok(s) => Arc::new(s),
        Err(e) => {
            let hint = if cfg!(windows) { "" } else { " (port 53 needs root / CAP_NET_BIND_SERVICE)" };
            with_status(|s| { s.dns_ok = false; s.dns_error = Some(format!("{e}{hint}")); });
            return;
        }
    };
    with_status(|s| { s.dns_ok = true; s.dns_error = None; });
    let answer: Ipv4Addr = c.dns_answer_ip.trim().parse().ok().or_else(|| match lan_ip() { Some(IpAddr::V4(v)) => Some(v), _ => None }).unwrap_or(Ipv4Addr::LOCALHOST);
    let pats = patterns(&c.dns_hosts);
    let upstream: Option<SocketAddr> = {
        let s = c.upstream_dns.trim();
        if s.contains(':') { s.parse().ok() } else { s.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 53)) }
    };
    let mut buf = vec![0u8; 1500];
    loop {
        let Ok((n, from)) = sock.recv_from(&mut buf).await else { continue };
        // an open resolver is an amplification source: other machines need the allowlist too
        if !crate::guard::admit(from, "DNS") {
            continue;
        }
        let q = buf[..n].to_vec();
        let parsed = (n > 12 && q[4..6] == [0, 1]).then(|| read_name(&q, 12)).flatten();
        if let Some((name, after)) = parsed {
            let qtype = q.get(after..after + 2).map(|x| u16::from_be_bytes([x[0], x[1]])).unwrap_or(0);
            let hit = !pats.is_empty() && crate::scope::in_scope(&pats, &name);
            note_seen(&name, hit);
            if hit {
                let _ = sock.send_to(&dns_answer(&q, after + 4, qtype, answer), from).await;
                continue;
            }
        }
        // everything else: relay to the upstream DNS server
        let (sock, Some(up)) = (sock.clone(), upstream) else { continue };
        tokio::spawn(async move {
            let Ok(fw) = tokio::net::UdpSocket::bind("0.0.0.0:0").await else { return };
            if fw.send_to(&q, up).await.is_err() {
                return;
            }
            let mut r = [0u8; 4096];
            if let Ok(Ok(m)) = tokio::time::timeout(Duration::from_secs(4), fw.recv(&mut r)).await {
                let _ = sock.send_to(&r[..m], from).await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sni_from_a_real_client_hello() {
        // a ClientHello for "api.example.test" (built by hand: record + handshake + one SNI extension)
        let name = b"api.example.test";
        let mut ext = vec![0, 0]; // server_name
        let list_len = 3 + name.len();
        ext.extend_from_slice(&((list_len + 2) as u16).to_be_bytes());
        ext.extend_from_slice(&(list_len as u16).to_be_bytes());
        ext.push(0);
        ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
        ext.extend_from_slice(name);
        let mut hello = vec![3, 3];
        hello.extend_from_slice(&[7u8; 32]); // random
        hello.push(0); // no session id
        hello.extend_from_slice(&[0, 2, 0x13, 0x01]); // one cipher suite
        hello.extend_from_slice(&[1, 0]); // null compression
        hello.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        hello.extend_from_slice(&ext);
        let mut hs = vec![1, 0];
        hs.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        hs.extend_from_slice(&hello);
        let mut rec = vec![0x16, 3, 1];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        assert_eq!(tls_record_missing(&rec), 0);
        assert_eq!(tls_record_missing(&rec[..10]), rec.len() - 10);
        assert_eq!(sni_of(&rec).as_deref(), Some("api.example.test"));
        assert_eq!(sni_of(b"GET / HTTP/1.1\r\n\r\n"), None);
    }

    #[test]
    fn dns_answers_and_parsing() {
        let q = dns_query(0x1234, "api.lab.test");
        let (name, after) = read_name(&q, 12).unwrap();
        assert_eq!(name, "api.lab.test");
        let a = dns_answer(&q, after + 4, 1, Ipv4Addr::new(10, 1, 2, 3));
        assert_eq!(&a[..2], &[0x12, 0x34]);
        assert_eq!(parse_a_answers(&a), vec![Ipv4Addr::new(10, 1, 2, 3)]);
        // AAAA for an intercepted name: no records (forces IPv4)
        let none = dns_answer(&q, after + 4, 28, Ipv4Addr::new(10, 1, 2, 3));
        assert!(parse_a_answers(&none).is_empty() && none[7] == 0);
        assert!(patterns("*.lab.test, api.other ,\nx.y").len() == 3);
    }
}
