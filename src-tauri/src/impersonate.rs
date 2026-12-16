//! Browser impersonation: a Chrome-identical TLS ClientHello (so JA3 / JA4 match a real Chrome)
//! and Chrome's HTTP/2 fingerprint (SETTINGS, WINDOW_UPDATE, priority, pseudo-header order).
//!
//! rustls can't produce Chrome's ClientHello (GREASE, extension permutation, ALPS, ECH GREASE,
//! compress_certificate, the X25519MLKEM768 hybrid key share…), so this module has its own small
//! TLS 1.3 client: it sends the Chrome hello, runs the TLS 1.3 key schedule with ring (+ ml-kem
//! for the post-quantum share), and then pumps application data through a duplex pipe so the
//! rest of Belchy sees an ordinary stream. Server certificates are not verified (like every
//! Belchy upstream connection). Servers that answer with TLS 1.2 are remembered and reached via
//! rustls instead (bot-protection fronts all speak TLS 1.3).

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::OnceLock;

use anyhow::{anyhow, bail, Result};
use hmac::Mac;
use parking_lot::Mutex;
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey};
use ring::rand::{SecureRandom, SystemRandom};
use sha2::Digest;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

use crate::client::BoxIo;

/// The browser Belchy pretends to be (also used for the User-Agent of browser-like requests).
pub const CHROME_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";
pub const PROFILE: &str = "Chrome 158 (Windows)";

static ENABLED: AtomicBool = AtomicBool::new(false);
static H2: AtomicBool = AtomicBool::new(true);
static UA: AtomicBool = AtomicBool::new(true);
static OK: AtomicU64 = AtomicU64::new(0);
static FALLBACK: AtomicU64 = AtomicU64::new(0);

fn tls12_hosts() -> &'static Mutex<HashSet<String>> {
    static H: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    H.get_or_init(|| Mutex::new(HashSet::new()))
}

fn last_error() -> &'static Mutex<Option<String>> {
    static E: OnceLock<Mutex<Option<String>>> = OnceLock::new();
    E.get_or_init(|| Mutex::new(None))
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ImpConfig {
    pub enabled: bool,
    /// offer h2 like Chrome and use Chrome's HTTP/2 fingerprint (off: HTTP/1.1 only)
    pub http2: bool,
    /// replace non-browser User-Agents with Chrome's
    pub user_agent: bool,
}

impl Default for ImpConfig {
    fn default() -> Self {
        ImpConfig { enabled: false, http2: true, user_agent: true }
    }
}

pub fn apply(c: &ImpConfig) -> bool {
    configure(c.enabled, c.http2, c.user_agent)
}

/// Applies the settings; returns true when the mode changed (pooled connections must go).
pub fn configure(enabled: bool, h2: bool, ua: bool) -> bool {
    let was = (ENABLED.load(Ordering::SeqCst), H2.load(Ordering::SeqCst));
    ENABLED.store(enabled, Ordering::SeqCst);
    H2.store(h2, Ordering::SeqCst);
    UA.store(ua, Ordering::SeqCst);
    was != (enabled, h2)
}

pub fn enabled() -> bool {
    ENABLED.load(Ordering::SeqCst)
}

/// Chrome mode with HTTP/2 allowed, and not a protocol upgrade (WebSockets need HTTP/1.1).
pub fn wants_auto(request: &[u8]) -> bool {
    if !enabled() || !H2.load(Ordering::SeqCst) {
        return false;
    }
    let head = crate::http::Head::parse(&request[..crate::http::split_head(request)]);
    head.get("upgrade").is_none()
}

/// True when `host` only speaks TLS 1.2 (reached through rustls, without the Chrome hello).
pub fn tls12_only(host: &str) -> bool {
    tls12_hosts().lock().contains(host)
}

pub fn mark_tls12(host: &str) {
    FALLBACK.fetch_add(1, Ordering::Relaxed);
    tls12_hosts().lock().insert(host.to_string());
}

static LAST: AtomicU64 = AtomicU64::new(0);

pub fn note_ok(c: &Connected) {
    OK.fetch_add(1, Ordering::Relaxed);
    LAST.store(((c.cipher as u64) << 16) | c.group as u64, Ordering::Relaxed);
}

fn negotiated() -> Option<String> {
    let v = LAST.load(Ordering::Relaxed);
    if v == 0 {
        return None;
    }
    let cipher = match (v >> 16) as u16 {
        0x1301 => "TLS_AES_128_GCM_SHA256",
        0x1302 => "TLS_AES_256_GCM_SHA384",
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256",
        _ => "?",
    };
    let group = match v as u16 {
        X25519MLKEM768 => "X25519MLKEM768",
        X25519 => "X25519",
        P256 => "secp256r1",
        P384 => "secp384r1",
        _ => "?",
    };
    Some(format!("TLS 1.3 · {cipher} · {group}"))
}

pub fn note_fallback(host: &str, err: &str) {
    FALLBACK.fetch_add(1, Ordering::Relaxed);
    *last_error().lock() = Some(format!("{host}: {err}"));
}

#[derive(serde::Serialize)]
pub struct Status {
    pub enabled: bool,
    pub profile: &'static str,
    pub user_agent: &'static str,
    pub ja4: String,
    pub ja3: String,
    pub ja3_string: String,
    pub akamai_h2: &'static str,
    pub handshakes: u64,
    pub fallbacks: u64,
    pub tls12_hosts: Vec<String>,
    pub last_error: Option<String>,
    /// last Chrome handshake: version, cipher, key exchange
    pub negotiated: Option<String>,
}

pub fn status() -> Status {
    let (ja4, ja3, ja3_string) = sample();
    let mut hosts: Vec<String> = tls12_hosts().lock().iter().cloned().collect();
    hosts.sort();
    Status {
        enabled: enabled(),
        profile: PROFILE,
        user_agent: CHROME_UA,
        ja4,
        ja3,
        ja3_string,
        akamai_h2: H2_FINGERPRINT,
        handshakes: OK.load(Ordering::Relaxed),
        fallbacks: FALLBACK.load(Ordering::Relaxed),
        tls12_hosts: hosts,
        last_error: last_error().lock().clone(),
        negotiated: negotiated(),
    }
}

/// With "match the User-Agent" on, a request whose User-Agent isn't a browser's (missing, curl,
/// python-requests, a scanner…) gets Chrome's, so the TLS and HTTP fingerprints agree.
pub fn fix_user_agent(request: &[u8]) -> Option<Vec<u8>> {
    if !enabled() || !UA.load(Ordering::SeqCst) {
        return None;
    }
    let split = crate::http::split_head(request);
    let head = String::from_utf8_lossy(&request[..split]);
    let mut lines: Vec<&str> = head.split("\r\n").collect();
    let ua_at = lines.iter().position(|l| l.split_once(':').map_or(false, |(n, _)| n.trim().eq_ignore_ascii_case("user-agent")));
    let new_line = format!("User-Agent: {CHROME_UA}");
    match ua_at {
        Some(i) => {
            let v = lines[i].split_once(':').map(|(_, v)| v.trim()).unwrap_or("");
            if v.starts_with("Mozilla/5.0") {
                return None;
            }
            lines[i] = &new_line;
        }
        None => {
            // after the request line (and Host when present), i.e. where a browser puts it
            let at = lines.iter().position(|l| l.to_ascii_lowercase().starts_with("host:")).map(|i| i + 1).unwrap_or(1).min(lines.len());
            lines.insert(at, &new_line);
        }
    }
    let mut out = lines.join("\r\n").into_bytes();
    out.extend_from_slice(&request[split..]);
    Some(out)
}

// =========================================================================== Chrome ClientHello

const GREASE: [u16; 16] = [0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa];
pub const CIPHERS: [u16; 15] = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035];
/// after a GREASE value: ML-DSA-44/65/87 (post-quantum), then the classic ECDSA / RSA-PSS / PKCS#1 list
const SIGALGS: [u16; 11] = [0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601];
const X25519MLKEM768: u16 = 0x11ec;
const X25519: u16 = 0x001d;
const P256: u16 = 0x0017;
const P384: u16 = 0x0018;
const GROUPS: [u16; 4] = [X25519MLKEM768, X25519, P256, P384];
const ALPS: u16 = 0x44cd;
const ALPS_OLD: u16 = 0x4469;
const ECH: u16 = 0xfe0d;
/// TLS Trust Anchor Identifiers (Chrome Root Store ids), sent verbatim like Chrome 158
const TRUST_ANCHORS: u16 = 0xca34;
const TRUST_ANCHOR_IDS: [u8; 186] = [0x00, 0xb8, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x01, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x06, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x0d, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x0e, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x0f, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x12, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x13, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x14, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x07, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x08, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x09, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0a, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0b, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0c, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0d, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x12, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x13, 0x04, 0xd6, 0x79, 0x09, 0x01, 0x04, 0xd6, 0x79, 0x09, 0x04, 0x04, 0xd6, 0x79, 0x09, 0x05, 0x04, 0xd6, 0x79, 0x09, 0x06, 0x04, 0xd6, 0x79, 0x09, 0x07, 0x04, 0xd6, 0x79, 0x09, 0x08, 0x04, 0xd6, 0x79, 0x09, 0x0a, 0x04, 0xd6, 0x79, 0x09, 0x0b, 0x04, 0xd6, 0x79, 0x09, 0x0c, 0x04, 0xd6, 0x79, 0x09, 0x0d, 0x04, 0xd6, 0x79, 0x09, 0x0f];
/// Chrome's extensions (besides the two GREASE ones), permuted for every connection.
const EXTENSIONS: [u16; 17] = [0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0023, 0x0010, 0x0005, 0x000d, 0x0012, 0x0033, 0x002d, 0x002b, 0x001b, ALPS, TRUST_ANCHORS, ECH];
const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

fn rand_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    SystemRandom::new().fill(&mut b).expect("system RNG");
    b
}

fn rand_u32() -> u32 {
    let b = rand_bytes(4);
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn put16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_be_bytes());
}

fn put24(v: &mut Vec<u8>, x: usize) {
    v.extend_from_slice(&[(x >> 16) as u8, (x >> 8) as u8, x as u8]);
}

fn with16(v: &mut Vec<u8>, f: impl FnOnce(&mut Vec<u8>)) {
    let at = v.len();
    v.extend_from_slice(&[0, 0]);
    f(v);
    let n = v.len() - at - 2;
    v[at..at + 2].copy_from_slice(&(n as u16).to_be_bytes());
}

/// Per-connection randomness that stays fixed across a HelloRetryRequest.
struct HelloParams {
    random: Vec<u8>,
    session_id: Vec<u8>,
    g_cipher: u16,
    g_ext1: u16,
    g_ext2: u16,
    g_group: u16,
    g_version: u16,
    g_sigalg: u16,
    order: Vec<u16>,
    ech_config: u8,
    ech_enc: Vec<u8>,
    ech_payload: Vec<u8>,
}

impl HelloParams {
    fn new() -> Self {
        let pick = |avoid: &[u16]| loop {
            let g = GREASE[(rand_u32() % 16) as usize];
            if !avoid.contains(&g) {
                return g;
            }
        };
        let g_ext1 = pick(&[]);
        let g_ext2 = pick(&[g_ext1]);
        // Fisher–Yates over Chrome's extensions (Chrome permutes them on every connection)
        let mut order = EXTENSIONS.to_vec();
        for i in (1..order.len()).rev() {
            let j = (rand_u32() as usize) % (i + 1);
            order.swap(i, j);
        }
        // BoringSSL: 32 × random(4..=7) bytes + the AEAD tag
        let payload_len = [128usize, 160, 192, 224][(rand_u32() % 4) as usize] + 16;
        HelloParams {
            random: rand_bytes(32),
            session_id: rand_bytes(32),
            g_cipher: pick(&[]),
            g_ext1,
            g_ext2,
            g_group: pick(&[]),
            g_version: pick(&[]),
            g_sigalg: pick(&[]),
            order,
            ech_config: rand_bytes(1)[0],
            ech_enc: rand_bytes(32),
            ech_payload: rand_bytes(payload_len),
        }
    }
}

/// The ClientHello handshake message (type + length included).
fn client_hello(p: &HelloParams, sni: Option<&str>, alpn: &[&str], shares: &[(u16, Vec<u8>)], cookie: Option<&[u8]>, grease_share: bool) -> Vec<u8> {
    let mut b = Vec::with_capacity(2048);
    put16(&mut b, 0x0303);
    b.extend_from_slice(&p.random);
    b.push(p.session_id.len() as u8);
    b.extend_from_slice(&p.session_id);
    with16(&mut b, |v| {
        put16(v, p.g_cipher);
        for c in CIPHERS {
            put16(v, c);
        }
    });
    b.extend_from_slice(&[1, 0]); // compression: null
    with16(&mut b, |exts| {
        // leading GREASE extension (empty)
        put16(exts, p.g_ext1);
        put16(exts, 0);
        for &t in &p.order {
            let mut d = Vec::new();
            match t {
                0x0000 => {
                    let Some(name) = sni else { continue };
                    with16(&mut d, |l| {
                        l.push(0);
                        with16(l, |n| n.extend_from_slice(name.as_bytes()));
                    });
                }
                0x0017 | 0x0023 | 0x0012 => {}
                0xff01 => d.push(0),
                0x000a => with16(&mut d, |l| {
                    put16(l, p.g_group);
                    for g in GROUPS {
                        put16(l, g);
                    }
                }),
                0x000b => d.extend_from_slice(&[1, 0]),
                0x0010 => with16(&mut d, |l| {
                    for a in alpn {
                        l.push(a.len() as u8);
                        l.extend_from_slice(a.as_bytes());
                    }
                }),
                0x0005 => d.extend_from_slice(&[1, 0, 0, 0, 0]),
                0x000d => with16(&mut d, |l| {
                    put16(l, p.g_sigalg);
                    for s in SIGALGS {
                        put16(l, s);
                    }
                }),
                0x0033 => {
                    with16(&mut d, |l| {
                        if grease_share {
                            put16(l, p.g_group);
                            put16(l, 1);
                            l.push(0);
                        }
                        for (g, k) in shares {
                            put16(l, *g);
                            with16(l, |x| x.extend_from_slice(k));
                        }
                    });
                    if let Some(c) = cookie {
                        // cookie right after key_share (HelloRetryRequest only)
                        let mut cd = Vec::new();
                        with16(&mut cd, |x| x.extend_from_slice(c));
                        put16(exts, 0x0033);
                        with16(exts, |x| x.extend_from_slice(&d));
                        put16(exts, 0x002c);
                        with16(exts, |x| x.extend_from_slice(&cd));
                        continue;
                    }
                }
                0x002d => d.extend_from_slice(&[1, 1]),
                0x002b => {
                    d.push(6);
                    put16(&mut d, p.g_version);
                    put16(&mut d, 0x0304);
                    put16(&mut d, 0x0303);
                }
                0x001b => d.extend_from_slice(&[2, 0, 2]), // brotli
                TRUST_ANCHORS => d.extend_from_slice(&TRUST_ANCHOR_IDS),
                ALPS => with16(&mut d, |l| {
                    l.push(2);
                    l.extend_from_slice(b"h2");
                }),
                ECH => {
                    d.push(0); // outer
                    put16(&mut d, 0x0001); // HKDF-SHA256
                    put16(&mut d, 0x0001); // AES-128-GCM
                    d.push(p.ech_config);
                    with16(&mut d, |x| x.extend_from_slice(&p.ech_enc));
                    with16(&mut d, |x| x.extend_from_slice(&p.ech_payload));
                }
                _ => continue,
            }
            if t == 0x0010 && alpn.is_empty() {
                continue;
            }
            put16(exts, t);
            with16(exts, |x| x.extend_from_slice(&d));
        }
        // trailing GREASE extension (one zero byte)
        put16(exts, p.g_ext2);
        put16(exts, 1);
        exts.push(0);
    });
    let mut msg = vec![1u8];
    put24(&mut msg, b.len());
    msg.extend(b);
    msg
}

// =========================================================================== fingerprints

fn is_grease(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff)
}

/// Parsed view of a ClientHello for JA3 / JA4.
#[derive(Debug, Default)]
pub struct HelloInfo {
    pub ciphers: Vec<u16>,
    pub extensions: Vec<u16>,
    pub groups: Vec<u16>,
    pub point_formats: Vec<u8>,
    pub sigalgs: Vec<u16>,
    pub alpn: Vec<String>,
    pub versions: Vec<u16>,
    pub sni: bool,
}

pub fn parse_hello(msg: &[u8]) -> Option<HelloInfo> {
    let b = msg.get(4..)?;
    let mut i = 2 + 32;
    let sid = *b.get(i)? as usize;
    i += 1 + sid;
    let cl = u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]) as usize;
    i += 2;
    let mut h = HelloInfo::default();
    for c in b.get(i..i + cl)?.chunks_exact(2) {
        h.ciphers.push(u16::from_be_bytes([c[0], c[1]]));
    }
    i += cl;
    let comp = *b.get(i)? as usize;
    i += 1 + comp;
    let el = u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]) as usize;
    i += 2;
    let exts = b.get(i..i + el)?;
    let mut j = 0;
    while j + 4 <= exts.len() {
        let t = u16::from_be_bytes([exts[j], exts[j + 1]]);
        let l = u16::from_be_bytes([exts[j + 2], exts[j + 3]]) as usize;
        let d = exts.get(j + 4..j + 4 + l)?;
        h.extensions.push(t);
        let list16 = |d: &[u8], skip: usize| -> Vec<u16> { d.get(skip..).unwrap_or(&[]).chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect() };
        match t {
            0x0000 => h.sni = true,
            0x000a => h.groups = list16(d, 2),
            0x000b => h.point_formats = d.get(1..).unwrap_or(&[]).to_vec(),
            0x000d => h.sigalgs = list16(d, 2),
            0x002b => h.versions = list16(d, 1),
            0x0010 => {
                let mut k = 2;
                while k < d.len() {
                    let n = d[k] as usize;
                    h.alpn.push(String::from_utf8_lossy(d.get(k + 1..k + 1 + n).unwrap_or(&[])).into_owned());
                    k += 1 + n;
                }
            }
            _ => {}
        }
        j += 4 + l;
    }
    Some(h)
}

/// JA3 string and its MD5 (GREASE removed). Chrome permutes extensions, so JA3 changes per connection.
pub fn ja3(h: &HelloInfo) -> (String, String) {
    let j = |v: &[u16]| v.iter().filter(|x| !is_grease(**x)).map(|x| x.to_string()).collect::<Vec<_>>().join("-");
    let s = format!("771,{},{},{},{}", j(&h.ciphers), j(&h.extensions), j(&h.groups), h.point_formats.iter().map(|x| x.to_string()).collect::<Vec<_>>().join("-"));
    let md5: String = md5::Md5::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    (s, md5)
}

/// JA4 (FoxIO): stable for Chrome because extensions are sorted.
pub fn ja4(h: &HelloInfo) -> String {
    let ver = match h.versions.iter().filter(|v| !is_grease(**v)).max() {
        Some(0x0304) => "13",
        Some(0x0303) => "12",
        _ => "00",
    };
    let ciphers: Vec<u16> = h.ciphers.iter().copied().filter(|x| !is_grease(*x)).collect();
    let exts: Vec<u16> = h.extensions.iter().copied().filter(|x| !is_grease(*x)).collect();
    let alpn = h.alpn.first().map(|a| {
        let c: Vec<char> = a.chars().collect();
        format!("{}{}", c.first().unwrap_or(&'0'), c.last().unwrap_or(&'0'))
    });
    let a = format!("t{ver}{}{:02}{:02}{}", if h.sni { "d" } else { "i" }, ciphers.len().min(99), exts.len().min(99), alpn.unwrap_or_else(|| "00".into()));
    let hex = |v: &[u16]| v.iter().map(|x| format!("{x:04x}")).collect::<Vec<_>>().join(",");
    let sha12 = |s: &str| -> String { sha2::Sha256::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect::<String>()[..12].to_string() };
    let mut sc = ciphers.clone();
    sc.sort();
    let mut se: Vec<u16> = exts.iter().copied().filter(|x| *x != 0x0000 && *x != 0x0010).collect();
    se.sort();
    let sig: Vec<u16> = h.sigalgs.iter().copied().filter(|x| !is_grease(*x)).collect();
    let ext_str = if sig.is_empty() { hex(&se) } else { format!("{}_{}", hex(&se), hex(&sig)) };
    format!("{a}_{}_{}", sha12(&hex(&sc)), sha12(&ext_str))
}

/// Akamai HTTP/2 fingerprint of what Belchy sends in Chrome mode.
pub const H2_FINGERPRINT: &str = "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p";

/// A sample hello with the current profile (for the Settings card).
pub fn sample() -> (String, String, String) {
    let p = HelloParams::new();
    let shares = vec![(X25519MLKEM768, vec![0u8; 1216]), (X25519, vec![0u8; 32])];
    let msg = client_hello(&p, Some("example.com"), &["h2", "http/1.1"], &shares, None, true);
    let h = parse_hello(&msg).unwrap_or_default();
    let (s, md5) = ja3(&h);
    (ja4(&h), md5, s)
}

// =========================================================================== key schedule

#[derive(Clone, Copy)]
enum Hash {
    S256,
    S384,
}

impl Hash {
    fn len(self) -> usize {
        match self {
            Hash::S256 => 32,
            Hash::S384 => 48,
        }
    }
    fn digest(self, d: &[u8]) -> Vec<u8> {
        match self {
            Hash::S256 => sha2::Sha256::digest(d).to_vec(),
            Hash::S384 => sha2::Sha384::digest(d).to_vec(),
        }
    }
    fn hmac(self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        match self {
            Hash::S256 => {
                let mut m = hmac::Hmac::<sha2::Sha256>::new_from_slice(key).expect("hmac");
                for p in parts {
                    m.update(p);
                }
                m.finalize().into_bytes().to_vec()
            }
            Hash::S384 => {
                let mut m = hmac::Hmac::<sha2::Sha384>::new_from_slice(key).expect("hmac");
                for p in parts {
                    m.update(p);
                }
                m.finalize().into_bytes().to_vec()
            }
        }
    }
    fn extract(self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        let zero = vec![0u8; self.len()];
        self.hmac(if salt.is_empty() { &zero } else { salt }, &[ikm])
    }
    fn expand(self, prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut t: Vec<u8> = Vec::new();
        let mut i = 1u8;
        while out.len() < len {
            t = self.hmac(prk, &[&t, info, &[i]]);
            out.extend_from_slice(&t);
            i += 1;
        }
        out.truncate(len);
        out
    }
    fn expand_label(self, secret: &[u8], label: &str, ctx: &[u8], len: usize) -> Vec<u8> {
        let mut info = Vec::new();
        put16(&mut info, len as u16);
        info.push(6 + label.len() as u8);
        info.extend_from_slice(b"tls13 ");
        info.extend_from_slice(label.as_bytes());
        info.push(ctx.len() as u8);
        info.extend_from_slice(ctx);
        self.expand(secret, &info, len)
    }
}

struct Suite {
    hash: Hash,
    aead: &'static aead::Algorithm,
    key_len: usize,
}

fn suite(id: u16) -> Option<Suite> {
    Some(match id {
        0x1301 => Suite { hash: Hash::S256, aead: &aead::AES_128_GCM, key_len: 16 },
        0x1302 => Suite { hash: Hash::S384, aead: &aead::AES_256_GCM, key_len: 32 },
        0x1303 => Suite { hash: Hash::S256, aead: &aead::CHACHA20_POLY1305, key_len: 32 },
        _ => return None,
    })
}

struct Keys {
    key: LessSafeKey,
    iv: [u8; 12],
    seq: u64,
}

impl Keys {
    fn new(s: &Suite, secret: &[u8]) -> Keys {
        let k = s.hash.expand_label(secret, "key", &[], s.key_len);
        let iv = s.hash.expand_label(secret, "iv", &[], 12);
        Keys { key: LessSafeKey::new(UnboundKey::new(s.aead, &k).expect("aead key")), iv: iv.try_into().expect("iv"), seq: 0 }
    }
    fn nonce(&mut self) -> Nonce {
        let mut n = self.iv;
        for (i, b) in self.seq.to_be_bytes().iter().enumerate() {
            n[4 + i] ^= b;
        }
        self.seq += 1;
        Nonce::assume_unique_for_key(n)
    }
    /// One TLSCiphertext record carrying `data` of inner type `ctype`.
    fn seal(&mut self, ctype: u8, data: &[u8]) -> Vec<u8> {
        let mut inner = Vec::with_capacity(data.len() + 17);
        inner.extend_from_slice(data);
        inner.push(ctype);
        let len = inner.len() + 16;
        let hdr = [23u8, 3, 3, (len >> 8) as u8, len as u8];
        let nonce = self.nonce();
        self.key.seal_in_place_append_tag(nonce, Aad::from(hdr), &mut inner).expect("seal");
        let mut rec = hdr.to_vec();
        rec.extend(inner);
        rec
    }
    fn open(&mut self, hdr: &[u8; 5], mut body: Vec<u8>) -> Result<(u8, Vec<u8>)> {
        let nonce = self.nonce();
        let pt = self.key.open_in_place(nonce, Aad::from(*hdr), &mut body).map_err(|_| anyhow!("TLS record decryption failed"))?;
        let end = pt.iter().rposition(|b| *b != 0).ok_or_else(|| anyhow!("empty TLS record"))?;
        Ok((pt[end], pt[..end].to_vec()))
    }
}

async fn read_record<R: AsyncRead + Unpin>(r: &mut R) -> std::io::Result<(u8, [u8; 5], Vec<u8>)> {
    let mut hdr = [0u8; 5];
    r.read_exact(&mut hdr).await?;
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > 18_432 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "TLS record too large"));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    Ok((hdr[0], hdr, body))
}

fn alert_name(d: u8) -> &'static str {
    match d {
        0 => "close_notify",
        10 => "unexpected_message",
        20 => "bad_record_mac",
        40 => "handshake_failure",
        42 => "bad_certificate",
        47 => "illegal_parameter",
        50 => "decode_error",
        51 => "decrypt_error",
        70 => "protocol_version",
        80 => "internal_error",
        109 => "missing_extension",
        110 => "unsupported_extension",
        112 => "unrecognized_name",
        116 => "certificate_required",
        120 => "no_application_protocol",
        _ => "alert",
    }
}

/// Reassembles handshake messages from (plaintext or encrypted) records.
struct HsReader {
    buf: Vec<u8>,
}

impl HsReader {
    async fn next(&mut self, sock: &mut BoxIo, keys: Option<&mut Keys>) -> Result<Vec<u8>> {
        let mut keys = keys;
        loop {
            if self.buf.len() >= 4 {
                let l = ((self.buf[1] as usize) << 16) | ((self.buf[2] as usize) << 8) | self.buf[3] as usize;
                if self.buf.len() >= 4 + l {
                    return Ok(self.buf.drain(..4 + l).collect());
                }
            }
            let (t, hdr, body) = read_record(sock).await.map_err(|e| anyhow!("TLS handshake: {e}"))?;
            match t {
                20 => continue, // ChangeCipherSpec (middlebox compatibility)
                21 => bail!("server rejected the TLS handshake: {}", alert_name(*body.get(1).unwrap_or(&0))),
                22 if keys.is_none() => self.buf.extend(body),
                23 => {
                    let k = keys.as_deref_mut().ok_or_else(|| anyhow!("unexpected encrypted record"))?;
                    let (ct, pt) = k.open(&hdr, body)?;
                    match ct {
                        22 => self.buf.extend(pt),
                        21 => bail!("server rejected the TLS handshake: {}", alert_name(*pt.get(1).unwrap_or(&0))),
                        _ => bail!("unexpected record type {ct} during the handshake"),
                    }
                }
                _ => bail!("unexpected record type {t} during the handshake"),
            }
        }
    }
}

// =========================================================================== key exchange

enum Kx {
    X25519(EphemeralPrivateKey),
    Ec(EphemeralPrivateKey, &'static agreement::Algorithm),
    Hybrid(Box<<ml_kem::MlKem768 as ml_kem::KemCore>::DecapsulationKey>, EphemeralPrivateKey),
}

fn keygen(group: u16) -> Result<(Kx, Vec<u8>)> {
    let rng = SystemRandom::new();
    let eph = |alg: &'static agreement::Algorithm| -> Result<(EphemeralPrivateKey, Vec<u8>)> {
        let k = EphemeralPrivateKey::generate(alg, &rng).map_err(|_| anyhow!("key generation failed"))?;
        let p = k.compute_public_key().map_err(|_| anyhow!("key generation failed"))?.as_ref().to_vec();
        Ok((k, p))
    };
    Ok(match group {
        X25519 => {
            let (k, p) = eph(&agreement::X25519)?;
            (Kx::X25519(k), p)
        }
        P256 => {
            let (k, p) = eph(&agreement::ECDH_P256)?;
            (Kx::Ec(k, &agreement::ECDH_P256), p)
        }
        P384 => {
            let (k, p) = eph(&agreement::ECDH_P384)?;
            (Kx::Ec(k, &agreement::ECDH_P384), p)
        }
        X25519MLKEM768 => {
            use ml_kem::{EncodedSizeUser, KemCore};
            let d: [u8; 32] = rand_bytes(32).try_into().unwrap();
            let z: [u8; 32] = rand_bytes(32).try_into().unwrap();
            let (dk, ek) = ml_kem::MlKem768::generate_deterministic(&d.into(), &z.into());
            let (x, xp) = eph(&agreement::X25519)?;
            let mut share = ek.as_bytes().to_vec();
            share.extend(xp);
            (Kx::Hybrid(Box::new(dk), x), share)
        }
        g => bail!("unsupported key exchange group 0x{g:04x}"),
    })
}

fn kx_finish(kx: Kx, server: &[u8]) -> Result<Vec<u8>> {
    let agree = |k: EphemeralPrivateKey, alg: &'static agreement::Algorithm, peer: &[u8]| -> Result<Vec<u8>> {
        agreement::agree_ephemeral(k, &UnparsedPublicKey::new(alg, peer), |s| s.to_vec()).map_err(|_| anyhow!("key agreement failed"))
    };
    match kx {
        Kx::X25519(k) => agree(k, &agreement::X25519, server),
        Kx::Ec(k, alg) => agree(k, alg, server),
        Kx::Hybrid(dk, x) => {
            use ml_kem::kem::Decapsulate;
            if server.len() != 1088 + 32 {
                bail!("bad X25519MLKEM768 key share");
            }
            let ct = ml_kem::array::Array::try_from(&server[..1088]).map_err(|_| anyhow!("bad ML-KEM ciphertext"))?;
            let ss = dk.decapsulate(&ct).map_err(|_| anyhow!("ML-KEM decapsulation failed"))?;
            let mut out = ss.to_vec();
            out.extend(agree(x, &agreement::X25519, &server[1088..])?);
            Ok(out)
        }
    }
}

// =========================================================================== handshake

pub enum ImpError {
    /// the server negotiated TLS 1.2: reconnect through rustls
    Tls12,
    Other(anyhow::Error),
}

impl From<anyhow::Error> for ImpError {
    fn from(e: anyhow::Error) -> Self {
        ImpError::Other(e)
    }
}

pub struct Connected {
    pub io: BoxIo,
    pub alpn: Option<String>,
    pub cipher: u16,
    pub group: u16,
}

struct ServerHello {
    hrr: bool,
    version: u16,
    cipher: u16,
    group: u16,
    share: Vec<u8>,
    cookie: Option<Vec<u8>>,
}

fn parse_server_hello(msg: &[u8]) -> Result<ServerHello> {
    if msg.first() != Some(&2) {
        bail!("expected ServerHello, got handshake message {}", msg.first().copied().unwrap_or(0));
    }
    let b = &msg[4..];
    let get = |i: usize, n: usize| b.get(i..i + n).ok_or_else(|| anyhow!("truncated ServerHello"));
    let random = get(2, 32)?;
    let hrr = random == HRR_RANDOM;
    let mut i = 34;
    let sid = *get(i, 1)?.first().unwrap() as usize;
    i += 1 + sid;
    let c = get(i, 2)?;
    let cipher = u16::from_be_bytes([c[0], c[1]]);
    i += 3;
    let mut sh = ServerHello { hrr, version: 0x0303, cipher, group: 0, share: Vec::new(), cookie: None };
    if i + 2 > b.len() {
        return Ok(sh);
    }
    let el = u16::from_be_bytes([b[i], b[i + 1]]) as usize;
    let exts = get(i + 2, el)?;
    let mut j = 0;
    while j + 4 <= exts.len() {
        let t = u16::from_be_bytes([exts[j], exts[j + 1]]);
        let l = u16::from_be_bytes([exts[j + 2], exts[j + 3]]) as usize;
        let d = exts.get(j + 4..j + 4 + l).ok_or_else(|| anyhow!("truncated ServerHello extension"))?;
        match t {
            0x002b if d.len() >= 2 => sh.version = u16::from_be_bytes([d[0], d[1]]),
            0x0033 if d.len() >= 2 => {
                sh.group = u16::from_be_bytes([d[0], d[1]]);
                if !hrr && d.len() >= 4 {
                    let kl = u16::from_be_bytes([d[2], d[3]]) as usize;
                    sh.share = d.get(4..4 + kl).ok_or_else(|| anyhow!("truncated key share"))?.to_vec();
                }
            }
            0x002c if d.len() >= 2 => sh.cookie = Some(d[2..].to_vec()),
            _ => {}
        }
        j += 4 + l;
    }
    Ok(sh)
}

fn handshake_msg(t: u8, body: &[u8]) -> Vec<u8> {
    let mut m = vec![t];
    put24(&mut m, body.len());
    m.extend_from_slice(body);
    m
}

/// Runs the Chrome-fingerprinted TLS 1.3 handshake over `sock`.
pub async fn connect(mut sock: BoxIo, host: &str, alpn: &[&str]) -> Result<Connected, ImpError> {
    let sni = if host.parse::<std::net::IpAddr>().is_ok() { None } else { Some(host) };
    let p = HelloParams::new();
    let (kx_h, share_h) = keygen(X25519MLKEM768)?;
    let (kx_x, share_x) = keygen(X25519)?;
    let ch1 = client_hello(&p, sni, alpn, &[(X25519MLKEM768, share_h), (X25519, share_x)], None, true);
    let mut rec = vec![22u8, 3, 1];
    put16(&mut rec, ch1.len() as u16);
    rec.extend_from_slice(&ch1);
    sock.write_all(&rec).await.map_err(|e| anyhow!("TLS: {e}"))?;
    let mut transcript = ch1.clone();
    let mut rd = HsReader { buf: Vec::new() };
    let mut sh_msg = rd.next(&mut sock, None).await?;
    let mut sh = parse_server_hello(&sh_msg)?;
    let mut kx_pair: Vec<(u16, Kx)> = vec![(X25519MLKEM768, kx_h), (X25519, kx_x)];
    if sh.hrr {
        if sh.version != 0x0304 {
            return Err(ImpError::Tls12);
        }
        let s = suite(sh.cipher).ok_or_else(|| anyhow!("server chose unsupported cipher 0x{:04x}", sh.cipher))?;
        // transcript: message_hash(CH1) + HRR
        let mut t = vec![254u8, 0, 0, s.hash.len() as u8];
        t.extend(s.hash.digest(&ch1));
        t.extend_from_slice(&sh_msg);
        let (kx, share) = keygen(sh.group)?;
        let ch2 = client_hello(&p, sni, alpn, &[(sh.group, share)], sh.cookie.as_deref(), false);
        let mut rec = vec![20u8, 3, 3, 0, 1, 1]; // CCS before the second hello (compat mode)
        rec.extend_from_slice(&[22, 3, 3]);
        put16(&mut rec, ch2.len() as u16);
        rec.extend_from_slice(&ch2);
        sock.write_all(&rec).await.map_err(|e| anyhow!("TLS: {e}"))?;
        t.extend_from_slice(&ch2);
        transcript = t;
        kx_pair = vec![(sh.group, kx)];
        sh_msg = rd.next(&mut sock, None).await?;
        sh = parse_server_hello(&sh_msg)?;
        if sh.hrr {
            return Err(anyhow!("server sent a second HelloRetryRequest").into());
        }
    }
    if sh.version != 0x0304 {
        return Err(ImpError::Tls12);
    }
    let s = suite(sh.cipher).ok_or_else(|| anyhow!("server chose unsupported cipher 0x{:04x}", sh.cipher))?;
    let kx = kx_pair.into_iter().find(|(g, _)| *g == sh.group).map(|(_, k)| k).ok_or_else(|| anyhow!("server chose key share group 0x{:04x} we did not send", sh.group))?;
    let shared = kx_finish(kx, &sh.share)?;
    transcript.extend_from_slice(&sh_msg);
    let h = s.hash;
    let early = h.extract(&[], &vec![0u8; h.len()]);
    let derived = h.expand_label(&early, "derived", &h.digest(&[]), h.len());
    let hs_secret = h.extract(&derived, &shared);
    let th = h.digest(&transcript);
    let c_hs = h.expand_label(&hs_secret, "c hs traffic", &th, h.len());
    let s_hs = h.expand_label(&hs_secret, "s hs traffic", &th, h.len());
    let mut s_keys = Keys::new(&s, &s_hs);
    let mut c_keys = Keys::new(&s, &c_hs);
    // server's encrypted flight
    let mut chosen_alpn: Option<String> = None;
    let mut alps: Option<u16> = None;
    let mut cert_request: Option<Vec<u8>> = None;
    loop {
        let m = rd.next(&mut sock, Some(&mut s_keys)).await?;
        match m[0] {
            8 => {
                // EncryptedExtensions
                let b = &m[4..];
                let el = u16::from_be_bytes([*b.first().unwrap_or(&0), *b.get(1).unwrap_or(&0)]) as usize;
                let exts = b.get(2..2 + el).unwrap_or(&[]);
                let mut j = 0;
                while j + 4 <= exts.len() {
                    let t = u16::from_be_bytes([exts[j], exts[j + 1]]);
                    let l = u16::from_be_bytes([exts[j + 2], exts[j + 3]]) as usize;
                    let d = exts.get(j + 4..j + 4 + l).unwrap_or(&[]);
                    if t == 0x0010 && d.len() > 3 {
                        let n = d[2] as usize;
                        chosen_alpn = Some(String::from_utf8_lossy(d.get(3..3 + n).unwrap_or(&[])).into_owned());
                    }
                    if t == ALPS || t == ALPS_OLD {
                        alps = Some(t);
                    }
                    j += 4 + l;
                }
                transcript.extend_from_slice(&m);
            }
            13 => {
                // CertificateRequest: remember its context, answer with an empty Certificate
                let ctx_len = *m.get(4).unwrap_or(&0) as usize;
                cert_request = Some(m.get(5..5 + ctx_len).unwrap_or(&[]).to_vec());
                transcript.extend_from_slice(&m);
            }
            11 | 25 | 15 => transcript.extend_from_slice(&m), // (compressed) Certificate, CertificateVerify — not verified
            20 => {
                let fk = h.expand_label(&s_hs, "finished", &[], h.len());
                let expect = h.hmac(&fk, &[&h.digest(&transcript)]);
                if m[4..] != expect[..] {
                    return Err(anyhow!("server Finished does not verify").into());
                }
                transcript.extend_from_slice(&m);
                break;
            }
            4 => {} // early NewSessionTicket (unusual) — ignore
            t => return Err(anyhow!("unexpected handshake message {t}").into()),
        }
    }
    // application traffic secrets (transcript through the server Finished)
    let derived2 = h.expand_label(&hs_secret, "derived", &h.digest(&[]), h.len());
    let master = h.extract(&derived2, &vec![0u8; h.len()]);
    let th_app = h.digest(&transcript);
    let c_ap = h.expand_label(&master, "c ap traffic", &th_app, h.len());
    let s_ap = h.expand_label(&master, "s ap traffic", &th_app, h.len());
    // client flight: CCS, [EncryptedExtensions with ALPS], [empty Certificate], Finished
    let mut flight = Vec::new();
    if let Some(t) = alps {
        let mut body = Vec::new();
        with16(&mut body, |e| {
            put16(e, t);
            put16(e, 0); // no client application settings
        });
        flight.extend(handshake_msg(8, &body));
    }
    // The server wants a client certificate (mutual TLS / smartcard login): the impersonated
    // stack can't present one, so hand the host over to rustls, which can (token / store / PEM)
    // and which shows the "identify yourself" prompt when no certificate is configured yet.
    if cert_request.is_some() {
        mark_tls12(host);
        return Err(ImpError::Tls12);
    }
    if let Some(ctx) = &cert_request {
        let mut body = vec![ctx.len() as u8];
        body.extend_from_slice(ctx);
        body.extend_from_slice(&[0, 0, 0]);
        flight.extend(handshake_msg(11, &body));
    }
    transcript.extend_from_slice(&flight);
    let cfk = h.expand_label(&c_hs, "finished", &[], h.len());
    let verify = h.hmac(&cfk, &[&h.digest(&transcript)]);
    flight.extend(handshake_msg(20, &verify));
    let mut out = vec![20u8, 3, 3, 0, 1, 1];
    out.extend(c_keys.seal(22, &flight));
    sock.write_all(&out).await.map_err(|e| anyhow!("TLS: {e}"))?;
    sock.flush().await.map_err(|e| anyhow!("TLS: {e}"))?;
    let cipher = sh.cipher;
    let group = sh.group;
    let io = pump(sock, Keys::new(&s, &c_ap), Keys::new(&s, &s_ap), s, s_ap);
    Ok(Connected { io, alpn: chosen_alpn, cipher, group })
}

/// Hands the established session to two tasks that encrypt / decrypt between `sock` and a
/// duplex pipe; the pipe's other end is what the rest of Belchy reads and writes.
fn pump(sock: BoxIo, mut wkeys: Keys, mut rkeys: Keys, s: Suite, mut s_secret: Vec<u8>) -> BoxIo {
    let (app, inner) = tokio::io::duplex(256 * 1024);
    let (mut rd, mut wr) = tokio::io::split(sock);
    let (mut app_r, mut app_w) = tokio::io::split(inner);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 16_384];
        loop {
            let n = match app_r.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let _ = wr.write_all(&wkeys.seal(21, &[1, 0])).await; // close_notify
                    let _ = wr.shutdown().await;
                    break;
                }
                Ok(n) => n,
            };
            if wr.write_all(&wkeys.seal(23, &buf[..n])).await.is_err() {
                break;
            }
        }
    });
    tokio::spawn(async move {
        let mut hs = Vec::new();
        loop {
            let Ok((t, hdr, body)) = read_record(&mut rd).await else { break };
            if t == 20 {
                continue;
            }
            if t != 23 {
                break;
            }
            let Ok((ct, pt)) = rkeys.open(&hdr, body) else { break };
            match ct {
                23 => {
                    if app_w.write_all(&pt).await.is_err() {
                        break;
                    }
                }
                22 => {
                    // post-handshake: NewSessionTicket (ignored), KeyUpdate (new read keys)
                    hs.extend(pt);
                    while hs.len() >= 4 {
                        let l = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | hs[3] as usize;
                        if hs.len() < 4 + l {
                            break;
                        }
                        let m: Vec<u8> = hs.drain(..4 + l).collect();
                        if m[0] == 24 {
                            s_secret = s.hash.expand_label(&s_secret, "traffic upd", &[], s.hash.len());
                            rkeys = Keys::new(&s, &s_secret);
                        }
                    }
                }
                _ => break, // alert (close_notify or error)
            }
        }
        let _ = app_w.shutdown().await;
    });
    Box::new(app)
}

// =========================================================================== tests

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn chrome_hello_fingerprint() {
        let p = HelloParams::new();
        let shares = vec![(X25519MLKEM768, vec![7u8; 1216]), (X25519, vec![9u8; 32])];
        let msg = client_hello(&p, Some("example.com"), &["h2", "http/1.1"], &shares, None, true);
        let h = parse_hello(&msg).unwrap();
        // 15 ciphers + GREASE, 17 extensions + 2 GREASE, Chrome's groups and sigalgs
        assert_eq!(h.ciphers.len(), 16);
        assert!(is_grease(h.ciphers[0]) && is_grease(h.extensions[0]) && is_grease(*h.extensions.last().unwrap()));
        assert_eq!(h.extensions.len(), 19);
        assert_eq!(h.groups[1..], GROUPS);
        assert_eq!(h.alpn, vec!["h2", "http/1.1"]);
        let j4 = ja4(&h);
        // exactly what Chrome 158 sends (checked against tls.peet.ws)
        assert_eq!(j4, "t13d1517h2_8daaf6152771_cb7bf5808d99");
        // the same JA4 for every connection even though the extension order changes
        let msg2 = client_hello(&HelloParams::new(), Some("example.com"), &["h2", "http/1.1"], &shares, None, true);
        assert_eq!(ja4(&parse_hello(&msg2).unwrap()), j4);
        let (s, _) = ja3(&h);
        assert!(s.starts_with("771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,"), "{s}");
        assert!(s.ends_with(",4588-29-23-24,0"), "{s}");
        // IP literals: no SNI → "i"
        let ip = client_hello(&p, None, &["h2", "http/1.1"], &shares, None, true);
        assert!(ja4(&parse_hello(&ip).unwrap()).starts_with("t13i1516h2_"));
    }

    #[test]
    fn hkdf_expand_label_rfc8448() {
        // RFC 8448 "Simple 1-RTT Handshake": early secret and derived secret
        let h = Hash::S256;
        let early = h.extract(&[], &[0u8; 32]);
        assert_eq!(hex(&early), "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a");
        let derived = h.expand_label(&early, "derived", &h.digest(&[]), 32);
        assert_eq!(hex(&derived), "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba");
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// rustls test server (TLS 1.3 only, optionally restricted key exchange groups).
    async fn server(groups_p256_only: bool, alpn: Vec<Vec<u8>>, tls12: bool) -> (u16, tokio::task::JoinHandle<()>) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let der = rustls::pki_types::CertificateDer::from(cert.cert.der().to_vec());
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
        let mut provider = rustls::crypto::ring::default_provider();
        if groups_p256_only {
            provider.kx_groups = vec![rustls::crypto::ring::kx_group::SECP256R1];
        }
        let versions: &[&rustls::SupportedProtocolVersion] = if tls12 { &[&rustls::version::TLS12] } else { &[&rustls::version::TLS13] };
        let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider)).with_protocol_versions(versions).unwrap().with_no_client_auth().with_single_cert(vec![der], key).unwrap();
        cfg.alpn_protocols = alpn;
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let Ok(mut tls) = acceptor.accept(tcp).await else { return };
            let mut buf = vec![0u8; 4096];
            let n = tls.read(&mut buf).await.unwrap_or(0);
            let proto = tls.get_ref().1.alpn_protocol().map(|p| String::from_utf8_lossy(p).into_owned()).unwrap_or_default();
            let body = format!("echo:{}|alpn:{proto}|{}", String::from_utf8_lossy(&buf[..n]).lines().next().unwrap_or(""), "x".repeat(40_000));
            let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
            let _ = tls.write_all(resp.as_bytes()).await;
            let _ = tls.shutdown().await;
        });
        (port, task)
    }

    async fn roundtrip(port: u16, alpn: &[&str]) -> Result<(Connected, String), String> {
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut c = match connect(Box::new(tcp), "localhost", alpn).await {
            Ok(c) => c,
            Err(ImpError::Tls12) => return Err("tls12".into()),
            Err(ImpError::Other(e)) => return Err(format!("{e:#}")),
        };
        c.io.write_all(b"GET /hello HTTP/1.1\r\nHost: localhost\r\n\r\n").await.unwrap();
        let mut out = Vec::new();
        c.io.read_to_end(&mut out).await.unwrap();
        Ok((c, String::from_utf8_lossy(&out).into_owned()))
    }

    #[tokio::test]
    async fn handshake_against_rustls() {
        // X25519 (the server ignores the ML-KEM share it doesn't support), ALPN, 40 KB response
        let (port, t) = server(false, vec![b"http/1.1".to_vec()], false).await;
        let (c, body) = roundtrip(port, &["h2", "http/1.1"]).await.unwrap();
        t.await.unwrap();
        assert_eq!(c.group, X25519);
        assert_eq!(c.alpn.as_deref(), Some("http/1.1"));
        assert!(body.contains("echo:GET /hello HTTP/1.1|alpn:http/1.1|") && body.len() > 40_000, "{}", &body[..body.len().min(200)]);
        // HelloRetryRequest: server only does P-256 → second hello with a P-256 share
        let (port, t) = server(true, vec![], false).await;
        let (c, body) = roundtrip(port, &["http/1.1"]).await.unwrap();
        t.await.unwrap();
        assert_eq!(c.group, P256);
        assert!(body.contains("echo:GET /hello"));
        // TLS 1.2-only server → Tls12 (the caller falls back to rustls)
        let (port, _t) = server(false, vec![], true).await;
        assert_eq!(roundtrip(port, &["http/1.1"]).await.err().as_deref(), Some("tls12"));
    }

    /// Live check against public servers (run with `cargo test -- --ignored live_`).
    #[tokio::test]
    #[ignore]
    async fn live_fingerprint() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        configure(true, true, true);
        for url in ["https://tls.peet.ws/api/all", "https://www.cloudflare.com/cdn-cgi/trace", "https://www.google.com/robots.txt", "https://http2.akamai.com/", "https://github.com/robots.txt"] {
            let (t, path) = crate::http::parse_absolute(url).unwrap();
            for round in 0..2 {
                let req = format!("GET {path} HTTP/1.1\r\nHost: {}\r\nAccept: */*\r\nAccept-Encoding: identity\r\n\r\n", t.host);
                match crate::client::send(&t, req.as_bytes(), std::time::Duration::from_secs(20)).await {
                    Ok(ex) => {
                        let body = String::from_utf8_lossy(&ex.response);
                        println!("== {url} (round {round}) h2={} status={} {}ms\n{}", ex.http1_for_client.is_some(), ex.status, ex.duration.as_millis(), &body[..body.len().min(if url.contains("peet") { 40000 } else { 300 })]);
                    }
                    Err(e) => println!("== {url} ERROR {e:#}"),
                }
            }
        }
        println!("status: {}", serde_json::to_string_pretty(&status()).unwrap());
    }
}
