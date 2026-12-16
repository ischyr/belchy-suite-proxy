//! TLS configuration scan for the Security headers page (testssl / SSL Labs style).
//!
//! rustls can only speak TLS 1.2 / 1.3 with strong suites, so protocol and cipher support is probed
//! the way testssl does it: hand-built ClientHellos that offer one protocol (or one group of cipher
//! suites) at a time; the ServerHello — or the alert — says what the server accepts. Nothing past
//! the ServerHello is negotiated, so no key exchange happens. The certificate comes from a real
//! rustls handshake (verified separately against the public roots), or from the plaintext
//! Certificate message of a TLS ≤ 1.2 probe when the server only speaks old protocols.
//!
//! Connections go through `upstream::dial`, so system / upstream proxies are honoured.

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TIMEOUT: Duration = Duration::from_secs(6);

// ---------------------------------------------------------------------------------- suites

/// (code, OpenSSL name, category)
const SUITES: &[(u16, &str, &str)] = &[
    (0x1301, "TLS_AES_128_GCM_SHA256", "tls13"),
    (0x1302, "TLS_AES_256_GCM_SHA384", "tls13"),
    (0x1303, "TLS_CHACHA20_POLY1305_SHA256", "tls13"),
    (0xc02b, "ECDHE-ECDSA-AES128-GCM-SHA256", "aead"),
    (0xc02c, "ECDHE-ECDSA-AES256-GCM-SHA384", "aead"),
    (0xc02f, "ECDHE-RSA-AES128-GCM-SHA256", "aead"),
    (0xc030, "ECDHE-RSA-AES256-GCM-SHA384", "aead"),
    (0xcca8, "ECDHE-RSA-CHACHA20-POLY1305", "aead"),
    (0xcca9, "ECDHE-ECDSA-CHACHA20-POLY1305", "aead"),
    (0x009e, "DHE-RSA-AES128-GCM-SHA256", "aead"),
    (0x009f, "DHE-RSA-AES256-GCM-SHA384", "aead"),
    (0xccaa, "DHE-RSA-CHACHA20-POLY1305", "aead"),
    (0xc009, "ECDHE-ECDSA-AES128-SHA", "cbc"),
    (0xc00a, "ECDHE-ECDSA-AES256-SHA", "cbc"),
    (0xc013, "ECDHE-RSA-AES128-SHA", "cbc"),
    (0xc014, "ECDHE-RSA-AES256-SHA", "cbc"),
    (0xc023, "ECDHE-ECDSA-AES128-SHA256", "cbc"),
    (0xc024, "ECDHE-ECDSA-AES256-SHA384", "cbc"),
    (0xc027, "ECDHE-RSA-AES128-SHA256", "cbc"),
    (0xc028, "ECDHE-RSA-AES256-SHA384", "cbc"),
    (0x0033, "DHE-RSA-AES128-SHA", "cbc"),
    (0x0039, "DHE-RSA-AES256-SHA", "cbc"),
    (0x0067, "DHE-RSA-AES128-SHA256", "cbc"),
    (0x006b, "DHE-RSA-AES256-SHA256", "cbc"),
    (0x009c, "AES128-GCM-SHA256", "rsa"),
    (0x009d, "AES256-GCM-SHA384", "rsa"),
    (0x002f, "AES128-SHA", "rsa"),
    (0x0035, "AES256-SHA", "rsa"),
    (0x003c, "AES128-SHA256", "rsa"),
    (0x003d, "AES256-SHA256", "rsa"),
    (0x0041, "CAMELLIA128-SHA", "rsa"),
    (0x0084, "CAMELLIA256-SHA", "rsa"),
    (0x000a, "DES-CBC3-SHA", "3des"),
    (0x0016, "EDH-RSA-DES-CBC3-SHA", "3des"),
    (0xc012, "ECDHE-RSA-DES-CBC3-SHA", "3des"),
    (0xc008, "ECDHE-ECDSA-DES-CBC3-SHA", "3des"),
    (0x0005, "RC4-SHA", "rc4"),
    (0x0004, "RC4-MD5", "rc4"),
    (0xc011, "ECDHE-RSA-RC4-SHA", "rc4"),
    (0xc007, "ECDHE-ECDSA-RC4-SHA", "rc4"),
    (0x0009, "DES-CBC-SHA", "des"),
    (0x0015, "EDH-RSA-DES-CBC-SHA", "des"),
    (0x0003, "EXP-RC4-MD5", "export"),
    (0x0006, "EXP-RC2-CBC-MD5", "export"),
    (0x0008, "EXP-DES-CBC-SHA", "export"),
    (0x0014, "EXP-EDH-RSA-DES-CBC-SHA", "export"),
    (0x0062, "EXP1024-DES-CBC-SHA", "export"),
    (0x0064, "EXP1024-RC4-SHA", "export"),
    (0x0001, "NULL-MD5", "null"),
    (0x0002, "NULL-SHA", "null"),
    (0x003b, "NULL-SHA256", "null"),
    (0xc006, "ECDHE-ECDSA-NULL-SHA", "null"),
    (0xc010, "ECDHE-RSA-NULL-SHA", "null"),
    (0x0018, "ADH-RC4-MD5", "anon"),
    (0x001b, "ADH-DES-CBC3-SHA", "anon"),
    (0x0034, "ADH-AES128-SHA", "anon"),
    (0x003a, "ADH-AES256-SHA", "anon"),
    (0x00a6, "ADH-AES128-GCM-SHA256", "anon"),
    (0xc018, "AECDH-AES128-SHA", "anon"),
    (0xc019, "AECDH-AES256-SHA", "anon"),
];

/// Cipher groups probed on every TLS ≤ 1.2 version the server speaks, worst first.
pub const GROUPS: &[(&str, &str)] = &[
    ("null", "NULL (no encryption)"),
    ("anon", "Anonymous (no authentication)"),
    ("export", "EXPORT (40/56-bit)"),
    ("des", "DES (56-bit)"),
    ("rc4", "RC4"),
    ("3des", "3DES (SWEET32)"),
    ("rsa", "Static RSA (no forward secrecy)"),
    ("cbc", "CBC with forward secrecy"),
    ("aead", "AEAD with forward secrecy"),
];

fn suite_name(code: u16) -> String {
    SUITES.iter().find(|s| s.0 == code).map(|s| s.1.to_string()).unwrap_or_else(|| format!("0x{code:04x}"))
}

fn codes(cat: impl Fn(&str) -> bool) -> Vec<u16> {
    SUITES.iter().filter(|s| cat(s.2)).map(|s| s.0).collect()
}

// ---------------------------------------------------------------------------------- ClientHello

pub const SSL3: u16 = 0x0300;
pub const TLS10: u16 = 0x0301;
pub const TLS11: u16 = 0x0302;
pub const TLS12: u16 = 0x0303;
pub const TLS13: u16 = 0x0304;

fn proto_name(v: u16) -> &'static str {
    match v {
        SSL3 => "SSLv3",
        TLS10 => "TLS 1.0",
        TLS11 => "TLS 1.1",
        TLS12 => "TLS 1.2",
        TLS13 => "TLS 1.3",
        _ => "?",
    }
}

fn ext(id: u16, data: &[u8]) -> Vec<u8> {
    let mut v = id.to_be_bytes().to_vec();
    v.extend_from_slice(&(data.len() as u16).to_be_bytes());
    v.extend_from_slice(data);
    v
}

fn vec16(items: &[u8]) -> Vec<u8> {
    let mut v = (items.len() as u16).to_be_bytes().to_vec();
    v.extend_from_slice(items);
    v
}

fn random(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut b);
    b
}

/// A ClientHello offering `version` (TLS13 = 1.3 via supported_versions) and `suites`.
pub fn client_hello(sni: &str, version: u16, suites: &[u16]) -> Vec<u8> {
    let tls13 = version == TLS13;
    let legacy = if tls13 { TLS12 } else { version };
    let mut body = legacy.to_be_bytes().to_vec();
    body.extend_from_slice(&random(32));
    if tls13 {
        body.push(32);
        body.extend_from_slice(&random(32)); // middlebox-compat session id
    } else {
        body.push(0);
    }
    let mut cs: Vec<u8> = suites.iter().flat_map(|c| c.to_be_bytes()).collect();
    if !tls13 && version >= TLS10 {
        cs.extend_from_slice(&[0x00, 0xff]); // TLS_EMPTY_RENEGOTIATION_INFO_SCSV
    }
    body.extend_from_slice(&vec16(&cs));
    body.extend_from_slice(&[1, 0]); // compression: null
    if version > SSL3 {
        let mut exts = Vec::new();
        if !sni.is_empty() && sni.parse::<std::net::IpAddr>().is_err() {
            let mut name = vec![0u8];
            name.extend_from_slice(&vec16(sni.as_bytes()));
            exts.extend(ext(0x0000, &vec16(&name)));
        }
        // supported_groups: x25519, P-256, P-384, P-521, ffdhe2048
        exts.extend(ext(0x000a, &vec16(&[0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19, 0x01, 0x00])));
        exts.extend(ext(0x000b, &[1, 0])); // ec_point_formats: uncompressed
        let sigs: [u16; 11] = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0201, 0x0203];
        let sb: Vec<u8> = sigs.iter().flat_map(|s| s.to_be_bytes()).collect();
        exts.extend(ext(0x000d, &vec16(&sb)));
        exts.extend(ext(0x0010, &vec16(&[2, b'h', b'2', 8, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1']))); // ALPN
        if tls13 {
            exts.extend(ext(0x002b, &[2, 0x03, 0x04])); // supported_versions: 1.3
            exts.extend(ext(0x002d, &[1, 1])); // psk_key_exchange_modes: psk_dhe_ke
            let mut ks = vec![0x00, 0x1d, 0x00, 0x20];
            ks.extend_from_slice(&random(32)); // any 32 bytes is a valid-looking x25519 share
            exts.extend(ext(0x0033, &vec16(&ks)));
        } else {
            exts.extend(ext(0xff01, &[0])); // renegotiation_info (empty)
        }
        body.extend_from_slice(&vec16(&exts));
    }
    let mut hs = vec![1u8];
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(&body);
    let mut rec = vec![0x16];
    rec.extend_from_slice(&(if version == SSL3 { SSL3 } else { TLS10 }).to_be_bytes());
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

// ---------------------------------------------------------------------------------- ServerHello

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Hello {
    /// negotiated version (supported_versions for 1.3)
    pub version: u16,
    pub cipher: u16,
    pub secure_reneg: bool,
    pub alpn: Option<String>,
    /// leaf + chain from a plaintext Certificate message (TLS ≤ 1.2)
    pub certs: Vec<Vec<u8>>,
}

#[derive(Debug, PartialEq)]
pub enum Answer {
    Hello(Hello),
    Alert(u8),
    Closed,
    Garbage,
}

/// Parses the server's first flight (records already read into `buf`).
pub fn parse_answer(buf: &[u8]) -> Option<Answer> {
    // reassemble the handshake stream from records; stop at an alert
    let mut hs = Vec::new();
    let mut i = 0;
    while i + 5 <= buf.len() {
        let typ = buf[i];
        let len = u16::from_be_bytes([buf[i + 3], buf[i + 4]]) as usize;
        if i + 5 + len > buf.len() {
            break;
        }
        let data = &buf[i + 5..i + 5 + len];
        match typ {
            0x15 => return Some(Answer::Alert(*data.get(1).unwrap_or(&0))),
            0x16 => hs.extend_from_slice(data),
            0x14 | 0x17 => {} // change cipher spec / app data (TLS 1.3 compat): ignore
            _ => return Some(Answer::Garbage),
        }
        i += 5 + len;
    }
    if !buf.is_empty() && buf[0] != 0x15 && buf[0] != 0x16 {
        return Some(Answer::Garbage);
    }
    // walk handshake messages
    let mut j = 0;
    let mut hello: Option<Hello> = None;
    while j + 4 <= hs.len() {
        let t = hs[j];
        let l = ((hs[j + 1] as usize) << 16) | ((hs[j + 2] as usize) << 8) | hs[j + 3] as usize;
        if j + 4 + l > hs.len() {
            break;
        }
        let m = &hs[j + 4..j + 4 + l];
        match t {
            2 => hello = parse_server_hello(m),
            11 => {
                if let Some(h) = hello.as_mut() {
                    h.certs = parse_certificates(m);
                }
            }
            14 => break, // ServerHelloDone
            _ => {}
        }
        j += 4 + l;
    }
    hello.map(Answer::Hello)
}

fn parse_server_hello(m: &[u8]) -> Option<Hello> {
    let mut h = Hello { version: u16::from_be_bytes([*m.first()?, *m.get(1)?]), ..Default::default() };
    let mut p = 2 + 32;
    let sid = *m.get(p)? as usize;
    p += 1 + sid;
    h.cipher = u16::from_be_bytes([*m.get(p)?, *m.get(p + 1)?]);
    p += 3; // cipher + compression
    if p + 2 <= m.len() {
        let total = u16::from_be_bytes([m[p], m[p + 1]]) as usize;
        p += 2;
        let end = (p + total).min(m.len());
        while p + 4 <= end {
            let id = u16::from_be_bytes([m[p], m[p + 1]]);
            let l = u16::from_be_bytes([m[p + 2], m[p + 3]]) as usize;
            let d = &m[p + 4..(p + 4 + l).min(end)];
            match id {
                0x002b if d.len() >= 2 => h.version = u16::from_be_bytes([d[0], d[1]]),
                0xff01 => h.secure_reneg = true,
                0x0010 if d.len() > 3 => h.alpn = Some(String::from_utf8_lossy(&d[3..]).into_owned()),
                _ => {}
            }
            p += 4 + l;
        }
    }
    Some(h)
}

fn parse_certificates(m: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    if m.len() < 3 {
        return out;
    }
    let mut p = 3;
    while p + 3 <= m.len() {
        let l = ((m[p] as usize) << 16) | ((m[p + 1] as usize) << 8) | m[p + 2] as usize;
        p += 3;
        if p + l > m.len() {
            break;
        }
        out.push(m[p..p + l].to_vec());
        p += l;
    }
    out
}

/// Sends one ClientHello and reads the answer (up to ServerHelloDone, an alert, or the timeout).
async fn probe(host: &str, port: u16, sni: &str, version: u16, suites: &[u16]) -> Result<Answer, String> {
    let mut io = crate::upstream::dial(host, port, TIMEOUT).await.map_err(|e| format!("{e:#}"))?;
    io.write_all(&client_hello(sni, version, suites)).await.map_err(|e| e.to_string())?;
    let mut buf = Vec::with_capacity(8192);
    let mut chunk = vec![0u8; 16 * 1024];
    let deadline = Instant::now() + TIMEOUT;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match tokio::time::timeout(left, io.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&chunk[..n]);
                if done_reading(&buf) || buf.len() > 256 * 1024 {
                    break;
                }
            }
            Ok(Err(_)) => break,
            Err(_) => break,
        }
    }
    if buf.is_empty() {
        return Ok(Answer::Closed);
    }
    Ok(parse_answer(&buf).unwrap_or(Answer::Garbage))
}

/// Enough of the first flight: an alert, ServerHelloDone, or a TLS 1.3 ServerHello.
fn done_reading(buf: &[u8]) -> bool {
    if buf.first() == Some(&0x15) && buf.len() >= 7 {
        return true;
    }
    match parse_answer(buf) {
        Some(Answer::Alert(_)) | Some(Answer::Garbage) => true,
        Some(Answer::Hello(h)) => h.version == TLS13 || {
            // TLS ≤ 1.2: until ServerHelloDone (14) shows up in the stream
            let mut hs = Vec::new();
            let mut i = 0;
            while i + 5 <= buf.len() {
                let len = u16::from_be_bytes([buf[i + 3], buf[i + 4]]) as usize;
                if i + 5 + len > buf.len() {
                    break;
                }
                if buf[i] == 0x16 {
                    hs.extend_from_slice(&buf[i + 5..i + 5 + len]);
                }
                i += 5 + len;
            }
            let mut j = 0;
            let mut seen = false;
            while j + 4 <= hs.len() {
                let l = ((hs[j + 1] as usize) << 16) | ((hs[j + 2] as usize) << 8) | hs[j + 3] as usize;
                if hs[j] == 14 {
                    seen = true;
                }
                j += 4 + l;
            }
            seen
        },
        _ => false,
    }
}

// ---------------------------------------------------------------------------------- certificate

#[derive(Serialize, Default, Clone)]
pub struct CertDetail {
    pub subject: String,
    pub sans: Vec<String>,
    pub issuer: String,
    pub not_after: String,
    pub days_left: i64,
    pub expired: bool,
    pub self_signed: bool,
    /// "RSA 2048" / "EC P-256" / "Ed25519"
    pub key: String,
    pub key_bits: u32,
    /// "SHA256-RSA" …
    pub sig_alg: String,
    pub trusted: bool,
    pub trust_error: String,
    pub name_match: bool,
    pub chain_len: usize,
}

fn der(b: &[u8], i: usize) -> Option<(u8, usize, usize)> {
    let tag = *b.get(i)?;
    let l0 = *b.get(i + 1)? as usize;
    let (len, hdr) = if l0 < 0x80 {
        (l0, 2)
    } else {
        let n = l0 & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let mut l = 0usize;
        for k in 0..n {
            l = (l << 8) | *b.get(i + 2 + k)? as usize;
        }
        (l, 2 + n)
    };
    let s = i + hdr;
    (s + len <= b.len()).then_some((tag, s, s + len))
}

fn kids(b: &[u8], s: usize, e: usize) -> Vec<(u8, usize, usize)> {
    let mut out = Vec::new();
    let mut i = s;
    while i < e {
        let Some(x) = der(b, i) else { break };
        out.push(x);
        i = x.2;
    }
    out
}

const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_P521: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];

fn sig_name(oid: &[u8]) -> String {
    let rsa = |n: u8| [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, n];
    let ec = |n: u8| [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, n];
    match oid {
        o if o == rsa(4) => "MD5-RSA",
        o if o == rsa(5) => "SHA1-RSA",
        o if o == rsa(11) => "SHA256-RSA",
        o if o == rsa(12) => "SHA384-RSA",
        o if o == rsa(13) => "SHA512-RSA",
        o if o == rsa(10) => "RSA-PSS",
        o if o == ec(2) => "SHA256-ECDSA",
        o if o == ec(3) => "SHA384-ECDSA",
        o if o == ec(4) => "SHA512-ECDSA",
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01] => "SHA1-ECDSA",
        o if o == OID_ED25519 => "Ed25519",
        _ => "other",
    }
    .to_string()
}

/// Key type / size and signature algorithm of a DER certificate.
pub fn key_and_sig(b: &[u8]) -> (String, u32, String) {
    let parse = || -> Option<(String, u32, String)> {
        let (_, cs, ce) = der(b, 0)?;
        let top = kids(b, cs, ce);
        let (_, ts, te) = *top.first()?;
        let sig = top.get(1).and_then(|(_, s, e)| kids(b, *s, *e).first().copied()).map(|(_, s, e)| sig_name(&b[s..e])).unwrap_or_default();
        let tbs = kids(b, ts, te);
        let off = usize::from(tbs.first()?.0 == 0xa0);
        let spki = tbs.get(off + 5)?;
        let parts = kids(b, spki.1, spki.2);
        let alg = kids(b, parts.first()?.1, parts.first()?.2);
        let oid = &b[alg.first()?.1..alg.first()?.2];
        if oid == OID_RSA {
            // BIT STRING → SEQUENCE { INTEGER n, INTEGER e }
            let bits = parts.get(1)?;
            let (_, ss, se) = der(b, bits.1 + 1)?;
            let n = kids(b, ss, se).first().copied()?;
            let mut nb = &b[n.1..n.2];
            while nb.first() == Some(&0) {
                nb = &nb[1..];
            }
            let size = (nb.len() as u32) * 8 - nb.first().map(|x| x.leading_zeros()).unwrap_or(0);
            return Some((format!("RSA {size}"), size, sig));
        }
        if oid == OID_EC {
            let curve = alg.get(1).map(|(_, s, e)| &b[*s..*e]).unwrap_or(&[]);
            let (name, bits) = match curve {
                c if c == OID_P256 => ("P-256", 256),
                c if c == OID_P384 => ("P-384", 384),
                c if c == OID_P521 => ("P-521", 521),
                _ => ("curve", 0),
            };
            return Some((format!("EC {name}"), bits, sig));
        }
        if oid == OID_ED25519 {
            return Some(("Ed25519".into(), 256, sig));
        }
        Some(("other".into(), 0, sig))
    };
    parse().unwrap_or_else(|| ("?".into(), 0, String::new()))
}

/// Host matches one of the certificate's names (one-label wildcards).
pub fn name_matches(host: &str, names: &[String]) -> bool {
    let h = host.to_ascii_lowercase();
    names.iter().any(|n| {
        let n = n.to_ascii_lowercase();
        if let Some(rest) = n.strip_prefix("*.") {
            h.split_once('.').map(|(first, tail)| !first.is_empty() && tail == rest).unwrap_or(false)
        } else {
            n == h
        }
    })
}

fn describe(host: &str, chain: &[Vec<u8>]) -> Option<CertDetail> {
    let leaf = chain.first()?;
    let info = crate::estate::cert_info(leaf)?;
    let (key, key_bits, sig_alg) = key_and_sig(leaf);
    let mut names = info.sans.clone();
    if names.is_empty() && !info.cn.is_empty() {
        names.push(info.cn.clone());
    }
    let mut d = CertDetail {
        subject: info.cn.clone(),
        sans: info.sans.clone(),
        issuer: info.issuer.clone(),
        not_after: info.not_after.clone(),
        expired: info.expired,
        self_signed: info.self_signed,
        key,
        key_bits,
        sig_alg,
        name_match: name_matches(host, &names),
        chain_len: chain.len(),
        ..Default::default()
    };
    d.days_left = days_until(&info.not_after);
    // trust against the public (Mozilla) roots, like a browser without corporate CAs
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    if let Ok(v) = rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider).build() {
        let end = CertificateDer::from(leaf.clone());
        let inter: Vec<CertificateDer> = chain[1..].iter().map(|c| CertificateDer::from(c.clone())).collect();
        let name = ServerName::try_from(host.to_string()).unwrap_or_else(|_| ServerName::try_from("invalid.invalid".to_string()).unwrap());
        match rustls::client::danger::ServerCertVerifier::verify_server_cert(v.as_ref(), &end, &inter, &name, &[], UnixTime::now()) {
            Ok(_) => d.trusted = true,
            Err(e) => {
                // newer rustls adds *Context variants (ExpiredContext, NotValidForNameContext…): match by name
                let kind = match &e {
                    rustls::Error::InvalidCertificate(c) => format!("{c:?}"),
                    other => other.to_string(),
                };
                let name_only = kind.starts_with("NotValidForName");
                d.trust_error = if kind.starts_with("UnknownIssuer") {
                    "issuer not in the public root store (self-signed, private CA, or missing intermediate)".into()
                } else if kind.starts_with("Expired") {
                    "expired".into()
                } else if kind.starts_with("NotValidYet") {
                    "not valid yet".into()
                } else if name_only {
                    "not valid for this host name".into()
                } else if kind.starts_with("Revoked") {
                    "revoked".into()
                } else if kind.starts_with("BadSignature") || kind.starts_with("UnsupportedSignatureAlgorithm") {
                    "signature not accepted (weak or unsupported algorithm)".into()
                } else {
                    // Other(OtherError(UnsupportedCertVersion)) → the innermost name
                    let inner = kind.replace("OtherError", "").replace("Other", "").replace(['(', ')', '"'], " ");
                    let inner = inner.split_whitespace().next().unwrap_or("invalid").to_string();
                    match inner.as_str() {
                        "UnsupportedCertVersion" => "X.509 v1 certificate (no extensions): browsers reject it".into(),
                        "UnsupportedSignatureAlgorithm" | "UnsupportedSignatureAlgorithmForPublicKey" => "signature algorithm not accepted".into(),
                        "CaUsedAsEndEntity" => "a CA certificate used as the server certificate".into(),
                        "UnknownIssuer" => "issuer not in the public root store (self-signed, private CA, or missing intermediate)".into(),
                        _ => inner,
                    }
                };
                // a wrong name is reported on its own (name_match); trust is about the chain
                d.trusted = name_only;
            }
        }
    }
    Some(d)
}

/// Days from now until "2027-03-01 …" (negative when past).
fn days_until(not_after: &str) -> i64 {
    let p: Vec<i64> = not_after.split(|c: char| !c.is_ascii_digit()).filter(|s| !s.is_empty()).take(3).filter_map(|s| s.parse().ok()).collect();
    if p.len() < 3 {
        return 0;
    }
    let (y, m, d) = (p[0], p[1], p[2]);
    // days since epoch (civil from Howard Hinnant)
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = if y2 >= 0 { y2 } else { y2 - 399 } / 400;
    let yoe = y2 - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days - (crate::engine::now_ms() / 86_400_000) as i64
}

/// The chain (and what rustls negotiated) from a real handshake; None if TLS 1.2+ fails.
async fn handshake(host: &str, port: u16, sni: &str) -> Option<(Vec<Vec<u8>>, String, String, Option<String>)> {
    use rustls::pki_types::ServerName;
    let io = crate::upstream::dial(host, port, TIMEOUT).await.ok()?;
    let name = ServerName::try_from(sni.to_string()).ok()?;
    let s = tokio::time::timeout(TIMEOUT, crate::client::inspect_connector().connect(name, io)).await.ok()?.ok()?;
    let conn = s.get_ref().1;
    let chain: Vec<Vec<u8>> = conn.peer_certificates()?.iter().map(|c| c.as_ref().to_vec()).collect();
    let version = match conn.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_3) => "TLS 1.3",
        Some(rustls::ProtocolVersion::TLSv1_2) => "TLS 1.2",
        _ => "?",
    }
    .to_string();
    let suite = conn.negotiated_cipher_suite().map(|s| format!("{:?}", s.suite())).unwrap_or_default();
    let alpn = conn.alpn_protocol().map(|a| String::from_utf8_lossy(a).into_owned());
    Some((chain, version, suite, alpn))
}

// ---------------------------------------------------------------------------------- the scan

#[derive(Serialize, Default, Clone)]
pub struct Proto {
    pub name: String,
    /// None: inconclusive (no answer / garbage)
    pub supported: Option<bool>,
    pub cipher: Option<String>,
    pub note: String,
}

#[derive(Serialize, Default, Clone)]
pub struct Group {
    pub id: String,
    pub name: String,
    /// protocols on which the server accepted a suite of this group
    pub on: Vec<String>,
    pub example: Option<String>,
}

#[derive(Serialize, Default)]
pub struct TlsScan {
    pub host: String,
    pub port: u16,
    pub protocols: Vec<Proto>,
    pub groups: Vec<Group>,
    pub tls13_suites: Vec<String>,
    /// cipher the server picks when everything is offered, per protocol
    pub preferred: Vec<(String, String)>,
    pub secure_reneg: Option<bool>,
    pub alpn: Option<String>,
    pub cert: Option<CertDetail>,
    pub error: Option<String>,
    pub ms: u64,
}

/// A probe, tried once more when the server did not answer at all (network hiccup, a server that
/// drops some connections under load) — a missing answer must not read as "rejected".
async fn probe_twice(host: &str, port: u16, sni: &str, version: u16, suites: &[u16]) -> Result<Answer, String> {
    let first = probe(host, port, sni, version, suites).await;
    if matches!(first, Err(_) | Ok(Answer::Closed) | Ok(Answer::Garbage)) {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let second = probe(host, port, sni, version, suites).await;
        if !matches!(second, Err(_)) {
            return second;
        }
    }
    first
}

fn accepted(a: &Result<Answer, String>, version: u16) -> Option<Hello> {
    match a {
        Ok(Answer::Hello(h)) if h.version == version => Some(h.clone()),
        _ => None,
    }
}

/// Scans `host:port`. `sni` defaults to the host.
pub async fn scan(host: &str, port: u16) -> TlsScan {
    let t0 = Instant::now();
    let sni = host.trim_start_matches('[').trim_end_matches(']').to_string();
    let mut out = TlsScan { host: host.to_string(), port, ..Default::default() };
    let legacy: Vec<u16> = codes(|c| c != "tls13");
    let tls13: Vec<u16> = codes(|c| c == "tls13");

    // 1. protocols (in parallel)
    let versions = [SSL3, TLS10, TLS11, TLS12, TLS13];
    let mut set = tokio::task::JoinSet::new();
    for v in versions {
        let (h, s) = (host.to_string(), sni.clone());
        let suites = if v == TLS13 { tls13.clone() } else { legacy.clone() };
        set.spawn(async move { (v, probe_twice(&h, port, &s, v, &suites).await) });
    }
    let mut answers = Vec::new();
    while let Some(Ok(x)) = set.join_next().await {
        answers.push(x);
    }
    answers.sort_by_key(|(v, _)| *v);
    let mut speaks = Vec::new();
    let mut any_answer = false;
    let mut raw_chain: Vec<Vec<u8>> = Vec::new();
    for (v, a) in &answers {
        let hello = accepted(a, *v);
        let mut p = Proto { name: proto_name(*v).into(), ..Default::default() };
        match (&hello, a) {
            (Some(h), _) => {
                p.supported = Some(true);
                p.cipher = Some(suite_name(h.cipher));
                speaks.push(*v);
                any_answer = true;
                if *v <= TLS12 {
                    out.secure_reneg = Some(out.secure_reneg.unwrap_or(false) || h.secure_reneg);
                    if out.alpn.is_none() {
                        out.alpn = h.alpn.clone();
                    }
                    if raw_chain.is_empty() && !h.certs.is_empty() {
                        raw_chain = h.certs.clone();
                    }
                }
                out.preferred.push((p.name.clone(), suite_name(h.cipher)));
            }
            (None, Ok(Answer::Hello(h))) => {
                p.supported = Some(false);
                p.note = format!("answered with {}", proto_name(h.version));
                any_answer = true;
            }
            (None, Ok(Answer::Alert(code))) => {
                p.supported = Some(false);
                p.note = format!("alert {code}");
                any_answer = true;
            }
            (None, Ok(Answer::Closed)) => {
                p.supported = Some(false);
                p.note = "connection closed".into();
            }
            (None, Ok(Answer::Garbage)) => p.note = "not a TLS answer".into(),
            (None, Err(e)) => p.note = e.clone(),
        }
        out.protocols.push(p);
    }
    if !any_answer && out.protocols.iter().all(|p| p.supported != Some(true)) {
        out.error = Some(out.protocols.iter().map(|p| p.note.clone()).find(|n| !n.is_empty()).unwrap_or_else(|| "no TLS answer".into()));
        out.ms = t0.elapsed().as_millis() as u64;
        return out;
    }

    // 2. cipher groups on every legacy protocol the server speaks (4 at a time)
    let legacy_versions: Vec<u16> = speaks.iter().copied().filter(|v| *v <= TLS12).collect();
    let mut jobs = Vec::new();
    for (gid, _) in GROUPS {
        for v in &legacy_versions {
            jobs.push((gid.to_string(), *v));
        }
    }
    let mut results: Vec<(String, u16, Option<Hello>)> = Vec::new();
    for chunk in jobs.chunks(3) {
        let mut set = tokio::task::JoinSet::new();
        for (gid, v) in chunk.iter().cloned() {
            let (h, s) = (host.to_string(), sni.clone());
            let suites = codes(|c| c == gid);
            set.spawn(async move {
                let a = probe_twice(&h, port, &s, v, &suites).await;
                (gid, v, accepted(&a, v))
            });
        }
        while let Some(Ok(x)) = set.join_next().await {
            results.push(x);
        }
    }
    for (gid, gname) in GROUPS {
        let mut g = Group { id: gid.to_string(), name: gname.to_string(), ..Default::default() };
        for v in &legacy_versions {
            if let Some((_, _, Some(h))) = results.iter().find(|(id, rv, _)| id == gid && rv == v) {
                g.on.push(proto_name(*v).into());
                g.example.get_or_insert_with(|| suite_name(h.cipher));
            }
        }
        out.groups.push(g);
    }

    // 3. TLS 1.3 suites one by one
    if speaks.contains(&TLS13) {
        for c in &tls13 {
            if accepted(&probe_twice(host, port, &sni, TLS13, &[*c]).await, TLS13).is_some() {
                out.tls13_suites.push(suite_name(*c));
            }
        }
    }

    // 4. certificate (real handshake; plaintext chain of an old-protocol probe as a fallback)
    let chain = match handshake(host, port, &sni).await {
        Some((chain, _v, _s, alpn)) => {
            if alpn.is_some() {
                out.alpn = alpn;
            }
            chain
        }
        None => raw_chain,
    };
    out.cert = describe(&sni, &chain);
    out.ms = t0.elapsed().as_millis() as u64;
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_hello_shape() {
        let ch = client_hello("example.com", TLS12, &[0xc02f, 0x009c]);
        assert_eq!(&ch[..3], &[0x16, 0x03, 0x01]);
        assert_eq!(u16::from_be_bytes([ch[3], ch[4]]) as usize, ch.len() - 5);
        assert_eq!(ch[5], 1);
        assert_eq!(&ch[9..11], &[0x03, 0x03]);
        // SNI present
        assert!(ch.windows(11).any(|w| w == b"example.com"));
        // 1.3: supported_versions + key_share
        let c13 = client_hello("example.com", TLS13, &[0x1301]);
        assert!(c13.windows(5).any(|w| w == [0x00, 0x2b, 0x00, 0x03, 0x02]));
        assert!(c13.windows(2).any(|w| w == [0x00, 0x33]));
        // SSLv3: no extensions, record version 3.0
        let s3 = client_hello("example.com", SSL3, &[0x000a]);
        assert_eq!(&s3[1..3], &[0x03, 0x00]);
        assert!(!s3.windows(11).any(|w| w == b"example.com"));
        // no SNI for an IP
        assert!(!client_hello("10.0.0.1", TLS12, &[0xc02f]).windows(8).any(|w| w == b"10.0.0.1"));
    }

    fn server_hello(version: u16, cipher: u16, exts: &[u8]) -> Vec<u8> {
        let mut body = version.to_be_bytes().to_vec();
        body.extend_from_slice(&[7u8; 32]);
        body.push(0);
        body.extend_from_slice(&cipher.to_be_bytes());
        body.push(0);
        if !exts.is_empty() {
            body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            body.extend_from_slice(exts);
        }
        let mut hs = vec![2u8];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);
        hs
    }

    fn record(typ: u8, data: &[u8]) -> Vec<u8> {
        let mut r = vec![typ, 3, 3];
        r.extend_from_slice(&(data.len() as u16).to_be_bytes());
        r.extend_from_slice(data);
        r
    }

    #[test]
    fn parses_hellos_alerts_and_certificates() {
        // TLS 1.2 with renegotiation_info + ALPN h2, then Certificate + ServerHelloDone (split records)
        let mut ext = ext(0xff01, &[0]);
        ext.extend(super::ext(0x0010, &[0, 3, 2, b'h', b'2']));
        let mut hs = server_hello(TLS12, 0xc02f, &ext);
        let cert = vec![0x30, 0x03, 0x02, 0x01, 0x05];
        let mut cm = vec![0, 0, 8, 0, 0, 5];
        cm.extend_from_slice(&cert);
        hs.push(11);
        hs.extend_from_slice(&(cm.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&cm);
        hs.extend_from_slice(&[14, 0, 0, 0]);
        let (a, b) = hs.split_at(20);
        let mut buf = record(0x16, a);
        buf.extend(record(0x16, b));
        assert!(done_reading(&buf));
        let Some(Answer::Hello(h)) = parse_answer(&buf) else { panic!("no hello") };
        assert_eq!((h.version, h.cipher, h.secure_reneg, h.alpn.as_deref()), (TLS12, 0xc02f, true, Some("h2")));
        assert_eq!(h.certs, vec![cert]);
        // TLS 1.3 via supported_versions
        let buf13 = record(0x16, &server_hello(TLS12, 0x1301, &super::ext(0x002b, &[3, 4])));
        let Some(Answer::Hello(h13)) = parse_answer(&buf13) else { panic!() };
        assert_eq!(h13.version, TLS13);
        // alert
        assert_eq!(parse_answer(&record(0x15, &[2, 70])), Some(Answer::Alert(70)));
        // HTTP instead of TLS
        assert_eq!(parse_answer(b"HTTP/1.1 400 Bad Request\r\n\r\n"), Some(Answer::Garbage));
    }

    /// Live check against real servers: TLS_SCAN="host:port,host:port" cargo test tls_live -- --ignored --nocapture
    #[test]
    #[ignore]
    fn tls_live() {
        let list = std::env::var("TLS_SCAN").expect("set TLS_SCAN");
        let rt = tokio::runtime::Runtime::new().unwrap();
        for hp in list.split(',') {
            let (h, p) = hp.rsplit_once(':').unwrap_or((hp, "443"));
            let r = rt.block_on(scan(h, p.parse().unwrap_or(443)));
            let protos: Vec<String> = r.protocols.iter().map(|x| format!("{}={}", x.name, match x.supported { Some(true) => "yes", Some(false) => "no", None => "?" })).collect();
            let groups: Vec<String> = r.groups.iter().filter(|g| !g.on.is_empty()).map(|g| format!("{}[{}]", g.id, g.on.join("/"))).collect();
            let c = r.cert.as_ref();
            println!("{hp} ({} ms){}\n  protocols: {}\n  groups: {}\n  tls13: {:?}  reneg: {:?}  alpn: {:?}\n  cert: {} key={} sig={} trusted={} ({}) name_match={} expired={} days_left={}",
                r.ms, r.error.as_ref().map(|e| format!(" ERROR {e}")).unwrap_or_default(), protos.join(" "), groups.join(" "), r.tls13_suites, r.secure_reneg, r.alpn,
                c.map(|c| c.subject.clone()).unwrap_or_default(), c.map(|c| c.key.clone()).unwrap_or_default(), c.map(|c| c.sig_alg.clone()).unwrap_or_default(),
                c.map(|c| c.trusted).unwrap_or(false), c.map(|c| c.trust_error.clone()).unwrap_or_default(), c.map(|c| c.name_match).unwrap_or(false), c.map(|c| c.expired).unwrap_or(false), c.map(|c| c.days_left).unwrap_or(0));
        }
    }

    #[test]
    fn names_and_dates() {
        let n = vec!["*.example.com".to_string(), "example.com".to_string()];
        assert!(name_matches("www.example.com", &n) && name_matches("example.com", &n));
        assert!(!name_matches("a.b.example.com", &n) && !name_matches("example.org", &n));
        assert!(days_until("2000-01-01 00:00 UTC") < 0 && days_until("2999-01-01") > 300_000);
    }
}
