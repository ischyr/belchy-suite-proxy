//! Hackvertor-style inline conversion tags. When a request is sent, `<@name>…<@/name>`
//! regions are converted (innermost first, so they nest) and `<@name/>` generators are
//! expanded, letting you craft payloads inline, e.g.
//!   `<@base64><@urlencode>' or 1=1--<@/urlencode><@/base64>`
//!   `Authorization: Bearer <@sha256>pw<@/sha256>`  ·  `X-Nonce: <@random(16)/>`
//!
//! Unknown tags are left as their inner content (the tags stripped). Applied in the
//! Repeater send and the race/group send, before Content-Length is recomputed.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use regex::{Captures, Regex};
use sha2::Digest; // the shared digest 0.10 trait (md-5, sha1, sha2 all implement it)

/// True when the text contains any Hackvertor tag (so callers can skip the work otherwise).
pub fn has_tags(s: &str) -> bool {
    s.contains("<@")
}

/// Expands all generators and conversion tags.
pub fn apply(input: &str) -> String {
    // test-account vault placeholders ({{totp:alice}}, {{vault:alice:password}}) are filled first,
    // so every send path that runs Hackvertor (Repeater, Intruder/Fuzzer, race) gets them too
    let expanded = crate::vault::expand(input);
    let input = expanded.as_str();
    if !has_tags(input) {
        return input.to_string();
    }
    let mut s = apply_generators(input);
    for _ in 0..4000 {
        let Some((cname, cstart, cend)) = find_close(&s) else { break };
        match find_open(&s, &cname, cstart) {
            Some((ostart, oend, args)) => {
                let content = s[oend..cstart].to_string();
                let out = transform(&cname, &args, &content);
                s = format!("{}{}{}", &s[..ostart], out, &s[cend..]);
            }
            None => break, // an unmatched closing tag: stop, leave the remainder untouched
        }
    }
    s
}

// ---------------------------------------------------------------------------- tag scanning

/// First `<@/name>` in the string → (name, start, end-after-'>').
fn find_close(s: &str) -> Option<(String, usize, usize)> {
    let start = s.find("<@/")?;
    let rel = s[start + 3..].find('>')?;
    let name = s[start + 3..start + 3 + rel].split('(').next().unwrap_or("").trim().to_string();
    Some((name, start, start + 3 + rel + 1))
}

/// The nearest `<@name …>` opening tag before `before` → (start, end-after-'>', args).
fn find_open(s: &str, name: &str, before: usize) -> Option<(usize, usize, String)> {
    let open_prefix = format!("<@{name}");
    let hay = &s[..before];
    let mut found = None;
    let mut from = 0;
    while let Some(p) = hay[from..].find(&open_prefix) {
        let abs = from + p;
        let after = &s[abs + open_prefix.len()..];
        // reject `<@/name`, and make sure the name ends here (next is '>' or '(')
        if !s[abs..].starts_with("<@/") && (after.starts_with('>') || after.starts_with('(')) {
            found = Some(abs);
        }
        from = abs + open_prefix.len();
    }
    let open = found?;
    let rel = s[open + 2..].find('>')?;
    let inner = &s[open + 2..open + 2 + rel];
    let args = inner.find('(').map(|i| inner[i + 1..].trim_end_matches(')').to_string()).unwrap_or_default();
    Some((open, open + 2 + rel + 1, args))
}

// ---------------------------------------------------------------------------- generators

fn apply_generators(s: &str) -> String {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"<@(\w+)(?:\(([^)]*)\))?/>").ok());
    match re {
        Some(re) => re.replace_all(s, |c: &Captures| generate(&c[1], c.get(2).map_or("", |m| m.as_str()), &c[0])).into_owned(),
        None => s.to_string(),
    }
}

fn generate(name: &str, args: &str, whole: &str) -> String {
    let n = || args.trim().parse::<usize>().unwrap_or(8).min(4096);
    match name {
        "random" | "random_alpha" | "random_alphanum" => rand_str(ALNUM, n()),
        "random_hex" => rand_str(HEX, n()),
        "random_num" | "random_digits" => rand_str(DIGITS, n()),
        "timestamp" => now_ms().div_euclid(1000).to_string(),
        "timestamp_ms" => now_ms().to_string(),
        "uuid" => uuid_v4(),
        _ => whole.to_string(), // unknown generator: leave it as typed
    }
}

// ---------------------------------------------------------------------------- conversions

fn transform(name: &str, args: &str, content: &str) -> String {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    match name {
        "base64" => STANDARD.encode(content.as_bytes()),
        "base64url" | "base64_url" => URL_SAFE_NO_PAD.encode(content.as_bytes()),
        "d_base64" | "base64_decode" | "dec_base64" => STANDARD.decode(content.trim()).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_else(|_| content.to_string()),
        "hex" => content.bytes().map(|b| format!("{b:02x}")).collect(),
        "d_hex" | "hex_decode" | "dec_hex" => hex_decode(content),
        "url" | "urlencode" => url_encode(content, false),
        "urlencodeall" | "urlencode_all" => url_encode(content, true),
        "d_url" | "urldecode" | "dec_url" => url_decode(content),
        "html" | "htmlencode" => html_encode(content),
        "d_html" | "htmldecode" | "dec_html" => html_decode(content),
        "md5" => hex_of(md5::Md5::digest(content.as_bytes())),
        "sha1" => hex_of(sha1::Sha1::digest(content.as_bytes())),
        "sha256" => hex_of(sha2::Sha256::digest(content.as_bytes())),
        "sha512" => hex_of(sha2::Sha512::digest(content.as_bytes())),
        "upper" | "uppercase" => content.to_uppercase(),
        "lower" | "lowercase" => content.to_lowercase(),
        "reverse" => content.chars().rev().collect(),
        "repeat" => content.repeat(args.trim().parse::<usize>().unwrap_or(1).min(100_000)),
        "len" | "length" => content.chars().count().to_string(),
        _ => content.to_string(), // unknown conversion: keep the content, drop the tags
    }
}

// ---------------------------------------------------------------------------- helpers

const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const HEX: &[u8] = b"0123456789abcdef";
const DIGITS: &[u8] = b"0123456789";

fn next_rand() -> u64 {
    static STATE: AtomicU64 = AtomicU64::new(0);
    let mut x = STATE.load(Ordering::Relaxed);
    if x == 0 {
        x = (now_ns() as u64) | 1;
    }
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    STATE.store(x, Ordering::Relaxed);
    x
}

fn rand_str(charset: &[u8], n: usize) -> String {
    (0..n).map(|_| charset[(next_rand() as usize) % charset.len()] as char).collect()
}

fn uuid_v4() -> String {
    let mut b = [0u8; 16];
    for chunk in b.chunks_mut(8) {
        let r = next_rand().to_le_bytes();
        chunk.copy_from_slice(&r[..chunk.len()]);
    }
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

fn now_ms() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0)
}
fn now_ns() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(1)
}

fn hex_of(bytes: impl AsRef<[u8]>) -> String {
    bytes.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(s: &str) -> String {
    let clean: Vec<u8> = s.bytes().filter(|b| b.is_ascii_hexdigit()).collect();
    let bytes: Vec<u8> = clean.chunks(2).filter(|c| c.len() == 2).filter_map(|c| u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok()).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

fn url_encode(s: &str, all: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if !all && unreserved {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn html_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn html_decode(s: &str) -> String {
    s.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&#39;", "'").replace("&apos;", "'")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_and_nested() {
        assert_eq!(apply("<@base64>hi<@/base64>"), "aGk=");
        assert_eq!(apply("x<@upper>abc<@/upper>y"), "xABCy");
        assert_eq!(apply("<@hex>AB<@/hex>"), "4142");
        // innermost first: urlencode, then base64
        assert_eq!(apply("<@base64><@urlencode>a b<@/urlencode><@/base64>"), base64::engine::general_purpose::STANDARD.encode("a%20b"));
    }

    #[test]
    fn hashes_and_decode() {
        assert_eq!(apply("<@sha256>abc<@/sha256>"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(apply("<@md5>abc<@/md5>"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(apply("<@d_base64>aGk=<@/d_base64>"), "hi");
        assert_eq!(apply("<@urldecode>a%20b<@/urldecode>"), "a b");
    }

    #[test]
    fn generators_and_unknown() {
        assert_eq!(apply("<@random(8)/>").len(), 8);
        assert_eq!(apply("<@random_hex(6)/>").chars().filter(|c| c.is_ascii_hexdigit()).count(), 6);
        assert_eq!(apply("<@timestamp/>").parse::<u64>().is_ok(), true);
        // unknown tag keeps its content, drops the tags
        assert_eq!(apply("<@nope>keep<@/nope>"), "keep");
        // no tags: unchanged
        assert_eq!(apply("plain text"), "plain text");
    }
}
