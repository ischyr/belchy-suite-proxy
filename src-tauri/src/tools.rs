//! Decoder transforms and Comparer diff.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use md5::Md5;
use serde::Serialize;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn url_encode(s: &str, all: bool) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        if !all && (b.is_ascii_alphanumeric() || b"-_.~".contains(&b)) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub(crate) fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                match u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16) {
                    Ok(v) => {
                        out.push(v);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    lossy(&out)
}

fn b64_decode(s: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = s
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            c => c,
        })
        .collect();
    let mut t = cleaned.trim_end_matches('=').to_string();
    while t.len() % 4 != 0 {
        t.push('=');
    }
    STANDARD.decode(t).map_err(|e| format!("Invalid Base64: {e}"))
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    let s = s.strip_prefix("0x").unwrap_or(s);
    let digits: Vec<u8> = s
        .replace("\\x", "")
        .bytes()
        .filter(|b| b.is_ascii_hexdigit())
        .collect();
    if digits.len() % 2 != 0 {
        return Err("Hex input has an odd number of digits".into());
    }
    digits
        .chunks(2)
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).map_err(|e| e.to_string()))
        .collect()
}

fn html_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            c => out.push(c),
        }
    }
    out
}

fn html_decode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let end = rest[1..].find(';').map(|e| e + 1).filter(|e| *e <= 12);
        let decoded = end.and_then(|e| {
            let ent = &rest[1..e];
            let ch = match ent {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some('\u{a0}'),
                _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                    u32::from_str_radix(&ent[2..], 16).ok().and_then(char::from_u32)
                }
                _ if ent.starts_with('#') => ent[1..].parse::<u32>().ok().and_then(char::from_u32),
                _ => None,
            };
            ch.map(|c| (c, e))
        });
        match decoded {
            Some((c, e)) => {
                out.push(c);
                rest = &rest[e + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn jwt_decode(s: &str) -> Result<String, String> {
    let parts: Vec<&str> = s.trim().split('.').collect();
    if parts.len() < 2 {
        return Err("Not a JWT (expected header.payload.signature)".into());
    }
    let pretty = |seg: &str| -> Result<String, String> {
        let bytes = b64_decode(seg)?;
        Ok(match serde_json::from_slice::<serde_json::Value>(&bytes) {
            Ok(v) => serde_json::to_string_pretty(&v).unwrap_or_else(|_| lossy(&bytes)),
            Err(_) => lossy(&bytes),
        })
    };
    Ok(format!(
        "// Header\n{}\n\n// Payload\n{}\n\n// Signature\n{}",
        pretty(parts[0])?,
        pretty(parts[1])?,
        parts.get(2).copied().unwrap_or("")
    ))
}

pub fn transform(op: &str, input: &str) -> Result<String, String> {
    Ok(match op {
        "base64-encode" => STANDARD.encode(input),
        "base64url-encode" => URL_SAFE_NO_PAD.encode(input),
        "base64-decode" => lossy(&b64_decode(input)?),
        "url-encode" => url_encode(input, false),
        "url-encode-all" => url_encode(input, true),
        "url-decode" => url_decode(input),
        "html-encode" => html_encode(input),
        "html-decode" => html_decode(input),
        "hex-encode" => hex(input.as_bytes()),
        "hex-decode" => lossy(&hex_decode(input)?),
        "unicode-escape" => input
            .chars()
            .map(|c| {
                if c.is_ascii() && !c.is_ascii_control() {
                    c.to_string()
                } else if (c as u32) <= 0xFFFF {
                    format!("\\u{:04x}", c as u32)
                } else {
                    let mut buf = [0u16; 2];
                    c.encode_utf16(&mut buf).iter().map(|u| format!("\\u{u:04x}")).collect()
                }
            })
            .collect(),
        "md5" => hex(&Md5::digest(input.as_bytes())),
        "sha1" => hex(&Sha1::digest(input.as_bytes())),
        "sha256" => hex(&Sha256::digest(input.as_bytes())),
        "sha512" => hex(&Sha512::digest(input.as_bytes())),
        "jwt-decode" => jwt_decode(input)?,
        "magic" => magic(input),
        other => return Err(format!("Unknown operation: {other}")),
    })
}

fn printable_ratio(b: &[u8]) -> f64 {
    if b.is_empty() {
        return 0.0;
    }
    let ok = b.iter().filter(|&&c| c == 9 || c == 10 || c == 13 || (32..=126).contains(&c)).count();
    ok as f64 / b.len() as f64
}

fn is_base64ish(s: &str) -> bool {
    let t: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    t.len() >= 8 && t.chars().all(|c| c.is_ascii_alphanumeric() || "+/-_=".contains(c))
}

fn is_hexish(s: &str) -> bool {
    let t: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    let t = t.strip_prefix("0x").unwrap_or(&t);
    t.len() >= 8 && t.len() % 2 == 0 && t.chars().all(|c| c.is_ascii_hexdigit())
}

fn looks_jwt(s: &str) -> bool {
    let t = s.trim();
    let parts: Vec<&str> = t.split('.').collect();
    parts.len() == 3 && parts[0].starts_with("eyJ") && !parts[1].is_empty()
}

/// gzip (1f 8b) or zlib (78 xx) → inflated bytes, if it decodes.
fn gunzip(b: &[u8]) -> Option<Vec<u8>> {
    use std::io::Read;
    if b.len() > 2 && b[0] == 0x1f && b[1] == 0x8b {
        let mut out = Vec::new();
        if flate2::read::MultiGzDecoder::new(b).read_to_end(&mut out).is_ok() && !out.is_empty() {
            return Some(out);
        }
    }
    if b.len() > 2 && b[0] == 0x78 {
        let mut out = Vec::new();
        if flate2::read::ZlibDecoder::new(b).read_to_end(&mut out).is_ok() && !out.is_empty() {
            return Some(out);
        }
    }
    None
}

/// CyberChef-style "Magic": greedily detect and peel base64 / base64url / hex / URL /
/// gzip-zlib / JWT layers while each step produces something more text-like.
fn magic(input: &str) -> String {
    let mut cur = input.trim().as_bytes().to_vec();
    let mut steps: Vec<&str> = Vec::new();
    for _ in 0..12 {
        let s = String::from_utf8_lossy(&cur).into_owned();
        if let Some(dec) = gunzip(&cur) {
            steps.push("gzip/zlib");
            cur = dec;
            continue;
        }
        if looks_jwt(&s) {
            if let Ok(j) = jwt_decode(&s) {
                steps.push("JWT");
                return format!("Detected: {}\n\n{}", steps.join(" → "), j);
            }
        }
        if s.contains('%') {
            let d = url_decode(&s);
            if d != s {
                steps.push("URL");
                cur = d.into_bytes();
                continue;
            }
        }
        if is_base64ish(&s) {
            if let Ok(dec) = b64_decode(&s) {
                if !dec.is_empty() && dec != cur && (printable_ratio(&dec) >= 0.9 || gunzip(&dec).is_some() || looks_jwt(&String::from_utf8_lossy(&dec))) {
                    steps.push("Base64");
                    cur = dec;
                    continue;
                }
            }
        }
        if is_hexish(&s) {
            if let Ok(dec) = hex_decode(&s) {
                if !dec.is_empty() && (printable_ratio(&dec) >= 0.9 || gunzip(&dec).is_some()) {
                    steps.push("Hex");
                    cur = dec;
                    continue;
                }
            }
        }
        break;
    }
    if steps.is_empty() {
        return "Magic: no common encoding detected in this input.".into();
    }
    format!("Detected: {}\n\n{}", steps.join(" → "), String::from_utf8_lossy(&cur))
}

#[derive(Serialize)]
pub struct DiffLine {
    tag: &'static str,
    text: String,
    a: Option<usize>,
    b: Option<usize>,
}

#[derive(Serialize)]
pub struct DiffResult {
    lines: Vec<DiffLine>,
    added: usize,
    removed: usize,
}

pub fn diff(a: &str, b: &str) -> DiffResult {
    use similar::{ChangeTag, TextDiff};
    let d = TextDiff::configure()
        .timeout(std::time::Duration::from_secs(3))
        .diff_lines(a, b);
    let mut lines = Vec::new();
    let (mut added, mut removed) = (0, 0);
    for c in d.iter_all_changes() {
        let tag = match c.tag() {
            ChangeTag::Equal => "eq",
            ChangeTag::Delete => {
                removed += 1;
                "del"
            }
            ChangeTag::Insert => {
                added += 1;
                "ins"
            }
        };
        lines.push(DiffLine {
            tag,
            text: c.value().trim_end_matches(['\n', '\r']).to_string(),
            a: c.old_index().map(|i| i + 1),
            b: c.new_index().map(|i| i + 1),
        });
    }
    DiffResult { lines, added, removed }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magic_decodes_chains() {
        assert!(magic("SGVsbG8sIEJlbGNoeSE=").contains("Hello, Belchy!"));
        assert!(magic("hello%20world").contains("hello world"));
        let m = magic("YzJWamNtVjBJR1JoZEdFZ2FHVnlaUT09");
        assert!(m.contains("secret data here"), "{m}");
        assert!(m.contains("Base64 → Base64"), "{m}");
        assert!(magic("not an encoding, just words.").contains("no common encoding"));
    }
}
