//! XXE workbench (backend half). The page builds payloads from the XML it finds in a request; this
//! module puts each payload back into that request, sends it and hands back what came out:
//!
//! - the request text carries `{{xml}}` where the document goes. The payload is encoded (UTF-8,
//!   UTF-16 LE/BE or Latin-1, to dodge keyword filters or break the parser on purpose) and then
//!   wrapped for where it sits: raw body / multipart file, a form field (URL-encoded), base64 or a
//!   JSON string. Content-Length is fixed afterwards.
//! - `{{oob}}` and `{{dtd}}` become a callback URL on Belchy's OOB listener and the address of a
//!   DTD the listener serves for this probe (blind XXE: exfiltration and error-based DTDs).
//! - the response body is decoded; a PDF (directly, or base64 inside JSON) has its text pulled out
//!   of the content streams so file contents and markers can be searched in generated documents.

use std::io::Read;

use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::http::{self, MessageView, Target};

#[derive(Deserialize)]
pub struct XxeSend {
    pub target: Target,
    /// the request, with `{{xml}}` where the document goes
    pub text: String,
    pub xml: String,
    /// utf-8 | utf-16le | utf-16be | latin1
    #[serde(default)]
    pub encoding: String,
    /// raw | url | base64 | url-base64 | json
    #[serde(default)]
    pub wrap: String,
    /// DTD served by the OOB listener at `{{dtd}}` for this probe
    #[serde(default)]
    pub dtd: Option<String>,
}

#[derive(Serialize, Default)]
pub struct XxeResult {
    pub request: Option<MessageView>,
    pub response: Option<MessageView>,
    pub status: u16,
    pub ms: u64,
    pub size: usize,
    /// decoded response body; for a PDF the text found in its pages
    pub text: String,
    pub pdf: bool,
    /// PDF /Producer or /Creator (identifies the PDF engine)
    pub producer: Option<String>,
    /// OOB token planted for this probe (to match callbacks)
    pub token: Option<String>,
    pub callback: Option<String>,
    pub dtd_url: Option<String>,
    /// the payload after `{{oob}}` / `{{dtd}}` were filled in
    pub xml: String,
    pub dtd: Option<String>,
    pub error: Option<String>,
}

const TEXT_LIMIT: usize = 400_000;

/// The XML declaration's encoding pseudo-attribute set to `enc` (only in a leading `<?xml …?>`).
fn declare(xml: &str, enc: &str) -> String {
    let t = xml.trim_start_matches('\u{feff}');
    let Some(rest) = t.strip_prefix("<?xml") else { return xml.to_string() };
    let Some(end) = rest.find("?>") else { return xml.to_string() };
    let decl = &rest[..end];
    let new_decl = match decl.find("encoding") {
        Some(p) => {
            let after = &decl[p + 8..];
            let q = after.find(['"', '\'']);
            match q.and_then(|q| {
                let quote = after.as_bytes()[q] as char;
                after[q + 1..].find(quote).map(|e| (q, q + 1 + e))
            }) {
                Some((q, e)) => format!("{}encoding{}{}{}", &decl[..p], &after[..q + 1], enc, &after[e..]),
                None => decl.to_string(),
            }
        }
        None => format!("{} encoding=\"{enc}\"", decl.trim_end()),
    };
    format!("<?xml{new_decl}?>{}", &rest[end + 2..])
}

pub fn encode(xml: &str, encoding: &str) -> Vec<u8> {
    // UTF-16 bytes must not claim UTF-8 (strict parsers reject the mismatch); Latin-1 keeps the
    // UTF-8 declaration on purpose — that mismatch is the point of the probe
    let enc = encoding.to_ascii_lowercase();
    let decl16;
    let xml = if enc.starts_with("utf-16") {
        decl16 = declare(xml, "UTF-16");
        decl16.as_str()
    } else {
        xml
    };
    match enc.as_str() {
        "utf-16le" | "utf-16" => {
            let mut v = vec![0xFF, 0xFE];
            for u in xml.encode_utf16() {
                v.extend_from_slice(&u.to_le_bytes());
            }
            v
        }
        "utf-16be" => {
            let mut v = vec![0xFE, 0xFF];
            for u in xml.encode_utf16() {
                v.extend_from_slice(&u.to_be_bytes());
            }
            v
        }
        // one byte per character (what a legacy tool would write): a document that still declares
        // UTF-8 then carries invalid UTF-8 bytes
        "latin1" => xml.chars().map(|c| if (c as u32) < 256 { c as u32 as u8 } else { b'?' }).collect(),
        _ => xml.as_bytes().to_vec(),
    }
}

fn pct(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() * 3);
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b);
        } else {
            out.extend_from_slice(format!("%{b:02X}").as_bytes());
        }
    }
    out
}

pub fn wrap(bytes: Vec<u8>, how: &str) -> Vec<u8> {
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b).into_bytes();
    match how {
        "url" => pct(&bytes),
        "base64" => b64(&bytes),
        "url-base64" => pct(&b64(&bytes)),
        "json" => {
            let s = serde_json::to_string(&String::from_utf8_lossy(&bytes)).unwrap_or_default();
            s.as_bytes()[1..s.len() - 1].to_vec()
        }
        _ => bytes,
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn replace_all(hay: &[u8], needle: &[u8], with: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(hay.len() + with.len());
    let mut rest = hay;
    while let Some(i) = find(rest, needle) {
        out.extend_from_slice(&rest[..i]);
        out.extend_from_slice(with);
        rest = &rest[i + needle.len()..];
    }
    out.extend_from_slice(rest);
    out
}

/// Sets Content-Length to the real body length (when the message has one and isn't chunked).
fn fix_length(msg: Vec<u8>) -> Vec<u8> {
    let bs = http::split_head(&msg);
    let head = String::from_utf8_lossy(&msg[..bs]).into_owned();
    let body_len = msg.len() - bs;
    if head.lines().any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding:") && l.to_ascii_lowercase().contains("chunked")) {
        return msg;
    }
    let mut changed = false;
    let lines: Vec<String> = head
        .split("\r\n")
        .map(|l| {
            if l.split_once(':').map(|(k, _)| k.trim().eq_ignore_ascii_case("content-length")).unwrap_or(false) {
                changed = true;
                format!("Content-Length: {body_len}")
            } else {
                l.to_string()
            }
        })
        .collect();
    if !changed {
        return msg;
    }
    let mut out = lines.join("\r\n").into_bytes();
    out.extend_from_slice(&msg[bs..]);
    out
}

/// The request with the payload in place of `{{xml}}`.
pub fn build(text: &str, payload: &[u8]) -> Vec<u8> {
    let msg = http::text_to_message(text, true, true);
    fix_length(replace_all(&msg, b"{{xml}}", payload))
}

// ---------------------------------------------------------------------------------------- PDF text

fn inflate(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut d = flate2::read::ZlibDecoder::new(data).take(30 << 20);
    match d.read_to_end(&mut out) {
        Ok(_) if !out.is_empty() => Some(out),
        // truncated / trailing garbage: keep what inflated
        Err(_) if !out.is_empty() => Some(out),
        _ => None,
    }
}

/// A PDF literal string `( … )` starting at `s[0] == b'('`. Returns the text and the bytes used.
fn lit_string(s: &[u8]) -> (String, usize) {
    let mut out = String::new();
    let mut depth = 0usize;
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        match c {
            b'(' => {
                if depth > 0 {
                    out.push('(');
                }
                depth += 1;
            }
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return (out, i + 1);
                }
                out.push(')');
            }
            b'\\' if i + 1 < s.len() => {
                i += 1;
                match s[i] {
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'b' | b'f' => {}
                    b'\r' | b'\n' => {}
                    d @ b'0'..=b'7' => {
                        let mut v = (d - b'0') as u32;
                        let mut k = 0;
                        while k < 2 && i + 1 < s.len() && (b'0'..=b'7').contains(&s[i + 1]) {
                            i += 1;
                            v = v * 8 + (s[i] - b'0') as u32;
                            k += 1;
                        }
                        out.push(char::from_u32(v & 0xFF).unwrap_or('?'));
                    }
                    o => out.push(o as char),
                }
            }
            _ => out.push(c as char),
        }
        i += 1;
    }
    (out, s.len())
}

fn hex_string(h: &[u8]) -> Option<String> {
    let digits: Vec<u8> = h.iter().copied().filter(|c| c.is_ascii_hexdigit()).collect();
    let bytes: Vec<u8> = digits.chunks(2).map(|p| {
        let s = std::str::from_utf8(p).unwrap_or("0");
        u8::from_str_radix(&format!("{s:0<2}"), 16).unwrap_or(0)
    }).collect();
    if bytes.is_empty() {
        return None;
    }
    // two-byte codes with a zero high byte: Unicode text; otherwise single-byte text
    let text: String = if bytes.len() % 2 == 0 && bytes.chunks(2).all(|p| p[0] == 0) {
        bytes.chunks(2).map(|p| p[1] as char).collect()
    } else {
        bytes.iter().map(|&b| b as char).collect()
    };
    // glyph ids (subset fonts) decode to control characters: those carry no readable text
    let readable = text.chars().filter(|c| !c.is_control() || *c == '\n').count();
    (readable * 10 >= text.chars().count() * 9).then_some(text)
}

/// Text shown by a page content stream (Tj, TJ, ' and ").
fn content_text(c: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i < c.len() {
        let b = c[i];
        if b == b'(' {
            let (s, n) = lit_string(&c[i..]);
            out.push_str(&s);
            i += n;
            continue;
        }
        if b == b'<' && c.get(i + 1) != Some(&b'<') {
            if let Some(e) = c[i + 1..].iter().position(|&x| x == b'>') {
                if let Some(s) = hex_string(&c[i + 1..i + 1 + e]) {
                    out.push_str(&s);
                }
                i += e + 2;
                continue;
            }
        }
        if b == b'%' {
            while i < c.len() && c[i] != b'\n' && c[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        if b == b'-' && c.get(i + 1).map(|d| d.is_ascii_digit()).unwrap_or(false) {
            // a large negative TJ adjustment is a word gap
            let mut j = i + 1;
            while j < c.len() && (c[j].is_ascii_digit() || c[j] == b'.') {
                j += 1;
            }
            if std::str::from_utf8(&c[i + 1..j]).ok().and_then(|s| s.parse::<f32>().ok()).unwrap_or(0.0) >= 180.0 && !out.ends_with(' ') {
                out.push(' ');
            }
            i = j;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'\'' || b == b'"' || b == b'*' {
            let mut j = i;
            while j < c.len() && (c[j].is_ascii_alphabetic() || c[j] == b'*' || c[j] == b'\'' || c[j] == b'"') {
                j += 1;
            }
            match &c[i..j] {
                b"ET" | b"Td" | b"TD" | b"T*" | b"'" | b"\"" => {
                    if !out.ends_with('\n') && !out.is_empty() {
                        out.push('\n');
                    }
                }
                b"Tm" if !out.ends_with('\n') && !out.is_empty() => out.push(' '),
                _ => {}
            }
            i = j;
            continue;
        }
        i += 1;
    }
    out
}

fn info_value(data: &[u8], key: &[u8]) -> Option<String> {
    let at = find(data, key)?;
    let rest = &data[at + key.len()..];
    let start = rest.iter().position(|c| !c.is_ascii_whitespace())?;
    let rest = &rest[start..];
    let v = match rest.first()? {
        b'(' => lit_string(rest).0,
        b'<' => hex_string(&rest[1..rest.iter().position(|&c| c == b'>')?])?,
        _ => return None,
    };
    // UTF-16BE strings start with a BOM
    let v = if v.starts_with("\u{fe}\u{ff}") {
        let bytes: Vec<u16> = v.chars().skip(2).collect::<Vec<_>>().chunks(2).map(|p| ((p[0] as u16) << 8) | p.get(1).map(|c| *c as u16).unwrap_or(0)).collect();
        String::from_utf16_lossy(&bytes)
    } else {
        v
    };
    let v = v.trim().to_string();
    (!v.is_empty()).then_some(v)
}

fn xmp_producer(data: &[u8]) -> Option<String> {
    for tag in [&b"<pdf:Producer>"[..], b"<xmp:CreatorTool>"] {
        if let Some(i) = find(data, tag) {
            let rest = &data[i + tag.len()..];
            if let Some(e) = find(rest, b"</") {
                let v = String::from_utf8_lossy(&rest[..e]).trim().to_string();
                if !v.is_empty() {
                    return Some(v);
                }
            }
        }
    }
    None
}

/// Text of a PDF (best effort: literal and hex strings of every page content stream) and its producer.
pub fn pdf_text(pdf: &[u8]) -> (String, Option<String>) {
    // the real reader: page tree, fonts and their ToUnicode maps (subset fonts write glyph codes)
    let structured = crate::pdftext::extract(pdf);
    if let Some((t, p)) = &structured {
        if !t.trim().is_empty() {
            let p = p.clone().or_else(|| xmp_producer(pdf));
            return (t.clone(), p);
        }
    }
    // a damaged or unusual file: scan the content streams directly
    let (t, p) = scan_streams(pdf);
    (t, p.or_else(|| structured.and_then(|s| s.1)))
}

fn scan_streams(pdf: &[u8]) -> (String, Option<String>) {
    let mut text = String::new();
    let mut producer = info_value(pdf, b"/Producer").or_else(|| xmp_producer(pdf)).or_else(|| info_value(pdf, b"/Creator"));
    let mut i = 0;
    while let Some(p) = find(&pdf[i..], b"stream") {
        let s = i + p;
        if s >= 3 && &pdf[s - 3..s] == b"end" {
            i = s + 6;
            continue;
        }
        let mut d = s + 6;
        if pdf.get(d) == Some(&b'\r') {
            d += 1;
        }
        if pdf.get(d) == Some(&b'\n') {
            d += 1;
        }
        let Some(e) = find(&pdf[d..], b"endstream") else { break };
        let data = &pdf[d..d + e];
        let dict = &pdf[s.saturating_sub(300).max(i)..s];
        let decoded = if find(dict, b"FlateDecode").is_some() { inflate(data) } else { Some(data.to_vec()) };
        if let Some(dec) = decoded {
            if producer.is_none() {
                producer = info_value(&dec, b"/Producer").or_else(|| xmp_producer(&dec));
            }
            if find(&dec, b"BT").is_some() && (find(&dec, b"Tj").is_some() || find(&dec, b"TJ").is_some()) {
                let t = content_text(&dec);
                if !t.trim().is_empty() {
                    text.push_str(t.trim_end());
                    text.push('\n');
                }
            }
        }
        i = d + e + 9;
        if text.len() > TEXT_LIMIT {
            break;
        }
    }
    (text, producer)
}

/// A base64 PDF embedded in a text body (JSON APIs often return the document that way).
fn embedded_pdf(body: &str) -> Option<Vec<u8>> {
    let at = body.find("JVBERi0")?;
    let b64: String = body[at..].chars().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '\\')).filter(|c| *c != '\\').collect();
    let b64 = b64.trim_end_matches('=');
    base64::engine::general_purpose::STANDARD_NO_PAD.decode(b64).ok()
}

/// The response body as searchable text: decoded, and for a PDF the text on its pages.
pub fn body_text(raw: &[u8]) -> (String, bool, Option<String>) {
    let bs = http::split_head(raw);
    let head = http::Head::parse(&raw[..bs]);
    let (body, _) = http::decode_body(&head, &raw[bs..]);
    let start = body.iter().position(|c| !c.is_ascii_whitespace()).unwrap_or(0);
    if body[start..].starts_with(b"%PDF") {
        let (t, p) = pdf_text(&body[start..]);
        return (cap(t), true, p);
    }
    let text = if body.starts_with(&[0xFF, 0xFE]) || body.starts_with(&[0xFE, 0xFF]) {
        let le = body[0] == 0xFF;
        let units: Vec<u16> = body[2..].chunks(2).map(|p| if le { u16::from_le_bytes([p[0], *p.get(1).unwrap_or(&0)]) } else { u16::from_be_bytes([p[0], *p.get(1).unwrap_or(&0)]) }).collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(&body).into_owned()
    };
    if let Some(pdf) = embedded_pdf(&text) {
        let (t, p) = pdf_text(&pdf);
        if !t.is_empty() || p.is_some() {
            return (cap(format!("{}\n\n----- text of the PDF embedded in the response -----\n{t}", text.chars().take(20_000).collect::<String>())), true, p);
        }
    }
    (cap(text), false, None)
}

fn cap(mut s: String) -> String {
    if s.len() > TEXT_LIMIT {
        let mut cut = TEXT_LIMIT;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
    s
}

// ------------------------------------------------------------------------------------------ send

pub async fn send(eng: &std::sync::Arc<crate::engine::Engine>, req: XxeSend) -> Result<XxeResult, String> {
    if req.target.host.trim().is_empty() {
        return Err("No target host set".into());
    }
    if !req.text.contains("{{xml}}") {
        return Err("The request has no {{xml}} placeholder: mark where the XML goes".into());
    }
    let mut res = XxeResult::default();
    let mut xml = req.xml.clone();
    let mut dtd = req.dtd.clone().filter(|d| !d.trim().is_empty());
    let needs_oob = xml.contains("{{oob}}") || xml.contains("{{dtd}}") || dtd.as_deref().map(|d| d.contains("{{oob}}")).unwrap_or(false);
    if needs_oob {
        let url = format!("{}{}", req.target.origin(), http::request_line_parts(req.text.as_bytes()).1);
        let Some((cb, tok)) = eng.oob.plant("XXE", &url, Some(req.target.clone()), None) else {
            return Err("OOB listener is off — this payload calls back to Belchy (Settings › Out-of-band)".into());
        };
        let base = format!("http://{cb}");
        let dtd_url = format!("{base}/x.dtd");
        xml = xml.replace("{{dtd}}", &dtd_url).replace("{{oob}}", &base);
        if let Some(d) = dtd.as_mut() {
            *d = d.replace("{{oob}}", &base);
            eng.oob.host(&tok, d.clone());
            res.dtd_url = Some(dtd_url);
        }
        res.token = Some(tok);
        res.callback = Some(base);
    }
    let payload = wrap(encode(&xml, &req.encoding), if req.wrap.is_empty() { "raw" } else { &req.wrap });
    let raw = build(&req.text, &payload);
    res.request = Some(http::view(&raw));
    res.xml = xml;
    res.dtd = dtd;
    eng.coverage.touch(eng, "XXE", &req.target, &raw);
    match crate::client::send(&req.target, &raw, eng.timeout()).await {
        Ok(ex) => {
            res.status = ex.status;
            res.ms = ex.duration.as_millis() as u64;
            res.size = ex.response.len();
            let (text, pdf, producer) = body_text(&ex.response);
            res.text = text;
            res.pdf = pdf;
            res.producer = producer;
            res.response = Some(http::view(&ex.response));
        }
        Err(e) => res.error = Some(format!("{e:#}")),
    }
    Ok(res)
}

#[derive(Deserialize)]
pub struct ExportFile {
    pub name: String,
    pub xml: String,
    #[serde(default)]
    pub encoding: String,
    #[serde(default)]
    pub dtd: Option<String>,
}

/// Writes payload files (in their own encoding) and their DTDs into `dir`.
pub fn export(dir: &std::path::Path, files: &[ExportFile], index: &str) -> Result<usize, String> {
    let clean = |s: &str| s.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') { c } else { '-' }).collect::<String>();
    let mut n = 0;
    for f in files {
        let name = clean(&f.name);
        std::fs::write(dir.join(format!("{name}.xml")), encode(&f.xml, &f.encoding)).map_err(|e| e.to_string())?;
        n += 1;
        if let Some(d) = f.dtd.as_deref().filter(|d| !d.trim().is_empty()) {
            std::fs::write(dir.join(format!("{name}.dtd")), d).map_err(|e| e.to_string())?;
        }
    }
    if !index.is_empty() {
        std::fs::write(dir.join("INDEX.txt"), index).map_err(|e| e.to_string())?;
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn splices_payload_and_fixes_length() {
        let text = "POST /up HTTP/1.1\nHost: x\nContent-Type: application/xml\nContent-Length: 3\n\n{{xml}}";
        let raw = build(text, b"<a>hello</a>");
        let s = String::from_utf8(raw).unwrap();
        assert!(s.contains("Content-Length: 12\r\n"), "{s}");
        assert!(s.ends_with("\r\n\r\n<a>hello</a>"));
    }

    #[test]
    fn multipart_keeps_crlf_and_binary_payload() {
        let text = "POST /up HTTP/1.1\nHost: x\nContent-Type: multipart/form-data; boundary=BB\nContent-Length: 1\n\n--BB\nContent-Disposition: form-data; name=\"f\"; filename=\"a.xml\"\nContent-Type: text/xml\n\n{{xml}}\n--BB--\n";
        let payload = encode("<a/>", "utf-16le");
        let raw = build(text, &payload);
        let bs = http::split_head(&raw);
        let body = &raw[bs..];
        assert!(find(body, b"\r\n--BB--").is_some());
        assert!(find(body, &[0xFF, 0xFE, b'<', 0]).is_some());
        let head = String::from_utf8_lossy(&raw[..bs]);
        assert!(head.contains(&format!("Content-Length: {}", body.len())), "{head}");
    }

    #[test]
    fn wraps() {
        assert_eq!(wrap(b"<a b=\"1\"/>".to_vec(), "url"), b"%3Ca%20b%3D%221%22%2F%3E".to_vec());
        assert_eq!(wrap(b"<a/>".to_vec(), "base64"), b"PGEvPg==".to_vec());
        assert_eq!(wrap(b"<a x=\"1\">\n".to_vec(), "json"), b"<a x=\\\"1\\\">\\n".to_vec());
        assert_eq!(encode("é", "latin1"), vec![0xE9]);
        assert_eq!(encode("a", "utf-16be"), vec![0xFE, 0xFF, 0, b'a']);
    }

    #[test]
    fn utf16_payloads_declare_utf16() {
        let to_str = |b: Vec<u8>| String::from_utf16(&b[2..].chunks(2).map(|p| u16::from_le_bytes([p[0], p[1]])).collect::<Vec<_>>()).unwrap();
        assert_eq!(to_str(encode("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<a/>", "utf-16le")), "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n<a/>");
        assert_eq!(to_str(encode("<?xml version='1.0' encoding='utf-8' standalone='yes'?><a/>", "utf-16le")), "<?xml version='1.0' encoding='UTF-16' standalone='yes'?><a/>");
        assert_eq!(to_str(encode("<?xml version=\"1.0\"?><a/>", "utf-16le")), "<?xml version=\"1.0\" encoding=\"UTF-16\"?><a/>");
        assert_eq!(to_str(encode("<a/>", "utf-16le")), "<a/>");
        // Latin-1 keeps claiming UTF-8 (the mismatch is the probe)
        assert_eq!(encode("<?xml version=\"1.0\" encoding=\"UTF-8\"?><a>é</a>", "latin1")[..38], *b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    }

    #[test]
    fn export_writes_each_payload_in_its_encoding_with_its_dtd() {
        let dir = std::env::temp_dir().join(format!("belchy-xxe-export-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let files = vec![
            ExportFile { name: "read:file/../x".into(), xml: "<?xml version=\"1.0\" encoding=\"UTF-8\"?><a/>".into(), encoding: "utf-16le".into(), dtd: None },
            ExportFile { name: "blind-exfil".into(), xml: "<a/>".into(), encoding: "utf-8".into(), dtd: Some("<!ENTITY % x \"y\">".into()) },
        ];
        assert_eq!(export(&dir, &files, "index").unwrap(), 2);
        let names: Vec<String> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert!(names.contains(&"read-file-..-x.xml".to_string()), "{names:?}");
        assert!(names.contains(&"blind-exfil.dtd".to_string()) && names.contains(&"INDEX.txt".to_string()));
        assert_eq!(&std::fs::read(dir.join("read-file-..-x.xml")).unwrap()[..2], &[0xFF, 0xFE]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn deflate(b: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(b).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn pdf_text_from_compressed_content() {
        let content = b"BT /F1 12 Tf 72 712 Td (Product: root:x:0:0:root:/root) Tj 0 -14 Td [(Hel) -20 (lo) -250 (World)] TJ ET";
        let mut pdf = b"%PDF-1.4\n1 0 obj << /Producer (Apache FOP Version 2.9) >> endobj\n2 0 obj << /Length 99 /Filter /FlateDecode >>\nstream\n".to_vec();
        pdf.extend_from_slice(&deflate(content));
        pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF");
        let (t, p) = pdf_text(&pdf);
        assert!(t.contains("root:x:0:0:root:/root"), "{t}");
        assert!(t.contains("Hello World"), "{t}");
        assert_eq!(p.as_deref(), Some("Apache FOP Version 2.9"));
    }

    #[test]
    fn pdf_in_json_body() {
        let content = b"BT (bxmark77) Tj ET";
        let mut pdf = b"%PDF-1.4\n1 0 obj << /Length 5 /Filter /FlateDecode >>\nstream\n".to_vec();
        pdf.extend_from_slice(&deflate(content));
        pdf.extend_from_slice(b"\nendstream\nendobj\n");
        let b64 = base64::engine::general_purpose::STANDARD.encode(&pdf).replace('/', "\\/");
        let raw = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{{\"pdf\":\"{b64}\"}}");
        let (t, is_pdf, _) = body_text(raw.as_bytes());
        assert!(is_pdf);
        assert!(t.contains("bxmark77"), "{t}");
    }

    /// Prints what Belchy extracts from a real PDF: XXE_PDF=<path> cargo test pdf_from_file -- --ignored --nocapture
    #[test]
    #[ignore]
    fn pdf_from_file() {
        let path = std::env::var("XXE_PDF").expect("set XXE_PDF");
        let (t, p) = pdf_text(&std::fs::read(path).unwrap());
        println!("producer: {p:?}\n----- text ({} chars) -----\n{t}", t.len());
    }

    #[test]
    fn hex_and_octal_strings() {
        assert_eq!(content_text(b"BT <00480069> Tj ET").trim(), "Hi");
        assert_eq!(content_text(b"BT (a\\050b\\051) Tj ET").trim(), "a(b)");
    }
}
