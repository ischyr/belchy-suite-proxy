//! Text of a PDF as a reader would see it, for the XXE workbench (a file leaked into a generated
//! invoice is only visible in the page text). Report engines (JasperReports + iText, Chrome,
//! wkhtmltopdf, FOP) embed subset fonts and write text as glyph codes (`<0024002F> Tj` with
//! Identity-H), so the bytes in the content stream are meaningless without the font's ToUnicode
//! map. This module follows the page tree (inherited resources, object streams, form XObjects),
//! builds a code → Unicode map per font, and replays the text operators of every page.
//!
//! Best effort and bounded: anything it can't parse is skipped, never fatal.

use std::collections::HashMap;
use std::io::Read;

const MAX_OBJECTS: usize = 200_000;
const MAX_TEXT: usize = 400_000;

struct Obj {
    /// the object's value as text (a dictionary, array, number…), Latin-1 so any byte survives
    value: String,
    /// decoded stream data, when the object is a stream
    stream: Option<Vec<u8>>,
}

type Objs = HashMap<u32, Obj>;

fn latin1(b: &[u8]) -> String {
    b.iter().map(|&c| c as char).collect()
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn is_ws(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\r' | b'\n' | b'\x0c' | b'\0')
}

fn is_delim(c: u8) -> bool {
    matches!(c, b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%')
}

fn inflate(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut d = flate2::read::ZlibDecoder::new(data).take(30 << 20);
    match d.read_to_end(&mut out) {
        Ok(_) if !out.is_empty() => Some(out),
        Err(_) if !out.is_empty() => Some(out),
        _ => None,
    }
}

// ------------------------------------------------------------------------------------ tokens

/// End (exclusive) of the PDF value starting at `i` (after whitespace), or None.
fn value_end(s: &[u8], mut i: usize) -> Option<usize> {
    while i < s.len() && is_ws(s[i]) {
        i += 1;
    }
    let c = *s.get(i)?;
    match c {
        b'<' if s.get(i + 1) == Some(&b'<') => {
            let mut depth = 0i32;
            let mut j = i;
            while j < s.len() {
                if s[j] == b'(' {
                    j = string_end(s, j);
                    continue;
                }
                if s[j..].starts_with(b"<<") {
                    depth += 1;
                    j += 2;
                    continue;
                }
                if s[j..].starts_with(b">>") {
                    depth -= 1;
                    j += 2;
                    if depth == 0 {
                        return Some(j);
                    }
                    continue;
                }
                j += 1;
            }
            Some(s.len())
        }
        b'<' => Some(s[i..].iter().position(|&x| x == b'>').map(|p| i + p + 1).unwrap_or(s.len())),
        b'(' => Some(string_end(s, i)),
        b'[' => {
            let mut depth = 0i32;
            let mut j = i;
            while j < s.len() {
                match s[j] {
                    b'(' => {
                        j = string_end(s, j);
                        continue;
                    }
                    b'[' => depth += 1,
                    b']' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some(j + 1);
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
            Some(s.len())
        }
        b'/' => {
            let mut j = i + 1;
            while j < s.len() && !is_ws(s[j]) && !is_delim(s[j]) {
                j += 1;
            }
            Some(j)
        }
        _ => {
            // number, or a reference "12 0 R", or a keyword (true / null)
            let mut j = i;
            while j < s.len() && !is_ws(s[j]) && !is_delim(s[j]) {
                j += 1;
            }
            let first = &s[i..j];
            if !first.is_empty() && first.iter().all(|c| c.is_ascii_digit()) {
                // look ahead for "G R"
                let mut k = j;
                while k < s.len() && is_ws(s[k]) {
                    k += 1;
                }
                let g0 = k;
                while k < s.len() && s[k].is_ascii_digit() {
                    k += 1;
                }
                if k > g0 {
                    let mut r = k;
                    while r < s.len() && is_ws(s[r]) {
                        r += 1;
                    }
                    if s.get(r) == Some(&b'R') && s.get(r + 1).map(|&x| is_ws(x) || is_delim(x)).unwrap_or(true) {
                        return Some(r + 1);
                    }
                }
            }
            (j > i).then_some(j)
        }
    }
}

/// End (exclusive) of a literal string starting at `s[i] == '('`.
fn string_end(s: &[u8], i: usize) -> usize {
    let mut depth = 0i32;
    let mut j = i;
    while j < s.len() {
        match s[j] {
            b'\\' => j += 1,
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return j + 1;
                }
            }
            _ => {}
        }
        j += 1;
    }
    s.len()
}

/// The value of `/key` at the top level of a dictionary's text.
fn dict_get(dict: &str, key: &str) -> Option<String> {
    let s = dict.as_bytes();
    let start = find(s, b"<<")? + 2;
    let mut i = start;
    loop {
        while i < s.len() && is_ws(s[i]) {
            i += 1;
        }
        if i >= s.len() || s[i..].starts_with(b">>") || s[i] != b'/' {
            return None;
        }
        let name_end = value_end(s, i)?;
        let name = &dict[i + 1..name_end];
        let v_end = value_end(s, name_end)?;
        if name == key {
            return Some(dict[name_end..v_end].trim().to_string());
        }
        i = v_end;
    }
}

fn as_ref(v: &str) -> Option<u32> {
    let mut it = v.split_whitespace();
    let n = it.next()?.parse().ok()?;
    it.next()?;
    (it.next()? == "R" && it.next().is_none()).then_some(n)
}

/// Follows a reference to the object's value; any other value is returned as is.
fn resolve<'a>(objs: &'a Objs, v: &'a str) -> &'a str {
    let mut cur = v;
    for _ in 0..8 {
        match as_ref(cur).and_then(|n| objs.get(&n)) {
            Some(o) => cur = o.value.as_str(),
            None => break,
        }
    }
    cur
}

fn name_is(dict: &str, key: &str, want: &str) -> bool {
    dict_get(dict, key).map(|v| v.trim_start_matches('/') == want).unwrap_or(false)
}

/// The elements of an array value `[a b c]` (references kept together).
fn array_items(v: &str) -> Vec<String> {
    let s = v.trim();
    let Some(inner) = s.strip_prefix('[').and_then(|x| x.strip_suffix(']')) else { return vec![] };
    let b = inner.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(e) = value_end(b, i) {
        let item = inner[i..e].trim();
        if item.is_empty() {
            break;
        }
        out.push(item.to_string());
        i = e;
    }
    out
}

fn int_of(objs: &Objs, v: Option<String>) -> Option<usize> {
    let v = v?;
    resolve(objs, &v).trim().parse().ok()
}

// ------------------------------------------------------------------------------------ objects

fn parse_objects(pdf: &[u8]) -> Objs {
    let mut objs: Objs = HashMap::new();
    let mut raw: Vec<(u32, usize, usize)> = Vec::new(); // (num, value start, value end) for streams with indirect /Length
    let mut i = 0;
    while let Some(p) = find(&pdf[i..], b"obj") {
        let at = i + p;
        i = at + 3;
        if objs.len() > MAX_OBJECTS {
            break;
        }
        // "endobj", or "obj" inside a longer word
        if (at >= 3 && &pdf[at - 3..at] == b"end") || pdf.get(at + 3).map(|c| c.is_ascii_alphanumeric()).unwrap_or(false) {
            continue;
        }
        // "<num> <gen> obj"
        let mut k = at;
        while k > 0 && is_ws(pdf[k - 1]) {
            k -= 1;
        }
        let g_end = k;
        while k > 0 && pdf[k - 1].is_ascii_digit() {
            k -= 1;
        }
        if k == g_end {
            continue;
        }
        while k > 0 && is_ws(pdf[k - 1]) {
            k -= 1;
        }
        let n_end = k;
        while k > 0 && pdf[k - 1].is_ascii_digit() {
            k -= 1;
        }
        if k == n_end || (k > 0 && !is_ws(pdf[k - 1]) && !is_delim(pdf[k - 1])) {
            continue;
        }
        let Ok(num) = std::str::from_utf8(&pdf[k..n_end]).unwrap_or("").parse::<u32>() else { continue };
        let Some(v_end) = value_end(pdf, at + 3) else { continue };
        let value = latin1(&pdf[at + 3..v_end]).trim().to_string();
        // stream?
        let mut j = v_end;
        while j < pdf.len() && is_ws(pdf[j]) {
            j += 1;
        }
        let mut stream = None;
        if pdf[j..].starts_with(b"stream") {
            let mut d = j + 6;
            if pdf.get(d) == Some(&b'\r') {
                d += 1;
            }
            if pdf.get(d) == Some(&b'\n') {
                d += 1;
            }
            let direct_len = dict_get(&value, "Length").and_then(|l| l.trim().parse::<usize>().ok());
            let end = match direct_len {
                Some(l) if d + l <= pdf.len() && {
                    let mut e = d + l;
                    while e < pdf.len() && is_ws(pdf[e]) {
                        e += 1;
                    }
                    pdf[e..].starts_with(b"endstream")
                } => d + l,
                _ => match find(&pdf[d..], b"endstream") {
                    Some(e) => {
                        let mut e = d + e;
                        // the EOL before "endstream" is not data
                        if e > d && pdf[e - 1] == b'\n' {
                            e -= 1;
                        }
                        if e > d && pdf[e - 1] == b'\r' {
                            e -= 1;
                        }
                        e
                    }
                    None => pdf.len(),
                },
            };
            raw.push((num, d, end));
            stream = Some(pdf[d..end].to_vec());
            i = end;
        }
        objs.insert(num, Obj { value, stream });
    }
    // decode streams (indirect /Length is fine: we already cut at "endstream")
    for (num, _, _) in raw {
        if let Some(o) = objs.get_mut(&num) {
            let filter = dict_get(&o.value, "Filter").unwrap_or_default();
            if filter.contains("FlateDecode") {
                if let Some(data) = o.stream.as_deref().and_then(inflate) {
                    o.stream = Some(data);
                }
            } else if !filter.is_empty() && !filter.contains("FlateDecode") {
                // images (DCT / JPX / CCITT…) carry no text
                if !filter.contains("ASCIIHex") {
                    o.stream = Some(Vec::new());
                }
            }
        }
    }
    // objects packed in object streams (PDF 1.5 "full compression")
    let packs: Vec<u32> = objs.iter().filter(|(_, o)| name_is(&o.value, "Type", "ObjStm")).map(|(n, _)| *n).collect();
    for n in packs {
        let (value, data) = match objs.get(&n) {
            Some(o) => (o.value.clone(), o.stream.clone().unwrap_or_default()),
            None => continue,
        };
        let count = int_of(&objs, dict_get(&value, "N")).unwrap_or(0).min(100_000);
        let first = int_of(&objs, dict_get(&value, "First")).unwrap_or(0).min(data.len());
        let head = latin1(&data[..first]);
        let nums: Vec<usize> = head.split_whitespace().filter_map(|x| x.parse().ok()).collect();
        let pairs: Vec<(usize, usize)> = nums.chunks(2).take(count).filter(|c| c.len() == 2).map(|c| (c[0], c[1])).collect();
        for (k, &(onum, off)) in pairs.iter().enumerate() {
            let start = first + off;
            let end = pairs.get(k + 1).map(|p| first + p.1).unwrap_or(data.len()).min(data.len());
            if start >= end {
                continue;
            }
            objs.entry(onum as u32).or_insert_with(|| Obj { value: latin1(&data[start..end]).trim().to_string(), stream: None });
        }
    }
    objs
}

// ------------------------------------------------------------------------------------ fonts

struct Font {
    /// bytes per character code (2 for Identity-H Type0 fonts)
    width: usize,
    /// code → text from the ToUnicode CMap
    map: HashMap<u32, String>,
    /// simple fonts: byte → char overrides from /Differences
    diffs: HashMap<u8, char>,
}

fn utf16be(b: &[u8]) -> String {
    let units: Vec<u16> = b.chunks(2).map(|p| u16::from_be_bytes([p[0], *p.get(1).unwrap_or(&0)])).collect();
    String::from_utf16_lossy(&units)
}

fn hex_bytes(h: &str) -> Vec<u8> {
    let d: Vec<u8> = h.bytes().filter(|c| c.is_ascii_hexdigit()).collect();
    d.chunks(2)
        .map(|p| {
            let s = std::str::from_utf8(p).unwrap_or("0");
            u8::from_str_radix(&format!("{s:0<2}"), 16).unwrap_or(0)
        })
        .collect()
}

fn code_of(b: &[u8]) -> u32 {
    b.iter().fold(0u32, |a, &x| (a << 8) | x as u32)
}

/// Parses a ToUnicode CMap: (code → text, code width in bytes).
fn parse_cmap(t: &str) -> (HashMap<u32, String>, usize) {
    let mut map = HashMap::new();
    let mut width = 0usize;
    // tokens: <hex>, [ , ], words
    let b = t.as_bytes();
    let mut toks: Vec<String> = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if is_ws(c) {
            i += 1;
        } else if c == b'%' {
            while i < b.len() && b[i] != b'\n' && b[i] != b'\r' {
                i += 1;
            }
        } else if c == b'<' && b.get(i + 1) != Some(&b'<') {
            let e = b[i..].iter().position(|&x| x == b'>').map(|p| i + p).unwrap_or(b.len());
            toks.push(t[i..=e.min(b.len() - 1)].to_string());
            i = e + 1;
        } else if c == b'[' || c == b']' {
            toks.push((c as char).to_string());
            i += 1;
        } else {
            let s = i;
            while i < b.len() && !is_ws(b[i]) && b[i] != b'<' && b[i] != b'[' && b[i] != b']' {
                i += 1;
            }
            toks.push(t[s..i].to_string());
            if i == s {
                i += 1;
            }
        }
    }
    let is_hex = |s: &str| s.starts_with('<') && s.ends_with('>');
    let inner = |s: &str| s.trim_start_matches('<').trim_end_matches('>').to_string();
    let mut k = 0;
    while k < toks.len() {
        match toks[k].as_str() {
            "begincodespacerange" => {
                if let Some(lo) = toks.get(k + 1).filter(|x| is_hex(x)) {
                    width = width.max(hex_bytes(&inner(lo)).len());
                }
                k += 1;
            }
            "beginbfchar" => {
                k += 1;
                while k + 1 < toks.len() && toks[k] != "endbfchar" {
                    if is_hex(&toks[k]) && is_hex(&toks[k + 1]) {
                        let src = hex_bytes(&inner(&toks[k]));
                        width = width.max(src.len());
                        map.insert(code_of(&src), utf16be(&hex_bytes(&inner(&toks[k + 1]))));
                        k += 2;
                    } else {
                        k += 1;
                    }
                }
            }
            "beginbfrange" => {
                k += 1;
                while k + 2 < toks.len() && toks[k] != "endbfrange" {
                    if !(is_hex(&toks[k]) && is_hex(&toks[k + 1])) {
                        k += 1;
                        continue;
                    }
                    let lo_b = hex_bytes(&inner(&toks[k]));
                    width = width.max(lo_b.len());
                    let lo = code_of(&lo_b);
                    let hi = code_of(&hex_bytes(&inner(&toks[k + 1])));
                    if hi < lo || hi - lo > 65_535 {
                        k += 3;
                        continue;
                    }
                    if toks[k + 2] == "[" {
                        let mut m = k + 3;
                        let mut code = lo;
                        while m < toks.len() && toks[m] != "]" {
                            if is_hex(&toks[m]) && code <= hi {
                                map.insert(code, utf16be(&hex_bytes(&inner(&toks[m]))));
                                code += 1;
                            }
                            m += 1;
                        }
                        k = m + 1;
                    } else if is_hex(&toks[k + 2]) {
                        let dst = hex_bytes(&inner(&toks[k + 2]));
                        let mut units: Vec<u16> = dst.chunks(2).map(|p| u16::from_be_bytes([p[0], *p.get(1).unwrap_or(&0)])).collect();
                        if units.is_empty() {
                            units.push(0);
                        }
                        let base = *units.last().unwrap_or(&0);
                        for (n, code) in (lo..=hi).enumerate() {
                            let last = units.len() - 1;
                            units[last] = base.wrapping_add(n as u16);
                            map.insert(code, String::from_utf16_lossy(&units));
                        }
                        k += 3;
                    } else {
                        k += 3;
                    }
                }
            }
            _ => k += 1,
        }
    }
    (map, width)
}

/// Unicode for the glyph names that /Differences arrays use for Latin text (incl. Romanian).
fn glyph_char(name: &str) -> Option<char> {
    if let Some(h) = name.strip_prefix("uni").filter(|h| h.len() == 4) {
        return u32::from_str_radix(h, 16).ok().and_then(char::from_u32);
    }
    let c = match name {
        "space" => ' ', "Abreve" => 'Ă', "abreve" => 'ă', "Acircumflex" => 'Â', "acircumflex" => 'â', "Icircumflex" => 'Î', "icircumflex" => 'î',
        "Scommaaccent" => 'Ș', "scommaaccent" => 'ș', "Tcommaaccent" => 'Ț', "tcommaaccent" => 'ț', "Scedilla" => 'Ş', "scedilla" => 'ş',
        "Tcedilla" => 'Ţ', "tcedilla" => 'ţ', "Scaron" => 'Š', "scaron" => 'š', "Zcaron" => 'Ž', "zcaron" => 'ž', "Ccaron" => 'Č', "ccaron" => 'č',
        "Lslash" => 'Ł', "lslash" => 'ł', "quotesingle" => '\'', "grave" => '`', "bullet" => '•', "endash" => '–', "emdash" => '—',
        "quoteleft" => '‘', "quoteright" => '’', "quotedblleft" => '“', "quotedblright" => '”', "Euro" => '€', "ellipsis" => '…',
        _ => return None,
    };
    Some(c)
}

/// Windows-1252 for 0x80–0x9F (WinAnsiEncoding); Latin-1 elsewhere.
fn winansi(b: u8) -> char {
    const HI: [char; 32] = ['€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž', '\u{8f}', '\u{90}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9d}', 'ž', 'Ÿ'];
    if (0x80..0xA0).contains(&b) {
        HI[(b - 0x80) as usize]
    } else {
        b as char
    }
}

fn load_font(objs: &Objs, v: &str) -> Font {
    let dict = resolve(objs, v).to_string();
    let type0 = name_is(&dict, "Subtype", "Type0");
    let mut font = Font { width: if type0 { 2 } else { 1 }, map: HashMap::new(), diffs: HashMap::new() };
    if let Some(tu) = dict_get(&dict, "ToUnicode") {
        if let Some(data) = as_ref(&tu).and_then(|n| objs.get(&n)).and_then(|o| o.stream.as_ref()) {
            let (map, width) = parse_cmap(&latin1(data));
            font.map = map;
            if width > 0 {
                font.width = width;
            }
        }
    }
    if let Some(enc) = dict_get(&dict, "Encoding") {
        let enc = resolve(objs, &enc).to_string();
        if let Some(d) = dict_get(&enc, "Differences") {
            let mut code = 0u32;
            for item in array_items(&d) {
                if let Ok(n) = item.parse::<u32>() {
                    code = n;
                } else if let Some(name) = item.strip_prefix('/') {
                    if let (Some(ch), true) = (glyph_char(name), code < 256) {
                        font.diffs.insert(code as u8, ch);
                    }
                    code += 1;
                }
            }
        }
    }
    font
}

fn decode(font: Option<&Font>, bytes: &[u8]) -> String {
    let Some(f) = font else { return bytes.iter().map(|&b| winansi(b)).collect() };
    let mut out = String::new();
    for chunk in bytes.chunks(f.width.max(1)) {
        let code = code_of(chunk);
        if let Some(s) = f.map.get(&code) {
            out.push_str(s);
        } else if f.width == 1 {
            let b = chunk[0];
            out.push(f.diffs.get(&b).copied().unwrap_or_else(|| winansi(b)));
        }
        // a 2-byte code without a ToUnicode entry is a bare glyph id: no text to show
    }
    out
}

// ------------------------------------------------------------------------------------ content

enum Op {
    Num(f32),
    Str(Vec<u8>),
    Name(String),
    Arr(Vec<Op>),
    Other,
}

fn lit_bytes(s: &[u8]) -> (Vec<u8>, usize) {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        match c {
            b'(' => {
                if depth > 0 {
                    out.push(c);
                }
                depth += 1;
            }
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return (out, i + 1);
                }
                out.push(c);
            }
            b'\\' if i + 1 < s.len() => {
                i += 1;
                match s[i] {
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'b' => out.push(8),
                    b'f' => out.push(12),
                    b'\r' => {
                        if s.get(i + 1) == Some(&b'\n') {
                            i += 1;
                        }
                    }
                    b'\n' => {}
                    d @ b'0'..=b'7' => {
                        let mut v = (d - b'0') as u32;
                        let mut k = 0;
                        while k < 2 && i + 1 < s.len() && (b'0'..=b'7').contains(&s[i + 1]) {
                            i += 1;
                            v = v * 8 + (s[i] - b'0') as u32;
                            k += 1;
                        }
                        out.push((v & 0xFF) as u8);
                    }
                    o => out.push(o),
                }
            }
            _ => out.push(c),
        }
        i += 1;
    }
    (out, s.len())
}

/// Reads one operand or operator. Returns (token, is_operator, operator name).
fn next_token(c: &[u8], i: &mut usize) -> Option<(Op, Option<String>)> {
    loop {
        while *i < c.len() && is_ws(c[*i]) {
            *i += 1;
        }
        if *i >= c.len() {
            return None;
        }
        if c[*i] == b'%' {
            while *i < c.len() && c[*i] != b'\n' && c[*i] != b'\r' {
                *i += 1;
            }
            continue;
        }
        break;
    }
    let b = c[*i];
    match b {
        b'(' => {
            let (s, n) = lit_bytes(&c[*i..]);
            *i += n;
            Some((Op::Str(s), None))
        }
        b'<' if c.get(*i + 1) == Some(&b'<') => {
            let e = value_end(c, *i).unwrap_or(c.len());
            *i = e;
            Some((Op::Other, None))
        }
        b'<' => {
            let e = c[*i..].iter().position(|&x| x == b'>').map(|p| *i + p).unwrap_or(c.len());
            let s = hex_bytes(&latin1(&c[*i + 1..e.min(c.len())]));
            *i = e + 1;
            Some((Op::Str(s), None))
        }
        b'[' => {
            *i += 1;
            let mut items = Vec::new();
            while *i < c.len() {
                while *i < c.len() && is_ws(c[*i]) {
                    *i += 1;
                }
                if c.get(*i) == Some(&b']') {
                    *i += 1;
                    break;
                }
                match next_token(c, i) {
                    Some((op, None)) => items.push(op),
                    Some((_, Some(_))) => {}
                    None => break,
                }
            }
            Some((Op::Arr(items), None))
        }
        b']' | b'>' | b')' | b'{' | b'}' => {
            *i += 1;
            Some((Op::Other, None))
        }
        b'/' => {
            let s = *i + 1;
            *i = s;
            while *i < c.len() && !is_ws(c[*i]) && !is_delim(c[*i]) {
                *i += 1;
            }
            Some((Op::Name(latin1(&c[s..*i])), None))
        }
        _ => {
            let s = *i;
            while *i < c.len() && !is_ws(c[*i]) && !is_delim(c[*i]) {
                *i += 1;
            }
            if *i == s {
                *i += 1;
                return Some((Op::Other, None));
            }
            let w = latin1(&c[s..*i]);
            if let Ok(n) = w.parse::<f32>() {
                return Some((Op::Num(n), None));
            }
            Some((Op::Other, Some(w)))
        }
    }
}

struct Ctx<'a> {
    objs: &'a Objs,
    out: String,
    last_y: Option<f32>,
}

impl Ctx<'_> {
    fn newline(&mut self) {
        if !self.out.is_empty() && !self.out.ends_with('\n') {
            self.out.push('\n');
        }
    }
    fn space(&mut self) {
        if !self.out.is_empty() && !self.out.ends_with(' ') && !self.out.ends_with('\n') {
            self.out.push(' ');
        }
    }
    fn push(&mut self, s: &str) {
        self.out.push_str(s);
    }
}

/// Fonts and form XObjects named by a resource dictionary.
fn resources(objs: &Objs, res: &str) -> (HashMap<String, Font>, HashMap<String, u32>) {
    let res = resolve(objs, res).to_string();
    let mut fonts = HashMap::new();
    if let Some(f) = dict_get(&res, "Font") {
        let fd = resolve(objs, &f).to_string();
        let b = fd.as_bytes();
        if let Some(st) = find(b, b"<<") {
            let mut i = st + 2;
            while let Some(ne) = value_end(b, i) {
                let name = fd[i..ne].trim();
                if !name.starts_with('/') {
                    break;
                }
                let Some(ve) = value_end(b, ne) else { break };
                fonts.insert(name[1..].to_string(), load_font(objs, fd[ne..ve].trim()));
                i = ve;
            }
        }
    }
    let mut forms = HashMap::new();
    if let Some(x) = dict_get(&res, "XObject") {
        let xd = resolve(objs, &x).to_string();
        let b = xd.as_bytes();
        if let Some(st) = find(b, b"<<") {
            let mut i = st + 2;
            while let Some(ne) = value_end(b, i) {
                let name = xd[i..ne].trim();
                if !name.starts_with('/') {
                    break;
                }
                let Some(ve) = value_end(b, ne) else { break };
                if let Some(n) = as_ref(xd[ne..ve].trim()) {
                    if objs.get(&n).map(|o| name_is(&o.value, "Subtype", "Form")).unwrap_or(false) {
                        forms.insert(name[1..].to_string(), n);
                    }
                }
                i = ve;
            }
        }
    }
    (fonts, forms)
}

fn run_content(ctx: &mut Ctx, content: &[u8], res: &str, depth: u32) {
    let (fonts, forms) = resources(ctx.objs, res);
    let mut font: Option<&Font> = None;
    let mut stack: Vec<Op> = Vec::new();
    let mut i = 0;
    while let Some((tok, op)) = next_token(content, &mut i) {
        let Some(op) = op else {
            stack.push(tok);
            if stack.len() > 64 {
                stack.remove(0);
            }
            continue;
        };
        let nums = |stack: &Vec<Op>, n: usize| -> Vec<f32> {
            stack.iter().rev().take(n).rev().map(|o| if let Op::Num(x) = o { *x } else { 0.0 }).collect()
        };
        match op.as_str() {
            "Tf" => {
                if let Some(Op::Name(n)) = stack.iter().rev().nth(1) {
                    font = fonts.get(n);
                }
            }
            "Tj" => {
                if let Some(Op::Str(s)) = stack.last() {
                    let t = decode(font, s);
                    ctx.push(&t);
                }
            }
            "'" | "\"" => {
                ctx.newline();
                if let Some(Op::Str(s)) = stack.last() {
                    let t = decode(font, s);
                    ctx.push(&t);
                }
            }
            "TJ" => {
                if let Some(Op::Arr(items)) = stack.last() {
                    for it in items {
                        match it {
                            Op::Str(s) => {
                                let t = decode(font, s);
                                ctx.push(&t);
                            }
                            Op::Num(n) if *n < -180.0 => ctx.space(),
                            _ => {}
                        }
                    }
                }
            }
            "Td" | "TD" => {
                let v = nums(&stack, 2);
                if v.len() == 2 && v[1].abs() > 0.01 {
                    ctx.newline();
                    ctx.last_y = ctx.last_y.map(|y| y + v[1]);
                } else {
                    ctx.space();
                }
            }
            "T*" => ctx.newline(),
            "Tm" => {
                let v = nums(&stack, 6);
                if v.len() == 6 {
                    match ctx.last_y {
                        Some(y) if (y - v[5]).abs() <= 1.0 => ctx.space(),
                        _ => ctx.newline(),
                    }
                    ctx.last_y = Some(v[5]);
                }
            }
            "Do" if depth < 4 => {
                if let Some(Op::Name(n)) = stack.last() {
                    if let Some(&num) = forms.get(n) {
                        if let Some(o) = ctx.objs.get(&num) {
                            let data = o.stream.clone().unwrap_or_default();
                            let r = dict_get(&o.value, "Resources").unwrap_or_else(|| res.to_string());
                            run_content(ctx, &data, &r, depth + 1);
                        }
                    }
                }
            }
            "BI" => {
                // inline image: skip to "EI"
                while i + 1 < content.len() && !(content[i] == b'E' && content[i + 1] == b'I' && i > 0 && is_ws(content[i - 1])) {
                    i += 1;
                }
                i += 2;
            }
            _ => {}
        }
        stack.clear();
        if ctx.out.len() > MAX_TEXT {
            return;
        }
    }
}

fn contents_of(objs: &Objs, page: &str) -> Vec<u8> {
    let Some(c) = dict_get(page, "Contents") else { return vec![] };
    let refs: Vec<String> = if as_ref(&c).is_some() {
        let target = resolve(objs, &c);
        if target.trim_start().starts_with('[') { array_items(target) } else { vec![c.clone()] }
    } else {
        array_items(&c)
    };
    let mut data = Vec::new();
    for r in refs {
        if let Some(s) = as_ref(&r).and_then(|n| objs.get(&n)).and_then(|o| o.stream.as_ref()) {
            data.extend_from_slice(s);
            data.push(b'\n');
        }
    }
    data
}

/// Pages in reading order, each with its (possibly inherited) resources.
fn pages(objs: &Objs) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let root = objs.values().find(|o| name_is(&o.value, "Type", "Catalog")).and_then(|c| dict_get(&c.value, "Pages"));
    fn walk(objs: &Objs, node: &str, inherited: &str, out: &mut Vec<(String, String)>, depth: u32) {
        if depth > 64 || out.len() > 2000 {
            return;
        }
        let dict = resolve(objs, node).to_string();
        let res = dict_get(&dict, "Resources").unwrap_or_else(|| inherited.to_string());
        if let Some(kids) = dict_get(&dict, "Kids") {
            for k in array_items(resolve(objs, &kids)) {
                walk(objs, &k, &res, out, depth + 1);
            }
        } else if name_is(&dict, "Type", "Page") || dict_get(&dict, "Contents").is_some() {
            out.push((dict, res));
        }
    }
    if let Some(r) = root {
        walk(objs, &r, "", &mut out, 0);
    }
    if out.is_empty() {
        let mut nums: Vec<&u32> = objs.keys().filter(|n| name_is(&objs[n].value, "Type", "Page")).collect();
        nums.sort();
        for n in nums {
            let v = objs[n].value.clone();
            let res = dict_get(&v, "Resources").unwrap_or_default();
            out.push((v, res));
        }
    }
    out
}

/// The producer / creator named in the document info (identifies the PDF engine).
pub fn producer(objs_text: &[&str]) -> Option<String> {
    for key in ["Producer", "Creator"] {
        for v in objs_text {
            if let Some(p) = dict_get(v, key) {
                let (raw, _) = if p.starts_with('(') { lit_bytes(p.as_bytes()) } else if p.starts_with('<') { (hex_bytes(&p), 0) } else { continue };
                let s = if raw.starts_with(&[0xFE, 0xFF]) { utf16be(&raw[2..]) } else { raw.iter().map(|&b| winansi(b)).collect() };
                let s = s.trim().to_string();
                if !s.is_empty() {
                    return Some(s);
                }
            }
        }
    }
    None
}

/// Page text and producer, or None when no page could be read.
pub fn extract(pdf: &[u8]) -> Option<(String, Option<String>)> {
    let objs = parse_objects(pdf);
    let list = pages(&objs);
    let mut ctx = Ctx { objs: &objs, out: String::new(), last_y: None };
    for (page, res) in &list {
        let data = contents_of(&objs, page);
        ctx.last_y = None;
        run_content(&mut ctx, &data, res, 0);
        ctx.newline();
        if ctx.out.len() > MAX_TEXT {
            break;
        }
    }
    let info: Vec<&str> = objs.values().filter(|o| dict_get(&o.value, "Producer").is_some() || dict_get(&o.value, "Creator").is_some()).map(|o| o.value.as_str()).collect();
    let prod = producer(&info);
    let text = ctx.out.trim().to_string();
    if text.is_empty() && list.is_empty() {
        return None;
    }
    Some((text, prod))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn deflate(b: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(b).unwrap();
        e.finish().unwrap()
    }

    /// Writes a PDF from (number, dictionary, stream, compress) the way iText lays objects out.
    fn pdf(objs: &[(u32, &str, Option<&[u8]>, bool)], trailer: &str) -> Vec<u8> {
        let mut out = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n".to_vec();
        for (n, dict, stream, z) in objs {
            match stream {
                Some(s) => {
                    let data = if *z { deflate(s) } else { s.to_vec() };
                    let d = dict.replace("LEN", &data.len().to_string());
                    out.extend_from_slice(format!("{n} 0 obj\n{d}stream\n").as_bytes());
                    out.extend_from_slice(&data);
                    out.extend_from_slice(b"\nendstream\nendobj\n");
                }
                None => out.extend_from_slice(format!("{n} 0 obj\n{dict}\nendobj\n").as_bytes()),
            }
        }
        out.extend_from_slice(format!("trailer\n{trailer}\n%%EOF\n").as_bytes());
        out
    }

    /// Glyph ids for a string with a made-up subset font: each distinct char gets the next id.
    fn glyphs(texts: &[&str]) -> (HashMap<char, u16>, String) {
        let mut ids = HashMap::new();
        for t in texts {
            for ch in t.chars() {
                let n = ids.len() as u16 + 3;
                ids.entry(ch).or_insert(n);
            }
        }
        // iText style ToUnicode: gapless "<0003><0020>" pairs in bfchar blocks of ≤100
        let mut entries: Vec<(u16, char)> = ids.iter().map(|(c, g)| (*g, *c)).collect();
        entries.sort();
        let mut cmap = String::from("/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n/CIDSystemInfo\n<< /Registry (Adobe)\n/Ordering (UCS)\n/Supplement 0\n>> def\n/CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n1 begincodespacerange\n<0000><FFFF>\nendcodespacerange\n");
        for chunk in entries.chunks(100) {
            cmap.push_str(&format!("{} beginbfchar\n", chunk.len()));
            for (g, c) in chunk {
                let mut buf = [0u16; 2];
                let u: String = c.encode_utf16(&mut buf).iter().map(|x| format!("{x:04X}")).collect();
                cmap.push_str(&format!("<{g:04X}><{u}>\n"));
            }
            cmap.push_str("endbfchar\n");
        }
        cmap.push_str("endcmap\nCMapName currentdict /CMap defineresource pop\nend end\n");
        (ids, cmap)
    }

    fn hex_of(ids: &HashMap<char, u16>, s: &str) -> String {
        format!("<{}>", s.chars().map(|c| format!("{:04X}", ids[&c])).collect::<String>())
    }

    const LINES: [&str; 4] = ["FACTURA XDSM59", "Furnizor: Beta Holdings S.A. Str. Virtuții nr. 8", "Produs: root:x:0:0:root:/root:/bin/bash", "Cumpărător: null"];

    #[test]
    fn itext_identity_h_subset_font() {
        // JasperReports + iText: one BT…ET per field, absolute Tm, hex glyph codes
        let (ids, cmap) = glyphs(&LINES);
        let mut content = String::new();
        for (k, l) in LINES.iter().enumerate() {
            content.push_str(&format!("BT\n/F1 9 Tf\n1 0 0 1 40 {} Tm\n{} Tj\nET\n", 780 - k * 16, hex_of(&ids, l)));
        }
        let doc = pdf(
            &[
                (1, "<</Type/Font/Subtype/Type0/BaseFont/AAAAAB+ArialMT/Encoding/Identity-H/DescendantFonts[2 0 R]/ToUnicode 3 0 R>>", None, false),
                (2, "<</Type/Font/Subtype/CIDFontType2/BaseFont/AAAAAB+ArialMT/CIDSystemInfo<</Registry(Adobe)/Ordering(Identity)/Supplement 0>>/FontDescriptor 9 0 R/CIDToGIDMap/Identity>>", None, false),
                (3, "<</Length LEN/Filter/FlateDecode>>", Some(cmap.as_bytes()), true),
                (4, "<</Length LEN/Filter/FlateDecode>>", Some(content.as_bytes()), true),
                (5, "<</Type/Page/MediaBox[0 0 595 842]/Resources 6 0 R/Contents 4 0 R/Parent 7 0 R>>", None, false),
                (6, "<</Font<</F1 1 0 R>>/ProcSet[/PDF/Text]>>", None, false),
                (7, "<</Type/Pages/Kids[5 0 R]/Count 1>>", None, false),
                (8, "<</Type/Catalog/Pages 7 0 R>>", None, false),
                (10, "<</Producer(iText 2.1.3 \\(by lowagie.com\\))/Creator(JasperReports \\(xdsm-invoice\\))/CreationDate(D:20261119)>>", None, false),
            ],
            "<</Size 11/Root 8 0 R/Info 10 0 R>>",
        );
        let (text, prod) = extract(&doc).unwrap();
        assert_eq!(text, LINES.join("\n"), "{text}");
        assert_eq!(prod.as_deref(), Some("iText 2.1.3 (by lowagie.com)"));
    }

    #[test]
    fn full_compression_object_streams() {
        // iText setFullCompression(): fonts, pages and catalog live in an object stream
        let (ids, cmap) = glyphs(&LINES);
        let content = format!("BT /F1 10 Tf 36 800 Td {} Tj 0 -12 Td [{}] TJ ET", hex_of(&ids, LINES[2]), hex_of(&ids, LINES[3]));
        let packed = [
            (1, "<</Type/Font/Subtype/Type0/BaseFont/AAAAAC+ArialMT/Encoding/Identity-H/ToUnicode 3 0 R>>"),
            (5, "<</Type/Page/Resources<</Font<</F1 1 0 R>>>>/Contents 4 0 R/Parent 7 0 R>>"),
            (7, "<</Type/Pages/Kids[5 0 R]/Count 1>>"),
            (8, "<</Type/Catalog/Pages 7 0 R>>"),
        ];
        let mut head = String::new();
        let mut body = String::new();
        for (n, v) in packed {
            head.push_str(&format!("{n} {} ", body.len()));
            body.push_str(v);
            body.push('\n');
        }
        let stm = format!("{head}{body}");
        let dict = format!("<</Type/ObjStm/N 4/First {}/Length LEN/Filter/FlateDecode>>", head.len());
        let doc = pdf(
            &[
                (3, "<</Length LEN/Filter/FlateDecode>>", Some(cmap.as_bytes()), true),
                (4, "<</Length LEN/Filter/FlateDecode>>", Some(content.as_bytes()), true),
                (11, &dict, Some(stm.as_bytes()), true),
            ],
            "<</Size 12>>",
        );
        let (text, _) = extract(&doc).unwrap();
        assert_eq!(text, format!("{}\n{}", LINES[2], LINES[3]));
    }

    #[test]
    fn simple_font_winansi_differences_inherited_resources_and_forms() {
        // Helvetica with a /Differences encoding (Romanian letters), resources on the Pages node,
        // text split in a TJ with kerning, octal escapes, and a form XObject drawing more text
        let content = b"BT /F1 9 Tf 40 700 Td [(Furnizor:) -250 (Beta S.A.)] TJ T* (Str. Virtu\\376ii nr. 8) Tj ET /Fm1 Do";
        let form = b"BT /F1 9 Tf 1 0 0 1 40 600 Tm (Produs: null) Tj ET";
        let doc = pdf(
            &[
                (1, "<</Type/Font/Subtype/Type1/BaseFont/Helvetica/Encoding 2 0 R>>", None, false),
                (2, "<</Type/Encoding/BaseEncoding/WinAnsiEncoding/Differences[254/tcommaaccent]>>", None, false),
                (4, "<</Length LEN>>", Some(&content[..]), false),
                (5, "<</Type/Page/Contents[4 0 R]/Parent 7 0 R>>", None, false),
                (6, "<</Type/XObject/Subtype/Form/BBox[0 0 595 842]/Length LEN/Filter/FlateDecode>>", Some(&form[..]), true),
                (7, "<</Type/Pages/Kids[5 0 R]/Count 1/Resources<</Font<</F1 1 0 R>>/XObject<</Fm1 6 0 R>>>>>>", None, false),
                (8, "<</Type/Catalog/Pages 7 0 R>>", None, false),
            ],
            "<</Size 9/Root 8 0 R>>",
        );
        let (text, _) = extract(&doc).unwrap();
        assert_eq!(text, "Furnizor: Beta S.A.\nStr. Virtuții nr. 8\nProdus: null", "{text}");
    }

    #[test]
    fn bfrange_and_same_line_fields() {
        // a label and its value drawn as two fields on the same row join with a space
        let cmap = "1 begincodespacerange <0000> <FFFF> endcodespacerange\n2 beginbfrange\n<0010> <0019> <0030>\n<0020> <0022> [<0041> <0042> <0043>]\nendbfrange";
        let content = "BT /F1 9 Tf 1 0 0 1 40 500 Tm <0020> Tj ET BT /F1 9 Tf 1 0 0 1 120 500 Tm <001100120013> Tj ET BT /F1 9 Tf 1 0 0 1 40 480 Tm <00210022> Tj ET";
        let doc = pdf(
            &[
                (1, "<</Type/Font/Subtype/Type0/Encoding/Identity-H/ToUnicode 3 0 R>>", None, false),
                (3, "<</Length LEN>>", Some(cmap.as_bytes()), false),
                (4, "<</Length LEN>>", Some(content.as_bytes()), false),
                (5, "<</Type/Page/Resources<</Font<</F1 1 0 R>>>>/Contents 4 0 R>>", None, false),
            ],
            "<</Size 6>>",
        );
        let (text, _) = extract(&doc).unwrap();
        assert_eq!(text, "A 123\nBC");
    }

    #[test]
    fn garbage_never_panics() {
        for junk in [&b"%PDF-1.4\n1 0 obj << /Type /Page /Contents 9 0 R"[..], b"%PDF obj obj endobj 0 obj stream", b"%PDF-1.7\n3 0 obj\n<< /Length 999999 >>\nstream\nabc"] {
            let _ = extract(junk);
        }
    }
}
