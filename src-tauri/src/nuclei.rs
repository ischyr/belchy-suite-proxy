//! Native runner for ProjectDiscovery Nuclei HTTP templates.
//!
//! Templates are read as they are (no conversion), so the large community library works
//! unchanged: `http:` / legacy `requests:` blocks with `path` or `raw` requests, payloads
//! (batteringram / pitchfork / clusterbomb, inline or wordlist files), word / regex / status /
//! size / binary / DSL matchers with conditions, negation and internal matchers, regex / kval /
//! json (jq subset) / DSL extractors feeding later requests, `req-condition` with indexed
//! variables (`status_code_1`, `body_2`), cookie reuse, redirects, `stop-at-first-match`,
//! `variables`, and the common DSL helpers (`contains`, `regex`, `md5`, `mmh3`,
//! `compare_versions`, `rand_base`, …). `{{interactsh-url}}` is mapped to Belchy's own OOB
//! listener (HTTP callbacks).
//!
//! Not supported (shown as such in the library): non-HTTP protocols (dns, network, ssl,
//! headless, file, code, javascript), workflows, `flow:`, DAST `fuzzing:` rules,
//! `self-contained` templates, and xpath matchers.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use parking_lot::{Mutex, RwLock};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_yaml::Value as Y;
use sha2::Digest;
use tauri::{AppHandle, Emitter};

use crate::checks::{Confidence, Severity};
use crate::http::{self, Head, MessageView, Target};

const UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36";
const COMMUNITY_REPO: &str = "https://github.com/projectdiscovery/nuclei-templates";
const MAX_HITS: usize = 5000;
const MAX_BODY: usize = 6 * 1024 * 1024;
/// connection errors in a row before a host is skipped for the rest of the run
const HOST_ERRORS: usize = 25;
/// request log of the current run: rows kept, and bytes of request/response bodies kept
const LOG_ROWS: usize = 20_000;
const LOG_BYTES: usize = 64 * 1024 * 1024;
const LOG_RESP_CAP: usize = 512 * 1024;

// =========================================================================== DSL

#[derive(Clone, Debug, PartialEq)]
pub enum Val {
    Str(String),
    Num(f64),
    Bool(bool),
    /// a non-UTF-8 response body: hashing / encoding helpers see the raw bytes
    Bytes(Vec<u8>),
}

fn fmt_num(n: f64) -> String {
    if n.fract() == 0.0 && n.abs() < 1e15 {
        format!("{}", n as i64)
    } else {
        n.to_string()
    }
}

impl Val {
    pub fn text(&self) -> String {
        match self {
            Val::Str(s) => s.clone(),
            Val::Num(n) => fmt_num(*n),
            Val::Bool(b) => b.to_string(),
            Val::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
        }
    }
    fn bytes(&self) -> Vec<u8> {
        match self {
            Val::Bytes(b) => b.clone(),
            other => other.text().into_bytes(),
        }
    }
    fn num(&self) -> Option<f64> {
        match self {
            Val::Num(n) => Some(*n),
            Val::Str(s) => s.trim().parse().ok(),
            Val::Bytes(_) => self.text().trim().parse().ok(),
            Val::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        }
    }
    pub fn truthy(&self) -> bool {
        match self {
            Val::Bool(b) => *b,
            Val::Num(n) => *n != 0.0,
            Val::Str(s) => !s.is_empty() && s != "false" && s != "0",
            Val::Bytes(b) => !b.is_empty(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Op {
    Or,
    And,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    ReMatch,
    ReNot,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
}

#[derive(Clone, Debug)]
pub enum Expr {
    Lit(Val),
    Var(String),
    Call(String, Vec<Expr>),
    Not(Box<Expr>),
    Neg(Box<Expr>),
    Bin(Op, Box<Expr>, Box<Expr>),
    Tern(Box<Expr>, Box<Expr>, Box<Expr>),
}

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Num(f64),
    Str(String),
    Id(String),
    Op(&'static str),
    LP,
    RP,
    Comma,
    Q,
    Colon,
}

fn lex(s: &str) -> Result<Vec<Tok>, String> {
    let b: Vec<char> = s.chars().collect();
    let mut i = 0;
    let mut out = Vec::new();
    while i < b.len() {
        let c = b[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c.is_ascii_digit() || (c == '.' && i + 1 < b.len() && b[i + 1].is_ascii_digit()) {
            if c == '0' && i + 1 < b.len() && (b[i + 1] == 'x' || b[i + 1] == 'X') {
                i += 2;
                let hs = i;
                while i < b.len() && b[i].is_ascii_hexdigit() {
                    i += 1;
                }
                let h: String = b[hs..i].iter().collect();
                out.push(Tok::Num(i64::from_str_radix(&h, 16).map_err(|e| e.to_string())? as f64));
                continue;
            }
            let st = i;
            while i < b.len() && (b[i].is_ascii_digit() || b[i] == '.') {
                i += 1;
            }
            if i + 1 < b.len() && (b[i] == 'e' || b[i] == 'E') && (b[i + 1].is_ascii_digit() || ((b[i + 1] == '+' || b[i + 1] == '-') && i + 2 < b.len() && b[i + 2].is_ascii_digit())) {
                i += 2;
                while i < b.len() && b[i].is_ascii_digit() {
                    i += 1;
                }
            }
            let t: String = b[st..i].iter().collect();
            out.push(Tok::Num(t.parse().map_err(|_| format!("bad number {t}"))?));
            continue;
        }
        if c == '"' || c == '\'' || c == '`' {
            let q = c;
            i += 1;
            let mut t = String::new();
            loop {
                if i >= b.len() {
                    return Err("unterminated string".into());
                }
                let d = b[i];
                if d == q {
                    i += 1;
                    break;
                }
                if d == '\\' && q != '`' && i + 1 < b.len() {
                    let e = b[i + 1];
                    i += 2;
                    match e {
                        'n' => t.push('\n'),
                        't' => t.push('\t'),
                        'r' => t.push('\r'),
                        '\\' => t.push('\\'),
                        '"' => t.push('"'),
                        '\'' => t.push('\''),
                        _ => {
                            t.push('\\');
                            t.push(e);
                        }
                    }
                    continue;
                }
                t.push(d);
                i += 1;
            }
            out.push(Tok::Str(t));
            continue;
        }
        if c.is_alphabetic() || c == '_' {
            let st = i;
            while i < b.len() && (b[i].is_alphanumeric() || b[i] == '_') {
                i += 1;
            }
            out.push(Tok::Id(b[st..i].iter().collect()));
            continue;
        }
        let two: String = b[i..(i + 2).min(b.len())].iter().collect();
        if let Some(o) = ["||", "&&", "==", "!=", ">=", "<=", "=~", "!~"].iter().find(|o| **o == two) {
            out.push(Tok::Op(o));
            i += 2;
            continue;
        }
        out.push(match c {
            '(' => Tok::LP,
            ')' => Tok::RP,
            ',' => Tok::Comma,
            '?' => Tok::Q,
            ':' => Tok::Colon,
            '>' => Tok::Op(">"),
            '<' => Tok::Op("<"),
            '+' => Tok::Op("+"),
            '-' => Tok::Op("-"),
            '*' => Tok::Op("*"),
            '/' => Tok::Op("/"),
            '%' => Tok::Op("%"),
            '!' => Tok::Op("!"),
            _ => return Err(format!("unexpected character '{c}'")),
        });
        i += 1;
    }
    Ok(out)
}

struct Parser {
    t: Vec<Tok>,
    i: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.t.get(self.i)
    }
    fn next(&mut self) -> Option<Tok> {
        let x = self.t.get(self.i).cloned();
        self.i += 1;
        x
    }
    fn eat(&mut self, o: &str) -> bool {
        if matches!(self.peek(), Some(Tok::Op(x)) if *x == o) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn expr(&mut self) -> Result<Expr, String> {
        let c = self.or()?;
        if self.peek() == Some(&Tok::Q) {
            self.i += 1;
            let a = self.expr()?;
            if self.next() != Some(Tok::Colon) {
                return Err("expected ':'".into());
            }
            let b = self.expr()?;
            return Ok(Expr::Tern(Box::new(c), Box::new(a), Box::new(b)));
        }
        Ok(c)
    }
    fn or(&mut self) -> Result<Expr, String> {
        let mut l = self.and()?;
        while self.eat("||") {
            let r = self.and()?;
            l = Expr::Bin(Op::Or, Box::new(l), Box::new(r));
        }
        Ok(l)
    }
    fn and(&mut self) -> Result<Expr, String> {
        let mut l = self.cmp()?;
        while self.eat("&&") {
            let r = self.cmp()?;
            l = Expr::Bin(Op::And, Box::new(l), Box::new(r));
        }
        Ok(l)
    }
    fn cmp(&mut self) -> Result<Expr, String> {
        let mut l = self.add()?;
        loop {
            let op = match self.peek() {
                Some(Tok::Op(o)) => match *o {
                    "==" => Op::Eq,
                    "!=" => Op::Ne,
                    "<" => Op::Lt,
                    "<=" => Op::Le,
                    ">" => Op::Gt,
                    ">=" => Op::Ge,
                    "=~" => Op::ReMatch,
                    "!~" => Op::ReNot,
                    _ => break,
                },
                _ => break,
            };
            self.i += 1;
            let r = self.add()?;
            l = Expr::Bin(op, Box::new(l), Box::new(r));
        }
        Ok(l)
    }
    fn add(&mut self) -> Result<Expr, String> {
        let mut l = self.mul()?;
        loop {
            let op = if self.eat("+") {
                Op::Add
            } else if self.eat("-") {
                Op::Sub
            } else {
                break;
            };
            let r = self.mul()?;
            l = Expr::Bin(op, Box::new(l), Box::new(r));
        }
        Ok(l)
    }
    fn mul(&mut self) -> Result<Expr, String> {
        let mut l = self.unary()?;
        loop {
            let op = if self.eat("*") {
                Op::Mul
            } else if self.eat("/") {
                Op::Div
            } else if self.eat("%") {
                Op::Mod
            } else {
                break;
            };
            let r = self.unary()?;
            l = Expr::Bin(op, Box::new(l), Box::new(r));
        }
        Ok(l)
    }
    fn unary(&mut self) -> Result<Expr, String> {
        if self.eat("!") {
            return Ok(Expr::Not(Box::new(self.unary()?)));
        }
        if self.eat("-") {
            return Ok(Expr::Neg(Box::new(self.unary()?)));
        }
        self.primary()
    }
    fn primary(&mut self) -> Result<Expr, String> {
        match self.next() {
            Some(Tok::Num(n)) => Ok(Expr::Lit(Val::Num(n))),
            Some(Tok::Str(s)) => Ok(Expr::Lit(Val::Str(s))),
            Some(Tok::Id(id)) => {
                if id == "true" || id == "false" {
                    return Ok(Expr::Lit(Val::Bool(id == "true")));
                }
                if self.peek() == Some(&Tok::LP) {
                    self.i += 1;
                    let mut args = Vec::new();
                    if self.peek() == Some(&Tok::RP) {
                        self.i += 1;
                    } else {
                        loop {
                            args.push(self.expr()?);
                            match self.next() {
                                Some(Tok::Comma) => continue,
                                Some(Tok::RP) => break,
                                _ => return Err(format!("expected ',' or ')' in {id}()")),
                            }
                        }
                    }
                    return Ok(Expr::Call(id.to_ascii_lowercase(), args));
                }
                Ok(Expr::Var(id))
            }
            Some(Tok::LP) => {
                let e = self.expr()?;
                if self.next() != Some(Tok::RP) {
                    return Err("expected ')'".into());
                }
                Ok(e)
            }
            Some(t) => Err(format!("unexpected {t:?}")),
            None => Err("unexpected end of expression".into()),
        }
    }
}

pub fn parse_expr(s: &str) -> Result<Expr, String> {
    let t = lex(s)?;
    if t.is_empty() {
        return Err("empty expression".into());
    }
    let mut p = Parser { t, i: 0 };
    let e = p.expr()?;
    if p.i < p.t.len() {
        return Err(format!("unexpected trailing input in “{s}”"));
    }
    Ok(e)
}

/// Helper functions the evaluator implements (anything else marks a template unsupported).
const FUNCS: &[&str] = &[
    "contains", "contains_all", "contains_any", "starts_with", "ends_with", "line_starts_with", "line_ends_with", "len", "to_lower", "tolower", "to_upper", "toupper", "trim", "trim_left",
    "trim_right", "trim_space", "trim_prefix", "trim_suffix", "replace", "replace_regex", "regex", "reverse", "repeat", "concat", "join", "base64", "base64_decode", "base64_py", "url_encode",
    "url_decode", "hex_encode", "hex_decode", "html_escape", "html_unescape", "md5", "sha1", "sha256", "sha512", "mmh3", "hmac", "rand_base", "rand_char", "rand_int", "rand_text_alpha",
    "rand_text_alphanumeric", "rand_text_numeric", "unix_time", "date_time", "to_string", "to_number", "dec_to_hex", "hex_to_dec", "compare_versions", "json_minify", "json_prettify", "substr",
    "wait_for", "print_debug", "remove_bad_chars", "to_title", "index", "split",
];

fn calls_in(e: &Expr, out: &mut Vec<String>) {
    match e {
        Expr::Call(n, a) => {
            out.push(n.clone());
            a.iter().for_each(|x| calls_in(x, out));
        }
        Expr::Not(x) | Expr::Neg(x) => calls_in(x, out),
        Expr::Bin(_, a, b) => {
            calls_in(a, out);
            calls_in(b, out);
        }
        Expr::Tern(a, b, c) => {
            calls_in(a, out);
            calls_in(b, out);
            calls_in(c, out);
        }
        _ => {}
    }
}

fn check_funcs(e: &Expr) -> Result<(), String> {
    let mut names = Vec::new();
    calls_in(e, &mut names);
    match names.iter().find(|n| !FUNCS.contains(&n.as_str())) {
        Some(n) => Err(format!("DSL helper {n}() is not supported")),
        None => Ok(()),
    }
}

pub type Env<'a> = dyn Fn(&str) -> Option<Val> + 'a;

pub fn eval(e: &Expr, env: &Env) -> Result<Val, String> {
    Ok(match e {
        Expr::Lit(v) => v.clone(),
        Expr::Var(n) => env(n).ok_or_else(|| format!("unresolved variable {n}"))?,
        Expr::Not(x) => Val::Bool(!eval(x, env)?.truthy()),
        Expr::Neg(x) => Val::Num(-eval(x, env)?.num().ok_or("not a number")?),
        Expr::Tern(c, a, b) => {
            if eval(c, env)?.truthy() {
                eval(a, env)?
            } else {
                eval(b, env)?
            }
        }
        Expr::Bin(Op::Or, a, b) => Val::Bool(eval(a, env).map(|v| v.truthy()).unwrap_or(false) || eval(b, env)?.truthy()),
        Expr::Bin(Op::And, a, b) => Val::Bool(eval(a, env)?.truthy() && eval(b, env)?.truthy()),
        Expr::Bin(op, a, b) => binop(*op, eval(a, env)?, eval(b, env)?)?,
        Expr::Call(name, args) => {
            let vals: Vec<Val> = args.iter().map(|a| eval(a, env)).collect::<Result<_, _>>()?;
            call(name, &vals)?
        }
    })
}

fn nums(x: &Val, y: &Val) -> Option<(f64, f64)> {
    let numeric = matches!(x, Val::Num(_)) || matches!(y, Val::Num(_));
    if numeric {
        Some((x.num()?, y.num()?))
    } else {
        None
    }
}

fn binop(op: Op, x: Val, y: Val) -> Result<Val, String> {
    Ok(match op {
        Op::Eq => Val::Bool(match nums(&x, &y) {
            Some((a, b)) => a == b,
            None => x.text() == y.text(),
        }),
        Op::Ne => Val::Bool(match nums(&x, &y) {
            Some((a, b)) => a != b,
            None => x.text() != y.text(),
        }),
        Op::Lt | Op::Le | Op::Gt | Op::Ge => {
            let ord = match (x.num(), y.num()) {
                (Some(a), Some(b)) => a.partial_cmp(&b).unwrap_or(std::cmp::Ordering::Equal),
                _ => x.text().cmp(&y.text()),
            };
            Val::Bool(match op {
                Op::Lt => ord.is_lt(),
                Op::Le => ord.is_le(),
                Op::Gt => ord.is_gt(),
                _ => ord.is_ge(),
            })
        }
        Op::ReMatch | Op::ReNot => {
            let re = cached_regex(&y.text())?;
            Val::Bool(re.is_match(&x.text()) == (op == Op::ReMatch))
        }
        Op::Add => match (&x, &y) {
            (Val::Num(a), Val::Num(b)) => Val::Num(a + b),
            _ => Val::Str(format!("{}{}", x.text(), y.text())),
        },
        Op::Sub | Op::Mul | Op::Div | Op::Mod => {
            let a = x.num().ok_or("not a number")?;
            let b = y.num().ok_or("not a number")?;
            Val::Num(match op {
                Op::Sub => a - b,
                Op::Mul => a * b,
                Op::Div => {
                    if b == 0.0 {
                        return Err("division by zero".into());
                    }
                    a / b
                }
                _ => {
                    if b == 0.0 {
                        return Err("division by zero".into());
                    }
                    a % b
                }
            })
        }
        Op::Or | Op::And => unreachable!(),
    })
}

/// Regexes built at run time (DSL `regex()`, `=~`, templated patterns) are cached.
fn cached_regex(p: &str) -> Result<Regex, String> {
    static CACHE: std::sync::OnceLock<Mutex<HashMap<String, Regex>>> = std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(r) = cache.lock().get(p) {
        return Ok(r.clone());
    }
    let r = RegexBuilder::new(p).size_limit(1 << 23).build().map_err(|e| e.to_string())?;
    let mut c = cache.lock();
    if c.len() > 4000 {
        c.clear();
    }
    c.insert(p.to_string(), r.clone());
    Ok(r)
}

// ---- helpers used by the DSL

fn rnd() -> u64 {
    static S: AtomicU64 = AtomicU64::new(0);
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos() as u64;
    let mut z = S.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed).wrapping_add(t);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn rand_from(charset: &str, n: usize) -> String {
    let cs: Vec<char> = charset.chars().collect();
    if cs.is_empty() {
        return String::new();
    }
    (0..n.min(4096)).map(|_| cs[(rnd() % cs.len() as u64) as usize]).collect()
}

const ALNUM: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const ALPHA: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    let s = s.strip_prefix("0x").unwrap_or(&s);
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

fn url_encode(s: &str) -> String {
    let mut o = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => o.push(b as char),
            b' ' => o.push('+'),
            _ => o.push_str(&format!("%{b:02X}")),
        }
    }
    o
}

fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut o = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => {
                o.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < b.len() && b[i + 1].is_ascii_hexdigit() && b[i + 2].is_ascii_hexdigit() => {
                let hv = |c: u8| (c as char).to_digit(16).unwrap_or(0) as u8;
                o.push(hv(b[i + 1]) * 16 + hv(b[i + 2]));
                i += 3;
            }
            c => {
                o.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&o).into_owned()
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&#34;").replace('\'', "&#39;")
}

fn html_unescape(s: &str) -> String {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"&(#[0-9]+|#[xX][0-9a-fA-F]+|[a-zA-Z]+);").unwrap());
    re.replace_all(s, |c: &regex::Captures| {
        let e = &c[1];
        let ch = if let Some(h) = e.strip_prefix("#x").or_else(|| e.strip_prefix("#X")) {
            u32::from_str_radix(h, 16).ok().and_then(char::from_u32)
        } else if let Some(d) = e.strip_prefix('#') {
            d.parse::<u32>().ok().and_then(char::from_u32)
        } else {
            match e {
                "lt" => Some('<'),
                "gt" => Some('>'),
                "amp" => Some('&'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some('\u{a0}'),
                _ => None,
            }
        };
        ch.map(|c| c.to_string()).unwrap_or_else(|| c[0].to_string())
    })
    .into_owned()
}

/// MurmurHash3 x86 32-bit (seed 0), as used for Shodan-style favicon hashes.
pub fn mmh3(data: &[u8]) -> i32 {
    let (c1, c2) = (0xcc9e_2d51u32, 0x1b87_3593u32);
    let mut h = 0u32;
    let chunks = data.chunks_exact(4);
    let tail = chunks.remainder();
    for ch in chunks {
        let mut k = u32::from_le_bytes([ch[0], ch[1], ch[2], ch[3]]);
        k = k.wrapping_mul(c1).rotate_left(15).wrapping_mul(c2);
        h ^= k;
        h = h.rotate_left(13).wrapping_mul(5).wrapping_add(0xe654_6b64);
    }
    let mut k = 0u32;
    if tail.len() >= 3 {
        k ^= (tail[2] as u32) << 16;
    }
    if tail.len() >= 2 {
        k ^= (tail[1] as u32) << 8;
    }
    if !tail.is_empty() {
        k ^= tail[0] as u32;
        k = k.wrapping_mul(c1).rotate_left(15).wrapping_mul(c2);
        h ^= k;
    }
    h ^= data.len() as u32;
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^= h >> 16;
    h as i32
}

/// Python's base64.encodebytes: newline every 76 characters and at the end.
fn base64_py(b: &[u8]) -> String {
    let s = base64::engine::general_purpose::STANDARD.encode(b);
    let mut o = String::with_capacity(s.len() + s.len() / 76 + 1);
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && i % 76 == 0 {
            o.push('\n');
        }
        o.push(ch);
    }
    o.push('\n');
    o
}

fn ver_parts(v: &str) -> Vec<u64> {
    v.trim()
        .trim_start_matches(['v', 'V'])
        .split(['.', '-', '_', '+'])
        .map(|p| p.chars().take_while(|c| c.is_ascii_digit()).collect::<String>().parse().unwrap_or(0))
        .collect()
}

fn ver_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    let (x, y) = (ver_parts(a), ver_parts(b));
    for i in 0..x.len().max(y.len()) {
        let o = x.get(i).unwrap_or(&0).cmp(y.get(i).unwrap_or(&0));
        if o.is_ne() {
            return o;
        }
    }
    std::cmp::Ordering::Equal
}

fn version_ok(v: &str, constraint: &str) -> bool {
    let c = constraint.trim();
    if c.is_empty() {
        return true;
    }
    let (op, rest) = ["<=", ">=", "!=", "==", "<", ">", "="].iter().find(|o| c.starts_with(**o)).map(|o| (*o, &c[o.len()..])).unwrap_or(("=", c));
    let o = ver_cmp(v, rest.trim());
    match op {
        "<=" => o.is_le(),
        ">=" => o.is_ge(),
        "<" => o.is_lt(),
        ">" => o.is_gt(),
        "!=" => o.is_ne(),
        _ => o.is_eq(),
    }
}

/// Days since 1970-01-01 → (year, month, day).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn date_time(fmt: &str, ts: Option<i64>) -> String {
    let t = ts.unwrap_or_else(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs() as i64);
    let (y, mo, d) = civil(t.div_euclid(86_400));
    let s = t.rem_euclid(86_400);
    let (hh, mm, ss) = (s / 3600, (s % 3600) / 60, s % 60);
    fmt.replace("%Y", &format!("{y:04}"))
        .replace("%M", &format!("{mo:02}"))
        .replace("%D", &format!("{d:02}"))
        .replace("%H", &format!("{hh:02}"))
        .replace("%m", &format!("{mm:02}"))
        .replace("%S", &format!("{ss:02}"))
        .replace("2006", &format!("{y:04}"))
        .replace("01", &format!("{mo:02}"))
        .replace("02", &format!("{d:02}"))
        .replace("15", &format!("{hh:02}"))
        .replace("04", &format!("{mm:02}"))
        .replace("05", &format!("{ss:02}"))
}

fn call(name: &str, a: &[Val]) -> Result<Val, String> {
    let s = |i: usize| -> Result<String, String> { a.get(i).map(|v| v.text()).ok_or_else(|| format!("{name}(): missing argument {}", i + 1)) };
    let n = |i: usize| -> Result<f64, String> { a.get(i).and_then(|v| v.num()).ok_or_else(|| format!("{name}(): argument {} is not a number", i + 1)) };
    let by = |i: usize| -> Result<Vec<u8>, String> { a.get(i).map(|v| v.bytes()).ok_or_else(|| format!("{name}(): missing argument {}", i + 1)) };
    let rest = |from: usize| -> Vec<String> { a.iter().skip(from).map(|v| v.text()).collect() };
    let digest = |out: Vec<u8>| Val::Str(hex_encode(&out));
    Ok(match name {
        "contains" => Val::Bool(s(0)?.contains(&s(1)?)),
        "contains_all" => {
            let h = s(0)?;
            Val::Bool(rest(1).iter().all(|x| h.contains(x.as_str())))
        }
        "contains_any" => {
            let h = s(0)?;
            Val::Bool(rest(1).iter().any(|x| h.contains(x.as_str())))
        }
        "starts_with" => {
            let h = s(0)?;
            Val::Bool(rest(1).iter().any(|x| h.starts_with(x.as_str())))
        }
        "ends_with" => {
            let h = s(0)?;
            Val::Bool(rest(1).iter().any(|x| h.ends_with(x.as_str())))
        }
        "line_starts_with" => {
            let h = s(0)?;
            let r = rest(1);
            Val::Bool(h.lines().any(|l| r.iter().any(|x| l.starts_with(x.as_str()))))
        }
        "line_ends_with" => {
            let h = s(0)?;
            let r = rest(1);
            Val::Bool(h.lines().any(|l| r.iter().any(|x| l.ends_with(x.as_str()))))
        }
        "len" => Val::Num(by(0)?.len() as f64),
        "to_lower" | "tolower" => Val::Str(s(0)?.to_lowercase()),
        "to_upper" | "toupper" => Val::Str(s(0)?.to_uppercase()),
        "to_title" => Val::Str(s(0)?.split(' ').map(|w| { let mut c = w.chars(); c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default() }).collect::<Vec<_>>().join(" ")),
        "trim" => {
            let cut = s(1)?;
            Val::Str(s(0)?.trim_matches(|c| cut.contains(c)).to_string())
        }
        "trim_left" => {
            let cut = s(1)?;
            Val::Str(s(0)?.trim_start_matches(|c| cut.contains(c)).to_string())
        }
        "trim_right" => {
            let cut = s(1)?;
            Val::Str(s(0)?.trim_end_matches(|c| cut.contains(c)).to_string())
        }
        "trim_space" => Val::Str(s(0)?.trim().to_string()),
        "trim_prefix" => {
            let x = s(0)?;
            let p = s(1)?;
            Val::Str(x.strip_prefix(p.as_str()).unwrap_or(&x).to_string())
        }
        "trim_suffix" => {
            let x = s(0)?;
            let p = s(1)?;
            Val::Str(x.strip_suffix(p.as_str()).unwrap_or(&x).to_string())
        }
        "replace" => Val::Str(s(0)?.replace(&s(1)?, &s(2)?)),
        "replace_regex" => Val::Str(cached_regex(&s(1)?)?.replace_all(&s(0)?, s(2)?.as_str()).into_owned()),
        "regex" => Val::Bool(cached_regex(&s(0)?)?.is_match(&s(1)?)),
        "reverse" => Val::Str(s(0)?.chars().rev().collect()),
        "repeat" => Val::Str(s(0)?.repeat((n(1)?.max(0.0) as usize).min(100_000))),
        "concat" => Val::Str(rest(0).concat()),
        "join" => Val::Str(rest(1).join(&s(0)?)),
        "split" => Val::Str(s(0)?.split(&s(1)?).next().unwrap_or("").to_string()),
        "index" => Val::Str(s(0)?.split(',').nth(n(1)?.max(0.0) as usize).unwrap_or("").to_string()),
        "remove_bad_chars" => {
            let bad = s(1)?;
            Val::Str(s(0)?.chars().filter(|c| !bad.contains(*c)).collect())
        }
        "substr" => {
            let x: Vec<char> = s(0)?.chars().collect();
            let st = (n(1)?.max(0.0) as usize).min(x.len());
            let en = a.get(2).and_then(|v| v.num()).map(|e| (e.max(0.0) as usize).min(x.len())).unwrap_or(x.len()).max(st);
            Val::Str(x[st..en].iter().collect())
        }
        "base64" => Val::Str(base64::engine::general_purpose::STANDARD.encode(by(0)?)),
        "base64_py" => Val::Str(base64_py(&by(0)?)),
        "base64_decode" => {
            let x = s(0)?;
            let t = x.trim();
            let b = base64::engine::general_purpose::STANDARD
                .decode(t)
                .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(t.trim_end_matches('=')))
                .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(t.trim_end_matches('=')))
                .map_err(|e| e.to_string())?;
            Val::Str(String::from_utf8_lossy(&b).into_owned())
        }
        "url_encode" => Val::Str(url_encode(&s(0)?)),
        "url_decode" => Val::Str(url_decode(&s(0)?)),
        "hex_encode" => Val::Str(hex_encode(&by(0)?)),
        "hex_decode" => Val::Str(String::from_utf8_lossy(&hex_decode(&s(0)?).ok_or("invalid hex")?).into_owned()),
        "html_escape" => Val::Str(html_escape(&s(0)?)),
        "html_unescape" => Val::Str(html_unescape(&s(0)?)),
        "md5" => digest(md5::Md5::digest(by(0)?).to_vec()),
        "sha1" => digest(sha1::Sha1::digest(by(0)?).to_vec()),
        "sha256" => digest(sha2::Sha256::digest(by(0)?).to_vec()),
        "sha512" => digest(sha2::Sha512::digest(by(0)?).to_vec()),
        "mmh3" => Val::Str(mmh3(&by(0)?).to_string()),
        "hmac" => {
            use hmac::{Hmac, Mac};
            let (alg, data, key) = (s(0)?.to_ascii_lowercase(), s(1)?, s(2)?);
            let out = match alg.as_str() {
                "sha1" => {
                    let mut m = Hmac::<sha1::Sha1>::new_from_slice(key.as_bytes()).map_err(|e| e.to_string())?;
                    m.update(data.as_bytes());
                    m.finalize().into_bytes().to_vec()
                }
                "sha512" => {
                    let mut m = Hmac::<sha2::Sha512>::new_from_slice(key.as_bytes()).map_err(|e| e.to_string())?;
                    m.update(data.as_bytes());
                    m.finalize().into_bytes().to_vec()
                }
                _ => {
                    let mut m = Hmac::<sha2::Sha256>::new_from_slice(key.as_bytes()).map_err(|e| e.to_string())?;
                    m.update(data.as_bytes());
                    m.finalize().into_bytes().to_vec()
                }
            };
            digest(out)
        }
        "rand_base" => {
            let len = n(0).unwrap_or(8.0) as usize;
            let cs = a.get(1).map(|v| v.text()).filter(|c| !c.is_empty()).unwrap_or_else(|| ALNUM.to_string());
            Val::Str(rand_from(&cs, len))
        }
        "rand_char" => {
            let cs = a.first().map(|v| v.text()).filter(|c| !c.is_empty()).unwrap_or_else(|| ALNUM.to_string());
            Val::Str(rand_from(&cs, 1))
        }
        "rand_int" => {
            let lo = a.first().and_then(|v| v.num()).unwrap_or(0.0) as i64;
            let hi = a.get(1).and_then(|v| v.num()).unwrap_or(i32::MAX as f64) as i64;
            let span = (hi - lo).max(1) as u64;
            Val::Num((lo + (rnd() % span) as i64) as f64)
        }
        "rand_text_alpha" | "rand_text_alphanumeric" | "rand_text_numeric" => {
            let base = match name {
                "rand_text_alpha" => ALPHA,
                "rand_text_numeric" => DIGITS,
                _ => ALNUM,
            };
            let bad = a.get(1).map(|v| v.text()).unwrap_or_default();
            let cs: String = base.chars().filter(|c| !bad.contains(*c)).collect();
            Val::Str(rand_from(&cs, n(0).unwrap_or(8.0) as usize))
        }
        "unix_time" => {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs() as f64;
            Val::Num(now + a.first().and_then(|v| v.num()).unwrap_or(0.0))
        }
        "date_time" => Val::Str(date_time(&s(0)?, a.get(1).and_then(|v| v.num()).map(|x| x as i64))),
        "to_string" => Val::Str(s(0)?),
        "to_number" => Val::Num(n(0)?),
        "dec_to_hex" => Val::Str(format!("{:x}", n(0)? as i64)),
        "hex_to_dec" => Val::Num(i64::from_str_radix(s(0)?.trim().trim_start_matches("0x"), 16).map_err(|e| e.to_string())? as f64),
        "compare_versions" => {
            let v = s(0)?;
            Val::Bool(rest(1).iter().flat_map(|c| c.split(',').map(str::to_string).collect::<Vec<_>>()).all(|c| version_ok(&v, &c)))
        }
        "json_minify" => Val::Str(serde_json::from_str::<serde_json::Value>(&s(0)?).map_err(|e| e.to_string())?.to_string()),
        "json_prettify" => Val::Str(serde_json::to_string_pretty(&serde_json::from_str::<serde_json::Value>(&s(0)?).map_err(|e| e.to_string())?).unwrap_or_default()),
        "wait_for" | "print_debug" => Val::Bool(true),
        _ => return Err(format!("unknown helper {name}()")),
    })
}

/// Index of the `}}` closing a placeholder (ignores braces inside quoted strings).
fn find_close(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    let mut q: Option<u8> = None;
    let mut i = 0;
    while i + 1 < b.len() && i < 4000 {
        let c = b[i];
        match q {
            Some(qc) => {
                if c == b'\\' {
                    i += 1;
                } else if c == qc {
                    q = None;
                }
            }
            None => {
                if c == b'"' || c == b'\'' {
                    q = Some(c);
                } else if c == b'}' && b[i + 1] == b'}' {
                    return Some(i);
                }
            }
        }
        i += 1;
    }
    None
}

/// Replaces `{{…}}` placeholders: a known variable, or a DSL expression that evaluates.
/// Anything unresolved is kept as written.
pub fn expand(s: &str, env: &Env) -> String {
    if !s.contains("{{") {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 32);
    let mut rest = s;
    while let Some(i) = rest.find("{{") {
        out.push_str(&rest[..i]);
        let after = &rest[i + 2..];
        match find_close(after) {
            Some(j) => {
                let inner = after[..j].trim();
                let v = env(inner).or_else(|| parse_expr(inner).ok().and_then(|e| eval(&e, env).ok()));
                match v {
                    Some(v) => out.push_str(&v.text()),
                    None => out.push_str(&rest[i..i + 2 + j + 2]),
                }
                rest = &after[j + 2..];
            }
            None => {
                out.push_str("{{");
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

fn placeholders(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(i) = rest.find("{{") {
        let after = &rest[i + 2..];
        match find_close(after) {
            Some(j) => {
                out.push(after[..j].trim().to_string());
                rest = &after[j + 2..];
            }
            None => break,
        }
    }
    out
}

/// jq subset for json extractors: `.a.b`, `.a[0]`, `.a[]`, `.[]`, `.["k"]`, pipes.
fn jq(q: &str, v: &serde_json::Value) -> Vec<serde_json::Value> {
    let mut cur = vec![v.clone()];
    for stage in q.split('|') {
        cur = cur.iter().flat_map(|x| jq_path(stage.trim(), x)).collect();
        if cur.is_empty() {
            break;
        }
    }
    cur
}

fn jq_path(p: &str, v: &serde_json::Value) -> Vec<serde_json::Value> {
    use serde_json::Value as J;
    if p == "." || p.is_empty() {
        return vec![v.clone()];
    }
    let key = |vals: Vec<J>, k: &str| -> Vec<J> { vals.into_iter().filter_map(|x| x.get(k).cloned()).filter(|x| !x.is_null()).collect() };
    let mut cur = vec![v.clone()];
    let b = p.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'.' => {
                i += 1;
                if i < b.len() && b[i] == b'[' {
                    continue;
                }
                if i < b.len() && b[i] == b'"' {
                    let end = p[i + 1..].find('"').map(|e| i + 1 + e).unwrap_or(p.len());
                    cur = key(cur, &p[i + 1..end]);
                    i = end + 1;
                } else {
                    let st = i;
                    while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'$' || b[i] == b'-') {
                        i += 1;
                    }
                    if i == st {
                        return Vec::new();
                    }
                    cur = key(cur, &p[st..i]);
                }
                if i < b.len() && b[i] == b'?' {
                    i += 1;
                }
            }
            b'[' => {
                let Some(close) = p[i..].find(']').map(|c| i + c) else { return Vec::new() };
                let inner = p[i + 1..close].trim();
                if inner.is_empty() {
                    cur = cur
                        .into_iter()
                        .flat_map(|x| match x {
                            J::Array(a) => a,
                            J::Object(o) => o.into_iter().map(|(_, v)| v).collect(),
                            _ => Vec::new(),
                        })
                        .collect();
                } else if inner.starts_with('"') {
                    cur = key(cur, inner.trim_matches('"'));
                } else if let Ok(n) = inner.parse::<i64>() {
                    cur = cur
                        .into_iter()
                        .filter_map(|x| match x {
                            J::Array(a) => {
                                let idx = if n < 0 { a.len() as i64 + n } else { n };
                                a.get(idx.max(0) as usize).cloned()
                            }
                            _ => None,
                        })
                        .collect();
                } else {
                    return Vec::new();
                }
                i = close + 1;
                if i < b.len() && b[i] == b'?' {
                    i += 1;
                }
            }
            b' ' => i += 1,
            _ => return Vec::new(),
        }
    }
    cur
}

// =========================================================================== templates

#[derive(Clone, Copy, PartialEq, Debug)]
enum Attack {
    Battering,
    Pitchfork,
    Cluster,
}

#[derive(Debug)]
enum Pat {
    Re(Regex),
    Tpl(String),
}

#[derive(Debug, PartialEq)]
enum MKind {
    Word,
    Regex,
    Status,
    Size,
    Binary,
    Dsl,
}

#[derive(Debug)]
struct NMatcher {
    kind: MKind,
    part: String,
    words: Vec<String>,
    regex: Vec<Pat>,
    status: Vec<u16>,
    size: Vec<usize>,
    binary: Vec<Vec<u8>>,
    dsl: Vec<Expr>,
    and: bool,
    negative: bool,
    ci: bool,
    internal: bool,
    name: Option<String>,
    hex: bool,
}

#[derive(Debug, PartialEq)]
enum XKind {
    Regex,
    Kval,
    Json,
    Dsl,
}

#[derive(Debug)]
struct NExtractor {
    kind: XKind,
    name: Option<String>,
    part: String,
    regex: Vec<Regex>,
    group: usize,
    keys: Vec<String>,
    json: Vec<String>,
    dsl: Vec<Expr>,
    internal: bool,
}

#[derive(Debug, Clone)]
enum PayloadSrc {
    Inline(Vec<String>),
    File(String),
}

#[derive(Debug, Clone)]
enum Item {
    Path(String),
    Raw(String),
}

#[derive(Debug)]
struct HttpReq {
    method: String,
    items: Vec<Item>,
    headers: Vec<(String, String)>,
    body: String,
    payloads: Vec<(String, PayloadSrc)>,
    attack: Attack,
    matchers: Vec<NMatcher>,
    and: bool,
    extractors: Vec<NExtractor>,
    stop_first: bool,
    req_condition: bool,
    redirects: bool,
    host_redirects: bool,
    max_redirects: u32,
    unsafe_raw: bool,
    disable_cookie: bool,
    uses_oob: bool,
    match_oob: bool,
}

#[derive(Debug)]
pub struct Template {
    pub id: String,
    pub name: String,
    pub severity: String,
    pub author: String,
    pub tags: Vec<String>,
    pub description: String,
    pub remediation: String,
    pub references: Vec<String>,
    pub classification: Vec<(String, String)>,
    variables: Vec<(String, String)>,
    requests: Vec<HttpReq>,
    stop_first: bool,
    file: PathBuf,
    root: PathBuf,
}

fn ys(v: &Y) -> Option<String> {
    match v {
        Y::String(s) => Some(s.clone()),
        Y::Number(n) => Some(n.to_string()),
        Y::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}
fn gs(v: &Y, k: &str) -> Option<String> {
    v.get(k).and_then(ys)
}
fn gb(v: &Y, k: &str) -> bool {
    match v.get(k) {
        Some(Y::Bool(b)) => *b,
        Some(Y::String(s)) => s == "true",
        _ => false,
    }
}
fn glist(v: &Y, k: &str) -> Vec<String> {
    match v.get(k) {
        Some(Y::Sequence(s)) => s.iter().filter_map(ys).collect(),
        Some(x) => ys(x).into_iter().collect(),
        None => Vec::new(),
    }
}
fn csv(v: &Y, k: &str) -> Vec<String> {
    glist(v, k).iter().flat_map(|s| s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect::<Vec<_>>()).collect()
}

const PROTOCOLS: &[&str] = &["dns", "file", "network", "tcp", "headless", "ssl", "websocket", "whois", "code", "javascript"];

/// Light metadata of a template file (also for unsupported ones).
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Meta {
    pub key: String,
    pub id: String,
    pub name: String,
    pub severity: String,
    pub author: String,
    pub tags: Vec<String>,
    pub protocol: String,
    pub supported: bool,
    pub reason: Option<String>,
    pub requests: usize,
    pub cve: String,
    pub source: String,
    /// uses {{interactsh-url}} (needs the OOB listener)
    pub oob: bool,
    pub custom: bool,
}

fn severity_of(s: &str) -> Severity {
    match s.to_ascii_lowercase().as_str() {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" => Severity::Medium,
        "low" => Severity::Low,
        _ => Severity::Info,
    }
}

fn compile_re(p: &str, ci: bool) -> Result<Regex, String> {
    RegexBuilder::new(p).case_insensitive(ci).size_limit(1 << 23).build().map_err(|e| {
        let e = e.to_string();
        format!("regex not supported: {}", e.lines().last().unwrap_or(&e).trim())
    })
}

fn check_placeholders(s: &str) -> Result<(), String> {
    for p in placeholders(s) {
        if p.contains('(') {
            if let Ok(e) = parse_expr(&p) {
                check_funcs(&e)?;
            }
        }
    }
    Ok(())
}

fn parse_matcher(m: &Y, light: bool) -> Result<NMatcher, String> {
    let ty = gs(m, "type").unwrap_or_default().to_ascii_lowercase();
    let kind = match ty.as_str() {
        "word" => MKind::Word,
        "regex" => MKind::Regex,
        "status" => MKind::Status,
        "size" => MKind::Size,
        "binary" => MKind::Binary,
        "dsl" => MKind::Dsl,
        "xpath" => return Err("xpath matchers are not supported".into()),
        "" => return Err("matcher without a type".into()),
        o => return Err(format!("{o} matchers are not supported")),
    };
    let ci = gb(m, "case-insensitive");
    let mut regex = Vec::new();
    for p in glist(m, "regex") {
        regex.push(if p.contains("{{") || light { Pat::Tpl(p) } else { Pat::Re(compile_re(&p, ci)?) });
    }
    let mut dsl = Vec::new();
    for d in glist(m, "dsl") {
        let e = parse_expr(&d).map_err(|e| format!("DSL: {e}"))?;
        check_funcs(&e)?;
        dsl.push(e);
    }
    let mut binary = Vec::new();
    for b in glist(m, "binary") {
        binary.push(hex_decode(&b).ok_or("binary matcher: invalid hex")?);
    }
    let words = glist(m, "words");
    for w in &words {
        check_placeholders(w)?;
    }
    let out = NMatcher {
        part: gs(m, "part").unwrap_or_else(|| "body".into()).to_ascii_lowercase(),
        words,
        regex,
        status: glist(m, "status").iter().filter_map(|s| s.parse().ok()).collect(),
        size: glist(m, "size").iter().filter_map(|s| s.parse().ok()).collect(),
        binary,
        dsl,
        and: gs(m, "condition").map_or(false, |c| c.eq_ignore_ascii_case("and")),
        negative: gb(m, "negative"),
        ci,
        internal: gb(m, "internal"),
        name: gs(m, "name"),
        hex: gs(m, "encoding").map_or(false, |e| e.eq_ignore_ascii_case("hex")),
        kind,
    };
    let empty = match out.kind {
        MKind::Word => out.words.is_empty(),
        MKind::Regex => out.regex.is_empty(),
        MKind::Status => out.status.is_empty(),
        MKind::Size => out.size.is_empty(),
        MKind::Binary => out.binary.is_empty(),
        MKind::Dsl => out.dsl.is_empty(),
    };
    if empty {
        return Err(format!("{ty} matcher has no values"));
    }
    Ok(out)
}

fn parse_extractor(x: &Y, light: bool) -> Result<Option<NExtractor>, String> {
    let ty = gs(x, "type").unwrap_or_default().to_ascii_lowercase();
    let kind = match ty.as_str() {
        "regex" => XKind::Regex,
        "kval" => XKind::Kval,
        "json" => XKind::Json,
        "dsl" => XKind::Dsl,
        "xpath" => {
            // an internal xpath extractor feeds later requests: without it the template can't work
            if gb(x, "internal") {
                return Err("xpath extractors are not supported".into());
            }
            return Ok(None);
        }
        o => return Err(format!("{o} extractors are not supported")),
    };
    let ci = gb(x, "case-insensitive");
    let mut regex = Vec::new();
    if !light {
        for p in glist(x, "regex") {
            regex.push(compile_re(&p, ci)?);
        }
    }
    let mut dsl = Vec::new();
    for d in glist(x, "dsl") {
        let e = parse_expr(&d).map_err(|e| format!("DSL: {e}"))?;
        check_funcs(&e)?;
        dsl.push(e);
    }
    Ok(Some(NExtractor {
        kind,
        name: gs(x, "name"),
        part: gs(x, "part").unwrap_or_else(|| "body".into()).to_ascii_lowercase(),
        regex,
        group: gs(x, "group").and_then(|g| g.parse().ok()).unwrap_or(0),
        keys: glist(x, "kval"),
        json: glist(x, "json"),
        dsl,
        internal: gb(x, "internal"),
    }))
}

fn parse_request(r: &Y, light: bool) -> Result<HttpReq, String> {
    if r.get("fuzzing").is_some() {
        return Err("DAST fuzzing rules are not supported".into());
    }
    let mut items: Vec<Item> = glist(r, "path").into_iter().map(Item::Path).collect();
    items.extend(glist(r, "raw").into_iter().map(Item::Raw));
    if items.is_empty() {
        return Err("request has no path or raw".into());
    }
    let mut headers = Vec::new();
    if let Some(Y::Mapping(m)) = r.get("headers") {
        for (k, v) in m {
            if let (Some(k), Some(v)) = (ys(k), ys(v)) {
                headers.push((k, v));
            }
        }
    }
    let mut payloads = Vec::new();
    if let Some(Y::Mapping(m)) = r.get("payloads") {
        for (k, v) in m {
            let Some(k) = ys(k) else { continue };
            let src = match v {
                Y::Sequence(s) => PayloadSrc::Inline(s.iter().filter_map(ys).collect()),
                other => match ys(other) {
                    Some(s) if s.contains('\n') => PayloadSrc::Inline(s.lines().map(str::to_string).collect()),
                    Some(s) => PayloadSrc::File(s),
                    None => continue,
                },
            };
            payloads.push((k, src));
        }
    }
    let attack = match gs(r, "attack").unwrap_or_default().to_ascii_lowercase().as_str() {
        "pitchfork" => Attack::Pitchfork,
        "clusterbomb" => Attack::Cluster,
        _ => Attack::Battering,
    };
    let mut matchers = Vec::new();
    if let Some(Y::Sequence(ms)) = r.get("matchers") {
        for m in ms {
            matchers.push(parse_matcher(m, light)?);
        }
    }
    let mut extractors = Vec::new();
    if let Some(Y::Sequence(xs)) = r.get("extractors") {
        for x in xs {
            if let Some(e) = parse_extractor(x, light)? {
                extractors.push(e);
            }
        }
    }
    let body = gs(r, "body").unwrap_or_default();
    // placeholders must use helpers we implement
    for it in &items {
        match it {
            Item::Path(s) | Item::Raw(s) => check_placeholders(s)?,
        }
    }
    check_placeholders(&body)?;
    let mut all_text = String::new();
    for it in &items {
        match it {
            Item::Path(s) | Item::Raw(s) => all_text.push_str(s),
        }
    }
    all_text.push_str(&body);
    for (_, v) in &headers {
        all_text.push_str(v);
    }
    let uses_oob = all_text.contains("interactsh-url");
    let match_oob = matchers.iter().any(|m| m.part.starts_with("interactsh") || m.dsl.iter().any(|d| format!("{d:?}").contains("interactsh")));
    Ok(HttpReq {
        method: gs(r, "method").unwrap_or_else(|| "GET".into()).to_ascii_uppercase(),
        items,
        headers,
        body,
        payloads,
        attack,
        matchers,
        and: gs(r, "matchers-condition").map_or(false, |c| c.eq_ignore_ascii_case("and")),
        extractors,
        stop_first: gb(r, "stop-at-first-match"),
        req_condition: gb(r, "req-condition"),
        redirects: gb(r, "redirects"),
        host_redirects: gb(r, "host-redirects"),
        max_redirects: gs(r, "max-redirects").and_then(|m| m.parse().ok()).unwrap_or(10).min(20),
        unsafe_raw: gb(r, "unsafe"),
        disable_cookie: gb(r, "disable-cookie"),
        uses_oob,
        match_oob,
    })
}

struct Parsed {
    meta: Meta,
    template: Result<Template, String>,
}

/// Parses a template file. Err = not a template at all (YAML error / no id).
/// `light` skips compiling regexes (library indexing); runs always parse fully.
fn parse_template(src: &str, file: &Path, root: &Path, key: String, source: &str, light: bool) -> Result<Parsed, String> {
    let doc: Y = serde_yaml::from_str(src).map_err(|e| format!("YAML: {e}"))?;
    let id = gs(&doc, "id").ok_or("not a Nuclei template (no id)")?;
    let info = doc.get("info").cloned().unwrap_or(Y::Null);
    let name = gs(&info, "name").unwrap_or_else(|| id.clone());
    let severity = gs(&info, "severity").unwrap_or_else(|| "info".into()).to_ascii_lowercase();
    let author = csv(&info, "author").join(", ");
    let tags = csv(&info, "tags");
    let classification = match info.get("classification") {
        Some(Y::Mapping(m)) => m.iter().filter_map(|(k, v)| {
            let k = ys(k)?;
            let v = match v {
                Y::Sequence(s) => s.iter().filter_map(ys).collect::<Vec<_>>().join(", "),
                o => ys(o)?,
            };
            (!v.is_empty()).then_some((k, v))
        }).collect(),
        _ => Vec::new(),
    };
    let cve = classification.iter().find(|(k, _)| k == "cve-id").map(|(_, v)| v.to_uppercase()).unwrap_or_default();
    let block = doc.get("http").or_else(|| doc.get("requests"));
    let protocol = if block.is_some() {
        "http".to_string()
    } else if doc.get("workflows").is_some() {
        "workflow".to_string()
    } else {
        PROTOCOLS.iter().find(|p| doc.get(**p).is_some()).map(|p| p.to_string()).unwrap_or_else(|| "unknown".into())
    };
    let mut meta = Meta {
        key,
        id: id.clone(),
        name: name.clone(),
        severity: severity.clone(),
        author: author.clone(),
        tags: tags.clone(),
        protocol: protocol.clone(),
        supported: false,
        reason: None,
        requests: 0,
        cve,
        source: source.to_string(),
        oob: false,
        custom: source == "custom",
    };
    let template = (|| -> Result<Template, String> {
        let Some(block) = block else {
            return Err(match protocol.as_str() {
                "workflow" => "workflows are not supported".to_string(),
                "unknown" => "no request block".to_string(),
                p => format!("{p} templates are not supported (HTTP only)"),
            });
        };
        if PROTOCOLS.iter().any(|p| doc.get(*p).is_some()) {
            return Err("multi-protocol templates are not supported".into());
        }
        if doc.get("flow").is_some() {
            return Err("flow (JavaScript control flow) is not supported".into());
        }
        if gb(&doc, "self-contained") {
            return Err("self-contained (fixed URLs, not your targets)".into());
        }
        let Y::Sequence(reqs) = block else { return Err("http block is not a list".into()) };
        let mut requests = Vec::new();
        for r in reqs {
            if gb(r, "self-contained") {
                return Err("self-contained (fixed URLs, not your targets)".into());
            }
            requests.push(parse_request(r, light)?);
        }
        let mut variables = Vec::new();
        if let Some(Y::Mapping(m)) = doc.get("variables") {
            for (k, v) in m {
                if let (Some(k), Some(v)) = (ys(k), ys(v)) {
                    check_placeholders(&v)?;
                    variables.push((k, v));
                }
            }
        }
        let get_info = |k: &str| gs(&info, k).unwrap_or_default();
        let references = glist(&info, "reference");
        Ok(Template {
            id: id.clone(),
            name: name.clone(),
            severity: severity.clone(),
            author: author.clone(),
            tags: tags.clone(),
            description: get_info("description").trim().to_string(),
            remediation: get_info("remediation").trim().to_string(),
            references,
            classification: classification.clone(),
            variables,
            requests,
            stop_first: gb(&doc, "stop-at-first-match"),
            file: file.to_path_buf(),
            root: root.to_path_buf(),
        })
    })();
    match &template {
        Ok(t) => {
            meta.supported = true;
            meta.requests = t.requests.iter().map(|r| r.items.len()).sum();
            meta.oob = t.requests.iter().any(|r| r.uses_oob);
        }
        Err(e) => meta.reason = Some(e.clone()),
    }
    Ok(Parsed { meta, template })
}

// =========================================================================== execution

/// One scan target (a base URL).
#[derive(Clone, Debug)]
pub struct Input {
    pub target: Target,
    pub base: String,
    pub path: String,
}

impl Input {
    pub fn parse(s: &str) -> Option<Input> {
        let s = s.trim();
        if s.is_empty() || s.starts_with('#') {
            return None;
        }
        let url = if s.contains("://") { s.to_string() } else { format!("{}://{s}", if s.ends_with(":80") { "http" } else { "https" }) };
        let (target, path) = http::parse_absolute(&url)?;
        let p = path.split(['?', '#']).next().unwrap_or("/").trim_end_matches('/').to_string();
        Some(Input { base: format!("{}{}", target.origin(), p), target, path: p })
    }

    fn vars(&self) -> HashMap<String, Val> {
        let origin = self.target.origin();
        let authority = origin.split("://").nth(1).unwrap_or("").to_string();
        let file = self.path.rsplit('/').next().unwrap_or("").to_string();
        let mut v = HashMap::new();
        for (k, x) in [
            ("BaseURL", self.base.clone()),
            ("RootURL", origin.clone()),
            ("Hostname", authority),
            ("Host", self.target.host.clone()),
            ("Port", self.target.port.to_string()),
            ("Path", self.path.clone()),
            ("File", file),
            ("Scheme", self.target.scheme().to_string()),
            ("FQDN", self.target.host.clone()),
            ("Input", self.base.clone()),
        ] {
            v.insert(k.to_string(), Val::Str(x));
        }
        v
    }
}

fn lookup(env: &HashMap<String, Val>) -> impl Fn(&str) -> Option<Val> + '_ {
    move |k: &str| env.get(k).cloned()
}

fn payload_file(t: &Template, p: &str) -> Option<PathBuf> {
    let pp = Path::new(p);
    if pp.is_absolute() {
        return pp.is_file().then(|| pp.to_path_buf());
    }
    let mut dir = t.file.parent().map(Path::to_path_buf);
    while let Some(d) = dir {
        let c = d.join(p);
        if c.is_file() {
            return Some(c);
        }
        if d == t.root || !d.starts_with(&t.root) {
            break;
        }
        dir = d.parent().map(Path::to_path_buf);
    }
    let c = t.root.join(p);
    c.is_file().then_some(c)
}

/// Payload combinations for a request block (empty map when it has none).
fn combos(t: &Template, r: &HttpReq, cap: usize) -> Result<Vec<Vec<(String, String)>>, String> {
    if r.payloads.is_empty() {
        return Ok(vec![Vec::new()]);
    }
    let mut sets: Vec<(String, Vec<String>)> = Vec::new();
    for (k, src) in &r.payloads {
        let vals = match src {
            PayloadSrc::Inline(v) => v.clone(),
            PayloadSrc::File(p) => {
                let f = payload_file(t, p).ok_or_else(|| format!("payload file not found: {p}"))?;
                std::fs::read_to_string(&f).map_err(|e| e.to_string())?.lines().map(|l| l.trim_end_matches('\r').to_string()).filter(|l| !l.is_empty()).take(cap).collect()
            }
        };
        sets.push((k.clone(), vals));
    }
    let mut out: Vec<Vec<(String, String)>> = Vec::new();
    if r.attack == Attack::Cluster && sets.len() > 1 {
        out.push(Vec::new());
        for (k, vals) in &sets {
            let mut next = Vec::new();
            'outer: for o in &out {
                for v in vals {
                    let mut c = o.clone();
                    c.push((k.clone(), v.clone()));
                    next.push(c);
                    if next.len() >= cap {
                        break 'outer;
                    }
                }
            }
            out = next;
        }
    } else {
        let n = sets.iter().map(|(_, v)| v.len()).min().unwrap_or(0).min(cap);
        for i in 0..n {
            out.push(sets.iter().map(|(k, v)| (k.clone(), v[i].clone())).collect());
        }
    }
    Ok(out)
}

fn set_header(lines: &mut Vec<String>, name: &str, value: &str) {
    match lines.iter().skip(1).position(|l| l.split_once(':').map_or(false, |(k, _)| k.trim().eq_ignore_ascii_case(name))) {
        Some(i) => lines[i + 1] = format!("{name}: {value}"),
        None => lines.push(format!("{name}: {value}")),
    }
}

/// Builds request text for one item. Returns (target, text, sanity: true when fully resolved).
fn build_request(r: &HttpReq, item: &Item, env: &HashMap<String, Val>, inp: &Input) -> Result<(Target, String), String> {
    let look = lookup(env);
    match item {
        Item::Path(p) => {
            let url = expand(p, &look);
            let url = if url.starts_with("http://") || url.starts_with("https://") { url } else { format!("{}{}", inp.base, url) };
            let (target, pq) = http::parse_absolute(&url).ok_or_else(|| format!("bad URL {url}"))?;
            let authority = target.origin().split("://").nth(1).unwrap_or("").to_string();
            let mut lines = vec![format!("{} {} HTTP/1.1", r.method, pq), format!("Host: {authority}"), format!("User-Agent: {UA}"), "Accept: */*".into(), "Accept-Language: en".into()];
            for (k, v) in &r.headers {
                set_header(&mut lines, k, &expand(v, &look));
            }
            let body = expand(&r.body, &look);
            Ok((target, format!("{}\r\n\r\n{}", lines.join("\r\n"), body)))
        }
        Item::Raw(raw) => {
            let s = expand(raw, &look);
            let s = s.trim_start_matches(['\r', '\n', ' ', '\t']);
            // drop @annotations (timeout, Host override, tls-sni…) before the request line
            let mut lines = s.lines().peekable();
            while lines.peek().map_or(false, |l| l.trim_start().starts_with('@')) {
                lines.next();
            }
            let rest: Vec<&str> = lines.collect();
            let text = rest.join("\n");
            let (head, body) = match text.find("\n\n") {
                Some(i) => (&text[..i], &text[i + 2..]),
                None => (text.trim_end_matches('\n'), ""),
            };
            let mut hl: Vec<String> = head.lines().map(|l| l.trim_end_matches('\r').to_string()).collect();
            if hl.is_empty() {
                return Err("empty raw request".into());
            }
            let mut target = inp.target.clone();
            let mut parts: Vec<String> = hl[0].split_whitespace().map(str::to_string).collect();
            if parts.len() < 2 {
                return Err(format!("bad request line: {}", hl[0]));
            }
            if parts[1].starts_with("http://") || parts[1].starts_with("https://") {
                let (t, pq) = http::parse_absolute(&parts[1]).ok_or("bad absolute URL")?;
                target = t;
                parts[1] = pq;
            }
            if parts.len() < 3 {
                parts.push("HTTP/1.1".into());
            }
            hl[0] = parts.join(" ");
            if !hl.iter().skip(1).any(|l| l.to_ascii_lowercase().starts_with("host:")) {
                let authority = target.origin().split("://").nth(1).unwrap_or("").to_string();
                hl.insert(1, format!("Host: {authority}"));
            }
            Ok((target, format!("{}\r\n\r\n{}", hl.join("\r\n"), body)))
        }
    }
}

struct Sent {
    target: Target,
    request: Vec<u8>,
    response: Vec<u8>,
    ms: u64,
}

fn resolve_location(cur: &Target, cur_path: &str, loc: &str) -> Option<(Target, String)> {
    let loc = loc.trim();
    if loc.starts_with("http://") || loc.starts_with("https://") {
        return http::parse_absolute(loc);
    }
    if let Some(r) = loc.strip_prefix("//") {
        return http::parse_absolute(&format!("{}://{r}", cur.scheme()));
    }
    if loc.starts_with('/') {
        return Some((cur.clone(), loc.to_string()));
    }
    let dir = cur_path.split('?').next().unwrap_or("/");
    let dir = &dir[..dir.rfind('/').map_or(0, |i| i + 1)];
    Some((cur.clone(), format!("{}{}", if dir.is_empty() { "/" } else { dir }, loc)))
}

async fn send_follow(target: Target, raw: Vec<u8>, timeout: Duration, follow: Option<(u32, bool)>) -> Result<Sent, String> {
    let mut t = target;
    let mut req = raw;
    let mut ms = 0u64;
    let mut hops = 0u32;
    let first_host = t.host.clone();
    loop {
        let ex = crate::client::send(&t, &req, timeout).await.map_err(|e| e.to_string())?;
        ms += ex.duration.as_millis() as u64;
        let status = ex.status;
        if let Some((max, host_only)) = follow {
            if hops < max && matches!(status, 301 | 302 | 303 | 307 | 308) {
                let bs = http::split_head(&ex.response);
                let head = Head::parse(&ex.response[..bs]);
                if let Some(loc) = head.get("location") {
                    let (_, path, q) = http::request_line_parts(&req);
                    let cur_path = if q.is_empty() { path } else { format!("{path}?{q}") };
                    if let Some((nt, pq)) = resolve_location(&t, &cur_path, loc) {
                        if !host_only || nt.host == first_host {
                            let rh = Head::parse(&req[..http::split_head(&req)]);
                            let method = if status == 307 || status == 308 { http::request_line_parts(&req).0 } else { "GET".into() };
                            let authority = nt.origin().split("://").nth(1).unwrap_or("").to_string();
                            let mut lines = vec![format!("{method} {pq} HTTP/1.1"), format!("Host: {authority}"), format!("User-Agent: {UA}"), "Accept: */*".into()];
                            if nt.host == t.host {
                                if let Some(c) = rh.get("cookie") {
                                    lines.push(format!("Cookie: {c}"));
                                }
                            }
                            req = format!("{}\r\n\r\n", lines.join("\r\n")).into_bytes();
                            t = nt;
                            hops += 1;
                            crate::throttle::wait(&t.host).await;
                            continue;
                        }
                    }
                }
            }
        }
        return Ok(Sent { target: t, request: req, response: ex.response, ms });
    }
}

/// DSL variables of one response.
fn response_vars(s: &Sent) -> (HashMap<String, Val>, Vec<u8>) {
    let r = &s.response;
    let bs = http::split_head(r);
    let head = Head::parse(&r[..bs]);
    let (mut body, _) = http::decode_body(&head, &r[bs..]);
    body.truncate(MAX_BODY);
    let head_text = String::from_utf8_lossy(&r[..bs]).into_owned();
    let body_s = String::from_utf8_lossy(&body).into_owned();
    let mut v = HashMap::new();
    for (k, x) in &head.headers {
        let key = k.to_ascii_lowercase().replace('-', "_");
        match v.get_mut(&key) {
            Some(Val::Str(prev)) if key == "set_cookie" => {
                prev.push('\n');
                prev.push_str(x);
            }
            Some(_) => {}
            None => {
                v.insert(key, Val::Str(x.clone()));
            }
        }
    }
    v.insert("all".into(), Val::Str(format!("{head_text}{body_s}")));
    v.insert("body".into(), match std::str::from_utf8(&body) {
        Ok(_) => Val::Str(body_s),
        Err(_) => Val::Bytes(body.clone()),
    });
    v.insert("header".into(), Val::Str(head_text.clone()));
    v.insert("all_headers".into(), Val::Str(head_text));
    v.insert("status_code".into(), Val::Num(http::status_of(r) as f64));
    v.insert("content_length".into(), Val::Num(head.content_length().unwrap_or(body.len()) as f64));
    v.insert("duration".into(), Val::Num(s.ms as f64 / 1000.0));
    v.insert("request".into(), Val::Str(String::from_utf8_lossy(&s.request).into_owned()));
    v.insert("host".into(), Val::Str(s.target.host.clone()));
    let (_, p, q) = http::request_line_parts(&s.request);
    v.insert("matched".into(), Val::Str(format!("{}{}{}", s.target.origin(), p, if q.is_empty() { String::new() } else { format!("?{q}") })));
    (v, body)
}

fn part_value(env: &HashMap<String, Val>, part: &str) -> Option<String> {
    let p = match part {
        "" => "body",
        "response" | "raw" => "all",
        "headers" => "header",
        x => x,
    };
    env.get(p).map(|v| v.text()).or_else(|| {
        // response_1 / raw_2 → all_1 / all_2
        let (base, idx) = p.rsplit_once('_')?;
        idx.parse::<u32>().ok()?;
        let b = match base {
            "response" | "raw" => "all",
            "headers" => "header",
            x => x,
        };
        env.get(&format!("{b}_{idx}")).map(|v| v.text())
    })
}

fn match_matcher(m: &NMatcher, env: &HashMap<String, Val>, body: &[u8]) -> bool {
    let look = lookup(env);
    let res = match m.kind {
        MKind::Status => match env.get("status_code").and_then(|v| v.num()) {
            Some(s) => m.status.iter().any(|x| *x as f64 == s),
            None => return false,
        },
        MKind::Dsl => {
            let mut it = m.dsl.iter().map(|e| eval(e, &look).map(|v| v.truthy()).unwrap_or(false));
            if m.and {
                it.all(|x| x)
            } else {
                it.any(|x| x)
            }
        }
        MKind::Size => {
            let Some(v) = part_value(env, &m.part) else { return false };
            let len = if m.part == "body" || m.part.is_empty() { body.len() } else { v.len() };
            m.size.contains(&len)
        }
        MKind::Binary => {
            let owned;
            let hay: &[u8] = if m.part == "body" {
                body
            } else {
                match part_value(env, &m.part) {
                    Some(v) => {
                        owned = v.into_bytes();
                        &owned
                    }
                    None => return false,
                }
            };
            let mut it = m.binary.iter().map(|b| memchr::memmem::find(hay, b).is_some());
            if m.and {
                it.all(|x| x)
            } else {
                it.any(|x| x)
            }
        }
        MKind::Word => {
            let Some(v) = part_value(env, &m.part) else { return false };
            let hay = if m.ci { v.to_lowercase() } else { v };
            let test = |w: &String| {
                let mut w = expand(w, &look);
                if m.hex {
                    if let Some(b) = hex_decode(&w) {
                        w = String::from_utf8_lossy(&b).into_owned();
                    }
                }
                if m.ci {
                    w = w.to_lowercase();
                }
                hay.contains(&w)
            };
            if m.and {
                m.words.iter().all(test)
            } else {
                m.words.iter().any(test)
            }
        }
        MKind::Regex => {
            let Some(v) = part_value(env, &m.part) else { return false };
            let test = |p: &Pat| match p {
                Pat::Re(r) => r.is_match(&v),
                Pat::Tpl(t) => {
                    let pat = expand(t, &look);
                    let pat = if m.ci { format!("(?i){pat}") } else { pat };
                    cached_regex(&pat).map(|r| r.is_match(&v)).unwrap_or(false)
                }
            };
            if m.and {
                m.regex.iter().all(test)
            } else {
                m.regex.iter().any(test)
            }
        }
    };
    res != m.negative
}

/// (matched, names of the named non-internal matchers that held)
fn block_match(r: &HttpReq, env: &HashMap<String, Val>, body: &[u8]) -> (bool, Vec<String>) {
    if r.matchers.is_empty() {
        return (false, Vec::new());
    }
    let mut names = Vec::new();
    let mut any = false;
    for m in &r.matchers {
        let ok = match_matcher(m, env, body);
        if ok {
            any = true;
            if !m.internal {
                if let Some(n) = &m.name {
                    names.push(n.clone());
                }
            }
        } else if r.and {
            return (false, Vec::new());
        }
    }
    (if r.and { true } else { any }, names)
}

/// Runs the extractors; returns (named values for later requests, values to show).
fn extract(r: &HttpReq, env: &HashMap<String, Val>) -> (Vec<(String, String)>, Vec<String>) {
    let look = lookup(env);
    let mut named = Vec::new();
    let mut shown = Vec::new();
    for x in &r.extractors {
        let mut vals: Vec<String> = Vec::new();
        match x.kind {
            XKind::Regex => {
                if let Some(v) = part_value(env, &x.part) {
                    for re in &x.regex {
                        for c in re.captures_iter(&v).take(50) {
                            if let Some(m) = c.get(x.group) {
                                vals.push(m.as_str().to_string());
                            }
                        }
                    }
                }
            }
            XKind::Kval => {
                let cookies = env.get("set_cookie").map(|v| v.text()).unwrap_or_default();
                for k in &x.keys {
                    let key = k.to_ascii_lowercase().replace('-', "_");
                    if let Some(v) = env.get(&key) {
                        vals.push(v.text());
                        continue;
                    }
                    for line in cookies.lines() {
                        let nv = line.split(';').next().unwrap_or("");
                        if let Some((n, v)) = nv.split_once('=') {
                            if n.trim() == k {
                                vals.push(v.trim().to_string());
                            }
                        }
                    }
                }
            }
            XKind::Json => {
                if let Some(v) = part_value(env, &x.part) {
                    if let Ok(j) = serde_json::from_str::<serde_json::Value>(&v) {
                        for q in &x.json {
                            for o in jq(q, &j) {
                                vals.push(match o {
                                    serde_json::Value::String(s) => s,
                                    other => other.to_string(),
                                });
                            }
                        }
                    }
                }
            }
            XKind::Dsl => {
                for e in &x.dsl {
                    if let Ok(v) = eval(e, &look) {
                        let t = v.text();
                        if !t.is_empty() && t != "false" {
                            vals.push(t);
                        }
                    }
                }
            }
        }
        let mut seen = HashSet::new();
        vals.retain(|v| !v.is_empty() && seen.insert(v.clone()));
        if let (Some(n), Some(first)) = (&x.name, vals.first()) {
            named.push((n.clone(), first.clone()));
        }
        if !x.internal {
            shown.extend(vals.into_iter().take(20));
        }
    }
    (named, shown)
}

struct Finding {
    /// request-log sequence number of the matching request
    seq: Option<u64>,
    matchers: Vec<String>,
    extracted: Vec<String>,
    target: Target,
    request: Vec<u8>,
    response: Vec<u8>,
    url: String,
    payload: Option<String>,
}

// =========================================================================== library + runs

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Source {
    pub id: String,
    pub label: String,
    pub path: String,
    pub kind: String,
    #[serde(default)]
    pub count: usize,
    #[serde(default)]
    pub exists: bool,
}

/// Parsed metadata per template file, reused while the file's mtime + size are unchanged.
#[derive(Serialize, Deserialize, Default)]
struct IndexCache {
    v: u32,
    files: HashMap<String, (u64, u64, Meta)>,
}
/// bump when Meta or the support rules change
const CACHE_V: u32 = 1;

#[derive(Serialize, Deserialize, Clone, Default)]
struct Folders {
    folders: Vec<String>,
}

/// One indexed template file.
struct Row {
    meta: Meta,
    file: PathBuf,
    root: PathBuf,
    mtime: u64,
    len: u64,
}

struct Index {
    metas: Arc<Vec<Meta>>,
    files: HashMap<String, (PathBuf, PathBuf)>,
    sources: Vec<Source>,
    ms: u64,
    invalid: usize,
}

#[derive(Serialize)]
pub struct IndexView {
    /// bumped whenever the library changes on disk (see `Nuclei::generation`)
    pub gen: u64,
    pub templates: Arc<Vec<Meta>>,
    pub sources: Vec<Source>,
    pub ms: u64,
    pub invalid: usize,
    pub git: bool,
    pub downloading: bool,
    pub community_dir: String,
    pub custom_dir: String,
}

#[derive(Serialize)]
pub struct TemplateView {
    pub meta: Meta,
    pub source: String,
    pub path: String,
    pub description: String,
    pub remediation: String,
    pub references: Vec<String>,
    pub classification: Vec<(String, String)>,
}

#[derive(Deserialize, Clone)]
#[serde(default)]
pub struct RunConfig {
    pub concurrency: u32,
    pub timeout_s: u32,
    pub max_requests: u32,
    pub report: bool,
    pub follow_redirects: bool,
}

impl Default for RunConfig {
    fn default() -> Self {
        Self { concurrency: 20, timeout_s: 10, max_requests: 300, report: true, follow_redirects: false }
    }
}

#[derive(Serialize, Clone, Default)]
pub struct Progress {
    pub id: u64,
    pub done: usize,
    pub total: usize,
    pub requests: usize,
    pub matched: usize,
    pub errors: usize,
    pub finished: bool,
    pub stopped: bool,
    pub label: String,
    pub elapsed_ms: u64,
    pub templates: usize,
    pub targets: usize,
    pub dead_hosts: Vec<String>,
    /// template runs in flight right now ("template-id → target"), first few
    pub running: Vec<String>,
    pub running_total: usize,
}

#[derive(Serialize)]
pub struct RunStart {
    pub id: u64,
    pub total: usize,
    pub templates: usize,
    pub targets: usize,
    pub unsupported: usize,
    pub need_oob: usize,
}

#[derive(Serialize, Clone)]
pub struct HitRow {
    pub idx: usize,
    pub run: u64,
    /// request-log row of the match
    pub seq: Option<u64>,
    pub id: String,
    pub name: String,
    pub severity: String,
    pub matcher: Option<String>,
    pub url: String,
    pub host: String,
    pub extracted: Vec<String>,
    pub payload: Option<String>,
    pub time: u64,
    pub issue: Option<u64>,
    pub key: String,
    pub tags: Vec<String>,
    pub cve: String,
}

/// One request sent by a run (the live "Requests" table).
#[derive(Serialize, Clone)]
pub struct ReqRow {
    pub seq: u64,
    pub run: u64,
    pub template: String,
    pub method: String,
    pub url: String,
    pub status: u16,
    pub length: usize,
    pub ms: u64,
    pub error: Option<String>,
    pub matched: bool,
    pub time: u64,
    /// request/response bytes still kept (old ones are dropped past LOG_BYTES)
    pub kept: bool,
}

#[derive(Serialize)]
pub struct ReqView {
    pub row: ReqRow,
    pub target: Target,
    pub request: Option<MessageView>,
    pub response: Option<MessageView>,
}

struct ReqEntry {
    row: ReqRow,
    target: Target,
    request: Vec<u8>,
    response: Option<Vec<u8>>,
}

#[derive(Default)]
struct ReqLog {
    rows: std::collections::VecDeque<ReqEntry>,
    bytes: usize,
    next: u64,
    /// index of the first entry that may still hold bodies
    kept_from: usize,
}

#[derive(Serialize, Clone)]
struct ReqBatch {
    run: u64,
    rows: Vec<ReqRow>,
}

#[derive(Serialize)]
pub struct HitView {
    pub row: HitRow,
    pub target: Target,
    pub request: MessageView,
    pub response: Option<MessageView>,
}

struct Hit {
    row: HitRow,
    target: Target,
    request: Vec<u8>,
    response: Vec<u8>,
}

#[derive(Serialize, Clone)]
struct DownloadEvent {
    done: bool,
    ok: bool,
    message: String,
}

pub struct Nuclei {
    dir: PathBuf,
    index: RwLock<Option<Arc<Index>>>,
    index_gen: AtomicU64,
    gen: AtomicU64,
    hits: Mutex<Vec<Hit>>,
    log: Mutex<ReqLog>,
    progress: Mutex<Option<Progress>>,
    downloading: AtomicBool,
}

/// Template files under `dir` with (mtime ms, size). The size and time come from the directory
/// listing itself, so no file is opened (on Windows every open is also scanned by antivirus).
fn walk(dir: &Path, out: &mut Vec<(PathBuf, u64, u64)>, depth: usize) {
    if depth > 12 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let p = e.path();
        match e.file_type() {
            Ok(ft) if ft.is_dir() => {
                if !matches!(name.as_str(), "helpers" | "profiles" | "node_modules") {
                    walk(&p, out, depth + 1);
                }
            }
            Ok(ft) if ft.is_file() => {
                if name.ends_with(".yaml") || name.ends_with(".yml") {
                    let (mt, len) = e.metadata().map(|m| (m.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_millis() as u64), m.len())).unwrap_or((0, 0));
                    out.push((p, mt, len));
                }
            }
            _ => {}
        }
    }
}

fn short_hash(s: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x1000_0000_01b3);
    }
    format!("{:08x}", h as u32)
}

/// Shallow-clones `repo` into `dir`, or fast-forwards an existing clone to the latest commit.
fn sync_repo(dir: &Path, repo: &str) -> Result<String, String> {
    let d = dir.to_string_lossy().into_owned();
    if dir.join(".git").exists() {
        git(&["-C", &d, "fetch", "--depth", "1", "origin"])?;
        git(&["-C", &d, "reset", "--hard", "FETCH_HEAD"])?;
        Ok("Community templates updated".into())
    } else {
        if dir.exists() {
            let _ = std::fs::remove_dir_all(dir); // a partial download from an earlier attempt
        }
        git(&["clone", "--depth", "1", "--quiet", repo, &d])?;
        Ok("Community templates downloaded".into())
    }
}

fn git_available() -> bool {
    git(&["--version"]).is_ok()
}

fn git(args: &[&str]) -> Result<String, String> {
    let mut c = std::process::Command::new("git");
    c.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let out = c.output().map_err(|e| format!("Could not run git ({e}). Install Git, or clone {COMMUNITY_REPO} yourself and use Add folder."))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        let e = String::from_utf8_lossy(&out.stderr).into_owned();
        Err(e.lines().filter(|l| !l.trim().is_empty()).last().unwrap_or("git failed").to_string())
    }
}

impl Nuclei {
    pub fn new(data_dir: &Path) -> Self {
        let dir = data_dir.join("nuclei");
        let _ = std::fs::create_dir_all(dir.join("custom"));
        Self { dir, index: RwLock::new(None), index_gen: AtomicU64::new(1), gen: AtomicU64::new(0), hits: Mutex::new(Vec::new()), log: Mutex::new(ReqLog::default()), progress: Mutex::new(None), downloading: AtomicBool::new(false) }
    }

    fn community_dir(&self) -> PathBuf {
        self.dir.join("community")
    }
    fn custom_dir(&self) -> PathBuf {
        self.dir.join("custom")
    }

    fn folders(&self) -> Folders {
        std::fs::read_to_string(self.dir.join("sources.json")).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
    }

    fn save_folders(&self, f: &Folders) -> Result<(), String> {
        std::fs::write(self.dir.join("sources.json"), serde_json::to_string_pretty(f).unwrap_or_default()).map_err(|e| e.to_string())
    }

    fn sources(&self) -> Vec<Source> {
        let mut out = Vec::new();
        let c = self.community_dir();
        out.push(Source { id: "community".into(), label: "Community (projectdiscovery/nuclei-templates)".into(), path: c.to_string_lossy().into_owned(), kind: "community".into(), count: 0, exists: c.is_dir() });
        let u = self.custom_dir();
        out.push(Source { id: "custom".into(), label: "My templates".into(), path: u.to_string_lossy().into_owned(), kind: "custom".into(), count: 0, exists: u.is_dir() });
        for f in self.folders().folders {
            let p = PathBuf::from(&f);
            let label = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| f.clone());
            out.push(Source { id: format!("f-{}", short_hash(&f)), label, exists: p.is_dir(), path: f, kind: "folder".into(), count: 0 });
        }
        out
    }

    pub fn invalidate(&self) {
        *self.index.write() = None;
        self.index_gen.fetch_add(1, Ordering::SeqCst);
    }

    /// Changes whenever the library is invalidated, so the UI knows to reload it.
    pub fn generation(&self) -> u64 {
        self.index_gen.load(Ordering::SeqCst)
    }

    /// Scans one source folder. Unchanged files take their metadata out of `cache`
    /// (path → mtime, size, meta); the rest are parsed in parallel.
    /// Returns (rows, parsed count, invalid count).
    fn scan_source(s: &Source, cache: &mut HashMap<String, (u64, u64, Meta)>) -> (Vec<Row>, usize, usize) {
        let root = PathBuf::from(&s.path);
        let mut files = Vec::new();
        walk(&root, &mut files, 0);
        let mut rows = Vec::with_capacity(files.len());
        let mut todo: Vec<(PathBuf, String, u64, u64)> = Vec::new();
        for (p, mt, len) in files {
            let rel = p.strip_prefix(&root).unwrap_or(&p).to_string_lossy().replace('\\', "/");
            let key = format!("{}:{}", s.id, rel);
            match cache.remove(p.to_string_lossy().as_ref()) {
                Some((cm, cl, mut meta)) if cm == mt && cl == len && mt != 0 => {
                    meta.key = key;
                    meta.source = s.id.clone();
                    meta.custom = s.id == "custom";
                    rows.push(Row { meta, file: p, root: root.clone(), mtime: mt, len });
                }
                _ => todo.push((p, key, mt, len)),
            }
        }
        let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).clamp(1, 16);
        let chunk = (todo.len() / threads).max(32);
        let parsed: Vec<Option<Row>> = std::thread::scope(|sc| {
            let handles: Vec<_> = todo
                .chunks(chunk)
                .map(|part| {
                    let root = &root;
                    sc.spawn(move || {
                        part.iter()
                            .map(|(p, key, mt, len)| {
                                let src = std::fs::read_to_string(p).ok()?;
                                let parsed = parse_template(&src, p, root, key.clone(), &s.id, true).ok()?;
                                Some(Row { meta: parsed.meta, file: p.clone(), root: root.clone(), mtime: *mt, len: *len })
                            })
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            handles.into_iter().flat_map(|h| h.join().unwrap_or_default()).collect()
        });
        let n_parsed = parsed.iter().filter(|x| x.is_some()).count();
        let invalid = parsed.len() - n_parsed;
        rows.extend(parsed.into_iter().flatten());
        (rows, n_parsed, invalid)
    }

    fn assemble(&self, mut rows: Vec<Row>, mut sources: Vec<Source>, invalid: usize, started: Instant, write_cache: bool) -> Arc<Index> {
        rows.sort_by(|a, b| a.meta.key.cmp(&b.meta.key));
        for s in sources.iter_mut() {
            s.count = rows.iter().filter(|r| r.meta.source == s.id).count();
        }
        if write_cache {
            let files: HashMap<String, (u64, u64, Meta)> = rows.iter().filter(|r| r.mtime != 0).map(|r| (r.file.to_string_lossy().into_owned(), (r.mtime, r.len, r.meta.clone()))).collect();
            if let Ok(js) = serde_json::to_string(&IndexCache { v: CACHE_V, files }) {
                let _ = std::fs::write(self.dir.join("index-cache.json"), js);
            }
        }
        let mut metas = Vec::with_capacity(rows.len());
        let mut files = HashMap::with_capacity(rows.len());
        for r in rows {
            files.insert(r.meta.key.clone(), (r.file, r.root));
            metas.push(r.meta);
        }
        Arc::new(Index { metas: Arc::new(metas), files, sources, ms: started.elapsed().as_millis() as u64, invalid })
    }

    fn build_index(&self) -> Arc<Index> {
        let started = Instant::now();
        let sources = self.sources();
        let mut cache: HashMap<String, (u64, u64, Meta)> = std::fs::read_to_string(self.dir.join("index-cache.json"))
            .ok()
            .and_then(|s| serde_json::from_str::<IndexCache>(&s).ok())
            .filter(|c| c.v == CACHE_V)
            .map(|c| c.files)
            .unwrap_or_default();
        let mut rows = Vec::new();
        let (mut parsed, mut invalid) = (0, 0);
        for s in sources.iter().filter(|s| s.exists) {
            let (r, p, i) = Self::scan_source(s, &mut cache);
            rows.extend(r);
            parsed += p;
            invalid += i;
        }
        // rewrite the cache only when something changed (new / edited / removed files)
        let changed = parsed > 0 || !cache.is_empty();
        self.assemble(rows, sources, invalid, started, changed)
    }

    /// Re-scans one source (My templates after a save) and keeps the other sources as indexed.
    fn rebuild_source(&self, id: &str) {
        let Some(cur) = self.index.read().clone() else { return self.invalidate() };
        let started = Instant::now();
        let sources = self.sources();
        let Some(src) = sources.iter().find(|s| s.id == id && s.exists).cloned() else { return self.invalidate() };
        let mut rows: Vec<Row> = cur
            .metas
            .iter()
            .filter(|m| m.source != id)
            .filter_map(|m| cur.files.get(&m.key).map(|(p, r)| Row { meta: m.clone(), file: p.clone(), root: r.clone(), mtime: 0, len: 0 }))
            .collect();
        let (r, _, invalid) = Self::scan_source(&src, &mut HashMap::new());
        rows.extend(r);
        let idx = self.assemble(rows, sources, cur.invalid + invalid, started, false);
        *self.index.write() = Some(idx);
        self.index_gen.fetch_add(1, Ordering::SeqCst);
    }

    fn index(&self, reload: bool) -> Arc<Index> {
        if !reload {
            if let Some(i) = self.index.read().clone() {
                return i;
            }
        }
        let i = self.build_index();
        *self.index.write() = Some(i.clone());
        i
    }

    pub fn index_view(&self, reload: bool) -> IndexView {
        if reload {
            self.index_gen.fetch_add(1, Ordering::SeqCst);
        }
        let i = self.index(reload);
        IndexView {
            gen: self.generation(),
            templates: i.metas.clone(),
            sources: i.sources.clone(),
            ms: i.ms,
            invalid: i.invalid,
            git: git_available(),
            downloading: self.downloading.load(Ordering::SeqCst),
            community_dir: self.community_dir().to_string_lossy().into_owned(),
            custom_dir: self.custom_dir().to_string_lossy().into_owned(),
        }
    }

    pub fn template(&self, key: &str) -> Result<TemplateView, String> {
        let i = self.index(false);
        let (file, root) = i.files.get(key).cloned().ok_or("Template not found (reload the library)")?;
        let src = std::fs::read_to_string(&file).map_err(|e| e.to_string())?;
        let source = key.split(':').next().unwrap_or("");
        let p = parse_template(&src, &file, &root, key.to_string(), source, false)?;
        let (description, remediation, references, classification) = match &p.template {
            Ok(t) => (t.description.clone(), t.remediation.clone(), t.references.clone(), t.classification.clone()),
            Err(_) => {
                let doc: Y = serde_yaml::from_str(&src).unwrap_or(Y::Null);
                let info = doc.get("info").cloned().unwrap_or(Y::Null);
                (gs(&info, "description").unwrap_or_default().trim().to_string(), gs(&info, "remediation").unwrap_or_default(), glist(&info, "reference"), Vec::new())
            }
        };
        Ok(TemplateView { meta: p.meta, source: src, path: file.to_string_lossy().into_owned(), description, remediation, references, classification })
    }

    /// Parses a template text without saving it.
    pub fn validate(source: &str) -> Result<Meta, String> {
        let p = parse_template(source, Path::new("draft.yaml"), Path::new("."), "draft".into(), "custom", false)?;
        Ok(p.meta)
    }

    fn safe_name(id: &str) -> String {
        let s: String = id.chars().map(|c| if c.is_ascii_alphanumeric() || "-_.".contains(c) { c } else { '-' }).collect();
        if s.is_empty() {
            "template".into()
        } else {
            s
        }
    }

    /// Saves a template into "My templates". `previous` = key of the file being edited.
    pub fn save_custom(&self, source: &str, previous: Option<&str>) -> Result<Meta, String> {
        let m = Self::validate(source)?;
        let name = format!("{}.yaml", Self::safe_name(&m.id));
        let path = self.custom_dir().join(&name);
        let new_key = format!("custom:{name}");
        if previous != Some(new_key.as_str()) && path.exists() {
            return Err(format!("A template file {name} already exists in My templates"));
        }
        std::fs::write(&path, source).map_err(|e| e.to_string())?;
        if let Some(prev) = previous {
            if let Some(rel) = prev.strip_prefix("custom:") {
                if prev != new_key && !rel.contains("..") {
                    let _ = std::fs::remove_file(self.custom_dir().join(rel));
                }
            }
        }
        self.rebuild_source("custom");
        let i = self.index(false);
        i.metas.iter().find(|x| x.key == new_key).cloned().ok_or_else(|| "saved, but could not reload".into())
    }

    pub fn delete_custom(&self, key: &str) -> Result<(), String> {
        let rel = key.strip_prefix("custom:").ok_or("Only templates in My templates can be deleted here")?;
        if rel.contains("..") {
            return Err("invalid key".into());
        }
        std::fs::remove_file(self.custom_dir().join(rel)).map_err(|e| e.to_string())?;
        self.rebuild_source("custom");
        Ok(())
    }

    /// Imports template files (name, text) into My templates. Returns (saved, errors).
    pub fn import(&self, files: Vec<(String, String)>) -> (usize, Vec<String>) {
        let mut saved = 0;
        let mut errors = Vec::new();
        for (name, text) in files {
            match Self::validate(&text) {
                Ok(m) => {
                    let mut fname = format!("{}.yaml", Self::safe_name(&m.id));
                    let mut n = 2;
                    while self.custom_dir().join(&fname).exists() {
                        fname = format!("{}-{n}.yaml", Self::safe_name(&m.id));
                        n += 1;
                    }
                    match std::fs::write(self.custom_dir().join(&fname), &text) {
                        Ok(_) => saved += 1,
                        Err(e) => errors.push(format!("{name}: {e}")),
                    }
                }
                Err(e) => errors.push(format!("{name}: {e}")),
            }
        }
        self.rebuild_source("custom");
        (saved, errors)
    }

    pub fn add_folder(&self, path: &str) -> Result<(), String> {
        let p = PathBuf::from(path.trim());
        if !p.is_dir() {
            return Err(format!("Not a folder: {path}"));
        }
        let s = p.to_string_lossy().into_owned();
        let mut f = self.folders();
        if !f.folders.contains(&s) {
            f.folders.push(s);
            self.save_folders(&f)?;
        }
        self.invalidate();
        Ok(())
    }

    pub fn remove_folder(&self, path: &str) -> Result<(), String> {
        let mut f = self.folders();
        f.folders.retain(|x| x != path);
        self.save_folders(&f)?;
        self.invalidate();
        Ok(())
    }

    /// Clones (or updates) the community templates with git, in the background.
    pub fn download(self: &Arc<Self>, app: AppHandle) -> Result<(), String> {
        if self.downloading.swap(true, Ordering::SeqCst) {
            return Err("A download is already running".into());
        }
        let me = self.clone();
        std::thread::spawn(move || {
            let dir = me.community_dir();
            let _ = app.emit("nuclei:download", DownloadEvent { done: false, ok: true, message: if dir.join(".git").exists() { "Updating community templates…".into() } else { "Downloading community templates (about 100 MB)…".into() } });
            let res = sync_repo(&dir, COMMUNITY_REPO);
            me.invalidate();
            me.downloading.store(false, Ordering::SeqCst);
            let (ok, message) = match res {
                Ok(m) => (true, m),
                Err(e) => (false, e),
            };
            let _ = app.emit("nuclei:download", DownloadEvent { done: true, ok, message });
        });
        Ok(())
    }

    // ---- runs

    pub fn cancel(&self) {
        self.gen.fetch_add(1, Ordering::SeqCst);
    }

    fn live(&self, id: u64) -> bool {
        self.gen.load(Ordering::SeqCst) == id
    }

    /// Records one sent request; returns its sequence number.
    fn log_push(&self, mut row: ReqRow, target: Target, request: Vec<u8>, mut response: Option<Vec<u8>>) -> ReqRow {
        if let Some(r) = response.as_mut() {
            r.truncate(LOG_RESP_CAP);
        }
        let mut log = self.log.lock();
        row.seq = log.next;
        row.kept = true;
        log.next += 1;
        log.bytes += request.len() + response.as_ref().map_or(0, |r| r.len());
        log.rows.push_back(ReqEntry { row: row.clone(), target, request, response });
        while log.rows.len() > LOG_ROWS {
            if let Some(e) = log.rows.pop_front() {
                log.bytes -= e.request.len() + e.response.as_ref().map_or(0, |r| r.len());
            }
            log.kept_from = log.kept_from.saturating_sub(1);
        }
        // keep memory bounded: drop the bodies of the oldest requests first
        while log.bytes > LOG_BYTES && log.kept_from < log.rows.len() {
            let i = log.kept_from;
            let freed = {
                let e = &mut log.rows[i];
                let n = e.request.len() + e.response.as_ref().map_or(0, |r| r.len());
                e.request = Vec::new();
                e.response = None;
                e.row.kept = false;
                n
            };
            log.bytes -= freed;
            log.kept_from += 1;
        }
        row
    }

    fn log_mark(&self, seq: u64) {
        let mut log = self.log.lock();
        let first = log.rows.front().map_or(0, |e| e.row.seq);
        if seq >= first {
            if let Some(e) = log.rows.get_mut((seq - first) as usize) {
                e.row.matched = true;
            }
        }
    }

    pub fn requests(&self) -> Vec<ReqRow> {
        self.log.lock().rows.iter().map(|e| e.row.clone()).collect()
    }

    pub fn request(&self, seq: u64) -> Option<ReqView> {
        let log = self.log.lock();
        let first = log.rows.front()?.row.seq;
        let e = log.rows.get(seq.checked_sub(first)? as usize)?;
        Some(ReqView {
            row: e.row.clone(),
            target: e.target.clone(),
            request: (!e.request.is_empty()).then(|| http::view(&e.request)),
            response: e.response.as_deref().map(http::view),
        })
    }

    pub fn hits(&self) -> (Option<Progress>, Vec<HitRow>) {
        (self.progress.lock().clone(), self.hits.lock().iter().map(|h| h.row.clone()).collect())
    }

    pub fn hit(&self, idx: usize) -> Option<HitView> {
        let hits = self.hits.lock();
        let h = hits.get(idx)?;
        Some(HitView { row: h.row.clone(), target: h.target.clone(), request: http::view(&h.request), response: Some(http::view(&h.response)) })
    }

    /// Resolves `keys` to runnable templates. Returns (files, unsupported count, needing-OOB count).
    fn resolve(&self, keys: &[String], oob_on: bool) -> (Vec<(String, PathBuf, PathBuf)>, usize, usize) {
        let i = self.index(false);
        let by_key: HashMap<&str, &Meta> = i.metas.iter().map(|m| (m.key.as_str(), m)).collect();
        let mut out = Vec::new();
        let (mut unsupported, mut need_oob) = (0, 0);
        for k in keys {
            let Some(m) = by_key.get(k.as_str()) else { continue };
            if !m.supported {
                unsupported += 1;
                continue;
            }
            if m.oob && !oob_on {
                need_oob += 1;
                continue;
            }
            if let Some((f, r)) = i.files.get(k) {
                out.push((k.clone(), f.clone(), r.clone()));
            }
        }
        (out, unsupported, need_oob)
    }

    pub fn start(self: &Arc<Self>, eng: Arc<crate::engine::Engine>, targets: Vec<String>, keys: Vec<String>, cfg: RunConfig) -> Result<RunStart, String> {
        let mut seen = HashSet::new();
        let inputs: Vec<Input> = targets.iter().filter_map(|t| Input::parse(t)).filter(|i| seen.insert(i.base.clone())).collect();
        if inputs.is_empty() {
            return Err("Add at least one target URL".into());
        }
        let oob_on = eng.oob.config().enabled;
        let (tpls, unsupported, need_oob) = self.resolve(&keys, oob_on);
        if tpls.is_empty() {
            return Err(if need_oob > 0 && unsupported == 0 {
                "The selected templates need out-of-band callbacks: turn on the OOB listener in Settings.".into()
            } else {
                "None of the selected templates can run (unsupported protocol or features)".into()
            });
        }
        let id = self.gen.fetch_add(1, Ordering::SeqCst) + 1;
        let total = tpls.len() * inputs.len();
        let start = RunStart { id, total, templates: tpls.len(), targets: inputs.len(), unsupported, need_oob };
        self.hits.lock().clear();
        {
            let mut log = self.log.lock();
            let next = log.next;
            *log = ReqLog { next, ..Default::default() };
        }
        *self.progress.lock() = Some(Progress { id, total, templates: tpls.len(), targets: inputs.len(), label: "Starting".into(), ..Default::default() });
        let me = self.clone();
        tauri::async_runtime::spawn(async move {
            me.run(eng, inputs, tpls, cfg, id).await;
        });
        Ok(start)
    }

    async fn run(self: Arc<Self>, eng: Arc<crate::engine::Engine>, inputs: Vec<Input>, tpls: Vec<(String, PathBuf, PathBuf)>, cfg: RunConfig, id: u64) {
        use futures_util::StreamExt;
        let started = Instant::now();
        let job = crate::jobs::begin(crate::jobs::Start {
            kind: "nuclei",
            id: id.to_string(),
            title: format!("Nuclei · {} template{}", tpls.len(), if tpls.len() == 1 { "" } else { "s" }),
            target: if inputs.len() == 1 { inputs[0].base.clone() } else { format!("{} and {} more", inputs[0].base, inputs.len() - 1) },
            view: "nuclei",
            total: (tpls.len() * inputs.len()) as u64,
            unit: "template runs",
            ..Default::default()
        });
        let ctx = Arc::new(RunCtx {
            job: job.handle(),
            me: self.clone(),
            eng: eng.clone(),
            cfg: cfg.clone(),
            id,
            inputs,
            slots: tpls.into_iter().map(|(k, f, r)| Slot { key: k, file: f, root: r, cache: Mutex::new(None) }).collect(),
            done: AtomicUsize::new(0),
            requests: AtomicUsize::new(0),
            matched: AtomicUsize::new(0),
            errors: AtomicUsize::new(0),
            host_errors: Mutex::new(HashMap::new()),
            pending: Mutex::new(Vec::new()),
            running: Mutex::new(Vec::new()),
            next_slot: AtomicU64::new(0),
            last_emit: Mutex::new(Instant::now()),
            started,
        });
        let n_inputs = ctx.inputs.len();
        let tasks: Vec<(usize, usize)> = (0..ctx.slots.len()).flat_map(|t| (0..n_inputs).map(move |i| (t, i))).collect();
        let conc = cfg.concurrency.clamp(1, 100) as usize;
        futures_util::stream::iter(tasks)
            .map(|(t, i)| {
                let c = ctx.clone();
                async move { c.task(t, i).await }
            })
            .buffer_unordered(conc)
            .for_each(|_| async {})
            .await;
        let stopped = !self.live(id);
        ctx.emit(true, stopped, if stopped { "Stopped".into() } else { "Finished".into() });
        job.end(stopped, None);
    }
}

struct Slot {
    key: String,
    file: PathBuf,
    root: PathBuf,
    /// parsed lazily; dropped once every target has run it
    cache: Mutex<Option<(Arc<Template>, usize)>>,
}

struct RunCtx {
    job: crate::jobs::Handle,
    me: Arc<Nuclei>,
    eng: Arc<crate::engine::Engine>,
    cfg: RunConfig,
    id: u64,
    inputs: Vec<Input>,
    slots: Vec<Slot>,
    done: AtomicUsize,
    requests: AtomicUsize,
    matched: AtomicUsize,
    errors: AtomicUsize,
    host_errors: Mutex<HashMap<String, usize>>,
    /// request rows not yet sent to the UI
    pending: Mutex<Vec<ReqRow>>,
    /// (slot, "template → target") in flight
    running: Mutex<Vec<(u64, String)>>,
    next_slot: AtomicU64,
    last_emit: Mutex<Instant>,
    started: Instant,
}

impl RunCtx {
    fn emit(&self, finished: bool, stopped: bool, label: String) {
        let rows: Vec<ReqRow> = std::mem::take(&mut *self.pending.lock());
        if !rows.is_empty() {
            let _ = self.eng.app.emit("nuclei:reqs", ReqBatch { run: self.id, rows });
        }
        let (running, running_total) = {
            let r = self.running.lock();
            (if finished { Vec::new() } else { r.iter().take(12).map(|(_, l)| l.clone()).collect() }, if finished { 0 } else { r.len() })
        };
        let dead: Vec<String> = self.host_errors.lock().iter().filter(|(_, n)| **n >= HOST_ERRORS).map(|(h, _)| h.clone()).collect();
        let p = Progress {
            id: self.id,
            done: self.done.load(Ordering::SeqCst),
            total: self.slots.len() * self.inputs.len(),
            requests: self.requests.load(Ordering::SeqCst),
            matched: self.matched.load(Ordering::SeqCst),
            errors: self.errors.load(Ordering::SeqCst),
            finished,
            stopped,
            label,
            elapsed_ms: self.started.elapsed().as_millis() as u64,
            templates: self.slots.len(),
            targets: self.inputs.len(),
            dead_hosts: dead,
            running,
            running_total,
        };
        self.job.progress(p.done, p.total);
        self.job.found(p.matched);
        self.job.label(p.running.first().map(|s| s.as_str()).unwrap_or(&p.label));
        *self.me.progress.lock() = Some(p.clone());
        let _ = self.eng.app.emit("nuclei:progress", p);
    }

    fn maybe_emit(&self, label: &str) {
        let due = {
            let mut l = self.last_emit.lock();
            if l.elapsed() > Duration::from_millis(200) {
                *l = Instant::now();
                true
            } else {
                false
            }
        };
        if due {
            self.emit(false, false, label.to_string());
        }
    }

    fn template(&self, t: usize) -> Option<Arc<Template>> {
        let slot = &self.slots[t];
        let mut c = slot.cache.lock();
        if let Some((tpl, _)) = c.as_ref() {
            return Some(tpl.clone());
        }
        let src = std::fs::read_to_string(&slot.file).ok()?;
        let p = parse_template(&src, &slot.file, &slot.root, slot.key.clone(), "", false).ok()?;
        let tpl = Arc::new(p.template.ok()?);
        *c = Some((tpl.clone(), 0));
        Some(tpl)
    }

    fn release(&self, t: usize) {
        let mut c = self.slots[t].cache.lock();
        if let Some((_, n)) = c.as_mut() {
            *n += 1;
            if *n >= self.inputs.len() {
                *c = None;
            }
        }
    }

    fn host_dead(&self, host: &str) -> bool {
        self.host_errors.lock().get(host).map_or(false, |n| *n >= HOST_ERRORS)
    }

    fn host_result(&self, host: &str, ok: bool) {
        let mut m = self.host_errors.lock();
        let e = m.entry(host.to_string()).or_insert(0);
        if ok {
            if *e < HOST_ERRORS {
                *e = 0;
            }
        } else {
            *e += 1;
        }
    }

    async fn task(&self, t: usize, i: usize) {
        self.job.gate(|| !self.me.live(self.id)).await;
        // a stopped run leaves the remaining template runs undone
        if !self.me.live(self.id) {
            return;
        }
        let Some(tpl) = self.template(t) else {
            self.errors.fetch_add(1, Ordering::SeqCst);
            self.done.fetch_add(1, Ordering::SeqCst);
            return;
        };
        let inp = &self.inputs[i];
        if !self.host_dead(&inp.target.host) {
            let slot = self.next_slot.fetch_add(1, Ordering::Relaxed);
            self.running.lock().push((slot, format!("{} → {}", tpl.id, inp.base)));
            let findings = self.execute(&tpl, inp).await;
            self.running.lock().retain(|(s, _)| *s != slot);
            for f in findings {
                self.report(&tpl, &self.slots[t].key, f);
            }
        }
        self.release(t);
        if self.me.live(self.id) {
            self.done.fetch_add(1, Ordering::SeqCst);
        }
        self.maybe_emit(&tpl.id);
    }

    fn report(&self, t: &Template, key: &str, f: Finding) {
        let matcher = (!f.matchers.is_empty()).then(|| f.matchers.join(", "));
        let mut detail = format!("Nuclei template {} matched {}.", t.id, f.url);
        if let Some(m) = &matcher {
            detail.push_str(&format!("\nMatcher: {m}"));
        }
        if !f.extracted.is_empty() {
            detail.push_str(&format!("\nExtracted: {}", f.extracted.join(", ")));
        }
        if let Some(p) = &f.payload {
            detail.push_str(&format!("\nPayload: {p}"));
        }
        for (k, v) in &t.classification {
            detail.push_str(&format!("\n{}: {v}", k.to_uppercase()));
        }
        if !t.references.is_empty() {
            detail.push_str("\nReferences:");
            for r in t.references.iter().take(8) {
                detail.push_str(&format!("\n  {r}"));
            }
        }
        detail.push_str(&format!("\nTemplate: {key}{}", if t.author.is_empty() { String::new() } else { format!(" (by {})", t.author) }));
        let name = match &matcher {
            Some(m) => format!("{} [{m}]", t.name),
            None => t.name.clone(),
        };
        let issue = if self.cfg.report {
            self.eng.checks.add_rich(
                &self.eng.app,
                crate::checks::RichIssue {
                    check_id: format!("nuclei:{}", t.id),
                    name: name.clone(),
                    severity: severity_of(&t.severity),
                    confidence: Confidence::Firm,
                    source: "Nuclei".into(),
                    detail: detail.clone(),
                    description: t.description.clone(),
                    remediation: t.remediation.clone(),
                    param: None,
                    payload: f.payload.clone(),
                    dedupe: format!("nuclei|{}|{}|{}", t.id, matcher.clone().unwrap_or_default(), f.url),
                },
                f.target.clone(),
                f.request.clone(),
                Some(f.response.clone()),
            )
        } else {
            None
        };
        self.matched.fetch_add(1, Ordering::SeqCst);
        let mut hits = self.me.hits.lock();
        if hits.len() >= MAX_HITS || !self.me.live(self.id) {
            return;
        }
        if let Some(seq) = f.seq {
            self.me.log_mark(seq);
        }
        let row = HitRow {
            idx: hits.len(),
            run: self.id,
            seq: f.seq,
            id: t.id.clone(),
            name: t.name.clone(),
            severity: t.severity.clone(),
            matcher,
            url: f.url.clone(),
            host: f.target.host.clone(),
            extracted: f.extracted.clone(),
            payload: f.payload.clone(),
            time: crate::engine::now_ms(),
            issue,
            key: key.to_string(),
            tags: t.tags.clone(),
            cve: t.classification.iter().find(|(k, _)| k == "cve-id").map(|(_, v)| v.to_uppercase()).unwrap_or_default(),
        };
        hits.push(Hit { row: row.clone(), target: f.target, request: f.request, response: f.response });
        drop(hits);
        let _ = self.eng.app.emit("nuclei:hit", row);
    }

    /// Adds a sent request to the run's log and queues it for the UI. Returns its sequence number.
    fn log_request(&self, template: &str, target: &Target, request: Vec<u8>, response: Option<Vec<u8>>, ms: u64, error: Option<String>) -> u64 {
        let (method, path, q) = http::request_line_parts(&request);
        let (status, length) = match response.as_deref() {
            Some(r) => (http::status_of(r), r.len() - http::split_head(r).min(r.len())),
            None => (0, 0),
        };
        let row = ReqRow {
            seq: 0,
            run: self.id,
            template: template.to_string(),
            method,
            url: format!("{}{}{}", target.origin(), path, if q.is_empty() { String::new() } else { format!("?{q}") }),
            status,
            length,
            ms,
            error,
            matched: false,
            time: crate::engine::now_ms(),
            kept: true,
        };
        let row = self.me.log_push(row, target.clone(), request, response);
        let seq = row.seq;
        self.pending.lock().push(row);
        self.maybe_emit(template);
        seq
    }

    /// Waits for OOB callbacks on the planted tokens; returns (protocols, request lines).
    async fn wait_oob(&self, tokens: &[String]) -> (String, String) {
        let deadline = Instant::now() + Duration::from_secs(6);
        loop {
            let hits: Vec<crate::oob::Interaction> = tokens.iter().flat_map(|t| self.eng.oob.hits(t)).collect();
            if !hits.is_empty() || Instant::now() >= deadline || !self.me.live(self.id) {
                let protos: Vec<String> = hits.iter().map(|h| h.protocol.clone()).collect();
                let reqs: Vec<String> = hits.iter().map(|h| format!("{} {} from {}", h.method, h.path, h.remote)).collect();
                return (protos.join("\n"), reqs.join("\n"));
            }
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
    }

    async fn execute(&self, t: &Template, inp: &Input) -> Vec<Finding> {
        let timeout = Duration::from_secs(if self.cfg.timeout_s == 0 { 10 } else { self.cfg.timeout_s.min(120) as u64 });
        let max = self.cfg.max_requests.clamp(1, 20_000) as usize;
        let mut env = inp.vars();
        env.insert("randstr".into(), Val::Str(rand_from(ALNUM, 27)));
        for n in 1..=9 {
            env.insert(format!("randstr_{n}"), Val::Str(rand_from(ALNUM, 27)));
        }
        for (k, v) in &t.variables {
            let x = expand(v, &lookup(&env));
            env.insert(k.clone(), Val::Str(x));
        }
        let mut jar: Vec<(String, String)> = Vec::new();
        let mut findings = Vec::new();
        let mut sent = 0usize;
        'blocks: for r in &t.requests {
            let list = match combos(t, r, max) {
                Ok(c) => c,
                Err(_) => {
                    self.errors.fetch_add(1, Ordering::SeqCst);
                    break;
                }
            };
            let mut history: HashMap<String, Val> = HashMap::new();
            let mut last: Option<(HashMap<String, Val>, Vec<u8>, Sent, Vec<String>, Option<String>, u64)> = None;
            let mut n = 0usize;
            for combo in &list {
                for item in &r.items {
                    self.job.gate(|| !self.me.live(self.id)).await;
                    if !self.me.live(self.id) || self.host_dead(&inp.target.host) || sent >= max {
                        break 'blocks;
                    }
                    let mut renv = env.clone();
                    for (k, v) in combo {
                        renv.insert(k.clone(), Val::Str(v.clone()));
                    }
                    let payload_desc = (!combo.is_empty()).then(|| combo.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(", "));
                    let mut tokens = Vec::new();
                    if r.uses_oob {
                        if let Some((url, tok)) = self.eng.oob.plant(&format!("Nuclei {}", t.id), &inp.base, Some(inp.target.clone()), None) {
                            renv.insert("interactsh-url".into(), Val::Str(url));
                            tokens.push(tok);
                        }
                    }
                    let Ok((target, mut text)) = build_request(r, item, &renv, inp) else {
                        self.errors.fetch_add(1, Ordering::SeqCst);
                        continue;
                    };
                    if !r.disable_cookie && !jar.is_empty() && !text.split("\r\n\r\n").next().unwrap_or("").to_ascii_lowercase().contains("\ncookie:") {
                        let c = jar.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("; ");
                        // as the last header line, so Host stays first
                        if let Some(i) = text.find("\r\n\r\n") {
                            text.insert_str(i, &format!("\r\nCookie: {c}"));
                        }
                    }
                    let raw = if r.unsafe_raw { http::text_to_message(&text, false, true) } else { http::text_to_message(&text, true, true) };
                    crate::throttle::wait(&target.host).await;
                    if !self.me.live(self.id) {
                        break 'blocks;
                    }
                    let follow = if r.redirects || self.cfg.follow_redirects {
                        Some((r.max_redirects, false))
                    } else if r.host_redirects {
                        Some((r.max_redirects, true))
                    } else {
                        None
                    };
                    let started = Instant::now();
                    let res = send_follow(target.clone(), raw.clone(), timeout, follow).await;
                    sent += 1;
                    self.requests.fetch_add(1, Ordering::SeqCst);
                    let s = match res {
                        Ok(s) => {
                            self.host_result(&target.host, true);
                            s
                        }
                        Err(e) => {
                            self.host_result(&target.host, false);
                            self.errors.fetch_add(1, Ordering::SeqCst);
                            self.log_request(&t.id, &target, raw, None, started.elapsed().as_millis() as u64, Some(e));
                            continue;
                        }
                    };
                    let seq = self.log_request(&t.id, &s.target, s.request.clone(), Some(s.response.clone()), s.ms, None);
                    let (rv, body) = response_vars(&s);
                    if let Some(Val::Str(sc)) = rv.get("set_cookie") {
                        for line in sc.lines() {
                            if let Some((k, v)) = line.split(';').next().unwrap_or("").split_once('=') {
                                let k = k.trim().to_string();
                                jar.retain(|(x, _)| *x != k);
                                jar.push((k, v.trim().to_string()));
                            }
                        }
                    }
                    n += 1;
                    let mut menv = renv;
                    for (k, v) in &rv {
                        menv.insert(k.clone(), v.clone());
                        if r.req_condition {
                            history.insert(format!("{k}_{n}"), v.clone());
                        }
                    }
                    if r.req_condition {
                        for (k, v) in &history {
                            menv.insert(k.clone(), v.clone());
                        }
                    }
                    let (named, shown) = extract(r, &menv);
                    for (k, v) in named {
                        env.insert(k.clone(), Val::Str(v.clone()));
                        menv.insert(k, Val::Str(v));
                    }
                    if r.match_oob {
                        let (protos, reqs) = if tokens.is_empty() { (String::new(), String::new()) } else { self.wait_oob(&tokens).await };
                        menv.insert("interactsh_protocol".into(), Val::Str(protos));
                        menv.insert("interactsh_request".into(), Val::Str(reqs));
                        menv.insert("interactsh_response".into(), Val::Str(String::new()));
                    }
                    if r.req_condition {
                        last = Some((menv, body, s, shown, payload_desc, seq));
                        continue;
                    }
                    let (ok, names) = block_match(r, &menv, &body);
                    if ok || (r.matchers.is_empty() && !shown.is_empty()) {
                        let url = menv.get("matched").map(|v| v.text()).unwrap_or_default();
                        findings.push(Finding { seq: Some(seq), matchers: names, extracted: shown, target: s.target, request: s.request, response: s.response, url, payload: payload_desc });
                        if r.stop_first || t.stop_first {
                            break 'blocks;
                        }
                    }
                }
            }
            if let Some((menv, body, s, shown, payload, seq)) = last {
                let (ok, names) = block_match(r, &menv, &body);
                if ok || (r.matchers.is_empty() && !shown.is_empty()) {
                    let url = menv.get("matched").map(|v| v.text()).unwrap_or_default();
                    findings.push(Finding { seq: Some(seq), matchers: names, extracted: shown, target: s.target, request: s.request, response: s.response, url, payload });
                    if r.stop_first || t.stop_first {
                        break 'blocks;
                    }
                }
            }
        }
        findings
    }
}

// =========================================================================== tests

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(s: &str, vars: &[(&str, Val)]) -> Val {
        let m: HashMap<String, Val> = vars.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
        let l = lookup(&m);
        let v = eval(&parse_expr(s).unwrap(), &l).unwrap();
        v
    }

    #[test]
    fn dsl_basics() {
        let body = ("body", Val::Str("Hello World <title>Admin</title>".into()));
        let sc = ("status_code", Val::Num(200.0));
        assert_eq!(ev("status_code == 200 && contains(body, 'Admin')", &[body.clone(), sc.clone()]), Val::Bool(true));
        assert_eq!(ev("status_code != 200 || !contains(tolower(body), \"hello\")", &[body.clone(), sc.clone()]), Val::Bool(false));
        assert_eq!(ev("len(body) > 10", &[body.clone()]), Val::Bool(true));
        assert_eq!(ev("regex('<title>([a-z]+)</title>', to_lower(body))", &[body.clone()]), Val::Bool(true));
        assert_eq!(ev("contains_all(body, 'Hello', 'Admin')", &[body.clone()]), Val::Bool(true));
        assert_eq!(ev("contains_any(body, 'nope', 'World')", &[body]), Val::Bool(true));
        assert_eq!(ev("1 + 2 * 3", &[]), Val::Num(7.0));
        assert_eq!(ev("'a' + 'b'", &[]), Val::Str("ab".into()));
        assert_eq!(ev("md5('abc')", &[]), Val::Str("900150983cd24fb0d6963f7d28e17f72".into()));
        assert_eq!(ev("base64('hello')", &[]), Val::Str("aGVsbG8=".into()));
        assert_eq!(ev("base64_decode('aGVsbG8=')", &[]), Val::Str("hello".into()));
        assert_eq!(ev("url_encode('a b&c')", &[]), Val::Str("a+b%26c".into()));
        assert_eq!(ev("hex_encode('AB')", &[]), Val::Str("4142".into()));
        assert_eq!(ev("compare_versions('5.8.2', '< 5.8.3', '>= 5.0')", &[]), Val::Bool(true));
        assert_eq!(ev("compare_versions('v6.0', '<= 5.9')", &[]), Val::Bool(false));
        assert_eq!(ev("status_code == 200 ? 'yes' : 'no'", &[sc]), Val::Str("yes".into()));
        assert_eq!(ev("len(rand_base(12)) == 12", &[]), Val::Bool(true));
        assert!(parse_expr("contains(body,").is_err());
        assert!(check_funcs(&parse_expr("generate_java_gadget('dns', 'x', 'base64')").unwrap()).is_err());
    }

    #[test]
    fn binary_body_hashes_raw_bytes() {
        let png: Vec<u8> = vec![0x89, b'P', b'N', b'G', 0xff, 0x00, 0x10, 0xfe];
        let expect = mmh3(base64_py(&png).as_bytes()).to_string();
        let got = ev("mmh3(base64_py(body))", &[("body", Val::Bytes(png.clone()))]);
        assert_eq!(got, Val::Str(expect));
        assert_eq!(ev("len(body)", &[("body", Val::Bytes(png.clone()))]), Val::Num(8.0));
        assert_eq!(ev("md5(body)", &[("body", Val::Bytes(png))]), Val::Str(hex_encode(&md5::Md5::digest([0x89, b'P', b'N', b'G', 0xff, 0x00, 0x10, 0xfe]))));
    }

    #[test]
    fn murmur_matches_shodan() {
        // reference values from the murmur3 x86_32 test vectors
        assert_eq!(mmh3(b""), 0);
        assert_eq!(mmh3(b"hello"), 613153351);
        assert_eq!(mmh3(b"The quick brown fox jumps over the lazy dog") as u32, 0x2e4f_f723);
    }

    #[test]
    fn placeholders_expand() {
        let mut m = HashMap::new();
        m.insert("BaseURL".to_string(), Val::Str("https://x.test/app".into()));
        m.insert("user".to_string(), Val::Str("admin".into()));
        let l = lookup(&m);
        assert_eq!(expand("{{BaseURL}}/login?u={{user}}", &l), "https://x.test/app/login?u=admin");
        assert_eq!(expand("{{base64(user)}}", &l), "YWRtaW4=");
        assert_eq!(expand("{{to_upper(\"}}\")}}", &l), "}}");
        assert_eq!(expand("keep {{unknown_thing}} as is", &l), "keep {{unknown_thing}} as is");
    }

    #[test]
    fn jq_subset() {
        let j: serde_json::Value = serde_json::from_str(r#"{"data":{"users":[{"name":"a","id":1},{"name":"b","id":2}]},"v":"1.2"}"#).unwrap();
        let s = |q: &str| jq(q, &j).iter().map(|v| v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string())).collect::<Vec<_>>();
        assert_eq!(s(".v"), vec!["1.2"]);
        assert_eq!(s(".data.users[].name"), vec!["a", "b"]);
        assert_eq!(s(".data.users[1].id"), vec!["2"]);
        assert_eq!(s(".data.users | .[] | .name"), vec!["a", "b"]);
        assert_eq!(s(".[\"v\"]"), vec!["1.2"]);
    }

    const TPL: &str = r#"
id: test-admin-panel
info:
  name: Test admin panel
  author: belchy
  severity: medium
  tags: panel,admin
  classification:
    cve-id: CVE-2099-0001
http:
  - method: GET
    path:
      - "{{BaseURL}}/admin"
      - "{{BaseURL}}/login"
    headers:
      X-Test: "{{randstr}}"
    matchers-condition: and
    matchers:
      - type: word
        part: body
        words: ["<title>Admin", "Dashboard"]
        condition: and
        case-insensitive: true
      - type: status
        status: [200]
      - type: word
        name: no-error
        words: ["error"]
        negative: true
    extractors:
      - type: regex
        name: version
        group: 1
        regex: ['v([0-9.]+)']
"#;

    #[test]
    fn template_parse_and_match() {
        let p = parse_template(TPL, Path::new("t.yaml"), Path::new("."), "custom:t.yaml".into(), "custom", false).unwrap();
        assert!(p.meta.supported, "{:?}", p.meta.reason);
        assert_eq!(p.meta.requests, 2);
        assert_eq!(p.meta.cve, "CVE-2099-0001");
        assert_eq!(p.meta.tags, vec!["panel", "admin"]);
        let t = p.template.unwrap();
        let r = &t.requests[0];
        let inp = Input::parse("https://x.test:8443/base/").unwrap();
        assert_eq!(inp.base, "https://x.test:8443/base");
        let mut env = inp.vars();
        env.insert("randstr".into(), Val::Str("RND".into()));
        let (target, text) = build_request(r, &r.items[0], &env, &inp).unwrap();
        assert_eq!(target.port, 8443);
        assert!(text.starts_with("GET /base/admin HTTP/1.1\r\nHost: x.test:8443\r\n"), "{text}");
        assert!(text.contains("X-Test: RND"));
        let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 44\r\n\r\n<title>admin</title> dashboard v2.4.1 ready!";
        let s = Sent { target, request: text.into_bytes(), response: resp.to_vec(), ms: 12 };
        let (rv, body) = response_vars(&s);
        let mut m = env.clone();
        m.extend(rv);
        let (ok, names) = block_match(r, &m, &body);
        assert!(ok);
        assert_eq!(names, vec!["no-error"]);
        let (named, shown) = extract(r, &m);
        assert_eq!(named, vec![("version".to_string(), "2.4.1".to_string())]);
        assert_eq!(shown, vec!["2.4.1"]);
        assert_eq!(m.get("content_type").map(|v| v.text()).as_deref(), Some("text/html"));
    }

    #[test]
    fn raw_and_unsupported() {
        let raw = r#"
id: raw-test
info: { name: Raw, severity: high }
http:
  - raw:
      - |
        @timeout: 5s
        POST /api/login HTTP/1.1
        Host: {{Hostname}}
        Content-Type: application/json

        {"u":"{{username}}","p":"{{password}}"}
    payloads:
      username: [admin, root]
      password: [admin, toor, pass]
    attack: clusterbomb
    matchers:
      - type: dsl
        dsl:
          - 'status_code == 200 && contains(body, "token")'
"#;
        let p = parse_template(raw, Path::new("r.yaml"), Path::new("."), "k".into(), "custom", false).unwrap();
        assert!(p.meta.supported, "{:?}", p.meta.reason);
        let t = p.template.unwrap();
        let c = combos(&t, &t.requests[0], 100).unwrap();
        assert_eq!(c.len(), 6);
        let inp = Input::parse("http://lab.test").unwrap();
        let mut env = inp.vars();
        env.extend(c[0].iter().map(|(k, v)| (k.clone(), Val::Str(v.clone()))));
        let (_, text) = build_request(&t.requests[0], &t.requests[0].items[0], &env, &inp).unwrap();
        assert!(text.starts_with("POST /api/login HTTP/1.1\r\nHost: lab.test\r\n"), "{text}");
        assert!(text.ends_with("{\"u\":\"admin\",\"p\":\"admin\"}\n") || text.ends_with("{\"u\":\"admin\",\"p\":\"admin\"}"), "{text}");

        let dns = "id: d\ninfo: {name: d, severity: info}\ndns:\n  - name: '{{FQDN}}'\n    type: A\n";
        let p = parse_template(dns, Path::new("d.yaml"), Path::new("."), "k".into(), "x", false).unwrap();
        assert!(!p.meta.supported);
        assert_eq!(p.meta.protocol, "dns");
        let xp = "id: x\ninfo: {name: x, severity: info}\nhttp:\n  - path: ['{{BaseURL}}']\n    matchers:\n      - type: xpath\n        xpath: ['/html']\n";
        assert!(parse_template(xp, Path::new("x.yaml"), Path::new("."), "k".into(), "x", false).unwrap().meta.reason.unwrap().contains("xpath"));
        assert!(parse_template("foo: bar", Path::new("x.yaml"), Path::new("."), "k".into(), "x", false).is_err());
    }

    #[test]
    fn req_condition_and_negative_missing_part() {
        let src = r#"
id: rc
info: { name: rc, severity: low }
http:
  - raw:
      - "GET /a HTTP/1.1\nHost: {{Hostname}}\n\n"
      - "GET /b HTTP/1.1\nHost: {{Hostname}}\n\n"
    req-condition: true
    matchers:
      - type: dsl
        dsl: ['status_code_1 == 200 && status_code_2 == 403 && contains(body_2, "denied")']
"#;
        let t = parse_template(src, Path::new("rc.yaml"), Path::new("."), "k".into(), "x", false).unwrap().template.unwrap();
        let r = &t.requests[0];
        let mut m = HashMap::new();
        m.insert("status_code_1".to_string(), Val::Num(200.0));
        m.insert("status_code_2".to_string(), Val::Num(403.0));
        m.insert("body_2".to_string(), Val::Str("access denied".into()));
        assert!(block_match(r, &m, b"").0);
        m.insert("status_code_2".to_string(), Val::Num(200.0));
        assert!(!block_match(r, &m, b"").0);
    }

    #[test]
    fn git_clone_then_update() {
        if !git_available() {
            return;
        }
        let base = std::env::temp_dir().join(format!("belchy-git-{}", rnd()));
        let src = base.join("src");
        std::fs::create_dir_all(src.join("http")).unwrap();
        let s = src.to_string_lossy().to_string();
        let run = |args: &[&str]| git(args).unwrap();
        run(&["-C", &s, "init", "--quiet"]);
        std::fs::write(src.join("http").join("a.yaml"), TPL).unwrap();
        run(&["-C", &s, "add", "."]);
        run(&["-C", &s, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "--quiet", "-m", "one"]);
        let repo = format!("file:///{}", s.replace('\\', "/").trim_start_matches('/'));
        let dst = base.join("community");
        assert_eq!(sync_repo(&dst, &repo).unwrap(), "Community templates downloaded");
        assert!(dst.join("http").join("a.yaml").is_file());
        std::fs::write(src.join("http").join("b.yaml"), TPL.replace("test-admin-panel", "test-b")).unwrap();
        run(&["-C", &s, "add", "."]);
        run(&["-C", &s, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "--quiet", "-m", "two"]);
        assert_eq!(sync_repo(&dst, &repo).unwrap(), "Community templates updated");
        assert!(dst.join("http").join("b.yaml").is_file());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// `NUCLEI_CORPUS=<nuclei-templates dir> cargo test corpus_stats -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn corpus_stats() {
        let Ok(dir) = std::env::var("NUCLEI_CORPUS") else { return };
        let tmp = std::env::temp_dir().join(format!("belchy-nuclei-{}", rnd()));
        let n = Nuclei::new(&tmp);
        n.add_folder(&dir).unwrap();
        let v = n.index_view(true);
        let again = n.index_view(true);
        println!("second (cached) index: {} ms", again.ms);
        let http: Vec<&Meta> = v.templates.iter().filter(|m| m.protocol == "http").collect();
        let ok = http.iter().filter(|m| m.supported).count();
        println!("indexed {} templates in {} ms ({} not templates)", v.templates.len(), v.ms, v.invalid);
        println!("http: {} · supported: {} ({:.1}%) · oob: {}", http.len(), ok, ok as f64 * 100.0 / http.len().max(1) as f64, http.iter().filter(|m| m.oob && m.supported).count());
        let mut reasons: HashMap<String, usize> = HashMap::new();
        for m in &http {
            if let Some(r) = &m.reason {
                let r: String = r.chars().take(70).collect();
                *reasons.entry(r).or_default() += 1;
            }
        }
        let mut rs: Vec<_> = reasons.into_iter().collect();
        rs.sort_by(|a, b| b.1.cmp(&a.1));
        for (r, c) in rs.iter().take(30) {
            println!("{c:6}  {r}");
        }
        let mut protos: HashMap<String, usize> = HashMap::new();
        for m in v.templates.iter() {
            *protos.entry(m.protocol.clone()).or_default() += 1;
        }
        println!("{protos:?}");
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
