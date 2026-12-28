//! Built-in passive check packs: hundreds of small checks that only read traffic.
//!
//! A pack is a text file in `assets/protected/packs/`, one line per fact about a check:
//!
//! ```text
//! @title Secrets and tokens        settings for the checks below: title, tags, sev, conf, once,
//! @sev high                        over, desc, fix, report, w / n (conditions every check gets)
//! = id | Name | severity | confidence
//! / regex                          the response body must match (group 1 is the evidence)
//! h name regex                     a response header must match
//! w field regex                    any other field must match
//! n field regex                    a field must not match (a missing one doesn't)
//! v name                           the value just matched must pass a test (a checksum, a real key, …)
//! f fact                           something `facts.rs` works out (cookies, CSP, tokens, …)
//! t tag, tag                       other tags than the pack's
//! . description      ! fix         say more than the pack's default text
//! + body   +h Header: v   +q GET /path   +r Request-Header: v   +b request body   +s 500   +u http
//! - body   …                       an example that must fire / one that must not (used by the tests)
//! ```
//!
//! Running 500 patterns over every body would be slow. Each pattern needs some fixed text
//! ("glpat-", "Whitelabel Error Page"); one Aho-Corasick pass finds which of those are there, and
//! only the checks behind them run. Patterns are compiled the first time they are needed.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use regex::bytes::{Regex, RegexBuilder};
use regex_syntax::hir::{Class, Hir, HirKind};

use crate::facts::Cx;

/// What is one issue: the check on a host (page, host), or each distinct value it finds there (match).
/// Every issue lists all addresses where it was seen (findings.rs).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Once {
    #[default]
    Page,
    Host,
    Match,
}

impl Once {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "page" => Once::Page,
            "host" => Once::Host,
            "match" => Once::Match,
            _ => return None,
        })
    }
    pub fn name(self) -> &'static str {
        match self {
            Once::Page => "page",
            Once::Host => "host",
            Once::Match => "match",
        }
    }
}

#[derive(Debug)]
pub struct Cond {
    pub field: String,
    /// empty for a fact: it only has to be there
    pub pattern: String,
    pub negated: bool,
    /// name of a test in `facts::valid` the matched value has to pass
    pub valid: String,
    re: OnceLock<Option<Regex>>,
}

impl Cond {
    fn new(field: &str, pattern: &str, negated: bool) -> Self {
        Cond { field: field.to_string(), pattern: pattern.to_string(), negated, valid: String::new(), re: OnceLock::new() }
    }
    fn re(&self) -> Option<&Regex> {
        self.re.get_or_init(|| build(&self.pattern).ok()).as_ref()
    }
}

fn build(p: &str) -> Result<Regex, regex::Error> {
    RegexBuilder::new(p).unicode(false).size_limit(1 << 23).build()
}

#[derive(Debug)]
pub struct Check {
    pub id: String,
    pub name: String,
    pub pack: String,
    pub severity: String,
    pub confidence: String,
    pub tags: Vec<String>,
    pub once: Once,
    /// general checks that stay quiet when this one has already explained the response
    pub over: Vec<String>,
    pub description: String,
    pub fix: String,
    pub report: String,
    pub conds: Vec<Cond>,
    #[cfg_attr(not(test), allow(dead_code))]
    pub yes: Vec<String>,
    #[cfg_attr(not(test), allow(dead_code))]
    pub no: Vec<String>,
}

pub struct Hit<'a> {
    pub check: &'a Check,
    pub evidence: String,
}

pub struct Packs {
    pub checks: Vec<Check>,
    /// checks that don't look at the body, or have no fixed text to look for
    always: Vec<usize>,
    finder: Option<AhoCorasick>,
    /// needle → checks that need it
    behind: Vec<Vec<usize>>,
}

/// `{Q}` in a pattern: a quote in any of the ways a page writes it.
const QUOTE: &str = r#"(?:\\?["'\x60]|&(?:quot|apos|#0?39|#x27|#34);|‘|’|“|”)"#;

const MAX_VALUES: usize = 5;

// ---------------------------------------------------------------------------- reading a pack

pub fn parse(text: &str) -> Result<Vec<Check>, String> {
    let mut d: HashMap<String, String> = HashMap::new();
    let mut shared: Vec<(String, String, bool)> = Vec::new();
    let mut out: Vec<Check> = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim_end();
        let err = |m: &str| format!("line {}: {m}: {line}", i + 1);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('@') {
            let (k, v) = rest.split_once(' ').unwrap_or((rest, ""));
            match k {
                "title" => {
                    d.clear();
                    shared.clear();
                    d.insert("title".into(), v.trim().into());
                }
                "w" | "n" => {
                    let (f, p) = v.split_once(' ').ok_or_else(|| err("needs a field and a pattern"))?;
                    shared.push((f.into(), p.into(), k == "n"));
                }
                "clear" => shared.clear(),
                "tags" | "sev" | "conf" | "once" | "over" | "desc" | "fix" | "report" => {
                    d.insert(k.into(), v.trim().into());
                }
                _ => return Err(err("unknown setting")),
            }
            continue;
        }
        let get = |k: &str| d.get(k).cloned().unwrap_or_default();
        let list = |k: &str| get(k).split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect::<Vec<_>>();
        if let Some(rest) = line.strip_prefix("= ") {
            let p: Vec<&str> = rest.split('|').map(str::trim).collect();
            if p.len() < 2 || p[0].is_empty() {
                return Err(err("needs an id and a name"));
            }
            let sev = p.get(2).filter(|s| !s.is_empty()).map(|s| s.to_string()).unwrap_or_else(|| get("sev"));
            let conf = p.get(3).filter(|s| !s.is_empty()).map(|s| s.to_string()).unwrap_or_else(|| get("conf"));
            if !["info", "low", "medium", "high", "critical"].contains(&sev.as_str()) || !["tentative", "firm", "certain"].contains(&conf.as_str()) {
                return Err(err("unknown severity or confidence"));
            }
            let fill = |s: String| s.replace("{name}", p[1]);
            out.push(Check {
                id: p[0].into(),
                name: p[1].into(),
                pack: get("title"),
                severity: sev,
                confidence: conf,
                tags: list("tags"),
                once: Once::parse(&get("once")).unwrap_or_default(),
                over: list("over"),
                description: fill(get("desc")),
                fix: fill(get("fix")),
                report: d.get("report").cloned().unwrap_or_else(|| "Found: {{match}}".into()),
                conds: shared.iter().map(|(f, p, n)| Cond::new(f, p, *n)).collect(),
                yes: Vec::new(),
                no: Vec::new(),
            });
            continue;
        }
        let Some(c) = out.last_mut() else { return Err(err("no check yet")) };
        let (op, v) = line.split_once(' ').unwrap_or((line, ""));
        let quoted = if "/hwn".contains(op) { v.replace("{Q}", QUOTE) } else { String::new() };
        let v = if quoted.is_empty() { v } else { &quoted };
        let two = |v: &str| v.split_once(' ').map(|(a, b)| (a.to_string(), b.to_string())).ok_or_else(|| err("needs a field and a pattern"));
        match op {
            "/" => c.conds.push(Cond::new("response.body", v, false)),
            "h" => {
                let (n, p) = two(v)?;
                c.conds.push(Cond::new(&format!("response.header.{n}"), &p, false));
            }
            "w" | "n" => {
                let (f, p) = two(v)?;
                c.conds.push(Cond::new(&f, &p, op == "n"));
            }
            "v" => {
                if !crate::facts::VALIDATORS.contains(&v) {
                    return Err(err("unknown validator"));
                }
                match c.conds.last_mut() {
                    Some(k) if !k.negated && !k.pattern.is_empty() => k.valid = v.into(),
                    _ => return Err(err("goes after a pattern")),
                }
            }
            "f" => c.conds.push(Cond::new(&format!("fact.{v}"), "", false)),
            "." => c.description = v.into(),
            "!" => c.fix = v.into(),
            "%" => c.report = v.into(),
            "*" => c.once = Once::parse(v).ok_or_else(|| err("page, host or match"))?,
            "t" => c.tags = v.split(',').map(|s| s.trim().to_string()).collect(),
            _ if op.starts_with('+') => c.yes.push(format!("{} {v}", &op[1..])),
            _ if op.starts_with('-') => c.no.push(format!("{} {v}", &op[1..])),
            _ => return Err(err("unknown line")),
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------- text a pattern needs

const MAX_SET: usize = 96;

fn score(v: &[String]) -> usize {
    v.iter().map(|s| s.len()).min().unwrap_or(0)
}

/// Every text a small piece of a pattern can match, in lower case ("sq[pau]_" → sqp_, sqa_, squ_).
fn exact(h: &Hir) -> Option<Vec<String>> {
    let mut out: Vec<String> = match h.kind() {
        HirKind::Empty | HirKind::Look(_) => vec![String::new()],
        HirKind::Literal(l) => vec![String::from_utf8(l.0.to_vec()).ok()?.to_lowercase()],
        HirKind::Class(c) => {
            let r: Vec<(u32, u32)> = match c {
                Class::Bytes(c) => c.ranges().iter().map(|r| (r.start() as u32, r.end() as u32)).collect(),
                Class::Unicode(c) => c.ranges().iter().map(|r| (r.start() as u32, r.end() as u32)).collect(),
            };
            if r.iter().map(|(a, b)| b - a + 1).sum::<u32>() > 12 {
                return None;
            }
            // (?i)k also matches the Kelvin sign: a letter outside ASCII is never what a page has there
            r.into_iter().flat_map(|(a, b)| a..=b).filter(|c| *c < 128).filter_map(char::from_u32).map(|c| c.to_lowercase().to_string()).collect()
        }
        HirKind::Capture(c) => exact(&c.sub)?,
        HirKind::Repetition(r) if r.min == 0 && r.max == Some(1) => {
            let mut v = exact(&r.sub)?;
            v.push(String::new());
            v
        }
        HirKind::Repetition(r) if Some(r.min) == r.max && r.min <= 4 => {
            let one = exact(&r.sub)?;
            let mut v = vec![String::new()];
            for _ in 0..r.min {
                v = product(&v, &one)?;
            }
            v
        }
        HirKind::Repetition(_) => return None,
        HirKind::Alternation(a) => {
            let mut v = Vec::new();
            for x in a {
                v.extend(exact(x)?);
            }
            v
        }
        HirKind::Concat(p) => {
            let mut v = vec![String::new()];
            for x in p {
                v = product(&v, &exact(x)?)?;
            }
            v
        }
    };
    out.sort();
    out.dedup();
    (!out.is_empty() && out.len() <= MAX_SET).then_some(out)
}

fn product(a: &[String], b: &[String]) -> Option<Vec<String>> {
    (a.len() * b.len() <= MAX_SET).then(|| a.iter().flat_map(|x| b.iter().map(move |y| format!("{x}{y}"))).collect())
}

/// Lower-case strings of which at least one is in every text the pattern matches.
fn needs(h: &Hir) -> Option<Vec<String>> {
    fn better(a: Option<Vec<String>>, b: Option<Vec<String>>) -> Option<Vec<String>> {
        match (a, b) {
            (Some(x), Some(y)) => Some(if (score(&y).min(8), std::cmp::Reverse(y.len())) > (score(&x).min(8), std::cmp::Reverse(x.len())) { y } else { x }),
            (x, y) => x.or(y),
        }
    }
    if let Some(v) = exact(h) {
        return Some(v);
    }
    match h.kind() {
        HirKind::Capture(c) => needs(&c.sub),
        HirKind::Repetition(r) if r.min >= 1 => needs(&r.sub),
        HirKind::Alternation(a) => {
            let mut all = Vec::new();
            for x in a {
                all.extend(needs(x)?);
            }
            all.sort();
            all.dedup();
            (all.len() <= 200).then_some(all)
        }
        HirKind::Concat(parts) => {
            let mut best = None;
            let mut run = vec![String::new()];
            for x in parts {
                match exact(x) {
                    Some(e) => match product(&run, &e) {
                        Some(p) => run = p,
                        None => best = better(best, Some(std::mem::replace(&mut run, e))),
                    },
                    None => {
                        best = better(best, Some(std::mem::replace(&mut run, vec![String::new()])));
                        best = better(best, needs(x));
                    }
                }
            }
            better(best, Some(run))
        }
        _ => None,
    }
}

/// `needs` of a pattern, when it is long enough to be worth looking for.
pub fn needles(pattern: &str) -> Option<Vec<String>> {
    let h = regex_syntax::ParserBuilder::new().unicode(false).utf8(false).build().parse(pattern).ok()?;
    needs(&h).filter(|v| v.iter().all(|s| s.len() >= 3))
}

// ---------------------------------------------------------------------------- running

impl Packs {
    pub fn new(checks: Vec<Check>) -> Self {
        let mut always = Vec::new();
        let mut index: HashMap<String, usize> = HashMap::new();
        let mut words: Vec<String> = Vec::new();
        let mut behind: Vec<Vec<usize>> = Vec::new();
        for (i, c) in checks.iter().enumerate() {
            let best = c.conds.iter().filter(|c| c.field == "response.body" && !c.negated).filter_map(|c| needles(&c.pattern)).max_by_key(|v| v.iter().map(|s| s.len()).min());
            let Some(list) = best else {
                always.push(i);
                continue;
            };
            for w in list {
                let k = *index.entry(w.clone()).or_insert_with(|| {
                    words.push(w);
                    behind.push(Vec::new());
                    words.len() - 1
                });
                behind[k].push(i);
            }
        }
        let finder = (!words.is_empty()).then(|| AhoCorasickBuilder::new().ascii_case_insensitive(true).match_kind(MatchKind::Standard).build(&words).ok()).flatten();
        Packs { checks, always, finder, behind }
    }

    /// Reads every pack; a broken line only costs that pack (the tests keep them all valid).
    pub fn load(files: &[(String, String)]) -> Self {
        let mut all = Vec::new();
        let mut ids = HashSet::new();
        for (name, text) in files {
            match parse(text) {
                Ok(v) => all.extend(v.into_iter().filter(|c| ids.insert(c.id.clone()))),
                Err(e) => eprintln!("check pack {name}: {e}"),
            }
        }
        Packs::new(all)
    }

    pub fn get(&self, id: &str) -> Option<&Check> {
        self.checks.iter().find(|c| c.id == id)
    }

    /// Which checks can fire at all: those whose fixed text is in the body, and those without one.
    fn candidates(&self, cx: &Cx) -> Vec<bool> {
        let mut todo = vec![false; self.checks.len()];
        for &i in &self.always {
            todo[i] = true;
        }
        if let (Some(f), true) = (&self.finder, cx.is_text()) {
            for m in f.find_overlapping_iter(cx.body().as_bytes()) {
                for &i in &self.behind[m.pattern().as_usize()] {
                    todo[i] = true;
                }
            }
        }
        todo
    }

    /// Everything the enabled checks find in one exchange.
    pub fn run(&self, cx: &Cx, off: &HashSet<String>) -> Vec<Hit<'_>> {
        let todo = self.candidates(cx);
        let mut out = Vec::new();
        for (i, c) in self.checks.iter().enumerate() {
            if todo[i] && !off.contains(&c.id) {
                out.extend(evaluate(c, cx).into_iter().map(|evidence| Hit { check: c, evidence }));
            }
        }
        out
    }
}

/// The evidence of a check that fires: one text, or every distinct value for `once: match`.
pub fn evaluate(c: &Check, cx: &Cx) -> Vec<String> {
    let mut best: Vec<String> = Vec::new();
    let mut grouped = false;
    // header and request conditions are cheap: they decide first
    let (body, first): (Vec<&Cond>, Vec<&Cond>) = c.conds.iter().partition(|c| c.field == "response.body" || c.field.starts_with("fact."));
    for cond in first.into_iter().chain(body) {
        if let Some(name) = cond.field.strip_prefix("fact.") {
            let v = cx.fact(name);
            if v.is_empty() {
                return Vec::new();
            }
            best = v;
            grouped = true;
            continue;
        }
        let Some(re) = cond.re() else { return Vec::new() };
        let value = cx.field(&cond.field);
        if cond.negated {
            if value.is_some_and(|v| re.is_match(v.as_bytes())) {
                return Vec::new();
            }
            continue;
        }
        let Some(value) = value else { return Vec::new() };
        let mut found: Vec<String> = Vec::new();
        let group = re.captures_len() > 1;
        for m in re.captures_iter(value.as_bytes()).take(200) {
            let mut g = m.get(1).or_else(|| m.get(0)).map(|x| String::from_utf8_lossy(x.as_bytes()).trim().to_string()).unwrap_or_default();
            if !cond.valid.is_empty() {
                match crate::facts::valid(&cond.valid, &g) {
                    Some(v) => g = v,
                    None => continue,
                }
            }
            let g: String = g.chars().take(300).collect();
            if !found.contains(&g) {
                found.push(g);
            }
            if c.once != Once::Match || found.len() >= MAX_VALUES {
                break;
            }
        }
        if found.is_empty() {
            return Vec::new();
        }
        if best.is_empty() || (group && !grouped) {
            best = found;
            grouped = group;
        }
    }
    if best.is_empty() {
        best.push(String::new());
    }
    best.truncate(if c.once == Once::Match { MAX_VALUES } else { 1 });
    best
}

// ---------------------------------------------------------------------------- as an editable check

/// The check in the YAML format of the checks folder, to read or to copy and change.
pub fn to_yaml(c: &Check) -> String {
    let q = |s: &str| format!("'{}'", s.replace('\'', "''"));
    let mut y = format!("id: {}\nname: {}\ntype: passive\nseverity: {}\nconfidence: {}\n", c.id, q(&c.name), c.severity, c.confidence);
    if !c.tags.is_empty() {
        y.push_str(&format!("tags: [{}]\n", c.tags.join(", ")));
    }
    if !c.over.is_empty() {
        y.push_str(&format!("over: [{}]\n", c.over.join(", ")));
    }
    y.push_str(&format!("once: {}\ndescription: {}\nremediation: {}\nmatch:\n", c.once.name(), q(&c.description), q(&c.fix)));
    for k in &c.conds {
        y.push_str(&format!("  - where: {}\n", k.field));
        if k.pattern.is_empty() {
            y.push_str("    exists: true\n");
        } else {
            y.push_str(&format!("    {}: {}\n    case_sensitive: true\n", if k.negated { "not_regex" } else { "regex" }, q(&k.pattern)));
            if !k.valid.is_empty() {
                y.push_str(&format!("    valid: {}\n", k.valid));
            }
        }
    }
    y.push_str(&format!("report: {}\n", q(&c.report)));
    y
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facts::Ex;

    /// `{a20}` letters and digits, `{h}` hex, `{U}` capitals and digits, `{d}` digits, `{b}` base64url,
    /// `{l}` small letters; `{u}` a UUID. Examples never hold a string that looks like a real key.
    /// `{jwt:key:header|claims}`, `{flask:key:json}`, `{express:key:id}`, `{b64::text}`: signed or encoded.
    fn fill(s: &str) -> String {
        let s = &s.replace("{nul}", "\0").replace("{x02}", "\u{2}").replace("{x05}", "\u{5}");
        let signed = regex::Regex::new(r"\{(jwt|flask|express|b64|b64u):([^:]*):(.*?)\}~").unwrap();
        let s = &signed.replace_all(s, |c: &regex::Captures| crate::facts::sign_for_tests(&c[1], &c[3], &c[2])).into_owned();
        let re = regex::Regex::new(r"\{([ahUdblu])(\d*)\}").unwrap();
        let mut n = 7u64;
        re.replace_all(s, |c: &regex::Captures| {
            let set = match &c[1] {
                "a" => "Ab3Cd4Ef5Gh6Jk7Lm8Np9Qr2StUvWxYz",
                "h" | "u" => "0a1b2c3d4e5f6789",
                "U" => "A2B3C4D5E6F7GHJKLMNPQRSTUVWXYZ",
                "d" => "7391826450",
                "l" => "qwertzuiopasdfghjklyxcvbnm",
                _ => "Ab3-Cd4_Ef5Gh6Jk7Lm8Np9Qr2StUvWxYz",
            }
            .as_bytes();
            let len = if &c[1] == "u" { 32 } else { c[2].parse().unwrap() };
            let mut t: String = (0..len)
                .map(|_| {
                    n = n.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                    set[(n >> 33) as usize % set.len()] as char
                })
                .collect();
            if &c[1] == "u" {
                t = format!("{}-{}-4{}-a{}-{}", &t[..8], &t[8..12], &t[13..16], &t[17..20], &t[20..]);
            }
            t
        })
        .into_owned()
    }

    fn exchange(lines: &[String]) -> Ex<'static> {
        let mut ex = Ex { host: "shop.example".into(), tls: true, method: "GET".into(), path: "/".into(), status: 200, ..Default::default() };
        let mut body: Vec<String> = Vec::new();
        for l in lines {
            let (k, v) = l.split_once(' ').unwrap();
            let v = fill(v);
            let header = |v: &str| v.split_once(':').map(|(a, b)| (a.trim().to_string(), b.trim().to_string())).unwrap_or_else(|| panic!("header {v}"));
            match k {
                "" => body.push(v),
                "h" => ex.resp.push(header(&v)),
                "r" => ex.req.push(header(&v)),
                "b" => ex.req_body = v.into(),
                "s" => ex.status = v.trim().parse().unwrap(),
                "u" => ex.tls = v.trim() == "https",
                "o" => ex.host = v.trim().into(),
                "q" => {
                    let (m, t) = v.split_once(' ').unwrap();
                    ex.method = m.into();
                    let (p, q) = t.trim().split_once('?').unwrap_or((t.trim(), ""));
                    ex.path = p.into();
                    ex.query = q.into();
                }
                _ => panic!("example line {l}"),
            }
        }
        ex.body = body.join("\n").into();
        if !ex.resp.iter().any(|h| h.0.eq_ignore_ascii_case("content-type")) {
            ex.resp.push(("Content-Type".into(), "text/html; charset=utf-8".into()));
        }
        // "Content-Type: -" in an example: the header is missing
        ex.resp.retain(|h| !(h.0.eq_ignore_ascii_case("content-type") && h.1 == "-"));
        ex
    }

    fn files() -> Vec<(String, String)> {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let dir = [dir.join("assets/protected/packs"), dir.join("packs")].into_iter().find(|d| d.exists()).unwrap();
        let mut v: Vec<(String, String)> = std::fs::read_dir(dir).unwrap().flatten().map(|e| (e.file_name().to_string_lossy().into_owned(), std::fs::read_to_string(e.path()).unwrap())).collect();
        v.sort();
        v
    }

    #[test]
    fn packs_are_valid() {
        let mut ids = HashSet::new();
        let mut names = HashSet::new();
        let mut bad = Vec::new();
        let mut slow = Vec::new();
        for (f, t) in files() {
            let list = parse(&t).unwrap_or_else(|e| panic!("{f}: {e}"));
            println!("{f}: {}", list.len());
            for c in &list {
                let mut say = |m: String| bad.push(format!("{f} {}: {m}", c.id));
                if !ids.insert(c.id.clone()) {
                    say("id used twice".into());
                }
                if !names.insert(c.name.to_lowercase()) {
                    say("name used twice".into());
                }
                if !c.id.chars().all(|x| x.is_ascii_lowercase() || x.is_ascii_digit() || x == '-') {
                    say("id characters".into());
                }
                if c.description.len() < 25 || c.fix.len() < 15 || c.pack.is_empty() || c.tags.is_empty() {
                    say("needs a description, a fix, a title and tags".into());
                }
                if c.yes.is_empty() {
                    say("no example".into());
                }
                if c.conds.iter().all(|x| x.negated) {
                    say("only negative conditions".into());
                }
                for k in &c.conds {
                    if let Err(e) = build(&k.pattern) {
                        say(format!("{}: {e}", k.pattern));
                    }
                    if k.field == "response.body" && !k.negated && needles(&k.pattern).is_none() {
                        slow.push(c.id.clone());
                    }
                }
            }
        }
        assert!(bad.is_empty(), "\n{}", bad.join("\n"));
        println!("{} checks; no fixed text: {slow:?}", ids.len());
        assert!(slow.len() <= 25, "too many patterns without fixed text: {slow:?}");
        assert!(ids.len() >= 500, "{}", ids.len());
    }

    #[test]
    fn every_example_fires_and_counterexamples_do_not() {
        let packs = Packs::load(&files());
        let off = HashSet::new();
        let mut bad = Vec::new();
        for c in &packs.checks {
            let ex = exchange(&c.yes);
            let hits = packs.run(&Cx::new(&ex), &off);
            let mine: Vec<&Hit> = hits.iter().filter(|h| h.check.id == c.id).collect();
            if mine.is_empty() {
                bad.push(format!("{} does not fire on {:?}", c.id, c.yes));
            } else if mine[0].evidence.is_empty() && c.report.contains("{{match}}") {
                bad.push(format!("{} has no evidence to show", c.id));
            }
            if !c.no.is_empty() {
                let ex = exchange(&c.no);
                if packs.run(&Cx::new(&ex), &off).iter().any(|h| h.check.id == c.id) {
                    bad.push(format!("{} fires on {:?}", c.id, c.no));
                }
            }
            // the copy a user can edit means the same
            match crate::checks::compile(&to_yaml(c)) {
                Err(e) => bad.push(format!("{} as YAML: {e}", c.id)),
                Ok(y) => {
                    let (t, rq, rs) = raw(&exchange(&c.yes));
                    if crate::checks::evaluate(&y, &crate::checks::EvalCtx::new(&t, &rq, Some(&rs), 5), None, &Default::default()).is_none() {
                        bad.push(format!("{} as YAML does not fire on {:?}", c.id, c.yes));
                    }
                }
            }
        }
        assert!(bad.is_empty(), "{} problems\n{}", bad.len(), bad.join("\n"));
    }

    /// An example as the bytes the proxy sees.
    fn raw(ex: &Ex) -> (crate::http::Target, Vec<u8>, Vec<u8>) {
        let head = |h: &[(String, String)]| h.iter().map(|(k, v)| format!("{k}: {v}\r\n")).collect::<String>();
        let q = if ex.query.is_empty() { String::new() } else { format!("?{}", ex.query) };
        (
            crate::http::Target { host: ex.host.clone(), port: if ex.tls { 443 } else { 80 }, tls: ex.tls },
            format!("{} {}{q} HTTP/1.1\r\nHost: {}\r\n{}\r\n{}", ex.method, ex.path, ex.host, head(&ex.req), ex.req_body).into_bytes(),
            format!("HTTP/1.1 {} X\r\n{}\r\n{}", ex.status, head(&ex.resp), ex.body).into_bytes(),
        )
    }

    /// `BELCHY_CORPUS=<folder> cargo test corpus -- --ignored --nocapture`: what the checks say about
    /// real pages and scripts, and how long they take. `*.http` files hold a response with its headers.
    #[test]
    #[ignore]
    fn corpus() {
        let packs = Packs::load(&files());
        let off = HashSet::new();
        let mut by: std::collections::BTreeMap<String, Vec<String>> = Default::default();
        let (mut n, mut size, mut worst) = (0, 0, (0, String::new()));
        let mut cost = vec![(std::time::Duration::ZERO, 0u32); packs.checks.len()];
        let (mut parse, mut find) = (std::time::Duration::ZERO, std::time::Duration::ZERO);
        let t0 = std::time::Instant::now();
        packs.checks.iter().flat_map(|c| &c.conds).for_each(|c| assert!(c.re().is_some()));
        println!("compiling every pattern: {:?}", t0.elapsed());
        let t0 = std::time::Instant::now();
        let mut paths: Vec<_> = std::env::var("BELCHY_CORPUS").unwrap().split(';').flat_map(|d| std::fs::read_dir(d).unwrap().flatten().map(|e| e.path()).collect::<Vec<_>>()).collect();
        paths.sort();
        for p in paths {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            let Ok(b) = std::fs::read(&p) else { continue };
            let host = name.trim_end_matches(".http").to_string();
            let target = crate::http::Target { host, port: 443, tls: true };
            let rs = if name.ends_with(".http") {
                b
            } else {
                let ct = if name.ends_with("html") { "text/html; charset=utf-8" } else { "application/javascript" };
                [format!("HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\n\r\n").into_bytes(), b].concat()
            };
            let t = std::time::Instant::now();
            let ex = Ex::from_raw(&target, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", &rs);
            let cx = Cx::new(&ex);
            for h in packs.run(&cx, &off) {
                by.entry(format!("{:8} {}", h.check.severity, h.check.id)).or_default().push(format!("{name}: {}", h.evidence.chars().take(110).collect::<String>().replace('\n', " ")));
            }
            let ms = t.elapsed().as_millis();
            if std::env::var("BELCHY_PROFILE").is_ok() {
                let t = std::time::Instant::now();
                let ex = Ex::from_raw(&target, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", &rs);
                parse += t.elapsed();
                let cx = Cx::new(&ex);
                let t = std::time::Instant::now();
                let todo = packs.candidates(&cx);
                find += t.elapsed();
                for (i, c) in packs.checks.iter().enumerate().filter(|(i, _)| todo[*i]) {
                    let t = std::time::Instant::now();
                    evaluate(c, &cx);
                    cost[i].0 += t.elapsed();
                    cost[i].1 += 1;
                }
            }
            if ms > worst.0 {
                worst = (ms, format!("{name} ({} kB)", rs.len() / 1024));
            }
            n += 1;
            size += rs.len();
        }
        for (k, v) in &by {
            println!("{k} x{}\n    {}", v.len(), v.iter().take(4).cloned().collect::<Vec<_>>().join("\n    "));
        }
        let mut order: Vec<usize> = (0..cost.len()).filter(|i| cost[*i].1 > 0).collect();
        order.sort_by_key(|i| std::cmp::Reverse(cost[*i].0));
        println!("parse {parse:?}, fixed text {find:?}, checks {:?}", cost.iter().map(|c| c.0).sum::<std::time::Duration>());
        for i in order.into_iter().take(45) {
            println!("  {:>9.1?} in {:>3} files  {}", cost[i].0, cost[i].1, packs.checks[i].id);
        }
        println!("{n} files, {} MB, {} ms in all, slowest {} ms {}", size >> 20, t0.elapsed().as_millis(), worst.0, worst.1);
    }

    #[test]
    fn needles_of_patterns() {
        assert_eq!(needles(r"\b(glpat-[0-9A-Za-z_-]{20,})"), Some(vec!["glpat-".into()]));
        assert_eq!(needles(r"(?i)whitelabel error page"), Some(vec!["whitelabel error page".into()]));
        assert_eq!(needles(r"(?:fo|ba[rz]x)\d+"), None);
        assert_eq!(needles(r"(?:fooo|barx)\d+"), Some(vec!["barx".into(), "fooo".into()]));
        assert_eq!(needles(r"\d+[a-z]*(?:abc)?"), None);
        assert_eq!(needles(r"\bsq[pa]_[a-f0-9]{40}"), Some(vec!["sqa_".into(), "sqp_".into()]));
        assert_eq!(needles(r"(?i)(?:password|pwd)\d+"), Some(vec!["password".into(), "pwd".into()]));
    }

    #[test]
    fn a_general_page_is_quiet() {
        let ex = exchange(&[" <!doctype html><html lang=en><head><meta charset=utf-8><title>Shop</title></head><body><h1>Welcome</h1><p>Our error policy, tokens and cookies are explained here.</p></body></html>".to_string()]);
        let packs = Packs::load(&files());
        let hits: Vec<String> = packs.run(&Cx::new(&ex), &HashSet::new()).iter().filter(|h| h.check.severity != "info").map(|h| h.check.id.clone()).collect();
        assert!(hits.is_empty(), "{hits:?}");
    }
}
