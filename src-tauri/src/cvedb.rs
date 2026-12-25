//! The offline list of known vulnerabilities (CVE): built from the public NVD feeds and CISA's
//! list of exploited vulnerabilities, kept as one compact file and searched without a connection.
//!
//! This module has no dependency on the rest of Belchy, so `examples/cvepack.rs` can build the
//! list that ships inside the program from the same code that updates it on the user's computer.
//!
//! File: `MAGIC`, header length (u32 LE), header JSON, index length (u32 LE), index (zstd), blocks.
//! The index holds every product name; what affects a product and the CVE texts are in small zstd
//! blocks that are only unpacked when a lookup needs them.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;

use serde::{Deserialize, Serialize};

const MAGIC: &[u8; 8] = b"BLCVE01\n";
const CVES_PER_BLOCK: usize = 512;
/// a product block is closed when it holds this much text
const PRODUCT_BLOCK: usize = 96 * 1024;
const MAX_DESC: usize = 340;
const MAX_LINKS: usize = 3;
const MAX_RANGES: usize = 300;

// field separators inside the blocks (removed from all texts)
const F: char = '\x1f';
const E: char = '\x1e';

// ---------------------------------------------------------------------------- records

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Affects {
    pub vendor: String,
    pub product: String,
    /// what it runs in: "wordpress", "node.js", … (empty: nothing in particular)
    pub sw: String,
    /// `=1.2` | `*` | `[1.0;)1.5` (from incl. / to excl.), `(`, `]`
    pub ranges: Vec<String>,
    /// other software that has to be there as well
    pub with: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Cve {
    pub id: String,
    pub published: String,
    pub score: f32,
    /// critical | high | medium | low | "" (not rated)
    pub severity: String,
    /// attack vector, privileges, user interaction: "NNN" = network, none, none
    pub access: String,
    pub cwe: String,
    /// exploited in the wild (CISA): the date it was listed
    pub kev: String,
    pub ransomware: bool,
    /// a public proof of concept or exploit is known
    pub poc: bool,
    pub exploits: Vec<String>,
    pub text: String,
}

#[derive(Clone, Debug, Default)]
pub struct Record {
    pub cve: Cve,
    pub affects: Vec<Affects>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Header {
    /// day of the newest data in the list
    pub date: String,
    /// "web": products seen on the web only · "full": everything
    pub kind: String,
    pub cves: usize,
    pub products: usize,
    pub exploits: usize,
    pub kev: usize,
}

// ---------------------------------------------------------------------------- versions

#[derive(PartialEq, Debug)]
enum Part {
    Num(u64),
    Word(String),
}

fn parts(v: &str) -> Vec<Part> {
    let v = v.trim().trim_start_matches(['v', 'V', '=']).to_ascii_lowercase();
    // "1:2.3" (package epoch), "1.2+build"
    let v = v.split_once(':').filter(|(a, _)| a.bytes().all(|c| c.is_ascii_digit())).map(|(_, b)| b.to_string()).unwrap_or(v);
    let v = v.split('+').next().unwrap_or("");
    let mut out = Vec::new();
    let b = v.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let s = i;
        if b[i].is_ascii_digit() {
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            out.push(Part::Num(v[s..i].parse().unwrap_or(u64::MAX)));
        } else if b[i].is_ascii_alphabetic() {
            while i < b.len() && b[i].is_ascii_alphabetic() {
                i += 1;
            }
            // "2.0.0.Final", "3.2.1.RELEASE": the plain release
            if !matches!(&v[s..i], "final" | "ga" | "release" | "stable") {
                out.push(Part::Word(v[s..i].to_string()));
            }
        } else {
            i += 1;
        }
    }
    out
}

/// Where a word stands against the plain release: before it (beta) or after it (1.0.2k, SP1).
fn word_rank(w: &str) -> i8 {
    match w {
        "alpha" | "beta" | "rc" | "cr" | "dev" | "pre" | "preview" | "snapshot" | "canary" | "nightly" | "next" | "m" | "milestone" | "a" | "b" if w.len() > 1 || w == "m" => -1,
        _ => 1,
    }
}

pub fn compare(a: &str, b: &str) -> Ordering {
    let (a, b) = (parts(a), parts(b));
    for i in 0..a.len().max(b.len()) {
        let o = match (a.get(i), b.get(i)) {
            (Some(Part::Num(x)), Some(Part::Num(y))) => x.cmp(y),
            (Some(Part::Word(x)), Some(Part::Word(y))) => word_rank(x).cmp(&word_rank(y)).then_with(|| x.cmp(y)),
            // 1.0.2.1 is later than 1.0.2k and 1.0.2-beta
            (Some(Part::Num(_)), Some(Part::Word(_))) => Ordering::Greater,
            (Some(Part::Word(_)), Some(Part::Num(_))) => Ordering::Less,
            (Some(Part::Num(x)), None) => x.cmp(&0),
            (None, Some(Part::Num(y))) => 0.cmp(y),
            (Some(Part::Word(x)), None) => word_rank(x).cmp(&0),
            (None, Some(Part::Word(y))) => 0.cmp(&word_rank(y)),
            (None, None) => Ordering::Equal,
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Hit {
    No,
    /// the version is inside a range or listed by name
    Yes,
    /// the list gives no versions for this product
    Any,
}

/// "R36" (NGINX Plus) says nothing about 1.18.0: only versions of the same kind are compared.
fn same_kind(a: &str, b: &str) -> bool {
    matches!((parts(a).first(), parts(b).first()), (Some(Part::Num(_)), Some(Part::Num(_))) | (Some(Part::Word(_)), Some(Part::Word(_))))
}

pub fn in_range(version: &str, range: &str) -> Hit {
    if range == "*" {
        return Hit::Any;
    }
    if let Some(v) = range.strip_prefix('=') {
        return if compare(version, v) == Ordering::Equal { Hit::Yes } else { Hit::No };
    }
    for p in range.split(';') {
        let mut c = p.chars();
        let (op, v) = (c.next(), c.as_str());
        let o = compare(version, v);
        let ok = match op {
            Some('[') => o != Ordering::Less,
            Some('(') => o == Ordering::Greater,
            Some(']') => o != Ordering::Greater,
            Some(')') => o == Ordering::Less,
            _ => false,
        };
        if !ok || !same_kind(version, v) {
            return Hit::No;
        }
    }
    Hit::Yes
}

/// The version that ends the range: (version, true = first fixed one / false = last affected one).
pub fn range_end(range: &str) -> Option<(&str, bool)> {
    range.split(';').find_map(|p| p.strip_prefix(')').map(|v| (v, true)).or_else(|| p.strip_prefix(']').map(|v| (v, false))))
}

/// A range in words: "2.4.0 up to 2.4.49", "before 2.4.50".
pub fn range_text(range: &str) -> String {
    if range == "*" {
        return "no versions given".into();
    }
    if let Some(v) = range.strip_prefix('=') {
        return v.to_string();
    }
    let mut from = String::new();
    let mut to = String::new();
    for p in range.split(';') {
        match p.split_at(p.len().min(1)) {
            ("[", v) => from = format!("from {v}"),
            ("(", v) => from = format!("after {v}"),
            ("]", v) => to = format!("up to {v}"),
            (")", v) => to = format!("before {v}"),
            _ => {}
        }
    }
    format!("{from} {to}").trim().to_string()
}

// ---------------------------------------------------------------------------- names

/// Lower-case letters and digits only: "Contact Form 7", "contact-form-7" and "contact_form_7" meet.
pub fn norm(s: &str) -> String {
    s.chars().filter(|c| c.is_alphanumeric()).flat_map(|c| c.to_lowercase()).collect()
}

fn clean(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect::<String>().split_whitespace().collect::<Vec<_>>().join(" ")
}

fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        return s.to_string();
    }
    let cut: String = s.chars().take(n).collect();
    // end on a sentence when most of the text stays, else on a word
    if let Some(i) = cut.rfind(". ").filter(|i| *i > n / 2) {
        return cut[..=i].to_string();
    }
    format!("{}…", cut.rsplit_once(' ').map(|x| x.0).unwrap_or(&cut))
}

/// The fields of a CPE 2.3 name, without its escapes.
fn cpe_fields(cpe: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut esc = false;
    for c in cpe.chars() {
        match c {
            _ if esc => {
                out.last_mut().unwrap().push(c);
                esc = false;
            }
            '\\' => esc = true,
            ':' => out.push(String::new()),
            _ => out.last_mut().unwrap().push(c),
        }
    }
    out
}

fn any(s: &str) -> bool {
    matches!(s, "" | "*" | "-")
}

struct CpeName {
    part: char,
    vendor: String,
    product: String,
    version: String,
    sw: String,
}

fn cpe(name: &str) -> Option<CpeName> {
    let f = cpe_fields(name);
    if f.len() < 5 || f[0] != "cpe" || f[1] != "2.3" {
        return None;
    }
    let get = |i: usize| f.get(i).map(|s| s.as_str()).unwrap_or("*");
    let mut version = if any(get(5)) { String::new() } else { get(5).to_string() };
    if !version.is_empty() && !any(get(6)) {
        version = format!("{version}-{}", get(6));
    }
    Some(CpeName {
        part: get(2).chars().next().unwrap_or('a'),
        vendor: clean(get(3)),
        product: clean(get(4)),
        version,
        sw: if any(get(10)) { String::new() } else { clean(get(10)) },
    })
}

// ---------------------------------------------------------------------------- reading the feeds

#[derive(Deserialize)]
struct RawItem<'a> {
    #[serde(borrow)]
    cve: RawCve<'a>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawCve<'a> {
    id: String,
    #[serde(default)]
    published: String,
    #[serde(default)]
    vuln_status: String,
    #[serde(default, borrow)]
    descriptions: Vec<RawText<'a>>,
    #[serde(default)]
    metrics: RawMetrics,
    #[serde(default, borrow)]
    weaknesses: Vec<RawWeak<'a>>,
    #[serde(default, borrow)]
    configurations: Vec<RawConfig<'a>>,
    #[serde(default, borrow)]
    references: Vec<RawRef<'a>>,
    #[serde(default, borrow)]
    affected: Vec<RawAffected<'a>>,
    #[serde(default)]
    cisa_exploit_add: Option<String>,
}

#[derive(Deserialize)]
struct RawText<'a> {
    #[serde(borrow)]
    lang: Cow<'a, str>,
    #[serde(borrow)]
    value: Cow<'a, str>,
}

#[derive(Deserialize)]
struct RawWeak<'a> {
    #[serde(default, borrow)]
    description: Vec<RawText<'a>>,
}

#[derive(Deserialize, Default)]
struct RawMetrics {
    #[serde(default, rename = "cvssMetricV31")]
    v31: Vec<RawMetric>,
    #[serde(default, rename = "cvssMetricV30")]
    v30: Vec<RawMetric>,
    #[serde(default, rename = "cvssMetricV40")]
    v40: Vec<RawMetric>,
    #[serde(default, rename = "cvssMetricV2")]
    v2: Vec<RawMetric>,
    #[serde(default, rename = "ssvcV203")]
    ssvc: Vec<RawSsvc>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawMetric {
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    cvss_data: RawCvss,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct RawCvss {
    #[serde(default)]
    base_score: f32,
    #[serde(default)]
    vector_string: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSsvc {
    #[serde(default)]
    ssvc_data: RawSsvcData,
}

#[derive(Deserialize, Default)]
struct RawSsvcData {
    #[serde(default)]
    options: Vec<BTreeMap<String, serde_json::Value>>,
}

#[derive(Deserialize)]
struct RawConfig<'a> {
    #[serde(default)]
    operator: Option<String>,
    #[serde(default, borrow)]
    nodes: Vec<RawNode<'a>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawNode<'a> {
    #[serde(default, borrow)]
    cpe_match: Vec<RawMatch<'a>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawMatch<'a> {
    #[serde(default)]
    vulnerable: bool,
    #[serde(borrow)]
    criteria: Cow<'a, str>,
    #[serde(default)]
    version_start_including: Option<String>,
    #[serde(default)]
    version_start_excluding: Option<String>,
    #[serde(default)]
    version_end_including: Option<String>,
    #[serde(default)]
    version_end_excluding: Option<String>,
}

#[derive(Deserialize)]
struct RawRef<'a> {
    #[serde(borrow)]
    url: Cow<'a, str>,
    #[serde(default, borrow)]
    tags: Vec<Cow<'a, str>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawAffected<'a> {
    #[serde(default, borrow)]
    affected_data: Vec<RawProduct<'a>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawProduct<'a> {
    #[serde(default, borrow)]
    vendor: Cow<'a, str>,
    #[serde(default, borrow)]
    product: Cow<'a, str>,
    #[serde(default, borrow, rename = "collectionURL")]
    collection_url: Cow<'a, str>,
    #[serde(default, borrow)]
    package_name: Cow<'a, str>,
    #[serde(default, borrow)]
    cpes: Vec<Cow<'a, str>>,
    #[serde(default)]
    default_status: String,
    #[serde(default)]
    versions: Vec<RawVersion>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawVersion {
    #[serde(default)]
    version: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    version_type: Option<String>,
    #[serde(default)]
    less_than: Option<String>,
    #[serde(default)]
    less_than_or_equal: Option<String>,
    /// where the status turns inside the range: the fixed release of each branch
    #[serde(default)]
    changes: Vec<RawChange>,
}

#[derive(Deserialize)]
struct RawChange {
    #[serde(default)]
    at: String,
    #[serde(default)]
    status: String,
}

/// "from 1.5.13, fixed in 1.26.2 and 1.27.1" → 1.5.13 up to 1.26.2, and 1.27.0 up to 1.27.1.
fn branches(from: Option<&str>, changes: &[RawChange]) -> Vec<String> {
    let mut at: Vec<String> = changes.iter().filter(|c| c.status == "unaffected").filter_map(|c| real_version(&c.at)).collect();
    at.sort_by(|a, b| compare(a, b));
    let mut out = Vec::new();
    let mut last: Option<String> = None;
    for v in at {
        let head = v.split('.').take(2).collect::<Vec<_>>().join(".");
        match &last {
            None => out.push(from.map(|f| format!("[{f};){v}")).unwrap_or_else(|| format!("){v}"))),
            Some(l) if *l != head => out.push(format!("[{head};){v}")),
            _ => continue,
        }
        last = Some(head);
    }
    out
}

fn severity(score: f32) -> &'static str {
    match score {
        s if s >= 9.0 => "critical",
        s if s >= 7.0 => "high",
        s if s >= 4.0 => "medium",
        s if s > 0.0 => "low",
        _ => "",
    }
}

/// "NNN" from a CVSS vector: attack vector, privileges required, user interaction.
fn access(vector: &str) -> String {
    let get = |k: &str| vector.split('/').find_map(|p| p.strip_prefix(k)).and_then(|v| v.chars().next());
    match (get("AV:"), get("PR:").or_else(|| get("Au:")), get("UI:")) {
        (Some(av), Some(pr), ui) => [av, pr, ui.unwrap_or('?')].iter().collect(),
        _ => String::new(),
    }
}

/// A version as written by the CVE's author → a usable one ("n/a", "all", "unspecified" → none).
fn real_version(v: &str) -> Option<String> {
    let v = clean(v);
    let v = v.trim_start_matches(['v', 'V']).trim();
    (v.bytes().any(|c| c.is_ascii_digit()) && v.len() <= 40 && !v.contains(' ') && !v.contains([';', F, E])).then(|| v.to_string())
}

fn ranges_of(p: &RawProduct) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut fixed: Option<String> = None;
    let mut no_version = false;
    for v in &p.versions {
        if matches!(v.version_type.as_deref(), Some("git" | "original_commit_for_fix" | "rpm")) {
            continue;
        }
        if v.status == "unaffected" {
            // "everything is affected, except from 1.2.3 on"
            if p.default_status == "affected" {
                if let Some(x) = real_version(&v.version) {
                    if fixed.as_ref().is_none_or(|f| compare(&x, f) == Ordering::Less) {
                        fixed = Some(x);
                    }
                }
            }
            continue;
        }
        if v.status != "affected" {
            continue;
        }
        let from = real_version(&v.version).filter(|x| x != "0");
        let to = match (&v.less_than, &v.less_than_or_equal) {
            (Some(x), _) if x != "*" => real_version(x.trim_start_matches(['<', '=', ' '])).map(|x| format!("){x}")),
            (_, Some(x)) if x != "*" => real_version(x.trim_start_matches(['<', '=', ' '])).map(|x| format!("]{x}")),
            _ => None,
        };
        let fixed_in = branches(from.as_deref(), &v.changes);
        if !fixed_in.is_empty() {
            out.extend(fixed_in);
            continue;
        }
        let bounded = v.less_than.is_some() || v.less_than_or_equal.is_some();
        // the version field itself is often a sentence: "<= 1.2.3", "before 1.5", "< 2.0"
        let words = clean(&v.version).to_ascii_lowercase();
        let said = |marks: &[&str]| marks.iter().find_map(|m| words.strip_prefix(m)).and_then(|r| real_version(r.trim()));
        match (from, to) {
            (Some(a), Some(b)) => out.push(format!("[{a};{b}")),
            (None, Some(b)) => out.push(b),
            (Some(a), None) if bounded => out.push(format!("[{a}")),
            (Some(a), None) if !a.starts_with(['<', '>', '=']) => out.push(format!("={a}")),
            _ => {
                if let Some(x) = said(&["<=", "up to and including", "through", "≤"]) {
                    out.push(format!("]{x}"));
                } else if let Some(x) = said(&["<", "before", "prior to"]) {
                    out.push(format!("){x}"));
                } else {
                    no_version = true;
                }
            }
        }
    }
    // "1.25.0 and later" next to "1.30.0 before 1.30.9": the open one ends where the next branch begins
    let starts: Vec<String> = out.iter().filter(|r| r.contains(';')).filter_map(|r| r.strip_prefix('[')?.split(';').next().map(String::from)).collect();
    for r in out.iter_mut().filter(|r| r.starts_with('[') && !r.contains(';')) {
        let next = starts.iter().filter(|s| same_kind(s, &r[1..]) && compare(s, &r[1..]) == Ordering::Greater).min_by(|a, b| compare(a, b));
        if let Some(n) = next {
            *r = format!("{r};){n}");
        }
    }
    if out.is_empty() {
        if let Some(f) = fixed {
            out.push(format!("){f}"));
        } else if no_version {
            out.push("*".into());
        }
    }
    out
}

/// Where a package comes from: (what it runs in, is the package name the product's name).
fn ecosystem(url: &str) -> Option<&'static str> {
    let u = url.to_ascii_lowercase();
    [
        ("wordpress.org", "wordpress"),
        ("npmjs", "node.js"),
        ("pypi.", "python"),
        ("packagist", "php"),
        ("rubygems", "ruby"),
        ("nuget", ".net"),
        ("maven", "java"),
        ("drupal.org", "drupal"),
        ("themeforest", "wordpress"),
        ("codecanyon", "wordpress"),
    ]
    .into_iter()
    .find(|(k, _)| u.contains(k))
    .map(|x| x.1)
}

fn add(list: &mut Vec<Affects>, a: Affects) {
    if a.product.is_empty() || a.ranges.is_empty() || matches!(a.product.as_str(), "n/a" | "unknown") {
        return;
    }
    match list.iter_mut().find(|x| x.vendor == a.vendor && x.product == a.product && x.sw == a.sw && x.with == a.with) {
        Some(x) => {
            for r in a.ranges {
                if x.ranges.len() < MAX_RANGES && !x.ranges.contains(&r) {
                    x.ranges.push(r);
                }
            }
        }
        None => list.push(a),
    }
}

fn affects(c: &RawCve) -> Vec<Affects> {
    let mut out = Vec::new();
    for conf in &c.configurations {
        let and = conf.operator.as_deref() == Some("AND");
        for (n, node) in conf.nodes.iter().enumerate() {
            let mut with = Vec::new();
            if and {
                for (_, o) in conf.nodes.iter().enumerate().filter(|(i, _)| *i != n) {
                    for m in &o.cpe_match {
                        if let Some(x) = cpe(&m.criteria) {
                            let name = x.product.replace('_', " ");
                            if !with.contains(&name) {
                                with.push(name);
                            }
                        }
                    }
                }
                let more = with.len().saturating_sub(4);
                with.truncate(4);
                if more > 0 {
                    with.push(format!("{more} more"));
                }
            }
            for m in node.cpe_match.iter().filter(|m| m.vulnerable) {
                let Some(x) = cpe(&m.criteria).filter(|x| x.part == 'a') else { continue };
                let from = m.version_start_including.as_ref().map(|v| format!("[{v}")).or(m.version_start_excluding.as_ref().map(|v| format!("({v}")));
                let to = m.version_end_including.as_ref().map(|v| format!("]{v}")).or(m.version_end_excluding.as_ref().map(|v| format!("){v}")));
                let range = match (from, to) {
                    (Some(a), Some(b)) => format!("{a};{b}"),
                    (Some(a), None) | (None, Some(a)) => a,
                    _ if !x.version.is_empty() => format!("={}", x.version),
                    _ => "*".into(),
                };
                add(&mut out, Affects { vendor: x.vendor, product: x.product, sw: x.sw, ranges: vec![clean(&range)], with: with.join(", ") });
            }
        }
    }
    let have = !out.is_empty() || !c.configurations.is_empty();
    for p in c.affected.iter().flat_map(|a| &a.affected_data) {
        let eco = ecosystem(&p.collection_url);
        // with NVD's own product list present, only the package names are new
        if have && (eco.is_none() || p.package_name.is_empty()) {
            continue;
        }
        let ranges = ranges_of(p);
        if ranges.is_empty() || (have && ranges[0] == "*") {
            continue;
        }
        let low = |s: &str| clean(s).to_lowercase().replace(' ', "_");
        if let (Some(sw), false) = (eco, p.package_name.is_empty()) {
            let name = low(&p.package_name);
            add(&mut out, Affects { vendor: low(&p.vendor), product: name, sw: sw.into(), ranges: ranges.clone(), with: String::new() });
            continue;
        }
        let names: Vec<CpeName> = p.cpes.iter().filter_map(|c| cpe(c)).collect();
        if names.is_empty() {
            let (vendor, product) = (low(&p.vendor), low(&p.product));
            // "WordPress Plugin X" and the like: the CVE says so in its text
            add(&mut out, Affects { vendor, product, sw: eco.unwrap_or("").into(), ranges, with: String::new() });
        } else {
            for x in names.into_iter().filter(|x| x.part == 'a') {
                add(&mut out, Affects { vendor: x.vendor, product: x.product, sw: x.sw, ranges: ranges.clone(), with: String::new() });
            }
        }
    }
    out
}

/// Products NVD's record leaves out: (CVE, vendor, product, range).
const MISSING: &[(&str, &str, &str, &str)] = &[
    // filed under Firefox only; the viewer is shipped inside many web applications
    ("CVE-2024-4367", "mozilla", "pdf.js", ")4.2.67"),
    ("CVE-2018-5158", "mozilla", "pdf.js", ")2.0.550"),
];

fn record(c: RawCve) -> Option<Record> {
    if c.vuln_status == "Rejected" || c.id.len() < 9 {
        return None;
    }
    let mut affects = affects(&c);
    for m in MISSING.iter().filter(|m| m.0 == c.id) {
        add(&mut affects, Affects { vendor: m.1.into(), product: m.2.into(), ranges: vec![m.3.into()], ..Default::default() });
    }
    if affects.is_empty() {
        return None;
    }
    let m = &c.metrics;
    let best = [&m.v31, &m.v30, &m.v40, &m.v2].into_iter().find(|l| !l.is_empty()).and_then(|l| l.iter().find(|x| x.kind == "Primary").or(l.first()));
    let score = best.map(|b| b.cvss_data.base_score).unwrap_or(0.0);
    let poc = m.ssvc.iter().flat_map(|s| &s.ssvc_data.options).any(|o| o.iter().any(|(k, v)| k.eq_ignore_ascii_case("exploitation") && matches!(v.as_str(), Some("poc" | "active"))));
    // the most useful exploit links first
    let mut links: Vec<String> = Vec::new();
    for r in c.references.iter().filter(|r| r.tags.iter().any(|t| t == "Exploit") && r.url.starts_with("http") && r.url.len() < 300) {
        let u = clean(&r.url);
        if !links.contains(&u) {
            links.push(u);
        }
    }
    links.sort_by_key(|u| !["exploit-db.com", "packetstorm", "rapid7.com", "github.com"].iter().any(|k| u.contains(k)));
    links.truncate(MAX_LINKS);
    let text = c.descriptions.iter().find(|d| d.lang.starts_with("en")).map(|d| clip(&clean(&d.value), MAX_DESC)).unwrap_or_default();
    let cwe = c.weaknesses.iter().flat_map(|w| &w.description).map(|d| d.value.as_ref()).find(|v| v.starts_with("CWE-")).unwrap_or("").to_string();
    Some(Record {
        cve: Cve {
            id: c.id,
            published: c.published.chars().take(10).collect(),
            score,
            severity: severity(score).into(),
            access: best.map(|b| access(&b.cvss_data.vector_string)).unwrap_or_default(),
            cwe,
            kev: c.cisa_exploit_add.unwrap_or_default(),
            ransomware: false,
            poc: poc || !links.is_empty(),
            exploits: links,
            text,
        },
        affects,
    })
}

/// Reads one NVD feed (the plain JSON) one CVE at a time. `each` gets the id and the record (None:
/// rejected, or nothing in it that a web test could meet), and returns false to stop.
pub fn read_feed(r: impl Read, each: &mut dyn FnMut(String, Option<Record>) -> bool) -> anyhow::Result<()> {
    use serde::de::{DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
    struct Top<'f>(&'f mut dyn FnMut(String, Option<Record>) -> bool);
    struct List<'f>(&'f mut dyn FnMut(String, Option<Record>) -> bool);
    impl<'de, 'f> Visitor<'de> for Top<'f> {
        type Value = bool;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("an NVD feed")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<bool, A::Error> {
            let mut found = false;
            while let Some(k) = m.next_key::<String>()? {
                if k == "vulnerabilities" {
                    m.next_value_seed(List(&mut *self.0))?;
                    found = true;
                } else {
                    m.next_value::<IgnoredAny>()?;
                }
            }
            Ok(found)
        }
    }
    impl<'de, 'f> DeserializeSeed<'de> for List<'f> {
        type Value = ();
        fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
            d.deserialize_seq(self)
        }
    }
    impl<'de, 'f> Visitor<'de> for List<'f> {
        type Value = ();
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a list of CVEs")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut s: A) -> Result<(), A::Error> {
            while let Some(raw) = s.next_element::<Box<serde_json::value::RawValue>>()? {
                // one record with an unexpected shape must not lose the whole year
                let Ok(item) = serde_json::from_str::<RawItem>(raw.get()) else { continue };
                let id = item.cve.id.clone();
                if !(self.0)(id, record(item.cve)) {
                    return Err(serde::de::Error::custom("stopped"));
                }
            }
            Ok(())
        }
    }
    let mut de = serde_json::Deserializer::from_reader(std::io::BufReader::with_capacity(1 << 18, r));
    let found = serde::Deserializer::deserialize_map(&mut de, Top(each))?;
    anyhow::ensure!(found, "This is not an NVD feed.");
    Ok(())
}

/// CISA's list of exploited vulnerabilities: id → (date added, used by ransomware).
pub fn read_kev(json: &[u8]) -> anyhow::Result<HashMap<String, (String, bool)>> {
    #[derive(Deserialize)]
    struct Top {
        vulnerabilities: Vec<Item>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Item {
        #[serde(rename = "cveID")]
        id: String,
        #[serde(default)]
        date_added: String,
        #[serde(default)]
        known_ransomware_campaign_use: String,
    }
    let t: Top = serde_json::from_slice(json)?;
    Ok(t.vulnerabilities.into_iter().map(|v| (v.id, (v.date_added, v.known_ransomware_campaign_use == "Known"))).collect())
}

pub fn apply_kev(records: &mut [Record], kev: &HashMap<String, (String, bool)>) {
    for r in records {
        if let Some((d, ransom)) = kev.get(&r.cve.id) {
            r.cve.kev = d.clone();
            r.cve.ransomware = *ransom;
        }
    }
}

// ---------------------------------------------------------------------------- what belongs in the built-in list

/// Add-ons whose names and versions show up in a site's own pages.
#[allow(dead_code)] // used by examples/cvepack.rs
const WEB_SW: &[&str] = &["wordpress", "node.js", "drupal", "joomla!", "jquery", "moodle", "typo3", "prestashop", "magento"];

/// Products Belchy recognises by itself (`versions.rs`) and other server software that shows its
/// version: always in the built-in list, whatever kind of weakness they had.
pub const ALWAYS: &[&str] = &[
    "apache:http_server", "f5:nginx", "nginx:nginx", "f5:nginx_open_source", "f5:nginx_plus", "microsoft:internet_information_services", "microsoft:internet_information_server", "openresty:openresty",
    "lighttpd:lighttpd", "litespeedtech:litespeed_web_server", "litespeedtech:openlitespeed", "caddyserver:caddy", "apache:tomcat", "eclipse:jetty", "apache:traffic_server", "haproxy:haproxy",
    "varnish-software:varnish_cache", "varnish-cache:varnish", "varnish_cache_project:varnish_cache", "squid-cache:squid", "envoyproxy:envoy", "traefik:traefik", "openssl:openssl", "php:php",
    "python:python", "ruby-lang:ruby", "perl:perl", "nodejs:node.js", "microsoft:asp.net", "microsoft:.net_framework", "microsoft:.net", "microsoft:.net_core", "microsoft:asp.net_core", "gunicorn:gunicorn",
    "encode:uvicorn", "palletsprojects:werkzeug", "palletsprojects:flask", "djangoproject:django", "rubyonrails:rails", "phusion:passenger", "puma:puma", "aiohttp:aiohttp", "tornadoweb:tornado",
    "openbsd:openssh", "openjsf:express", "expressjs:express", "vercel:next.js", "nuxt:nuxt", "laravel:laravel", "laravel:framework", "sensiolabs:symfony", "vmware:spring_framework", "vmware:spring_boot",
    "apache:struts", "oracle:weblogic_server", "ibm:websphere_application_server", "ibm:http_server", "redhat:jboss_enterprise_application_platform", "redhat:wildfly", "redhat:undertow", "oracle:glassfish_server",
    "eclipse:glassfish", "payara:payara", "apache:tomee", "apache:tomcat_jk_connector", "modwsgi:mod_wsgi", "apache:mod_perl", "trustwave:modsecurity", "owasp:modsecurity", "owasp-modsecurity:modsecurity", "apache:mod_fcgid", "apache:mod_jk", "apache:mod_python", "apache:mod_dav_svn",
    "wordpress:wordpress", "themepunch:slider_revolution", "revolution_slider:slider_revolution", "drupal:drupal", "joomla:joomla!", "joomla:joomla", "joomla!_project:joomla!_cms", "magento:magento", "adobe:commerce", "prestashop:prestashop", "opencart:opencart", "typo3:typo3", "moodle:moodle",
    "mediawiki:mediawiki", "ghost:ghost", "umbraco:umbraco_cms", "sitecore:experience_platform", "sitecore:experience_manager", "dnnsoftware:dotnetnuke", "liferay:liferay_portal", "liferay:digital_experience_platform",
    "contao:contao", "craftcms:craft_cms", "concretecms:concrete_cms", "octobercms:october", "nextcloud:nextcloud_server", "owncloud:owncloud", "vbulletin:vbulletin", "phpbb:phpbb", "discourse:discourse",
    "atlassian:jira", "atlassian:jira_server", "atlassian:jira_data_center", "atlassian:confluence", "atlassian:confluence_server", "atlassian:confluence_data_center", "atlassian:bitbucket", "atlassian:bamboo",
    "atlassian:crowd", "jenkins:jenkins", "gitlab:gitlab", "gitea:gitea", "gogs:gogs", "sonarsource:sonarqube", "sonatype:nexus_repository_manager", "jfrog:artifactory", "jetbrains:teamcity", "grafana:grafana",
    "elastic:kibana", "elastic:elasticsearch", "elasticsearch:elasticsearch", "elasticsearch:kibana", "prometheus:prometheus", "apache:solr", "apache:activemq", "vmware:rabbitmq", "pivotal_software:rabbitmq", "apache:couchdb",
    "influxdata:influxdb", "zabbix:zabbix", "nagios:nagios_xi", "cacti:cacti", "phpmyadmin:phpmyadmin", "adminer:adminer", "roundcube:webmail", "zimbra:collaboration", "synacor:zimbra_collaboration_suite",
    "microsoft:exchange_server", "microsoft:sharepoint_server", "microsoft:sharepoint_foundation", "citrix:netscaler_application_delivery_controller", "citrix:application_delivery_controller", "citrix:netscaler_gateway",
    "fortinet:fortiweb", "progress:sitefinity", "progress:telerik_ui_for_asp.net_ajax", "telerik:ui_for_asp.net_ajax", "kentico:xperience", "keycloak:keycloak", "redhat:keycloak", "redhat:build_of_keycloak",
    "apereo:central_authentication_service", "minio:minio", "hashicorp:vault", "hashicorp:consul", "goharbor:harbor", "portainer:portainer", "smartbear:swagger_ui", "smartbear:swagger-ui", "smartbear:swagger-ui-dist", "backbone_project:backbone",
    "jquery:jquery", "jqueryui:jquery_ui", "angularjs:angular.js", "angularjs:angularjs", "angular:angular", "getbootstrap:bootstrap", "lodash:lodash", "momentjs:moment", "handlebarsjs:handlebars",
    "handlebars.js_project:handlebars.js", "cure53:dompurify", "vuejs:vue", "vue:vue", "facebook:react", "axios:axios", "ckeditor:ckeditor", "ckeditor:ckeditor5", "tiny:tinymce", "tinymce:tinymce", "mozilla:pdf.js",
    "jqueryvalidation:jquery_validation", "datatables:datatables.net", "select2:select2", "mustache.js_project:mustache.js", "underscorejs:underscore", "prototypejs:prototype", "knockoutjs:knockout",
    "highcharts:highcharts", "socket:socket.io", "socket:engine.io", "jrburke:requirejs", "happyworm:jplayer", "slab:quill", "dojotoolkit:dojo", "linuxfoundation:dojo", "sencha:ext_js", "froala:froala_editor", "summernote:summernote", "quilljs:quill",
    "videojs:video.js", "plupload:plupload", "tiny:plupload", "emberjs:ember.js", "webpack.js:webpack", "vitejs:vite",
    "mailenable:mailenable", "webmin:webmin", "cpanel:cpanel", "plesk:plesk", "oracle:application_server", "sap:netweaver_application_server_abap", "sap:netweaver_application_server_java", "zope:zope", "plone:plone",
    "adobe:coldfusion", "adobe:experience_manager", "apache:ofbiz", "apache:shiro", "apache:axis2", "apache:cxf", "alibaba:druid", "alibaba:nacos", "apache:superset", "metabase:metabase", "strapi:strapi", "directus:directus",
    "matomo:matomo", "piwigo:piwigo", "redmine:redmine", "mozilla:bugzilla", "mattermost:mattermost_server", "rocket.chat:rocket.chat", "n8n:n8n", "apache:airflow", "jupyter:notebook",
];

/// Keeps what a web test can recognise without the full list: the products in `ALWAYS`, add-ons of
/// web platforms, and everything that is exploited in the wild over the network.
#[allow(dead_code)] // used by examples/cvepack.rs
pub fn built_in(records: Vec<Record>) -> Vec<Record> {
    let always: HashSet<&str> = ALWAYS.iter().copied().collect();
    records
        .into_iter()
        .filter_map(|mut r| {
            let hot = !r.cve.kev.is_empty() && r.cve.access.starts_with('N');
            r.affects.retain(|a| hot || WEB_SW.contains(&a.sw.as_str()) || always.contains(format!("{}:{}", a.vendor, a.product).as_str()));
            (!r.affects.is_empty()).then_some(r)
        })
        .collect()
}

// ---------------------------------------------------------------------------- writing

fn field(s: &str) -> String {
    s.replace([F, E, '\n', '\r'], " ")
}

fn cve_line(c: &Cve) -> String {
    let flags = format!("{}{}", if c.ransomware { "r" } else { "" }, if c.poc { "p" } else { "" });
    let id = c.id.strip_prefix("CVE-").unwrap_or(&c.id);
    [id, &c.published, &format!("{:.1}", c.score), &c.access, c.cwe.strip_prefix("CWE-").unwrap_or(""), &c.kev, &flags, &field(&c.exploits.join(" ")), &field(&c.text)].join(&F.to_string())
}

fn cve_parse(line: &str) -> Option<Cve> {
    let f: Vec<&str> = line.split(F).collect();
    if f.len() < 9 {
        return None;
    }
    let score = f[2].parse().unwrap_or(0.0);
    Some(Cve {
        id: format!("CVE-{}", f[0]),
        published: f[1].into(),
        score,
        severity: severity(score).into(),
        access: f[3].into(),
        cwe: if f[4].is_empty() { String::new() } else { format!("CWE-{}", f[4]) },
        kev: f[5].into(),
        ransomware: f[6].contains('r'),
        poc: f[6].contains('p'),
        exploits: f[7].split_whitespace().map(String::from).collect(),
        text: f[8].into(),
    })
}

/// Writes the list. `level`: zstd level (19 for the one that ships, 9 on the user's computer).
pub fn pack(mut records: Vec<Record>, kind: &str, date: &str, level: i32) -> anyhow::Result<Vec<u8>> {
    let num = |id: &str| -> (u32, u64) {
        let mut p = id.split('-').skip(1);
        (p.next().and_then(|x| x.parse().ok()).unwrap_or(0), p.next().and_then(|x| x.parse().ok()).unwrap_or(0))
    };
    records.sort_by_key(|r| num(&r.cve.id));
    records.dedup_by(|a, b| a.cve.id == b.cve.id);
    let mut products: BTreeMap<(String, String, String), Vec<(usize, &Affects)>> = BTreeMap::new();
    for (i, r) in records.iter().enumerate() {
        for a in &r.affects {
            products.entry((a.product.clone(), a.vendor.clone(), a.sw.clone())).or_default().push((i, a));
        }
    }
    let head = Header {
        date: date.into(),
        kind: kind.into(),
        cves: records.len(),
        products: products.len(),
        exploits: records.iter().filter(|r| r.cve.poc).count(),
        kev: records.iter().filter(|r| !r.cve.kev.is_empty()).count(),
    };
    let mut blocks: Vec<u8> = Vec::new();
    let mut offs: [Vec<String>; 2] = Default::default();
    let mut put = |which: usize, text: &str| -> anyhow::Result<()> {
        let z = zstd::bulk::compress(text.as_bytes(), level)?;
        offs[which].push(format!("{} {} {}", blocks.len(), z.len(), text.len()));
        blocks.extend_from_slice(&z);
        Ok(())
    };
    for c in records.chunks(CVES_PER_BLOCK) {
        put(0, &c.iter().map(|r| cve_line(&r.cve)).collect::<Vec<_>>().join("\n"))?;
    }
    let mut names = String::new();
    let mut block = String::new();
    let mut block_no = 0;
    let n = products.len();
    for (k, ((product, vendor, sw), list)) in products.iter().enumerate() {
        names.push_str(&format!("{}{F}{}{F}{}{F}{}{F}{block_no}\n", field(product), field(vendor), field(sw), list.len()));
        let mut last = 0;
        for (j, (i, a)) in list.iter().enumerate() {
            if j > 0 {
                block.push(E);
            }
            // distances instead of numbers: they compress far better
            block.push_str(&format!("{}{F}{}{F}{}", i - last, field(&a.ranges.join("|")), field(&a.with)));
            last = *i;
        }
        block.push('\n');
        if block.len() >= PRODUCT_BLOCK || k + 1 == n {
            put(1, block.trim_end_matches('\n'))?;
            block.clear();
            block_no += 1;
        }
    }
    let index = format!("{}\n\n{}\n\n{names}", offs[0].join("\n"), offs[1].join("\n"));
    let zi = zstd::bulk::compress(index.as_bytes(), level)?;
    let h = serde_json::to_vec(&head)?;
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(&(h.len() as u32).to_le_bytes());
    out.extend_from_slice(&h);
    out.extend_from_slice(&(zi.len() as u32).to_le_bytes());
    out.extend_from_slice(&(index.len() as u32).to_le_bytes());
    out.extend_from_slice(&zi);
    out.extend_from_slice(&blocks);
    Ok(out)
}

// ---------------------------------------------------------------------------- reading

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Product {
    pub product: String,
    pub vendor: String,
    pub sw: String,
    /// CVEs listed for it
    pub count: usize,
    #[serde(skip)]
    block: usize,
    #[serde(skip)]
    line: usize,
}

impl Product {
    pub fn key(&self) -> String {
        if self.sw.is_empty() {
            format!("{}:{}", self.vendor, self.product)
        } else {
            format!("{}:{}:{}", self.vendor, self.product, self.sw)
        }
    }
}

#[derive(Clone, Debug)]
pub struct Match {
    pub cve: Cve,
    pub product: String,
    /// the range the version falls in ("*": the list gives no versions)
    pub range: String,
    pub any: bool,
    /// other software that has to be there as well
    pub with: String,
}

struct Block {
    off: usize,
    len: usize,
    raw: usize,
}

pub struct Db {
    pub head: Header,
    data: Cow<'static, [u8]>,
    base: usize,
    cves: Vec<Block>,
    affects: Vec<Block>,
    pub products: Vec<Product>,
    /// normalised product name → products
    by_name: HashMap<String, Vec<u32>>,
}

impl Db {
    pub fn open(data: Cow<'static, [u8]>) -> anyhow::Result<Db> {
        let bad = || anyhow::anyhow!("This is not a Belchy CVE list, or the file is damaged.");
        let u32_at = |i: usize| data.get(i..i + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize).ok_or_else(bad);
        anyhow::ensure!(data.starts_with(MAGIC), bad());
        let hl = u32_at(8)?;
        let head: Header = serde_json::from_slice(data.get(12..12 + hl).ok_or_else(bad)?).map_err(|_| bad())?;
        let (zl, raw) = (u32_at(12 + hl)?, u32_at(16 + hl)?);
        anyhow::ensure!(raw < 256 * 1024 * 1024, bad());
        let at = 20 + hl;
        let index = zstd::bulk::decompress(data.get(at..at + zl).ok_or_else(bad)?, raw).map_err(|_| bad())?;
        let index = String::from_utf8(index).map_err(|_| bad())?;
        let base = at + zl;
        let mut p = index.splitn(3, "\n\n");
        let room = data.len() - base;
        let blocks = |t: &str| -> anyhow::Result<Vec<Block>> {
            t.lines()
                .filter(|l| !l.is_empty())
                .map(|l| {
                    let n: Vec<usize> = l.split(' ').filter_map(|x| x.parse().ok()).collect();
                    let ok = n.len() == 3 && n[0].checked_add(n[1]).is_some_and(|e| e <= room) && n[2] < 256 * 1024 * 1024;
                    if ok { Ok(Block { off: n[0], len: n[1], raw: n[2] }) } else { Err(bad()) }
                })
                .collect()
        };
        let cves = blocks(p.next().ok_or_else(bad)?)?;
        let affects = blocks(p.next().ok_or_else(bad)?)?;
        let mut products = Vec::with_capacity(head.products);
        let mut by_name: HashMap<String, Vec<u32>> = HashMap::with_capacity(head.products);
        let (mut cur, mut line) = (0, 0);
        for l in p.next().ok_or_else(bad)?.lines() {
            let f: Vec<&str> = l.split(F).collect();
            if f.len() < 5 {
                continue;
            }
            let block: usize = f[4].parse().map_err(|_| bad())?;
            if block != cur {
                (cur, line) = (block, 0);
            }
            by_name.entry(norm(f[0])).or_default().push(products.len() as u32);
            products.push(Product { product: f[0].into(), vendor: f[1].into(), sw: f[2].into(), count: f[3].parse().unwrap_or(0), block, line });
            line += 1;
        }
        Ok(Db { head, data, base, cves, affects, products, by_name })
    }

    fn text(&self, b: &Block) -> Option<String> {
        let z = self.data.get(self.base + b.off..self.base + b.off + b.len)?;
        String::from_utf8(zstd::bulk::decompress(z, b.raw).ok()?).ok()
    }

    /// Products with exactly this name (spelling differences aside).
    pub fn named(&self, name: &str) -> Vec<&Product> {
        self.by_name.get(&norm(name)).map(|l| l.iter().map(|i| &self.products[*i as usize]).collect()).unwrap_or_default()
    }

    /// A product by its key: `vendor:product` or `vendor:product:sw`. Without `sw`, all variants.
    pub fn by_key(&self, key: &str) -> Vec<&Product> {
        let mut p = key.splitn(3, ':');
        let (vendor, product, sw) = (p.next().unwrap_or(""), p.next().unwrap_or(""), p.next());
        self.named(product).into_iter().filter(|x| x.product == product && x.vendor == vendor && sw.is_none_or(|s| s == x.sw)).collect()
    }

    /// Products whose name shares words with `name`, the likeliest first.
    pub fn similar(&self, name: &str, max: usize) -> Vec<&Product> {
        let want = norm(name);
        if want.len() < 3 {
            return self.named(name);
        }
        let words: Vec<String> = name.split(|c: char| !c.is_alphanumeric()).map(|w| w.to_lowercase()).filter(|w| w.len() > 2).collect();
        let mut hits: Vec<(i64, &Product)> = self
            .products
            .iter()
            .filter_map(|p| {
                let n = norm(&p.product);
                let mut s = 0i64;
                if n == want {
                    s += 1000;
                } else if n.len() > 3 && (n.starts_with(&want) || want.starts_with(&n)) {
                    s += 400 - (n.len() as i64 - want.len() as i64).abs() * 6;
                } else {
                    let full = format!("{} {}", p.vendor, p.product).to_lowercase();
                    let toks: Vec<&str> = full.split(|c: char| !c.is_alphanumeric()).collect();
                    let hit = words.iter().filter(|w| toks.contains(&w.as_str())).count();
                    if hit == 0 || hit * 2 < words.len() {
                        return None;
                    }
                    s += 120 * hit as i64 - 15 * (toks.len() as i64 - hit as i64);
                }
                Some((s + (p.count as f64).ln_1p() as i64 * 8, p))
            })
            .collect();
        hits.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.product.cmp(&b.1.product)));
        hits.into_iter().take(max).map(|x| x.1).collect()
    }

    /// What is known about `version` of these products. Every CVE once, its best match.
    pub fn lookup(&self, products: &[&Product], version: &str) -> Vec<Match> {
        struct Found {
            range: String,
            any: bool,
            with: String,
            product: String,
        }
        let mut found: BTreeMap<usize, Found> = BTreeMap::new();
        let mut texts: HashMap<usize, String> = HashMap::new();
        for p in products {
            let Some(b) = self.affects.get(p.block) else { continue };
            let text = texts.entry(p.block).or_insert_with(|| self.text(b).unwrap_or_default());
            let Some(line) = text.split('\n').nth(p.line) else { continue };
            let mut i = 0usize;
            for (n, e) in line.split(E).enumerate() {
                let mut f = e.split(F);
                let step: usize = f.next().and_then(|x| x.parse().ok()).unwrap_or(0);
                i = if n == 0 { step } else { i + step };
                let ranges = f.next().unwrap_or("");
                let with = f.next().unwrap_or("");
                let mut best: Option<(&str, bool)> = None;
                for r in ranges.split('|') {
                    match in_range(version, r) {
                        Hit::Yes => {
                            best = Some((r, false));
                            break;
                        }
                        Hit::Any => best = Some((r, true)),
                        Hit::No => {}
                    }
                }
                let Some((r, any)) = best else { continue };
                let better = found.get(&i).is_none_or(|f| (f.any && !any) || (f.any == any && !f.with.is_empty() && with.is_empty()));
                if better {
                    found.insert(i, Found { range: r.into(), any, with: with.into(), product: p.key() });
                }
            }
        }
        let mut out = Vec::with_capacity(found.len());
        let mut block: (usize, String) = (usize::MAX, String::new());
        for (i, f) in found {
            let b = i / CVES_PER_BLOCK;
            if block.0 != b {
                block = (b, self.cves.get(b).and_then(|b| self.text(b)).unwrap_or_default());
            }
            if let Some(cve) = block.1.split('\n').nth(i % CVES_PER_BLOCK).and_then(cve_parse) {
                out.push(Match { cve, product: f.product, range: f.range, any: f.any, with: f.with });
            }
        }
        out
    }

    /// Everything back as records, to merge a small update into the list.
    pub fn unpack(&self) -> anyhow::Result<Vec<Record>> {
        let bad = || anyhow::anyhow!("The CVE list is damaged.");
        let mut out: Vec<Record> = Vec::with_capacity(self.head.cves);
        for b in &self.cves {
            for l in self.text(b).ok_or_else(bad)?.split('\n') {
                out.push(Record { cve: cve_parse(l).ok_or_else(bad)?, affects: vec![] });
            }
        }
        let mut cur = (usize::MAX, String::new());
        let mut lines: Vec<String> = Vec::new();
        for p in &self.products {
            if cur.0 != p.block {
                cur = (p.block, self.affects.get(p.block).and_then(|b| self.text(b)).ok_or_else(bad)?);
                lines = cur.1.split('\n').map(String::from).collect();
            }
            let mut i = 0usize;
            for (n, e) in lines.get(p.line).ok_or_else(bad)?.split(E).enumerate() {
                let f: Vec<&str> = e.split(F).collect();
                let step: usize = f[0].parse().map_err(|_| bad())?;
                i = if n == 0 { step } else { i + step };
                out.get_mut(i).ok_or_else(bad)?.affects.push(Affects {
                    vendor: p.vendor.clone(),
                    product: p.product.clone(),
                    sw: p.sw.clone(),
                    ranges: f.get(1).unwrap_or(&"").split('|').map(String::from).collect(),
                    with: f.get(2).unwrap_or(&"").to_string(),
                });
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_compared_like_a_person_would() {
        let lt = |a: &str, b: &str| assert_eq!(compare(a, b), Ordering::Less, "{a} < {b}");
        lt("2.4.9", "2.4.49");
        lt("1.0.2", "1.0.2k");
        lt("1.0.2k", "1.0.2u");
        lt("1.0.2k", "1.1.0");
        lt("5.3.0-beta1", "5.3.0");
        lt("5.3.0-rc.1", "5.3.0-rc.2");
        lt("9.0.0.M1", "9.0.0");
        lt("7.4.3", "7.4.3-p1");
        lt("1.9", "1.12.4");
        lt("10.0", "10.0.1");
        for (a, b) in [("2.4", "2.4.0"), ("v3.4.1", "3.4.1"), ("5.2.1.RELEASE", "5.2.1"), ("7.4.3+dfsg", "7.4.3"), ("1:2.3", "2.3"), ("6.0.0.Final", "6")] {
            assert_eq!(compare(a, b), Ordering::Equal, "{a} = {b}");
        }
    }

    #[test]
    fn ranges() {
        assert_eq!(in_range("2.4.49", "=2.4.49"), Hit::Yes);
        assert_eq!(in_range("2.4.50", "=2.4.49"), Hit::No);
        assert_eq!(in_range("1.5", "[1.0;)1.5"), Hit::No);
        assert_eq!(in_range("1.4.9", "[1.0;)1.5"), Hit::Yes);
        assert_eq!(in_range("1.0", "(1.0;]1.5"), Hit::No);
        assert_eq!(in_range("1.5", "(1.0;]1.5"), Hit::Yes);
        assert_eq!(in_range("0.1", "*"), Hit::Any);
        assert_eq!(in_range("1.18.0", "[R36"), Hit::No);
        assert_eq!(range_text("[1.0;)1.5"), "from 1.0 before 1.5");
        assert_eq!(range_end("[1.0;)1.5"), Some(("1.5", true)));
        assert_eq!(range_end("=1.0"), None);
    }

    #[test]
    fn cpe_names_keep_escaped_characters() {
        let c = cpe(r"cpe:2.3:a:joomla:joomla\!:3.1:rc1:*:*:*:node.js:*:*").unwrap();
        assert_eq!((c.part, c.product.as_str(), c.version.as_str(), c.sw.as_str()), ('a', "joomla!", "3.1-rc1", "node.js"));
        assert!(cpe("cpe:/a:redhat:satellite:6.15").is_none());
    }

    pub(crate) fn feed() -> serde_json::Value {
        serde_json::json!({ "format": "NVD_CVE", "vulnerabilities": [
            { "cve": { "id": "CVE-2021-41773", "published": "2021-10-05T09:15:07.593", "vulnStatus": "Analyzed",
                "descriptions": [{ "lang": "es", "value": "x" }, { "lang": "en", "value": "Path traversal in\nApache HTTP Server 2.4.49." }],
                "metrics": { "cvssMetricV31": [{ "type": "Primary", "cvssData": { "baseScore": 7.5, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" } }] },
                "weaknesses": [{ "description": [{ "lang": "en", "value": "CWE-22" }] }],
                "configurations": [{ "nodes": [{ "operator": "OR", "cpeMatch": [{ "vulnerable": true, "criteria": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*" }] }] }],
                "references": [{ "url": "https://example.com/advisory", "tags": ["Vendor Advisory"] }, { "url": "https://example.com/poc", "tags": ["Exploit"] }, { "url": "https://www.exploit-db.com/exploits/50383", "tags": ["Exploit", "Third Party Advisory"] }] } },
            { "cve": { "id": "CVE-2023-0001", "vulnStatus": "Rejected", "descriptions": [], "references": [] } },
            { "cve": { "id": "CVE-2024-11111", "published": "2024-02-01", "vulnStatus": "Deferred",
                "descriptions": [{ "lang": "en", "value": "Stored XSS in a plugin." }],
                "metrics": { "ssvcV203": [{ "ssvcData": { "options": [{ "exploitation": "poc" }] } }] },
                "affected": [{ "affectedData": [{ "vendor": "Some Dev", "product": "Slideshow Gallery", "collectionURL": "https://wordpress.org/plugins", "packageName": "slideshow-gallery",
                    "versions": [{ "version": "n/a", "lessThanOrEqual": "1.7.8", "status": "affected", "versionType": "custom" }] }] }] } },
            { "cve": { "id": "CVE-2020-2222", "published": "2020-02-01", "vulnStatus": "Analyzed", "descriptions": [{ "lang": "en", "value": "Only on Windows." }],
                "configurations": [{ "operator": "AND", "nodes": [
                    { "cpeMatch": [{ "vulnerable": true, "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", "versionStartIncluding": "2.4.0", "versionEndExcluding": "2.4.50" }] },
                    { "cpeMatch": [{ "vulnerable": false, "criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*" }] }] }] } },
            { "cve": { "id": "CVE-2020-3333", "descriptions": "an unexpected shape" } }
        ] })
    }

    fn records() -> Vec<Record> {
        let mut out = vec![];
        read_feed(feed().to_string().as_bytes(), &mut |_, r| {
            out.extend(r);
            true
        })
        .unwrap();
        out
    }

    #[test]
    fn a_feed_becomes_a_list_that_can_be_searched() {
        let mut recs = records();
        assert_eq!(recs.len(), 3);
        apply_kev(&mut recs, &HashMap::from([("CVE-2021-41773".to_string(), ("2021-11-03".to_string(), true))]));
        let db = Db::open(Cow::Owned(pack(recs.clone(), "full", "2026-01-01", 3).unwrap())).unwrap();
        assert_eq!((db.head.cves, db.head.products, db.head.exploits, db.head.kev), (3, 2, 2, 1));

        let apache = db.by_key("apache:http_server");
        let hits = db.lookup(&apache, "2.4.49");
        assert_eq!(hits.iter().map(|m| m.cve.id.as_str()).collect::<Vec<_>>(), ["CVE-2020-2222", "CVE-2021-41773"]);
        assert_eq!(hits[0].with, "windows");
        let c = &hits[1].cve;
        assert_eq!((c.score, c.severity.as_str(), c.access.as_str(), c.cwe.as_str()), (7.5, "high", "NNN", "CWE-22"));
        assert!(c.poc && c.ransomware && c.kev == "2021-11-03");
        assert!(c.exploits[0].contains("exploit-db.com"));
        assert_eq!(c.text, "Path traversal in Apache HTTP Server 2.4.49.");
        assert_eq!(db.lookup(&apache, "2.4.48").len(), 1);
        assert!(db.lookup(&apache, "2.4.51").is_empty());

        // by the plugin's folder name
        let p = db.named("Slideshow_Gallery");
        assert_eq!(p[0].sw, "wordpress");
        assert_eq!(db.lookup(&p, "1.7.8").len(), 1);
        assert!(db.lookup(&p, "1.7.9").is_empty());
        assert_eq!(db.similar("apache http server", 5)[0].key(), "apache:http_server");

        // and back
        let mut again = db.unpack().unwrap();
        again.sort_by(|a, b| a.cve.id.cmp(&b.cve.id));
        recs.sort_by(|a, b| a.cve.id.cmp(&b.cve.id));
        for (a, b) in again.iter().zip(&recs) {
            assert_eq!((&a.cve, &a.affects), (&b.cve, &b.affects));
        }
    }

    #[test]
    fn a_damaged_file_is_refused() {
        let good = pack(records(), "full", "2026-01-01", 3).unwrap();
        assert!(Db::open(Cow::Owned(b"nothing".to_vec())).is_err());
        assert!(Db::open(Cow::Owned(good[..40].to_vec())).is_err());
        assert!(Db::open(Cow::Owned(good[..good.len() - 5].to_vec())).is_err());
        assert!(read_feed(&b"{\"a\":1}"[..], &mut |_, _| true).is_err());
    }

    #[test]
    fn versions_written_as_sentences() {
        let p = |v: serde_json::Value| ranges_of(&serde_json::from_str(&v.to_string()).unwrap());
        assert_eq!(p(serde_json::json!({ "versions": [{ "version": "<= 1.2.3", "status": "affected" }] })), ["]1.2.3"]);
        assert_eq!(p(serde_json::json!({ "versions": [{ "version": "before 2.0", "status": "affected" }] })), [")2.0"]);
        assert_eq!(p(serde_json::json!({ "versions": [{ "version": "n/a", "status": "affected" }] })), ["*"]);
        assert_eq!(p(serde_json::json!({ "versions": [{ "version": "abc123", "status": "affected", "versionType": "git" }] })), Vec::<String>::new());
        assert_eq!(p(serde_json::json!({ "defaultStatus": "affected", "versions": [{ "version": "4.2", "status": "unaffected" }] })), [")4.2"]);
        assert_eq!(
            p(serde_json::json!({ "versions": [{ "version": "1.5.13", "lessThan": "*", "status": "affected", "changes": [{ "at": "1.27.1", "status": "unaffected" }, { "at": "1.26.2", "status": "unaffected" }] }] })),
            ["[1.5.13;)1.26.2", "[1.27;)1.27.1"]
        );
        let v = |a: &str, b: &str| serde_json::json!({ "version": a, "lessThan": b, "status": "affected" });
        assert_eq!(p(serde_json::json!({ "versions": [v("1.31.0", "1.31.11"), v("1.30.0", "1.30.9"), v("1.25.0", "*")] })), ["[1.31.0;)1.31.11", "[1.30.0;)1.30.9", "[1.25.0;)1.30.0"]);
        assert_eq!(p(serde_json::json!({ "versions": [{ "version": "0", "lessThan": "2.5", "status": "affected", "versionType": "semver" }] })), [")2.5"]);
    }
}
