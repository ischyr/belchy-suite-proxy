//! Web estate discovery (Scanning page): give it address ranges (CIDRs, ranges, single IPs,
//! host names) and it finds every HTTP(S) service on common web ports, recording status, title,
//! server, technology, the product it is (Jenkins, iDRAC, a printer…), the TLS certificate's
//! names, and a screenshot. Certificate names that aren't in the targets are listed as new
//! internal host names (resolved, and optionally probed as virtual hosts).
//!
//! It connects directly (no upstream proxy: the point is to see what this machine can reach),
//! never verifies certificates, sends one `GET /` per service (plus up to three same-host
//! redirects), and honours the scope's exclusions. Runs live in `<data>/estate/<id>/` (results,
//! responses, screenshots); the project keeps the list of its runs (kv `estate.runs`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tauri::Emitter;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Semaphore};

use crate::client::BoxIo;
use crate::engine::Engine;
use crate::http::{self, Head};

const MAX_ADDRESSES: u64 = 1 << 20;
const MAX_PROBES: u64 = 3_000_000;
const MAX_BODY: usize = 512 * 1024;
const KEEP_RESPONSE: usize = 256 * 1024;
const MAX_CERT_HOSTS: usize = 500;
const UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

/// Port presets. Lists may contain ranges as (first, last) — see `expand`.
const QUICK: &[(u16, u16)] = &[(80, 80), (443, 443), (8000, 8000), (8008, 8008), (8080, 8080), (8443, 8443), (8888, 8888), (9443, 9443)];

/// The ports web services usually run on: every 80xx / 84xx variant, the common admin UIs,
/// management interfaces, app servers and APIs.
const COMMON: &[(u16, u16)] = &[
    (80, 90), (443, 444), (591, 591), (593, 593), (800, 800), (808, 808), (880, 880), (888, 888), (1080, 1080), (1311, 1311),
    (2000, 2000), (2082, 2083), (2086, 2087), (2095, 2096), (2375, 2376), (3000, 3001), (3128, 3128), (4000, 4000),
    (4040, 4040), (4443, 4443), (4848, 4848), (5000, 5001), (5443, 5443), (5601, 5601), (5800, 5800), (5985, 5986),
    (6443, 6443), (7000, 7002), (7070, 7070), (7080, 7080), (7443, 7443), (7777, 7777), (8000, 8010), (8020, 8020),
    (8042, 8043), (8069, 8069), (8080, 8100), (8123, 8123), (8161, 8161), (8180, 8181), (8200, 8200), (8222, 8222),
    (8243, 8243), (8280, 8281), (8333, 8333), (8400, 8400), (8443, 8448), (8500, 8500), (8530, 8531), (8800, 8800),
    (8834, 8834), (8880, 8881), (8888, 8890), (8983, 8983), (9000, 9003), (9043, 9043), (9060, 9060), (9080, 9081),
    (9090, 9091), (9100, 9100), (9200, 9200), (9443, 9444), (9800, 9800), (9981, 9981), (9990, 9990), (9999, 10000),
    (10250, 10250), (10443, 10443), (12443, 12443), (15672, 15672), (16080, 16080), (16992, 16993), (18080, 18080),
    (18091, 18092), (20000, 20000), (28017, 28017), (50000, 50000),
];

/// Every port with a known HTTP(S) service, admin interface or HTTP API (vendor consoles, BMCs,
/// devops tools, databases' HTTP interfaces, IoT / TR-069, SAP, Hadoop, …).
const ALL_WEB: &[(u16, u16)] = &[
    (66, 66), (80, 90), (280, 280), (300, 300), (443, 444), (457, 457), (488, 488), (591, 591), (593, 593), (631, 631),
    (777, 777), (800, 801), (808, 808), (832, 832), (880, 880), (888, 888), (981, 981), (1000, 1000), (1010, 1010),
    (1080, 1080), (1100, 1100), (1241, 1241), (1311, 1311), (1352, 1352), (1443, 1443), (1944, 1944), (2000, 2002),
    (2020, 2020), (2030, 2031), (2052, 2053), (2060, 2060), (2082, 2083), (2086, 2087), (2095, 2096), (2301, 2301),
    (2375, 2376), (2379, 2381), (2480, 2480), (3000, 3003), (3128, 3129), (3333, 3333), (3443, 3443), (3790, 3790),
    (4000, 4002), (4040, 4040), (4100, 4100), (4111, 4111), (4242, 4243), (4433, 4433), (4443, 4444), (4567, 4567),
    (4643, 4643), (4711, 4712), (4848, 4849), (4993, 4993), (5000, 5005), (5050, 5050), (5080, 5080), (5104, 5104),
    (5108, 5108), (5280, 5281), (5357, 5357), (5443, 5443), (5555, 5555), (5601, 5601), (5800, 5802), (5985, 5986),
    (6080, 6080), (6082, 6082), (6443, 6443), (6543, 6543), (6588, 6588), (6789, 6789), (6868, 6868), (6969, 6969),
    (7000, 7005), (7007, 7007), (7070, 7071), (7080, 7081), (7090, 7090), (7180, 7181), (7396, 7396), (7443, 7443),
    (7474, 7474), (7547, 7548), (7676, 7676), (7777, 7778), (7800, 7800), (7900, 7900), (7979, 7979), (8000, 8008),
    (8010, 8012), (8014, 8016), (8020, 8020), (8025, 8025), (8030, 8031), (8042, 8043), (8045, 8045), (8060, 8060),
    (8069, 8071), (8080, 8100), (8112, 8112), (8118, 8118), (8123, 8123), (8139, 8140), (8161, 8161), (8172, 8172),
    (8180, 8182), (8200, 8200), (8222, 8222), (8243, 8243), (8251, 8251), (8280, 8282), (8300, 8300), (8333, 8334),
    (8383, 8384), (8400, 8402), (8443, 8448), (8480, 8480), (8484, 8484), (8500, 8500), (8530, 8531), (8580, 8580),
    (8585, 8586), (8649, 8649), (8686, 8686), (8700, 8700), (8765, 8766), (8800, 8801), (8834, 8834), (8848, 8848),
    (8880, 8882), (8886, 8890), (8899, 8899), (8983, 8983), (8989, 8990), (8999, 9003), (9007, 9010), (9043, 9043),
    (9060, 9060), (9071, 9071), (9080, 9091), (9093, 9102), (9191, 9191), (9200, 9201), (9290, 9290), (9443, 9448),
    (9500, 9500), (9502, 9503), (9600, 9600), (9618, 9618), (9699, 9700), (9711, 9711), (9800, 9801), (9876, 9877),
    (9900, 9900), (9943, 9944), (9980, 9981), (9988, 9988), (9990, 9990), (9993, 9993), (9999, 10001), (10008, 10008),
    (10080, 10081), (10250, 10250), (10255, 10255), (10443, 10443), (11000, 11000), (11080, 11080), (11371, 11371),
    (12000, 12000), (12345, 12345), (12443, 12443), (13000, 13000), (14000, 14000), (15000, 15000), (15080, 15080),
    (15443, 15443), (15672, 15672), (16000, 16000), (16080, 16080), (16992, 16993), (17000, 17000), (18000, 18000),
    (18080, 18081), (18091, 18092), (18443, 18443), (19000, 19000), (19080, 19080), (20000, 20000), (20720, 20720),
    (25000, 25000), (28017, 28017), (28080, 28080), (30000, 30000), (30080, 30080), (30443, 30443), (32000, 32000),
    (32400, 32400), (40000, 40000), (41080, 41080), (44443, 44443), (47001, 47001), (48080, 48080), (50000, 50001),
    (50070, 50070), (50075, 50075), (50090, 50090), (50443, 50443), (55555, 55555), (60000, 60000), (60080, 60080),
];

fn expand(list: &[(u16, u16)]) -> Vec<u16> {
    let mut v: Vec<u16> = list.iter().flat_map(|(a, b)| *a..=*b).collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// The ports of a preset (None: not a preset name).
pub fn preset_ports(name: &str) -> Option<Vec<u16>> {
    Some(match name.trim().to_ascii_lowercase().as_str() {
        "quick" => expand(QUICK),
        "" | "common" => expand(COMMON),
        // everything known, always including the common list
        "all" | "all-web" | "extended" => expand(&[ALL_WEB, COMMON, QUICK].concat()),
        "every" => (1..=65535).collect(),
        _ => return None,
    })
}

// ============================================================================ records

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
pub struct EstateConfig {
    pub name: String,
    /// one per line / comma: CIDR, a-b range, IP, host name; `!x` / `-x` excludes
    pub targets: String,
    /// "quick" | "common" | "all" | "every" | a list ("80,443,8000-8100")
    pub ports: String,
    /// more ports on top of the preset ("8765, 9999-10010")
    pub extra_ports: String,
    pub concurrency: u32,
    pub connect_ms: u32,
    pub read_ms: u32,
    pub screenshots: bool,
    pub follow_redirects: bool,
    /// probe the certificate's host names as virtual hosts on the same address
    pub cert_hosts: bool,
    /// the user confirmed they may scan targets that aren't in the project scope
    pub authorized: bool,
}

impl Default for EstateConfig {
    fn default() -> Self {
        Self { name: String::new(), targets: String::new(), ports: "common".into(), extra_ports: String::new(), concurrency: 256, connect_ms: 1200, read_ms: 6000, screenshots: true, follow_redirects: true, cert_hosts: true, authorized: false }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct CertInfo {
    pub cn: String,
    pub sans: Vec<String>,
    pub issuer: String,
    pub org: String,
    pub not_after: String,
    pub expired: bool,
    pub self_signed: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Service {
    pub id: u64,
    pub ip: String,
    /// the host name used (a name target or a certificate name probed as a virtual host)
    pub host: String,
    pub port: u16,
    pub tls: bool,
    /// where the page was finally read (after same-host redirects)
    pub url: String,
    pub status: u16,
    pub title: String,
    pub server: String,
    pub product: String,
    pub category: String,
    pub version: String,
    pub tech: Vec<String>,
    pub cert: Option<CertInfo>,
    pub length: usize,
    pub ms: u64,
    /// screenshot file name in the run folder
    pub screenshot: Option<String>,
    /// e.g. "TLS 1.0/1.1 only — the handshake failed", "legacy TLS (Windows)"
    pub note: String,
    pub time: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct CertHost {
    pub name: String,
    /// where it was seen ("10.20.1.5:443")
    pub seen_on: Vec<String>,
    /// what it resolves to (empty: doesn't resolve)
    pub resolves: Vec<String>,
    /// resolves into the scanned addresses
    pub in_targets: bool,
    pub wildcard: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct ProductCount {
    pub product: String,
    pub category: String,
    pub count: usize,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct RunSummary {
    pub id: String,
    pub name: String,
    pub started: u64,
    pub ended: u64,
    /// running | screenshots | done | stopped | error
    pub state: String,
    pub error: Option<String>,
    pub targets: String,
    pub ports: Vec<u16>,
    pub addresses: u64,
    pub probes: u64,
    pub done: u64,
    pub open: u64,
    pub services: usize,
    pub shots_done: usize,
    pub shots_total: usize,
    pub products: Vec<ProductCount>,
    pub cert_hosts: usize,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct RunData {
    pub summary: RunSummary,
    pub config: EstateConfig,
    pub services: Vec<Service>,
    pub hostnames: Vec<CertHost>,
}

#[derive(Serialize)]
pub struct Plan {
    pub addresses: u64,
    pub names: Vec<String>,
    pub ports: Vec<u16>,
    pub probes: u64,
    pub excluded: u64,
    /// targets outside the project scope (need the user's confirmation)
    pub out_of_scope: Vec<String>,
    pub warnings: Vec<String>,
    /// a rough duration at the chosen parallelism, if most ports are closed (RST) / filtered
    pub eta_fast_s: u64,
    pub eta_slow_s: u64,
}

// ============================================================================ targets & ports

#[derive(Clone, Debug)]
enum Target {
    /// first, last (inclusive)
    V4Range(u32, u32),
    V6(std::net::Ipv6Addr),
    Name(String),
}

fn parse_v4(s: &str) -> Option<u32> {
    s.trim().parse::<Ipv4Addr>().ok().map(u32::from)
}

fn parse_target(t: &str) -> Result<Target, String> {
    let t = t.trim().trim_start_matches("http://").trim_start_matches("https://").trim_end_matches('/');
    if let Some((ip, bits)) = t.split_once('/') {
        if let Some(base) = parse_v4(ip) {
            let bits: u32 = bits.trim().parse().map_err(|_| format!("bad prefix in {t}"))?;
            if bits > 32 {
                return Err(format!("bad prefix in {t}"));
            }
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
            let net = base & mask;
            let last = net | !mask;
            // skip the network and broadcast addresses of real subnets
            return Ok(if bits <= 30 { Target::V4Range(net + 1, last - 1) } else { Target::V4Range(net, last) });
        }
        if let Ok(ip6) = ip.trim().parse::<std::net::Ipv6Addr>() {
            let bits: u32 = bits.trim().parse().map_err(|_| format!("bad prefix in {t}"))?;
            if bits != 128 {
                return Err(format!("{t}: IPv6 ranges are too large to sweep — list the addresses"));
            }
            return Ok(Target::V6(ip6));
        }
        return Err(format!("not an address range: {t}"));
    }
    if let Some((a, b)) = t.split_once('-') {
        if let Some(first) = parse_v4(a) {
            let last = parse_v4(b).or_else(|| {
                // 10.0.0.1-50
                let n: u32 = b.trim().parse().ok()?;
                (n <= 255).then(|| (first & 0xFFFF_FF00) | n)
            });
            let last = last.ok_or_else(|| format!("bad range end in {t}"))?;
            if last < first {
                return Err(format!("the range {t} ends before it starts"));
            }
            return Ok(Target::V4Range(first, last));
        }
    }
    if let Some(ip) = parse_v4(t) {
        return Ok(Target::V4Range(ip, ip));
    }
    if let Ok(ip6) = t.trim_matches(['[', ']']).parse::<std::net::Ipv6Addr>() {
        return Ok(Target::V6(ip6));
    }
    if !t.is_empty() && t.len() <= 253 && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_') {
        return Ok(Target::Name(t.to_ascii_lowercase()));
    }
    Err(format!("not an address, range or host name: {t}"))
}

struct TargetSet {
    ranges: Vec<(u32, u32)>,
    v6: Vec<std::net::Ipv6Addr>,
    names: Vec<String>,
    exclude: Vec<(u32, u32)>,
    exclude_names: Vec<String>,
}

impl TargetSet {
    fn excluded(&self, ip: u32) -> bool {
        self.exclude.iter().any(|(a, b)| ip >= *a && ip <= *b)
    }

    fn addresses(&self) -> u64 {
        let mut total: u64 = 0;
        for (a, b) in &self.ranges {
            total += (*b - *a) as u64 + 1;
        }
        total + self.v6.len() as u64 + self.names.len() as u64
    }

    fn contains(&self, ip: &IpAddr) -> bool {
        match ip {
            IpAddr::V4(v) => {
                let n = u32::from(*v);
                self.ranges.iter().any(|(a, b)| n >= *a && n <= *b) && !self.excluded(n)
            }
            IpAddr::V6(v) => self.v6.contains(v),
        }
    }
}

fn parse_targets(text: &str) -> Result<TargetSet, String> {
    let mut set = TargetSet { ranges: Vec::new(), v6: Vec::new(), names: Vec::new(), exclude: Vec::new(), exclude_names: Vec::new() };
    for raw in text.split(['\n', ',', ';']).map(|s| s.trim()).filter(|s| !s.is_empty() && !s.starts_with('#')) {
        let (neg, t) = match raw.strip_prefix('!').or_else(|| raw.strip_prefix('-')) {
            Some(rest) => (true, rest.trim()),
            None => (false, raw),
        };
        match parse_target(t)? {
            Target::V4Range(a, b) if neg => set.exclude.push((a, b)),
            Target::V4Range(a, b) => set.ranges.push((a, b)),
            Target::V6(ip) if !neg => set.v6.push(ip),
            Target::Name(n) if neg => set.exclude_names.push(n),
            Target::Name(n) => set.names.push(n),
            _ => {}
        }
    }
    set.names.retain(|n| !set.exclude_names.contains(n));
    Ok(set)
}

/// A list like "80, 443, 8000-8100".
fn parse_port_list(spec: &str) -> Result<Vec<u16>, String> {
    let mut out = Vec::new();
    for part in spec.split([',', ' ', ';', '\n']).map(|p| p.trim()).filter(|p| !p.is_empty()) {
        if let Some((a, b)) = part.split_once('-') {
            let a: u16 = a.trim().parse().map_err(|_| format!("bad port {part}"))?;
            let b: u16 = b.trim().parse().map_err(|_| format!("bad port {part}"))?;
            if a == 0 || b < a {
                return Err(format!("bad port range {part}"));
            }
            out.extend(a..=b);
        } else {
            let p: u16 = part.parse().map_err(|_| format!("bad port {part}"))?;
            if p == 0 {
                return Err("port 0 is not a port".into());
            }
            out.push(p);
        }
    }
    Ok(out)
}

/// The ports of a run: a preset (or a list) plus any extra ports.
pub fn parse_ports(spec: &str, extra: &str) -> Result<Vec<u16>, String> {
    let mut v = match preset_ports(spec) {
        Some(v) => v,
        None => parse_port_list(spec)?,
    };
    v.extend(parse_port_list(extra)?);
    v.sort_unstable();
    v.dedup();
    if v.is_empty() {
        return Err("no ports".into());
    }
    Ok(v)
}

fn scope_excluded(eng: &Engine, host: &str) -> bool {
    // an explicit "!pattern" / "-pattern" in the scope always wins
    let s = eng.settings().scope;
    let ex: Vec<String> = s.iter().filter_map(|p| p.trim().strip_prefix('!').or_else(|| p.trim().strip_prefix('-')).map(|x| x.trim().to_string())).collect();
    !ex.is_empty() && crate::scope::in_scope(&ex, host)
}

fn in_scope_includes(eng: &Engine, host: &str) -> bool {
    let s = eng.settings().scope;
    let has_includes = s.iter().any(|p| {
        let t = p.trim();
        !t.is_empty() && !t.starts_with('!') && !t.starts_with('-')
    });
    has_includes && eng.in_scope(host)
}

/// What a run with these targets and ports would do.
pub fn plan(eng: &Engine, cfg: &EstateConfig) -> Result<Plan, String> {
    let set = parse_targets(&cfg.targets)?;
    let ports = parse_ports(&cfg.ports, &cfg.extra_ports)?;
    let mut warnings = Vec::new();
    let addresses = set.addresses();
    let mut excluded: u64 = 0;
    for (a, b) in &set.exclude {
        for (x, y) in &set.ranges {
            let lo = (*a).max(*x);
            let hi = (*b).min(*y);
            if hi >= lo {
                excluded += (hi - lo) as u64 + 1;
            }
        }
    }
    if addresses == 0 {
        return Err("Enter at least one address, range or host name".into());
    }
    if addresses > MAX_ADDRESSES {
        return Err(format!("{addresses} addresses is too many for one run (at most {MAX_ADDRESSES}, a /12) — split it"));
    }
    let probes = (addresses - excluded.min(addresses)) * ports.len() as u64;
    if probes > MAX_PROBES {
        return Err(format!("{probes} connection attempts is too many for one run (at most {MAX_PROBES}) — use fewer ports or a smaller range{}", if ports.len() > 10_000 { " (every port suits single hosts or small ranges)" } else { "" }));
    }
    // public addresses in an "internal" discovery are worth a second look
    let public = set.ranges.iter().any(|(a, _)| {
        let ip = Ipv4Addr::from(*a);
        !(ip.is_private() || ip.is_loopback() || ip.is_link_local())
    });
    if public {
        warnings.push("Some targets are public (internet) addresses — make sure they are yours to scan.".into());
    }
    // which targets the project scope doesn't cover
    let mut out_of_scope = Vec::new();
    for raw in cfg.targets.split(['\n', ',', ';']).map(|s| s.trim()).filter(|s| !s.is_empty() && !s.starts_with('#') && !s.starts_with('!') && !s.starts_with('-')) {
        let probe = match parse_target(raw) {
            Ok(Target::V4Range(a, b)) => vec![Ipv4Addr::from(a).to_string(), Ipv4Addr::from(b).to_string()],
            Ok(Target::V6(ip)) => vec![ip.to_string()],
            Ok(Target::Name(n)) => vec![n],
            Err(_) => continue,
        };
        if !probe.iter().all(|h| in_scope_includes(eng, h)) {
            out_of_scope.push(raw.to_string());
        }
    }
    let conc = cfg.concurrency.clamp(8, 1024) as u64;
    let eta_fast_s = probes * 15 / 1000 / conc + 1; // closed ports answer with RST in ~15 ms
    let eta_slow_s = probes * cfg.connect_ms.clamp(200, 10_000) as u64 / 1000 / conc + 1; // filtered: the full timeout
    Ok(Plan { addresses, names: set.names.clone(), ports, probes, excluded, out_of_scope, warnings, eta_fast_s, eta_slow_s })
}

// ============================================================================ certificates (a small DER reader)

fn der(b: &[u8], pos: usize) -> Option<(u8, usize, usize)> {
    let tag = *b.get(pos)?;
    let l0 = *b.get(pos + 1)? as usize;
    let (len, hdr) = if l0 < 0x80 {
        (l0, 2)
    } else {
        let n = l0 & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | *b.get(pos + 2 + i)? as usize;
        }
        (len, 2 + n)
    };
    let start = pos + hdr;
    let end = start.checked_add(len)?;
    (end <= b.len()).then_some((tag, start, end))
}

/// The children of a constructed value.
fn children(b: &[u8], start: usize, end: usize) -> Vec<(u8, usize, usize)> {
    let mut out = Vec::new();
    let mut p = start;
    while p < end {
        let Some((t, s, e)) = der(b, p) else { break };
        out.push((t, s, e));
        p = e;
    }
    out
}

const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_O: &[u8] = &[0x55, 0x04, 0x0a];
const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];

/// (CN, O) of an X.501 Name.
fn name_of(b: &[u8], start: usize, end: usize) -> (String, String) {
    let (mut cn, mut o) = (String::new(), String::new());
    for (_, s, e) in children(b, start, end) {
        for (_, s2, e2) in children(b, s, e) {
            let kv = children(b, s2, e2);
            if kv.len() == 2 && kv[0].0 == 0x06 {
                let oid = &b[kv[0].1..kv[0].2];
                let val = String::from_utf8_lossy(&b[kv[1].1..kv[1].2]).to_string();
                if oid == OID_CN && cn.is_empty() {
                    cn = val;
                } else if oid == OID_O && o.is_empty() {
                    o = val;
                }
            }
        }
    }
    (cn, o)
}

fn time_of(b: &[u8], tag: u8, s: usize, e: usize) -> Option<(String, i64)> {
    let t = std::str::from_utf8(&b[s..e]).ok()?;
    let (y, rest) = match tag {
        0x17 => {
            let yy: i64 = t.get(0..2)?.parse().ok()?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, t.get(2..)?)
        }
        0x18 => (t.get(0..4)?.parse().ok()?, t.get(4..)?),
        _ => return None,
    };
    let mo: i64 = rest.get(0..2)?.parse().ok()?;
    let d: i64 = rest.get(2..4)?.parse().ok()?;
    // days since 1970 (civil-from-days inverse, good enough for an expiry check)
    let (yy, mm) = if mo <= 2 { (y - 1, mo + 9) } else { (y, mo - 3) };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let doy = (153 * mm + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some((format!("{y:04}-{mo:02}-{d:02}"), days))
}

/// CN, SANs (DNS + IP), issuer, O and expiry of a DER certificate.
pub fn cert_info(b: &[u8]) -> Option<CertInfo> {
    let (_, cs, ce) = der(b, 0)?;
    let (_, ts, te) = *children(b, cs, ce).first()?;
    let tbs = children(b, ts, te);
    let mut i = 0;
    if tbs.first()?.0 == 0xa0 {
        i += 1; // [0] version
    }
    // serial, signature alg, issuer, validity, subject, spki, …
    let issuer = tbs.get(i + 2)?;
    let validity = tbs.get(i + 3)?;
    let subject = tbs.get(i + 4)?;
    let (icn, io) = name_of(b, issuer.1, issuer.2);
    let (scn, so) = name_of(b, subject.1, subject.2);
    let mut info = CertInfo { cn: scn.clone(), issuer: if icn.is_empty() { io.clone() } else { icn.clone() }, org: so, ..Default::default() };
    info.self_signed = b[issuer.1..issuer.2] == b[subject.1..subject.2];
    let v = children(b, validity.1, validity.2);
    if let Some((tag, s, e)) = v.get(1) {
        if let Some((txt, days)) = time_of(b, *tag, *s, *e) {
            info.not_after = txt;
            let today = (crate::engine::now_ms() / 86_400_000) as i64;
            info.expired = days < today;
        }
    }
    for (tag, s, _) in &tbs {
        if *tag != 0xa3 {
            continue;
        }
        let Some((_, xs, xe)) = der(b, *s) else { continue };
        for (_, es, ee) in children(b, xs, xe) {
            let parts = children(b, es, ee);
            if parts.first().map_or(false, |p| p.0 == 0x06 && &b[p.1..p.2] == OID_SAN) {
                if let Some(octets) = parts.iter().find(|p| p.0 == 0x04) {
                    if let Some((_, ns, ne)) = der(b, octets.1) {
                        for (gt, gs, ge) in children(b, ns, ne) {
                            match gt {
                                0x82 => info.sans.push(String::from_utf8_lossy(&b[gs..ge]).to_ascii_lowercase()),
                                0x87 if ge - gs == 4 => info.sans.push(Ipv4Addr::new(b[gs], b[gs + 1], b[gs + 2], b[gs + 3]).to_string()),
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
    }
    info.sans.dedup();
    Some(info)
}

// ============================================================================ fingerprints

/// (product, category, [(field, regex)], version (field, regex with group 1))
/// fields: title | header | server | body | cookie | cert | url | auth
type Fp = (&'static str, &'static str, &'static [(&'static str, &'static str)], Option<(&'static str, &'static str)>);

const FINGERPRINTS: &[Fp] = &[
    // CI/CD & dev
    ("Jenkins", "CI/CD", &[("header", r"(?m)^x-jenkins:"), ("title", r"\[Jenkins\]|^Jenkins$")], Some(("header", r"(?mi)^x-jenkins:\s*([\d.]+)"))),
    ("GitLab", "CI/CD", &[("title", r"GitLab"), ("cookie", r"_gitlab_session")], None),
    ("TeamCity", "CI/CD", &[("title", r"TeamCity"), ("header", r"(?m)^teamcity-node-id:")], None),
    ("Bamboo", "CI/CD", &[("title", r"Bamboo")], None),
    ("Argo CD", "CI/CD", &[("title", r"^Argo CD")], None),
    ("SonarQube", "CI/CD", &[("title", r"SonarQube")], None),
    ("Nexus Repository", "CI/CD", &[("title", r"Nexus Repository"), ("server", r"Nexus")], Some(("server", r"Nexus/([\d.\-]+)"))),
    ("Artifactory", "CI/CD", &[("header", r"(?m)^x-artifactory-id:"), ("title", r"Artifactory")], None),
    ("Harbor", "CI/CD", &[("title", r"^Harbor")], None),
    ("Docker Registry", "CI/CD", &[("header", r"(?m)^docker-distribution-api-version:")], None),
    ("Docker API", "Containers", &[("body", r#""ApiVersion"\s*:"#), ("header", r"(?m)^api-version:.*\n(?s:.*)docker")], None),
    ("Kubernetes API", "Containers", &[("body", r#""kind"\s*:\s*"Status".*"apiVersion""#), ("body", r#"/healthz"#)], None),
    ("Portainer", "Containers", &[("title", r"Portainer")], None),
    ("Rancher", "Containers", &[("title", r"^Rancher"), ("header", r"(?m)^x-rancher-version:")], None),
    ("Jupyter", "Dev tools", &[("title", r"Jupyter"), ("server", r"TornadoServer")], None),
    ("Apache Airflow", "Dev tools", &[("title", r"Airflow")], None),
    ("Swagger UI", "Dev tools", &[("title", r"Swagger UI"), ("body", r"swagger-ui-bundle")], None),
    // collaboration
    ("Confluence", "Collaboration", &[("header", r"(?m)^x-confluence-request-time:"), ("title", r"Confluence")], None),
    ("Jira", "Collaboration", &[("header", r"(?m)^x-arequestid:"), ("title", r"\bJira\b|System Dashboard")], None),
    ("Bitbucket", "Collaboration", &[("title", r"Bitbucket")], None),
    ("SharePoint", "Collaboration", &[("header", r"(?m)^microsoftsharepointteamservices:"), ("header", r"(?m)^sprequestguid:")], Some(("header", r"(?mi)^microsoftsharepointteamservices:\s*([\d.]+)"))),
    ("Redmine", "Collaboration", &[("title", r"Redmine")], None),
    ("Mattermost", "Collaboration", &[("title", r"Mattermost")], None),
    ("Moodle", "Collaboration", &[("cookie", r"MoodleSession")], None),
    // mail & identity
    ("Exchange / OWA", "Mail", &[("header", r"(?m)^x-owa-version:"), ("url", r"/owa/"), ("title", r"Outlook")], Some(("header", r"(?mi)^x-owa-version:\s*([\d.]+)"))),
    ("Zimbra", "Mail", &[("title", r"Zimbra")], None),
    ("Roundcube", "Mail", &[("title", r"Roundcube"), ("cookie", r"roundcube_sessid")], None),
    ("ADFS", "Identity", &[("url", r"/adfs/"), ("body", r"/adfs/portal")], None),
    ("Keycloak", "Identity", &[("title", r"Keycloak"), ("body", r"/auth/resources/.*keycloak")], None),
    ("RD Web Access", "Remote access", &[("title", r"RD Web Access|RDWeb"), ("url", r"/RDWeb")], None),
    // VPN / edge
    ("Citrix Gateway / NetScaler", "VPN / edge", &[("title", r"Citrix Gateway|NetScaler"), ("cookie", r"NSC_"), ("url", r"/vpn/index\.html|/logon/LogonPoint")], None),
    ("F5 BIG-IP", "VPN / edge", &[("title", r"BIG-IP"), ("url", r"/tmui/"), ("cookie", r"BIGipServer|MRHSession|F5_")], None),
    ("FortiGate", "VPN / edge", &[("title", r"FortiGate|FortiOS"), ("cookie", r"APSCOOKIE|fgt_lang"), ("url", r"/remote/login")], None),
    ("Palo Alto GlobalProtect", "VPN / edge", &[("title", r"GlobalProtect"), ("url", r"/global-protect/")], None),
    ("Ivanti / Pulse Secure", "VPN / edge", &[("title", r"Pulse Secure|Ivanti Connect"), ("url", r"/dana-na/")], None),
    ("Cisco ASA / AnyConnect", "VPN / edge", &[("title", r"SSL VPN Service"), ("cookie", r"webvpn"), ("url", r"/\+CSCOE\+/")], None),
    ("SonicWall", "VPN / edge", &[("title", r"SonicWall|SonicWALL"), ("server", r"SonicWALL")], None),
    ("pfSense", "Network", &[("title", r"pfSense")], None),
    ("OPNsense", "Network", &[("title", r"OPNsense")], None),
    ("MikroTik RouterOS", "Network", &[("title", r"RouterOS|MikroTik")], None),
    ("UniFi", "Network", &[("title", r"UniFi")], None),
    ("Cisco IOS / device", "Network", &[("server", r"cisco-IOS"), ("auth", r"level_15_access")], None),
    // management / BMC
    ("iDRAC", "Management (BMC)", &[("title", r"iDRAC|Integrated Dell Remote Access"), ("url", r"/restgui/|/login\.html")], Some(("title", r"iDRAC\s*(\d+)"))),
    ("HPE iLO", "Management (BMC)", &[("title", r"\biLO\b|Integrated Lights-Out"), ("server", r"HPE-iLO-Server|HP-iLO-Server")], Some(("title", r"iLO\s*(\d+)"))),
    ("Supermicro IPMI", "Management (BMC)", &[("title", r"Supermicro|ATEN International")], None),
    ("Lenovo XClarity", "Management (BMC)", &[("title", r"XClarity|IMM2?\b")], None),
    // virtualization & storage
    ("VMware vCenter", "Virtualization", &[("title", r"vSphere|vCenter"), ("body", r"ID_VC_Welcome|vsphere-client")], None),
    ("VMware ESXi", "Virtualization", &[("title", r"VMware ESXi"), ("body", r"ID_EESX_Welcome")], None),
    ("Proxmox VE", "Virtualization", &[("title", r"Proxmox Virtual Environment"), ("server", r"pve-api-daemon")], None),
    ("Synology DSM", "Storage", &[("title", r"Synology|DiskStation")], None),
    ("QNAP", "Storage", &[("title", r"QNAP|QTS")], None),
    ("MinIO", "Storage", &[("title", r"MinIO"), ("server", r"MinIO")], None),
    // monitoring
    ("Grafana", "Monitoring", &[("title", r"Grafana"), ("cookie", r"grafana_session")], None),
    ("Kibana", "Monitoring", &[("header", r"(?m)^kbn-name:"), ("title", r"Kibana|Elastic")], Some(("header", r"(?mi)^kbn-version:\s*([\d.]+)"))),
    ("Elasticsearch", "Monitoring", &[("body", r"You Know, for Search")], Some(("body", r#""number"\s*:\s*"([\d.]+)""#))),
    ("Prometheus", "Monitoring", &[("title", r"Prometheus")], None),
    ("Zabbix", "Monitoring", &[("title", r"Zabbix")], None),
    ("Nagios", "Monitoring", &[("title", r"Nagios"), ("auth", r"Nagios")], None),
    ("PRTG", "Monitoring", &[("title", r"PRTG")], None),
    ("SolarWinds Orion", "Monitoring", &[("title", r"SolarWinds|Orion")], None),
    ("Nessus", "Monitoring", &[("title", r"Nessus")], None),
    ("RabbitMQ Management", "Messaging", &[("title", r"RabbitMQ Management")], None),
    ("HashiCorp Vault", "Identity", &[("title", r"^Vault$"), ("url", r"/ui/vault/")], None),
    ("Consul", "Dev tools", &[("title", r"Consul by HashiCorp")], None),
    // app servers & default pages
    ("Apache Tomcat", "App server", &[("title", r"Apache Tomcat")], Some(("title", r"Apache Tomcat/([\d.]+)"))),
    ("WildFly / JBoss", "App server", &[("title", r"WildFly|JBoss|Welcome to (JBoss|WildFly)")], None),
    ("Oracle WebLogic", "App server", &[("title", r"WebLogic|Error 404--Not Found"), ("body", r"WebLogic Server")], None),
    ("IBM WebSphere", "App server", &[("server", r"WebSphere"), ("title", r"WebSphere")], None),
    ("SAP NetWeaver", "Enterprise apps", &[("server", r"SAP NetWeaver|SAP Web Application Server"), ("cookie", r"sap-usercontext|SAP_SESSIONID")], None),
    ("Microsoft Dynamics", "Enterprise apps", &[("title", r"Dynamics"), ("header", r"(?m)^req_id:.*\n(?s:.*)crm")], None),
    ("Odoo", "Enterprise apps", &[("title", r"Odoo")], None),
    ("Spring Boot", "App server", &[("title", r"Whitelabel Error Page"), ("body", r"Whitelabel Error Page")], None),
    ("ASP.NET error page", "App server", &[("body", r"Server Error in '/' Application|ASP\.NET is configured")], None),
    ("IIS default page", "Web server default", &[("title", r"^IIS Windows Server|^IIS\d*$|Internet Information Services")], None),
    ("Apache default page", "Web server default", &[("title", r"Apache2 (Ubuntu|Debian) Default Page|^Test Page for the Apache"), ("body", r"<h1>It works!</h1>")], None),
    ("nginx default page", "Web server default", &[("title", r"Welcome to nginx")], None),
    // admin tools & CMS
    ("phpMyAdmin", "Database admin", &[("title", r"phpMyAdmin")], None),
    ("Adminer", "Database admin", &[("title", r"Adminer")], None),
    ("pgAdmin", "Database admin", &[("title", r"pgAdmin")], None),
    ("Webmin", "Management", &[("title", r"Webmin"), ("server", r"MiniServ")], None),
    ("cPanel / WHM", "Management", &[("title", r"cPanel|WHM")], None),
    ("Plesk", "Management", &[("title", r"Plesk")], None),
    ("WordPress", "CMS", &[("body", r"/wp-content/|/wp-includes/")], Some(("body", r#"<meta name="generator" content="WordPress ([\d.]+)"#))),
    ("Drupal", "CMS", &[("header", r"(?m)^x-drupal-"), ("body", r"Drupal\.settings|/sites/default/files")], None),
    ("Joomla", "CMS", &[("body", r#"content="Joomla"#)], None),
    // printers & cameras
    ("HP printer", "Printer", &[("title", r"HP (LaserJet|OfficeJet|Color LaserJet|PageWide|DesignJet)|HP Web Jetadmin"), ("server", r"HP HTTP Server|HP-ChaiSOE")], None),
    ("Canon printer", "Printer", &[("title", r"Remote UI|imageRUNNER|Canon")], None),
    ("Xerox printer", "Printer", &[("title", r"Xerox|CentreWare")], None),
    ("Ricoh printer", "Printer", &[("title", r"Web Image Monitor|RICOH")], None),
    ("Kyocera printer", "Printer", &[("title", r"Kyocera|Command Center")], None),
    ("Brother printer", "Printer", &[("title", r"Brother")], None),
    ("Lexmark printer", "Printer", &[("title", r"Lexmark")], None),
    ("Konica Minolta", "Printer", &[("title", r"PageScope|Konica")], None),
    ("Hikvision camera", "Camera", &[("url", r"/doc/page/login\.asp"), ("server", r"App-webs|DNVRS-Webs|Hikvision")], None),
    ("Axis camera", "Camera", &[("title", r"AXIS"), ("server", r"Boa/.*Axis")], None),
    ("Dahua camera", "Camera", &[("title", r"WEB SERVICE"), ("body", r"dahua")], None),
];

struct CompiledFp {
    product: &'static str,
    category: &'static str,
    rules: Vec<(&'static str, Regex)>,
    version: Option<(&'static str, Regex)>,
}

fn fingerprints() -> &'static Vec<CompiledFp> {
    static F: OnceLock<Vec<CompiledFp>> = OnceLock::new();
    F.get_or_init(|| {
        FINGERPRINTS
            .iter()
            .map(|(p, c, rules, ver)| CompiledFp {
                product: p,
                category: c,
                rules: rules.iter().filter_map(|(f, r)| Regex::new(&format!("(?i){r}")).ok().map(|x| (*f, x))).collect(),
                version: ver.and_then(|(f, r)| Regex::new(&format!("(?i){r}")).ok().map(|x| (f, x))),
            })
            .collect()
    })
}

struct Fields<'a> {
    title: &'a str,
    header: String,
    server: String,
    body: &'a str,
    cookie: String,
    cert: String,
    url: &'a str,
    auth: String,
}

impl Fields<'_> {
    fn get(&self, f: &str) -> &str {
        match f {
            "title" => self.title,
            "header" => &self.header,
            "server" => &self.server,
            "body" => self.body,
            "cookie" => &self.cookie,
            "cert" => &self.cert,
            "url" => self.url,
            "auth" => &self.auth,
            _ => "",
        }
    }
}

fn identify(f: &Fields) -> Option<(String, String, String)> {
    for fp in fingerprints() {
        if fp.rules.iter().any(|(field, re)| re.is_match(f.get(field))) {
            let version = fp.version.as_ref().and_then(|(field, re)| re.captures(f.get(field)).and_then(|c| c.get(1)).map(|m| m.as_str().to_string())).unwrap_or_default();
            return Some((fp.product.to_string(), fp.category.to_string(), version));
        }
    }
    None
}

fn title_of(body: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap());
    let raw = re.captures(body).and_then(|c| c.get(1)).map(|m| m.as_str()).unwrap_or("");
    let t = raw.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&#39;", "'").replace("&nbsp;", " ");
    t.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(200).collect()
}

// ============================================================================ probing

struct Fetched {
    raw: Vec<u8>,
    status: u16,
    ms: u64,
}

fn tls_first(port: u16) -> bool {
    matches!(port, 443 | 444 | 832 | 981 | 1311 | 2083 | 2087 | 2096 | 2376 | 4443 | 5986 | 7002 | 8243 | 8443 | 8834 | 9043 | 9443 | 10250 | 10443 | 12443) || port % 1000 == 443
}

async fn connect(addr: SocketAddr, ms: u32) -> Option<TcpStream> {
    match tokio::time::timeout(Duration::from_millis(ms as u64), TcpStream::connect(addr)).await {
        Ok(Ok(s)) => {
            let _ = s.set_nodelay(true);
            Some(s)
        }
        _ => None,
    }
}

/// TLS over `sock`; the peer certificate's details when it worked.
async fn tls(sock: TcpStream, sni: &str, ip: IpAddr, ms: u32) -> Result<(BoxIo, Option<CertInfo>, bool), String> {
    use rustls::pki_types::ServerName;
    let name = if sni.is_empty() { ServerName::IpAddress(ip.into()) } else { ServerName::try_from(sni.to_string()).unwrap_or(ServerName::IpAddress(ip.into())) };
    let fut = crate::client::discovery_connector().connect(name, sock);
    match tokio::time::timeout(Duration::from_millis(ms.max(3000) as u64), fut).await {
        Ok(Ok(s)) => {
            let cert = s.get_ref().1.peer_certificates().and_then(|c| c.first()).and_then(|c| cert_info(c.as_ref()));
            Ok((Box::new(s), cert, false))
        }
        Ok(Err(e)) => Err(format!("{e}")),
        Err(_) => Err("TLS handshake timed out".into()),
    }
}

/// One HTTP/1.1 GET on an open connection; reads until the response is complete.
async fn get(mut io: BoxIo, host_hdr: &str, path: &str, read_ms: u32) -> Option<Fetched> {
    let t0 = Instant::now();
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: {UA}\r\nAccept: text/html,application/xhtml+xml,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Encoding: gzip, deflate\r\nConnection: close\r\n\r\n");
    tokio::time::timeout(Duration::from_millis(read_ms as u64), io.write_all(req.as_bytes())).await.ok()?.ok()?;
    let mut buf: Vec<u8> = Vec::with_capacity(16 * 1024);
    let deadline = Instant::now() + Duration::from_millis(read_ms as u64);
    let mut chunk = vec![0u8; 16 * 1024];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match tokio::time::timeout(left, io.read(&mut chunk)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
        }
        if buf.len() >= MAX_BODY {
            break;
        }
        // complete already? (servers that keep the connection open despite "close")
        let hs = http::split_head(&buf);
        if hs > 0 && hs <= buf.len() {
            let head = Head::parse(&buf[..hs]);
            if let Some(cl) = head.content_length() {
                if buf.len() >= hs + cl {
                    break;
                }
            } else if head.chunked() && buf.ends_with(b"0\r\n\r\n") {
                break;
            } else if matches!(head.status(), 204 | 304) || (100..200).contains(&head.status()) {
                break;
            }
        }
    }
    if !buf.starts_with(b"HTTP/") {
        return None;
    }
    let status = http::status_of(&buf);
    Some(Fetched { raw: buf, status, ms: t0.elapsed().as_millis() as u64 })
}

struct Probe {
    ip: IpAddr,
    host: String,
    port: u16,
}

struct Found {
    svc: Service,
    response: Vec<u8>,
}

/// One service on one address:port (and its same-host redirects).
async fn probe(p: &Probe, cfg: &EstateConfig, sock: Option<TcpStream>) -> Option<Found> {
    let addr = SocketAddr::new(p.ip, p.port);
    let host_name = if p.host.is_empty() { None } else { Some(p.host.as_str()) };
    let authority = |tls: bool| {
        let h = host_name.map(String::from).unwrap_or_else(|| match p.ip {
            IpAddr::V6(v) => format!("[{v}]"),
            IpAddr::V4(v) => v.to_string(),
        });
        let default = if tls { 443 } else { 80 };
        if p.port == default { h } else { format!("{h}:{}", p.port) }
    };
    let mut sock = match sock {
        Some(s) => Some(s),
        None => connect(addr, cfg.connect_ms).await,
    };
    sock.as_ref()?;
    let order = if tls_first(p.port) { [true, false] } else { [false, true] };
    let mut note = String::new();
    let mut result: Option<(bool, Fetched, Option<CertInfo>)> = None;
    for use_tls in order {
        let s = match sock.take() {
            Some(s) => s,
            None => match connect(addr, cfg.connect_ms).await {
                Some(s) => s,
                None => break,
            },
        };
        if use_tls {
            match tls(s, host_name.unwrap_or(""), p.ip, cfg.connect_ms).await {
                Ok((io, cert, _)) => {
                    if let Some(f) = get(io, &authority(true), "/", cfg.read_ms).await {
                        result = Some((true, f, cert));
                        break;
                    }
                }
                Err(e) => {
                    let low = e.to_ascii_lowercase();
                    if low.contains("protocol") || low.contains("version") || low.contains("handshake") {
                        // maybe an old TLS stack: Windows' own TLS speaks what the OS allows
                        #[cfg(windows)]
                        if let Some(s2) = connect(addr, cfg.connect_ms).await {
                            let host = host_name.map(String::from).unwrap_or_else(|| p.ip.to_string());
                            if let Ok(Ok(io)) = tokio::time::timeout(Duration::from_millis(cfg.read_ms as u64), crate::schannel_tls::connect(Box::new(s2), &host, None)).await {
                                if let Some(f) = get(io, &authority(true), "/", cfg.read_ms).await {
                                    note = "legacy TLS (read through Windows TLS)".into();
                                    result = Some((true, f, None));
                                    break;
                                }
                            }
                        }
                        if note.is_empty() {
                            note = format!("TLS handshake failed ({}) — old TLS version or ciphers?", crate::assistant::clip(&e, 80));
                        }
                    }
                }
            }
        } else if let Some(f) = get(Box::new(s), &authority(false), "/", cfg.read_ms).await {
            // plain HTTP to a TLS port: try TLS next
            let txt = String::from_utf8_lossy(&f.raw[..f.raw.len().min(2048)]).to_ascii_lowercase();
            if f.status == 400 && (txt.contains("https port") || txt.contains("ssl") || txt.contains("tls")) {
                continue;
            }
            result = Some((false, f, None));
            break;
        }
    }
    let (mut tls_used, mut f, cert) = match result {
        Some(r) => r,
        None if !note.is_empty() => {
            // an HTTPS service we couldn't read: still worth listing
            let url = format!("https://{}/", authority(true));
            return Some(Found { svc: Service { ip: p.ip.to_string(), host: p.host.clone(), port: p.port, tls: true, url, note, category: "Unknown".into(), product: "TLS service (unreadable)".into(), time: crate::engine::now_ms(), ..Default::default() }, response: Vec::new() });
        }
        None => return None,
    };
    let mut url = format!("{}://{}/", if tls_used { "https" } else { "http" }, authority(tls_used));
    // follow same-host redirects (the login page is more telling than "302 Found")
    if cfg.follow_redirects {
        for _ in 0..3 {
            if !(300..400).contains(&f.status) {
                break;
            }
            let bs = http::split_head(&f.raw);
            let head = Head::parse(&f.raw[..bs.min(f.raw.len())]);
            let Some(loc) = head.get("location").map(|s| s.trim().to_string()) else { break };
            let next = if loc.starts_with('/') {
                Some((tls_used, loc.clone()))
            } else if let Some((t, path)) = http::parse_absolute(&loc) {
                // the same service only (another port is another service, found on its own)
                let same = t.host.eq_ignore_ascii_case(&p.ip.to_string()) || host_name.map_or(false, |h| t.host.eq_ignore_ascii_case(h));
                (same && t.port == p.port).then(|| (t.tls, path))
            } else {
                None
            };
            let Some((next_tls, path)) = next else { break };
            let s = match connect(SocketAddr::new(p.ip, p.port), cfg.connect_ms).await {
                Some(s) => s,
                None => break,
            };
            let io: BoxIo = if next_tls {
                match tls(s, host_name.unwrap_or(""), p.ip, cfg.connect_ms).await {
                    Ok((io, _, _)) => io,
                    Err(_) => break,
                }
            } else {
                Box::new(s)
            };
            match get(io, &authority(next_tls), &path, cfg.read_ms).await {
                Some(n) => {
                    tls_used = next_tls;
                    url = format!("{}://{}{}", if tls_used { "https" } else { "http" }, authority(tls_used), path);
                    f = n;
                }
                None => break,
            }
        }
    }
    Some(Found { svc: describe(p, tls_used, &url, &f, cert, note), response: f.raw[..f.raw.len().min(KEEP_RESPONSE)].to_vec() })
}

fn describe(p: &Probe, tls: bool, url: &str, f: &Fetched, cert: Option<CertInfo>, note: String) -> Service {
    let bs = http::split_head(&f.raw).min(f.raw.len());
    let head = Head::parse(&f.raw[..bs]);
    let (body, _) = http::decode_body(&head, &f.raw[bs..]);
    let body = String::from_utf8_lossy(&body[..body.len().min(128 * 1024)]).to_string();
    let title = title_of(&body);
    let server = head.get("server").unwrap_or("").to_string();
    let powered = head.get("x-powered-by").unwrap_or("").to_string();
    let cookies: Vec<String> = head.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie")).map(|(_, v)| v.split(';').next().unwrap_or("").to_string()).collect();
    let auth = head.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case("www-authenticate")).map(|(_, v)| v.clone()).collect::<Vec<_>>().join(" | ");
    let header_text = head.headers.iter().map(|(k, v)| format!("{}: {v}", k.to_ascii_lowercase())).collect::<Vec<_>>().join("\n");
    let cert_text = cert.as_ref().map(|c| format!("{} {} {} {}", c.cn, c.sans.join(" "), c.issuer, c.org)).unwrap_or_default();
    let path = url.splitn(4, '/').nth(3).map(|p| format!("/{p}")).unwrap_or_else(|| "/".into());
    let fields = Fields { title: &title, header: header_text, server: format!("{server} {powered}"), body: &body, cookie: cookies.join("; "), cert: cert_text, url: &path, auth: auth.clone() };
    let mut tech: Vec<String> = Vec::new();
    for v in [&server, &powered] {
        if !v.is_empty() {
            tech.push(v.clone());
        }
    }
    if let Some(v) = head.get("x-aspnet-version") {
        tech.push(format!("ASP.NET {v}"));
    }
    for (needle, label) in [("JSESSIONID", "Java"), ("PHPSESSID", "PHP"), ("ASP.NET_SessionId", "ASP.NET"), ("laravel_session", "Laravel"), ("csrftoken", "Django"), ("connect.sid", "Express")] {
        if cookies.iter().any(|c| c.starts_with(needle)) && !tech.iter().any(|t| t.contains(label)) {
            tech.push(label.into());
        }
    }
    if !auth.is_empty() {
        tech.push(format!("auth: {}", crate::assistant::clip(&auth, 80)));
    }
    let (product, category, version) = identify(&fields).unwrap_or_else(|| {
        if f.status == 401 && !auth.is_empty() {
            let scheme = auth.split_whitespace().next().unwrap_or("HTTP").to_string();
            (format!("{scheme} login"), "Login".into(), String::new())
        } else if title.is_empty() && body.trim().is_empty() {
            ("Empty response".into(), "Unknown".into(), String::new())
        } else {
            ("Web application".into(), "Application".into(), String::new())
        }
    });
    Service {
        id: 0,
        ip: p.ip.to_string(),
        host: p.host.clone(),
        port: p.port,
        tls,
        url: url.to_string(),
        status: f.status,
        title,
        server,
        product,
        category,
        version,
        tech,
        cert,
        length: body.len(),
        ms: f.ms,
        screenshot: None,
        note,
        time: crate::engine::now_ms(),
    }
}

// ============================================================================ screenshots

fn browser_path() -> Option<PathBuf> {
    crate::browser::chromium_path()
}

async fn screenshot(url: &str, out: &Path, profile: &Path, map: Option<(&str, &str)>) -> bool {
    let Some(exe) = browser_path() else { return false };
    let mut cmd = tokio::process::Command::new(exe);
    cmd.arg("--headless=new")
        .arg("--disable-gpu")
        .arg("--hide-scrollbars")
        .arg("--mute-audio")
        .arg("--no-first-run")
        .arg("--no-default-browser-check")
        .arg("--ignore-certificate-errors")
        .arg("--no-proxy-server") // straight to the target, never through a system proxy
        .arg(format!("--user-data-dir={}", profile.display()))
        // a virtual host found in a certificate may not resolve: point its name at the address
        .args(map.map(|(h, ip)| format!("--host-resolver-rules=MAP {h} {ip}")))
        .arg("--window-size=1280,800")
        .arg("--virtual-time-budget=5000")
        .arg(format!("--screenshot={}", out.display()))
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    let Ok(mut child) = cmd.spawn() else { return false };
    let ok = matches!(tokio::time::timeout(Duration::from_secs(25), child.wait()).await, Ok(Ok(_)));
    if !ok {
        let _ = child.kill().await;
    }
    out.exists() && std::fs::metadata(out).map(|m| m.len() > 0).unwrap_or(false)
}

// ============================================================================ the runner

pub struct Estate {
    index: Mutex<Vec<RunSummary>>,
    runs: Mutex<HashMap<String, Arc<Mutex<RunData>>>>,
    cancels: Mutex<HashMap<String, Arc<AtomicBool>>>,
}

impl Default for Estate {
    fn default() -> Self {
        Self::new()
    }
}

fn dir_of(data: &Path, id: &str) -> PathBuf {
    data.join("estate").join(id)
}

impl Estate {
    pub fn new() -> Self {
        Self { index: Mutex::new(Vec::new()), runs: Mutex::new(HashMap::new()), cancels: Mutex::new(HashMap::new()) }
    }

    pub fn load(&self, json: Option<&String>) {
        for (_, c) in self.cancels.lock().drain() {
            c.store(true, Ordering::SeqCst);
        }
        let mut idx: Vec<RunSummary> = json.and_then(|s| serde_json::from_str(s).ok()).unwrap_or_default();
        for r in idx.iter_mut().filter(|r| r.state == "running" || r.state == "screenshots") {
            r.state = "stopped".into();
        }
        *self.index.lock() = idx;
        self.runs.lock().clear();
    }

    pub fn index_json(&self) -> String {
        serde_json::to_string(&*self.index.lock()).unwrap_or_default()
    }

    pub fn list(&self) -> Vec<RunSummary> {
        let mut v = self.index.lock().clone();
        v.reverse();
        v
    }

    fn data(&self, eng: &Engine, id: &str) -> Option<Arc<Mutex<RunData>>> {
        if let Some(r) = self.runs.lock().get(id) {
            return Some(r.clone());
        }
        let txt = std::fs::read_to_string(dir_of(&eng.data_dir, id).join("run.json")).ok()?;
        let mut d: RunData = serde_json::from_str(&txt).ok()?;
        if let Some(s) = self.index.lock().iter().find(|s| s.id == id) {
            d.summary.state = s.state.clone();
        }
        let a = Arc::new(Mutex::new(d));
        self.runs.lock().insert(id.to_string(), a.clone());
        Some(a)
    }

    pub fn run(&self, eng: &Engine, id: &str) -> Option<RunData> {
        self.data(eng, id).map(|d| d.lock().clone())
    }

    pub fn response(&self, eng: &Engine, id: &str, service: u64) -> Option<Vec<u8>> {
        std::fs::read(dir_of(&eng.data_dir, id).join("resp").join(format!("{service}.bin"))).ok()
    }

    pub fn shot(&self, eng: &Engine, id: &str, file: &str) -> Option<Vec<u8>> {
        if file.contains(['/', '\\']) || file.contains("..") {
            return None;
        }
        std::fs::read(dir_of(&eng.data_dir, id).join("shots").join(file)).ok()
    }

    pub fn stop(&self, id: &str) {
        if let Some(c) = self.cancels.lock().get(id) {
            c.store(true, Ordering::SeqCst);
        }
    }

    pub fn delete(&self, eng: &Engine, id: &str) {
        self.stop(id);
        self.runs.lock().remove(id);
        self.index.lock().retain(|s| s.id != id);
        eng.kv_set("estate.runs".into(), self.index_json());
        let d = dir_of(&eng.data_dir, id);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(500));
            let _ = std::fs::remove_dir_all(d);
        });
    }

    fn save(&self, eng: &Engine, data: &Arc<Mutex<RunData>>) {
        let (id, json, summary) = {
            let d = data.lock();
            (d.summary.id.clone(), serde_json::to_string(&*d).unwrap_or_default(), d.summary.clone())
        };
        let dir = dir_of(&eng.data_dir, &id);
        let _ = std::fs::create_dir_all(&dir);
        let tmp = dir.join("run.json.tmp");
        if std::fs::write(&tmp, json).is_ok() {
            let _ = std::fs::rename(&tmp, dir.join("run.json"));
        }
        {
            let mut idx = self.index.lock();
            match idx.iter_mut().find(|s| s.id == id) {
                Some(s) => *s = summary,
                None => idx.push(summary),
            }
        }
        eng.kv_set("estate.runs".into(), self.index_json());
    }

    pub fn start(self: &Arc<Self>, eng: &Arc<Engine>, mut cfg: EstateConfig) -> Result<String, String> {
        let plan = plan(eng, &cfg)?;
        if !plan.out_of_scope.is_empty() && !cfg.authorized {
            return Err(format!("These targets are not in the project scope: {}. Confirm that you are authorized to scan them.", plan.out_of_scope.join(", ")));
        }
        if self.cancels.lock().len() >= 2 {
            return Err("Two discoveries are already running — wait for one to finish.".into());
        }
        cfg.concurrency = cfg.concurrency.clamp(8, 1024);
        cfg.connect_ms = cfg.connect_ms.clamp(200, 10_000);
        cfg.read_ms = cfg.read_ms.clamp(1000, 30_000);
        let set = parse_targets(&cfg.targets)?;
        let id = format!("{}-{:04x}", crate::engine::now_ms(), rand_u16());
        let name = if cfg.name.trim().is_empty() { cfg.targets.split(['\n', ',']).map(|s| s.trim()).filter(|s| !s.is_empty()).take(2).collect::<Vec<_>>().join(", ") } else { cfg.name.trim().to_string() };
        let summary = RunSummary { id: id.clone(), name, started: crate::engine::now_ms(), state: "running".into(), targets: cfg.targets.clone(), ports: plan.ports.clone(), addresses: plan.addresses, probes: plan.probes, ..Default::default() };
        let data = Arc::new(Mutex::new(RunData { summary, config: cfg.clone(), services: Vec::new(), hostnames: Vec::new() }));
        self.runs.lock().insert(id.clone(), data.clone());
        let cancel = Arc::new(AtomicBool::new(false));
        self.cancels.lock().insert(id.clone(), cancel.clone());
        self.save(eng, &data);
        let _ = eng.app.emit("estate:progress", &data.lock().summary);
        let me = self.clone();
        let eng = eng.clone();
        let ports = plan.ports.clone();
        tauri::async_runtime::spawn(async move {
            let job = {
                let s = data.lock().summary.clone();
                crate::jobs::begin(crate::jobs::Start { kind: "estate", id: s.id, title: "Web discovery".into(), target: s.name, view: "scanning", total: s.probes, unit: "probes", ..Default::default() })
            };
            let err = me.go(&eng, &data, set, ports, cfg, cancel.clone(), job.handle()).await.err();
            job.end(cancel.load(Ordering::SeqCst), err.clone());
            me.cancels.lock().remove(&data.lock().summary.id);
            {
                let mut d = data.lock();
                d.summary.ended = crate::engine::now_ms();
                d.summary.state = if let Some(e) = &err {
                    d.summary.error = Some(e.clone());
                    "error".into()
                } else if cancel.load(Ordering::SeqCst) {
                    "stopped".into()
                } else {
                    "done".into()
                };
            }
            me.save(&eng, &data);
            let _ = eng.app.emit("estate:progress", &data.lock().summary);
        });
        Ok(id)
    }

    async fn go(&self, eng: &Arc<Engine>, data: &Arc<Mutex<RunData>>, set: TargetSet, ports: Vec<u16>, cfg: EstateConfig, cancel: Arc<AtomicBool>, job: crate::jobs::Handle) -> Result<(), String> {
        let id = data.lock().summary.id.clone();
        let dir = dir_of(&eng.data_dir, &id);
        std::fs::create_dir_all(dir.join("resp")).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(dir.join("shots")).map_err(|e| e.to_string())?;
        let done = Arc::new(AtomicU64::new(0));
        let open = Arc::new(AtomicU64::new(0));
        let (tx, mut rx) = mpsc::unbounded_channel::<Found>();
        let sem = Arc::new(Semaphore::new(cfg.concurrency as usize));
        let cfg = Arc::new(cfg);

        // resolve host-name targets
        let mut named: Vec<(IpAddr, String)> = Vec::new();
        for n in &set.names {
            if scope_excluded(eng, n) {
                continue;
            }
            if let Ok(Ok(mut addrs)) = tokio::time::timeout(Duration::from_secs(4), tokio::net::lookup_host((n.as_str(), 80))).await {
                if let Some(a) = addrs.next() {
                    named.push((a.ip(), n.clone()));
                }
            }
        }

        // collector: numbers services, saves responses, streams them to the page, queues screenshots
        let shots_q: Arc<Mutex<Vec<(u64, String, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let collector = {
            let data = data.clone();
            let eng = eng.clone();
            let dir = dir.clone();
            let shots_q = shots_q.clone();
            let want_shots = cfg.screenshots && browser_path().is_some();
            tokio::spawn(async move {
                let mut batch: Vec<Service> = Vec::new();
                let mut last = Instant::now();
                let next = AtomicUsize::new(1);
                loop {
                    let item = tokio::time::timeout(Duration::from_millis(300), rx.recv()).await;
                    let closed = matches!(item, Ok(None));
                    if let Ok(Some(mut f)) = item {
                        f.svc.id = next.fetch_add(1, Ordering::SeqCst) as u64;
                        if !f.response.is_empty() {
                            let _ = std::fs::write(dir.join("resp").join(format!("{}.bin", f.svc.id)), &f.response);
                        }
                        if want_shots && f.svc.status > 0 {
                            shots_q.lock().push((f.svc.id, f.svc.url.clone(), f.svc.host.clone(), f.svc.ip.clone()));
                        }
                        data.lock().services.push(f.svc.clone());
                        batch.push(f.svc);
                    }
                    if !batch.is_empty() && (closed || last.elapsed() > Duration::from_millis(300)) {
                        last = Instant::now();
                        let _ = eng.app.emit("estate:services", json!({ "run": data.lock().summary.id, "services": std::mem::take(&mut batch) }));
                    }
                    if closed {
                        break;
                    }
                }
            })
        };

        // progress ticker
        let ticker = {
            let data = data.clone();
            let eng = eng.clone();
            let done = done.clone();
            let open = open.clone();
            let cancel = cancel.clone();
            let job = job.clone();
            tokio::spawn(async move {
                let mut n = 0u32;
                loop {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    let s = {
                        let mut d = data.lock();
                        d.summary.done = done.load(Ordering::SeqCst);
                        d.summary.open = open.load(Ordering::SeqCst);
                        d.summary.services = d.services.len();
                        d.summary.products = product_counts(&d.services);
                        d.summary.clone()
                    };
                    job.progress(s.done as usize, s.probes as usize);
                    job.found(s.services);
                    let _ = eng.app.emit("estate:progress", &s);
                    n += 1;
                    if n % 10 == 0 {
                        eng.estate.save(&eng, &data);
                    }
                    if s.state != "running" || cancel.load(Ordering::SeqCst) {
                        break;
                    }
                }
            })
        };

        // the sweep: ports outer, addresses inner, so no host gets every port at once
        'sweep: for &port in &ports {
            let mut list: Vec<(IpAddr, String)> = Vec::new();
            for (a, b) in &set.ranges {
                let mut ip = *a;
                loop {
                    if !set.excluded(ip) {
                        list.push((IpAddr::V4(Ipv4Addr::from(ip)), String::new()));
                    }
                    if ip == *b {
                        break;
                    }
                    ip += 1;
                    if list.len() >= 4096 {
                        // spawn in slices so a /12 never builds a million-item list
                        for (ip, host) in list.drain(..) {
                            job.gate(|| cancel.load(Ordering::SeqCst)).await;
                            if cancel.load(Ordering::SeqCst) {
                                break 'sweep;
                            }
                            self.spawn_probe(eng, &sem, &tx, &cfg, &done, &open, ip, host, port).await;
                        }
                    }
                }
            }
            list.extend(set.v6.iter().map(|v| (IpAddr::V6(*v), String::new())));
            list.extend(named.iter().cloned());
            job.label(&format!("port {port}"));
            for (ip, host) in list {
                job.gate(|| cancel.load(Ordering::SeqCst)).await;
                if cancel.load(Ordering::SeqCst) {
                    break 'sweep;
                }
                self.spawn_probe(eng, &sem, &tx, &cfg, &done, &open, ip, host, port).await;
            }
        }
        // every probe holds a permit: all of them back = the sweep is over
        let _all = sem.acquire_many(cfg.concurrency).await;
        drop(_all);

        // certificate names: resolve them, and probe them as virtual hosts on the same address
        let hostnames = self.cert_hosts(data, &set).await;
        if cfg.cert_hosts && !cancel.load(Ordering::SeqCst) {
            let probes: Vec<(IpAddr, String, u16)> = {
                let d = data.lock();
                let mut seen = HashSet::new();
                let mut out = Vec::new();
                for s in d.services.iter().filter(|s| s.host.is_empty()) {
                    let Some(c) = &s.cert else { continue };
                    for n in c.sans.iter().chain(std::iter::once(&c.cn)) {
                        if n.is_empty() || n.contains('*') || n.parse::<IpAddr>().is_ok() || !n.contains('.') {
                            continue;
                        }
                        if let Ok(ip) = s.ip.parse::<IpAddr>() {
                            if seen.insert((ip, n.clone(), s.port)) && out.len() < MAX_CERT_HOSTS {
                                out.push((ip, n.clone(), s.port));
                            }
                        }
                    }
                }
                out
            };
            let mut hs = Vec::new();
            job.label("names from certificates");
            for (ip, name, port) in probes {
                job.gate(|| cancel.load(Ordering::SeqCst)).await;
                if cancel.load(Ordering::SeqCst) {
                    break;
                }
                let (tx, cfg, sem) = (tx.clone(), cfg.clone(), sem.clone());
                let base = data.lock().services.iter().find(|s| s.ip == ip.to_string() && s.port == port && s.host.is_empty()).map(|s| (s.title.clone(), s.status, s.length));
                hs.push(tokio::spawn(async move {
                    let _permit = sem.acquire_owned().await;
                    if let Some(f) = probe(&Probe { ip, host: name, port }, &cfg, None).await {
                        // only a different site is news: the same page by another name isn't
                        if base.map_or(true, |(t, st, len)| t != f.svc.title || st != f.svc.status || (len as i64 - f.svc.length as i64).abs() > 256) {
                            let _ = tx.send(f);
                        }
                    }
                }));
            }
            for h in hs {
                let _ = h.await;
            }
        }
        drop(tx);
        let _ = collector.await;
        {
            let mut d = data.lock();
            d.hostnames = hostnames;
            d.summary.cert_hosts = d.hostnames.len();
            d.summary.done = done.load(Ordering::SeqCst).max(d.summary.done);
            d.summary.open = open.load(Ordering::SeqCst);
            d.summary.services = d.services.len();
            d.summary.products = product_counts(&d.services);
        }

        // screenshots: a few at a time, after the sweep
        let queue: Vec<(u64, String, String, String)> = std::mem::take(&mut *shots_q.lock());
        if !queue.is_empty() && !cancel.load(Ordering::SeqCst) {
            {
                let mut d = data.lock();
                d.summary.state = "screenshots".into();
                d.summary.shots_total = queue.len();
            }
            let _ = eng.app.emit("estate:progress", &data.lock().summary);
            job.label("screenshots");
            let profile = dir.join("browser-profile");
            let sem = Arc::new(Semaphore::new(3));
            let mut hs = Vec::new();
            for (sid, url, vhost, ip) in queue {
                if cancel.load(Ordering::SeqCst) {
                    break;
                }
                let sem = sem.clone();
                let out = dir.join("shots").join(format!("{sid}.png"));
                // one profile per screenshot: two headless browsers can't share one
                let profile = profile.join(format!("p{sid}"));
                let data = data.clone();
                let eng = eng.clone();
                let cancel = cancel.clone();
                let job = job.clone();
                hs.push(tokio::spawn(async move {
                    let _permit = sem.acquire_owned().await;
                    job.gate(|| cancel.load(Ordering::SeqCst)).await;
                    if cancel.load(Ordering::SeqCst) {
                        return;
                    }
                    let map = (!vhost.is_empty()).then(|| (vhost.as_str(), ip.as_str()));
                    let mut ok = screenshot(&url, &out, &profile, map).await;
                    if !ok && !cancel.load(Ordering::SeqCst) {
                        ok = screenshot(&url, &out, &profile, map).await; // a slow first start: once more
                    }
                    let _ = std::fs::remove_dir_all(&profile);
                    let file = format!("{sid}.png");
                    let summary = {
                        let mut d = data.lock();
                        if ok {
                            if let Some(s) = d.services.iter_mut().find(|s| s.id == sid) {
                                s.screenshot = Some(file.clone());
                            }
                        }
                        d.summary.shots_done += 1;
                        d.summary.clone()
                    };
                    if ok {
                        let _ = eng.app.emit("estate:shot", json!({ "run": summary.id, "id": sid, "file": file }));
                    }
                    let _ = eng.app.emit("estate:progress", &summary);
                }));
            }
            for h in hs {
                let _ = h.await;
            }
            let _ = std::fs::remove_dir_all(&profile);
        }
        ticker.abort();
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn spawn_probe(&self, eng: &Arc<Engine>, sem: &Arc<Semaphore>, tx: &mpsc::UnboundedSender<Found>, cfg: &Arc<EstateConfig>, done: &Arc<AtomicU64>, open: &Arc<AtomicU64>, ip: IpAddr, host: String, port: u16) {
        let permit = sem.clone().acquire_owned().await;
        let skip = scope_excluded(eng, &ip.to_string()) || (!host.is_empty() && scope_excluded(eng, &host));
        let (tx, cfg, done, open) = (tx.clone(), cfg.clone(), done.clone(), open.clone());
        tokio::spawn(async move {
            let _permit = permit;
            if !skip {
                if let Some(sock) = connect(SocketAddr::new(ip, port), cfg.connect_ms).await {
                    open.fetch_add(1, Ordering::SeqCst);
                    if let Some(f) = probe(&Probe { ip, host, port }, &cfg, Some(sock)).await {
                        let _ = tx.send(f);
                    }
                }
            }
            done.fetch_add(1, Ordering::SeqCst);
        });
    }

    /// Names from the certificates that aren't scanned addresses: what they resolve to.
    async fn cert_hosts(&self, data: &Arc<Mutex<RunData>>, set: &TargetSet) -> Vec<CertHost> {
        let mut by_name: BTreeMap<String, CertHost> = BTreeMap::new();
        {
            let d = data.lock();
            for s in &d.services {
                let Some(c) = &s.cert else { continue };
                for n in c.sans.iter().chain(std::iter::once(&c.cn)) {
                    let n = n.trim().to_ascii_lowercase();
                    if n.is_empty() || n.parse::<IpAddr>().is_ok() || !n.contains('.') || set.names.contains(&n) {
                        continue;
                    }
                    let e = by_name.entry(n.clone()).or_insert_with(|| CertHost { name: n.clone(), wildcard: n.starts_with("*."), ..Default::default() });
                    let at = format!("{}:{}", s.ip, s.port);
                    if !e.seen_on.contains(&at) && e.seen_on.len() < 20 {
                        e.seen_on.push(at);
                    }
                }
            }
        }
        let mut out: Vec<CertHost> = by_name.into_values().take(MAX_CERT_HOSTS).collect();
        let sem = Arc::new(Semaphore::new(32));
        let mut hs = Vec::new();
        for (i, h) in out.iter().enumerate() {
            if h.wildcard {
                continue;
            }
            let name = h.name.clone();
            let sem = sem.clone();
            hs.push(tokio::spawn(async move {
                let _p = sem.acquire_owned().await;
                let ips: Vec<IpAddr> = match tokio::time::timeout(Duration::from_secs(3), tokio::net::lookup_host((name.as_str(), 80))).await {
                    Ok(Ok(a)) => a.map(|x| x.ip()).collect(),
                    _ => Vec::new(),
                };
                (i, ips)
            }));
        }
        for h in hs {
            if let Ok((i, ips)) = h.await {
                let mut uniq: Vec<IpAddr> = Vec::new();
                for ip in ips {
                    if !uniq.contains(&ip) {
                        uniq.push(ip);
                    }
                }
                out[i].in_targets = uniq.iter().any(|ip| set.contains(ip));
                out[i].resolves = uniq.iter().map(|ip| ip.to_string()).collect();
            }
        }
        out
    }
}

fn product_counts(services: &[Service]) -> Vec<ProductCount> {
    let mut m: BTreeMap<(String, String), usize> = BTreeMap::new();
    for s in services {
        *m.entry((s.product.clone(), s.category.clone())).or_default() += 1;
    }
    let mut v: Vec<ProductCount> = m.into_iter().map(|((product, category), count)| ProductCount { product, category, count }).collect();
    v.sort_by(|a, b| b.count.cmp(&a.count).then(a.product.cmp(&b.product)));
    v
}

fn rand_u16() -> u16 {
    let mut b = [0u8; 2];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut b);
    u16::from_le_bytes(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_and_ports() {
        let s = parse_targets("10.20.0.0/24\n10.20.1.5-10.20.1.9, 10.20.2.1-3\n!10.20.0.10\nintranet.corp.local\n# a comment").unwrap();
        assert_eq!(s.ranges, vec![(u32::from(Ipv4Addr::new(10, 20, 0, 1)), u32::from(Ipv4Addr::new(10, 20, 0, 254))), (u32::from(Ipv4Addr::new(10, 20, 1, 5)), u32::from(Ipv4Addr::new(10, 20, 1, 9))), (u32::from(Ipv4Addr::new(10, 20, 2, 1)), u32::from(Ipv4Addr::new(10, 20, 2, 3)))]);
        assert_eq!(s.addresses(), 254 + 5 + 3 + 1);
        assert!(s.excluded(u32::from(Ipv4Addr::new(10, 20, 0, 10))));
        assert_eq!(s.names, vec!["intranet.corp.local".to_string()]);
        assert!(s.contains(&"10.20.1.7".parse().unwrap()) && !s.contains(&"10.20.0.10".parse().unwrap()));
        assert_eq!(parse_targets("10.0.0.0/31").unwrap().ranges, vec![(u32::from(Ipv4Addr::new(10, 0, 0, 0)), u32::from(Ipv4Addr::new(10, 0, 0, 1)))]);
        assert!(parse_targets("10.0.0.9-10.0.0.1").is_err());
        assert!(parse_targets("fe80::/64").is_err());
        assert_eq!(parse_ports("80, 443,8000-8002", "").unwrap(), vec![80, 443, 8000, 8001, 8002]);
        let common = parse_ports("common", "").unwrap();
        for p in [80, 443, 8000, 8008, 8080, 8081, 8088, 8443, 8444, 8888, 9000, 9090, 9443, 10000, 3000, 5000, 7001, 4848, 15672, 9200, 5601] {
            assert!(common.contains(&p), "common lacks {p}");
        }
        let all = parse_ports("all", "").unwrap();
        assert!(common.iter().all(|p| all.contains(p)), "all ⊇ common");
        assert!(all.len() > 300 && common.len() > 100, "{} / {}", all.len(), common.len());
        for p in [631, 2381, 7547, 16992, 47001, 50070, 32400] {
            assert!(all.contains(&p), "all lacks {p}");
        }
        assert_eq!(parse_ports("quick", "8765, 9999-10001").unwrap(), vec![80, 443, 8000, 8008, 8080, 8443, 8765, 8888, 9443, 9999, 10000, 10001]);
        assert_eq!(parse_ports("every", "").unwrap().len(), 65535);
        assert!(parse_ports("quick", "0").is_err() && parse_ports("x", "").is_err());
        assert!(tls_first(443) && tls_first(8443) && tls_first(5443) && !tls_first(8080));
    }

    #[test]
    fn fingerprints_and_titles() {
        assert_eq!(title_of("<html><head><TITLE>\n Dashboard [Jenkins] </title>"), "Dashboard [Jenkins]");
        assert_eq!(title_of("<title>A &amp; B</title>"), "A & B");
        let f = |title: &str, header: &str, body: &str, server: &str| {
            let fields = Fields { title, header: header.to_string(), server: server.to_string(), body, cookie: String::new(), cert: String::new(), url: "/", auth: String::new() };
            identify(&fields).map(|(p, c, v)| format!("{p}|{c}|{v}"))
        };
        assert_eq!(f("Dashboard [Jenkins]", "x-jenkins: 2.440.1", "", "Jetty").as_deref(), Some("Jenkins|CI/CD|2.440.1"));
        assert_eq!(f("iDRAC9 - Login", "", "", "").as_deref(), Some("iDRAC|Management (BMC)|9"));
        assert_eq!(f("", "", "{ \"tagline\" : \"You Know, for Search\", \"version\": {\"number\" : \"8.11.1\"} }", "").as_deref(), Some("Elasticsearch|Monitoring|8.11.1"));
        assert_eq!(f("HP LaserJet MFP M430", "", "", "").as_deref().map(|s| s.split('|').next().unwrap()), Some("HP printer"));
        assert_eq!(f("Welcome to nginx!", "", "", "nginx").as_deref().map(|s| s.split('|').next().unwrap()), Some("nginx default page"));
        assert!(f("Acme intranet", "", "<p>hello</p>", "Apache").is_none());
        // every fingerprint regex compiles
        assert_eq!(fingerprints().iter().map(|f| f.rules.len()).sum::<usize>(), FINGERPRINTS.iter().map(|f| f.2.len()).sum::<usize>());
    }

    #[test]
    fn reads_certificates() {
        // a self-signed cert with CN + SANs, made by rcgen
        let mut p = rcgen::CertificateParams::new(vec!["jenkins.corp.local".to_string(), "ci.corp.local".to_string()]).unwrap();
        p.distinguished_name.push(rcgen::DnType::CommonName, "jenkins.corp.local");
        p.distinguished_name.push(rcgen::DnType::OrganizationName, "Corp");
        p.subject_alt_names.push(rcgen::SanType::IpAddress("10.20.1.5".parse().unwrap()));
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = p.self_signed(&key).unwrap();
        let c = cert_info(cert.der().as_ref()).expect("parsed");
        assert_eq!(c.cn, "jenkins.corp.local");
        assert_eq!(c.org, "Corp");
        assert!(c.sans.contains(&"jenkins.corp.local".to_string()) && c.sans.contains(&"ci.corp.local".to_string()) && c.sans.contains(&"10.20.1.5".to_string()), "{:?}", c.sans);
        assert!(c.self_signed);
        assert!(!c.not_after.is_empty() && !c.expired, "{}", c.not_after);
        assert!(cert_info(b"not a cert").is_none());
    }
}
