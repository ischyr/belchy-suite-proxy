//! Ask the project: plain-language questions about this project's own data — "did we test IDOR on
//! invoices?", "which endpoints accept file uploads?", "what changed since yesterday's session?" —
//! answered by the AI from a compact digest Belchy builds of what it recorded:
//!
//!   endpoints (templated, with request ids, statuses, parameter NAMES, upload forms, which tools
//!   sent requests to them and when, coverage status and notes, findings, comments), issues,
//!   Autopilot and AI scan runs, Repeater tabs, Organizer notes, and the work sessions over time.
//!
//! No bodies, header values or parameter values go in; tokens are scrubbed and vault secrets
//! masked, and the call goes through the AI privacy gate like every other. The answer cites its
//! sources as [E3] [#88] [I12] [A2] [S1] [R1] [O4]; every citation is checked against the project and
//! returned as a link (or flagged when it doesn't exist).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, OnceLock};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::watch;

use crate::engine::Engine;

const DIGEST_BUDGET: usize = 48_000;
const SESSION_GAP_MS: u64 = 2 * 60 * 60 * 1000;
const MAX_SESSIONS: usize = 10;
const MAX_IDS_SHOWN: usize = 6;

// ------------------------------------------------------------------------------------ input / output

#[derive(Deserialize, Default, Clone, Debug)]
#[serde(default)]
pub struct RepeaterTab {
    pub name: String,
    pub method: String,
    pub url: String,
    pub status: Option<u16>,
}

#[derive(Deserialize, Default, Clone, Debug)]
#[serde(default)]
pub struct Turn {
    pub q: String,
    pub a: String,
}

#[derive(Deserialize, Default, Clone, Debug)]
#[serde(default)]
pub struct AskContext {
    pub repeater: Vec<RepeaterTab>,
    /// earlier questions and answers in this thread (follow-ups)
    pub previous: Vec<Turn>,
    /// the user's UTC offset in minutes (local times in the digest)
    pub tz_offset_min: i32,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Ref {
    /// as cited: "E3", "#88", "I12", "A2", "S1", "R1", "O4"
    pub tag: String,
    /// endpoint | request | issue | autopilot | aiscan | repeater | organizer
    pub kind: String,
    pub label: String,
    /// the citation exists in the project
    pub ok: bool,
    /// history ids behind an endpoint (or the request itself)
    pub ids: Vec<u64>,
    /// issue / run / scan / organizer id, repeater tab index
    pub id: Option<u64>,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct Stats {
    pub endpoints: usize,
    pub endpoints_sent: usize,
    pub issues: usize,
    pub runs: usize,
    pub sessions: usize,
    pub chars: usize,
}

#[derive(Serialize, Clone, Debug)]
pub struct Answer {
    pub answer: String,
    pub refs: Vec<Ref>,
    pub model: String,
    pub cached: bool,
    pub stats: Stats,
}

// ------------------------------------------------------------------------------------ sources (plain data)

#[derive(Default, Clone, Debug)]
pub struct EndpointSrc {
    pub method: String,
    pub origin: String,
    pub path: String,
    pub source: String,
    pub tags: Vec<String>,
    pub ids: Vec<u64>,
    pub first: u64,
    pub last: u64,
    pub statuses: BTreeMap<u16, usize>,
    pub params: Vec<(String, String)>,
    /// request content types seen (json, form, multipart, xml…)
    pub kinds: BTreeSet<String>,
    /// multipart file fields ("avatar")
    pub file_fields: BTreeSet<String>,
    pub mime: String,
    /// (tool, requests, first, last)
    pub tools: Vec<(String, u64, u64, u64)>,
    pub status: String,
    pub note: String,
    pub findings: Vec<(u64, String, String)>,
    pub comments: Vec<(u64, String)>,
    pub ai_note: String,
    pub in_scope: bool,
}

#[derive(Default, Clone, Debug)]
pub struct IssueSrc {
    pub id: u64,
    pub name: String,
    pub severity: String,
    pub confidence: String,
    pub source: String,
    pub url: String,
    pub param: String,
    pub time: u64,
    pub entry: Option<u64>,
    pub detail: String,
}

#[derive(Default, Clone, Debug)]
pub struct RunSrc {
    pub id: u64,
    pub goal: String,
    pub method: String,
    pub url: String,
    pub param: String,
    pub location: String,
    pub state: String,
    pub verdict: String,
    pub started: u64,
}

#[derive(Default, Clone, Debug)]
pub struct ScanSrc {
    pub id: u64,
    pub method: String,
    pub url: String,
    pub state: String,
    pub tests: usize,
    pub done: usize,
    pub found: usize,
    pub owasp: Vec<String>,
    pub summary: String,
    pub skip: String,
    pub created: u64,
}

#[derive(Default, Clone, Debug)]
pub struct NoteSrc {
    pub id: u64,
    pub method: String,
    pub url: String,
    pub note: String,
    pub time: u64,
}

#[derive(Default, Clone, Debug)]
pub struct Src {
    pub now: u64,
    pub tz_min: i32,
    pub scope: Vec<String>,
    pub requests: usize,
    pub endpoints: Vec<EndpointSrc>,
    pub issues: Vec<IssueSrc>,
    pub runs: Vec<RunSrc>,
    pub scans: Vec<ScanSrc>,
    pub notes: Vec<NoteSrc>,
    pub repeater: Vec<RepeaterTab>,
    /// history entry times (sessions)
    pub times: Vec<u64>,
    /// every history id that exists (citation check)
    pub known_ids: HashSet<u64>,
}

// ------------------------------------------------------------------------------------ helpers

const WD: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const MON: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// "Mon 14 Dec 10:02" in the user's local time.
pub fn fmt_time(ms: u64, tz_min: i32) -> String {
    if ms == 0 {
        return "-".into();
    }
    let secs = (ms / 1000) as i64 + tz_min as i64 * 60;
    let Ok(t) = time::OffsetDateTime::from_unix_timestamp(secs) else { return "-".into() };
    format!("{} {} {} {:02}:{:02}", WD[t.weekday().number_days_from_monday() as usize], t.day(), MON[t.month() as usize - 1], t.hour(), t.minute())
}

fn clock(ms: u64, tz_min: i32) -> String {
    fmt_time(ms, tz_min).rsplit(' ').next().unwrap_or("").to_string()
}

fn same_day(a: u64, b: u64, tz_min: i32) -> bool {
    let d = |ms: u64| ((ms / 1000) as i64 + tz_min as i64 * 60).div_euclid(86_400);
    d(a) == d(b)
}

fn token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*|\b[A-Za-z0-9_\-+/=]{24,}\b").unwrap())
}

/// Hides token-like values (JWTs, long random strings) in free text.
pub fn scrub(s: &str) -> String {
    token_re()
        .replace_all(s, |c: &regex::Captures| {
            let m = &c[0];
            if m.starts_with("eyJ") {
                "[jwt]".to_string()
            } else if m.chars().any(|c| c.is_ascii_digit()) && m.chars().any(|c| c.is_ascii_alphabetic()) {
                "[token]".to_string()
            } else {
                m.to_string()
            }
        })
        .into_owned()
}

/// "https://x/a?id=7&q=shoe" → "https://x/a?id&q" (parameter names only).
pub fn names_only(url: &str) -> String {
    match url.split_once('?') {
        Some((p, q)) => format!("{p}?{}", q.split('&').map(|kv| kv.split('=').next().unwrap_or("")).filter(|n| !n.is_empty()).collect::<Vec<_>>().join("&")),
        None => url.to_string(),
    }
}

fn clip(s: &str, n: usize) -> String {
    let s = s.replace(['\n', '\r'], " ");
    if s.chars().count() <= n {
        s
    } else {
        format!("{}…", s.chars().take(n).collect::<String>())
    }
}

const STOP: &[&str] = &["the", "and", "did", "does", "have", "has", "had", "was", "were", "are", "for", "with", "that", "this", "what", "which", "where", "when", "who", "how", "any", "all", "our", "you", "your", "from", "into", "since", "about", "there", "been", "any", "can", "test", "tested", "testing", "endpoint", "endpoints", "request", "requests", "show", "list", "find", "tell"];

const SYNONYMS: &[(&[&str], &[&str])] = &[
    (&["upload", "uploads", "file", "files", "attachment", "attachments", "image", "images", "avatar"], &["multipart", "upload", "file", "attach", "avatar", "image", "import", "document"]),
    (&["idor", "access", "authorization", "authz", "permission", "permissions", "privilege", "bola", "owner", "ownership"], &["auth matrix", "idor", "access", "authz", "a01", "owner", "account"]),
    (&["sqli", "sql", "injection", "inject"], &["sql", "inject", "sqli", "a03"]),
    (&["xss", "script", "scripting"], &["xss", "script", "a03", "reflect"]),
    (&["login", "logins", "auth", "authentication", "session", "sessions", "password", "signin"], &["login", "signin", "auth", "session", "token", "oauth", "password", "logout"]),
    (&["admin", "administrator", "internal"], &["admin", "manage", "internal", "staff"]),
    (&["upload", "ssrf", "url", "fetch", "webhook"], &["url", "fetch", "webhook", "callback", "ssrf", "proxy"]),
];

const TIME_WORDS: &[&str] = &["yesterday", "today", "changed", "change", "changes", "new", "since", "recent", "recently", "last", "session", "latest", "week"];

/// Lowercase search words for the question, with synonyms; and whether it asks about time.
pub fn query_words(q: &str) -> (Vec<String>, bool) {
    let mut words: Vec<String> = Vec::new();
    let mut timely = false;
    for w in q.to_lowercase().split(|c: char| !c.is_alphanumeric() && c != '/' && c != '_').filter(|w| w.len() >= 3) {
        if TIME_WORDS.contains(&w) {
            timely = true;
        }
        if STOP.contains(&w) || TIME_WORDS.contains(&w) {
            continue;
        }
        let stem = w.trim_end_matches('s').to_string();
        for (keys, syn) in SYNONYMS {
            if keys.contains(&w) || keys.contains(&stem.as_str()) {
                words.extend(syn.iter().map(|s| s.to_string()));
            }
        }
        if stem.len() >= 3 {
            words.push(stem);
        }
    }
    words.sort();
    words.dedup();
    (words, timely)
}

// ------------------------------------------------------------------------------------ the digest

struct Session {
    start: u64,
    end: u64,
}

fn sessions(src: &Src) -> Vec<Session> {
    let mut t: Vec<u64> = src.times.clone();
    for e in &src.endpoints {
        for (_, _, f, l) in &e.tools {
            t.push(*f);
            t.push(*l);
        }
    }
    t.extend(src.issues.iter().map(|i| i.time));
    t.extend(src.runs.iter().map(|r| r.started));
    t.extend(src.scans.iter().map(|s| s.created));
    t.retain(|x| *x > 0);
    t.sort_unstable();
    let mut out: Vec<Session> = Vec::new();
    for x in t {
        match out.last_mut() {
            Some(s) if x.saturating_sub(s.end) <= SESSION_GAP_MS => s.end = x,
            _ => out.push(Session { start: x, end: x }),
        }
    }
    out
}

fn endpoint_line(tag: &str, e: &EndpointSrc, tz: i32) -> String {
    let mut parts = vec![format!("{tag} {} {}{}", e.method, e.origin, e.path)];
    if e.source == "js-recon" {
        parts.push(format!("never requested — found in JS{}", if e.tags.is_empty() { String::new() } else { format!(" ({})", e.tags.join(",")) }));
    } else {
        let mut ids: Vec<String> = e.ids.iter().take(MAX_IDS_SHOWN / 2).map(|i| format!("#{i}")).collect();
        if e.ids.len() > MAX_IDS_SHOWN {
            ids.push("…".into());
            ids.extend(e.ids[e.ids.len() - MAX_IDS_SHOWN / 2..].iter().map(|i| format!("#{i}")));
        } else {
            ids = e.ids.iter().map(|i| format!("#{i}")).collect();
        }
        parts.push(format!("seen {}: {}", e.ids.len(), ids.join(" ")));
        parts.push(format!("first {}, last {}", fmt_time(e.first, tz), fmt_time(e.last, tz)));
        if !e.statuses.is_empty() {
            parts.push(e.statuses.iter().map(|(s, n)| format!("{s}×{n}")).collect::<Vec<_>>().join(" "));
        }
    }
    if !e.params.is_empty() {
        parts.push(format!("params: {}", e.params.iter().take(15).map(|(n, l)| format!("{n}({l})")).collect::<Vec<_>>().join(", ")));
    }
    if !e.kinds.is_empty() {
        parts.push(format!("sends {}", e.kinds.iter().cloned().collect::<Vec<_>>().join("/")));
    }
    if !e.file_fields.is_empty() {
        parts.push(format!("FILE UPLOAD (fields: {})", e.file_fields.iter().cloned().collect::<Vec<_>>().join(", ")));
    }
    if !e.mime.is_empty() {
        parts.push(format!("returns {}", e.mime));
    }
    if e.tools.is_empty() {
        parts.push("tools: none".into());
    } else {
        parts.push(format!("tools: {}", e.tools.iter().map(|(t, n, f, l)| format!("{t} {n} req ({}{})", fmt_time(*f, tz), if l > f && !same_day(*f, *l, tz) { format!(" – {}", fmt_time(*l, tz)) } else if clock(*l, tz) != clock(*f, tz) { format!("–{}", clock(*l, tz)) } else { String::new() })).collect::<Vec<_>>().join(", ")));
    }
    parts.push(format!("coverage: {}", e.status));
    if !e.findings.is_empty() {
        parts.push(format!("findings: {}", e.findings.iter().map(|(id, n, s)| format!("I{id} {n} ({s})")).collect::<Vec<_>>().join(", ")));
    }
    if !e.note.is_empty() {
        parts.push(format!("note: “{}”", clip(&scrub(&e.note), 160)));
    }
    for (id, c) in e.comments.iter().take(3) {
        parts.push(format!("comment #{id}: “{}”", clip(&scrub(c), 100)));
    }
    if !e.ai_note.is_empty() {
        parts.push(format!("AI note: {}", clip(&scrub(&e.ai_note), 140)));
    }
    if !e.in_scope {
        parts.push("out of scope".into());
    }
    clip(&parts.join(" | "), 700)
}

fn relevance(line: &str, words: &[String]) -> usize {
    let l = line.to_lowercase();
    words.iter().filter(|w| l.contains(w.as_str())).count()
}

/// The text the model reads, and every citation it can use (tag → link).
pub fn digest(src: &Src, question: &str, budget: usize) -> (String, HashMap<String, Ref>, Stats) {
    let tz = src.tz_min;
    let mut refs: HashMap<String, Ref> = HashMap::new();
    let mut stats = Stats { endpoints: src.endpoints.len(), issues: src.issues.len(), runs: src.runs.len() + src.scans.len(), ..Default::default() };
    let (words, timely) = query_words(question);

    // endpoint tags: oldest first (stable across questions)
    let mut eps: Vec<(usize, &EndpointSrc)> = src.endpoints.iter().enumerate().collect();
    eps.sort_by_key(|(i, e)| (if e.first == 0 { u64::MAX } else { e.first }, *i));
    let lines: Vec<(String, String, &EndpointSrc)> = eps
        .iter()
        .enumerate()
        .map(|(n, (_, e))| {
            let tag = format!("E{}", n + 1);
            refs.insert(tag.clone(), Ref { tag: tag.clone(), kind: "endpoint".into(), label: format!("{} {}{}", e.method, e.origin, e.path), ok: true, ids: e.ids.clone(), id: None });
            (tag.clone(), endpoint_line(&tag, e, tz), *e)
        })
        .collect();
    for id in &src.known_ids {
        refs.insert(format!("#{id}"), Ref { tag: format!("#{id}"), kind: "request".into(), label: format!("request #{id}"), ok: true, ids: vec![*id], id: Some(*id) });
    }

    let mut head = String::new();
    head.push_str(&format!("Project data recorded by Belchy. Now: {} (user's local time).\n", fmt_time(src.now, tz)));
    head.push_str(&format!("Scope: {}\n", if src.scope.is_empty() { "(not set — everything)".to_string() } else { src.scope.join(", ") }));
    let js = src.endpoints.iter().filter(|e| e.source == "js-recon").count();
    head.push_str(&format!(
"Totals: {} requests in history, {} endpoints ({} only seen in JS code), {} issue(s), {} Autopilot run(s), {} AI scan item(s), {} Repeater tab(s), {} Organizer note(s).\n",
        src.requests,
        src.endpoints.len(),
        js,
        src.issues.len(),
        src.runs.len(),
        src.scans.len(),
        src.repeater.len(),
        src.notes.len()
    ));
    head.push_str("Belchy records: proxied traffic; for each endpoint which testing tools sent requests to it (Repeater, Intruder / Fuzzer, Active scan, Auth matrix, Bypasser, Race, …) with counts and times; issues from passive/active checks; Autopilot and AI scan runs with goals and verdicts; coverage status and notes; request comments; Organizer notes; open Repeater tabs. It does NOT record which payloads were typed in Repeater, the content of Intruder results, or anything done outside Belchy.\n");

    let ss = sessions(src);
    stats.sessions = ss.len();
    head.push_str("\nWork sessions (activity separated by breaks of 2h+), oldest first:\n");
    if ss.is_empty() {
        head.push_str("(no activity yet)\n");
    }
    let skip = ss.len().saturating_sub(MAX_SESSIONS);
    for (n, s) in ss.iter().enumerate().skip(skip) {
        let in_s = |t: u64| t >= s.start && t <= s.end;
        let reqs = src.times.iter().filter(|t| in_s(**t)).count();
        let new_eps: Vec<&str> = lines.iter().filter(|(_, _, e)| in_s(e.first)).map(|(t, _, _)| t.as_str()).collect();
        let iss: Vec<String> = src.issues.iter().filter(|i| in_s(i.time)).map(|i| format!("I{}", i.id)).collect();
        let mut tools: BTreeSet<&str> = BTreeSet::new();
        for e in &src.endpoints {
            for (t, _, f, l) in &e.tools {
                if in_s(*f) || in_s(*l) || (*f < s.start && *l > s.end) {
                    tools.insert(t);
                }
            }
        }
        let current = src.now.saturating_sub(s.end) <= SESSION_GAP_MS && n == ss.len() - 1;
        head.push_str(&format!(
            "- session {}: {} – {}{}: {} requests captured; {} new endpoint{}{}; {} new issue{}{}; tools used: {}\n",
            n + 1,
            fmt_time(s.start, tz),
            if same_day(s.start, s.end, tz) { clock(s.end, tz) } else { fmt_time(s.end, tz) },
            if current { " (current)" } else { "" },
            reqs,
            new_eps.len(),
            if new_eps.len() == 1 { "" } else { "s" },
            if new_eps.is_empty() { String::new() } else { format!(" ({})", clip(&new_eps.join(" "), 240)) },
            iss.len(),
            if iss.len() == 1 { "" } else { "s" },
            if iss.is_empty() { String::new() } else { format!(" ({})", clip(&iss.join(" "), 160)) },
            if tools.is_empty() { "none".into() } else { tools.into_iter().collect::<Vec<_>>().join(", ") }
        ));
    }

    // ---- the other sections (small; always included unless huge)
    let mut tail = String::new();
    tail.push_str("\nIssues [I]:\n");
    if src.issues.is_empty() {
        tail.push_str("(none)\n");
    }
    let mut issues: Vec<&IssueSrc> = src.issues.iter().collect();
    issues.sort_by_key(|i| (std::cmp::Reverse(relevance(&format!("{} {} {}", i.name, i.url, i.detail), &words)), i.id));
    for (n, i) in issues.iter().enumerate() {
        refs.insert(format!("I{}", i.id), Ref { tag: format!("I{}", i.id), kind: "issue".into(), label: i.name.clone(), ok: true, ids: i.entry.into_iter().collect(), id: Some(i.id) });
        if n >= 150 {
            continue;
        }
        tail.push_str(&clip(
            &format!(
                "I{} [{}/{}] {} — {}{} · {} · {}{}{}",
                i.id,
                i.severity,
                i.confidence,
                i.name,
                names_only(&i.url),
                if i.param.is_empty() { String::new() } else { format!(" param {}", i.param) },
                i.source,
                fmt_time(i.time, tz),
                i.entry.map(|e| format!(" · request #{e}")).unwrap_or_default(),
                if i.detail.is_empty() { String::new() } else { format!(" · {}", scrub(&i.detail)) }
            ),
            400,
        ));
        tail.push('\n');
    }
    if src.issues.len() > 150 {
        tail.push_str(&format!("(+{} more issues not listed)\n", src.issues.len() - 150));
    }
    tail.push_str("\nAutopilot runs [A] (one parameter, one goal):\n");
    if src.runs.is_empty() {
        tail.push_str("(none)\n");
    }
    for r in src.runs.iter().take(80) {
        refs.insert(format!("A{}", r.id), Ref { tag: format!("A{}", r.id), kind: "autopilot".into(), label: format!("Autopilot {} on {}", r.goal, r.param), ok: true, ids: vec![], id: Some(r.id) });
        tail.push_str(&clip(&format!("A{} goal {} · {} {} param {} ({}) · {} · {} · {}", r.id, r.goal, r.method, names_only(&r.url), r.param, r.location, r.state, if r.verdict.is_empty() { "no verdict".into() } else { scrub(&r.verdict) }, fmt_time(r.started, tz)), 360));
        tail.push('\n');
    }
    tail.push_str("\nAI scan items [S]:\n");
    if src.scans.is_empty() {
        tail.push_str("(none)\n");
    }
    for s in src.scans.iter().take(80) {
        refs.insert(format!("S{}", s.id), Ref { tag: format!("S{}", s.id), kind: "aiscan".into(), label: format!("AI scan {} {}", s.method, names_only(&s.url)), ok: true, ids: vec![], id: Some(s.id) });
        tail.push_str(&clip(
            &format!("S{} {} {} · {} · tests {}/{} · found {} · OWASP {} · {}{} · {}", s.id, s.method, names_only(&s.url), s.state, s.done, s.tests, s.found, if s.owasp.is_empty() { "-".into() } else { s.owasp.join(",") }, scrub(&s.summary), if s.skip.is_empty() { String::new() } else { format!(" (skipped: {})", s.skip) }, fmt_time(s.created, tz)),
            360,
        ));
        tail.push('\n');
    }
    tail.push_str("\nRepeater tabs [R] (open now):\n");
    if src.repeater.is_empty() {
        tail.push_str("(none)\n");
    }
    for (n, t) in src.repeater.iter().enumerate().take(60) {
        let tag = format!("R{}", n + 1);
        refs.insert(tag.clone(), Ref { tag: tag.clone(), kind: "repeater".into(), label: format!("Repeater “{}”", t.name), ok: true, ids: vec![], id: Some(n as u64) });
        tail.push_str(&clip(&format!("{tag} “{}” {} {}{}", scrub(&t.name), t.method, names_only(&t.url), t.status.map(|s| format!(" · last response {s}")).unwrap_or_else(|| " · not sent yet".into())), 240));
        tail.push('\n');
    }
    tail.push_str("\nOrganizer notes [O]:\n");
    if src.notes.is_empty() {
        tail.push_str("(none)\n");
    }
    for o in src.notes.iter().take(80) {
        refs.insert(format!("O{}", o.id), Ref { tag: format!("O{}", o.id), kind: "organizer".into(), label: format!("Organizer {} {}", o.method, names_only(&o.url)), ok: true, ids: vec![], id: Some(o.id) });
        tail.push_str(&clip(&format!("O{} {} {} · “{}” · {}", o.id, o.method, names_only(&o.url), scrub(&o.note), fmt_time(o.time, tz)), 300));
        tail.push('\n');
    }

    // ---- endpoints: everything when it fits, else the most relevant (and recent for time questions)
    let room = budget.saturating_sub(head.len() + tail.len() + 200);
    let total: usize = lines.iter().map(|(_, l, _)| l.len() + 1).sum();
    let mut chosen: Vec<usize> = (0..lines.len()).collect();
    if total > room {
        let mut scored: Vec<(usize, i64)> = lines
            .iter()
            .enumerate()
            .map(|(i, (_, l, e))| {
                let mut s = relevance(l, &words) as i64 * 100;
                if !e.findings.is_empty() || !e.note.is_empty() || !e.comments.is_empty() {
                    s += 15;
                }
                if !e.tools.is_empty() {
                    s += 10;
                }
                if e.in_scope {
                    s += 5;
                }
                if timely {
                    s += (e.first.max(e.tools.iter().map(|t| t.3).max().unwrap_or(0)) / 60_000) as i64 / 1_000_000 + if src.now.saturating_sub(e.last.max(e.first)) < 2 * 86_400_000 { 60 } else { 0 };
                }
                (i, s)
            })
            .collect();
        scored.sort_by_key(|(i, s)| (std::cmp::Reverse(*s), *i));
        let mut used = 0;
        chosen = Vec::new();
        for (i, _) in scored {
            let n = lines[i].1.len() + 1;
            if used + n > room {
                continue;
            }
            used += n;
            chosen.push(i);
        }
        chosen.sort_unstable();
    }
    stats.endpoints_sent = chosen.len();
    let mut body = String::from("\nEndpoints [E] (method origin path-template; ids are history requests):\n");
    if lines.is_empty() {
        body.push_str("(no traffic yet)\n");
    }
    for i in &chosen {
        body.push_str(&lines[*i].1);
        body.push('\n');
    }
    if chosen.len() < lines.len() {
        body.push_str(&format!("(+{} endpoints not listed: less related to the question)\n", lines.len() - chosen.len()));
    }
    let text = crate::vault::mask(&format!("{head}{body}{tail}"));
    stats.chars = text.len();
    (text, refs, stats)
}

/// Every citation in the answer ([E3], [#88, #90], [I12]…), resolved; unknown ones are flagged.
pub fn citations(answer: &str, refs: &HashMap<String, Ref>) -> Vec<Ref> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"\[([^\[\]\n]{1,120})\]").unwrap());
    static TAG: OnceLock<Regex> = OnceLock::new();
    let tag = TAG.get_or_init(|| Regex::new(r"^(#\d{1,9}|[EIASRO]\d{1,9})$").unwrap());
    let mut out: Vec<Ref> = Vec::new();
    for c in re.captures_iter(answer) {
        for t in c[1].split([',', ';', ' ']).map(|t| t.trim()).filter(|t| !t.is_empty()) {
            if !tag.is_match(t) || out.iter().any(|r| r.tag == t) {
                continue;
            }
            out.push(refs.get(t).cloned().unwrap_or_else(|| Ref { tag: t.to_string(), kind: "unknown".into(), label: "not in this project".into(), ok: false, ids: vec![], id: None }));
        }
    }
    out
}

pub fn system_prompt() -> &'static str {
    r#"You answer a penetration tester's questions about their own Belchy project (an intercepting proxy like Burp Suite), using ONLY the project data in the user message.
Rules:
- Answer the question first, in one sentence. For yes/no questions start with "Yes", "No" or "Partly".
- Then give the supporting details as short bullets. Be brief: at most ~12 bullets.
- Cite every fact with the tags from the data in square brackets: endpoints [E3], history requests [#88], issues [I12], Autopilot runs [A2], AI scan items [S1], Repeater tabs [R1], Organizer notes [O4]. Several: [E3, #88]. Never invent a tag.
- "Tested" means a Belchy tool sent requests to it (see "tools:"); say which tool and when. A tool touching an endpoint is not proof that a specific vulnerability class was tested — say so when it matters (e.g. Repeater use alone doesn't show IDOR testing; the Auth matrix or an Autopilot run with goal idor does).
- If the data cannot answer it (e.g. the payloads typed in Repeater, work done outside Belchy), say what is missing instead of guessing, and suggest the next step in Belchy.
- For "what changed" questions use the work sessions, first-seen times and tool/issue times; give dates as written in the data.
- Plain text with "- " bullets; no tables, no headings."#
}

pub fn user_message(question: &str, digest: &str) -> String {
    format!("<project-data>\n{digest}</project-data>\n\nQuestion: {}", question.trim())
}

// ------------------------------------------------------------------------------------ collecting from the engine

fn content_kind(ct: &str) -> Option<&'static str> {
    let c = ct.to_ascii_lowercase();
    Some(if c.contains("multipart/") {
        "multipart"
    } else if c.contains("json") {
        "json"
    } else if c.contains("x-www-form-urlencoded") {
        "form"
    } else if c.contains("xml") {
        "xml"
    } else if c.contains("graphql") {
        "graphql"
    } else if c.contains("octet-stream") {
        "binary"
    } else if c.is_empty() {
        return None;
    } else {
        "other"
    })
}

/// Multipart parts that carry a file: their field names.
pub fn file_fields(request: &[u8]) -> (Option<&'static str>, Vec<String>) {
    let bs = crate::http::split_head(request);
    let head = crate::http::Head::parse(&request[..bs]);
    let ct = head.get("content-type").unwrap_or_default();
    let kind = content_kind(&ct);
    let mut fields = Vec::new();
    if kind == Some("multipart") {
        static RE: OnceLock<Regex> = OnceLock::new();
        let re = RE.get_or_init(|| Regex::new(r#"(?i)content-disposition:\s*form-data;[^\r\n]*?\bname="([^"]{1,80})"[^\r\n]*?\bfilename="#).unwrap());
        let body = String::from_utf8_lossy(&request[bs.min(request.len())..request.len().min(bs + 200_000)]);
        for c in re.captures_iter(&body) {
            if !fields.contains(&c[1].to_string()) {
                fields.push(c[1].to_string());
            }
        }
    }
    (kind, fields)
}

pub fn collect(eng: &Engine, ctx: &AskContext) -> Src {
    let now = crate::engine::now_ms();
    let mut summaries = eng.summaries();
    summaries.sort_by_key(|s| s.id);
    let cov = crate::coverage::build(eng, false);
    let touches = eng.coverage.touches();
    let mut by_key: HashMap<String, Vec<&crate::engine::Summary>> = HashMap::new();
    for s in &summaries {
        let origin = crate::http::Target { host: s.host.clone(), port: s.port, tls: s.tls }.origin();
        by_key.entry(crate::coverage::endpoint_key(&s.method, &origin, &s.path)).or_default().push(s);
    }
    let mut endpoints = Vec::new();
    for row in &cov.rows {
        let list = by_key.get(&row.key).cloned().unwrap_or_default();
        let mut e = EndpointSrc {
            method: row.method.clone(),
            origin: row.origin.clone(),
            path: row.path.clone(),
            source: row.source.clone(),
            tags: row.tags.clone(),
            params: row.params.iter().map(|p| (p.name.clone(), p.location.clone())).collect(),
            status: row.status.clone(),
            note: row.note.clone(),
            findings: row.findings.iter().map(|f| (f.id, f.name.clone(), f.severity.clone())).collect(),
            in_scope: eng.in_scope(&row.host),
            ..Default::default()
        };
        for s in &list {
            e.ids.push(s.id);
            e.first = if e.first == 0 { s.time_ms } else { e.first.min(s.time_ms) };
            e.last = e.last.max(s.time_ms);
            if let Some(st) = s.status {
                *e.statuses.entry(st).or_default() += 1;
            }
            if !s.comment.trim().is_empty() && e.comments.len() < 3 {
                e.comments.push((s.id, s.comment.trim().to_string()));
            }
            if e.ai_note.is_empty() && !s.ai_note.is_empty() {
                e.ai_note = s.ai_note.clone();
            }
            if e.mime.is_empty() && !s.mime.is_empty() {
                e.mime = s.mime.clone();
            }
        }
        // request body kinds + upload fields: a few samples
        for s in list.iter().filter(|s| !matches!(s.method.as_str(), "GET" | "HEAD")).take(4) {
            if let Some((kind, fields)) = eng.with_entry(s.id, |en| file_fields(&en.request)) {
                if let Some(k) = kind {
                    e.kinds.insert(k.to_string());
                }
                e.file_fields.extend(fields);
            }
        }
        if let Some(t) = touches.get(&row.key) {
            if t.per.is_empty() {
                // projects from before per-tool times: one entry per tool, last time only
                let share = (t.count / t.tools.len().max(1) as u64).max(1);
                e.tools = t.tools.iter().map(|x| (x.clone(), share, t.last, t.last)).collect();
            } else {
                e.tools = t.per.iter().map(|(k, u)| (k.clone(), u.count, u.first, u.last)).collect();
            }
        }
        endpoints.push(e);
    }
    let issues = eng
        .checks
        .issues()
        .into_iter()
        .map(|i| IssueSrc {
            id: i.id,
            name: i.name.clone(),
            severity: format!("{:?}", i.severity).to_ascii_lowercase(),
            confidence: format!("{:?}", i.confidence).to_ascii_lowercase(),
            source: i.source.clone(),
            url: i.url.clone(),
            param: i.param.clone().unwrap_or_default(),
            time: i.time,
            entry: i.entry_id,
            detail: if i.addresses > 1 { format!("Seen at {} addresses. {}", i.addresses, clip(&i.detail, 130)) } else { clip(&i.detail, 160) },
        })
        .collect();
    let runs = eng
        .autopilot
        .list()
        .into_iter()
        .map(|r| RunSrc {
            id: r.id,
            goal: r.goal.clone(),
            method: r.method.clone(),
            url: r.url.clone(),
            param: r.param.clone(),
            location: r.location.clone(),
            state: r.state.clone(),
            verdict: r.verdict.as_ref().map(|v| format!("{}{}{}", v.outcome.replace('_', " "), if v.title.is_empty() { String::new() } else { format!(" — {}", v.title) }, if v.summary.is_empty() { String::new() } else { format!(": {}", clip(&v.summary, 140)) })).unwrap_or_default(),
            started: r.started,
        })
        .collect();
    let scans = eng
        .ai_scan
        .list()
        .into_iter()
        .map(|s| ScanSrc { id: s.id, method: s.method, url: s.url, state: s.state, tests: s.tests, done: s.tests_done, found: s.found, owasp: s.owasp, summary: clip(&s.summary, 160), skip: clip(&s.skip_reason, 80), created: s.created })
        .collect();
    let notes = eng.organizer.list().into_iter().filter(|o| !o.note.trim().is_empty()).map(|o| NoteSrc { id: o.id, method: o.method, url: o.url, note: clip(&o.note, 200), time: o.time }).collect();
    Src {
        now,
        tz_min: ctx.tz_offset_min.clamp(-14 * 60, 14 * 60),
        scope: eng.settings().scope.clone(),
        requests: summaries.len(),
        times: summaries.iter().map(|s| s.time_ms).collect(),
        known_ids: summaries.iter().map(|s| s.id).collect(),
        endpoints,
        issues,
        runs,
        scans,
        notes,
        repeater: ctx.repeater.iter().take(60).cloned().collect(),
    }
}

// ------------------------------------------------------------------------------------ the model call

/// Same question over the same data on the same day → same answer. The digest's clock line is left out (only
/// its day counts), and so are earlier turns that asked this very question, so "ask again" hits the cache.
fn cache_key(question: &str, digest: &str, previous: &[Turn]) -> String {
    use sha2::{Digest, Sha256};
    let q = question.trim().to_lowercase();
    let mut h = Sha256::new();
    h.update(&q);
    for line in digest.lines() {
        match line.split_once(" Now: ") {
            Some((_, now)) if line.starts_with("Project data recorded by Belchy.") => {
                h.update(now.split(' ').take(3).collect::<Vec<_>>().join(" "));
            }
            _ => h.update(line.as_bytes()),
        }
        h.update(b"\n");
    }
    for t in previous.iter().filter(|t| t.q.trim().to_lowercase() != q) {
        h.update(t.q.as_bytes());
        h.update(t.a.as_bytes());
    }
    format!("ask|{:x}", h.finalize())
}

pub async fn ask(eng: &Arc<Engine>, question: &str, ctx: &AskContext, fresh: bool) -> anyhow::Result<Answer> {
    if question.trim().len() < 3 {
        anyhow::bail!("Type a question first.");
    }
    let ai = crate::assistant::Ai::for_job(eng, crate::aiuse::Job::Chat).map_err(|_| anyhow::anyhow!("No AI model configured — set one up on the Assistant page."))?;
    let src = collect(eng, ctx);
    let (text, refs, stats) = digest(&src, question, DIGEST_BUDGET);
    let previous: Vec<Turn> = ctx.previous.iter().rev().take(3).rev().cloned().collect();
    let key = cache_key(question, &text, &previous);
    let finish = |answer: String, cached: bool| Answer { refs: citations(&answer, &refs), answer, model: ai.model().to_string(), cached, stats: stats.clone() };
    if !fresh {
        if let Some(c) = eng.ai_usage.cache_get(crate::aiuse::Job::Chat, &key) {
            return Ok(finish(c, true));
        }
    }
    let mut messages = vec![json!({ "role": "system", "content": system_prompt() })];
    for t in &previous {
        messages.push(json!({ "role": "user", "content": crate::vault::mask(&clip(&t.q, 400)) }));
        messages.push(json!({ "role": "assistant", "content": crate::vault::mask(&clip(&t.a, 1500)) }));
    }
    messages.push(json!({ "role": "user", "content": user_message(question, &text) }));
    let (_tx, mut rx) = watch::channel(false);
    let mut body = json!({ "messages": messages, "stream": true, "temperature": 0.1 });
    let turn = match ai.chat(eng, body.clone(), None, &mut rx).await {
        Ok(t) => t,
        Err(e) if format!("{e:#}").to_lowercase().contains("temperature") => {
            body.as_object_mut().map(|o| o.remove("temperature"));
            ai.chat(eng, body, None, &mut rx).await?
        }
        Err(e) => return Err(e),
    };
    let answer = turn.content.trim().to_string();
    if answer.is_empty() {
        anyhow::bail!("The model returned an empty answer. Try again, or pick a stronger model for chat jobs.");
    }
    eng.ai_usage.cache_put(crate::aiuse::Job::Chat, &key, answer.clone());
    Ok(finish(answer, false))
}

// ------------------------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 86_400_000;
    const T0: u64 = 1_765_700_000_000; // Sun 14 Dec 2025 ~08:13 UTC

    fn ep(method: &str, path: &str, ids: &[u64], first: u64) -> EndpointSrc {
        EndpointSrc { method: method.into(), origin: "https://shop.test".into(), path: path.into(), source: "traffic".into(), ids: ids.to_vec(), first, last: first + 60_000, status: "untested".into(), in_scope: true, ..Default::default() }
    }

    fn src() -> Src {
        let mut inv = ep("GET", "/api/invoices/{n}", &[3, 9, 88], T0);
        inv.tools = vec![("Auth matrix".into(), 30, T0 + 3_600_000, T0 + 3_700_000), ("Repeater".into(), 3, T0 + 1_000, T0 + 5_000)];
        inv.status = "finding".into();
        inv.findings = vec![(12, "Broken access control".into(), "high".into())];
        inv.params = vec![("id".into(), "path".into())];
        let mut up = ep("POST", "/api/profile/avatar", &[140], T0 + DAY);
        up.kinds.insert("multipart".into());
        up.file_fields.insert("avatar".into());
        up.comments = vec![(140, "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc here".into())];
        let js = EndpointSrc { source: "js-recon".into(), tags: vec!["admin".into()], ..ep("DELETE", "/api/admin/users/{n}", &[], 0) };
        Src {
            now: T0 + DAY + 3_600_000,
            tz_min: 120,
            scope: vec!["shop.test".into()],
            requests: 141,
            endpoints: vec![up, inv, js],
            issues: vec![IssueSrc { id: 12, name: "Broken access control".into(), severity: "high".into(), confidence: "firm".into(), source: "Auth matrix".into(), url: "https://shop.test/api/invoices/9?format=pdf&sig=abc".into(), param: "id".into(), time: T0 + 3_650_000, entry: Some(88), detail: "bob read alice's invoice".into() }],
            runs: vec![RunSrc { id: 2, goal: "idor".into(), method: "GET".into(), url: "https://shop.test/api/invoices/9".into(), param: "id".into(), location: "path".into(), state: "done".into(), verdict: "vulnerable — IDOR".into(), started: T0 + 4_000_000 }],
            repeater: vec![RepeaterTab { name: "avatar upload".into(), method: "POST".into(), url: "https://shop.test/api/profile/avatar?x=1".into(), status: Some(200) }],
            times: vec![T0, T0 + 60_000, T0 + DAY, T0 + DAY + 60_000],
            known_ids: [3u64, 9, 88, 140].into_iter().collect(),
            ..Default::default()
        }
    }

    #[test]
    fn digest_has_tags_sessions_and_no_values() {
        let (d, refs, stats) = digest(&src(), "which endpoints accept file uploads?", DIGEST_BUDGET);
        // oldest endpoint first → invoices = E1, avatar = E2, JS-only = E3
        assert!(d.contains("E1 GET https://shop.test/api/invoices/{n} | seen 3: #3 #9 #88"), "{d}");
        assert!(d.contains("tools: Auth matrix 30 req (Sun 14 Dec 11:13–11:15), Repeater 3 req (Sun 14 Dec 10:13)"), "{d}");
        assert!(d.contains("E2 POST https://shop.test/api/profile/avatar") && d.contains("sends multipart | FILE UPLOAD (fields: avatar)"), "{d}");
        assert!(d.contains("E3 DELETE https://shop.test/api/admin/users/{n} | never requested — found in JS (admin)"), "{d}");
        assert!(d.contains("I12 [high/firm] Broken access control — https://shop.test/api/invoices/9?format&sig param id"), "query values are dropped: {d}");
        assert!(d.contains("R1 “avatar upload” POST https://shop.test/api/profile/avatar?x · last response 200"), "{d}");
        assert!(d.contains("A2 goal idor"), "{d}");
        assert!(!d.contains("eyJhbGci") && d.contains("[jwt]"), "tokens scrubbed: {d}");
        // two sessions a day apart, the second is current
        assert!(d.contains("- session 1: Sun 14 Dec 10:13 –") && d.contains("- session 2: Mon 15 Dec 10:13 – 10:14 (current): 2 requests captured; 1 new endpoint (E2)"), "{d}");
        assert_eq!(refs["E1"].ids, vec![3, 9, 88]);
        assert_eq!(refs["#88"].kind, "request");
        assert_eq!(refs["R1"].id, Some(0));
        assert_eq!((stats.endpoints, stats.endpoints_sent, stats.sessions), (3, 3, 2));
    }

    #[test]
    fn small_budget_keeps_the_relevant_endpoints() {
        let mut s = src();
        for i in 0..200 {
            s.endpoints.push(ep("GET", &format!("/static/page{i}"), &[1000 + i], T0 - DAY));
        }
        let (d, _, stats) = digest(&s, "which endpoints accept file uploads?", 9_000);
        assert!(d.contains("FILE UPLOAD (fields: avatar)"), "upload endpoint kept");
        assert!(stats.endpoints_sent < stats.endpoints && d.contains("endpoints not listed"), "{stats:?}");
        assert!(d.len() < 9_500, "{}", d.len());
    }

    #[test]
    fn citations_are_checked() {
        let (_, refs, _) = digest(&src(), "did we test IDOR on invoices?", DIGEST_BUDGET);
        let r = citations("Yes — the Auth matrix ran on it [E1, #88] and found [I12]; also [A2]. Not [E99] or [#7]. Ignore [note] and [E1].", &refs);
        let tags: Vec<(&str, bool)> = r.iter().map(|x| (x.tag.as_str(), x.ok)).collect();
        assert_eq!(tags, vec![("E1", true), ("#88", true), ("I12", true), ("A2", true), ("E99", false), ("#7", false)]);
        assert_eq!(r[2].kind, "issue");
    }

    #[test]
    fn words_and_helpers() {
        let (w, timely) = query_words("Which endpoints accept file uploads?");
        assert!(w.contains(&"multipart".to_string()) && w.contains(&"upload".to_string()) && !timely, "{w:?}");
        assert!(query_words("what changed since yesterday's session?").1);
        assert!(query_words("did we test IDOR on invoices?").0.contains(&"auth matrix".to_string()));
        assert_eq!(names_only("https://a/b?id=7&q=x"), "https://a/b?id&q");
        assert_eq!(fmt_time(T0, 0), "Sun 14 Dec 08:13");
        assert_eq!(scrub("key Zm9vYmFyMTIzNDU2Nzg5MGFiY2RlZg and averyveryverylongwordwithoutdigits"), "key [token] and averyveryverylongwordwithoutdigits");
        let req = b"POST /up HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=X\r\n\r\n--X\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhi\r\n--X\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"a.png\"\r\n\r\n\x89PNG\r\n--X--\r\n";
        assert_eq!(file_fields(req), (Some("multipart"), vec!["avatar".to_string()]));
    }

    #[test]
    fn cache_ignores_the_clock_and_the_same_question_asked_before() {
        let d = |now: &str| format!("Project data recorded by Belchy. Now: {now} (user's local time).\nE1 GET http://a/x | seen 1: #1\n");
        let t = |q: &str| Turn { q: q.into(), a: "No.".into() };
        let base = cache_key("Did we test IDOR?", &d("Tue 15 Dec 17:11"), &[t("uploads?")]);
        assert_eq!(base, cache_key("did we test idor? ", &d("Tue 15 Dec 17:49"), &[t("uploads?"), t("did we test IDOR?")]));
        assert_ne!(base, cache_key("did we test idor?", &d("Wed 16 Dec 09:00"), &[t("uploads?")]), "a new day is new data");
        assert_ne!(base, cache_key("did we test idor?", &d("Tue 15 Dec 17:11").replace("seen 1: #1", "seen 2: #1 #2"), &[t("uploads?")]));
        assert_ne!(base, cache_key("did we test idor?", &d("Tue 15 Dec 17:11"), &[t("orders?")]));
    }
}
