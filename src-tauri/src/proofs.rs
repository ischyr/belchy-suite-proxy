//! The Findings page: what the user has proven, with the requests that prove it.
//!
//! Issues (findings.rs) are what the tools report on their own; a finding is written down by a
//! person. It has a title, a severity, a status, a write-up and an ordered list of proofs: requests
//! with their responses exactly as they were on the wire, and pictures.
//!
//! Everything lives in the project's key/value store: the list under `findings`, and the bytes of
//! each proof under a key of its own, so a change of one word doesn't write megabytes again. Those
//! keys are never sent to the page as a whole (`private`).

use std::sync::OnceLock;

use base64::Engine as _;
use parking_lot::Mutex;
use regex::Regex;
use serde::{Deserialize, Serialize};
use tauri::Emitter;

use crate::checks::Severity;
use crate::engine::{now_ms, Engine};
use crate::http::{self, Head, MessageView, Target};

pub const KV: &str = "findings";
const BLOB: &str = "finding.proof.";
/// A larger response is kept decoded and cut here.
const MAX_RESPONSE: usize = 3 * 1024 * 1024;
const MAX_REQUEST: usize = 8 * 1024 * 1024;
const MAX_IMAGE: usize = 8 * 1024 * 1024;
const MAX_FINDINGS: usize = 2000;
const MAX_PROOFS: usize = 100;
/// Results of "Send again" kept for each proof.
const KEEP_CHECKS: usize = 12;
/// Body characters around the proof text in a report, unless whole bodies are asked for.
const EXCERPT: usize = 3000;
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// Keys the page doesn't get with the rest of the project's values.
pub fn private(key: &str) -> bool {
    key == KV || key.starts_with(BLOB)
}

/// Would closing a temporary project lose something kept under this key?
pub fn is_work(key: &str, value: &str) -> bool {
    match key {
        KV => serde_json::from_str::<Store>(value).is_ok_and(|s| !s.list.is_empty()),
        k => !k.starts_with(BLOB),
    }
}

// ---------------------------------------------------------------------------- what is kept

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    ToCheck,
    #[default]
    Confirmed,
    Reported,
    Fixed,
    Accepted,
    NotABug,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Finding {
    pub id: u64,
    pub title: String,
    pub severity: Severity,
    pub status: Status,
    /// where it is (free text, usually the URL)
    pub url: String,
    pub created: u64,
    pub updated: u64,
    pub what: String,
    pub steps: String,
    pub impact: String,
    pub fix: String,
    /// for the user only: not in a report
    pub notes: String,
    pub proofs: Vec<Proof>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Proof {
    pub id: u64,
    /// "http" | "image"
    pub kind: String,
    pub caption: String,
    pub method: String,
    pub url: String,
    pub status: Option<u16>,
    pub size: Option<usize>,
    pub time: u64,
    pub target: Option<Target>,
    /// the text in the response that proves it
    pub marker: String,
    /// where it came from in History
    pub entry: Option<u64>,
    /// the response was larger than what is kept
    pub cut: bool,
    pub checks: Vec<Check>,
}

/// One "Send again".
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct Check {
    pub time: u64,
    /// "there" | "gone" | "changed" | "login" | "error"
    pub verdict: String,
    pub why: String,
    pub status: Option<u16>,
    pub entry: Option<u64>,
    pub who: String,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct Store {
    /// one counter for findings and proofs
    next: u64,
    list: Vec<Finding>,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct Blob {
    /// zstd + base64
    #[serde(skip_serializing_if = "Option::is_none")]
    request: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response: Option<String>,
    /// (type, base64)
    #[serde(skip_serializing_if = "Option::is_none")]
    image: Option<(String, String)>,
}

fn pack(data: &[u8]) -> String {
    B64.encode(zstd::bulk::compress(data, 3).unwrap_or_default())
}

fn unpack(s: &str) -> Vec<u8> {
    B64.decode(s).ok().and_then(|b| zstd::stream::decode_all(&b[..]).ok()).unwrap_or_default()
}

/// Every change reads, changes and writes the list: one at a time.
static LOCK: Mutex<()> = Mutex::new(());

fn load(eng: &Engine) -> Store {
    eng.kv_get(KV).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn change<T>(eng: &Engine, f: impl FnOnce(&mut Store) -> Result<T, String>) -> Result<T, String> {
    let _one = LOCK.lock();
    let mut s = load(eng);
    let out = f(&mut s)?;
    eng.kv_set(KV.into(), serde_json::to_string(&s).map_err(|e| e.to_string())?);
    let _ = eng.app.emit("findings:changed", ());
    Ok(out)
}

fn blob(eng: &Engine, id: u64) -> Blob {
    eng.kv_get(&format!("{BLOB}{id}")).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn set_blob(eng: &Engine, id: u64, value: String) {
    eng.kv_set(format!("{BLOB}{id}"), value);
}

fn find(s: &mut Store, id: u64) -> Result<&mut Finding, String> {
    s.list.iter_mut().find(|f| f.id == id).ok_or_else(|| "This finding was deleted".to_string())
}

fn find_proof(s: &mut Store, proof: u64) -> Result<&mut Proof, String> {
    s.list.iter_mut().flat_map(|f| f.proofs.iter_mut()).find(|p| p.id == proof).ok_or_else(|| "This proof was deleted".to_string())
}

pub fn list(eng: &Engine) -> Vec<Finding> {
    load(eng).list
}

// ---------------------------------------------------------------------------- saving

/// A request to keep: from History, from an issue, or as given.
#[derive(Deserialize, Default, Debug)]
#[serde(default)]
pub struct Source {
    pub entry: Option<u64>,
    pub issue: Option<u64>,
    pub target: Option<Target>,
    pub request: Option<String>,
    pub request_b64: Option<String>,
    pub response: Option<String>,
    pub response_b64: Option<String>,
    /// a picture: (type, base64), or an evidence snapshot
    pub image: Option<(String, String)>,
    pub snapshot: Option<u64>,
    pub caption: String,
    pub marker: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct Save {
    /// add to this one instead of making a new finding
    pub finding: Option<u64>,
    pub title: String,
    pub severity: Severity,
    pub status: Status,
    pub url: String,
    pub what: String,
    pub impact: String,
    pub fix: String,
    pub proofs: Vec<Source>,
}

struct Taken {
    proof: Proof,
    blob: Blob,
}

/// A response that is too large: decoded, cut, and without the headers that describe the original.
fn cut_response(raw: Vec<u8>, max: usize) -> (Vec<u8>, bool) {
    if raw.len() <= max {
        return (raw, false);
    }
    let (head, mut body) = crate::apidoc::split(&raw);
    body.truncate(max);
    let mut out = head.first.clone() + "\r\n";
    for (k, v) in &head.headers {
        if !["content-encoding", "transfer-encoding", "content-length"].contains(&k.to_ascii_lowercase().as_str()) {
            out += &format!("{k}: {v}\r\n");
        }
    }
    (([out.as_bytes(), b"\r\n", &body]).concat(), true)
}

fn url_of(t: &Target, raw: &[u8]) -> (String, String) {
    let (method, path, query) = http::request_line_parts(raw);
    let q = if query.is_empty() { String::new() } else { format!("?{query}") };
    let url = if path.starts_with("http://") || path.starts_with("https://") { format!("{path}{q}") } else { format!("{}{path}{q}", t.origin()) };
    (method, url)
}

fn take(eng: &Engine, s: Source) -> Result<Taken, String> {
    let mut proof = Proof { caption: s.caption.trim().to_string(), marker: s.marker, time: now_ms(), ..Default::default() };
    let image = match (s.image, s.snapshot) {
        (Some(i), _) => Some(i),
        (None, Some(id)) => {
            let snap = crate::snapshot::get(id).ok_or("This snapshot no longer exists")?;
            proof.url = snap.url;
            Some(("image/png".to_string(), B64.encode(std::fs::read(&snap.file).map_err(|e| format!("{}: {e}", snap.file))?)))
        }
        _ => None,
    };
    if let Some((kind, data)) = image {
        if !matches!(kind.as_str(), "image/png" | "image/jpeg" | "image/webp" | "image/gif") {
            return Err("Only PNG, JPEG, WebP and GIF pictures can be kept".into());
        }
        let n = B64.decode(&data).map_err(|_| "This picture can't be read")?.len();
        if n == 0 || n > MAX_IMAGE {
            return Err(if n == 0 { "This picture is empty".into() } else { "This picture is larger than 8 MB".into() });
        }
        proof.kind = "image".into();
        proof.size = Some(n);
        return Ok(Taken { proof, blob: Blob { image: Some((kind, data)), ..Default::default() } });
    }

    let bytes = |b64: Option<String>, text: Option<String>, is_request: bool| -> Option<Vec<u8>> {
        b64.and_then(|b| B64.decode(b).ok()).filter(|b| !b.is_empty()).or_else(|| text.filter(|t| !t.trim().is_empty()).map(|t| http::text_to_message(&t, false, is_request)))
    };
    let (mut target, mut request, mut response) = (s.target, bytes(s.request_b64, s.request, true), bytes(s.response_b64, s.response, false));
    if request.is_none() {
        if let Some(id) = s.issue {
            let (issue, q, r) = eng.issue_raw(id).ok_or("This issue was deleted")?;
            target = Some(issue.target.clone());
            proof.entry = issue.entry_id;
            proof.time = issue.time;
            request = Some(q);
            response = r;
        } else if let Some(id) = s.entry {
            let (t, q, r, at) = eng.with_entry(id, |e| (e.target.clone(), e.request.clone(), e.response.clone(), e.time_ms)).ok_or("This request is no longer in History")?;
            target = Some(t);
            proof.time = at;
            request = Some(q);
            response = r;
        }
    }
    proof.entry = proof.entry.or(s.entry);
    let request = request.filter(|r| !r.is_empty()).ok_or("There is no request to save")?;
    if request.len() > MAX_REQUEST {
        return Err("This request is larger than 8 MB".into());
    }
    let target = target.ok_or("There is no address for this request")?;
    (proof.method, proof.url) = url_of(&target, &request);
    proof.kind = "http".into();
    proof.target = Some(target);
    let response = response.filter(|r| !r.is_empty()).map(|r| {
        let (r, cut) = cut_response(r, MAX_RESPONSE);
        let (_, body) = crate::apidoc::split(&r);
        proof.cut = cut;
        proof.status = Some(http::status_of(&r)).filter(|s| *s > 0);
        proof.size = Some(body.len());
        r
    });
    Ok(Taken { proof, blob: Blob { request: Some(pack(&request)), response: response.map(|r| pack(&r)), image: None } })
}

/// Saves requests as a new finding, or adds them to one. Returns the finding's id.
pub fn save(eng: &Engine, req: Save) -> Result<u64, String> {
    let mut taken = Vec::new();
    for s in req.proofs {
        taken.push(take(eng, s)?);
    }
    change(eng, |s| {
        let now = now_ms();
        s.next = s.next.max(1);
        let id = match req.finding {
            Some(id) => id,
            None => {
                if s.list.len() >= MAX_FINDINGS {
                    return Err(format!("There are {MAX_FINDINGS} findings already: delete some first"));
                }
                let id = s.next;
                s.next += 1;
                let first = taken.first().map(|t| &t.proof);
                let title = req.title.trim();
                s.list.push(Finding {
                    id,
                    title: if title.is_empty() { first.map(|p| format!("{} {}", p.method, p.url)).unwrap_or_else(|| "New finding".into()) } else { title.into() },
                    severity: req.severity,
                    status: req.status,
                    url: if req.url.trim().is_empty() { first.map(|p| p.url.clone()).unwrap_or_default() } else { req.url.trim().into() },
                    created: now,
                    updated: now,
                    what: req.what,
                    impact: req.impact,
                    fix: req.fix,
                    ..Default::default()
                });
                id
            }
        };
        let mut next = s.next;
        let f = find(s, id)?;
        if f.proofs.len() + taken.len() > MAX_PROOFS {
            return Err(format!("A finding holds at most {MAX_PROOFS} proofs"));
        }
        f.updated = now;
        for mut t in taken {
            t.proof.id = next;
            next += 1;
            set_blob(eng, t.proof.id, serde_json::to_string(&t.blob).map_err(|e| e.to_string())?);
            f.proofs.push(t.proof);
        }
        s.next = next;
        Ok(id)
    })
}

// ---------------------------------------------------------------------------- changing

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct Patch {
    pub title: Option<String>,
    pub severity: Option<Severity>,
    pub status: Option<Status>,
    pub url: Option<String>,
    pub what: Option<String>,
    pub steps: Option<String>,
    pub impact: Option<String>,
    pub fix: Option<String>,
    pub notes: Option<String>,
    /// the proofs' ids in their new order
    pub order: Option<Vec<u64>>,
}

pub fn update(eng: &Engine, ids: &[u64], p: Patch) -> Result<(), String> {
    change(eng, |s| {
        for f in s.list.iter_mut().filter(|f| ids.contains(&f.id)) {
            let set = |to: &mut String, v: &Option<String>| if let Some(v) = v { to.clone_from(v) };
            if p.title.as_ref().is_some_and(|t| !t.trim().is_empty()) {
                set(&mut f.title, &p.title);
            }
            set(&mut f.url, &p.url);
            set(&mut f.what, &p.what);
            set(&mut f.steps, &p.steps);
            set(&mut f.impact, &p.impact);
            set(&mut f.fix, &p.fix);
            set(&mut f.notes, &p.notes);
            f.severity = p.severity.unwrap_or(f.severity);
            f.status = p.status.unwrap_or(f.status);
            if let Some(o) = &p.order {
                f.proofs.sort_by_key(|x| o.iter().position(|i| *i == x.id).unwrap_or(usize::MAX));
            }
            f.updated = now_ms();
        }
        Ok(())
    })
}

pub fn update_proof(eng: &Engine, proof: u64, caption: Option<String>, marker: Option<String>) -> Result<(), String> {
    change(eng, |s| {
        let p = find_proof(s, proof)?;
        if let Some(c) = caption {
            p.caption = c;
        }
        if let Some(m) = marker {
            p.marker = m;
        }
        Ok(())
    })
}

/// What was deleted last, for the Undo button.
struct Gone {
    project: String,
    findings: Vec<(usize, Finding)>,
    /// (finding, position, proof)
    proofs: Vec<(u64, usize, Proof)>,
    blobs: Vec<(u64, String)>,
}
static GONE: Mutex<Vec<Gone>> = Mutex::new(Vec::new());
const KEEP_GONE: usize = 5;

fn bury(eng: &Engine, findings: Vec<(usize, Finding)>, proofs: Vec<(u64, usize, Proof)>) {
    let ids: Vec<u64> = findings.iter().flat_map(|(_, f)| f.proofs.iter().map(|p| p.id)).chain(proofs.iter().map(|(_, _, p)| p.id)).collect();
    let blobs = ids.iter().filter_map(|id| eng.kv_get(&format!("{BLOB}{id}")).map(|v| (*id, v))).collect();
    for id in &ids {
        set_blob(eng, *id, String::new());
    }
    let mut g = GONE.lock();
    g.push(Gone { project: tag(eng), findings, proofs, blobs });
    if g.len() > KEEP_GONE {
        g.remove(0);
    }
}

fn tag(eng: &Engine) -> String {
    eng.project_tag.read().clone()
}

pub fn delete(eng: &Engine, ids: &[u64]) -> Result<(), String> {
    change(eng, |s| {
        let mut out = Vec::new();
        for (i, f) in std::mem::take(&mut s.list).into_iter().enumerate() {
            if ids.contains(&f.id) {
                out.push((i, f));
            } else {
                s.list.push(f);
            }
        }
        if !out.is_empty() {
            bury(eng, out, vec![]);
        }
        Ok(())
    })
}

pub fn delete_proof(eng: &Engine, proof: u64) -> Result<(), String> {
    change(eng, |s| {
        for f in &mut s.list {
            if let Some(i) = f.proofs.iter().position(|p| p.id == proof) {
                let p = f.proofs.remove(i);
                bury(eng, vec![], vec![(f.id, i, p)]);
                break;
            }
        }
        Ok(())
    })
}

/// Brings back what was deleted last. False when there is nothing to bring back.
pub fn undo(eng: &Engine) -> Result<bool, String> {
    let gone = {
        let mut g = GONE.lock();
        match g.iter().rposition(|x| x.project == tag(eng)) {
            Some(i) => g.remove(i),
            None => return Ok(false),
        }
    };
    change(eng, |s| {
        for (id, v) in gone.blobs {
            set_blob(eng, id, v);
        }
        for (i, f) in gone.findings {
            s.list.insert(i.min(s.list.len()), f);
        }
        for (id, i, p) in gone.proofs {
            if let Some(f) = s.list.iter_mut().find(|f| f.id == id) {
                f.proofs.insert(i.min(f.proofs.len()), p);
            }
        }
        Ok(true)
    })
}

// ---------------------------------------------------------------------------- showing

#[derive(Serialize)]
pub struct ProofView {
    pub proof: Proof,
    pub request: Option<MessageView>,
    pub response: Option<MessageView>,
    /// data: URL
    pub image: Option<String>,
}

pub fn view(eng: &Engine, proof: u64) -> Option<ProofView> {
    let p = load(eng).list.into_iter().flat_map(|f| f.proofs).find(|p| p.id == proof)?;
    let b = blob(eng, proof);
    Some(ProofView {
        proof: p,
        request: b.request.map(|r| http::view(&unpack(&r))),
        response: b.response.map(|r| http::view(&unpack(&r))),
        image: b.image.map(|(k, d)| format!("data:{k};base64,{d}")),
    })
}

// ---------------------------------------------------------------------------- send again

fn has_login(raw: &[u8]) -> bool {
    let h = Head::parse(&raw[..http::split_head(raw)]);
    ["cookie", "authorization", "x-api-key", "x-auth-token", "x-access-token"].iter().any(|n| h.get(n).is_some())
}

/// Head and decoded body of a response, as text to search in.
fn whole(raw: &[u8]) -> (Head, Vec<u8>, String) {
    let (head, body) = crate::apidoc::split(raw);
    let mut text = head.first.clone() + "\n";
    for (k, v) in &head.headers {
        text += &format!("{k}: {v}\n");
    }
    text += "\n";
    text += &String::from_utf8_lossy(&body);
    (head, body, text)
}

/// A selection copied from the page has plain line breaks and may come from the Pretty view:
/// compare without any white space.
fn squash(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_lowercase()
}

fn has(text: &str, marker: &str) -> bool {
    text.contains(marker) || squash(text).contains(&squash(marker))
}

/// The byte where the proof text begins, with other white space than in the marker if need be.
fn locate(text: &str, marker: &str) -> Option<usize> {
    let m = marker.trim();
    if m.is_empty() {
        return None;
    }
    text.find(m).or_else(|| {
        let want: Vec<char> = squash(m).chars().collect();
        let have: Vec<(usize, char)> = text.char_indices().filter(|(_, c)| !c.is_whitespace()).flat_map(|(i, c)| c.to_lowercase().map(move |l| (i, l))).collect();
        have.windows(want.len()).find(|w| w.iter().zip(&want).all(|((_, a), b)| a == b)).map(|w| w[0].0)
    })
}

/// Does the new answer still prove it? (verdict, why)
fn judge(before: Option<&[u8]>, marker: &str, now: &[u8], logged_in: bool) -> (&'static str, String) {
    let (h, body, text) = whole(now);
    let status = http::status_of(now);
    let old = before.map(whole);
    let was = before.map(http::status_of).unwrap_or(0);
    let marker = marker.trim();
    if !marker.is_empty() && has(&text, marker) {
        return ("there", "The proof text is still in the answer".into());
    }
    let loc = h.get("location").unwrap_or("").to_ascii_lowercase();
    let to_login = (300..400).contains(&status) && ["login", "signin", "sign-in", "sso", "auth"].iter().any(|w| loc.contains(w));
    if logged_in && status != was && (status == 401 || to_login) {
        return ("login", format!("The server asked for a login ({status}): the session may have expired. Choose another login and send it again"));
    }
    if !marker.is_empty() {
        return ("gone", if status == was || was == 0 { "The proof text is no longer in the answer".into() } else { format!("The proof text is no longer in the answer, and the status is {status} instead of {was}") });
    }
    let Some((_, old_body, _)) = old else { return ("changed", format!("No answer was saved to compare with. This one is {status}")) };
    let alike = crate::minimize::similarity(&old_body, &body);
    let pct = (alike * 100.0).round();
    if status == was && alike >= 0.9 {
        return ("there", if pct >= 100.0 { "Same answer as the saved one".into() } else { format!("Same status, {pct}% like the saved answer") });
    }
    ("changed", if status == was { format!("Same status ({status}), but only {pct}% like the saved answer") } else { format!("Status {status} instead of {was}") })
}

#[derive(Serialize, Clone)]
struct Step {
    finding: u64,
    proof: u64,
    check: Check,
}

#[derive(Serialize, Clone, Default)]
struct Done {
    sent: usize,
    there: usize,
    gone: usize,
    changed: usize,
    login: usize,
    failed: usize,
    stopped: bool,
}

/// Which requests a run would send: (finding, proof).
pub fn plan(eng: &Engine, findings: &[u64], proof: Option<u64>) -> Vec<(u64, Proof)> {
    load(eng)
        .list
        .into_iter()
        .filter(|f| findings.contains(&f.id))
        .flat_map(|f| f.proofs.into_iter().map(move |p| (f.id, p)))
        .filter(|(_, p)| p.kind == "http" && proof.is_none_or(|id| p.id == id))
        .collect()
}

pub fn check_scope(eng: &Engine, list: &[(u64, Proof)]) -> Result<(), String> {
    if list.is_empty() {
        return Err("There is no request to send again".into());
    }
    for t in list.iter().filter_map(|(_, p)| p.target.as_ref()) {
        crate::apisend::check_scope(eng, t)?;
    }
    Ok(())
}

async fn again(eng: &Engine, p: &Proof, who: &str, title: &str) -> Check {
    let mut c = Check { time: now_ms(), who: who.into(), ..Default::default() };
    let b = blob(eng, p.id);
    let (Some(t), Some(q)) = (p.target.as_ref(), b.request.as_deref().map(unpack)) else {
        return Check { verdict: "error".into(), why: "The saved request can't be read".into(), ..c };
    };
    // a request saved from an editor may still hold {{vault:…}} and the like
    let q = match std::str::from_utf8(&q) {
        Ok(s) if s.contains("{{") => http::text_to_message(&crate::vault::expand(s), true, true),
        _ => q,
    };
    let raw = match crate::apisend::relogin(eng, t, &q, who) {
        Ok(r) => r,
        Err(e) => return Check { verdict: "error".into(), why: e, ..c },
    };
    match crate::apisend::send_raw(eng, t, raw.clone(), &format!("Finding · {title}")).await {
        Err(e) => Check { verdict: "error".into(), why: e, ..c },
        Ok((got, resp)) => {
            let old = b.response.as_deref().map(unpack);
            let (v, why) = judge(old.as_deref(), &p.marker, &resp, has_login(&raw));
            crate::apisend::note(eng, &got, format!("Finding · {title}: {}", why.to_lowercase()));
            c.verdict = v.into();
            c.why = why;
            c.status = Some(got.status);
            c.entry = Some(got.entry);
            c
        }
    }
}

/// Sends the saved requests again, in order, and says whether they still prove it.
/// `finding:step` for each one, then `finding:done`.
pub async fn retest(eng: &Engine, id: u64, list: Vec<(u64, Proof)>, who: String) {
    let titles: std::collections::HashMap<u64, String> = load(eng).list.into_iter().map(|f| (f.id, f.title)).collect();
    let first = list.first().and_then(|(_, p)| p.target.as_ref()).map(|t| t.origin()).unwrap_or_default();
    let job = crate::jobs::begin(crate::jobs::Start { kind: "retest", id: id.to_string(), title: "Findings: send again".into(), target: first, view: "findings", total: list.len() as u64, unit: "requests", ..Default::default() });
    let h = job.handle();
    let mut out = Done::default();
    let project = tag(eng);
    for (fid, p) in &list {
        h.gate(|| crate::runctl::cancelled(id)).await;
        // the ids belong to this project: another one may have been opened meanwhile
        if crate::runctl::cancelled(id) || tag(eng) != project {
            out.stopped = true;
            break;
        }
        let title = titles.get(fid).cloned().unwrap_or_default();
        h.label(&title);
        let c = again(eng, p, &who, &title).await;
        out.sent += 1;
        *match c.verdict.as_str() {
            "there" => &mut out.there,
            "gone" => &mut out.gone,
            "changed" => &mut out.changed,
            "login" => &mut out.login,
            _ => &mut out.failed,
        } += 1;
        h.progress(out.sent, list.len());
        h.found(out.there);
        if tag(eng) != project {
            out.stopped = true;
            break;
        }
        let _ = change(eng, |s| {
            let p = find_proof(s, p.id)?;
            p.checks.push(c.clone());
            let n = p.checks.len();
            p.checks.drain(..n.saturating_sub(KEEP_CHECKS));
            Ok(())
        });
        let _ = eng.app.emit("finding:step", (id, Step { finding: *fid, proof: p.id, check: c }));
    }
    job.end(out.stopped, None);
    crate::runctl::finish(id);
    let _ = eng.app.emit("finding:done", (id, out));
}

// ---------------------------------------------------------------------------- reports

fn re(cell: &'static OnceLock<Regex>, pattern: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pattern).unwrap())
}

const HIDDEN: &str = "[hidden]";

/// The secret parts of the session headers in these messages.
fn secrets(messages: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for m in messages {
        for l in m.split("\n\n").next().unwrap_or("").lines().skip(1) {
            let Some((k, v)) = l.split_once(':') else { continue };
            let v = v.trim();
            match k.trim().to_ascii_lowercase().as_str() {
                "cookie" => out.extend(v.split(';').filter_map(|c| c.split_once('=')).map(|(_, v)| v.trim().to_string())),
                "set-cookie" => out.extend(v.split(';').next().and_then(|c| c.split_once('=')).map(|(_, v)| v.trim().to_string())),
                "authorization" | "proxy-authorization" => out.push(v.split_once(' ').map_or(v, |(_, c)| c.trim()).to_string()),
                "x-api-key" | "api-key" | "apikey" | "x-auth-token" | "x-access-token" | "x-csrf-token" | "x-xsrf-token" | "x-csrftoken" => out.push(v.to_string()),
                _ => {}
            }
        }
    }
    // the longest first, so a value inside another one doesn't break it up
    out.retain(|s| s.len() >= 6 && s != "deleted");
    out.sort_by(|a, b| b.len().cmp(&a.len()).then(a.cmp(b)));
    out.dedup();
    out
}

/// Cookies, tokens and passwords replaced; the names stay, so the request still reads well.
pub(crate) fn hide(text: &str, secrets: &[String]) -> String {
    static JWT: OnceLock<Regex> = OnceLock::new();
    static JSON: OnceLock<Regex> = OnceLock::new();
    static FORM: OnceLock<Regex> = OnceLock::new();
    const NAMES: &str = "password|passwd|pwd|secret|client_secret|token|access_token|refresh_token|id_token|api_key|apikey|session|sessionid|session_id|otp|pin";
    let mut s = text.to_string();
    for v in secrets {
        s = s.replace(v.as_str(), HIDDEN);
    }
    s = re(&JWT, r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*").replace_all(&s, HIDDEN).into_owned();
    s = re(&JSON, &format!(r#"(?i)("(?:{NAMES})"\s*:\s*")(?:[^"\\]|\\.)+""#)).replace_all(&s, format!("${{1}}{HIDDEN}\"")).into_owned();
    re(&FORM, &format!(r"(?im)((?:^|[?&])(?:{NAMES})=)[^&\s]+")).replace_all(&s, format!("${{1}}{HIDDEN}")).into_owned()
}

/// The body around the proof text, when it is long.
fn excerpt(body: &str, marker: &str, max: usize) -> String {
    let n = body.chars().count();
    if n <= max {
        return body.to_string();
    }
    let chars: Vec<char> = body.chars().collect();
    let at = locate(body, marker).map(|b| body[..b].chars().count()).unwrap_or(0);
    let from = at.saturating_sub(max / 3).min(n - max);
    let to = from + max;
    let left_out = |k: usize| format!("[… {k} characters left out …]");
    let mut out = String::new();
    if from > 0 {
        out += &(left_out(from) + "\n");
    }
    out.extend(&chars[from..to]);
    if to < n {
        out += &("\n".to_string() + &left_out(n - to));
    }
    out
}

/// A message as text for a report: head, and the decoded body (or its size, when it is binary).
fn text_of(raw: &[u8]) -> (String, String) {
    let end = http::split_head(raw);
    let head = String::from_utf8_lossy(&raw[..end]).replace("\r\n", "\n").trim_end().to_string();
    let (_, body) = crate::apidoc::split(raw);
    let sample = &body[..body.len().min(2000)];
    let odd = String::from_utf8_lossy(sample).chars().filter(|c| *c == '\u{fffd}' || (c.is_control() && !c.is_whitespace())).count();
    let body = if odd > 5 { format!("[{} bytes, not text]", body.len()) } else { String::from_utf8_lossy(&body).replace("\r\n", "\n") };
    (head, body)
}

#[derive(Serialize)]
pub struct ReportProof {
    #[serde(flatten)]
    pub proof: Proof,
    pub request: String,
    pub response: String,
    pub image: Option<(String, String)>,
}

#[derive(Serialize)]
pub struct ReportFinding {
    #[serde(flatten)]
    pub finding: Finding,
    pub items: Vec<ReportProof>,
}

/// (request, response) of one proof as report text.
fn texts(p: &mut Proof, q: &[u8], r: &[u8], hidden: bool, full: bool) -> (String, String) {
    let max = if full { usize::MAX } else { EXCERPT };
    let (qh, qb) = text_of(q);
    let (rh, rb) = if r.is_empty() { Default::default() } else { text_of(r) };
    let join = |h: &str, b: String| if b.is_empty() { h.to_string() } else { format!("{h}\n\n{b}") };
    let (mut a, mut b) = (join(&qh, excerpt(&qb, "", max)), join(&rh, excerpt(&rb, &p.marker, max)));
    if hidden {
        let s = secrets(&[&(qh + "\n\n"), &(rh + "\n\n")]);
        a = hide(&a, &s);
        b = hide(&b, &s);
        p.url = hide(&p.url, &s);
        p.marker = hide(&p.marker, &s);
    }
    (a, b)
}

/// What a report needs, in the order of the ids.
pub fn report(eng: &Engine, ids: &[u64], hidden: bool, full: bool) -> Vec<ReportFinding> {
    let list = load(eng).list;
    let mut out = Vec::new();
    for f in ids.iter().filter_map(|id| list.iter().find(|f| f.id == *id)) {
        let mut f = f.clone();
        f.notes.clear();
        let mut items = Vec::new();
        for mut p in std::mem::take(&mut f.proofs) {
            let b = blob(eng, p.id);
            let (request, response) = match &b.request {
                Some(q) => texts(&mut p, &unpack(q), &b.response.as_deref().map(unpack).unwrap_or_default(), hidden, full),
                None => Default::default(),
            };
            items.push(ReportProof { proof: p, request, response, image: b.image });
        }
        if hidden {
            f.url = hide(&f.url, &[]);
        }
        out.push(ReportFinding { finding: f, items });
    }
    out
}

/// Writes a report and, next to it, its pictures: `<name>-files/<file>`.
pub fn write_report(path: &std::path::Path, content: &str, images: &[(String, String)]) -> Result<(), String> {
    let stem = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "findings".into());
    let folder = format!("{stem}-files");
    if !images.is_empty() {
        let dir = path.with_file_name(&folder);
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for (name, data) in images {
            if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.')) || name.starts_with('.') {
                return Err("Bad file name".into());
            }
            std::fs::write(dir.join(name), B64.decode(data).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        }
    }
    // spaces would end a Markdown link
    std::fs::write(path, content.replace("]({files}/", &format!("]({}/", folder.replace(' ', "%20")))).map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(status: &str, body: &str) -> Vec<u8> {
        format!("HTTP/1.1 {status}\r\nContent-Type: text/html\r\n\r\n{body}").into_bytes()
    }

    #[test]
    fn verdicts() {
        let old = resp("200 OK", "<p>uid=0(root) gid=0</p>");
        let v = |marker: &str, now: &[u8], login: bool| judge(Some(&old), marker, now, login).0;
        assert_eq!(v("uid=0(root)", &resp("200 OK", "x uid=0(root) y"), true), "there");
        assert_eq!(v("uid=0(root)", &resp("200 OK", "nothing"), true), "gone");
        // a selection from the Pretty view has other line breaks
        assert_eq!(judge(None, "{\n  \"role\": \"admin\"\n}", &resp("200 OK", "{\"role\":\"admin\"}"), false).0, "there");
        // an expired session proves nothing
        assert_eq!(v("uid=0(root)", &resp("401 Unauthorized", "no"), true), "login");
        assert_eq!(v("uid=0(root)", b"HTTP/1.1 302 Found\r\nLocation: /login?next=1\r\n\r\n", true), "login");
        // but a request that never had a login is refused because it was fixed
        assert_eq!(v("uid=0(root)", &resp("401 Unauthorized", "no"), false), "gone");
        assert_eq!(v("uid=0(root)", &resp("403 Forbidden", "no"), true), "gone");
        // without a proof text the answers are compared
        assert_eq!(v("", &old, true), "there");
        assert_eq!(v("", &resp("403 Forbidden", "<p>uid=0(root) gid=0</p>"), true), "changed");
        assert_eq!(v("", &resp("200 OK", "something else entirely"), true), "changed");
        assert_eq!(judge(None, "", &old, true).0, "changed");
    }

    #[test]
    fn hides_logins_and_keeps_names() {
        let mut p = Proof { marker: "s3cr3tcookie".into(), ..Default::default() };
        let q = b"POST /a?token=abcdef&page=2 HTTP/1.1\r\nHost: a\r\nCookie: sid=s3cr3tcookie; lang=en\r\nAuthorization: Bearer abc.def.ghi\r\n\r\nuser=jane&password=hunter22&note=hi";
        let r = b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=n3wvalue99; HttpOnly\r\n\r\n{\"password\":\"x\\\"y\",\"passwordHash\":\"$2b$10\",\"echo\":\"s3cr3tcookie\",\"jwt\":\"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOjF9.c2ln\"}";
        let (a, b) = texts(&mut p, q, r, true, true);
        assert!(a.starts_with("POST /a?token=[hidden]&page=2 HTTP/1.1\nHost: a\nCookie: sid=[hidden]; lang=en\nAuthorization: Bearer [hidden]\n\n"), "{a}");
        assert!(a.ends_with("user=jane&password=[hidden]&note=hi"), "{a}");
        assert!(b.contains("sid=[hidden]; HttpOnly") && b.contains("\"password\":\"[hidden]\"") && b.contains("$2b$10") && b.contains("\"echo\":\"[hidden]\"") && b.contains("\"jwt\":\"[hidden]\""), "{b}");
        assert_eq!(p.marker, "[hidden]");
        let (a, _) = texts(&mut p, q, r, false, true);
        assert!(a.contains("s3cr3tcookie") && a.contains("hunter22"));
    }

    #[test]
    fn long_bodies_are_cut_around_the_proof() {
        let body = format!("{}NEEDLE{}", "ă".repeat(9000), "b".repeat(9000));
        let e = excerpt(&body, "NEEDLE", 3000);
        assert!(e.contains("NEEDLE") && e.starts_with("[… 8000 characters") && e.ends_with("left out …]"), "{}", &e[..60]);
        assert_eq!(e.matches('ă').count() + 6 + e.trim_end_matches("left out …]").matches('b').count(), 3000);
        assert_eq!(excerpt("short", "x", 3000), "short");
        let body = format!("{}{{\"Role\":\"admin\"}}{}", "ă".repeat(9000), "b".repeat(9000));
        assert_eq!(locate(&body, "{\n  \"role\": \"admin\"\n}"), Some(18000));
        assert!(excerpt(&body, "\"Role\": \"admin\"", 3000).contains("\"Role\":\"admin\""));
        let (_, b) = text_of(&[b"HTTP/1.1 200 OK\r\n\r\n".as_slice(), &[0u8, 1, 2, 3, 255, 254, 0, 0, 9]].concat());
        assert_eq!(b, "[9 bytes, not text]");
    }

    #[test]
    fn bytes_survive_and_large_answers_are_cut() {
        let raw: Vec<u8> = (0..=255u8).cycle().take(5000).collect();
        assert_eq!(unpack(&pack(&raw)), raw);
        let (r, cut) = cut_response(resp("200 OK", &"x".repeat(5000)), 1000);
        assert!(cut && r.ends_with(b"xxx") && String::from_utf8_lossy(&r).starts_with("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nx") && r.len() < 1100);
        assert!(!cut_response(resp("200 OK", "x"), 1000).1);
    }

    #[test]
    fn what_counts_as_work() {
        assert!(private("findings") && private("finding.proof.3") && !private("organizer"));
        assert!(!is_work("finding.proof.3", "{}") && !is_work("findings", "{\"next\":4,\"list\":[]}") && is_work("findings", "{\"list\":[{\"id\":1}]}") && is_work("organizer", "[]"));
        // written by an older or newer version: unknown and missing fields are fine
        let s: Store = serde_json::from_str("{\"list\":[{\"id\":1,\"title\":\"a\",\"status\":\"not_a_bug\",\"new\":1}]}").unwrap();
        assert_eq!(s.list[0].status, Status::NotABug);
    }

    #[test]
    fn report_files() {
        let d = std::env::temp_dir().join(format!("belchy-report-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("my report.md");
        write_report(&f, "![a]({files}/1-1.png)", &[("1-1.png".into(), B64.encode(b"png"))]).unwrap();
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "![a](my%20report-files/1-1.png)");
        assert_eq!(std::fs::read(d.join("my report-files/1-1.png")).unwrap(), b"png");
        assert!(write_report(&f, "", &[("../x".into(), String::new())]).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
