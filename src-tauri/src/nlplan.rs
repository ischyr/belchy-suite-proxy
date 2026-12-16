//! Natural-language commands for the Ctrl+K palette.
//!
//! The user types an intent ("replay /api/orders/{id} as bob for ids 1–50", "find POSTs that
//! returned 500 after login"); the model turns it into a *plan* built only from a fixed vocabulary
//! of operations the UI knows how to run (History filter, Intruder setup, Repeater tab, Auth matrix
//! run, active checks, open a page). This module asks the model and then normalises its answer
//! strictly — unknown operations are dropped, every field is type-checked and bounded, account
//! names must exist — so the UI only ever shows (and, after one click, runs) a plan it can execute.
//! Requests and filters are resolved against the real history in the UI, never trusted from the
//! model. What the model sees: the intent, the current page, a masked summary of the current
//! request, endpoint templates (no parameter values) and test-account labels (no secrets).

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::watch;

use crate::engine::Engine;

const MAX_STEPS: usize = 6;
const MAX_NUMBERS: i64 = 10_000;
const MAX_LIST: usize = 500;
const LOCATIONS: &[&str] = &["path", "query", "body", "json", "cookie", "header"];
const ATTACKS: &[&str] = &["sniper", "battering", "pitchfork", "cluster"];

// ------------------------------------------------------------------------------------ plan types

#[derive(Serialize, Clone, Debug, Default, PartialEq)]
pub struct Anchor {
    pub method: String,
    pub path: String,
    /// "first" | "last" matching request
    pub which: String,
}

#[derive(Serialize, Clone, Debug, Default, PartialEq)]
pub struct Filter {
    pub methods: Vec<String>,
    /// exact status codes
    pub status: Vec<u16>,
    /// status classes 1–5 ("5xx")
    pub status_class: Vec<u8>,
    pub host: String,
    /// substring, or a template with {placeholders} that match one path segment
    pub path: String,
    /// free text, like the History search box
    pub text: String,
    pub mime: String,
    /// has a parameter with this name
    pub param: String,
    pub after: Option<Anchor>,
    pub before: Option<Anchor>,
    pub in_scope: bool,
}

#[derive(Serialize, Clone, Debug, Default, PartialEq)]
pub struct ReqRef {
    /// the request the user is looking at
    pub current: bool,
    pub method: String,
    pub host: String,
    pub path: String,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Position {
    pub location: String,
    pub name: String,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Payload {
    Numbers { from: i64, to: i64, step: i64 },
    List { items: Vec<String> },
}

#[derive(Serialize, Clone, Debug, Default, PartialEq)]
pub struct Step {
    pub op: String,
    pub why: String,
    pub filter: Option<Filter>,
    pub request: Option<ReqRef>,
    /// test account whose session the request is sent with ({{session:label}})
    #[serde(rename = "as")]
    pub as_account: String,
    pub positions: Vec<Position>,
    pub payloads: Vec<Payload>,
    pub attack: String,
    pub start: bool,
    pub page: String,
    pub limit: usize,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct Plan {
    pub summary: String,
    pub steps: Vec<Step>,
    /// the model needs more information instead of guessing
    pub question: String,
    /// what normalisation dropped or changed (shown under the plan)
    pub notes: Vec<String>,
}

#[derive(Serialize, Clone, Debug)]
pub struct PlanResult {
    pub plan: Plan,
    pub model: String,
    pub cached: bool,
}

#[derive(Deserialize, Clone, Debug, Default)]
pub struct AccountBrief {
    pub label: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub session: bool,
}

#[derive(Deserialize, Clone, Debug, Default)]
pub struct PlanContext {
    #[serde(default)]
    pub page: String,
    /// the current request's text (masked here before the model sees it)
    #[serde(default)]
    pub current: Option<String>,
    /// "GET shop.test /api/orders/{n}  ×12  200,403  #3–#88  params: page,sort"
    #[serde(default)]
    pub endpoints: Vec<String>,
    #[serde(default)]
    pub accounts: Vec<AccountBrief>,
    /// page ids the UI can open
    #[serde(default)]
    pub pages: Vec<String>,
}

// ------------------------------------------------------------------------------------ normalising

fn s(v: &Value, k: &str, max: usize) -> String {
    let t = match v.get(k) {
        Some(Value::String(x)) => x.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    };
    t.chars().take(max).collect()
}

fn b(v: &Value, k: &str) -> Option<bool> {
    match v.get(k) {
        Some(Value::Bool(x)) => Some(*x),
        Some(Value::String(x)) => match x.to_ascii_lowercase().as_str() {
            "true" | "yes" => Some(true),
            "false" | "no" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn i(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Value::String(x) => x.trim().parse().ok(),
        _ => None,
    }
}

/// A value or a list of values, as a list.
fn many(v: Option<&Value>) -> Vec<Value> {
    match v {
        Some(Value::Array(a)) => a.clone(),
        Some(Value::Null) | None => vec![],
        Some(x) => vec![x.clone()],
    }
}

fn anchor(v: Option<&Value>) -> Option<Anchor> {
    let v = v?;
    let (method, path, which) = match v {
        Value::String(p) => (String::new(), p.trim().to_string(), String::new()),
        Value::Object(_) => (s(v, "method", 10).to_ascii_uppercase(), s(v, "path", 200), s(v, "which", 8).to_ascii_lowercase()),
        _ => return None,
    };
    // "POST /login" written as one string
    let (method, path) = match path.split_once(' ') {
        Some((m, p)) if method.is_empty() && m.chars().all(|c| c.is_ascii_alphabetic()) && m.len() <= 10 => (m.to_ascii_uppercase(), p.trim().to_string()),
        _ => (method, path),
    };
    if path.is_empty() || !method.chars().all(|c| c.is_ascii_uppercase()) {
        return None;
    }
    Some(Anchor { method, path, which: if which == "last" { "last".into() } else { "first".into() } })
}

fn filter(v: &Value) -> Filter {
    let mut f = Filter::default();
    for m in many(v.get("methods").or_else(|| v.get("method"))) {
        if let Value::String(m) = m {
            let m = m.trim().to_ascii_uppercase();
            if !m.is_empty() && m.len() <= 10 && m.chars().all(|c| c.is_ascii_uppercase()) && !f.methods.contains(&m) && f.methods.len() < 8 {
                f.methods.push(m);
            }
        }
    }
    for st in many(v.get("status")).into_iter().chain(many(v.get("status_class"))) {
        let t = match &st {
            Value::String(x) => x.trim().to_ascii_lowercase(),
            Value::Number(n) => n.to_string(),
            _ => continue,
        };
        if let Some(c) = t.strip_suffix("xx").and_then(|c| c.parse::<u8>().ok()).or_else(|| t.parse::<u8>().ok().filter(|c| (1..=5).contains(c))) {
            if (1..=5).contains(&c) && !f.status_class.contains(&c) {
                f.status_class.push(c);
            }
        } else if let Ok(code) = t.parse::<u16>() {
            if (100..=599).contains(&code) && !f.status.contains(&code) && f.status.len() < 16 {
                f.status.push(code);
            }
        }
    }
    f.host = s(v, "host", 100);
    f.path = s(v, "path", 200);
    f.text = s(v, "text", 100);
    f.mime = s(v, "mime", 40);
    f.param = s(v, "param", 60);
    f.after = anchor(v.get("after"));
    f.before = anchor(v.get("before"));
    f.in_scope = b(v, "in_scope").unwrap_or(false);
    f
}

fn req_ref(v: Option<&Value>) -> Option<ReqRef> {
    match v? {
        Value::String(x) if x.trim().eq_ignore_ascii_case("current") => Some(ReqRef { current: true, ..Default::default() }),
        Value::String(x) => {
            let x = x.trim();
            let (m, p) = x.split_once(' ').filter(|(m, _)| m.chars().all(|c| c.is_ascii_alphabetic())).unwrap_or(("", x));
            Some(ReqRef { method: m.to_ascii_uppercase(), path: p.trim().chars().take(200).collect(), ..Default::default() }).filter(|r| r.path.starts_with('/'))
        }
        v @ Value::Object(_) => {
            if b(v, "current") == Some(true) || s(v, "ref", 20).eq_ignore_ascii_case("current") {
                return Some(ReqRef { current: true, ..Default::default() });
            }
            let r = ReqRef { current: false, method: s(v, "method", 10).to_ascii_uppercase(), host: s(v, "host", 100), path: s(v, "path", 200) };
            (r.path.starts_with('/') && r.method.chars().all(|c| c.is_ascii_uppercase())).then_some(r)
        }
        _ => None,
    }
}

fn payload(v: &Value, notes: &mut Vec<String>) -> Option<Payload> {
    if let Value::Array(items) = v {
        return payload(&json!({ "type": "list", "items": items }), notes);
    }
    let kind = s(v, "type", 12).to_ascii_lowercase();
    let kind = if kind.is_empty() { s(v, "kind", 12).to_ascii_lowercase() } else { kind };
    if kind == "numbers" || kind == "range" || (kind.is_empty() && v.get("from").is_some()) {
        let from = i(v.get("from")?)?;
        let mut to = v.get("to").and_then(i).unwrap_or(from);
        let step = v.get("step").and_then(i).unwrap_or(1).max(1);
        if to < from {
            return None;
        }
        if (to - from) / step + 1 > MAX_NUMBERS {
            to = from + (MAX_NUMBERS - 1) * step;
            notes.push(format!("Number range cut to {MAX_NUMBERS} payloads ({from}–{to})."));
        }
        return Some(Payload::Numbers { from, to, step });
    }
    let items: Vec<String> = many(v.get("items").or_else(|| v.get("values")))
        .into_iter()
        .filter_map(|x| match x {
            Value::String(t) => Some(t),
            Value::Number(n) => Some(n.to_string()),
            Value::Bool(b) => Some(b.to_string()),
            _ => None,
        })
        .filter(|t| t.len() <= 300 && !t.contains('\n'))
        .take(MAX_LIST)
        .collect();
    (!items.is_empty()).then_some(Payload::List { items })
}

/// Account label as the vault spells it, if it exists.
fn account(name: &str, accounts: &[AccountBrief]) -> Option<String> {
    let n = name.trim().trim_start_matches('@');
    accounts.iter().find(|a| a.label.eq_ignore_ascii_case(n)).map(|a| a.label.clone())
}

fn op_alias(op: &str) -> Option<&'static str> {
    Some(match op.trim().to_ascii_lowercase().replace([' ', '-'], "_").as_str() {
        "history_filter" | "filter" | "filter_history" | "history" | "search" => "history_filter",
        "intruder" | "intruder_setup" | "attack" => "intruder",
        "repeater" | "open_repeater" | "send_to_repeater" => "repeater",
        "auth_matrix" | "authmatrix" | "authz_matrix" => "auth_matrix",
        "active_checks" | "scan" | "active_scan" | "checks" => "active_checks",
        "open_page" | "navigate" | "open" | "page" => "open_page",
        _ => return None,
    })
}

/// Turns the model's JSON into a plan the UI can run; anything else is dropped with a note.
pub fn normalize(v: &Value, ctx: &PlanContext) -> Plan {
    let mut notes = Vec::new();
    let mut steps = Vec::new();
    let has_current = ctx.current.as_deref().is_some_and(|c| !c.trim().is_empty());
    for (n, sv) in many(v.get("steps")).iter().enumerate() {
        if steps.len() >= MAX_STEPS {
            notes.push(format!("Only the first {MAX_STEPS} steps are kept."));
            break;
        }
        let raw_op = s(sv, "op", 40);
        let Some(op) = op_alias(&raw_op) else {
            notes.push(format!("Step {}: “{}” is not something Belchy can run — dropped.", n + 1, raw_op));
            continue;
        };
        let mut st = Step { op: op.into(), why: s(sv, "why", 240), ..Default::default() };
        let who = s(sv, "as", 60);
        if !who.is_empty() {
            match account(&who, &ctx.accounts) {
                Some(l) => {
                    if !ctx.accounts.iter().any(|a| a.label == l && a.session) {
                        notes.push(format!("{l} has no captured session yet — log in as {l} through the proxy first, or the request goes out without credentials."));
                    }
                    st.as_account = l;
                }
                None => notes.push(format!("There is no test account named “{who}” — the step keeps the request's own session.")),
            }
        }
        match op {
            "history_filter" | "auth_matrix" | "active_checks" => {
                let f = sv.get("filter").map(filter).unwrap_or_default();
                st.filter = Some(f);
                let def = if op == "active_checks" { 10 } else { 100 };
                let cap = if op == "active_checks" { 50 } else { 500 };
                st.limit = sv.get("limit").and_then(i).map_or(def, |l| l.clamp(1, cap as i64) as usize);
                if op != "history_filter" && st.filter.as_ref() == Some(&Filter::default()) && !has_current {
                    notes.push(format!("Step {}: no filter given — it applies to the newest {} in-scope requests.", n + 1, st.limit));
                }
            }
            "intruder" | "repeater" => {
                st.request = req_ref(sv.get("request"));
                if st.request.is_none() {
                    if has_current {
                        st.request = Some(ReqRef { current: true, ..Default::default() });
                    } else {
                        notes.push(format!("Step {}: no request to use — dropped.", n + 1));
                        continue;
                    }
                }
                if op == "intruder" {
                    for p in many(sv.get("positions")).iter().take(4) {
                        let loc = s(p, "location", 10).to_ascii_lowercase();
                        let name = s(p, "name", 60);
                        if LOCATIONS.contains(&loc.as_str()) && !name.is_empty() {
                            st.positions.push(Position { location: loc, name });
                        }
                    }
                    for p in many(sv.get("payloads")).iter().take(4) {
                        if let Some(p) = payload(p, &mut notes) {
                            st.payloads.push(p);
                        }
                    }
                    if st.positions.is_empty() || st.payloads.is_empty() {
                        notes.push(format!("Step {}: Intruder needs a position and payloads — dropped.", n + 1));
                        continue;
                    }
                    let a = s(sv, "attack", 12).to_ascii_lowercase().replace("battering_ram", "battering").replace("cluster_bomb", "cluster");
                    st.attack = if ATTACKS.contains(&a.as_str()) { a } else if st.payloads.len() > 1 && st.positions.len() > 1 { "pitchfork".into() } else { "sniper".into() };
                    st.start = b(sv, "start").unwrap_or(true);
                } else {
                    st.start = b(sv, "send").or_else(|| b(sv, "start")).unwrap_or(false);
                }
            }
            "open_page" => {
                let p = s(sv, "page", 30).to_ascii_lowercase();
                if !ctx.pages.contains(&p) {
                    notes.push(format!("Step {}: no page called “{p}” — dropped.", n + 1));
                    continue;
                }
                st.page = p;
            }
            _ => unreachable!(),
        }
        steps.push(st);
    }
    Plan { summary: s(v, "summary", 200), steps, question: s(v, "question", 300), notes }
}

/// The JSON object inside the model's answer (bare, fenced, or with prose around it).
pub fn extract_json(text: &str) -> Option<Value> {
    let t = text.trim();
    if let Ok(v) = serde_json::from_str::<Value>(t) {
        return Some(v);
    }
    let start = t.find('{')?;
    let end = t.rfind('}')?;
    serde_json::from_str(&t[start..=end]).ok()
}

// ------------------------------------------------------------------------------------ the model call

fn system_prompt() -> String {
    format!(
        r#"You turn a penetration tester's one-line intent into a plan for Belchy, an intercepting proxy (like Burp Suite).
Answer with ONE JSON object only:
{{"summary": "<one sentence: what the plan does>", "steps": [<step>, …], "question": "<only if you cannot plan without asking>"}}

Steps — use ONLY these ops (at most {MAX_STEPS} steps):
- {{"op":"history_filter","filter":<filter>,"why":"…"}}  show matching requests in HTTP History
- {{"op":"intruder","request":<request>,"as":"<account>","positions":[{{"location":"path|query|body|json|cookie|header","name":"<param or {{placeholder}} name>"}}],"payloads":[{{"type":"numbers","from":1,"to":50,"step":1}} | {{"type":"list","items":["a","b"]}}],"attack":"sniper|battering|pitchfork|cluster","start":true,"why":"…"}}
- {{"op":"repeater","request":<request>,"as":"<account>","send":true|false,"why":"…"}}  open the request in a Repeater tab
- {{"op":"auth_matrix","filter":<filter>,"limit":100,"why":"…"}}  replay matching requests as every test account (finds broken access control)
- {{"op":"active_checks","filter":<filter>,"limit":10,"why":"…"}}  run the active scanner on matching requests
- {{"op":"open_page","page":"<page id>","why":"…"}}

<request> = "current" (the request the user is looking at) or {{"method":"GET","host":"…","path":"/api/orders/{{id}}"}} — use a {{placeholder}} for a path segment that varies. Only use endpoints from the index below; never invent hosts.
<filter> = {{"methods":["POST"],"status":[500],"status_class":[5],"host":"…","path":"/api/","text":"…","mime":"json","param":"id","after":{{"method":"POST","path":"/login","which":"first|last"}},"before":{{…}},"in_scope":true}} — every field optional; "after"/"before" pick requests after/before the first (or last) request matching that method + path.
"as": a test-account label from the list (its logged-in session replaces the request's cookies / Authorization). Leave it out to keep the request's own session.

Rules: plan exactly what was asked, nothing more. Prefer one step. If the intent is ambiguous (e.g. two endpoints fit, or an account does not exist), still plan the most likely reading and say so in "summary", or ask in "question" with no steps. Nothing destructive: never plan mass DELETE requests. No prose outside the JSON."#
    )
}

fn user_message(query: &str, ctx: &PlanContext) -> String {
    let mut u = format!("Intent: {}\n\nCurrent page: {}\n", query.trim(), if ctx.page.is_empty() { "-" } else { &ctx.page });
    if let Some(c) = ctx.current.as_deref().filter(|c| !c.trim().is_empty()) {
        u.push_str(&format!("Current request (masked):\n<request>\n{}\n</request>\n", crate::assistant::clip(&crate::autopilot::masked_request(c), 1800)));
    } else {
        u.push_str("Current request: none\n");
    }
    u.push_str("\nTest accounts: ");
    if ctx.accounts.is_empty() {
        u.push_str("none\n");
    } else {
        let a: Vec<String> = ctx.accounts.iter().take(30).map(|a| format!("{}{}{}", a.label, if a.role.is_empty() { String::new() } else { format!(" ({})", a.role) }, if a.session { "" } else { " [no session]" })).collect();
        u.push_str(&a.join(", "));
        u.push('\n');
    }
    u.push_str(&format!("Pages: {}\n", ctx.pages.iter().take(60).cloned().collect::<Vec<_>>().join(", ")));
    u.push_str("\nEndpoint index (method host path-template ×count statuses ids params):\n");
    for e in ctx.endpoints.iter().take(200) {
        u.push_str(&e.chars().take(300).collect::<String>());
        u.push('\n');
    }
    if ctx.endpoints.is_empty() {
        u.push_str("(no traffic yet)\n");
    }
    crate::vault::mask(&u)
}

fn cache_key(query: &str, ctx: &PlanContext) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(query.trim().to_lowercase());
    h.update(ctx.page.as_bytes());
    h.update(ctx.current.as_deref().unwrap_or("").as_bytes());
    for e in &ctx.endpoints {
        h.update(e.as_bytes());
    }
    for a in &ctx.accounts {
        h.update(format!("{}|{}|{}", a.label, a.role, a.session));
    }
    format!("nlplan|{:x}", h.finalize())
}

pub async fn plan(eng: &Arc<Engine>, query: &str, ctx: &PlanContext, fresh: bool) -> anyhow::Result<PlanResult> {
    if query.trim().len() < 3 {
        anyhow::bail!("Type what you want to do first.");
    }
    let ai = crate::assistant::Ai::for_job(eng, crate::aiuse::Job::Chat).map_err(|_| anyhow::anyhow!("No AI model configured — set one up on the Assistant page."))?;
    let key = cache_key(query, ctx);
    if !fresh {
        if let Some(c) = eng.ai_usage.cache_get(crate::aiuse::Job::Chat, &key) {
            if let Some(v) = extract_json(&c) {
                let p = normalize(&v, ctx);
                if !p.steps.is_empty() || !p.question.is_empty() {
                    return Ok(PlanResult { plan: p, model: ai.model().to_string(), cached: true });
                }
            }
        }
    }
    let (_tx, mut rx) = watch::channel(false);
    let mut body = json!({ "messages": [{ "role": "system", "content": system_prompt() }, { "role": "user", "content": user_message(query, ctx) }], "stream": true, "temperature": 0.1 });
    let turn = match ai.chat(eng, body.clone(), None, &mut rx).await {
        Ok(t) => t,
        Err(e) if format!("{e:#}").to_lowercase().contains("temperature") => {
            body.as_object_mut().map(|o| o.remove("temperature"));
            ai.chat(eng, body, None, &mut rx).await?
        }
        Err(e) => return Err(e),
    };
    let v = extract_json(&turn.content).ok_or_else(|| anyhow::anyhow!("The model didn't answer with a plan. Try rephrasing, or pick a stronger model for chat jobs."))?;
    let p = normalize(&v, ctx);
    if p.steps.is_empty() && p.question.is_empty() {
        let why = p.notes.first().cloned().unwrap_or_default();
        anyhow::bail!("The model's plan had nothing Belchy can run. {why}");
    }
    eng.ai_usage.cache_put(crate::aiuse::Job::Chat, &key, turn.content.clone());
    Ok(PlanResult { plan: p, model: ai.model().to_string(), cached: false })
}

// ------------------------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> PlanContext {
        PlanContext {
            page: "history".into(),
            current: None,
            endpoints: vec![],
            accounts: vec![AccountBrief { label: "bob".into(), role: "user".into(), session: true }, AccountBrief { label: "Admin".into(), role: "admin".into(), session: false }],
            pages: vec!["history".into(), "intruder".into(), "authmatrix".into()],
        }
    }

    #[test]
    fn intruder_plan_from_the_example() {
        let v = extract_json(r#"Sure!
```json
{"summary":"Replay order ids 1-50 as bob","steps":[{"op":"intruder","request":{"method":"get","path":"/api/orders/{id}"},"as":"Bob","positions":[{"location":"path","name":"id"}],"payloads":[{"type":"numbers","from":1,"to":"50"}]}]}
```"#).unwrap();
        let p = normalize(&v, &ctx());
        assert_eq!(p.steps.len(), 1, "{:?}", p.notes);
        let s = &p.steps[0];
        assert_eq!(s.op, "intruder");
        assert_eq!(s.as_account, "bob");
        assert_eq!(s.request, Some(ReqRef { current: false, method: "GET".into(), host: String::new(), path: "/api/orders/{id}".into() }));
        assert_eq!(s.positions, vec![Position { location: "path".into(), name: "id".into() }]);
        assert_eq!(s.payloads, vec![Payload::Numbers { from: 1, to: 50, step: 1 }]);
        assert_eq!(s.attack, "sniper");
        assert!(s.start);
        assert!(p.notes.is_empty(), "{:?}", p.notes);
    }

    #[test]
    fn history_filter_from_the_example() {
        let v = json!({"summary":"POSTs answered 500 after login","steps":[{"op":"filter","filter":{"method":"post","status":["500"],"after":"POST /login"}}]});
        let p = normalize(&v, &ctx());
        let f = p.steps[0].filter.clone().unwrap();
        assert_eq!(p.steps[0].op, "history_filter");
        assert_eq!(f.methods, vec!["POST"]);
        assert_eq!(f.status, vec![500]);
        assert_eq!(f.after, Some(Anchor { method: "POST".into(), path: "/login".into(), which: "first".into() }));
        // "5xx" is a class, 404 a code, junk dropped
        let f = filter(&json!({"status":["5xx", 404, "abc", 999], "methods":["GET","DROP TABLE"]}));
        assert_eq!((f.status_class, f.status, f.methods), (vec![5], vec![404], vec!["GET".to_string()]));
    }

    #[test]
    fn unsafe_or_unknown_parts_are_dropped() {
        let v = json!({"steps":[
            {"op":"delete_everything"},
            {"op":"open_page","page":"nope"},
            {"op":"intruder","request":"current","positions":[{"location":"path","name":"id"}],"payloads":[]},
            {"op":"repeater","request":"GET /api/me","as":"mallory"},
            {"op":"intruder","request":"GET /a/{n}","as":"admin","positions":[{"location":"query","name":"n"},{"location":"evil","name":"x"}],"payloads":[{"type":"numbers","from":1,"to":1000000}]},
            {"op":"auth_matrix","limit":99999},
            {"op":"open_page","page":"authmatrix"},
            {"op":"history_filter"}
        ]});
        let p = normalize(&v, &ctx());
        let ops: Vec<&str> = p.steps.iter().map(|s| s.op.as_str()).collect();
        assert_eq!(ops, vec!["repeater", "intruder", "auth_matrix", "open_page", "history_filter"], "{:?}", p.notes);
        assert_eq!(p.steps[0].as_account, "", "unknown account is not used");
        assert_eq!(p.steps[1].as_account, "Admin");
        assert_eq!(p.steps[1].positions.len(), 1);
        assert_eq!(p.steps[1].payloads, vec![Payload::Numbers { from: 1, to: MAX_NUMBERS, step: 1 }]);
        assert_eq!(p.steps[2].limit, 500);
        // more than six runnable steps are cut
        let seven = json!({"steps": vec![json!({"op":"open_page","page":"history"}); 7]});
        assert!(normalize(&seven, &ctx()).notes.iter().any(|n| n.contains("first 6 steps")));
        let all = p.notes.join(" | ");
        for want in ["delete_everything", "no page called", "needs a position and payloads", "no test account named “mallory”", "Admin has no captured session", "cut to 10000", "no filter given"] {
            assert!(all.contains(want), "missing note {want:?} in {all}");
        }
    }

    #[test]
    fn current_request_is_the_default() {
        let mut c = ctx();
        c.current = Some("GET /x?id=1 HTTP/1.1\nHost: a\nCookie: sid=SECRET\n\n".into());
        let p = normalize(&json!({"steps":[{"op":"repeater","send":"yes"},{"op":"intruder","positions":[{"location":"query","name":"id"}],"payloads":[["1","2"]]}]}), &c);
        assert_eq!(p.steps[0].request, Some(ReqRef { current: true, ..Default::default() }));
        assert!(p.steps[0].start);
        assert_eq!(p.steps[1].payloads, vec![Payload::List { items: vec!["1".into(), "2".into()] }]);
        // the model never sees the cookie value
        let u = user_message("replay this", &c);
        assert!(!u.contains("SECRET") && u.contains("bob (user)") && u.contains("Admin (admin) [no session]"), "{u}");
    }

    #[test]
    fn question_only_answer_is_kept() {
        let p = normalize(&json!({"summary":"","steps":[],"question":"Which orders endpoint — /api/orders or /api/v2/orders?"}), &ctx());
        assert!(p.steps.is_empty() && p.question.starts_with("Which orders"));
    }
}
