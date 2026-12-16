//! Evidence snapshots — one click turns a response into a PNG for the report.
//!
//! Two styles:
//! * **page** — the response body rendered as a browser shows it (headless Chrome / Edge, relative
//!   resources resolved against the request URL via `<base href>`), optionally with a caption bar
//!   (method, URL, status, time) and the payload highlighted where it landed on the page;
//! * **http** — a clean, light "evidence card" of the exact request and response (headers + body,
//!   payload highlighted), for API / JSON / header findings that have nothing visual to render.
//!
//! PNGs are written to `<data>/evidence/` (they outlive the in-memory issue list) and linked to the
//! finding they document. Rendering runs in a throw-away headless profile, never through the proxy,
//! so a snapshot adds nothing to History.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::cdp::{Cdp, Headless};
use crate::http::{decode_body, split_head, Head, Target};

/// Tallest full-page capture (px); longer pages are cut here.
const MAX_HEIGHT: u32 = 12_000;
const MAX_REQ_TEXT: usize = 8_000;
const MAX_RESP_TEXT: usize = 30_000;

#[derive(Deserialize, Clone)]
#[serde(default)]
pub struct SnapOpts {
    /// "page" | "http"
    pub mode: String,
    pub width: u32,
    pub height: u32,
    pub full_page: bool,
    /// text to highlight (payload / marker); empty = none
    pub highlight: String,
    /// page mode: let the page load its CSS / images / scripts from the site
    pub load_resources: bool,
    /// page mode: a caption bar (method, URL, status, time) above the page
    pub caption: bool,
}

impl Default for SnapOpts {
    fn default() -> Self {
        Self { mode: "page".into(), width: 1280, height: 800, full_page: true, highlight: String::new(), load_resources: true, caption: true }
    }
}

#[derive(Serialize, Clone, Debug)]
pub struct Snapshot {
    pub id: u64,
    pub issue_id: Option<u64>,
    pub entry_id: Option<u64>,
    /// absolute path of the PNG
    pub file: String,
    /// "page" | "http" (what was actually rendered)
    pub mode: String,
    pub url: String,
    pub status: Option<u16>,
    pub title: String,
    pub width: u32,
    pub height: u32,
    pub bytes: u64,
    pub time: u64,
    /// e.g. "page is not HTML — captured as an HTTP evidence card"
    pub note: String,
}

static LIST: Mutex<Vec<Snapshot>> = Mutex::new(Vec::new());
static SEQ: AtomicU64 = AtomicU64::new(1);

fn list() -> std::sync::MutexGuard<'static, Vec<Snapshot>> {
    LIST.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn all(issue_id: Option<u64>) -> Vec<Snapshot> {
    let mut v: Vec<Snapshot> = list().iter().filter(|s| issue_id.is_none() || s.issue_id == issue_id).cloned().collect();
    v.reverse();
    v
}

pub fn get(id: u64) -> Option<Snapshot> {
    list().iter().find(|s| s.id == id).cloned()
}

/// Number of snapshots per issue id (for the issues table).
pub fn counts() -> std::collections::HashMap<u64, usize> {
    let mut m = std::collections::HashMap::new();
    for s in list().iter() {
        if let Some(i) = s.issue_id {
            *m.entry(i).or_insert(0) += 1;
        }
    }
    m
}

/// Forgets a snapshot and deletes its PNG.
pub fn delete(id: u64) -> bool {
    let mut l = list();
    let Some(i) = l.iter().position(|s| s.id == id) else { return false };
    let s = l.remove(i);
    let _ = std::fs::remove_file(&s.file);
    true
}

/// Links a snapshot to a (different) issue.
pub fn attach(id: u64, issue_id: Option<u64>) -> Option<Snapshot> {
    let mut l = list();
    let s = l.iter_mut().find(|s| s.id == id)?;
    s.issue_id = issue_id;
    Some(s.clone())
}

pub fn dir(data_dir: &Path) -> PathBuf {
    data_dir.join("evidence")
}

// ---------------------------------------------------------------------------- HTML builders

pub(crate) fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 16);
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

/// Escapes `text` and wraps every (case-insensitive) occurrence of `needle` in `<mark>`.
pub(crate) fn esc_mark(text: &str, needle: &str) -> String {
    if needle.is_empty() {
        return esc(text);
    }
    let lt = text.to_lowercase();
    let ln = needle.to_lowercase();
    // lower-casing can change byte lengths for some scripts; fall back to no highlight then
    if lt.len() != text.len() || ln.len() != needle.len() {
        return esc(text);
    }
    let mut out = String::with_capacity(text.len() + 64);
    let mut i = 0;
    while let Some(off) = lt[i..].find(&ln) {
        let s = i + off;
        let e = s + needle.len();
        if !text.is_char_boundary(s) || !text.is_char_boundary(e) {
            break;
        }
        out.push_str(&esc(&text[i..s]));
        out.push_str("<mark>");
        out.push_str(&esc(&text[s..e]));
        out.push_str("</mark>");
        i = e;
    }
    out.push_str(&esc(&text[i..]));
    out
}

fn clip(s: String, max: usize) -> (String, bool) {
    if s.len() <= max {
        return (s, false);
    }
    let mut i = max;
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    (s[..i].to_string(), true)
}

/// Request / response as readable text (body decoded, JSON pretty-printed).
fn message_text(raw: &[u8], max: usize) -> (String, bool) {
    let bs = split_head(raw);
    let head = Head::parse(&raw[..bs]);
    let (body, _) = decode_body(&head, &raw[bs..]);
    let head_text = String::from_utf8_lossy(&raw[..bs]).replace("\r\n", "\n");
    let ct = head.get("content-type").unwrap_or("").to_ascii_lowercase();
    let first = body.iter().find(|b| !b.is_ascii_whitespace()).copied();
    let body_text = if (ct.contains("json") || matches!(first, Some(b'{') | Some(b'['))) && body.len() < 4 * 1024 * 1024 {
        serde_json::from_slice::<serde_json::Value>(&body).ok().and_then(|v| serde_json::to_string_pretty(&v).ok()).unwrap_or_else(|| String::from_utf8_lossy(&body).into_owned())
    } else if body.iter().take(4096).filter(|b| **b == 0).count() > 0 {
        format!("[{} bytes of binary data]", body.len())
    } else {
        String::from_utf8_lossy(&body).into_owned()
    };
    clip(head_text + &body_text, max)
}

pub struct Ctx<'a> {
    pub target: &'a Target,
    pub request: &'a [u8],
    pub response: Option<&'a [u8]>,
    pub time_ms: u64,
    pub title: &'a str,
}

fn request_url(c: &Ctx) -> (String, String) {
    let (m, p, q) = crate::http::request_line_parts(c.request);
    let url = format!("{}{}{}", c.target.origin(), if p.is_empty() { "/" } else { &p }, if q.is_empty() { String::new() } else { format!("?{q}") });
    (if m.is_empty() { "GET".into() } else { m }, url)
}

fn when(ms: u64) -> String {
    let t = time::OffsetDateTime::from_unix_timestamp_nanos(ms as i128 * 1_000_000).unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC", t.year(), t.month() as u8, t.day(), t.hour(), t.minute(), t.second())
}

/// The light, print-friendly request/response evidence card.
pub(crate) fn evidence_html(c: &Ctx, highlight: &str, width: u32) -> String {
    let (method, url) = request_url(c);
    let status = c.response.map(crate::http::status_of).filter(|s| *s > 0);
    let (req, req_cut) = message_text(c.request, MAX_REQ_TEXT);
    let resp = c.response.map(|r| message_text(r, MAX_RESP_TEXT));
    let status_cls = match status {
        Some(s) if s >= 500 => "s5",
        Some(s) if s >= 400 => "s4",
        Some(s) if s >= 300 => "s3",
        Some(_) => "s2",
        None => "s0",
    };
    let mut h = String::new();
    h.push_str(&format!(r#"<!doctype html><html><head><meta charset="utf-8"><style>
*{{box-sizing:border-box}}body{{margin:0;background:#fff;color:#1d2330;font:13px/1.45 "Segoe UI",system-ui,sans-serif;width:{width}px}}
.top{{padding:14px 20px 12px;border-bottom:1px solid #d9dde5;background:#f6f7f9}}
.title{{font-size:15px;font-weight:650;margin:0 0 6px}}
.line{{display:flex;gap:10px;align-items:center;flex-wrap:wrap;font:12.5px Consolas,"Cascadia Mono",monospace}}
.m{{font-weight:700;color:#3949ab}}.u{{word-break:break-all}}
.st{{font-weight:700;padding:1px 8px;border-radius:9px;font-family:"Segoe UI",sans-serif;font-size:11.5px}}
.s2{{background:#e3f4e8;color:#1e7a3c}}.s3{{background:#e6eefc;color:#2f5bb7}}.s4{{background:#fdf0dc;color:#a15c00}}.s5,.s0{{background:#fde4e4;color:#b42318}}
.meta{{color:#69707d;font-size:11.5px;margin-top:6px}}
.sec{{padding:12px 20px 4px}}.lab{{font-size:10.5px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:#69707d;margin-bottom:6px}}
pre{{margin:0 0 10px;padding:10px 12px;border:1px solid #d9dde5;border-radius:6px;background:#fbfbfc;font:12px/1.5 Consolas,"Cascadia Mono",monospace;white-space:pre-wrap;word-break:break-all}}
mark{{background:#ffe066;color:#000;outline:2px solid #e8590c;border-radius:2px}}
.cut{{color:#69707d;font-style:italic;font-size:11.5px;margin:-4px 0 10px}}
.foot{{padding:6px 20px 12px;color:#9aa0aa;font-size:10.5px}}
</style></head><body>"#));
    h.push_str("<div class=\"top\">");
    if !c.title.is_empty() {
        h.push_str(&format!("<div class=\"title\">{}</div>", esc(c.title)));
    }
    h.push_str(&format!("<div class=\"line\"><span class=\"m\">{}</span><span class=\"u\">{}</span>", esc(&method), esc_mark(&url, highlight)));
    if let Some(s) = status {
        h.push_str(&format!("<span class=\"st {status_cls}\">{s}</span>"));
    }
    h.push_str(&format!("</div><div class=\"meta\">Captured {}{}</div></div>", esc(&when(c.time_ms)), if highlight.is_empty() { String::new() } else { format!(" · highlighted: <mark>{}</mark>", esc(highlight)) }));
    h.push_str(&format!("<div class=\"sec\"><div class=\"lab\">Request</div><pre>{}</pre>{}</div>", esc_mark(&req, highlight), if req_cut { "<div class=\"cut\">… request truncated</div>" } else { "" }));
    match resp {
        Some((t, cut)) => h.push_str(&format!("<div class=\"sec\"><div class=\"lab\">Response</div><pre>{}</pre>{}</div>", esc_mark(&t, highlight), if cut { "<div class=\"cut\">… response truncated</div>" } else { "" })),
        None => h.push_str("<div class=\"sec\"><div class=\"lab\">Response</div><div class=\"cut\">No response was recorded for this request.</div></div>"),
    }
    h.push_str("<div class=\"foot\">Belchy evidence snapshot</div></body></html>");
    h
}

/// What the page-mode render should show: Some(html with <base>) or None when not HTML/image.
fn page_html(c: &Ctx) -> Option<String> {
    let raw = c.response?;
    let bs = split_head(raw);
    let head = Head::parse(&raw[..bs]);
    let (body, _) = decode_body(&head, &raw[bs..]);
    let ct = head.get("content-type").unwrap_or("").to_ascii_lowercase();
    let t = body.iter().position(|b| !b.is_ascii_whitespace()).map(|i| &body[i..]).unwrap_or(&[]);
    let lead = String::from_utf8_lossy(&t[..t.len().min(64)]).to_ascii_lowercase();
    let looks_html = ct.contains("html") || lead.starts_with("<!doctype html") || lead.starts_with("<html") || (ct.is_empty() && lead.starts_with('<'));
    if ct.starts_with("image/") {
        let mime = ct.split(';').next().unwrap_or("image/png").trim().to_string();
        let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &body);
        return Some(format!("<!doctype html><html><body style=\"margin:0;background:#eee\"><img src=\"data:{mime};base64,{b64}\" style=\"display:block;max-width:100%\"></body></html>"));
    }
    if !looks_html || body.iter().all(|b| b.is_ascii_whitespace()) {
        return None;
    }
    let (_, url) = request_url(c);
    Some(String::from_utf8_lossy(&crate::render::inject_base(body, &url)).into_owned())
}

/// Up to `max` lines of `text` that contain `needle` (case-insensitive), each cut to a window
/// around the first hit — shown when the payload is in the page source but not visible on screen
/// (an attribute in <head>, a script, a comment…).
pub(crate) fn source_hits(text: &str, needle: &str, max: usize) -> Vec<String> {
    let n = needle.to_lowercase();
    if n.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for line in text.lines() {
        let lower = line.to_lowercase();
        // to_lowercase can change byte lengths (rare non-ASCII); fall back to the whole line then
        let Some(at) = lower.find(&n) else { continue };
        let chars: Vec<char> = line.chars().collect();
        let start_c = if lower.len() == line.len() { line[..at].chars().count() } else { 0 };
        let from = start_c.saturating_sub(70);
        let to = (start_c + needle.chars().count() + 70).min(chars.len());
        let mut w: String = chars[from..to].iter().collect::<String>().trim().to_string();
        if from > 0 {
            w = format!("…{w}");
        }
        if to < chars.len() {
            w.push('…');
        }
        out.push(w);
        if out.len() >= max {
            break;
        }
    }
    out
}

/// Script run in page mode before the capture: caption bar + highlight of the payload.
fn page_script(c: &Ctx, opts: &SnapOpts) -> String {
    let (method, url) = request_url(c);
    let status = c.response.map(crate::http::status_of).filter(|s| *s > 0).map(|s| s.to_string()).unwrap_or_default();
    let src = c
        .response
        .map(|raw| {
            let bs = split_head(raw);
            let head = Head::parse(&raw[..bs]);
            let (body, _) = decode_body(&head, &raw[bs..]);
            source_hits(&String::from_utf8_lossy(&body), &opts.highlight, 3)
        })
        .unwrap_or_default();
    format!(
        r#"(() => {{
  const hl = {hl}, cap = {cap}, src = {src};
  let found = 0, visible = 0;
  const shown = (el) => {{ const r = el.getBoundingClientRect(); return r.width > 0 && r.height > 0; }};
  if (hl) {{
    const needle = hl.toLowerCase();
    const walker = document.createTreeWalker(document.body || document.documentElement, NodeFilter.SHOW_TEXT);
    const nodes = [], marks = [];
    while (walker.nextNode()) nodes.push(walker.currentNode);
    for (const n of nodes) {{
      const p = n.parentNode; if (!p || /^(SCRIPT|STYLE|NOSCRIPT|TEXTAREA)$/.test(p.nodeName)) continue;
      let t = n.nodeValue, i = t.toLowerCase().indexOf(needle);
      if (i < 0) continue;
      const frag = document.createDocumentFragment();
      while (i >= 0) {{
        frag.append(t.slice(0, i));
        const m = document.createElement('mark');
        m.setAttribute('style', 'background:#ffe066!important;color:#000!important;outline:2px solid #e8590c!important;border-radius:2px');
        m.textContent = t.slice(i, i + hl.length); frag.append(m); found++; marks.push(m);
        t = t.slice(i + hl.length); i = t.toLowerCase().indexOf(needle);
      }}
      frag.append(t); p.replaceChild(frag, n);
    }}
    // the payload may sit in an attribute (href, src, value…) — outline those elements
    for (const el of document.querySelectorAll('*')) {{
      for (const a of el.attributes || []) {{
        if (a.value && a.value.toLowerCase().includes(needle)) {{ el.style.setProperty('outline', '3px solid #e8590c', 'important'); el.style.setProperty('outline-offset', '1px', 'important'); found++; if (shown(el)) visible++; break; }}
      }}
    }}
    visible += marks.filter(shown).length;
  }}
  // in the source but nothing on screen shows it (a <link>/<meta> in <head>, a script, a comment):
  // put the source lines on the image so the evidence still shows the reflection
  if (hl && !visible && src.length && document.body) {{
    const box = document.createElement('div');
    box.setAttribute('style', 'all:initial;display:block;box-sizing:border-box;width:100%;padding:8px 14px 10px;background:#fff8db;color:#1d2330;font:12px/1.5 Consolas,monospace;border-bottom:2px solid #e8590c;position:relative;z-index:2147483647;word-break:break-all;white-space:pre-wrap');
    const lab = document.createElement('div');
    lab.setAttribute('style', 'all:initial;display:block;font:700 11px/1.6 Segoe UI,system-ui,sans-serif;color:#a15c00;text-transform:uppercase;letter-spacing:.04em');
    lab.textContent = 'Not visible on the rendered page — in the page source:';
    box.append(lab);
    const needle = hl.toLowerCase();
    for (const line of src) {{
      const d = document.createElement('div');
      d.setAttribute('style', 'all:initial;display:block;font:inherit;color:inherit;white-space:pre-wrap;word-break:break-all');
      let t = line, i = t.toLowerCase().indexOf(needle);
      while (i >= 0) {{
        d.append(t.slice(0, i));
        const m = document.createElement('mark');
        m.setAttribute('style', 'all:initial;font:inherit;background:#ffe066;color:#000;outline:2px solid #e8590c;border-radius:2px');
        m.textContent = t.slice(i, i + hl.length); d.append(m);
        t = t.slice(i + hl.length); i = t.toLowerCase().indexOf(needle);
      }}
      d.append(t);
      box.append(d);
    }}
    document.body.insertBefore(box, document.body.firstChild);
  }}
  if (cap && document.body) {{
    const bar = document.createElement('div');
    bar.setAttribute('style', 'all:initial;display:block;box-sizing:border-box;width:100%;padding:8px 14px;background:#1d2330;color:#e9ecf2;font:12px/1.4 Consolas,monospace;border-bottom:3px solid #e8590c;position:relative;z-index:2147483647;word-break:break-all');
    const s = (txt, st) => {{ const e = document.createElement('span'); e.setAttribute('style', 'all:initial;font:inherit;color:inherit;' + (st || '')); e.textContent = txt; return e; }};
    bar.append(s({method} + ' ', 'font-weight:700;color:#9fb4ff'), s({url}), s({status} ? '   ' + {status} : '', 'font-weight:700;color:#ffd08a'), s('   ' + {when}, 'color:#9aa0aa'));
    if (hl) bar.append(s('   highlighted: ' + hl + (visible ? '' : found || src.length ? ' (only in the page source)' : ' (not found)'), 'color:#ffe066'));
    document.body.insertBefore(bar, document.body.firstChild);
  }}
  return found;
}})()"#,
        hl = serde_json::to_string(&opts.highlight).unwrap_or_default(),
        src = serde_json::to_string(&src).unwrap_or_else(|_| "[]".into()),
        cap = opts.caption,
        method = serde_json::to_string(&method).unwrap_or_default(),
        url = serde_json::to_string(&url).unwrap_or_default(),
        status = serde_json::to_string(&status).unwrap_or_default(),
        when = serde_json::to_string(&when(c.time_ms)).unwrap_or_default(),
    )
}

fn slug(s: &str) -> String {
    let mut o = String::new();
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            o.push(ch.to_ascii_lowercase());
        } else if !o.ends_with('-') {
            o.push('-');
        }
        if o.len() >= 48 {
            break;
        }
    }
    let o = o.trim_matches('-').to_string();
    if o.is_empty() { "snapshot".into() } else { o }
}

/// Loads `html` in a headless browser and returns PNG bytes + (width, height).
async fn shoot(work: &Path, html: &str, opts: &SnapOpts, block_network: bool, script: Option<String>) -> Result<(Vec<u8>, u32, u32)> {
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    std::fs::create_dir_all(work)?;
    let page = work.join(format!("page-{id}.html"));
    std::fs::write(&page, html)?;
    let width = opts.width.clamp(320, 3840);
    let height = opts.height.clamp(240, 4000);
    let mut b = Headless::launch(&work.join(format!("profile-{id}")), width, height, block_network).await?;
    let res = async {
        let ws = b.page_ws().await?;
        let mut cdp = Cdp::connect(&ws).await?;
        cdp.call("Page.enable", json!({})).await?;
        cdp.call("Emulation.setDeviceMetricsOverride", json!({ "width": width, "height": height, "deviceScaleFactor": 1, "mobile": false })).await?;
        let url = format!("file:///{}", page.display().to_string().replace('\\', "/").trim_start_matches('/'));
        cdp.call("Page.navigate", json!({ "url": url })).await?;
        let loaded = cdp.wait_event("Page.loadEventFired", Duration::from_secs(15)).await;
        // web fonts / late layout; a page that never fires load is still captured as it stands
        tokio::time::sleep(Duration::from_millis(if loaded { 500 } else { 200 })).await;
        if let Some(js) = script {
            let _ = cdp.call_timeout("Runtime.evaluate", json!({ "expression": js, "returnByValue": true }), Duration::from_secs(10)).await;
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        let mut h = height;
        if opts.full_page {
            let m = cdp.call("Page.getLayoutMetrics", json!({})).await?;
            let css = m.get("cssContentSize").or_else(|| m.get("contentSize"));
            if let Some(ch) = css.and_then(|c| c.get("height")).and_then(|x| x.as_f64()) {
                h = (ch.ceil() as u32).clamp(240, MAX_HEIGHT);
            }
        }
        let shot = cdp
            .call_timeout(
                "Page.captureScreenshot",
                json!({ "format": "png", "captureBeyondViewport": opts.full_page, "clip": { "x": 0, "y": 0, "width": width, "height": h, "scale": 1 } }),
                Duration::from_secs(45),
            )
            .await?;
        let data = shot.get("data").and_then(|d| d.as_str()).ok_or_else(|| anyhow!("the browser returned no image"))?;
        let png = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, data)?;
        Ok::<_, anyhow::Error>((png, width, h))
    }
    .await;
    b.close().await;
    let _ = std::fs::remove_file(&page);
    res
}

/// Work folders left by a Belchy that was killed mid-capture. Only stale ones (6 h+) are removed,
/// so another running instance's capture is never touched.
fn sweep_stale_work() {
    static DONE: std::sync::Once = std::sync::Once::new();
    DONE.call_once(|| {
        let Ok(rd) = std::fs::read_dir(std::env::temp_dir()) else { return };
        let mine = format!("belchy-snap-{}", std::process::id());
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if !name.starts_with("belchy-snap-") || name == mine {
                continue;
            }
            let old = e.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).is_some_and(|d| d > Duration::from_secs(6 * 3600));
            if old {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
    });
}

/// Renders `c` per `opts`, saves the PNG under `<data>/evidence/` and records it.
pub async fn capture(data_dir: &Path, c: &Ctx<'_>, opts: &SnapOpts, issue_id: Option<u64>, entry_id: Option<u64>) -> Result<Snapshot> {
    let evdir = dir(data_dir);
    // throw-away browser profile + page file: the OS temp folder, never the evidence folder
    sweep_stale_work();
    let work = std::env::temp_dir().join(format!("belchy-snap-{}", std::process::id()));
    let mut note = String::new();
    let mut mode = if opts.mode == "http" { "http" } else { "page" };
    let page = if mode == "page" { page_html(c) } else { None };
    if mode == "page" && page.is_none() {
        note = if c.response.is_none() { "no response recorded — captured as an HTTP evidence card".into() } else { "the response is not an HTML page — captured as an HTTP evidence card".into() };
        mode = "http";
    }
    let (png, w, h) = match (mode, page) {
        ("page", Some(html)) => shoot(&work, &html, opts, !opts.load_resources, Some(page_script(c, opts))).await?,
        _ => {
            let html = evidence_html(c, &opts.highlight, opts.width.clamp(480, 2400));
            let mut o = opts.clone();
            o.full_page = true;
            o.height = 240; // small viewport: the image is exactly as tall as the card
            o.width = o.width.clamp(480, 2400);
            shoot(&work, &html, &o, true, None).await?
        }
    };
    let _ = std::fs::remove_dir(&work); // only when empty
    std::fs::create_dir_all(&evdir)?;
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let (_, url) = request_url(c);
    let host_path = url.split("://").nth(1).unwrap_or(&url).to_string();
    let base = if c.title.is_empty() { slug(&host_path) } else { slug(c.title) };
    let file = evdir.join(format!("{}-{base}.png", crate::engine::now_ms()));
    std::fs::write(&file, &png)?;
    let snap = Snapshot {
        id,
        issue_id,
        entry_id,
        file: file.display().to_string(),
        mode: mode.into(),
        url,
        status: c.response.map(crate::http::status_of).filter(|s| *s > 0),
        title: c.title.to_string(),
        width: w,
        height: h,
        bytes: png.len() as u64,
        time: crate::engine::now_ms(),
        note,
    };
    list().push(snap.clone());
    Ok(snap)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx<'a>(t: &'a Target, req: &'a [u8], resp: Option<&'a [u8]>) -> Ctx<'a> {
        Ctx { target: t, request: req, response: resp, time_ms: 1_700_000_000_000, title: "Reflected XSS" }
    }

    #[test]
    fn source_hits_windows_around_payload() {
        let html = format!("<html><head><link rel=\"stylesheet\" href=\"//EVIL.test/s.css\"></head>\n<body>{}home</body>\n<script>var x='evil.test'</script></html>", "x".repeat(300));
        let h = source_hits(&html, "evil.test", 5);
        assert_eq!(h.len(), 2);
        assert!(h[0].contains("//EVIL.test/s.css"));
        let long = format!("{}evil.test{}", "a".repeat(200), "b".repeat(200));
        let w = &source_hits(&long, "EVIL.TEST", 3)[0];
        assert!(w.starts_with('…') && w.ends_with('…') && w.contains("evil.test"));
        assert!(w.chars().count() < 160);
        assert!(source_hits("nothing here", "evil", 3).is_empty());
        assert!(source_hits("x", "", 3).is_empty());
    }

    #[test]
    fn marks_are_escaped_and_case_insensitive() {
        assert_eq!(esc_mark("a<b>PAYload</b>", "payload"), "a&lt;b&gt;<mark>PAYload</mark>&lt;/b&gt;");
        assert_eq!(esc_mark("x\"<script>", "<script>"), "x&quot;<mark>&lt;script&gt;</mark>");
        assert_eq!(esc_mark("none here", "zz"), "none here");
        assert_eq!(esc_mark("a&b", ""), "a&amp;b");
    }

    #[test]
    fn evidence_card_contains_both_messages() {
        let t = Target { host: "shop.test".into(), port: 443, tls: true };
        let req = b"GET /search?q=%3Cx%3E HTTP/1.1\r\nHost: shop.test\r\n\r\n";
        let resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"q\":\"<x>\",\"n\":1}";
        let html = evidence_html(&ctx(&t, req, Some(resp)), "<x>", 1000);
        assert!(html.contains("https://shop.test/search?q=%3Cx%3E"));
        assert!(html.contains("class=\"st s2\">200"));
        // JSON pretty-printed, payload highlighted and escaped
        assert!(html.contains("&quot;q&quot;: &quot;<mark>&lt;x&gt;</mark>&quot;"), "{html}");
        assert!(!html.contains("<x>"));
        let none = evidence_html(&ctx(&t, req, None), "", 1000);
        assert!(none.contains("No response was recorded"));
    }

    #[test]
    fn page_html_only_for_pages() {
        let t = Target { host: "h.test".into(), port: 80, tls: false };
        let req = b"GET /a/b HTTP/1.1\r\nHost: h.test\r\n\r\n";
        let html = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><head></head><body>hi</body></html>";
        let p = page_html(&ctx(&t, req, Some(html))).unwrap();
        assert!(p.contains("<base href=\"http://h.test/a/b\""), "{p}");
        let json = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}";
        assert!(page_html(&ctx(&t, req, Some(json))).is_none());
        assert!(page_html(&ctx(&t, req, None)).is_none());
        let img = b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n\x89PNG";
        assert!(page_html(&ctx(&t, req, Some(img))).unwrap().contains("data:image/png;base64,"));
    }

    #[test]
    fn slugs_are_file_safe() {
        assert_eq!(slug("Web cache poisoning via X-Forwarded-Host"), "web-cache-poisoning-via-x-forwarded-host");
        assert_eq!(slug("///"), "snapshot");
        assert!(slug(&"a".repeat(200)).len() <= 48);
    }
}
