//! Never touched: the links, buttons and forms on the pages in HTTP History that nobody opened or
//! sent. Reads the HTML the site already returned and compares it with the requests of the project;
//! it sends nothing.
//!
//! 1. `read_page` walks the tags of one page: links, forms with their fields and submit buttons,
//!    buttons (also `hx-post`, `data-url`, `onclick="location=…"`, `__doPostBack`), and what sits in
//!    HTML comments.
//! 2. The same element on many pages is one row, and so are links that differ only by an ID
//!    (`/orders/17`, `/orders/18`) or a slug (`/blog/some-title`).
//! 3. Each row gets a status from History:
//!      never    no request like this one
//!      partly   the address was requested, but not with these parameters, method or button
//!      hand     a button whose address only its script knows: nothing to compare with
//!      done     requested (or sent from a tool, or ticked by the user)
//!      ignored  ticked as not interesting

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::{Arc, OnceLock};

use parking_lot::Mutex;
use regex::Regex;
use serde::Serialize;

use crate::engine::{Engine, EntryState, Summary};
use crate::http::{self, Head, Target};

const KV: &str = "untouched.marks";
const MAX_PAGES: usize = 10_000;
const MAX_HTML: usize = 3 * 1024 * 1024;
const MAX_ITEMS: usize = 3000;
const MAX_ROWS: usize = 6000;
const MAX_EXAMPLES: usize = 12;
const MAX_PAGE_REFS: usize = 8;
const STATIC_EXT: &[&str] = &["css", "js", "mjs", "png", "jpg", "jpeg", "gif", "svg", "ico", "woff", "woff2", "ttf", "otf", "eot", "map", "webp", "avif", "mp4", "webm", "mp3"];
/// query parameters and fields whose value chooses what happens: `?page=admin`, `action=delete`
pub(crate) const ROUTES: &[&str] = &["action", "act", "do", "op", "cmd", "command", "task", "page", "p", "view", "module", "mod", "controller", "c", "route", "r", "section", "tab", "method", "_method", "func", "function", "step", "mode", "form", "form_id", "event", "option"];
/// parameters that never change what a link opens
const NOISE: &[&str] = &["_", "fbclid", "gclid", "msclkid", "yclid", "mc_cid", "mc_eid", "phpsessid", "jsessionid", "sid"];

// ---------------------------------------------------------------------------- one page

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Kind {
    Link,
    Form,
    Button,
}

#[derive(Clone, PartialEq, Eq, Hash, Serialize, Debug, Default)]
pub struct Field {
    pub name: String,
    /// input type, "select" or "textarea"
    pub kind: String,
    pub value: String,
    pub required: bool,
}

#[derive(Clone, PartialEq, Eq, Hash, Serialize, Debug, Default)]
pub struct Submit {
    pub name: String,
    pub value: String,
    pub label: String,
    #[serde(skip)]
    action: Option<String>,
    #[serde(skip)]
    method: String,
}

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
struct Item {
    kind: Kind,
    method: String,
    /// as written; None: this page (a form without an action) or not known (see `by_script`)
    href: Option<String>,
    /// only the page's script knows where it goes
    by_script: bool,
    label: String,
    /// the start tag, to find it in the page again
    html: String,
    tags: Vec<&'static str>,
    fields: Vec<Field>,
    submits: Vec<Submit>,
    multipart: bool,
    /// the request has to carry these values
    need: Vec<(String, String)>,
}

#[derive(Default)]
struct Page {
    base: Option<String>,
    title: String,
    items: Vec<Arc<Item>>,
}

struct Tag<'a> {
    name: String,
    close: bool,
    attrs: Vec<(String, String)>,
    raw: &'a str,
}

impl Tag<'_> {
    fn get(&self, n: &str) -> Option<&str> {
        self.attrs.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str())
    }

    fn any(&self, names: &[&str]) -> Option<&str> {
        names.iter().find_map(|n| self.get(n)).filter(|v| !v.trim().is_empty())
    }
}

enum Token<'a> {
    Text(&'a str),
    Tag(Tag<'a>),
    Comment(&'a str),
}

fn unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let end = rest.bytes().take(12).position(|b| b == b';');
        let c = end.and_then(|e| match &rest[1..e] {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            "nbsp" => Some(' '),
            n => n.strip_prefix('#').and_then(|n| match n.strip_prefix(['x', 'X']) {
                Some(h) => u32::from_str_radix(h, 16).ok(),
                None => n.parse().ok(),
            }).and_then(char::from_u32),
        });
        match (c, end) {
            (Some(c), Some(e)) => {
                out.push(c);
                rest = &rest[e + 1..];
            }
            _ => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Text on one line, at most `n` characters.
fn squeeze(s: &str, n: usize) -> String {
    let t = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if t.chars().count() > n { format!("{}…", t.chars().take(n).collect::<String>()) } else { t }
}

/// The tag that starts at `s[at]` (a `<`), and where it ends.
fn read_tag(s: &str, at: usize) -> Option<(Tag<'_>, usize)> {
    let b = s.as_bytes();
    let mut i = at + 1;
    let close = b.get(i) == Some(&b'/');
    if close {
        i += 1;
    }
    let from = i;
    while i < b.len() && (b[i].is_ascii_alphanumeric() || matches!(b[i], b'-' | b':' | b'_')) {
        i += 1;
    }
    if i == from || !b[from].is_ascii_alphabetic() {
        return None;
    }
    let name = s[from..i].to_ascii_lowercase();
    let mut attrs = Vec::new();
    loop {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/') {
            i += 1;
        }
        if i >= b.len() {
            return Some((Tag { name, close, attrs, raw: &s[at..] }, b.len()));
        }
        if b[i] == b'>' {
            return Some((Tag { name, close, attrs, raw: &s[at..i + 1] }, i + 1));
        }
        let k = i;
        i += 1; // an attribute may start with any character, also '='
        while i < b.len() && !b[i].is_ascii_whitespace() && !matches!(b[i], b'=' | b'>' | b'/') {
            i += 1;
        }
        let key = s.get(k..i).unwrap_or("").to_ascii_lowercase();
        let mut j = i;
        while j < b.len() && b[j].is_ascii_whitespace() {
            j += 1;
        }
        let mut value = "";
        if b.get(j) == Some(&b'=') {
            j += 1;
            while j < b.len() && b[j].is_ascii_whitespace() {
                j += 1;
            }
            match b.get(j) {
                Some(&q) if q == b'"' || q == b'\'' => {
                    let e = memchr::memchr(q, &b[j + 1..]).map_or(b.len(), |e| j + 1 + e);
                    value = &s[j + 1..e];
                    i = (e + 1).min(b.len());
                }
                Some(_) => {
                    let v = j;
                    while j < b.len() && !b[j].is_ascii_whitespace() && b[j] != b'>' {
                        j += 1;
                    }
                    value = &s[v..j];
                    i = j;
                }
                None => i = b.len(),
            }
        }
        if attrs.len() < 60 && !attrs.iter().any(|(n, _)| *n == key) {
            attrs.push((key, unescape(value)));
        }
    }
}

fn find_ci(s: &str, from: usize, what: &str) -> Option<usize> {
    let (b, w) = (s.as_bytes(), what.as_bytes());
    let mut i = from;
    while let Some(p) = memchr::memchr(b'<', b.get(i..)?) {
        let at = i + p;
        if b.len() - at >= w.len() && b[at..at + w.len()].eq_ignore_ascii_case(w) {
            return Some(at);
        }
        i = at + 1;
    }
    None
}

fn tokens<'a>(s: &'a str, mut f: impl FnMut(Token<'a>)) {
    let b = s.as_bytes();
    let (mut i, mut text) = (0, 0);
    while let Some(p) = b.get(i..).and_then(|r| memchr::memchr(b'<', r)) {
        let at = i + p;
        if s[at..].starts_with("<!--") {
            if text < at {
                f(Token::Text(&s[text..at]));
            }
            let end = s[at + 4..].find("-->").map_or(s.len(), |e| at + 4 + e);
            f(Token::Comment(&s[at + 4..end]));
            i = (end + 3).min(s.len());
            text = i;
            continue;
        }
        let Some((tag, end)) = read_tag(s, at) else {
            i = at + 1;
            continue;
        };
        if text < at {
            f(Token::Text(&s[text..at]));
        }
        // the content of these is not markup
        let raw = !tag.close && matches!(tag.name.as_str(), "script" | "style" | "textarea" | "title" | "xmp" | "noembed");
        let name = tag.name.clone();
        f(Token::Tag(tag));
        i = end;
        if raw {
            let e = find_ci(s, end, &format!("</{name}")).unwrap_or(s.len());
            if matches!(name.as_str(), "textarea" | "title") && end < e {
                f(Token::Text(&s[end..e]));
            }
            i = e;
        }
        text = i;
    }
    if text < s.len() {
        f(Token::Text(&s[text..]));
    }
}

fn re(cell: &'static OnceLock<Regex>, pat: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pat).unwrap())
}

/// Where a click goes when the element says so itself: (method, address).
fn click_address(t: &Tag) -> Option<(String, String)> {
    for m in ["get", "post", "put", "patch", "delete"] {
        if let Some(u) = t.any(&[&format!("hx-{m}"), &format!("data-hx-{m}")]) {
            return Some((m.to_ascii_uppercase(), u.trim().to_string()));
        }
    }
    let method = t.any(&["data-method", "data-turbo-method", "data-ajax-method", "data-http-method"]).map(|m| m.to_ascii_uppercase()).filter(|m| matches!(m.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE"));
    if let Some(u) = t.any(&["data-url", "data-href", "data-link", "data-endpoint", "data-ajax-url", "data-action", "data-uri", "data-target-url"]).map(str::trim).filter(|u| u.starts_with('/') || u.starts_with("http://") || u.starts_with("https://")) {
        return Some((method.unwrap_or_else(|| "GET".into()), u.to_string()));
    }
    let click = t.any(&["onclick", "onmousedown", "ondblclick"])?;
    static GO: OnceLock<Regex> = OnceLock::new();
    static CALL: OnceLock<Regex> = OnceLock::new();
    if let Some(c) = re(&GO, r#"(?i)(?:location(?:\.href)?\s*=|location\.(?:assign|replace)\s*\(|window\.open\s*\()\s*["']([^"'+]+)["']\s*(\+)?"#).captures(click) {
        // "/item/" + id: the rest is only known when it runs
        return c.get(2).is_none().then(|| ("GET".into(), c[1].to_string()));
    }
    let c = re(&CALL, r#"(?i)(?:\$\.(get|post)|axios\.(get|post|put|patch|delete)|fetch)\s*\(\s*["']([^"'+]+)["']\s*(\+)?"#).captures(click)?;
    if c.get(4).is_some() {
        return None;
    }
    let m = c.get(1).or(c.get(2)).map(|m| m.as_str().to_ascii_uppercase()).unwrap_or_else(|| if click.to_ascii_lowercase().contains("post") { "POST".into() } else { "GET".into() });
    Some((m, c[3].to_string()))
}

/// ASP.NET: `__doPostBack('ctl00$x','')`.
fn postback(t: &Tag) -> Option<Vec<(String, String)>> {
    static R: OnceLock<Regex> = OnceLock::new();
    let s = t.any(&["href", "onclick"]).filter(|s| s.contains("__doPostBack")).or_else(|| t.get("onclick").filter(|s| s.contains("__doPostBack")))?;
    let c = re(&R, r#"__doPostBack\(\s*["']([^"']*)["']\s*,\s*["']([^"']*)["']"#).captures(s)?;
    let mut need = vec![("__EVENTTARGET".to_string(), c[1].to_string())];
    if !c[2].is_empty() {
        need.push(("__EVENTARGUMENT".into(), c[2].to_string()));
    }
    Some(need)
}

/// Opens or closes something on the page itself: a menu, a dialog, a slide.
fn page_only(t: &Tag) -> bool {
    const ATTRS: &[&str] = &["data-toggle", "data-bs-toggle", "data-dismiss", "data-bs-dismiss", "aria-expanded", "aria-haspopup", "aria-controls", "data-slide", "data-bs-slide", "data-slide-to", "data-bs-slide-to", "data-collapse", "popovertarget"];
    ATTRS.iter().any(|a| t.get(a).is_some())
}

fn state_tags(t: &Tag, commented: bool) -> Vec<&'static str> {
    let mut v = Vec::new();
    if commented {
        v.push("commented out");
    }
    let style: String = t.get("style").unwrap_or("").to_ascii_lowercase().split_whitespace().collect();
    let class = |names: &[&str]| t.get("class").is_some_and(|c| c.split_whitespace().any(|c| names.contains(&c.to_ascii_lowercase().as_str())));
    if t.get("hidden").is_some() || style.contains("display:none") || style.contains("visibility:hidden") || class(&["d-none", "hidden", "hide", "invisible", "ng-hide", "is-hidden"]) {
        v.push("hidden");
    }
    if t.get("disabled").is_some() || t.get("aria-disabled") == Some("true") || class(&["disabled", "is-disabled"]) {
        v.push("disabled");
    }
    v
}

fn clip_raw(s: &str) -> String {
    let mut n = s.len().min(400);
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    s[..n].to_string()
}

fn label_of(t: &Tag) -> String {
    squeeze(t.any(&["aria-label", "title", "value", "alt", "placeholder", "id", "name"]).unwrap_or(""), 80)
}

struct OpenForm {
    item: Item,
    id: String,
    commented: bool,
}

/// Every link, form and button of a page, in the order they appear.
fn read_items(html: &str, base: &mut Option<String>, title: &mut String) -> Vec<Item> {
    let mut out: Vec<Item> = Vec::new();
    let mut forms: Vec<OpenForm> = Vec::new();
    // fields and buttons that name their form: form="id"
    let mut loose: Vec<(String, Result<Field, (Submit, Vec<&'static str>)>)> = Vec::new();
    walk(html, false, base, title, &mut out, &mut forms, &mut loose);
    for (id, x) in loose {
        if let Some(f) = forms.iter_mut().find(|f| f.id == id) {
            match x {
                Ok(field) => f.item.fields.push(field),
                Err((s, _)) => f.item.submits.push(s),
            }
        }
    }
    for f in forms {
        let mut it = f.item;
        // a button that sends the form somewhere else is a form of its own
        for s in it.submits.iter().filter(|s| s.action.is_some() || !s.method.is_empty()) {
            let mut other = it.clone();
            other.href = s.action.clone().or(other.href);
            if !s.method.is_empty() {
                other.method = s.method.clone();
            }
            other.by_script = false;
            other.label = s.label.clone();
            other.submits = vec![Submit { action: None, method: String::new(), ..s.clone() }];
            out.push(other);
        }
        it.submits.retain(|s| s.action.is_none() && s.method.is_empty());
        if it.label.is_empty() {
            it.label = it.submits.iter().map(|s| s.label.clone()).find(|l| !l.is_empty()).unwrap_or_default();
        }
        // no address, no method, no named field: a script reads it, there is nothing to compare
        if it.fields.is_empty() && it.by_script && it.submits.is_empty() {
            continue;
        }
        out.push(it);
    }
    out.truncate(MAX_ITEMS);
    out
}

/// What is collecting text at the moment.
enum Cap {
    None,
    Item(usize),
    Submit(Option<usize>, Submit, Vec<&'static str>, String),
    Textarea(Option<usize>),
}

#[allow(clippy::too_many_arguments)]
fn walk(html: &str, commented: bool, base: &mut Option<String>, title: &mut String, out: &mut Vec<Item>, forms: &mut Vec<OpenForm>, loose: &mut Vec<(String, Result<Field, (Submit, Vec<&'static str>)>)>) {
    let mut form: Option<usize> = None; // the open form
    let mut cap = Cap::None;
    let mut text = String::new();
    let mut select: Option<(Option<usize>, Field, bool)> = None; // form, field, "an option was chosen"
    let mut in_title = false;
    let mut comments: Vec<&str> = Vec::new();

    fn finish(cap: &mut Cap, text: &mut String, out: &mut [Item], forms: &mut [OpenForm], loose: &mut Vec<(String, Result<Field, (Submit, Vec<&'static str>)>)>) {
        let t = squeeze(&unescape(text), 80);
        text.clear();
        match std::mem::replace(cap, Cap::None) {
            Cap::Item(i) => {
                if !t.is_empty() {
                    out[i].label = t;
                }
            }
            Cap::Submit(f, mut s, tags, form_id) => {
                if !t.is_empty() {
                    s.label = t;
                }
                match f {
                    Some(f) => forms[f].item.submits.push(s),
                    None => loose.push((form_id, Err((s, tags)))),
                }
            }
            Cap::Textarea(f) => {
                if let Some(x) = f.and_then(|f| forms[f].item.fields.last_mut()) {
                    x.value = t;
                }
            }
            Cap::None => {}
        }
    }

    tokens(html, |tok| match tok {
        Token::Text(t) => {
            if in_title && title.is_empty() {
                *title = squeeze(&unescape(t), 100);
            } else if !matches!(cap, Cap::None) && text.len() < 400 {
                text.push_str(t);
                text.push(' ');
            }
        }
        Token::Comment(c) => {
            if !commented && c.contains('<') && !c.trim_start().starts_with("[if") {
                comments.push(c);
            }
        }
        Token::Tag(t) => {
            if t.close {
                match t.name.as_str() {
                    "title" => in_title = false,
                    "form" => {
                        finish(&mut cap, &mut text, out, forms, loose);
                        form = None;
                    }
                    "a" | "button" | "textarea" => finish(&mut cap, &mut text, out, forms, loose),
                    "select" => {
                        if let Some((f, field, _)) = select.take() {
                            match f {
                                Some(f) => forms[f].item.fields.push(field),
                                None => {}
                            }
                        }
                    }
                    _ => {}
                }
                return;
            }
            match t.name.as_str() {
                "title" => {
                    in_title = true;
                    return;
                }
                "base" => {
                    if base.is_none() && !commented {
                        *base = t.any(&["href"]).map(|s| s.to_string());
                    }
                    return;
                }
                "form" => {
                    finish(&mut cap, &mut text, out, forms, loose);
                    let hx = click_address(&t);
                    let action = t.any(&["action"]).map(|a| a.trim().to_string()).filter(|a| a != "#" && !a.to_ascii_lowercase().starts_with("javascript:"));
                    let method = t.any(&["method"]).map(|m| m.trim().to_ascii_uppercase());
                    let by_script = hx.is_none() && action.is_none() && method.is_none();
                    let (method, href) = match hx {
                        Some((m, u)) => (m, Some(u)),
                        None => (method.filter(|m| m == "POST" || m == "PUT" || m == "PATCH" || m == "DELETE").unwrap_or_else(|| "GET".into()), action),
                    };
                    forms.push(OpenForm {
                        item: Item {
                            kind: Kind::Form,
                            method,
                            href,
                            by_script,
                            label: squeeze(t.any(&["aria-label", "title"]).unwrap_or(""), 80),
                            html: clip_raw(t.raw),
                            tags: state_tags(&t, commented),
                            fields: vec![],
                            submits: vec![],
                            multipart: t.get("enctype").is_some_and(|e| e.to_ascii_lowercase().contains("multipart")),
                            need: vec![],
                        },
                        id: t.get("id").unwrap_or("").to_string(),
                        commented,
                    });
                    form = Some(forms.len() - 1);
                    return;
                }
                "img" => {
                    // an icon link: its picture says what it is
                    if !matches!(cap, Cap::None) {
                        if let Some(a) = t.any(&["alt", "title"]) {
                            text.push_str(a);
                            text.push(' ');
                        }
                    }
                }
                "option" => {
                    if let Some((_, field, chosen)) = select.as_mut() {
                        let v = t.get("value").unwrap_or("");
                        let sel = t.get("selected").is_some();
                        if !*chosen && (sel || (field.value.is_empty() && !v.is_empty())) {
                            field.value = v.to_string();
                            *chosen = sel;
                        }
                    }
                    return;
                }
                _ => {}
            }
            let owner = |t: &Tag, form: Option<usize>, forms: &[OpenForm]| -> (Option<usize>, String) {
                match t.any(&["form"]) {
                    Some(id) => (forms.iter().position(|f| f.id == id), id.to_string()),
                    None => (form, String::new()),
                }
            };
            let ty = t.get("type").unwrap_or("").trim().to_ascii_lowercase();
            // ---- fields
            let field = |kind: &str| Field { name: t.get("name").unwrap_or("").to_string(), kind: kind.into(), value: t.get("value").unwrap_or("").to_string(), required: t.get("required").is_some() };
            match t.name.as_str() {
                "select" => {
                    let f = field("select");
                    let (o, _) = owner(&t, form, forms);
                    if !f.name.is_empty() {
                        select = Some((o, f, false));
                    }
                    return;
                }
                "textarea" => {
                    let f = field("textarea");
                    let (o, id) = owner(&t, form, forms);
                    if !f.name.is_empty() {
                        match o {
                            Some(i) => {
                                forms[i].item.fields.push(f);
                                finish(&mut cap, &mut text, out, forms, loose);
                                cap = Cap::Textarea(Some(i));
                            }
                            None if !id.is_empty() => loose.push((id, Ok(f))),
                            None => {}
                        }
                    }
                    return;
                }
                "input" if !matches!(ty.as_str(), "submit" | "image" | "button" | "reset") => {
                    let f = field(if ty.is_empty() { "text" } else { &ty });
                    let (o, id) = owner(&t, form, forms);
                    if !f.name.is_empty() && t.get("disabled").is_none() {
                        match o {
                            // radio buttons share a name: the checked one counts, else the first
                            Some(i) => match forms[i].item.fields.iter_mut().find(|x| x.name == f.name && x.kind == "radio" && f.kind == "radio") {
                                Some(x) => {
                                    if t.get("checked").is_some() {
                                        x.value = f.value;
                                    }
                                }
                                None => forms[i].item.fields.push(f),
                            },
                            None if !id.is_empty() => loose.push((id, Ok(f))),
                            None => {}
                        }
                    }
                    return;
                }
                _ => {}
            }
            // ---- things to click
            let is_input = t.name == "input";
            let is_button = t.name == "button" || is_input;
            if is_button && ty == "reset" {
                return;
            }
            let (o, form_id) = owner(&t, form, forms);
            if is_button && ty != "button" && (o.is_some() || !form_id.is_empty()) && postback(&t).is_none() && click_address(&t).is_none() {
                let s = Submit {
                    name: t.get("name").unwrap_or("").to_string(),
                    value: t.get("value").unwrap_or("").to_string(),
                    label: label_of(&t),
                    action: t.any(&["formaction"]).map(|a| a.trim().to_string()),
                    method: t.any(&["formmethod"]).map(|m| m.trim().to_ascii_uppercase()).unwrap_or_default(),
                };
                let tags = state_tags(&t, commented);
                finish(&mut cap, &mut text, out, forms, loose);
                cap = Cap::Submit(o, s, tags, form_id);
                if is_input {
                    finish(&mut cap, &mut text, out, forms, loose);
                }
                return;
            }
            if out.len() >= MAX_ITEMS {
                return;
            }
            let href = if matches!(t.name.as_str(), "a" | "area") { t.get("href").map(|h| h.trim().to_string()) } else { None };
            let target = href.clone().filter(|h| !h.is_empty() && !h.starts_with('#') && !h.to_ascii_lowercase().starts_with("javascript:"));
            let clickable = is_button || href.is_some() || t.get("role") == Some("button");
            let new = |kind, method: &str, href, by_script, need| Item { kind, method: method.into(), href, by_script, label: label_of(&t), html: clip_raw(t.raw), tags: state_tags(&t, commented), fields: vec![], submits: vec![], multipart: false, need };
            let item = if let Some(need) = postback(&t) {
                Some(new(Kind::Button, "POST", None, false, need))
            } else if let Some((m, u)) = click_address(&t).filter(|_| target.is_none() || t.any(&["hx-get", "hx-post", "hx-put", "hx-patch", "hx-delete", "data-hx-get", "data-hx-post"]).is_some()) {
                Some(new(Kind::Button, &m, Some(u), false, vec![]))
            } else if let Some(h) = target {
                let l = h.to_ascii_lowercase();
                let scheme = l.split(['/', '?', '#']).next().unwrap_or("").find(':').is_some();
                if scheme && !l.starts_with("http://") && !l.starts_with("https://") {
                    None // mailto:, tel:, data:, blob: …
                } else {
                    // Rails and friends: a link that a script turns into a POST or DELETE
                    let m = t.any(&["data-method", "data-turbo-method"]).map(|m| m.to_ascii_uppercase()).filter(|m| matches!(m.as_str(), "POST" | "PUT" | "PATCH" | "DELETE"));
                    Some(new(if m.is_some() { Kind::Button } else { Kind::Link }, m.as_deref().unwrap_or("GET"), Some(h), false, vec![]))
                }
            } else if clickable && !page_only(&t) && (is_button || href.as_deref().is_none_or(|h| h.is_empty() || h == "#" || h.to_ascii_lowercase().starts_with("javascript:"))) {
                Some(new(Kind::Button, "", None, true, vec![]))
            } else {
                None
            };
            if matches!(t.name.as_str(), "a" | "button") || item.is_some() {
                finish(&mut cap, &mut text, out, forms, loose);
            }
            if let Some(it) = item {
                out.push(it);
                if matches!(t.name.as_str(), "a" | "button") {
                    cap = Cap::Item(out.len() - 1);
                } else if !is_input && t.name != "area" {
                    // <div role="button">Text</div>: up to the next tag that starts something
                    cap = Cap::Item(out.len() - 1);
                }
            }
        }
    });
    finish(&mut cap, &mut text, out, forms, loose);
    if let Some((Some(f), field, _)) = select.take() {
        forms[f].item.fields.push(field);
    }
    for c in comments {
        walk(c, true, base, title, out, forms, loose);
    }
    // a form that was only partly in a comment says nothing
    forms.retain(|f| !f.commented || !f.item.fields.is_empty() || f.item.href.is_some());
}

fn read_page(html: &str) -> (Option<String>, String, Vec<Item>) {
    let (mut base, mut title) = (None, String::new());
    let mut items = read_items(html, &mut base, &mut title);
    // buttons without a name cannot be told apart, and nobody could find them again
    items.retain(|i| !i.by_script || i.kind == Kind::Form || !i.label.is_empty());
    (base, title, items)
}

// ---------------------------------------------------------------------------- addresses

/// Host, with the port when it isn't 80 or 443: a link to http:// that the site moves to https:// is the same.
fn host_key(t: &Target) -> String {
    if t.port == 80 || t.port == 443 { t.host.to_ascii_lowercase() } else { format!("{}:{}", t.host.to_ascii_lowercase(), t.port) }
}

/// (target, path, query) of `href` on the page at `base`.
fn resolve(base: &str, href: Option<&str>) -> Option<(Target, String, String)> {
    let href = href.map(|h| h.split('#').next().unwrap_or("").trim()).unwrap_or("");
    let clean = |s: &str| s.chars().filter(|c| !matches!(c, '\r' | '\n' | '\t')).collect::<String>().replace(' ', "%20");
    let abs = if href.is_empty() {
        base.to_string()
    } else if href.starts_with('?') {
        format!("{}{}", base.split('?').next().unwrap_or(base), clean(href))
    } else {
        // the query may hold "../" or "//": only the path is joined
        let h = clean(href).replace('\\', "/");
        let (p, q) = h.split_once('?').map(|(p, q)| (p.to_string(), format!("?{q}"))).unwrap_or((h, String::new()));
        let mut u = crate::jsrecon::join_url(base, &p);
        if p.ends_with('/') && !u.ends_with('/') {
            u.push('/');
        }
        u + &q
    };
    let (t, full) = crate::jsrecon::parse_absolute(&abs)?;
    if t.host.is_empty() || t.host.contains(['{', '<', '$', '%']) {
        return None;
    }
    let (p, q) = full.split_once('?').unwrap_or((&full, ""));
    let p = p.split(";jsessionid").next().unwrap_or(p);
    Some((t, if p.is_empty() { "/".into() } else { p.to_string() }, q.to_string()))
}

/// A title in an address: `how-to-reset-a-password`, `summer-sale-2024`.
fn slug(s: &str) -> bool {
    let words = s.split(['-', '_']).filter(|w| !w.is_empty()).count();
    s.len() >= 8 && words >= 3 || (words >= 2 && s.bytes().any(|b| b.is_ascii_digit()))
}

/// Path with ids replaced: `/orders/17` and `/orders/18` are the same place.
fn path_shape(host: &str, path: &str, slugs: &HashSet<String>) -> String {
    let p = if path.len() > 1 { path.trim_end_matches('/') } else { path };
    let mut t = crate::apispec::template(if p.is_empty() { "/" } else { p }).0;
    if let Some((parent, last)) = t.rsplit_once('/') {
        if slug(last) && slugs.contains(&format!("{host}{parent}")) {
            t = format!("{parent}/{{name}}");
        }
    }
    t
}

fn word(v: &str) -> bool {
    !v.is_empty() && v.len() <= 40 && v.bytes().any(|b| b.is_ascii_alphabetic()) && v.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':'))
}

/// What has to be in a query for two of them to ask for the same: names, and values that choose a page.
fn query_shape(q: &str) -> BTreeSet<String> {
    q.split('&')
        .filter(|p| !p.is_empty())
        .filter_map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            let k = crate::params::pct_decode(k);
            let l = k.to_ascii_lowercase();
            if l.starts_with("utm_") || NOISE.contains(&l.as_str()) {
                return None;
            }
            let v = crate::params::pct_decode(v);
            Some(if ROUTES.contains(&l.as_str()) && word(&v) { format!("{k}={v}") } else { k })
        })
        .collect()
}

// ---------------------------------------------------------------------------- what was requested

struct Hit {
    id: u64,
    query: BTreeSet<String>,
    body: Vec<String>,
    /// a body whose parameters are not known by name
    opaque: bool,
}

struct History {
    /// (host, path shape) → method → requests
    by_path: HashMap<(String, String), HashMap<String, Vec<Hit>>>,
    /// requests with a body: (host, names, id, path)
    sent: Vec<(String, HashSet<String>, u64, String)>,
    /// host + path + query of every GET
    exact: HashSet<String>,
    /// (method, host, path shape) → tools that sent it
    tools: HashMap<(String, String, String), Vec<String>>,
    pairs: Mutex<HashMap<u64, Arc<Vec<(String, String)>>>>,
}

fn was_sent(s: &Summary) -> bool {
    !matches!(s.state, EntryState::Dropped | EntryState::Pending | EntryState::Intercepted) || s.status.is_some()
}

fn target_of(s: &Summary) -> Target {
    Target { host: s.host.clone(), port: s.port, tls: s.tls }
}

impl History {
    fn build(eng: &Engine, sums: &[Summary], slugs: &HashSet<String>) -> History {
        let mut h = History { by_path: HashMap::new(), sent: vec![], exact: HashSet::new(), tools: HashMap::new(), pairs: Default::default() };
        let mut shapes: HashMap<(String, String), String> = HashMap::new();
        for s in sums.iter().filter(|s| was_sent(s)) {
            let host = host_key(&target_of(s));
            let shape = shapes.entry((host.clone(), s.path.clone())).or_insert_with(|| path_shape(&host, &s.path, slugs)).clone();
            let m = s.method.to_ascii_uppercase();
            if m == "OPTIONS" {
                continue; // the browser's own question before a cross-site request
            }
            if m == "GET" || m == "HEAD" {
                h.exact.insert(format!("{host}{}?{}", s.path, s.query));
            }
            if !s.body_params.is_empty() {
                h.sent.push((host.clone(), s.body_params.iter().cloned().collect(), s.id, s.path.clone()));
            }
            let list = h.by_path.entry((host, shape)).or_default().entry(if m == "HEAD" { "GET".into() } else { m }).or_default();
            let query = query_shape(&s.query);
            // the same request again says nothing new, except for bodies (a value may matter)
            if s.req_type.is_empty() && list.iter().any(|x| x.query == query) {
                continue;
            }
            list.push(Hit { id: s.id, query, body: s.body_params.clone(), opaque: s.body_params.is_empty() && !s.req_type.is_empty() });
        }
        for (key, t) in eng.coverage.touches() {
            let Some((m, url)) = key.split_once(' ') else { continue };
            let Some((target, path)) = crate::jsrecon::parse_absolute(url) else { continue };
            let host = host_key(&target);
            let shape = path_shape(&host, &path, slugs);
            h.tools.entry((m.to_string(), host, shape)).or_default().extend(t.tools.iter().cloned());
        }
        h
    }

    fn values(&self, eng: &Engine, id: u64) -> Arc<Vec<(String, String)>> {
        self.pairs
            .lock()
            .entry(id)
            .or_insert_with(|| Arc::new(eng.with_entry(id, |e| crate::params::request_inputs(&e.request)).unwrap_or_default().into_iter().filter(|p| !matches!(p.0.as_str(), "cookie" | "header" | "path")).map(|p| (p.1, p.2)).collect()))
            .clone()
    }
}

struct Verdict {
    status: &'static str,
    why: String,
    opened: Option<u64>,
}

fn verdict(status: &'static str, why: impl Into<String>, opened: Option<u64>) -> Verdict {
    Verdict { status, why: why.into(), opened }
}

fn list_names(v: &[String]) -> String {
    let head = v.iter().take(4).cloned().collect::<Vec<_>>().join(", ");
    if v.len() > 4 { format!("{head} and {} more", v.len() - 4) } else { head }
}

/// The values that tell this form from another one at the same address: hidden `action=delete`.
fn fixed(it: &Item) -> Vec<(String, String)> {
    it.fields.iter().filter(|f| f.kind == "hidden" && ROUTES.contains(&f.name.to_ascii_lowercase().as_str()) && word(&f.value)).map(|f| (f.name.clone(), f.value.clone())).chain(it.need.iter().cloned()).collect()
}

fn judge(eng: &Engine, h: &History, it: &Item, host: &str, shape: &str, query: &str) -> Verdict {
    let methods = h.by_path.get(&(host.to_string(), shape.to_string()));
    let hits: &[Hit] = methods.and_then(|m| m.get(&it.method)).map(|v| v.as_slice()).unwrap_or(&[]);
    let tool = || h.tools.get(&(it.method.clone(), host.to_string(), shape.to_string())).map(|t| t.iter().cloned().collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>().join(", "));
    let need = fixed(it);
    let has = |id: u64, need: &[(String, String)]| need.is_empty() || {
        let v = h.values(eng, id);
        need.iter().all(|n| v.contains(n))
    };
    if it.kind == Kind::Form && it.method == "GET" || it.kind != Kind::Form && it.method == "GET" {
        let want: BTreeSet<String> = if it.kind == Kind::Form { it.fields.iter().filter(|f| !matches!(f.kind.as_str(), "checkbox" | "radio" | "file")).map(|f| f.name.clone()).collect() } else { query_shape(query) };
        let named = |x: &Hit| -> bool {
            if it.kind == Kind::Form {
                // a search form is often sent with only some of its fields
                let got = want.iter().filter(|w| x.query.iter().any(|q| q == *w || q.starts_with(&format!("{w}=")))).count();
                (want.is_empty() || got * 2 >= want.len()) && has(x.id, &need)
            } else {
                want.is_subset(&x.query)
            }
        };
        if let Some(x) = hits.iter().rev().find(|x| named(x)) {
            return verdict("done", "", Some(x.id));
        }
        if it.kind != Kind::Form && want.is_empty() || need.is_empty() && hits.is_empty() {
            if let Some(t) = tool() {
                return verdict("done", format!("Sent from {t}"), None);
            }
        }
        if let Some(x) = hits.last().filter(|_| !it.by_script) {
            let missing: Vec<String> = want.iter().filter(|w| !hits.iter().any(|x| x.query.contains(*w))).cloned().collect();
            // the address behind a search form is often a page of its own
            if it.kind == Kind::Form {
                return verdict("never", "The address was opened, but the form was never sent.", Some(x.id));
            }
            return verdict(
                "partly",
                match missing.is_empty() {
                    true => "Opened, but never with these parameters together.".to_string(),
                    false => format!("Opened, but never with {}.", list_names(&missing)),
                },
                Some(x.id),
            );
        }
    } else {
        // fields the browser always sends
        let want: Vec<&str> = it.fields.iter().filter(|f| !matches!(f.kind.as_str(), "checkbox" | "radio" | "file")).map(|f| f.name.as_str()).collect();
        let fits = |x: &Hit| {
            let got = want.iter().filter(|w| x.body.iter().any(|b| b == *w) || x.query.iter().any(|q| q == *w)).count();
            (x.opaque || want.is_empty() || got * 2 >= want.len()) && has(x.id, &need)
        };
        if let Some(x) = hits.iter().rev().find(|x| fits(x)) {
            return verdict("done", "", Some(x.id));
        }
        if hits.is_empty() && need.is_empty() {
            if let Some(t) = tool() {
                return verdict("done", format!("Sent from {t}"), None);
            }
        }
        if let Some(x) = hits.last() {
            return verdict(
                "partly",
                match need.first() {
                    Some((k, v)) => format!("Something was sent to this address, but never with {k}={}.", squeeze(v, 40)),
                    None => "Something was sent to this address, but not with the fields of this form.".to_string(),
                },
                Some(x.id),
            );
        }
    }
    // scripts often send a form somewhere else: the same field names in any body
    let typed: Vec<&str> = it.fields.iter().filter(|f| !matches!(f.kind.as_str(), "hidden" | "checkbox" | "radio" | "file")).map(|f| f.name.as_str()).collect();
    if it.kind == Kind::Form && typed.len() >= 2 {
        if let Some((_, _, id, path)) = h.sent.iter().rev().find(|(sh, names, _, _)| crate::facts::same_site(sh, host) && typed.iter().all(|t| names.contains(*t))) {
            return verdict("done", format!("A script sent these fields to {path}"), Some(*id));
        }
    }
    if it.by_script {
        return verdict("hand", if it.kind == Kind::Form { "The form names no address, so its script decides where it goes." } else { "Only the page's script knows what this does." }, None);
    }
    if let Some(m) = methods.filter(|m| !m.is_empty()) {
        let mut names: Vec<String> = m.keys().cloned().collect();
        names.sort();
        let id = m.values().flatten().map(|x| x.id).max();
        // the page a form sits on was opened, of course: that says nothing about the form
        if it.kind == Kind::Form || it.kind == Kind::Button {
            return verdict("never", format!("The address was only requested with {}.", names.join(", ")), id);
        }
        return verdict("partly", format!("Only requested with {}.", names.join(", ")), id);
    }
    verdict("never", "", None)
}

// ---------------------------------------------------------------------------- rows

#[derive(Serialize, Clone, Debug)]
pub struct PageRef {
    pub id: u64,
    pub url: String,
    pub title: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct Row {
    pub id: String,
    /// link | form | button
    pub kind: &'static str,
    pub method: String,
    pub host: String,
    /// path as shown: ids replaced, with the parameters that matter
    pub path: String,
    pub url: String,
    pub label: String,
    /// never | partly | hand | done | ignored
    pub status: &'static str,
    /// what Belchy found out itself, without the user's mark
    pub auto: &'static str,
    pub marked: bool,
    pub why: String,
    pub tags: Vec<&'static str>,
    pub score: i32,
    /// a request like it in History
    pub opened: Option<u64>,
    /// different addresses behind this row, and how many of them were opened
    pub variants: usize,
    pub variants_opened: usize,
    pub examples: Vec<String>,
    pub pages: Vec<PageRef>,
    pub page_count: usize,
    pub html: String,
    pub fields: Vec<Field>,
    pub submits: Vec<Submit>,
    #[serde(skip)]
    multipart: bool,
    #[serde(skip)]
    need: Vec<(String, String)>,
}

#[derive(Serialize, Default, Clone)]
pub struct View {
    pub rows: Arc<Vec<Row>>,
    pub pages: usize,
    pub hosts: usize,
    /// links to other sites, left out
    pub elsewhere: usize,
    /// calls in scripts nobody made (JS analyzer)
    pub scripts: usize,
    pub truncated: bool,
    /// rows that did not fit the list
    pub more: usize,
    pub has_scope: bool,
}

type Marks = BTreeMap<String, String>;

fn marks(eng: &Engine) -> Marks {
    eng.kv_get(KV).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

/// Ticks rows off: "done" | "ignored" | "" (Belchy decides again).
pub fn mark(eng: &Engine, ids: &[String], status: &str) -> Result<(), String> {
    if !matches!(status, "" | "done" | "ignored") {
        return Err(format!("unknown status {status:?}"));
    }
    static LOCK: Mutex<()> = Mutex::new(());
    let _g = LOCK.lock();
    let mut m = marks(eng);
    for id in ids {
        if status.is_empty() {
            m.remove(id);
        } else {
            m.insert(id.clone(), status.to_string());
        }
    }
    eng.kv_set(KV.into(), serde_json::to_string(&m).map_err(|e| e.to_string())?);
    Ok(())
}

fn hash_id(parts: &[&str]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(parts.join("\u{1}").as_bytes()).iter().take(9).map(|b| format!("{b:02x}")).collect()
}

/// Words in an address or a label that make a row worth a look, or a careful click.
fn word_tags(text: &str) -> Vec<&'static str> {
    static R: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    let r = R.get_or_init(|| {
        [
            ("logs you out", r"log[\s_-]?(?:out|off)|sign[\s_-]?(?:out|off)|(?:destroy|end|kill)[\s_-]?session"),
            ("admin", r"admin\w*|manage(?:r|ment)?|back[\s_-]?office|superuser|staff|moderat\w+|impersonat\w+|debug|internal|console"),
            ("deletes", r"delete\w*|remove\w*|destroy|erase|purge|wipe|deactivate|close[\s_-]account|unsubscribe|reset"),
            ("money", r"pay|payments?|checkout|refunds?|invoices?|transfers?|withdraw\w*|billing|purchase|coupons?|vouchers?|donate"),
            ("account", r"password\w*|passwd|2fa|mfa|otp|e-?mail|profile|account|roles?|permissions?|invit\w+|api[\s_-]?keys?|tokens?"),
            ("export", r"export\w*|download\w*|backup\w*|reports?|print|csv|pdf|xlsx?"),
        ]
        .into_iter()
        .map(|(n, p)| (n, Regex::new(&format!(r"(?i)(?:^|[^a-z0-9])(?:{p})(?:$|[^a-z0-9])")).unwrap()))
        .collect()
    });
    r.iter().filter(|(_, x)| x.is_match(text)).map(|(n, _)| *n).collect()
}

fn score(row: &Row) -> i32 {
    let mut s = match row.kind {
        "form" => 4,
        "button" => 2,
        _ => 0,
    };
    for t in &row.tags {
        s += match *t {
            "admin" => 6,
            "commented out" | "hidden" => 5,
            "disabled" | "uploads" => 4,
            "money" | "account" | "deletes" | "password" => 3,
            "export" => 2,
            "logs you out" => -6,
            _ => 0,
        };
    }
    if !matches!(row.method.as_str(), "GET" | "") {
        s += 2;
    }
    if row.path.contains(['?', '{']) {
        s += 1;
    }
    s
}

struct Acc {
    item: Arc<Item>,
    target: Target,
    path: String,
    query: String,
    shape: String,
    host: String,
    qshape: BTreeSet<String>,
    tags: Vec<&'static str>,
    urls: Vec<String>,
    seen_urls: HashSet<u64>,
    opened: usize,
    pages: Vec<(u64, String, String)>,
    page_set: HashSet<u64>,
    first: usize,
}

type PageKey = (u64, u64);

#[derive(Default)]
struct Cache {
    pages: HashMap<PageKey, Arc<Page>>,
    /// a menu is on every page: its items are kept once
    items: HashSet<Arc<Item>>,
    view: Option<(u64, Arc<Vec<Row>>)>,
}

fn cache() -> &'static Mutex<Cache> {
    static C: OnceLock<Mutex<Cache>> = OnceLock::new();
    C.get_or_init(Default::default)
}

fn parse_entry(eng: &Engine, id: u64) -> Option<(Option<String>, String, Vec<Item>)> {
    let resp = eng.with_entry(id, |e| e.response.clone())??;
    let at = http::split_head(&resp);
    let head = Head::parse(&resp[..at]);
    let body = http::decode_body(&head, &resp[at.min(resp.len())..]).0;
    let html = String::from_utf8_lossy(&body[..body.len().min(MAX_HTML)]);
    Some(read_page(&html))
}

fn load_pages(eng: &Engine, sums: &[&Summary]) -> Vec<Arc<Page>> {
    let mut c = cache().lock();
    let want: HashSet<PageKey> = sums.iter().map(|s| (s.id, s.time_ms)).collect();
    if c.pages.len() > want.len() + 500 || c.pages.keys().any(|k| !want.contains(k)) {
        c.pages.retain(|k, _| want.contains(k));
        let used: HashSet<Arc<Item>> = c.pages.values().flat_map(|p| p.items.iter().cloned()).collect();
        c.items = used;
    }
    let missing: Vec<&&Summary> = sums.iter().filter(|s| !c.pages.contains_key(&(s.id, s.time_ms))).collect();
    // reading is the slow part, and pages do not depend on each other
    let threads = std::thread::available_parallelism().map_or(2, |n| n.get()).clamp(1, 6);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let got: Mutex<Vec<(PageKey, (Option<String>, String, Vec<Item>))>> = Mutex::new(Vec::with_capacity(missing.len()));
    std::thread::scope(|s| {
        for _ in 0..threads.min(missing.len().div_ceil(20)) {
            s.spawn(|| loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(e) = missing.get(i) else { break };
                let p = parse_entry(eng, e.id).unwrap_or_default();
                got.lock().push(((e.id, e.time_ms), p));
            });
        }
    });
    for (k, (base, title, items)) in got.into_inner() {
        let items = items
            .into_iter()
            .map(|i| {
                let i = Arc::new(i);
                match c.items.get(&i) {
                    Some(x) => x.clone(),
                    None => {
                        c.items.insert(i.clone());
                        i
                    }
                }
            })
            .collect();
        c.pages.insert(k, Arc::new(Page { base, title, items }));
    }
    sums.iter().map(|s| c.pages.get(&(s.id, s.time_ms)).cloned().unwrap_or_default()).collect()
}

fn page_url(s: &Summary) -> String {
    format!("{}{}", target_of(s).origin(), s.full_path())
}

fn hash64(x: impl Hash) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    x.hash(&mut h);
    h.finish()
}

pub fn build(eng: &Engine, scope_only: bool) -> View {
    let sums = eng.summaries();
    let has_scope = eng.settings().scope.iter().any(|s| !s.trim().is_empty() && !s.trim().starts_with(['!', '-']));
    let mut pages: Vec<&Summary> = sums.iter().filter(|s| s.mime.contains("html") && s.status.is_some_and(|c| c < 500 && !(300..400).contains(&c)) && was_sent(s) && (!scope_only || eng.in_scope(&s.host))).collect();
    let truncated = pages.len() > MAX_PAGES;
    if truncated {
        pages.drain(..pages.len() - MAX_PAGES);
    }
    let read = load_pages(eng, &pages);

    // ---- every element with its address
    struct Seen<'a> {
        page: usize,
        item: &'a Arc<Item>,
        at: Option<Arc<(Target, String, String, String)>>, // target, path, query, host key
    }
    let mut memo: HashMap<(u64, usize), Option<Arc<(Target, String, String, String)>>> = HashMap::new();
    let mut seen: Vec<Seen> = Vec::new();
    let mut elsewhere: HashSet<String> = HashSet::new();
    for (n, (s, p)) in pages.iter().zip(&read).enumerate() {
        let url = page_url(s);
        let base = p.base.as_deref().map(|b| crate::jsrecon::join_url(&url, b)).unwrap_or_else(|| url.clone());
        let (origin_h, dir_h) = (hash64((&base.split('/').take(3).collect::<Vec<_>>(), 0)), hash64((&base, 1)));
        for it in &p.items {
            let at = if it.by_script && it.kind == Kind::Button {
                None
            } else {
                let rooted = it.href.as_deref().is_some_and(|h| h.starts_with('/') || h.starts_with("http"));
                let key = (if rooted { origin_h } else { dir_h }, Arc::as_ptr(it) as usize);
                let Some(a) = memo
                    .entry(key)
                    .or_insert_with(|| resolve(if it.href.is_none() { &url } else { &base }, it.href.as_deref()).map(|(t, p, q)| { let h = host_key(&t); Arc::new((t, p, q, h)) }))
                    .clone()
                else {
                    continue;
                };
                Some(a)
            };
            if let Some(a) = &at {
                let ext = http::extension(&a.1);
                if it.kind == Kind::Link && STATIC_EXT.contains(&ext.as_str()) {
                    continue;
                }
                let ours = if has_scope && scope_only { eng.in_scope(&a.0.host) } else { crate::facts::same_site(&a.0.host, &s.host) || (has_scope && eng.in_scope(&a.0.host)) };
                if !ours {
                    elsewhere.insert(format!("{}{}", a.3, a.1));
                    continue;
                }
            }
            seen.push(Seen { page: n, item: it, at });
        }
    }

    // ---- folders full of titles: /blog/{name}
    let mut titles: HashMap<String, HashSet<&str>> = HashMap::new();
    for x in &seen {
        if let Some(a) = x.at.as_ref().filter(|_| x.item.kind == Kind::Link) {
            if let Some((parent, last)) = a.1.trim_end_matches('/').rsplit_once('/') {
                if slug(last) {
                    titles.entry(format!("{}{}", a.3, crate::apispec::template(parent).0.trim_end_matches('/'))).or_default().insert(last);
                }
            }
        }
    }
    let slugs: HashSet<String> = titles.into_iter().filter(|(_, v)| v.len() >= 5).map(|(k, _)| k).collect();
    let hist = History::build(eng, &sums, &slugs);

    // ---- one row for what is the same
    let mut accs: HashMap<String, Acc> = HashMap::new();
    let mut keys: HashMap<(usize, usize, usize), String> = HashMap::new();
    let mut order = 0;
    for x in &seen {
        let it = x.item;
        let memo_key = (Arc::as_ptr(it) as usize, x.at.as_ref().map_or(0, |a| Arc::as_ptr(a) as usize), if x.at.is_none() { hash64(&pages[x.page].host) as usize } else { 0 });
        let s = pages[x.page];
        let key = keys
            .entry(memo_key)
            .or_insert_with(|| match &x.at {
                None => hash_id(&["script", &host_key(&target_of(s)), &it.label.to_ascii_lowercase()]),
                Some(a) => {
                    let shape = path_shape(&a.3, &a.1, &slugs);
                    let q = query_shape(&a.2).into_iter().collect::<Vec<_>>().join("&");
                    let mut names: Vec<&str> = it.fields.iter().map(|f| f.name.as_str()).collect();
                    names.sort_unstable();
                    names.dedup();
                    let need = fixed(it).iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&");
                    // a link and a button to the same address are the same thing to test
                    hash_id(&[if it.kind == Kind::Form { "form" } else { "link" }, &it.method, &a.3, &shape, &q, &names.join(","), &need])
                }
            })
            .clone();
        order += 1;
        let acc = accs.entry(key).or_insert_with(|| {
            let (target, path, query, host) = match &x.at {
                Some(a) => (a.0.clone(), a.1.clone(), a.2.clone(), a.3.clone()),
                None => (target_of(s), s.path.clone(), s.query.clone(), host_key(&target_of(s))),
            };
            let shape = path_shape(&host, &path, &slugs);
            Acc { item: it.clone(), qshape: query_shape(&query), target, path, query, shape, host, tags: it.tags.clone(), urls: vec![], seen_urls: HashSet::new(), opened: 0, pages: vec![], page_set: HashSet::new(), first: order }
        });
        // shown openly somewhere: then it is not a hidden one
        acc.tags.retain(|t| it.tags.contains(t));
        if acc.item.label.is_empty() && !it.label.is_empty() {
            acc.item = it.clone();
        }
        if let Some(a) = &x.at {
            let u = format!("{}{}{}", a.0.origin(), a.1, if a.2.is_empty() { String::new() } else { format!("?{}", a.2) });
            if acc.seen_urls.insert(hash64(&u)) {
                acc.opened += hist.exact.contains(&format!("{}{}?{}", a.3, a.1, a.2)) as usize;
                if acc.urls.len() < MAX_EXAMPLES {
                    acc.urls.push(u);
                }
            }
        }
        if acc.page_set.insert(hash64((&s.host, s.port, &s.path))) && acc.pages.len() < MAX_PAGE_REFS {
            acc.pages.push((s.id, page_url(s), read[x.page].title.clone()));
        }
    }

    // ---- statuses
    let marks = marks(eng);
    let mut rows: Vec<(usize, Row)> = Vec::with_capacity(accs.len());
    for (id, a) in accs {
        let v = judge(eng, &hist, &a.item, &a.host, &a.shape, &a.query);
        let mut row = row_of(id, &a, &v);
        // a form that was sent, but only with one of its buttons
        if v.status == "done" && a.item.kind == Kind::Form {
            let named: Vec<&Submit> = a.item.submits.iter().filter(|s| !s.name.is_empty() && !s.value.is_empty()).collect();
            if named.len() >= 2 {
                for s in named {
                    let mut one = (*a.item).clone();
                    one.kind = Kind::Button;
                    one.label = if s.label.is_empty() { s.value.clone() } else { s.label.clone() };
                    one.need = vec![(s.name.clone(), s.value.clone())];
                    one.submits = vec![s.clone()];
                    let sv = judge(eng, &hist, &one, &a.host, &a.shape, &a.query);
                    if sv.status == "partly" {
                        let acc = Acc { item: Arc::new(one), ..clone_acc(&a) };
                        let mut r = row_of(hash_id(&[&row.id, &s.name, &s.value]), &acc, &Verdict { status: "never", why: "The form was sent, but never with this button.".into(), opened: sv.opened });
                        apply_mark(&mut r, &marks);
                        rows.push((a.first, r));
                    }
                }
            }
        }
        apply_mark(&mut row, &marks);
        rows.push((a.first, row));
    }
    rows.sort_by(|a, b| b.1.score.cmp(&a.1.score).then(a.0.cmp(&b.0)).then_with(|| a.1.id.cmp(&b.1.id)));
    let more = rows.len().saturating_sub(MAX_ROWS);
    rows.truncate(MAX_ROWS);
    let rows: Arc<Vec<Row>> = Arc::new(rows.into_iter().map(|r| r.1).collect());
    cache().lock().view = Some((crate::engine::now_ms(), rows.clone()));
    View {
        rows,
        pages: pages.len(),
        hosts: pages.iter().map(|s| (&s.host, s.port)).collect::<HashSet<_>>().len(),
        elsewhere: elsewhere.len(),
        scripts: eng.js_recon.unrequested(eng).iter().filter(|x| !scope_only || eng.in_scope(&x.1.host)).count(),
        truncated,
        more,
        has_scope,
    }
}

fn clone_acc(a: &Acc) -> Acc {
    Acc { item: a.item.clone(), target: a.target.clone(), path: a.path.clone(), query: a.query.clone(), shape: a.shape.clone(), host: a.host.clone(), qshape: a.qshape.clone(), tags: a.tags.clone(), urls: a.urls.clone(), seen_urls: a.seen_urls.clone(), opened: a.opened, pages: a.pages.clone(), page_set: a.page_set.clone(), first: a.first }
}

fn apply_mark(row: &mut Row, marks: &Marks) {
    match marks.get(&row.id).map(|s| s.as_str()) {
        Some("done") => row.status = "done",
        Some("ignored") => row.status = "ignored",
        _ => return,
    }
    row.marked = true;
}

fn row_of(id: String, a: &Acc, v: &Verdict) -> Row {
    let it = &a.item;
    let by_script = it.by_script && it.kind == Kind::Button;
    let q = a.qshape.iter().cloned().collect::<Vec<_>>().join("&");
    let path = if by_script { String::new() } else if q.is_empty() || it.kind == Kind::Form { a.shape.clone() } else { format!("{}?{q}", a.shape) };
    let mut tags = a.tags.clone();
    for t in word_tags(&format!("{path} {} {}", it.label, it.submits.iter().map(|s| s.label.as_str()).collect::<Vec<_>>().join(" "))) {
        tags.push(t);
    }
    if it.fields.iter().any(|f| f.kind == "file") {
        tags.push("uploads");
    }
    if it.fields.iter().any(|f| f.kind == "password") && !tags.contains(&"account") {
        tags.push("password");
    }
    let mut row = Row {
        id,
        kind: match it.kind {
            Kind::Link => "link",
            Kind::Form => "form",
            Kind::Button => "button",
        },
        method: it.method.clone(),
        host: a.host.clone(),
        path,
        url: a.urls.first().cloned().unwrap_or_default(),
        label: it.label.clone(),
        status: v.status,
        auto: v.status,
        marked: false,
        why: v.why.clone(),
        tags,
        score: 0,
        opened: v.opened,
        variants: a.seen_urls.len(),
        variants_opened: a.opened,
        examples: a.urls.clone(),
        pages: a.pages.iter().map(|(id, url, title)| PageRef { id: *id, url: url.clone(), title: title.clone() }).collect(),
        page_count: a.page_set.len(),
        html: it.html.clone(),
        fields: it.fields.clone(),
        submits: it.submits.clone(),
        multipart: it.multipart,
        need: it.need.clone(),
    };
    row.score = score(&row);
    row
}

// ---------------------------------------------------------------------------- the request

#[derive(Serialize)]
pub struct Built {
    pub target: Target,
    pub text: String,
}

fn enc(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'*') { (b as char).to_string() } else if b == b' ' { "+".into() } else { format!("%{b:02X}") }).collect()
}

/// A harmless value of the right kind for an empty field.
fn sample(f: &Field) -> String {
    if !f.value.is_empty() {
        return f.value.clone();
    }
    let n = f.name.to_ascii_lowercase();
    match f.kind.as_str() {
        "hidden" => "",
        "email" => "test@example.com",
        "number" | "range" => "1",
        "date" => "2025-01-31",
        "datetime-local" => "2025-01-31T12:00",
        "time" => "12:00",
        "month" => "2025-01",
        "week" => "2025-W05",
        "url" => "https://example.com/",
        "tel" => "5550100",
        "color" => "#336699",
        "checkbox" | "radio" => "on",
        _ if n.contains("mail") => "test@example.com",
        _ if n.contains("phone") => "5550100",
        _ => "test",
    }
    .into()
}

/// The request the browser would send, with the newest session of the host. `url`: one of the examples.
pub fn request(eng: &Engine, id: &str, url: Option<&str>) -> Result<Built, String> {
    let rows = cache().lock().view.as_ref().map(|v| v.1.clone()).unwrap_or_default();
    let row = rows.iter().find(|r| r.id == id).ok_or("This row is no longer in the list. Refresh and try again.")?;
    let url = url.filter(|u| row.examples.iter().any(|e| e == u)).unwrap_or(&row.url);
    let (target, full) = crate::jsrecon::parse_absolute(url).ok_or("Only the page's script knows where this goes. Open the page and click it.")?;
    let page = row.pages.first();
    let from = page.and_then(|p| eng.with_entry(p.id, |e| Head::parse(&e.request[..http::split_head(&e.request)]))).unwrap_or(Head { first: String::new(), headers: vec![] });
    Ok(Built { text: compose(row, &target, &full, page.map(|p| p.url.as_str()), &from, &crate::jsrecon::session_headers(eng, &target)), target })
}

fn compose(row: &Row, target: &Target, full: &str, page: Option<&str>, from: &Head, session: &[(String, String)]) -> String {
    let mut pairs: Vec<(String, String, bool)> = row.fields.iter().map(|f| (f.name.clone(), if f.kind == "file" { "test.txt".into() } else { sample(f) }, f.kind == "file")).collect();
    for (k, v) in &row.need {
        pairs.retain(|p| p.0 != *k);
        pairs.push((k.clone(), v.clone(), false));
    }
    // the browser adds the button that was clicked: the first one, unless the row is about another
    if let Some(s) = row.submits.first().filter(|s| !s.name.is_empty() && !pairs.iter().any(|p| p.0 == s.name)) {
        pairs.push((s.name.clone(), s.value.clone(), false));
    }
    let form = |p: &[(String, String, bool)]| p.iter().map(|(k, v, _)| format!("{}={}", enc(k), enc(v))).collect::<Vec<_>>().join("&");
    let get = matches!(row.method.as_str(), "GET" | "");
    let mut path = full.to_string();
    if get && row.kind == "form" && !pairs.is_empty() {
        // sending a GET form replaces the query of its address
        path = format!("{}?{}", path.split('?').next().unwrap_or("/"), form(&pairs));
    }
    let method = if get { "GET" } else { &row.method };
    let host = target.origin().split("://").nth(1).unwrap_or(&target.host).to_string();
    let mut s = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n");
    for (k, d) in [("User-Agent", ""), ("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"), ("Accept-Language", "")] {
        let v = from.get(k).unwrap_or(d);
        if !v.is_empty() {
            s.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    if let Some(p) = page {
        // Origin and Referer as the page would send them (some sites check them)
        if !get {
            s.push_str(&format!("Origin: {}\r\n", p.split('/').take(3).collect::<Vec<_>>().join("/")));
        }
        s.push_str(&format!("Referer: {p}\r\n"));
    }
    for (k, v) in session {
        s.push_str(&format!("{k}: {v}\r\n"));
    }
    if get {
        return s + "\r\n";
    }
    let (kind, body) = if row.multipart || pairs.iter().any(|p| p.2) {
        let b = "----BelchyFormBoundary7MA4YWxk";
        let mut out = String::new();
        for (k, v, file) in &pairs {
            out.push_str(&if *file { format!("--{b}\r\nContent-Disposition: form-data; name=\"{k}\"; filename=\"{v}\"\r\nContent-Type: text/plain\r\n\r\ntest\r\n") } else { format!("--{b}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n") });
        }
        (format!("multipart/form-data; boundary={b}"), out + &format!("--{b}--\r\n"))
    } else {
        ("application/x-www-form-urlencoded".into(), form(&pairs))
    };
    s + &format!("Content-Type: {kind}\r\nContent-Length: {}\r\n\r\n{body}", body.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn items(html: &str) -> Vec<Item> {
        read_page(html).2
    }

    #[test]
    fn links_and_labels() {
        let (base, title, v) = read_page(
            r##"<title>My &amp; shop</title><base href="/app/">
            <a href="/a?x=1&amp;y=2"> Orders <b>now</b></a> <A HREF='b.php'>B</A> <a href=c>C</a>
            <a href="#top">Top</a><a href="mailto:a@b.c">m</a><a href="tel:1">t</a><a href="/i"><img alt="Icon" src=x></a>
            <script>var x = '<a href="/no">no</a>';</script><style>a{}</style><a href="//cdn.test/z">Z</a>"##,
        );
        assert_eq!(base.as_deref(), Some("/app/"));
        assert_eq!(title, "My & shop");
        let l: Vec<(&str, &str)> = v.iter().filter(|i| i.kind == Kind::Link).map(|i| (i.href.as_deref().unwrap(), i.label.as_str())).collect();
        assert_eq!(l, [("/a?x=1&y=2", "Orders now"), ("b.php", "B"), ("c", "C"), ("/i", "Icon"), ("//cdn.test/z", "Z")]);
        // "#top" jumps on the page, it is no button either
        assert!(v.iter().all(|i| i.kind == Kind::Link));
    }

    #[test]
    fn forms_fields_and_submits() {
        let v = items(
            r#"<form action="/save" method=post id=f><input type=hidden name=csrf value=abc><input name=email type=email required>
            <select name=role><option value="">pick</option><option value=user>U</option><option value=admin selected>A</option></select>
            <textarea name=bio>hi <b> there</textarea><input type=radio name=s value=1><input type=radio name=s value=2 checked><input type=file name=doc>
            <button name=do value=save>Save</button><button name=do value=del>Delete</button><button formaction="/preview">Preview</button><button type=reset>x</button></form>
            <input form=f name=late value=1><form><input name=q><input type=submit value=Find></form>"#,
        );
        let f = v.iter().find(|i| i.href.as_deref() == Some("/save")).unwrap();
        assert_eq!(f.method, "POST");
        let got: Vec<(&str, &str, &str)> = f.fields.iter().map(|f| (f.name.as_str(), f.kind.as_str(), f.value.as_str())).collect();
        assert_eq!(got, [("csrf", "hidden", "abc"), ("email", "email", ""), ("role", "select", "admin"), ("bio", "textarea", "hi <b> there"), ("s", "radio", "2"), ("doc", "file", ""), ("late", "text", "1")]);
        assert_eq!(f.submits.iter().map(|s| s.label.as_str()).collect::<Vec<_>>(), ["Save", "Delete"]);
        assert_eq!(f.label, "Save");
        let p = v.iter().find(|i| i.href.as_deref() == Some("/preview")).unwrap();
        assert_eq!((p.kind, p.label.as_str(), p.fields.len()), (Kind::Form, "Preview", 7));
        let q = v.iter().find(|i| i.fields.iter().any(|f| f.name == "q")).unwrap();
        assert!(q.by_script && q.label == "Find");
    }

    #[test]
    fn buttons() {
        let v = items(
            r##"<button hx-delete="/api/x/1">Remove</button><button onclick="location.href='/go'">Go</button><button onclick="location='/item/'+id">Item</button>
            <div role=button data-url="/panel">Panel</div><p>text</p><button id=b1>Run</button><button data-bs-toggle=modal>Open</button><button aria-expanded=false>Menu</button>
            <a href="javascript:__doPostBack('ctl$lnk','')">Next</a><a href="#" class="btn disabled">Approve</a><a href="/users/3" data-method="delete">Del</a>
            <button></button><button onclick="$.post('/like', {a:1})">Like</button><input type=button value="Old one" onclick="old()">"##,
        );
        let got: Vec<(&str, &str, &str, bool)> = v.iter().map(|i| (i.label.as_str(), i.method.as_str(), i.href.as_deref().unwrap_or("-"), i.by_script)).collect();
        assert_eq!(
            got,
            [
                ("Remove", "DELETE", "/api/x/1", false),
                ("Go", "GET", "/go", false),
                ("Item", "", "-", true),
                ("Panel text", "GET", "/panel", false),
                ("Run", "", "-", true),
                ("Next", "POST", "-", false),
                ("Approve", "", "-", true),
                ("Del", "DELETE", "/users/3", false),
                ("Like", "POST", "/like", false),
                ("Old one", "", "-", true),
            ]
        );
        assert_eq!(v[5].need, [("__EVENTTARGET".to_string(), "ctl$lnk".to_string())]);
        assert_eq!(v[6].tags, ["disabled"]);
        assert!(v.iter().all(|i| i.kind == Kind::Button));
    }

    #[test]
    fn comments_and_hidden() {
        let v = items(r#"<!-- <a href="/old-admin">Old</a> --><!--[if IE]><a href="/ie">x</a><![endif]--><a style="display: none" href="/h">H</a><a class="btn d-none" href="/i">I</a><!-- a < b -->"#);
        let got: Vec<(&str, &[&str])> = v.iter().map(|i| (i.href.as_deref().unwrap(), i.tags.as_slice())).collect();
        assert_eq!(got, [("/h", &["hidden"][..]), ("/i", &["hidden"][..]), ("/old-admin", &["commented out"][..])]);
    }

    #[test]
    fn broken_html_ends() {
        for s in ["<", "<a", "<a href", "<a href=", "<a href=\"", "<a href='x", "<form><button", "<!--", "<!-- <a href=x", "<select name=a><option", "<textarea name=x>", "</", "<a href=/é>é", "&#x110000;&#;&amp", "<a =x =\"y\">", "<script>", "é<é"] {
            let _ = items(s);
            let _ = unescape(s);
        }
        // many unclosed tags stay quick
        let big = "<a href=\"/x".repeat(60_000);
        let t = std::time::Instant::now();
        let _ = items(&big);
        let _ = items(&"<script>".repeat(60_000));
        let _ = items(&"<!--".repeat(60_000));
        assert!(t.elapsed().as_secs() < 5, "{:?}", t.elapsed());
    }

    #[test]
    fn addresses() {
        let r = |b: &str, h: &str| resolve(b, Some(h)).map(|(t, p, q)| format!("{}{p}{}", t.origin(), if q.is_empty() { String::new() } else { format!("?{q}") }));
        let b = "https://a.test/shop/list?p=2";
        assert_eq!(r(b, "x").unwrap(), "https://a.test/shop/x");
        assert_eq!(r(b, "../x/").unwrap(), "https://a.test/x/");
        assert_eq!(r(b, "?p=3").unwrap(), "https://a.test/shop/list?p=3");
        assert_eq!(r(b, "/go?u=http://b.test/../c#f").unwrap(), "https://a.test/go?u=http://b.test/../c");
        assert_eq!(r(b, "").unwrap(), "https://a.test/shop/list?p=2");
        assert_eq!(r(b, "//c.test").unwrap(), "https://c.test/");
        assert_eq!(r(b, "/a;jsessionid=AB12?x=1").unwrap(), "https://a.test/a?x=1");
        assert_eq!(r(b, "http://a.test:8080/").unwrap(), "http://a.test:8080/");
    }

    #[test]
    fn shapes() {
        let none = HashSet::new();
        assert_eq!(path_shape("a", "/orders/17/", &none), path_shape("a", "/orders/18", &none));
        assert_ne!(path_shape("a", "/orders/new", &none), path_shape("a", "/orders/18", &none));
        let s: HashSet<String> = ["a/blog".to_string()].into();
        assert_eq!(path_shape("a", "/blog/how-to-win", &s), "/blog/{name}");
        assert_eq!(path_shape("a", "/blog/archive", &s), "/blog/archive");
        let q = |s: &str| query_shape(s).into_iter().collect::<Vec<_>>();
        assert_eq!(q("page=admin&id=4&utm_source=x&_=1"), ["id", "page=admin"]);
        assert_eq!(q("page=2"), ["page"]);
    }

    #[test]
    fn requests() {
        let row = |kind, method: &str, fields: Vec<Field>, submits| Row { id: "1".into(), kind, method: method.into(), host: "a.test".into(), path: "/s".into(), url: "https://a.test/s?old=1".into(), label: "".into(), status: "never", auto: "never", marked: false, why: "".into(), tags: vec![], score: 0, opened: None, variants: 1, variants_opened: 0, examples: vec![], pages: vec![], page_count: 1, html: "".into(), fields, submits, multipart: false, need: vec![] };
        let f = |n: &str, k: &str, v: &str| Field { name: n.into(), kind: k.into(), value: v.into(), required: false };
        let t = Target { host: "a.test".into(), port: 443, tls: true };
        let none = Head { first: "".into(), headers: vec![] };
        let s = compose(&row("form", "POST", vec![f("csrf", "hidden", "a b&"), f("mail", "email", "")], vec![Submit { name: "do".into(), value: "go".into(), ..Default::default() }]), &t, "/s?old=1", Some("https://a.test/p?q"), &none, &[("Cookie".into(), "s=1".into())]);
        assert!(s.starts_with("POST /s?old=1 HTTP/1.1\r\nHost: a.test\r\n"), "{s}");
        assert!(s.contains("Origin: https://a.test\r\nReferer: https://a.test/p?q\r\nCookie: s=1\r\n") && s.contains("Content-Length: 41\r\n"), "{s}");
        assert!(s.ends_with("\r\n\r\ncsrf=a+b%26&mail=test%40example.com&do=go"), "{s}");
        let s = compose(&row("form", "GET", vec![f("q", "search", "")], vec![]), &t, "/s?old=1", None, &none, &[]);
        assert!(s.starts_with("GET /s?q=test HTTP/1.1\r\n") && s.ends_with("\r\n\r\n") && !s.contains("Origin"), "{s}");
        let s = compose(&row("form", "POST", vec![f("doc", "file", "")], vec![]), &t, "/up", None, &none, &[]);
        assert!(s.contains("multipart/form-data; boundary=") && s.contains("filename=\"test.txt\""), "{s}");
    }

    #[test]
    fn tags() {
        assert_eq!(word_tags("/admin/users Delete user"), ["admin", "deletes"]);
        assert_eq!(word_tags("/logout Sign out"), ["logs you out"]);
        assert!(word_tags("/administrivia/payload").contains(&"admin"));
        assert!(word_tags("/display/presets").is_empty());
    }
}
