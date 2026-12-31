//! Sends the requests of the API page: as the chosen account, inside the scope, at the allowed
//! speed, and every one of them written to History.

use crate::engine::{Engine, EntryRef, EntryState};
use crate::http::{self, Head, Target};

pub struct Got {
    pub status: u16,
    pub entry: u64,
    at: EntryRef,
    pub ms: u64,
    pub head: Head,
    pub body: Vec<u8>,
}

/// Whose login the requests carry.
pub enum Who {
    /// the request as it is
    AsIs,
    /// no login at all
    Nobody,
    /// the newest login seen in the traffic to this host, where the request has none
    Latest(Vec<String>),
    /// a test account's session
    Account(Vec<String>),
    /// the login typed on the API page
    Typed(Vec<Typed>),
}


/// One part of a typed login: ("header", "authorization", "Bearer …"), ("query", "api_key", "…"),
/// ("cookie", "sid", "…").
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Typed {
    pub loc: String,
    pub name: String,
    pub value: String,
}

pub fn typed(eng: &Engine) -> Vec<Typed> {
    eng.kv_get(&crate::apidoc::login_key(eng)).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

/// Adds or replaces a query parameter in the request line.
fn set_query(raw: &[u8], name: &str, value: &str) -> Vec<u8> {
    let end = raw.iter().position(|b| *b == b'\r' || *b == b'\n').unwrap_or(raw.len());
    let line = String::from_utf8_lossy(&raw[..end]).into_owned();
    let mut it: Vec<String> = line.splitn(3, ' ').map(str::to_string).collect();
    let Some(u) = it.get_mut(1) else { return raw.to_vec() };
    let (p, q) = u.split_once('?').unwrap_or((u.as_str(), ""));
    let mut q: Vec<String> = q.split('&').filter(|x| !x.is_empty() && !crate::params::pct_decode(x.split('=').next().unwrap_or("")).eq_ignore_ascii_case(name)).map(str::to_string).collect();
    if !value.is_empty() {
        q.push(format!("{}={}", crate::tools::url_encode(name, false), crate::tools::url_encode(value, false)));
    }
    *u = if q.is_empty() { p.to_string() } else { format!("{p}?{}", q.join("&")) };
    [it.join(" ").as_bytes(), &raw[end..]].concat()
}

const LOGIN_HEADERS: &[&str] = &["cookie", "authorization", "x-api-key", "api-key", "apikey", "x-auth-token", "x-access-token"];

/// `who`: "asis", "none", "latest" or the id of a test account.
pub fn who(eng: &Engine, target: &Target, who: &str) -> Result<Who, String> {
    Ok(match who {
        "" | "asis" => Who::AsIs,
        "none" => Who::Nobody,
        "typed" => match typed(eng) {
            l if l.is_empty() => return Err("No login was typed yet: choose “Type a login…” on the API page".into()),
            l => Who::Typed(l.into_iter().map(|t| Typed { value: crate::vault::expand(&t.value), ..t }).collect()),
        },
        "latest" => Who::Latest(crate::jsrecon::session_headers(eng, target).into_iter().map(|(k, v)| format!("{k}: {v}")).collect()),
        id => {
            let a = crate::vault::global().and_then(|v| v.get(id)).ok_or("This test account no longer exists, or the vault is locked")?;
            if a.session.is_empty() {
                return Err(format!("“{}” has no session yet. Log in as this account through the proxy, or right-click one of its requests in History › Use session for account.", a.label));
            }
            Who::Account(a.session.iter().map(|l| crate::vault::expand(l)).collect())
        }
    })
}

pub fn check_scope(eng: &Engine, target: &Target) -> Result<(), String> {
    if target.host.trim().is_empty() {
        return Err("No address to send to: type the API address".into());
    }
    if !eng.in_scope(&target.host) {
        return Err(format!("{} is not in scope, so nothing was sent. Add it on the Scope page first.", target.host));
    }
    Ok(())
}

/// The request with this login in it.
pub fn dress(raw: &[u8], who: &Who) -> Vec<u8> {
    let has = |raw: &[u8], name: &str| Head::parse(&raw[..http::split_head(raw)]).get(name).is_some();
    match who {
        Who::AsIs => raw.to_vec(),
        Who::Nobody => crate::authmatrix::strip_headers(raw, &LOGIN_HEADERS.iter().map(|s| s.to_string()).collect::<Vec<_>>()),
        Who::Latest(l) => {
            let add: Vec<String> = l.iter().filter(|h| !has(raw, h.split(':').next().unwrap_or(""))).cloned().collect();
            crate::authz::set_headers(raw, &add)
        }
        Who::Typed(l) => {
            let mut names: Vec<String> = LOGIN_HEADERS.iter().map(|s| s.to_string()).collect();
            names.extend(l.iter().filter(|t| t.loc == "header").map(|t| t.name.to_ascii_lowercase()));
            let mut raw = crate::authmatrix::strip_headers(raw, &names);
            let mut add: Vec<String> = l.iter().filter(|t| t.loc == "header").map(|t| format!("{}: {}", t.name, t.value)).collect();
            let c: Vec<String> = l.iter().filter(|t| t.loc == "cookie").map(|t| format!("{}={}", t.name, t.value)).collect();
            if !c.is_empty() {
                add.push(format!("Cookie: {}", c.join("; ")));
            }
            for t in l.iter().filter(|t| t.loc == "query") {
                raw = set_query(&raw, &t.name, &t.value);
            }
            crate::authz::set_headers(&raw, &add)
        }
        Who::Account(l) => {
            let bare = crate::authmatrix::strip_headers(raw, &LOGIN_HEADERS.iter().map(|s| s.to_string()).collect::<Vec<_>>());
            crate::authz::set_headers(&bare, l)
        }
    }
}

/// A captured request, made fit to be sent again as somebody: the login headers it has are replaced
/// by newer ones of the same name, so an API key that never changes stays.
pub fn relogin(eng: &Engine, t: &Target, raw: &[u8], who_: &str) -> Result<Vec<u8>, String> {
    let raw = crate::authmatrix::strip_headers(raw, &["if-none-match", "if-modified-since", "if-match", "if-range", "range"].map(String::from));
    let w = who(eng, t, who_)?;
    Ok(match &w {
        Who::Latest(l) => {
            let head = Head::parse(&raw[..http::split_head(&raw)]);
            // only what the request had: one sent without a login on purpose stays without one
            let set: Vec<String> = l.iter().filter(|h| head.get(h.split(':').next().unwrap_or("")).is_some()).cloned().collect();
            crate::authz::set_headers(&raw, &set)
        }
        _ => dress(&raw, &w),
    })
}

/// Writes what came out of it into the request's comment in History.
pub fn note(eng: &Engine, g: &Got, comment: String) {
    eng.update_ref(g.at, move |e| e.comment = comment);
}

/// A request to an address or with an ID that was made up to see how the server answers: it says
/// nothing about which endpoints there are.
pub fn is_probe(comment: &str) -> bool {
    (comment.starts_with("API crawler · ") || comment.starts_with("Missing squares · ")) && comment.contains("made-up")
}

pub async fn send(eng: &Engine, target: &Target, text: &str, who: &Who, comment: &str) -> Result<Got, String> {
    let raw = http::text_to_message(&crate::vault::expand(text), true, true);
    send_raw(eng, target, dress(&raw, who), comment).await.map(|(got, _)| got)
}

/// Sends these bytes as they are. Also returns the response as it came.
pub async fn send_raw(eng: &Engine, target: &Target, raw: Vec<u8>, comment: &str) -> Result<(Got, Vec<u8>), String> {
    crate::throttle::wait(&target.host).await;
    let entry = eng.add_entry(target.clone(), raw.clone());
    let c = comment.to_string();
    eng.update_ref(entry, move |e| {
        e.highlight = Some("cyan".into());
        e.comment = c;
    });
    match crate::client::send(target, &raw, eng.timeout()).await {
        Err(e) => {
            let msg = format!("{e:#}");
            let m = msg.clone();
            eng.update_ref(entry, move |e| {
                e.state = EntryState::Error;
                e.error = Some(m);
            });
            Err(msg)
        }
        Ok(ex) => {
            let ms = ex.duration.as_millis() as u64;
            let (head, body) = crate::apidoc::split(&ex.response);
            let (status, resp) = (ex.status, ex.response.clone());
            eng.update_ref(entry, move |e| {
                e.response = Some(resp);
                e.status = Some(status);
                e.duration_ms = Some(ms);
                e.state = EntryState::Done;
            });
            Ok((Got { status, entry: entry.id, at: entry, ms, head, body }, ex.response))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logins() {
        let r = b"GET / HTTP/1.1\r\nHost: a\r\nCookie: s=old\r\nX: 1\r\n\r\nbody";
        let t = |w: Who| String::from_utf8(dress(r, &w)).unwrap();
        assert!(!t(Who::Nobody).contains("Cookie") && t(Who::Nobody).ends_with("X: 1\r\n\r\nbody"));
        // the newest login doesn't replace the one the request has
        let l = t(Who::Latest(vec!["Cookie: s=new".into(), "Authorization: Bearer n".into()]));
        assert!(l.contains("s=old") && !l.contains("s=new") && l.contains("Bearer n"));
        // an account replaces all of it
        let a = t(Who::Account(vec!["Authorization: Bearer bob".into()]));
        assert!(!a.contains("s=old") && a.contains("Bearer bob"));
        // a typed one goes where the document wants it
        let one = |l: &str, n: &str, v: &str| Typed { loc: l.into(), name: n.into(), value: v.into() };
        let y = t(Who::Typed(vec![one("query", "Key", "a b"), one("header", "X", "2"), one("cookie", "sid", "9")]));
        assert!(y.starts_with("GET /?Key=a%20b HTTP/1.1") && y.contains("X: 2") && !y.contains("X: 1") && y.contains("Cookie: sid=9") && y.ends_with("\r\n\r\nbody"), "{y}");
        assert_eq!(set_query(b"GET /a?key=1&b=2 HTTP/1.1\r\n", "Key", "3"), b"GET /a?b=2&Key=3 HTTP/1.1\r\n");
    }
}
