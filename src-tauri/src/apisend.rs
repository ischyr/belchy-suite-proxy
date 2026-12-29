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
}

const LOGIN_HEADERS: &[&str] = &["cookie", "authorization", "x-api-key", "api-key", "apikey", "x-auth-token", "x-access-token"];

/// `who`: "asis", "none", "latest" or the id of a test account.
pub fn who(eng: &Engine, target: &Target, who: &str) -> Result<Who, String> {
    Ok(match who {
        "" | "asis" => Who::AsIs,
        "none" => Who::Nobody,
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
    crate::throttle::wait(&target.host).await;
    let raw = http::text_to_message(&crate::vault::expand(text), true, true);
    let raw = dress(&raw, who);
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
            let (status, resp) = (ex.status, ex.response);
            eng.update_ref(entry, move |e| {
                e.response = Some(resp);
                e.status = Some(status);
                e.duration_ms = Some(ms);
                e.state = EntryState::Done;
            });
            Ok(Got { status, entry: entry.id, at: entry, ms, head, body })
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
    }
}
