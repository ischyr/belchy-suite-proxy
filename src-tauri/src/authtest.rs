//! Sends one request again and again with different versions of a login token (or of any other
//! part the page changed) and says which ones the server accepts.
//!
//! The page builds the versions; this module only sends and compares, so the JWT page and the
//! OAuth page share it. The verdict never comes from a status code alone: the normal request is
//! sent twice (to learn how much the answer changes by itself) and once without the token. If
//! both answers look the same, the request can't tell a good token from a bad one, and that is
//! what the report says instead of a list of false alarms.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::Emitter;

use crate::engine::Engine;
use crate::http::Target;
use crate::minimize::{resp_of, similarity, Resp};

/// Longest response text kept per row (it is shown on the page and goes into the issue).
const KEEP: usize = 64 * 1024;

#[derive(Deserialize, Clone, Debug)]
pub struct Variant {
    pub id: String,
    pub group: String,
    pub name: String,
    #[serde(default)]
    pub note: String,
    /// The whole request, with the changed token already in it.
    pub request: String,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Plan {
    /// Name of the run in the Jobs list, e.g. "JWT test".
    pub title: String,
    /// Page it belongs to.
    pub view: String,
    pub target: Target,
    /// The normal request, with the working token.
    pub baseline: String,
    /// The same request without the token.
    pub control: String,
    pub variants: Vec<Variant>,
    /// Text that is only there when the token was accepted (optional; decides alone when set).
    #[serde(default)]
    pub marker: String,
    #[serde(default)]
    pub delay_ms: u64,
    /// The page reads the answers itself (OAuth: where does the browser go?), so a normal and a
    /// control answer that look the same don't end the run, and accepted rows aren't sent twice.
    #[serde(default)]
    pub loose: bool,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct Row {
    pub id: String,
    pub group: String,
    pub name: String,
    pub note: String,
    /// baseline · control · accepted · refused · look · error
    pub verdict: String,
    pub why: String,
    pub status: u16,
    pub size: usize,
    pub ms: u64,
    /// How much the answer looks like the normal one, 0–100.
    pub like: u8,
    pub request: String,
    pub response: String,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct Report {
    pub rows: Vec<Row>,
    /// The request answers differently with and without the token, so verdicts mean something.
    pub usable: bool,
    /// The working token still worked after the last test.
    pub still_valid: bool,
    pub note: String,
    pub sent: usize,
    pub stopped: bool,
    pub error: Option<String>,
}

fn has(r: &Resp, needle: &str) -> bool {
    let n = needle.to_ascii_lowercase();
    String::from_utf8_lossy(&r.text).to_ascii_lowercase().contains(&n) || r.head.to_ascii_lowercase().contains(&n)
}

fn login_like(loc: &Option<String>) -> bool {
    loc.as_deref().is_some_and(|l| {
        let l = l.to_ascii_lowercase();
        ["login", "signin", "sign-in", "sign_in", "logon", "/auth", "/sso", "authorize", "session-expired", "logout"].iter().any(|w| l.contains(w))
    })
}

/// What the normal answer and the answer without a token look like.
#[derive(Clone)]
pub struct Yard {
    pub base: Resp,
    /// Similarity of two normal answers (the page's own noise).
    pub noise: f64,
    pub control: Resp,
    pub marker: String,
}

impl Yard {
    /// Can this request tell a good token from a bad one?
    pub fn usable(&self) -> bool {
        if !self.marker.is_empty() {
            return has(&self.base, &self.marker) && !has(&self.control, &self.marker);
        }
        if self.base.status != self.control.status || self.base.location != self.control.location {
            return true;
        }
        similarity(&self.base.text, &self.control.text) < self.noise - 0.05
    }

    /// (verdict, reason)
    pub fn judge(&self, r: &Resp) -> (&'static str, String) {
        if !self.marker.is_empty() {
            return if has(r, &self.marker) { ("accepted", format!("“{}” is in the answer", self.marker)) } else { ("refused", format!("“{}” is missing", self.marker)) };
        }
        let (b, c) = (&self.base, &self.control);
        let sb = similarity(&b.text, &r.text);
        let sc = similarity(&c.text, &r.text);
        let pct = |v: f64| format!("{:.0}%", v * 100.0);
        if matches!(r.status, 401 | 403 | 407 | 419 | 440 | 498) && r.status != b.status {
            return ("refused", format!("{} answer", r.status));
        }
        if r.status >= 500 && b.status < 500 {
            return ("look", format!("the server failed with {} while reading this token", r.status));
        }
        if (300..400).contains(&r.status) && r.status != b.status && (login_like(&r.location) || r.location == c.location) {
            return ("refused", format!("sent to {}", r.location.as_deref().unwrap_or("another page")));
        }
        if b.status != c.status || b.location != c.location {
            if r.status == b.status && r.location == b.location {
                return if sb >= (self.noise - 0.35).min(0.6) {
                    ("accepted", format!("{} like the normal request, {} the same text", r.status, pct(sb)))
                } else {
                    ("accepted", format!("{} like the normal request, but only {} the same text: compare the two answers", r.status, pct(sb)))
                };
            }
            if r.status == c.status && r.location == c.location {
                return ("refused", format!("{} like the request without a token", r.status));
            }
            if (200..300).contains(&r.status) && !(200..300).contains(&c.status) {
                return ("look", format!("{} instead of {}", r.status, b.status));
            }
            if (400..500).contains(&r.status) {
                return ("refused", format!("{} answer", r.status));
            }
            return ("look", format!("{}: neither like the normal answer nor like the one without a token", r.status));
        }
        // same status with and without a token: only the text can tell them apart
        if r.status != b.status {
            return if (400..500).contains(&r.status) { ("refused", format!("{} answer", r.status)) } else { ("look", format!("{} instead of {}", r.status, b.status)) };
        }
        if sb > sc && sb >= self.noise - 0.05 {
            ("accepted", format!("{} the same text as the normal answer", pct(sb)))
        } else if sc >= sb {
            ("refused", format!("{} the same text as without a token", pct(sc)))
        } else {
            ("look", format!("{} like the normal answer, {} like the one without a token", pct(sb), pct(sc)))
        }
    }
}

struct Sent {
    resp: Resp,
    raw: String,
    ms: u64,
}

async fn send(eng: &Engine, target: &Target, request: &str) -> Result<Sent, String> {
    let raw = crate::http::text_to_message(request, true, true);
    let ex = crate::client::send(target, &raw, eng.timeout()).await.map_err(|e| format!("{e:#}"))?;
    let mut text = crate::http::view(&ex.response).pretty;
    if text.len() > KEEP {
        let mut n = KEEP;
        while !text.is_char_boundary(n) {
            n -= 1;
        }
        text.truncate(n);
    }
    Ok(Sent { resp: resp_of(&ex.response), raw: text, ms: ex.duration.as_millis() as u64 })
}

fn row(id: &str, group: &str, name: &str, note: &str, request: &str, s: &Sent, yard: Option<&Yard>) -> Row {
    let (verdict, why) = yard.map(|y| y.judge(&s.resp)).map(|(v, w)| (v.to_string(), w)).unwrap_or_default();
    Row {
        id: id.into(),
        group: group.into(),
        name: name.into(),
        note: note.into(),
        verdict,
        why,
        status: s.resp.status,
        size: s.resp.len,
        ms: s.ms,
        like: yard.map(|y| (similarity(&y.base.text, &s.resp.text) * 100.0).round() as u8).unwrap_or(100),
        request: request.into(),
        response: s.raw.clone(),
    }
}

pub async fn run(eng: &Engine, id: u64, plan: Plan) -> Report {
    let job = crate::jobs::begin(crate::jobs::Start {
        kind: "authtest",
        id: id.to_string(),
        title: plan.title.clone(),
        target: plan.target.origin(),
        view: &plan.view,
        total: plan.variants.len() as u64 + 4,
        unit: "requests",
        ..Default::default()
    });
    let mut rep = Report::default();
    if let Err(e) = inner(eng, id, &plan, &mut rep, &job.handle()).await {
        rep.error = Some(e);
    }
    job.end(rep.stopped, rep.error.clone());
    crate::runctl::finish(id);
    let _ = eng.app.emit("authtest:done", (id, &rep));
    rep
}

async fn inner(eng: &Engine, id: u64, plan: &Plan, rep: &mut Report, job: &crate::jobs::Handle) -> Result<(), String> {
    let total = plan.variants.len() + 4;
    let push = |rep: &mut Report, r: Row| {
        rep.sent += 1;
        job.progress(rep.sent, total);
        let _ = eng.app.emit("authtest:row", (id, &r));
        rep.rows.push(r);
    };
    let reach = |e: String| format!("The normal request got no answer: {e}");

    let first = send(eng, &plan.target, &plan.baseline).await.map_err(reach)?;
    let mut r = row("base", "Check", "Normal request", "the working token, as it is", &plan.baseline, &first, None);
    r.verdict = "baseline".into();
    push(rep, r);
    let second = send(eng, &plan.target, &plan.baseline).await.map_err(reach)?;
    rep.sent += 1;
    let bare = send(eng, &plan.target, &plan.control).await.map_err(|e| format!("The request without the token got no answer: {e}"))?;
    let yard = Yard { noise: similarity(&first.resp.text, &second.resp.text), base: second.resp, control: bare.resp.clone(), marker: plan.marker.trim().to_string() };
    let mut r = row("control", "Check", "Without the token", "", &plan.control, &bare, None);
    r.verdict = "control".into();
    r.like = (similarity(&yard.base.text, &bare.resp.text) * 100.0).round() as u8;
    push(rep, r);

    rep.usable = plan.loose || yard.usable();
    if !rep.usable {
        rep.note = if yard.marker.is_empty() {
            "This request gives the same answer without the token, so it can't show which tokens are accepted. Pick a request that only works when you are logged in.".into()
        } else if !has(&yard.base, &yard.marker) {
            format!("“{}” is not in the normal answer, so it can't be used to tell a good token from a bad one.", yard.marker)
        } else {
            format!("“{}” is also in the answer without the token, so it can't be used to tell a good token from a bad one.", yard.marker)
        };
        return Ok(());
    }
    if matches!(yard.base.status, 401 | 403) && !plan.loose {
        rep.usable = false;
        rep.note = format!("The normal request is already refused ({}). The token has probably expired: log in again and use a fresh request.", yard.base.status);
        return Ok(());
    }

    for v in &plan.variants {
        job.gate(|| crate::runctl::cancelled(id)).await;
        if crate::runctl::cancelled(id) {
            rep.stopped = true;
            break;
        }
        job.label(&v.name);
        if plan.delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(plan.delay_ms.min(10_000))).await;
        }
        let r = match send(eng, &plan.target, &v.request).await {
            Ok(s) => {
                let mut r = row(&v.id, &v.group, &v.name, &v.note, &v.request, &s, Some(&yard));
                // one more time before it is called accepted: a cached or lucky answer goes away
                if r.verdict == "accepted" && !plan.loose {
                    if let Ok(again) = send(eng, &plan.target, &v.request).await {
                        if yard.judge(&again.resp).0 != "accepted" {
                            r.verdict = "look".into();
                            r.why = "accepted once, then refused: try it again by hand".into();
                        }
                    }
                }
                r
            }
            Err(e) => Row { id: v.id.clone(), group: v.group.clone(), name: v.name.clone(), note: v.note.clone(), verdict: "error".into(), why: e, request: v.request.clone(), ..Default::default() },
        };
        push(rep, r);
        job.found(rep.rows.iter().filter(|r| r.verdict == "accepted").count());
    }

    // did the session survive? If not, the later "refused" rows say nothing
    let last = send(eng, &plan.target, &plan.baseline).await;
    rep.sent += 1;
    rep.still_valid = last.is_ok_and(|s| (plan.loose && yard.marker.is_empty()) || yard.judge(&s.resp).0 == "accepted");
    if !rep.still_valid {
        rep.note = "The working token stopped working during the test (it expired, or the server ended the session). “Refused” results may be wrong: log in again and repeat the test.".into();
    }
    job.progress(total, total);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(status: u16, loc: &str, body: &str) -> Resp {
        let l = if loc.is_empty() { String::new() } else { format!("Location: {loc}\r\n") };
        resp_of(format!("HTTP/1.1 {status} X\r\n{l}Content-Length: {}\r\n\r\n{body}", body.len()).as_bytes())
    }
    fn yard(base: Resp, control: Resp, marker: &str) -> Yard {
        Yard { base, noise: 1.0, control, marker: marker.into() }
    }

    #[test]
    fn status_tells_them_apart() {
        let y = yard(resp(200, "", "hello alice your orders one two three"), resp(401, "", "no"), "");
        assert!(y.usable());
        assert_eq!(y.judge(&resp(200, "", "hello alice your orders one two three")).0, "accepted");
        assert_eq!(y.judge(&resp(401, "", "bad token")).0, "refused");
        assert_eq!(y.judge(&resp(403, "", "bad token")).0, "refused");
        assert_eq!(y.judge(&resp(400, "", "malformed")).0, "refused");
        assert_eq!(y.judge(&resp(500, "", "stack trace")).0, "look");
        assert_eq!(y.judge(&resp(302, "/login", "")).0, "refused");
        // another user's page is still an accepted token
        assert_eq!(y.judge(&resp(200, "", "welcome administrator users delete")).0, "accepted");
    }

    #[test]
    fn redirect_to_login_is_a_refusal() {
        let y = yard(resp(200, "", "account page of alice"), resp(302, "/login", ""), "");
        assert!(y.usable());
        assert_eq!(y.judge(&resp(302, "/login?next=1", "")).0, "refused");
        assert_eq!(y.judge(&resp(200, "", "account page of alice")).0, "accepted");
    }

    #[test]
    fn same_status_uses_the_text() {
        let base = "welcome back alice here are your ten private invoices and settings";
        let anon = "please log in to continue using this shop today";
        let y = yard(resp(200, "", base), resp(200, "", anon), "");
        assert!(y.usable());
        assert_eq!(y.judge(&resp(200, "", base)).0, "accepted");
        assert_eq!(y.judge(&resp(200, "", anon)).0, "refused");
        assert_eq!(y.judge(&resp(200, "", "please log in to continue using this shop now")).0, "refused");
    }

    #[test]
    fn a_public_page_proves_nothing() {
        let y = yard(resp(200, "", "public news one two three"), resp(200, "", "public news one two three"), "");
        assert!(!y.usable());
        // … nor does one that changes by itself
        let mut y = yard(resp(200, "", "news a b c d e f g h"), resp(200, "", "news a b c d x y z w"), "");
        y.noise = 0.55;
        assert!(!y.usable());
    }

    #[test]
    fn marker_decides_alone() {
        let y = yard(resp(200, "", "Log out alice"), resp(200, "", "Log in"), "log out");
        assert!(y.usable());
        assert_eq!(y.judge(&resp(500, "", "x LOG OUT x")).0, "accepted");
        assert_eq!(y.judge(&resp(200, "", "Log in")).0, "refused");
        assert!(!yard(resp(200, "", "a"), resp(200, "", "b"), "zzz").usable());
    }
}
