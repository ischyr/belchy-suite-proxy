//! Fuzzer detections: decides whether a response shows the vulnerability a payload probes for.
//! Every detection is compared with a baseline (the unmodified request) so text that is
//! already on the page is never reported.

use std::sync::OnceLock;

use regex::{Regex, RegexBuilder};

use crate::http::{self, Head};

pub struct Baseline {
    pub status: u16,
    pub body: String,
    pub ms: u64,
}

fn body_text(resp: &[u8]) -> (Head, String) {
    let bs = http::split_head(resp);
    let head = Head::parse(&resp[..bs]);
    let (b, _) = http::decode_body(&head, &resp[bs..]);
    let text = String::from_utf8_lossy(&b[..b.len().min(4 * 1024 * 1024)]).into_owned();
    (head, text)
}

pub fn baseline(resp: &[u8], ms: u64) -> Baseline {
    let (head, body) = body_text(resp);
    Baseline { status: head.status(), body, ms }
}

fn re(cell: &'static OnceLock<Regex>, p: &str) -> &'static Regex {
    cell.get_or_init(|| RegexBuilder::new(p).case_insensitive(true).build().expect("detection regex"))
}

fn sql_errors() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"(you have an error in your sql syntax|warning: mysql|mysqli?_|unclosed quotation mark|quoted string not properly terminated|SQLSTATE\[|ORA-\d{5}|PostgreSQL.{0,40}ERROR|pg_query\(\)|SQLite3?::|sqlite3\.OperationalError|syntax error at or near|Microsoft OLE DB Provider|ODBC SQL Server Driver|Incorrect syntax near|unterminated quoted string|java\.sql\.SQLException|System\.Data\.SqlClient)")
}

fn file_contents() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"(root:[x*]?:0:0:|daemon:[x*]?:\d+:|\[fonts\]|; for 16-bit app support|\[boot loader\]|<\?php)")
}

fn command_output() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"(BLCHY1337|uid=\d+\([\w.-]+\)\s+gid=\d+|Windows IP Configuration|Volume Serial Number is)")
}

fn nosql_errors() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"(MongoError|MongoServerError|CastError|BSONTypeError|unknown operator:? \$|\$where|SyntaxError: Unexpected token|Unterminated string in JSON)")
}

fn first_new(r: &Regex, body: &str, base: Option<&Baseline>) -> Option<String> {
    let m = r.find(body)?.as_str().to_string();
    if base.map_or(false, |b| b.body.to_lowercase().contains(&m.to_lowercase())) {
        return None;
    }
    Some(m.chars().take(120).collect())
}

/// Time-based payloads (sleep / waitfor / ping).
pub fn is_time_payload(p: &str) -> bool {
    let l = p.to_ascii_lowercase();
    l.contains("sleep") || l.contains("waitfor delay") || l.contains("benchmark(") || l.contains("ping -n") || l.contains("ping -c") || l.contains("timeout /t")
}

/// Returns a short description of what was found, or None.
pub fn detect(category: &str, payload: &str, resp: &[u8], ms: u64, base: Option<&Baseline>, threshold_ms: u64, custom: Option<&Regex>) -> Option<String> {
    let (head, body) = body_text(resp);
    if is_time_payload(payload) {
        let base_ms = base.map_or(0, |b| b.ms);
        if ms >= base_ms + threshold_ms {
            return Some(format!("Delay: {ms} ms (baseline {base_ms} ms)"));
        }
    }
    let found = match category {
        "sqli" => first_new(sql_errors(), &body, base).map(|m| format!("SQL error: {m}")),
        "lfi" | "xxe" => first_new(file_contents(), &body, base).map(|m| format!("File contents: {m}")),
        "cmdi" => first_new(command_output(), &body, base).map(|m| format!("Command output: {m}")),
        "nosqli" => first_new(nosql_errors(), &body, base).map(|m| format!("NoSQL error: {m}")),
        "ssti" => (body.contains("1787569") && !base.map_or(false, |b| b.body.contains("1787569"))).then(|| "Template evaluated (1337*1337 = 1787569)".to_string()),
        "xss" => (payload.chars().any(|c| "<>\"'".contains(c)) && body.contains(payload)).then(|| "Payload reflected unencoded".to_string()),
        "redirect" => head.get("location").filter(|l| l.to_ascii_lowercase().contains("belchy.example")).map(|l| format!("Redirects to {}", l.chars().take(100).collect::<String>())),
        "crlf" => head.headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("belchy-crlf") || (k.eq_ignore_ascii_case("set-cookie") && v.contains("belchycrlf"))).then(|| "Header injected into the response".to_string()),
        // content discovery: a path that is not the 404 baseline (status or size differs)
        "discovery" => {
            let status = head.status();
            let interesting = matches!(status, 200 | 201 | 202 | 203 | 204 | 206 | 301 | 302 | 307 | 308 | 401 | 403 | 405 | 500 | 503);
            let differs = base.map_or(true, |b| b.status != status || body.len().abs_diff(b.body.len()) > (b.body.len() / 20).max(24));
            (interesting && differs).then(|| format!("Exists: {status} ({} bytes)", body.len()))
        }
        // parameter mining: the candidate changed the response, or a canary was reflected
        "mining" => {
            let reflected = body.contains("blchzmine");
            let differs = base.map_or(false, |b| b.status != head.status() || body.len().abs_diff(b.body.len()) > (b.body.len() / 50).max(16));
            (reflected || differs).then(|| {
                if reflected {
                    "Parameter reflected (blchzmine)".to_string()
                } else {
                    format!("Changed the response ({} vs {} bytes)", body.len(), base.map_or(0, |b| b.body.len()))
                }
            })
        }
        _ => custom.and_then(|r| first_new(r, &body, base)).map(|m| format!("Matched: {m}")),
    };
    if found.is_some() {
        return found;
    }
    if let Some(r) = custom {
        if let Some(m) = first_new(r, &body, base) {
            return Some(format!("Matched: {m}"));
        }
    }
    // weak signal shared by every category: the payload broke the page
    let status = head.status();
    if status >= 500 && base.map_or(false, |b| b.status < 500) {
        return Some(format!("Server error {status} (baseline {})", base.map_or(0, |b| b.status)));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(status: u16, headers: &str, body: &str) -> Vec<u8> {
        format!("HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
    }

    #[test]
    fn detections() {
        let base = baseline(&resp(200, "", "<p>hello</p>"), 50);
        let d = |cat: &str, p: &str, r: Vec<u8>, ms: u64| detect(cat, p, &r, ms, Some(&base), 4000, None);
        assert_eq!(d("sqli", "'", resp(500, "", "You have an error in your SQL syntax"), 10).unwrap(), "SQL error: You have an error in your SQL syntax");
        assert!(d("lfi", "../etc/passwd", resp(200, "", "root:x:0:0:root:/root:/bin/bash"), 10).unwrap().starts_with("File contents: root:x:0:0:"));
        assert!(d("cmdi", ";echo BLCHY$((1336+1))", resp(200, "", "out BLCHY1337"), 10).unwrap().contains("BLCHY1337"));
        assert!(d("cmdi", ";echo BLCHY$((1336+1))", resp(200, "", "you sent ;echo BLCHY$((1336+1))"), 10).is_none(), "literal reflection is not execution");
        assert!(d("ssti", "{{1337*1337}}", resp(200, "", "Hi 1787569"), 10).is_some());
        assert!(d("xss", "<svg onload=1>", resp(200, "", "q=<svg onload=1>"), 10).is_some());
        assert!(d("xss", "<svg onload=1>", resp(200, "", "q=&lt;svg onload=1&gt;"), 10).is_none());
        assert!(d("redirect", "//belchy.example", resp(302, "Location: //belchy.example/x\r\n", ""), 10).is_some());
        assert!(d("crlf", "%0d%0aBelchy-CRLF:1", resp(200, "Belchy-CRLF: 1\r\n", ""), 10).is_some());
        assert!(d("sqli", "' AND SLEEP(5)-- -", resp(200, "", "ok"), 5100).unwrap().starts_with("Delay: 5100 ms"));
        assert!(d("sqli", "' AND SLEEP(5)-- -", resp(200, "", "ok"), 900).is_none());
        assert_eq!(d("lfi", "x", resp(500, "", "boom"), 10).unwrap(), "Server error 500 (baseline 200)");
        // already on the baseline page → not reported
        let base2 = baseline(&resp(200, "", "docs: root:x:0:0: example"), 10);
        assert!(detect("lfi", "x", &resp(200, "", "docs: root:x:0:0: example"), 10, Some(&base2), 4000, None).is_none());
        let custom = Regex::new("(?i)welcome back").unwrap();
        assert_eq!(detect("custom", "admin", &resp(200, "", "Welcome back admin"), 10, Some(&base), 4000, Some(&custom)).unwrap(), "Matched: Welcome back");
    }

    #[test]
    fn discovery_and_mining() {
        // discovery: a 404 baseline, a real page is flagged, another 404 is not
        let notfound = baseline(&resp(404, "", "<h1>Not Found</h1> nothing to see here at all"), 20);
        let d = |p: &str, r: Vec<u8>| detect("discovery", p, &r, 10, Some(&notfound), 4000, None);
        assert!(d("admin", resp(200, "", "<h1>Admin panel</h1> lots of real content here")).unwrap().starts_with("Exists: 200"));
        assert!(d("secret", resp(301, "Location: /login\r\n", "")).unwrap().starts_with("Exists: 301"));
        assert!(d("nope", resp(404, "", "<h1>Not Found</h1> nothing to see here at all")).is_none());
        // soft-404 site (always 200): a different body length still stands out
        let soft = baseline(&resp(200, "", "sorry, page not found, try the home page instead"), 20);
        assert!(detect("discovery", "x", &resp(200, "", "a real page with genuinely different and longer content than the soft 404"), 10, Some(&soft), 4000, None).is_some());
        // mining: a param that changes the response or reflects a canary
        let mbase = baseline(&resp(200, "", "normal page content of a fixed size here ok"), 20);
        assert!(detect("mining", "debug=1", &resp(200, "", "normal page content of a fixed size here ok PLUS debug traceback and more"), 10, Some(&mbase), 4000, None).unwrap().starts_with("Changed the response"));
        assert!(detect("mining", "q=blchzmine", &resp(200, "", "normal page content of a fixed size here ok, echo: blchzmine"), 10, Some(&mbase), 4000, None).unwrap().contains("reflected"));
        assert!(detect("mining", "nope=1", &resp(200, "", "normal page content of a fixed size here ok"), 10, Some(&mbase), 4000, None).is_none());
    }
}
