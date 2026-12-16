//! Files log: every file and endpoint seen across proxied traffic, de-duplicated, plus a web-root
//! path-candidate generator. When you find a path-traversal / LFI that wants an **absolute** path
//! (`?file=/var/www/html/uploads/shell.php`), the generator guesses where a known URL path lives on
//! disk, from the common web-root layouts and the site's hostname — so you have a ready list to try.

use serde::Serialize;

use crate::engine::Engine;

#[derive(Serialize, Clone)]
pub struct FileRow {
    /// the history id of the most recent (answered) request for this path
    pub id: u64,
    pub url: String,
    pub host: String,
    pub port: u16,
    pub tls: bool,
    /// the URL path, query stripped
    pub path: String,
    pub name: String,
    pub ext: String,
    /// looks like a directory (last segment has no extension)
    pub dir: bool,
    pub status: Option<u16>,
    pub size: Option<usize>,
    pub mime: String,
    pub seen: u32,
}

fn authority(host: &str, port: u16, tls: bool) -> String {
    if (tls && port == 443) || (!tls && port == 80) {
        host.to_string()
    } else {
        format!("{host}:{port}")
    }
}

/// Every distinct (host, path) observed in History, newest status kept.
pub fn list(eng: &Engine) -> Vec<FileRow> {
    use std::collections::HashMap;
    let mut map: HashMap<(String, u16, bool, String), FileRow> = HashMap::new();
    for s in eng.summaries() {
        let path = s.path.split(['?', '#']).next().unwrap_or(&s.path).to_string();
        if path.is_empty() {
            continue;
        }
        let name = path.rsplit('/').next().unwrap_or("").to_string();
        let dir = !name.contains('.');
        let url = format!("{}://{}{}", if s.tls { "https" } else { "http" }, authority(&s.host, s.port, s.tls), path);
        let key = (s.host.clone(), s.port, s.tls, path.clone());
        let row = map.entry(key).or_insert(FileRow {
            id: s.id,
            url,
            host: s.host.clone(),
            port: s.port,
            tls: s.tls,
            path,
            name,
            ext: s.ext.clone(),
            dir,
            status: None,
            size: None,
            mime: String::new(),
            seen: 0,
        });
        row.seen += 1;
        // keep the latest answered request's details
        if s.id >= row.id {
            row.id = s.id;
            if s.status.is_some() {
                row.status = s.status;
                row.size = s.length;
                row.mime = s.mime.clone();
                if !s.ext.is_empty() {
                    row.ext = s.ext.clone();
                }
            }
        }
    }
    let mut v: Vec<FileRow> = map.into_values().collect();
    v.sort_by(|a, b| a.host.cmp(&b.host).then_with(|| a.path.cmp(&b.path)));
    v
}

#[derive(Serialize, Clone)]
pub struct Candidate {
    pub path: String,
    pub note: String,
}

fn add(out: &mut Vec<Candidate>, path: String, note: &str) {
    if !out.iter().any(|c| c.path == path) {
        out.push(Candidate { path, note: note.to_string() });
    }
}

/// Guess absolute filesystem paths for a URL path, across the common web-root layouts and the
/// site's hostname. `os` is "linux" | "windows" | "both". Ordered most-likely first.
pub fn candidates(host: &str, url_path: &str, os: &str) -> Vec<Candidate> {
    let host = host.split(':').next().unwrap_or(host).trim().to_ascii_lowercase();
    let labels: Vec<&str> = host.split('.').filter(|s| !s.is_empty()).collect();
    let first = labels.first().copied().unwrap_or("app");
    // the registrable-ish name: the label before the TLD (bedside in research.bedside.htb)
    let sld = if labels.len() >= 2 { labels[labels.len() - 2] } else { first };

    // normalise the URL path (query stripped, leading slash)
    let mut p = url_path.split(['?', '#']).next().unwrap_or(url_path).to_string();
    if !p.starts_with('/') {
        p.insert(0, '/');
    }
    let p = p.trim_end_matches('/').to_string();
    let p = if p.is_empty() { "/".to_string() } else { p };

    // app-name variants to try as a web-root subdirectory: the full host always, plus the
    // first label and the second-level name — but not bare numbers (IP octets make no sense here)
    let mut apps: Vec<String> = vec![host.clone()];
    for a in [first, sld] {
        if !a.is_empty() && !a.chars().all(|c| c.is_ascii_digit()) && !apps.iter().any(|x| x == a) {
            apps.push(a.to_string());
        }
    }

    let mut out = Vec::new();
    let linux = os != "windows";
    let windows = os == "windows" || os == "both";

    if linux {
        add(&mut out, format!("/var/www/html{p}"), "Apache / Debian default");
        add(&mut out, format!("/var/www{p}"), "common");
        for a in &apps {
            add(&mut out, format!("/var/www/{a}{p}"), "virtual-host docroot");
        }
        for a in &apps {
            add(&mut out, format!("/var/www/{a}/public{p}"), "vhost public/");
        }
        for a in &apps {
            add(&mut out, format!("/var/www/{a}/html{p}"), "vhost html/");
        }
        for a in &apps {
            add(&mut out, format!("/var/www/html/{a}{p}"), "app subdirectory");
        }
        add(&mut out, format!("/usr/share/nginx/html{p}"), "nginx default");
        for a in &apps {
            add(&mut out, format!("/srv/www/{a}{p}"), "srv virtual host");
        }
        add(&mut out, format!("/srv/www{p}"), "srv");
        add(&mut out, format!("/srv/http{p}"), "Arch / nginx");
        add(&mut out, format!("/usr/local/apache2/htdocs{p}"), "Apache source build");
        add(&mut out, format!("/usr/local/www/apache24/data{p}"), "FreeBSD");
        add(&mut out, format!("/app{p}"), "Docker app");
        for a in &apps {
            add(&mut out, format!("/opt/{a}{p}"), "opt app");
        }
        add(&mut out, format!("/opt/app{p}"), "Docker / opt");
        for a in &apps {
            add(&mut out, format!("/home/{a}/public_html{p}"), "user home");
        }
    }
    if windows {
        let wp = p.replace('/', "\\");
        add(&mut out, format!(r"C:\inetpub\wwwroot{wp}"), "IIS default");
        add(&mut out, format!(r"C:\xampp\htdocs{wp}"), "XAMPP");
        add(&mut out, format!(r"C:\wamp64\www{wp}"), "WAMP");
        add(&mut out, format!(r"C:\wamp\www{wp}"), "WAMP");
        add(&mut out, format!(r"C:\laragon\www{wp}"), "Laragon");
        add(&mut out, format!(r"C:\Program Files\Apache Group\Apache2\htdocs{wp}"), "Apache");
        for a in &apps {
            add(&mut out, format!(r"C:\inetpub\{a}{wp}"), "IIS virtual host");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidates_cover_common_webroots() {
        let c = candidates("research.bedside.htb", "/uploads", "linux");
        let paths: Vec<&str> = c.iter().map(|x| x.path.as_str()).collect();
        for want in [
            "/var/www/html/uploads",
            "/var/www/uploads",
            "/var/www/research.bedside.htb/uploads",
            "/var/www/research/uploads",
            "/var/www/html/research/uploads",
            "/srv/www/research.bedside.htb/uploads",
            "/app/uploads",
            "/opt/research/uploads",
            "/usr/share/nginx/html/uploads",
        ] {
            assert!(paths.contains(&want), "missing {want} in {paths:?}");
        }
        // the hostname variant is distinct from the first-label variant
        assert!(paths.contains(&"/var/www/bedside/uploads"), "sld variant: {paths:?}");
    }

    #[test]
    fn windows_paths_and_query_stripping() {
        let c = candidates("example.com:8080", "/admin/download?file=x", "windows");
        let paths: Vec<&str> = c.iter().map(|x| x.path.as_str()).collect();
        assert!(paths.contains(&r"C:\inetpub\wwwroot\admin\download"), "{paths:?}");
        assert!(paths.contains(&r"C:\xampp\htdocs\admin\download"), "{paths:?}");
        assert!(paths.iter().all(|p| !p.contains('?')), "query not stripped: {paths:?}");
    }

    #[test]
    fn both_includes_linux_and_windows() {
        let c = candidates("a.test", "/x.php", "both");
        assert!(c.iter().any(|x| x.path.starts_with("/var/www")));
        assert!(c.iter().any(|x| x.path.starts_with(r"C:\")));
    }
}
