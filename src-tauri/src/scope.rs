//! Target scope matching. Patterns are host globs (`*.example.com`);
//! a leading `!` or `-` makes a pattern an exclusion. No include patterns
//! means everything is in scope.

fn normalize(p: &str) -> String {
    let mut p = p.trim().to_ascii_lowercase();
    if let Some(i) = p.find("://") {
        p = p[i + 3..].to_string();
    }
    if let Some(i) = p.find('/') {
        p.truncate(i);
    }
    if !p.starts_with('[') {
        if let Some((h, port)) = p.rsplit_once(':') {
            if port.chars().all(|c| c.is_ascii_digit()) {
                p = h.to_string();
            }
        }
    }
    p
}

fn glob(pattern: &str, s: &str) -> bool {
    let (p, s) = (pattern.as_bytes(), s.as_bytes());
    let (mut pi, mut si) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while si < s.len() {
        if pi < p.len() && (p[pi] == s[si] || p[pi] == b'?') {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            mark = si;
            pi += 1;
        } else if let Some(st) = star {
            pi = st + 1;
            mark += 1;
            si = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// `10.20.0.0/16`-style patterns: does an IPv4 host fall in the range?
pub(crate) fn cidr_match(pattern: &str, host: &str) -> Option<bool> {
    let (ip, bits) = pattern.trim().split_once('/')?;
    let base: std::net::Ipv4Addr = ip.trim().parse().ok()?;
    let bits: u32 = bits.trim().parse().ok().filter(|b| *b <= 32)?;
    let h: std::net::Ipv4Addr = match host.parse() {
        Ok(h) => h,
        Err(_) => return Some(false),
    };
    let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
    Some(u32::from(base) & mask == u32::from(h) & mask)
}

fn pattern_match(pattern: &str, host: &str) -> bool {
    cidr_match(pattern, host).unwrap_or_else(|| glob(&normalize(pattern), host))
}

pub fn in_scope(patterns: &[String], host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let mut includes = 0;
    let mut matched = false;
    for raw in patterns {
        let t = raw.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(ex) = t.strip_prefix('!').or_else(|| t.strip_prefix('-')) {
            if pattern_match(ex, &host) {
                return false;
            }
        } else {
            includes += 1;
            if pattern_match(t, &host) {
                matched = true;
            }
        }
    }
    includes == 0 || matched
}

#[cfg(test)]
mod cidr_tests {
    use super::*;

    #[test]
    fn cidr_patterns() {
        let p = vec!["10.20.0.0/16".to_string(), "!10.20.5.0/24".to_string()];
        assert!(in_scope(&p, "10.20.1.7"));
        assert!(!in_scope(&p, "10.20.5.9"));
        assert!(!in_scope(&p, "10.21.0.1"));
        assert!(!in_scope(&p, "intranet.corp"));
        assert!(in_scope(&["*.corp".to_string()], "intranet.corp"));
    }
}
