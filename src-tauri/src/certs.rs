//! What the "Client certificates" card shows about a certificate: its details in plain words,
//! the state of every rule (ready, needs the PIN, unplugged, expired …) and a test against a
//! real address, with and without the certificate.

use std::path::Path;

use serde::Serialize;
use x509_parser::prelude::*;

use crate::client::CertProbe;
use crate::upstream::{ClientCertRule, Identity};

#[derive(Serialize, Clone, Debug, Default)]
pub struct Details {
    /// Common name, or the first other readable part.
    pub name: String,
    pub subject: String,
    pub issuer: String,
    pub issuer_name: String,
    pub serial: String,
    pub not_before: String,
    pub not_after: String,
    pub days_left: i64,
    pub key: String,
    pub signature: String,
    /// Host names, e-mail addresses and user names in the certificate.
    pub names: Vec<String>,
    pub usages: Vec<String>,
    /// Usable to log in to a server (extended key usage; true when the certificate has none).
    pub client_auth: bool,
    pub ca: bool,
    pub self_signed: bool,
    pub sha1: String,
    pub sha256: String,
}

fn colons(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect::<Vec<_>>().join(":")
}

fn day(t: &ASN1Time) -> String {
    let d = t.to_datetime();
    format!("{:04}-{:02}-{:02}", d.year(), u8::from(d.month()), d.day())
}

fn general(n: &GeneralName) -> Option<String> {
    match n {
        GeneralName::DNSName(s) | GeneralName::RFC822Name(s) | GeneralName::URI(s) => Some(s.to_string()),
        GeneralName::IPAddress(b) if b.len() == 4 => Some(format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])),
        // Windows logon name (UPN): [0] EXPLICIT UTF8String
        GeneralName::OtherName(oid, v) if oid.to_id_string() == "1.3.6.1.4.1.311.20.2.3" => {
            let at = v.iter().rposition(|b| *b < 0x20)? + 1;
            Some(String::from_utf8_lossy(&v[at..]).into_owned())
        }
        _ => None,
    }
}

pub fn details(der: &[u8]) -> Option<Details> {
    use sha1::Digest;
    let (_, c) = X509Certificate::from_der(der).ok()?;
    let f = crate::upstream::x509_fields(der).unwrap_or_default();
    let now = (crate::engine::now_ms() / 1000) as i64;
    let mut d = Details {
        name: f.subject.clone(),
        subject: c.subject().to_string(),
        issuer: c.issuer().to_string(),
        issuer_name: f.issuer.clone(),
        serial: f.serial.clone(),
        not_before: day(&c.validity().not_before),
        not_after: day(&c.validity().not_after),
        days_left: (c.validity().not_after.timestamp() - now).div_euclid(86_400),
        key: match (f.key_type.as_str(), f.key_bits) {
            ("", _) => "unknown".into(),
            ("EC", n) if n > 0 => format!("EC P-{n}"),
            (k, 0) => k.to_string(),
            (k, n) => format!("{k} {n}"),
        },
        signature: match c.signature_algorithm.algorithm.to_id_string().as_str() {
            "1.2.840.113549.1.1.5" => "SHA-1 with RSA (old)".into(),
            "1.2.840.113549.1.1.4" => "MD5 with RSA (old)".into(),
            "1.2.840.113549.1.1.10" => "RSA-PSS".into(),
            "1.2.840.113549.1.1.11" => "SHA-256 with RSA".into(),
            "1.2.840.113549.1.1.12" => "SHA-384 with RSA".into(),
            "1.2.840.113549.1.1.13" => "SHA-512 with RSA".into(),
            "1.2.840.10045.4.3.2" => "ECDSA with SHA-256".into(),
            "1.2.840.10045.4.3.3" => "ECDSA with SHA-384".into(),
            "1.2.840.10045.4.3.4" => "ECDSA with SHA-512".into(),
            "1.3.101.112" => "Ed25519".into(),
            o => o.to_string(),
        },
        client_auth: true,
        ca: c.is_ca(),
        self_signed: c.subject() == c.issuer(),
        sha1: colons(&sha1::Sha1::digest(der)),
        sha256: colons(&sha2::Sha256::digest(der)),
        ..Default::default()
    };
    if let Ok(Some(san)) = c.subject_alternative_name() {
        d.names = san.value.general_names.iter().filter_map(general).collect();
    }
    if let Ok(Some(ku)) = c.key_usage() {
        d.usages.extend(ku.value.to_string().split(", ").filter(|s| !s.is_empty()).map(String::from));
    }
    if let Ok(Some(eku)) = c.extended_key_usage() {
        let e = eku.value;
        d.client_auth = e.client_auth || e.any;
        for (on, name) in [(e.client_auth, "Log in to servers (client authentication)"), (e.server_auth, "Server authentication"), (e.email_protection, "E-mail protection"), (e.code_signing, "Code signing"), (e.any, "Any purpose")] {
            if on {
                d.usages.push(name.into());
            }
        }
        for o in &e.other {
            d.usages.push(match o.to_id_string().as_str() {
                "1.3.6.1.4.1.311.20.2.2" => "Smart card logon (Windows)".into(),
                "1.3.6.1.4.1.311.10.3.12" => "Document signing".into(),
                "1.3.6.1.5.2.3.4" => "Kerberos logon (PKINIT)".into(),
                o => o.to_string(),
            });
        }
    }
    Some(d)
}

/// Problems worth telling before the certificate is even used.
pub fn warnings(chain: &[Details]) -> Vec<String> {
    let mut w = Vec::new();
    let Some(l) = chain.first() else { return w };
    if l.days_left < 0 {
        w.push(format!("It expired on {}.", l.not_after));
    } else if l.days_left <= 30 {
        w.push(format!("It expires in {} day{} ({}).", l.days_left, if l.days_left == 1 { "" } else { "s" }, l.not_after));
    }
    if l.not_before.as_str() > today().as_str() {
        w.push(format!("It is not valid before {}.", l.not_before));
    }
    if !l.client_auth {
        w.push("It is not meant for logging in to servers (no “client authentication” in its purposes): many servers refuse it.".into());
    }
    if l.ca {
        w.push("This is a CA certificate, not a personal one.".into());
    }
    w
}

fn today() -> String {
    let d = ::time::OffsetDateTime::now_utc();
    format!("{:04}-{:02}-{:02}", d.year(), u8::from(d.month()), d.day())
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct Status {
    pub id: String,
    /// ready · pin · missing · error · off
    pub state: String,
    pub text: String,
    /// The token is logged in (its PIN was entered this session).
    pub logged_in: bool,
    /// The key is on a device with a PIN, so logging in and out makes sense.
    pub token: bool,
    pub days_left: Option<i64>,
    pub chain: Vec<Details>,
    pub warnings: Vec<String>,
}

pub fn chain_of(id: &Identity) -> Vec<Details> {
    id.chain.iter().filter_map(|c| details(c.as_ref())).collect()
}

/// The identity of a rule, loaded without using its key (no PIN dialog).
pub fn load(data_dir: &Path, r: &ClientCertRule) -> anyhow::Result<Identity> {
    let mut id = match r.source.as_str() {
        "windows" => crate::tokenauth::windows_identity_cached(&r.id, &r.thumbprint)?,
        "pkcs11" => crate::tokenauth::pkcs11_unlocked(r).ok_or_else(|| anyhow::anyhow!("the token is locked: enter its PIN first (Log in)"))?,
        _ => {
            let p = crate::upstream::cert_dir(data_dir).join(&r.file);
            let pem = std::fs::read_to_string(&p).map_err(|e| anyhow::anyhow!("its stored file can't be read ({e})"))?;
            crate::upstream::parse_identity(&r.id, &pem)?
        }
    };
    id.force_tls12 |= r.tls12_only;
    id.late_cert = r.late_cert;
    Ok(id)
}

/// The state of every rule. Reads the Windows store once; opens no key and asks no PIN.
pub fn status(data_dir: &Path, rules: &[ClientCertRule]) -> Vec<Status> {
    let store: Option<Vec<String>> = rules.iter().any(|r| r.source == "windows").then(|| crate::tokenauth::list_windows_certs().unwrap_or_default().into_iter().map(|c| c.id.to_ascii_lowercase()).collect());
    rules
        .iter()
        .map(|r| {
            let mut s = Status { id: r.id.clone(), ..Default::default() };
            let mut set = |state: &str, text: String| {
                s.state = state.into();
                s.text = text;
            };
            let in_store = store.as_ref().is_some_and(|l| l.contains(&r.thumbprint.to_ascii_lowercase()));
            let loaded = if r.source == "windows" && !in_store { None } else { Some(load(data_dir, r)) };
            match (&loaded, r.source.as_str()) {
                (None, _) => set("missing", "Not in the Windows store: plug the token in, or import the certificate again".into()),
                (Some(Err(_)), "pkcs11") => set("pin", "Needs the token’s PIN (asked again after every start)".into()),
                (Some(Err(e)), _) => set("error", format!("{e:#}")),
                (Some(Ok(id)), src) => match (&id.unlock, src) {
                    (Some(u), _) if !u.on_token() => set("ready", "Ready".into()),
                    (Some(u), _) if u.unlocked() => {
                        set("ready", "Logged in".into());
                        s.logged_in = true;
                    }
                    (Some(_), _) => set("ready", "Ready. The PIN is asked on first use".into()),
                    (None, "pkcs11") => {
                        set("ready", "Logged in".into());
                        s.logged_in = true;
                    }
                    _ => set("ready", "Ready".into()),
                },
            }
            s.token = r.source == "pkcs11" || matches!(&loaded, Some(Ok(id)) if id.unlock.as_ref().is_some_and(|u| u.on_token()));
            if let Some(Ok(id)) = &loaded {
                s.chain = chain_of(id);
                s.warnings = warnings(&s.chain);
                s.days_left = s.chain.first().map(|d| d.days_left);
            }
            if !r.enabled {
                s.state = "off".into();
                s.text = "Switched off".into();
            }
            s
        })
        .collect()
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct Test {
    pub address: String,
    /// good · neutral · bad
    pub verdict: String,
    pub text: String,
    pub hints: Vec<String>,
    pub without: CertProbe,
    pub with: Option<CertProbe>,
    pub server: Option<Details>,
    pub chain: Vec<Details>,
}

/// A TLS alert in words. rustls prints the alert's name in the error.
fn alert(e: &str) -> Option<&'static str> {
    let l = e.to_ascii_lowercase();
    Some(if l.contains("certificaterequired") {
        "The server insists on a certificate and got none."
    } else if l.contains("unknownca") {
        "The server doesn’t know the CA that issued the certificate."
    } else if l.contains("certificateexpired") {
        "The server says the certificate has expired."
    } else if l.contains("certificaterevoked") {
        "The server says the certificate was revoked."
    } else if l.contains("certificateunknown") || l.contains("badcertificate") {
        "The server refused the certificate without saying why (often: wrong CA, or not registered)."
    } else if l.contains("unsupportedcertificate") {
        "The server doesn’t accept this kind of certificate (its key type or its purposes)."
    } else if l.contains("accessdenied") {
        "The certificate is valid, but the server doesn’t let it in."
    } else if l.contains("handshakefailure") {
        "The server ended the handshake (usually: no suitable certificate, or no common cipher)."
    } else if l.contains("connection reset") || l.contains("unexpected eof") || l.contains("close_notify") || l.contains("forcibly closed") || l.contains("aborted") {
        "The server closed the connection without a reason: with TLS 1.3 this is how many servers refuse a certificate."
    } else {
        return None;
    })
}

/// Answers that mean "you are not allowed", as opposed to a page.
fn denied(status: Option<u16>) -> bool {
    matches!(status, Some(400 | 401 | 403 | 495 | 496 | 497))
}

pub fn judge(without: &CertProbe, with: Option<&CertProbe>, chain: &[Details]) -> (&'static str, String, Vec<String>) {
    let mut hints = Vec::new();
    if !without.connected && without.tls.is_empty() && !without.asked && with.map_or(true, |w| !w.connected && w.tls.is_empty() && !w.asked) {
        return ("bad", format!("The server could not be reached over TLS: {}", without.error.as_deref().unwrap_or_default().split(" [route:").next().unwrap_or_default()), hints);
    }
    let asked = without.asked || with.is_some_and(|w| w.asked);
    let cas = if without.cas.is_empty() { with.map(|w| w.cas.clone()).unwrap_or_default() } else { without.cas.clone() };
    let Some(w) = with else {
        return if asked {
            ("neutral", if without.status.is_some() && !denied(without.status) { "The server asks for a certificate, but also answers without one.".into() } else { "The server asks for a client certificate. Add one for this host.".into() }, hints)
        } else {
            ("neutral", "The server doesn’t ask for a certificate on this address.".into(), hints)
        };
    };
    let issuers: Vec<&str> = chain.iter().flat_map(|d| [d.issuer_name.as_str(), d.name.as_str()]).collect();
    let listed = cas.is_empty() || cas.iter().any(|c| issuers.iter().any(|i| i.eq_ignore_ascii_case(c)));
    if asked && !listed {
        hints.push(format!("The server accepts certificates from {}. This one is from “{}”: probably the wrong certificate (test instead of production?).", cas.iter().take(4).map(|c| format!("“{c}”")).collect::<Vec<_>>().join(", "), chain.first().map(|d| d.issuer_name.as_str()).unwrap_or("")));
    }
    hints.extend(warnings(chain));
    if let [l] = chain {
        if !l.self_signed {
            hints.push(format!("Only the certificate itself is sent, without the one of its issuer (“{}”). Servers that don’t know that issuer refuse it.", l.issuer_name));
        }
    }
    match (&w.error, w.status) {
        (Some(e), _) => {
            let why = alert(e).map(String::from).unwrap_or_else(|| e.clone());
            ("bad", format!("Refused. {why}"), hints)
        }
        (None, st) if !asked => {
            hints.clear();
            hints.push("Some sites ask only on certain pages: add the path of a protected page to the address.".into());
            ("neutral", format!("The server doesn’t ask for a certificate on this address (it answers {}).", st.map(|s| s.to_string()).unwrap_or_else(|| "nothing".into())), hints)
        }
        (None, st) if denied(st) && (denied(without.status) || without.error.is_some()) => {
            hints.push("The certificate was sent, and the web server still said no. It may be valid but not registered for this application.".into());
            ("bad", format!("The certificate was sent, but the answer is {}.", st.unwrap_or(0)), hints)
        }
        (None, st) => {
            let st = st.map(|s| s.to_string()).unwrap_or_else(|| "nothing".into());
            if without.error.is_some() || denied(without.status) {
                hints.retain(|h| !h.starts_with("Only the certificate itself") && !h.starts_with("The server accepts certificates from"));
                ("good", format!("Works. The server accepts this certificate (it answers {st}); without it the answer is {}.", without.status.map(|s| s.to_string()).unwrap_or_else(|| "a refusal".into())), hints)
            } else {
                ("good", format!("The certificate was sent and the server answers {st}. It answers {} without one too, so the certificate is optional here.", without.status.unwrap_or(0)), hints)
            }
        }
    }
}

/// "host", "host:8443", "https://host/path" → (target, path)
pub fn address(s: &str) -> Option<(crate::http::Target, String)> {
    let s = s.trim();
    let s = s.strip_prefix("https://").or_else(|| s.strip_prefix("HTTPS://")).unwrap_or(s);
    if s.is_empty() || s.contains("://") || s.contains(['*', ' ', ',']) {
        return None;
    }
    let cut = s.find(['/', '?']).unwrap_or(s.len());
    let (host, port) = crate::http::split_host_port(&s[..cut], 443);
    let path = match &s[cut..] {
        "" => "/".to_string(),
        p if p.starts_with('?') => format!("/{p}"),
        p => p.to_string(),
    };
    (!host.is_empty()).then(|| (crate::http::Target { host, port, tls: true }, path))
}

pub async fn test(data_dir: &Path, rule: Option<&ClientCertRule>, addr: &str, timeout: std::time::Duration) -> Result<Test, String> {
    let (t, path) = address(addr).ok_or("Enter one address, for example secure.example.com or https://secure.example.com/login")?;
    let identity = match rule {
        Some(r) => {
            let (dir, r) = (data_dir.to_path_buf(), r.clone());
            let id = tauri::async_runtime::spawn_blocking(move || load(&dir, &r)).await.map_err(|e| e.to_string())?.map_err(|e| format!("{e:#}"))?;
            crate::certprompt::ensure_unlocked(&id).await.map_err(|e| format!("{e:#}"))?;
            Some(id)
        }
        None => None,
    };
    let without = crate::client::cert_probe(&t, &path, None, timeout).await;
    let with = match &identity {
        Some(id) => Some(crate::client::cert_probe(&t, &path, Some(id), timeout).await),
        None => None,
    };
    let chain = identity.as_ref().map(chain_of).unwrap_or_default();
    let (verdict, text, hints) = judge(&without, with.as_ref(), &chain);
    let server = without.server.as_deref().or(with.as_ref().and_then(|w| w.server.as_deref())).and_then(details);
    Ok(Test { address: format!("{}{path}", t.origin()), verdict: verdict.into(), text, hints, without, with, server, chain })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cert(cn: &str, days: i64, eku: &[rcgen::ExtendedKeyUsagePurpose]) -> Vec<u8> {
        let mut p = rcgen::CertificateParams::new(vec!["client.test".to_string()]).unwrap();
        p.distinguished_name = rcgen::DistinguishedName::new();
        p.distinguished_name.push(rcgen::DnType::CommonName, cn);
        p.distinguished_name.push(rcgen::DnType::OrganizationName, "Acme");
        p.not_before = ::time::OffsetDateTime::now_utc() - ::time::Duration::days(400);
        p.not_after = ::time::OffsetDateTime::now_utc() + ::time::Duration::days(days) + ::time::Duration::hours(1);
        p.extended_key_usages = eku.to_vec();
        let k = rcgen::KeyPair::generate().unwrap();
        p.self_signed(&k).unwrap().der().to_vec()
    }
    fn ok(status: u16) -> CertProbe {
        CertProbe { connected: true, tls: "TLS 1.3".into(), asked: true, status: Some(status), ..Default::default() }
    }
    fn refused(e: &str) -> CertProbe {
        CertProbe { tls: "TLS 1.3".into(), asked: true, cas: vec!["Bank CA".into()], error: Some(e.into()), ..Default::default() }
    }

    #[test]
    fn reads_a_certificate() {
        use rcgen::ExtendedKeyUsagePurpose as E;
        let d = details(&cert("Jane Doe", 200, &[E::ClientAuth])).unwrap();
        assert_eq!((d.name.as_str(), d.days_left, d.client_auth, d.self_signed, d.key.as_str()), ("Jane Doe", 200, true, true, "EC P-256"));
        assert!(d.subject.contains("O=Acme"), "{}", d.subject);
        assert_eq!(d.names, ["client.test"]);
        assert!(warnings(&[d]).is_empty());
        let d = details(&cert("Web", -3, &[E::ServerAuth])).unwrap();
        assert!(!d.client_auth && d.days_left < 0);
        let w = warnings(&[d]).join(" ");
        assert!(w.contains("expired") && w.contains("client authentication"), "{w}");
        assert!(warnings(&[details(&cert("Soon", 5, &[])).unwrap()])[0].contains("expires in 5 days"));
        assert!(details(b"garbage").is_none());
    }

    #[test]
    fn verdicts() {
        let me = [Details { name: "Jane".into(), issuer_name: "Bank CA".into(), days_left: 99, client_auth: true, ..Default::default() }];
        let other = [Details { name: "Jane".into(), issuer_name: "Test CA".into(), days_left: 99, client_auth: true, ..Default::default() }];
        let v = |a: &CertProbe, b: Option<&CertProbe>, c: &[Details]| judge(a, b, c);
        let r = v(&refused("received fatal alert: CertificateRequired"), Some(&ok(200)), &me);
        assert_eq!(r.0, "good");
        assert!(r.1.starts_with("Works."), "{}", r.1);
        let r = v(&refused("x"), Some(&refused("received fatal alert: UnknownCA")), &other);
        assert_eq!(r.0, "bad");
        assert!(r.1.contains("doesn’t know the CA") && r.2[0].contains("“Bank CA”") && r.2[0].contains("Test CA"), "{r:?}");
        assert_eq!(v(&ok(403), Some(&ok(403)), &me).0, "bad");
        assert_eq!(v(&ok(403), Some(&ok(200)), &me).0, "good");
        assert!(v(&ok(200), Some(&ok(200)), &me).1.contains("optional"));
        let quiet = CertProbe { asked: false, ..ok(200) };
        assert_eq!(v(&quiet, Some(&quiet), &me).0, "neutral");
        assert!(v(&refused("x"), None, &[]).1.contains("Add one"));
        let dead = CertProbe { error: Some("connection refused".into()), ..Default::default() };
        assert!(v(&dead, Some(&dead), &me).1.contains("could not be reached"));
    }

    #[test]
    fn addresses() {
        let a = |s: &str| address(s).map(|(t, p)| format!("{}:{}{p}", t.host, t.port));
        assert_eq!(a("bank.test").as_deref(), Some("bank.test:443/"));
        assert_eq!(a(" https://bank.test:8443/a?b=1 ").as_deref(), Some("bank.test:8443/a?b=1"));
        assert_eq!(a("bank.test?x").as_deref(), Some("bank.test:443/?x"));
        assert!(a("*.bank.test").is_none() && a("http://x.test").is_none() && a("").is_none());
    }
}
