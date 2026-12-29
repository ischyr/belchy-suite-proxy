//! Upstream HTTP(S) client shared by the proxy, Repeater and Intruder.
//! Upstream certificates are deliberately NOT verified (this is a testing proxy).

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio_rustls::TlsConnector;

use crate::http::{self, Target};

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
pub type BoxIo = Box<dyn Io>;

#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

// ---------------------------------------------------------------------------- client-cert requests
//
// Hosts without a configured client certificate still use a resolver: rustls calls it whenever a
// server sends a CertificateRequest, so Belchy learns that the site wants a certificate (mutual
// TLS, smartcard / USB-token logins) and can ask the user — like the browser does. It never
// presents anything itself. One shared instance keeps TLS session resumption working.

tokio::task_local! {
    /// Set around a handshake: receives the server's acceptable CA names if it asks for a cert.
    static CERT_REQUEST: Arc<Mutex<Option<Vec<String>>>>;
}

#[derive(Debug)]
struct CertRequestProbe;

impl rustls::client::ResolvesClientCert for CertRequestProbe {
    fn resolve(&self, root_hint_subjects: &[&[u8]], _sigschemes: &[SignatureScheme]) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let cas: Vec<String> = root_hint_subjects.iter().map(|dn| crate::upstream::dn_display(dn)).filter(|s| !s.is_empty()).collect();
        let _ = CERT_REQUEST.try_with(|slot| *slot.lock().unwrap() = Some(cas));
        None // answer with no certificate; the caller decides whether to prompt and reconnect
    }
    fn has_certs(&self) -> bool {
        false
    }
}

/// Which application protocols to offer in the TLS handshake (ALPN).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Alpn {
    /// HTTP/1.1 only (the default for everything)
    H1,
    /// HTTP/2 only (a request written as `… HTTP/2`)
    H2,
    /// HTTP/2 if the server supports it, else HTTP/1.1 (proxy "HTTP/2 upstream")
    Auto,
}

fn connector(alpn: Alpn) -> &'static TlsConnector {
    static C: [OnceLock<TlsConnector>; 3] = [OnceLock::new(), OnceLock::new(), OnceLock::new()];
    let (slot, protos): (usize, Vec<Vec<u8>>) = match alpn {
        Alpn::H1 => (0, vec![b"http/1.1".to_vec()]),
        Alpn::H2 => (1, vec![b"h2".to_vec()]),
        Alpn::Auto => (2, vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
    };
    C[slot].get_or_init(|| {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .expect("TLS protocol versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
            .with_client_cert_resolver(Arc::new(CertRequestProbe));
        cfg.alpn_protocols = protos;
        TlsConnector::from(Arc::new(cfg))
    })
}

/// For web estate discovery: no certificate checks, no client certificate, HTTP/1.1.
/// TLS 1.2 / 1.3 without certificate checks, offering h2 and http/1.1: the TLS scan uses it to read
/// the certificate chain and the negotiated ALPN (trust is checked separately).
pub fn inspect_connector() -> &'static TlsConnector {
    static C: OnceLock<TlsConnector> = OnceLock::new();
    C.get_or_init(|| {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .expect("TLS protocol versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        TlsConnector::from(Arc::new(cfg))
    })
}

pub fn discovery_connector() -> &'static TlsConnector {
    static C: OnceLock<TlsConnector> = OnceLock::new();
    C.get_or_init(|| {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .expect("TLS protocol versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        TlsConnector::from(Arc::new(cfg))
    })
}

/// TLS 1.2 only, HTTP/1.1: checks whether a page asks for the client certificate by
/// renegotiating (see `latecert`). Never presents a certificate itself.
pub fn tls12_probe_connector() -> &'static TlsConnector {
    static C: OnceLock<TlsConnector> = OnceLock::new();
    C.get_or_init(|| {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS12])
            .expect("TLS 1.2")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
            .with_client_cert_resolver(Arc::new(CertRequestProbe));
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        TlsConnector::from(Arc::new(cfg))
    })
}

/// A TLS connector presenting `id` as the client certificate (mutual TLS), cached per identity.
fn connector_with_cert(alpn: Alpn, id: &crate::upstream::Identity, force_tls12: bool) -> Result<TlsConnector> {
    static C: OnceLock<Mutex<HashMap<(String, u8), TlsConnector>>> = OnceLock::new();
    let slot = alpn as u8;
    // key includes force_tls12 so toggling it rebuilds the connector instead of reusing a stale one
    let key = (format!("{}#{}", id.id, force_tls12 as u8), slot);
    let cache = C.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(c) = cache.lock().unwrap().get(&key) {
        return Ok(c.clone());
    }
    let protos: Vec<Vec<u8>> = match alpn {
        Alpn::H1 => vec![b"http/1.1".to_vec()],
        Alpn::H2 => vec![b"h2".to_vec()],
        Alpn::Auto => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
    };
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    // RSA tokens that only sign PKCS#1 v1.5 can't satisfy TLS 1.3 client auth (which needs PSS),
    // so those identities are pinned to TLS 1.2 where PKCS#1 is valid.
    let versions: &[&rustls::SupportedProtocolVersion] = if force_tls12 { &[&rustls::version::TLS12] } else { rustls::ALL_VERSIONS };
    let mut cfg = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(versions)
        .expect("TLS protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
        .with_client_cert_resolver(crate::upstream::resolver(id));
    cfg.alpn_protocols = protos;
    let c = TlsConnector::from(Arc::new(cfg));
    cache.lock().unwrap().insert(key, c.clone());
    Ok(c)
}

pub async fn connect(t: &Target, timeout: Duration) -> Result<BoxIo> {
    Ok(connect_alpn(t, timeout, Alpn::H1).await?.0)
}

/// Connects and returns the protocol the server picked via ALPN (None for plain TCP or no ALPN).
///
/// Client certificates: a configured identity (PEM, Windows store / smartcard, PKCS#11 token) is
/// presented when the server asks. A hardware token is logged in first (one PIN dialog). If the
/// server asks and nothing is configured for the host, the user is prompted to pick a certificate
/// and the connection is retried with it.
pub async fn connect_alpn(t: &Target, timeout: Duration, alpn: Alpn) -> Result<(BoxIo, Option<String>)> {
    let mut prompted = false;
    loop {
        // direct, or tunnelled through the host's upstream proxy (HTTP CONNECT / SOCKS5)
        let io = crate::upstream::dial(&t.host, t.port, timeout).await?;
        if !t.tls {
            return Ok((io, None));
        }
        let name = ServerName::try_from(t.host.clone()).map_err(|_| anyhow!("invalid TLS server name: {}", t.host))?;
        let identity = crate::upstream::client_identity(&t.host);
        // a site that asks for the certificate on specific pages (renegotiation): Windows SChannel
        if crate::latecert::enabled(&t.host) || identity.as_ref().map_or(false, |i| i.late_cert) {
            return connect_late_cert(io, t, identity.as_deref()).await;
        }
        // Chrome impersonation (not with a client certificate: those hosts keep using rustls)
        let mut io = io;
        if identity.is_none() && crate::impersonate::enabled() && !crate::impersonate::tls12_only(&t.host) {
            let protos: &[&str] = match alpn {
                Alpn::H1 => &["http/1.1"],
                Alpn::H2 => &["h2"],
                Alpn::Auto => &["h2", "http/1.1"],
            };
            match tokio::time::timeout(timeout, crate::impersonate::connect(io, &t.host, protos)).await {
                Ok(Ok(c)) => {
                    crate::impersonate::note_ok(&c);
                    return Ok((c.io, c.alpn));
                }
                // TLS 1.2 only, or the server wants a client certificate → rustls below
                Ok(Err(crate::impersonate::ImpError::Tls12)) => crate::impersonate::mark_tls12(&t.host),
                Ok(Err(crate::impersonate::ImpError::Other(e))) => crate::impersonate::note_fallback(&t.host, &format!("{e:#}")),
                Err(_) => return Err(anyhow!("TLS handshake with {} timed out", t.host)),
            }
            // the socket was used by the failed attempt: reconnect for rustls
            io = crate::upstream::dial(&t.host, t.port, timeout).await?;
        }
        // a smartcard / USB token is logged in once, before the handshake (its PIN dialog), so no
        // handshake stalls — or times out — while the user types the PIN
        if let Some(id) = &identity {
            crate::certprompt::ensure_unlocked(id).await?;
        }
        let force_tls12 = identity.as_ref().map(|i| i.force_tls12 || crate::tokenauth::forced_tls12(&i.id)).unwrap_or(false);
        let conn = match &identity {
            Some(id) => connector_with_cert(alpn, id, force_tls12)?,
            None => connector(alpn).clone(),
        };
        let asked: Arc<Mutex<Option<Vec<String>>>> = Arc::default();
        // watch the wire for a later renegotiation (the server asking for the certificate again)
        let io: BoxIo = Box::new(crate::latecert::Sniff::new(io, &t.host));
        // a hardware token signs one handshake at a time: wait for this identity's turn
        let _turn = match &identity {
            Some(id) if id.kind != "pem" => Some(
                tokio::time::timeout(timeout * 3, crate::tokenauth::handshake_turn(&id.id))
                    .await
                    .map_err(|_| anyhow!("the token is busy with other connections to {} — try again", t.host))?,
            ),
            _ => None,
        };
        let res = CERT_REQUEST.scope(asked.clone(), tokio::time::timeout(timeout, conn.connect(name, io))).await;
        drop(_turn);
        let cert_request = asked.lock().unwrap().take();
        let server_cas = cert_request.clone();

        // the server wants a client certificate and none is configured for this host: ask the
        // user (like the browser's "identify yourself" dialog), then reconnect with the choice
        if identity.is_none() && !prompted {
            if let Some(cas) = cert_request {
                prompted = true;
                if crate::certprompt::ask(&t.host, cas).await == crate::certprompt::Outcome::Use {
                    continue;
                }
            }
        }

        let res = res.map_err(|_| anyhow!("TLS handshake with {} timed out", t.host))?;
        match res {
            Ok(tls) => {
                let chosen = tls.get_ref().1.alpn_protocol().map(|p| String::from_utf8_lossy(p).into_owned());
                return Ok((Box::new(tls), chosen));
            }
            Err(e) => {
                let msg = format!("{e:#}");
                // a token that can't make the RSA-PSS signature TLS 1.3 requires: retry on TLS 1.2
                if let Some(id) = &identity {
                    if id.kind != "pem" && !force_tls12 && msg.contains("sign failed") && !msg.contains("PIN") && !msg.contains("removed") && !msg.contains("busy") && !msg.contains("reset") && !msg.contains("interrupted") && !msg.contains("timed out") && !msg.contains("service") {
                        crate::tokenauth::mark_tls12(&id.id);
                        continue;
                    }
                }
                // the server refused the handshake (an alert, or nothing in common)
                let refused = msg.contains("received fatal alert") || msg.contains("PeerIncompatible") || msg.contains("peer is incompatible") || msg.contains("no shared") || msg.contains("HandshakeFailure");
                if refused {
                    // 1. a token on TLS 1.3 signs with RSA-PSS; TLS 1.2 lets it use PKCS#1 v1.5,
                    //    which every token and server accepts
                    if let Some(id) = &identity {
                        if id.kind != "pem" && !force_tls12 && server_cas.is_some() {
                            crate::tokenauth::mark_tls12(&id.id);
                            continue;
                        }
                    }
                    // 2. Windows TLS (SChannel): the chain Windows builds, the token driven by
                    //    Windows itself, the cipher suites older servers insist on — as Edge does
                    let schannel_ok = cfg!(windows) && identity.as_ref().map_or(true, |i| i.thumbprint.is_some());
                    // (both outcomes return: SChannel is tried once per connection)
                    if schannel_ok {
                        let io2 = crate::upstream::dial(&t.host, t.port, timeout).await?;
                        match connect_late_cert(io2, t, identity.as_deref()).await {
                            Ok(r) => {
                                crate::latecert::enable(&t.host);
                                return Ok(r);
                            }
                            Err(e2) => {
                                let why = handshake_diagnosis(&identity, server_cas.as_deref(), force_tls12);
                                return Err(anyhow!("{msg}; Windows TLS (SChannel) failed too: {e2:#}")).with_context(|| format!("TLS handshake with {} failed — {why}", t.host));
                            }
                        }
                    }
                }
                let hint = match &identity {
                    Some(_) => format!(" — {}", handshake_diagnosis(&identity, server_cas.as_deref(), force_tls12)),
                    None if prompted => " (the server requires a client certificate — none was sent)".to_string(),
                    None => String::new(),
                };
                return Err(anyhow!(e)).with_context(|| format!("TLS handshake with {} failed{hint}", t.host));
            }
        }
    }
}

/// One try of a TLS server for the certificate test: what it asked for and what it answered.
#[derive(serde::Serialize, Clone, Debug, Default)]
pub struct CertProbe {
    /// The handshake was completed (with TLS 1.3 the server can still refuse right after it).
    pub connected: bool,
    pub tls: String,
    pub cipher: String,
    /// The server asked for a client certificate during the handshake.
    pub asked: bool,
    /// The CAs it accepts (empty: any).
    pub cas: Vec<String>,
    pub status: Option<u16>,
    pub title: String,
    pub error: Option<String>,
    pub ms: u64,
    /// The server's own certificate.
    #[serde(skip)]
    pub server: Option<Vec<u8>>,
}

/// Connects once, with or without a client certificate, and asks for `path`. No prompt, no
/// session kept for later, nothing learned about the host.
pub async fn cert_probe(t: &Target, path: &str, identity: Option<&crate::upstream::Identity>, timeout: Duration) -> CertProbe {
    let started = std::time::Instant::now();
    let mut p = CertProbe::default();
    let asked: Arc<Mutex<Option<Vec<String>>>> = Arc::default();
    if let Err(e) = tokio::time::timeout(timeout, CERT_REQUEST.scope(asked.clone(), probe_once(t, path, identity, &mut p))).await.unwrap_or_else(|_| Err(anyhow!("no answer within {} seconds", timeout.as_secs()))) {
        p.error = Some(format!("{e:#}"));
    }
    if let Some(cas) = asked.lock().unwrap().take() {
        p.asked = true;
        p.cas = cas;
    }
    p.ms = started.elapsed().as_millis() as u64;
    p
}

async fn probe_once(t: &Target, path: &str, identity: Option<&crate::upstream::Identity>, p: &mut CertProbe) -> Result<()> {
    use tokio::io::AsyncWriteExt;
    let io = crate::upstream::dial(&t.host, t.port, Duration::from_secs(20)).await?;
    // a site that asks on certain pages only: Windows TLS, which can present it at any moment
    let mut io: BoxIo = if identity.is_some_and(|i| i.late_cert && i.thumbprint.is_some()) {
        let c = connect_late_cert(io, t, identity).await?.0;
        p.connected = true;
        p.asked = true;
        p.tls = "Windows TLS (asked per page)".into();
        c
    } else {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls12 = identity.is_some_and(|i| i.force_tls12 || crate::tokenauth::forced_tls12(&i.id));
        let versions: &[&rustls::SupportedProtocolVersion] = if tls12 { &[&rustls::version::TLS12] } else { rustls::ALL_VERSIONS };
        let b = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(versions)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(provider)));
        let mut cfg = b.with_client_cert_resolver(match identity {
            Some(i) => Arc::new(ProbeWith(i.ck.clone())) as Arc<dyn rustls::client::ResolvesClientCert>,
            None => Arc::new(CertRequestProbe),
        });
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        cfg.resumption = rustls::client::Resumption::disabled(); // a resumed session asks for nothing
        let _turn = match identity {
            Some(i) if i.kind != "pem" => Some(crate::tokenauth::handshake_turn(&i.id).await),
            _ => None,
        };
        let name = ServerName::try_from(t.host.clone()).map_err(|_| anyhow!("invalid server name: {}", t.host))?;
        let tls = TlsConnector::from(Arc::new(cfg)).connect(name, io).await?;
        p.connected = true;
        let s = tls.get_ref().1;
        p.tls = match s.protocol_version() {
            Some(rustls::ProtocolVersion::TLSv1_2) => "TLS 1.2".into(),
            Some(rustls::ProtocolVersion::TLSv1_3) => "TLS 1.3".into(),
            v => format!("{v:?}"),
        };
        p.cipher = s.negotiated_cipher_suite().map(|c| format!("{:?}", c.suite())).unwrap_or_default();
        p.server = s.peer_certificates().and_then(|c| c.first()).map(|c| c.to_vec());
        Box::new(tls)
    };
    let host = if t.port == 443 { t.host.clone() } else { format!("{}:{}", t.host, t.port) };
    io.write_all(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n").as_bytes()).await?;
    io.flush().await?;
    let mut r = tokio::io::BufReader::new(io);
    let m = crate::http::read_response(&mut r, "GET").await?;
    p.status = Some(m.head.status());
    let (body, _) = crate::http::decode_body(&m.head, &m.raw[m.body_start..]);
    let text = String::from_utf8_lossy(&body[..body.len().min(65_536)]).into_owned();
    let low = text.to_ascii_lowercase();
    if let Some(a) = low.find("<title").and_then(|i| low[i..].find('>').map(|j| i + j + 1)) {
        p.title = low[a..].find("</title").map(|b| text[a..a + b].trim().chars().take(80).collect()).unwrap_or_default();
    }
    Ok(())
}

/// Presents one certificate and notes what the server asked for.
#[derive(Debug)]
struct ProbeWith(Arc<rustls::sign::CertifiedKey>);
impl rustls::client::ResolvesClientCert for ProbeWith {
    fn resolve(&self, roots: &[&[u8]], schemes: &[SignatureScheme]) -> Option<Arc<rustls::sign::CertifiedKey>> {
        CertRequestProbe.resolve(roots, schemes);
        Some(self.0.clone())
    }
    fn has_certs(&self) -> bool {
        true
    }
}

/// "sent “Training 7” issued by “…” (2 certificates in the chain)" + the usual problems.
fn cert_summary(id: &crate::upstream::Identity) -> String {
    let n = id.chain.len();
    match id.chain.first().and_then(|c| crate::estate::cert_info(c.as_ref())) {
        Some(l) => format!(
            "sent “{}” issued by “{}” ({} certificate{} in the chain{}){}",
            l.cn,
            l.issuer,
            n,
            if n == 1 { "" } else { "s" },
            if n == 1 && !l.self_signed { " — the issuing CA isn't in the Windows store, so only the certificate itself was sent: import the CA certificates (certmgr.msc › Intermediate Certification Authorities)" } else { "" },
            if l.expired { " — it has EXPIRED" } else { "" }
        ),
        None => format!("sent a certificate ({n} in the chain)"),
    }
}

/// What happened in a failed client-certificate handshake, for the error message.
fn handshake_diagnosis(identity: &Option<Arc<crate::upstream::Identity>>, cas: Option<&[String]>, tls12: bool) -> String {
    let mut parts = Vec::new();
    match cas {
        Some(c) if !c.is_empty() => parts.push(format!("the server asked for a certificate from: {}", c.iter().take(4).cloned().collect::<Vec<_>>().join("; "))),
        Some(_) => parts.push("the server asked for a certificate (any issuer)".to_string()),
        None => parts.push("the server did not ask for a certificate before refusing (TLS version / cipher mismatch?)".to_string()),
    }
    if let Some(id) = identity {
        parts.push(cert_summary(id));
        let leaf = id.chain.first().and_then(|c| crate::estate::cert_info(c.as_ref()));
        let n = id.chain.len();
        let _ = n;
        if let Some(l) = &leaf {
            if let Some(c) = cas {
                if !c.is_empty() && !c.iter().any(|x| x.eq_ignore_ascii_case(&l.issuer) || id.chain.iter().skip(1).filter_map(|ic| crate::estate::cert_info(ic.as_ref())).any(|ci| x.eq_ignore_ascii_case(&ci.cn))) {
                    parts.push(format!("the server doesn't list “{}” among the CAs it accepts — probably the wrong certificate (test vs production?)", l.issuer));
                }
            }
        }
        parts.push(format!("tried TLS {}", if tls12 { "1.2" } else { "1.3 / 1.2" }));
    }
    parts.join("; ")
}

/// TLS for a site that asks for the client certificate later (renegotiation): Windows SChannel,
/// presenting the Windows-store / smartcard / USB-token certificate whenever the server asks.
async fn connect_late_cert(io: BoxIo, t: &Target, identity: Option<&crate::upstream::Identity>) -> Result<(BoxIo, Option<String>)> {
    if let Some(id) = identity {
        crate::certprompt::ensure_unlocked(id).await?;
    }
    let _turn = match identity {
        Some(id) if id.kind != "pem" => Some(crate::tokenauth::handshake_turn(&id.id).await),
        _ => None,
    };
    #[cfg(windows)]
    {
        let thumb = identity.and_then(|i| i.thumbprint.clone());
        if identity.is_some() && thumb.is_none() {
            return Err(anyhow!(
                "{} asks for the client certificate on specific pages (TLS renegotiation) — that needs a certificate from the Windows store / a smartcard (a PEM or PKCS#11 certificate can't be used for it)",
                t.host
            ));
        }
        let io = crate::schannel_tls::connect(io, &t.host, thumb.as_deref()).await.with_context(|| format!("Windows TLS (SChannel) with {} failed{}", t.host, identity.map(|i| format!(" — {}", cert_summary(i))).unwrap_or_default()))?;
        Ok((io, None)) // HTTP/1.1
    }
    #[cfg(not(windows))]
    {
        let _ = (io, identity);
        Err(anyhow!("{} asks for the client certificate on specific pages (TLS renegotiation) — that is only supported on Windows", t.host))
    }
}

pub struct Exchange {
    pub response: Vec<u8>,
    pub status: u16,
    /// total time until the full response was read ("response completed")
    pub duration: Duration,
    /// time until the first response byte arrived ("response received")
    pub ttfb: Duration,
    /// upstream signalled the connection must close after this response
    pub close: bool,
    /// kept for protocol upgrades (101 Switching Protocols / WebSockets); `None`
    /// once a reusable connection has been returned to the keep-alive pool
    pub upstream: Option<BufReader<BoxIo>>,
    /// the exchange used HTTP/2; `response` is then rendered as `HTTP/2 200 OK …` and this
    /// holds the HTTP/1.1 rendering a browser behind the proxy can read
    pub http1_for_client: Option<Vec<u8>>,
}

// ---------------------------------------------------------------------------- keep-alive pool
//
// A process-global pool of idle HTTP/1.1 upstream connections, keyed by host:port+TLS.
// Reusing a connection skips a TCP (and, for HTTPS, a full TLS) handshake per request, which
// is the dominant cost when browsing or running an attack against one host, and it keeps the
// proxy from flooding an origin with a fresh socket for every resource on a page.

#[derive(Clone, PartialEq, Eq, Hash)]
struct PoolKey {
    host: String,
    port: u16,
    tls: bool,
    /// upstream proxy + client certificate in use (so routes never share a connection)
    route: String,
}

impl PoolKey {
    fn of(t: &Target) -> Self {
        let mut route = crate::upstream::route_id(&t.host);
        if t.tls && crate::impersonate::enabled() {
            route.push_str("|chrome");
        }
        PoolKey { host: t.host.clone(), port: t.port, tls: t.tls, route }
    }
}

/// Drops every pooled connection (after the upstream proxy / client-certificate config changes).
pub fn clear_pool() {
    pool().lock().unwrap().clear();
    h2_pool().lock().unwrap().clear();
}

// HTTP/2 sessions kept alive for Chrome impersonation (a browser reuses one connection for a
// whole site; a fresh TLS + HTTP/2 handshake per request would be slow and look like a bot).
struct IdleH2 {
    s: crate::http2::Session,
    since: Instant,
}

fn h2_pool() -> &'static Mutex<HashMap<PoolKey, VecDeque<IdleH2>>> {
    static P: OnceLock<Mutex<HashMap<PoolKey, VecDeque<IdleH2>>>> = OnceLock::new();
    P.get_or_init(|| Mutex::new(HashMap::new()))
}

fn h2_take(key: &PoolKey) -> Option<crate::http2::Session> {
    let mut g = h2_pool().lock().unwrap();
    let dq = g.get_mut(key)?;
    while let Some(idle) = dq.pop_back() {
        if idle.since.elapsed() < POOL_IDLE_TTL {
            return Some(idle.s);
        }
    }
    None
}

fn h2_put(key: &PoolKey, s: crate::http2::Session) {
    if !s.reusable() {
        return;
    }
    let mut g = h2_pool().lock().unwrap();
    let dq = g.entry(key.clone()).or_default();
    while dq.front().map_or(false, |i| i.since.elapsed() >= POOL_IDLE_TTL) {
        dq.pop_front();
    }
    if dq.len() < POOL_MAX_IDLE_PER_HOST {
        dq.push_back(IdleH2 { s, since: Instant::now() });
    }
}

/// One request over a pooled (or new) Chrome-fingerprinted HTTP/2 session.
async fn h2_session_request(t: &Target, mut s: crate::http2::Session, key: &PoolKey, request: &[u8], timeout: Duration, start: Instant) -> Result<Exchange> {
    let r = s.request(t, request, timeout, true, start).await?;
    h2_put(key, s);
    Ok(Exchange {
        status: r.status,
        response: r.to_view(),
        http1_for_client: Some(r.to_http11()),
        duration: r.duration,
        ttfb: r.ttfb,
        close: false,
        upstream: None,
    })
}

struct Idle {
    io: BufReader<BoxIo>,
    since: Instant,
}

/// at most this many idle connections are kept per host, and each for at most this long
const POOL_MAX_IDLE_PER_HOST: usize = 8;
const POOL_IDLE_TTL: Duration = Duration::from_secs(90);

fn pool() -> &'static Mutex<HashMap<PoolKey, VecDeque<Idle>>> {
    static P: OnceLock<Mutex<HashMap<PoolKey, VecDeque<Idle>>>> = OnceLock::new();
    P.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Takes a live (non-expired) idle connection for this host, if one exists.
fn pool_take(key: &PoolKey) -> Option<BufReader<BoxIo>> {
    let mut g = pool().lock().unwrap();
    let dq = g.get_mut(key)?;
    while let Some(idle) = dq.pop_back() {
        if idle.since.elapsed() < POOL_IDLE_TTL {
            return Some(idle.io);
        }
        // a connection idle past the TTL was very likely closed by the server — drop it
    }
    None
}

/// Returns a connection to the pool for reuse (dropping it if the pool is full).
fn pool_put(key: &PoolKey, io: BufReader<BoxIo>) {
    let mut g = pool().lock().unwrap();
    let dq = g.entry(key.clone()).or_default();
    while dq.front().map_or(false, |i| i.since.elapsed() >= POOL_IDLE_TTL) {
        dq.pop_front();
    }
    if dq.len() < POOL_MAX_IDLE_PER_HOST {
        dq.push_back(Idle { io, since: Instant::now() });
    }
}

/// Pools the exchange's connection when it can safely serve another request, else drops it.
fn recycle(mut ex: Exchange, key: &PoolKey) -> Exchange {
    // reuse only a kept-alive HTTP/1.1 connection whose response was fully framed (not read
    // to EOF) and left nothing buffered behind it (which would desync the next response)
    let reusable = !ex.close && ex.status != 101 && ex.upstream.as_ref().map_or(false, |r| r.buffer().is_empty());
    if reusable {
        if let Some(io) = ex.upstream.take() {
            pool_put(key, io);
        }
    } else if ex.status != 101 {
        ex.upstream = None; // not reusable: let the socket close
    }
    ex
}

/// Sends one raw request (reusing a pooled connection when possible) and reads one response.
/// A request line ending in `HTTP/2` is sent over HTTP/2 (TLS ALPN h2, or h2c on plain HTTP).
/// If the site turns out to ask for the client certificate only now (renegotiation), the request
/// is retried once on the renegotiation-capable stack (the server refused it before running it).
pub async fn send(t: &Target, request: &[u8], timeout: Duration) -> Result<Exchange> {
    // Windows sign-in (Kerberos / NTLM): hosts known to ask for it are authenticated up front
    if let Some(r) = crate::winauth::preemptive(t, request, timeout).await {
        return r;
    }
    let before = crate::latecert::renegotiations(&t.host);
    let res = send_inner(t, request, timeout).await.map_err(|e| explain_dropped(t, e));
    if crate::latecert::should_retry(t, request, res.as_ref().ok().map(|e| e.status), before).await {
        return send_inner(t, request, timeout).await.map_err(|e| explain_dropped(t, e));
    }
    crate::winauth::after(t, request, timeout, res).await
}

/// With TLS 1.3 the server checks the client certificate only after the handshake, so a refused
/// certificate shows up as the connection dropping on the first read: say so.
pub(crate) fn explain_dropped(t: &Target, e: anyhow::Error) -> anyhow::Error {
    let msg = format!("{e:#}");
    let dropped = msg.contains("failed to read response") || msg.contains("forcibly closed") || msg.contains("connection aborted") || msg.contains("connection reset") || msg.contains("os error 10054") || msg.contains("os error 10053");
    let refused_alert = ["CertificateRequired", "BadCertificate", "UnknownCA", "CertificateUnknown", "AccessDenied", "UnsupportedCertificate", "CertificateExpired", "CertificateRevoked"].iter().any(|a| msg.contains(a));
    match crate::upstream::client_identity(&t.host) {
        Some(id) if t.tls && (dropped || refused_alert) => e.context(format!(
            "{} dropped the connection right after the TLS handshake — with TLS 1.3 that is how a refused client certificate shows up: {}. Check that the site accepts this certificate (issuer, test vs production, expiry)",
            t.host,
            cert_summary(&id)
        )),
        _ => e,
    }
}

async fn send_inner(t: &Target, request: &[u8], timeout: Duration) -> Result<Exchange> {
    crate::upstream::prepare(&t.host, t.tls).await;
    let fixed = crate::impersonate::fix_user_agent(request);
    let request = fixed.as_deref().unwrap_or(request);
    if crate::http2::wants_h2(request) {
        let (r, upstream) = crate::http2::send(t, request, timeout, true).await?;
        return Ok(h2_exchange(r, upstream));
    }
    let key = PoolKey::of(t);
    // plain HTTP through an HTTP upstream proxy: absolute-form request to the proxy itself
    let fwd = if t.tls { None } else { crate::upstream::http_forward(&t.host) };
    let original = request;
    let rewritten;
    let request = match &fwd {
        Some(f) => {
            rewritten = crate::upstream::absolute_form(request, &t.host, t.port, f.auth.as_deref());
            &rewritten[..]
        }
        None => request,
    };
    // Chrome impersonation: offer h2 + http/1.1 like the browser, reuse HTTP/2 sessions
    let imp = t.tls && crate::impersonate::wants_auto(request);
    if imp {
        if let Some(s) = h2_take(&key) {
            if let Ok(ex) = h2_session_request(t, s, &key, request, timeout, Instant::now()).await {
                return Ok(ex);
            }
        }
    }
    // try a pooled connection first; a stale one (closed by the server while idle) fails fast
    // on the first read, so fall back to a fresh connection and send again — the server never
    // processed the request in that case, so resending is safe
    if let Some(io) = pool_take(&key) {
        let start = Instant::now();
        if let Ok(ex) = send_h1(io, request, timeout, start).await {
            return Ok(recycle(ex, &key));
        }
    }
    let start = Instant::now();
    if imp {
        let (io, alpn) = connect_alpn(t, timeout, Alpn::Auto).await?;
        if alpn.as_deref() == Some("h2") {
            return h2_session_request(t, crate::http2::Session::new(io, true), &key, request, timeout, start).await;
        }
        let ex = send_h1(BufReader::with_capacity(64 * 1024, io), request, timeout, start).await?;
        return Ok(recycle(ex, &key));
    }
    let raw = match &fwd {
        Some(f) => match crate::upstream::connect_forward(f, timeout).await {
            Ok(io) => io,
            // every system proxy unreachable: the full route (failover, then DIRECT if allowed)
            Err(_) if f.system => {
                let io = BufReader::with_capacity(64 * 1024, connect(t, timeout).await?);
                return send_h1(io, original, timeout, start).await;
            }
            Err(e) => return Err(e),
        },
        None => connect(t, timeout).await?,
    };
    let io = BufReader::with_capacity(64 * 1024, raw);
    let ex = send_h1(io, request, timeout, start).await?;
    // a system proxy that wants Windows sign-in for plain HTTP: go through a signed-in tunnel
    if ex.status == 407 && fwd.as_ref().map_or(false, |f| f.system) {
        let io = BufReader::with_capacity(64 * 1024, connect(t, timeout).await?);
        return send_h1(io, original, timeout, Instant::now()).await;
    }
    Ok(recycle(ex, &key))
}

/// Proxy upstream with "HTTP/2 upstream" on: offers h2 and http/1.1, then speaks whichever
/// the server picked. Returns the exchange and whether HTTP/2 was used.
pub async fn send_auto(t: &Target, request: &[u8], timeout: Duration) -> Result<(Exchange, bool)> {
    if let Some(r) = crate::winauth::preemptive(t, request, timeout).await {
        return r.map(|e| (e, false));
    }
    let before = crate::latecert::renegotiations(&t.host);
    let res = send_auto_inner(t, request, timeout).await;
    if crate::latecert::should_retry(t, request, res.as_ref().ok().map(|(e, _)| e.status), before).await {
        return send_auto_inner(t, request, timeout).await;
    }
    match res {
        Ok((ex, h2)) if ex.status == 401 && crate::winauth::rule_for(&t.host).is_some() => {
            let status = ex.status;
            let r = crate::winauth::after(t, request, timeout, Ok(ex)).await?;
            // re-sent over HTTP/1.1 when Windows sign-in answered the 401
            let h2 = h2 && r.status == status && r.http1_for_client.is_some();
            Ok((r, h2))
        }
        other => other,
    }
}

async fn send_auto_inner(t: &Target, request: &[u8], timeout: Duration) -> Result<(Exchange, bool)> {
    crate::upstream::prepare(&t.host, t.tls).await;
    let fixed = crate::impersonate::fix_user_agent(request);
    let request = fixed.as_deref().unwrap_or(request);
    if t.tls && crate::impersonate::wants_auto(request) {
        let ex = send_inner(t, request, timeout).await?;
        let h2 = ex.http1_for_client.is_some();
        return Ok((ex, h2));
    }
    let start = Instant::now();
    if !t.tls {
        // no ALPN without TLS; prior-knowledge h2c would break most plain-HTTP servers
        if let Some(f) = crate::upstream::http_forward(&t.host) {
            let req = crate::upstream::absolute_form(request, &t.host, t.port, f.auth.as_deref());
            let io = match crate::upstream::connect_forward(&f, timeout).await {
                Ok(io) => BufReader::with_capacity(64 * 1024, io),
                Err(_) if f.system => {
                    let io = BufReader::with_capacity(64 * 1024, connect(t, timeout).await?);
                    return Ok((send_h1(io, request, timeout, start).await?, false));
                }
                Err(e) => return Err(e),
            };
            let ex = send_h1(io, &req, timeout, start).await?;
            if ex.status == 407 && f.system {
                let io = BufReader::with_capacity(64 * 1024, connect(t, timeout).await?);
                return Ok((send_h1(io, request, timeout, Instant::now()).await?, false));
            }
            return Ok((ex, false));
        }
        let io = BufReader::with_capacity(64 * 1024, connect(t, timeout).await?);
        return Ok((send_h1(io, request, timeout, start).await?, false));
    }
    let (io, alpn) = connect_alpn(t, timeout, Alpn::Auto).await?;
    if alpn.as_deref() == Some("h2") {
        let (r, upstream) = crate::http2::exchange(io, t, request, timeout, true, start).await?;
        return Ok((h2_exchange(r, upstream), true));
    }
    Ok((send_h1(BufReader::with_capacity(64 * 1024, io), request, timeout, start).await?, false))
}

fn h2_exchange(r: crate::http2::H2Response, upstream: BufReader<BoxIo>) -> Exchange {
    Exchange {
        status: r.status,
        response: r.to_view(),
        http1_for_client: Some(r.to_http11()),
        duration: r.duration,
        ttfb: r.ttfb,
        close: false,
        upstream: Some(upstream),
    }
}

pub(crate) async fn send_h1(mut r: BufReader<BoxIo>, request: &[u8], timeout: Duration, start: Instant) -> Result<Exchange> {
    r.get_mut().write_all(request).await.context("failed to write request")?;
    r.get_mut().flush().await?;
    let (method, _, _) = http::request_line_parts(request);
    // wait for the first byte separately to measure time-to-first-byte
    tokio::time::timeout(timeout, r.fill_buf())
        .await
        .map_err(|_| anyhow!("timed out after {}s waiting for the response", timeout.as_secs()))?
        .context("failed to read response")?;
    let ttfb = start.elapsed();
    let msg = tokio::time::timeout(timeout, http::read_response(&mut r, &method))
        .await
        .map_err(|_| anyhow!("timed out after {}s waiting for the response", timeout.as_secs()))?
        .context("failed to read response")?;
    // the connection must close after this response if the server said so, if the body was
    // read to EOF (close-delimited), or if it is HTTP/1.0 without an explicit keep-alive
    let http10 = msg.raw.starts_with(b"HTTP/1.0");
    let close = msg.close_delimited
        || msg.head.has_token("connection", "close")
        || (http10 && !msg.head.has_token("connection", "keep-alive"));
    Ok(Exchange {
        status: msg.head.status(),
        response: msg.raw,
        duration: start.elapsed(),
        ttfb,
        close,
        upstream: Some(r),
        http1_for_client: None,
    })
}
