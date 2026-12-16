//! An async TLS client on Windows' own TLS engine (SChannel), for sites that ask for the client
//! certificate LATER in the connection — the server renegotiates (TLS 1.2) when a protected page
//! is requested: IIS "require client certificate" on a folder, Apache `SSLVerifyClient` inside a
//! `<Location>`. rustls (Belchy's normal TLS) doesn't renegotiate; SChannel does, and it presents
//! a certificate straight from the Windows store — smartcards / USB tokens included (their key
//! storage provider signs, as for any Windows app).
//!
//! The session runs in one task that owns the SSPI context: it decrypts what the server sends,
//! encrypts what Belchy writes, and runs the renegotiation handshake whenever the server starts
//! one (DecryptMessage → SEC_I_RENEGOTIATE). Belchy talks HTTP/1.1 on it (no ALPN).

use std::ffi::c_void;
use std::ptr::{null, null_mut};

use anyhow::{anyhow, bail, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use windows_sys::Win32::Security::Authentication::Identity::*;
use windows_sys::Win32::Security::Credentials::SecHandle;
use windows_sys::Win32::Security::Cryptography::*;

use crate::client::BoxIo;

// SSPI / SChannel constants (kept local so they don't depend on windows-sys naming)
const SECBUFFER_EMPTY_: u32 = 0;
const SECBUFFER_DATA_: u32 = 1;
const SECBUFFER_TOKEN_: u32 = 2;
const SECBUFFER_EXTRA_: u32 = 5;
const SECBUFFER_STREAM_TRAILER_: u32 = 6;
const SECBUFFER_STREAM_HEADER_: u32 = 7;
const SECPKG_CRED_OUTBOUND_: u32 = 2;
const SECPKG_ATTR_STREAM_SIZES_: u32 = 4;
const SCHANNEL_CRED_VERSION_: u32 = 4;
const SP_PROT_TLS1_2_CLIENT_: u32 = 0x0000_0800;
const SCH_CRED_MANUAL_CRED_VALIDATION_: u32 = 0x0000_0008; // upstream certs are not verified (testing proxy)
const SCH_CRED_NO_DEFAULT_CREDS_: u32 = 0x0000_0010; // never pick a client certificate on its own
const ISC_FLAGS: u32 = 0x4 /* REPLAY_DETECT */
    | 0x8 /* SEQUENCE_DETECT */
    | 0x10 /* CONFIDENTIALITY */
    | 0x80 /* USE_SUPPLIED_CREDS: only the certificate we pass, no Windows picker */
    | 0x100 /* ALLOCATE_MEMORY */
    | 0x4000 /* EXTENDED_ERROR */
    | 0x8000 /* STREAM */
    | 0x80000 /* MANUAL_CRED_VALIDATION */;

const SEC_E_OK: i32 = 0;
const SEC_I_CONTINUE_NEEDED: i32 = 0x0009_0312;
const SEC_I_CONTEXT_EXPIRED: i32 = 0x0009_0317;
const SEC_I_INCOMPLETE_CREDENTIALS: i32 = 0x0009_0320;
const SEC_I_RENEGOTIATE: i32 = 0x0009_0321;
const SEC_E_INCOMPLETE_MESSAGE: i32 = 0x8009_0318u32 as i32;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn status_text(st: i32) -> String {
    let what = match st as u32 {
        0x8009_0327 => "the server rejected the client certificate (or the token couldn't sign)",
        0x8009_0326 => "the server sent an unexpected message",
        0x8009_0331 => "no protocol or cipher in common (the site may not support TLS 1.2)",
        0x8009_0330 => "the server asked for a client certificate this certificate can't satisfy",
        0x8010_006E => "the token PIN entry was cancelled",
        0x8009_030E => "no certificate / private key available (is the token plugged in?)",
        _ => "TLS failure",
    };
    format!("{what} (SChannel 0x{:08x})", st as u32)
}

/// The SSPI handles of one connection (freed on drop).
struct Session {
    cred: SecHandle,
    ctx: SecHandle,
    have_ctx: bool,
    cert: *const CERT_CONTEXT,
    store: HCERTSTORE,
    host: Vec<u16>,
    header: usize,
    trailer: usize,
    max_msg: usize,
}
// handles + pointers owned exclusively by the one task that drives the session
unsafe impl Send for Session {}

impl Drop for Session {
    fn drop(&mut self) {
        unsafe {
            if self.have_ctx {
                DeleteSecurityContext(&self.ctx);
            }
            FreeCredentialsHandle(&self.cred);
            if !self.cert.is_null() {
                CertFreeCertificateContext(self.cert);
            }
            if !self.store.is_null() {
                CertCloseStore(self.store, 0);
            }
        }
    }
}

/// Find a certificate in the user's "MY" store by SHA-1 thumbprint.
unsafe fn find_cert(thumbprint_hex: &str) -> Result<(HCERTSTORE, *const CERT_CONTEXT)> {
    let want: Vec<u8> = (0..thumbprint_hex.len()).step_by(2).filter_map(|i| u8::from_str_radix(thumbprint_hex.get(i..i + 2)?, 16).ok()).collect();
    let store = CertOpenSystemStoreW(0, wide("MY").as_ptr());
    if store.is_null() {
        bail!("could not open the Windows certificate store");
    }
    #[repr(C)]
    struct Blob {
        cb: u32,
        pb: *const u8,
    }
    let blob = Blob { cb: want.len() as u32, pb: want.as_ptr() };
    let ctx = CertFindCertificateInStore(store, 0x1 | 0x10000, 0, 0x10000 /* CERT_FIND_SHA1_HASH */, &blob as *const _ as *const c_void, null_mut());
    if ctx.is_null() {
        CertCloseStore(store, 0);
        bail!("the client certificate is no longer in the Windows store — is the token plugged in?");
    }
    Ok((store, ctx))
}

async fn read_more<R: AsyncRead + Unpin>(rd: &mut R, buf: &mut Vec<u8>) -> Result<()> {
    let mut tmp = [0u8; 16 * 1024];
    let n = rd.read(&mut tmp).await.map_err(|e| anyhow!("TLS: {e}"))?;
    if n == 0 {
        bail!("TLS: the server closed the connection during the handshake");
    }
    buf.extend_from_slice(&tmp[..n]);
    Ok(())
}

/// One InitializeSecurityContext step (synchronous: no raw pointer lives across an await).
/// Returns the status and the token to send; adjusts `rbuf` to the bytes not consumed.
fn isc_step(s: &mut Session, rbuf: &mut Vec<u8>, first: bool) -> (i32, Vec<u8>) {
    let mut inb = [
        SecBuffer { cbBuffer: rbuf.len() as u32, BufferType: SECBUFFER_TOKEN_, pvBuffer: rbuf.as_mut_ptr() as *mut c_void },
        SecBuffer { cbBuffer: 0, BufferType: SECBUFFER_EMPTY_, pvBuffer: null_mut() },
    ];
    let in_desc = SecBufferDesc { ulVersion: 0, cBuffers: 2, pBuffers: inb.as_mut_ptr() };
    let mut outb = [SecBuffer { cbBuffer: 0, BufferType: SECBUFFER_TOKEN_, pvBuffer: null_mut() }];
    let mut out_desc = SecBufferDesc { ulVersion: 0, cBuffers: 1, pBuffers: outb.as_mut_ptr() };
    let mut attrs = 0u32;
    let st = unsafe {
        InitializeSecurityContextW(
            &s.cred,
            if first { null() } else { &s.ctx },
            s.host.as_ptr(),
            ISC_FLAGS,
            0,
            0,
            if first { null() } else { &in_desc },
            0,
            &mut s.ctx,
            &mut out_desc,
            &mut attrs,
            null_mut(),
        )
    };
    if first {
        s.have_ctx = true;
    }
    let mut token = Vec::new();
    if !outb[0].pvBuffer.is_null() {
        token = unsafe { std::slice::from_raw_parts(outb[0].pvBuffer as *const u8, outb[0].cbBuffer as usize) }.to_vec();
        unsafe { FreeContextBuffer(outb[0].pvBuffer) };
    }
    if st == SEC_E_OK || st == SEC_I_CONTINUE_NEEDED {
        // bytes SChannel did not consume belong to the next message
        if inb[1].BufferType == SECBUFFER_EXTRA_ && inb[1].cbBuffer > 0 {
            let n = inb[1].cbBuffer as usize;
            let start = rbuf.len().saturating_sub(n);
            rbuf.drain(..start);
        } else {
            rbuf.clear();
        }
    }
    (st, token)
}

/// Runs a (re)negotiation handshake. `rbuf` holds received bytes not yet consumed; on return it
/// holds whatever arrived after the handshake.
async fn handshake<R, W>(s: &mut Session, rd: &mut R, wr: &mut W, rbuf: &mut Vec<u8>, initial: bool) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut first = initial;
    // the client moves first in both cases: the initial ClientHello, and — when the server asks to
    // renegotiate — the new ClientHello. Only wait for server data once SChannel asks for it.
    let mut need_input = false;
    loop {
        if need_input && rbuf.is_empty() {
            read_more(rd, rbuf).await?;
        }
        let (st, token) = isc_step(s, rbuf, first);
        first = false;
        // send whatever SChannel produced (handshake messages, or an alert on failure)
        if !token.is_empty() {
            wr.write_all(&token).await.map_err(|e| anyhow!("TLS: {e}"))?;
            wr.flush().await.map_err(|e| anyhow!("TLS: {e}"))?;
        }
        match st {
            SEC_E_OK => return Ok(()),
            SEC_I_CONTINUE_NEEDED => need_input = true,
            SEC_E_INCOMPLETE_MESSAGE => read_more(rd, rbuf).await?,
            // the server asked for a certificate and none (or no acceptable one) was supplied:
            // continue without one — the server decides
            SEC_I_INCOMPLETE_CREDENTIALS => {}
            e => bail!("TLS handshake (SChannel) failed: {}", status_text(e)),
        }
    }
}

enum Dec {
    Plain(Vec<u8>),
    NeedMore,
    Renegotiate(Vec<u8>),
    Closed,
}

/// Decrypt one record from the front of `rbuf` (leaving any following bytes in it).
fn decrypt(s: &Session, rbuf: &mut Vec<u8>) -> Result<Dec> {
    if rbuf.is_empty() {
        return Ok(Dec::NeedMore);
    }
    let mut b = [
        SecBuffer { cbBuffer: rbuf.len() as u32, BufferType: SECBUFFER_DATA_, pvBuffer: rbuf.as_mut_ptr() as *mut c_void },
        SecBuffer { cbBuffer: 0, BufferType: SECBUFFER_EMPTY_, pvBuffer: null_mut() },
        SecBuffer { cbBuffer: 0, BufferType: SECBUFFER_EMPTY_, pvBuffer: null_mut() },
        SecBuffer { cbBuffer: 0, BufferType: SECBUFFER_EMPTY_, pvBuffer: null_mut() },
    ];
    let desc = SecBufferDesc { ulVersion: 0, cBuffers: 4, pBuffers: b.as_mut_ptr() };
    let st = unsafe { DecryptMessage(&s.ctx, &desc, 0, null_mut()) };
    if st == SEC_E_INCOMPLETE_MESSAGE {
        return Ok(Dec::NeedMore);
    }
    if st != SEC_E_OK && st != SEC_I_RENEGOTIATE && st != SEC_I_CONTEXT_EXPIRED {
        bail!("TLS decrypt (SChannel) failed: {}", status_text(st));
    }
    let mut plain = Vec::new();
    let mut extra = Vec::new();
    for x in &b {
        if x.BufferType == SECBUFFER_DATA_ && !x.pvBuffer.is_null() {
            plain = unsafe { std::slice::from_raw_parts(x.pvBuffer as *const u8, x.cbBuffer as usize) }.to_vec();
        } else if x.BufferType == SECBUFFER_EXTRA_ && !x.pvBuffer.is_null() {
            extra = unsafe { std::slice::from_raw_parts(x.pvBuffer as *const u8, x.cbBuffer as usize) }.to_vec();
        }
    }
    *rbuf = extra;
    Ok(match st {
        SEC_I_RENEGOTIATE => Dec::Renegotiate(plain),
        SEC_I_CONTEXT_EXPIRED => Dec::Closed,
        _ => Dec::Plain(plain),
    })
}

/// Encrypt `data` into TLS records.
fn encrypt(s: &Session, data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len() + 64);
    for chunk in data.chunks(s.max_msg.max(1)) {
        let mut buf = vec![0u8; s.header + chunk.len() + s.trailer];
        buf[s.header..s.header + chunk.len()].copy_from_slice(chunk);
        let base = buf.as_mut_ptr();
        let mut b = [
            SecBuffer { cbBuffer: s.header as u32, BufferType: SECBUFFER_STREAM_HEADER_, pvBuffer: base as *mut c_void },
            SecBuffer { cbBuffer: chunk.len() as u32, BufferType: SECBUFFER_DATA_, pvBuffer: unsafe { base.add(s.header) } as *mut c_void },
            SecBuffer { cbBuffer: s.trailer as u32, BufferType: SECBUFFER_STREAM_TRAILER_, pvBuffer: unsafe { base.add(s.header + chunk.len()) } as *mut c_void },
            SecBuffer { cbBuffer: 0, BufferType: SECBUFFER_EMPTY_, pvBuffer: null_mut() },
        ];
        let desc = SecBufferDesc { ulVersion: 0, cBuffers: 4, pBuffers: b.as_mut_ptr() };
        let st = unsafe { EncryptMessage(&s.ctx, 0, &desc, 0) };
        if st != SEC_E_OK {
            bail!("TLS encrypt (SChannel) failed: {}", status_text(st));
        }
        let total = (b[0].cbBuffer + b[1].cbBuffer + b[2].cbBuffer) as usize;
        out.extend_from_slice(&buf[..total]);
    }
    Ok(out)
}

/// Builds the session handles: SChannel credentials for TLS 1.2 with the store certificate
/// `thumbprint` (synchronous: the raw pointers never cross an await).
fn new_session(host: &str, thumbprint: Option<&str>) -> Result<Session> {
    let (store, cert) = match thumbprint {
        Some(t) => unsafe { find_cert(t)? },
        None => (null_mut(), null()),
    };
    let mut cert_arr = [cert as *mut CERT_CONTEXT];
    let mut sc: SCHANNEL_CRED = unsafe { std::mem::zeroed() };
    sc.dwVersion = SCHANNEL_CRED_VERSION_;
    if !cert.is_null() {
        sc.cCreds = 1;
        sc.paCred = cert_arr.as_mut_ptr();
    }
    // TLS 1.2: the version that renegotiates (TLS 1.3 servers fall back to it for this)
    sc.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT_;
    sc.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION_ | SCH_CRED_NO_DEFAULT_CREDS_;
    let mut cred: SecHandle = unsafe { std::mem::zeroed() };
    let pkg = wide("Microsoft Unified Security Protocol Provider");
    let st = unsafe { AcquireCredentialsHandleW(null(), pkg.as_ptr(), SECPKG_CRED_OUTBOUND_, null(), &sc as *const _ as *const c_void, None, null(), &mut cred, null_mut()) };
    if st != SEC_E_OK {
        unsafe {
            if !cert.is_null() {
                CertFreeCertificateContext(cert);
            }
            if !store.is_null() {
                CertCloseStore(store, 0);
            }
        }
        bail!("SChannel credentials failed: {}", status_text(st));
    }
    Ok(Session { cred, ctx: unsafe { std::mem::zeroed() }, have_ctx: false, cert, store, host: wide(host), header: 0, trailer: 0, max_msg: 0 })
}

fn stream_sizes(s: &mut Session) -> Result<()> {
    let mut sizes: SecPkgContext_StreamSizes = unsafe { std::mem::zeroed() };
    let st = unsafe { QueryContextAttributesW(&s.ctx, SECPKG_ATTR_STREAM_SIZES_, &mut sizes as *mut _ as *mut c_void) };
    if st != SEC_E_OK {
        bail!("SChannel stream sizes failed: {}", status_text(st));
    }
    s.header = sizes.cbHeader as usize;
    s.trailer = sizes.cbTrailer as usize;
    s.max_msg = sizes.cbMaximumMessage as usize;
    Ok(())
}

/// Connects TLS 1.2 over `sock` with SChannel, presenting the store certificate `thumbprint`
/// whenever the server asks — in the handshake or in a later renegotiation.
pub async fn connect(mut sock: BoxIo, host: &str, thumbprint: Option<&str>) -> Result<BoxIo> {
    let mut s = new_session(host, thumbprint)?;
    let mut rbuf = Vec::new();
    {
        let (mut rd, mut wr) = tokio::io::split(&mut sock);
        handshake(&mut s, &mut rd, &mut wr, &mut rbuf, true).await?;
    }
    stream_sizes(&mut s)?;
    Ok(pump(sock, s, rbuf))
}

/// One task owns the session: socket → decrypt → app, app → encrypt → socket, renegotiations in
/// between. The returned pipe end is what Belchy reads and writes.
fn pump(sock: BoxIo, mut s: Session, mut rbuf: Vec<u8>) -> BoxIo {
    let (app, inner) = tokio::io::duplex(256 * 1024);
    tokio::spawn(async move {
        let (mut rd, mut wr) = tokio::io::split(sock);
        let (mut app_r, mut app_w) = tokio::io::split(inner);
        let mut tmp = vec![0u8; 16 * 1024];
        let mut abuf = vec![0u8; 16 * 1024];
        'session: loop {
            // decrypt everything already received
            loop {
                match decrypt(&s, &mut rbuf) {
                    Ok(Dec::Plain(p)) => {
                        if !p.is_empty() && app_w.write_all(&p).await.is_err() {
                            break 'session;
                        }
                    }
                    Ok(Dec::NeedMore) => break,
                    Ok(Dec::Renegotiate(p)) => {
                        if !p.is_empty() && app_w.write_all(&p).await.is_err() {
                            break 'session;
                        }
                        // the server is asking again (usually for the client certificate)
                        if let Err(e) = handshake(&mut s, &mut rd, &mut wr, &mut rbuf, false).await {
                            crate::latecert::note_error(&String::from_utf16_lossy(&s.host[..s.host.len().saturating_sub(1)]), &format!("{e:#}"));
                            break 'session;
                        }
                    }
                    Ok(Dec::Closed) | Err(_) => break 'session,
                }
            }
            tokio::select! {
                r = rd.read(&mut tmp) => match r {
                    Ok(0) | Err(_) => break 'session,
                    Ok(n) => rbuf.extend_from_slice(&tmp[..n]),
                },
                r = app_r.read(&mut abuf) => match r {
                    Ok(0) | Err(_) => break 'session,
                    Ok(n) => match encrypt(&s, &abuf[..n]) {
                        Ok(rec) => {
                            if wr.write_all(&rec).await.is_err() || wr.flush().await.is_err() {
                                break 'session;
                            }
                        }
                        Err(_) => break 'session,
                    },
                },
            }
        }
        let _ = app_w.shutdown().await;
        let _ = wr.shutdown().await;
        drop(s);
    });
    Box::new(app)
}
