//! A small headless-Chromium driver over the Chrome DevTools Protocol — just enough to load a page,
//! wait for it, run a script and take a (full-page) screenshot. No extra crates: the WebSocket
//! client is hand-written (client frames masked, server frames read by a background task so a
//! timed-out wait can never leave the stream half-read).

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::TcpStream;
use tokio::sync::mpsc;

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut b);
    b
}

/// One WebSocket frame header + payload length, as sent by a client (always masked).
fn client_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(payload.len() + 14);
    f.push(0x80 | opcode);
    let n = payload.len();
    if n < 126 {
        f.push(0x80 | n as u8);
    } else if n < 65536 {
        f.push(0x80 | 126);
        f.extend_from_slice(&(n as u16).to_be_bytes());
    } else {
        f.push(0x80 | 127);
        f.extend_from_slice(&(n as u64).to_be_bytes());
    }
    let mask: [u8; 4] = random();
    f.extend_from_slice(&mask);
    f.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    f
}

/// Reads whole messages (reassembling fragments) and forwards them as parsed JSON.
async fn reader(mut r: tokio::net::tcp::OwnedReadHalf, tx: mpsc::UnboundedSender<Value>) {
    let mut msg = Vec::new();
    loop {
        let mut h = [0u8; 2];
        if r.read_exact(&mut h).await.is_err() {
            return;
        }
        let fin = h[0] & 0x80 != 0;
        let op = h[0] & 0x0f;
        let masked = h[1] & 0x80 != 0;
        let mut len = (h[1] & 0x7f) as u64;
        if len == 126 {
            let mut b = [0u8; 2];
            if r.read_exact(&mut b).await.is_err() {
                return;
            }
            len = u16::from_be_bytes(b) as u64;
        } else if len == 127 {
            let mut b = [0u8; 8];
            if r.read_exact(&mut b).await.is_err() {
                return;
            }
            len = u64::from_be_bytes(b);
        }
        if len > 512 * 1024 * 1024 {
            return;
        }
        let mut mk = [0u8; 4];
        if masked && r.read_exact(&mut mk).await.is_err() {
            return;
        }
        let mut data = vec![0u8; len as usize];
        if r.read_exact(&mut data).await.is_err() {
            return;
        }
        if masked {
            for (i, b) in data.iter_mut().enumerate() {
                *b ^= mk[i % 4];
            }
        }
        match op {
            0x8 => return,         // close
            0x9 | 0xA => continue, // ping / pong (DevTools does not ping)
            _ => {
                msg.extend_from_slice(&data);
                if fin {
                    if let Ok(v) = serde_json::from_slice::<Value>(&msg) {
                        if tx.send(v).is_err() {
                            return;
                        }
                    }
                    msg.clear();
                }
            }
        }
    }
}

pub struct Cdp {
    w: OwnedWriteHalf,
    rx: mpsc::UnboundedReceiver<Value>,
    next: u64,
    events: Vec<Value>,
}

impl Cdp {
    /// Opens the DevTools WebSocket at `ws://host:port/path`.
    pub async fn connect(ws_url: &str) -> Result<Cdp> {
        let rest = ws_url.strip_prefix("ws://").ok_or_else(|| anyhow!("unexpected DevTools URL {ws_url}"))?;
        let (hostport, path) = match rest.split_once('/') {
            Some((h, p)) => (h.to_string(), format!("/{p}")),
            None => (rest.to_string(), "/".to_string()),
        };
        let mut s = TcpStream::connect(&hostport).await.context("connect to DevTools")?;
        let key = base64::engine::general_purpose::STANDARD.encode(random::<16>());
        let req = format!("GET {path} HTTP/1.1\r\nHost: {hostport}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n");
        s.write_all(req.as_bytes()).await?;
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if s.read(&mut b).await? == 0 {
                bail!("DevTools closed the connection during the WebSocket handshake");
            }
            head.push(b[0]);
            if head.len() > 16 * 1024 {
                bail!("DevTools sent an oversized handshake");
            }
        }
        if !head.starts_with(b"HTTP/1.1 101") {
            let line = String::from_utf8_lossy(&head);
            bail!("DevTools refused the WebSocket: {}", line.lines().next().unwrap_or(""));
        }
        let (r, w) = s.into_split();
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(reader(r, tx));
        Ok(Cdp { w, rx, next: 0, events: Vec::new() })
    }

    /// Sends a command and waits (up to `timeout`) for its result; events seen meanwhile are kept.
    pub async fn call_timeout(&mut self, method: &str, params: Value, timeout: Duration) -> Result<Value> {
        self.next += 1;
        let id = self.next;
        let msg = json!({ "id": id, "method": method, "params": params }).to_string();
        self.w.write_all(&client_frame(0x1, msg.as_bytes())).await.context("write to DevTools")?;
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let v = tokio::time::timeout_at(deadline, self.rx.recv())
                .await
                .map_err(|_| anyhow!("{method} timed out"))?
                .ok_or_else(|| anyhow!("the browser closed the DevTools connection"))?;
            if v.get("id").and_then(|x| x.as_u64()) == Some(id) {
                if let Some(e) = v.get("error") {
                    bail!("{method}: {}", e.get("message").and_then(|m| m.as_str()).unwrap_or("error"));
                }
                return Ok(v.get("result").cloned().unwrap_or(Value::Null));
            }
            if v.get("method").is_some() {
                self.events.push(v);
            }
        }
    }

    pub async fn call(&mut self, method: &str, params: Value) -> Result<Value> {
        self.call_timeout(method, params, Duration::from_secs(30)).await
    }

    /// Waits for an event by name (true) or until the timeout (false).
    pub async fn wait_event(&mut self, name: &str, timeout: Duration) -> bool {
        if let Some(i) = self.events.iter().position(|e| e.get("method").and_then(|m| m.as_str()) == Some(name)) {
            self.events.remove(i);
            return true;
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            match tokio::time::timeout_at(deadline, self.rx.recv()).await {
                Ok(Some(v)) => {
                    if v.get("method").and_then(|m| m.as_str()) == Some(name) {
                        return true;
                    }
                    if v.get("method").is_some() {
                        self.events.push(v);
                    }
                }
                _ => return false,
            }
        }
    }
}

/// Windows: a job object that holds the browser and every process it spawns (GPU, renderers,
/// crashpad). Closing the handle — on `close()`, on drop, or by the OS when Belchy itself exits or
/// crashes — kills the whole tree, so no headless browser is ever left behind.
#[cfg(windows)]
struct KillJob(usize);

#[cfg(windows)]
impl KillJob {
    fn adopt(pid: u32) -> Option<KillJob> {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::JobObjects::*;
        use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE};
        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if job.is_null() {
                return None;
            }
            let guard = KillJob(job as usize);
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if SetInformationJobObject(job, JobObjectExtendedLimitInformation, &info as *const _ as *const core::ffi::c_void, std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32) == 0 {
                return None;
            }
            let ph = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid);
            if ph.is_null() {
                return None;
            }
            let ok = AssignProcessToJobObject(job, ph) != 0;
            CloseHandle(ph);
            ok.then_some(guard)
        }
    }
}

#[cfg(windows)]
impl Drop for KillJob {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        unsafe {
            windows_sys::Win32::System::JobObjects::TerminateJobObject(self.0 as HANDLE, 1);
            CloseHandle(self.0 as HANDLE);
        }
    }
}

/// A headless Chrome / Edge / Chromium with its own throw-away profile.
pub struct Headless {
    child: tokio::process::Child,
    profile: PathBuf,
    pub port: u16,
    #[cfg(windows)]
    job: Option<KillJob>,
}

impl Headless {
    /// Starts the browser. `block_network` points every host name at nowhere, so a page can only
    /// show what is inline (used for evidence pages Belchy generates itself, or on request).
    pub async fn launch(profile: &Path, width: u32, height: u32, block_network: bool) -> Result<Headless> {
        let exe = crate::browser::chromium_path().ok_or_else(|| anyhow!("Evidence snapshots need Chrome, Edge or Chromium installed"))?;
        let _ = std::fs::remove_dir_all(profile);
        std::fs::create_dir_all(profile)?;
        let mut cmd = tokio::process::Command::new(exe);
        cmd.arg("--headless=new")
            .arg("--disable-gpu")
            .arg("--hide-scrollbars")
            .arg("--mute-audio")
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .arg("--disable-extensions")
            .arg("--disable-background-networking")
            .arg("--disable-sync")
            .arg("--ignore-certificate-errors")
            .arg("--no-proxy-server") // straight to the site, never through a system proxy or Belchy
            .arg("--remote-debugging-port=0")
            .arg("--remote-debugging-address=127.0.0.1")
            .arg(format!("--user-data-dir={}", profile.display()))
            .arg(format!("--window-size={width},{height}"))
            .args(block_network.then(|| "--host-resolver-rules=MAP * ~NOTFOUND".to_string()))
            .arg("about:blank")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true);
        #[cfg(windows)]
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        let child = cmd.spawn().context("start the headless browser")?;
        // adopt it before it starts its helper processes, so they land in the job too
        #[cfg(windows)]
        let job = child.id().and_then(KillJob::adopt);
        // the browser writes its DevTools port to <profile>/DevToolsActivePort once it listens
        let port_file = profile.join("DevToolsActivePort");
        let mut port = 0u16;
        for _ in 0..150 {
            if let Ok(t) = std::fs::read_to_string(&port_file) {
                if let Some(p) = t.lines().next().and_then(|l| l.trim().parse().ok()) {
                    port = p;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let mut h = Headless {
            child,
            profile: profile.to_path_buf(),
            port,
            #[cfg(windows)]
            job,
        };
        if port == 0 {
            h.close().await;
            bail!("the headless browser did not start (no DevTools port after 15 s)");
        }
        Ok(h)
    }

    /// The DevTools WebSocket URL of the first page target.
    pub async fn page_ws(&self) -> Result<String> {
        for _ in 0..30 {
            if let Ok(list) = http_get_json(self.port, "/json/list").await {
                if let Some(ws) = list.as_array().and_then(|a| a.iter().find(|t| t.get("type").and_then(|x| x.as_str()) == Some("page"))).and_then(|t| t.get("webSocketDebuggerUrl")).and_then(|x| x.as_str()) {
                    return Ok(ws.to_string());
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        bail!("the headless browser exposed no page target")
    }

    pub async fn close(&mut self) {
        #[cfg(windows)]
        drop(self.job.take()); // the whole process tree, not just the main process
        let _ = self.child.kill().await;
        let _ = tokio::time::timeout(Duration::from_secs(5), self.child.wait()).await;
        // the profile can stay locked for a moment after exit
        for _ in 0..10 {
            if std::fs::remove_dir_all(&self.profile).is_ok() || !self.profile.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    }
}

/// GET http://127.0.0.1:<port><path> → JSON (the DevTools discovery endpoint). DevTools keeps the
/// connection open despite `Connection: close`, so read only until Content-Length is satisfied.
async fn http_get_json(port: u16, path: &str) -> Result<Value> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await?;
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").as_bytes()).await?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let n = tokio::time::timeout_at(deadline, s.read(&mut chunk)).await.map_err(|_| anyhow!("DevTools {path} timed out"))??;
        buf.extend_from_slice(&chunk[..n]);
        let bs = crate::http::split_head(&buf);
        let complete = buf.windows(4).any(|w| w == b"\r\n\r\n") && {
            let head = crate::http::Head::parse(&buf[..bs]);
            match head.get("content-length").and_then(|v| v.trim().parse::<usize>().ok()) {
                Some(cl) => buf.len() - bs >= cl,
                None => head.chunked() && buf.ends_with(b"0\r\n\r\n"),
            }
        };
        if complete || n == 0 {
            break;
        }
    }
    let bs = crate::http::split_head(&buf);
    let head = crate::http::Head::parse(&buf[..bs]);
    let (body, _) = crate::http::decode_body(&head, &buf[bs..]);
    Ok(serde_json::from_slice(&body)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_frames_are_masked_and_sized() {
        let small = client_frame(0x1, b"hi");
        assert_eq!(small[0], 0x81);
        assert_eq!(small[1], 0x80 | 2);
        let m = &small[2..6];
        assert_eq!([small[6] ^ m[0], small[7] ^ m[1]], *b"hi");
        let mid = client_frame(0x1, &vec![b'a'; 300]);
        assert_eq!(mid[1], 0x80 | 126);
        assert_eq!(u16::from_be_bytes([mid[2], mid[3]]), 300);
        let big = client_frame(0x1, &vec![b'a'; 70_000]);
        assert_eq!(big[1], 0x80 | 127);
        assert_eq!(u64::from_be_bytes(big[2..10].try_into().unwrap()), 70_000);
        assert_eq!(big.len(), 70_000 + 14);
    }
}
