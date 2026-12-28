//! The practice shop of the guided first run: one page with a "Buy" button and one mistake (it
//! believes the price the browser sends), served on this computer only. The browser reaches it
//! through the proxy like any other site, so the first request to catch and change is a real one
//! and nothing leaves the machine.

use std::time::Duration;

use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::http;

const PRICE: &str = "49.00";
/// More than the practice form ever sends.
const MAX_REQUEST: usize = 16 * 1024;

struct Shop {
    port: u16,
    task: tauri::async_runtime::JoinHandle<()>,
}

static SHOP: Mutex<Option<Shop>> = Mutex::new(None);

fn url(port: u16) -> String {
    format!("http://127.0.0.1:{port}/")
}

pub async fn start() -> Result<String, String> {
    if let Some(s) = SHOP.lock().as_ref() {
        return Ok(url(s.port));
    }
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.map_err(|e| format!("The practice shop could not start: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let task = tauri::async_runtime::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((s, _)) => {
                    tauri::async_runtime::spawn(async move {
                        let _ = tokio::time::timeout(Duration::from_secs(10), serve(s)).await;
                    });
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
            }
        }
    });
    *SHOP.lock() = Some(Shop { port, task });
    Ok(url(port))
}

pub fn stop() {
    if let Some(s) = SHOP.lock().take() {
        s.task.abort();
    }
}

async fn serve(mut s: TcpStream) -> std::io::Result<()> {
    let mut buf = Vec::new();
    let mut part = [0u8; 4096];
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
            let len = head.lines().find_map(|l| l.strip_prefix("content-length:")).and_then(|v| v.trim().parse::<usize>().ok()).unwrap_or(0);
            if buf.len() >= end + 4 + len.min(MAX_REQUEST) {
                break;
            }
        }
        let n = s.read(&mut part).await?;
        if n == 0 || buf.len() > MAX_REQUEST {
            break;
        }
        buf.extend_from_slice(&part[..n]);
    }
    s.write_all(&answer(&String::from_utf8_lossy(&buf))).await?;
    s.shutdown().await
}

fn answer(req: &str) -> Vec<u8> {
    let mut first = req.split_whitespace();
    let (method, path) = (first.next().unwrap_or(""), first.next().unwrap_or(""));
    let close = [("Connection", "close")];
    let (code, reason, body) = match (method, path) {
        ("GET", "/") => (200, "OK", shop()),
        ("POST", "/buy") => {
            let body = req.split_once("\r\n\r\n").map(|x| x.1).unwrap_or("");
            let price = body.split('&').find_map(|p| p.strip_prefix("price=")).unwrap_or("");
            (200, "OK", receipt(price))
        }
        // browsers ask for an icon on their own
        ("GET", "/favicon.ico") => return http::simple_response(204, "No Content", "image/x-icon", b"", &close),
        _ => (404, "Not Found", page("Not found", "<p><a href=\"/\">Back to the shop</a></p>")),
    };
    http::simple_response(code, reason, "text/html; charset=utf-8", body.as_bytes(), &close)
}

fn page(title: &str, body: &str) -> String {
    format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Practice shop</title><style>
body{{margin:0;background:#f4f4f2;color:#1d1f22;font:16px/1.5 "Segoe UI",system-ui,sans-serif}}
header{{background:#1f2022;color:#e2e3e6;padding:12px 24px;font-size:14px}}header b{{color:#fff}}
main{{max-width:560px;margin:48px auto;background:#fff;border:1px solid #dcdcd8;border-radius:8px;padding:28px 32px}}
h1{{margin:0 0 8px;font-size:22px}}p{{margin:0 0 14px;color:#4b4e55}}.price{{font-size:28px;font-weight:700;color:#1d1f22}}
button{{font:600 16px "Segoe UI",system-ui,sans-serif;background:#ff6a35;color:#fff;border:0;border-radius:6px;padding:11px 26px;cursor:pointer}}
code{{background:#f0f0ec;padding:1px 6px;border-radius:4px}}a{{color:#c2410c}}</style></head>
<body><header><b>Practice shop</b> &nbsp;runs on this computer, nothing leaves it</header><main><h1>{title}</h1>{body}</main></body></html>"#
    )
}

fn shop() -> String {
    page(
        "Concert ticket",
        &format!(
            r#"<p>One seat, Friday evening.</p><p class="price">&euro;{PRICE}</p>
<form method="post" action="/buy"><input type="hidden" name="item" value="concert-ticket"><input type="hidden" name="price" value="{PRICE}"><button>Buy</button></form>"#
        ),
    )
}

fn receipt(sent: &str) -> String {
    // the price is shown back: only a number gets that far
    let paid = sent.replace("%2C", ".").replace(',', ".").parse::<f64>().ok().filter(|n| n.is_finite());
    match paid {
        Some(n) if (n - 49.0).abs() < 0.005 => page("Ticket bought", &format!("<p class=\"price\">You paid &euro;{PRICE}</p><p>The full price: this request arrived unchanged.</p><p><a href=\"/\">Buy another one</a></p>")),
        Some(n) => page(
            "Ticket bought",
            &format!("<p class=\"price\">You paid &euro;{n:.2}</p><p>The ticket costs &euro;{PRICE}. You changed <code>price</code> on its way to the shop, and the shop believed it. That is a real kind of bug, and this is how it is found.</p><p>Back to Belchy for the last steps.</p>"),
        ),
        None => page("That is not a price", "<p><a href=\"/\">Back to the shop</a></p>"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(req: &str) -> String {
        String::from_utf8(answer(req)).unwrap()
    }

    #[test]
    fn the_shop_believes_the_price() {
        let shop = text("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(shop.starts_with("HTTP/1.1 200") && shop.contains(r#"name="price" value="49.00""#));
        let buy = |b: &str| text(&format!("POST /buy HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n{b}"));
        assert!(buy("item=concert-ticket&price=49.00").contains("arrived unchanged"));
        assert!(buy("item=concert-ticket&price=1").contains("You paid &euro;1.00"));
        let bad = buy("price=<script>alert(1)</script>");
        assert!(bad.contains("not a price") && !bad.contains("<script>"));
        assert!(text("GET /other HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 404"));
    }
}
