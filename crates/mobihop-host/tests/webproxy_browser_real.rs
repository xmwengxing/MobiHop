//! 浏览器原生 Web Session 的真实浏览器验证（服务端半边）。
//!
//! 默认跳过；设置 `MHOP_BROWSER_VERIFY=1` 后执行：
//! 起真实 TCP 上游 + 真实反代监听器（全部绑定 127.0.0.1 回环），创建两个授权
//! （长时 + 短时），把 base64 编码的会话 JSON 打到 stdout（`MHOP_BROWSER_SESSION `
//! 前缀，不含明文授权主机名），等待 stdin EOF，由
//! `tools/browser-web-session-verify.mjs` 驱动真实 Edge/Chromium CDP 完成
//! 页面 / 根相对资源 / SSE / WS / SW 拒绝 / no-store / 到期断流验证后停止反代。
//!
//! 可选运行：`node tools/browser-web-session-verify.mjs`。
//! 本夹具标 `#[ignore]`：默认 `cargo test` 不执行，仅由上述驱动脚本带 `--ignored` 拉起。
//!
//! **夹具约定（SSE 断流证明）**：页面里的 `EventSource` **绝不主动 `close()`**——
//! 持久流只能在服务端（授权到期 / 撤销）断开；浏览器侧的 error 事件与
//! 「最后一个事件时间戳」才是服务端断流的证明，页面脚本不得干扰。页面还
//! **不内嵌上游地址**（`window.__UPSTREAM__` 已移除）：页面只允许同源（根相对）
//! 请求，因此上游记录里的每一条都必然经反代转发，泄漏扫描可以无过滤地
//! 覆盖全部记录（此前按 Origin 过滤恰好会把待证的 Origin 泄漏排除在扫描外）。

use std::collections::BTreeMap;
use std::io::Read;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use mobihop_host::error::now_ms;
use mobihop_host::webproxy::{WebProxyManager, WebProxySpec};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const OWNER: &str = "default:ses-browser-real";

/// 最小 SHA-1（WebSocket 握手 Accept 用；仅测试内使用）。
fn sha1(data: &[u8]) -> [u8; 20] {
    let bitlen = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_be_bytes());
    let mut h = [
        0x67452301u32,
        0xEFCDAB89,
        0x98BADCFE,
        0x10325476,
        0xC3D2E1F0,
    ];
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, v) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

/// RFC 6455 §4.3：Sec-WebSocket-Accept = base64(SHA-1(key + GUID))。
/// GUID 必须是 `258EAFA5-…`（历史上曾误写 `258EAFA9-…`，多一位差异导致
/// 真实浏览器合法拒绝握手并误判为「环境拦截」；下方单测固定 RFC 向量防复发）。
fn ws_accept(key: &str) -> String {
    let mut buf = String::from(key);
    buf.push_str("258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64::engine::general_purpose::STANDARD.encode(sha1(buf.as_bytes()))
}

#[test]
fn rfc6455_accept_vector() {
    // RFC 6455 §1.3 示例向量。
    assert_eq!(
        ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
}

const PAGE_SCRIPT: &str = r#"
window.__SSE = { count: 0, error: false, lastAt: 0, errorAt: 0 };
window.__sseReady = new Promise((res) => {
  // 夹具约定：EventSource 绝不主动 close()。持久流只能由服务端断开；
  // count / lastAt / errorAt 供驱动脚本证明「服务端在到期时截断持久流」。
  const es = new EventSource('/sse');
  es.onmessage = () => { window.__SSE.count++; window.__SSE.lastAt = Date.now(); };
  es.onerror = () => { window.__SSE.error = true; window.__SSE.errorAt = Date.now(); };
  setTimeout(() => res(window.__SSE.count >= 3), 5000);
});
(async () => {
  const r = {};
  r.appJs = window.__APP_JS === 'APP_JS';
  r.img = await new Promise((res) => {
    const i = document.getElementById('pic');
    if (i.complete && i.naturalWidth > 0) return res(true);
    i.onload = () => res(i.naturalWidth > 0);
    i.onerror = () => res(false);
    setTimeout(() => res(false), 3000);
  });
  const c = await fetch('/cache');
  r.cacheControl = c.headers.get('cache-control');
  r.swAllowed = c.headers.get('service-worker-allowed');
  r.referrerPolicy = c.headers.get('referrer-policy');
  const home = await fetch('/');
  r.homeCache = home.headers.get('cache-control');
  r.cookie = document.cookie;
  try { await navigator.serviceWorker.register('/sw.js'); r.sw = 'registered'; }
  catch (e) { r.sw = String(e.message || e); }
  r.sse = await window.__sseReady;
  r.sseCount = window.__SSE.count;
  // 同源 POST 自带 Origin: http://bg-….localhost:<port>；反代必须把它改写成
  // 上游源再转发（正证，不只靠「上游日志里没看到 bg-」的负向扫描）。
  r.originEcho = await fetch('/echo-origin', { method: 'POST' }).then((x) => x.text());
  r.ws = await new Promise((res) => {
    try {
      const ws = new WebSocket('ws://' + location.host + '/ws');
      ws.onopen = () => ws.send('hello');
      ws.onmessage = (m) => { res(m.data); ws.close(); };
      ws.onerror = () => res('ws-error');
    } catch (e) { res('ws-throw'); }
    setTimeout(() => res('ws-timeout'), 6000);
  });
  r.upstream = await (await fetch('/upstream-log')).json();
  window.__results = r;
  window.__DONE = true;
})();
"#;

/// 页面只含根相对资源与同源脚本；不内嵌上游地址（防「页面直连上游」
/// 混淆上游记录的归属，也让泄漏扫描覆盖全部记录）。
fn html_page() -> String {
    format!(
        "<!doctype html><html><head>\
         <script src=\"/assets/app.js\"></script>\
         <link rel=\"stylesheet\" href=\"/assets/app.css\">\
         </head><body><img id=\"pic\" src=\"/img.png\"><script>{PAGE_SCRIPT}</script></body></html>"
    )
}

async fn read_exact(stream: &mut TcpStream, buf: &mut [u8]) -> bool {
    let mut filled = 0;
    while filled < buf.len() {
        match stream.read(&mut buf[filled..]).await {
            Ok(0) => return false,
            Ok(n) => filled += n,
            Err(_) => return false,
        }
    }
    true
}

async fn read_head(stream: &mut TcpStream) -> Option<String> {
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    loop {
        if head.ends_with(b"\r\n\r\n") {
            return Some(String::from_utf8_lossy(&head).into_owned());
        }
        if head.len() > 64 * 1024 || !read_exact(stream, &mut b).await {
            return None;
        }
        head.push(b[0]);
    }
}

/// 真实上游：页面 + 根相对资源 + SSE + WS echo + 可缓存响应 + SW 脚本 + 上游请求记录。
async fn spawn_real_upstream() -> (String, Arc<Mutex<Vec<serde_json::Value>>>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let authority = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    let log: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
    let log_task = log.clone();
    let authority_task = authority.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let log = log_task.clone();
            let _upstream = authority_task.clone();
            tokio::spawn(async move {
                let Some(text) = read_head(&mut stream).await else {
                    return;
                };
                let path = text.split_whitespace().nth(1).unwrap_or("/").to_string();
                let mut headers = BTreeMap::new();
                for line in text.lines().skip(1) {
                    if let Some((n, v)) = line.split_once(':') {
                        headers.insert(n.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                log.lock().unwrap_or_else(|e| e.into_inner()).push(json!({
                    "path": path,
                    "headers": headers,
                }));
                let path = path.split('?').next().unwrap_or("/").to_string();
                let resp = match path.as_str() {
                    "/" => {
                        let body = html_page();
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nSet-Cookie: real=1; Path=/\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    }
                    "/assets/app.js" => "HTTP/1.1 200 OK\r\nContent-Type: text/javascript\r\nContent-Length: 25\r\nConnection: close\r\n\r\nwindow.__APP_JS='APP_JS';".to_string(),
                    "/assets/app.css" => "HTTP/1.1 200 OK\r\nContent-Type: text/css\r\nContent-Length: 1\r\nConnection: close\r\n\r\n.".to_string(),
                    "/img.png" => {
                        // 1x1 透明 PNG（二进制原样写，不走 format!）。
                        const PNG: &[u8] = &[
                            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D,
                            0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
                            0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, 0x89, 0x00, 0x00, 0x00,
                            0x0D, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00,
                            0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, 0x00, 0x00, 0x00, 0x49,
                            0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
                        ];
                        let _ = stream
                            .write_all(
                                format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    PNG.len()
                                )
                                .as_bytes(),
                            )
                            .await;
                        let _ = stream.write_all(PNG).await;
                        let _ = stream.shutdown().await;
                        return;
                    }
                    "/cache" => "HTTP/1.1 200 OK\r\nCache-Control: max-age=3600\r\nService-Worker-Allowed: /\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_string(),
                    "/echo-origin" => {
                        // 回显上游实际收到的 Origin 头（改写正确时应为上游源本身）。
                        let origin = headers
                            .get("origin")
                            .cloned()
                            .unwrap_or_else(|| "<missing>".to_string());
                        let body = origin.to_string();
                        format!(
                            "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    }
                    "/sw.js" => "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_string(),
                    "/upstream-log" => {
                        let body = serde_json::to_string(&*log.lock().unwrap_or_else(|e| e.into_inner())).unwrap();
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    }
                    "/sse" => {
                        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await;
                        let mut n = 0u64;
                        loop {
                            n += 1;
                            let chunk = format!("data: ev{n}\n\n");
                            let frame = format!("{:x}\r\n{chunk}\r\n", chunk.len());
                            if stream.write_all(frame.as_bytes()).await.is_err() {
                                return;
                            }
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                    "/ws" => {
                        let key = headers
                            .get("sec-websocket-key")
                            .cloned()
                            .unwrap_or_default();
                        let accept = ws_accept(&key);
                        let _ = stream.write_all(
                            format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").as_bytes(),
                        ).await;
                        ws_echo(&mut stream).await;
                        return;
                    }
                    _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                };
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (authority, log)
}

/// WS 帧回显：解客户端掩码，文本/二进制原样回，ping 回 pong。
async fn ws_echo(stream: &mut TcpStream) {
    let mut hdr = [0u8; 2];
    loop {
        if !read_exact(stream, &mut hdr).await {
            return;
        }
        let opcode = hdr[0] & 0x0F;
        let masked = hdr[1] & 0x80 != 0;
        let mut len = (hdr[1] & 0x7F) as usize;
        if len == 126 {
            let mut ext = [0u8; 2];
            if !read_exact(stream, &mut ext).await {
                return;
            }
            len = u16::from_be_bytes(ext) as usize;
        } else if len == 127 {
            let mut ext = [0u8; 8];
            if !read_exact(stream, &mut ext).await {
                return;
            }
            len = u64::from_be_bytes(ext) as usize;
        }
        let mut mask = [0u8; 4];
        if masked && !read_exact(stream, &mut mask).await {
            return;
        }
        let mut payload = vec![0u8; len];
        if !read_exact(stream, &mut payload).await {
            return;
        }
        if masked {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i % 4];
            }
        }
        if opcode == 0x8 {
            return;
        }
        let reply_opcode = if opcode == 0x9 { 0xA } else { opcode };
        let mut reply = vec![0x80 | reply_opcode];
        if len < 126 {
            reply.push(len as u8);
        } else if len <= u16::MAX as usize {
            reply.push(126);
            reply.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            reply.push(127);
            reply.extend_from_slice(&(len as u64).to_be_bytes());
        }
        reply.extend_from_slice(&payload);
        if stream.write_all(&reply).await.is_err() {
            return;
        }
    }
}

/// `#[ignore]`：默认 `cargo test` 不执行、不计入通过数；验收脚本以
/// `-- --nocapture --ignored` 显式拉起。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "真实浏览器验收夹具：只由 tools/browser-web-session-verify.mjs 以 --ignored + MHOP_BROWSER_VERIFY=1 拉起"]
async fn real_browser_serve() {
    if std::env::var("MHOP_BROWSER_VERIFY").is_err() {
        // 双保险：即使被显式 --ignored 拉起，缺开关也直接失败，绝不静默「通过」。
        panic!(
            "MHOP_BROWSER_VERIFY 未设置：本夹具只允许由 tools/browser-web-session-verify.mjs 拉起"
        );
    }
    let (upstream, _log) = spawn_real_upstream().await;
    let manager = WebProxyManager::new(4);
    let view = manager
        .start_with_owner(
            &WebProxySpec {
                target: format!("http://{upstream}"),
                label: None,
            },
            Some(OWNER),
        )
        .await
        .unwrap();
    let long = manager
        .create_browser_grant(&view.id, OWNER, now_ms() + 600_000, None)
        .unwrap();
    // 短时授权：默认 15 s，可通过 MHOP_BROWSER_SHORT_TTL_MS 调（慢机器调大）。
    let short_ttl = std::env::var("MHOP_BROWSER_SHORT_TTL_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(15_000)
        .clamp(3_000, 60_000);
    let short = manager
        .create_browser_grant(&view.id, OWNER, now_ms() + short_ttl, None)
        .unwrap();
    // 交接数据（含可鉴权的授权主机名）base64 单行编码给驱动进程，
    // 日志 / 终端不出现明文 URL；驱动解码后使用且不回显。
    let info = json!({
        "upstream": upstream,
        "proxyPort": view.port,
        "proxyId": view.id,
        "long": long,
        "short": short,
    });
    let encoded = base64::engine::general_purpose::STANDARD.encode(info.to_string());
    println!("MHOP_BROWSER_SESSION {encoded}");
    // 等驱动脚本收尾（stdin EOF），或 4 分钟兜底，然后真正停止反代释放端口。
    let eof = tokio::task::spawn_blocking(|| {
        let mut sink = Vec::new();
        let _ = std::io::stdin().read_to_end(&mut sink);
    });
    let _ = tokio::time::timeout(Duration::from_secs(240), eof).await;
    let _ = manager.stop(&view.id).await;
    println!("MHOP_BROWSER_DONE");
}
