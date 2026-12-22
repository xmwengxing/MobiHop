//! 浏览器原生 Web Session（ADR-0018）：真实监听器 + 真实 TCP 上游。
//! 请求用原始 TCP 发送（`Host: bg-….localhost:<port>`），这与浏览器对 `*.localhost` 的行为一致。

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use mobihop_host::error::now_ms;
use mobihop_host::webproxy::{WebProxyManager, WebProxySpec};
use mobihop_host::{BrowserGrantView, HostError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const OWNER: &str = "default:ses-owner";

/// 极简上游：按路径回应；`/echo` 回显收到的敏感头。
async fn spawn_upstream() -> (SocketAddr, String) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let authority = format!("127.0.0.1:{}", addr.port());
    let own = authority.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let authority = own.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if stream.read(&mut b).await.unwrap_or(0) == 0 {
                        return;
                    }
                    head.push(b[0]);
                }
                let text = String::from_utf8_lossy(&head).to_string();
                let path = text.split_whitespace().nth(1).unwrap_or("/").to_string();
                let lower = text.to_ascii_lowercase();
                let has = |n: &str| lower.contains(&format!("\r\n{n}:"));
                let referer = lower
                    .split("\r\nreferer:")
                    .nth(1)
                    .and_then(|r| r.split("\r\n").next())
                    .map(str::trim)
                    .unwrap_or("")
                    .to_string();
                let resp = match path.as_str() {
                    "/echo" => {
                        let body = format!(
                            "cookie={};auth={};host={};referer={}",
                            has("cookie"),
                            has("authorization"),
                            lower
                                .split("\r\nhost:")
                                .nth(1)
                                .and_then(|r| r.split("\r\n").next())
                                .unwrap_or("")
                                .trim(),
                            referer
                        );
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    }
                    "/cookie" => "HTTP/1.1 200 OK\r\nSet-Cookie: sid=1; Path=/\r\nRefresh: 0;url=http://evil.example/\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_string(),
                    "/out" => "HTTP/1.1 302 Found\r\nLocation: http://evil.example/x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                    "/cache" => "HTTP/1.1 200 OK\r\nCache-Control: max-age=3600\r\nService-Worker-Allowed: /\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_string(),
                    "/sw.js" => "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_string(),
                    "/in" => format!("HTTP/1.1 302 Found\r\nLocation: http://{authority}/after\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
                    "/rel" => "HTTP/1.1 302 Found\r\nLocation: /after\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                    "/sse" => {
                        let _ = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
                            .await;
                        loop {
                            if stream.write_all(b"9\r\ndata: x\n\n\r\n").await.is_err() {
                                return;
                            }
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                    "/ws" => {
                        let _ = stream
                            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSet-Cookie: w=1\r\n\r\n")
                            .await;
                        let mut buf = [0u8; 256];
                        loop {
                            match stream.read(&mut buf).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => {
                                    if stream.write_all(&buf[..n]).await.is_err() {
                                        return;
                                    }
                                }
                            }
                        }
                    }
                    _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                };
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (addr, authority)
}

async fn setup() -> (WebProxyManager, String, u16) {
    let (_a, authority) = spawn_upstream().await;
    let manager = WebProxyManager::new(4);
    let view = manager
        .start_with_owner(
            &WebProxySpec {
                target: format!("http://{authority}"),
                label: None,
            },
            Some(OWNER),
        )
        .await
        .unwrap();
    (manager, view.id, view.port)
}

fn grant(m: &WebProxyManager, id: &str, ttl_ms: u64) -> BrowserGrantView {
    m.create_browser_grant(id, OWNER, now_ms() + ttl_ms, None)
        .unwrap()
}

fn host_of(g: &BrowserGrantView) -> String {
    g.origin.trim_start_matches("http://").to_string()
}

async fn http(port: u16, host: &str, path: &str, extra: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n{extra}\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut buf)).await;
    String::from_utf8_lossy(&buf).to_string()
}

fn status(resp: &str) -> u16 {
    resp.split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

fn has_header(resp: &str, name: &str) -> bool {
    resp.split("\r\n\r\n")
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
        .contains(&format!("\r\n{name}:"))
}

#[tokio::test]
async fn grant_serves_root_relative_paths_and_keeps_isolated_cookies() {
    let (m, id, port) = setup().await;
    let g = grant(&m, &id, 60_000);
    assert!(g.origin.starts_with("http://bg-") && g.origin.contains(".localhost:"));
    assert!(!g.url.contains("token"), "URL 不含任何令牌");
    let host = host_of(&g);

    let echo = http(
        port,
        &host,
        "/echo",
        "Cookie: control=1\r\nProxy-Authorization: x\r\n",
    )
    .await;
    assert_eq!(status(&echo), 200);
    // P0-11②：独立随机来源 `bg-*.localhost` 保留 Cookie（仍剥离 Proxy-Authorization）。
    assert!(echo.contains("cookie=true"), "{echo}");
    assert!(echo.contains("auth=false"), "{echo}");
    assert!(
        echo.contains(&format!("host=127.0.0.1:{}", _upstream_port(&m, &id))),
        "{echo}"
    );
    assert!(
        has_header(&echo, "referrer-policy") && has_header(&echo, "cross-origin-opener-policy")
    );

    let cookie = http(port, &host, "/cookie", "").await;
    assert_eq!(status(&cookie), 200);
    // Set-Cookie 清洗为 host-only 后保留；Refresh 仍丢弃。
    assert!(has_header(&cookie, "set-cookie"), "{cookie}");
    assert!(
        cookie
            .to_ascii_lowercase()
            .contains("set-cookie: sid=1; path=/"),
        "{cookie}"
    );
    assert!(!has_header(&cookie, "refresh"), "{cookie}");

    // 重定向：目标内改写成同源路径；目标外阻断。
    let inside = http(port, &host, "/in", "").await;
    assert!(
        inside.to_ascii_lowercase().contains("location: /after"),
        "{inside}"
    );
    let rel = http(port, &host, "/rel", "").await;
    assert!(
        rel.to_ascii_lowercase().contains("location: /after"),
        "{rel}"
    );
    let out = http(port, &host, "/out", "").await;
    assert_eq!(status(&out), 502, "{out}");
    assert!(!out.to_ascii_lowercase().contains("evil.example/x"));
}

fn _upstream_port(m: &WebProxyManager, id: &str) -> u16 {
    m.get(id)
        .unwrap()
        .target
        .rsplit(':')
        .next()
        .unwrap()
        .trim_end_matches('/')
        .parse()
        .unwrap()
}

#[tokio::test]
async fn rejects_unknown_foreign_origin_traversal_and_wrong_port() {
    let (m, id, port) = setup().await;
    let g = grant(&m, &id, 60_000);
    let host = host_of(&g);
    let unknown = format!("bg-{}.localhost:{port}", "0".repeat(32));
    assert_eq!(status(&http(port, &unknown, "/echo", "").await), 410);
    assert_eq!(
        status(&http(port, &host, "/echo", "Origin: http://evil.example\r\n").await),
        403
    );
    assert_eq!(
        status(&http(port, &host, "/echo", &format!("Origin: {}\r\n", g.origin)).await),
        200
    );
    assert_eq!(status(&http(port, &host, "/a/%2e%2e/echo", "").await), 400);
    let wrong_port = host.replace(&format!(":{port}"), ":1");
    assert_eq!(status(&http(port, &wrong_port, "/echo", "").await), 421);
}

#[tokio::test]
async fn grant_creation_is_bound_to_owner_and_bounded() {
    let (m, id, _port) = setup().await;
    let far = now_ms() + 60_000;
    assert!(matches!(
        m.create_browser_grant(&id, "default:ses-other", far, None),
        Err(HostError::Unauthorized(_))
    ));
    assert!(matches!(
        m.create_browser_grant("wp-nope", OWNER, far, None),
        Err(HostError::NotFound(_))
    ));
    assert!(matches!(
        m.create_browser_grant(&id, OWNER, now_ms().saturating_sub(1), None),
        Err(HostError::Unauthorized(_))
    ));
    for bad in ["//evil.example/", "http://evil.example/", "/a b", "x"] {
        assert!(
            matches!(
                m.create_browser_grant(&id, OWNER, far, Some(bad)),
                Err(HostError::Invalid(_))
            ),
            "{bad}"
        );
    }
    // 无归属反代永远不能发浏览器授权。
    let (_a, authority) = spawn_upstream().await;
    let nobody = m
        .start(&WebProxySpec {
            target: format!("http://{authority}"),
            label: None,
        })
        .await
        .unwrap();
    assert!(matches!(
        m.create_browser_grant(&nobody.id, OWNER, far, None),
        Err(HostError::Unauthorized(_))
    ));
    // TTL 上限与数量上限。
    let capped = m
        .create_browser_grant(&id, OWNER, now_ms() + 24 * 3_600_000, None)
        .unwrap();
    assert!(capped.expires_at_ms <= now_ms() + mobihop_host::webproxy::MAX_GRANT_TTL_MS);
    for _ in 1..mobihop_host::webproxy::MAX_BROWSER_GRANTS {
        m.create_browser_grant(&id, OWNER, far, None).unwrap();
    }
    assert!(matches!(
        m.create_browser_grant(&id, OWNER, far, None),
        Err(HostError::Exhausted(_))
    ));
}

/// 读到 EOF/错误为止，返回耗时与收到的字节数。
async fn drain(mut s: TcpStream, limit: Duration) -> (Duration, usize) {
    let start = Instant::now();
    let mut total = 0;
    let mut buf = [0u8; 1024];
    while start.elapsed() < limit {
        match tokio::time::timeout(limit, s.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => total += n,
        }
    }
    (start.elapsed(), total)
}

async fn open_sse(port: u16, host: &str) -> TcpStream {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(format!("GET /sse HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    s
}

#[tokio::test]
async fn expiry_terminates_persistent_stream_and_then_denies() {
    let (m, id, port) = setup().await;
    let g = grant(&m, &id, 700);
    let host = host_of(&g);
    let (elapsed, bytes) = drain(open_sse(port, &host).await, Duration::from_secs(5)).await;
    assert!(bytes > 0, "到期前应收到数据");
    assert!(
        elapsed < Duration::from_secs(3),
        "SSE 必须在授权到期时断开：{elapsed:?}"
    );
    assert_eq!(status(&http(port, &host, "/echo", "").await), 410);
    assert_eq!(m.browser_grant_count(&id), 0);
}

#[tokio::test]
async fn revoke_stop_and_isolation_between_grants() {
    let (m, id, port) = setup().await;
    let a = grant(&m, &id, 60_000);
    let b = grant(&m, &id, 60_000);
    assert_ne!(a.origin, b.origin, "每个授权独立来源");

    let sse = open_sse(port, &host_of(&a)).await;
    let waiter = tokio::spawn(drain(sse, Duration::from_secs(5)));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        m.revoke_browser_grant("wp-other", &a.grant_id).is_err(),
        "错误反代不能撤销"
    );
    m.revoke_browser_grant(&id, &a.grant_id).unwrap();
    let (elapsed, _) = waiter.await.unwrap();
    assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
    assert_eq!(status(&http(port, &host_of(&a), "/echo", "").await), 410);
    assert_eq!(status(&http(port, &host_of(&b), "/echo", "").await), 200);

    let waiter = tokio::spawn(drain(
        open_sse(port, &host_of(&b)).await,
        Duration::from_secs(5),
    ));
    tokio::time::sleep(Duration::from_millis(300)).await;
    m.stop(&id).await.unwrap();
    let (elapsed, _) = waiter.await.unwrap();
    assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
    assert!(m.browser_grant_count(&id) == 0);
}

#[tokio::test]
async fn websocket_tunnel_works_and_ends_on_revoke() {
    let (m, id, port) = setup().await;
    let g = grant(&m, &id, 60_000);
    let host = host_of(&g);
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let req = format!(
        "GET /ws HTTP/1.1\r\nHost: {host}\r\nOrigin: {}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nCookie: a=b\r\n\r\n",
        g.origin
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = vec![0u8; 1024];
    let mut got = String::new();
    while !got.contains("\r\n\r\n") {
        let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        got.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    assert!(got.starts_with("HTTP/1.1 101"), "{got}");
    // 升级响应中的 Set-Cookie 同样清洗为 host-only 后保留。
    let lower_got = got.to_ascii_lowercase();
    assert!(lower_got.contains("set-cookie: w=1; path=/"), "{got}");
    assert!(
        !lower_got.contains("domain=") && !lower_got.contains("secure"),
        "{got}"
    );
    s.write_all(b"ping").await.unwrap();
    let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"ping");
    m.revoke_browser_grant(&id, &g.grant_id).unwrap();
    let (elapsed, _) = drain(s, Duration::from_secs(5)).await;
    assert!(
        elapsed < Duration::from_secs(3),
        "撤销后隧道必须关闭 {elapsed:?}"
    );

    let g2 = grant(&m, &id, 60_000);
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let req = format!(
        "GET /ws HTTP/1.1\r\nHost: {}\r\nOrigin: http://evil.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        host_of(&g2)
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 403"));
}

/// 安全收尾（评审项）：强制 no-store、拒绝 SW 注册、授权主机名不经路径/查询/Referer 透出。
#[tokio::test]
async fn hardening_no_store_sw_denial_and_hostname_non_leak() {
    let (m, id, port) = setup().await;
    let g = grant(&m, &id, 60_000);
    let host = host_of(&g);
    let label = host
        .split(':')
        .next()
        .unwrap()
        .trim_end_matches(".localhost")
        .to_string();
    let upstream = format!("127.0.0.1:{}", _upstream_port(&m, &id));

    // 上游自带的 max-age / Service-Worker-Allowed 被丢弃，Cache-Control 强制 no-store。
    let cache = http(port, &host, "/cache", "").await;
    assert_eq!(status(&cache), 200);
    let head = cache
        .split("\r\n\r\n")
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    assert!(head.contains("cache-control: no-store"), "{cache}");
    assert!(!head.contains("max-age"), "{cache}");
    assert!(!head.contains("service-worker-allowed"), "{cache}");

    // service worker 注册请求被拒绝（短时来源撤销后作用域脚本不可复用）。
    assert_eq!(
        status(&http(port, &host, "/sw.js", "Service-Worker: script\r\n").await),
        403
    );

    // 路径 / 查询里出现授权主机名文本（含 pushState 注入情形）→ 400，不转发上游。
    assert_eq!(
        status(&http(port, &host, &format!("/x?u=http://{host}/"), "").await),
        400
    );
    assert_eq!(
        status(&http(port, &host, &format!("/{label}/echo"), "").await),
        400
    );

    // 正常 Referer（本授权来源开头）改写为目标，不含授权主机名。
    let echo = http(
        port,
        &host,
        "/echo",
        &format!("Referer: {}/page\r\n", g.origin),
    )
    .await;
    let body = echo.split("\r\n\r\n").nth(1).unwrap_or("");
    assert!(
        body.contains(&format!("referer=http://{upstream}/page")),
        "{body}"
    );
    assert!(!body.contains("bg-"), "{body}");

    // Referer 除真实来源外再塞一份授权主机名（任意端口变体）→ 整个 Referer 丢弃。
    let sneaky = http(
        port,
        &host,
        "/echo",
        &format!("Referer: {}/a?u=http://{}:9/x\r\n", g.origin, host),
    )
    .await;
    let body = sneaky.split("\r\n\r\n").nth(1).unwrap_or("");
    assert!(body.contains("referer="), "{body}");
    let ref_value = body.split("referer=").nth(1).unwrap_or("");
    assert!(!ref_value.contains(&label), "{body}");
}

/// 撤销先于任何 stop_signal 订阅（无接收者）：send_replace 落值后 live 立即翻 false。
#[tokio::test]
async fn revoke_with_no_receiver_is_immediate() {
    let (m, id, port) = setup().await;
    let g = grant(&m, &id, 60_000);
    let host = host_of(&g);
    // revoke_browser_grant 直接从映射移除；单独验证 watch 落值：
    // 重新建一个授权，撤销后 browser_grant_count（走 live() 读值）立即归零。
    let g2 = grant(&m, &id, 60_000);
    m.revoke_browser_grant(&id, &g2.grant_id).unwrap();
    assert_eq!(m.browser_grant_count(&id), 1, "g2 已移除，仅剩 g");
    assert_eq!(status(&http(port, &host_of(&g2), "/echo", "").await), 410);
    assert_eq!(
        status(&http(port, &host, "/echo", "").await),
        200,
        "g 未被撤销"
    );
}
