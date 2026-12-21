//! Web 反代集成测试（真实 TCP + hyper，不 mock）。
//!
//! 覆盖 ROADMAP §7.2 的验收面：HTTP 转发与 Host/Origin/Referer 重写、
//! `Set-Cookie`/`Location` 重写、SSE 不缓冲、WebSocket 升级隧道、能力前缀与停止清理。

use std::convert::Infallible;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::header::{HeaderValue, LOCATION, SET_COOKIE};
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use mobihop_host::webproxy::{WebProxyManager, WebProxySpec};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn header(req: &Request<Incoming>, name: &str) -> String {
    req.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string()
}

async fn spawn_http_target() -> (SocketAddr, String) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let authority = format!("127.0.0.1:{}", addr.port());
    let own = authority.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let authority = own.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let service = service_fn(move |req: Request<Incoming>| {
                    let authority = authority.clone();
                    async move {
                        let response = match req.uri().path() {
                            "/echo" => {
                                let body = format!(
                                    "host={};origin={};referer={}",
                                    header(&req, "host"),
                                    header(&req, "origin"),
                                    header(&req, "referer")
                                );
                                Response::new(Full::new(Bytes::from(body)))
                            }
                            "/cookie" => {
                                let mut response =
                                    Response::new(Full::new(Bytes::from_static(b"cookie-ok")));
                                response.headers_mut().append(
                                    SET_COOKIE,
                                    HeaderValue::from_static(
                                        "sid=1; Domain=example.com; Path=/api; HttpOnly",
                                    ),
                                );
                                response.headers_mut().insert(
                                    LOCATION,
                                    HeaderValue::from_str(&format!("http://{authority}/after"))
                                        .unwrap(),
                                );
                                response
                            }
                            _ => {
                                let mut response =
                                    Response::new(Full::new(Bytes::from_static(b"missing")));
                                *response.status_mut() = hyper::StatusCode::NOT_FOUND;
                                response
                            }
                        };
                        Ok::<_, Infallible>(response)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, service)
                    .await;
            });
        }
    });
    (addr, authority)
}

async fn raw_request(port: u16, request: &str, timeout: Duration) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(timeout, stream.read_to_end(&mut buf)).await;
    String::from_utf8_lossy(&buf).to_string()
}

fn split_response(text: &str) -> (String, String) {
    match text.split_once("\r\n\r\n") {
        Some((head, body)) => (head.to_string(), body.to_string()),
        None => (text.to_string(), String::new()),
    }
}

#[tokio::test]
async fn proxies_http_and_rewrites_host_origin_referer() {
    let (target, authority) = spawn_http_target().await;
    let manager = WebProxyManager::new(4);
    let view = manager
        .start(&WebProxySpec {
            target: format!("http://{authority}"),
            label: Some("dev".into()),
        })
        .await
        .unwrap();
    assert_eq!(view.target, format!("http://{authority}"));
    assert!(view.path_prefix.starts_with('/'));

    let local_origin = format!("http://127.0.0.1:{}", view.port);
    let local_prefix = format!("{}{}", local_origin, view.path_prefix);
    let response = raw_request(
        view.port,
        &format!(
            "GET {}/echo HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: {}\r\nReferer: {}/page\r\nConnection: close\r\n\r\n",
            view.path_prefix, view.port, local_origin, local_prefix
        ),
        Duration::from_secs(10),
    )
    .await;
    let (head, body) = split_response(&response);
    assert!(head.starts_with("HTTP/1.1 200"), "响应头: {head}");
    assert!(
        body.contains(&format!("host={authority}")),
        "Host 必须改成目标地址: {body}"
    );
    assert!(
        body.contains(&format!("origin=http://{authority}")),
        "Origin 必须改成目标源: {body}"
    );
    assert!(
        body.contains(&format!("referer=http://{authority}/page")),
        "Referer 必须改成目标源: {body}"
    );
    assert!(target.port() > 0);
}

#[tokio::test]
async fn requests_without_the_capability_prefix_are_rejected() {
    let (_target, authority) = spawn_http_target().await;
    let manager = WebProxyManager::new(4);
    let view = manager
        .start(&WebProxySpec {
            target: format!("http://{authority}"),
            label: None,
        })
        .await
        .unwrap();

    let response = raw_request(
        view.port,
        &format!(
            "GET /echo HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            view.port
        ),
        Duration::from_secs(10),
    )
    .await;
    let (head, _) = split_response(&response);
    assert!(
        head.starts_with("HTTP/1.1 404"),
        "必须拒绝裸端口访问: {head}"
    );
    assert_eq!(manager.list().len(), 1);
}

#[tokio::test]
async fn rewrites_set_cookie_and_location() {
    let (_target, authority) = spawn_http_target().await;
    let manager = WebProxyManager::new(4);
    let view = manager
        .start(&WebProxySpec {
            target: format!("http://{authority}"),
            label: None,
        })
        .await
        .unwrap();
    let response = raw_request(
        view.port,
        &format!(
            "GET {}/cookie HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            view.path_prefix, view.port
        ),
        Duration::from_secs(10),
    )
    .await;
    let (head, _body) = split_response(&response);
    let lower = head.to_ascii_lowercase();
    assert!(
        lower.contains("set-cookie: sid=1; path=/; httponly"),
        "Cookie 未重写: {head}"
    );
    assert!(
        !lower.contains("domain=example.com"),
        "Domain 必须移除: {head}"
    );
    assert!(
        head.contains(&format!(
            "http://127.0.0.1:{}{}/after",
            view.port, view.path_prefix
        )),
        "Location 必须指回反代入口: {head}"
    );
}

/// 原始 TCP 目标：分块响应，两块之间有延迟（用来证明反代不缓冲整包）。
async fn spawn_chunked_target() -> SocketAddr {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
                    )
                    .await;
                let _ = stream.write_all(b"b\r\ndata: one\n\n\r\n").await;
                tokio::time::sleep(Duration::from_millis(500)).await;
                let _ = stream.write_all(b"b\r\ndata: two\n\n\r\n").await;
                let _ = stream.write_all(b"0\r\n\r\n").await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn streams_sse_without_buffering() {
    let (target, authority) = spawn_http_target().await;
    let _ = target;
    let chunked = spawn_chunked_target().await;
    let manager = WebProxyManager::new(4);
    let view = manager
        .start(&WebProxySpec {
            target: format!("http://127.0.0.1:{}", chunked.port()),
            label: None,
        })
        .await
        .unwrap();
    assert!(authority.contains("127.0.0.1"));

    let mut stream = TcpStream::connect(("127.0.0.1", view.port)).await.unwrap();
    stream
        .write_all(
            format!(
                "GET {}/events HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept: text/event-stream\r\n\r\n",
                view.path_prefix, view.port
            )
            .as_bytes(),
        )
        .await
        .unwrap();

    let mut seen_one: Option<Instant> = None;
    let mut seen_two: Option<Instant> = None;
    let mut text = String::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut buf = [0u8; 4096];
    while Instant::now() < deadline && seen_two.is_none() {
        let read = tokio::time::timeout(Duration::from_millis(300), stream.read(&mut buf)).await;
        if let Ok(Ok(n)) = read {
            if n == 0 {
                break;
            }
            text.push_str(&String::from_utf8_lossy(&buf[..n]));
            if seen_one.is_none() && text.contains("data: one") {
                seen_one = Some(Instant::now());
            }
            if seen_two.is_none() && text.contains("data: two") {
                seen_two = Some(Instant::now());
            }
        }
    }
    let (one, two) = (
        seen_one.expect("没有收到第一块"),
        seen_two.expect("没有收到第二块"),
    );
    assert!(
        two.duration_since(one) >= Duration::from_millis(300),
        "两块间隔 {}ms，说明响应被整包缓冲",
        two.duration_since(one).as_millis()
    );
}

/// 原始 TCP 目标：回 101，然后按字节回显。
async fn spawn_upgrade_target() -> SocketAddr {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let mut collected = Vec::new();
                loop {
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    collected.extend_from_slice(&buf[..n]);
                    if collected.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                if stream
                    .write_all(
                        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                    )
                    .await
                    .is_err()
                {
                    return;
                }
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

#[tokio::test]
async fn tunnels_upgrade_requests() {
    let target = spawn_upgrade_target().await;
    let manager = WebProxyManager::new(4);
    let view = manager
        .start(&WebProxySpec {
            target: format!("http://127.0.0.1:{}", target.port()),
            label: None,
        })
        .await
        .unwrap();

    let mut stream = TcpStream::connect(("127.0.0.1", view.port)).await.unwrap();
    stream
        .write_all(
            format!(
                "GET {}/ws HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
                view.path_prefix, view.port
            )
            .as_bytes(),
        )
        .await
        .unwrap();

    let mut buf = [0u8; 2048];
    let mut head = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !head.windows(4).any(|w| w == b"\r\n\r\n") && Instant::now() < deadline {
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
            .await
            .expect("升级响应超时")
            .expect("读取失败");
        if n == 0 {
            break;
        }
        head.extend_from_slice(&buf[..n]);
    }
    let head = String::from_utf8_lossy(&head).to_string();
    assert!(head.starts_with("HTTP/1.1 101"), "必须透传 101: {head}");

    stream.write_all(b"ping-through-proxy").await.unwrap();
    let mut echoed = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !String::from_utf8_lossy(&echoed).contains("ping-through-proxy")
        && Instant::now() < deadline
    {
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
            .await
            .expect("回显超时")
            .expect("读取失败");
        if n == 0 {
            break;
        }
        echoed.extend_from_slice(&buf[..n]);
    }
    assert!(
        String::from_utf8_lossy(&echoed).contains("ping-through-proxy"),
        "升级后字节未双向复制"
    );
}

#[tokio::test]
async fn stop_releases_port_and_discovery_finds_targets() {
    let (target, authority) = spawn_http_target().await;
    let manager = WebProxyManager::new(4);
    let view = manager
        .start(&WebProxySpec {
            target: format!("http://{authority}"),
            label: None,
        })
        .await
        .unwrap();

    let found = WebProxyManager::discover_loopback(&[target.port()], Duration::from_secs(2)).await;
    assert_eq!(found, vec![target.port()]);

    manager.stop(&view.id).await.unwrap();
    assert!(manager.get(&view.id).is_err());
    assert!(manager.list().is_empty());
    // 端口已释放：新连接必须失败（监听任务被取消）。
    let connect = tokio::time::timeout(
        Duration::from_secs(2),
        TcpStream::connect(("127.0.0.1", view.port)),
    )
    .await;
    assert!(
        !matches!(connect, Ok(Ok(_))),
        "停止后端口仍在监听: {:?}",
        view.port
    );
}

/// ISS-P0-05 回归：底座层拒绝非回环 target（SSRF：内网管理面、metadata 地址、
/// 任意 IP 一律启动失败——所有调用方共享该强制，包括插件 Host 桥与 REST）。
#[tokio::test]
async fn start_rejects_non_loopback_targets() {
    let manager = WebProxyManager::new(4);
    for target in [
        "http://192.168.1.10:8080",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5:22",
        "http://8.8.8.8",
    ] {
        let result = manager
            .start(&WebProxySpec {
                target: target.into(),
                label: None,
            })
            .await;
        assert!(result.is_err(), "必须拒绝非回环目标: {target}");
        let msg = result.err().unwrap().to_string();
        assert!(
            msg.contains("回环") || msg.contains("解析"),
            "{target} → {msg}"
        );
    }
    // 全部失败后不应残留任何监听器。
    assert!(manager.list().is_empty());
}

/// ISS-P0-05：`localhost`（解析全为回环）允许启动；HTTP 转发连接钉扎在已校验 IP，
/// Host 头保留原始 authority（虚机 Host 校验不受影响）。
#[tokio::test]
async fn localhost_target_is_allowed_and_pinned() {
    let (addr, _authority) = spawn_http_target().await;
    let manager = WebProxyManager::new(4);
    let view = manager
        .start(&WebProxySpec {
            target: format!("http://localhost:{}", addr.port()),
            label: None,
        })
        .await
        .expect("localhost 应放行");
    let prefix = view.path_prefix.clone();
    let response = raw_request(
        view.port,
        &format!("GET {prefix}/echo HTTP/1.1\r\nHost: x\r\n\r\n"),
        Duration::from_secs(5),
    )
    .await;
    assert!(
        response.contains(&format!("host=localhost:{}", addr.port())),
        "Host 头应保留原 authority: {response}"
    );
}

/// 本机直连与会话网关使用不同的授权；读取入口不会改变其归属。
#[tokio::test]
async fn gateway_requires_the_registered_owner() {
    let (addr, _authority) = spawn_http_target().await;
    let manager = WebProxyManager::new(4);
    let spec = WebProxySpec {
        target: format!("http://{addr}"),
        label: None,
    };
    let view = manager
        .start_with_owner(&spec, Some("sess-a"))
        .await
        .unwrap();
    let err = manager
        .get_for_gateway(&view.id, "sess-b")
        .expect_err("跨会话必须拒绝");
    assert!(
        matches!(err, mobihop_host::HostError::Unauthorized(_)),
        "{err:?}"
    );
    assert_eq!(
        manager.get_for_gateway(&view.id, "sess-a").unwrap().id,
        view.id
    );
    manager.stop(&view.id).await.unwrap();
    let local = manager.start(&spec).await.unwrap();
    assert!(local.owner_session_id.is_none());
    assert!(manager.get_for_gateway(&local.id, "sess-a").is_err());
    manager.stop(&local.id).await.unwrap();
}
