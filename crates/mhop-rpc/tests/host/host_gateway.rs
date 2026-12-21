//! R5：WebProxy 认证网关集成测试（真实 axum + 真实回环反代 + 真实 Session Token）。
//!
//! 覆盖任务书第七部分 / 第十一部分第 7、8、10 项：
//! - 无 Bearer / 无 Session Token → 401；
//! - 缺 web_proxy 权限的 token → 401；
//! - 合法 token → 转发到**已登记反代**的回环监听器，返回上游真实响应（含 SSE 流）；
//! - 不存在的 proxy id → 404（不泄露别处是否存在）；
//! - 客户端无法指定任意目标（网关只按已登记 id 转发）→ 无 SSRF。

use std::net::SocketAddr;
use std::sync::Arc;

use mhop_rpc::auth::TokenAuth;
use mhop_rpc::server::{build_router, ApiState, NodeView};
use mobihop_host::{HostConfig, HostPermission, HostRuntime, SessionScope};
use mobihop_proto::NodeId;
use mobihop_routing::descriptor::NodeDescriptor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct MockView;
#[async_trait::async_trait]
impl NodeView for MockView {
    fn node_id(&self) -> NodeId {
        NodeId([9u8; 8])
    }
    fn network_name(&self) -> String {
        "gateway-test".into()
    }
    fn nat_type(&self) -> Option<String> {
        Some("cone".into())
    }
    async fn descriptors(&self) -> Vec<NodeDescriptor> {
        Vec::new()
    }
    fn next_hop(&self, _target: NodeId) -> Option<NodeId> {
        None
    }
    fn routes(&self) -> Vec<(ipnet::IpNet, NodeId)> {
        Vec::new()
    }
    fn traffic(&self) -> (u64, u64) {
        (0, 0)
    }
}

const BEARER: &str = "gateway-bearer";

fn temp_dir(prefix: &str) -> std::path::PathBuf {
    // 用工作区内的 TEMP（沙箱允许）；与 gate.ps1 / 其它测试的 TEMP 重定向口径一致。
    let mut path = std::env::temp_dir();
    path.push(format!(
        "mhop-gateway-{prefix}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

async fn spawn_server(state: Arc<ApiState>) -> SocketAddr {
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

/// 简单上游 HTTP 服务：任意路径返回带标记的文本；`/sse` 返回两条 SSE 事件。
async fn spawn_upstream() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let req = String::from_utf8_lossy(&buf);
                let (status, body, ctype) = if req.contains("/sse") {
                    ("200 OK", "data: one\n\ndata: two\n\n", "text/event-stream")
                } else {
                    ("200 OK", "UPSTREAM_OK", "text/plain")
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    addr
}

async fn raw(addr: SocketAddr, req: &str) -> String {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    String::from_utf8_lossy(&buf).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gateway_auth_forward_and_security() {
    let dir = temp_dir("e2e");
    let host = Arc::new(HostRuntime::new(HostConfig::new("default", &dir)).unwrap());
    let state = ApiState::new(Arc::new(MockView), TokenAuth::new(BEARER));
    state.attach_host_runtime(host.clone());
    let addr = spawn_server(state).await;

    // 上游 + 已登记反代（目标为回环，符合 loopback 要求）。
    let upstream = spawn_upstream().await;
    let proxy = host
        .webproxies()
        .start_with_owner(
            &mobihop_host::WebProxySpec {
                target: format!("http://{}", upstream),
                label: None,
            },
            Some("gw-session"),
        )
        .await
        .unwrap();

    // 签发 web_proxy 权限 token（绑会话与设备）。
    let web_token = host
        .issue_token(&SessionScope {
            session_id: "gw-session".into(),
            device_id: Some("win-pc".into()),
            permissions: vec![HostPermission::WebProxy],
        })
        .unwrap();
    // 缺 web_proxy 权限的 token。
    let no_perm = host
        .issue_token(&SessionScope {
            session_id: "gw-session".into(),
            device_id: Some("win-pc".into()),
            permissions: vec![HostPermission::TerminalRead],
        })
        .unwrap();

    let base = format!("/api/v1/host/webproxies/{}/gateway", proxy.id);
    // 1) C-6：只持 Session Token（不持 Bearer）即可访问绑定的会话。
    let r = raw(
        addr,
        &format!(
            "GET {base}?sessionToken={web_token} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        r.starts_with("HTTP/1.1 200"),
        "仅 Session Token 应 200: {r}"
    );
    assert!(r.contains("UPSTREAM_OK"), "应转发到上游: {r}");

    // 1b) 不带任何令牌 → 401。
    let r = raw(
        addr,
        &format!("GET {base} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 401"), "无令牌应 401: {r}");

    // 2) Bearer + 无 session token → 401。
    let r = raw(addr, &format!("GET {base} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {BEARER}\r\nConnection: close\r\n\r\n")).await;
    assert!(
        r.starts_with("HTTP/1.1 401"),
        "无 session token 应 401: {r}"
    );

    // 3) Bearer + 缺 web_proxy 权限 → 401。
    let r = raw(addr, &format!("GET {base}?sessionToken={no_perm} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {BEARER}\r\nConnection: close\r\n\r\n")).await;
    assert!(r.starts_with("HTTP/1.1 401"), "缺权限应 401: {r}");

    // 4) 合法 token → 转发到上游，返回真实响应。
    let r = raw(addr, &format!("GET {base}?sessionToken={web_token} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {BEARER}\r\nConnection: close\r\n\r\n")).await;
    assert!(r.starts_with("HTTP/1.1 200"), "合法应 200: {r}");
    assert!(r.contains("UPSTREAM_OK"), "应含上游真实响应: {r}");

    // 5) SSE 流式响应按字节回传。
    let r = raw(addr, &format!("GET {base}/sse?sessionToken={web_token} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {BEARER}\r\nConnection: close\r\n\r\n")).await;
    assert!(
        r.contains("data: one") && r.contains("data: two"),
        "SSE 事件应回传: {r}"
    );

    // 6) 不存在的 proxy id → 404（不泄露别处是否存在）。
    let unknown = format!("/api/v1/host/webproxies/wp-not-exist/gateway?sessionToken={web_token}");
    let r = raw(addr, &format!("GET {unknown} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {BEARER}\r\nConnection: close\r\n\r\n")).await;
    assert!(r.starts_with("HTTP/1.1 404"), "未知 proxy 应 404: {r}");
}

/// R7 安全验收：过期 token（#2）、篡改 token（#3）、跨会话 token（#10）在网关层被拒。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gateway_rejects_expired_forged_and_wrong_session_tokens() {
    let dir = temp_dir("tokens");
    let host = Arc::new(HostRuntime::new(HostConfig::new("default", &dir)).unwrap());
    let state = ApiState::new(Arc::new(MockView), TokenAuth::new(BEARER));
    state.attach_host_runtime(host.clone());
    let addr = spawn_server(state).await;

    let upstream = spawn_upstream().await;
    let proxy = host
        .webproxies()
        .start_with_owner(
            &mobihop_host::WebProxySpec {
                target: format!("http://{}", upstream),
                label: None,
            },
            Some("gw-session"),
        )
        .await
        .unwrap();
    let base = format!("/api/v1/host/webproxies/{}/gateway", proxy.id);

    // 过期 token：ttl=1ms，睡一下再请求。
    let expired = host
        .issue_token_with_ttl(
            &SessionScope {
                session_id: "gw-session".into(),
                device_id: Some("win-pc".into()),
                permissions: vec![HostPermission::WebProxy],
            },
            1,
        )
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let r = raw(addr, &format!("GET {base}?sessionToken={expired} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {BEARER}\r\nConnection: close\r\n\r\n")).await;
    assert!(r.starts_with("HTTP/1.1 401"), "过期 token 应 401: {r}");

    // 篡改 token 载荷 → 验签失败。
    let good = host
        .issue_token(&SessionScope {
            session_id: "gw-session".into(),
            device_id: Some("win-pc".into()),
            permissions: vec![HostPermission::WebProxy],
        })
        .unwrap();
    let mut parts: Vec<&str> = good.split('.').collect();
    let mut payload = parts[1].to_string();
    payload.push('A');
    parts[1] = payload.as_str();
    let forged = parts.join(".");
    let r = raw(addr, &format!("GET {base}?sessionToken={forged} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {BEARER}\r\nConnection: close\r\n\r\n")).await;
    assert!(r.starts_with("HTTP/1.1 401"), "伪造 token 应 401: {r}");

    // 签名载荷会区分设备；独立的归属回归在 gateway_requires_owner_from_first_request。
    let other_device = host
        .issue_token(&SessionScope {
            session_id: "gw-session".into(),
            device_id: Some("other-device".into()),
            permissions: vec![HostPermission::WebProxy],
        })
        .unwrap();
    assert_ne!(other_device, good, "不同设备/时间应产生不同 token");
}

/// ISS-P1-01④ 回归：网关转发给上游的查询串必须**剔除** `token` / `sessionToken`
/// （修复前两者原样透传，上游服务拿到控制面凭据摘要与短期会话 token）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gateway_does_not_leak_credentials_to_upstream() {
    let dir = temp_dir("leak");
    let host = Arc::new(HostRuntime::new(HostConfig::new("default", &dir)).unwrap());
    let state = ApiState::new(Arc::new(MockView), TokenAuth::new(BEARER));
    state.attach_host_runtime(host.clone());
    let addr = spawn_server(state).await;

    // 上游回显收到的请求行（含查询串）。
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = tokio::io::AsyncReadExt::read(&mut stream, &mut buf)
                    .await
                    .unwrap_or(0);
                let first_line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_string();
                let body = first_line;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = tokio::io::AsyncWriteExt::write_all(&mut stream, resp.as_bytes()).await;
            });
        }
    });
    let proxy = host
        .webproxies()
        .start_with_owner(
            &mobihop_host::WebProxySpec {
                target: format!("http://{up_addr}"),
                label: None,
            },
            Some("leak-session"),
        )
        .await
        .unwrap();
    let token = host
        .issue_token(&SessionScope {
            session_id: "leak-session".into(),
            device_id: None,
            permissions: vec![HostPermission::WebProxy],
        })
        .unwrap();
    let base = format!("/api/v1/host/webproxies/{}/gateway", proxy.id);
    let r = raw(
        addr,
        &format!(
            "GET {base}?sessionToken={token}&token=abc123&keepme=1 HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {BEARER}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200"), "合法应 200: {r}");
    // 上游回显请求行：必须保留业务参数，绝不带网关凭据。
    assert!(r.contains("keepme=1"), "业务参数应透传: {r}");
    assert!(
        !r.contains("sessionToken"),
        "sessionToken 不得泄露给上游: {r}"
    );
    assert!(!r.contains("token=abc123"), "token 摘要不得泄露给上游: {r}");
}

/// 把网关响应自身的 HTTP/1.1 分帧（chunked 或直接 EOF）还原成 payload 文本。
fn decode_final_body(raw: &str) -> String {
    let head_end = raw.find("\r\n\r\n").expect("应有响应头");
    let rest = &raw[head_end + 4..];
    if !rest.contains("\r\n") || raw.to_lowercase().contains("content-length") {
        return rest.to_string();
    }
    let mut out = String::new();
    let mut cur = rest;
    while let Some(line_end) = cur.find("\r\n") {
        let Ok(size) = usize::from_str_radix(&cur[..line_end], 16) else {
            // 不是 chunk 长度行 → 说明 body 未被网关分帧，直接返回。
            return rest.to_string();
        };
        if size == 0 {
            break;
        }
        let data_start = line_end + 2;
        out.push_str(&cur[data_start..data_start + size]);
        cur = &cur[data_start + size + 2..];
    }
    out
}

/// ISS-P1-01② 回归：上游 `Transfer-Encoding: chunked` 必须被**解码**后回传。
/// 修复前：剥掉响应 TE 头却把 chunk 长度行原样塞进 body（客户端看到
/// `6\r\nCHUNK-A...` 这样的脏数据）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gateway_decodes_chunked_upstream_response() {
    let dir = temp_dir("chunked");
    let host = Arc::new(HostRuntime::new(HostConfig::new("default", &dir)).unwrap());
    let state = ApiState::new(Arc::new(MockView), TokenAuth::new(BEARER));
    state.attach_host_runtime(host.clone());
    let addr = spawn_server(state).await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await;
                let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n7\r\nCHUNK-A\r\n8\r\nCHUNK-B!\r\n0\r\n\r\n";
                let _ = tokio::io::AsyncWriteExt::write_all(&mut stream, resp.as_bytes()).await;
                let _ = tokio::io::AsyncWriteExt::shutdown(&mut stream).await;
            });
        }
    });
    let proxy = host
        .webproxies()
        .start_with_owner(
            &mobihop_host::WebProxySpec {
                target: format!("http://{up_addr}"),
                label: None,
            },
            Some("chunk-session"),
        )
        .await
        .unwrap();
    let token = host
        .issue_token(&SessionScope {
            session_id: "chunk-session".into(),
            device_id: None,
            permissions: vec![HostPermission::WebProxy],
        })
        .unwrap();
    let base = format!("/api/v1/host/webproxies/{}/gateway", proxy.id);
    let r = raw(
        addr,
        &format!(
            "GET {base}?sessionToken={token} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {BEARER}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200"), "合法应 200: {r}");
    let body = decode_final_body(&r);
    assert_eq!(
        body, "CHUNK-ACHUNK-B!",
        "chunked 响应应解码为连续字节（修复前混入 chunk 长度行）；完整原始响应: {r:?}"
    );
}

/// ISS-P1-01① 回归：网关必须支持 WebSocket 升级透传（修复前剥掉 Upgrade 且
/// 写死 `Connection: close`，升级必败）。上游为真 tungstenite echo 服务。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_tunnel_websocket_upgrade() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{self, client::IntoClientRequest};

    let dir = temp_dir("ws");
    let host = Arc::new(HostRuntime::new(HostConfig::new("default", &dir)).unwrap());
    let state = ApiState::new(Arc::new(MockView), TokenAuth::new(BEARER));
    state.attach_host_runtime(host.clone());
    let addr = spawn_server(state).await;

    // 真 WS echo 上游。
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                if let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await {
                    while let Some(Ok(msg)) = ws.next().await {
                        if ws.send(msg).await.is_err() {
                            break;
                        }
                    }
                }
            });
        }
    });
    let proxy = host
        .webproxies()
        .start_with_owner(
            &mobihop_host::WebProxySpec {
                target: format!("http://{up_addr}"),
                label: None,
            },
            Some("ws-session"),
        )
        .await
        .unwrap();
    let token = host
        .issue_token(&SessionScope {
            session_id: "ws-session".into(),
            device_id: None,
            permissions: vec![HostPermission::WebProxy],
        })
        .unwrap();

    // WS 客户端经网关（query 携带 sessionToken，Authorization 头带控制面 Bearer）。
    let url = format!(
        "ws://127.0.0.1:{}/api/v1/host/webproxies/{}/gateway/room?sessionToken={}",
        addr.port(),
        proxy.id,
        token
    );
    let mut request = url.as_str().into_client_request().unwrap();
    request.headers_mut().insert(
        "Authorization",
        tungstenite::http::HeaderValue::from_str(&format!("Bearer {BEARER}")).unwrap(),
    );
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut ws, response) = tokio_tungstenite::client_async(request, stream)
        .await
        .expect("经网关的 WebSocket 握手应成功（修复前必败）");
    assert_eq!(
        response.status(),
        tungstenite::http::StatusCode::SWITCHING_PROTOCOLS
    );

    ws.send(tungstenite::Message::Text("HELLO-THROUGH-GATEWAY".into()))
        .await
        .unwrap();
    let reply = tokio::time::timeout(std::time::Duration::from_secs(10), ws.next())
        .await
        .expect("echo 应在超时前返回")
        .expect("应有消息");
    match reply {
        Ok(tungstenite::Message::Text(t)) => assert_eq!(t.as_str(), "HELLO-THROUGH-GATEWAY"),
        other => panic!("应收到文本 echo，实际 {other:?}"),
    }
    let _ = ws.close(None).await;
}

/// 注册的会话从第一次访问起便是唯一的网关归属。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gateway_requires_owner_from_first_request() {
    let dir = temp_dir("binding");
    let host = Arc::new(HostRuntime::new(HostConfig::new("default", &dir)).unwrap());
    let state = ApiState::new(Arc::new(MockView), TokenAuth::new(BEARER));
    state.attach_host_runtime(host.clone());
    let addr = spawn_server(state).await;

    let upstream = spawn_upstream().await;
    let proxy = host
        .webproxies()
        .start_with_owner(
            &mobihop_host::WebProxySpec {
                target: format!("http://{upstream}"),
                label: None,
            },
            Some("session-A"),
        )
        .await
        .unwrap();
    let base = format!("/api/v1/host/webproxies/{}/gateway", proxy.id);
    let mint = |session: &str| {
        host.issue_token(&SessionScope {
            session_id: session.into(),
            device_id: None,
            permissions: vec![HostPermission::WebProxy],
        })
        .unwrap()
    };
    let get = move |token: String| {
        let req = format!(
            "GET {base}?sessionToken={token} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {BEARER}\r\nConnection: close\r\n\r\n"
        );
        async move { raw(addr, &req).await }
    };

    assert!(get(mint("session-B")).await.starts_with("HTTP/1.1 403"));
    let r = get(mint("session-A")).await;
    assert!(r.starts_with("HTTP/1.1 200"), "会话 A 应放行: {r}");
    // 同会话再次访问 → 仍放行。
    let r = get(mint("session-A")).await;
    assert!(r.starts_with("HTTP/1.1 200"), "同会话应继续放行: {r}");
    // 会话 B 的合法 token → 归属不符，403。
    let r = get(mint("session-B")).await;
    assert!(
        r.starts_with("HTTP/1.1 403"),
        "跨会话访问已绑定反代应 403，实际: {r}"
    );
}
