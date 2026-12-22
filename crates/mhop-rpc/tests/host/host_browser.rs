//! 浏览器原生 Web Session 端点（ADR-0018）：鉴权、归属、拓扑、撤销、反代停止。
//! 真实 axum + 真实反代监听器 + 真实 Session Token；浏览器侧请求用与 `*.localhost` 等价的
//! 原始 TCP（`Host: bg-….localhost:<port>`）。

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
        "browser-test".into()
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

const BEARER: &str = "browser-bearer";

fn temp_dir() -> std::path::PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!(
        "mhop-browser-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

async fn raw(addr: SocketAddr, req: &str) -> String {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.read_to_end(&mut buf),
    )
    .await;
    String::from_utf8_lossy(&buf).into_owned()
}

fn status(resp: &str) -> u16 {
    resp.split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

fn body(resp: &str) -> &str {
    resp.split_once("\r\n\r\n").map(|x| x.1).unwrap_or("")
}

/// 反代丢弃上游 Content-Length 后以 chunked 回传；字节级断言前先解帧。
fn decoded_body(resp: &str) -> String {
    let raw = body(resp);
    let mut out = String::new();
    let mut rest = raw;
    loop {
        let Some((size_line, tail)) = rest.split_once("\r\n") else {
            out.push_str(rest);
            break;
        };
        let Ok(size) = usize::from_str_radix(size_line.trim().split(';').next().unwrap_or("0"), 16)
        else {
            out.push_str(rest);
            break;
        };
        if size == 0 {
            break;
        }
        if tail.len() < size {
            out.push_str(tail);
            break;
        }
        out.push_str(&tail[..size]);
        rest = &tail[size..];
        if let Some(stripped) = rest.strip_prefix("\r\n") {
            rest = stripped;
        }
    }
    out
}

async fn post_grant(addr: SocketAddr, proxy: &str, host: &str, auth: bool, json: &str) -> String {
    let auth = if auth {
        format!("Authorization: Bearer {BEARER}\r\n")
    } else {
        String::new()
    };
    raw(
        addr,
        &format!(
            "POST /api/v1/host/webproxies/{proxy}/browser-sessions HTTP/1.1\r\nHost: {host}\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
            json.len()
        ),
    )
    .await
}

async fn spawn_upstream() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let text = String::from_utf8_lossy(&buf).to_ascii_lowercase();
                // P0-11②：独立来源 bg-*.localhost 的 host-only Cookie 允许透传；
                // 控制面 Bearer/Authorization 仍绝不能泄漏给上游。
                let leaked = text.contains("authorization:") || text.contains("bearer");
                let cookie = text.contains("cookie: x=1");
                let msg = format!("UPSTREAM_OK leaked={leaked} cookie={cookie}");
                let _ = stream
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                            msg.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn browser_session_lifecycle_and_denials() {
    let dir = temp_dir();
    let host = Arc::new(HostRuntime::new(HostConfig::new("default", &dir)).unwrap());
    let state = ApiState::new(Arc::new(MockView), TokenAuth::new(BEARER));
    state.attach_host_runtime(host.clone());
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let loopback = format!("127.0.0.1:{}", addr.port());

    let upstream = spawn_upstream().await;
    let spec = |t: SocketAddr| mobihop_host::WebProxySpec {
        target: format!("http://{t}"),
        label: None,
    };
    let proxy = host
        .webproxies()
        .start_with_owner(&spec(upstream), Some("bs-session"))
        .await
        .unwrap();
    let other_proxy = host
        .webproxies()
        .start_with_owner(&spec(upstream), Some("bs-other"))
        .await
        .unwrap();
    let token = |session: &str, perms: Vec<HostPermission>| {
        host.issue_token(&SessionScope {
            session_id: session.into(),
            device_id: Some("web-console".into()),
            permissions: perms,
        })
        .unwrap()
    };
    let web = token("bs-session", vec![HostPermission::WebProxy]);
    let no_perm = token("bs-session", vec![HostPermission::TerminalRead]);
    let body_of = |t: &str| format!(r#"{{"sessionToken":"{t}"}}"#);

    // 无 Bearer → 401；Bearer 缺失字段 → 4xx；缺权限 → 401；伪造 → 401。
    assert_eq!(
        status(&post_grant(addr, &proxy.id, &loopback, false, &body_of(&web)).await),
        401
    );
    let missing = post_grant(addr, &proxy.id, &loopback, true, "{}").await;
    assert!((400..500).contains(&status(&missing)), "{missing}");
    assert_eq!(
        status(&post_grant(addr, &proxy.id, &loopback, true, &body_of(&no_perm)).await),
        401
    );
    assert_eq!(
        status(&post_grant(addr, &proxy.id, &loopback, true, &body_of("forged.token")).await),
        401
    );

    // 令牌所属会话与反代归属不一致 → 403；未知反代 → 404。
    assert_eq!(
        status(&post_grant(addr, &other_proxy.id, &loopback, true, &body_of(&web)).await),
        403
    );
    assert_eq!(
        status(&post_grant(addr, "wp-nope", &loopback, true, &body_of(&web)).await),
        404
    );

    // 非回环访问控制台 → 409 unsupported_topology（拓扑禁用，不退化成放开端口）。
    let remote = post_grant(addr, &proxy.id, "node.example:19900", true, &body_of(&web)).await;
    assert_eq!(status(&remote), 409, "{remote}");
    assert!(remote.contains("unsupported_topology"), "{remote}");

    // 合法创建：URL 不含任何凭据。
    let ok = post_grant(addr, &proxy.id, &loopback, true, &body_of(&web)).await;
    assert_eq!(status(&ok), 200, "{ok}");
    let json: serde_json::Value = serde_json::from_str(body(&ok)).unwrap();
    let url = json["url"].as_str().unwrap().to_string();
    let grant_id = json["grantId"].as_str().unwrap().to_string();
    assert!(
        url.starts_with("http://bg-") && url.contains(".localhost:"),
        "{url}"
    );
    assert!(!url.contains(&web) && !url.contains(BEARER) && !url.contains("token"));
    assert!(!ok.contains(BEARER));
    let browser_host = json["origin"]
        .as_str()
        .unwrap()
        .trim_start_matches("http://")
        .to_string();
    let proxy_addr: SocketAddr = format!("127.0.0.1:{}", proxy.port).parse().unwrap();

    // 浏览器侧：无需任何 Authorization 即可加载；上游收到的是隔离来源自己的 Cookie，
    // 但绝不能收到控制凭据。
    let page = raw(
        proxy_addr,
        &format!("GET /index.html HTTP/1.1\r\nHost: {browser_host}\r\nCookie: x=1\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(status(&page), 200, "{page}");
    assert!(
        page.contains("UPSTREAM_OK leaked=false cookie=true"),
        "{page}"
    );

    // 错误反代 / 错误授权撤销 → 404；正确撤销后立刻 410。
    let del = |p: &str, g: &str| {
        format!("DELETE /api/v1/host/webproxies/{p}/browser-sessions/{g} HTTP/1.1\r\nHost: {loopback}\r\nAuthorization: Bearer {BEARER}\r\nConnection: close\r\n\r\n")
    };
    assert_eq!(
        status(&raw(addr, &del(&other_proxy.id, &grant_id)).await),
        404
    );
    assert_eq!(status(&raw(addr, &format!("DELETE /api/v1/host/webproxies/{}/browser-sessions/{grant_id} HTTP/1.1\r\nHost: {loopback}\r\nConnection: close\r\n\r\n", proxy.id)).await), 401);
    assert_eq!(status(&raw(addr, &del(&proxy.id, &grant_id)).await), 200);
    let gone = raw(
        proxy_addr,
        &format!("GET /index.html HTTP/1.1\r\nHost: {browser_host}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(status(&gone), 410, "{gone}");
    assert_eq!(status(&raw(addr, &del(&proxy.id, &grant_id)).await), 404);

    // 反代停止后授权同时失效，且无法再为其创建授权。
    let ok = post_grant(addr, &proxy.id, &loopback, true, &body_of(&web)).await;
    assert_eq!(status(&ok), 200);
    host.webproxies().stop(&proxy.id).await.unwrap();
    assert_eq!(host.webproxies().browser_grant_count(&proxy.id), 0);
    assert_eq!(
        status(&post_grant(addr, &proxy.id, &loopback, true, &body_of(&web)).await),
        404
    );
}

/// 真实已鉴权消费链路（WebWindow 生命周期）：控制 API 所有者签发 → 实际打开
/// （页面与数据资源**字节级消费**，不以 load 事件 / iframe onLoad 为到达证明）→
/// 关闭窗口（与 WebWindow pagehide 清理相同的 DELETE 撤销）→ 授权回收
/// （410 / 计数归零 / 旧来源永久失效）→ 重开窗口拿到全新来源并可再次真实消费。
/// 上游侧同时验证：收不到控制 Bearer / 授权主机名（自身 host-only Cookie 允许透传，泄漏会被上游响应标记）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn webwindow_open_close_recycle() {
    const PAGE_BODY: &str = "<!doctype html><title>fixture</title>WEBWINDOW_PAGE_v1";
    const DATA_BODY: &str = r#"{"kind":"fixture","v":1}"#;
    const LEAKED_BODY: &str = "UPSTREAM_LEAKED!!";
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = upstream.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let text = String::from_utf8_lossy(&buf[..n]).to_string();
                let lc = text.to_ascii_lowercase();
                let leaked = lc.contains("authorization:")
                    || lc.contains("bearer")
                    || lc.contains(".localhost");
                let (status_line, resp_body);
                if leaked {
                    // 上游收到任何控制凭据 / 授权主机名都在响应里显式标记。
                    (status_line, resp_body) = ("HTTP/1.1 200 OK", LEAKED_BODY.to_string());
                } else {
                    let path = text.split_whitespace().nth(1).unwrap_or("/");
                    let path = path.split('?').next().unwrap_or("/");
                    let body = match path {
                        "/" | "/index.html" => PAGE_BODY.to_string(),
                        "/data.json" => DATA_BODY.to_string(),
                        _ => String::new(),
                    };
                    if body.is_empty() {
                        (status_line, resp_body) = ("HTTP/1.1 404 Not Found", body);
                    } else {
                        (status_line, resp_body) = ("HTTP/1.1 200 OK", body);
                    }
                }
                let resp = format!(
                    "{status_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    let dir = temp_dir();
    let host = Arc::new(HostRuntime::new(HostConfig::new("default", &dir)).unwrap());
    let state = ApiState::new(Arc::new(MockView), TokenAuth::new(BEARER));
    state.attach_host_runtime(host.clone());
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let loopback = format!("127.0.0.1:{}", addr.port());

    let proxy = host
        .webproxies()
        .start_with_owner(
            &mobihop_host::WebProxySpec {
                target: format!("http://{upstream_addr}"),
                label: None,
            },
            Some("ww-session"),
        )
        .await
        .unwrap();
    let proxy_addr: SocketAddr = format!("127.0.0.1:{}", proxy.port).parse().unwrap();
    let token = host
        .issue_token(&SessionScope {
            session_id: "ww-session".into(),
            device_id: Some("web-console".into()),
            permissions: vec![HostPermission::WebProxy],
        })
        .unwrap();

    // WebWindow 打开 = issueSessionToken + createBrowserSession 两步（RemoteAgentView 同款）。
    let open = |token: String| {
        let loopback = loopback.clone();
        let proxy_id = proxy.id.clone();
        async move {
            let resp = post_grant(
                addr,
                &proxy_id,
                &loopback,
                true,
                &format!(r#"{{"sessionToken":"{token}"}}"#),
            )
            .await;
            (status(&resp), body(&resp).to_string())
        }
    };
    // 浏览器侧消费：无任何 Authorization，只有授权来源的 Host 头（与真实 WebWindow 同源请求）。
    let browser_fetch = |browser_host: String, path: String| async move {
        raw(
            proxy_addr,
            &format!("GET {path} HTTP/1.1\r\nHost: {browser_host}\r\nConnection: close\r\n\r\n"),
        )
        .await
    };

    let (code, body_text) = open(token.clone()).await;
    assert_eq!(code, 200, "{body_text}");
    let grant: serde_json::Value = serde_json::from_str(&body_text).unwrap();
    let url1 = grant["url"].as_str().unwrap().to_string();
    let grant_id1 = grant["grantId"].as_str().unwrap().to_string();
    assert!(
        !url1.contains(&token) && !url1.contains(BEARER),
        "URL 不含凭据"
    );
    let browser_host1 = grant["origin"].as_str().unwrap()["http://".len()..].to_string();

    // 实际消费：页面内容字节级匹配 + 数据资源真实拉取（到达 = 内容，不是事件）。
    let page = browser_fetch(browser_host1.clone(), "/index.html".into()).await;
    assert_eq!(status(&page), 200, "{page}");
    assert_eq!(decoded_body(&page), PAGE_BODY, "页面内容必须字节级匹配");
    let data = browser_fetch(browser_host1.clone(), "/data.json".into()).await;
    assert_eq!(status(&data), 200, "{data}");
    assert_eq!(decoded_body(&data), DATA_BODY, "数据资源必须真实到达");
    assert_eq!(host.webproxies().browser_grant_count(&proxy.id), 1);

    // 关闭窗口：与 WebWindow pagehide 清理相同的 DELETE 撤销。
    let del1 = format!(
        "DELETE /api/v1/host/webproxies/{}/browser-sessions/{grant_id1} HTTP/1.1\r\nHost: {loopback}\r\nAuthorization: Bearer {BEARER}\r\nConnection: close\r\n\r\n",
        proxy.id
    );
    assert_eq!(status(&raw(addr, &del1).await), 200);
    // 回收：计数归零、旧来源立刻 410 且不再触达上游。
    assert_eq!(host.webproxies().browser_grant_count(&proxy.id), 0);
    let gone1 = browser_fetch(browser_host1.clone(), "/index.html".into()).await;
    assert_eq!(status(&gone1), 410, "{gone1}");
    assert!(!gone1.contains(LEAKED_BODY), "撤销后不得再触达上游");

    // 重开窗口：全新来源 + 再次真实消费；旧来源仍然失效。
    let (code, body_text) = open(token.clone()).await;
    assert_eq!(code, 200, "{body_text}");
    let grant2: serde_json::Value = serde_json::from_str(&body_text).unwrap();
    let browser_host2 = grant2["origin"].as_str().unwrap()["http://".len()..].to_string();
    assert_ne!(browser_host1, browser_host2, "重开后必须是全新来源");
    let page2 = browser_fetch(browser_host2.clone(), "/index.html".into()).await;
    assert_eq!(status(&page2), 200, "{page2}");
    assert_eq!(
        decoded_body(&page2),
        PAGE_BODY,
        "重开后的窗口必须能真实消费页面"
    );
    assert_eq!(host.webproxies().browser_grant_count(&proxy.id), 1);
    let final_check = browser_fetch(browser_host2.clone(), "/data.json".into()).await;
    assert_eq!(status(&final_check), 200, "{final_check}");
    assert_eq!(
        decoded_body(&final_check),
        DATA_BODY,
        "上游无凭据泄漏时的正常响应"
    );
    assert!(
        !final_check.contains(LEAKED_BODY),
        "上游不得收到控制凭据 / 授权主机名"
    );
}
