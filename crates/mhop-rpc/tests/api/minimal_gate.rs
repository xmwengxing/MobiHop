//! 最小构建（`--no-default-features`，关闭 `agent` feature）的端点门控契约。
//!
//! 运行方式：`cargo test -p mhop-rpc --no-default-features --test api minimal_gate`
//!
//! 钉住三件事：
//! 1. `/api/v1/agent/*` 与本地 `/api/v1/host/*` 在最小构建里**不注册**，鉴权通过后统一
//!    返回 503 `unavailable` + 「本次构建未编入智能体工具执行器」，而不是 404 或空壳 200；
//! 2. 未带 Token 时仍然先 401（不向未认证请求暴露构建差异）；
//! 3. `/api/v1/host/remote/*`（`remote-client` 的远端会话控制端）与通用端点保持注册，
//!    不会被兜底路由吞掉。

#![cfg(not(feature = "agent"))]

use std::net::SocketAddr;
use std::sync::Arc;

use mhop_rpc::auth::TokenAuth;
use mhop_rpc::server::{build_router, ApiState, NodeView};
use mobihop_proto::NodeId;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct MinimalView {
    id: NodeId,
}

#[async_trait::async_trait]
impl NodeView for MinimalView {
    fn node_id(&self) -> NodeId {
        self.id
    }

    fn network_name(&self) -> String {
        "minimal-build-test".into()
    }

    fn nat_type(&self) -> Option<String> {
        None
    }

    async fn descriptors(&self) -> Vec<mobihop_routing::descriptor::NodeDescriptor> {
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

async fn spawn_server() -> SocketAddr {
    let view = Arc::new(MinimalView {
        id: NodeId([7u8; 8]),
    });
    let state = ApiState::new(view, TokenAuth::new("test-token"));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

async fn http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{b}",
            b.len()
        ));
    } else {
        req.push_str("\r\n");
    }
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

#[tokio::test]
async fn minimal_build_agent_and_local_host_routes_are_gated() {
    let addr = spawn_server().await;

    // 通用端点正常（证明服务与路由整体可用）。
    let (status, _) = http(addr, "GET", "/api/v1/health", Some("test-token"), None).await;
    assert_eq!(status, 200, "通用端点应保持 200");

    // 未认证 → 仍先 401，而不是直接 503（不暴露构建差异）。
    let (status, _) = http(addr, "GET", "/api/v1/agent/sandbox", None, None).await;
    assert_eq!(status, 401, "未带 Token 必须 401");

    // 鉴权通过 → 503 + 明确的「未编入」文案（GET 与写方法同一兜底）。
    for (method, path, body) in [
        ("GET", "/api/v1/agent/sandbox", None),
        ("PUT", "/api/v1/agent/sandbox", Some("{}")),
        ("GET", "/api/v1/agent/tools", None),
        ("POST", "/api/v1/agent/tasks", Some("{}")),
        ("GET", "/api/v1/agent/tasks", None),
        ("GET", "/api/v1/agent/policies", None),
        ("GET", "/api/v1/agent/approvals", None),
        ("GET", "/api/v1/agent/authorization-policy", None),
        ("GET", "/api/v1/agent/remote-token", None),
        ("POST", "/api/v1/agent/remote-token", None),
        ("GET", "/api/v1/host/sessions", None),
        ("POST", "/api/v1/host/sessions", Some("{}")),
        ("GET", "/api/v1/host/providers", None),
        ("POST", "/api/v1/host/tokens", None),
    ] {
        let (status, resp) = http(addr, method, path, Some("test-token"), body).await;
        assert_eq!(
            status, 503,
            "{method} {path} 在最小构建里应返回 503（实际 {status}: {resp}）"
        );
        assert!(
            resp.contains("未编入智能体工具执行器"),
            "{method} {path} 的 503 必须带明确「未编入」文案，实际: {resp}"
        );
    }
}

#[tokio::test]
async fn minimal_build_keeps_remote_host_routes_registered() {
    let addr = spawn_server().await;

    // 远端会话控制端（remote-client）不依赖 `agent`：必须命中真正的处理器（当前状态槽未注入
    // → 503「服务不可用」，但**不是** agent 门控的「未编入」文案），证明兜底路由没有吞掉它。
    let (status, body) = http(
        addr,
        "GET",
        "/api/v1/host/remote/peers",
        Some("test-token"),
        None,
    )
    .await;
    assert_eq!(
        status, 503,
        "远端对端列表在未注入后端时应为 503，实际 {status}: {body}"
    );
    assert!(
        !body.contains("未编入智能体工具执行器"),
        "/api/v1/host/remote/* 不应落到 agent 门控兜底: {body}"
    );

    // 未知的 /api/v1/host 子路径仍走兜底（不被 SPA fallback 吃掉）。
    let (status, body) = http(
        addr,
        "GET",
        "/api/v1/host/definitely-not-a-route",
        Some("test-token"),
        None,
    )
    .await;
    assert_eq!(status, 503, "未知 host 子路径应走门控兜底: {body}");
    assert!(body.contains("未编入智能体工具执行器"));
}
