//! M8：本地控制 API 的真实起服验证（真实 axum 服务器 + 真实 HTTP 客户端）。
//!
//! 目的：在**不依赖 TUN / 管理员权限**的前提下，验证 `mhop-rpc` 能真实起服、
//! 真实鉴权、真实返回内嵌前端 —— 这是「无桌面环境的 Linux 服务器能用浏览器
//! 访问控制台」这一交付点的端到端证明。
//!
//! 用法：`cargo run -p mhop-rpc --example serve_check`

use std::sync::Arc;

use mhop_rpc::auth::TokenAuth;
use mhop_rpc::server::{build_router, ApiState};

/// Mock 的节点视图（1 个本机节点）。
struct DemoView {
    node_id: mobihop_proto::NodeId,
    descriptors: Vec<mobihop_routing::descriptor::NodeDescriptor>,
}

#[async_trait::async_trait]
impl mhop_rpc::server::NodeView for DemoView {
    fn node_id(&self) -> mobihop_proto::NodeId {
        self.node_id
    }
    fn network_name(&self) -> String {
        "demo-net".into()
    }
    fn nat_type(&self) -> Option<String> {
        Some("cone".into())
    }
    async fn descriptors(&self) -> Vec<mobihop_routing::descriptor::NodeDescriptor> {
        self.descriptors.clone()
    }
    fn next_hop(&self, target: mobihop_proto::NodeId) -> Option<mobihop_proto::NodeId> {
        (target != self.node_id).then_some(target)
    }
    fn routes(&self) -> Vec<(ipnet::IpNet, mobihop_proto::NodeId)> {
        vec![("10.77.0.1/32".parse().unwrap(), self.node_id)]
    }
    fn traffic(&self) -> (u64, u64) {
        (1024, 2048)
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let identity = mobihop_crypto::identity::IdentityKey::generate();
    let tunnel = mobihop_crypto::identity::TunnelKey::generate();
    let mut desc = mobihop_routing::descriptor::NodeDescriptor::new(&identity, &tunnel);
    desc.virtual_ipv4 = Some("10.77.0.1".parse().unwrap());

    let view = Arc::new(DemoView {
        node_id: identity.node_id(),
        descriptors: vec![desc],
    });
    let token = "demo-token-abc";
    let state = ApiState::new(view, TokenAuth::new(token));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let app = build_router(state);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    println!("控制 API 已起服: http://{addr}");
    println!("Token: {token}");

    // 最小 HTTP 客户端。
    async fn get(addr: std::net::SocketAddr, path: &str, token: Option<&str>) -> (u16, String) {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
        if let Some(t) = token {
            req.push_str(&format!("Authorization: Bearer {t}\r\n"));
        }
        req.push_str("\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf).into_owned();
        let status = text
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let body = text
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_string())
            .unwrap_or_default();
        (status, body)
    }

    // 1) 无 Token → 401
    let (s, _) = get(addr, "/api/v1/peers", None).await;
    println!("无 Token /peers → {s}（期望 401）");
    assert_eq!(s, 401);

    // 2) 正确 Token → 200 + peers
    let (s, body) = get(addr, "/api/v1/peers", Some(token)).await;
    println!("正确 Token /peers → {s}：{}", &body[..body.len().min(160)]);
    assert_eq!(s, 200);
    assert!(body.contains("nodeId"));

    // 3) health → 200（前端后端探测依赖）
    let (s, body) = get(addr, "/api/v1/health", Some(token)).await;
    println!("health → {s}：{body}");
    assert_eq!(s, 200);

    // 4) 根路径 → 内嵌前端 index.html
    let (s, body) = get(addr, "/", None).await;
    println!("根路径 → {s}，长度 {} 字节", body.len());
    assert_eq!(s, 200);
    assert!(
        body.contains("MobiHop") || body.contains("<!doctype html"),
        "根路径应返回内嵌前端"
    );

    // 5) 前端 JS 资源（相对路径 assets/...）应可访问
    let js_name = mhop_rpc::UI_ASSETS
        .iter()
        .map(|(n, _)| *n)
        .find(|n| n.ends_with(".js"))
        .expect("应有内嵌 JS");
    let (s, body) = get(addr, &format!("/{js_name}"), None).await;
    println!("前端 JS /{js_name} → {s}，{} 字节", body.len());
    assert_eq!(s, 200);
    assert!(body.len() > 1000, "JS 响应过短");

    println!();
    println!("全部真实起服验证通过 ✓");
    Ok(())
}
