//! P0-6：出口授权写端点的控制 API 契约。
//!
//! 覆盖此前只有实现、没有端到端回归的三条路径：
//! - `POST /api/v1/tunnel/exit/grants`（发放 / 覆盖 / 非法输入）
//! - `DELETE /api/v1/tunnel/exit/grants/{node}`（撤销 / 404）
//! - `GET /api/v1/tunnel/status`（授权列表与写入口一致）
//!
//! 全部走本地 mock axum 服务器（`build_router` + `TokenAuth`），不依赖真实网络与守护进程。

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use mhop_rpc::auth::TokenAuth;
use mhop_rpc::server::{build_router, ApiState, NodeView};
use mhop_rpc::tunnel::{
    ExitGrantRequest, ExitGrantView, ExitStatusView, TunnelBackend, TunnelStatusView,
};
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::NodeId;
use mobihop_routing::descriptor::NodeDescriptor;

const TOKEN: &str = "p0-6-tunnel-exit-token";

/// 记录写操作的后端：状态可观察，且能模拟「本机未启用出口能力」。
struct DemoTunnel {
    exit_node: Mutex<Option<String>>,
    grants: Mutex<Vec<ExitGrantView>>,
    serving: bool,
    capability: String,
}

impl DemoTunnel {
    fn new(serving: bool) -> Self {
        Self {
            exit_node: Mutex::new(None),
            grants: Mutex::new(Vec::new()),
            serving,
            capability: if serving {
                "direct".into()
            } else {
                "off".into()
            },
        }
    }
}

impl TunnelBackend for DemoTunnel {
    fn status(&self) -> TunnelStatusView {
        let grants = self.grants.lock().unwrap().clone();
        TunnelStatusView {
            unified: true,
            instance_id: "default".into(),
            mesh_cidrs: vec!["10.127.0.0/16".into()],
            bypass_cidrs: Vec::new(),
            local_cidrs: Vec::new(),
            proxy_cidrs: Vec::new(),
            authorized_subnets: Vec::new(),
            exit_node: self.exit_node.lock().unwrap().clone(),
            dns_egress: "local".into(),
            mtu: 1384,
            mss: 1344,
            classes: BTreeMap::new(),
            drops: BTreeMap::new(),
            exit: self.serving.then(|| ExitStatusView {
                instance_id: "default".into(),
                capability: self.capability.clone(),
                fail_mode: "closed".into(),
                proxy_endpoint: None,
                proxy_healthy: false,
                grants,
                allowed_packets: 0,
                denied_packets: 0,
                bytes_served: 0,
            }),
            proxy_bridge: None,
        }
    }

    fn authorize_exit(&self, request: ExitGrantRequest) -> Result<ExitGrantView, String> {
        if !self.serving {
            return Err("本节点未启用出口能力（exit_capability = off）".into());
        }
        let node = request.node.trim().to_ascii_lowercase();
        if node.len() != 16 || !node.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("node 非法: {}", request.node));
        }
        if let Some(capability) = request.capability.as_deref() {
            if capability != self.capability {
                return Err(format!("capability 非法: {capability}"));
            }
        }
        let grant = ExitGrantView {
            node,
            instance_id: "default".into(),
            capability: self.capability.clone(),
            bytes_limit: request.bytes_limit.unwrap_or(0),
            flows_limit: request.flows_limit.unwrap_or(0),
            granted_at_ms: 1,
            expires_at_ms: request.ttl_secs.map(|s| 1 + s * 1000),
            used_bytes: 0,
            used_flows: 0,
        };
        // 同一设备再次授权即覆盖（与 `ExitNodeRouter::authorize` 一致）。
        let mut grants = self.grants.lock().unwrap();
        grants.retain(|g| g.node != grant.node);
        grants.push(grant.clone());
        Ok(grant)
    }

    fn revoke_exit(&self, node: &str) -> Result<bool, String> {
        let node = node.trim().to_ascii_lowercase();
        let mut grants = self.grants.lock().unwrap();
        let before = grants.len();
        grants.retain(|g| g.node != node);
        Ok(grants.len() != before)
    }
}

struct DemoView {
    node_id: NodeId,
    descriptors: Vec<NodeDescriptor>,
}

#[async_trait::async_trait]
impl NodeView for DemoView {
    fn node_id(&self) -> NodeId {
        self.node_id
    }
    fn network_name(&self) -> String {
        "p06-net".into()
    }
    fn nat_type(&self) -> Option<String> {
        Some("cone".into())
    }
    async fn descriptors(&self) -> Vec<NodeDescriptor> {
        self.descriptors.clone()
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

async fn spawn(tunnel: Arc<DemoTunnel>) -> SocketAddr {
    let identity = IdentityKey::generate();
    let tunnel_key = TunnelKey::generate();
    let mut desc = NodeDescriptor::new(&identity, &tunnel_key);
    desc.virtual_ipv4 = Some("10.127.0.1".parse().unwrap());
    let view = Arc::new(DemoView {
        node_id: identity.node_id(),
        descriptors: vec![desc],
    });
    let state = ApiState::new(view, TokenAuth::new(TOKEN));
    state.attach_tunnel(tunnel);
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

async fn request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            b.len()
        ));
        req.push_str(b);
    } else {
        req.push_str("\r\n");
    }
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, body.to_string())
}

/// 写端点必须鉴权（与其它控制 API 同一纪律）。
#[tokio::test]
async fn exit_grant_endpoints_require_bearer_token() {
    let addr = spawn(Arc::new(DemoTunnel::new(true))).await;
    let (status, _) = request(
        addr,
        "POST",
        "/api/v1/tunnel/exit/grants",
        None,
        Some(r#"{"node":"0102030405060708"}"#),
    )
    .await;
    assert_eq!(status, 401, "发放授权必须鉴权");

    let (status, _) = request(
        addr,
        "DELETE",
        "/api/v1/tunnel/exit/grants/0102030405060708",
        None,
        None,
    )
    .await;
    assert_eq!(status, 401, "撤销授权必须鉴权");
}

/// 发放 → 状态可见 → 覆盖 → 撤销 → 404 的完整闭环。
#[tokio::test]
async fn grant_overwrite_revoke_and_status_round_trip() {
    let addr = spawn(Arc::new(DemoTunnel::new(true))).await;

    let (status, body) = request(
        addr,
        "POST",
        "/api/v1/tunnel/exit/grants",
        Some(TOKEN),
        Some(r#"{"node":"0102030405060708","ttlSecs":60}"#),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let grant: ExitGrantView = serde_json::from_str(&body).unwrap();
    assert_eq!(grant.node, "0102030405060708");
    assert_eq!(grant.capability, "direct");
    assert!(grant.expires_at_ms.is_some(), "ttlSecs 应转成到期时刻");

    // 状态接口必须立刻看到这条授权（同一个后端实例）。
    let (status, body) = request(addr, "GET", "/api/v1/tunnel/status", Some(TOKEN), None).await;
    assert_eq!(status, 200);
    let view: TunnelStatusView = serde_json::from_str(&body).unwrap();
    assert_eq!(view.exit.as_ref().unwrap().grants.len(), 1);

    // 同一设备再次授权即覆盖，不产生第二条。
    let (status, _) = request(
        addr,
        "POST",
        "/api/v1/tunnel/exit/grants",
        Some(TOKEN),
        Some(r#"{"node":"0102030405060708","bytesLimit":42}"#),
    )
    .await;
    assert_eq!(status, 200);
    let (_, body) = request(addr, "GET", "/api/v1/tunnel/status", Some(TOKEN), None).await;
    let view: TunnelStatusView = serde_json::from_str(&body).unwrap();
    let grants = &view.exit.as_ref().unwrap().grants;
    assert_eq!(grants.len(), 1, "重复授权必须覆盖而不是追加");
    assert_eq!(grants[0].bytes_limit, 42);

    // 撤销。
    let (status, body) = request(
        addr,
        "DELETE",
        "/api/v1/tunnel/exit/grants/0102030405060708",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("revoked"), "{body}");

    // 再撤销一次：没有该授权 ⇒ 404（不是静默成功）。
    let (status, _) = request(
        addr,
        "DELETE",
        "/api/v1/tunnel/exit/grants/0102030405060708",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 404, "撤销不存在的授权必须 404");
}

/// 非法输入必须 400，且错误信息不泄露凭据。
#[tokio::test]
async fn illegal_grant_input_is_rejected_with_400() {
    let addr = spawn(Arc::new(DemoTunnel::new(true))).await;
    for body in [
        r#"{"node":"zz"}"#,
        r#"{"node":"0102030405060708","capability":"proxy"}"#,
    ] {
        let (status, resp) = request(
            addr,
            "POST",
            "/api/v1/tunnel/exit/grants",
            Some(TOKEN),
            Some(body),
        )
        .await;
        assert_eq!(status, 400, "{body} → {resp}");
        assert!(!resp.contains(TOKEN), "错误信息不得回显 Token：{resp}");
    }
}

/// 本机未启用出口能力时：状态不伪造 `exit` 段，发放授权被拒。
#[tokio::test]
async fn disabled_exit_capability_never_fakes_status_and_rejects_grants() {
    let addr = spawn(Arc::new(DemoTunnel::new(false))).await;

    let (status, body) = request(addr, "GET", "/api/v1/tunnel/status", Some(TOKEN), None).await;
    assert_eq!(status, 200);
    let view: TunnelStatusView = serde_json::from_str(&body).unwrap();
    assert!(view.exit.is_none(), "未启用时不得伪造 exit 段：{body}");

    let (status, body) = request(
        addr,
        "POST",
        "/api/v1/tunnel/exit/grants",
        Some(TOKEN),
        Some(r#"{"node":"0102030405060708"}"#),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("exit_capability = off"), "{body}");
}
