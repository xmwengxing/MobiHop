//! D-P2-06 控制 API 回归测试：
//! 1. `/api/v1/peers` 对 `is_relayed_link(peer) == true` 的对端绝不误报 `direct=true, pathTier="direct"`；
//! 2. `/api/v1/peers` 对 `is_peer_online(peer) == false` 的对端如实报 `up=false, direct=false, pathTier="unknown"`；
//! 3. `/api/v1/status` 暴露独立的 `agentPath` 字段，与控制面 `pathTier` 口径分离；
//! 4. 退化态在 `/api/v1/status` 与 `/metrics` 中同时可见。

use std::net::SocketAddr;
use std::sync::Arc;

use mhop_rpc::auth::TokenAuth;
use mhop_rpc::model::AgentPathStatus;
use mhop_rpc::server::{build_router, ApiState, NodeView};
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::NodeId;
use mobihop_routing::descriptor::NodeDescriptor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TOKEN: &str = "d-p2-06-test-token-1234567890abcdef";

struct Dp206View {
    self_id: NodeId,
    relayed_peer: NodeId,
    offline_peer: NodeId,
    descs: Vec<NodeDescriptor>,
    agent_path: AgentPathStatus,
}

#[async_trait::async_trait]
impl NodeView for Dp206View {
    fn node_id(&self) -> NodeId {
        self.self_id
    }

    fn network_name(&self) -> String {
        "d-p2-06-net".into()
    }

    fn nat_type(&self) -> Option<String> {
        None
    }

    fn routes(&self) -> Vec<(ipnet::IpNet, NodeId)> {
        Vec::new()
    }

    fn traffic(&self) -> (u64, u64) {
        (0, 0)
    }

    async fn descriptors(&self) -> Vec<NodeDescriptor> {
        self.descs.clone()
    }

    fn next_hop(&self, target: NodeId) -> Option<NodeId> {
        // 模拟边缘房间 / 盲中继单腿：路由表 next_hop == target 本身！
        Some(target)
    }

    async fn is_relayed_link(&self, peer: NodeId) -> bool {
        peer == self.relayed_peer
    }

    async fn is_peer_online(&self, peer: NodeId) -> bool {
        peer != self.offline_peer
    }

    fn path_tier(&self) -> Option<String> {
        // 故意令控制面报 direct，验证 agentPath 不借用控制面结论。
        Some("direct".into())
    }

    fn agent_path_status(&self) -> Option<AgentPathStatus> {
        Some(self.agent_path.clone())
    }

    fn peer_agent_path_tier(&self, peer: NodeId) -> Option<String> {
        if peer == self.relayed_peer {
            Some(self.agent_path.path_tier.clone())
        } else {
            None
        }
    }
}

async fn spawn_server(view: Dp206View) -> SocketAddr {
    let state = ApiState::new(Arc::new(view), TokenAuth::new(TOKEN.to_string()));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

async fn http_get(addr: SocketAddr, path: &str) -> (u16, String) {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {TOKEN}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw);
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

fn make_desc(id: &IdentityKey) -> NodeDescriptor {
    let mut d = NodeDescriptor::new(id, &TunnelKey::generate());
    d.sign(id).unwrap();
    d
}

#[tokio::test]
async fn peers_and_status_separate_control_plane_from_agent_path_and_surface_degradation() {
    let id_self = IdentityKey::generate();
    let id_relayed = IdentityKey::generate();
    let id_offline = IdentityKey::generate();

    let view = Dp206View {
        self_id: id_self.node_id(),
        relayed_peer: id_relayed.node_id(),
        offline_peer: id_offline.node_id(),
        descs: vec![
            make_desc(&id_self),
            make_desc(&id_relayed),
            make_desc(&id_offline),
        ],
        agent_path: AgentPathStatus {
            path_tier: "degraded".into(),
            via_direct: 0,
            via_relay: 4,
            via_peer_relay: 0,
            send_failures: 1,
            timeouts: 2,
            agent_relay_degraded: 3,
            degraded: true,
            degraded_reason: Some("edge_room_disconnected".into()),
            last_observed_tier: Some("relay".into()),
            last_observed_ms: Some(1_700_000_000_000),
        },
    };
    let addr = spawn_server(view).await;

    // 1. /api/v1/peers 必须对中继腿报 direct=false, pathTier="relay"；对离线节点报 up=false
    let (code, body) = http_get(addr, "/api/v1/peers").await;
    assert_eq!(code, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    let peers = v["peers"].as_array().unwrap();

    let relayed_id = id_relayed.node_id().to_string();
    let relayed = peers.iter().find(|p| p["nodeId"] == relayed_id).unwrap();
    assert_eq!(relayed["up"], true);
    assert_eq!(
        relayed["direct"], false,
        "中继腿（即使 next_hop==peer）绝不可报 direct=true"
    );
    assert_eq!(relayed["pathTier"], "relay");
    assert_eq!(relayed["agentPathTier"], "degraded");

    let offline_id = id_offline.node_id().to_string();
    let offline = peers.iter().find(|p| p["nodeId"] == offline_id).unwrap();
    assert_eq!(offline["up"], false);
    assert_eq!(offline["direct"], false);
    assert_eq!(offline["pathTier"], "unknown");

    // 2. /api/v1/status：控制面 pathTier=direct 时，agentPath 依然独立报告 degraded/viaRelay
    let (code, body) = http_get(addr, "/api/v1/status").await;
    assert_eq!(code, 200);
    let st: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(st["pathTier"], "direct");
    let ap = &st["agentPath"];
    assert_eq!(ap["pathTier"], "degraded");
    assert_eq!(ap["viaDirect"], 0);
    assert_eq!(ap["viaRelay"], 4);
    assert_eq!(ap["sendFailures"], 1);
    assert_eq!(ap["timeouts"], 2);
    assert_eq!(ap["agentRelayDegraded"], 3);
    assert_eq!(ap["degraded"], true);
    assert_eq!(ap["degradedReason"], "edge_room_disconnected");
    assert_eq!(ap["lastObservedTier"], "relay");

    // 3. /metrics 导出 Prometheus 计数
    let (code, metrics) = http_get(addr, "/metrics").await;
    assert_eq!(code, 200);
    assert!(metrics.contains("mobihop_agent_path_frames_total{path=\"direct\"} 0"));
    assert!(metrics.contains("mobihop_agent_path_frames_total{path=\"relay\"} 4"));
    assert!(metrics.contains("mobihop_agent_path_degraded_total 3"));
    assert!(metrics.contains("mobihop_agent_path_timeouts_total 2"));
    assert!(metrics.contains("mobihop_agent_path_degraded{tier=\"degraded\"} 1"));
}
