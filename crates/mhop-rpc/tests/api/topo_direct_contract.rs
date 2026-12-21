//! 拓扑 / 直连标记契约回归（后端口径）：
//!
//! 1. **覆盖感知**：`/api/v1/peers` 的下一跳必须与数据面 `route_decision` 同源
//!    （Path Manager 覆盖优先）—— 覆盖生效时绝不能报「直连」。
//! 2. **跨网段**（`subnetMismatch` = L3 不通）绝不能算直连。
//! 3. **数据面否证**：控制面 tier=direct 但数据面近期没有任何直连出口时，
//!    不得报 `direct=true`（真实机症状：档位 direct 但 82% 流量走中继）。
//! 4. `/api/v1/peers` 暴露数据面出口证据（`directEgressRatio` / `lastDirectTxAtMs`）。
//! 5. `/api/v1/status` 暴露拓扑规模（`knownNodes` / `linkCount` / `blockedPeers`），
//!    用户据此区分「没发现」与「被拒绝」。

use std::net::SocketAddr;
use std::sync::Arc;

use mhop_rpc::auth::TokenAuth;
use mhop_rpc::model::DirectEgressEvidence;
use mhop_rpc::server::{build_router, ApiState, NodeView};
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::NodeId;
use mobihop_routing::descriptor::NodeDescriptor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TOKEN: &str = "topo-direct-contract-token-1234567890";

/// 本机虚拟网段（10.77.0.0/24）；跨网段对端宣告 10.88.0.2 ⇒ L3 不通。
const LOCAL_V4: &str = "10.77.0.1/24";

struct TopoView {
    self_id: NodeId,
    /// 普通直连对端（控制面 tier=direct）。
    direct_peer: NodeId,
    /// Path Manager 覆盖指定的下一跳（专用中继）。
    relay_node: NodeId,
    descriptors: Vec<NodeDescriptor>,
    /// 数据面出口证据（`None` = 该视图不提供出口口径）。
    egress: Option<DirectEgressEvidence>,
}

#[async_trait::async_trait]
impl NodeView for TopoView {
    fn node_id(&self) -> NodeId {
        self.self_id
    }

    fn network_name(&self) -> String {
        "topo-net".into()
    }

    fn nat_type(&self) -> Option<String> {
        None
    }

    async fn descriptors(&self) -> Vec<NodeDescriptor> {
        self.descriptors.clone()
    }

    fn routes(&self) -> Vec<(ipnet::IpNet, NodeId)> {
        Vec::new()
    }

    fn traffic(&self) -> (u64, u64) {
        (0, 0)
    }

    /// 纯 Dijkstra 表：直连对端的下一跳就是它自己。
    fn next_hop(&self, target: NodeId) -> Option<NodeId> {
        (target != self.self_id).then_some(target)
    }

    /// 覆盖感知：Path Manager 把直连对端改道到专用中继。
    async fn next_hop_effective(&self, target: NodeId) -> Option<NodeId> {
        if target == self.direct_peer {
            Some(self.relay_node)
        } else {
            self.next_hop(target)
        }
    }

    fn local_virtual_ipv4(&self) -> Option<ipnet::Ipv4Net> {
        Some(LOCAL_V4.parse().unwrap())
    }

    fn is_relay_node(&self, id: NodeId) -> bool {
        id == self.relay_node
    }

    async fn is_relayed_link(&self, _peer: NodeId) -> bool {
        false
    }

    fn direct_egress_evidence(&self) -> Option<DirectEgressEvidence> {
        self.egress.clone()
    }

    async fn known_nodes(&self) -> u32 {
        self.descriptors.len() as u32
    }

    async fn link_count(&self) -> u32 {
        2
    }

    async fn blocked_peers(&self) -> Vec<String> {
        vec!["00000000000000ff".to_string()]
    }
}

fn make_desc(id: &IdentityKey, v4: Option<&str>) -> NodeDescriptor {
    let mut d = NodeDescriptor::new(id, &TunnelKey::generate());
    d.sign(id).unwrap();
    d.virtual_ipv4 = v4.map(|s| s.parse().unwrap());
    d
}

async fn spawn_server(view: TopoView) -> SocketAddr {
    let state = ApiState::new(Arc::new(view), TokenAuth::new(TOKEN.to_string()));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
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
    let text = String::from_utf8_lossy(&raw).to_string();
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

fn build_view(egress: Option<DirectEgressEvidence>) -> (TopoView, NodeId, NodeId, NodeId) {
    let id_self = IdentityKey::generate();
    let id_direct = IdentityKey::generate();
    let id_cross = IdentityKey::generate();
    let id_relay = IdentityKey::generate();
    let view = TopoView {
        self_id: id_self.node_id(),
        direct_peer: id_direct.node_id(),
        relay_node: id_relay.node_id(),
        descriptors: vec![
            make_desc(&id_self, Some("10.77.0.1")),
            make_desc(&id_direct, Some("10.77.0.2")),
            // 跨网段：虚拟 IP 不在本机 TUN 网段内（L3 不通）。
            make_desc(&id_cross, Some("10.88.0.2")),
            make_desc(&id_relay, Some("10.77.0.9")),
        ],
        egress,
    };
    (
        view,
        id_direct.node_id(),
        id_cross.node_id(),
        id_relay.node_id(),
    )
}

#[tokio::test]
async fn peers_use_override_aware_next_hop_and_never_call_cross_subnet_direct() {
    let (view, direct_id, cross_id, _relay_id) = build_view(None);
    let addr = spawn_server(view).await;

    let (code, body) = http_get(addr, "/api/v1/peers").await;
    assert_eq!(code, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    let peers = v["peers"].as_array().unwrap();

    // 1. Path Manager 覆盖生效 ⇒ 下一跳是专用中继，绝不能报 direct。
    let direct = peers
        .iter()
        .find(|p| p["nodeId"] == direct_id.to_string())
        .unwrap();
    assert_eq!(direct["nextHop"], _relay_id.to_string());
    assert_eq!(direct["direct"], false, "覆盖生效时绝不可报 direct=true");
    assert_ne!(direct["pathTier"], "direct");

    // 2. 跨网段（L3 不通）绝不可算直连。
    let cross = peers
        .iter()
        .find(|p| p["nodeId"] == cross_id.to_string())
        .unwrap();
    assert_eq!(cross["subnetMismatch"], true);
    assert_eq!(cross["direct"], false, "跨网段对端不算直连");
    assert_ne!(cross["pathTier"], "direct");
}

#[tokio::test]
async fn peers_downgrade_direct_when_data_plane_has_no_direct_egress() {
    // 数据面：有出口流量，但一帧都没直连发出去 ⇒ 控制面的 direct 被否证。
    let egress = DirectEgressEvidence {
        direct: 0,
        relay: 4096,
        transit: 0,
        last_egress_at_ms: Some(1_700_000_000_000),
        last_direct_tx_at_ms: None,
    };
    let (view, _direct_id, _cross_id, _relay_id) = build_view(Some(egress));
    let self_id = view.self_id;
    let addr = spawn_server(view).await;

    let (code, body) = http_get(addr, "/api/v1/peers").await;
    assert_eq!(code, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    let peers = v["peers"].as_array().unwrap();

    // 本机自报行也要带上数据面出口证据。
    let local = peers
        .iter()
        .find(|p| p["nodeId"] == self_id.to_string())
        .expect("应有一行是本机");
    assert_eq!(
        local["directEgressRatio"], 0.0,
        "0 直连 / 4096 中继 ⇒ 占比 0"
    );
    assert!(local["lastDirectTxAtMs"].is_null(), "从未直连发包 ⇒ null");

    for p in peers {
        assert_eq!(p["direct"], false, "数据面无直连出口时不得报 direct=true");
    }
}

#[tokio::test]
async fn peers_expose_direct_egress_evidence_and_status_exposes_topology_size() {
    let egress = DirectEgressEvidence {
        direct: 900,
        relay: 100,
        transit: 0,
        last_egress_at_ms: Some(1_700_000_000_500),
        last_direct_tx_at_ms: Some(1_700_000_000_400),
    };
    let (view, _direct_id, _cross_id, _relay_id) = build_view(Some(egress));
    let addr = spawn_server(view).await;

    let (code, body) = http_get(addr, "/api/v1/peers").await;
    assert_eq!(code, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    let peers = v["peers"].as_array().unwrap();
    let p = &peers[0];
    assert_eq!(p["directEgressRatio"], 0.9, "900 直连 / 1000 出口 ⇒ 0.9");
    assert_eq!(p["lastDirectTxAtMs"], 1_700_000_000_400u64);

    // /api/v1/status：拓扑规模（已知节点 / 链路 / 被拒节点）。
    let (code, body) = http_get(addr, "/api/v1/status").await;
    assert_eq!(code, 200);
    let st: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(st["knownNodes"], 4);
    assert_eq!(st["linkCount"], 2);
    assert_eq!(st["blockedPeers"][0], "00000000000000ff");
}
