//! P1-1：设备名冲突在控制 API 可见（`PeerInfo.aliasConflict`）。
//!
//! DNS 记录按 `node_id` 字典序决胜（`mobihop_routing::descriptor::alias_conflict_winner`），
//! 落败者的名字**不会**被解析。此前冲突只在日志里 `warn`，用户看不到 ——
//! 本测试固化「冲突必须出现在 `/api/v1/peers`」与「无冲突时不得误报」。

use std::net::SocketAddr;
use std::sync::Arc;

use mhop_rpc::auth::TokenAuth;
use mhop_rpc::server::{build_router, ApiState, NodeView};
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::NodeId;
use mobihop_routing::descriptor::NodeDescriptor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TOKEN: &str = "p11-alias-conflict-token";

struct AliasView {
    self_id: NodeId,
    descriptors: Vec<NodeDescriptor>,
}

#[async_trait::async_trait]
impl NodeView for AliasView {
    fn node_id(&self) -> NodeId {
        self.self_id
    }
    fn network_name(&self) -> String {
        "p11-net".into()
    }
    fn nat_type(&self) -> Option<String> {
        None
    }
    async fn descriptors(&self) -> Vec<NodeDescriptor> {
        self.descriptors.clone()
    }
    fn next_hop(&self, target: NodeId) -> Option<NodeId> {
        (target != self.self_id).then_some(target)
    }
    fn routes(&self) -> Vec<(ipnet::IpNet, NodeId)> {
        vec![("10.77.0.1/32".parse().unwrap(), self.self_id)]
    }
    fn traffic(&self) -> (u64, u64) {
        (0, 0)
    }
    fn nat_type_detected(&self) -> Option<String> {
        None
    }
    fn nat_type_declared(&self) -> Option<String> {
        None
    }
    fn path_tier(&self) -> Option<String> {
        None
    }
    fn relay_name(&self) -> Option<String> {
        None
    }
    fn is_relay_node(&self, _id: NodeId) -> bool {
        false
    }
    async fn measured_rtt(&self, _peer: NodeId) -> Option<u32> {
        None
    }
    async fn measured_loss(&self, _peer: NodeId) -> Option<f64> {
        None
    }
    async fn avg_rtt_ms(&self) -> Option<f64> {
        None
    }
    async fn avg_loss_rate(&self) -> Option<f64> {
        None
    }
}

fn desc(alias: Option<&str>, v4: &str) -> (NodeId, NodeDescriptor) {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let id = identity.node_id();
    let mut d = NodeDescriptor::new(&identity, &tunnel);
    d.alias = alias.map(String::from);
    d.virtual_ipv4 = Some(v4.parse().unwrap());
    (id, d)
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

async fn http(addr: SocketAddr, path: &str, token: Option<&str>) -> (u16, String) {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    req.push_str("\r\n");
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

async fn peers_json(descriptors: Vec<NodeDescriptor>, self_id: NodeId) -> serde_json::Value {
    let view = Arc::new(AliasView {
        self_id,
        descriptors,
    });
    let state = ApiState::new(view, TokenAuth::new(TOKEN));
    let addr = spawn_server(state).await;
    let (status, body) = http(addr, "/api/v1/peers", Some(TOKEN)).await;
    assert_eq!(status, 200);
    serde_json::from_str(&body).unwrap()
}

#[tokio::test]
async fn duplicate_alias_marks_exactly_the_loser() {
    let (id_a, a) = desc(Some("shared-name"), "10.77.0.1");
    let (id_b, b) = desc(Some("shared-name"), "10.77.0.2");
    let v = peers_json(vec![a, b], id_a).await;
    let peers = v["peers"].as_array().unwrap();
    assert_eq!(peers.len(), 2);

    // 与 DNS 同源：`alias_conflict_winner` 按 node_id 字典序小者胜出。
    let winner = mobihop_routing::descriptor::alias_conflict_winner(id_a, id_b);
    let loser = if winner == id_a { id_b } else { id_a };
    let loser_hex = loser.to_string();

    let loser_row = peers
        .iter()
        .find(|p| p["nodeId"].as_str() == Some(loser_hex.as_str()))
        .expect("应能找到落败者");
    assert_eq!(
        loser_row["aliasConflict"], true,
        "名字落败的设备必须被标记为冲突（否则用户不知道自己名字解析不到）"
    );

    let winner_hex = winner.to_string();
    let winner_row = peers
        .iter()
        .find(|p| p["nodeId"].as_str() == Some(winner_hex.as_str()))
        .expect("应能找到胜出者");
    assert_eq!(
        winner_row["aliasConflict"], false,
        "胜出者的名字可解析，不得误报冲突"
    );
}

#[tokio::test]
async fn distinct_aliases_never_report_conflict() {
    let (id_a, a) = desc(Some("box-a"), "10.77.0.1");
    let (_id_b, b) = desc(Some("box-b"), "10.77.0.2");
    let v = peers_json(vec![a, b], id_a).await;
    for p in v["peers"].as_array().unwrap() {
        assert_eq!(p["aliasConflict"], false, "不同设备名不应报冲突");
    }
}

#[tokio::test]
async fn fallback_node_id_names_never_report_conflict() {
    // 无 alias 时回退到 node_id 前 8 位 —— 天然唯一，不应报冲突。
    let (id_a, a) = desc(None, "10.77.0.1");
    let (_id_b, b) = desc(None, "10.77.0.2");
    let v = peers_json(vec![a, b], id_a).await;
    for p in v["peers"].as_array().unwrap() {
        assert_eq!(p["aliasConflict"], false);
    }
}

#[tokio::test]
async fn alias_conflict_field_defaults_false_for_old_payloads() {
    // 旧服务端 payload 没有该字段时，前端反序列化必须容忍（默认 false）。
    let old = r#"{"nodeId":"0000000000000000","hostname":"h","alias":null,"osArch":"x",
        "virtualIpv4":null,"virtualIpv6":null,"nextHop":null,"direct":false,"rttMs":null,
        "lossRate":null,"pathTier":null,"isGateway":false,"agentTools":[],"natType":null,
        "up":true,"txBps":null,"rxBps":null}"#;
    let info: mhop_rpc::model::PeerInfo =
        serde_json::from_str(old).expect("旧 payload（无 aliasConflict）必须仍可解析");
    assert!(!info.alias_conflict);
}
