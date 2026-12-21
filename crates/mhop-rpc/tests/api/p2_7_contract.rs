//! P2.7：控制台后端**数据契约**单测（与前端 `join-uri` 约定）。
//!
//! - WS Stats 新增可选字段 camelCase：`natTypeDetected` / `natTypeDeclared` /
//!   `pathTier` / `rttMs` / `lossRate` / `relayName`，且 `#[serde(default)]`
//!   保证旧客户端缺字段时 tolerant。
//! - REST `PeerInfo` 新增 `pathTier` / `lossRate`，`rttMs` 为**本机实测**。
//! - `GET /api/v1/status` 同步暴露这些字段，且同样需鉴权。

use std::net::SocketAddr;
use std::sync::Arc;

use mhop_rpc::auth::TokenAuth;
use mhop_rpc::model::{PeerInfo, StatusSnapshot, WsEvent};
use mhop_rpc::server::{build_router, ApiState, NodeView};
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::NodeId;
use mobihop_routing::descriptor::NodeDescriptor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TOKEN: &str = "p27-contract-token";

/// 带 P2.7 真实值的 mock 视图（覆盖 `NodeView` 的新方法）。
struct ContractView {
    self_id: NodeId,
    peer: NodeId,
    descriptors: Vec<NodeDescriptor>,
}

#[async_trait::async_trait]
impl NodeView for ContractView {
    fn node_id(&self) -> NodeId {
        self.self_id
    }
    fn network_name(&self) -> String {
        "p27-net".into()
    }
    fn nat_type(&self) -> Option<String> {
        Some("cone".into())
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
        (1024, 2048)
    }

    // P2.7 真实值覆盖：
    fn nat_type_detected(&self) -> Option<String> {
        Some("NAT1(FullCone)".into())
    }
    fn nat_type_declared(&self) -> Option<String> {
        Some("cone".into())
    }
    fn path_tier(&self) -> Option<String> {
        Some("direct".into())
    }
    fn relay_name(&self) -> Option<String> {
        None
    }
    fn is_relay_node(&self, _id: NodeId) -> bool {
        false
    }
    async fn measured_rtt(&self, peer: NodeId) -> Option<u32> {
        (peer == self.peer).then_some(17)
    }
    async fn measured_loss(&self, peer: NodeId) -> Option<f64> {
        (peer == self.peer).then_some(0.125)
    }
    async fn avg_rtt_ms(&self) -> Option<f64> {
        Some(17.0)
    }
    async fn avg_loss_rate(&self) -> Option<f64> {
        Some(0.125)
    }
}

fn test_state() -> Arc<ApiState> {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let self_id = identity.node_id();
    let mut local = NodeDescriptor::new(&identity, &tunnel);
    local.virtual_ipv4 = Some("10.77.0.1".parse().unwrap());

    let peer_identity = IdentityKey::generate();
    let peer_tunnel = TunnelKey::generate();
    let peer = peer_identity.node_id();
    let mut peer_desc = NodeDescriptor::new(&peer_identity, &peer_tunnel);
    peer_desc.virtual_ipv4 = Some("10.77.0.2".parse().unwrap());

    let view = Arc::new(ContractView {
        self_id,
        peer,
        descriptors: vec![local, peer_desc],
    });
    ApiState::new(view, TokenAuth::new(TOKEN))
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

// ---------------------------------------------------------------------------
// 1. WS Stats：camelCase + serde default（旧客户端兼容）
// ---------------------------------------------------------------------------

#[test]
fn ws_stats_new_fields_use_camel_case() {
    let ev = WsEvent::Stats {
        tx_bps: 1,
        rx_bps: 2,
        peers_up: 3,
        peers_down: 4,
        nat_type_detected: Some("NAT1(FullCone)".into()),
        nat_type_declared: Some("cone".into()),
        path_tier: Some("direct".into()),
        rtt_ms: Some(12.5),
        loss_rate: Some(0.25),
        relay_name: Some("relay-deadbeef".into()),
        relay_limit_mbps: Some(8.388608),
        peer_rates: None,
    };
    let v = serde_json::to_value(&ev).unwrap();
    assert_eq!(v["type"], "stats");
    assert_eq!(v["natTypeDetected"], "NAT1(FullCone)");
    assert_eq!(v["natTypeDeclared"], "cone");
    assert_eq!(v["pathTier"], "direct");
    assert_eq!(v["rttMs"], 12.5);
    assert_eq!(v["lossRate"], 0.25);
    assert_eq!(v["relayName"], "relay-deadbeef");
    // U-26/U-32：盲中继房间限速（等效 Mbps）。
    assert_eq!(v["relayLimitMbps"], 8.388608);
    // 不得回退到 snake_case。
    assert!(v.get("tx_bps").is_none());
    assert!(v.get("nat_type_detected").is_none());
}

#[test]
fn ws_stats_optional_fields_default_for_old_clients() {
    // 旧服务端 / 旧客户端 payload：完全没有 P2.7 新字段。
    let old = r#"{"type":"stats","txBps":1,"rxBps":2,"peersUp":3,"peersDown":4}"#;
    let ev: WsEvent = serde_json::from_str(old).expect("旧 payload 必须仍可解析");
    match ev {
        WsEvent::Stats {
            tx_bps,
            rx_bps,
            peers_up,
            peers_down,
            nat_type_detected,
            nat_type_declared,
            path_tier,
            rtt_ms,
            loss_rate,
            relay_name,
            relay_limit_mbps,
            peer_rates,
        } => {
            assert_eq!((tx_bps, rx_bps, peers_up, peers_down), (1, 2, 3, 4));
            assert!(nat_type_detected.is_none());
            assert!(nat_type_declared.is_none());
            assert!(path_tier.is_none());
            assert!(rtt_ms.is_none());
            assert!(loss_rate.is_none());
            assert!(relay_name.is_none());
            assert!(relay_limit_mbps.is_none());
            assert!(peer_rates.is_none());
        }
        other => panic!("应为 Stats 变体：{other:?}"),
    }
}

#[test]
fn ws_stats_nullable_fields_roundtrip_as_null() {
    let ev = WsEvent::Stats {
        tx_bps: 0,
        rx_bps: 0,
        peers_up: 0,
        peers_down: 0,
        nat_type_detected: None,
        nat_type_declared: None,
        path_tier: None,
        rtt_ms: None,
        loss_rate: None,
        relay_name: None,
        relay_limit_mbps: None,
        peer_rates: None,
    };
    let text = serde_json::to_string(&ev).unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert!(v["rttMs"].is_null(), "rttMs?: number|null");
    assert!(v["lossRate"].is_null(), "lossRate?: number|null");
    assert!(v["relayName"].is_null(), "relayName?: string|null");
    let back: WsEvent = serde_json::from_str(&text).unwrap();
    assert!(matches!(back, WsEvent::Stats { .. }));
}

// ---------------------------------------------------------------------------
// 2. REST PeerInfo / StatusSnapshot 契约
// ---------------------------------------------------------------------------

#[test]
fn peer_info_path_tier_is_optional_and_camel_case() {
    // 旧 payload 缺 pathTier → serde default 为 None，不破坏旧客户端。
    let old = r#"{
        "nodeId":"aabb","hostname":"n","osArch":"linux-x86_64",
        "virtualIpv4":null,"virtualIpv6":null,"nextHop":null,"direct":true,
        "rttMs":12,"lossRate":0.1,"isGateway":false,"agentTools":[],
        "natType":null,"up":true,"txBps":0,"rxBps":0
    }"#;
    let p: PeerInfo = serde_json::from_str(old).expect("旧 PeerInfo 必须仍可解析");
    assert_eq!(p.path_tier, None);
    assert_eq!(p.rtt_ms, Some(12));
    assert_eq!(p.loss_rate, Some(0.1));

    let p2 = PeerInfo {
        path_tier: Some("relay".into()),
        direct_mode: Some("UDP6".into()),
        ..p.clone()
    };
    let v = serde_json::to_value(&p2).unwrap();
    assert_eq!(v["pathTier"], "relay");
    assert_eq!(v["directMode"], "UDP6");
    assert_eq!(v["rttMs"], 12);
    assert_eq!(v["lossRate"], 0.1);

    // 无直连模式（中继/未探测）时字段不序列化，旧客户端不受影响。
    let p3 = PeerInfo {
        direct_mode: None,
        ..p
    };
    let v3 = serde_json::to_value(&p3).unwrap();
    assert!(
        v3.get("directMode").is_none(),
        "directMode=None 时不应出现在 JSON 里: {v3}"
    );
}

#[test]
fn status_snapshot_contract_is_camel_case_with_defaults() {
    let snapshot = StatusSnapshot {
        node_id: "aa".into(),
        network_name: "net".into(),
        nat_type_detected: Some("NAT3(PortRestricted)".into()),
        nat_type_declared: Some("cone".into()),
        path_tier: Some("peer-relay".into()),
        rtt_ms: Some(23.5),
        loss_rate: Some(0.02),
        relay_name: Some("relay-01".into()),
        network_enabled: true,
        ..Default::default()
    };
    let v = serde_json::to_value(&snapshot).unwrap();
    assert_eq!(v["nodeId"], "aa");
    assert_eq!(v["natTypeDetected"], "NAT3(PortRestricted)");
    assert_eq!(v["natTypeDeclared"], "cone");
    assert_eq!(v["pathTier"], "peer-relay");
    assert_eq!(v["rttMs"], 23.5);
    assert_eq!(v["lossRate"], 0.02);
    assert_eq!(v["relayName"], "relay-01");

    // 无样本 → null（不是伪造的 0）。
    let empty = StatusSnapshot {
        node_id: "aa".into(),
        network_name: "net".into(),
        ..Default::default()
    };
    let v = serde_json::to_value(&empty).unwrap();
    assert!(v["rttMs"].is_null());
    assert!(v["lossRate"].is_null());
    assert!(v["pathTier"].is_null());
    assert!(
        v.get("pmtuStatus").is_none(),
        "未配置 PMTU 时不应输出冗余键"
    );

    let with_pmtu = StatusSnapshot {
        node_id: "aa".into(),
        network_name: "net".into(),
        pmtu_status: Some(mhop_rpc::PmtuStatusSnapshot {
            probe_enabled: true,
            mss_clamp_enabled: true,
            ptb_injected: 3,
            mss_clamped: 5,
            blackhole_fallbacks: 1,
            emsgsize_fallbacks: 2,
            peers: vec![mhop_rpc::PmtuPeerStatus {
                peer: "0102030405060708".into(),
                path_kind: "direct".into(),
                addr_family: "v6".into(),
                state: "search_complete".into(),
                effective_mtu: 1240,
                upper_bound: Some(1280),
                blackhole_fallbacks: 1,
                emsgsize_fallbacks: 2,
            }],
        }),
        ..Default::default()
    };
    let pv = serde_json::to_value(&with_pmtu).unwrap();
    assert_eq!(pv["pmtuStatus"]["probeEnabled"], true);
    assert_eq!(pv["pmtuStatus"]["ptbInjected"], 3);
    assert_eq!(pv["pmtuStatus"]["mssClamped"], 5);
    assert_eq!(pv["pmtuStatus"]["peers"][0]["effectiveMtu"], 1240);
    assert_eq!(pv["pmtuStatus"]["peers"][0]["addrFamily"], "v6");
}

// ---------------------------------------------------------------------------
// 3. REST 端点真值回传 + 鉴权
// ---------------------------------------------------------------------------

#[tokio::test]
async fn status_endpoint_exposes_real_measured_fields_and_requires_token() {
    let state = test_state();
    let addr = spawn_server(state).await;

    let (status, _) = http(addr, "/api/v1/status", None).await;
    assert_eq!(status, 401, "status 端点必须鉴权");

    let (status, body) = http(addr, "/api/v1/status", Some(TOKEN)).await;
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["nodeId"].as_str().map(|s| s.len()), Some(16));
    assert_eq!(v["networkName"], "p27-net");
    assert_eq!(v["natTypeDetected"], "NAT1(FullCone)");
    assert_eq!(v["natTypeDeclared"], "cone");
    assert_eq!(v["pathTier"], "direct");
    assert_eq!(v["rttMs"], 17.0);
    assert_eq!(v["lossRate"], 0.125);
    assert!(v["relayName"].is_null());
}

#[tokio::test]
async fn peers_endpoint_returns_real_measured_rtt_loss_and_path_tier() {
    let state = test_state();
    let addr = spawn_server(state).await;
    let (status, body) = http(addr, "/api/v1/peers", Some(TOKEN)).await;
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    let peers = v["peers"].as_array().unwrap();
    // 对端（非本机）那一行应带实测值 + pathTier；本机没有实测值（rttMs 为 null）。
    let peer = peers
        .iter()
        .find(|p| p["rttMs"] == 17)
        .expect("应有一行带实测 rttMs=17");
    assert_eq!(peer["rttMs"], 17, "rttMs 必须是本机实测值");
    assert_eq!(peer["lossRate"], 0.125, "lossRate 必须是本机实测值");
    assert_eq!(peer["pathTier"], "direct", "按下一跳推导 direct");
    assert!(peer.get("pathTier").is_some());
    assert!(peer.get("lossRate").is_some());
}
