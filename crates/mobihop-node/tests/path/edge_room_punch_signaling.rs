//! A1 回归测试：经非 UDP 链路（模拟 Cloudflare Edge Room WSS `RoomLink`）送达的
//! `0x05 HolePunch`（`PunchRequest` / `PunchReply`）信令必须能驱动两端完成 UDP 直连升级。

use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use bytes::Bytes;
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_node::punch::PunchCoordinator;
use mobihop_node::punch_runtime::{self, PunchRuntime, StunStartup};
use mobihop_proto::{decode_frame, CandidateAddr, MessageType};
use mobihop_routing::router::Router;
use mobihop_transport::{BoxFuture, LinkConfig, MemoryNetwork, PeerLink, TransportError, UdpHub};
use tokio::sync::mpsc;

struct SimulatedEdgeRoomLink<L> {
    inner: L,
}

impl<L: PeerLink + 'static> PeerLink for SimulatedEdgeRoomLink<L> {
    fn send(&self, frame: Bytes) -> BoxFuture<'_, Result<(), TransportError>> {
        self.inner.send(frame)
    }

    fn recv(&self) -> BoxFuture<'_, Result<Bytes, TransportError>> {
        self.inner.recv()
    }

    fn is_relayed(&self) -> bool {
        true
    }

    fn last_ingress_direct(&self) -> bool {
        false
    }
}

fn spawn_holepunch_demux(mut data_rx: mpsc::Receiver<Bytes>) -> mpsc::Receiver<Bytes> {
    let (tx, rx) = mpsc::channel(64);
    tokio::spawn(async move {
        while let Some(frame) = data_rx.recv().await {
            if let Ok((hdr, _)) = decode_frame(&frame) {
                if hdr.msg_type == MessageType::HolePunch {
                    let _ = tx.try_send(frame);
                }
            }
        }
    });
    rx
}

#[tokio::test]
async fn edge_room_signaling_upgrades_relayed_peers_to_direct_udp() {
    let id_a = IdentityKey::generate();
    let id_b = IdentityKey::generate();
    let node_a = id_a.node_id();
    let node_b = id_b.node_id();

    let (router_a, rx_a) = Router::new(id_a, TunnelKey::generate()).unwrap();
    let (router_b, rx_b) = Router::new(id_b, TunnelKey::generate()).unwrap();
    let sig_a = spawn_holepunch_demux(rx_a);
    let sig_b = spawn_holepunch_demux(rx_b);

    let (hub_a, _inc_a) = UdpHub::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .unwrap();
    let (hub_b, _inc_b) = UdpHub::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .unwrap();
    let hub_a = Arc::new(hub_a);
    let hub_b = Arc::new(hub_b);
    let addr_a = hub_a.local_addr().unwrap();
    let addr_b = hub_b.local_addr().unwrap();

    // 初始只有非 UDP 的中继腿（模拟 CF Edge Room WSS RoomLink）
    let net = MemoryNetwork::new(7);
    let (l_ab, l_ba) = net.add_link(node_a, node_b, LinkConfig::default());
    router_a
        .add_link(node_b, Arc::new(SimulatedEdgeRoomLink { inner: l_ab }))
        .await
        .unwrap();
    router_b
        .add_link(node_a, Arc::new(SimulatedEdgeRoomLink { inner: l_ba }))
        .await
        .unwrap();

    for _ in 0..80 {
        if router_a.tables().next_hop(node_b).is_some()
            && router_b.tables().next_hop(node_a).is_some()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(router_a.is_relayed_link(node_b).await);
    assert!(router_b.is_relayed_link(node_a).await);

    let pc_a = Arc::new(StdMutex::new(PunchCoordinator::new(
        node_a,
        vec![CandidateAddr::from(addr_a)],
        punch_runtime::unix_now_ms(),
    )));
    let pc_b = Arc::new(StdMutex::new(PunchCoordinator::new(
        node_b,
        vec![CandidateAddr::from(addr_b)],
        punch_runtime::unix_now_ms(),
    )));

    let no_stun = StunStartup {
        servers: Vec::new(),
        timeout: Duration::from_millis(200),
        probe_filtering: false,
    };
    let decisions_a = mhop_rpc::PolicyState::new();
    let decisions_b = mhop_rpc::PolicyState::new();

    let _ra = punch_runtime::spawn_with_stun_and_signaling(
        PunchRuntime {
            self_id: node_a,
            hub: hub_a,
            router: router_a.clone(),
            coordinator: pc_a,
            seeds: Arc::new(StdMutex::new(Vec::new())),
            retry_interval: Duration::from_secs(2),
            decisions: Some(decisions_a.clone()),
            repunch_notify: None,
            relay_rtt_ms: None,
        },
        no_stun.clone(),
        Some(sig_a),
    );
    let _rb = punch_runtime::spawn_with_stun_and_signaling(
        PunchRuntime {
            self_id: node_b,
            hub: hub_b,
            router: router_b.clone(),
            coordinator: pc_b,
            seeds: Arc::new(StdMutex::new(Vec::new())),
            retry_interval: Duration::from_secs(2),
            decisions: Some(decisions_b.clone()),
            repunch_notify: None,
            relay_rtt_ms: None,
        },
        no_stun,
        Some(sig_b),
    );

    // 期望两端经非 UDP 边缘房间交换 PunchRequest/PunchReply 后，通过真实 UDP 完成直连升级！
    // 相对同步延迟（默认 120ms）生效后，首轮升级应远快于旧版固定 3s 等待。
    let started = std::time::Instant::now();
    let mut upgraded = false;
    for _ in 0..120 {
        if !router_a.is_relayed_link(node_b).await && !router_b.is_relayed_link(node_a).await {
            upgraded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let elapsed = started.elapsed();
    assert!(
        upgraded,
        "经非 UDP 边缘房间信令交换后两端必须升级为真实 UDP 直连（A relayed={}, B relayed={}）",
        router_a.is_relayed_link(node_b).await,
        router_b.is_relayed_link(node_a).await
    );
    assert!(
        elapsed < Duration::from_millis(2_000),
        "相对同步延迟应消灭 3s 死等，实际升级耗时 {} ms",
        elapsed.as_millis()
    );

    // P2-4：升级成功后必须留下可解释的路径记录（不是只改路由层链路）。
    let upgrades: Vec<_> = decisions_a
        .path_decisions()
        .into_iter()
        .chain(decisions_b.path_decisions())
        .filter(|decision| decision.code == "punch_upgrade")
        .collect();
    assert!(
        !upgrades.is_empty(),
        "打洞升级必须写入 punch_upgrade 路径记录"
    );
    assert!(upgrades.iter().all(|decision| {
        decision.from == "relay"
            && decision.to == "direct"
            && decision.evidence.dual_entry.is_some()
            && decision.evidence.candidate.is_some()
    }));
}
