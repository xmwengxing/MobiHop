//! H0-2 × H0-2b 耦合回归（审计 §4.1 D-1）：真实丢包进 LSDB 之后，
//! PathManager 的选路**覆盖**不得把流量按回那条丢包直连。
//!
//! 为什么必须一起验：H0-2 让 Dijkstra 能看到「30% 丢包的直连边」，但如果
//! `apply_path_overrides` 仍把 `Direct(dst) → dst` 的恒等覆盖下发下去，
//! `Router::next_hop` 会先命中覆盖、根本走不到 Dijkstra，H0-2 对直连邻居的收益归零。
//! H0-2b 把这层覆盖收敛成 `routing_overrides()`（只含经中继的激活路径）。

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_node::path::{PathConfig, PathId, PathManager};
use mobihop_proto::NodeId;
use mobihop_routing::Router;
use mobihop_transport::{LinkConfig, MemoryNetwork};
use tokio::sync::mpsc;
use tokio::time::Instant;

struct TestNode {
    router: Router,
    _data_rx: mpsc::Receiver<Bytes>,
}

impl TestNode {
    fn new() -> Self {
        let (router, data_rx) =
            Router::new(IdentityKey::generate(), TunnelKey::generate()).unwrap();
        Self {
            router,
            _data_rx: data_rx,
        }
    }

    fn id(&self) -> NodeId {
        self.router.self_id()
    }
}

async fn connect(net: &MemoryNetwork, a: &TestNode, b: &TestNode, cfg: LinkConfig) {
    let (link_a, link_b) = net.add_link(a.id(), b.id(), cfg);
    a.router.add_link(b.id(), Arc::new(link_a)).await.unwrap();
    b.router.add_link(a.id(), Arc::new(link_b)).await.unwrap();
}

/// `Direct(dst)` 激活时**不产生**路由覆盖；应用后 Dijkstra 的选择依然生效。
#[tokio::test]
async fn direct_path_override_does_not_mask_lossy_edge() {
    let net = MemoryNetwork::new(53);
    let a = TestNode::new();
    let r = TestNode::new();
    let b = TestNode::new();

    // A–B 直连 30% 丢包；A–R–B 干净。
    let lossy = LinkConfig {
        loss_rate: 0.3,
        ..LinkConfig::default()
    };
    connect(&net, &a, &b, lossy).await;
    connect(&net, &a, &r, LinkConfig::default()).await;
    connect(&net, &r, &b, LinkConfig::default()).await;

    // 等实测丢包进 LSDB 并把 Dijkstra 推到 2 跳中继（30% 丢包下单窗口有 ≈0.10 的
    // 标准差，所以轮询等待首个跨阈值的窗口，而不是定点采样）。
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if a.router.next_hop(b.id()).await == Some(r.id()) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "20s 内 Dijkstra 未改走中继（丢包未进 LSDB？）"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // 生产只喂 `Direct` 候选给 PathManager：实测 30% 丢包也不会选中继路径。
    let mut pm = PathManager::with_now_ms(PathConfig::default(), 0);
    pm.on_probe(b.id(), PathId::Direct(b.id()), 1, 0.3);
    pm.mark_validated(b.id(), PathId::Direct(b.id()));
    pm.reevaluate(b.id());
    assert_eq!(
        pm.active_path(b.id()),
        Some(PathId::Direct(b.id())),
        "该场景下激活的确实是直连路径（否则本测试空转）"
    );

    // 展示用映射仍包含该直连（状态面板/档位推导要用）。
    assert_eq!(pm.active_paths_map().get(&b.id()), Some(&b.id()));

    // H0-2b：下发给 Router 的覆盖为空 ⇒ 不会遮蔽 Dijkstra。
    let overrides = pm.routing_overrides();
    assert!(
        overrides.is_empty(),
        "直连激活路径不得产生路由覆盖，实际 {overrides:?}"
    );
    a.router.set_path_overrides(overrides).await;

    assert_eq!(
        a.router.next_hop(b.id()).await,
        Some(r.id()),
        "应用 PathManager 覆盖后仍必须走中继（修复前恒等覆盖会按回直连）"
    );
    assert_eq!(
        a.router.path_overrides_len().await,
        0,
        "Router 不应收到任何恒等覆盖"
    );
}

/// 健康直连不被「略快但需经第三方多跳」的 peer-relay 抢占：Dijkstra 表项即使
/// 算出 2 跳更便宜，本机直发仍保留直连首跳，直连不会因选路切换而失去 Pong 活性。
#[tokio::test]
async fn healthy_direct_is_not_preempted_by_cheaper_peer_relay() {
    let net = MemoryNetwork::new(59);
    let a = TestNode::new();
    let r = TestNode::new();
    let b = TestNode::new();

    // A–B 直连单程 50ms（RTT≈100，+15 罚=115）；A–R、R–B 无额外延迟
    // （两跳 0+15 + 0+15 = 30），Dijkstra 会认为 2 跳更便宜。
    connect(
        &net,
        &a,
        &b,
        LinkConfig {
            delay_ms: 50,
            ..LinkConfig::default()
        },
    )
    .await;
    connect(&net, &a, &r, LinkConfig::default()).await;
    connect(&net, &r, &b, LinkConfig::default()).await;

    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if a.router.tables().next_hop(b.id()) == Some(r.id()) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "20s 内 Dijkstra 未算出 2 跳更优（实测 RTT 未进 LSDB？）"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    assert_eq!(
        a.router.next_hop(b.id()).await,
        Some(b.id()),
        "健康直连必须继续作为本机直发首跳，不得被多跳 peer-relay 挤走"
    );
    assert!(
        a.router.has_link(b.id()).await,
        "直连链路必须仍被保有，不能因选路切换被活性超时摘除"
    );
}

/// 中继路径 → 覆盖保留；对端无链路 → 覆盖剔除（§4.1 D-2）。
#[test]
fn routing_overrides_only_carry_relay_paths_with_live_links() {
    let dst = NodeId([1; 8]);
    let relay = NodeId([9; 8]);
    let mut pm = PathManager::with_now_ms(PathConfig::default(), 0);
    // 直连 40ms 太差，中继 20ms + 15ms 惩罚胜出。
    pm.on_probe(dst, PathId::Direct(dst), 40, 0.0);
    pm.mark_validated(dst, PathId::Direct(dst));
    pm.on_probe(dst, PathId::Relay(relay), 20, 0.0);
    pm.mark_validated(dst, PathId::Relay(relay));
    pm.reevaluate(dst);
    assert_eq!(pm.active_path(dst), Some(PathId::Relay(relay)));

    let overrides = pm.routing_overrides();
    assert_eq!(
        overrides.get(&dst),
        Some(&dst),
        "中继路径仍以目的节点为下一跳（物理中继由 HubLink 决定）"
    );

    // 对端链路消失后必须剔除，否则覆盖把流量钉在不存在的路径上。
    assert!(pm.routing_overrides_with(|_| false).is_empty());
    assert_eq!(pm.routing_overrides_with(|id| id == dst).len(), 1);
}
