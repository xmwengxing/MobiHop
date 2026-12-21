//! H0-2：**真实丢包率进 LSDB** 与**单调时钟**的集成回归。
//!
//! 背景（第三方审计 BUG-02）：`sync_neighbors()` 把 `loss_rate` 硬编码成 `0.0`，
//! Dijkstra 因此把「30% 丢包的直连边」当零成本边；而邻居声明又只在建链/摘链时
//! 重签，测量值再准也进不了 LSDB。两条一起修后，本文件锁住三件事：
//!
//! 1. 本机描述符里的 `loss_rate` 来自 Ping/Pong 实测窗口，而不是常量 0；
//! 2. 丢包边被算进代价后，Dijkstra 会选 2 跳中继而不是那条丢包直连；
//! 3. 未测出 RTT 的边不会退化成 0 成本（`MIN_EDGE_RTT_MS`）。
//!
//! 统计口径：丢包窗口是 20 个 tick（4s），30% 丢包下单窗口的实测值有
//! ≈0.10 的标准差，所以这里**轮询等待**首个「实测值跨阈值」的窗口，而不是在
//! 任意时刻点采样一次（那会变成概率性测试）。

use std::sync::Arc;
use std::time::Duration;

use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::NodeId;
use mobihop_routing::router::LOSS_MIN_SAMPLES;
use mobihop_routing::Router;
use mobihop_transport::{LinkConfig, MemoryNetwork};
use tokio::sync::mpsc;
use tokio::time::Instant;

struct TestNode {
    router: Router,
    _data_rx: mpsc::Receiver<bytes::Bytes>,
}

impl TestNode {
    fn new() -> Self {
        let identity = IdentityKey::generate();
        let tunnel = TunnelKey::generate();
        let (router, data_rx) = Router::new(identity, tunnel).unwrap();
        Self {
            router,
            _data_rx: data_rx,
        }
    }

    fn id(&self) -> NodeId {
        self.router.self_id()
    }

    /// 本机描述符里声明的某邻居条目（`None` = 未声明该邻居）。
    async fn declared_neighbor(&self, peer: NodeId) -> Option<(u32, f64)> {
        let desc = self.router.descriptor(self.id()).await.expect("本机描述符");
        desc.neighbors
            .iter()
            .find(|n| n.node_id == peer)
            .map(|n| (n.rtt_ms, n.loss_rate))
    }
}

async fn connect(net: &MemoryNetwork, a: &TestNode, b: &TestNode, cfg: LinkConfig) {
    let (link_a, link_b) = net.add_link(a.id(), b.id(), cfg);
    a.router.add_link(b.id(), Arc::new(link_a)).await.unwrap();
    b.router.add_link(a.id(), Arc::new(link_b)).await.unwrap();
}

fn clean() -> LinkConfig {
    LinkConfig::default()
}

fn lossy() -> LinkConfig {
    LinkConfig {
        loss_rate: 0.3,
        ..LinkConfig::default()
    }
}

#[tokio::test]
async fn measured_loss_enters_lsdb_and_diverts_next_hop() {
    let net = MemoryNetwork::new(37);
    let a = TestNode::new();
    let r = TestNode::new();
    let b = TestNode::new();

    // A–B 直连 30% 丢包；A–R–B 干净（2 跳）。
    connect(&net, &a, &b, lossy()).await;
    connect(&net, &a, &r, clean()).await;
    connect(&net, &r, &b, clean()).await;

    let deadline = Instant::now() + Duration::from_secs(20);
    let mut last_loss = 0.0;
    let mut last_hops = Vec::new();
    loop {
        if let Some((_rtt, loss)) = a.declared_neighbor(b.id()).await {
            last_loss = loss;
            // 阈值：0.1（30% 均值 0.3、单窗口标准差 ≈0.10，留 2σ 余量）。
            // 丢包 0.1 已让边权多出 50ms > 中继惩罚 15ms/跳。
            if loss > 0.1 {
                last_hops.push(a.router.next_hop(b.id()).await);
                if a.router.next_hop(b.id()).await == Some(r.id()) {
                    break;
                }
            }
        }
        assert!(
            Instant::now() < deadline,
            "20s 内丢包率没进 LSDB 或未改道：last_loss={last_loss}, hops={last_hops:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // 1) 丢包率进 LSDB（不是恒为 0 的常量）。
    let (_, loss) = a.declared_neighbor(b.id()).await.expect("B 应被声明为邻居");
    assert!(loss > 0.1, "30% 丢包链路的声明值必须反映实测，实际 {loss}");
    assert!(loss <= 1.0, "丢包率必须落在 [0,1]：{loss}");

    // 2) 干净链路的声明值为 0（证明字段是测量驱动，不是全局常量）。
    let (_, clean_loss) = a.declared_neighbor(r.id()).await.expect("R 应被声明为邻居");
    assert_eq!(clean_loss, 0.0, "零丢包链路应声明 0.0");

    // 3) Dijkstra 改走 2 跳中继：丢包边的代价（≈0.3×500）远大于两跳中继惩罚。
    assert_eq!(
        a.router.next_hop(b.id()).await,
        Some(r.id()),
        "丢包直连边必须被 2 跳中继取代（否则 H0-2 只是把数字写进了 LSDB）"
    );

    // 4) 未测出 RTT 的边不退化：所有声明的 rtt 都 ≥1（`MIN_EDGE_RTT_MS`）。
    for peer in [b.id(), r.id(), a.id()] {
        if let Some((rtt, _)) = a.declared_neighbor(peer).await {
            assert!(rtt >= 1, "声明的 RTT 不能是 0（零成本边）：{peer} → {rtt}");
        }
    }
}

/// 丢包窗口填满后，`link_qualities()` 的样本数应与窗口长度一致（可观测面同步）。
#[tokio::test]
async fn loss_samples_become_trustworthy_after_window_fills() {
    let net = MemoryNetwork::new(41);
    let a = TestNode::new();
    let b = TestNode::new();
    connect(&net, &a, &b, clean()).await;

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let samples = a.router.loss_samples(b.id()).await;
        if samples >= LOSS_MIN_SAMPLES {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "15s 内丢包窗口未达到 LOSS_MIN_SAMPLES：samples={samples}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let qualities = a.router.link_qualities().await;
    let q = qualities.get(&b.id()).expect("应有 B 的实测快照");
    assert_eq!(q.loss_rate, 0.0, "干净链路丢包率应为 0");
    assert!(q.samples >= LOSS_MIN_SAMPLES);
}
