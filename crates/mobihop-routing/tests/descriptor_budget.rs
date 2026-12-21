//! 描述符体积预算：**构造期裁剪** + **跨帧分片**兜底。
//!
//! 复现的问题：描述符序列化后超过边缘房间 Gossip 单帧上限（`MAX_FRAME` = 1400），
//! 被**整条跳过** ⇒ 对端永远收不到该节点的最新描述符/地址，
//! 表现为「节点反复重启才能连通」。
//!
//! 本文件验证两条出路：
//! - ① 本机描述符在**签名前**按预算裁剪（见 `gossip::budget_tests`）；
//! - ② 他方（已签名、本机无权裁剪）的超大描述符改走**跨帧分片**，
//!   接收端重组后**签名仍可验**、描述符进入 LSDB。

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::{NodeId, MAX_FRAME};
use mobihop_routing::{NeighborEntry, NodeDescriptor, Router};
use mobihop_transport::{LinkConfig, MemoryNetwork};
use tokio::sync::mpsc;

struct TestNode {
    router: Router,
    #[allow(dead_code)]
    data_rx: mpsc::Receiver<Bytes>,
}

impl TestNode {
    fn new() -> Self {
        let identity = IdentityKey::generate();
        let tunnel = TunnelKey::generate();
        let (router, data_rx) = Router::new(identity, tunnel).unwrap();
        Self { router, data_rx }
    }

    fn id(&self) -> NodeId {
        self.router.self_id()
    }
}

/// 造一条带 `count` 条邻居声明的描述符（`count` 大时故意撑爆单帧）。
fn descriptor_with_neighbors(count: u8) -> (NodeId, NodeDescriptor) {
    let id = IdentityKey::generate();
    let tun = TunnelKey::generate();
    let mut desc = NodeDescriptor::new(&id, &tun);
    desc.neighbors = (1..=count)
        .map(|i| NeighborEntry {
            node_id: NodeId([i; 8]),
            rtt_ms: 10 + u32::from(i),
            loss_rate: 0.01 * f64::from(i),
            rtt_min_ms: Some(5),
            jitter_ms: Some(1),
        })
        .collect();
    desc.sign(&id).unwrap();
    (id.node_id(), desc)
}

/// 造一条**故意超大**的描述符（邻居声明撑爆单帧）。
fn oversized_descriptor() -> (NodeId, NodeDescriptor) {
    descriptor_with_neighbors(48)
}

/// ② 超大描述符不再被静默整条丢弃：B 发出的超大描述符必须被 A 重组收到，
/// 且验签通过（LSDB 只接受验签通过的描述符）。
#[tokio::test]
async fn oversized_descriptor_is_delivered_by_fragments() {
    let net = MemoryNetwork::new(1);
    let a = TestNode::new();
    let b = TestNode::new();
    let (la, lb) = net.add_link(a.id(), b.id(), LinkConfig::default());
    a.router.add_link(b.id(), Arc::new(la)).await.unwrap();
    b.router.add_link(a.id(), Arc::new(lb)).await.unwrap();

    let (third_id, big) = oversized_descriptor();
    assert!(
        big.encoded_size() > MAX_FRAME,
        "构造的描述符必须超过单帧上限（{}）",
        big.encoded_size()
    );

    b.router.send_snapshot_to(a.id(), vec![big.clone()]).await;

    // A 必须通过分片拿到 C 的描述符。
    let mut received = None;
    for _ in 0..200 {
        if let Some(desc) = a.router.descriptor(third_id).await {
            received = Some(desc);
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let received = received.expect("A 必须通过跨帧分片收到超大描述符");
    assert_eq!(received.neighbors.len(), big.neighbors.len());
    received.verify().expect("重组后的描述符必须仍能验签");

    assert!(
        b.router.gossip_fragments_sent() > 0,
        "B 必须发出分片帧（而不是整条丢弃）"
    );
    assert!(
        a.router.gossip_fragments_reassembled() > 0,
        "A 必须完成重组"
    );
    assert_eq!(
        b.router.gossip_descriptor_dropped(),
        0,
        "超大描述符不得被静默丢弃"
    );
}

/// 常规尺寸的描述符仍走「整条装帧」路径（不分片、不改变既有行为）。
#[tokio::test]
async fn normal_descriptor_is_not_fragmented() {
    let net = MemoryNetwork::new(1);
    let a = TestNode::new();
    let b = TestNode::new();
    let (la, lb) = net.add_link(a.id(), b.id(), LinkConfig::default());
    a.router.add_link(b.id(), Arc::new(la)).await.unwrap();
    b.router.add_link(a.id(), Arc::new(lb)).await.unwrap();

    let (third_id, small) = descriptor_with_neighbors(2);
    assert!(small.encoded_size() <= MAX_FRAME);

    let before = b.router.gossip_fragments_sent();
    b.router.send_snapshot_to(a.id(), vec![small]).await;
    assert_eq!(
        b.router.gossip_fragments_sent(),
        before,
        "常规描述符不得走分片路径"
    );
    assert_eq!(
        a.router.gossip_fragments_reassembled(),
        0,
        "常规描述符不应触发重组"
    );

    let mut received = None;
    for _ in 0..200 {
        if let Some(desc) = a.router.descriptor(third_id).await {
            received = Some(desc);
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let received = received.expect("常规描述符必须照常送达");
    assert_eq!(received.neighbors.len(), 2);
    received.verify().expect("常规描述符必须能验签");
}
