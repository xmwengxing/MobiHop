//! N3：临时协助结束后的「只断这一台」—— 摘除链路 / LSDB / 入口阻断。
//!
//! 这里验证的是**本机策略**：被拒绝的对端不再能建链、它的帧在解码前被丢弃、
//! 它的描述符从 LSDB 消失且不会被后续 Gossip 重新带回。

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::{encode_frame, encode_msg, Header, MessageType, NodeId};
use mobihop_routing::{GossipMessage, Router};
use mobihop_transport::{LinkConfig, MemoryNetwork};
use tokio::sync::mpsc;
use tokio::time::timeout;

struct TestNode {
    router: Router,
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

fn frame(src: NodeId, dst: NodeId, msg_type: MessageType, payload: &[u8]) -> Bytes {
    let header = Header::new(msg_type, src, dst, 1, payload.len() as u16);
    let mut buf = Vec::new();
    encode_frame(&header, payload, &mut buf).unwrap();
    Bytes::from(buf)
}

async fn wait_until(mut cond: impl FnMut() -> bool) -> bool {
    for _ in 0..100 {
        if cond() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}

/// 先让 A 通过真实 Gossip 知道 B，再「先拒绝、后摘除」：
/// 链路与描述符都必须消失，B 之后的帧在解码前被丢弃，重建链路被拒绝。
#[tokio::test]
async fn block_evict_drops_link_descriptor_and_frames() {
    let net = MemoryNetwork::new(1);
    let mut a = TestNode::new();
    let b = TestNode::new();
    let (la, lb) = net.add_link(a.id(), b.id(), LinkConfig::default());
    a.router.add_link(b.id(), Arc::new(la)).await.unwrap();
    b.router.add_link(a.id(), Arc::new(lb)).await.unwrap();

    // B 用自己的签名描述符发一条 Gossip，让 A 的 LSDB 里真的有它。
    let desc = b.router.descriptor(b.id()).await.expect("B 应有自身描述符");
    let payload = encode_msg(&GossipMessage {
        descriptors: vec![desc],
        fragment: None,
        digest: None,
        need_sync: None,
    })
    .unwrap();
    let gossip = frame(b.id(), a.id(), MessageType::Gossip, &payload);
    // 通过 B 的路由器把 Gossip 帧发给 A（真实链路 + 真实 recv_loop）。
    b.router.send_frame(gossip).await.unwrap();
    assert!(
        wait_until(|| a.router.blocked_peers().is_empty()).await,
        "初始不应有被拒绝对端"
    );
    // LSDB 是异步锁，轮询描述符列表直到 B 出现（最多 2s）。
    let mut learned = false;
    for _ in 0..200 {
        if a.router
            .descriptors()
            .await
            .iter()
            .any(|d| d.node_id == b.id())
        {
            learned = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(learned, "A 应已通过 Gossip 学到 B");

    // 先拒绝：链路还在，但入口必须在解码之前丢弃它的帧并计数。
    a.router.block_peer(b.id());
    assert_eq!(a.router.blocked_peers(), vec![b.id()]);
    let before = a.router.denied_peer();
    let data = frame(b.id(), a.id(), MessageType::Data, b"should-not-arrive");
    b.router.send_frame(data).await.unwrap();
    assert!(
        wait_until(|| a.router.denied_peer().0 > before.0).await,
        "被拒绝对端的帧应计入 denied_peer"
    );
    assert!(
        a.data_rx.try_recv().is_err(),
        "被拒绝对端的 Data 帧不得本地交付"
    );

    // 再摘除：链路 / LSDB / 转发表都不再保留这台设备。
    assert!(a.router.evict(b.id()).await, "应确实移除了链路或描述符");
    assert!(
        a.router.linked_peers().await.is_empty(),
        "摘除后不得残留链路"
    );
    assert!(
        !a.router
            .descriptors()
            .await
            .iter()
            .any(|d| d.node_id == b.id()),
        "摘除后描述符必须从 LSDB 消失"
    );
    assert!(a.router.descriptor(b.id()).await.is_none());

    // 重新建链也必须被拒绝（否则握手会重新打开一条链路）。
    let net2 = MemoryNetwork::new(2);
    let (la2, _lb2) = net2.add_link(a.id(), b.id(), LinkConfig::default());
    let blocked_links_before = a.router.denied_peer().1;
    assert!(
        !a.router.try_add_link(b.id(), Arc::new(la2)).await.unwrap(),
        "被拒绝的对端不得重新建链"
    );
    assert!(a.router.denied_peer().1 > blocked_links_before);
    assert!(a.router.linked_peers().await.is_empty());

    // 解除拒绝：只清策略，不会凭空恢复已摘除的链路 / 描述符。
    assert!(a.router.unblock_peer(b.id()));
    assert!(a.router.blocked_peers().is_empty());
    assert!(!a.router.is_peer_blocked(b.id()));
    assert!(a.router.linked_peers().await.is_empty());
    assert!(a.router.descriptor(b.id()).await.is_none());

    // 未受影响的入站数据仍可本地交付（防止阻断逻辑误伤普通对端）。
    let net3 = MemoryNetwork::new(3);
    let c = TestNode::new();
    let (la3, lb3) = net3.add_link(a.id(), c.id(), LinkConfig::default());
    a.router.add_link(c.id(), Arc::new(la3)).await.unwrap();
    c.router.add_link(a.id(), Arc::new(lb3)).await.unwrap();
    a.router.block_peer(b.id());
    c.router
        .send_frame(frame(c.id(), a.id(), MessageType::Data, b"hello"))
        .await
        .unwrap();
    let got = timeout(Duration::from_secs(2), a.data_rx.recv())
        .await
        .expect("普通对端的帧应到达")
        .expect("通道不应关闭");
    let (header, payload) = mobihop_proto::decode_frame(&got).unwrap();
    assert_eq!(header.msg_type, MessageType::Data);
    assert_eq!(payload, b"hello");
}

/// 只断这一台：A 拒绝 B 后，A 与 C 之间照常互通。
#[tokio::test]
async fn blocking_one_peer_does_not_affect_others() {
    let net = MemoryNetwork::new(1);
    let mut a = TestNode::new();
    let b = TestNode::new();
    let c = TestNode::new();
    for (peer, node) in [(b.id(), &b), (c.id(), &c)] {
        let (la, ln) = net.add_link(a.id(), peer, LinkConfig::default());
        a.router.add_link(peer, Arc::new(la)).await.unwrap();
        node.router.add_link(a.id(), Arc::new(ln)).await.unwrap();
    }
    a.router.block_peer(b.id());
    assert_eq!(a.router.blocked_peers(), vec![b.id()]);
    c.router
        .send_frame(frame(c.id(), a.id(), MessageType::Data, b"from-c"))
        .await
        .unwrap();
    let got = timeout(Duration::from_secs(2), a.data_rx.recv())
        .await
        .expect("C 的帧应到达")
        .expect("通道不应关闭");
    assert_eq!(mobihop_proto::decode_frame(&got).unwrap().1, b"from-c");
}

#[test]
fn lsdb_remove_drops_only_target() {
    use mobihop_routing::{Lsdb, NodeDescriptor};
    let a = IdentityKey::generate();
    let b = IdentityKey::generate();
    let ta = TunnelKey::generate();
    let tb = TunnelKey::generate();
    let mut da = NodeDescriptor::new(&a, &ta);
    da.sign(&a).unwrap();
    let mut db = NodeDescriptor::new(&b, &tb);
    db.sign(&b).unwrap();
    let mut lsdb = Lsdb::new();
    lsdb.insert(da.clone()).unwrap();
    lsdb.insert(db.clone()).unwrap();
    assert!(lsdb.remove(db.node_id));
    assert!(!lsdb.remove(db.node_id));
    assert!(lsdb.contains(da.node_id));
    assert!(!lsdb.contains(db.node_id));
    assert_eq!(lsdb.len(), 1);
}

#[test]
fn blocked_self_is_ignored() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let node = TestNode::new();
        node.router.block_peer(node.id());
        assert!(node.router.blocked_peers().is_empty());
        assert!(!node.router.evict(node.id()).await);
        assert!(!node.router.unblock_peer(node.id()));
    });
}
