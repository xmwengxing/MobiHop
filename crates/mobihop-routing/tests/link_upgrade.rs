//! M4 中继→直连升级：`Router::replace_link` 链路热替换与旧 recv_loop 退出。

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::{encode_frame, Header, MessageType, NodeId};
use mobihop_routing::Router;
use mobihop_transport::{LinkConfig, MemoryNetwork, PeerLink};
use tokio::sync::mpsc;
use tokio::time::timeout;

struct TestNode {
    router: Router,
    #[allow(dead_code)]
    data_rx: mpsc::Receiver<Bytes>,
}

impl TestNode {
    fn new() -> Self {
        let identity = IdentityKey::generate();
        let tunnel = TunnelKey::generate();
        let (router, data_rx) = Router::new(
            IdentityKey::from_bytes(&identity.to_bytes()),
            TunnelKey::from_bytes(tunnel.to_bytes()),
        )
        .unwrap();
        Self { router, data_rx }
    }

    fn id(&self) -> NodeId {
        self.router.self_id()
    }
}

fn frame(src: NodeId, dst: NodeId, payload: &[u8]) -> Bytes {
    let header = Header::new(MessageType::Data, src, dst, 1, payload.len() as u16);
    let mut buf = Vec::new();
    encode_frame(&header, payload, &mut buf).unwrap();
    Bytes::from(buf)
}

/// 跳过 add_link 触发的 Gossip 泛洪，只取 Data 帧。
async fn recv_data(link: &dyn PeerLink) -> Vec<u8> {
    for _ in 0..10 {
        let f = timeout(Duration::from_secs(2), link.recv())
            .await
            .expect("应收到帧")
            .expect("链路不应关闭");
        if let Ok((h, p)) = mobihop_proto::decode_frame(&f) {
            if h.msg_type == MessageType::Data {
                return p.to_vec();
            }
        }
    }
    panic!("未收到 Data 帧");
}

#[tokio::test]
async fn replace_link_switches_traffic_to_new_link() {
    let net = MemoryNetwork::new(11);
    let a = TestNode::new();
    let b = TestNode::new();

    // 第一次建链（模拟经中继的链路）。
    let (l1a, _l1b) = net.add_link(a.id(), b.id(), LinkConfig::default());
    a.router.add_link(b.id(), Arc::new(l1a)).await.unwrap();
    assert_eq!(a.router.link_count().await, 1);

    // 第二次建链（模拟打洞成功后新地址直连），替换。
    // MemoryNetwork 对同一 (a,b) 会覆盖 inbox，旧链路的 rx 随即失效。
    let (l2a, l2b) = net.add_link(a.id(), b.id(), LinkConfig::default());
    a.router.replace_link(b.id(), Arc::new(l2a)).await.unwrap();
    assert_eq!(a.router.link_count().await, 1, "替换不应产生重复链路");

    a.router
        .set_path_overrides(HashMap::from([(b.id(), b.id())]))
        .await;
    a.router
        .send_frame(frame(a.id(), b.id(), b"via-direct"))
        .await
        .unwrap();

    assert_eq!(recv_data(&l2b).await, b"via-direct", "帧必须走新链路");
}

#[tokio::test]
async fn old_recv_loop_exit_does_not_remove_replacement_link() {
    let net = MemoryNetwork::new(12);
    let a = TestNode::new();
    let b = TestNode::new();

    let (l1a, _l1b) = net.add_link(a.id(), b.id(), LinkConfig::default());
    a.router.add_link(b.id(), Arc::new(l1a)).await.unwrap();
    let (l2a, _l2b) = net.add_link(a.id(), b.id(), LinkConfig::default());
    a.router.replace_link(b.id(), Arc::new(l2a)).await.unwrap();

    // 给旧 recv_loop 一点时间处理「链路关闭 + 代次变更」，它不得误删新链路。
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        a.router.link_count().await,
        1,
        "旧 recv_loop 退出时不得 remove_peer 误删新链路"
    );
    assert!(a.router.has_link(b.id()).await);
}

#[tokio::test]
async fn repeated_add_link_keeps_single_link_and_single_processing() {
    let net = MemoryNetwork::new(13);
    let a = TestNode::new();
    let b = TestNode::new();

    let (l1a, _l1b) = net.add_link(a.id(), b.id(), LinkConfig::default());
    a.router.add_link(b.id(), Arc::new(l1a)).await.unwrap();
    let (l2a, l2b) = net.add_link(a.id(), b.id(), LinkConfig::default());
    a.router.add_link(b.id(), Arc::new(l2a)).await.unwrap();

    a.router
        .set_path_overrides(HashMap::from([(b.id(), b.id())]))
        .await;
    a.router
        .send_frame(frame(a.id(), b.id(), b"once"))
        .await
        .unwrap();

    assert_eq!(recv_data(&l2b).await, b"once");
    assert_eq!(a.router.link_count().await, 1);
    // 不应有第二个 Data 帧被重复投递（Gossip 泛洪帧不算，旧循环应已退出）。
    let duplicate = timeout(Duration::from_millis(150), async {
        loop {
            let f = l2b.recv().await.expect("链路不应关闭");
            if let Ok((h, _)) = mobihop_proto::decode_frame(&f) {
                if h.msg_type == MessageType::Data {
                    return true;
                }
            }
        }
    })
    .await
    .is_ok();
    assert!(!duplicate, "替换后不得出现双 recv_loop 重复投递 Data 帧");
}
