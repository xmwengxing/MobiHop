//! M6 生产接线：Router 入站准入钩子 / Path Manager 选路覆盖 / Exit Node 解析。
//!
//! 这些测试验证「接线本身真的生效」：未设置 filter 时行为与 M3–M5 一致；
//! 设置了 filter 后未准入的帧确实被丢弃；path override 确实改变转发下一跳。

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::{encode_frame, Header, MessageType, NodeId};
use mobihop_routing::{MessageTypeIngress, Router};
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

fn nid(v: u8) -> NodeId {
    NodeId([v; 8])
}

/// 未设置 filter：行为不变，Data 帧正常本地交付。
#[tokio::test]
async fn no_filter_preserves_legacy_delivery() {
    let net = MemoryNetwork::new(1);
    let a = TestNode::new();
    let mut b = TestNode::new();
    let (la, lb) = net.add_link(a.id(), b.id(), LinkConfig::default());
    a.router.add_link(b.id(), Arc::new(la)).await.unwrap();
    b.router.add_link(a.id(), Arc::new(lb)).await.unwrap();
    a.router
        .set_path_overrides(HashMap::from([(b.id(), b.id())]))
        .await;

    a.router
        .send_frame(frame(a.id(), b.id(), MessageType::Data, b"hello"))
        .await
        .unwrap();

    let got = timeout(Duration::from_secs(2), b.data_rx.recv())
        .await
        .expect("应收到帧")
        .expect("通道不应关闭");
    let (header, payload) = mobihop_proto::decode_frame(&got).unwrap();
    assert_eq!(header.msg_type, MessageType::Data);
    assert_eq!(payload, b"hello");
    assert_eq!(b.router.ingress_dropped(), 0);
}

/// 设置 filter 后，未准入的业务帧被丢弃并计数；Gossip 等被允许的帧不受影响。
#[tokio::test]
async fn ingress_filter_blocks_disallowed_frames() {
    let net = MemoryNetwork::new(2);
    let a = TestNode::new();
    let mut b = TestNode::new();
    let (la, lb) = net.add_link(a.id(), b.id(), LinkConfig::default());
    a.router.add_link(b.id(), Arc::new(la)).await.unwrap();
    b.router.add_link(a.id(), Arc::new(lb)).await.unwrap();
    a.router
        .set_path_overrides(HashMap::from([(b.id(), b.id())]))
        .await;

    // 只放行 Gossip；Data / Handshake / RelayMgmt 等业务帧一律拒绝。
    let filter = Arc::new(MessageTypeIngress::new(vec![MessageType::Gossip]));
    b.router.set_ingress_filter(filter.clone());

    a.router
        .send_frame(frame(a.id(), b.id(), MessageType::Data, b"blocked"))
        .await
        .unwrap();

    // 等待 B 侧 recv_loop 处理完这一帧。
    for _ in 0..50 {
        if b.router.ingress_dropped() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(b.router.ingress_dropped() >= 1, "未准入帧必须被丢弃并计数");
    assert!(filter.dropped_count() >= 1);
    assert!(
        b.data_rx.try_recv().is_err(),
        "被拒绝的 Data 帧不得本地交付"
    );

    // 清除 filter 后恢复。
    b.router.clear_ingress_filter();
    a.router
        .send_frame(frame(a.id(), b.id(), MessageType::Data, b"allowed"))
        .await
        .unwrap();
    let got = timeout(Duration::from_secs(2), b.data_rx.recv())
        .await
        .expect("清除 filter 后应恢复")
        .expect("通道不应关闭");
    let (_, payload) = mobihop_proto::decode_frame(&got).unwrap();
    assert_eq!(payload, b"allowed");
}

/// P2.10b：Handshake 与其它帧的发送通道**分开计数**。
///
/// 背景：总计数 `sent_direct` 会把「发给中继节点自身的 RelayMgmt 心跳」计成直连
/// （下一跳==目的），于是 `直连 12 / 经中继 19` 无法回答「Init 走了哪条路」。
/// 这里断言 Handshake 计数只随 Handshake 帧变化，且能区分直连/经中继。
#[tokio::test]
async fn handshake_channel_counters_split_by_message_type() {
    let net = MemoryNetwork::new(4);
    let a = TestNode::new();
    let b = TestNode::new();
    let relay = TestNode::new();

    let (lab, _lba) = net.add_link(a.id(), b.id(), LinkConfig::default());
    let (lar, lra) = net.add_link(a.id(), relay.id(), LinkConfig::default());
    a.router.add_link(b.id(), Arc::new(lab)).await.unwrap();
    a.router.add_link(relay.id(), Arc::new(lar)).await.unwrap();
    relay.router.add_link(a.id(), Arc::new(lra)).await.unwrap();

    // ① 直连 Handshake（覆盖下一跳为 B 自己 = 「直连」；与生产 PathManager 同路径）。
    a.router
        .set_path_overrides(HashMap::from([(b.id(), b.id())]))
        .await;
    a.router
        .send_frame(frame(a.id(), b.id(), MessageType::Handshake, b"init"))
        .await
        .unwrap();
    assert_eq!(a.router.handshake_channel_counters(), (1, 0));

    // ② 经中继 Handshake（覆盖下一跳为 relay）。
    a.router
        .set_path_overrides(HashMap::from([
            (b.id(), relay.id()),
            (relay.id(), relay.id()),
        ]))
        .await;
    a.router
        .send_frame(frame(a.id(), b.id(), MessageType::Handshake, b"init2"))
        .await
        .unwrap();
    assert_eq!(a.router.handshake_channel_counters(), (1, 1));

    // ③ 发往中继自身的 Data 帧：总计数算「直连」，但**不得**污染 Handshake 计数。
    a.router
        .send_frame(frame(a.id(), relay.id(), MessageType::Data, b"mgmt"))
        .await
        .unwrap();
    assert_eq!(a.router.link_selection_counters(), (2, 1));
    assert_eq!(
        a.router.handshake_channel_counters(),
        (1, 1),
        "非 Handshake 帧不得计入握手通道"
    );

    // ④ 中继侧确实进了 `relay_frame`（此前入口计数只定义不递增，恒为 0）。
    let entry = timeout(Duration::from_secs(2), async {
        loop {
            if relay.router.relay_entry_counters().0 > 0 {
                break relay.router.relay_entry_counters().0;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("过境 Handshake 必须进入 relay_frame");
    assert!(entry >= 1);
}

/// Path Manager 选路覆盖确实改变帧的下一跳（而非仅记录状态）。
#[tokio::test]
async fn path_override_redirects_frame_to_chosen_next_hop() {
    let net = MemoryNetwork::new(3);
    let a = TestNode::new();
    let b = TestNode::new();
    let c = TestNode::new();
    let dst = nid(0xDD);

    // A 分别有到 B、C 的链路；B/C 侧各持接收端。
    let (lab, lba) = net.add_link(a.id(), b.id(), LinkConfig::default());
    let (lac, lca) = net.add_link(a.id(), c.id(), LinkConfig::default());
    a.router.add_link(b.id(), Arc::new(lab)).await.unwrap();
    a.router.add_link(c.id(), Arc::new(lac)).await.unwrap();

    // 覆盖：到 dst 的下一跳强制为 C。
    a.router
        .set_path_overrides(HashMap::from([(dst, c.id())]))
        .await;
    assert_eq!(a.router.path_overrides_len().await, 1);

    a.router
        .send_frame(frame(a.id(), dst, MessageType::Data, b"via-c"))
        .await
        .unwrap();

    // C 侧先收到 add_link 触发的 Gossip 泛洪，需跳过控制帧再断言业务帧。
    let payload = timeout(Duration::from_secs(2), async {
        loop {
            let f = lca.recv().await.expect("链路不应关闭");
            let is_data = mobihop_proto::decode_frame(&f).unwrap().0.msg_type == MessageType::Data;
            if is_data {
                break mobihop_proto::decode_frame(&f).unwrap().1.to_vec();
            }
        }
    })
    .await
    .expect("覆盖的下一跳 C 应收到 Data 帧");
    assert_eq!(payload, b"via-c");

    // B 侧同样会收到 Gossip，但不应收到 Data 帧。
    let b_received_data = timeout(Duration::from_millis(200), async {
        loop {
            let f = lba.recv().await.expect("链路不应关闭");
            let (h, _) = mobihop_proto::decode_frame(&f).unwrap();
            if h.msg_type == MessageType::Data {
                return true;
            }
        }
    })
    .await
    .is_ok();
    assert!(!b_received_data, "未选中的下一跳 B 不应收到 Data 帧");

    // 清除覆盖后不再有到 dst 的路由（除非 Gossip 收敛出路径）。
    a.router.set_path_overrides(HashMap::new()).await;
    assert_eq!(a.router.path_overrides_len().await, 0);
}

/// Exit Node：mesh 内目的按 LPM，非 mesh 目的走出口节点。
#[tokio::test]
async fn resolve_or_exit_prefers_mesh_then_exit_node() {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let (router, _rx) = Router::new(identity, tunnel).unwrap();
    let self_id = router.self_id();
    let exit = nid(0xEE);

    router
        .set_virtual_ips(Some("10.88.0.1".parse().unwrap()), None)
        .await
        .unwrap();
    // 宣告虚拟网段，使 10.88.0.9 落进 mesh 内 LPM（虚拟 IP 本身只是 /32 主机路由）。
    router
        .advertise_subnets(vec!["10.88.0.0/24".parse().unwrap()])
        .await
        .unwrap();
    assert_eq!(router.exit_node(), None);
    assert_eq!(
        router.resolve_or_exit("8.8.8.8".parse().unwrap()),
        None,
        "未配置 Exit Node 时非 mesh 目的无路由"
    );

    router.set_exit_node(Some(exit));
    assert_eq!(router.exit_node(), Some(exit));
    assert_eq!(
        router.resolve_or_exit("10.88.0.9".parse().unwrap()),
        Some(self_id),
        "mesh 内目的仍按 LPM"
    );
    assert_eq!(
        router.resolve_or_exit("8.8.8.8".parse().unwrap()),
        Some(exit),
        "非 mesh 目的应导向 Exit Node"
    );

    router.set_exit_node(None);
    assert_eq!(router.resolve_or_exit("8.8.8.8".parse().unwrap()), None);
}
