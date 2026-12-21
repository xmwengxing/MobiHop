//! H2（ADR-0016 策略 A）：控制面帧也要按对端线速版本编码。
//!
//! 混合版本集群的收敛完全依赖控制面互通：旧节点（v1）会在**头部版本校验**处丢掉
//! 所有 v2 帧（连载荷都不解析），所以新节点只要把 Gossip/Ping 一律写成 v2，旧节点
//! 就永远拿不到描述符、也就永远没有路由 —— 会话层的降级再正确也用不上。
//!
//! 这里锁定两条契约：
//! 1. `Router` 从**能解码**的入站帧学习对端版本（v1 头部此时已过保留字节校验）；
//! 2. 学到之后，本机发出的控制帧真的降级成 v1（用「对端反过来也学到 v1」间接证明 ——
//!    Ping/Pong 是双向的，A 用 v1 发给 B，B 才会把 A 记成 v1）。

use std::sync::Arc;
use std::time::Duration;

use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::{
    encode_frame, Flags, Header, MessageType, NodeId, Ping, LEGACY_VERSION, VERSION,
};
use mobihop_routing::Router;
use mobihop_transport::{LinkConfig, MemoryNetwork};
use tokio::sync::mpsc;

struct TestNode {
    router: Router,
    _data_rx: mpsc::Receiver<bytes::Bytes>,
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
        Self {
            router,
            _data_rx: data_rx,
        }
    }

    fn id(&self) -> NodeId {
        self.router.self_id()
    }
}

fn ping_frame(src: NodeId, dst: NodeId, version: u8) -> bytes::Bytes {
    let payload = mobihop_proto::encode_msg(&Ping {
        timestamp_ms: 1,
        nonce: 1,
    })
    .unwrap();
    let header = Header::new(MessageType::Ping, src, dst, 0, payload.len() as u16)
        .with_version(version)
        .with_flags(Flags::empty().with_ack_req(true));
    let mut buf = Vec::new();
    encode_frame(&header, &payload, &mut buf).unwrap();
    bytes::Bytes::from(buf)
}

#[tokio::test]
async fn v1_peer_version_is_learned_and_echoed_back_as_v1() {
    let net = MemoryNetwork::new(7);
    let a = TestNode::new();
    let b = TestNode::new();
    let (link_a, link_b) = net.add_link(a.id(), b.id(), LinkConfig::default());
    a.router.add_link(b.id(), Arc::new(link_a)).await.unwrap();
    b.router.add_link(a.id(), Arc::new(link_b)).await.unwrap();

    assert_eq!(
        a.router.wire_version(b.id()),
        VERSION,
        "未见过对端任何帧时先按当前版本发"
    );

    // B 以 v1 身份发一条 Ping（模拟尚未升级的旧节点）。
    let frame = ping_frame(b.id(), a.id(), LEGACY_VERSION);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        let _ = b.router.send_frame(frame.clone()).await;
        if a.router.wire_version(b.id()) == LEGACY_VERSION {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        a.router.wire_version(b.id()),
        LEGACY_VERSION,
        "能解码的 v1 帧必须让本机把该对端记成 v1"
    );

    // A 的维护循环（200ms 一拍）会向 B 发 Ping；既然 A 已把 B 记成 v1，
    // 那条 Ping 就是 v1，B 反过来也会把 A 记成 v1 —— 双向降级成立。
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if b.router.wire_version(a.id()) == LEGACY_VERSION {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = b
            .router
            .send_frame(ping_frame(b.id(), a.id(), LEGACY_VERSION))
            .await;
    }
    assert_eq!(
        b.router.wire_version(a.id()),
        LEGACY_VERSION,
        "A 学到的 v1 必须体现在它发出的控制帧上（否则 B 不会把 A 记成 v1）"
    );
}
