//! M2 路由集成验收：三节点中继（B 不可解密）、10 节点 20% 丢包 5s 收敛、
//! 链路故障重路由、TTL 断环。基于种子化 MemoryNetwork + 异步 Router。
//!
//! 另三个必测场景（forged_descriptor_rejected / unilateral_edge_rejected /
//! partition_lease_expiry）由 lsdb.rs 单测以可控时钟覆盖。

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use mobihop_crypto::aead::TAG_LEN;
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_crypto::session::{establish_session, Session};
use mobihop_proto::{decode_frame, encode_frame, Flags, Header, MessageType, NodeId};
use mobihop_routing::Router;
use mobihop_transport::{LinkConfig, MemoryNetwork};
use tokio::sync::mpsc;
use tokio::time::Instant;

struct TestNode {
    tunnel: TunnelKey,
    router: Router,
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
        Self {
            tunnel,
            router,
            data_rx,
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

/// P2.11 §7：配置中继链路无业务时不能被普通邻居的通用活性超时摘除；
/// 非粘性链路仍应按原语义超时。用 100% 丢包模拟「中继静默但链路还在」。
#[tokio::test]
async fn sticky_relay_link_survives_generic_liveness_timeout() {
    let net = MemoryNetwork::new(11);
    let a = TestNode::new();
    let sticky_peer = TestNode::new();
    let ordinary_peer = TestNode::new();
    let dead = LinkConfig {
        loss_rate: 1.0,
        ..LinkConfig::default()
    };

    connect(&net, &a, &sticky_peer, dead.clone()).await;
    connect(&net, &a, &ordinary_peer, dead).await;
    a.router.mark_link_sticky(sticky_peer.id()).await;

    // 通用活性预算已由 RD21.21 调整为 15s；轮询等待普通邻居摘除（留足维护 tick 与调度余量）。
    let deadline = Instant::now() + Duration::from_secs(18);
    while Instant::now() < deadline && a.router.has_link(ordinary_peer.id()).await {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        a.router.has_link(sticky_peer.id()).await,
        "配置中继链路必须豁免通用 15s 活性摘除"
    );
    assert!(
        !a.router.has_link(ordinary_peer.id()).await,
        "普通邻居仍必须在 15s 活性超时后摘除（证明测试不是空转）"
    );
}

async fn wait_route(router: &Router, dst: NodeId, next: NodeId) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if router.tables().next_hop(dst) == Some(next) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("路由 {dst} 经 {next} 未在 5s 内收敛");
}

async fn wait_route_any(router: &Router, dst: NodeId) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if router.tables().next_hop(dst).is_some() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("路由 {dst} 未在 5s 内收敛");
}

/// 源节点加密一个 Data 帧（AAD 用规范化头部，中继不变）。
fn encrypt_frame(sess: &mut Session, src: NodeId, dst: NodeId, ttl: u8, plaintext: &[u8]) -> Bytes {
    let counter = sess.send_counter();
    let payload_len = (plaintext.len() + TAG_LEN) as u16;
    let header = Header::new(MessageType::Data, src, dst, counter, payload_len)
        .with_ttl(ttl)
        .with_flags(Flags::empty().with_encrypted(true));
    let aad = header.aad_bytes().unwrap();
    let (ret_counter, ciphertext) = sess.encrypt(&aad, plaintext).unwrap();
    assert_eq!(ret_counter, counter);
    let mut buf = Vec::new();
    encode_frame(&header, &ciphertext, &mut buf).unwrap();
    Bytes::from(buf)
}

fn decrypt_frame(sess: &mut Session, frame: &[u8]) -> Vec<u8> {
    let (header, payload) = decode_frame(frame).unwrap();
    let aad = header.aad_bytes().unwrap();
    sess.decrypt(header.counter, &aad, payload).unwrap()
}

#[tokio::test]
async fn three_node_relay() {
    // 虚拟时钟：收敛/活性按协议时间推进，结果与 CI runner 速度无关。
    tokio::time::pause();
    let net = MemoryNetwork::new(42);
    let a = TestNode::new();
    let mut b = TestNode::new();
    let mut c = TestNode::new();
    connect(&net, &a, &b, LinkConfig::default()).await;
    connect(&net, &b, &c, LinkConfig::default()).await;
    wait_route(&a.router, c.id(), b.id()).await;
    wait_route(&c.router, a.id(), b.id()).await;

    let network_id = b"mobihop-m2";
    let psk = [7u8; 32];
    // A-C 端到端会话（中继 B 不参与）。
    let (mut a_sess, mut c_sess) =
        establish_session(network_id, &psk, &psk, &a.tunnel, &c.tunnel).unwrap();
    // B 仅与 A 有会话，持有的是 A-B 密钥，而非 A-C 密钥。
    let (_, mut b_sess) = establish_session(network_id, &psk, &psk, &a.tunnel, &b.tunnel).unwrap();

    let plaintext = b"top secret: relay must not read this";
    let frame = encrypt_frame(&mut a_sess, a.id(), c.id(), 16, plaintext);
    let (hdr, ciphertext) = decode_frame(&frame).unwrap();
    let aad = hdr.aad_bytes().unwrap();
    let counter = hdr.counter;
    let ciphertext = ciphertext.to_vec();

    a.router.send_frame(frame).await.unwrap();

    let received = tokio::time::timeout(Duration::from_secs(2), c.data_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let (rhdr, _) = decode_frame(&received).unwrap();
    assert!(rhdr.flags.relayed(), "过境帧应置 Relayed 标志");
    assert_eq!(rhdr.ttl, 15, "经一跳中继 TTL 减 1");
    assert_eq!(decrypt_frame(&mut c_sess, &received), plaintext);

    assert!(b.data_rx.try_recv().is_err(), "中继 B 不得本地交付过境帧");
    assert!(
        b_sess.decrypt(counter, &aad, &ciphertext).is_err(),
        "B 无 A-C 会话密钥，不可解密"
    );
}

#[tokio::test]
async fn ten_node_loss20_converge_under_5s() {
    tokio::time::pause();
    let net = MemoryNetwork::new(2024);
    let nodes: Vec<TestNode> = (0..10).map(|_| TestNode::new()).collect();
    let cfg = LinkConfig {
        loss_rate: 0.2,
        ..Default::default()
    };
    // 环拓扑 + 一条弦，20% 丢包。
    for i in 0..10 {
        let j = (i + 1) % 10;
        connect(&net, &nodes[i], &nodes[j], cfg.clone()).await;
    }
    connect(&net, &nodes[0], &nodes[5], cfg.clone()).await;

    let start = Instant::now();
    let deadline = start + Duration::from_secs(5);
    loop {
        let converged = nodes.iter().all(|n| {
            nodes
                .iter()
                .filter(|o| o.id() != n.id())
                .all(|o| n.router.tables().next_hop(o.id()).is_some())
        });
        if converged {
            assert!(start.elapsed() < Duration::from_secs(5), "须在 5s 内收敛");
            break;
        }
        if Instant::now() >= deadline {
            for (i, n) in nodes.iter().enumerate() {
                let missing: Vec<usize> = nodes
                    .iter()
                    .enumerate()
                    .filter(|(j, o)| *j != i && n.router.tables().next_hop(o.id()).is_none())
                    .map(|(j, _)| j)
                    .collect();
                eprintln!(
                    "node {i} id={} known={} links={} missing={missing:?}",
                    n.id(),
                    n.router.known_nodes().await,
                    n.router.link_count().await
                );
            }
            panic!("10 节点 20% 丢包未在 5s 内收敛");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn link_failure_reroute() {
    tokio::time::pause();
    let net = MemoryNetwork::new(7);
    let a = TestNode::new();
    let b = TestNode::new();
    let c = TestNode::new();
    let d = TestNode::new();
    // 两条路径：A-B-C 与 A-D-C。
    connect(&net, &a, &b, LinkConfig::default()).await;
    connect(&net, &b, &c, LinkConfig::default()).await;
    connect(&net, &a, &d, LinkConfig::default()).await;
    connect(&net, &d, &c, LinkConfig::default()).await;
    wait_route_any(&a.router, c.id()).await;

    let first = a.router.tables().next_hop(c.id()).unwrap();
    let other = if first == b.id() { d.id() } else { b.id() };
    // 故障：断开 A 与当前下一跳的链路（活性超时后摘除邻居并重路由）。
    net.set_failed(a.id(), first, true);
    wait_route(&a.router, c.id(), other).await;
}

#[tokio::test]
async fn ttl_drop_breaks_loop() {
    tokio::time::pause();
    let net = MemoryNetwork::new(99);
    let a = TestNode::new();
    let b = TestNode::new();
    let mut c = TestNode::new();
    connect(&net, &a, &b, LinkConfig::default()).await;
    connect(&net, &b, &c, LinkConfig::default()).await;
    wait_route(&a.router, c.id(), b.id()).await;
    wait_route(&c.router, a.id(), b.id()).await;

    let psk = [9u8; 32];
    let (mut a_sess, mut c_sess) =
        establish_session(b"mobihop-m2", &psk, &psk, &a.tunnel, &c.tunnel).unwrap();

    // TTL=1：到中继 B 即丢弃，C 收不到（断环）。
    let f1 = encrypt_frame(&mut a_sess, a.id(), c.id(), 1, b"ttl1");
    a.router.send_frame(f1).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(c.data_rx.try_recv().is_err(), "TTL=1 帧应在中继 B 被丢弃");

    // TTL=2：B 中继减 1，C 收到并解密。
    let f2 = encrypt_frame(&mut a_sess, a.id(), c.id(), 2, b"ttl2");
    a.router.send_frame(f2).await.unwrap();
    let received = tokio::time::timeout(Duration::from_secs(2), c.data_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let (rhdr, _) = decode_frame(&received).unwrap();
    assert_eq!(rhdr.ttl, 1, "经一跳中继 TTL 减 1");
    assert_eq!(decrypt_frame(&mut c_sess, &received), b"ttl2");
}
