//! M3 会话管理集成测试（内存链路，无需 TUN/管理员）：
//! 双向交付、错误 PSK 拒绝、同时发起破对称、三节点中继端节点解密、身份绑定拒绝冒充。

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_crypto::session::{
    initiator_key_material_hybrid, initiator_key_material_with_confirm,
    responder_from_key_material_with_confirm, HandshakeInitiator, HandshakeResponder,
};
use mobihop_dataplane::SessionManager;
use mobihop_proto::{
    decode_frame_exact, decode_msg, encode_frame, encode_msg, HandshakeMsg, Header, MessageType,
    NodeId,
};
use mobihop_routing::Router;
use mobihop_transport::{LinkConfig, MemoryNetwork};
use tokio::sync::mpsc;

const NET: [u8; 32] = [7u8; 32];
const PSK: [u8; 32] = [9u8; 32];

struct TestNode {
    router: Router,
    sessions: SessionManager,
    tun_rx: mpsc::Receiver<Bytes>,
    tunnel: TunnelKey,
}

impl TestNode {
    fn new(psk: [u8; 32]) -> Self {
        let identity = IdentityKey::generate();
        let tunnel = TunnelKey::generate();
        let (router, mut data_rx) =
            Router::new(identity, TunnelKey::from_bytes(tunnel.to_bytes())).unwrap();
        let (tun_tx, tun_rx) = mpsc::channel(256);
        let sessions = SessionManager::spawn(
            router.clone(),
            TunnelKey::from_bytes(tunnel.to_bytes()),
            NET,
            psk,
            tun_tx,
        );
        let s = sessions.clone();
        tokio::spawn(async move {
            while let Some(frame) = data_rx.recv().await {
                s.inbound(frame);
            }
        });
        Self {
            router,
            sessions,
            tun_rx,
            tunnel,
        }
    }

    fn id(&self) -> NodeId {
        self.router.self_id()
    }
}

async fn connect(net: &MemoryNetwork, a: &TestNode, b: &TestNode) {
    let (la, lb) = net.add_link(a.id(), b.id(), LinkConfig::default());
    a.router.add_link(b.id(), Arc::new(la)).await.unwrap();
    b.router.add_link(a.id(), Arc::new(lb)).await.unwrap();
}

async fn wait_route(router: &Router, dst: NodeId) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if router.tables().next_hop(dst).is_some() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("路由 {dst} 未在 5s 内收敛");
}

async fn recv_packet(rx: &mut mpsc::Receiver<Bytes>) -> Bytes {
    tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("packet timeout")
        .expect("channel closed")
}

async fn wait_descriptor(router: &Router, dst: NodeId) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if router.descriptor(dst).await.is_some() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("描述符 {dst} 未在 5s 内收敛");
}

async fn recv_handshake(rx: &mut mpsc::Receiver<Bytes>) -> HandshakeMsg {
    loop {
        let frame = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("handshake timeout")
            .expect("channel closed");
        let (header, payload) = decode_frame_exact(&frame).expect("bad frame");
        if header.msg_type == MessageType::Handshake {
            return decode_msg(payload).expect("bad handshake payload");
        }
    }
}

async fn send_handshake(router: &Router, src: NodeId, dst: NodeId, msg: &HandshakeMsg) {
    let payload = encode_msg(msg).unwrap();
    let header = Header::new(MessageType::Handshake, src, dst, 0, payload.len() as u16);
    let mut buf = Vec::new();
    encode_frame(&header, &payload, &mut buf).unwrap();
    router.send_frame(Bytes::from(buf)).await.unwrap();
}
#[tokio::test]
async fn session_establishes_and_delivers_bidirectional() {
    let net = MemoryNetwork::new(1);
    let a = TestNode::new(PSK);
    let mut b = TestNode::new(PSK);
    connect(&net, &a, &b).await;
    wait_route(&a.router, b.id()).await;
    wait_route(&b.router, a.id()).await;

    a.sessions
        .outbound(b.id(), Bytes::from_static(b"ping-payload"))
        .await;
    let got = recv_packet(&mut b.tun_rx).await;
    assert_eq!(&got[..], b"ping-payload");

    b.sessions
        .outbound(a.id(), Bytes::from_static(b"pong-payload"))
        .await;
    let mut a_rx = a.tun_rx;
    let got = recv_packet(&mut a_rx).await;
    assert_eq!(&got[..], b"pong-payload");

    assert_eq!(a.sessions.query().await.len(), 1);
    assert_eq!(b.sessions.query().await.len(), 1);
}

/// D7 向后兼容：旧响应方只回空载荷 `Reply`，新发起方必须回退到纯 X25519，
/// 而不是拒绝握手或继续等待 PQ 密文。
#[tokio::test]
async fn legacy_responder_falls_back_to_x25519() {
    let net = MemoryNetwork::new(12);
    let a = TestNode::new(PSK);
    let l_identity = IdentityKey::generate();
    let l_tunnel = TunnelKey::generate();
    let (l_router, mut l_rx) =
        Router::new(l_identity, TunnelKey::from_bytes(l_tunnel.to_bytes())).unwrap();
    let l_id = l_router.self_id();
    let (la, lb) = net.add_link(a.id(), l_id, LinkConfig::default());
    a.router.add_link(l_id, Arc::new(la)).await.unwrap();
    l_router.add_link(a.id(), Arc::new(lb)).await.unwrap();
    wait_descriptor(&a.router, l_id).await;
    wait_route(&l_router, a.id()).await;

    a.sessions
        .outbound(l_id, Bytes::from_static(b"legacy-peer"))
        .await;
    let init = recv_handshake(&mut l_rx).await;
    let HandshakeMsg::Init { noise } = init else {
        panic!("旧响应方应收到 Init，实际 {init:?}");
    };
    let responder = HandshakeResponder::new(&NET, &PSK, &l_tunnel).unwrap();
    let (reply, mut transport) = responder.respond(&noise).unwrap();
    send_handshake(
        &l_router,
        l_id,
        a.id(),
        &HandshakeMsg::Reply { noise: reply },
    )
    .await;

    let material = recv_handshake(&mut l_rx).await;
    let HandshakeMsg::KeyMaterial {
        wire,
        pq_ciphertext,
    } = material
    else {
        panic!("旧响应方应收到 KeyMaterial，实际 {material:?}");
    };
    assert!(
        pq_ciphertext.is_none(),
        "旧响应方未协商 PQ，发起方不得强塞 ML-KEM 密文"
    );
    let (_session, _confirm) =
        responder_from_key_material_with_confirm(&mut transport, &wire).unwrap();

    tokio::time::sleep(Duration::from_millis(100)).await;
    let traffic = a.sessions.traffic();
    assert_eq!(traffic.handshake_pq_fallback, 1);
    assert_eq!(traffic.handshake_pq_ok, 0);
    assert_eq!(traffic.handshake_pq_failed, 0);
    assert_eq!(a.sessions.query().await.len(), 1, "回退握手必须建会话");
}
/// D7 兼容：旧发起方不发 PQ 载荷时，新响应方走旧 `KeyMaterial` 并显式记回退。
#[tokio::test]
async fn legacy_initiator_falls_back_on_new_responder() {
    let net = MemoryNetwork::new(14);
    let b = TestNode::new(PSK);
    let x_identity = IdentityKey::generate();
    let x_tunnel = TunnelKey::generate();
    let (x_router, mut x_rx) =
        Router::new(x_identity, TunnelKey::from_bytes(x_tunnel.to_bytes())).unwrap();
    let x_id = x_router.self_id();
    let (lx, lb) = net.add_link(x_id, b.id(), LinkConfig::default());
    x_router.add_link(b.id(), Arc::new(lx)).await.unwrap();
    b.router.add_link(x_id, Arc::new(lb)).await.unwrap();
    wait_descriptor(&b.router, x_id).await;
    wait_route(&x_router, b.id()).await;

    let mut initiator = HandshakeInitiator::new(&NET, &PSK, &x_tunnel, &b.tunnel.public()).unwrap();
    let msg1 = initiator.message1().unwrap();
    send_handshake(&x_router, x_id, b.id(), &HandshakeMsg::Init { noise: msg1 }).await;

    let reply = recv_handshake(&mut x_rx).await;
    let HandshakeMsg::Reply { noise } = reply else {
        panic!("旧发起方应收到 Reply，实际 {reply:?}");
    };
    let mut transport = initiator.finish(&noise).unwrap();
    let (wire, _session, _confirm) = initiator_key_material_with_confirm(&mut transport).unwrap();
    send_handshake(
        &x_router,
        x_id,
        b.id(),
        &HandshakeMsg::KeyMaterial {
            wire,
            pq_ciphertext: None,
        },
    )
    .await;

    tokio::time::sleep(Duration::from_millis(100)).await;
    let traffic = b.sessions.traffic();
    assert_eq!(traffic.handshake_pq_fallback, 1);
    assert_eq!(traffic.handshake_pq_ok, 0);
    assert_eq!(traffic.handshake_pq_failed, 0);
    assert_eq!(b.sessions.query().await.len(), 1, "旧发起方必须能建会话");
}
/// D7 fail-closed：响应方已接受 PQ，但发起方把 `pq_ciphertext` 剥掉时不得回退。
#[tokio::test]
async fn negotiated_pq_without_ciphertext_is_rejected() {
    let net = MemoryNetwork::new(13);
    let b = TestNode::new(PSK);
    let x_identity = IdentityKey::generate();
    let x_tunnel = TunnelKey::generate();
    let (x_router, mut x_rx) =
        Router::new(x_identity, TunnelKey::from_bytes(x_tunnel.to_bytes())).unwrap();
    let x_id = x_router.self_id();
    let (lx, lb) = net.add_link(x_id, b.id(), LinkConfig::default());
    x_router.add_link(b.id(), Arc::new(lx)).await.unwrap();
    b.router.add_link(x_id, Arc::new(lb)).await.unwrap();
    wait_descriptor(&b.router, x_id).await;
    wait_route(&x_router, b.id()).await;

    let mut initiator = HandshakeInitiator::new(&NET, &PSK, &x_tunnel, &b.tunnel.public()).unwrap();
    let msg1 = initiator.message1_pq().unwrap();
    send_handshake(&x_router, x_id, b.id(), &HandshakeMsg::Init { noise: msg1 }).await;

    let reply = recv_handshake(&mut x_rx).await;
    let HandshakeMsg::PqReply { noise } = reply else {
        panic!("新响应方应回 PqReply，实际 {reply:?}");
    };
    let (mut transport, ek) = initiator.finish_pq(&noise).unwrap();
    assert!(ek.is_some(), "响应方必须接受 PQ");
    let material =
        initiator_key_material_hybrid(&mut transport, &ek.unwrap(), &NET, x_id, b.id()).unwrap();
    let wire = material.wire;

    // 主动攻击者可以删掉未认证的外层密文字段；响应方必须拒绝而不是回退纯 X25519。
    send_handshake(
        &x_router,
        x_id,
        b.id(),
        &HandshakeMsg::KeyMaterial {
            wire,
            pq_ciphertext: None,
        },
    )
    .await;

    tokio::time::sleep(Duration::from_millis(200)).await;
    let traffic = b.sessions.traffic();
    assert_eq!(traffic.handshake_pq_ok, 0, "不得安装混合会话");
    assert_eq!(traffic.handshake_pq_fallback, 0, "不得静默回退");
    assert_eq!(traffic.handshake_pq_failed, 1, "应记录 fail-closed 拒绝");
    assert!(b.sessions.query().await.is_empty(), "拒绝后不应有会话");
}
/// D7：两台新节点默认协商 ML-KEM-768 混合握手，并且会话能正常交付。
#[tokio::test]
async fn hybrid_pq_session_establishes_and_delivers() {
    let net = MemoryNetwork::new(11);
    let a = TestNode::new(PSK);
    let mut b = TestNode::new(PSK);
    connect(&net, &a, &b).await;
    wait_route(&a.router, b.id()).await;
    wait_route(&b.router, a.id()).await;

    a.sessions
        .outbound(b.id(), Bytes::from_static(b"pq-hybrid"))
        .await;
    assert_eq!(&recv_packet(&mut b.tun_rx).await[..], b"pq-hybrid");

    assert!(
        a.sessions.traffic().handshake_pq_ok >= 1,
        "发起方必须记录混合握手成功，而不是静默回退"
    );
    assert!(
        b.sessions.traffic().handshake_pq_ok >= 1,
        "响应方必须记录混合握手成功"
    );
    assert_eq!(a.sessions.traffic().handshake_pq_failed, 0);
    assert_eq!(b.sessions.traffic().handshake_pq_failed, 0);
}
#[tokio::test]
async fn wrong_psk_blocks_delivery() {
    let net = MemoryNetwork::new(2);
    let a = TestNode::new(PSK);
    let mut b = TestNode::new([0u8; 32]);
    connect(&net, &a, &b).await;
    wait_route(&a.router, b.id()).await;

    a.sessions
        .outbound(b.id(), Bytes::from_static(b"secret"))
        .await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(b.tun_rx.try_recv().is_err(), "错误 PSK 不应交付");
    assert!(a.sessions.query().await.is_empty(), "错误 PSK 不应建立会话");
}

#[tokio::test]
async fn simultaneous_initiation_tiebreak() {
    let net = MemoryNetwork::new(3);
    let mut a = TestNode::new(PSK);
    let mut b = TestNode::new(PSK);
    connect(&net, &a, &b).await;
    wait_route(&a.router, b.id()).await;
    wait_route(&b.router, a.id()).await;

    // 同时向对方发起（触发双方同时 Initiator，NodeId 破对称）。
    a.sessions
        .outbound(b.id(), Bytes::from_static(b"a-to-b"))
        .await;
    b.sessions
        .outbound(a.id(), Bytes::from_static(b"b-to-a"))
        .await;

    let got_b = recv_packet(&mut b.tun_rx).await;
    let got_a = recv_packet(&mut a.tun_rx).await;
    assert_eq!(&got_b[..], b"a-to-b");
    assert_eq!(&got_a[..], b"b-to-a");
    assert_eq!(a.sessions.query().await.len(), 1);
    assert_eq!(b.sessions.query().await.len(), 1);
}

#[tokio::test]
async fn three_node_relay_endpoints_decrypt() {
    let net = MemoryNetwork::new(4);
    let a = TestNode::new(PSK);
    let mut b = TestNode::new(PSK);
    let mut c = TestNode::new(PSK);
    connect(&net, &a, &b).await;
    connect(&net, &b, &c).await;
    wait_route(&a.router, c.id()).await;
    wait_route(&c.router, a.id()).await;

    a.sessions
        .outbound(c.id(), Bytes::from_static(b"end-to-end"))
        .await;
    let got = recv_packet(&mut c.tun_rx).await;
    assert_eq!(&got[..], b"end-to-end");
    // 中继 B 不持有 A/C 会话，不应有任何本地交付。
    assert!(b.tun_rx.try_recv().is_err(), "中继不可解密过境载荷");
    assert!(b.sessions.query().await.is_empty());
}

#[tokio::test]
async fn impersonation_binding_rejected() {
    let net = MemoryNetwork::new(5);
    let a = TestNode::new(PSK);
    let x = TestNode::new(PSK);
    connect(&net, &a, &x).await;
    wait_route(&x.router, a.id()).await;

    // X 的描述符公布其真实隧道公钥，但用另一把隧道密钥发起握手（冒充不一致）。
    let rogue = TunnelKey::generate();
    let a_pub = a.tunnel.public();
    let mut initiator = HandshakeInitiator::new(&NET, &PSK, &rogue, &a_pub).unwrap();
    let msg1 = initiator.message1().unwrap();
    let payload =
        mobihop_proto::encode_msg(&mobihop_proto::HandshakeMsg::Init { noise: msg1 }).unwrap();
    let header = Header::new(
        MessageType::Handshake,
        x.id(),
        a.id(),
        0,
        payload.len() as u16,
    );
    let mut buf = Vec::new();
    encode_frame(&header, &payload, &mut buf).unwrap();
    x.router.send_frame(Bytes::from(buf)).await.unwrap();

    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(
        a.sessions.query().await.is_empty(),
        "远端静态密钥与描述符不符须拒绝握手"
    );
}

/// N3：只丢弃目标对端的会话，其它对端的会话与流量不受影响。
#[tokio::test]
async fn drop_session_only_affects_target_peer() {
    let net = MemoryNetwork::new(1);
    let mut a = TestNode::new(PSK);
    let mut b = TestNode::new(PSK);
    let mut c = TestNode::new(PSK);
    connect(&net, &a, &b).await;
    connect(&net, &a, &c).await;
    wait_route(&a.router, b.id()).await;
    wait_route(&a.router, c.id()).await;

    a.sessions
        .outbound(b.id(), Bytes::from_static(b"to-b"))
        .await;
    assert_eq!(&recv_packet(&mut b.tun_rx).await[..], b"to-b");
    a.sessions
        .outbound(c.id(), Bytes::from_static(b"to-c"))
        .await;
    assert_eq!(&recv_packet(&mut c.tun_rx).await[..], b"to-c");

    let peers: Vec<NodeId> = a
        .sessions
        .query()
        .await
        .into_iter()
        .map(|p| p.node_id)
        .collect();
    assert!(peers.contains(&b.id()) && peers.contains(&c.id()));

    a.sessions.drop_session(b.id()).await;
    // 事件是有序处理的：query 走同一队列，返回时 drop 已生效。
    let peers: Vec<NodeId> = a
        .sessions
        .query()
        .await
        .into_iter()
        .map(|p| p.node_id)
        .collect();
    assert!(!peers.contains(&b.id()), "目标对端会话必须被摘除");
    assert!(peers.contains(&c.id()), "其它对端会话不得受影响");

    // 其它对端照常收发。
    c.sessions
        .outbound(a.id(), Bytes::from_static(b"c-still-here"))
        .await;
    let got = recv_packet(&mut a.tun_rx).await;
    assert_eq!(&got[..], b"c-still-here");

    // 只是清会话、不是封禁：给目标对端再发一帧会重新握手并送达。
    a.sessions
        .outbound(b.id(), Bytes::from_static(b"b-again"))
        .await;
    assert_eq!(&recv_packet(&mut b.tun_rx).await[..], b"b-again");
    let peers: Vec<NodeId> = a
        .sessions
        .query()
        .await
        .into_iter()
        .map(|p| p.node_id)
        .collect();
    assert!(peers.contains(&b.id()), "drop_session 不应变成永久封禁");
}
