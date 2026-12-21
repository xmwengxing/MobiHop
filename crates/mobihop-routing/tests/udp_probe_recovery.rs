//! P4.1 修复回归：`Router::handle_udp_probe_frame`（WSS 降级期经 UDP socket 直收的探针）。
//!
//! 守护两条不变量：
//!
//! 1. 请求（`ack_req`）→ 返回可原路回发的应答帧，头部 `UdpProbe` + `ack_req=false`；
//! 2. 应答 → 记录实测 RTT / 计数，并刷新邻居活性，这样回切判据拿到的样本与
//!    UDP 档位同口径（真机缺陷见 `可观测性说明` §8.3）。

use std::sync::Arc;

use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::{decode_frame, decode_msg, encode_msg, MessageType, NodeId, Ping, Pong};
use mobihop_routing::Router;
use mobihop_transport::{LinkConfig, MemoryNetwork};

fn router() -> (Router, NodeId) {
    let identity = IdentityKey::generate();
    let id = identity.node_id();
    let (router, _rx) = Router::new(
        IdentityKey::from_bytes(&identity.to_bytes()),
        TunnelKey::from_bytes(TunnelKey::generate().to_bytes()),
    )
    .unwrap();
    (router, id)
}

#[tokio::test]
async fn probe_request_produces_a_direct_udp_reply_frame() {
    let (router, self_id) = router();
    let peer = NodeId([0x5a; 8]);
    let payload = encode_msg(&Ping {
        timestamp_ms: 1_700_000_000_000,
        nonce: 11,
    })
    .unwrap();

    let reply = router
        .handle_udp_probe_frame(peer, true, &payload)
        .await
        .expect("探针请求必须产生应答帧（否则回切永远不可达）");
    let (header, body) = decode_frame(&reply).expect("应答帧应可解码");
    assert_eq!(header.msg_type, MessageType::UdpProbe);
    assert!(!header.flags.ack_req(), "应答不得再要求应答");
    assert_eq!(header.src, self_id);
    assert_eq!(header.dst, peer);
    let pong = decode_msg::<Pong>(body).unwrap();
    assert_eq!(pong.nonce, 11);
    assert_eq!(pong.timestamp_ms, 1_700_000_000_000);
}

#[tokio::test]
async fn probe_reply_records_rtt_and_refreshes_liveness() {
    let (router, _self_id) = router();
    let peer = NodeId([0x77; 8]);
    // WSS 降级期：应答从 UDP socket 直接进来，不经过 PeerLink；链路本身仍是 WSS。
    let net = MemoryNetwork::new(7);
    let (link, _peer_link) = net.add_link(router.self_id(), peer, LinkConfig::default());
    router.add_link(peer, Arc::new(link)).await.unwrap();

    // 使用生产构帧路径，按原协议回显 timestamp 与 nonce。
    for n in 1..=2 {
        let probe = router.prepare_udp_probe(peer).await.unwrap();
        let (_, payload) = decode_frame(&probe).unwrap();
        let sent: Ping = decode_msg(payload).unwrap();
        let payload = encode_msg(&Pong {
            nonce: sent.nonce,
            timestamp_ms: sent.timestamp_ms,
        })
        .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        assert!(
            router
                .handle_udp_probe_frame(peer, false, &payload)
                .await
                .is_none(),
            "应答不需要再回帧"
        );
        let (loss, count, rtt) = router.udp_probe_quality(peer).await;
        assert_eq!((loss, count), (0.0, n));
        assert!(rtt.unwrap() >= 10, "RTT 使用发送方自己的单调时钟");
    }

    assert!(
        router.udp_probe_samples(peer).await == 2,
        "每次有效回包各对应一个样本"
    );
    assert!(
        router.measured_udp_rtt(peer).await.is_some(),
        "应答必须记录 RTT"
    );
    // 活性刷新：`pong_seen` 是内部状态，这里用「样本 + RTT 都被记录」当外部可观测证据，
    // 活性本身由 maintenance tick 覆盖（见 ws_degrade_pipeline_tests）。
}

#[tokio::test]
async fn malformed_probe_payload_is_ignored() {
    let (router, _) = router();
    let peer = NodeId([0x11; 8]);
    assert!(router
        .handle_udp_probe_frame(peer, true, b"not-a-ping")
        .await
        .is_none());
    assert!(router
        .handle_udp_probe_frame(peer, false, b"not-a-pong")
        .await
        .is_none());
    assert_eq!(router.udp_probe_samples(peer).await, 0);
}
