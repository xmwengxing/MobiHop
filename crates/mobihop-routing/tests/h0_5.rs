//! H0-5：Gossip 计数器与字节预算分片。
use std::sync::Arc;

use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::{AgentCapabilityDescriptor, ExposedTool, ToolPermission};
use mobihop_routing::{NodeDescriptor, Router};
use mobihop_transport::{LinkConfig, MemoryNetwork};

#[tokio::test]
async fn gossip_counters_start_at_zero() {
    let (router, _rx) = Router::new(IdentityKey::generate(), TunnelKey::generate()).unwrap();
    assert_eq!(router.gossip_frames_sent(), 0);
    assert_eq!(router.gossip_descriptor_oversized(), 0);
}

#[tokio::test]
async fn gossip_snapshot_delivers_eight_large_descriptors() {
    let net = MemoryNetwork::new(77);
    let a_key = IdentityKey::generate();
    let a_tunnel = TunnelKey::generate();
    let b_key = IdentityKey::generate();
    let b_tunnel = TunnelKey::generate();
    let (router_a, _rx_a) = Router::new(a_key, a_tunnel).unwrap();
    let (router_b, _rx_b) = Router::new(b_key, b_tunnel).unwrap();

    let (la, lb) = net.add_link(
        router_a.self_id(),
        router_b.self_id(),
        LinkConfig::default(),
    );
    router_a
        .add_link(router_b.self_id(), Arc::new(la))
        .await
        .unwrap();
    router_b
        .add_link(router_a.self_id(), Arc::new(lb))
        .await
        .unwrap();

    // 8 个描述符，每个带 ~200 字节 agent_capabilities。
    let mut descs = Vec::new();
    for i in 0..8 {
        let id = IdentityKey::generate();
        let tunnel = TunnelKey::generate();
        let mut desc = NodeDescriptor::new(&id, &tunnel);
        let mut caps = AgentCapabilityDescriptor::new(
            format!("node-{i}-alias-xxxxxxxx"),
            "linux-x86_64".to_string(),
        );
        for j in 0..4 {
            caps = caps.with_tool(ExposedTool::new(
                format!("tool_{j}"),
                "a".repeat(40),
                ToolPermission::Read,
            ));
        }
        desc.agent_capabilities = Some(caps);
        desc.seq = 1;
        desc.sign(&id).unwrap();
        descs.push(desc);
    }

    let before = router_a.gossip_frames_sent();
    router_a.send_snapshot_to(router_b.self_id(), descs).await;
    let frames = router_a.gossip_frames_sent() - before;
    assert!(frames >= 2, "8 个大描述符应分片为多帧，实际 {frames} 帧");
    assert_eq!(
        router_a.gossip_descriptor_oversized(),
        0,
        "所有描述符都应在单帧上限内送达"
    );
}
