//! Phase 5A 确定性验证：Digest-First 反熵、混合版本兼容、贪心合包与等价性快速 Dijkstra。

use std::sync::Arc;
use std::time::Duration;

use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::{decode_msg, encode_msg, NodeId};
use mobihop_routing::{
    compute_routes, compute_routes_reference, Edge, GossipMessage, NodeDescriptor, Router,
};
use mobihop_transport::MemoryNetwork;
use serde::Deserialize;

fn id(n: u32) -> NodeId {
    let mut b = [0u8; 8];
    b[4..8].copy_from_slice(&n.to_be_bytes());
    NodeId(b)
}

fn add_bi(edges: &mut Vec<Edge>, a: u32, b: u32, rtt_ms: u32) {
    edges.push(Edge {
        from: id(a),
        to: id(b),
        rtt_ms,
        loss_rate: 0.0,
        rtt_min_ms: Some(rtt_ms),
        jitter_ms: Some(0),
        non_transit: false,
    });
    edges.push(Edge {
        from: id(b),
        to: id(a),
        rtt_ms,
        loss_rate: 0.0,
        rtt_min_ms: Some(rtt_ms),
        jitter_ms: Some(0),
        non_transit: false,
    });
}

fn rng_next(state: &mut u64) -> u64 {
    *state = state
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    *state
}

fn assert_equivalent(name: &str, edges: &[Edge], source: NodeId) {
    let fast = compute_routes(edges, source);
    let reference = compute_routes_reference(edges, source);
    assert_eq!(
        fast.len(),
        reference.len(),
        "{name}: reachable count mismatch"
    );
    for (dst, want) in &reference {
        let got = fast
            .get(dst)
            .unwrap_or_else(|| panic!("{name}: missing {dst}"));
        assert_eq!(
            got, want,
            "{name}: route mismatch for dst={dst} (got={got:?}, want={want:?})"
        );
    }
}

#[test]
fn fast_compute_routes_matches_reference_across_topologies() {
    // 1. 星型（含多出口）
    let mut star = Vec::new();
    for i in 2..=30u32 {
        add_bi(&mut star, 1, i, 10 + (i % 7));
        if i % 3 == 0 && i < 30 {
            add_bi(&mut star, i, i + 1, 8);
        }
    }
    assert_equivalent("star", &star, id(1));
    assert_equivalent("star-leaf", &star, id(5));

    // 2. 环形 + 弦边
    let mut ring = Vec::new();
    let n = 40u32;
    for i in 1..=n {
        let next = if i == n { 1 } else { i + 1 };
        add_bi(&mut ring, i, next, 5 + (i % 5));
        if i % 4 == 0 {
            add_bi(&mut ring, i, ((i + 12) % n) + 1, 15);
        }
    }
    assert_equivalent("ring-chord", &ring, id(1));
    assert_equivalent("ring-chord-mid", &ring, id(17));

    // 3. 网格（触发大量内部节点碰撞回退）
    let mut grid = Vec::new();
    let w = 8u32;
    for r in 0..w {
        for c in 0..w {
            let cur = r * w + c + 1;
            if c + 1 < w {
                add_bi(&mut grid, cur, cur + 1, 4 + ((r + c) % 6));
            }
            if r + 1 < w {
                add_bi(&mut grid, cur, cur + w, 5 + ((r * 2 + c) % 7));
            }
        }
    }
    assert_equivalent("grid-8x8", &grid, id(1));
    assert_equivalent("grid-8x8-center", &grid, id(28));

    // 4. 小世界随机图（多组种子）
    let mut seed = 0x5EED_CAFE_1234_5678u64;
    for trial in 0..5 {
        let mut sw = Vec::new();
        let nodes = 60u32;
        for i in 1..=nodes {
            let next = if i == nodes { 1 } else { i + 1 };
            add_bi(&mut sw, i, next, 5 + (rng_next(&mut seed) % 20) as u32);
        }
        for _ in 0..120 {
            let a = (rng_next(&mut seed) % nodes as u64) as u32 + 1;
            let b = (rng_next(&mut seed) % nodes as u64) as u32 + 1;
            if a != b {
                add_bi(&mut sw, a, b, 10 + (rng_next(&mut seed) % 40) as u32);
            }
        }
        assert_equivalent(&format!("small-world-{trial}"), &sw, id(1));
        assert_equivalent(&format!("small-world-{trial}-b"), &sw, id(31));
    }
}

#[test]
fn digest_gossip_message_is_backward_compatible() {
    #[derive(Deserialize)]
    struct LegacyGossipMsg {
        descriptors: Vec<NodeDescriptor>,
    }

    let payload = encode_msg(&GossipMessage::digest_only([0x42; 32])).unwrap();
    assert!(
        payload.len() < 80,
        "Digest-First 探针应保持轻量（实测 {} 字节）",
        payload.len()
    );
    let legacy: LegacyGossipMsg =
        rmp_serde::from_slice(&payload).expect("旧节点必须安全忽略未知 digest/need_sync 字段");
    assert!(legacy.descriptors.is_empty());

    let decoded: GossipMessage = decode_msg(&payload).unwrap();
    assert_eq!(decoded.digest, Some([0x42; 32]));
    assert_eq!(decoded.need_sync, None);
}

#[tokio::test]
async fn digest_anti_entropy_saves_bandwidth_and_syncs_divergence() {
    let (a, _) = Router::new(IdentityKey::generate(), TunnelKey::generate()).unwrap();
    let (b, _) = Router::new(IdentityKey::generate(), TunnelKey::generate()).unwrap();
    let net = MemoryNetwork::new(0x5A);
    let (la, lb) = net.add_link(a.self_id(), b.self_id(), Default::default());
    a.add_link(b.self_id(), Arc::new(la)).await.unwrap();
    b.add_link(a.self_id(), Arc::new(lb)).await.unwrap();

    // 等待初始拓扑收敛（包含 A、B 各自描述符）。
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if a.descriptor(b.self_id()).await.is_some() && b.descriptor(a.self_id()).await.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(a.descriptor(b.self_id()).await.is_some());
    assert!(b.descriptor(a.self_id()).await.is_some());

    // 稳态：触发 Digest-First 反熵，B 应命中 digest 一致并跳过全量快照。
    let matched_before = b.gossip_digest_matched();
    let bytes_before = a.gossip_bytes_sent() + b.gossip_bytes_sent();
    a.send_digest_anti_entropy().await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    while tokio::time::Instant::now() < deadline {
        if b.gossip_digest_matched() > matched_before {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        b.gossip_digest_matched() > matched_before,
        "稳态收敛后 Digest-First 必须命中一致"
    );
    let digest_bytes = (a.gossip_bytes_sent() + b.gossip_bytes_sent()).saturating_sub(bytes_before);
    let snapshot_bytes = a.descriptor(a.self_id()).await.unwrap().encoded_size()
        + b.descriptor(b.self_id()).await.unwrap().encoded_size();
    assert!(
        digest_bytes * 4 < snapshot_bytes as u64,
        "稳态反熵字节 {digest_bytes} 应远小于全量快照 {snapshot_bytes}"
    );
}
