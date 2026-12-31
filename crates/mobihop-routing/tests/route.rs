//! Dijkstra 路由测试：边权公式、直连/多跳下一跳、最短路径选择、丢包惩罚、中继罚偏好少跳。

use mobihop_proto::NodeId;
use mobihop_routing::{
    compute_forward_table, compute_routes, compute_routes_reference, edge_cost, Edge, LOSS_WEIGHT,
    RELAY_PENALTY_MS,
};

fn id(n: u8) -> NodeId {
    NodeId([0, 0, 0, 0, 0, 0, 0, n])
}

fn edge(from: u8, to: u8, rtt_ms: u32, loss_rate: f64) -> Edge {
    Edge {
        from: id(from),
        to: id(to),
        rtt_ms,
        loss_rate,
        ..Default::default()
    }
}

#[test]
fn edge_cost_formula() {
    assert_eq!(
        edge_cost(10, 0.1),
        10.0 + 0.1 * LOSS_WEIGHT + RELAY_PENALTY_MS
    );
    assert_eq!(edge_cost(10, 0.1), 75.0);
    assert_eq!(edge_cost(0, 0.0), RELAY_PENALTY_MS);
}

#[test]
fn direct_next_hop_is_peer_itself() {
    let forward = compute_forward_table(&[edge(1, 2, 10, 0.0)], id(1));
    assert_eq!(forward.get(&id(2)), Some(&id(2)));
    assert!(!forward.contains_key(&id(1)), "源自身不入表");
}

#[test]
fn multi_hop_next_hop() {
    // A(1)-B(2)-C(3)，源 A：到 C 的下一跳是 B。
    let edges = [edge(1, 2, 10, 0.0), edge(2, 3, 10, 0.0)];
    let forward = compute_forward_table(&edges, id(1));
    assert_eq!(forward.get(&id(2)), Some(&id(2)));
    assert_eq!(forward.get(&id(3)), Some(&id(2)));
}

#[test]
fn non_transit_edge_is_only_usable_by_its_endpoints() {
    // 1-2 是不可中转边（如边缘房间 RoomLink）。对端点 1 可作为首跳直发；
    // 对第三方源 4 必须从图中剔除，不能走 4→1→2→3 的非法过境路径。
    let mut ab = edge(1, 2, 1, 0.0);
    ab.non_transit = true;
    let edges = [
        ab,
        edge(4, 1, 1, 0.0),
        edge(4, 2, 50, 0.0),
        edge(2, 3, 1, 0.0),
        edge(1, 3, 100, 0.0),
    ];
    let from_source_1 = compute_forward_table(&edges, id(1));
    assert_eq!(from_source_1.get(&id(2)), Some(&id(2)));
    assert_eq!(from_source_1.get(&id(3)), Some(&id(2)));

    let from_source_4 = compute_forward_table(&edges, id(4));
    assert_eq!(
        from_source_4.get(&id(3)),
        Some(&id(2)),
        "第三方源不得借不可中转边过境，应走 4→2→3"
    );

    let fast = compute_routes(&edges, id(4));
    let reference = compute_routes_reference(&edges, id(4));
    assert_eq!(fast, reference);
}

#[test]
fn selects_cheapest_path() {
    // A→B→D 便宜（rtt 1），A→C→D 昂贵（rtt 100）。
    let edges = [
        edge(1, 2, 1, 0.0),
        edge(2, 4, 1, 0.0),
        edge(1, 3, 100, 0.0),
        edge(3, 4, 1, 0.0),
    ];
    let forward = compute_forward_table(&edges, id(1));
    assert_eq!(forward.get(&id(4)), Some(&id(2)), "应选经 B 的便宜路径");
}

#[test]
fn loss_penalty_avoids_lossy_link() {
    // 直连 A→B 高丢包（0.9 → +450），绕经 C 更优。
    let edges = [
        edge(1, 2, 10, 0.9),
        edge(1, 3, 50, 0.0),
        edge(3, 2, 10, 0.0),
    ];
    let forward = compute_forward_table(&edges, id(1));
    assert_eq!(
        forward.get(&id(2)),
        Some(&id(3)),
        "应避开高丢包直连，绕经 C"
    );
}

#[test]
fn relay_penalty_prefers_fewer_hops() {
    // 同等 RTT 下直连 A→C（1 跳）优于 A→B→C（2 跳）。
    let edges = [
        edge(1, 3, 10, 0.0),
        edge(1, 2, 10, 0.0),
        edge(2, 3, 10, 0.0),
    ];
    let forward = compute_forward_table(&edges, id(1));
    assert_eq!(forward.get(&id(3)), Some(&id(3)), "应选直连而非两跳中继");
}

#[test]
fn unreachable_node_absent() {
    let edges = [edge(1, 2, 10, 0.0)];
    let forward = compute_forward_table(&edges, id(1));
    assert!(!forward.contains_key(&id(99)));
}
