//! 签名描述符测试：签验回环、伪造/篡改拒绝、node_id 绑定、邻居查询。

use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::NodeId;
use mobihop_routing::{NeighborEntry, NodeDescriptor, RoutingError};

fn keys() -> (IdentityKey, TunnelKey) {
    (IdentityKey::generate(), TunnelKey::generate())
}

#[test]
fn sign_verify_roundtrip() {
    let (identity, tunnel) = keys();
    let mut desc = NodeDescriptor::new(&identity, &tunnel);
    desc.seq = 1;
    desc.sign(&identity).unwrap();
    desc.verify().unwrap();
}

#[test]
fn forged_descriptor_rejected() {
    let (identity, tunnel) = keys();
    let mut desc = NodeDescriptor::new(&identity, &tunnel);
    desc.sign(&identity).unwrap();
    // 篡改 seq 后签名失效。
    desc.seq = 999;
    assert!(matches!(desc.verify(), Err(RoutingError::BadSignature)));
}

#[test]
fn unsigned_descriptor_rejected() {
    let (identity, tunnel) = keys();
    let desc = NodeDescriptor::new(&identity, &tunnel);
    assert!(desc.verify().is_err());
}

#[test]
fn node_id_mismatch_rejected() {
    let (identity, tunnel) = keys();
    let mut desc = NodeDescriptor::new(&identity, &tunnel);
    // 冒充他人 node_id（即使签名有效，绑定校验仍拒绝）。
    desc.node_id = NodeId([0xFF; 8]);
    desc.sign(&identity).unwrap();
    assert!(matches!(desc.verify(), Err(RoutingError::NodeIdMismatch)));
}

#[test]
fn tampered_pubkey_rejected() {
    let (identity, tunnel) = keys();
    let mut desc = NodeDescriptor::new(&identity, &tunnel);
    desc.sign(&identity).unwrap();
    desc.tunnel_pubkey[0] ^= 0x01;
    assert!(desc.verify().is_err());
}

#[test]
fn neighbor_queries() {
    let (identity, tunnel) = keys();
    let peer = NodeId([0, 0, 0, 0, 0, 0, 0, 9]);
    let mut desc = NodeDescriptor::new(&identity, &tunnel);
    desc.neighbors.push(NeighborEntry {
        node_id: peer,
        rtt_ms: 12,
        loss_rate: 0.1,
        ..Default::default()
    });
    assert!(desc.has_neighbor(peer));
    assert!(!desc.has_neighbor(NodeId([0; 8])));
    let m = desc.neighbor_measurement(peer).unwrap();
    assert_eq!(m.rtt_ms, 12);
    assert_eq!(m.loss_rate, 0.1);
}
