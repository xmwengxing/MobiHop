//! H1-4：wire-canonical 签名基线测试（v2）。

use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_routing::{NeighborEntry, NodeDescriptor};

#[test]
fn v2_descriptor_signs_and_verifies() {
    let (identity, tunnel) = (IdentityKey::generate(), TunnelKey::generate());
    let mut desc = NodeDescriptor::new(&identity, &tunnel);
    desc.sig_version = Some(2);
    desc.neighbors = vec![NeighborEntry {
        node_id: mobihop_proto::NodeId([1, 2, 3, 4, 5, 6, 7, 8]),
        rtt_ms: 12,
        loss_rate: 0.123456,
        ..Default::default()
    }];
    desc.sign(&identity).unwrap();
    desc.verify().unwrap();
}

#[test]
fn v2_survives_loss_rate_precision_jitter() {
    let (identity, tunnel) = (IdentityKey::generate(), TunnelKey::generate());
    let mut desc = NodeDescriptor::new(&identity, &tunnel);
    desc.sig_version = Some(2);
    desc.neighbors = vec![NeighborEntry {
        node_id: mobihop_proto::NodeId([1, 2, 3, 4, 5, 6, 7, 8]),
        rtt_ms: 12,
        loss_rate: 0.123456,
        ..Default::default()
    }];
    desc.sign(&identity).unwrap();
    // 精度抖动（< 0.01）不应破坏验签。
    desc.neighbors[0].loss_rate = 0.123999;
    desc.verify().unwrap();
}

#[test]
fn v1_legacy_descriptor_still_verifies() {
    let (identity, tunnel) = (IdentityKey::generate(), TunnelKey::generate());
    let mut desc = NodeDescriptor::new(&identity, &tunnel);
    desc.sig_version = None;
    desc.sign(&identity).unwrap();
    desc.verify().unwrap();
}
