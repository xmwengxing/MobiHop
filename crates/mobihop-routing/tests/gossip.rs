//! Gossip 状态机测试：验签优先、邻居重签 bump seq、续租刷新租约、重算转发表、伪造拒绝。

use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::NodeId;
use mobihop_routing::{ForwardingTables, Gossip, NeighborEntry, NodeDescriptor};

struct Node {
    identity: IdentityKey,
    tunnel: TunnelKey,
}

impl Node {
    fn new() -> Self {
        Self {
            identity: IdentityKey::generate(),
            tunnel: TunnelKey::generate(),
        }
    }
    fn id(&self) -> NodeId {
        self.identity.node_id()
    }
    fn signed(&self) -> NodeDescriptor {
        let mut d = NodeDescriptor::new(&self.identity, &self.tunnel);
        d.sign(&self.identity).unwrap();
        d
    }
    fn descriptor(&self, seq: u64, neighbors: Vec<NodeId>) -> NodeDescriptor {
        let mut d = NodeDescriptor::new(&self.identity, &self.tunnel);
        d.seq = seq;
        d.neighbors = neighbors
            .into_iter()
            .map(|node_id| NeighborEntry {
                node_id,
                rtt_ms: 10,
                loss_rate: 0.0,
                ..Default::default()
            })
            .collect();
        d.sign(&self.identity).unwrap();
        d
    }
}

#[test]
fn new_requires_signed_descriptor() {
    let a = Node::new();
    let unsigned = NodeDescriptor::new(&a.identity, &a.tunnel);
    assert!(
        Gossip::new(unsigned).is_err(),
        "未签名描述符不得构造 Gossip"
    );
    let g = Gossip::new(a.signed()).unwrap();
    assert_eq!(g.self_id(), a.id());
    assert!(g.lsdb().contains(a.id()));
}

#[test]
fn on_descriptor_verifies_before_accepting() {
    let a = Node::new();
    let b = Node::new();
    let mut g = Gossip::new(a.signed()).unwrap();
    // 伪造：篡改 seq 使签名失效。
    let mut forged = b.descriptor(1, vec![]);
    forged.seq = 99;
    assert!(g.on_descriptor(forged).is_err());
    assert!(!g.lsdb().contains(b.id()), "伪造描述符不得入库");
    // 有效更新。
    assert!(g.on_descriptor(b.descriptor(1, vec![])).unwrap());
    assert!(g.lsdb().contains(b.id()));
    // 陈旧 seq 静默忽略。
    assert!(!g.on_descriptor(b.descriptor(1, vec![])).unwrap());
}

#[test]
fn set_neighbors_bumps_seq_and_resigns() {
    let a = Node::new();
    let b = Node::new();
    let mut g = Gossip::new(a.signed()).unwrap();
    let seq0 = g.local_descriptor().seq;
    let neighbors = vec![NeighborEntry {
        node_id: b.id(),
        rtt_ms: 5,
        loss_rate: 0.0,
        ..Default::default()
    }];
    g.set_neighbors(neighbors, &a.identity).unwrap();
    assert!(g.local_descriptor().seq > seq0, "邻居变更须 bump seq");
    assert!(g.local_descriptor().has_neighbor(b.id()));
    g.local_descriptor().verify().unwrap();
    assert_eq!(g.lsdb().get(a.id()).unwrap().seq, g.local_descriptor().seq);
}

#[test]
fn refresh_bumps_seq_resigns_and_keeps_self() {
    let a = Node::new();
    let mut g = Gossip::new(a.signed()).unwrap();
    let seq0 = g.local_descriptor().seq;
    g.refresh(&a.identity).unwrap();
    assert!(g.local_descriptor().seq > seq0, "续租须 bump seq");
    g.local_descriptor().verify().unwrap();
    assert!(g.lsdb().contains(a.id()));
    assert_eq!(g.lsdb().get(a.id()).unwrap().seq, g.local_descriptor().seq);
    // 续租后自身租约存活（租约时钟机制由 LSDB partition_lease_expiry 覆盖）。
    assert!(!g.expire());
}

#[test]
fn recompute_builds_forward_table_from_bidirectional_edges() {
    let a = Node::new();
    let b = Node::new();
    let c = Node::new();
    let mut g = Gossip::new(a.descriptor(1, vec![b.id()])).unwrap();
    g.on_descriptor(b.descriptor(1, vec![a.id(), c.id()]))
        .unwrap();
    g.on_descriptor(c.descriptor(1, vec![b.id()])).unwrap();
    let tables = ForwardingTables::new();
    g.recompute(&tables);
    assert_eq!(tables.next_hop(b.id()), Some(b.id()));
    assert_eq!(tables.next_hop(c.id()), Some(b.id()), "A 经 B 中继到 C");
}

#[test]
fn snapshot_and_digest_track_membership() {
    let a = Node::new();
    let b = Node::new();
    let mut g = Gossip::new(a.signed()).unwrap();
    let d0 = g.digest();
    assert_eq!(g.snapshot().len(), 1);
    g.on_descriptor(b.descriptor(1, vec![])).unwrap();
    assert_eq!(g.snapshot().len(), 2);
    assert_ne!(g.digest(), d0);
}
