//! LSDB 测试：验签入库、seq 去重、单向边拒绝、双向边确认、租约过期、摘要。

use std::time::{Duration, Instant};

use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::NodeId;
use mobihop_routing::{Lsdb, NeighborEntry, NodeDescriptor};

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
fn insert_valid_updates() {
    let a = Node::new();
    let mut lsdb = Lsdb::new();
    assert!(lsdb.insert(a.descriptor(1, vec![])).unwrap());
    assert!(lsdb.contains(a.id()));
    assert_eq!(lsdb.get(a.id()).unwrap().seq, 1);
}

#[test]
fn forged_descriptor_rejected_by_lsdb() {
    let a = Node::new();
    let mut desc = a.descriptor(1, vec![]);
    desc.seq = 42; // 篡改 → 签名失效
    let mut lsdb = Lsdb::new();
    assert!(lsdb.insert(desc).is_err());
    assert!(lsdb.is_empty());
}

#[test]
fn stale_seq_ignored() {
    let a = Node::new();
    let mut lsdb = Lsdb::new();
    assert!(lsdb.insert(a.descriptor(5, vec![])).unwrap());
    assert!(
        !lsdb.insert(a.descriptor(3, vec![])).unwrap(),
        "陈旧 seq 应忽略"
    );
    assert!(
        !lsdb.insert(a.descriptor(5, vec![])).unwrap(),
        "相同 seq 应忽略"
    );
    assert_eq!(lsdb.get(a.id()).unwrap().seq, 5);
    assert!(
        lsdb.insert(a.descriptor(6, vec![])).unwrap(),
        "更新 seq 应接受"
    );
    assert_eq!(lsdb.get(a.id()).unwrap().seq, 6);
}

#[test]
fn unilateral_edge_rejected() {
    let a = Node::new();
    let b = Node::new();
    let mut lsdb = Lsdb::new();
    // A 声明 B，但 B 不声明 A → 单边，不应入边集。
    lsdb.insert(a.descriptor(1, vec![b.id()])).unwrap();
    lsdb.insert(b.descriptor(1, vec![])).unwrap();
    assert!(lsdb.bidirectional_edges().is_empty(), "单边声明不得形成边");
}

#[test]
fn bidirectional_edge_confirmed() {
    let a = Node::new();
    let b = Node::new();
    let mut lsdb = Lsdb::new();
    lsdb.insert(a.descriptor(1, vec![b.id()])).unwrap();
    lsdb.insert(b.descriptor(1, vec![a.id()])).unwrap();
    let edges = lsdb.bidirectional_edges();
    assert_eq!(edges.len(), 2);
    assert!(edges.iter().any(|e| e.from == a.id() && e.to == b.id()));
    assert!(edges.iter().any(|e| e.from == b.id() && e.to == a.id()));
}

#[test]
fn partition_lease_expiry() {
    let a = Node::new();
    let b = Node::new();
    let mut lsdb = Lsdb::new();
    let now = Instant::now();
    // 默认租约 90s。A 在 now 收到，B 在 now+50s 收到。
    lsdb.insert_at(a.descriptor(1, vec![]), now).unwrap();
    lsdb.insert_at(b.descriptor(1, vec![]), now + Duration::from_secs(50))
        .unwrap();
    // now+91s：A 租约过期（91>90），B 仍存活（41<90）。
    let removed = lsdb.expire_at(now + Duration::from_secs(91));
    assert_eq!(removed, vec![a.id()]);
    assert!(!lsdb.contains(a.id()));
    assert!(lsdb.contains(b.id()));
    // now+141s：B 也过期。
    let removed = lsdb.expire_at(now + Duration::from_secs(141));
    assert_eq!(removed, vec![b.id()]);
    assert!(lsdb.is_empty());
}

#[test]
fn digest_reflects_seq_and_membership() {
    let a = Node::new();
    let b = Node::new();
    let mut lsdb = Lsdb::new();
    let d0 = lsdb.digest();
    lsdb.insert(a.descriptor(1, vec![])).unwrap();
    let d1 = lsdb.digest();
    assert_ne!(d0, d1);
    lsdb.insert(b.descriptor(1, vec![])).unwrap();
    let d2 = lsdb.digest();
    assert_ne!(d1, d2);
    // 更新 seq 改变摘要。
    lsdb.insert(a.descriptor(2, vec![])).unwrap();
    assert_ne!(d2, lsdb.digest());
}

#[test]
fn digest_independent_of_insertion_order() {
    let a = Node::new();
    let b = Node::new();
    let mut l1 = Lsdb::new();
    l1.insert(a.descriptor(1, vec![])).unwrap();
    l1.insert(b.descriptor(2, vec![])).unwrap();
    let mut l2 = Lsdb::new();
    l2.insert(b.descriptor(2, vec![])).unwrap();
    l2.insert(a.descriptor(1, vec![])).unwrap();
    assert_eq!(l1.digest(), l2.digest(), "摘要须与插入顺序无关");
}
