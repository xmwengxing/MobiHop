//! P5.1 真机缺陷回归：**重启后描述符被当作陈旧条目丢弃**。
//!
//! 复现：节点 A 的 `seq` 已涨到 5，邻居 B 的 LSDB 记着它。A 重启后 `seq` 从 0 重来，
//! B 会拒绝 A 的新描述符（seq 更小）⇒ 重启后改的标签/别名/能力宣告永远不生效。
//! 修复：启动时用持久化值做下限（`seed_seq_floor`），新描述符 `seq` 必然更大。

use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_routing::{Gossip, NodeDescriptor};

fn desc(identity: &IdentityKey, tunnel: &TunnelKey) -> NodeDescriptor {
    let mut d = NodeDescriptor::new(identity, tunnel);
    d.sign(identity).expect("sign");
    d
}

#[test]
fn restart_without_floor_is_rejected_as_stale() {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();

    // A 走到 seq=5，邻居 B 已摄入。
    let mut a = Gossip::new(desc(&identity, &tunnel)).unwrap();
    for _ in 0..5 {
        a.refresh(&identity).unwrap();
    }
    let seen = a.local_descriptor().clone();
    // 邻居 B：需要自己签名有效的描述符才能构造。
    let b_identity = IdentityKey::generate();
    let b_tunnel = TunnelKey::generate();
    let b_desc = desc(&b_identity, &b_tunnel);
    let mut b = Gossip::new(b_desc).unwrap();
    assert!(b.on_descriptor(seen).unwrap(), "首次摄入应接受");

    // “重启”：seq 回到 0（旧行为）⇒ 被拒。
    let restarted = desc(&identity, &tunnel);
    assert_eq!(restarted.seq, 0);
    assert!(
        !b.on_descriptor(restarted).unwrap(),
        "旧行为下重启描述符应被当作陈旧条目拒绝（这正是缺陷）"
    );
}

#[test]
fn restart_with_persisted_floor_is_accepted() {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();

    let mut a = Gossip::new(desc(&identity, &tunnel)).unwrap();
    for _ in 0..5 {
        a.refresh(&identity).unwrap();
    }
    let latest = a.local_descriptor().clone();
    let persisted = a.local_seq();

    let b_identity = IdentityKey::generate();
    let b_tunnel = TunnelKey::generate();
    let mut b = Gossip::new(desc(&b_identity, &b_tunnel)).unwrap();
    assert!(b.on_descriptor(latest).unwrap());

    // “重启” + 持久化下限：新描述符 seq 必须大于邻居已知值。
    let mut restarted = Gossip::new(desc(&identity, &tunnel)).unwrap();
    let seq = restarted.seed_seq_floor(persisted, &identity).unwrap();
    assert!(
        seq > persisted,
        "起跳后的 seq({seq}) 必须大于持久化值({persisted})"
    );
    let after = restarted.local_descriptor().clone();
    assert_eq!(after.tags, Vec::<String>::new());
    assert!(
        b.on_descriptor(after).unwrap(),
        "修复后重启描述符应被邻居接受"
    );
}
