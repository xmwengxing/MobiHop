//! M6 能力位发布测试：专用中继 `CAP_RELAY` 写入签名描述符并经 Gossip 同步。
//!
//! 补上 relay-dev 指出的边界：routing 层此前没有注入能力位的公开接口，
//! 导致 Router 本地描述符与 `RelayProfile::publishable_snapshot` 的能力位不一致。

use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_routing::{
    os_label_from_capabilities, with_os_capability_bits, Gossip, NodeDescriptor, Router,
    CAP_EXIT_NODE, CAP_RELAY, CAP_SUBNET_GATEWAY,
};

fn signed() -> (IdentityKey, NodeDescriptor) {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let mut desc = NodeDescriptor::new(&identity, &tunnel);
    desc.sign(&identity).unwrap();
    (identity, desc)
}

#[test]
fn gossip_capability_is_accumulative_and_signed() {
    let (identity, desc) = signed();
    let mut gossip = Gossip::new(desc).unwrap();
    gossip.set_capabilities(CAP_RELAY, &identity).unwrap();
    gossip
        .set_capabilities(CAP_SUBNET_GATEWAY, &identity)
        .unwrap();
    let local = gossip.local_descriptor();
    assert_ne!(local.capabilities & CAP_RELAY, 0);
    assert_ne!(local.capabilities & CAP_SUBNET_GATEWAY, 0);
    assert_eq!(local.capabilities & CAP_EXIT_NODE, 0);
    local.verify().unwrap();
}

/// OS 位随描述符新建即宣告、签名覆盖、set_capabilities 不清空（设备列表系统信息来源）。
#[test]
fn os_bits_are_published_signed_and_preserved() {
    let (identity, desc) = signed();
    let label = os_label_from_capabilities(desc.capabilities).expect("新建描述符应宣告 OS");
    let expected = match std::env::consts::OS {
        "windows" => "windows",
        "linux" => "linux",
        "macos" => "macos",
        "android" => "android",
        "ios" => "ios",
        _ => "other",
    };
    assert_eq!(label, expected);
    desc.verify().unwrap();

    // 直接赋值清位后经 with_os_capability_bits 补回（中继 profile 的发布形态）。
    assert_eq!(
        os_label_from_capabilities(with_os_capability_bits(CAP_RELAY)),
        Some(expected)
    );
    assert_eq!(with_os_capability_bits(CAP_RELAY) & CAP_RELAY, CAP_RELAY);

    let mut gossip = Gossip::new(desc).unwrap();
    gossip.set_capabilities(CAP_RELAY, &identity).unwrap();
    let local = gossip.local_descriptor();
    assert_eq!(
        os_label_from_capabilities(local.capabilities),
        Some(expected)
    );
    local.verify().unwrap();
}

#[test]
fn tampered_capability_is_rejected() {
    let (identity, mut desc) = signed();
    desc.sign(&identity).unwrap();
    desc.capabilities = CAP_RELAY; // 篡改能力位（无签名）
    assert!(desc.verify().is_err());
}

#[test]
fn capability_survives_gossip_sync() {
    let (identity, desc) = signed();
    let mut a = Gossip::new(desc).unwrap();
    let self_id = a.self_id();
    a.set_capabilities(CAP_RELAY | CAP_EXIT_NODE, &identity)
        .unwrap();

    let (_, other_desc) = signed();
    let mut b = Gossip::new(other_desc).unwrap();
    for d in a.snapshot() {
        b.on_descriptor(d).unwrap();
    }
    let published = b.lsdb().get(self_id).unwrap();
    assert_ne!(published.capabilities & CAP_RELAY, 0);
    assert_ne!(published.capabilities & CAP_EXIT_NODE, 0);
    published.verify().unwrap();
}

#[tokio::test]
async fn router_publishes_relay_capability_in_signed_descriptor() {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let (router, _rx) = Router::new(identity, tunnel).unwrap();
    let self_id = router.self_id();
    router.set_capabilities(CAP_RELAY).await.unwrap();

    let desc = router.descriptor(self_id).await.unwrap();
    assert_ne!(desc.capabilities & CAP_RELAY, 0);
    desc.verify().unwrap();
    // 重复设置幂等（能力位按位或，不重复切 seq 之外的状态）。
    router.set_capabilities(CAP_RELAY).await.unwrap();
    let again = router.descriptor(self_id).await.unwrap();
    assert_ne!(again.capabilities & CAP_RELAY, 0);
}
