//! P2.7：本机实测旁路**端到端**验证（真实 Ping/Pong 帧，非纯逻辑单测）。
//!
//! 两个真实 `Router` 经 `MemoryNetwork` 注入单向损伤（丢包 + 延迟），让
//! maintenance tick 真实收发 Ping/Pong，再读 `measured_rtts()` /
//! `measured_rtt()` / `measured_loss()` / `loss_samples()` / `link_qualities()`。
//! 这验证的是「实测值确实来自 Ping/Pong 帧」，不是远端 netns 真机验收
//! （后者见外部归档：`架构与安全文档` 第 7 节）。

use std::sync::Arc;
use std::time::Duration;

use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::NodeId;
use mobihop_routing::router::LOSS_MIN_SAMPLES;
use mobihop_routing::Router;
use mobihop_transport::{LinkConfig, MemoryNetwork};

fn router() -> (Router, NodeId) {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let (r, _data_rx) = Router::new(
        IdentityKey::from_bytes(&identity.to_bytes()),
        TunnelKey::from_bytes(tunnel.to_bytes()),
    )
    .unwrap();
    let id = r.self_id();
    (r, id)
}

#[tokio::test]
async fn real_ping_pong_frames_populate_measured_quality() {
    let (a, a_id) = router();
    let (b, b_id) = router();

    // 单向 10% 丢包 + 6ms 延迟：Ping/Pong 双向都要过链路，
    // 故 A 观测到的「发出 Ping 未收到 Pong」约为 1-(0.9*0.9)=19%。
    let cfg = LinkConfig {
        loss_rate: 0.10,
        delay_ms: 6,
        ..Default::default()
    };
    // 固定 RNG 种子：丢包序列可复现（MemoryNetwork 按有向链路独立派生）。
    let net = MemoryNetwork::new(0x7027_0001);
    let (link_ab, link_ba) = net.add_link(a_id, b_id, cfg);
    a.add_link(b_id, Arc::new(link_ab)).await.unwrap();
    b.add_link(a_id, Arc::new(link_ba)).await.unwrap();

    // 等 maintenance tick（200ms）积累足够样本：3s ≈ 15 tick。
    tokio::time::sleep(Duration::from_secs(3)).await;

    let rtts = a.measured_rtts().await;
    let rtt = a.measured_rtt(b_id).await;
    let loss = a.measured_loss(b_id).await;
    let samples = a.loss_samples(b_id).await;
    let qualities = a.link_qualities().await;

    println!(
        "P2.7 实测: rtts={rtts:?} measured_rtt={rtt:?} loss={loss:.4} samples={samples} \
         link_qualities={qualities:?}"
    );

    assert!(
        rtts.contains_key(&b_id),
        "本机实测 RTT 快照应含对端（真实 Pong 到达）"
    );
    assert!(rtt.is_some(), "单对端实测 RTT 应有样本");
    assert!(
        samples >= LOSS_MIN_SAMPLES,
        "3s 内应积累 >= {LOSS_MIN_SAMPLES} 个样本，实际 {samples}"
    );
    assert!((0.0..=1.0).contains(&loss), "丢包率必须在 [0,1]：{loss}");
    let q = qualities.get(&b_id).expect("link_qualities 应含活跃邻居");
    assert_eq!(q.samples, samples);
    assert!((q.loss_rate - loss).abs() < 1e-9);

    // 未建链的第三方节点没有任何实测样本。
    let stranger = NodeId([0xAB; 8]);
    assert_eq!(a.measured_rtt(stranger).await, None);
    assert_eq!(a.measured_loss(stranger).await, 0.0);
    assert_eq!(a.loss_samples(stranger).await, 0);
}
