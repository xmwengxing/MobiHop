//! H0-1：`UdpHub` 入口分类的**双条件**判据。
//!
//! 背景：demux 在**解密之前**决定「这帧进哪条通道、是否刷新直连新鲜度」。旧实现只认
//! 「来源地址 == 当前直连地址」，于是 NAT 映射变化 / 多候选时一手直连帧会被当成中继入口
//! （`direct_seen` 不刷新 → 2s 后回落 → 只有下一轮打洞能点亮）。
//!
//! 新判据（满足其一即为直连入口）：
//! ① 来源地址 == 当前直连地址；
//! ② 来源地址 ∈ **已验证**候选集合，且 `flags.relayed() == false`。
//!
//! 本文件锁死四件事：② 生效、未验证地址不放行、`relayed` 标志否决 ②、中继入口不被误伤。

use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use mobihop_proto::{encode_frame, Flags, Header, MessageType, NodeId};
use mobihop_transport::hub::HubLink;
use mobihop_transport::{PeerLink, UdpHub};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

fn frame(src: NodeId, dst: NodeId, payload: &[u8]) -> Bytes {
    let header = Header::new(MessageType::Data, src, dst, 1, payload.len() as u16);
    let mut buf = Vec::new();
    encode_frame(&header, payload, &mut buf).unwrap();
    Bytes::from(buf)
}

/// 带 `Relayed` 标志的帧（模拟「经中继转发而来」）。
fn relayed_frame(src: NodeId, dst: NodeId, payload: &[u8]) -> Bytes {
    let header = Header::new(MessageType::Data, src, dst, 1, payload.len() as u16)
        .with_flags(Flags::empty().with_relayed(true));
    let mut buf = Vec::new();
    encode_frame(&header, payload, &mut buf).unwrap();
    Bytes::from(buf)
}

struct Fixture {
    hub_addr: SocketAddr,
    peer: NodeId,
    dst: NodeId,
    relay: UdpSocket,
    /// 旧的已验证候选（当前出口地址已切到另一个候选）。
    cand_a: UdpSocket,
    leg: HubLink,
}

/// 一条「先经中继、再两次打洞升级」的双入口链路。
///
/// `cand_a` 与 `cand_b` 都被登记为**已验证**候选，当前出口地址是 `cand_b`；
/// 返回的接收端只是为了让入站发现通道保持存活（真实的节点侧会消费它）。
async fn fixture() -> (Fixture, mpsc::Receiver<(NodeId, HubLink)>) {
    let (hub, incoming) = UdpHub::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .unwrap();
    let hub_addr = hub.local_addr().unwrap();

    let peer = NodeId([0x11; 8]);
    let dst = NodeId([0x33; 8]);

    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let cand_a = UdpSocket::bind("127.0.0.2:0").await.unwrap();
    let cand_b = UdpSocket::bind("127.0.0.3:0").await.unwrap();

    let leg = hub
        .link_relayed_via(peer, relay.local_addr().unwrap())
        .await;
    // 第一次打洞 → 候选 A；第二次打洞（NAT 映射变化）→ 候选 B，出口切到 B。
    assert!(hub
        .upgrade_to_dual(peer, cand_a.local_addr().unwrap())
        .await
        .is_some());
    assert!(hub
        .upgrade_to_dual(peer, cand_b.local_addr().unwrap())
        .await
        .is_some());
    assert!(!leg.is_relayed(), "升级后应走直连");

    (
        Fixture {
            hub_addr,
            peer,
            dst,
            relay,
            cand_a,
            leg,
        },
        incoming,
    )
}

/// 条件 ② 生效：已验证候选（非当前出口地址）+ 未中继 ⇒ 直连入口。
#[tokio::test]
async fn validated_candidate_without_relayed_flag_is_direct_ingress() {
    let (f, _incoming) = fixture().await;
    assert!(f.leg.demote_direct(), "先降级，才能观察是否被重新点亮");
    assert!(f.leg.is_relayed());

    let before = UdpHub::direct_candidate_hits();
    // 从**旧的**已验证候选 A 发一手直连帧（当前出口地址是 B）。
    f.cand_a
        .send_to(&frame(f.peer, f.dst, b"roam"), f.hub_addr)
        .await
        .unwrap();

    let got = tokio::time::timeout(Duration::from_secs(2), f.leg.recv())
        .await
        .expect("已验证候选的帧必须进入同一通道")
        .unwrap();
    assert!(mobihop_proto::decode_frame(&got).is_ok());
    assert!(
        !f.leg.is_relayed(),
        "已验证候选 + 未中继 ⇒ 必须刷新直连新鲜度（否则 NAT 映射变化后直连永久不可恢复）"
    );
    assert!(f.leg.last_ingress_direct(), "应记为直连入口");
    assert!(
        UdpHub::direct_candidate_hits() > before,
        "该路径必须有自己的计数（与「地址恰等于当前直连地址」区分）"
    );
}

/// 未验证地址不放行：伪造 32B 头 + 未中继**不得**点亮直连。
#[tokio::test]
async fn unvalidated_addr_cannot_relight_direct() {
    let (f, _incoming) = fixture().await;
    assert!(f.leg.demote_direct());

    // 从未参与打洞的地址（127.0.0.4）声称自己是一手直连帧。
    let stranger = UdpSocket::bind("127.0.0.4:0").await.unwrap();
    stranger
        .send_to(&frame(f.peer, f.dst, b"spoof"), f.hub_addr)
        .await
        .unwrap();

    // 帧仍会按「中继入口」投进腿通道（保持旧语义），但新鲜度必须不刷新。
    let _ = tokio::time::timeout(Duration::from_millis(600), f.leg.recv()).await;
    assert!(
        f.leg.is_relayed(),
        "未验证来源不得点亮直连（分解早于 AEAD，不能凭自称放行）"
    );
    assert!(!f.leg.last_ingress_direct(), "应记为中继入口");
}

/// `relayed` 标志否决条件 ②：中继转发来的帧即使来源是已验证候选也不算直连入口。
#[tokio::test]
async fn relayed_flag_vetoes_candidate_match() {
    let (f, _incoming) = fixture().await;
    assert!(f.leg.demote_direct());

    // 用旧候选 A 的地址，但显式声明「该帧经过了中继」。
    f.cand_a
        .send_to(&relayed_frame(f.peer, f.dst, b"via-relay"), f.hub_addr)
        .await
        .unwrap();

    let _ = tokio::time::timeout(Duration::from_millis(600), f.leg.recv()).await;
    assert!(
        f.leg.is_relayed(),
        "relayed 帧必须被当中继入口，不得点亮直连"
    );
    assert!(!f.leg.last_ingress_direct());

    // 对照：同一地址去掉 relayed 标志后立即点亮（证明否决来自标志本身）。
    f.cand_a
        .send_to(&frame(f.peer, f.dst, b"direct"), f.hub_addr)
        .await
        .unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), f.leg.recv()).await;
    assert!(!f.leg.is_relayed(), "去掉 relayed 后应恢复直连入口判定");
}

/// 中继地址仍按「中继入口」工作（新判据不得误伤）。
#[tokio::test]
async fn relay_addr_still_classified_as_relay_ingress() {
    let (f, _incoming) = fixture().await;
    assert!(f.leg.demote_direct());

    f.relay
        .send_to(&frame(f.peer, f.dst, b"from-relay"), f.hub_addr)
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(2), f.leg.recv())
        .await
        .expect("中继入口帧必须进腿通道")
        .unwrap();
    assert!(mobihop_proto::decode_frame(&got).is_ok());
    assert!(f.leg.is_relayed(), "中继入口不得点亮直连");
    assert!(!f.leg.last_ingress_direct());
}
