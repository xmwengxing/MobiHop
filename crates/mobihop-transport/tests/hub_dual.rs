//! P1.5b：`UdpHub` 双入口链路（直连 + 经中继合并通道，出口自愈）。
//!
//! 不变量：
//! - 只有「来源地址 == 中继地址」且「帧头 src == 对端」的帧才进中继入口；
//! - 升级后直连地址的帧进**同一通道**（一个读者，不抢帧），且出口立即走直连；
//! - 直连静默超过 `DIRECT_LIVENESS` 后出口自动回落中继，链路本身不被拆除；
//! - 只有中继入口时恒报 `is_relayed() == true`。

use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use mobihop_proto::{encode_frame, Header, MessageType, NodeId};
use mobihop_transport::hub::DIRECT_LIVENESS;
use mobihop_transport::{PeerLink, UdpHub};
use tokio::net::UdpSocket;

fn frame(src: NodeId, dst: NodeId, payload: &[u8]) -> Bytes {
    let header = Header::new(MessageType::Data, src, dst, 1, payload.len() as u16);
    let mut buf = Vec::new();
    encode_frame(&header, payload, &mut buf).unwrap();
    Bytes::from(buf)
}

async fn recv_from(sock: &UdpSocket, budget: Duration) -> Option<Bytes> {
    let mut buf = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(budget, sock.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    Some(Bytes::copy_from_slice(&buf[..n]))
}

#[tokio::test]
async fn dual_link_switches_egress_and_merges_ingress() {
    let (hub, _incoming) = UdpHub::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .unwrap();
    let hub_addr = hub.local_addr().unwrap();

    let peer = NodeId([0x11; 8]);
    let dst = NodeId([0x33; 8]);

    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay.local_addr().unwrap();
    // 直连入口用不同 IP：与中继同 IP 时按「src+中继 IP」会命中中继入口（真机两者不同 IP）。
    let direct = UdpSocket::bind("127.0.0.2:0").await.unwrap();
    let direct_addr = direct.local_addr().unwrap();

    let leg = hub.link_relayed_via(peer, relay_addr).await;
    assert!(leg.is_relayed(), "只有中继入口时必须报中继");

    // 1) 未升级：出口是中继地址。
    leg.send(frame(dst, peer, b"pre")).await.unwrap();
    assert!(recv_from(&relay, Duration::from_secs(2)).await.is_some());
    assert!(
        recv_from(&direct, Duration::from_millis(200))
            .await
            .is_none(),
        "未升级时不得发往直连地址"
    );

    // 2) 升级为双入口：出口立即走直连。
    assert!(hub.upgrade_to_dual(peer, direct_addr).await.is_some());
    assert!(!leg.is_relayed(), "直连新鲜时不得报中继");
    leg.send(frame(dst, peer, b"direct")).await.unwrap();
    assert!(recv_from(&direct, Duration::from_secs(2)).await.is_some());
    assert!(
        recv_from(&relay, Duration::from_millis(200))
            .await
            .is_none(),
        "直连新鲜时不得再发往中继"
    );

    // 3) 直连入口的帧进入同一通道（不新建读者），并刷新新鲜度。
    direct
        .send_to(&frame(peer, dst, b"in-direct"), hub_addr)
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(2), leg.recv())
        .await
        .expect("直连入口的帧应进入同一通道")
        .unwrap();
    assert!(mobihop_proto::decode_frame(&got).is_ok());

    // P1.6d 回归：直连帧必须**刷新直连新鲜度**。
    // 帧头 src 是已登记对端，旧代码会把这帧当中继入口（route 忽略来源地址），
    // 于是新鲜度不刷、2s 后必回落——即「每次打洞只亮 2 秒」的真机症状。
    // 时间安排：升级后 ~1.6s 发直连帧，再等 1.0s（距升级已 >2s，距该帧仅 1.0s）；
    // 只有该帧真的刷新了新鲜度，出口才会仍在直连。
    tokio::time::sleep(Duration::from_millis(1600)).await;
    direct
        .send_to(&frame(peer, dst, b"keepalive"), hub_addr)
        .await
        .unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), leg.recv()).await;
    tokio::time::sleep(Duration::from_millis(1000)).await;
    assert!(
        !leg.is_relayed(),
        "直连帧必须刷新直连新鲜度，否则出口每 2s 回落中继"
    );

    // 4) 直连静默超过存活窗口：出口自动回落中继，且链路仍可用（未被拆除）。
    tokio::time::sleep(DIRECT_LIVENESS + Duration::from_millis(300)).await;
    assert!(leg.is_relayed(), "静默后必须报中继");
    leg.send(frame(dst, peer, b"fallback")).await.unwrap();
    assert!(
        recv_from(&relay, Duration::from_secs(2)).await.is_some(),
        "静默后出口应回落中继"
    );
    assert!(
        recv_from(&direct, Duration::from_millis(200))
            .await
            .is_none(),
        "静默后不得再发往直连地址"
    );

    // 5) 无中继腿的对端不能升级为双入口。
    assert!(hub
        .upgrade_to_dual(NodeId([0x44; 8]), direct_addr)
        .await
        .is_none());
}

/// H0-1：降级只熄灭**新鲜度**，不得抹掉直连地址。
///
/// 旧实现把 `direct` 一并置 `None`，于是破冰探针失去目标、入口分类失去比对基准，
/// 直连一旦抖动就永久锁死在中继（只能等下一轮打洞）。
#[tokio::test]
async fn demote_keeps_direct_addr_and_probe_still_targets_it() {
    let (hub, _incoming) = UdpHub::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .unwrap();

    let peer = NodeId([0x11; 8]);
    let dst = NodeId([0x33; 8]);

    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let direct = UdpSocket::bind("127.0.0.2:0").await.unwrap();
    let direct_addr = direct.local_addr().unwrap();

    let leg = hub
        .link_relayed_via(peer, relay.local_addr().unwrap())
        .await;
    assert!(hub.upgrade_to_dual(peer, direct_addr).await.is_some());
    assert!(!leg.is_relayed(), "升级后应走直连");

    assert!(leg.demote_direct(), "新鲜直连可被降级");
    assert!(leg.is_relayed(), "降级后出口回落中继");
    assert!(!leg.demote_direct(), "已降级链路不重复降级");

    // 关键：降级后探测帧必须仍发往**直连地址**（破冰的唯一手段）。
    leg.send_probe(frame(peer, dst, b"probe")).await.unwrap();
    assert!(
        recv_from(&direct, Duration::from_secs(2)).await.is_some(),
        "降级后探测帧必须仍发往直连地址（否则直连永久锁死在中继）"
    );
    assert!(
        recv_from(&relay, Duration::from_millis(200))
            .await
            .is_none(),
        "探测帧不得回落中继"
    );
}

/// H0-1：降级状态下收到对端一手直连帧 → 立即重新点亮直连入口。
#[tokio::test]
async fn direct_frame_after_demote_relights_direct_ingress() {
    let (hub, _incoming) = UdpHub::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .unwrap();
    let hub_addr = hub.local_addr().unwrap();

    let peer = NodeId([0x11; 8]);
    let dst = NodeId([0x33; 8]);

    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let direct = UdpSocket::bind("127.0.0.2:0").await.unwrap();
    let direct_addr = direct.local_addr().unwrap();

    let leg = hub
        .link_relayed_via(peer, relay.local_addr().unwrap())
        .await;
    assert!(hub.upgrade_to_dual(peer, direct_addr).await.is_some());
    assert!(leg.demote_direct());
    assert!(leg.is_relayed(), "降级后先回中继");

    direct
        .send_to(&frame(peer, dst, b"hello"), hub_addr)
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(2), leg.recv())
        .await
        .expect("降级后直连帧仍须进入同一通道")
        .unwrap();
    assert!(mobihop_proto::decode_frame(&got).is_ok());
    assert!(
        !leg.is_relayed(),
        "对端直连帧必须重新点亮直连入口（旧实现因 direct 已清空而永远不亮）"
    );
    assert!(leg.last_ingress_direct(), "最近一帧应记为直连入口");
}
