//! H3-1 选路：备用下一跳、水平分割、发送失败如实上报。
//!
//! 三条契约：
//! 1. 无链路时 `send_frame` 必须返回 `NoRoute`（以前 `send_to` 静默，永远 `Ok`）；
//! 2. 主用下一跳发不出去时，**同一次调用内**改走备用首跳，不等下一次路由重算；
//! 3. 中继帧的下一跳如果就是上一跳，改用备用（水平分割），备用也指向来源才丢弃。

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::{encode_frame, Header, MessageType, NodeId};
use mobihop_routing::{route::RouteDecision, Router, RoutingError, VirtualIpTable};
use mobihop_transport::{LinkConfig, MemoryLink, MemoryNetwork, PeerLink};
use tokio::sync::mpsc;
use tokio::time::timeout;

struct TestNode {
    router: Router,
    data_rx: mpsc::Receiver<Bytes>,
}

impl TestNode {
    fn new() -> Self {
        let (router, data_rx) =
            Router::new(IdentityKey::generate(), TunnelKey::generate()).unwrap();
        Self { router, data_rx }
    }

    fn id(&self) -> NodeId {
        self.router.self_id()
    }
}

fn nid(v: u8) -> NodeId {
    NodeId([v; 8])
}

fn data_frame(src: NodeId, dst: NodeId, payload: &[u8]) -> Bytes {
    let header = Header::new(MessageType::Data, src, dst, 1, payload.len() as u16);
    let mut buf = Vec::new();
    encode_frame(&header, payload, &mut buf).unwrap();
    Bytes::from(buf)
}

/// 直接从链路上取一条业务帧（用于目的节点不是接收端的场景）。
async fn recv_data_raw(link: &mut MemoryLink) -> Option<Vec<u8>> {
    timeout(Duration::from_secs(2), async {
        loop {
            let f = link.recv().await.ok()?;
            let (h, p) = mobihop_proto::decode_frame(&f).ok()?;
            if h.msg_type == MessageType::Data {
                return Some(p.to_vec());
            }
        }
    })
    .await
    .ok()
    .flatten()
}

/// 收到一条业务帧即返回其载荷（跳过 Gossip/Ping 等控制帧）。
async fn recv_data(rx: &mut mpsc::Receiver<Bytes>) -> Option<Vec<u8>> {
    timeout(Duration::from_secs(2), async {
        loop {
            let f = rx.recv().await?;
            let (h, p) = mobihop_proto::decode_frame(&f).ok()?;
            if h.msg_type == MessageType::Data {
                return Some(p.to_vec());
            }
        }
    })
    .await
    .ok()
    .flatten()
}

#[tokio::test]
async fn route_without_link_reports_no_route() {
    let a = TestNode::new();
    let dst = nid(0xD1);
    let ghost = nid(0xD2);
    // 转发表里到 dst 的下一跳是 ghost，但没有到 ghost 的链路：必须如实报 NoRoute。
    a.router.tables().update_routes(
        HashMap::from([(dst, RouteDecision::primary_only(ghost))]),
        VirtualIpTable::new(),
    );

    let err = a
        .router
        .send_frame(data_frame(a.id(), dst, b"x"))
        .await
        .expect_err("无链路必须返回 NoRoute");
    assert!(matches!(err, RoutingError::NoRoute));
    assert_eq!(a.router.send_error_counters().0, 1, "send_no_route 计数");
    assert!(
        a.router.send_error_counters().1 >= 1,
        "send_link_error 计数"
    );
}

#[tokio::test]
async fn primary_link_failure_falls_back_to_backup_in_same_call() {
    let net = MemoryNetwork::new(21);
    let a = TestNode::new();
    let backup = TestNode::new();
    let dst = nid(0xD3);
    let vanished = nid(0xD4);

    let (ac, ca) = net.add_link(a.id(), backup.id(), LinkConfig::default());
    a.router.add_link(backup.id(), Arc::new(ac)).await.unwrap();
    let mut ca = ca;

    // 主用首跳的链路已消失（对端下线），只有备用还通：同一次 `send_frame` 内改走备用。
    a.router.tables().update_routes(
        HashMap::from([(
            dst,
            RouteDecision {
                primary: vanished,
                backup: Some(backup.id()),
            },
        )]),
        VirtualIpTable::new(),
    );

    a.router
        .send_frame(data_frame(a.id(), dst, b"fallback"))
        .await
        .expect("备用首跳应接住这一帧");

    assert_eq!(
        recv_data_raw(&mut ca).await.as_deref(),
        Some(&b"fallback"[..]),
        "备用收到了 Data"
    );
    assert_eq!(a.router.h3_counters().0, 1, "send_backup_used 计数");
}

#[tokio::test]
async fn relay_uses_backup_when_primary_is_previous_hop() {
    let net = MemoryNetwork::new(22);
    let mut a = TestNode::new();
    let b = TestNode::new();
    let c = TestNode::new();

    let (lab, lba) = net.add_link(a.id(), b.id(), LinkConfig::default());
    let (lbc, lcb) = net.add_link(b.id(), c.id(), LinkConfig::default());
    let (lca, lac) = net.add_link(c.id(), a.id(), LinkConfig::default());
    a.router.add_link(b.id(), Arc::new(lab)).await.unwrap();
    a.router.add_link(c.id(), Arc::new(lac)).await.unwrap();
    b.router.add_link(a.id(), Arc::new(lba)).await.unwrap();
    b.router.add_link(c.id(), Arc::new(lbc)).await.unwrap();

    // 用选路覆盖把 B 到 A 的主用钉在 C（C 也是这一帧的来源）上：覆盖优先于 Dijkstra，
    // 不会被 Gossip 重算冲掉；备用首跳则来自转发表里与覆盖不同的那个条目（直连 A）。
    b.router
        .set_path_overrides(HashMap::from([(a.id(), c.id())]))
        .await;

    // C 把一帧发给 A，物理上先到 B（B 是 C 的邻居）。
    drop(lca);
    let c_link_to_b = lcb;
    let frame = data_frame(c.id(), a.id(), b"horizon");
    c_link_to_b.send(frame).await.expect("C → B 链路可用");

    let got = recv_data(&mut a.data_rx).await;
    assert_eq!(got.as_deref(), Some(&b"horizon"[..]), "水平分割后改走备用");
    assert_eq!(b.router.h3_counters().1, 1, "relay_loop_switched 计数");
}

#[tokio::test]
async fn relay_drops_when_backup_also_points_back() {
    let net = MemoryNetwork::new(23);
    let mut a = TestNode::new();
    let b = TestNode::new();
    let c = TestNode::new();

    // B 只接了 C，没有任何通往 A 的链路 → 覆盖之外没有备用首跳。
    let (lbc, lcb) = net.add_link(b.id(), c.id(), LinkConfig::default());
    b.router.add_link(c.id(), Arc::new(lbc)).await.unwrap();

    // B 到 A 只有「经 C」一条，没有备用：来源就是主用，必须丢弃而不是弹回去。
    b.router
        .set_path_overrides(HashMap::from([(a.id(), c.id())]))
        .await;

    let c_to_b = lcb;
    c_to_b
        .send(data_frame(c.id(), a.id(), b"loop"))
        .await
        .expect("C → B 链路可用");

    assert!(
        recv_data(&mut a.data_rx).await.is_none(),
        "不得回弹给来源，也不得到达 A"
    );
    assert_eq!(b.router.h3_counters().2, 1, "relay_loop_dropped 计数");
}
