//! K1：`UdpHub` 分账口径 —— 纯直连链路必须记 `direct_rx`，中继节点代转必须记 `egress_transit`。
//!
//! 背景（K0 实测，见外部归档：`架构与安全文档` §5）：
//!
//! - **F-1**：`direct_rx` 只在「对端有中继腿」时自增。**纯直连链路**（seed / 对端直连，
//!   没有中继腿）的每一帧都落进 `plain_rx`，于是「整条链路 100% 直连」却报
//!   `direct_rx = 0 / plain_rx = 1,883,063`。
//! - **F-2**：中继节点是按普通邻居链路接入的（`link_to`，`relayed == false`），
//!   「经中继上传」被统计成 `egress_direct`：netns 中继组 `egress_direct = 3,868,084`
//!   而 `egress_relay = 1,313`，看着像直连，实际全走中继。
//!
//! 本文件把三条不变量钉在代码里：纯直连可证、占位条目不冒充直连、代转不污染直连。
//!
//! 用**单个测试函数顺序推进**：这些是进程级全局原子量，多个 `#[tokio::test]`
//! 并发跑会互相污染增量断言。

use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use mobihop_proto::{encode_frame, Flags, Header, MessageType, NodeId};
use mobihop_transport::{PeerLink, UdpHub};
use tokio::net::UdpSocket;

fn frame(src: NodeId, dst: NodeId, payload: &[u8]) -> Bytes {
    let header = Header::new(MessageType::Data, src, dst, 1, payload.len() as u16);
    let mut buf = Vec::new();
    encode_frame(&header, payload, &mut buf).unwrap();
    Bytes::from(buf)
}

fn relayed_frame(src: NodeId, dst: NodeId, payload: &[u8]) -> Bytes {
    let header = Header::new(MessageType::Data, src, dst, 1, payload.len() as u16)
        .with_flags(Flags::empty().with_relayed(true));
    let mut buf = Vec::new();
    encode_frame(&header, payload, &mut buf).unwrap();
    Bytes::from(buf)
}

/// 收帧侧快照：`(rx_total, plain, direct_rx, relay_rx, unknown)`。
fn rx_snapshot() -> (u64, u64, u64, u64, u64) {
    let rx = UdpHub::rx_diag();
    let direct = UdpHub::direct_diag();
    let relay = UdpHub::relay_stats();
    (rx.0, rx.1, direct.2, relay.2, direct.4)
}

/// 出口侧快照：`(egress_direct, egress_relay, egress_transit)`。
fn egress_snapshot() -> (u64, u64, u64) {
    let (direct, relay) = UdpHub::egress_counts();
    (direct, relay, UdpHub::egress_transit())
}

/// 轮询某个计数直到它增长（或超时），返回超时前的最后一次快照。
///
/// 为什么不直接 `recv()` 后取快照：通道里可能还留着上一阶段的帧，
/// `recv()` 会立刻返回旧帧，此时新帧可能还没进分解循环 —— 断言就会读到旧值
/// （本文件第一版正是这样误判「promote 没生效」）。
async fn wait_growth(base: (u64, u64, u64, u64, u64)) -> (u64, u64, u64, u64, u64) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let snap = rx_snapshot();
        if snap.0 > base.0 && snap.0 != 0 {
            // rx_total 变化说明这一帧已被分解；再看它落进哪个桶。
            return snap;
        }
        if tokio::time::Instant::now() >= deadline {
            return snap;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// 收一帧（带超时），返回是否收到。
async fn drain(link: &mobihop_transport::hub::HubLink) -> bool {
    tokio::time::timeout(Duration::from_secs(2), link.recv())
        .await
        .is_ok_and(|r| r.is_ok())
}

#[tokio::test]
async fn accounting_separates_pure_direct_relay_and_transit() {
    let (hub, _incoming) = UdpHub::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .unwrap();
    let hub_addr = hub.local_addr().unwrap();
    let peer = NodeId([0x21; 8]);
    let dst = NodeId([0x42; 8]);

    // ---- 阶段 1：纯直连链路（无中继腿）必须记 direct_rx ----
    let direct_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let plain_link = hub.link_to(direct_sock.local_addr().unwrap()).await;

    let before = rx_snapshot();
    direct_sock
        .send_to(&frame(peer, dst, b"pure-direct"), hub_addr)
        .await
        .unwrap();
    let after = wait_growth(before).await;
    assert!(drain(&plain_link).await, "纯直连链路的帧必须投递");

    let direct_delta = after.2 - before.2;
    let plain_delta = after.1 - before.1;
    assert!(
        direct_delta >= 1,
        "纯直连链路的入站帧必须记 direct_rx（K0 F-1：实测报了 0）"
    );
    assert_eq!(
        plain_delta, 0,
        "建过链的纯直连地址不得再记 plain_rx（否则同一帧被算两次，分账残差会变负）"
    );
    // 分账恒等式：本阶段收帧数 == direct + plain + relay + unknown 的增量。
    let total_delta = after.0 - before.0;
    let sum_delta =
        (after.2 - before.2) + (after.1 - before.1) + (after.3 - before.3) + (after.4 - before.4);
    assert_eq!(
        total_delta, sum_delta,
        "rx_total 必须等于四类入站之和（残差 0），实际 total={total_delta} sum={sum_delta}"
    );
    assert!(!plain_link.is_relayed(), "纯直连链路的入口恒为直连");

    // ---- 阶段 2：占位条目（入站发现刚建、尚未建链）只记 plain ----
    let newcomer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let before = rx_snapshot();
    newcomer
        .send_to(&frame(peer, dst, b"placeholder"), hub_addr)
        .await
        .unwrap();
    // 占位帧走的是「未知来源」入口，随后由节点侧消费入站发现通道。
    let after = wait_growth(before).await;
    assert!(
        after.4 > before.4,
        "未登记地址的首帧必须记 unknown（未知来源），它是「映射端口与通告不一致」的唯一证据"
    );
    assert_eq!(after.2 - before.2, 0, "未登记地址的帧不得冒充直连入站");

    // 同一地址的第二帧命中占位条目 ⇒ plain（尚未建链，不能算直连）。
    let before = rx_snapshot();
    newcomer
        .send_to(&frame(peer, dst, b"placeholder-2"), hub_addr)
        .await
        .unwrap();
    let after = wait_growth(before).await;
    assert!(
        after.1 > before.1,
        "占位条目的入站帧必须记 plain（它的语义就是「还没建链」）"
    );
    assert_eq!(after.2 - before.2, 0, "占位条目不得记直连入站");

    // 建链后同一地址升级为直连入口（这是 F-1 的真机形态：占位条目被复用）。
    let promoted = hub.link_to(newcomer.local_addr().unwrap()).await;
    let before = rx_snapshot();
    newcomer
        .send_to(&frame(peer, dst, b"promoted"), hub_addr)
        .await
        .unwrap();
    let after = wait_growth(before).await;
    assert!(drain(&promoted).await, "占位地址建链后必须能收到帧");
    assert!(
        after.2 > before.2,
        "占位条目建链后必须改记 direct_rx（否则这条链路一辈子按 plain 记账）"
    );
    assert_eq!(
        after.1 - before.1,
        0,
        "建链后不得再记 plain（两条口径互斥，否则残差为负）"
    );

    // ---- 阶段 3：中继腿的入站帧只记 relay ----
    let relay_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let leg = hub
        .link_relayed_via(peer, relay_sock.local_addr().unwrap())
        .await;
    let before = rx_snapshot();
    relay_sock
        .send_to(&relayed_frame(peer, dst, b"via-relay"), hub_addr)
        .await
        .unwrap();
    let after = wait_growth(before).await;
    assert!(drain(&leg).await, "中继腿的帧必须投递");
    assert!(after.3 > before.3, "经中继到达的帧必须记 relay_rx");
    assert_eq!(
        after.2 - before.2,
        0,
        "中继入口不得记 direct_rx（K0 F-1 的反向误判：netns 中继组记了 183 万直连收）"
    );

    // ---- 阶段 4：交给中继节点代转的出口自成一桶 ----
    let transit_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let transit_link = hub
        .link_to_transit(transit_sock.local_addr().unwrap())
        .await;
    let direct_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let plain_link2 = hub.link_to(direct_peer.local_addr().unwrap()).await;

    let before = egress_snapshot();
    transit_link
        .send(Bytes::from_static(b"to-relay"))
        .await
        .unwrap();
    let after = egress_snapshot();
    assert_eq!(
        after.2 - before.2,
        1,
        "发给中继节点代转的帧必须记 egress_transit"
    );
    assert_eq!(
        after.0 - before.0,
        0,
        "代转帧不得记 egress_direct（K0 F-2：中继组曾报 386 万直连出口）"
    );
    assert_eq!(after.1 - before.1, 0, "代转帧也不是中继腿出口");

    let before = egress_snapshot();
    plain_link2
        .send(Bytes::from_static(b"to-peer"))
        .await
        .unwrap();
    let after = egress_snapshot();
    assert_eq!(after.0 - before.0, 1, "点对点直连出口仍记 egress_direct");
    assert_eq!(after.2 - before.2, 0, "直连出口不得记入代转桶");
    // ---- 阶段 4b：入站探针必须单独入账（否则 rx_total 恒定多出几帧）----
    let probe_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    // 裸负载（解不出 32B 头）必须记 undecodable：否则 rx_total 恒定多出几帧。
    let before = rx_snapshot();
    let undec_before = UdpHub::undecodable_rx_count();
    probe_sock.send_to(b"not-a-frame", hub_addr).await.unwrap();
    let after = wait_growth(before).await;
    assert_eq!(
        UdpHub::undecodable_rx_count() - undec_before,
        1,
        "解不出帧头的入站数据报必须记 undecodable（分账第七类）"
    );
    assert_eq!(after.0 - before.0, 1, "该数据报只应贡献一次 rx_total");

    // ---- 阶段 5：链路重建（forget → 同地址首帧）后仍必须记 direct ----
    //
    // 真机形态：链路自愈会 `forget` 掉 peers 条目，随后同一地址的帧落到「未知来源」分支
    // 重建占位条目。若按占位条目归类，整条链路就变回 plain —— 同一拓扑两次实测分别得到
    // `direct_rx=580872` 与 `direct_rx=13`，分账结果取决于「有没有重建过」。
    // 用**新的 hub**：上面已给该 NodeId 建了中继腿，而「有中继腿时未验证来源一律按中继入口」
    // 是既有的安全判据（H0-1），会把这一帧正确地归成 relay，掩盖本阶段要验证的分账问题。
    let (hub2, _incoming2) = UdpHub::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .unwrap();
    let hub2_addr = hub2.local_addr().unwrap();
    let rebuild_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let first = hub2.link_to(rebuild_sock.local_addr().unwrap()).await;
    let before = rx_snapshot();
    rebuild_sock
        .send_to(&frame(peer, dst, b"before-rebuild"), hub2_addr)
        .await
        .unwrap();
    let mid = wait_growth(before).await;
    assert!(mid.2 > before.2, "建链后的首帧应记 direct");
    assert!(drain(&first).await);

    assert!(
        hub2.forget(rebuild_sock.local_addr().unwrap()).await,
        "forget 应移除该地址条目"
    );
    // 重建条目后：第 1 帧按「未知来源」入账（它确实是 peers 表里没有的地址），
    // 第 2 帧起必须按直连入账 —— 分账只允许「每轮重建丢 1 帧」，不允许整条链路退化。
    let before = rx_snapshot();
    rebuild_sock
        .send_to(&frame(peer, dst, b"after-rebuild-1"), hub2_addr)
        .await
        .unwrap();
    let after_first = wait_growth(before).await;
    assert!(
        after_first.4 > before.4,
        "重建后首帧按未知来源入账（peers 表里确实没有这个地址）"
    );

    let before = rx_snapshot();
    rebuild_sock
        .send_to(&frame(peer, dst, b"after-rebuild-2"), hub2_addr)
        .await
        .unwrap();
    let after = wait_growth(before).await;
    assert!(
        after.2 > before.2,
        "链路重建后同一地址的后续帧仍须记 direct（否则分账随重建漂移）"
    );
    assert_eq!(
        after.1 - before.1,
        0,
        "已登记过的直连地址重建条目后不得落成 plain"
    );
    // ---- 阶段 6：从中继地址到达的帧不得记直连收（K24 §6 收侧分账缺陷）----
    //
    // 真机形态：中继按 `link_to(via)` 接入（普通邻居链路），它的 peers 条目同样带
    // `ingress_direct`。于是「中继自身管理帧 / 转交但 src 未登记路由的帧」全被算成
    // `direct_rx`：强制中继（两端按 /64 封全部 UDP）实测 direct_rx 占 rx_total 的
    // 23 %%–72 %%，而出口侧 egress_direct 恒为个位数 —— 收侧与出口侧自相矛盾。
    let (hub3, _incoming3) = UdpHub::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .unwrap();
    let hub3_addr = hub3.local_addr().unwrap();
    let relay_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_sock.local_addr().unwrap();
    // 中继本身是「直连可达的普通邻居」：它的条目带 ingress_direct。
    let relay_link = hub3.link_to(relay_addr).await;
    // 对端挂在同一中继上（src = peer 的帧经该地址到达）。
    let _leg3 = hub3.link_relayed_via(peer, relay_addr).await;

    let relay_peer_id = NodeId([0x33; 8]);
    let before_via = UdpHub::relay_via_rx_count();
    let before = rx_snapshot();
    relay_sock
        .send_to(&frame(relay_peer_id, dst, b"relay-self"), hub3_addr)
        .await
        .unwrap();
    let after = wait_growth(before).await;
    assert!(drain(&relay_link).await, "中继地址的帧必须投递");
    assert_eq!(
        UdpHub::relay_via_rx_count() - before_via,
        1,
        "来自注册中继地址的帧必须记 relay_via（K24 §6）"
    );
    assert_eq!(
        after.2 - before.2,
        0,
        "中继地址的帧不得记 direct_rx —— 这正是强制中继下 direct_rx 23 %%–72 %% 的来源"
    );
    assert!(
        after.3 > before.3,
        "它同时仍算中继入口（relay_rx 已含 relay_via）"
    );
    assert_eq!(after.0 - before.0, 1, "该帧只应贡献一次 rx_total");

    // 对照：src 命中中继路由的帧照旧记 relay_rx、且不涨 relay_via。
    let before_via = UdpHub::relay_via_rx_count();
    let before = rx_snapshot();
    relay_sock
        .send_to(&relayed_frame(peer, dst, b"via-leg"), hub3_addr)
        .await
        .unwrap();
    let after = wait_growth(before).await;
    assert!(after.3 > before.3, "登记者中继路由的帧记 relay_rx");
    assert_eq!(
        UdpHub::relay_via_rx_count() - before_via,
        0,
        "命中中继路由的帧不重复计入 relay_via（同一帧只入一类明细，避免重复计数）"
    );
    assert_eq!(after.2 - before.2, 0, "中继入口不得记 direct_rx");

    // ---- 阶段 7：中继腿登记之前的窗口（配置中继地址已预先登记）----
    //
    // 真机形态：节点启动时先 `link_to(transit)` 建中继链路（peers 条目带 `ingress_direct`），
    // 中继腿要等到「直连失效、回退中继」才建立。这个窗口里中继转交来的帧没有腿可匹配，
    // 以前会落进 direct_rx —— 实测每轮残差 24–36 帧。现在配置中继地址在启动时就登记，
    // 没有腿也按 relay_via 归类。
    let (hub4, _incoming4) = UdpHub::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .unwrap();
    let hub4_addr = hub4.local_addr().unwrap();
    let relay_sock4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr4 = relay_sock4.local_addr().unwrap();
    hub4.note_relay_addr(relay_addr4);
    let relay_link4 = hub4.link_to(relay_addr4).await;
    // 注意：此处**没有** link_relayed_via —— 正是「腿还没建」的窗口。
    let before_via = UdpHub::relay_via_rx_count();
    let before = rx_snapshot();
    relay_sock4
        .send_to(&frame(relay_peer_id, dst, b"pre-leg"), hub4_addr)
        .await
        .unwrap();
    let after = wait_growth(before).await;
    assert!(drain(&relay_link4).await, "中继地址的帧必须投递");
    assert_eq!(
        UdpHub::relay_via_rx_count() - before_via,
        1,
        "已登记的配置中继地址：腿未建立时也必须记 relay_via"
    );
    assert_eq!(
        after.2 - before.2,
        0,
        "腿未建立的窗口里不得把中继帧记成 direct_rx（K24 残差 24–36 帧的来源）"
    );
    assert_eq!(after.0 - before.0, 1, "该帧只应贡献一次 rx_total");

    // ---- 阶段 8：WSS 边缘房间出口单列一桶（此前完全不可见）----
    //
    // 真机反馈「中继与路径卡片的中继帧从来没有反应」：跨 NAT 走 CF 边缘房间时，
    // 业务帧全程经 WSS RoomLink——UDP 三桶一帧不涨。record_ws_relay_egress 是
    // RoomLink 发送成功后的记账入口：只涨 ws 桶、刷新任意出口时刻，不碰直连证据。
    let ws_before = UdpHub::egress_ws_relay();
    let last_before = UdpHub::egress_last_ms();
    let (direct_before, relay_before) = UdpHub::egress_counts();
    UdpHub::record_ws_relay_egress();
    UdpHub::record_ws_relay_egress();
    assert_eq!(
        UdpHub::egress_ws_relay() - ws_before,
        2,
        "WSS 出口必须记进单列桶"
    );
    let (direct_after, relay_after) = UdpHub::egress_counts();
    assert_eq!(direct_after - direct_before, 0, "WSS 帧不得记进直连桶");
    assert_eq!(relay_after - relay_before, 0, "WSS 帧不得混进 UDP 中继腿桶");
    assert!(
        UdpHub::egress_last_ms().unwrap() >= last_before.unwrap_or(0),
        "WSS 出口刷新任意出口时刻"
    );
}
