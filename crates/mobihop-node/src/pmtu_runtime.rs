//! Phase 1：节点级每路径 DPLPMTUD 运行时（探针循环 + 入站认证回显 + 按节点注册表）。
//!
//! 使用 `Weak<PmtuTable>` 按 `NodeId` 索引：
//! - 多节点同进程测试严格隔离，互不污染；
//! - 节点退出时弱引用自动失效释放，零内存泄漏；
//! - RPC / Doctor 可直接只读查询实时 PMTU 状态。

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mobihop_proto::NodeId;
use mobihop_routing::Router;
use mobihop_transport::link::LinkTransportKind;
use mobihop_transport::pmtu::{
    decode_pmtu_probe, encode_pmtu_probe_reply, encode_pmtu_probe_request, verify_pmtu_probe,
    AddrFamily, PathKind, PmtuKey, PmtuTable, PMTU_KIND_REPLY, PMTU_KIND_REQUEST,
};
use mobihop_transport::UdpHub;

/// 后台 PMTU 探测巡检周期。
const PMTU_TICK_INTERVAL: Duration = Duration::from_secs(2);

struct RegistryEntry {
    table: Weak<PmtuTable>,
    probe_enabled: bool,
    mss_clamp_enabled: bool,
}

fn registry() -> &'static StdMutex<HashMap<NodeId, RegistryEntry>> {
    static REG: OnceLock<StdMutex<HashMap<NodeId, RegistryEntry>>> = OnceLock::new();
    REG.get_or_init(|| StdMutex::new(HashMap::new()))
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 注册节点级 `PmtuTable`（弱引用，节点退出后自动回收）。
pub fn register(
    self_id: NodeId,
    table: &Arc<PmtuTable>,
    probe_enabled: bool,
    mss_clamp_enabled: bool,
) {
    let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
    reg.retain(|_, entry| entry.table.strong_count() > 0);
    reg.insert(
        self_id,
        RegistryEntry {
            table: Arc::downgrade(table),
            probe_enabled,
            mss_clamp_enabled,
        },
    );
}

/// 读取指定节点的 PMTU 诊断快照（供 `/api/v1/status`、`/metrics` 与 Doctor 使用）。
pub fn status_for(self_id: NodeId) -> Option<mhop_rpc::PmtuStatusSnapshot> {
    let (table, probe_enabled, mss_clamp_enabled) = {
        let reg = registry().lock().unwrap_or_else(|e| e.into_inner());
        let entry = reg.get(&self_id)?;
        (
            entry.table.upgrade()?,
            entry.probe_enabled,
            entry.mss_clamp_enabled,
        )
    };
    let snaps = table.snapshots();
    let blackhole_fallbacks = snaps.iter().map(|s| s.blackhole_fallbacks).sum();
    let emsgsize_fallbacks = snaps.iter().map(|s| s.emsgsize_fallbacks).sum();
    let peers = snaps
        .into_iter()
        .map(|s| mhop_rpc::PmtuPeerStatus {
            peer: s.peer.to_string(),
            path_kind: s.path_kind.as_str().to_string(),
            addr_family: s.addr_family.as_str().to_string(),
            state: s.state.as_str().to_string(),
            effective_mtu: s.effective_mtu,
            upper_bound: s.upper_bound,
            blackhole_fallbacks: s.blackhole_fallbacks,
            emsgsize_fallbacks: s.emsgsize_fallbacks,
        })
        .collect();
    Some(mhop_rpc::PmtuStatusSnapshot {
        probe_enabled,
        mss_clamp_enabled,
        ptb_injected: table.ptb_injected(),
        mss_clamped: table.mss_clamped(),
        blackhole_fallbacks,
        emsgsize_fallbacks,
        peers,
    })
}

/// 处理入站 `UdpProbe (0x08)` 中的 `MPMT` 认证 PMTU 帧。
///
/// 返回 `true` 表示该帧确为 `MPMT` 帧（已消费，调用方无需再交给传统 `Ping/Pong` 探针逻辑）；
/// 返回 `false` 表示为传统 `Ping/Pong` `UdpProbe`，调用方照常处理。
pub async fn handle_incoming_probe(
    table: &PmtuTable,
    self_id: NodeId,
    hub: &UdpHub,
    addr: SocketAddr,
    header_src: NodeId,
    payload: &[u8],
) -> bool {
    let Some(msg) = decode_pmtu_probe(payload) else {
        return false;
    };
    match msg.kind {
        PMTU_KIND_REQUEST => {
            if !verify_pmtu_probe(table.probe_key(), header_src, self_id, &msg) {
                tracing::debug!(%header_src, %addr, "拒绝未认证或被篡改的 PMTU 请求探针");
                return true;
            }
            if let Some(reply) = encode_pmtu_probe_reply(
                table.probe_key(),
                self_id,
                header_src,
                msg.probe_mtu,
                msg.nonce,
            ) {
                if let Err(e) = hub.send_probe_to(addr, reply).await {
                    tracing::debug!(error = %e, %addr, "PMTU 探针应答发送失败");
                }
            }
        }
        PMTU_KIND_REPLY => {
            if !verify_pmtu_probe(table.probe_key(), header_src, self_id, &msg) {
                tracing::debug!(%header_src, %addr, "拒绝未认证或被篡改的 PMTU 应答探针");
                return true;
            }
            let now_ms = unix_now_ms();
            let accepted = table.on_probe_ack(header_src, msg.nonce, msg.probe_mtu, now_ms);
            if accepted {
                tracing::debug!(
                    peer = %header_src,
                    mtu = msg.probe_mtu,
                    "PMTU 探测确认，已更新每路径有效 MTU"
                );
            }
        }
        _ => {}
    }
    true
}

/// 启动节点后台每路径 DPLPMTUD 探测任务。
pub fn spawn_probe_loop(
    table: Arc<PmtuTable>,
    self_id: NodeId,
    hub: Arc<UdpHub>,
    router: Router,
    net_gen: Arc<AtomicU64>,
    enabled: bool,
) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(PMTU_TICK_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut active_peers = HashSet::<NodeId>::new();
        loop {
            ticker.tick().await;
            let now_ms = unix_now_ms();
            let cur_gen = net_gen.load(Ordering::Relaxed);
            table.check_timeouts(now_ms);

            let peers = router.link_ids().await;
            let cur_set: HashSet<NodeId> = peers.iter().copied().collect();
            for stale in active_peers.difference(&cur_set) {
                table.remove_peer(*stale);
            }
            active_peers = cur_set;

            for peer in peers {
                let Some(link) = router.current_link(peer).await else {
                    continue;
                };
                let path_kind = match link.transport_kind() {
                    LinkTransportKind::Ws => PathKind::WsRelay,
                    _ if link.is_relayed() => PathKind::Relay,
                    _ => PathKind::Direct,
                };
                let addr = link.peer_addr();
                let addr_family = addr.map(AddrFamily::from_addr).unwrap_or(AddrFamily::V4);
                table.ensure_path(PmtuKey {
                    peer,
                    path_kind,
                    addr_family,
                    net_gen: cur_gen,
                });

                if !enabled || path_kind != PathKind::Direct {
                    continue;
                }
                let Some(dst_addr) = addr else {
                    continue;
                };
                let Some(action) = table.next_probe(peer, now_ms) else {
                    continue;
                };
                let Some(frame) = encode_pmtu_probe_request(
                    table.probe_key(),
                    self_id,
                    peer,
                    action.probe_mtu,
                    action.nonce,
                ) else {
                    continue;
                };
                match hub.send_pmtu_probe_to(dst_addr, frame).await {
                    Ok(true) => {}
                    Ok(false) => {
                        tracing::info!(
                            %peer,
                            %dst_addr,
                            failed_mtu = action.probe_mtu,
                            "PMTU 探测触发 EMSGSIZE，立即回退有效 MTU"
                        );
                        table.on_emsgsize(peer, action.probe_mtu, now_ms);
                    }
                    Err(e) => {
                        tracing::debug!(%peer, %dst_addr, error = %e, "PMTU 探测发送失败");
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use mobihop_proto::decode_frame_exact;
    use mobihop_transport::pmtu::{derive_pmtu_probe_key, PmtuConfig};

    #[tokio::test]
    async fn loopback_authenticated_pmtu_probe_advances_effective_mtu() {
        let a_id = NodeId([0x0a; 8]);
        let b_id = NodeId([0x0b; 8]);
        let key = derive_pmtu_probe_key(&[0x55; 32], &[0x66; 32]);
        let table_a = Arc::new(PmtuTable::new(PmtuConfig::default(), key));
        let table_b = Arc::new(PmtuTable::new(PmtuConfig::default(), key));
        register(a_id, &table_a, true, true);

        let (hub_a, _in_a) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let (hub_b, _in_b) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let addr_a = hub_a.local_addr().unwrap();
        let addr_b = hub_b.local_addr().unwrap();
        let mut probes_a = hub_a.observe_probes();
        let mut probes_b = hub_b.observe_probes();

        table_a.ensure_path(PmtuKey {
            peer: b_id,
            path_kind: PathKind::Direct,
            addr_family: AddrFamily::V4,
            net_gen: 1,
        });
        let action = table_a.next_probe(b_id, 100).unwrap();
        assert_eq!(action.probe_mtu, 1320);
        let req =
            encode_pmtu_probe_request(&key, a_id, b_id, action.probe_mtu, action.nonce).unwrap();
        assert!(hub_a.send_pmtu_probe_to(addr_b, req).await.unwrap());

        // B 收到认证请求并回显轻量应答
        let (src_b, frame_b) = tokio::time::timeout(Duration::from_secs(2), probes_b.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(src_b, addr_a);
        let (hdr_b, pl_b) = decode_frame_exact(&frame_b).unwrap();
        assert!(handle_incoming_probe(&table_b, b_id, &hub_b, src_b, hdr_b.src, pl_b).await);

        // A 收到认证应答后推进有效 MTU 到 1320
        let (src_a, frame_a) = tokio::time::timeout(Duration::from_secs(2), probes_a.recv())
            .await
            .unwrap()
            .unwrap();
        let (hdr_a, pl_a) = decode_frame_exact(&frame_a).unwrap();
        assert!(handle_incoming_probe(&table_a, a_id, &hub_a, src_a, hdr_a.src, pl_a).await);
        assert_eq!(table_a.effective_mtu(b_id), 1320);

        let snap = status_for(a_id).expect("应能通过节点注册表查询 PMTU 状态");
        assert!(snap.probe_enabled);
        assert!(snap.mss_clamp_enabled);
        assert_eq!(snap.peers.len(), 1);
        assert_eq!(snap.peers[0].effective_mtu, 1320);

        // 释放强引用后自动失效，无内存泄漏
        drop(table_a);
        assert!(status_for(a_id).is_none());
    }

    #[tokio::test]
    async fn forged_pmtu_probe_is_dropped_without_reply() {
        let a_id = NodeId([0x0c; 8]);
        let b_id = NodeId([0x0d; 8]);
        let good_key = derive_pmtu_probe_key(&[1; 32], &[2; 32]);
        let bad_key = derive_pmtu_probe_key(&[1; 32], &[9; 32]);
        let table_b = Arc::new(PmtuTable::new(PmtuConfig::default(), good_key));
        let (hub_a, _in_a) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let (hub_b, _in_b) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let mut probes_a = hub_a.observe_probes();

        let forged = encode_pmtu_probe_request(&bad_key, a_id, b_id, 1360, 7).unwrap();
        let (hdr, pl) = decode_frame_exact(&forged).unwrap();
        let consumed = handle_incoming_probe(
            &table_b,
            b_id,
            &hub_b,
            hub_a.local_addr().unwrap(),
            hdr.src,
            pl,
        )
        .await;
        assert!(consumed, "伪造的 MPMT 帧仍应被拦截，不回退到传统探针");
        let reply = tokio::time::timeout(Duration::from_millis(120), probes_a.recv()).await;
        assert!(reply.is_err(), "伪造探针不得收到任何应答");
    }
}
