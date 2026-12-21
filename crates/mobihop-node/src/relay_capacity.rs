//! 盲中继房间容量的客户端侧镜像（U-26 方案 A）。
//!
//! 中继在 `AuthAccept.room_limit` 里回"自己公布的上限 + 本房间累计拒绝数"，节点把它记在这里，
//! 供 `status` / 前端显示，并在拒绝数持续增长时给出可见告警。
//!
//! **为什么用进程级全局**：与 [`crate::punch_runtime::stun_status`] 同一范式 —— 中继控制循环
//! 埋得比较深，把 `Arc` 一路穿进 RPC handler 的收益不如一个带锁快照。这里只存**最近一次**
//! 认证结果，不做历史累积。

use mobihop_proto::RelayRoomLimit;
use std::sync::{Mutex as StdMutex, OnceLock};

/// 拒绝数告警阈值：房间累计拒绝增长到这个量级才值得打扰用户。
///
/// 默认房间上限 1 MiB/s（≈ 8.4 Mbps），一次满速上传几十秒就会撞出几十万次拒绝，
/// 阈值取 1000 可以做到"刚开始被限速就提示"，又不至于被零星丢弃触发。
const REJECT_WARN_STEP: u64 = 1_000;

#[derive(Clone, Copy, Debug)]
struct CapacityState {
    limit: RelayRoomLimit,
    /// 上次告警时的拒绝计数（用于节流）。
    warned_at: u64,
}

fn cell() -> &'static StdMutex<Option<CapacityState>> {
    static CELL: OnceLock<StdMutex<Option<CapacityState>>> = OnceLock::new();
    CELL.get_or_init(|| StdMutex::new(None))
}

/// 记录（或更新）中继下发的房间容量。
///
/// 只在 `AuthAccept` 携带 `room_limit` 时调用；令牌中继/旧中继不携带，保持 `None`。
pub fn record(limit: RelayRoomLimit) {
    let mut guard = cell().lock().unwrap_or_else(|e| e.into_inner());
    let first = guard.is_none();
    let changed = guard.as_ref().is_some_and(|state| {
        state.limit.max_bytes_per_window != limit.max_bytes_per_window
            || state.limit.max_packets_per_window != limit.max_packets_per_window
            || state.limit.window_ms != limit.window_ms
    });
    if first || changed {
        if let Some(bps) = limit.bytes_per_sec() {
            tracing::info!(
                max_bytes_per_window = limit.max_bytes_per_window,
                max_packets_per_window = limit.max_packets_per_window,
                window_ms = limit.window_ms,
                effective_mbps = (bps as f64) * 8.0 / 1e6,
                "盲中继房间限速已下发（超过此上限的帧会被中继丢弃）"
            );
        }
    }
    let warned_at = guard.as_ref().map_or(0, |state| state.warned_at);
    *guard = Some(CapacityState { limit, warned_at });
}

/// 探针式告警：拒绝数比上次告警增长超过 [`REJECT_WARN_STEP`] 时打一条 WARN（节流）。
pub fn note_rejected(rejected_packets: u64) {
    let mut guard = cell().lock().unwrap_or_else(|e| e.into_inner());
    let Some(state) = guard.as_mut() else {
        return;
    };
    if rejected_packets < state.warned_at.saturating_add(REJECT_WARN_STEP) {
        return;
    }
    state.warned_at = rejected_packets;
    let mbps = state
        .limit
        .bytes_per_sec()
        .map(|bps| (bps as f64) * 8.0 / 1e6);
    tracing::warn!(
        rejected_total = rejected_packets,
        relay_limit_mbps = mbps,
        "中继正在丢弃本房间的帧（房间级限速）：吞吐低于中继上限时属正常，持续增长说明已经撞上限"
    );
}

/// 最近一次中继下发的房间容量（`None` = 令牌中继/旧中继/尚未注册）。
pub fn snapshot() -> Option<RelayRoomLimit> {
    cell()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .map(|state| state.limit)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limit(rejected: u64) -> RelayRoomLimit {
        RelayRoomLimit {
            max_bytes_per_window: 1 << 20,
            max_packets_per_window: 2_000,
            window_ms: 1_000,
            rejected_packets: rejected,
        }
    }

    #[test]
    fn effective_rate_matches_default_room_budget() {
        let l = limit(0);
        // 1 MiB / 1 s ⇒ 8.388608 Mbps；2000 pkt / 1 s。
        assert_eq!(l.bytes_per_sec(), Some(1_048_576));
        assert_eq!(l.packets_per_sec(), Some(2_000));
        assert_eq!((l.bytes_per_sec().unwrap() as f64) * 8.0 / 1e6, 8.388608);
    }

    #[test]
    fn zero_window_is_not_a_rate() {
        let l = RelayRoomLimit {
            window_ms: 0,
            ..limit(0)
        };
        assert_eq!(l.bytes_per_sec(), None);
        assert_eq!(l.packets_per_sec(), None);
    }

    #[test]
    fn record_and_snapshot_roundtrip() {
        record(limit(0));
        assert_eq!(snapshot().map(|l| l.max_bytes_per_window), Some(1 << 20));
        // 拒绝增长但未到阈值：既不 panic 也不改写上限。
        note_rejected(10);
        assert_eq!(snapshot().map(|l| l.max_bytes_per_window), Some(1 << 20));
    }
}
