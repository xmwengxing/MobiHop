//! 配置链路（`[[seeds]]` / `[[relays]]`）自愈决策的确定性单测。
//!
//! 背景（P2 缺陷 D1，真机实测）：路由层活性超时（2s）会摘除静默邻居，而节点只在**启动时**
//! 建链；于是「中继 `kill -9` 后同 data_dir 重拉」「veth 闪断」都会让链路永久消失，
//! 必须重启节点进程才能恢复。
//!
//! 修复后新增的自愈 tick 依赖两个纯函数：
//! - [`decide_link_heal`]：要不要重建（缺失 / relay 会话陈旧）；
//! - [`tick_relay_health`] / [`after_relink`]：会话健康状态推进。
//!

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use mobihop_node::node::{
    after_relink, decide_link_heal, direct_under_relay_delay, heal_backoff, heal_log_due,
    tick_relay_health, HealBackoff, LinkHealReason, RelaySessionState, DIRECT_UNDER_RELAY_BASE,
    DIRECT_UNDER_RELAY_MAX, DIRECT_UNDER_RELAY_MID, RELAY_STALE_HEARTBEAT_MISSES,
};

fn relay() -> RelaySessionState {
    RelaySessionState::default()
}

#[test]
fn seed_link_present_is_not_rebuilt() {
    let state = RelaySessionState::default();
    assert_eq!(decide_link_heal(false, true, state), None);
}

#[test]
fn seed_link_missing_is_rebuilt_once() {
    let state = RelaySessionState::default();
    assert_eq!(
        decide_link_heal(false, true, state),
        None,
        "链路存在时不得重建（避免每 tick 白重启 recv_loop）"
    );
    assert_eq!(
        decide_link_heal(false, false, state),
        Some(LinkHealReason::MissingLink)
    );
}

#[test]
fn relay_link_missing_is_rebuilt_even_with_fresh_session_state() {
    assert_eq!(
        decide_link_heal(true, false, relay()),
        Some(LinkHealReason::MissingLink)
    );
}

#[test]
fn relay_silent_heartbeats_are_counted_and_saturate() {
    let mut state = relay();
    for _ in 0..RELAY_STALE_HEARTBEAT_MISSES {
        tick_relay_health(&mut state, false);
    }
    assert_eq!(state.misses, RELAY_STALE_HEARTBEAT_MISSES);
    // 阈值以下不应重建。
    let mut below = relay();
    tick_relay_health(&mut below, false);
    tick_relay_health(&mut below, false);
    assert_eq!(below.misses, RELAY_STALE_HEARTBEAT_MISSES - 1);
    assert_eq!(
        decide_link_heal(true, true, below),
        None,
        "连续无应答未达阈值时不得重建"
    );
    // 饱和不溢出：已到上限再 +1 仍为上限。
    let mut state = relay();
    state.misses = u32::MAX;
    tick_relay_health(&mut state, false);
    assert_eq!(state.misses, u32::MAX);
}

#[test]
fn relay_stale_session_is_rebuilt_at_threshold() {
    let mut state = relay();
    for _ in 0..RELAY_STALE_HEARTBEAT_MISSES {
        tick_relay_health(&mut state, false);
    }
    assert_eq!(
        decide_link_heal(true, true, state),
        Some(LinkHealReason::StaleSession),
        "链路在、但连续 {} 次心跳无应答 → 必须视为会话陈旧",
        RELAY_STALE_HEARTBEAT_MISSES
    );
}

#[test]
fn relay_response_clears_miss_counter() {
    let mut state = relay();
    tick_relay_health(&mut state, false);
    tick_relay_health(&mut state, false);
    assert_eq!(state.misses, 2);
    tick_relay_health(&mut state, true);
    assert_eq!(state.misses, 0);
    assert_eq!(
        decide_link_heal(true, true, state),
        None,
        "有过应答即视为会话健康"
    );
}

#[test]
fn after_relink_resets_registered_and_misses() {
    let mut state = RelaySessionState {
        registered: true,
        misses: RELAY_STALE_HEARTBEAT_MISSES,
        answered: true,
    };
    after_relink(&mut state);
    assert_eq!(
        state,
        RelaySessionState::default(),
        "重建后必须回到「未注册」，并由下一次 AuthAccept 重新置位"
    );
}

#[test]
fn server_link_never_uses_session_staleness() {
    // seed 不是中继会话：即使 misses 很大（不应发生）也只有链路缺失才重建。
    let state = RelaySessionState {
        registered: true,
        misses: RELAY_STALE_HEARTBEAT_MISSES * 10,
        answered: false,
    };
    assert_eq!(decide_link_heal(false, true, state), None);
}

// ---------------------------------------------------------------------------
// K24：失败重试退避与日志合并
// ---------------------------------------------------------------------------

#[test]
fn heal_backoff_doubles_for_silent_seed_then_caps_at_fifteen_seconds() {
    assert_eq!(
        heal_backoff(false, 0),
        Duration::from_secs(2),
        "首次尝试不变"
    );
    assert_eq!(heal_backoff(false, 1), Duration::from_secs(2));
    assert_eq!(heal_backoff(false, 2), Duration::from_secs(4));
    assert_eq!(heal_backoff(false, 3), Duration::from_secs(8));
    assert_eq!(
        heal_backoff(false, 4),
        Duration::from_secs(15),
        "16s 被上限夹到 15s"
    );
    assert_eq!(heal_backoff(false, 99), Duration::from_secs(15));
}

#[test]
fn heal_backoff_keeps_relay_at_two_seconds() {
    // 中继是粘性会话：宁可每 2s 重试一次，也不让重启后的中继等退避窗口。
    for silent in [0u32, 1, 2, 5, 50] {
        assert_eq!(heal_backoff(true, silent), Duration::from_secs(2));
    }
}

#[test]
fn heal_log_is_immediate_first_then_throttled_then_merged() {
    assert!(heal_log_due(1, None), "首次断链必须打出来");
    assert!(!heal_log_due(1, Some(Duration::from_secs(29))));
    assert!(heal_log_due(1, Some(Duration::from_secs(30))));
    assert!(
        heal_log_due(5, Some(Duration::from_secs(30))),
        "第 5 次仍走 30s 节流"
    );
    assert!(
        !heal_log_due(6, Some(Duration::from_secs(120))),
        "退避到顶后合并到 5 分钟：120s 不再打印"
    );
    assert!(
        heal_log_due(6, Some(Duration::from_secs(300))),
        "退避到顶后每 5 分钟一条，避免长期离线刷满日志与事件环"
    );
}

#[test]
fn backoff_state_blocks_retry_inside_window_and_reopens_after() {
    let mut st = HealBackoff::default();
    let addr: SocketAddr = "10.0.0.1:51820".parse().unwrap();
    st.note_addr(addr);
    let t0 = Instant::now();
    assert!(st.ready_at(t0), "首次尝试不受退避约束");
    st.note_attempt(t0, false);
    assert_eq!(st.silent(), 1);
    assert!(!st.ready_at(t0 + Duration::from_millis(1_500)));
    assert!(st.ready_at(t0 + Duration::from_secs(2)));
    st.note_attempt(t0 + Duration::from_secs(2), false);
    assert_eq!(st.silent(), 2);
    assert!(!st.ready_at(t0 + Duration::from_secs(5)));
    assert!(
        st.ready_at(t0 + Duration::from_secs(6)),
        "第 2 级 4s 后重试"
    );
}

#[test]
fn progress_and_addr_change_reset_backoff() {
    let mut st = HealBackoff::default();
    let a: SocketAddr = "10.0.0.1:51820".parse().unwrap();
    st.note_addr(a);
    let t0 = Instant::now();
    for _ in 0..3 {
        st.note_attempt(t0, false);
    }
    assert_eq!(st.silent(), 3);
    // 链路健在 = 有进展：计数与窗口归零，下次掉线立刻补建。
    st.note_progress();
    assert_eq!(st.silent(), 0);
    assert!(st.ready_at(t0));
    st.note_attempt(t0, false);
    st.note_attempt(t0, false);
    assert_eq!(st.silent(), 2);
    // 热加载改了 seed 地址：不该继续等旧地址的退避窗口。
    let b: SocketAddr = "10.0.0.2:51820".parse().unwrap();
    st.note_addr(b);
    assert_eq!(st.silent(), 0);
    assert!(st.ready_at(t0));
}

#[test]
fn relay_attempts_never_accumulate_silent_count() {
    let mut st = HealBackoff::default();
    let addr: SocketAddr = "10.0.0.9:51820".parse().unwrap();
    st.note_addr(addr);
    let t0 = Instant::now();
    for _ in 0..5 {
        st.note_attempt(t0, true);
    }
    assert_eq!(st.silent(), 0);
    assert!(st.ready_at(t0 + Duration::from_secs(2)));
}
#[test]
fn churn_collapses_repeated_rebuilds_into_quiet_tier() {
    // K24 真机：对端只能经中继到达时，直连 seed 每 ~60s 被摘除并补建一次。
    let mut st = HealBackoff::default();
    let addr: SocketAddr = "10.0.0.3:51820".parse().unwrap();
    st.note_addr(addr);
    let t0 = Instant::now();
    assert!(st.log_due(t0), "首次抖动必须打出来");
    st.note_attempt(t0, false);
    assert_eq!(st.churn(), 0);
    // 60s 后链路又掉：算抖动，此后改按 5min 合并。
    let t1 = t0 + Duration::from_secs(60);
    st.note_attempt(t1, false);
    assert_eq!(st.churn(), 1);
    assert!(
        !st.log_due(t1),
        "抖动链上不得每轮都打 INFO（真机 38 行/38.7min 的来源）"
    );
    // t0 已打过一条 ⇒ 抖动链下一条要等满 5min（t0+300s）。
    assert!(!st.log_due(t0 + Duration::from_secs(299)));
    assert!(st.log_due(t0 + Duration::from_secs(300)));
}

#[test]
fn slow_rebuilds_are_not_churn() {
    // 间隔 > 120s 才算「真的掉过一次」，仍走原来的 30s 分级节流。
    let mut st = HealBackoff::default();
    let addr: SocketAddr = "10.0.0.4:51820".parse().unwrap();
    st.note_addr(addr);
    let t0 = Instant::now();
    st.note_attempt(t0, false);
    assert!(st.log_due(t0), "首次重建照常打 INFO");
    // 真机抖动间隔实测 60–150s，300s 窗口内都算抖动。
    st.note_attempt(t0 + Duration::from_secs(144), false);
    assert_eq!(st.churn(), 1);
    // 超过 300s 才算「隔了很久又掉一次」。
    st.note_attempt(t0 + Duration::from_secs(144 + 301), false);
    assert_eq!(st.churn(), 0);
    assert!(
        st.log_due(t0 + Duration::from_secs(144 + 301)),
        "非抖动回到 30s 分级节流"
    );
}

#[test]
fn churn_resets_on_addr_change() {
    let mut st = HealBackoff::default();
    st.note_addr("10.0.0.5:51820".parse().unwrap());
    let t0 = Instant::now();
    st.note_attempt(t0, false);
    st.note_attempt(t0 + Duration::from_secs(30), false);
    assert_eq!(st.churn(), 1);
    st.note_addr("10.0.0.6:51820".parse().unwrap());
    assert_eq!(st.churn(), 0);
    assert!(
        st.log_due(t0 + Duration::from_secs(31)),
        "换地址立即恢复 INFO"
    );
}
#[test]
fn direct_under_relay_delay_ramps_to_five_minutes() {
    assert_eq!(direct_under_relay_delay(0), DIRECT_UNDER_RELAY_BASE);
    assert_eq!(direct_under_relay_delay(1), Duration::from_secs(60));
    assert_eq!(direct_under_relay_delay(2), DIRECT_UNDER_RELAY_MID);
    assert_eq!(direct_under_relay_delay(3), DIRECT_UNDER_RELAY_MAX);
    assert_eq!(direct_under_relay_delay(50), DIRECT_UNDER_RELAY_MAX);
}

#[test]
fn hold_under_relay_defers_rebuild_and_reopens_each_window() {
    // K24 §9：-BlockDirect 下直连 seed 每 60–150 s 被摘除又立刻补建；改为「中继在跑时先持有窗口」。
    let mut st = HealBackoff::default();
    let addr: SocketAddr = "10.0.0.7:51820".parse().unwrap();
    st.note_addr(addr);
    let t0 = Instant::now();

    assert_eq!(st.hold_under_relay(t0), Duration::from_secs(60));
    assert_eq!(st.holds(), 1);
    assert!(!st.ready_at(t0 + Duration::from_secs(59)), "窗口内不重建");
    assert!(
        st.ready_at(t0 + Duration::from_secs(60)),
        "窗口到期仍会试一次"
    );

    assert_eq!(
        st.hold_under_relay(t0 + Duration::from_secs(60)),
        Duration::from_secs(120)
    );
    assert_eq!(st.holds(), 2);
    assert!(!st.ready_at(t0 + Duration::from_secs(170)));

    assert_eq!(
        st.hold_under_relay(t0 + Duration::from_secs(180)),
        Duration::from_secs(300)
    );
    assert_eq!(
        st.hold_under_relay(t0 + Duration::from_secs(480)),
        Duration::from_secs(300),
        "封顶后不再加长"
    );

    // 真的试过一次直连：档位归零（不是「一旦持有就永不重建」）。
    st.note_direct_attempt();
    assert_eq!(st.holds(), 0);
    assert_eq!(st.hold_under_relay(t0), Duration::from_secs(60));
}

#[test]
fn hold_stage_resets_on_addr_change() {
    let mut st = HealBackoff::default();
    let a: SocketAddr = "10.0.0.1:51820".parse().unwrap();
    st.note_addr(a);
    st.hold_under_relay(Instant::now());
    st.hold_under_relay(Instant::now());
    assert_eq!(st.holds(), 2);
    let b: SocketAddr = "10.0.0.2:51820".parse().unwrap();
    st.note_addr(b);
    assert_eq!(st.holds(), 0, "改了 seed 地址不该继承旧窗口");
}
