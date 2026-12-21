//! P2.7：Path Manager **实测闭环**确定性单测。
//!
//! 覆盖：实测 RTT 变化 → 选路覆盖更新；样本不足时不误切换；
//! 滞回 / 冷却期内不重复切（绝不因一次抖动就切）。
//! 全部用注入的模型化时间（`with_now_ms` + `advance`），不读墙钟。

use std::time::Duration;

use mobihop_node::path::{PathConfig, PathId, PathManager};
use mobihop_proto::NodeId;
use mobihop_routing::router::LOSS_MIN_SAMPLES;

fn nid(v: u8) -> NodeId {
    NodeId([v; 8])
}

/// 两条已验证候选：直连 `Direct(dst)` + 经中继 `Relay(relay)`，
/// 初始选路落在直连（直连 RTT 10 < 中继 20 + 15ms 中继惩罚）。
fn seeded_pm() -> (PathManager, NodeId, NodeId) {
    let dst = nid(1);
    let relay = nid(9);
    let mut pm = PathManager::with_now_ms(PathConfig::default(), 0);
    pm.on_probe(dst, PathId::Direct(dst), 10, 0.0);
    pm.mark_validated(dst, PathId::Direct(dst));
    pm.on_probe(dst, PathId::Relay(relay), 20, 0.0);
    pm.mark_validated(dst, PathId::Relay(relay));
    pm.reevaluate(dst); // 初始选路 → Direct
    (pm, dst, relay)
}

/// 实测 RTT 变化 → 选路覆盖（`active_paths_map`）更新。
#[test]
fn real_rtt_change_updates_path_overrides() {
    let (mut pm, dst, _relay) = seeded_pm();
    assert_eq!(pm.active_paths_map().get(&dst), Some(&dst), "初始应为直连");
    // H0-2b：直连激活时**不**产生路由覆盖（否则 Dijkstra 看不到真实丢包）。
    assert!(
        pm.routing_overrides().is_empty(),
        "直连路径不得下发恒等覆盖"
    );
    assert_eq!(pm.switch_count(), 1, "仅一次初始选路");

    // 越过 1s 冷却；样本充足（10 >= LOSS_MIN_SAMPLES）。
    pm.advance(2_000);
    let records = pm.apply_real_measurements(&[(dst, 100, 0.0, 10)], LOSS_MIN_SAMPLES);
    assert_eq!(records.len(), 1, "实测恶化应触发一次切换：{records:?}");
    assert_eq!(
        pm.active_paths_map().get(&dst),
        Some(&dst),
        "中继路径仍以下一跳到目的节点，物理中继由链路决定"
    );
    // H0-2b：切到中继后才出现覆盖，且值仍为目的节点（物理中继由 HubLink 决定）。
    assert_eq!(
        pm.routing_overrides().get(&dst),
        Some(&dst),
        "中继路径必须下发覆盖"
    );
    assert_eq!(pm.switch_count(), 2);
}

/// 样本不足（滑动窗口未填满）时不写入探测值、不误切换。
#[test]
fn insufficient_samples_do_not_switch() {
    let (mut pm, dst, _relay) = seeded_pm();
    pm.advance(2_000);

    // samples = 1 < LOSS_MIN_SAMPLES；即使 RTT/丢包极差也不得参与选路。
    let records = pm.apply_real_measurements(&[(dst, 999, 0.9, 1)], LOSS_MIN_SAMPLES);
    assert!(records.is_empty(), "样本不足不得切换");
    assert_eq!(pm.active_paths_map().get(&dst), Some(&dst));
    assert!(pm.routing_overrides().is_empty(), "仍是直连，无覆盖");

    // 连候选探测值都不应被污染（仍是 10ms / 0 丢包）。
    let direct = pm
        .candidates(dst)
        .iter()
        .find(|c| c.path == PathId::Direct(dst))
        .expect("直连候选应存在");
    assert_eq!(direct.rtt_ms, 10, "样本不足时不应写入实测值");
    assert!((direct.loss_rate - 0.0).abs() < 1e-9);
    assert_eq!(pm.switch_count(), 1, "切换次数不应增加");
}

/// 滞回阈值 + 切换冷却：单次抖动不切，冷却期内不重复切，冷却过后才允许切回。
#[test]
fn hysteresis_and_cooldown_prevent_repeated_switches() {
    let (mut pm, dst, _relay) = seeded_pm();

    // 滞回：直连恶化到 40，中继(35) 仅优 5ms < hysteresis(10ms) → 不切。
    pm.advance(2_000);
    assert!(pm
        .apply_real_measurements(&[(dst, 40, 0.0, 10)], LOSS_MIN_SAMPLES)
        .is_empty());
    assert_eq!(pm.active_paths_map().get(&dst), Some(&dst));

    // 恶化超过滞回（100 vs 35）→ 切一次到中继。
    pm.advance(2_000); // now = 4000
    assert_eq!(
        pm.apply_real_measurements(&[(dst, 100, 0.0, 10)], LOSS_MIN_SAMPLES)
            .len(),
        1
    );
    assert_eq!(pm.active_paths_map().get(&dst), Some(&dst));
    assert_eq!(
        pm.routing_overrides().get(&dst),
        Some(&dst),
        "切到中继后应下发覆盖"
    );
    assert_eq!(pm.switch_count(), 2);

    // 冷却期（推进 200ms < 1000ms）：即使直连实测远优于中继，也不得切回。
    pm.advance(200); // now = 4200
    assert!(pm
        .apply_real_measurements(&[(dst, 1, 0.0, 10)], LOSS_MIN_SAMPLES)
        .is_empty());
    assert_eq!(pm.active_paths_map().get(&dst), Some(&dst));
    assert_eq!(pm.switch_count(), 2, "冷却期内不重复切");

    // 冷却期过后才允许切回直连。
    pm.advance(1_000); // now = 5200
    assert_eq!(
        pm.apply_real_measurements(&[(dst, 1, 0.0, 10)], LOSS_MIN_SAMPLES)
            .len(),
        1
    );
    assert_eq!(pm.active_paths_map().get(&dst), Some(&dst));
    assert!(
        pm.routing_overrides().is_empty(),
        "切回直连后必须清空覆盖，否则 Dijkstra 仍被遮蔽"
    );
    assert_eq!(pm.switch_count(), 3);
}

/// 样本充足的新邻居：实测即探测凭据，创建候选并完成初始选路（先探测后切换）。
#[test]
fn first_real_measurement_selects_new_direct_peer() {
    let dst = nid(7);
    let mut pm = PathManager::with_now_ms(PathConfig::default(), 0);
    assert!(pm.active_path(dst).is_none(), "初始无该目的节点路径");

    let records = pm.apply_real_measurements(&[(dst, 12, 0.0, LOSS_MIN_SAMPLES)], LOSS_MIN_SAMPLES);
    assert_eq!(records.len(), 1, "样本充足应完成一次初始选路");
    assert_eq!(pm.active_path(dst), Some(PathId::Direct(dst)));
    assert_eq!(pm.active_paths_map().get(&dst), Some(&dst));
    assert!(
        pm.routing_overrides().is_empty(),
        "首个实测就选中直连时也不得有覆盖"
    );
}

/// ISS-P0-02 回归：生产 tick 步进（`path_manager_tick_step`）必须推进模型化时钟，
/// 否则冷却 `now - 0 < cooldown` 恒为真，初始选路后的升级切换永久死锁。
///
/// 生产循环（`node.rs` 的 `path-manager-tick`）每秒调用一次本函数；这里用同样的
/// 调用序列验证：时钟不推进（elapsed=0）时永不切换；用真实流逝推进后冷却正常
/// 消退并允许切换。
#[test]
fn production_tick_step_advances_clock_and_unblocks_cooldown() {
    let dst = nid(1);
    let relay = nid(9);
    let mut pm = PathManager::new(PathConfig::default());
    // 两条已验证候选：直连 10 / 中继 20（同 `seeded_pm`），初始选路落在直连。
    pm.on_probe(dst, PathId::Direct(dst), 10, 0.0);
    pm.mark_validated(dst, PathId::Direct(dst));
    pm.on_probe(dst, PathId::Relay(relay), 20, 0.0);
    pm.mark_validated(dst, PathId::Relay(relay));
    assert_eq!(pm.reevaluate(dst).map(|r| r.reason), Some("初始选路"));
    assert_eq!(pm.switch_count(), 1);

    // 直连显著恶化（100 > 中继 35+滞回）。冷却期内（500ms < 1000ms）：不得切换。
    let worse = [(dst, 100u32, 0.0f64, LOSS_MIN_SAMPLES)];
    assert!(
        mobihop_node::node::path_manager_tick_step(&mut pm, Duration::from_millis(500), &worse)
            .is_empty(),
        "冷却期内不得切换"
    );
    assert_eq!(pm.switch_count(), 1);

    // 时钟继续推进，冷却消退后允许切换 —— 这正是修复前的死锁点：
    // 生产协程从不推进时钟，`now_ms` 恒为 0，此分支永远不成立。
    assert!(
        mobihop_node::node::path_manager_tick_step(&mut pm, Duration::from_millis(499), &[])
            .is_empty()
    );
    assert_eq!(pm.now_ms(), 999, "无样本也推进一次");
    assert!(mobihop_node::node::path_manager_tick_step(&mut pm, Duration::ZERO, &worse).is_empty());
    let records =
        mobihop_node::node::path_manager_tick_step(&mut pm, Duration::from_millis(1), &worse);
    assert_eq!(records.len(), 1, "冷却消退后应允许升级切换");
    assert_eq!(records[0].reason, "探测到更优路径");
    assert_eq!(pm.now_ms(), 1_000);
    assert_eq!(pm.switch_count(), 2);
}
