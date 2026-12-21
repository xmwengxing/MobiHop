//! M6 Path Manager / NetworkMonitor / ExitPolicy 测试。
//!
//! 全部用**注入的模型化时间**（`with_now_ms` + `advance`），不读墙钟，
//! 因此「备用中继切换 < 5s」「网络变化恢复 < 10s」等断言可确定性复现。
//! 结论是选路状态机与切换时延上界的验证，**不冒充真机已自动恢复**。

use std::net::IpAddr;

use mobihop_node::path::{
    ExitPolicy, MemoryNetworkMonitor, NetworkEvent, NetworkMonitor, NullNetworkMonitor,
    PathCandidate, PathConfig, PathId, PathManager, DEFAULT_RELAY_PENALTY_MS,
};
use mobihop_proto::NodeId;

fn nid(v: u8) -> NodeId {
    NodeId([v; 8])
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[test]
fn path_id_classification_and_penalty() {
    let direct = PathId::Direct(nid(9));
    let relay = PathId::Relay(nid(3));
    assert!(direct.is_direct());
    assert!(!relay.is_direct());
    assert_eq!(direct.relay_penalty_ms(), 0);
    assert_eq!(relay.relay_penalty_ms(), DEFAULT_RELAY_PENALTY_MS);
    assert_eq!(relay.relay_node(), Some(nid(3)));
    assert_eq!(direct.relay_node(), None);
}

#[test]
fn candidate_score_matches_routing_cost_formula() {
    let mut c = PathCandidate::new(PathId::Direct(nid(9)), 0);
    c.rtt_ms = 30;
    c.loss_rate = 0.1;
    assert!((c.score() - (30.0 + 0.1 * 500.0)).abs() < 1e-9);

    let mut r = PathCandidate::new(PathId::Relay(nid(3)), 0);
    r.rtt_ms = 30;
    r.loss_rate = 0.1;
    assert!((r.score() - (30.0 + 0.1 * 500.0 + 15.0)).abs() < 1e-9);
}

/// 先探测后切换：未验证的候选绝不参与选路。
#[test]
fn unvalidated_path_is_never_selected() {
    let dst = nid(9);
    let mut pm = PathManager::default();
    pm.on_probe(dst, PathId::Direct(dst), 5, 0.0); // 仅注册测量，未验证
    assert!(pm.reevaluate(dst).is_none());
    assert_eq!(pm.active_path(dst), None);

    assert!(pm.mark_validated(dst, PathId::Direct(dst)));
    assert!(!pm.mark_validated(dst, PathId::Direct(dst))); // 重复验证返回 false
    assert!(pm.reevaluate(dst).is_some());
    assert_eq!(pm.active_path(dst), Some(PathId::Direct(dst)));
}

#[test]
fn initial_selection_picks_best_validated_path() {
    let dst = nid(9);
    let mut pm = PathManager::default();
    pm.on_probe(dst, PathId::Relay(nid(1)), 20, 0.0);
    pm.on_probe(dst, PathId::Direct(dst), 60, 0.0);
    pm.mark_validated(dst, PathId::Relay(nid(1)));
    pm.mark_validated(dst, PathId::Direct(dst));
    // 直连 60 < 中继 20+15=35? 否 → 中继更优。
    let rec = pm.reevaluate(dst).unwrap();
    assert_eq!(rec.to, Some(PathId::Relay(nid(1))));
    assert_eq!(rec.reason, "初始选路");
}

#[test]
fn hysteresis_prevents_flapping_then_switches_on_clear_gain() {
    let dst = nid(9);
    let mut pm = PathManager::default();
    pm.on_probe(dst, PathId::Relay(nid(1)), 100, 0.0); // score 115
    pm.mark_validated(dst, PathId::Relay(nid(1)));
    pm.reevaluate(dst);

    // 仅略优（108 vs 115，差 7 < hysteresis 10）→ 不切换。
    pm.on_probe(dst, PathId::Direct(dst), 108, 0.0);
    pm.mark_validated(dst, PathId::Direct(dst));
    assert!(pm.reevaluate(dst).is_none());
    assert_eq!(pm.active_path(dst), Some(PathId::Relay(nid(1))));

    // 明显更优（80 vs 115，差 35）且已过冷却 → 切换。
    pm.advance(1_500);
    pm.on_probe(dst, PathId::Direct(dst), 80, 0.0);
    pm.mark_validated(dst, PathId::Direct(dst));
    let rec = pm.reevaluate(dst).unwrap();
    assert_eq!(rec.to, Some(PathId::Direct(dst)));
    assert_eq!(rec.reason, "探测到更优路径");
}

#[test]
fn cooldown_suppresses_immediate_second_switch() {
    let dst = nid(9);
    let mut pm = PathManager::default();
    pm.on_probe(dst, PathId::Relay(nid(1)), 200, 0.0);
    pm.mark_validated(dst, PathId::Relay(nid(1)));
    pm.reevaluate(dst); // last_switch = 0

    pm.on_probe(dst, PathId::Direct(dst), 1, 0.0); // 极优，但仍在冷却内
    pm.mark_validated(dst, PathId::Direct(dst));
    assert!(pm.reevaluate(dst).is_none(), "冷却期内不得切换");
    assert_eq!(pm.active_path(dst), Some(PathId::Relay(nid(1))));

    pm.advance(1_000);
    assert!(pm.reevaluate(dst).is_some(), "冷却期后允许切换");
}

#[test]
fn link_loss_rolls_back_to_previous_validated_path() {
    let dst = nid(9);
    let relay = PathId::Relay(nid(1));
    let direct = PathId::Direct(dst);
    let mut pm = PathManager::default();
    pm.on_probe(dst, relay, 100, 0.0);
    pm.mark_validated(dst, relay);
    pm.reevaluate(dst);
    pm.advance(1_500);
    pm.on_probe(dst, direct, 5, 0.0);
    pm.mark_validated(dst, direct);
    assert_eq!(pm.reevaluate(dst).unwrap().to, Some(direct));
    assert_eq!(pm.previous_path(dst), Some(relay));

    // 直连失效 → 回滚到上一路径（中继）。
    let rec = pm.on_link_loss(dst, direct).unwrap();
    assert_eq!(rec.to, Some(relay));
    assert!(rec.reason.contains("回滚"));
    assert_eq!(pm.active_path(dst), Some(relay));
}

/// 综合计划验收：杀中继 → 备用中继切换 < 5s。
#[test]
fn relay_failure_switches_to_backup_within_5s() {
    let dst = nid(9);
    let r1 = nid(1);
    let r2 = nid(2);
    let mut pm = PathManager::with_now_ms(PathConfig::default(), 10_000);
    pm.on_probe(dst, PathId::Relay(r1), 20, 0.0); // 35
    pm.on_probe(dst, PathId::Relay(r2), 40, 0.0); // 55
    pm.mark_validated(dst, PathId::Relay(r1));
    pm.mark_validated(dst, PathId::Relay(r2));
    pm.reevaluate(dst);
    assert_eq!(pm.active_path(dst), Some(PathId::Relay(r1)));

    let failure_at = pm.now_ms(); // 12_000
    pm.advance(3_000); // 模拟心跳超时 / 故障检测耗时
    let records = pm.on_relay_failure(r1);
    assert_eq!(records.len(), 1);
    assert_eq!(pm.active_path(dst), Some(PathId::Relay(r2)));
    let switch_at = records[0].at_ms;
    assert!(
        switch_at - failure_at < 5_000,
        "备用中继切换耗时 {}ms 应 < 5s",
        switch_at - failure_at
    );
    assert!(records[0].reason.contains("中继故障"));
}

/// 中继兜底：中继失效后无其它候选时，仍保留可用中继语义（不产生开放代理 / 不丢配置）。
#[test]
fn relay_failure_without_backup_marks_failed_but_keeps_state_consistent() {
    let dst = nid(9);
    let r1 = nid(1);
    let mut pm = PathManager::default();
    pm.on_probe(dst, PathId::Relay(r1), 20, 0.0);
    pm.mark_validated(dst, PathId::Relay(r1));
    pm.reevaluate(dst);
    let records = pm.on_relay_failure(r1);
    assert!(records.is_empty(), "无备用候选时不产生虚假切换");
    assert!(pm.candidates(dst)[0].failed);
    // 失效路径不再可选（避免把流量发给已宕机中继）。
    assert!(pm.reevaluate(dst).is_none());
}

/// 综合计划验收：网络变化 → 自动恢复 < 10s 且无需重新 join（active 不被清空）。
#[test]
fn network_change_triggers_reprobe_and_recovers_within_10s() {
    let dst = nid(9);
    let relay = PathId::Relay(nid(1));
    let direct = PathId::Direct(dst);
    let mut pm = PathManager::with_now_ms(PathConfig::default(), 20_000);
    pm.on_probe(dst, relay, 100, 0.0);
    pm.on_probe(dst, direct, 10, 0.0);
    pm.mark_validated(dst, relay);
    pm.mark_validated(dst, direct);
    pm.reevaluate(dst);
    assert_eq!(pm.active_path(dst), Some(direct));

    let change_at = pm.now_ms();
    let count = pm.on_network_change(NetworkEvent::InterfaceDown {
        interface: "eth0".into(),
    });
    assert_eq!(count, 1, "直连路径应被标记为需重探测");
    assert_eq!(pm.reprobe_pending(), &[dst]);
    assert_eq!(pm.last_network_change_ms(), Some(change_at));
    // 关键：网络变化不关闭隧道、不重新 join —— active 始终存在。
    assert!(pm.active_path(dst).is_some());
    // 直连候选被置为未验证，中继仍可用作兜底。
    assert!(
        !pm.candidates(dst)
            .iter()
            .find(|c| c.path == direct)
            .unwrap()
            .validated
    );

    pm.advance(6_000); // 重探测耗时
    let records = pm.apply_reprobe(&[(dst, direct, 12, 0.0)]);
    assert!(records.is_empty(), "恢复后无需再切换（原路径重新可用）");
    assert_eq!(pm.active_path(dst), Some(direct));
    assert!(pm.reprobe_pending().is_empty());
    assert!(
        pm.now_ms() - change_at < 10_000,
        "自动恢复耗时 {}ms 应 < 10s",
        pm.now_ms() - change_at
    );
}

#[test]
fn network_change_with_direct_loss_falls_back_to_relay() {
    let dst = nid(9);
    let relay = PathId::Relay(nid(1));
    let direct = PathId::Direct(dst);
    let mut pm = PathManager::default();
    pm.on_probe(dst, relay, 100, 0.0);
    pm.on_probe(dst, direct, 10, 0.0);
    pm.mark_validated(dst, relay);
    pm.mark_validated(dst, direct);
    pm.reevaluate(dst);

    pm.on_network_change(NetworkEvent::PublicIpChanged);
    // 直连彻底失效 → 中继兜底仍应被选中。
    let rec = pm.on_link_loss(dst, direct).unwrap();
    assert_eq!(rec.to, Some(relay));
}

#[test]
fn relay_lost_event_is_handled_by_monitor_polling() {
    let dst = nid(9);
    let r1 = nid(1);
    let r2 = nid(2);
    let mut pm = PathManager::default();
    pm.on_probe(dst, PathId::Relay(r1), 20, 0.0);
    pm.on_probe(dst, PathId::Relay(r2), 30, 0.0);
    pm.mark_validated(dst, PathId::Relay(r1));
    pm.mark_validated(dst, PathId::Relay(r2));
    pm.reevaluate(dst);

    let monitor = MemoryNetworkMonitor::new();
    monitor.push(NetworkEvent::RelayLost(r1));
    let affected = pm.poll_monitor(&monitor);
    assert_eq!(affected, 1);
    assert_eq!(pm.active_path(dst), Some(PathId::Relay(r2)));
    assert!(monitor.poll().is_empty(), "poll 应清空事件");
}

#[test]
fn memory_and_null_monitors_behave_as_documented() {
    let m = MemoryNetworkMonitor::new();
    m.push(NetworkEvent::AddressChanged {
        interface: "wlan0".into(),
    });
    m.push(NetworkEvent::PeerOnline(nid(4)));
    assert_eq!(m.poll().len(), 2);
    assert!(m.poll().is_empty());
    assert!(NullNetworkMonitor.poll().is_empty());
}

#[test]
fn expire_stale_probes_removes_only_unvalidated_stale_candidates() {
    let dst = nid(9);
    let mut pm = PathManager::default();
    pm.on_probe(dst, PathId::Relay(nid(1)), 20, 0.0); // 未验证，会过期
    pm.on_probe(dst, PathId::Direct(dst), 10, 0.0);
    pm.mark_validated(dst, PathId::Direct(dst)); // 已验证，保留
    pm.advance(5_000); // 超过 probe_timeout 2000
    assert_eq!(pm.expire_stale_probes(), 1);
    assert_eq!(pm.candidates(dst).len(), 1);
    assert_eq!(pm.candidates(dst)[0].path, PathId::Direct(dst));
}

#[test]
fn switch_log_records_timestamps_and_reasons_in_order() {
    let dst = nid(9);
    let mut pm = PathManager::with_now_ms(PathConfig::default(), 1_000);
    pm.on_probe(dst, PathId::Relay(nid(1)), 200, 0.0);
    pm.mark_validated(dst, PathId::Relay(nid(1)));
    pm.reevaluate(dst);
    pm.advance(2_000);
    pm.on_probe(dst, PathId::Direct(dst), 5, 0.0);
    pm.mark_validated(dst, PathId::Direct(dst));
    pm.reevaluate(dst);

    let log = pm.switch_log();
    assert_eq!(log.len(), 2);
    assert_eq!(log[0].at_ms, 1_000);
    assert_eq!(log[1].at_ms, 3_000);
    assert_eq!(log[0].reason, "初始选路");
    assert_eq!(log[1].from, log[0].to);
    assert_eq!(log[1].to, Some(PathId::Direct(dst)));
}

#[test]
fn exit_policy_routes_only_non_mesh_destinations() {
    let exit = nid(7);
    let policy = ExitPolicy::new(
        exit,
        vec![
            "10.88.0.0/24".parse().unwrap(),
            "2001:db8::/64".parse().unwrap(),
        ],
    );
    assert_eq!(
        policy.route_for(ip("10.88.0.5")),
        None,
        "mesh 内 IPv4 不走 exit"
    );
    assert_eq!(
        policy.route_for(ip("2001:db8::1")),
        None,
        "mesh 内 IPv6 不走 exit"
    );
    assert_eq!(
        policy.route_for(ip("8.8.8.8")),
        Some(exit),
        "公网 IPv4 走 exit"
    );
    assert_eq!(
        policy.route_for(ip("2606:4700::1111")),
        Some(exit),
        "公网 IPv6 走 exit"
    );
}

#[test]
fn exit_policy_is_inert_when_unset() {
    let policy = ExitPolicy::default();
    assert_eq!(policy.route_for(ip("8.8.8.8")), None);
    assert_eq!(policy.route_for(ip("10.88.0.5")), None);
}
