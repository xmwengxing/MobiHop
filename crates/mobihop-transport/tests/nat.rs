//! M4：NAT1–NAT4 内存模拟、候选收集与连接状态机测试。
//!
//! 全部结论均为**内存模拟**（`NatLab` 包级语义推演），用于单元/场景测试；
//! 不等价于真实 NAT 设备矩阵。

use std::net::{Ipv4Addr, SocketAddr};

use mobihop_proto::{CandidateAddr, PunchMessage};
use mobihop_transport::{
    stun_query, CandidateCollector, ConnEvent, ConnState, ConnectionStateMachine, NatLab,
    NatProfile, NAT_PROFILES, PRIORITIES,
};

fn v4(ip: [u8; 4], port: u16) -> CandidateAddr {
    CandidateAddr::V4 { ip, port }
}

#[test]
fn nat_profiles_are_distinct_and_named() {
    let names: Vec<&str> = NAT_PROFILES.iter().map(|p| p.name()).collect();
    assert_eq!(names.len(), 4);
    assert_eq!(names[0], "NAT1(FullCone)");
    assert_eq!(names[3], "NAT4(Symmetric)");
    assert_eq!(NAT_PROFILES.iter().filter(|p| p.is_symmetric()).count(), 1);
}

#[test]
fn candidate_collector_priority_and_nonce_gating() {
    let hosts = [
        SocketAddr::from((Ipv4Addr::new(10, 0, 0, 1), 41000)),
        SocketAddr::from((Ipv4Addr::new(192, 168, 1, 5), 41001)),
    ];
    let mut c = CandidateCollector::from_hosts(hosts);
    assert_eq!(c.len(), 2);

    // 错误 nonce 的应答被拒绝。
    let wrong = PunchMessage::StunResponse {
        nonce: 999,
        reflexive: v4([203, 0, 113, 1], 50001),
    };
    assert!(!c.on_stun_response(7, &wrong));
    assert_eq!(c.len(), 2);

    // 正确 nonce 的应答加入反射候选。
    let ok = PunchMessage::StunResponse {
        nonce: 7,
        reflexive: v4([203, 0, 113, 1], 50001),
    };
    assert!(c.on_stun_response(7, &ok));
    c.add_relayed(v4([198, 51, 100, 1], 3478));
    assert_eq!(c.len(), 4);

    // 按优先级降序：Host > Reflexive > Relayed。
    let sorted = c.candidates();
    assert_eq!(sorted.len(), 4);
    assert_eq!(sorted[0].priority, PRIORITIES.0);
    assert_eq!(sorted[2].priority, PRIORITIES.1);
    assert_eq!(sorted[3].priority, PRIORITIES.2);
    for w in sorted.windows(2) {
        assert!(w[0].priority >= w[1].priority);
    }
}

#[test]
fn stun_query_roundtrips_over_wire_codec() {
    let query = stun_query(0xDEAD);
    let bytes = mobihop_proto::encode_msg(&query).unwrap();
    let back: PunchMessage = mobihop_proto::decode_msg(&bytes).unwrap();
    assert_eq!(query, back);
    assert_eq!(back, PunchMessage::StunQuery { nonce: 0xDEAD });
}

/// 9 种「双方均非对称 NAT」组合应能打洞直连（经典 cone-to-cone 结论）。
#[test]
fn cone_to_cone_nine_combos_all_direct() {
    for a in NAT_PROFILES[..3].iter() {
        for b in NAT_PROFILES[..3].iter() {
            let mut lab = NatLab::new(*a, *b, 20);
            let out = lab.run();
            assert!(
                out.direct,
                "{} x {} 应直连，实际 {:?}",
                a.name(),
                b.name(),
                out
            );
            assert_eq!(out.state, ConnState::Direct);
            assert!(out.relay_available, "中继兜底必须始终可用");
            assert!(out.elapsed_ms < 2000, "模型化切换时延应 < 2s");
            assert!(out.switch_log.iter().any(|r| r.contains("中继→直连升级")));
        }
    }
}

/// 双端对称 NAT（NAT4 × NAT4）：同步打洞失败，必须降级到中继。
#[test]
fn symmetric_to_symmetric_falls_back_to_relay() {
    let mut lab = NatLab::new(NatProfile::symmetric(), NatProfile::symmetric(), 20);
    let out = lab.run();
    assert!(!out.direct, "双端对称 NAT 不应宣称直连成功，实际 {:?}", out);
    assert!(out.relay_available, "对称 NAT 必须降级到中继");
    assert_eq!(out.state, ConnState::Relay);
    assert!(out.switch_log.iter().any(|r| r.contains("打洞失败")));
    assert!(out.a_candidate_count >= 3 && out.b_candidate_count >= 3);
}

/// 一方对称 NAT + 对端端口限制（APDF）：打洞失败，降级中继（不虚构直连成功率）。
#[test]
fn symmetric_vs_port_restricted_needs_relay() {
    let mut lab = NatLab::new(
        NatProfile::symmetric(),
        NatProfile::port_restricted_cone(),
        20,
    );
    let out = lab.run();
    assert!(
        !out.direct,
        "{} x {} 应降级中继",
        lab.a_profile().name(),
        lab.b_profile().name()
    );
    assert!(out.relay_available);
    assert_eq!(out.state, ConnState::Relay);
}

/// 全 16 组合矩阵：中继兜底恒可用；direct 与状态严格一致；不崩溃、不虚构。
#[test]
fn punch_matrix_all_sixteen_combos() {
    let mut direct_count = 0usize;
    let mut relay_count = 0usize;
    for a in &NAT_PROFILES {
        for b in &NAT_PROFILES {
            let mut lab = NatLab::new(*a, *b, 20);
            let out = lab.run();
            assert!(
                out.relay_available,
                "{} x {} 中继兜底缺失",
                a.name(),
                b.name()
            );
            assert!(out.rounds >= 3);
            assert!(out.elapsed_ms < 2000);
            if out.direct {
                direct_count += 1;
                assert_eq!(out.state, ConnState::Direct);
            } else {
                relay_count += 1;
                assert_eq!(
                    out.state,
                    ConnState::Relay,
                    "{} x {} 打洞失败应回退中继",
                    a.name(),
                    b.name()
                );
            }
        }
    }
    assert_eq!(direct_count + relay_count, 16);
    assert!(
        direct_count > 0 && relay_count > 0,
        "矩阵应同时存在直连与中继结果"
    );
}

/// 先探测后切换：候选就绪后仍是 Connecting，只有 PunchValidated 才进入 Direct。
#[test]
fn switch_requires_prior_validation() {
    let mut sm = ConnectionStateMachine::new(500);
    assert_eq!(sm.state(), ConnState::Disconnected);
    sm.on(ConnEvent::StartDiscovery);
    assert_eq!(sm.state(), ConnState::Discovering);
    sm.on(ConnEvent::CandidatesCollected { count: 3 });
    assert_eq!(sm.state(), ConnState::Connecting);
    assert_ne!(sm.state(), ConnState::Direct, "探测验证前不得切换直连");
    sm.on(ConnEvent::PunchValidated);
    assert_eq!(sm.state(), ConnState::Direct);
    assert!(sm.switch_log.iter().any(|r| r.contains("中继→直连升级")));
}

/// 失败回滚 / 降级 → 重连 → 中继回滚全链路。
#[test]
fn failure_rollback_and_degraded_recovery() {
    let mut sm = ConnectionStateMachine::new(500);
    sm.on(ConnEvent::StartDiscovery);
    sm.on(ConnEvent::CandidatesCollected { count: 0 });
    assert_eq!(sm.state(), ConnState::Relay, "无候选应直接中继兜底");

    sm.on(ConnEvent::StartDiscovery);
    sm.on(ConnEvent::CandidatesCollected { count: 3 });
    sm.on(ConnEvent::PunchFailed { now_ms: 1_000 });
    assert_eq!(sm.state(), ConnState::Relay, "打洞失败应保持/回退中继");

    sm.on(ConnEvent::StartDiscovery);
    sm.on(ConnEvent::CandidatesCollected { count: 3 });
    sm.on(ConnEvent::PunchValidated);
    assert_eq!(sm.state(), ConnState::Direct);
    sm.on(ConnEvent::DirectLinkLost);
    assert_eq!(sm.state(), ConnState::Degraded);
    sm.on(ConnEvent::ReconnectTimeout);
    assert_eq!(sm.state(), ConnState::Reconnecting);
    sm.on(ConnEvent::RelayRestored);
    assert_eq!(sm.state(), ConnState::Relay);
    assert_eq!(sm.switch_log.len(), 11);
}

/// 滞回防抖：失败冷却期内禁止再次发起打洞。
#[test]
fn hysteresis_suppresses_rapid_repunch() {
    let mut sm = ConnectionStateMachine::new(500);
    assert!(sm.punch_allowed(0));
    sm.on(ConnEvent::StartDiscovery);
    sm.on(ConnEvent::CandidatesCollected { count: 3 });
    sm.on(ConnEvent::PunchFailed { now_ms: 1_000 });
    assert!(!sm.punch_allowed(1_200), "冷却期内不得重打洞");
    assert!(sm.punch_allowed(1_500), "冷却期后允许重探测");
    assert_eq!(sm.cooldown_ms(), 500);
}

/// 模型化切换时延 < 2s（每跳 20ms，4 轮共 120ms）；明确标注为模拟推算。
#[test]
fn modeled_direct_upgrade_latency_under_2s() {
    let mut lab = NatLab::new(NatProfile::full_cone(), NatProfile::full_cone(), 20);
    let out = lab.run();
    assert!(out.direct);
    assert_eq!(out.rounds, 4);
    assert_eq!(out.elapsed_ms, 120);
    assert!(out.elapsed_ms < 2000);
}
