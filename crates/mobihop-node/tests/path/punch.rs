//! M4 打洞运行时协调器测试：STUN-lite / 候选交换 / 同步探测 / Ack 验证 / 降级。
//!
//! 纯逻辑、时间由构造参数注入，验证「打洞成功才切直连、失败保持中继」的纪律。

use std::net::SocketAddr;

use mobihop_node::punch::{PunchConfig, PunchCoordinator};
use mobihop_proto::{CandidateAddr, NodeId, PunchMessage};
use mobihop_transport::ConnState;

fn nid(v: u8) -> NodeId {
    NodeId([v; 8])
}

fn v4(ip: [u8; 4], port: u16) -> CandidateAddr {
    CandidateAddr::V4 { ip, port }
}

fn sa(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn coords(id: u8, port: u16, now: u64) -> PunchCoordinator {
    PunchCoordinator::new(nid(id), vec![v4([10, 0, 0, id], port)], now)
}

fn request_nonce(msg: &PunchMessage) -> u64 {
    match msg {
        PunchMessage::PunchRequest { nonce, .. } => *nonce,
        _ => panic!("expected PunchRequest"),
    }
}

#[test]
fn stun_lite_collects_reflexive_candidate_with_nonce_gating() {
    let mut c = coords(1, 41000, 1_000);
    assert_eq!(c.local_candidates().len(), 1);

    let query = c.new_stun_query();
    let nonce = match query {
        PunchMessage::StunQuery { nonce } => nonce,
        _ => panic!("expected StunQuery"),
    };

    // 错误 nonce 被拒，不产生候选。
    let wrong = PunchCoordinator::stun_response(nonce.wrapping_add(1), v4([203, 0, 113, 1], 50001));
    assert!(!c.on_stun_response(&wrong));
    assert_eq!(c.local_candidates().len(), 1);

    // 正确 nonce 加入 Reflexive 候选，且 nonce 不可重放。
    let ok = PunchCoordinator::stun_response(nonce, v4([203, 0, 113, 1], 50001));
    assert!(c.on_stun_response(&ok));
    assert_eq!(c.local_candidates().len(), 2);
    assert!(!c.on_stun_response(&ok), "同一 nonce 不得重复消费");
}

#[test]
fn punch_exchange_aligns_candidates_and_synchronized_time() {
    let mut a = coords(1, 41000, 5_000);
    let mut b = coords(2, 42000, 5_000);
    let req = a.start_punch(nid(2));
    let reply = b.on_punch_request(nid(1), &req).unwrap();

    assert!(a.on_punch_reply(nid(2), &reply));
    assert_eq!(
        a.punch_at_ms(nid(2)),
        b.punch_at_ms(nid(1)),
        "同步时刻必须对齐"
    );
    assert_eq!(a.probe_targets(nid(2)), vec![sa("10.0.0.2:42000")]);
    assert_eq!(b.probe_targets(nid(1)), vec![sa("10.0.0.1:41000")]);
    assert_eq!(a.state(nid(2)), ConnState::Connecting);
}

#[test]
fn forged_punch_reply_and_request_are_rejected() {
    let mut a = coords(1, 41000, 0);
    let mut b = coords(2, 42000, 0);
    let req = a.start_punch(nid(2));
    let PunchMessage::PunchRequest { nonce, .. } = req else {
        panic!("expected request")
    };

    // 声明发送方与会话键不一致（冒名注入候选）。
    let forged = PunchMessage::PunchReply {
        from: nid(9),
        candidates: vec![],
        nonce,
    };
    assert!(!a.on_punch_reply(nid(2), &forged));
    assert!(a.probe_targets(nid(2)).is_empty());

    let forged_req = PunchMessage::PunchRequest {
        from: nid(9),
        candidates: vec![],
        punch_at_ms: 100,
        nonce: 77,
        sync_delay_ms: None,
    };
    assert!(b.on_punch_request(nid(1), &forged_req).is_none());
}

#[test]
fn probe_ack_drives_direct_state_and_records_observed_address() {
    let mut a = coords(1, 41000, 0);
    let mut b = coords(2, 42000, 0);
    // P1.5：Ack 的源地址必须是对端**亲口宣告过**的非中继地址；
    // 先让 b 拿到反射地址，候选交换时才会出现在 reply 里。
    let direct = sa("203.0.113.9:51000");
    b.add_reflexive(v4([203, 0, 113, 9], 51000));
    let req = a.start_punch(nid(2));
    let nonce = request_nonce(&req);
    let reply = b.on_punch_request(nid(1), &req).unwrap();
    assert!(a.on_punch_reply(nid(2), &reply));

    let probe = a.build_probe(nonce);
    let ack = b
        .on_probe(nid(1), &probe, sa("198.51.100.1:41000"))
        .unwrap();
    assert!(a.on_ack(nid(2), &ack, direct));
    assert_eq!(a.state(nid(2)), ConnState::Direct);
    assert_eq!(a.direct_addr(nid(2)), Some(direct));
    assert!(a.is_direct(nid(2)));
    // 重复 Ack 不得重复切换。
    assert!(!a.on_ack(nid(2), &ack, direct));
}

#[test]
fn fake_ack_and_mismatched_nonce_are_rejected() {
    let mut a = coords(1, 41000, 0);
    let mut b = coords(2, 42000, 0);
    let req = a.start_punch(nid(2));
    let nonce = request_nonce(&req);
    let _ = b.on_punch_request(nid(1), &req).unwrap();

    let wrong_nonce = PunchMessage::PunchAck {
        from: nid(2),
        nonce: nonce.wrapping_add(1),
        observed: None,
    };
    assert!(!a.on_ack(nid(2), &wrong_nonce, sa("203.0.113.9:1")));
    let wrong_sender = PunchMessage::PunchAck {
        from: nid(9),
        nonce,
        observed: None,
    };
    assert!(!a.on_ack(nid(2), &wrong_sender, sa("203.0.113.9:1")));
    assert_ne!(a.state(nid(2)), ConnState::Direct);
}

#[test]
fn timeout_degrades_to_relay_and_cooldown_suppresses_repunch() {
    let mut a = PunchCoordinator::with_config(
        nid(1),
        vec![v4([10, 0, 0, 1], 41000)],
        0,
        PunchConfig {
            window_ms: 100,
            probe_interval_ms: 10,
            timeout_ms: 500,
            cooldown_ms: 1_000,
            ..Default::default()
        },
    );
    a.start_punch(nid(2));
    a.advance(600);
    assert_eq!(a.timed_out_peers(), vec![nid(2)]);
    a.on_timeout(nid(2));
    assert_eq!(a.state(nid(2)), ConnState::Relay, "打洞失败必须降级中继");
    assert!(!a.is_direct(nid(2)));
    assert!(!a.punch_allowed(nid(2)), "失败冷却期内不得重打洞");
    a.advance(1_100);
    assert!(a.punch_allowed(nid(2)), "冷却期后允许重试");
}

#[test]
fn full_two_peer_punch_flow_reaches_direct() {
    let mut a = coords(1, 41000, 10_000);
    let mut b = coords(2, 42000, 10_000);

    // 双方各自经 STUN-lite 得到反射地址后再发起打洞。
    let qa = a.new_stun_query();
    let na = match qa {
        PunchMessage::StunQuery { nonce } => nonce,
        _ => unreachable!(),
    };
    assert!(a.on_stun_response(&PunchCoordinator::stun_response(
        na,
        v4([203, 0, 113, 1], 50001)
    )));
    let qb = b.new_stun_query();
    let nb = match qb {
        PunchMessage::StunQuery { nonce } => nonce,
        _ => unreachable!(),
    };
    assert!(b.on_stun_response(&PunchCoordinator::stun_response(
        nb,
        v4([198, 51, 100, 2], 50002)
    )));

    let req = a.start_punch(nid(2));
    let nonce = request_nonce(&req);
    let reply = b.on_punch_request(nid(1), &req).unwrap();
    assert!(a.on_punch_reply(nid(2), &reply));
    // 候选含 Host + Reflexive，探测目标去重且按优先级。
    assert_eq!(a.probe_targets(nid(2)).len(), 2);

    let probe = a.build_probe(nonce);
    let ack = b
        .on_probe(nid(1), &probe, sa("198.51.100.1:41000"))
        .unwrap();
    assert!(a.on_ack(nid(2), &ack, sa("198.51.100.2:50002")));
    assert!(a.is_direct(nid(2)));
    assert_eq!(a.direct_addr(nid(2)), Some(sa("198.51.100.2:50002")));
}

#[test]
fn no_punch_started_is_disconnected_and_has_no_targets() {
    let c = coords(1, 41000, 0);
    assert_eq!(c.state(nid(2)), ConnState::Disconnected);
    assert!(c.probe_targets(nid(2)).is_empty());
    assert!(c.punch_at_ms(nid(2)).is_none());
}
