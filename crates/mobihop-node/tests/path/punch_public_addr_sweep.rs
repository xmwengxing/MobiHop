//! 打洞三处改进的确定性测试（不碰网络）。
//!
//! - ① 响应方 probe-back：被叫方也必须能通过「对端 Ack」升级直连，而不只是回 Ack；
//! - ② `public_addr`：手工声明的公网固定端口按原样注入（排最前、不喷洒、不参与校准）；
//! - ③ 硬对称洗牌扫描：跨度内不重复、游标逐批推进（借鉴 easytier `hard_sym`）。

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddr};

use mobihop_node::config::Config;
use mobihop_node::punch::PunchCoordinator;
use mobihop_proto::{Candidate, CandidateAddr, CandidateKind, NodeId, PunchMessage};

fn nid(value: u8) -> NodeId {
    NodeId([value; 8])
}

fn v4(ip: [u8; 4], port: u16) -> CandidateAddr {
    CandidateAddr::V4 { ip, port }
}

fn sa(text: &str) -> SocketAddr {
    text.parse().expect("socket addr")
}

// ---- ② public_addr ----

#[test]
fn public_addr_is_injected_exactly_and_ahead_of_spray() {
    let mut c = PunchCoordinator::new(nid(1), vec![v4([10, 0, 0, 1], 41000)], 0);
    c.set_port_scan(8);
    c.set_port_spray_skip(2);
    // STUN-lite 基准候选：会被展开成 [base+2 .. base+9] + base + base+10 的喷洒窗口。
    let nonce = match c.new_stun_query() {
        PunchMessage::StunQuery { nonce } => nonce,
        other => panic!("期望 StunQuery，实际 {other:?}"),
    };
    assert!(c.on_stun_response(&PunchCoordinator::stun_response(
        nonce,
        v4([203, 0, 113, 9], 41000),
    )));

    let fixed = v4([203, 0, 113, 50], 51820);
    assert!(c.add_static_reflexive(fixed), "首次注入应成功");
    assert!(!c.add_static_reflexive(fixed), "重复注入必须被忽略");
    assert_eq!(c.static_reflexive_candidates(), vec![fixed]);

    let reflexive: Vec<SocketAddr> = c
        .local_candidates()
        .into_iter()
        .filter(|candidate| candidate.kind == CandidateKind::ServerReflexive)
        .map(|candidate| SocketAddr::from(candidate.addr))
        .collect();
    assert_eq!(
        reflexive[0],
        sa("203.0.113.50:51820"),
        "固定公网端口必须排最前（对端第一轮就该打它）"
    );
    assert_eq!(
        reflexive
            .iter()
            .filter(|addr| **addr == sa("203.0.113.50:51820"))
            .count(),
        1,
        "固定端口不得被展开成喷洒端口"
    );
    assert!(
        reflexive.len() > 1,
        "STUN 反射候选仍按喷洒窗口展开（{reflexive:?}）"
    );
}

#[test]
fn public_addr_validation_accepts_global_and_rejects_unreachable() {
    const BASE: &str = r#"
network_name = "natlab"
psk = "0123456789abcdef0123456789abcdef"
listen = "0.0.0.0:51820"
virtual_ipv4 = "10.88.0.9/24"
"#;

    let text = format!("{BASE}\npublic_addr = \"203.0.113.7:51820\"\n");
    let config: Config = toml::from_str(&text).expect("解析配置");
    config.validate_static().expect("公网单播地址应通过校验");
    assert_eq!(config.public_addr.expect("public_addr").port(), 51820);

    for bad in [
        "192.168.1.7:51820", // 私网
        "127.0.0.1:51820",   // 回环
        "100.100.1.1:51820", // 运营商 CGNAT
        "0.0.0.0:51820",     // 未指定
        "203.0.113.7:0",     // 端口 0
        "[fe80::1]:51820",   // IPv6 链路本地
    ] {
        let text = format!("{BASE}\npublic_addr = \"{bad}\"\n");
        let config: Config = toml::from_str(&text).expect("解析配置");
        assert!(
            config.validate_static().is_err(),
            "{bad} 必须被拒绝（外部不可达，填了只会浪费对端打洞窗口）"
        );
    }
}

// ---- ③ 硬对称洗牌扫描 ----

#[test]
fn hard_sym_scan_is_shuffled_unique_and_advances() {
    let mut c = PunchCoordinator::new(nid(1), vec![v4([10, 0, 0, 1], 41000)], 0);
    let peer = nid(2);
    let nonce = match c.start_punch(peer) {
        PunchMessage::PunchRequest { nonce, .. } => nonce,
        other => panic!("期望 PunchRequest，实际 {other:?}"),
    };
    assert!(c.on_punch_reply(
        peer,
        &PunchMessage::PunchReply {
            from: peer,
            candidates: vec![Candidate::new(
                v4([203, 0, 113, 9], 41000),
                CandidateKind::ServerReflexive,
            )],
            nonce,
        }
    ));

    let first = c.hard_sym_targets(peer, 32);
    let second = c.hard_sym_targets(peer, 32);
    assert_eq!(first.len(), 32);
    assert_eq!(second.len(), 32);
    assert!(
        first
            .iter()
            .all(|addr| addr.ip() == Ipv4Addr::new(203, 0, 113, 9)),
        "只扫对端通告的公网 IP"
    );
    assert!(
        first
            .iter()
            .all(|addr| (41000 - 1024..41000 + 1024).contains(&addr.port())),
        "端口必须落在以基准端口为中心的跨度 [39976, 42024) 内"
    );
    let monotonic = first.windows(2).all(|pair| pair[0].port() < pair[1].port());
    assert!(!monotonic, "必须是洗牌顺序，不是单调小窗口喷洒");

    let mut all: Vec<SocketAddr> = first;
    all.extend_from_slice(&second);
    let unique: HashSet<&SocketAddr> = all.iter().collect();
    assert_eq!(unique.len(), all.len(), "连续两批不得重复（游标逐批推进）");

    assert!(
        c.hard_sym_targets(nid(9), 8).is_empty(),
        "对端尚未通告反射候选时不得扫"
    );
    assert!(c.hard_sym_targets(peer, 0).is_empty(), "count = 0 表示关闭");
}

// ---- ① 响应方 probe-back ----

#[test]
fn probe_back_is_allowed_once_per_peer_and_nonce() {
    let mut c = PunchCoordinator::new(nid(1), vec![v4([10, 0, 0, 1], 41000)], 0);
    assert!(c.should_probe_back(nid(2), 7));
    assert!(!c.should_probe_back(nid(2), 7), "同一轮不得重复回发");
    assert!(c.should_probe_back(nid(2), 8), "新 nonce（新一轮）允许");
    assert!(c.should_probe_back(nid(3), 7), "不同对端互不影响");
}

#[test]
fn responder_can_validate_direct_from_probe_back_ack() {
    let mut a = PunchCoordinator::new(nid(1), vec![v4([10, 0, 0, 1], 41000)], 0);
    let mut b = PunchCoordinator::new(nid(2), vec![v4([10, 0, 0, 2], 42000)], 0);

    // A 发起 → B 收 PunchRequest（B 的 peer 表里因此有了 A 与同一 nonce）。
    let request = a.start_punch(nid(2));
    let nonce = match &request {
        PunchMessage::PunchRequest { nonce, .. } => *nonce,
        other => panic!("期望 PunchRequest，实际 {other:?}"),
    };
    let reply = b
        .on_punch_request(nid(1), &request)
        .expect("B 必须回 PunchReply");
    assert!(a.on_punch_reply(nid(2), &reply));

    // B 的 probe-back 到达 A：A 必须回 Ack（这是 B 唯一的直连证据来源）。
    let back = PunchMessage::PunchProbe {
        from: nid(2),
        nonce,
    };
    let ack = a
        .on_probe(nid(2), &back, sa("203.0.113.9:60000"))
        .expect("A 必须回 Ack");
    assert!(b.on_ack(nid(1), &ack, sa("10.0.0.1:41000")));
    assert!(
        b.is_direct(nid(1)),
        "被叫方也必须能升级直连（否则就是单边升级→2s 回落）"
    );
}

#[test]
fn ipv6_reflexive_is_not_port_sprayed_and_precedes_ipv4_spray() {
    let v4_host = v4([192, 168, 1, 6], 51980);
    let mut c = PunchCoordinator::new(nid(1), vec![v4_host], 0);
    c.set_port_scan(8);
    // 先注入 IPv4 反射候选，再注入 IPv6 固定公网反射候选
    let v4_ref = v4([121, 207, 158, 205], 5801);
    let v6_ref = CandidateAddr::from(
        "[2001:db8:1:4:d411:77c2:63f5:e28d]:51980"
            .parse::<std::net::SocketAddr>()
            .unwrap(),
    );
    assert!(c.add_reflexive(v4_ref));
    assert!(c.add_static_reflexive(v6_ref));
    // 即使经 add_reflexive 注入 IPv6，也不得展开假端口喷洒
    let v6_ref2 = CandidateAddr::from(
        "[2001:db8:1:5:5920:a3b2:f508:1e86]:51980"
            .parse::<std::net::SocketAddr>()
            .unwrap(),
    );
    assert!(c.add_reflexive(v6_ref2));

    let req = c.start_punch(nid(2));
    let PunchMessage::PunchRequest { candidates, .. } = req else {
        panic!("expected PunchRequest");
    };
    let v6_ports: Vec<u16> = candidates
        .iter()
        .filter_map(|cand| {
            let sa = std::net::SocketAddr::from(cand.addr);
            sa.is_ipv6().then_some(sa.port())
        })
        .collect();
    assert_eq!(
        v6_ports,
        vec![51980, 51980],
        "IPv6 反射候选不得做端口喷洒（必须只保留真实监听端口）"
    );
    let reflexive_addrs: Vec<CandidateAddr> = candidates
        .iter()
        .filter(|cand| cand.kind == CandidateKind::ServerReflexive)
        .map(|cand| cand.addr)
        .collect();
    assert_eq!(
        reflexive_addrs.first().copied(),
        Some(v6_ref),
        "IPv6 免映射候选必须排在 IPv4 喷洒候选之前，避免被载荷裁剪或浪费探测预算"
    );
}
