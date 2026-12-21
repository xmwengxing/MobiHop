//! M4：候选地址 / 打洞控制消息序列化与语义测试。

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use mobihop_proto::{
    decode_msg, encode_msg, Candidate, CandidateAddr, CandidateKind, NodeId, PunchMessage,
    PRIORITY_HOST, PRIORITY_IPV6_BONUS, PRIORITY_REFLEXIVE, PRIORITY_RELAYED,
};

fn nid(v: u8) -> NodeId {
    NodeId([v; 8])
}

#[test]
fn candidate_addr_v4_roundtrip_via_socket_addr() {
    let sa = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 7), 51820));
    let ca: CandidateAddr = sa.into();
    assert_eq!(ca.port(), 51820);
    assert_eq!(ca.host_bytes(), vec![203, 0, 113, 7]);
    assert!(!ca.is_v6());
    let back: SocketAddr = ca.into();
    assert_eq!(back, sa);
    assert_eq!(ca.with_port(40000).port(), 40000);
}

#[test]
fn candidate_addr_v6_roundtrip_via_socket_addr() {
    let sa = SocketAddr::from((Ipv6Addr::LOCALHOST, 443));
    let ca: CandidateAddr = sa.into();
    assert!(ca.is_v6());
    assert_eq!(ca.host_bytes().len(), 16);
    let back: SocketAddr = ca.into();
    assert_eq!(back, sa);
}

#[test]
fn candidate_priority_ordering() {
    let host = Candidate::new(
        CandidateAddr::V4 {
            ip: [10, 0, 0, 1],
            port: 1,
        },
        CandidateKind::Host,
    );
    let refl = Candidate::new(
        CandidateAddr::V4 {
            ip: [203, 0, 113, 7],
            port: 2,
        },
        CandidateKind::ServerReflexive,
    );
    let relay = Candidate::new(
        CandidateAddr::V4 {
            ip: [198, 51, 100, 9],
            port: 3,
        },
        CandidateKind::Relayed,
    );
    assert_eq!(host.priority, PRIORITY_HOST);
    assert_eq!(refl.priority, PRIORITY_REFLEXIVE);
    assert_eq!(relay.priority, PRIORITY_RELAYED);
    assert!(host.priority > refl.priority && refl.priority > relay.priority);

    // P4.4：同类候选 IPv6 优先，但不改变 v4 的既有优先级。
    let host_v6 = Candidate::new(
        CandidateAddr::V6 {
            ip: Ipv6Addr::LOCALHOST.octets(),
            port: 4,
        },
        CandidateKind::Host,
    );
    assert_eq!(host_v6.priority, PRIORITY_HOST + PRIORITY_IPV6_BONUS);
    assert!(host_v6.priority > host.priority);
}

#[test]
fn punch_message_roundtrip_all_variants() {
    let ca = CandidateAddr::V4 {
        ip: [203, 0, 113, 7],
        port: 51820,
    };
    let candidates = vec![Candidate::new(ca, CandidateKind::ServerReflexive)];
    let variants = [
        PunchMessage::StunQuery { nonce: 1 },
        PunchMessage::StunResponse {
            nonce: 1,
            reflexive: ca,
        },
        PunchMessage::PunchRequest {
            from: nid(1),
            candidates: candidates.clone(),
            punch_at_ms: 1_700_000_000_000,
            nonce: 42,
            sync_delay_ms: Some(120),
        },
        PunchMessage::PunchReply {
            from: nid(2),
            candidates: candidates.clone(),
            nonce: 42,
        },
        PunchMessage::PunchProbe {
            from: nid(1),
            nonce: 42,
        },
        PunchMessage::PunchAck {
            from: nid(2),
            nonce: 42,
            observed: Some(ca),
        },
    ];
    for msg in variants {
        let bytes = encode_msg(&msg).unwrap();
        let back: PunchMessage = decode_msg(&bytes).unwrap();
        assert_eq!(msg, back);
        // 控制消息受 MAX_FRAME 约束（候选列表膨胀时应被上层拒绝，而不是静默截断）。
        assert!(bytes.len() <= mobihop_proto::MAX_FRAME);
    }
}

#[test]
fn legacy_punch_ack_without_observed_decodes() {
    // 旧节点不会发送 `observed`；新增字段必须按 None 解码，保持线协议兼容。
    #[derive(serde::Serialize)]
    enum LegacyPunchMessage {
        PunchAck { from: NodeId, nonce: u64 },
    }
    let bytes = encode_msg(&LegacyPunchMessage::PunchAck {
        from: nid(2),
        nonce: 42,
    })
    .unwrap();
    let back: PunchMessage = decode_msg(&bytes).unwrap();
    assert_eq!(
        back,
        PunchMessage::PunchAck {
            from: nid(2),
            nonce: 42,
            observed: None,
        }
    );
}

#[test]
fn punch_message_rejects_garbage() {
    assert!(decode_msg::<PunchMessage>(&[0xFF, 0x00, 0x01]).is_err());
    assert!(decode_msg::<PunchMessage>(&[]).is_err());
}
