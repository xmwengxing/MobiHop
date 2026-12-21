//! M1 验收：报文头编解码回环（proptest）与非法帧拒绝。

use mobihop_proto::{
    decode_frame, decode_frame_exact, encode_frame, Flags, Header, MessageType, NodeId, ProtoError,
    MAX_FRAME, MAX_TTL,
};
use proptest::prelude::*;

prop_compose! {
    fn arb_frame()(payload_len in 0usize..=MAX_FRAME)(
        payload in proptest::collection::vec(any::<u8>(), payload_len),
        msg_type in 1u8..=6u8,
        flags in 0u8..=7u8,
        ttl in 0u8..=MAX_TTL,
        src in any::<[u8; 8]>(),
        dst in any::<[u8; 8]>(),
        counter in any::<u64>(),
        payload_len in Just(payload_len),
    ) -> (Header, Vec<u8>) {
        let header = Header {
            version: mobihop_proto::VERSION,
            msg_type: MessageType::try_from(msg_type).unwrap(),
            flags: Flags::from_bits(flags).unwrap(),
            ttl,
            key_meta: 0,
            payload_len: payload_len as u16,
            src: NodeId(src),
            dst: NodeId(dst),
            counter,
        };
        (header, payload)
    }
}

proptest! {
    #[test]
    fn header_roundtrip((header, payload) in arb_frame()) {
        let mut buf = Vec::new();
        encode_frame(&header, &payload, &mut buf).unwrap();
        let (decoded, decoded_payload) = decode_frame(&buf).unwrap();
        prop_assert_eq!(decoded, header);
        prop_assert_eq!(decoded_payload, payload.as_slice());
    }
}

fn valid_frame() -> Vec<u8> {
    let header = Header::new(MessageType::Data, NodeId([1; 8]), NodeId([2; 8]), 42, 4);
    let mut buf = Vec::new();
    encode_frame(&header, &[0xAA, 0xBB, 0xCC, 0xDD], &mut buf).unwrap();
    buf
}

#[test]
fn reject_bad_magic() {
    let mut buf = valid_frame();
    buf[0] = 0x00;
    assert!(matches!(
        decode_frame(&buf),
        Err(ProtoError::BadMagic(0x00))
    ));
}

#[test]
fn reject_bad_version() {
    let mut buf = valid_frame();
    buf[1] = 0x03;
    assert!(matches!(
        decode_frame(&buf),
        Err(ProtoError::BadVersion(0x03))
    ));
}

#[test]
fn reject_oversized() {
    let mut buf = valid_frame();
    buf[6..8].copy_from_slice(&((MAX_FRAME + 1) as u16).to_be_bytes());
    assert!(matches!(
        decode_frame(&buf),
        Err(ProtoError::Oversized { .. })
    ));

    let header = Header::new(
        MessageType::Data,
        NodeId([0; 8]),
        NodeId([0; 8]),
        0,
        (MAX_FRAME + 1) as u16,
    );
    let mut out = [0u8; 32];
    assert!(matches!(
        header.encode(&mut out),
        Err(ProtoError::Oversized { .. })
    ));
}

#[test]
fn reject_truncated() {
    let buf = valid_frame();
    assert!(matches!(
        decode_frame(&buf[..10]),
        Err(ProtoError::Truncated { .. })
    ));
}

#[test]
fn v1_reserved_byte_must_be_zero() {
    // v1（0x01）帧的 buf[5] 仍必须为 0；v2 起它是 key_meta。
    let mut buf = valid_frame();
    buf[1] = 0x01;
    buf[5] = 1;
    assert!(matches!(decode_frame(&buf), Err(ProtoError::ReservedField)));
    buf[5] = 0;
    let (header, _) = decode_frame(&buf).unwrap();
    assert_eq!(header.key_meta, 0);
    assert_eq!(header.key_slot(), 0);
}

#[test]
fn v1_frames_still_decode() {
    // ADR-0016：双栈并存一个发布周期，v1 帧必须继续被接受。
    let mut buf = valid_frame();
    buf[1] = 0x01;
    let (header, payload) = decode_frame(&buf).unwrap();
    assert_eq!(header.msg_type, MessageType::Data);
    assert_eq!(header.payload_len, payload.len() as u16);
    assert_eq!(header.key_meta, 0);
}

#[test]
fn key_meta_roundtrip_and_slot_accessors() {
    let header = Header::new(MessageType::Data, NodeId([1; 8]), NodeId([2; 8]), 42, 4)
        .with_key_meta((15 << 4) | 0x0F);
    assert_eq!(header.key_slot(), 15);
    assert_eq!(header.qos_class(), 0x0F);
    let mut buf = Vec::new();
    encode_frame(&header, &[0u8; 4], &mut buf).unwrap();
    assert_eq!(buf[5], (15 << 4) | 0x0F, "key_meta 必须落在 buf[5]");
    let (decoded, _) = decode_frame(&buf).unwrap();
    assert_eq!(decoded.key_meta, header.key_meta);
    assert_eq!(decoded.key_slot(), 15);
    assert_eq!(decoded.qos_class(), 0x0F);
}

#[test]
fn aad_binds_key_meta() {
    let base = Header::new(MessageType::Data, NodeId([1; 8]), NodeId([2; 8]), 42, 4);
    let other_slot = base.with_key_meta(3 << 4);
    assert_ne!(
        base.aad_bytes().unwrap(),
        other_slot.aad_bytes().unwrap(),
        "key_meta（槽位）必须纳入 AAD，否则中继可换槽"
    );
}

#[test]
fn reject_invalid_type() {
    let mut buf = valid_frame();
    buf[2] = 0x99;
    assert!(matches!(
        decode_frame(&buf),
        Err(ProtoError::InvalidType(0x99))
    ));
}

#[test]
fn reject_reserved_flags() {
    let mut buf = valid_frame();
    buf[3] = 0x08;
    assert!(matches!(decode_frame(&buf), Err(ProtoError::ReservedField)));
}

#[test]
fn reject_ttl_out_of_range() {
    let mut buf = valid_frame();
    buf[4] = MAX_TTL + 1;
    assert!(matches!(
        decode_frame(&buf),
        Err(ProtoError::TtlOutOfRange(_))
    ));
}

#[test]
fn flags_roundtrip() {
    let flags = Flags::empty()
        .with_encrypted(true)
        .with_relayed(true)
        .with_ack_req(true);
    assert!(flags.encrypted() && flags.relayed() && flags.ack_req());
    assert_eq!(flags.bits(), 0x07);
    assert_eq!(Flags::from_bits(0x07).unwrap(), flags);
    assert!(Flags::from_bits(0x80).is_err());
}

#[test]
fn broadcast_node_id() {
    assert!(NodeId::BROADCAST.is_broadcast());
    assert!(!NodeId([0; 8]).is_broadcast());
}

#[test]
fn aad_invariant_to_relay_mutation() {
    let original = Header::new(MessageType::Data, NodeId([1; 8]), NodeId([2; 8]), 42, 100)
        .with_flags(Flags::empty().with_encrypted(true));
    // 中继逐跳修改 TTL 与 Relayed 标志。
    let relayed = original
        .with_ttl(original.ttl - 1)
        .with_flags(original.flags.with_relayed(true));
    assert_eq!(
        original.aad_bytes().unwrap(),
        relayed.aad_bytes().unwrap(),
        "AAD 须与中继跳数无关"
    );
}

#[test]
fn aad_binds_end_to_end_fields() {
    let base = Header::new(MessageType::Data, NodeId([1; 8]), NodeId([2; 8]), 42, 100)
        .with_flags(Flags::empty().with_encrypted(true));
    let aad = base.aad_bytes().unwrap();
    let other_dst = Header::new(MessageType::Data, NodeId([1; 8]), NodeId([3; 8]), 42, 100)
        .with_flags(base.flags);
    assert_ne!(aad, other_dst.aad_bytes().unwrap(), "目的节点须纳入认证");
    let other_counter = Header::new(MessageType::Data, NodeId([1; 8]), NodeId([2; 8]), 43, 100)
        .with_flags(base.flags);
    assert_ne!(
        aad,
        other_counter.aad_bytes().unwrap(),
        "counter 须纳入认证"
    );
    assert_ne!(
        aad,
        base.with_flags(base.flags.with_encrypted(false))
            .aad_bytes()
            .unwrap(),
        "Encrypted 标志须纳入认证"
    );
}

#[test]
fn decode_frame_exact_rejects_trailing_byte() {
    let mut buf = valid_frame();
    buf.push(0x00);
    assert!(matches!(
        decode_frame_exact(&buf),
        Err(ProtoError::LengthMismatch { .. })
    ));
    // decode_frame 仍忽略尾随字节（回归）。
    assert!(decode_frame(&buf).is_ok());
}

#[test]
fn decode_frame_exact_rejects_truncated() {
    let buf = valid_frame();
    assert!(matches!(
        decode_frame_exact(&buf[..10]),
        Err(ProtoError::Truncated { .. })
    ));
}

#[test]
fn decode_frame_exact_accepts_exact() {
    let buf = valid_frame();
    let (h, p) = decode_frame_exact(&buf).unwrap();
    assert_eq!(h.msg_type, MessageType::Data);
    assert_eq!(p.len(), 4);
}
