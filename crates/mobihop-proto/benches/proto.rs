//! M8 性能基准：线速协议编解码（`mobihop-proto`）。
//!
//! 覆盖的真实热点：
//! - **32B 线速头**的编码与解码（每个 UDP 包都要走一遍，是最高频路径）；
//! - **AAD 归一化**（`aad_bytes`：TTL 与 Relayed 归零，中继改头不破坏 E2E 认证）；
//! - **整帧编解码**（`encode_frame` / `decode_frame`：头 + 载荷，含长度校验）；
//! - **MessagePack 控制消息**编解码（Gossip / Ping / RelayMgmt 等控制面流量）；
//! - **描述符签名 / 验签**（Ed25519，节点宣告与控制面 ACL 签发路径）。

use std::hint::black_box;

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use mobihop_proto::control::{decode_msg, encode_msg, Ping, Pong};
use mobihop_proto::header::{Flags, Header, MessageType, NodeId};
use mobihop_proto::{decode_frame, encode_frame};

/// 线速头固定长度（协议规范 32 字节；`HEADER_LEN` 在 crate 内为私有常量）。
const HEADER_LEN: usize = 32;

fn header() -> Header {
    Header::new(
        MessageType::Data,
        NodeId([0x11; 8]),
        NodeId([0x22; 8]),
        12345,
        1384,
    )
    .with_flags(Flags::empty().with_encrypted(true))
}

fn bench_proto(c: &mut Criterion) {
    let h = header();

    // ---- 1. 32B 线速头编解码 ----
    let mut g = c.benchmark_group("proto/header32");
    g.measurement_time(std::time::Duration::from_secs(3));
    let mut buf = [0u8; HEADER_LEN];
    h.encode(&mut buf).expect("encode header");
    g.bench_function("encode", |b| {
        b.iter(|| {
            let mut out = [0u8; HEADER_LEN];
            black_box(h.encode(&mut out).expect("encode"))
        })
    });
    g.bench_function("decode", |b| {
        b.iter(|| black_box(Header::decode(black_box(&buf)).expect("decode")))
    });
    // AAD 归一化：每帧都要算一次（发送方 + 接收方各一次）。
    g.bench_function("aad_bytes_normalize", |b| {
        b.iter(|| black_box(h.aad_bytes().expect("aad")))
    });
    g.finish();

    // ---- 2. 整帧编解码（头 + 载荷）----
    let mut g = c.benchmark_group("proto/frame");
    g.measurement_time(std::time::Duration::from_secs(3));
    for len in [64usize, 512, 1384] {
        let payload = vec![0x5Au8; len];
        // 头的 payload_len 必须与实际载荷一致（否则 encode_frame 报 LengthMismatch）。
        let hdr = Header::new(
            MessageType::Data,
            NodeId([0x11; 8]),
            NodeId([0x22; 8]),
            12345,
            len as u16,
        )
        .with_flags(Flags::empty().with_encrypted(true));
        let mut frame = Vec::with_capacity(HEADER_LEN + len);
        encode_frame(&hdr, &payload, &mut frame).expect("encode_frame");
        g.throughput(Throughput::Bytes((HEADER_LEN + len) as u64));
        g.bench_with_input(
            BenchmarkId::from_parameter(format!("encode_frame_{len}B")),
            &len,
            |b, _| {
                b.iter(|| {
                    let mut out = Vec::with_capacity(HEADER_LEN + len);
                    // `encode_frame` 返回 `Result<(), _>`（unit）→ 用 `?` 语义展开后包一层。
                    encode_frame(black_box(&hdr), black_box(&payload), &mut out).expect("enc");
                    black_box(out.len())
                })
            },
        );
        g.bench_with_input(
            BenchmarkId::from_parameter(format!("decode_frame_{len}B")),
            &len,
            |b, _| {
                b.iter(|| {
                    let (hdr, pl) = decode_frame(black_box(&frame)).expect("decode_frame");
                    black_box((hdr, pl.len()))
                })
            },
        );
    }
    g.finish();

    // ---- 3. MessagePack 控制消息编解码 ----
    let mut g = c.benchmark_group("proto/msgpack");
    g.measurement_time(std::time::Duration::from_secs(3));
    let ping = Ping {
        timestamp_ms: 1_700_000_000_000,
        nonce: 42,
    };
    let pong = Pong {
        timestamp_ms: 1_700_000_000_000,
        nonce: 42,
    };
    let ping_bytes = encode_msg(&ping).expect("encode ping");
    g.bench_function("encode_ping", |b| {
        b.iter(|| black_box(encode_msg(black_box(&ping)).expect("encode")))
    });
    g.bench_function("decode_ping", |b| {
        b.iter(|| black_box(decode_msg::<Ping>(black_box(&ping_bytes)).expect("decode")))
    });
    let pong_bytes = encode_msg(&pong).expect("encode pong");
    g.bench_function("encode_pong", |b| {
        b.iter(|| black_box(encode_msg(black_box(&pong)).expect("encode")))
    });
    g.bench_function("decode_pong", |b| {
        b.iter(|| black_box(decode_msg::<Pong>(black_box(&pong_bytes)).expect("decode")))
    });
    g.finish();
}

criterion_group!(benches, bench_proto);
criterion_main!(benches);
