//! H1-1 基准：UDP demux 单帧解码路径（`decode_frame_exact`）。

use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use mobihop_proto::{encode_frame, Header, MessageType, NodeId};

fn make_frame() -> bytes::Bytes {
    let header = Header::new(
        MessageType::Data,
        NodeId([1u8; 8]),
        NodeId([2u8; 8]),
        42,
        1200,
    );
    let payload = vec![0x7Fu8; 1200];
    let mut out = Vec::with_capacity(32 + payload.len());
    encode_frame(&header, &payload, &mut out).expect("encode");
    bytes::Bytes::from(out)
}

fn bench_demux_decode(c: &mut Criterion) {
    let frame = make_frame();
    let mut g = c.benchmark_group("transport/demux_decode_exact");
    g.throughput(Throughput::Bytes(frame.len() as u64));
    g.bench_function("decode_frame_exact_1200B", |b| {
        b.iter(|| {
            let decoded = mobihop_proto::decode_frame_exact(&frame);
            std::hint::black_box(decoded).unwrap()
        })
    });
    g.finish();
}

criterion_group!(benches, bench_demux_decode);
criterion_main!(benches);
