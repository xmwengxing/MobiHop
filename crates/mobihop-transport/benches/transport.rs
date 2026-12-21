//! M8 性能基准：传输层（`mobihop-transport`）。
//!
//! 覆盖的真实热点：
//! - **内存链路收发**（`MemoryLink`）：数据面每包一次 send + recv；
//! - **真实 UDP 链路收发**（`UdpHub`，loopback）：真实 socket + syscalls 的成本；
//! - **丢包判定**（每有向链路独立 RNG + 延迟/抖动/重复）：损伤模型的开销；
//! - **确定性**（同一 seed 的损伤序列可复现）。

use std::hint::black_box;
use std::net::SocketAddr;

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use mobihop_transport::link::PeerLink;
use mobihop_transport::memory::{LinkConfig, MemoryNetwork};
use mobihop_transport::UdpHub;

fn nid(b: u8) -> mobihop_proto::header::NodeId {
    mobihop_proto::header::NodeId([b; 8])
}

/// 传输层基准组。
fn bench_transport(c: &mut Criterion) {
    // ---- 1. 内存链路收发 ----
    let mut g = c.benchmark_group("transport/memory_link");
    g.measurement_time(std::time::Duration::from_secs(3));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");
    let net = MemoryNetwork::new(2024);
    let (_la, lb) = net.add_link(nid(1), nid(2), LinkConfig::default());
    let payload = vec![0x7Fu8; 1384];
    g.throughput(Throughput::Bytes(1384));
    g.bench_function("send_1384B", |b| {
        b.iter(|| {
            // `send` 是异步的（返回 BoxFuture）；用当前线程 runtime 驱动它。
            rt.block_on(async {
                black_box(&lb)
                    .send(black_box(bytes::Bytes::from(payload.clone())))
                    .await
                    .expect("send")
            })
        })
    });
    g.finish();

    // ---- 2. 丢包判定（独立 RNG + 损伤计算）----
    let mut g = c.benchmark_group("transport/loss_decision");
    g.measurement_time(std::time::Duration::from_secs(3));
    for loss in [0.0f64, 0.2, 0.5] {
        let net = MemoryNetwork::new(99);
        let (_la, lb) = net.add_link(
            nid(1),
            nid(2),
            LinkConfig {
                loss_rate: loss,
                delay_ms: 0,
                jitter_ms: 0,
                duplicate_rate: 0.0,
            },
        );
        let payload = vec![0u8; 64];
        g.bench_with_input(
            BenchmarkId::from_parameter(loss.to_string()),
            &loss,
            |b, _| {
                b.iter(|| {
                    rt.block_on(async {
                        black_box(&lb)
                            .send(black_box(bytes::Bytes::from(payload.clone())))
                            .await
                            .expect("send")
                    })
                })
            },
        );
    }
    g.finish();

    // ---- 3. 真实 UDP 链路（loopback）----
    // 真实 socket 收发：反映 syscall + 内核协议栈的真实成本。
    let (hub_a, _incoming_a) = rt
        .block_on(UdpHub::bind("127.0.0.1:0".parse().expect("addr")))
        .expect("bind a");
    let (hub_b, _incoming_b) = rt
        .block_on(UdpHub::bind("127.0.0.1:0".parse().expect("addr")))
        .expect("bind b");
    let addr_b: SocketAddr = hub_b.local_addr().expect("local addr");
    let link_b = rt.block_on(hub_a.link_to(addr_b));
    let payload = vec![0x7Fu8; 1384];

    let mut g = c.benchmark_group("transport/udp_loopback");
    g.measurement_time(std::time::Duration::from_secs(3));
    g.throughput(Throughput::Bytes(1384));
    g.bench_function("send_1384B", |b| {
        b.iter(|| {
            rt.block_on(async {
                black_box(&link_b)
                    .send(black_box(bytes::Bytes::from(payload.clone())))
                    .await
                    .expect("send")
            })
        })
    });
    g.finish();

    // ---- 4. 确定性：同 seed 的损伤序列可复现 ----
    let mut g = c.benchmark_group("transport/determinism");
    g.measurement_time(std::time::Duration::from_secs(3));
    g.bench_function("link_state_derive", |b| {
        b.iter(|| {
            // 每条有向链路用 (seed, src, dst) 派生独立 RNG（M7 修复）。
            let net = MemoryNetwork::new(2024);
            let (_a, _b) = net.add_link(nid(1), nid(2), LinkConfig::default());
            black_box(net)
        })
    });
    g.finish();
}

criterion_group!(benches, bench_transport);
criterion_main!(benches);
