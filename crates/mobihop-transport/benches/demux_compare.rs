//! H1-1 验收对比：按 git HEAD 中 hub.rs demux 原始逻辑重建的「3 次解码 + 锁」
//! 路径 vs H1-1「单次 decode_frame_exact + AtomicU64/ArcSwap」路径。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use arc_swap::ArcSwap;
use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use mobihop_proto::{decode_frame, decode_frame_exact, MessageType};

fn make_frame() -> bytes::Bytes {
    use mobihop_proto::{encode_frame, Header, NodeId};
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

fn pack(addr: SocketAddr) -> u64 {
    match addr {
        SocketAddr::V4(v4) => ((u32::from(*v4.ip()) as u64) << 16) | (v4.port() as u64),
        _ => 0,
    }
}

static RELAY_MARKER: AtomicU64 = AtomicU64::new(0);
static UNKNOWN_MARKER: AtomicU64 = AtomicU64::new(0);
static DIRECT_RX: AtomicU64 = AtomicU64::new(0);

fn bench_pre(c: &mut Criterion) {
    let frame = make_frame();
    let addr: SocketAddr = "127.0.0.1:9000".parse().unwrap();
    let peers: Arc<StdMutex<HashMap<SocketAddr, u64>>> = Arc::new(StdMutex::new(HashMap::new()));
    let routes: Arc<StdMutex<HashMap<u64, SocketAddr>>> = Arc::new(StdMutex::new(HashMap::new()));
    let legs_count = Arc::new(std::sync::atomic::AtomicUsize::new(1));
    let last: Arc<StdMutex<Option<SocketAddr>>> = Arc::new(StdMutex::new(None));
    let mut g = c.benchmark_group("demux/pre_change_3_decode");
    g.throughput(Throughput::Bytes(frame.len() as u64));
    g.bench_function("frame", |b| {
        b.iter(|| {
            // probe
            if let Ok((h, _)) = decode_frame(&frame) {
                if h.msg_type == MessageType::UdpProbe {
                    let _ = h;
                }
            }
            // relay hit
            if legs_count.load(Ordering::Relaxed) > 0 {
                let hit = decode_frame(&frame).ok().map(|(h, _)| {
                    let _r = routes.lock().unwrap();
                    h.src
                });
                if let Some(_peer) = hit {
                    RELAY_MARKER.fetch_add(0, Ordering::Relaxed);
                    // original: continue (skip rest)
                } else {
                    // peer hit / discovery
                    let mut p = peers.lock().unwrap();
                    if let Some(_entry) = p.get(&addr) {
                        DIRECT_RX.fetch_add(1, Ordering::Relaxed);
                        *last.lock().unwrap() = Some(addr);
                    } else if p.len() < 1024 {
                        if let Ok((h, _)) = decode_frame(&frame) {
                            if h.msg_type != MessageType::UdpProbe {
                                UNKNOWN_MARKER.fetch_add(0, Ordering::Relaxed);
                                *last.lock().unwrap() = Some(addr);
                                p.insert(addr, 1);
                            }
                        }
                    }
                    drop(p);
                }
            }
            std::hint::black_box(addr)
        })
    });
    g.finish();
}

fn bench_new(c: &mut Criterion) {
    let frame = make_frame();
    let addr: SocketAddr = "127.0.0.1:9000".parse().unwrap();
    let peers: Arc<ArcSwap<HashMap<SocketAddr, u64>>> =
        Arc::new(ArcSwap::from_pointee(HashMap::new()));
    let routes: Arc<ArcSwap<HashMap<u64, SocketAddr>>> =
        Arc::new(ArcSwap::from_pointee(HashMap::new()));
    let legs_count = Arc::new(std::sync::atomic::AtomicUsize::new(1));
    let last = Arc::new(AtomicU64::new(0));
    let mut g = c.benchmark_group("demux/h1_1_single_decode");
    g.throughput(Throughput::Bytes(frame.len() as u64));
    g.bench_function("frame", |b| {
        b.iter(|| {
            let decoded = decode_frame_exact(&frame).ok();
            // probe
            if let Some((h, _)) = decoded.as_ref() {
                if h.msg_type == MessageType::UdpProbe {
                    let _ = h;
                }
            }
            // relay hit
            if legs_count.load(Ordering::Relaxed) > 0 {
                let hit = decoded.as_ref().map(|(h, _)| {
                    let _r = routes.load();
                    h.src
                });
                if let Some(_peer) = hit {
                    RELAY_MARKER.fetch_add(0, Ordering::Relaxed);
                } else {
                    let peers_snap = peers.load();
                    if let Some(_entry) = peers_snap.get(&addr) {
                        DIRECT_RX.fetch_add(1, Ordering::Relaxed);
                        last.store(pack(addr), Ordering::Relaxed);
                    } else if peers_snap.len() < 1024 {
                        if let Some((h, _)) = decoded.as_ref() {
                            if h.msg_type != MessageType::UdpProbe {
                                UNKNOWN_MARKER.fetch_add(0, Ordering::Relaxed);
                                last.store(pack(addr), Ordering::Relaxed);
                                let mut new_peers = (**peers_snap).clone();
                                new_peers.insert(addr, 1);
                                peers.store(Arc::new(new_peers));
                            }
                        }
                    }
                }
            }
            std::hint::black_box(addr)
        })
    });
    g.finish();
}

criterion_group!(benches, bench_pre, bench_new);
criterion_main!(benches);
