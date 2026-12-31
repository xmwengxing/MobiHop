//! Phase 5B：10 / 100 / 500 / 1000 节点合成规模压测（Release 运行）。
//!
//! 用法：
//! ```text
//! cargo run --release -p mobihop-routing --example scale_bench
//! ```

use std::time::Instant;

use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::{encode_msg, NodeId};
use mobihop_routing::{
    compute_routes, compute_routes_reference, Edge, GossipMessage, NodeDescriptor,
};

fn id(n: u32) -> NodeId {
    let mut b = [0u8; 8];
    b[4..8].copy_from_slice(&n.to_be_bytes());
    NodeId(b)
}

fn add_bi(edges: &mut Vec<Edge>, a: u32, b: u32, rtt_ms: u32) {
    edges.push(Edge {
        from: id(a),
        to: id(b),
        rtt_ms,
        loss_rate: 0.0,
        rtt_min_ms: Some(rtt_ms),
        jitter_ms: Some(0),
        non_transit: false,
    });
    edges.push(Edge {
        from: id(b),
        to: id(a),
        rtt_ms,
        loss_rate: 0.0,
        rtt_min_ms: Some(rtt_ms),
        jitter_ms: Some(0),
        non_transit: false,
    });
}

fn rng_next(state: &mut u64) -> u64 {
    *state = state
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    *state
}

fn build_topology(kind: &str, n: u32, seed: &mut u64) -> Vec<Edge> {
    let mut edges = Vec::new();
    match kind {
        "star" => {
            for i in 2..=n {
                add_bi(&mut edges, 1, i, 10 + (i % 15));
                if i % 4 == 0 && i < n {
                    add_bi(&mut edges, i, i + 1, 8);
                }
            }
        }
        "multi-region" => {
            let regions = 4u32.min(n.max(1));
            for r in 0..regions {
                let hub = r + 1;
                let next_hub = ((r + 1) % regions) + 1;
                if hub != next_hub {
                    add_bi(&mut edges, hub, next_hub, 35);
                }
            }
            for i in (regions + 1)..=n {
                let hub = (i % regions) + 1;
                add_bi(&mut edges, hub, i, 5 + (i % 12));
                if i % 5 == 0 {
                    let alt = ((i + 1) % regions) + 1;
                    add_bi(&mut edges, alt, i, 38 + (i % 10));
                }
            }
        }
        _ => {
            // small-world: 环 + 每节点平均 3 条随机捷径
            for i in 1..=n {
                let next = if i == n { 1 } else { i + 1 };
                add_bi(&mut edges, i, next, 5 + (rng_next(seed) % 15) as u32);
            }
            for i in 1..=n {
                let extra = 2u32;
                for _ in 0..extra {
                    let b = (rng_next(seed) % n as u64) as u32 + 1;
                    if b != i {
                        add_bi(&mut edges, i, b, 10 + (rng_next(seed) % 45) as u32);
                    }
                }
            }
        }
    }
    edges
}

fn percentile_ms(samples: &mut [f64], pct: usize) -> f64 {
    samples.sort_by(|a, b| a.total_cmp(b));
    let idx = ((samples.len() * pct).div_ceil(100))
        .saturating_sub(1)
        .min(samples.len() - 1);
    samples[idx]
}

fn main() {
    let mut seed = 0x2026_1221_0005_B001u64;
    // 估算典型签名描述符线上字节数。
    let id_key = IdentityKey::generate();
    let tun_key = TunnelKey::generate();
    let mut sample_desc = NodeDescriptor::new(&id_key, &tun_key);
    sample_desc.sign(&id_key).unwrap();
    let desc_bytes = sample_desc.encoded_size();
    let digest_bytes = encode_msg(&GossipMessage::digest_only([0xAA; 32]))
        .unwrap()
        .len();

    println!(
        "sample_desc_bytes={desc_bytes}B, digest_frame_payload={digest_bytes}B, steady_state_saving={:.2}%",
        (1.0 - (digest_bytes as f64 / desc_bytes as f64)) * 100.0
    );
    println!(
        "{:<13} {:>5} {:>7} {:>9} {:>9} {:>9} {:>9} {:>8} {:>11} {:>11}",
        "topology",
        "nodes",
        "edges",
        "ref_p50",
        "ref_p95",
        "opt_p50",
        "opt_p95",
        "speedup",
        "old_B/s",
        "new_B/s"
    );

    for &n in &[10u32, 100, 500, 1000] {
        for &topo in &["star", "small-world", "multi-region"] {
            let edges = build_topology(topo, n, &mut seed);
            let rounds = if n >= 1000 { 5 } else { 15 };
            let mut ref_ms = Vec::with_capacity(rounds);
            let mut opt_ms = Vec::with_capacity(rounds);

            // 对于 1000 节点，参考实现只跑 1 次估算以避免耗时过长。
            let ref_rounds = if n >= 1000 { 1 } else { rounds };
            for _ in 0..ref_rounds {
                let t0 = Instant::now();
                let r = compute_routes_reference(&edges, id(1));
                std::hint::black_box(r);
                ref_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
            }
            for _ in 0..rounds {
                let t0 = Instant::now();
                let r = compute_routes(&edges, id(1));
                std::hint::black_box(r);
                opt_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
            }
            let r50 = percentile_ms(&mut ref_ms, 50);
            let r95 = percentile_ms(&mut ref_ms, 95);
            let o50 = percentile_ms(&mut opt_ms, 50);
            let o95 = percentile_ms(&mut opt_ms, 95);
            let speedup = if o50 > 0.0 { r50 / o50 } else { 0.0 };
            // 稳态单邻居每秒 1 次反熵：旧版发送全量 N 条描述符，新版仅发 1 条摘要。
            let old_bps = (n as usize) * desc_bytes;
            let new_bps = digest_bytes;
            println!(
                "{:<13} {:>5} {:>7} {:>7.3}ms {:>7.3}ms {:>7.3}ms {:>7.3}ms {:>7.1}x {:>9} {:>9}",
                topo,
                n,
                edges.len(),
                r50,
                r95,
                o50,
                o95,
                speedup,
                old_bps,
                new_bps
            );
        }
    }
}
