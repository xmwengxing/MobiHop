//! M8 性能基准：路由与转发（`mobihop-routing`）。
//!
//! 覆盖的真实热点：
//! - **LPM 路由查找**（虚拟 IP → 下一跳）：数据面**每包**都要查一次；
//!   分别在 10 / 100 / 1000 条路由表规模下测量（表越大越慢）；
//! - **peer 转发表查找**（NodeId → 下一跳）：中继转发路径每包查一次；
//! - **Gossip 反熵一轮**：摄入远端描述符（验签 + node_id 绑定 + seq 新鲜度检查）；
//! - **描述符集合运算**：LSDB 快照导出 + 转发表重算（拓扑变化时触发）。

use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::header::NodeId;
use mobihop_routing::descriptor::NodeDescriptor;
use mobihop_routing::gossip::Gossip;
use mobihop_routing::table::{ForwardingTables, VirtualIpTable};

/// 构造一个已签名（签名占位）的描述符。
fn descriptor(i: u8) -> NodeDescriptor {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let mut d = NodeDescriptor::new(&identity, &tunnel);
    d.virtual_ipv4 = Some(Ipv4Addr::new(10, 77, i / 250, i % 250 + 1));
    // 签名占位：LSDB 摄入会验签，故用真实身份签名。
    d.sign(&identity).expect("sign");
    d
}

/// 构造规模为 `n` 的虚拟 IP 转发表（10.77.x.x /32 主机路由）。
fn virtual_table(n: usize) -> VirtualIpTable {
    let mut t = VirtualIpTable::new();
    for i in 0..n {
        let a = Ipv4Addr::new(10, 77, (i / 250) as u8, (i % 250 + 1) as u8);
        let net: ipnet::IpNet = format!("{a}/32").parse().expect("cidr");
        t.insert(net, NodeId([i as u8; 8]));
    }
    t
}

fn bench_routing(c: &mut Criterion) {
    // ---- 1. LPM 虚拟 IP 查找（不同表规模）----
    let mut g = c.benchmark_group("routing/lpm_virtual_ip_lookup");
    g.measurement_time(std::time::Duration::from_secs(3));
    for n in [10usize, 100, 1000] {
        let table = virtual_table(n);
        let probe: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 77, 0, 5));
        g.bench_with_input(BenchmarkId::from_parameter(n.to_string()), &n, |b, _| {
            b.iter(|| black_box(table.lookup(black_box(probe))))
        });
    }
    g.finish();

    // ---- 2. peer 转发表查找（HashMap 路径）----
    let mut g = c.benchmark_group("routing/peer_forward_lookup");
    g.measurement_time(std::time::Duration::from_secs(3));
    for n in [10usize, 100, 1000] {
        let mut map = std::collections::HashMap::new();
        for i in 0..n {
            map.insert(NodeId([i as u8; 8]), NodeId([(i as u8).wrapping_add(1); 8]));
        }
        let tables = ForwardingTables::new();
        tables.update(map, VirtualIpTable::new());
        let dst = NodeId([(n / 2) as u8; 8]);
        g.bench_with_input(BenchmarkId::from_parameter(n.to_string()), &n, |b, _| {
            b.iter(|| black_box(tables.next_hop(black_box(dst))))
        });
    }
    g.finish();

    // ---- 3. Gossip 反熵一轮：摄入一个新描述符 ----
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    // 本地描述符（已签名；Gossip::new 要求已签名）。
    let mut local_desc = NodeDescriptor::new(&identity, &tunnel);
    local_desc.sign(&identity).expect("sign local");
    let mut g = c.benchmark_group("routing/gossip_anti_entropy");
    g.measurement_time(std::time::Duration::from_secs(3));
    g.bench_function("on_descriptor_new", |b| {
        b.iter(|| {
            // 每次用全新 Gossip（空 LSDB）以测量「摄入一个新描述符」的增量成本。
            let mut gossip = Gossip::new(black_box(local_desc.clone())).expect("gossip");
            black_box(
                gossip
                    .on_descriptor(black_box(descriptor(1)))
                    .expect("on_descriptor"),
            )
        })
    });
    // 重复摄入**相同**描述符（陈旧 seq → 返回 false，不改状态）：拓扑稳定期的常见路径。
    let mut gossip = Gossip::new(black_box(local_desc.clone())).expect("gossip");
    let d = descriptor(2);
    gossip.on_descriptor(d.clone()).expect("first insert");
    g.bench_function("on_descriptor_stale", |b| {
        b.iter(|| black_box(gossip.on_descriptor(black_box(d.clone())).expect("stale")))
    });
    g.finish();

    // ---- 4. 描述符集合运算：LSDB 快照导出 ----
    let mut g = c.benchmark_group("routing/descriptor_set");
    g.measurement_time(std::time::Duration::from_secs(3));
    for n in [10usize, 100] {
        let mut gossip = Gossip::new(black_box(local_desc.clone())).expect("gossip");
        for i in 0..n {
            gossip.on_descriptor(descriptor(i as u8)).expect("insert");
        }
        g.bench_with_input(BenchmarkId::from_parameter(n.to_string()), &n, |b, _| {
            b.iter(|| black_box(gossip.snapshot().len()))
        });
    }
    g.finish();
}

criterion_group!(benches, bench_routing);
criterion_main!(benches);
