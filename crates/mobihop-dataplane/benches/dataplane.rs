//! M8 性能基准：数据面（`mobihop-dataplane`）。
//!
//! 覆盖的真实热点：
//! - **ACL 裁决**（`AclEngine::check`）：**每个入站包**都要过一次规则匹配
//!   （命中规则 / 落入默认动作两条路径）；
//! - **会话加解密**（`Session::encrypt` / `decrypt`）：数据面每包一次 AEAD；
//! - **流量计数**（`TrafficCounters` 快照）：状态面板每次刷新读一次；
//! - **ACL 安装**（验签 + network_id 绑定 + 版本校验）：控制面每次下发策略一次；
//! - **出站入队**（`SessionManager::outbound` / `inbound`）：每包一次通道交互。

use std::hint::black_box;

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_dataplane::acl::AclEngine;
use mobihop_dataplane::session::SessionManager;
use mobihop_proto::header::NodeId;
use mobihop_proto::{AclAction, AclEndpoint, AclProtocol, AclRule, SignedAcl};

/// 构造 IPv4/TCP 包。
fn tcp_packet(src: [u8; 4], dst: [u8; 4], dport: u16) -> Vec<u8> {
    let mut p = vec![0u8; 40];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&40u16.to_be_bytes());
    p[9] = 6; // TCP
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    p[20..22].copy_from_slice(&1234u16.to_be_bytes());
    p[22..24].copy_from_slice(&dport.to_be_bytes());
    p
}

/// 构造一份已签名的 ACL（默认 Deny + 允许 TCP 443）。
fn signed_acl(issuer: &IdentityKey, network_id: [u8; 32]) -> SignedAcl {
    let mut acl = SignedAcl {
        version: 1,
        network_id,
        issued_at_ms: 1,
        default_action: AclAction::Deny,
        rules: vec![AclRule {
            priority: 10,
            action: AclAction::Allow,
            src: AclEndpoint::Any,
            dst: AclEndpoint::Any,
            protocol: AclProtocol::Tcp,
            dst_port: Some(443),
            src_tags: Vec::new(),
        }],
        issuer_pubkey: [0u8; 32],
        signature: Vec::new(),
        sig_version: None,
        raw_signed_bytes: None,
        peer_tags: Vec::new(),
    };
    mobihop_crypto::sign_acl(issuer, &mut acl).expect("sign acl");
    acl
}

/// 构造会话管理器（无 TUN、无真实链路，仅用于测量本地路径）。
fn session_manager() -> SessionManager {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let (router, _rx) = mobihop_routing::Router::new(
        IdentityKey::from_bytes(&identity.to_bytes()),
        TunnelKey::from_bytes(tunnel.to_bytes()),
    )
    .expect("router");
    let (tun_tx, _tun_rx) = tokio::sync::mpsc::channel(64);
    SessionManager::spawn(
        router,
        TunnelKey::from_bytes(tunnel.to_bytes()),
        [7u8; 32],
        [9u8; 32],
        tun_tx,
    )
}

fn bench_dataplane(c: &mut Criterion) {
    let issuer = IdentityKey::generate();
    let network_id = [7u8; 32];
    let acl = signed_acl(&issuer, network_id);
    let engine =
        AclEngine::install(acl.clone(), &issuer.public(), &network_id, None).expect("install acl");

    let peer = NodeId([1u8; 8]);
    let me = NodeId([2u8; 8]);

    // ---- 1. ACL 裁决：命中规则 vs 落默认 ----
    let mut g = c.benchmark_group("dataplane/acl_decision");
    g.measurement_time(std::time::Duration::from_secs(3));
    let hit = tcp_packet([10, 77, 0, 1], [10, 77, 0, 2], 443);
    let miss = tcp_packet([10, 77, 0, 1], [10, 77, 0, 2], 22);
    g.throughput(Throughput::Elements(1));
    g.bench_function("check_hit_allow_rule", |b| {
        b.iter(|| black_box(engine.check(black_box(&hit), peer, me)))
    });
    g.bench_function("check_miss_default_deny", |b| {
        b.iter(|| black_box(engine.check(black_box(&miss), peer, me)))
    });
    // 统计读取（允许/拒绝计数）：状态面板每次刷新读一次。
    g.bench_function("stats_snapshot", |b| b.iter(|| black_box(engine.stats())));
    g.finish();

    // ---- 2. 会话加解密（数据面每包一次 AEAD）----
    let mut g = c.benchmark_group("dataplane/session_crypto");
    g.measurement_time(std::time::Duration::from_secs(3));
    for len in [64usize, 1384] {
        let plain = vec![0x7Fu8; len];
        let key = [0x3Cu8; 32];
        let mut session = mobihop_crypto::session::Session::from_data_key(
            &key,
            1,
            mobihop_crypto::session::Role::Initiator,
        );
        let (counter, ct) = session.encrypt(&[], &plain).expect("encrypt");
        g.throughput(Throughput::Bytes(len as u64));
        g.bench_with_input(
            BenchmarkId::from_parameter(format!("encrypt_{len}B")),
            &len,
            |b, _| {
                b.iter(|| {
                    // 每轮重建会话（会话密钥与 nonce 序列都会推进）。
                    let mut s = mobihop_crypto::session::Session::from_data_key(
                        black_box(&key),
                        1,
                        mobihop_crypto::session::Role::Initiator,
                    );
                    black_box(s.encrypt(&[], black_box(&plain)).expect("encrypt"))
                })
            },
        );
        g.bench_with_input(
            BenchmarkId::from_parameter(format!("decrypt_{len}B")),
            &len,
            |b, _| {
                b.iter(|| {
                    // 解密侧用 **Responder** 角色（方向密钥不同）；
                    // 签名：`decrypt(counter, aad, ciphertext)`。
                    let mut s = mobihop_crypto::session::Session::from_data_key(
                        black_box(&key),
                        1,
                        mobihop_crypto::session::Role::Responder,
                    );
                    black_box(
                        s.decrypt(black_box(counter), &[], black_box(&ct))
                            .expect("decrypt"),
                    )
                })
            },
        );
    }
    g.finish();

    // ---- 3. ACL 安装（验签 + 版本校验）----
    let mut g = c.benchmark_group("dataplane/acl_install");
    g.measurement_time(std::time::Duration::from_secs(3));
    g.bench_function("install_verify_sign", |b| {
        b.iter(|| {
            // 每轮用全新版本号（否则会被「版本必须递增」拒绝）并**重新签名**
            // （改 version 会使原签名失效 → 验签失败）。
            let mut a = acl.clone();
            a.version += 1;
            mobihop_crypto::sign_acl(&issuer, &mut a).expect("re-sign");
            black_box(
                AclEngine::install(black_box(a), &issuer.public(), &network_id, None)
                    .expect("install"),
            )
        })
    });
    g.finish();

    // ---- 4. 流量计数快照 + 出入站入队 ----
    // `SessionManager::spawn` 内部 `tokio::spawn` → 需要在 Tokio runtime 内构造。
    let sm = {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        let sm = rt.block_on(async { session_manager() });
        // runtime 必须存活到基准结束（session actor 任务在其中运行）。
        std::mem::forget(rt);
        sm
    };
    let mut g = c.benchmark_group("dataplane/session_manager");
    g.measurement_time(std::time::Duration::from_secs(3));
    g.bench_function("traffic_snapshot", |b| b.iter(|| black_box(sm.traffic())));
    g.bench_function("outbound_enqueue", |b| {
        // H0-3：`outbound` 现在是有界队列上的 async 背压入口；基准量的是
        // 「非阻塞提交」成本，用同步的 `try_outbound`（满时计 `queue_dropped`）。
        b.iter(|| sm.try_outbound(black_box(peer), black_box(bytes::Bytes::from_static(b"x"))))
    });
    g.bench_function("inbound_enqueue", |b| {
        b.iter(|| sm.inbound(black_box(bytes::Bytes::from_static(b"x"))))
    });
    g.finish();
}

criterion_group!(benches, bench_dataplane);
criterion_main!(benches);
