//! M8 性能基准：加密路径（`mobihop-crypto`）。
//!
//! 覆盖的真实热点：
//! - **Noise IKpsk2 握手**（发起方 message1 + 响应方 respond + 发起方 finish 的完整往返）；
//! - **ChaCha20-Poly1305 加密 / 解密吞吐**（64B / 512B / 1384B —— 1384B 是 MTU 上限的真实负载）；
//! - **握手后传输态**的加解密（`NoiseTransport`）；
//! - **nonce / epoch 生成**（每包都要做，是纯 CPU 开销）；
//! - **防重放窗口**的计数器检查更新。
//!
//! 全部为**真实密码学运算**，无模拟。

use std::hint::black_box;

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use mobihop_crypto::aead::{make_nonce, Aead};
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_crypto::replay::ReplayWindow;
use mobihop_crypto::session::{HandshakeInitiator, HandshakeResponder, NoiseTransport};

/// 供握手基准复用的固定材料（避免把密钥生成算进测量）。
struct Fixture {
    network_id: [u8; 32],
    psk: [u8; 32],
    initiator_key: TunnelKey,
    responder_key: TunnelKey,
    responder_pub: mobihop_crypto::identity::TunnelPublicKey,
}

fn fixture() -> Fixture {
    let network_id = mobihop_crypto::kdf::network_id("perf-bench");
    let psk = mobihop_crypto::kdf::psk("perf-bench", "perf-shared-secret");
    let initiator_key = TunnelKey::generate();
    let responder_key = TunnelKey::generate();
    let responder_pub = responder_key.public();
    Fixture {
        network_id,
        psk,
        initiator_key,
        responder_key,
        responder_pub,
    }
}

/// 完成一次完整的 Noise IKpsk2 握手，返回（发起方传输态， 响应方传输态）。
fn handshake(fx: &Fixture) -> (NoiseTransport, NoiseTransport) {
    let mut initiator = HandshakeInitiator::new(
        &fx.network_id,
        &fx.psk,
        &fx.initiator_key,
        &fx.responder_pub,
    )
    .expect("发起方握手构造");
    let msg1 = initiator.message1().expect("message1");
    let responder = HandshakeResponder::new(&fx.network_id, &fx.psk, &fx.responder_key)
        .expect("响应方握手构造");
    let (msg2, r_transport) = responder.respond(&msg1).expect("respond");
    let i_transport = initiator.finish(&msg2).expect("finish");
    (i_transport, r_transport)
}

/// 加密路径基准组。
fn bench_crypto(c: &mut Criterion) {
    let fx = fixture();

    // ---- 1. Noise IKpsk2 完整握手往返 ----
    let mut g = c.benchmark_group("crypto/noise_handshake");
    g.measurement_time(std::time::Duration::from_secs(3));
    g.bench_function("ikpsk2_full_roundtrip", |b| {
        b.iter(|| {
            let (i, _r) = handshake(black_box(&fx));
            black_box(i)
        })
    });
    // 分段：只测发起方 message1（DH + 加密静态公钥）。
    g.bench_function("ikpsk2_initiator_message1", |b| {
        b.iter(|| {
            let mut ini = HandshakeInitiator::new(
                &fx.network_id,
                &fx.psk,
                &fx.initiator_key,
                &fx.responder_pub,
            )
            .expect("发起方握手构造");
            black_box(ini.message1().expect("message1"))
        })
    });
    // 分段：只测响应方 respond（DH + 解密静态公钥 + PSK 混入）。
    g.bench_function("ikpsk2_responder_respond", |b| {
        b.iter(|| {
            let mut ini = HandshakeInitiator::new(
                &fx.network_id,
                &fx.psk,
                &fx.initiator_key,
                &fx.responder_pub,
            )
            .expect("发起方握手构造");
            let msg1 = ini.message1().expect("message1");
            let resp = HandshakeResponder::new(&fx.network_id, &fx.psk, &fx.responder_key)
                .expect("响应方握手构造");
            black_box(resp.respond(&msg1).expect("respond"))
        })
    });
    g.finish();

    // ---- 2. ChaCha20-Poly1305 加解密吞吐（生产实现：ring）----
    //
    // 口径（P1.6 修正）：生产数据面里 `Aead` 句柄是**每会话一个、长时间复用**的
    // （`Session` 持有），不是每包新建。旧版把 `Aead::new` 放进 `b.iter()`，
    // 测出 64B 也要 1.50 µs（固定开销 1.45 µs），把「每次调用成本」当成了
    // 「每字节成本」——与 P1.9 的 4.9 µs 相互放大。构造成本单列在 §2b。
    let key = [0x5au8; 32];
    let aead = Aead::new(&key);
    let nonce = make_nonce(1, 1);
    let mut g = c.benchmark_group("crypto/aead_ring");
    g.measurement_time(std::time::Duration::from_secs(3));
    for len in [0usize, 64, 512, 1384] {
        let plain = vec![0xABu8; len];
        // 注意签名：`seal_with_nonce(nonce, aad, plaintext)`。
        let ct = aead.seal_with_nonce(&nonce, &[], &plain).expect("seal");
        g.throughput(Throughput::Bytes(len as u64));
        g.bench_with_input(
            BenchmarkId::from_parameter(format!("seal_{len}B")),
            &len,
            |b, _| {
                b.iter(|| {
                    black_box(
                        aead.seal_with_nonce(black_box(&nonce), &[], black_box(&plain))
                            .expect("seal"),
                    )
                })
            },
        );
        g.bench_with_input(
            BenchmarkId::from_parameter(format!("open_{len}B")),
            &len,
            |b, _| {
                b.iter(|| {
                    black_box(
                        aead.open_with_nonce(black_box(&nonce), &[], black_box(&ct))
                            .expect("open"),
                    )
                })
            },
        );
    }
    g.finish();

    // ---- 2a. P1.6 对照：被替换的 RustCrypto `chacha20poly1305` ----
    //
    // 同一算法（RFC 8439）、同一 nonce 纪律；仅库实现不同。保留该对照是为了
    // 以后有人提出「换回纯 Rust 实现」时有可复现的基线，而不是重新做一遍评估。
    let rc_cipher = {
        use chacha20poly1305::aead::KeyInit as _;
        chacha20poly1305::ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(&key))
    };
    let rc_nonce = chacha20poly1305::Nonce::from_slice(&nonce);
    let mut g = c.benchmark_group("crypto/aead_rustcrypto");
    g.measurement_time(std::time::Duration::from_secs(3));
    for len in [0usize, 64, 512, 1384] {
        use chacha20poly1305::aead::AeadInPlace as _;
        let mut buf = vec![0xABu8; len];
        rc_cipher
            .encrypt_in_place(rc_nonce, &[], &mut buf)
            .expect("rc seal");
        let ct = buf;
        g.throughput(Throughput::Bytes(len as u64));
        g.bench_with_input(
            BenchmarkId::from_parameter(format!("seal_{len}B")),
            &len,
            |b, _| {
                b.iter(|| {
                    let mut buf = vec![0xABu8; len];
                    rc_cipher
                        .encrypt_in_place(black_box(rc_nonce), &[], &mut buf)
                        .expect("rc seal");
                    black_box(buf)
                })
            },
        );
        g.bench_with_input(
            BenchmarkId::from_parameter(format!("open_{len}B")),
            &len,
            |b, _| {
                b.iter(|| {
                    let mut buf = ct.clone();
                    rc_cipher
                        .decrypt_in_place(black_box(rc_nonce), &[], &mut buf)
                        .expect("rc open");
                    black_box(buf)
                })
            },
        );
    }
    g.finish();

    // ---- 2b. 句柄构造成本（每会话一次，与每包无关）----
    let mut g = c.benchmark_group("crypto/aead_setup");
    g.measurement_time(std::time::Duration::from_secs(2));
    g.bench_function("aead_new_32B_key", |b| {
        b.iter(|| black_box(Aead::new(black_box(&key))))
    });
    // 对照：仅「分配 + 写入 + 释放」一个同尺寸 Vec，用于把 AEAD 的固定开销
    // 与分配器开销区分开。
    g.bench_function("vec_alloc_16B", |b| b.iter(|| black_box(vec![0u8; 16])));
    g.finish();

    // ---- 3. 握手后传输态加解密（真实数据面路径）----
    let mut g = c.benchmark_group("crypto/noise_transport");
    g.measurement_time(std::time::Duration::from_secs(3));
    for len in [64usize, 1384] {
        let plain = vec![0x11u8; len];
        g.throughput(Throughput::Bytes(len as u64));
        g.bench_with_input(
            BenchmarkId::from_parameter(format!("encrypt_{len}B")),
            &len,
            |b, _| {
                b.iter(|| {
                    // 每轮用独立传输态：真实数据面每会话一个会话密钥。
                    let (mut t, _r) = handshake(&fx);
                    black_box(t.encrypt(black_box(&plain)).expect("encrypt"))
                })
            },
        );
        // 解密单独测：发起方加密 → **响应方**解密（Noise 是双向独立密钥，
        // 同方向解密必然失败）。
        //
        // Noise 传输态的 nonce 严格随消息推进，且**不可重放** —— 故无法用一批
        // 预生成密文反复解密。真实数据面里每会话独立握手，故此处每次迭代
        // 建立新会话对（**含握手成本**）；纯加解密成本由上一组的
        // `crypto/aead_chacha20poly1305`（相同 AEAD、同一 nonce 序列规则）给出。
        g.bench_with_input(
            BenchmarkId::from_parameter(format!("decrypt_{len}B")),
            &len,
            |b, _| {
                b.iter(|| {
                    let (mut enc_side, mut dec_side) = handshake(&fx);
                    let ct = enc_side.encrypt(black_box(&plain)).expect("encrypt");
                    black_box(dec_side.decrypt(black_box(&ct)).expect("decrypt"))
                })
            },
        );
    }
    g.finish();

    // ---- 4. nonce / epoch 生成（每包调用，纯开销）----
    let mut g = c.benchmark_group("crypto/nonce");
    g.measurement_time(std::time::Duration::from_secs(3));
    g.bench_function("make_nonce_epoch_counter", |b| {
        let mut counter = 0u64;
        b.iter(|| {
            counter = counter.wrapping_add(1);
            black_box(make_nonce(black_box(7), black_box(counter)))
        })
    });
    g.finish();

    // ---- 2b. 原地 AEAD（H1-2）：预留 32B 头 + 明文，单次分配 ----
    let aad = [0u8; 32];
    let mut g = c.benchmark_group("crypto/aead_inplace");
    g.measurement_time(std::time::Duration::from_secs(3));
    for len in [64usize, 512, 1384] {
        let plain = vec![0xABu8; len];
        g.throughput(Throughput::Bytes(len as u64));
        g.bench_with_input(
            BenchmarkId::from_parameter(format!("seal_inplace_{len}B")),
            &len,
            |b, _| {
                b.iter(|| {
                    let mut buf = bytes::BytesMut::with_capacity(32 + len + 16);
                    buf.resize(32, 0);
                    buf[..32].copy_from_slice(&aad);
                    buf.extend_from_slice(&plain);
                    aead.seal_in_place(1, 1, &aad, &mut buf).expect("seal");
                    black_box(buf)
                })
            },
        );
    }
    g.finish();

    // ---- 5. 防重放窗口（2048 位滑动窗口，每包检查）----
    let mut g = c.benchmark_group("crypto/replay_window");
    g.measurement_time(std::time::Duration::from_secs(3));
    g.bench_function("check_and_update_increasing", |b| {
        let mut w = ReplayWindow::new();
        let mut ctr = 0u64;
        b.iter(|| {
            ctr += 1;
            black_box(w.check_and_update(black_box(ctr)))
        })
    });
    g.finish();

    // ---- 6. 身份签名 / 验签（描述符与 ACL 签发路径）----
    let identity = IdentityKey::generate();
    let msg = vec![0x33u8; 256];
    let sig = identity.sign(&msg);
    let mut g = c.benchmark_group("crypto/ed25519");
    g.measurement_time(std::time::Duration::from_secs(3));
    g.bench_function("sign_256B", |b| {
        b.iter(|| black_box(black_box(&identity).sign(black_box(&msg))))
    });
    g.bench_function("verify_256B", |b| {
        b.iter(|| {
            black_box(
                black_box(&identity)
                    .public()
                    .verify(black_box(&msg), black_box(&sig)),
            )
        })
    });
    g.finish();
}

criterion_group!(benches, bench_crypto);
criterion_main!(benches);
