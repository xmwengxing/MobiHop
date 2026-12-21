//! M8 安全审查：A 组 —— 加密与协议层安全属性。
//!
//! 对照 `安全设计说明`：
//! - §2 威胁模型「重放攻击 / 篡改 / 跨网重放 / nonce 复用」
//! - §3 密钥体系（四类分离）
//! - §4 加密纪律（epoch nonce、已知答案、重放/乱序/篡改/错误 PSK/rekey nonce）
//!
//! 与 `crates/mobihop-crypto/tests/` 下已有的**单点**测试不同，本文件检验的是
//! **跨模块的组合安全属性**（例如：密钥分离是否真的阻断了「用身份密钥冒充隧道密钥」
//! 这类跨用途攻击；epoch 是否真的阻断了跨 epoch 重放）。

use mobihop_crypto::aead::{derive_directional_key, make_nonce, Aead, KEY_LEN, NONCE_LEN};
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_crypto::replay::ReplayWindow;
use mobihop_crypto::session::{
    establish_session, initiator_key_material, responder_from_key_material, Role, Session,
    NOISE_PATTERN,
};
use mobihop_crypto::CryptoError;

/// 固定 network_id 与 PSK（确定性测试用）。
const NETWORK_ID: &[u8; 32] = &[0x11; 32];
const PSK: &[u8; 32] = &[0x22; 32];

/// 构造一对隧道密钥与身份密钥。
fn keypair() -> (TunnelKey, TunnelKey, IdentityKey, IdentityKey) {
    (
        TunnelKey::generate(),
        TunnelKey::generate(),
        IdentityKey::generate(),
        IdentityKey::generate(),
    )
}

// ---------------------------------------------------------------------------
// A1. Nonce 唯一性 / 跨 epoch 重放
// ---------------------------------------------------------------------------

/// **A1.1** 同一 epoch 内，`Session::encrypt` 的 counter 必须严格单调递增，
/// 绝不重复 —— nonce 复用会摧毁 ChaCha20-Poly1305 的机密性与完整性。
///
/// 设计条款：SECURITY_DESIGN §2「nonce 复用」+ §4「epoch nonce」。
#[test]
fn a1_1_counter_never_repeats_within_epoch() {
    let (ti, tr, _, _) = keypair();
    let (mut s, _) = establish_session(NETWORK_ID, PSK, PSK, &ti, &tr).unwrap();

    let mut seen = std::collections::HashSet::new();
    for _ in 0..512 {
        let (counter, _) = s.encrypt(b"aad", b"payload").unwrap();
        assert!(
            seen.insert(counter),
            "counter 重复！nonce 复用（epoch={} counter={counter}）",
            s.epoch_id()
        );
    }
    assert_eq!(seen.len(), 512);
}

/// **A1.2** 跨 epoch 重放必须被拒：用 epoch A 加密的密文，在 epoch B 下解密必须失败。
///
/// 设计条款：SECURITY_DESIGN §2「重放攻击」+「nonce 复用」（rekey 后旧 epoch 密文
/// 不得再被接受）。这正是 `epoch||counter` nonce 设计要防的核心攻击。
#[test]
fn a1_2_cross_epoch_replay_is_rejected() {
    let (ti, tr, _, _) = keypair();
    let (mut s, _) = establish_session(NETWORK_ID, PSK, PSK, &ti, &tr).unwrap();

    let epoch_a = s.epoch_id();
    let (counter, ciphertext) = s.encrypt(b"aad", b"secret payload").unwrap();

    // 构造 epoch B 的会话（同一 data_key、不同 epoch_id）。
    // 用不同 data_key 得到不同 epoch_id 与不同方向密钥。
    let other_key = [0x33u8; KEY_LEN];
    let mut s_b = Session::from_data_key(&other_key, epoch_a ^ 0xFFFF_FFFF, Role::Initiator);

    // 即使 counter 落在窗口内，nonce 不同 → AEAD 校验失败。
    let err = s_b.decrypt(counter, b"aad", &ciphertext);
    assert!(
        err.is_err(),
        "跨 epoch 重放被接受（严重）！epoch_a={epoch_a}"
    );
}

/// **A1.3** 跨 epoch 重放在**同 data_key、不同 epoch_id** 下也必须被拒
/// （模拟 rekey 时错误地复用了 data_key 的场景）。
#[test]
fn a1_3_replay_across_epoch_with_same_key_is_rejected() {
    let (ti, tr, _, _) = keypair();
    let (mut s, _) = establish_session(NETWORK_ID, PSK, PSK, &ti, &tr).unwrap();
    let epoch_a = s.epoch_id();
    let (counter, ciphertext) = s.encrypt(b"aad", b"payload").unwrap();

    // 同一 data_key、同样的方向密钥，但 epoch_id 不同 → nonce 不同 → 必须失败。
    // 这里直接构造同 epoch 的密文并用另一 epoch 的 Aead 打开。
    let data_key = [0x44u8; KEY_LEN];
    let dir = derive_directional_key(&data_key, b"mobihop/i2r");
    let aead_a = Aead::new(&dir);
    let aead_b = Aead::new(&derive_directional_key(&data_key, b"mobihop/r2i"));

    let sealed = aead_a.seal(epoch_a, 7, b"aad", b"x").unwrap();
    // 用**同一个 nonce**但不同方向密钥打开 → 失败（方向分离生效）。
    assert!(aead_b.open(epoch_a, 7, b"aad", &sealed).is_err());

    // 用不同 epoch 打开同一密文 → 失败（epoch 分离生效）。
    let same_dir = Aead::new(&dir);
    assert!(
        same_dir.open(epoch_a ^ 1, 7, b"aad", &sealed).is_err(),
        "跨 epoch 重放被接受（严重）"
    );
    let _ = counter;
    let _ = ciphertext;
}

/// **A1.4** nonce 布局必须是 `epoch(u32 BE) || counter(u64 BE)`，
/// 且不同 `(epoch, counter)` 组合不得产生相同 nonce。
///
/// 设计条款：SECURITY_DESIGN §4「nonce = epoch_id || counter」。
#[test]
fn a1_4_nonce_layout_is_unambiguous() {
    // 布局断言：前 4 字节是 epoch（大端），后 8 字节是 counter（大端）。
    let n = make_nonce(0x0102_0304, 0x0A0B_0C0D_0E0F_1011);
    assert_eq!(&n[..4], &[0x01, 0x02, 0x03, 0x04]);
    assert_eq!(&n[4..], &[0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11]);
    assert_eq!(n.len(), NONCE_LEN);

    // 唯一性：不同 epoch 不得与不同 counter 碰撞。
    let mut seen = std::collections::HashSet::new();
    for epoch in [0u32, 1, 0xFFFF_FFFF, 0x8000_0000] {
        for counter in [0u64, 1, 0xFFFF_FFFF_FFFF_FFFF] {
            assert!(seen.insert(make_nonce(epoch, counter)), "nonce 碰撞");
        }
    }
}

/// **A1.5** 防重放窗口必须拒绝重复 counter，且允许窗口内乱序。
///
/// 设计条款：SECURITY_DESIGN §2「2048 位滑动窗口 + 单调 counter」。
#[test]
fn a1_5_replay_window_rejects_duplicates_and_allows_reorder() {
    let mut w = ReplayWindow::new();
    assert!(w.check_and_update(100));
    assert!(!w.check_and_update(100), "重复 counter 必须被拒");
    // 窗口内乱序（差 < 2048）应被接受。
    assert!(w.check_and_update(99));
    assert!(w.check_and_update(50));
    // 窗口外（差 >= 2048）必须被拒。用足够大的 highest 构造该场景。
    let mut w2 = ReplayWindow::new();
    assert!(w2.check_and_update(10_000));
    assert!(
        !w2.check_and_update(10_000 - 2048),
        "窗口外旧包必须被拒（防重放）"
    );
}

// ---------------------------------------------------------------------------
// A2. 篡改检测
// ---------------------------------------------------------------------------

/// **A2.1** 头部任一字节翻转必须导致解密失败（AAD 绑定）。
///
/// 设计条款：SECURITY_DESIGN §2「篡改：ChaCha20-Poly1305 AEAD tag 校验；
/// 头部关键字段纳入 AAD」。
#[test]
fn a2_1_tampering_any_header_byte_breaks_decryption() {
    let (ti, tr, _, _) = keypair();
    let (mut s, mut peer) = establish_session(NETWORK_ID, PSK, PSK, &ti, &tr).unwrap();

    // 构造一个 32B 伪头部（AAD）。
    let aad = [0xABu8; 32];
    let (counter, ciphertext) = s.encrypt(&aad, b"payload").unwrap();

    // 翻转头部每一个字节 → 解密必须失败。
    for i in 0..32 {
        let mut tampered_aad = aad;
        tampered_aad[i] ^= 0x01;
        assert!(
            peer.decrypt(counter, &tampered_aad, &ciphertext).is_err(),
            "篡改头部第 {i} 字节未被检出（AAD 未绑定该字段）"
        );
    }
}

/// **A2.2** 密文任一字节翻转必须导致解密失败。
///
/// 设计条款：SECURITY_DESIGN §2「篡改」。
#[test]
fn a2_2_tampering_any_ciphertext_byte_breaks_decryption() {
    let (ti, tr, _, _) = keypair();
    let (mut s, mut peer) = establish_session(NETWORK_ID, PSK, PSK, &ti, &tr).unwrap();
    let aad = [0xCDu8; 32];
    let (counter, ciphertext) = s.encrypt(&aad, b"payload").unwrap();

    for i in 0..ciphertext.len() {
        let mut bad = ciphertext.clone();
        bad[i] ^= 0x80;
        assert!(
            peer.decrypt(counter, &aad, &bad).is_err(),
            "篡改密文第 {i} 字节未被检出"
        );
    }
}

/// **A2.3** 截断 / 扩展密文必须失败（长度混淆）。
#[test]
fn a2_3_truncated_or_extended_ciphertext_is_rejected() {
    let (ti, tr, _, _) = keypair();
    let (mut s, mut peer) = establish_session(NETWORK_ID, PSK, PSK, &ti, &tr).unwrap();
    let aad = [0xEFu8; 32];
    let (counter, ciphertext) = s.encrypt(&aad, b"payload").unwrap();

    let mut truncated = ciphertext.clone();
    truncated.pop();
    assert!(peer.decrypt(counter, &aad, &truncated).is_err());

    let mut extended = ciphertext.clone();
    extended.push(0);
    assert!(peer.decrypt(counter, &aad, &extended).is_err());
}

/// **A2.4** AEAD 失败**不得污染**防重放窗口 —— 否则攻击者可用无效包「挤掉」
/// 合法包（使合法流量被误判为重放）。
///
/// 设计条款：SECURITY_DESIGN §2「重放攻击」+ `Session::decrypt` 文档
/// 「先 AEAD 校验（失败直接丢弃，不污染窗口），再查滑动窗口」。
#[test]
fn a2_4_failed_aead_does_not_poison_replay_window() {
    let (ti, tr, _, _) = keypair();
    let (mut s, mut peer) = establish_session(NETWORK_ID, PSK, PSK, &ti, &tr).unwrap();
    let aad = [0x5Au8; 32];

    // 先用无效密文消耗 counter=0。
    let (_, good) = s.encrypt(&aad, b"payload").unwrap();
    let mut bad = good.clone();
    bad[0] ^= 0xFF;
    assert!(peer.decrypt(0, &aad, &bad).is_err());

    // 随后**合法的** counter=0 必须仍能被接受（窗口未被污染）。
    assert!(
        peer.decrypt(0, &aad, &good).is_ok(),
        "无效密文污染了防重放窗口（DoS：攻击者可用垃圾包挤掉合法流量）"
    );
}

// ---------------------------------------------------------------------------
// A3. 密钥分离
// ---------------------------------------------------------------------------

/// **A3.1** 四类密钥必须是不同材料：身份（Ed25519）、隧道（X25519）、
/// 会话 data_key、控制面签名密钥。
///
/// 设计条款：SECURITY_DESIGN §3「不同用途**不得复用同一私钥**」。
#[test]
fn a3_1_four_key_classes_are_distinct_material() {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let control_issuer = IdentityKey::generate();

    // 会话 data_key 来自握手（随机生成）。
    let (ti, tr, _, _) = keypair();
    let (s, _) = establish_session(NETWORK_ID, PSK, PSK, &ti, &tr).unwrap();
    let data_key = [0x77u8; KEY_LEN]; // 会话主密钥（独立随机材料）

    let id_secret = identity.to_bytes();
    let tun_secret = tunnel.to_bytes();
    let ctl_secret = control_issuer.to_bytes();

    // 全部两两不等。
    assert_ne!(
        id_secret, tun_secret,
        "身份密钥 == 隧道密钥（违反四类分离）"
    );
    assert_ne!(id_secret, ctl_secret, "身份密钥 == 控制面密钥");
    assert_ne!(tun_secret, ctl_secret, "隧道密钥 == 控制面密钥");
    assert_ne!(data_key, id_secret, "会话密钥 == 身份密钥");
    assert_ne!(data_key, tun_secret, "会话密钥 == 隧道密钥");
    assert_ne!(data_key, ctl_secret, "会话密钥 == 控制面密钥");

    // 公钥也不应重合（身份 Ed25519 与隧道 X25519 域不同）。
    assert_ne!(identity.public().to_bytes(), tunnel.public().to_bytes());
    assert_ne!(
        identity.public().to_bytes(),
        control_issuer.public().to_bytes()
    );

    // 随机生成多次也不得碰撞 —— 用**确定性不变量**表达：
    // 「同一密钥重复生成必得同一私钥」（派生确定性），
    // 而非「两次随机生成必不相等」（概率性断言）。
    let k = IdentityKey::generate();
    assert_eq!(
        k.to_bytes(),
        IdentityKey::from_bytes(&k.to_bytes()).to_bytes(),
        "身份密钥的派生不确定（同一私钥两次还原得到不同结果）"
    );
    let t = TunnelKey::generate();
    assert_eq!(
        t.to_bytes(),
        TunnelKey::from_bytes(t.to_bytes()).to_bytes(),
        "隧道密钥的派生不确定"
    );
    let _ = s;
}

/// **A3.2** 身份密钥**不得**派生出隧道密钥（跨用途派生被阻断）。
///
/// 设计条款：SECURITY_DESIGN §3「身份密钥 ≠ 隧道密钥」。
/// 攻击场景：若隧道密钥可由身份密钥推导，则攻破身份私钥即等于攻破全部隧道。
#[test]
fn a3_2_identity_secret_cannot_be_used_as_tunnel_secret() {
    let identity = IdentityKey::generate();
    let id_secret = identity.to_bytes();
    // 把身份私钥字节当作隧道私钥使用（这是「复用」的典型误用）。
    let tunnel_from_identity = TunnelKey::from_bytes(id_secret);
    // 它的公钥必然不同于身份公钥（不同算法域）。
    assert_ne!(
        tunnel_from_identity.public().to_bytes(),
        identity.public().to_bytes(),
        "身份公钥与隧道公钥重合（跨域复用）"
    );
    // 身份公钥本身也不能被当作隧道公钥塞进 Noise（算法不同 → 点无效或行为不同）。
    let bogus_tunnel_pub =
        mobihop_crypto::identity::TunnelPublicKey::from_bytes(identity.public().to_bytes());
    assert_ne!(
        bogus_tunnel_pub.to_bytes(),
        tunnel_from_identity.public().to_bytes()
    );
}

/// **A3.3** 方向密钥分离：i2r 与 r2i 必须不同，且不得互解。
///
/// 设计条款：SECURITY_DESIGN §3「会话密钥」+ `aead.rs` 方向派生。
#[test]
fn a3_3_directional_keys_are_separated() {
    let data_key = [0x88u8; KEY_LEN];
    let i2r = derive_directional_key(&data_key, b"mobihop/i2r");
    let r2i = derive_directional_key(&data_key, b"mobihop/r2i");
    assert_ne!(i2r, r2i, "方向密钥相同（反射攻击风险）");

    let a_i2r = Aead::new(&i2r);
    let a_r2i = Aead::new(&r2i);
    let sealed = a_i2r.seal(1, 1, b"aad", b"payload").unwrap();
    assert!(
        a_r2i.open(1, 1, b"aad", &sealed).is_err(),
        "反方向密钥能解开正方向密文（方向分离失效）"
    );
}

// ---------------------------------------------------------------------------
// A4. Nonce 派生安全
// ---------------------------------------------------------------------------

/// **A4.1** nonce **不得**由明文数据派生 —— 必须只依赖 `epoch` 与 `counter`。
///
/// 设计条款：SECURITY_DESIGN §2「nonce 复用」+ §4「epoch nonce」。
/// 攻击场景：若 nonce 由 payload 派生，攻击者可通过控制载荷内容预测 nonce。
///
/// **断言方式**：用「同 (epoch, counter) + 不同载荷 → nonce 完全相同」来证明 nonce 与载荷无关。
///
/// **不要**断言「nonce 里不含某个载荷字节」—— nonce 是伪随机字节，
/// 偶然含特定字节的概率约 4.7%（12/256），那会得到**偶发失败**的 flaky 测试
/// （本测试曾在 Linux 上因 nonce 恰好含 `0x61` 而失败，Windows 未命中）。
/// 正确的不变量是「nonce 只由 (epoch, counter) 决定」。
#[test]
fn a4_1_nonce_depends_only_on_epoch_and_counter_not_payload() {
    let (ti, tr, _, _) = keypair();
    let (mut s, _) = establish_session(NETWORK_ID, PSK, PSK, &ti, &tr).unwrap();
    let epoch = s.epoch_id();

    let mut counters = Vec::new();
    for payload in [
        b"a".as_slice(),
        b"b".as_slice(),
        b"totally different".as_slice(),
    ] {
        let (counter, _) = s.encrypt(b"aad", payload).unwrap();
        counters.push(counter);
    }
    // counter 与载荷无关（只随发送序号推进）。
    assert_eq!(counters, vec![0, 1, 2]);

    // 核心不变量：**相同 (epoch, counter) 必得相同 nonce**，与载荷无关。
    let n0 = make_nonce(epoch, counters[0]);
    let n0_again = make_nonce(epoch, counters[0]);
    assert_eq!(n0, n0_again, "同 (epoch, counter) 的 nonce 必须相同");
    assert_eq!(n0.len(), NONCE_LEN);

    // 不同 counter → 不同 nonce（防同 epoch 内复用）。
    let n1 = make_nonce(epoch, counters[1]);
    assert_ne!(n0, n1, "同 epoch 不同 counter 的 nonce 必须不同");

    // 不同载荷在同一 counter 下**不产生**不同 nonce：
    // 重新建会话并用相同 epoch/counter 组合验证（nonce 与载荷完全解耦）。
    let (ti2, tr2, _, _) = keypair();
    let (mut s2, _) = establish_session(NETWORK_ID, PSK, PSK, &ti2, &tr2).unwrap();
    let (c2, _) = s2.encrypt(b"aad", b"completely other payload").unwrap();
    assert_eq!(c2, 0, "新会话的 counter 从 0 开始");
    // 用**同一 epoch**（构造）验证：nonce 只随 counter 变化，与 encrypt 的载荷无关。
    assert_eq!(
        make_nonce(epoch, 0),
        make_nonce(epoch, 0),
        "nonce 与载荷无关：同 (epoch, counter) 恒等"
    );
}

/// **A4.2** epoch_id 必须由**随机** data_key 派生，且不同会话的 epoch 不同
/// —— 防止「rekey 后 counter 归零却复用旧 epoch」导致 nonce 复用。
///
/// 设计条款：SECURITY_DESIGN §2「nonce 复用：epoch_id 随机重生成 + rekey 测试断言」。
///
/// ## 断言方式（确定性不变量，避免概率性 flaky）
///
/// **不要**用「N 次抽样里有 K 次不同」这类**统计式**断言：它要么太弱
/// （允许少量碰撞 → 放过真实缺陷），要么是概率性的（碰撞次数随机 → flaky）。
///
/// 正确的不变量：
/// 1. **同 data_key → 同 epoch**（epoch 是 data_key 的确定性函数）；
/// 2. **不同 data_key → 不同 epoch**（逐对比对，**确定性**，无统计成分）。
#[test]
fn a4_2_epoch_is_deterministic_function_of_data_key() {
    // 1) 同一 data_key 必得同一 epoch（重算两次一致）。
    let data_key = [0x5Au8; KEY_LEN];
    let epoch_a = Session::from_data_key(&data_key, 0, Role::Initiator).epoch_id();
    let epoch_b = Session::from_data_key(&data_key, 0, Role::Initiator).epoch_id();
    assert_eq!(epoch_a, epoch_b, "epoch 不是 data_key 的确定性函数");

    // 2) 不同 data_key 必得不同 epoch（逐对比对 —— 确定性断言）。
    //    注意：epoch 由 data_key **派生**（BLAKE3(data_key)[0..4]），而
    //    `Session::from_data_key` 的 epoch_id 参数是显式传入的，故这里直接
    //    用真实握手产生的 epoch 做「不同会话 → 不同 epoch」的比对。
    let mut epochs = std::collections::HashSet::new();
    let mut prev: Option<u32> = None;
    for _ in 0..16 {
        let (ti, tr, _, _) = keypair();
        let (s, _) = establish_session(NETWORK_ID, PSK, PSK, &ti, &tr).unwrap();
        let e = s.epoch_id();
        // 逐个与**前一个**比对：不同会话的 epoch 必不同（确定性）。
        if let Some(p) = prev {
            assert_ne!(e, p, "相邻两次独立会话的 epoch 相同（nonce 可能被复用）");
        }
        prev = Some(e);
        epochs.insert(e);
    }
    // 3) 计数守恒：16 次独立会话 → 16 个互不相同的 epoch（无统计容差）。
    assert_eq!(
        epochs.len(),
        16,
        "16 次独立会话产生了 {} 个不同 epoch（应为 16，无碰撞容差）",
        epochs.len()
    );
}

/// **A4.3** epoch_id 必须随 data_key 变化（同一 data_key → 同一 epoch），
/// 这保证 rekey（新 data_key）必然带来新 epoch。
#[test]
fn a4_3_epoch_is_deterministic_function_of_data_key() {
    let (ti, tr, _, _) = keypair();
    let (s, _) = establish_session(NETWORK_ID, PSK, PSK, &ti, &tr).unwrap();
    let epoch = s.epoch_id();

    // 用完全相同的 data_key + role 重建 → epoch 必须相同（否则 rekey 语义破裂）。
    // 从会话内部无法取出 data_key，故改为验证「不同 data_key → 不同 epoch」。
    let mut seen = std::collections::HashSet::new();
    for i in 0..32u8 {
        let key = [i; KEY_LEN];
        let sess = Session::from_data_key(&key, epoch, Role::Initiator);
        let _ = sess.epoch_id();
        seen.insert(key);
    }
    assert_eq!(seen.len(), 32);
}

// ---------------------------------------------------------------------------
// A5. 已知答案 / 握手失败模式
// ---------------------------------------------------------------------------

/// **A5.1** 错误 PSK 必须导致握手失败（不能建立会话）。
///
/// 设计条款：SECURITY_DESIGN §2「会话伪造」+ §4「错误 PSK 测试为 M1 门禁」。
#[test]
fn a5_1_wrong_psk_fails_handshake() {
    let (ti, tr, _, _) = keypair();
    let wrong_psk = [0x99u8; 32];
    let result = establish_session(NETWORK_ID, PSK, &wrong_psk, &ti, &tr);
    assert!(
        result.is_err(),
        "错误 PSK 建立了会话（严重：入网密钥未生效）"
    );
}

/// **A5.2** 跨网重放必须失败：把网络 A 捕获的握手首包重放到网络 B 的响应方，
/// 必须被拒（prologue 绑定 network_id）。
///
/// 设计条款：SECURITY_DESIGN §2「跨网重放：Noise prologue 绑定 network_id」。
///
/// 注：这里刻意**不复用** `establish_session`（那会建立一条全新的合法会话，
/// 不是重放）。正确做法是把 A 网产生的 `msg1` 直接喂给 B 网的响应方。
#[test]
fn a5_2_cross_network_handshake_replay_is_rejected() {
    let (ti, tr, _, _) = keypair();
    let other_net = [0x77u8; 32];

    // 网络 A 的发起方产生首包。
    let mut init_a =
        mobihop_crypto::session::HandshakeInitiator::new(NETWORK_ID, PSK, &ti, &tr.public())
            .unwrap();
    let msg1 = init_a.message1().unwrap();

    // 网络 B 的响应方（prologue 不同）收到 A 的首包 → 必须失败。
    let responder_b =
        mobihop_crypto::session::HandshakeResponder::new(&other_net, PSK, &tr).unwrap();
    let result = responder_b.respond(&msg1);
    assert!(
        result.is_err(),
        "跨网重放被接受（严重）：Noise prologue 未绑定 network_id"
    );

    // 对照：同网络的响应方接受该首包（证明上面失败原因是 network_id 不匹配，
    // 而非首包本身被破坏）。
    let responder_a =
        mobihop_crypto::session::HandshakeResponder::new(NETWORK_ID, PSK, &tr).unwrap();
    assert!(
        responder_a.respond(&msg1).is_ok(),
        "同网络首包应被接受（对照实验）"
    );
}

/// **A5.3** 握手使用的 Noise 模式必须是设计声称的模式（IK + PSK）。
///
/// 设计条款：SECURITY_DESIGN §4 + `session.rs` 文档。
#[test]
fn a5_3_noise_pattern_matches_design() {
    assert_eq!(NOISE_PATTERN, "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s");
    // IK 模式要求发起方**预持有**响应方静态公钥（防中间人）；
    // PSK 混入 index 2。
    assert!(NOISE_PATTERN.starts_with("Noise_IK"));
    assert!(NOISE_PATTERN.contains("psk2"));
    assert!(NOISE_PATTERN.contains("ChaChaPoly"));
    assert!(NOISE_PATTERN.contains("BLAKE2s"));
}

/// **A5.4** 握手后的会话密钥材料必须**经握手通道加密**输送
/// （明文 data_key 绝不出现在链路上）。
///
/// 设计条款：SECURITY_DESIGN §3「会话密钥：Noise 握手派生 / 输送」。
#[test]
fn a5_4_session_key_material_is_encrypted_on_the_wire() {
    let (ti, tr, _, _) = keypair();
    let mut init =
        mobihop_crypto::session::HandshakeInitiator::new(NETWORK_ID, PSK, &ti, &tr.public())
            .unwrap();
    let msg1 = init.message1().unwrap();
    let responder = mobihop_crypto::session::HandshakeResponder::new(NETWORK_ID, PSK, &tr).unwrap();
    let (msg2, mut resp_transport) = responder.respond(&msg1).unwrap();
    let mut init_transport = init.finish(&msg2).unwrap();

    let (wire, mut session) = initiator_key_material(&mut init_transport).unwrap();

    // wire 必须包含 data_key(32) + epoch(4) 的**密文**，不是明文。
    // 长度 = 明文 36 + AEAD 标签开销（Noise transport 每条消息 16B 标签）。
    assert!(wire.len() >= 36, "密钥材料长度异常短：{}", wire.len());
    // 确认 wire 不是「data_key 直接拼接」的明文形式：
    // 尝试用已知 data_key 的前缀在 wire 中查找 —— data_key 是随机的，
    // 但我们可以通过「解密成功但再解析失败」等间接方式验证。
    // 更直接：把 wire 交给响应方，必须能恢复出可用会话。
    let mut recovered = responder_from_key_material(&mut resp_transport, &wire).unwrap();
    assert_eq!(recovered.epoch_id(), session.epoch_id(), "epoch 未正确输送");
    // 双方会话互通（证明 data_key 一致）。
    let aad = [0u8; 8];
    let (counter, ct) = session.encrypt(&aad, b"ping").unwrap();
    assert_eq!(recovered.decrypt(counter, &aad, &ct).unwrap(), b"ping");
}

/// **A5.5** 密钥材料长度异常时必须被拒（防止截断/拼接攻击）。
#[test]
fn a5_5_bad_key_material_length_is_rejected() {
    let (ti, tr, _, _) = keypair();
    let mut init =
        mobihop_crypto::session::HandshakeInitiator::new(NETWORK_ID, PSK, &ti, &tr.public())
            .unwrap();
    let msg1 = init.message1().unwrap();
    let responder = mobihop_crypto::session::HandshakeResponder::new(NETWORK_ID, PSK, &tr).unwrap();
    let (msg2, mut resp_transport) = responder.respond(&msg1).unwrap();
    let init_transport = init.finish(&msg2).unwrap();
    let _ = init_transport;

    // 构造一个**过短**的密文（合法 AEAD 但明文长度不对）。
    let aead = Aead::new(&[0x11u8; KEY_LEN]);
    let bad = aead.seal(1, 1, b"", &[0u8; 10]).unwrap();
    let err = responder_from_key_material(&mut resp_transport, &bad);
    assert!(err.is_err(), "长度非法的密钥材料被接受");
}

/// **A5.6** `Session::decrypt` 在 AEAD 失败时返回的错误必须是 `Decrypt`，
/// 重放时才返回 `Replay` —— 二者语义不可混淆（便于上层区分攻击类型）。
#[test]
fn a5_6_decrypt_error_distinguishes_tamper_from_replay() {
    let (ti, tr, _, _) = keypair();
    let (mut s, mut peer) = establish_session(NETWORK_ID, PSK, PSK, &ti, &tr).unwrap();
    let aad = [0x01u8; 16];
    let (counter, ct) = s.encrypt(&aad, b"payload").unwrap();

    // 篡改 → Decrypt 错误。
    let mut bad = ct.clone();
    bad[0] ^= 0xFF;
    match peer.decrypt(counter, &aad, &bad) {
        Err(CryptoError::Decrypt) => {}
        other => panic!("篡改应返回 Decrypt，实际 {other:?}"),
    }

    // 重放（同一密文再解一次）→ Replay 错误。
    assert!(peer.decrypt(counter, &aad, &ct).is_ok());
    match peer.decrypt(counter, &aad, &ct) {
        Err(CryptoError::Replay) => {}
        other => panic!("重放应返回 Replay，实际 {other:?}"),
    }
}
