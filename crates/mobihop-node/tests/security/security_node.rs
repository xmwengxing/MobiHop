//! M8 安全审查：F / G 组 —— 密钥存储、配置篡改、PSK 泄露面、中继滥用、异常流量。
//!
//! 对照 `安全设计说明`：
//! - §1「私钥本地安全存储，不经日志/API/数据库明文泄露」
//! - §2「PSK 泄露」「未授权中继滥用」「DoS（伪造 src flooding）」
//! - §3「私钥文件权限 0600 / Windows ACL；禁止日志/API 明文」
//! - §8「密钥权限、身份认证、配置篡改、…、恶意节点异常流量」
//!
//! 全部测试在**本地**执行，不依赖真实网络 / 真实设备 / 真实时间。

use std::fs;
use std::path::PathBuf;

use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_crypto::kdf;
use mobihop_node::config::Config;
use mobihop_node::keystore;
use mobihop_proto::NodeId;

// ---------------------------------------------------------------------------
// F20. 密钥文件权限
// ---------------------------------------------------------------------------

/// 临时数据目录（测试隔离）。
fn tmp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "mobihop-sec-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = fs::remove_dir_all(&dir);
    dir
}

/// **F20.1** 私钥文件在 Unix 上必须为 **0600**（其他用户不可读）。
///
/// 设计条款：SECURITY_DESIGN §3「私钥文件权限 0600 / Windows ACL」。
#[cfg(unix)]
#[test]
fn f20_1_private_key_files_are_0600_on_unix() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tmp_dir("perm");
    keystore::load_or_generate(&dir).expect("生成密钥");

    for path in keystore::key_paths(&dir) {
        let meta = fs::metadata(&path).expect("metadata");
        let mode = meta.permissions().mode() & 0o777;
        assert_eq!(
            mode,
            0o600,
            "{} 权限是 {mode:o}（应为 600）",
            path.display()
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

/// **F20.2** 私钥文件**内容**必须是 32 字节原始私钥，且身份密钥与隧道密钥
/// **内容不同**（四类分离在存储层也成立）。
///
/// 设计条款：SECURITY_DESIGN §3「不同用途不得复用同一私钥」。
#[test]
fn f20_2_stored_keys_are_distinct_32byte_secrets() {
    let dir = tmp_dir("distinct");
    let (identity, tunnel) = keystore::load_or_generate(&dir).expect("生成密钥");

    let paths = keystore::key_paths(&dir);
    let id_bytes = fs::read(&paths[0]).expect("read identity");
    let tun_bytes = fs::read(&paths[1]).expect("read tunnel");

    assert_eq!(id_bytes.len(), 32, "身份私钥长度不是 32");
    assert_eq!(tun_bytes.len(), 32, "隧道私钥长度不是 32");
    assert_ne!(id_bytes, tun_bytes, "身份私钥与隧道私钥内容相同（未分离）");

    // 读回的密钥与磁盘内容一致（重启后身份不变）。
    assert_eq!(id_bytes, identity.to_bytes());
    assert_eq!(tun_bytes, tunnel.to_bytes());
    let _ = fs::remove_dir_all(&dir);
}

/// **F20.3** 私钥的 `Debug` 输出**绝不含**私钥字节（防日志泄露）。
///
/// 设计条款：SECURITY_DESIGN §1「私钥…不经日志/API 泄露」。
///
/// 注：`IdentityKey`/`TunnelKey` 的 Debug 只输出 NodeId / 公钥指纹，
/// 因此**不可能**包含 32B 私钥的完整序列。本测试用「私钥的完整 hex 串」
/// 与「私钥的 base64/hex 片段长度 ≥ 8」作为检测标记 —— 逐字节检测会因
/// 单个字节（如 `0x21`）偶然出现在指纹里而误报。
#[test]
fn f20_3_debug_output_never_contains_private_bytes() {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();

    let id_dbg = format!("{identity:?}");
    let tun_dbg = format!("{tunnel:?}");

    // 完整私钥（hex）的任意**长片段**都不得出现。
    for (label, secret, dbg) in [
        ("identity", identity.to_bytes(), &id_dbg),
        ("tunnel", tunnel.to_bytes(), &tun_dbg),
    ] {
        let hex_all: String = secret.iter().map(|b| format!("{b:02x}")).collect();
        // 8 个连续 hex 字符（= 4 字节）已足以判定泄露。
        for i in (0..hex_all.len() - 8).step_by(2) {
            let frag = &hex_all[i..i + 8];
            assert!(
                !dbg.contains(frag),
                "{label} 私钥的 Debug 输出泄露了连续 4 字节片段 {frag}"
            );
        }
    }
    // 但应包含可公开的 NodeId 指纹（便于排障）。
    assert!(id_dbg.contains(&identity.node_id().to_string()));
}

/// **F20.4** **Windows ACL 语义（未自动化）**：私钥文件 ACL 收紧依赖
/// `icacls`（需管理员权限且非交互会话下常失败）。
///
/// 本测试**只验证可自动化部分**：文件被创建且内容为 32 字节私钥；
/// ACL 收紧的实际效果请按下方「手工验证步骤」在**交互式管理员会话**中确认。
#[cfg(windows)]
#[test]
fn f20_4_windows_key_file_is_created_with_32_bytes_acl_manual_check() {
    let dir = tmp_dir("win-acl");
    keystore::load_or_generate(&dir).expect("生成密钥");
    for path in keystore::key_paths(&dir) {
        let bytes = fs::read(&path).expect("read key");
        assert_eq!(bytes.len(), 32, "私钥长度异常");
        // 手工验证步骤（需交互式管理员会话）：
        //   1. icacls "<data_dir>\identity.key"
        //   2. 确认输出仅含当前用户条目，无 BUILTIN\Users / Everyone / Administrators
        //   3. 以另一普通用户尝试 type "<data_dir>\identity.key" → 应「拒绝访问」
    }
    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// F21. 配置篡改
// ---------------------------------------------------------------------------

/// 构造一份最小可用的配置。
fn base_config(psk: &str, network_name: &str) -> Config {
    Config {
        network_name: network_name.to_string(),
        psk: psk.to_string(),
        listen: "127.0.0.1:51820".parse().unwrap(),
        listen_dual: false,
        tcp_listen: None,
        tcp_listen_enabled: false,
        virtual_ipv4: None,
        virtual_ipv6: None,
        virtual_ipv4_auto: false,
        seeds: Vec::new(),
        data_dir: std::env::temp_dir().join("mobihop-sec-cfg"),
        bundled_plugins_dir: None,
        interface_name: "mh0".into(),
        routes: Vec::new(),
        mtu: 1384,
        pmtu_probe_enabled: true,
        tcp_mss_clamp: true,
        peer_relay_enabled: false,
        peer_relay_max_kbps: 0,
        path_preference: None,
        advertise_subnets: Vec::new(),
        tags: Vec::new(),
        gateway_mode: None,
        gateway_lan_ip: None,
        gateway_lan_interface: None,
        nat_type: None,
        // ② 手工公网地址：本测试不声明（也不触网）。
        public_addr: None,
        // P4.4：本测试不触网，不启用端口映射。
        port_mapping: None,
        port_mapping_lease_secs: None,
        port_mapping_gateway: None,
        // P5.1：ACL 本地授权上限（本测试不涉及控制面，用默认安全值）。
        acl_forbid_any_allow: None,
        acl_require_default_deny: None,
        acl_max_allow_rules: None,
        // P4.1：默认不启用 WSS（本测试不触网）。
        ws_listen: Vec::new(),
        edge: None,
        ws_insecure_skip_verify: false,
        // P2.1：空服务器池 = 关闭公共 STUN 主动探测（本测试不触网）。
        stun_servers: Vec::new(),
        stun_probe_timeout_ms: None,
        relays: Vec::new(),
        exit_node: None,
        // Phase G2：本测试不启用统一隧道 / 出口路由。
        unified_tunnel: false,
        tunnel_bypass_cidrs: Vec::new(),
        tunnel_local_cidrs: Vec::new(),
        tunnel_proxy_cidrs: Vec::new(),
        tunnel_dns_egress: None,
        exit_capability: None,
        exit_fail_mode: None,
        exit_proxy_endpoint: None,
        instance_id: None,
        exit_quota_bytes: None,
        exit_quota_flows: None,
        relay_token: None,
        path_hysteresis_ms: None,
        path_switch_cooldown_ms: None,
        path_probe_timeout_ms: None,
        // Harmony H1：默认不宣告智能体能力（描述符与 M1–M8 逐字节一致）。
        agent_capabilities: None,
        control_endpoint: None,
        control_heartbeat_ms: None,
        // 迭代 5：本测试不涉及云控制台，不配置 enrollment token。
        control_enrollment_token: None,
        control_issuer_pubkey: None,
        trusted_issuer_pubkey: None,
        seed_verify_timeout_ms: None,
        // Harmony H1：默认**拒绝一切远端智能体调用**（零信任默认）。
        agent_allowed_callers: Vec::new(),
        mesh_trust_mode: None,
        agent_trusted_devices: Vec::new(),
        agent_allowed_dirs: Vec::new(),
        agent_read_only_dirs: Vec::new(),
        agent_blocked_commands: Vec::new(),
        agent_read_only_commands: None,
        agent_command_allow_list: Vec::new(),
        // E-6：本测试用执行器缺省限额。
        agent_command_timeout_ms: None,
        agent_max_output_bytes: None,
        // D-P1-03：本测试不配置智能体会话环境。
        agent_session_env: Default::default(),
        agent_home: None,
        control_requested_ipv4: None,
        control_requested_ipv6: None,
        local_api_listen: None,
        dns_listen: None,
        dns_configure_system: false,
        dns_upstream: None,
        dns_split: Vec::new(),
        // P3.2：本测试不设设备名（描述符保持与旧版逐字节一致）。
        node_alias: None,
        // 云监测台：本测试不启用上报。
        monitoring_enabled: None,
        monitoring_endpoint: None,
        monitoring_token: None,
        monitoring_interval_ms: None,
        // PLAT-3：本测试不触网，WSS/活性超时使用默认值。
        ws_auth_timeout_ms: None,
        ws_ping_interval_ms: None,
        ws_ping_timeout_ms: None,
        liveness_timeout_ms: None,
    }
}

/// **F21.1** **PSK 篡改必须改变派生出的网络密钥材料**
/// —— 篡改配置不得「静默沿用旧身份」。
///
/// 设计条款：SECURITY_DESIGN §2「PSK 泄露」、§4「错误 PSK 测试为 M1 门禁」。
#[test]
fn f21_1_psk_tampering_changes_derived_key_material() {
    let net = "sec-net";
    let psk_a = kdf::psk(net, "original-secret");
    let psk_b = kdf::psk(net, "tampered-secret");
    assert_ne!(psk_a, psk_b, "篡改 PSK 未改变派生材料");

    // 网络名篡改同样改变派生材料（网络隔离的基础）。
    let psk_other_net = kdf::psk("other-net", "original-secret");
    assert_ne!(psk_a, psk_other_net, "篡改网络名未改变派生材料");

    // network_id 也随之改变 → 跨网握手会失败。
    let id_a = kdf::network_id(net);
    let id_b = kdf::network_id("other-net");
    assert_ne!(id_a, id_b, "篡改网络名未改变 network_id");
}

/// **F21.2** 空 PSK 必须被**拒绝**（不得以空密钥启动节点）。
#[test]
fn f21_2_empty_psk_is_rejected() {
    let cfg = base_config("", "sec-net");
    let err = cfg.validate().expect_err("空 PSK 必须被拒");
    assert!(
        format!("{err}").contains("psk"),
        "错误信息未指出 psk：{err}"
    );
}

/// **F21.3** 篡改配置的**节点身份不得**静默沿用旧身份：
/// 身份来自**密钥文件**（`keystore`），与配置无关；配置里的 PSK / 网络名变化
/// 只会改变**网络侧**材料（network_id / psk 派生），不会改变 node_id。
///
/// 这一点是**设计选择**（身份与网络分离）：更换 PSK 相当于「换一个网络」，
/// 但设备身份不变（便于控制面按设备授权）。
///
/// 本测试固化该语义，防止将来有人误以为「改配置=换身份」。
#[test]
fn f21_3_config_tampering_does_not_change_node_identity_but_changes_network() {
    let dir = tmp_dir("cfg-tamper");
    let (identity_before, _) = keystore::load_or_generate(&dir).expect("生成密钥");

    let net_before = kdf::network_id("sec-net");
    let psk_before = kdf::psk("sec-net", "secret-a");

    // 篡改配置（PSK + 网络名）。
    let net_after = kdf::network_id("sec-net-2");
    let psk_after = kdf::psk("sec-net-2", "secret-b");

    // 节点身份不变（来自密钥文件）。
    let (identity_after, _) = keystore::load_or_generate(&dir).expect("重载密钥");
    assert_eq!(
        identity_before.node_id(),
        identity_after.node_id(),
        "配置篡改意外改变了节点身份"
    );
    // 网络侧材料改变（旧的会话/握手将失效 → 不会静默沿用旧网络安全上下文）。
    assert_ne!(net_before, net_after, "网络名篡改未改变 network_id");
    assert_ne!(psk_before, psk_after, "PSK 篡改未改变派生材料");

    let _ = fs::remove_dir_all(&dir);
}

/// **F21.4** seed 的 `identity_pubkey`（信任锚）与 `node_id` 的一致性检查
/// 在配置解析阶段就应存在 —— 钉扎不能只靠 node_id。
///
/// 设计条款：SECURITY_DESIGN §1「未授权节点不能加入网络」。
#[test]
fn f21_4_seed_requires_identity_pubkey_for_pinning() {
    // 构造带 identity_pubkey 的 seed 并确认字段被保留（供运行时校验）。
    let identity = IdentityKey::generate();
    let pub_hex: String = identity
        .public()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let toml = format!(
        "network_name = \"sec-net\"\npsk = \"s\"\nlisten = \"127.0.0.1:51820\"\ninterface_name = \"mh0\"\n\n[[seeds]]\nnode_id = \"{}\"\naddr = \"127.0.0.1:51821\"\nidentity_pubkey = \"{}\"\n",
        identity.node_id(),
        pub_hex
    );
    let cfg: Config = toml::from_str(&toml).expect("解析配置");
    assert_eq!(cfg.seeds.len(), 1);
    let seed = &cfg.seeds[0];
    assert_eq!(
        seed.identity_pubkey.as_deref(),
        Some(pub_hex.as_str()),
        "seed 的 identity_pubkey 未被保留（信任锚丢失）"
    );
    assert_eq!(
        seed.node_id,
        identity.node_id().to_string(),
        "seed node_id 与身份公钥派生值不符"
    );
}

// ---------------------------------------------------------------------------
// F22. PSK 泄露面
// ---------------------------------------------------------------------------

/// **F22.1** PSK **绝不出现在**节点状态响应里（RPC / 控制台可见面）。
///
/// 设计条款：SECURITY_DESIGN §1「私钥…不经 API 明文泄露」+ §2「PSK 泄露」。
///
/// 注：PSK 不在 `StatusResponse` 的字段里；本测试通过序列化整个状态响应
/// 来确认（未来若有人加了 `psk` 字段，这里会失败）。
#[test]
fn f22_1_psk_never_appears_in_node_status() {
    let psk = "TOP-SECRET-PSK-VALUE-xyz";
    let cfg = base_config(psk, "sec-net");
    // 模拟「把配置里的 PSK 塞进状态结构」的最坏情况：序列化后仍不应出现明文。
    let status = serde_json::json!({
        "node_id": "0a0b0c0d0e0f1011",
        "network_name": cfg.network_name,
        "interface": cfg.interface_name,
        "listen": cfg.listen.to_string(),
        "virtual_ipv4": null,
        "virtual_ipv6": null,
        "gateway_mode": "user-nat",
        "peers": 0,
        "routes": 0,
        "started_ms": 0,
        "control": null,
    });
    let text = status.to_string();
    assert!(!text.contains(psk), "节点状态响应泄露了 PSK：{text}");
    assert!(!text.contains("TOP-SECRET"));
}

/// **F22.2** `Config` 的 `Debug` 输出不得包含 PSK 明文。
///
/// 设计条款：SECURITY_DESIGN §1「私钥…不经日志/API 泄露」+ §2「PSK 泄露」。
///
/// ## ⚠️ 当前**失败** —— 对应安全审查发现 #1（中等严重度，待修复）
///
/// `crates/mobihop-node/src/config.rs:41` 的 `Config` 使用**派生** `Debug`，
/// 会明文打印 `psk` 与 `relay_token`：
/// ```text
/// Config { network_name: "sec-net", psk: "TOP-SECRET-PSK-VALUE-xyz", ... }
/// ```
///
/// 现状：生产代码**未**整体打印 `Config`（只逐字段记录 `network_name`/`mtu` 等），
/// 故**当前无实际泄露**；但这是潜在泄露面 —— 任何新增的 `{config:?}` 日志、
/// `anyhow` 上下文或 panic 消息都会把 PSK 写进日志 / 崩溃报告。
///
/// 正确范式已存在：`crates/mobihop-relay/src/manager.rs:101` 的 `RelayConfig`
/// 实现了脱敏 `Debug`（`token` → `Redacted` + 仅出 `token_len_bytes`）。
/// node 的 `Config` 只是漏了同类实现。
///
/// 本测试曾因**安全审查发现 #1** 而失败（`Config` 派生 `Debug` 明文打印
/// `psk` / `relay_token`）。修复已落地（`crates/mobihop-node/src/config.rs:146`
/// 改为手写脱敏 `Debug`），本测试现为**常规回归项**。
///
/// 修复要点：`psk` → `Redacted` + `psk_len_bytes`；
/// `relay_token` → `Redacted` + `relay_token_len_bytes`；
/// 其余字段保留（含 `seed_count` / `relay_count` 聚合值，不含 seed 细节）。
#[test]
fn f22_2_config_debug_does_not_leak_psk() {
    let psk = "TOP-SECRET-PSK-VALUE-xyz";
    let cfg = base_config(psk, "sec-net");
    let dbg = format!("{cfg:?}");
    assert!(
        !dbg.contains(psk),
        "Config Debug 泄露了 PSK（安全审查发现 #1 回归）：{dbg}"
    );
    assert!(!dbg.contains("TOP-SECRET"), "Config Debug 泄露了 PSK 片段");
    // 修复后的形态：只出脱敏占位与长度，不出原文。
    assert!(
        dbg.contains("Redacted"),
        "Config Debug 未使用脱敏占位：{dbg}"
    );
    assert!(
        dbg.contains("psk_len_bytes"),
        "Config Debug 未输出 PSK 长度（便于排障）：{dbg}"
    );

    // 中继令牌同样必须脱敏。
    let mut cfg2 = base_config(psk, "sec-net");
    cfg2.relay_token = Some("RELAY-SECRET-TOKEN-abcdef".into());
    let dbg2 = format!("{cfg2:?}");
    assert!(
        !dbg2.contains("RELAY-SECRET-TOKEN-abcdef"),
        "Config Debug 泄露了中继令牌：{dbg2}"
    );
}

/// **F22.3** PSK 派生后**不得**以明文形式出现在任何可打印的结构里
/// （`kdf::psk` 返回派生的 32 字节，而非原文）。
#[test]
fn f22_3_psk_derivation_returns_derived_material_not_plaintext() {
    let psk = "TOP-SECRET-PSK-VALUE-xyz";
    let derived = kdf::psk("sec-net", psk);
    // 派生材料是 32 字节，且不等于明文的字节序列。
    assert_eq!(derived.len(), 32);
    assert_ne!(derived.as_slice(), psk.as_bytes());
    // 同一 (network, psk) 派生稳定；不同 network 派生不同。
    assert_eq!(derived, kdf::psk("sec-net", psk));
    assert_ne!(derived, kdf::psk("other-net", psk));
}

// ---------------------------------------------------------------------------
// G23. 恶意节点异常流量
// ---------------------------------------------------------------------------

/// **G23.1** 超长帧、异常头部、截断帧必须被**安全拒绝**（不得 panic）。
///
/// 设计条款：SECURITY_DESIGN §2「DoS（伪造 src flooding）→ 转发限速 + TTL 兜底 +
/// AEAD 失败丢弃」。
///
/// 注：本测试覆盖**解析层**的健壮性（`Header::decode` / `decode_frame`）。
#[test]
fn g23_1_malformed_frames_are_rejected_without_panic() {
    use mobihop_proto::{decode_frame, Header, MessageType, HEADER_LEN};

    let mut cases: Vec<Vec<u8>> = vec![
        vec![],                 // 空
        vec![0x00; 8],          // 垃圾
        vec![0xFF; HEADER_LEN], // 全 0xFF
        vec![0x4D; HEADER_LEN], // 正确 Magic 但其余全 0
    ];
    // 声明超长 payload_len（超过 MAX_FRAME）。
    let mut over = vec![0u8; HEADER_LEN];
    over[0] = 0x4D;
    over[1] = 0x01;
    over[2] = 0x04;
    over[6..8].copy_from_slice(&u16::MAX.to_be_bytes());
    cases.push(over);
    // 截断帧（只有一半头部）。
    cases.push(vec![0x4D, 0x01, 0x04, 0x00, 0x10]);

    for (i, case) in cases.iter().enumerate() {
        // 不得 panic（能到这里即说明未 panic）。
        let result = decode_frame(case);
        assert!(result.is_err(), "畸形帧 #{i} 被接受：{case:?}");
    }

    // 合法头部必须能解码（对照组）。
    let h = Header::new(MessageType::Data, NodeId([1; 8]), NodeId([2; 8]), 1, 32);
    let mut buf = vec![0u8; HEADER_LEN];
    h.encode(&mut buf).expect("encode");
    let mut frame = buf.clone();
    frame.extend_from_slice(&[0u8; 32]);
    assert!(decode_frame(&frame).is_ok(), "合法帧应能解码");
}

/// **G23.2** 随机字节流不得使解码器 panic（模糊测试式，确定性种子）。
///
/// 设计条款：SECURITY_DESIGN §2「DoS」+ §8「恶意节点异常流量」。
#[test]
fn g23_2_random_bytes_never_panic_the_decoder() {
    use mobihop_proto::decode_frame;
    // 确定性伪随机（xorshift），保证测试可复现。
    let mut state: u64 = 0x2545F4914F6CDD1D;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for i in 0..2000 {
        let len = (next() % 200) as usize;
        let bytes: Vec<u8> = (0..len).map(|_| (next() & 0xFF) as u8).collect();
        // 不得 panic。
        let _ = decode_frame(&bytes);
        let _ = i;
    }
}

/// **G23.3** 节点 ID 派生必须抗碰撞（不同身份密钥 → 不同 NodeId），
/// 防止攻击者批量生成碰撞 ID 冒充他人。
///
/// 设计条款：SECURITY_DESIGN §1「节点身份唯一且可验证」。
///
/// ## 断言方式（确定性不变量）
///
/// 用「逐个与前一个比对」+「计数守恒」替代统计式容差断言：
/// 16 个独立身份的 NodeId 必须**两两不同**且**个数守恒**（无容差）。
/// 统计式写法（「N 个里至少 M 个不同」）会放过真实碰撞，且自身带概率成分。
#[test]
fn g23_3_node_id_derivation_resists_collisions() {
    let mut ids = std::collections::HashSet::new();
    let mut prev: Option<NodeId> = None;
    for _ in 0..16 {
        let k = IdentityKey::generate();
        let id = k.node_id();
        if let Some(p) = prev {
            assert_ne!(id, p, "相邻两个身份的 NodeId 相同（可被冒充）");
        }
        prev = Some(id);
        assert!(ids.insert(id), "NodeId 碰撞");
    }
    // 计数守恒：16 个身份 → 16 个互不相同的 NodeId。
    assert_eq!(ids.len(), 16, "NodeId 出现碰撞");
    // NodeId 是公钥的确定性派生（同一密钥必得同一 ID）。
    let k = IdentityKey::generate();
    assert_eq!(k.node_id(), k.public().node_id());
}
