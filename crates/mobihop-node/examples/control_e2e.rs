//! M7 真机联调：节点侧控制客户端连真实控制面（无需 TUN / 管理员）。
//!
//! 复用生产代码路径 [`mobihop_node::control_client`]：
//! 1. 启动时从缓存恢复 ACL（离线降级语义）；
//! 2. 向真实控制面注册（设备身份自签名）；
//! 3. 周期心跳 → 拉取版本化签名 ACL → 安装到数据面 ACL 引擎；
//! 4. 数据面真实裁决（被 ACL 拒绝的包不写 TUN）。
//!
//! 用法：
//! ```bash
//! cargo run -p mobihop-node --example control_e2e -- \
//!   --endpoint http://127.0.0.1:18181 --data-dir ./target/mh-e2e
//! ```

use std::path::PathBuf;
use std::time::Duration;

use anyhow::Result;
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_dataplane::{AclDecision, SessionManager};
use mobihop_node::control_client::{spawn, ControlClientConfig, ControlClientHandle};
use mobihop_routing::Router;

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// 构造一个最小 IPv4/TCP 包（用于 ACL 裁决验证）。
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

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let endpoint = arg(&args, "--endpoint").unwrap_or_else(|| "http://127.0.0.1:18181".into());
    let data_dir =
        PathBuf::from(arg(&args, "--data-dir").unwrap_or_else(|| "target/mh-e2e".into()));
    let seconds = arg(&args, "--seconds")
        .and_then(|s| s.parse().ok())
        .unwrap_or(12u64);

    std::fs::create_dir_all(&data_dir)?;

    // 节点身份密钥（与 node keystore 同格式）。
    let id_path = data_dir.join("identity.key");
    let identity = if id_path.exists() {
        let bytes = std::fs::read(&id_path)?;
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        IdentityKey::from_bytes(&arr)
    } else {
        let k = IdentityKey::generate();
        std::fs::write(&id_path, k.to_bytes())?;
        k
    };
    println!("node_id        = {}", identity.node_id());
    println!("identity_pub   = {}", hex(&identity.public().to_bytes()));

    // 造一个真实的数据面会话管理器（ACL 装在它上面）。
    let network_id = mobihop_crypto::kdf::network_id("test-net");
    let tunnel = TunnelKey::generate();
    let (router, _data_rx) = Router::new(
        IdentityKey::from_bytes(&identity.to_bytes()),
        TunnelKey::from_bytes(tunnel.to_bytes()),
    )?;
    let (tun_tx, _tun_rx) = tokio::sync::mpsc::channel(16);
    let sessions = SessionManager::spawn(
        router,
        TunnelKey::from_bytes(tunnel.to_bytes()),
        network_id,
        [1u8; 32],
        tun_tx,
    );

    let node_id = identity.node_id();
    // 迭代 5：给控制客户端注入一个真实诊断提供者（`collect_diagnostics` 的数据来源）。
    struct E2eDiagnostics {
        node: mobihop_proto::NodeId,
        started: std::time::Instant,
    }
    #[async_trait::async_trait]
    impl mobihop_node::control_client::DiagnosticsProvider for E2eDiagnostics {
        async fn collect(&self) -> Vec<String> {
            vec![
                format!("node_id = {}", self.node),
                format!("uptime_s = {}", self.started.elapsed().as_secs()),
                "source = control_e2e 真实验收进程".to_string(),
                format!(
                    "collected_at_ms = {}",
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_millis() as u64)
                        .unwrap_or(0)
                ),
            ]
        }
    }
    let handle: ControlClientHandle = spawn(
        ControlClientConfig {
            endpoint: endpoint.clone(),
            data_dir: data_dir.clone(),
            network_id,
            heartbeat_interval: Duration::from_secs(5),
            hostname: "m7-e2e-node".into(),
            os_arch: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
            requested_ipv4: None,
            requested_ipv6: None,
            acl_ceiling: mobihop_dataplane::AclCeiling::PERMISSIVE,
            enrollment_token: std::env::var("MH_ENROLLMENT_TOKEN").ok(),
            diagnostics: Some(std::sync::Arc::new(E2eDiagnostics {
                node: node_id,
                started: std::time::Instant::now(),
            })),
            control_issuer_pubkey: None,
        },
        IdentityKey::from_bytes(&identity.to_bytes()),
        sessions.clone(),
    );

    println!("endpoint       = {endpoint}");
    println!("--- 等待注册 + ACL 下发（{}s）---", seconds);
    let deadline = std::time::Instant::now() + Duration::from_secs(seconds);
    let mut last_acl_version = None;
    while std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let snap = handle.snapshot();
        let version = sessions.acl_version();
        if version != last_acl_version {
            println!(
                "[{:>3}s] acl_version={:?} control_reachable={} status={:?}",
                seconds.saturating_sub(
                    deadline
                        .saturating_duration_since(std::time::Instant::now())
                        .as_secs()
                ),
                version,
                handle.is_reachable(),
                snap.status
            );
            last_acl_version = version;
        }
    }

    let snap = handle.snapshot();
    println!("--- 最终状态 ---");
    println!("control_reachable = {}", handle.is_reachable());
    println!("device_status     = {:?}", snap.status);
    println!("acl_version       = {:?}", snap.acl_version);
    println!("last_error        = {}", handle.last_error());
    println!("data_plane_acl    = {:?}", sessions.acl_version());

    // 数据面真实裁决验证：按**实际下发的 ACL** 判定期望值（不硬编码策略）。
    if sessions.acl_version().is_some() {
        use mobihop_dataplane::AclEngine;
        let acl = snap.acl.clone().expect("已获取 ACL");
        let issuer_pub =
            mobihop_crypto::identity::IdentityPublicKey::from_bytes(&acl.issuer_pubkey)
                .expect("ACL issuer_pubkey 合法");
        let engine = AclEngine::install(acl.clone(), &issuer_pub, &network_id, None)
            .expect("ACL 应可安装（验签 + network_id + 版本）");
        let peer = node_id;
        let me = node_id;
        let default = acl.default_action;
        println!(
            "--- 数据面裁决（default={default:?}，规则 {} 条）---",
            acl.rules.len()
        );
        // TCP 443：命中显式 Allow 规则 → Allow。
        let d443 = engine.check(&tcp_packet([10, 77, 0, 1], [10, 77, 0, 2], 443), peer, me);
        println!("TCP 443 -> {d443:?}（显式 Allow 规则命中，期望 Allow）");
        assert_eq!(d443, AclDecision::Allow);
        // TCP 22：无规则命中 → 走默认动作（由控制面策略决定，不硬编码）。
        let d22 = engine.check(&tcp_packet([10, 77, 0, 1], [10, 77, 0, 2], 22), peer, me);
        let expected22 = match default {
            mobihop_proto::AclAction::Allow => AclDecision::Allow,
            mobihop_proto::AclAction::Deny => AclDecision::Deny,
        };
        println!("TCP 22  -> {d22:?}（无规则命中，期望 {expected22:?}）");
        assert_eq!(d22, expected22);
        println!("ACL 裁决断言通过 ✓");
    } else {
        println!("!! 未获取到 ACL（控制面不可达或未发布策略）");
    }

    Ok(())
}
