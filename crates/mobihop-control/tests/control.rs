//! M7 控制面测试：注册验签 / IPAM 边界 / 撤销回收 / ACL 版本 / 心跳增量 / 审计 / 持久化。
//!
//! 迭代 5 起 `build_router` 需要完整的控制台状态（`ApiState`：服务 + 认证 + 运维存储），
//! 因此这里用内存数据库构造一个最小可用状态（`test_api_state`）。

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;

use mobihop_control::api::ApiState;
use mobihop_control::{
    build_router, file_store, memory_store, AuthConfig, AuthStore, ConsoleStore, ControlService,
    Ipam, Ipv4Pool, Ipv6Pool,
};
use mobihop_crypto::identity::IdentityKey;
use mobihop_crypto::sign_register;
use mobihop_proto::{
    AclAction, AclEndpoint, AclProtocol, AclRule, AuditAction, DeviceStatus, HeartbeatRequest,
    RegisterRequest,
};

fn nid(v: u8) -> mobihop_proto::NodeId {
    mobihop_proto::NodeId([v; 8])
}

/// 构造最小可用控制台状态（内存 SQLite；仅用于路由能构建起来的冒烟测试）。
fn test_api_state() -> ApiState {
    let store =
        Arc::new(mobihop_control::SqliteStore::open_in_memory().expect("内存数据库必须可创建"));
    let issuer_bytes = IdentityKey::generate().to_bytes();
    let issuer = IdentityKey::from_bytes(&issuer_bytes);
    let service = Arc::new(ControlService::new(
        store,
        Ipam::new(
            Ipv4Pool::new("10.77.0.0/24".parse().unwrap()).unwrap(),
            None,
        ),
        IdentityKey::from_bytes(&issuer.to_bytes()),
        [7u8; 32],
        std::time::Duration::from_secs(5),
    ));
    let dir = std::env::temp_dir().join(format!("mh-ctl-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join(format!("control-{}.db", uuid_like()));
    drop(mobihop_control::SqliteStore::open(&db).unwrap());
    let auth = AuthStore::open(&db, AuthConfig::default()).unwrap();
    let issuer_for_state = IdentityKey::from_bytes(&issuer_bytes);
    let console =
        Arc::new(ConsoleStore::open(&db, &dir, issuer, Arc::downgrade(&service)).unwrap());
    ApiState {
        service,
        auth,
        console,
        issuer: issuer_for_state,
        rate_limiter: Arc::new(mobihop_control::auth::RateLimiter::new(60_000, 100_000)),
        bootstrap_only: false,
    }
}

fn uuid_like() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

fn service() -> ControlService {
    let v4 = Ipv4Pool::new("10.77.0.0/24".parse().unwrap()).unwrap();
    let v6 = Ipv6Pool::new("fd00:77::/64".parse().unwrap()).unwrap();
    ControlService::new(
        memory_store(),
        Ipam::new(v4, Some(v6)),
        IdentityKey::generate(),
        [7u8; 32],
        std::time::Duration::from_secs(10),
    )
}

fn register_req(identity: &IdentityKey, hostname: &str) -> RegisterRequest {
    let mut req = RegisterRequest {
        node_id: identity.node_id(),
        identity_pubkey: [0u8; 32],
        hostname: hostname.into(),
        os_arch: "linux-x86_64".into(),
        requested_ipv4: None,
        requested_ipv6: None,
        nonce: 1,
        signature: Vec::new(),
        sig_version: None,
        raw_signed_bytes: None,
        version: Some("0.1.0".into()),
    };
    sign_register(identity, &mut req).unwrap();
    req
}

#[test]
fn register_then_approve_allocates_ip_and_acl() {
    let svc = service();
    let identity = IdentityKey::generate();
    let resp = svc.register(register_req(&identity, "host-a")).unwrap();
    assert_eq!(resp.status, DeviceStatus::Pending);
    assert_eq!(resp.virtual_ipv4, None);

    let approved = svc
        .approve(identity.node_id(), "admin", None, None)
        .unwrap();
    assert_eq!(approved.status, DeviceStatus::Approved);
    let ip = approved.virtual_ipv4.expect("应分配 IPv4");
    assert!(ip.to_string().starts_with("10.77.0."), "实际 {ip}");
}

#[test]
fn register_rejects_forged_and_tampered_requests() {
    let svc = service();
    let identity = IdentityKey::generate();

    // 篡改 hostname 但签名不变 → 拒绝。
    let mut tampered = register_req(&identity, "host-a");
    tampered.hostname = "evil".into();
    assert!(svc.register(tampered).is_err());

    // node_id 与身份公钥不一致 → 拒绝（防冒充）。
    let mut forged = register_req(&identity, "host-a");
    forged.node_id = nid(0xEE);
    assert!(svc.register(forged).is_err());

    // 合法注册后再注册同一节点 → 重复拒绝。
    svc.register(register_req(&identity, "host-a")).unwrap();
    assert!(svc.register(register_req(&identity, "host-a")).is_err());
}

#[test]
fn ipam_rejects_conflict_and_recycles_after_revoke() {
    let svc = service();
    let a = IdentityKey::generate();
    let b = IdentityKey::generate();
    svc.register(register_req(&a, "a")).unwrap();
    svc.register(register_req(&b, "b")).unwrap();

    let ra = svc.approve(a.node_id(), "admin", None, None).unwrap();
    let rb = svc.approve(b.node_id(), "admin", None, None).unwrap();
    let ip_a = ra.virtual_ipv4.unwrap();
    let ip_b = rb.virtual_ipv4.unwrap();
    assert_ne!(ip_a, ip_b, "两台设备不得拿到同一 IP");

    // 固定请求已被占用的 IP → 冲突拒绝。
    let c = IdentityKey::generate();
    svc.register(register_req(&c, "c")).unwrap();
    assert!(svc.approve(c.node_id(), "admin", Some(ip_a), None).is_err());

    // 撤销 A → 回收 IP；A 的固定请求现在可被 C 使用。
    svc.revoke(a.node_id(), "test", "admin").unwrap();
    let rc = svc.approve(c.node_id(), "admin", Some(ip_a), None).unwrap();
    assert_eq!(rc.virtual_ipv4, Some(ip_a));
    assert_ne!(rc.virtual_ipv4, rb.virtual_ipv4);
}

#[test]
fn ipam_rejects_out_of_pool_and_broadcast_addresses() {
    let svc = service();
    let id = IdentityKey::generate();
    svc.register(register_req(&id, "x")).unwrap();
    // 池外地址
    assert!(svc
        .approve(
            id.node_id(),
            "admin",
            Some("192.168.1.5".parse().unwrap()),
            None
        )
        .is_err());
    // 网络号
    assert!(svc
        .approve(
            id.node_id(),
            "admin",
            Some("10.77.0.0".parse().unwrap()),
            None
        )
        .is_err());
    // 广播地址
    assert!(svc
        .approve(
            id.node_id(),
            "admin",
            Some("10.77.0.255".parse().unwrap()),
            None
        )
        .is_err());
}

#[test]
fn heartbeat_returns_revoked_flag_after_revoke() {
    let svc = service();
    let id = IdentityKey::generate();
    svc.register(register_req(&id, "x")).unwrap();
    svc.approve(id.node_id(), "admin", None, None).unwrap();

    let hb = HeartbeatRequest {
        node_id: id.node_id(),
        acl_version: 0,
        nonce: 1,
        version: None,
        command_seq: None,
        supported_actions: None,
        at_ms: None,
        signature: Vec::new(),
    };
    let resp = svc.heartbeat(hb.clone()).unwrap();
    assert!(!resp.revoked);

    svc.revoke(id.node_id(), "policy", "admin").unwrap();
    let resp = svc.heartbeat(hb).unwrap();
    assert!(resp.revoked, "撤销后心跳必须立即报告");
    assert!(resp.acl.is_none());
}

#[test]
fn acl_version_increments_and_heartbeat_delivers_incrementally() {
    let svc = service();
    let id = IdentityKey::generate();
    svc.register(register_req(&id, "x")).unwrap();
    svc.approve(id.node_id(), "admin", None, None).unwrap();

    let rule = AclRule {
        priority: 10,
        action: AclAction::Allow,
        src: AclEndpoint::Any,
        dst: AclEndpoint::Any,
        protocol: AclProtocol::Tcp,
        dst_port: Some(443),
        src_tags: Vec::new(),
    };
    let acl = svc
        .publish_acl(vec![rule.clone()], AclAction::Deny, "admin")
        .unwrap();
    assert_eq!(acl.version, 1);
    assert_eq!(acl.rules.len(), 1);
    assert!(!acl.signature.is_empty(), "ACL 必须带签名");

    // 版本落后 → 下发。
    let hb = HeartbeatRequest {
        node_id: id.node_id(),
        acl_version: 0,
        nonce: 2,
        version: None,
        command_seq: None,
        supported_actions: None,
        at_ms: None,
        signature: Vec::new(),
    };
    let resp = svc.heartbeat(hb.clone()).unwrap();
    assert!(resp.acl.is_some());
    assert_eq!(resp.acl.unwrap().version, 1);

    // 版本已是最新 → 不重复下发。
    let hb2 = HeartbeatRequest {
        node_id: id.node_id(),
        acl_version: 1,
        nonce: 3,
        version: None,
        command_seq: None,
        supported_actions: None,
        at_ms: None,
        signature: Vec::new(),
    };
    assert!(svc.heartbeat(hb2).unwrap().acl.is_none());

    // 再发布一版 → 版本递增。
    let acl2 = svc
        .publish_acl(vec![rule], AclAction::Deny, "admin")
        .unwrap();
    assert_eq!(acl2.version, 2);
    let resp = svc.heartbeat(hb).unwrap();
    assert_eq!(resp.acl.unwrap().version, 2);
}

#[test]
fn heartbeat_delivers_acl_when_control_plane_version_rolled_back() {
    // 真机实测发现：控制面数据目录重建后版本号从头开始（变小），
    // 客户端仍持有旧的高版本号 → 若用「客户端版本 >= 控制面版本就跳过」，
    // 会永久阻止下发 → 节点策略被冻结在旧版本。
    // 正确判据：仅当两者**完全相等**时省略；不同一律下发（客户端以控制面为权威）。
    let svc = service();
    let id = IdentityKey::generate();
    svc.register(register_req(&id, "x")).unwrap();
    svc.approve(id.node_id(), "admin", None, None).unwrap();

    let rule = AclRule {
        priority: 10,
        action: AclAction::Allow,
        src: AclEndpoint::Any,
        dst: AclEndpoint::Any,
        protocol: AclProtocol::Tcp,
        dst_port: Some(443),
        src_tags: Vec::new(),
    };
    let acl = svc
        .publish_acl(vec![rule], AclAction::Deny, "admin")
        .unwrap();
    assert_eq!(acl.version, 1);

    // 客户端持有更高的旧版本（模拟控制面回退前的缓存）。
    let hb = HeartbeatRequest {
        node_id: id.node_id(),
        acl_version: 9,
        nonce: 1,
        version: None,
        command_seq: None,
        supported_actions: None,
        at_ms: None,
        signature: Vec::new(),
    };
    let resp = svc.heartbeat(hb).unwrap();
    assert!(
        resp.acl.is_some(),
        "控制面版本低于客户端时必须下发，否则策略被永久冻结"
    );
    assert_eq!(resp.acl.unwrap().version, 1);

    // 版本完全相同时省略（省带宽）。
    let hb2 = HeartbeatRequest {
        node_id: id.node_id(),
        acl_version: 1,
        nonce: 2,
        version: None,
        command_seq: None,
        supported_actions: None,
        at_ms: None,
        signature: Vec::new(),
    };
    assert!(svc.heartbeat(hb2).unwrap().acl.is_none());
}

#[test]
fn audit_records_register_approve_revoke_and_publish() {
    let svc = service();
    let id = IdentityKey::generate();
    svc.register(register_req(&id, "host")).unwrap();
    svc.approve(id.node_id(), "admin", None, None).unwrap();
    svc.publish_acl(Vec::new(), AclAction::Deny, "admin")
        .unwrap();
    svc.revoke(id.node_id(), "reason", "admin").unwrap();

    let actions: Vec<AuditAction> = svc.audit().iter().map(|e| e.action).collect();
    assert!(actions.contains(&AuditAction::Register));
    assert!(actions.contains(&AuditAction::Approve));
    assert!(actions.contains(&AuditAction::AclPublish));
    assert!(actions.contains(&AuditAction::Revoke));
    // 审计不得含私钥/令牌（只有元信息）。
    for e in svc.audit() {
        assert!(!e.detail.contains("private"));
        assert!(!e.detail.contains("secret"));
    }
}

#[test]
fn file_store_persists_and_reloads_state() {
    let dir = std::env::var_os("CARGO_TARGET_TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join(format!("mobihop-control-store-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let path = dir.join("state.json");

    let store = file_store(&path).unwrap();
    let svc = ControlService::new(
        store,
        Ipam::new(
            Ipv4Pool::new("10.77.0.0/24".parse().unwrap()).unwrap(),
            None,
        ),
        IdentityKey::generate(),
        [7u8; 32],
        std::time::Duration::from_secs(10),
    );
    let id = IdentityKey::generate();
    svc.register(register_req(&id, "persist")).unwrap();
    svc.approve(id.node_id(), "admin", None, None).unwrap();
    drop(svc);

    // 重新打开应恢复设备与分配。
    let store2 = file_store(&path).unwrap();
    let svc2 = ControlService::new(
        store2,
        Ipam::new(
            Ipv4Pool::new("10.77.0.0/24".parse().unwrap()).unwrap(),
            None,
        ),
        IdentityKey::generate(),
        [7u8; 32],
        std::time::Duration::from_secs(10),
    );
    let devices = svc2.devices();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].node_id, id.node_id());
    assert_eq!(devices[0].status, DeviceStatus::Approved);
    assert!(devices[0].virtual_ipv4.is_some());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn corrupt_state_file_is_rejected_not_silently_reset() {
    let dir = std::env::var_os("CARGO_TARGET_TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join(format!("mobihop-control-corrupt-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("state.json");
    std::fs::write(&path, "not json {{{").unwrap();
    assert!(file_store(&path).is_err(), "损坏状态必须报错，不得静默重置");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn router_builds_and_health_endpoint_works() {
    let svc = std::sync::Arc::new(service());
    let _app = build_router(
        svc.clone(),
        std::sync::Arc::new(test_api_state()),
        axum::Router::new(),
    );
    let health = svc.health();
    assert!(health.ok);
    assert_eq!(health.devices, 0);
    assert_eq!(health.acl_version, 0);
}

#[test]
fn pool_exhaustion_returns_clear_error() {
    // /30 池只有 2 个可用地址。
    let v4 = Ipv4Pool::new("10.0.0.0/30".parse().unwrap()).unwrap();
    let ipam = Ipam::new(v4, None);
    let svc = ControlService::new(
        memory_store(),
        ipam,
        IdentityKey::generate(),
        [7u8; 32],
        std::time::Duration::from_secs(10),
    );
    let mut ids = Vec::new();
    for i in 0..3 {
        let id = IdentityKey::generate();
        svc.register(register_req(&id, &format!("h{i}"))).unwrap();
        ids.push(id);
    }
    assert!(svc.approve(ids[0].node_id(), "admin", None, None).is_ok());
    assert!(svc.approve(ids[1].node_id(), "admin", None, None).is_ok());
    let err = svc
        .approve(ids[2].node_id(), "admin", None, None)
        .unwrap_err();
    assert!(err.to_string().contains("exhausted"), "实际: {err}");
}

#[test]
fn ipv4_pool_excludes_network_and_broadcast() {
    let pool = Ipv4Pool::new("10.77.0.0/24".parse().unwrap()).unwrap();
    assert_eq!(pool.len(), 254);
    assert!(!pool.is_usable("10.77.0.0".parse::<Ipv4Addr>().unwrap()));
    assert!(!pool.is_usable("10.77.0.255".parse::<Ipv4Addr>().unwrap()));
    assert!(pool.is_usable("10.77.0.1".parse::<Ipv4Addr>().unwrap()));
    assert!(!pool.is_usable("10.78.0.1".parse::<Ipv4Addr>().unwrap()));
}
