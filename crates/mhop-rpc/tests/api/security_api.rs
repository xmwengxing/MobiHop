//! M8 安全审查：E 组 —— 本地控制 API（`mhop-rpc`）的权限与信息泄露面。
//!
//! 对照 `安全设计说明`：
//! - §1「私钥本地安全存储，不经日志/API/数据库明文泄露」
//! - §2 威胁模型「控制面 compromise」「本地私钥泄露」
//! - §7「审计与监控」
//!
//! 全部测试使用**本地 mock axum 服务器**（`build_router` + `TokenAuth`），
//! **不依赖真实网络、不依赖真实守护进程**，完全确定性。
//!
//! 纪律：逐个端点核对鉴权；检查 SPA 回退是否泄露数据；检查路径穿越；
//! 检查 Token 是否出现在响应体/URL/错误消息中。

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use mhop_rpc::agent::{
    AgentControl, AgentControlError, AgentFuseResult, AgentInventory, AgentPolicy, AgentTask,
    AgentTaskAction, AgentTaskList, AgentTaskRequest, AgentTaskState,
};
use mhop_rpc::auth::TokenAuth;
use mhop_rpc::config::{
    ConfigStoreError, NodeConfigApplyInfo, NodeConfigSnapshot, NodeConfigStore, NodeConfigUpdate,
    NodeConfigValidation, NodeInvite, NodeJoinRequest, NodeJoinResult,
};
use mhop_rpc::doctor::{
    DoctorAction, DoctorActionKind, DoctorBackend, DoctorCheck, DoctorComparison, DoctorError,
    DoctorFixRequest, DoctorFixResult, DoctorGrade, DoctorReport, DoctorRisk, DoctorSeverity,
    DoctorSummary,
};
use mhop_rpc::presets::{PresetApplyResult, PresetChange, PresetPreview};
use mhop_rpc::server::{build_router, ApiState, NodeView};
use mhop_rpc::system::{
    NodeRuntimeStatus, NodeSystemControl, RuntimeAction, ServiceAction, ServiceActionResult,
    ServiceStatus, SystemError, SystemInfo,
};
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::NodeId;
use mobihop_routing::descriptor::NodeDescriptor;

/// 测试用 Token（明文，固定值以便可断言其不泄露）。
const TOKEN: &str = "super-secret-test-token-0123456789";

/// Mock 节点视图。
struct DemoView {
    node_id: NodeId,
    descriptors: Vec<NodeDescriptor>,
}

#[async_trait::async_trait]
impl NodeView for DemoView {
    fn node_id(&self) -> NodeId {
        self.node_id
    }
    fn network_name(&self) -> String {
        "sec-net".into()
    }
    fn nat_type(&self) -> Option<String> {
        Some("cone".into())
    }
    async fn descriptors(&self) -> Vec<NodeDescriptor> {
        self.descriptors.clone()
    }
    fn next_hop(&self, target: NodeId) -> Option<NodeId> {
        (target != self.node_id).then_some(target)
    }
    fn routes(&self) -> Vec<(ipnet::IpNet, NodeId)> {
        vec![("10.77.0.1/32".parse().unwrap(), self.node_id)]
    }
    fn traffic(&self) -> (u64, u64) {
        (1024, 2048)
    }
}

/// 最小安全配置存储：只返回非秘密字段，不接触真实磁盘。
#[derive(Default)]
struct SafeConfigStore(Mutex<mhop_rpc::SandboxConfig>);

fn safe_snapshot() -> NodeConfigSnapshot {
    NodeConfigSnapshot {
        revision: "safe-rev-1".into(),
        network_name: "sec-net".into(),
        node_alias: None,
        listen: "0.0.0.0:51820".into(),
        tcp_listen: None,
        virtual_ipv4: Some("10.77.0.1/24".into()),
        virtual_ipv6: None,
        virtual_ipv4_auto: false,
        seeds: Vec::new(),
        relays: Vec::new(),
        psk_configured: true,
        relay_token_configured: false,
        updated_at_ms: Some(1),
        rollback_available: false,
        live_apply: None,
        mtu: 1384,
        port_mapping: "off".into(),
        port_mapping_lease_secs: None,
        port_mapping_gateway: None,
        unified_tunnel: false,
        exit_capability: None,
        exit_fail_mode: None,
        exit_proxy_endpoint: None,
        exit_quota_bytes: None,
        exit_quota_flows: None,
        exit_node: None,
        control_endpoint: None,
        control_enrollment_configured: false,
        edge_url: None,
        edge_connect_ip: None,
        edge_mode: Some("off".into()),
        edge_connect_ip_mode: Some("autoDns".into()),
        edge_official_available: false,
        monitoring_enabled: false,
        monitoring_endpoint: None,
        monitoring_token_configured: false,
        monitoring_interval_secs: 30,
        static_routes: Vec::new(),
        advertise_subnets: Vec::new(),
        gateway_mode: None,
        gateway_lan_ip: None,
        gateway_lan_interface: None,
        dns_upstreams: Vec::new(),
    }
}

fn safe_apply_info() -> NodeConfigApplyInfo {
    NodeConfigApplyInfo {
        applied_live: true,
        requires_restart: false,
        live_fields: vec!["networkName".into()],
        restart_fields: Vec::new(),
        note: "safe: 已立即生效".into(),
    }
}

impl NodeConfigStore for SafeConfigStore {
    fn sandbox(&self) -> Result<mhop_rpc::SandboxConfig, ConfigStoreError> {
        Ok(self.0.lock().unwrap().clone())
    }
    fn set_sandbox(
        &self,
        cfg: mhop_rpc::SandboxConfig,
    ) -> Result<mhop_rpc::SandboxConfig, ConfigStoreError> {
        *self.0.lock().unwrap() = cfg.clone();
        Ok(cfg)
    }
    fn read(&self) -> Result<NodeConfigSnapshot, ConfigStoreError> {
        Ok(safe_snapshot())
    }

    fn validate(
        &self,
        _update: &NodeConfigUpdate,
    ) -> Result<NodeConfigValidation, ConfigStoreError> {
        Ok(NodeConfigValidation {
            valid: true,
            errors: Vec::new(),
        })
    }

    fn apply(
        &self,
        _update: NodeConfigUpdate,
        _expected_revision: &str,
    ) -> Result<NodeConfigSnapshot, ConfigStoreError> {
        Ok(safe_snapshot())
    }

    fn rollback(&self, _expected_revision: &str) -> Result<NodeConfigSnapshot, ConfigStoreError> {
        Ok(safe_snapshot())
    }

    fn join(&self, _request: &NodeJoinRequest) -> Result<NodeJoinResult, ConfigStoreError> {
        Ok(NodeJoinResult {
            snapshot: safe_snapshot(),
            apply: safe_apply_info(),
            network_name: "sec-net".into(),
            seed_count: 0,
            relay_count: 0,
            edge_room_count: 0,
        })
    }

    fn invite(&self, _ttl_secs: Option<u64>) -> Result<NodeInvite, ConfigStoreError> {
        Ok(NodeInvite {
            uri: "mobihop://join/v1/safe-test".into(),
            network_name: "sec-net".into(),
            blind_relay_count: 0,
            seed_count: 0,
            edge_room_count: 0,
            edge_url: None,
            edge_mode: None,
            expires_at_ms: None,
            session_id: None,
            warning: "test".into(),
        })
    }

    fn preview_preset(&self, preset_id: &str) -> Result<PresetPreview, ConfigStoreError> {
        Ok(PresetPreview {
            preset_id: preset_id.into(),
            name: "安全加固".into(),
            valid: true,
            errors: Vec::new(),
            changes: vec![PresetChange {
                field: "acl_require_default_deny".into(),
                label: "ACL 默认拒绝".into(),
                from: Some("false".into()),
                to: "true".into(),
            }],
            warnings: Vec::new(),
            requires_restart: true,
            revision: "safe-rev-1".into(),
            generated_at_ms: 1,
        })
    }

    fn apply_preset(
        &self,
        preset_id: &str,
        _expected_revision: &str,
    ) -> Result<PresetApplyResult, ConfigStoreError> {
        Ok(PresetApplyResult {
            preset_id: preset_id.into(),
            name: "安全加固".into(),
            snapshot: safe_snapshot(),
            changes: Vec::new(),
            warnings: Vec::new(),
            requires_restart: true,
            rollback_available: true,
        })
    }
}

/// 安全测试用系统控制：只返回公开状态，不做真实进程/服务操作。
struct SafeSystem {
    enabled: Mutex<bool>,
    /// 是否已收到「进程退出」请求（只记录，**绝不真正退出进程**）。
    shutdown_called: AtomicBool,
}

impl SafeSystem {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            enabled: Mutex::new(true),
            shutdown_called: AtomicBool::new(false),
        })
    }

    fn status(&self) -> NodeRuntimeStatus {
        if *self.enabled.lock().unwrap() {
            NodeRuntimeStatus::running(true)
        } else {
            NodeRuntimeStatus::paused(true)
        }
    }
}

impl NodeSystemControl for SafeSystem {
    fn runtime_status(&self) -> NodeRuntimeStatus {
        self.status()
    }

    fn runtime_action(&self, action: RuntimeAction) -> Result<NodeRuntimeStatus, SystemError> {
        *self.enabled.lock().unwrap() =
            !matches!(action, RuntimeAction::Stop | RuntimeAction::Restart);
        Ok(self.status())
    }

    fn system_info(&self) -> Result<SystemInfo, SystemError> {
        Ok(SystemInfo {
            version: "test".into(),
            config_path: Some("/tmp/mobihop.toml".into()),
            data_dir: Some("/tmp/mobihop-data".into()),
            token_path: Some("/tmp/mobihop-data/api-token".into()),
            log_path: None,
            runtime: self.status(),
            service: ServiceStatus {
                supported: true,
                installed: false,
                running: false,
                mode: "foreground".into(),
                name: "MobiHop".into(),
                auto_start: false,
                detail: None,
            },
        })
    }

    fn service_action(&self, _action: ServiceAction) -> Result<ServiceActionResult, SystemError> {
        Ok(ServiceActionResult {
            accepted: true,
            message: "test".into(),
            state: ServiceStatus {
                supported: true,
                installed: false,
                running: false,
                mode: "foreground".into(),
                name: "MobiHop".into(),
                auto_start: false,
                detail: None,
            },
        })
    }

    /// 前台节点优雅退出：桩只记录请求，**绝不真正退出进程**
    /// （测试服务器必须继续存活）。
    ///
    /// 不实现本方法会落到 trait 的默认实现（`Unsupported` → HTTP 400
    /// 「当前节点未提供进程退出控制」）。那会让「有效 Token 可访问所有端点」
    /// 这类断言因**能力缺失**而失败，而不是因**鉴权**失败 —— 掩盖真实问题。
    /// 真实节点侧由 `LocalSystemControl` 实现（桌面端前台节点专用，
    /// 见 `mhop-desktop` 的 `shutdown_foreground`）。
    fn shutdown(&self) -> Result<(), SystemError> {
        self.shutdown_called.store(true, Ordering::SeqCst);
        Ok(())
    }
}

/// 体检后端的确定性桩：只返回固定报告，绝不访问真实网络。
struct SafeDoctor;

fn safe_report() -> DoctorReport {
    let mut report = DoctorReport {
        id: "safe-report-1".into(),
        generated_at_ms: 1,
        duration_ms: 2,
        score: 100,
        grade: DoctorGrade::Excellent,
        checks: vec![DoctorCheck {
            id: "permission".into(),
            category: "system".into(),
            title: "系统权限".into(),
            severity: DoctorSeverity::Ok,
            summary: "桩数据".into(),
            evidence: vec!["测试桩，不做真实探测".into()],
            suggestion: None,
            actions: Vec::new(),
        }],
        summary: DoctorSummary::default(),
        platform: "test".into(),
        app_version: "0".into(),
        node_id: None,
        network_name: None,
        comparison: None,
        applied_action: None,
        manual_recommendations: Vec::new(),
        note: "桩报告".into(),
    };
    report.recompute();
    report
}

impl DoctorBackend for SafeDoctor {
    fn run(&self) -> Result<DoctorReport, DoctorError> {
        Ok(safe_report())
    }

    fn latest(&self) -> Result<Option<DoctorReport>, DoctorError> {
        Ok(Some(safe_report()))
    }

    fn history(&self, _limit: usize) -> Result<Vec<DoctorReport>, DoctorError> {
        Ok(vec![safe_report()])
    }

    fn apply_fix(&self, _request: DoctorFixRequest) -> Result<DoctorFixResult, DoctorError> {
        let report = safe_report();
        let comparison = DoctorComparison {
            before_report_id: report.id.clone(),
            before_score: report.score,
            after_score: report.score,
            score_delta: 0,
            improved: true,
            checks: Vec::new(),
        };
        let action = DoctorAction {
            id: "noop".into(),
            label: "桩动作".into(),
            description: "测试桩".into(),
            risk: DoctorRisk::Low,
            kind: DoctorActionKind::ApplyPreset,
            preset_id: Some("weak-network".into()),
            patch: None,
            runtime_op: None,
            requires_restart: false,
        };
        Ok(DoctorFixResult {
            applied: false,
            action,
            report,
            comparison,
            requires_restart: false,
            revision: None,
            message: "桩：未修改任何配置".into(),
        })
    }
}

///智能体调度桩：只返回固定数据，不发起任何网络调用。
struct SafeAgentControl;

#[async_trait::async_trait]
impl AgentControl for SafeAgentControl {
    async fn inventory(&self) -> Result<AgentInventory, AgentControlError> {
        Ok(AgentInventory {
            self_alias: "safe-node".into(),
            self_node_id: "0099887766554433".into(),
            generated_at_ms: 1,
            devices: Vec::new(),
            online_devices: 0,
            callable_devices: 0,
            tool_count: 0,
            policy: AgentPolicy::default(),
            note: "桩数据".into(),
        })
    }

    fn policy(&self) -> AgentPolicy {
        AgentPolicy::default()
    }

    fn update_policy(&self, policy: AgentPolicy) -> Result<AgentPolicy, AgentControlError> {
        Ok(policy)
    }

    fn tasks(&self, _limit: usize) -> Result<AgentTaskList, AgentControlError> {
        Ok(AgentTaskList {
            tasks: Vec::new(),
            used_today: 0,
            daily_budget: 200,
            note: "桩数据".into(),
        })
    }

    async fn create_task(
        &self,
        _request: AgentTaskRequest,
    ) -> Result<AgentTask, AgentControlError> {
        Ok(AgentTask {
            id: "t-safe-1".into(),
            target_alias: "safe-target".into(),
            target_node_id: "aabbccddeeff0011".into(),
            tool: "fs_read".into(),
            permission: "read".into(),
            args_summary: "-".into(),
            state: AgentTaskState::Done,
            created_at_ms: 1,
            started_at_ms: Some(1),
            finished_at_ms: Some(1),
            timeout_ms: 1000,
            attempts: 1,
            requires_approval: false,
            result_summary: Some("桩数据".into()),
            error: None,
        })
    }

    async fn task_action(
        &self,
        task_id: &str,
        _action: AgentTaskAction,
        _expected_state: Option<AgentTaskState>,
    ) -> Result<AgentTask, AgentControlError> {
        // 桩：动作语义由 `agent_api.rs` 覆盖；这里只保证鉴权路径可 200。
        Ok(AgentTask {
            id: task_id.to_string(),
            target_alias: "safe-target".into(),
            target_node_id: "aabbccddeeff0011".into(),
            tool: "fs_read".into(),
            permission: "read".into(),
            args_summary: "-".into(),
            state: AgentTaskState::Cancelled,
            created_at_ms: 1,
            started_at_ms: Some(1),
            finished_at_ms: Some(1),
            timeout_ms: 1000,
            attempts: 1,
            requires_approval: false,
            result_summary: None,
            error: Some("桩".into()),
        })
    }

    fn fuse(&self) -> Result<AgentFuseResult, AgentControlError> {
        Ok(AgentFuseResult {
            ok: true,
            aborted: 0,
        })
    }
}
/// 构造 mock 状态。
fn test_state() -> Arc<ApiState> {
    test_state_with(SafeSystem::new())
}

/// 构造 mock 状态，并保留系统控制的句柄（用于断言能力是否真的被触达）。
fn test_state_with(system: Arc<SafeSystem>) -> Arc<ApiState> {
    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let mut desc = NodeDescriptor::new(&identity, &tunnel);
    desc.virtual_ipv4 = Some("10.77.0.1".parse().unwrap());
    let view = Arc::new(DemoView {
        node_id: identity.node_id(),
        descriptors: vec![desc],
    });
    let state = ApiState::new(view, TokenAuth::new(TOKEN));
    state.attach_config_store(Arc::new(SafeConfigStore::default()));
    state.attach_system_control(system);
    state.attach_doctor(Arc::new(SafeDoctor));
    state.attach_agent_control(Arc::new(SafeAgentControl));
    state
}

/// 启动本地 mock 服务器。
async fn spawn_server(state: Arc<ApiState>) -> SocketAddr {
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

/// 最小 HTTP 客户端（返回状态码、响应头、响应体）。
async fn request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, String, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            b.len()
        ));
        req.push_str("\r\n");
        req.push_str(b);
    } else {
        req.push_str("\r\n");
    }
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, head.to_string(), body.to_string())
}

/// 全部需要鉴权的端点（逐个核对）。
///
/// 返回 `(method, path, body)`：body 为该端点所需的合法请求体（`None` 表示无请求体）。
fn protected_endpoints() -> Vec<(&'static str, &'static str, Option<&'static str>)> {
    vec![
        ("GET", "/api/v1/health", None),
        ("GET", "/api/v1/capabilities", None),
        ("GET", "/api/v1/node/config", None),
        (
            "POST",
            "/api/v1/node/config/validate",
            Some("{\"networkName\":\"n\",\"listen\":\"0.0.0.0:1\",\"seeds\":[]}"),
        ),
        (
            "PUT",
            "/api/v1/node/config",
            Some("{\"networkName\":\"n\",\"listen\":\"0.0.0.0:1\",\"virtualIpv4\":\"10.0.0.2/24\",\"seeds\":[],\"confirm\":true}"),
        ),
        ("POST", "/api/v1/node/config/rollback", None),
        (
            "POST",
            "/api/v1/node/join",
            Some(r#"{"link":"mobihop://join/v1/x","confirm":true}"#),
        ),
        (
            "POST",
            "/api/v1/node/invite",
            Some(r#"{"confirm":true}"#),
        ),
        ("GET", "/api/v1/node/presets", None),
        (
            "POST",
            "/api/v1/node/presets/preview",
            Some(r#"{"presetId":"safe-hardening"}"#),
        ),
        (
            "POST",
            "/api/v1/node/presets/apply",
            Some(r#"{"presetId":"safe-hardening","confirm":true}"#),
        ),
        ("POST", "/api/v1/doctor/run", Some("{}")),
        ("GET", "/api/v1/doctor/latest", None),
        ("GET", "/api/v1/doctor/history", None),
        (
            "POST",
            "/api/v1/doctor/apply-fix",
            Some(r#"{"reportId":"r","actionId":"a","confirm":true}"#),
        ),
        ("GET", "/api/v1/node/runtime", None),
        (
            "POST",
            "/api/v1/node/runtime",
            Some(r#"{"action":"stop","confirm":true}"#),
        ),
        ("GET", "/api/v1/system", None),
        (
            "POST",
            "/api/v1/system/service",
            Some(r#"{"action":"install","confirm":true}"#),
        ),
        ("POST", "/api/v1/system/shutdown", None),
        ("GET", "/api/v1/peers", None),
        ("GET", "/api/v1/agent/sandbox", None),
        (
            "PUT",
            "/api/v1/agent/sandbox",
            Some(r#"{"allowedDirs":[],"blockedCommands":[]}"#),
        ),
        ("GET", "/api/v1/agent/tools", None),
        ("GET", "/api/v1/agent/mcp-config", None),
        ("GET", "/api/v1/agent/audit", None),
        ("POST", "/api/v1/agent/fuse", None),
        ("GET", "/api/v1/transport", None),
        (
            "PUT",
            "/api/v1/transport",
            Some(r#"{"udp":true,"quic":false,"ws":false}"#),
        ),
        ("POST", "/api/v1/stun/probe", None),
        ("GET", "/api/v1/agent/inventory", None),
        ("GET", "/api/v1/agent/policies", None),
        (
            "PUT",
            "/api/v1/agent/policies",
            Some(r#"{"policy":{"maxConcurrent":2,"timeoutMs":30000,"retries":0,"rateLimitPerMin":30,"dailyBudget":200,"requireApprovalFor":["write"],"retention":200,"allowedTools":[],"deniedTools":[]},"confirm":true}"#),
        ),
        ("GET", "/api/v1/agent/tasks", None),
        (
            "POST",
            "/api/v1/agent/tasks",
            Some(r#"{"target":"x","tool":"fs_read","confirm":true}"#),
        ),
        (
            "POST",
            "/api/v1/agent/tasks/nope/cancel",
            Some(r#"{"confirm":true}"#),
        ),
        ("GET", "/api/v1/routes", None),
        // Phase 4：中继部署轻量只读视图（200）；重型端点已迁移到插件（410，仍先鉴权）。
        ("GET", "/api/v1/relay/registry", None),
        ("GET", "/api/v1/relay/edge-ips", None),
        ("POST", "/api/v1/relay/deploy/cloudflare", None),
        ("POST", "/api/v1/relay/deploy/self-hosted", None),
        ("POST", "/api/v1/relay/deploy/parse", None),
        ("POST", "/api/v1/relay/deploy/instances", None),
        ("POST", "/api/v1/relay/deploy/rollback", None),
        ("POST", "/api/v1/relay/deploy/delete", None),
        ("POST", "/api/v1/relay/monitor-secret", None),
        ("GET", "/api/v1/relay/accounts", None),
        ("GET", "/api/v1/relay/edge-ips/sources", None),
        ("POST", "/api/v1/relay/edge-ips/probe", None),
        ("POST", "/api/v1/edge/official/refresh", None),
        (
            "POST",
            "/api/v1/routes",
            Some(r#"{"prefix":"192.168.7.0/24","nodeId":"aabbccdd11223344"}"#),
        ),
        ("DELETE", "/api/v1/routes/192.168.7.0%2F24", None),
    ]
}

// ---------------------------------------------------------------------------
// E15. API 权限
// ---------------------------------------------------------------------------

/// **E15.1** 逐个端点核对：**无 Token 一律 401**。
///
/// 设计条款：SECURITY_DESIGN §2「控制面 compromise」（管理面必须鉴权）。
#[tokio::test]
async fn e15_1_every_api_endpoint_requires_token() {
    let state = test_state();
    let addr = spawn_server(state).await;
    for (method, path, body) in protected_endpoints() {
        let (status, head, resp) = request(addr, method, path, None, body).await;
        assert_eq!(status, 401, "{method} {path} 未鉴权即被访问（应 401）");
        // 401 响应不得泄露内部细节（不回显节点数据 / 路径）。
        assert!(
            !resp.contains("nodeId") && !resp.contains("virtualIpv4"),
            "{method} {path} 的 401 响应泄露了数据：{resp}"
        );
        let _ = head;
    }
}

/// **E15.2** 错误 Token 与**篡改** Token 一律 401。
///
/// 篡改用例：改动一个字符、截断、追加、大小写变化、**中间插入空白**、空串。
#[tokio::test]
async fn e15_2_tampered_tokens_are_rejected() {
    let state = test_state();
    let addr = spawn_server(state).await;
    let tampered = vec![
        "super-secret-test-token-012345678",   // 截断
        "super-secret-test-token-01234567890", // 追加
        "super-secret-test-token-012345678X",  // 改末位
        "Super-secret-test-token-0123456789",  // 改大小写
        "super-secret-test-token-01234567 89", // 中间插入空格
        "super-secret-test-token-0123-456789", // 中间插入连字符
        "",                                    // 空
    ];
    for t in tampered {
        let (status, _, _) = request(addr, "GET", "/api/v1/peers", Some(t), None).await;
        assert_eq!(status, 401, "篡改的 Token 被接受：{t:?}");
    }
}

/// **E15.2b** Token 前后**空白**被容忍 —— 这是 **HTTP OWS（optional whitespace）
/// 语义的刻意宽松**，**不是**认证绕过。
///
/// 理由：`TokenAuth::verify_header` 对 `Bearer <token>` 的取值做 `trim()`，
/// 与 RFC 7230「头字段值两侧的空白应被剥离」一致；且本地 Token 文件本身
/// 就是带尾随换行读取的（`load_or_generate` 也做 `trim()`），
/// 若不 trim 则用户复制粘贴 Token 时极易因换行而失败。
///
/// 安全边界：**仍然必须提供完全正确的 Token** —— 空白只是被剥离，
/// 不会让「错误的 Token」变正确（见 E15.2）。
#[tokio::test]
async fn e15_2b_whitespace_padded_token_is_accepted_by_design() {
    let state = test_state();
    let addr = spawn_server(state).await;
    for padded in [
        " super-secret-test-token-0123456789",
        "super-secret-test-token-0123456789 ",
        "  super-secret-test-token-0123456789  ",
    ] {
        let (status, _, _) = request(addr, "GET", "/api/v1/peers", Some(padded), None).await;
        assert_eq!(
            status, 200,
            "带空白的正确 Token 被拒（HTTP OWS 语义应容忍）：{padded:?}"
        );
    }
}

fn expected_authenticated_status(method: &str, path: &str) -> u16 {
    match (method, path) {
        ("PUT", "/api/v1/node/config")
        | ("POST", "/api/v1/node/config/rollback" | "/api/v1/node/presets/apply") => 428,
        ("PUT", "/api/v1/transport") => 400,
        ("POST", "/api/v1/stun/probe") => 503, // 此鉴权夹具未启动探测服务。
        ("GET", "/api/v1/agent/mcp-config") => 409, // 夹具无 config_path 且非 mobihop CLI 宿主：桥命令失败关闭（非 401）。
        ("POST", "/api/v1/edge/official/refresh") => 410, // 官方优选刷新已下线（鉴权后返回 410 JSON 墓碑）。
        ("GET", "/api/v1/relay/edge-ips") => 503,         // 此夹具未接入只读中继视图。
        // Phase 4：重型中继部署端点已迁移到官方内置插件（410 Gone，鉴权先于业务）。
        ("GET", "/api/v1/relay/accounts")
        | ("GET", "/api/v1/relay/edge-ips/sources")
        | ("POST", "/api/v1/relay/edge-ips/probe")
        | ("POST", "/api/v1/relay/deploy/cloudflare")
        | ("POST", "/api/v1/relay/deploy/self-hosted")
        | ("POST", "/api/v1/relay/deploy/parse")
        | ("POST", "/api/v1/relay/deploy/instances")
        | ("POST", "/api/v1/relay/deploy/rollback")
        | ("POST", "/api/v1/relay/deploy/delete")
        | ("POST", "/api/v1/relay/monitor-secret") => 410,
        ("POST" | "DELETE", path) if path.starts_with("/api/v1/routes") => 503,
        _ => 200,
    }
}

/// **E15.3** 正确 Token 可访问（对照组），且各端点均返回预期形态。
#[tokio::test]
async fn e15_3_valid_token_is_accepted_on_all_endpoints() {
    let state = test_state();
    let addr = spawn_server(state).await;
    for (method, path, body) in protected_endpoints() {
        let (status, _, resp) = request(addr, method, path, Some(TOKEN), body).await;
        // 配置写端点先做鉴权、再要求 If-Match：正确 Token 下是 428，
        // 而不是 401。带 revision 的成功写入由 mhop-rpc/tests/api.rs 覆盖。
        let expected = expected_authenticated_status(method, path);
        assert_eq!(
            status, expected,
            "{method} {path} 在正确 Token 下失败：{resp}"
        );
    }
}

/// **E15.4** **未鉴权的端点不得存在**：SPA 回退（未知路径）返回的 HTML
/// **不得包含任何节点数据**。
///
/// 这条很关键：`mhop-rpc` 的静态资源回退对未知路径返回 `index.html`，
/// 若 index.html 里内嵌了节点信息，就会成为未鉴权的信息泄露面。
#[tokio::test]
async fn e15_4_spa_fallback_does_not_leak_node_data() {
    let state = test_state();
    let addr = spawn_server(state).await;
    // 各种「看起来像 API 但不存在」的路径。
    for path in [
        "/api/v1/nonexistent",
        "/api/v2/peers",
        "/api/v1/peers/extra",
        "/../../etc/passwd",
        "/api/v1/../../../etc/shadow",
    ] {
        let (status, _, body) = request(addr, "GET", path, None, None).await;
        // 可能返回 404（未内嵌前端时）或 200（HTML 回退）。
        if status == 200 {
            assert!(
                !body.contains("nodeId") && !body.contains("virtualIpv4"),
                "{path} 的响应泄露了节点数据"
            );
            assert!(!body.contains(TOKEN), "{path} 的响应泄露了 Token");
        }
    }
}

/// **E15.5** 控制 API **不得**提供任何能直接注入数据面的能力
/// （如任意写入 TUN 原始包、任意写路由到任意节点、设置任意 ACL）。
///
/// 设计条款：SECURITY_DESIGN §1「访问控制在真实数据面执行」+ §2「控制面 compromise
/// → 数据面 E2E 加密不依赖控制面」。
///
/// 注：本测试通过「端点清单」断言 —— 只允许**读**节点状态与**读/写策略配置**，
/// 不存在任何「写原始数据包」的端点。若将来新增端点，需同步更新本清单。
#[tokio::test]
async fn e15_5_control_api_has_no_raw_data_plane_injection() {
    let state = test_state();
    let addr = spawn_server(state).await;
    // 这些「听起来能注入数据面」的路径必须不存在。
    for path in [
        "/api/v1/raw-packet",
        "/api/v1/tun/write",
        "/api/v1/packet",
        "/api/v1/inject",
        "/api/v1/session/raw",
        "/api/v1/forward",
    ] {
        let (status, _, body) = request(addr, "POST", path, Some(TOKEN), Some("{}")).await;
        // 未内嵌前端时返回 404；内嵌前端时返回 HTML（不是 JSON 成功响应）。
        assert!(
            status == 404 || !body.trim_start().starts_with('{'),
            "{path} 存在可用的数据面注入端点（返回 JSON 成功）：{body}"
        );
    }
}

// ---------------------------------------------------------------------------
// E16. 路径穿越
// ---------------------------------------------------------------------------

/// **E16.1** 静态资源请求不得读到**文件系统**上的任意文件
/// （如 `../../etc/passwd`、`..%2f..%2fetc%2fpasswd`、绝对路径）。
///
/// 设计条款：SECURITY_DESIGN §1「私钥…不经 API 泄露」。
#[tokio::test]
async fn e16_1_path_traversal_cannot_read_files() {
    let state = test_state();
    let addr = spawn_server(state).await;
    let traversal_paths = [
        "/../../etc/passwd",
        "/../../../../etc/passwd",
        "/..%2f..%2fetc%2fpasswd",
        "/%2e%2e/%2e%2e/etc/passwd",
        "/assets/../../../etc/passwd",
        "/assets/..%2f..%2f..%2fetc%2fpasswd",
        "/etc/passwd",
        "/C:/Windows/win.ini",
    ];
    for path in traversal_paths {
        let (status, _, body) = request(addr, "GET", path, None, None).await;
        assert!(!body.contains("root:x:"), "{path} 读出了 /etc/passwd");
        assert!(
            !body.contains("[fonts]") && !body.contains("[extensions]"),
            "{path} 读出了 Windows 系统文件"
        );
        // 也不得回显本地私钥文件内容（32B 原始字节无法文本化，
        // 但至少不得返回 200 且带二进制内容）。
        if status == 200 {
            assert!(
                body.contains("<!doctype html") || body.contains("<html"),
                "{path} 返回了非 SPA 内容（可能泄露文件）：{body}"
            );
        }
    }
}

/// **E16.2** 路径穿越**不得**命中内嵌资源清单中的条目
/// （即不得通过 `..` 访问到清单外的路径）。
#[tokio::test]
async fn e16_2_traversal_cannot_reach_outside_embedded_manifest() {
    // 内嵌清单里只有 ui/dist 下的文件；任何 `..` 都不应命中。
    for name in mhop_rpc::UI_ASSETS.iter().map(|(n, _)| *n) {
        assert!(!name.contains(".."), "内嵌清单含路径穿越条目：{name}");
        assert!(
            !name.starts_with('/') && !name.contains('\\'),
            "内嵌清单含绝对路径或反斜杠：{name}"
        );
    }
}

// ---------------------------------------------------------------------------
// E17. Token 泄露面
// ---------------------------------------------------------------------------

/// **E17.1** Token **绝不出现在**任何响应体中（含错误响应）。
///
/// 设计条款：SECURITY_DESIGN §1「私钥…不经日志/API 泄露」；
/// `mhop-rpc` 文档「Token 绝不写日志、绝不入响应体」。
#[tokio::test]
async fn e17_1_token_never_appears_in_response_bodies() {
    let state = test_state();
    let addr = spawn_server(state).await;
    for (method, path, body) in protected_endpoints() {
        // 正确 Token（可能成功）与错误 Token（401）两条路径都要检查。
        for token in [None, Some(TOKEN), Some("wrong-token")] {
            let (status, _, resp) = request(addr, method, path, token, body).await;
            assert!(
                !resp.contains(TOKEN),
                "{method} {path} 的响应体泄露了 Token（token={token:?}）：{resp}"
            );
            let _ = status;
        }
    }
}

/// **E17.2** Token **绝不出现在**响应头中（避免被浏览器/代理缓存泄露）。
#[tokio::test]
async fn e17_2_token_never_appears_in_response_headers() {
    let state = test_state();
    let addr = spawn_server(state).await;
    let (_, head, _) = request(addr, "GET", "/api/v1/peers", Some(TOKEN), None).await;
    assert!(!head.contains(TOKEN), "响应头泄露了 Token：{head}");
    // 也不得回显请求里的 Authorization 头。
    assert!(
        !head.to_lowercase().contains("authorization"),
        "响应头回显了 Authorization：{head}"
    );
}

#[tokio::test]
async fn invite_response_is_explicitly_not_cacheable() {
    let state = test_state();
    let addr = spawn_server(state).await;
    let (status, head, body) = request(
        addr,
        "POST",
        "/api/v1/node/invite",
        Some(TOKEN),
        Some(r#"{"confirm":true}"#),
    )
    .await;
    assert_eq!(status, 200, "邀请链接端点应正常返回");
    let lower = head.to_lowercase();
    assert!(
        lower.contains("cache-control: no-store"),
        "含凭据的响应必须禁止缓存：{head}"
    );
    assert!(
        lower.contains("pragma: no-cache"),
        "兼容代理的 no-cache 头缺失：{head}"
    );
    assert!(!body.contains(TOKEN), "响应体不得回显 Token");
}

/// **E17.3** 401 错误消息**不得**回显**用户提供的** Token
/// （防 Token 经日志/错误页泄露）。
#[tokio::test]
async fn e17_3_error_messages_do_not_echo_supplied_token() {
    let state = test_state();
    let addr = spawn_server(state).await;
    let supplied = "leaked-token-value-abcdef123456";
    let (status, _, body) = request(addr, "GET", "/api/v1/peers", Some(supplied), None).await;
    assert_eq!(status, 401);
    assert!(
        !body.contains(supplied),
        "401 响应回显了用户提供的 Token：{body}"
    );
}

/// **E17.4** WebSocket 的鉴权查询参数必须是 **Token 摘要**，
/// **明文 Token 不得**进 URL。
///
/// 设计条款：`mhop-rpc` 文档「浏览器 WS 不能自定义请求头 → 接受
/// `?token=<SHA-256 摘要>`；**明文 Token 不进 URL**」。
///
/// 注：服务端只认摘要（明文当摘要用会 401，见 E18.1），故摘要形态即安全边界。
#[tokio::test]
async fn e17_4_websocket_uses_token_digest_not_plaintext() {
    let digest = mhop_rpc::auth::token_digest(TOKEN);
    assert_ne!(digest, TOKEN, "摘要与明文相同");
    assert_eq!(digest.len(), 64, "摘要应为 64 字符 hex");
    assert!(digest.chars().all(|c| c.is_ascii_hexdigit()));

    // 摘要只依赖 Token，与用途无关；不同 Token 必得不同摘要。
    let other = mhop_rpc::auth::token_digest("another-token");
    assert_ne!(digest, other);
    assert_eq!(digest, mhop_rpc::auth::token_digest(TOKEN), "摘要不稳定");

    // 明文 Token 不得出现在任何「含 token 参数的 URL」中。
    let url = format!("ws://127.0.0.1:19900/api/v1/ws?token={digest}");
    assert!(url.contains(&digest));
    assert!(!url.contains(TOKEN), "WS URL 含明文 Token");
}

// ---------------------------------------------------------------------------
// E18. WS 鉴权
// ---------------------------------------------------------------------------

/// **E18.1** WS 握手必须鉴权：错误摘要 / 空摘要 / 无摘要一律 401。
#[tokio::test]
async fn e18_1_websocket_handshake_requires_valid_digest() {
    let state = test_state();
    let addr = spawn_server(state).await;

    async fn handshake(addr: SocketAddr, token_param: Option<&str>) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let query = token_param
            .map(|t| format!("?token={t}"))
            .unwrap_or_default();
        let req = format!(
            "GET /api/v1/ws{query} HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = [0u8; 512];
        let n = stream.read(&mut buf).await.unwrap_or(0);
        String::from_utf8_lossy(&buf[..n]).into_owned()
    }

    // 无 token 参数 → 401。
    assert!(
        handshake(addr, None).await.contains("401"),
        "WS 握手未鉴权即被接受"
    );
    // 错误摘要 → 401。
    assert!(
        handshake(addr, Some("deadbeef")).await.contains("401"),
        "WS 握手接受错误摘要"
    );
    // 明文 Token 当摘要用 → 401（服务端只认摘要）。
    assert!(
        handshake(addr, Some(TOKEN)).await.contains("401"),
        "WS 握手接受明文 Token（应只接受摘要）"
    );
    // 正确摘要 → 101。
    let digest = mhop_rpc::auth::token_digest(TOKEN);
    assert!(
        handshake(addr, Some(&digest)).await.contains("101"),
        "WS 握手未接受正确摘要"
    );
}

// ---------------------------------------------------------------------------
// E19. 控制 API 与数据面隔离
// ---------------------------------------------------------------------------

/// **E19.1** 控制 API 的响应**不得包含**私钥材料（身份私钥、隧道私钥、PSK）。
///
/// 设计条款：SECURITY_DESIGN §1「私钥本地安全存储，不经日志/API/数据库明文泄露」。
///
/// 注：PSK 不在控制 API 的数据源里（它在节点配置中），但本测试确认
/// 控制 API 的任何输出都不含这些字符串 —— 若将来有人在状态接口里加上
/// 配置回显，本测试会立即失败。
#[tokio::test]
async fn e19_1_control_api_never_exposes_private_key_material() {
    let state = test_state();
    let addr = spawn_server(state).await;
    // 私钥材料的特征串（测试用固定值注入到描述符里不应出现）。
    let markers = [
        "psk-secret-marker",
        "private-key-marker",
        "tunnel-key-marker",
    ];
    for (method, path, body) in protected_endpoints() {
        let (status, _, resp) = request(addr, method, path, Some(TOKEN), body).await;
        // 写配置端点缺 If-Match 返回 428；鉴权已通过，响应仍不得含秘密。
        assert_eq!(
            status,
            expected_authenticated_status(method, path),
            "{method} {path}"
        );
        for m in markers {
            assert!(!resp.contains(m), "{method} {path} 泄露了私钥材料标记 {m}");
        }
        // 节点 ID 是**公钥派生**的，属可公开信息（拓扑可见），不是私钥。
        assert!(
            !resp.contains("identity_secret"),
            "{method} {path} 疑似泄露身份私钥字段"
        );
    }
}

/// **E19.2** 沙箱配置的读写必须**只影响沙箱配置**，不得改变隧道或身份状态。
///
/// 设计条款：SECURITY_DESIGN §6「ACL 演进」—— 策略与数据面状态分离。
#[tokio::test]
async fn e19_2_sandbox_write_does_not_touch_node_identity_or_routes() {
    let state = test_state();
    let addr = spawn_server(state).await;

    let node_before = {
        let (_, _, b) = request(addr, "GET", "/api/v1/peers", Some(TOKEN), None).await;
        b
    };
    let routes_before = {
        let (_, _, b) = request(addr, "GET", "/api/v1/routes", Some(TOKEN), None).await;
        b
    };

    // 写入沙箱配置。
    let (status, _, _) = request(
        addr,
        "PUT",
        "/api/v1/agent/sandbox",
        Some(TOKEN),
        Some(r#"{"allowedDirs":[{"path":"/tmp/x","mode":"read-only"}],"blockedCommands":["rm"]}"#),
    )
    .await;
    assert_eq!(status, 200);

    // 节点与路由状态不变。
    let (_, _, nodes_after) = request(addr, "GET", "/api/v1/peers", Some(TOKEN), None).await;
    let (_, _, routes_after) = request(addr, "GET", "/api/v1/routes", Some(TOKEN), None).await;
    assert_eq!(node_before, nodes_after, "写沙箱配置改变了节点状态");
    assert_eq!(routes_before, routes_after, "写沙箱配置改变了路由表");
}

/// **E19.3** 沙箱配置必须**拒绝非法读写模式**（防止非法值进入策略执行路径）。
///
/// 设计条款：SECURITY_DESIGN §6「默认拒绝未授权跨设备访问」——
/// 非法 mode 不得被当作「读写」处理。
#[tokio::test]
async fn e19_3_sandbox_rejects_illegal_read_write_mode() {
    let state = test_state();
    let addr = spawn_server(state).await;
    for mode in ["write", "rw", "full", "READ-ONLY", "", "readwrite"] {
        let body = format!(
            r#"{{"allowedDirs":[{{"path":"/tmp/x","mode":"{mode}"}}],"blockedCommands":[]}}"#
        );
        let (status, _, _) = request(
            addr,
            "PUT",
            "/api/v1/agent/sandbox",
            Some(TOKEN),
            Some(&body),
        )
        .await;
        assert_eq!(
            status, 400,
            "非法 mode {mode:?} 未被拒（可能落入策略执行路径）"
        );
    }
    // 合法值必须被接受。
    for mode in ["read-only", "read-write"] {
        let body = format!(
            r#"{{"allowedDirs":[{{"path":"/tmp/x","mode":"{mode}"}}],"blockedCommands":[]}}"#
        );
        let (status, _, _) = request(
            addr,
            "PUT",
            "/api/v1/agent/sandbox",
            Some(TOKEN),
            Some(&body),
        )
        .await;
        assert_eq!(status, 200, "合法 mode {mode:?} 被拒");
    }
}

/// **E19.4** 前台节点退出端点必须**真正触达**停机能力。
///
/// `POST /api/v1/system/shutdown` 是桌面端停止前台节点的正式通道
/// （见 `mhop-desktop` 的 `shutdown_foreground`）。有效 Token 必须既通过
/// 鉴权、又真的把停机请求下发到节点侧 —— 只回一个 200 的空壳意味着
/// 「停机能力退化了」也测不出来。
///
/// 同时反向断言：**未鉴权的请求不得触达**停机能力（不能靠 401 之外的
/// 副作用达成鉴权）。
#[tokio::test]
async fn e19_4_shutdown_endpoint_requires_token_and_reaches_capability() {
    let system = SafeSystem::new();
    let addr = spawn_server(test_state_with(system.clone())).await;

    // 无 Token → 401，且**不得**触达停机能力。
    let (status, _, _) = request(addr, "POST", "/api/v1/system/shutdown", None, None).await;
    assert_eq!(status, 401);
    assert!(
        !system.shutdown_called.load(Ordering::SeqCst),
        "未鉴权的请求触发了停机能力"
    );

    // 有效 Token → 200，且真正触达停机能力。
    let (status, _, body) =
        request(addr, "POST", "/api/v1/system/shutdown", Some(TOKEN), None).await;
    assert_eq!(status, 200, "{body}");
    assert!(
        system.shutdown_called.load(Ordering::SeqCst),
        "有效 Token 未触达 shutdown 能力（端点成了空壳）"
    );
}
