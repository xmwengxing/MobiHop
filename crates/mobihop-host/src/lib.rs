//! MobiHop 智能体 Host 公共能力（Phase G1）。
//!
//! 职责（ROADMAP §7.2）：
//! - [`process`]：argv 数组启动、环境白名单、优雅关闭 / 强杀、异常退出检测；
//! - [`pty`]：`portable-pty`（Windows ConPTY / Unix pty）原始字节流、`open/data/input/
//!   resize/close/heartbeat/error` 帧、断线重附着、输入背压；
//! - [`session`]：稳定 `session_id`（带 `instance_id`）、与客户端解耦、重启后记录重建；
//! - [`lease`]：控制租约（默认单写者，其余只读；请求 / 转移 / 过期）；
//! - [`token`]：短期 Session Token（限会话 / 设备 / 权限 / 过期，禁止跨会话复用）；
//! - [`webproxy`]：动态端口 Web 反代（HTTP / WS / SSE、Cookie / Host / Origin 重写）。
//!
//! 边界：本 crate **不**依赖 `mhop-rpc` / `mobihop-node`，也不自带任何厂商适配；
//! 插件平台与 `mhop-rpc` 都是它的消费者。

/// E-3：ACP 通用适配器（核心内置，`provider = "acp"` 的会话自动协议适配）。
pub mod acp;
pub mod error;
/// Phase R-1：本机智能体（Harness）识别中心与持久化注册表。
pub mod harness;
pub mod lease;
pub mod process;
/// A1：厂商目录（id / 显示名 / 默认 argv / 12 项能力矩阵 / 安装探测）。
pub mod providers;
pub mod pty;
pub mod session;
mod term;
pub mod token;
/// Phase R-3：托管 WebUI 启动输出解析器（端口与 DSH 一次性 Token URL 捕获）。
pub mod web_capture;
pub mod webproxy;

pub use error::{HostError, HostResult};
pub use harness::{
    CustomHarnessInput, ExternalWebSpec, HarnessKind, HarnessRecord, HarnessRegistry,
    HarnessScanResult, HarnessUpdateInput, HarnessView, HarnessWebProfile, ShareScope,
    WebAccessMode,
};
pub use lease::{
    ControlLeases, DisconnectPolicy, LeaseGrant, LeaseRole, LeaseView, DEFAULT_CANCEL_GRACE_MS,
    DEFAULT_TUI_MAX_RUNTIME_MS,
};
pub use process::{ManagedProcess, ProcessExit, ProcessSpec, StdinMode, Stream};
pub use pty::{PtyEvent, PtyFrame, PtySession, PtySpec};
pub use session::{
    InteractionMode, SessionManager, SessionOutput, SessionSpec, SessionState, SessionView,
};
pub use token::{
    HostPermission, SessionScope, SessionTokenClaims, SessionTokenIssuer, SessionTokenVerifier,
    TokenError,
};
pub use webproxy::{BrowserGrantView, WebProxyManager, WebProxySpec, WebProxyView};

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

/// REST 建会话默认允许的 provider（与 Phase R-1 第一轮 8 款主流 + 通用 ACP / Shell 对齐）。
pub const DEFAULT_ALLOWED_PROVIDERS: &[&str] = &[
    "opencode",
    "deepseek-harness",
    "claude-code",
    "codex",
    "gemini-cli",
    "pi",
    "qwen-code",
    "cursor-agent",
    "acp",
    "shell",
];

/// Host 运行时配置。
#[derive(Clone, Debug)]
pub struct HostConfig {
    /// 实例 ID（Phase F 多实例复用同一键；默认 `default`）。
    pub instance_id: String,
    /// 节点 data_dir（会话元数据、token 密钥）。
    pub data_dir: PathBuf,
    /// 控制租约时长。
    pub lease_ttl_ms: u64,
    /// `LEASE_BOUND` 下租约过期后的取消宽限期（毫秒）。
    pub cancel_grace_ms: u64,
    /// 建会话时的默认失联策略。
    pub disconnect_policy: DisconnectPolicy,
    /// 默认最大任务时长（毫秒）；`None` = 不设上限。
    pub max_session_runtime_ms: Option<u64>,
    /// Session Token 默认有效期。
    pub token_ttl_ms: u64,
    /// 会话数上限。
    pub max_sessions: usize,
    /// 反代服务数上限。
    pub max_proxies: usize,
    /// REST 建会话允许的 provider 白名单（空 = 全部拒绝）。
    pub allowed_providers: Vec<String>,
    /// workspace / installDir / cwd 必须落在这些根目录内（空 = 全部拒绝）。
    /// 默认 = 用户主目录 + 临时目录 + data_dir + 节点当前目录；
    /// 可用 `MOBIHOP_HOST_WORKSPACE_ROOTS`（`;` 分隔）追加。
    pub workspace_roots: Vec<PathBuf>,
    /// **智能体会话默认环境变量**（D-P1-03）。
    ///
    /// 节点常以服务账户（Windows 上是 SYSTEM）运行，Agent CLI（opencode / pi /
    /// Codex 等）会因此找不到用户态的 HOME、凭据与配置目录，表现为
    /// 「进程起来了但永远不出结果」。节点配置里的
    /// `agent_session_env` / `agent_home` 会落到这里，在建会话时与请求里的
    /// 显式 env 合并（**请求里的显式值优先**）。
    pub session_env: BTreeMap<String, String>,
}

impl HostConfig {
    pub fn new(instance_id: impl Into<String>, data_dir: impl Into<PathBuf>) -> Self {
        let data_dir = data_dir.into();
        let mut workspace_roots = Vec::new();
        for key in ["MOBIHOP_HOME", "HOME", "USERPROFILE"] {
            if let Some(value) = std::env::var_os(key) {
                if !value.is_empty() {
                    workspace_roots.push(PathBuf::from(value));
                }
            }
        }
        if let Ok(extra) = std::env::var("MOBIHOP_HOST_WORKSPACE_ROOTS") {
            workspace_roots.extend(
                extra
                    .split(';')
                    .map(str::trim)
                    .filter(|part| !part.is_empty())
                    .map(PathBuf::from),
            );
        }
        workspace_roots.push(std::env::temp_dir());
        workspace_roots.push(data_dir.clone());
        if let Ok(cwd) = std::env::current_dir() {
            workspace_roots.push(cwd);
        }
        workspace_roots.sort();
        workspace_roots.dedup();
        Self {
            instance_id: instance_id.into(),
            data_dir,
            lease_ttl_ms: lease::DEFAULT_LEASE_TTL_MS,
            cancel_grace_ms: lease::DEFAULT_CANCEL_GRACE_MS,
            disconnect_policy: DisconnectPolicy::default(),
            max_session_runtime_ms: None,
            token_ttl_ms: token::DEFAULT_TTL_MS,
            max_sessions: session::MAX_SESSIONS,
            max_proxies: webproxy::MAX_PROXIES,
            allowed_providers: DEFAULT_ALLOWED_PROVIDERS
                .iter()
                .map(|p| (*p).to_string())
                .collect(),
            workspace_roots,
            session_env: BTreeMap::new(),
        }
    }

    /// 追加一个智能体会话默认环境变量（D-P1-03）。
    pub fn with_session_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.session_env.insert(key.into(), value.into());
        self
    }

    /// 追加一个允许的 workspace 根目录（D-P1-03）。
    pub fn with_workspace_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.workspace_roots.push(root.into());
        self
    }

    /// C-7：REST 建会话收口——provider 白名单 + workspace 根目录约束。
    ///
    /// 插件 manifest 的 `agent.process` / workspace 约束过去只作用于插件路径；
    /// 这里让 UI 的 `POST /host/sessions` 走同一套规则。路径先 canonicalize，
    /// 再用组件前缀比较（Windows 下不区分大小写由 canonicalize 归一化保证）。
    pub fn validate_session(&self, spec: &session::SessionSpec) -> HostResult<()> {
        self.validate_session_with_extra_provider(spec, false)
    }

    /// 同 [`Self::validate_session`]，允许由 `HarnessRegistry` 放行已启用的自定义 Harness。
    pub(crate) fn validate_session_with_extra_provider(
        &self,
        spec: &session::SessionSpec,
        allow_registered_custom: bool,
    ) -> HostResult<()> {
        spec.validate()?;
        // 任务书 §5.1：`safe_detached` 只允许有界后台运行。
        if spec.disconnect_policy == DisconnectPolicy::SafeDetached
            && spec
                .max_runtime_ms
                .or(self.max_session_runtime_ms)
                .is_none()
        {
            return Err(HostError::Invalid(
                "disconnectPolicy=safe_detached 必须给出 maxRuntimeMs（节点或请求任一层）".into(),
            ));
        }
        let provider = spec.provider.trim();
        let allowed =
            allow_registered_custom || self.allowed_providers.iter().any(|p| p == provider);
        if !allowed {
            return Err(HostError::Invalid(format!(
                "provider `{provider}` 不在 REST 建会话白名单中（允许: {}）",
                self.allowed_providers.join(", ")
            )));
        }
        let roots: Vec<PathBuf> = self
            .workspace_roots
            .iter()
            .filter_map(|root| root.canonicalize().ok())
            .collect();
        if roots.is_empty() {
            return Err(HostError::Invalid(
                "未配置有效的 workspace 根目录，拒绝创建会话".into(),
            ));
        }
        for (label, path) in [
            ("workspace", spec.workspace.as_deref()),
            ("installDir", spec.install_dir.as_deref()),
            ("cwd", spec.command.cwd.as_deref()),
        ] {
            let Some(path) = path else { continue };
            let canonical = path.canonicalize().map_err(|error| {
                HostError::Invalid(format!("{label} 无法解析为绝对路径: {error}"))
            })?;
            if canonical.parent().is_none() {
                return Err(HostError::Invalid(format!(
                    "{label} 不能直接是文件系统根目录: {}",
                    canonical.display()
                )));
            }
            if !roots.iter().any(|root| canonical.starts_with(root)) {
                return Err(HostError::Invalid(format!(
                    "{label} 不在允许的 workspace 根目录内: {}（允许: {}）",
                    canonical.display(),
                    roots
                        .iter()
                        .map(|root| root.display().to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                )));
            }
        }
        Ok(())
    }
}

/// Host 运行时：把六个子系统装配成单一注入点。
pub struct HostRuntime {
    config: HostConfig,
    /// E-3：改成 `Arc`，ACP 客户端要长期持有一份句柄。
    sessions: Arc<SessionManager>,
    leases: ControlLeases,
    issuer: SessionTokenIssuer,
    verifier: SessionTokenVerifier,
    webproxies: WebProxyManager,
    /// Phase R-1：本机智能体（Harness）注册中心（持久化到 `<data_dir>/harnesses.json`）。
    harnesses: Arc<HarnessRegistry>,
    /// E-3：ACP 客户端注册表（host 会话 id → 客户端 + Agent 侧会话 id）。
    acp: Arc<std::sync::Mutex<std::collections::HashMap<String, AcpEntry>>>,
}

/// E-3：某个 Host 会话上的 ACP 状态。
pub struct AcpEntry {
    /// 客户端（串行使用：同一会话的 prompt / cancel 不能并发）。
    pub client: Arc<tokio::sync::Mutex<crate::acp::AcpClient>>,
    /// Agent 侧会话 id（握手后才有）。
    pub acp_session_id: std::sync::Mutex<Option<String>>,
}

impl HostRuntime {
    /// 打开运行时（会话元数据恢复；token 密钥缺失时生成）。
    pub fn new(config: HostConfig) -> HostResult<Self> {
        let issuer =
            SessionTokenIssuer::load_or_generate(&config.data_dir, config.instance_id.clone())?;
        let verifier = issuer.verifier();
        let sessions = SessionManager::open(
            config.instance_id.clone(),
            &config.data_dir,
            config.max_sessions,
        )?;
        let leases = ControlLeases::new(config.lease_ttl_ms);
        let webproxies = WebProxyManager::new(config.max_proxies);
        let harnesses = Arc::new(HarnessRegistry::open(&config.data_dir)?);
        Ok(Self {
            config,
            sessions: Arc::new(sessions),
            leases,
            issuer,
            verifier,
            webproxies,
            harnesses,
            acp: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        })
    }

    /// 用调用方提供的签发器构造（测试 / 跨进程复用同一密钥时使用）。
    pub fn with_issuer(config: HostConfig, issuer: SessionTokenIssuer) -> HostResult<Self> {
        let verifier = issuer.verifier();
        let sessions = SessionManager::open(
            config.instance_id.clone(),
            &config.data_dir,
            config.max_sessions,
        )?;
        let leases = ControlLeases::new(config.lease_ttl_ms);
        let webproxies = WebProxyManager::new(config.max_proxies);
        let harnesses = Arc::new(HarnessRegistry::open(&config.data_dir)?);
        Ok(Self {
            config,
            sessions: Arc::new(sessions),
            leases,
            issuer,
            verifier,
            webproxies,
            harnesses,
            acp: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        })
    }

    pub fn config(&self) -> &HostConfig {
        &self.config
    }

    pub fn instance_id(&self) -> &str {
        &self.config.instance_id
    }

    pub fn sessions(&self) -> &SessionManager {
        &self.sessions
    }

    /// E-3：会话管理器共享句柄（ACP 客户端长期持有）。
    pub fn sessions_handle(&self) -> Arc<SessionManager> {
        self.sessions.clone()
    }

    /// E-3：ACP 注册表（host 会话 id → 客户端）。
    pub fn acp_entries(
        &self,
    ) -> Arc<std::sync::Mutex<std::collections::HashMap<String, AcpEntry>>> {
        self.acp.clone()
    }

    pub fn leases(&self) -> &ControlLeases {
        &self.leases
    }

    pub fn webproxies(&self) -> &WebProxyManager {
        &self.webproxies
    }

    /// Phase R-1：本机 Harness 注册中心。
    pub fn harnesses(&self) -> &HarnessRegistry {
        &self.harnesses
    }

    /// 校验会话规格：同时放行白名单内置 Provider 与已在注册中心启用的自定义 CLI Harness。
    pub fn validate_session(&self, spec: &session::SessionSpec) -> HostResult<()> {
        let allow_custom = self.harnesses.is_enabled_custom(spec.provider.trim());
        self.config
            .validate_session_with_extra_provider(spec, allow_custom)
    }

    pub fn verifier(&self) -> &SessionTokenVerifier {
        &self.verifier
    }

    /// 签发短期 Session Token。
    pub fn issue_token(&self, scope: &SessionScope) -> HostResult<String> {
        self.issue_token_with_ttl(scope, self.config.token_ttl_ms)
    }

    /// 指定 TTL 签发（端点可传入，服务端按 `MAX_TTL_MS` 截断）。
    pub fn issue_token_with_ttl(&self, scope: &SessionScope, ttl_ms: u64) -> HostResult<String> {
        self.issuer.issue(scope, ttl_ms, error::now_ms())
    }

    /// 校验 token + 权限位（失败原因进审计）。
    pub fn verify_token(
        &self,
        token: &str,
        session_id: &str,
        permission: HostPermission,
        now_ms: u64,
    ) -> Result<SessionTokenClaims, TokenError> {
        self.verifier
            .verify_permission(token, session_id, permission, now_ms)
    }

    /// R5 WebProxy 网关：校验 token + 权限位，会话 id 取自 token 载荷
    /// （签名覆盖载荷，伪造 sessionId 必然验签失败）。
    pub fn verify_webproxy_token(
        &self,
        token: &str,
        permission: HostPermission,
        now_ms: u64,
    ) -> Result<SessionTokenClaims, TokenError> {
        self.verifier.verify_webproxy(token, permission, now_ms)
    }

    /// Phase 2：WebProxy 网关校验并强制设备绑定（Mesh 网关按来源虚拟 IP 反查）。
    pub fn verify_webproxy_token_for_device(
        &self,
        token: &str,
        permission: HostPermission,
        device: Option<&str>,
        now_ms: u64,
    ) -> Result<SessionTokenClaims, TokenError> {
        let session_id = self.verifier.peek_session_id(token)?;
        self.verifier
            .verify_for_device_permission(token, &session_id, device, permission, now_ms)
    }

    /// 会话终止 / 删除时清理 ACP 条目、清空租约并撤销该会话已签发的 Session Token。
    pub fn forget_session(&self, session_id: &str) {
        self.acp
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(session_id);
        self.leases.drop_session(session_id);
        self.issuer.revoke_session(session_id);
    }

    /// 会话终止 / 过期 / 删除后的完整资源回收（P1-8②③）：
    /// 移除 ACP 客户端条目、停止 `owner_session_id` 匹配的 WebProxy 反代、
    /// 清理控制租约并撤销该会话的 Session Token。
    ///
    /// 供 REST 终止、watchdog 过期/最大运行时长处置及自然退出路径统一调用。
    pub async fn cleanup_session_resources(&self, session_id: &str) {
        self.forget_session(session_id);
        let proxy_ids: Vec<String> = self
            .webproxies
            .list()
            .into_iter()
            .filter(|proxy| proxy.owner_session_id.as_deref() == Some(session_id))
            .map(|proxy| proxy.id)
            .collect();
        for proxy_id in proxy_ids {
            if let Err(err) = self.webproxies.stop(&proxy_id).await {
                tracing::debug!(proxy_id = %proxy_id, error = %err, "回收会话反代时已停止或失败");
            }
        }
    }

    /// 回收空闲超过 `idle_ms` 未活动的 WebProxy 反代（P1-8②：供周期任务调用
    /// `WebProxyManager::stop_idle`，默认可传 `webproxy::IDLE_TIMEOUT_MS`）。
    pub async fn stop_idle_webproxies(&self, idle_ms: u64) -> Vec<WebProxyView> {
        self.webproxies.stop_idle(idle_ms).await
    }

    /// Phase 2：立即撤销某会话全部 Session Token（不终止会话）。
    pub fn revoke_session_tokens(&self, session_id: &str) {
        self.issuer.revoke_session(session_id);
    }

    /// Phase 2：解除会话级撤销（已签发 nonce 仍保持撤销）。
    pub fn unrevoke_session_tokens(&self, session_id: &str) -> bool {
        self.issuer.revocations().unrevoke_session(session_id)
    }

    /// Phase 2：按 nonce 撤销单个 Session Token。
    pub fn revoke_token_nonce(&self, nonce: &str) {
        self.issuer.revoke_nonce(nonce);
    }

    /// Phase 2：会话是否处于撤销态。
    pub fn is_session_tokens_revoked(&self, session_id: &str) -> bool {
        self.issuer.revocations().is_session_revoked(session_id)
    }

    /// Phase 2：复查既有 claims 是否仍有效（过期 / 撤销）。
    pub fn verify_claims_live(
        &self,
        claims: &SessionTokenClaims,
        now_ms: u64,
    ) -> Result<(), TokenError> {
        self.verifier.verify_claims_live(claims, now_ms)
    }

    /// Phase 2：校验 token + 设备绑定 + 权限位。
    pub fn verify_token_for_device(
        &self,
        token: &str,
        session_id: &str,
        device: Option<&str>,
        permission: HostPermission,
        now_ms: u64,
    ) -> Result<SessionTokenClaims, TokenError> {
        self.verifier
            .verify_for_device_permission(token, session_id, device, permission, now_ms)
    }
}

/// 随机 hex（`bytes` 字节 → `2*bytes` 字符）。
pub(crate) fn random_hex(bytes: usize) -> String {
    use rand::RngCore;
    let mut buf = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    let mut out = String::with_capacity(bytes * 2);
    for b in buf {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// 测试 / 示例用的临时目录（不引入 `tempfile` 依赖）。
pub mod test_support {
    use std::path::{Path, PathBuf};

    pub struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        pub fn new(prefix: &str) -> Self {
            let mut path = std::env::temp_dir();
            path.push(format!(
                "mobihop-host-{prefix}-{}-{}",
                std::process::id(),
                super::random_hex(6)
            ));
            std::fs::create_dir_all(&path).expect("创建临时目录失败");
            Self { path }
        }

        pub fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_assembles_subsystems() {
        let dir = test_support::TempDir::new("runtime");
        let runtime = HostRuntime::new(HostConfig::new("inst-x", dir.path())).unwrap();
        assert_eq!(runtime.instance_id(), "inst-x");
        assert!(runtime.sessions().list().is_empty());
        let token = runtime
            .issue_token(&SessionScope {
                session_id: "inst-x:ses-1".into(),
                device_id: Some("d1".into()),
                permissions: vec![HostPermission::TerminalRead],
            })
            .unwrap();
        let claims = runtime
            .verify_token(
                &token,
                "inst-x:ses-1",
                HostPermission::TerminalRead,
                error::now_ms(),
            )
            .unwrap();
        assert_eq!(claims.session_id, "inst-x:ses-1");
        // 跨会话复用被拒。
        assert_eq!(
            runtime
                .verify_token(
                    &token,
                    "inst-x:ses-2",
                    HostPermission::TerminalRead,
                    error::now_ms()
                )
                .unwrap_err(),
            TokenError::WrongSession
        );
    }

    #[test]
    fn rest_session_validation_enforces_provider_and_workspace() {
        let dir = test_support::TempDir::new("validate");
        let config = HostConfig {
            workspace_roots: vec![dir.path().to_path_buf()],
            ..HostConfig::new("inst-v", dir.path())
        };
        let mut spec = session::SessionSpec {
            provider: "shell".into(),
            install_dir: None,
            workspace: Some(dir.path().to_path_buf()),
            interaction: InteractionMode::Headless,
            command: ProcessSpec {
                argv: vec!["cmd".into(), "/C".into(), "echo".into()],
                cwd: Some(dir.path().to_path_buf()),
                env: Default::default(),
                stdin_mode: Default::default(),
            },
            cols: None,
            rows: None,
            disconnect_policy: Default::default(),
            max_runtime_ms: None,
        };
        config
            .validate_session(&spec)
            .expect("允许的 provider 与根目录应通过");

        spec.provider = "unknown-agent".into();
        let err = config.validate_session(&spec).unwrap_err().to_string();
        assert!(err.contains("白名单"), "应拒绝未知 provider: {err}");

        spec.provider = "shell".into();
        spec.workspace = Some(std::env::temp_dir());
        spec.command.cwd = None;
        let err = config.validate_session(&spec).unwrap_err().to_string();
        assert!(
            err.contains("workspace 根目录"),
            "应拒绝根目录外 workspace: {err}"
        );
    }

    #[test]
    fn random_hex_is_unique() {
        assert_ne!(random_hex(8), random_hex(8));
        assert_eq!(random_hex(8).len(), 16);
    }

    /// D-P1-03：节点配置里的「智能体会话环境」能落到 Host 配置里。
    #[test]
    fn session_env_and_workspace_root_are_configurable() {
        let dir = test_support::TempDir::new("session-env");
        let config = HostConfig::new("inst-env", dir.path())
            .with_session_env("HOME", "/home/tester")
            .with_session_env("OPENCODE_API_KEY", "secret")
            .with_workspace_root("/home/tester");
        assert_eq!(
            config.session_env.get("HOME").map(String::as_str),
            Some("/home/tester")
        );
        assert!(config
            .workspace_roots
            .iter()
            .any(|root| root == std::path::Path::new("/home/tester")));
    }

    /// 任务书 §5.1：`safe_detached` 必须有界（最大运行时长）。
    #[test]
    fn safe_detached_requires_bounded_runtime() {
        let dir = test_support::TempDir::new("validate-detach");
        let config = HostConfig {
            workspace_roots: vec![dir.path().to_path_buf()],
            ..HostConfig::new("inst-detach", dir.path())
        };
        let mut spec = session::SessionSpec {
            provider: "shell".into(),
            install_dir: None,
            workspace: Some(dir.path().to_path_buf()),
            interaction: InteractionMode::Headless,
            command: ProcessSpec {
                argv: vec!["cmd".into(), "/C".into(), "echo".into()],
                cwd: Some(dir.path().to_path_buf()),
                env: Default::default(),
                stdin_mode: Default::default(),
            },
            cols: None,
            rows: None,
            disconnect_policy: DisconnectPolicy::SafeDetached,
            max_runtime_ms: None,
        };
        let err = config.validate_session(&spec).unwrap_err().to_string();
        assert!(err.contains("maxRuntimeMs"), "应要求有界运行时长: {err}");

        spec.max_runtime_ms = Some(60_000);
        config
            .validate_session(&spec)
            .expect("给出 maxRuntimeMs 后应通过");
    }

    #[tokio::test]
    async fn cleanup_session_resources_removes_acp_proxies_leases_and_tokens() {
        let dir = crate::test_support::TempDir::new("runtime-cleanup");
        let runtime = HostRuntime::new(HostConfig::new("inst-clean", dir.path())).unwrap();
        let spec = session::SessionSpec {
            provider: "shell".into(),
            install_dir: None,
            workspace: Some(dir.path().to_path_buf()),
            interaction: InteractionMode::Headless,
            command: process::ProcessSpec {
                argv: if cfg!(windows) {
                    vec![
                        "cmd".into(),
                        "/C".into(),
                        "ping -n 30 127.0.0.1 > nul".into(),
                    ]
                } else {
                    vec!["sh".into(), "-c".into(), "sleep 30".into()]
                },
                cwd: None,
                env: Default::default(),
                stdin_mode: Default::default(),
            },
            cols: None,
            rows: None,
            disconnect_policy: DisconnectPolicy::default(),
            max_runtime_ms: None,
        };
        let view = runtime.sessions().create(&spec).unwrap();
        let sid = view.id.clone();

        runtime.sessions().attach(&sid).unwrap();
        runtime
            .leases()
            .claim(&sid, "holder-1", crate::error::now_ms())
            .unwrap();
        let token = runtime
            .issue_token(&SessionScope {
                session_id: sid.clone(),
                device_id: None,
                permissions: vec![HostPermission::TerminalRead],
            })
            .unwrap();
        {
            let mut acp = runtime.acp.lock().unwrap();
            acp.insert(
                sid.clone(),
                AcpEntry {
                    client: Arc::new(tokio::sync::Mutex::new(
                        crate::acp::AcpClient::new(runtime.sessions_handle(), sid.clone()).unwrap(),
                    )),
                    acp_session_id: std::sync::Mutex::new(None),
                },
            );
        }
        let proxy = runtime
            .webproxies()
            .start_with_owner(
                &webproxy::WebProxySpec {
                    target: "http://127.0.0.1:9".into(),
                    label: Some("owned".into()),
                },
                Some(&sid),
            )
            .await
            .unwrap();
        assert_eq!(runtime.webproxies().list().len(), 1);

        runtime.sessions().terminate(&sid).expect("终止会话");
        runtime.cleanup_session_resources(&sid).await;

        assert!(!runtime.acp.lock().unwrap().contains_key(&sid));
        assert!(runtime
            .leases()
            .view(&sid, crate::error::now_ms())
            .controller
            .is_none());
        assert!(runtime
            .verify_token(
                &token,
                &sid,
                HostPermission::TerminalRead,
                crate::error::now_ms()
            )
            .is_err());
        assert!(
            runtime.webproxies().list().is_empty(),
            "归属该会话的反代 {proxy:?} 必须被停止"
        );
    }
}
