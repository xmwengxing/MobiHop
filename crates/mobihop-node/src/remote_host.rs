//! Phase R-2（ADR-0025）：节点侧跨设备远程智能体装配。
//!
//! 两侧实现统一收口在本模块：
//! 1. [`NodeHarnessHost`]（被控端）：实现 [`mobihop_agent::remote::RemoteHarnessHost`]，
//!    为 `0x07` 的 `harnesses/list` / `sessions/create` / `sessions/action` 提供零信任后端；
//! 2. [`NodeRemoteHostBackend`]（控制端）：实现 [`mhop_rpc::host_mesh::RemoteHostBackend`]，
//!    供本机 `/api/v1/host/remote/*` 发现对端、建会话并桥接远程终端 WebSocket。

use std::net::IpAddr;
#[cfg(feature = "agent")]
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use mhop_rpc::host_mesh::{
    RemoteGatewayTarget, RemoteHostBackend, RemotePeerHarnesses, RemotePeerView,
    RemoteWebOpenResolved,
};
use mhop_rpc::server::NodeView;
#[cfg(feature = "agent")]
use mobihop_agent::remote::{
    RemoteCreatedSession, RemoteHarnessDirectory, RemoteHarnessHost, RemoteHarnessSummary,
    RemoteSessionActionParams, RemoteSessionCreateParams, RemoteSessionSummary,
    RemoteWebOpenParams, RemoteWebOpened,
};
#[cfg(not(feature = "agent"))]
use mobihop_agent::remote::{
    RemoteCreatedSession, RemoteSessionActionParams, RemoteSessionCreateParams,
    RemoteSessionSummary, RemoteWebOpenParams,
};
use mobihop_agent::transport::DataPlaneTransport;
#[cfg(feature = "agent")]
use mobihop_host::{
    DisconnectPolicy, HarnessKind, HarnessView, HostRuntime, InteractionMode, ProcessSpec,
    SessionSpec, SessionState, SessionView, ShareScope, StdinMode, WebAccessMode,
    DEFAULT_TUI_MAX_RUNTIME_MS,
};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 被控端跨设备 Harness / 会话宿主。
#[cfg(feature = "agent")]
pub struct NodeHarnessHost {
    runtime: Arc<HostRuntime>,
    mesh_gateway_port: Arc<AtomicU16>,
    /// 远端创建的会话归属（`session_id` -> 创建者 `caller_node_id`）。
    /// 用于阻止同网陌生设备对本机会话或他人会话自助 `claim` 抢占控制权。
    session_owners: Arc<std::sync::Mutex<std::collections::HashMap<String, String>>>,
    /// WebUI 反代使用引用集合（key = `session_id` / 外部反代 `owner_id`，value = 持有引用的调用方集合）。
    /// 任一调用方关闭只移除自身引用，仍有其它引用时绝不误杀共享反代。
    web_refs:
        std::sync::Mutex<std::collections::HashMap<String, std::collections::HashSet<String>>>,
    /// 托管 WebUI 捕获到的首个导航路径（可含一次性的 `?password=...` 引导参数）。
    /// 复用已有 WebUI 会话时必须再次返回同一入口，否则 OpenCode 等带启动凭据的 UI 会因缺凭据 401。
    web_launch_paths: std::sync::Mutex<std::collections::HashMap<String, String>>,
    /// 额外禁止作为回环反代目标的端口（本机控制 API 实际监听端口等）。
    extra_blocked_ports: std::collections::BTreeSet<u16>,
}

#[cfg(feature = "agent")]
impl NodeHarnessHost {
    pub fn new(runtime: Arc<HostRuntime>, mesh_gateway_port: Arc<AtomicU16>) -> Self {
        Self {
            runtime,
            mesh_gateway_port,
            session_owners: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            web_refs: std::sync::Mutex::new(std::collections::HashMap::new()),
            web_launch_paths: std::sync::Mutex::new(std::collections::HashMap::new()),
            extra_blocked_ports: std::collections::BTreeSet::new(),
        }
    }

    /// 注入本机控制 API 等额外禁止反代的端口（SSRF 黑名单）。
    pub fn with_extra_blocked_ports(mut self, ports: impl IntoIterator<Item = u16>) -> Self {
        self.extra_blocked_ports.extend(ports);
        self
    }

    /// 注入与 `NodeRemoteTokenIssuer` 共享的远端会话创建者表。
    pub fn with_shared_session_owners(
        mut self,
        owners: Arc<std::sync::Mutex<std::collections::HashMap<String, String>>>,
    ) -> Self {
        self.session_owners = owners;
        self
    }

    fn active_gateway_port(&self) -> Option<u16> {
        let port = self.mesh_gateway_port.load(Ordering::Relaxed);
        (port != 0).then_some(port)
    }

    /// 判断端口是否为禁止代理的本机敏感端口（即便落在 harness `default_ports` 内也拒绝）。
    fn is_forbidden_web_port(&self, port: u16) -> bool {
        if port == 0 || port == 19900 {
            // 19900 为默认控制 API 端口，即使配置改走也永远屏蔽回落。
            return true;
        }
        if self.extra_blocked_ports.contains(&port) {
            return true;
        }
        if self.active_gateway_port() == Some(port) {
            return true;
        }
        self.runtime
            .webproxies()
            .list()
            .iter()
            .any(|p| p.port == port)
    }

    /// 校验并规范化回环目标 URL：`localhost` 先解析确认全部为回环地址，再改写为 IP 字面量
    /// （绝不把 `"localhost"` 字符串交给 WebProxy 在连接时再次解析，防 hosts/DNS 重绑定）。
    fn normalize_loopback_target(
        &self,
        raw: &str,
        allowed_ports: &[u16],
        label: &str,
        enforce_allowlist: bool,
    ) -> Result<String, String> {
        let port =
            parse_loopback_http_port(raw).map_err(|e| format!("{label} 目标地址不受允许: {e}"))?;
        if self.is_forbidden_web_port(port) {
            return Err(format!(
                "{label} 目标端口 {port} 属于本机控制面 / 网关 / 反代保留端口，禁止代理"
            ));
        }
        if enforce_allowlist && (allowed_ports.is_empty() || !allowed_ports.contains(&port)) {
            return Err(format!(
                "{label} 目标端口 {port} 不在允许的默认端口白名单内"
            ));
        }
        let trimmed = raw.trim();
        let authority = trimmed
            .split_once("://")
            .map(|(_, rest)| rest)
            .unwrap_or(trimmed)
            .split(['/', '?', '#'])
            .next()
            .unwrap_or("");
        let host = if let Some(after) = authority.strip_prefix('[') {
            after.split_once(']').map(|(h, _)| h).unwrap_or(after)
        } else {
            authority.split(':').next().unwrap_or(authority)
        };
        let host_lower = host.to_ascii_lowercase();
        let literal_host = if host_lower == "localhost" {
            use std::net::ToSocketAddrs;
            let addrs: Vec<std::net::SocketAddr> = (host, port)
                .to_socket_addrs()
                .map_err(|e| format!("{label} localhost 解析失败，拒绝代理: {e}"))?
                .collect();
            if addrs.is_empty() || !addrs.iter().all(|a| a.ip().is_loopback()) {
                return Err(format!(
                    "{label} localhost 解析结果包含非回环地址，拒绝代理"
                ));
            }
            if addrs.iter().any(|a| a.is_ipv4()) {
                "127.0.0.1".to_string()
            } else {
                "[::1]".to_string()
            }
        } else if host_lower.contains(':') {
            "[::1]".to_string()
        } else if host_lower.parse::<std::net::Ipv4Addr>().is_ok() {
            "127.0.0.1".to_string()
        } else {
            return Err(format!("{label} 目标主机不是本机回环字面量"));
        };
        // WebProxy 仅支持 http 目标：统一输出 http + 回环 IP 字面量 URL。
        Ok(format!("http://{literal_host}:{port}"))
    }

    fn add_web_ref(&self, key: &str, caller_node_id: &str) {
        self.web_refs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(key.to_string())
            .or_default()
            .insert(caller_node_id.to_string());
    }
}

#[cfg(feature = "agent")]
impl RemoteHarnessHost for NodeHarnessHost {
    fn list_shared(&self) -> RemoteHarnessDirectory {
        let allowed = self.runtime.config().allowed_providers.as_slice();
        let harnesses = self
            .runtime
            .harnesses()
            .list_shared(allowed)
            .into_iter()
            .map(harness_view_to_summary)
            .collect();
        RemoteHarnessDirectory {
            harnesses,
            mesh_gateway_port: self.active_gateway_port(),
        }
    }

    fn create_session(
        &self,
        caller_node_id: &str,
        params: &RemoteSessionCreateParams,
    ) -> Result<RemoteCreatedSession, String> {
        let allowed = self.runtime.config().allowed_providers.as_slice();
        let harness = self
            .runtime
            .harnesses()
            .get(&params.harness_id, allowed)
            .ok_or_else(|| format!("未找到目标智能体 `{}`", params.harness_id))?;
        if !harness.enabled || !harness.allowed {
            return Err(format!("智能体 `{}` 未启用或不在白名单内", harness.id));
        }
        if harness.share_scope != ShareScope::MeshShared {
            return Err(format!(
                "智能体 `{}` 仅限本机使用（未开启组网共享）",
                harness.id
            ));
        }

        let mode = params.mode.trim().to_ascii_lowercase();
        if mode != "tui" && mode != "web" {
            return Err(format!(
                "不支持的会话模式 `{}`（可选 tui / web）",
                params.mode
            ));
        }

        let (interaction, raw_argv) = match mode.as_str() {
            "tui" => {
                if !harness.capabilities.tui || harness.tui_argv.is_empty() {
                    return Err(format!("智能体 `{}` 不支持 TUI 终端模式", harness.label));
                }
                (InteractionMode::Interactive, harness.tui_argv.clone())
            }
            "web" => {
                if harness.kind == HarnessKind::ExternalWeb {
                    return Err(format!(
                        "外部 WebUI `{}` 无需创建新进程，请直接通过 Web 入口连接",
                        harness.label
                    ));
                }
                if !harness.capabilities.native_web_ui || harness.web_argv.is_empty() {
                    return Err(format!("智能体 `{}` 不支持托管 WebUI 模式", harness.label));
                }
                (InteractionMode::Headless, harness.web_argv.clone())
            }
            _ => unreachable!(),
        };

        // 结合用户态目录解析首参数并补齐 PATH/用户目录，避免 Windows 服务账户下因 PATH 缺失拉不起用户安装的 CLI。
        let argv = mobihop_host::harness::resolve_harness_argv(
            &raw_argv,
            &harness.id,
            self.runtime.config(),
        );
        let resolved_bin = argv.first().map(std::path::Path::new);
        let session_env =
            mobihop_host::harness::enriched_session_env(self.runtime.config(), resolved_bin);

        let workspace = params
            .workspace
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| harness.default_workspace.clone());

        // ADR-0025（D4）：远程 TUI 会话默认断线保活（SafeDetached + 12 小时上限）。
        let max_runtime_ms = params
            .max_runtime_ms
            .or(self.runtime.config().max_session_runtime_ms)
            .or(Some(DEFAULT_TUI_MAX_RUNTIME_MS));

        let spec = SessionSpec {
            provider: harness.id.clone(),
            install_dir: None,
            workspace: workspace.as_deref().map(Into::into),
            interaction,
            command: ProcessSpec {
                argv,
                cwd: workspace.as_deref().map(Into::into),
                env: session_env,
                stdin_mode: if interaction == InteractionMode::Interactive {
                    StdinMode::Piped
                } else {
                    StdinMode::Null
                },
            },
            cols: params.cols,
            rows: params.rows,
            disconnect_policy: DisconnectPolicy::SafeDetached,
            max_runtime_ms,
        };

        self.runtime
            .validate_session(&spec)
            .map_err(|e| e.to_string())?;
        let view = self
            .runtime
            .sessions()
            .create(&spec)
            .map_err(|e| e.to_string())?;

        // 发起设备默认立即成为控制者，省去手工「申请控制」。
        let _ = self
            .runtime
            .leases()
            .claim(&view.id, caller_node_id, now_ms());
        self.session_owners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(view.id.clone(), caller_node_id.to_string());

        Ok(RemoteCreatedSession {
            session: session_view_to_summary(view),
            mesh_gateway_port: self.active_gateway_port(),
            proxy_id: None,
            launch_path: None,
            session_token: None,
            session_token_expires_in_ms: None,
        })
    }

    fn session_action(
        &self,
        caller_node_id: &str,
        params: &RemoteSessionActionParams,
    ) -> Result<RemoteSessionSummary, String> {
        // P0-3：持有者身份只认经 Noise 认证的调用方 `caller_node_id`，**忽略**请求体自报的
        // `holder`（否则远端可冒充任何设备抢占/授予/释放他人的会话控制权）。
        let holder = caller_node_id;
        let _ = &params.holder;
        let now = now_ms();
        let id = params.session_id.as_str();
        // P0-3：远端会话操作严格限定于 MeshShared 会话；非共享或已禁用 Harness 一律拒绝。
        let session_view = self.runtime.sessions().get(id).map_err(|e| e.to_string())?;
        let allowed_providers = self.runtime.config().allowed_providers.clone();
        let harness = self
            .runtime
            .harnesses()
            .get(&session_view.provider, &allowed_providers)
            .ok_or_else(|| {
                format!(
                    "会话所属智能体 `{}` 不在本机白名单内",
                    session_view.provider
                )
            })?;
        if !harness.enabled || !harness.allowed || harness.share_scope != ShareScope::MeshShared {
            return Err(format!(
                "智能体 `{}` 未开启组网共享（或非本机白名单），拒绝远端会话操作",
                harness.id
            ));
        }
        let owner = self
            .session_owners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .cloned();
        let controller = self.runtime.leases().view(id, now).controller;
        // claim：仅会话创建者（租约过期后可收回）或当前控制器本人（幂等）可申请/获取控制权；
        // 无 `session_owners` 记录的本机控制台会话只允许当前控制器幂等 claim，陌生远端不能自助抢占。
        let check_claim_allowed = || -> Result<(), String> {
            if controller.as_deref() == Some(holder) || owner.as_deref() == Some(holder) {
                Ok(())
            } else {
                Err("仅会话创建者或当前控制器可申请/获取会话控制权".to_string())
            }
        };
        let view = match params.action.as_str() {
            "claim" => {
                check_claim_allowed()?;
                self.runtime
                    .leases()
                    .claim(id, holder, now)
                    .map_err(|e| e.to_string())?;
                let mut current = self.runtime.sessions().get(id).map_err(|e| e.to_string())?;
                if current.state == SessionState::Suspended {
                    current = self
                        .runtime
                        .sessions()
                        .resume(id)
                        .map_err(|e| e.to_string())?;
                }
                current
            }
            "observe" => {
                self.runtime
                    .leases()
                    .observe(id, holder, now)
                    .map_err(|e| e.to_string())?;
                self.runtime.sessions().get(id).map_err(|e| e.to_string())?
            }
            "request-control" => {
                if owner.as_deref() != Some(holder) && controller.as_deref() != Some(holder) {
                    return Err("非会话创建者/控制器不能向该会话请求控制权".to_string());
                }
                self.runtime
                    .leases()
                    .request_control(id, holder, now)
                    .map_err(|e| e.to_string())?;
                self.runtime.sessions().get(id).map_err(|e| e.to_string())?
            }
            "grant-control" => {
                let to = params
                    .to
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "grant-control 缺少目标持有者 to".to_string())?;
                // 仅当前控制器本人可转移；目标只能是会话创建者（归还给归属方）或控制器自己。
                if controller.as_deref() != Some(holder) {
                    return Err("仅当前会话控制器可以授予控制权".to_string());
                }
                if to != holder && owner.as_deref() != Some(to) {
                    return Err(
                        "grant-control 只能把控制权交还给会话创建者，拒绝转给第三方".to_string()
                    );
                }
                self.runtime
                    .leases()
                    .grant_control(id, holder, to, now)
                    .map_err(|e| e.to_string())?;
                self.runtime.sessions().get(id).map_err(|e| e.to_string())?
            }
            "interrupt" => {
                self.runtime
                    .leases()
                    .authorize_input(id, holder, now)
                    .map_err(|e| e.to_string())?;
                let sessions = self.runtime.sessions_handle();
                let owned_id = id.to_string();
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(async move {
                        let _ = sessions.interrupt(&owned_id).await;
                    });
                }
                self.runtime.sessions().get(id).map_err(|e| e.to_string())?
            }
            "terminate" => {
                // P0-3：终止会话属于破坏性控制，必须持有该会话的控制权（不能靠伪造 holder 绕过）。
                self.runtime
                    .leases()
                    .authorize_input(id, holder, now)
                    .map_err(|e| e.to_string())?;
                let view = self
                    .runtime
                    .sessions()
                    .terminate(id)
                    .map_err(|e| e.to_string())?;
                self.runtime.forget_session(id);
                // 托管 WebUI 会话终止后同步回收其绑定反代，避免孤儿监听与端口泄漏。
                self.stop_owned_proxies(id);
                self.session_owners
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(id);
                self.web_refs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(id);
                self.web_launch_paths
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(id);
                view
            }
            other => return Err(format!("不支持的远程会话动作 `{other}`")),
        };
        Ok(session_view_to_summary(view))
    }

    fn open_web(
        &self,
        caller_node_id: &str,
        params: &RemoteWebOpenParams,
    ) -> Result<RemoteWebOpened, String> {
        let allowed = self.runtime.config().allowed_providers.as_slice();
        let harness = self
            .runtime
            .harnesses()
            .get(&params.harness_id, allowed)
            .ok_or_else(|| format!("未找到目标智能体 `{}`", params.harness_id))?;
        if !harness.enabled || !harness.allowed {
            return Err(format!("智能体 `{}` 未启用或不在白名单内", harness.id));
        }
        if harness.share_scope != ShareScope::MeshShared {
            return Err(format!(
                "智能体 `{}` 仅限本机使用（未开启组网共享）",
                harness.id
            ));
        }
        if !harness.capabilities.native_web_ui {
            return Err(format!("智能体 `{}` 不支持 WebUI 模式", harness.label));
        }

        let cookie_isolated = harness
            .web_profile
            .as_ref()
            .map(|p| p.requires_cookie_isolation)
            .unwrap_or(true);

        let allowed_ports = harness
            .web_profile
            .as_ref()
            .map(|p| p.default_ports.clone())
            .unwrap_or_default();

        // 1) 外部 WebUI：MeshDirect 直接返回直连端口；Tunnel 在本机登记回环反代。
        if let Some(ext) = &harness.external_web {
            let launch_path = params
                .launch_path
                .clone()
                .or_else(|| ext.launch_path.clone())
                .unwrap_or_else(|| "/".into());
            if ext.access_mode == WebAccessMode::MeshDirect {
                let direct_port = parse_url_port(&ext.url)
                    .ok_or_else(|| format!("外部 WebUI `{}` 缺少有效端口", harness.label))?;
                return Ok(RemoteWebOpened {
                    access_mode: "mesh_direct".into(),
                    session_id: format!("extweb:{}", harness.id),
                    proxy_id: None,
                    mesh_gateway_port: self.active_gateway_port(),
                    direct_port: Some(direct_port),
                    launch_path,
                    cookie_isolated: false,
                    session_token: None,
                    session_token_expires_in_ms: None,
                });
            }
            // P0-3（SSRF）：Tunnel 反代目标必须是回环地址字面量，且端口受白名单约束：
            // - 配置了 `default_ports`：严格按 `default_ports` 校验；
            // - 未配置 `default_ports`（自定义 ExternalWeb）：目标 URL 本身即管理员配置的 `ext.url`，
            //   端口天然等于 `ext.url` 端口（不会引入第二个端口），同时仍强制过黑名单
            //   （控制 API / 网关 / 已登记反代监听端口一律拒绝）与回环字面量化。
            let target = if allowed_ports.is_empty() {
                self.normalize_loopback_target(&ext.url, &[], "外部 WebUI", false)?
            } else {
                self.normalize_loopback_target(&ext.url, &allowed_ports, "外部 WebUI", true)?
            };
            let gw_port = self.active_gateway_port().ok_or_else(|| {
                "本节点 Mesh Session 网关未启动，无法建立 WebUI 安全隧道".to_string()
            })?;
            let owner_id = format!("extweb:{}", harness.id);
            let proxy = ensure_loopback_proxy(&self.runtime, &target, &harness.label, &owner_id)?;
            self.add_web_ref(&owner_id, caller_node_id);
            return Ok(RemoteWebOpened {
                access_mode: "tunnel".into(),
                session_id: owner_id,
                proxy_id: Some(proxy.id),
                mesh_gateway_port: Some(gw_port),
                direct_port: None,
                launch_path,
                cookie_isolated,
                session_token: None,
                session_token_expires_in_ms: None,
            });
        }

        // 2) 托管 WebUI（如 OpenCode Web / DeepSeek Harness）：必须具备 Mesh Session 网关。
        let gw_port = self
            .active_gateway_port()
            .ok_or_else(|| "本节点 Mesh Session 网关未启动，无法建立 WebUI 安全隧道".to_string())?;

        // 若显式给了目标回环端口（已手动运行），直接附着并登记反代。
        // P0-3（SSRF）：只允许 harness 声明的 default_ports；白名单为空时必须拒绝任意端口。
        if let Some(port) = params.target_port {
            if allowed_ports.is_empty() || !allowed_ports.contains(&port) {
                return Err(format!(
                    "端口 {port} 不在 `{}` 允许的默认回环端口列表内",
                    harness.label
                ));
            }
            let target = self.normalize_loopback_target(
                &format!("http://127.0.0.1:{port}"),
                &allowed_ports,
                "远程 WebUI",
                true,
            )?;
            let owner_id = format!("extweb:{}:{port}", harness.id);
            let proxy = ensure_loopback_proxy(&self.runtime, &target, &harness.label, &owner_id)?;
            self.add_web_ref(&owner_id, caller_node_id);
            return Ok(RemoteWebOpened {
                access_mode: "tunnel".into(),
                session_id: owner_id,
                proxy_id: Some(proxy.id),
                mesh_gateway_port: Some(gw_port),
                direct_port: None,
                launch_path: params.launch_path.clone().unwrap_or_else(|| "/".into()),
                cookie_isolated,
                session_token: None,
                session_token_expires_in_ms: None,
            });
        }

        if harness.web_argv.is_empty() {
            return Err(format!("智能体 `{}` 未配置 WebUI 启动命令", harness.label));
        }
        let argv = mobihop_host::harness::resolve_harness_argv(
            &harness.web_argv,
            &harness.id,
            self.runtime.config(),
        );
        let resolved_bin = argv.first().map(std::path::Path::new);
        let session_env =
            mobihop_host::harness::enriched_session_env(self.runtime.config(), resolved_bin);
        let workspace = params
            .workspace
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| harness.default_workspace.clone());

        // P0-12：按 (harness_id, workspace) 复用存活且端口可达的托管 WebUI 会话与反代，
        // 避免重复打开反复拉起进程并快速耗尽 MAX_PROXIES。
        if let Some((existing, proxy)) =
            self.reusable_web_session(&harness.id, workspace.as_deref())
        {
            self.add_web_ref(&existing.id, caller_node_id);
            let remembered_launch_path = self
                .web_launch_paths
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&existing.id)
                .cloned();
            return Ok(RemoteWebOpened {
                access_mode: "tunnel".into(),
                session_id: existing.id,
                proxy_id: Some(proxy.id),
                mesh_gateway_port: Some(gw_port),
                direct_port: None,
                launch_path: params
                    .launch_path
                    .clone()
                    .or(remembered_launch_path)
                    .unwrap_or_else(|| "/".into()),
                cookie_isolated,
                session_token: None,
                session_token_expires_in_ms: None,
            });
        }

        let spec = SessionSpec {
            provider: harness.id.clone(),
            install_dir: None,
            workspace: workspace.as_deref().map(Into::into),
            interaction: InteractionMode::Headless,
            command: ProcessSpec {
                argv,
                cwd: workspace.as_deref().map(Into::into),
                env: session_env,
                stdin_mode: StdinMode::Null,
            },
            cols: None,
            rows: None,
            disconnect_policy: DisconnectPolicy::SafeDetached,
            max_runtime_ms: self
                .runtime
                .config()
                .max_session_runtime_ms
                .or(Some(DEFAULT_TUI_MAX_RUNTIME_MS)),
        };
        self.runtime
            .validate_session(&spec)
            .map_err(|e| e.to_string())?;
        let view = self
            .runtime
            .sessions()
            .create(&spec)
            .map_err(|e| e.to_string())?;
        // P0-12：失败路径（未捕获到地址 / 反代启动失败）必须终止刚拉起的新会话与反代，
        // 防止留下孤儿进程与端口泄漏。
        struct NewWebSessionGuard<'a> {
            runtime: &'a HostRuntime,
            id: String,
            armed: bool,
        }
        impl Drop for NewWebSessionGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    let _ = self.runtime.sessions().terminate(&self.id);
                    self.runtime.forget_session(&self.id);
                }
            }
        }
        let mut cleanup = NewWebSessionGuard {
            runtime: &self.runtime,
            id: view.id.clone(),
            armed: true,
        };

        let fallback_ports = harness
            .web_profile
            .as_ref()
            .map(|p| p.default_ports.clone())
            .unwrap_or_default();
        let captured = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(
                mobihop_host::web_capture::wait_for_web_launch(
                    self.runtime.sessions(),
                    &view.id,
                    &fallback_ports,
                    mobihop_host::web_capture::DEFAULT_WEB_LAUNCH_TIMEOUT,
                ),
            )
        })
        .ok_or_else(|| {
            format!(
                "已启动 `{}`（会话 {}），但在 {}s 内未捕获到本机回环 WebUI 地址",
                harness.label,
                view.id,
                mobihop_host::web_capture::DEFAULT_WEB_LAUNCH_TIMEOUT.as_secs()
            )
        })?;

        // 托管 WebUI 捕获到的可能是动态端口（不在 default_ports 内），允许捕获端口自身，
        // 但仍强制回环校验、localhost 字面量化与控制面/网关/反代监听端口黑名单。
        let target = self.normalize_loopback_target(
            &captured.target_origin,
            &fallback_ports,
            "托管 WebUI",
            false,
        )?;
        let proxy = ensure_loopback_proxy(&self.runtime, &target, &harness.label, &view.id)?;
        self.session_owners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(view.id.clone(), caller_node_id.to_string());
        self.add_web_ref(&view.id, caller_node_id);
        let launch_path = params
            .launch_path
            .clone()
            .unwrap_or_else(|| captured.launch_path.clone());
        self.web_launch_paths
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(view.id.clone(), launch_path.clone());
        cleanup.armed = false;
        Ok(RemoteWebOpened {
            access_mode: "tunnel".into(),
            session_id: view.id,
            proxy_id: Some(proxy.id),
            mesh_gateway_port: Some(gw_port),
            direct_port: None,
            launch_path,
            cookie_isolated,
            session_token: None,
            session_token_expires_in_ms: None,
        })
    }

    fn close_web(
        &self,
        caller_node_id: &str,
        params: &mobihop_agent::remote::RemoteWebCloseParams,
    ) -> Result<(), String> {
        let proxies = self.runtime.webproxies();
        let proxy = proxies
            .list()
            .into_iter()
            .find(|p| p.id == params.proxy_id)
            .ok_or_else(|| format!("反代服务不存在: {}", params.proxy_id))?;
        // 只允许回收属于该 owner 会话的反代，避免跨会话/跨设备误关他人的隧道。
        if proxy.owner_session_id.as_deref() != Some(params.session_id.as_str()) {
            return Err(format!(
                "反代 {} 不属于会话 {}",
                params.proxy_id, params.session_id
            ));
        }
        // 引用计数与归属校验：只释放调用方自己的引用；仍有其它引用时绝不停止共享反代。
        let ref_key = params.session_id.clone();
        {
            let mut refs_map = self.web_refs.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(refs) = refs_map.get_mut(&ref_key) {
                if !refs.contains(caller_node_id) {
                    if !refs.is_empty() {
                        return Err("非本人打开的远程反代引用，拒绝关闭".to_string());
                    }
                } else {
                    refs.remove(caller_node_id);
                }
                if !refs.is_empty() {
                    return Ok(());
                }
                refs_map.remove(&ref_key);
            } else {
                // 无远端引用记录：本机控制台自行打开的反代不允许远端误关；
                // 远端创建的托管会话也只允许其创建者关闭。
                let owners = self
                    .session_owners
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                match owners.get(&params.session_id) {
                    Some(owner) if owner == caller_node_id => {}
                    Some(_) => {
                        return Err("非本人创建的远程会话反代，拒绝关闭".to_string());
                    }
                    None => {
                        return Err("该反代非远端打开，拒绝远端关闭本机反代".to_string());
                    }
                }
            }
        }
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(proxies.stop(&params.proxy_id))
        })
        .map(|_| ())
        .map_err(|e| format!("回收远程 WebUI 反代失败: {e}"))?;
        self.web_launch_paths
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&params.session_id);
        Ok(())
    }
}

#[cfg(feature = "agent")]
impl NodeHarnessHost {
    /// 回收某会话名下的全部回环反代（托管 WebUI 终止会话时同步清理）。
    fn stop_owned_proxies(&self, owner_session_id: &str) {
        let proxies = self.runtime.webproxies();
        let ids: Vec<String> = proxies
            .list()
            .into_iter()
            .filter(|p| p.owner_session_id.as_deref() == Some(owner_session_id))
            .map(|p| p.id)
            .collect();
        if ids.is_empty() {
            return;
        }
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                for id in ids {
                    let _ = proxies.stop(&id).await;
                }
            })
        });
    }

    /// P0-12：查找可复用的托管 WebUI 会话：同 `(provider, workspace)`、仍活跃，
    /// 且已登记的关联反代目标端口可达。
    fn reusable_web_session(
        &self,
        harness_id: &str,
        workspace: Option<&str>,
    ) -> Option<(SessionView, mobihop_host::WebProxyView)> {
        let proxies = self.runtime.webproxies().list();
        for session in self.runtime.sessions().list() {
            if session.provider != harness_id || !session.state.is_active() {
                continue;
            }
            if session.workspace.as_deref() != workspace {
                continue;
            }
            let Some(proxy) = proxies
                .iter()
                .find(|p| p.owner_session_id.as_deref() == Some(session.id.as_str()))
            else {
                continue;
            };
            let Some(port) = parse_url_port(&proxy.target) else {
                continue;
            };
            let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
            if std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(300))
                .is_ok()
            {
                return Some((session, proxy.clone()));
            }
        }
        None
    }
}

/// P0-3（SSRF 防护）：解析并校验本机回环 HTTP(S) URL，返回端口。
///
/// 仅接受 `http://` / `https://`、无用户信息、主机为 `localhost` / `127.0.0.0/8` / `::1`。
#[cfg(any(feature = "agent", test))]
fn parse_loopback_http_port(raw: &str) -> Result<u16, String> {
    let trimmed = raw.trim();
    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| "缺少协议（仅支持 http/https）".to_string())?;
    let scheme = scheme.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "http" => 80u16,
        "https" => 443u16,
        _ => return Err(format!("不支持的协议 `{scheme}`（仅支持 http/https）")),
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err("缺少主机".to_string());
    }
    if authority.contains('@') {
        return Err("不允许在目标地址中包含用户信息".to_string());
    }
    let (host, port) = if let Some(after) = authority.strip_prefix('[') {
        let (h, tail) = after
            .split_once(']')
            .ok_or_else(|| "IPv6 地址格式无效".to_string())?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| format!("端口无效 `{p}`"))?,
            None if tail.is_empty() => default_port,
            None => return Err("IPv6 地址后缀非法".to_string()),
        };
        (h.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p.parse::<u16>().map_err(|_| format!("端口无效 `{p}`"))?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), default_port)
    };
    if port == 0 {
        return Err("端口不能为 0".to_string());
    }
    let host_lower = host.to_ascii_lowercase();
    let is_loopback = host_lower == "localhost"
        || host_lower == "::1"
        || host_lower
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.is_loopback());
    if !is_loopback {
        return Err(format!("目标主机 `{host}` 不是本机回环地址"));
    }
    Ok(port)
}

/// P0-3（SSRF 防护）：受远端触发的 WebUI 反代目标必须是本机回环 HTTP(S) URL，
/// 且端口必须落在 harness 的默认端口白名单内（白名单为空 ⇒ 拒绝，fail-closed）。
#[cfg(test)]
fn validate_loopback_web_target(
    target: &str,
    allowed_ports: &[u16],
    label: &str,
) -> Result<(), String> {
    let port =
        parse_loopback_http_port(target).map_err(|e| format!("{label} 目标地址不受允许: {e}"))?;
    if allowed_ports.is_empty() || !allowed_ports.contains(&port) {
        return Err(format!(
            "{label} 目标端口 {port} 不在允许的默认端口白名单内"
        ));
    }
    Ok(())
}

#[cfg(feature = "agent")]
fn ensure_loopback_proxy(
    runtime: &HostRuntime,
    target: &str,
    label: &str,
    owner_session_id: &str,
) -> Result<mobihop_host::WebProxyView, String> {
    let normalized = |s: &str| s.trim().trim_end_matches('/').to_string();
    if let Some(existing) = runtime
        .webproxies()
        .list()
        .into_iter()
        .find(|p| p.owner_session_id.as_deref() == Some(owner_session_id))
    {
        if normalized(&existing.target) == normalized(target) {
            return Ok(existing);
        }
        // 同一 owner 目标已变化：先停掉指向旧目标的反代，避免复用错目标。
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(runtime.webproxies().stop(&existing.id))
        })
        .map_err(|e| format!("回收目标已过期的本机回环反代失败: {e}"))?;
    }
    let spec = mobihop_host::WebProxySpec {
        target: target.to_string(),
        label: Some(label.to_string()),
    };
    tokio::task::block_in_place(|| {
        tokio::runtime::Handle::current().block_on(
            runtime
                .webproxies()
                .start_with_owner(&spec, Some(owner_session_id)),
        )
    })
    .map_err(|e| format!("启动本机回环反代失败: {e}"))
}

#[cfg(feature = "agent")]
fn harness_view_to_summary(h: HarnessView) -> RemoteHarnessSummary {
    let kind = match h.kind {
        HarnessKind::Builtin => "builtin",
        HarnessKind::CustomCli => "custom_cli",
        HarnessKind::ExternalWeb => "external_web",
    };
    let (web_access_mode, web_port, launch_path) = match &h.external_web {
        Some(web) => {
            let mode = match web.access_mode {
                WebAccessMode::Tunnel => "tunnel",
                WebAccessMode::MeshDirect => "mesh_direct",
            };
            let port = parse_url_port(&web.url);
            (Some(mode.to_string()), port, web.launch_path.clone())
        }
        None => {
            let mode = h.capabilities.native_web_ui.then(|| "tunnel".to_string());
            let port = h
                .web_profile
                .as_ref()
                .and_then(|p| p.default_ports.first().copied());
            (mode, port, None)
        }
    };
    let (installed, version, detected_web_ports) = match h.scan {
        Some(scan) => (Some(scan.installed), scan.version, scan.detected_web_ports),
        None => (None, None, Vec::new()),
    };
    RemoteHarnessSummary {
        id: h.id,
        label: h.label,
        kind: kind.into(),
        tui: h.capabilities.tui && !h.tui_argv.is_empty(),
        web_ui: h.capabilities.native_web_ui,
        web_access_mode,
        web_port,
        launch_path,
        default_workspace: h.default_workspace,
        installed,
        version,
        detected_web_ports,
        note: h.note,
    }
}

#[cfg(feature = "agent")]
fn parse_url_port(raw: &str) -> Option<u16> {
    let trimmed = raw.trim();
    let (scheme, rest) = trimmed.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let port_str = if let Some(after_bracket) = host_port.strip_prefix('[') {
        after_bracket.split_once("]:").map(|(_, p)| p)
    } else {
        host_port.rsplit_once(':').map(|(_, p)| p)
    };
    match port_str {
        Some(p) => p.parse::<u16>().ok(),
        None => match scheme.to_ascii_lowercase().as_str() {
            "http" => Some(80),
            "https" => Some(443),
            _ => None,
        },
    }
}

#[cfg(feature = "agent")]
fn session_view_to_summary(view: SessionView) -> RemoteSessionSummary {
    RemoteSessionSummary {
        id: view.id,
        provider: view.provider,
        state: view.state.as_str().to_string(),
        interaction: match view.interaction {
            InteractionMode::Interactive => "interactive".into(),
            InteractionMode::Headless => "headless".into(),
        },
        workspace: view.workspace,
        created_at_ms: view.created_at_ms,
        attachable: view.state.is_active(),
    }
}

/// 控制端跨设备远程智能体后端（走 `0x07` + Mesh 虚拟 IP）。
pub struct NodeRemoteHostBackend {
    transport: DataPlaneTransport,
    view: Arc<dyn NodeView>,
    self_id: String,
    /// Phase 2：缓存 `sessions/create` 合并签发的 SessionToken，避免终端连接再走一次 tokens/request。
    token_cache: std::sync::Mutex<std::collections::HashMap<String, CachedSessionToken>>,
}

struct CachedSessionToken {
    token: String,
    expires_at_ms: u64,
    ttl_ms: u64,
}

impl NodeRemoteHostBackend {
    pub fn new(transport: DataPlaneTransport, view: Arc<dyn NodeView>, self_id: String) -> Self {
        Self {
            transport,
            view,
            self_id,
            token_cache: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    fn token_cache_key(node_id: &str, session_id: &str, permissions: &[String]) -> String {
        format!("{node_id}|{session_id}|{}", permissions.join(","))
    }

    fn cache_token(
        &self,
        node_id: &str,
        session_id: &str,
        permissions: &[String],
        token: String,
        expires_in_ms: u64,
    ) {
        let now = now_ms();
        let key = Self::token_cache_key(node_id, session_id, permissions);
        let mut cache = self.token_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.retain(|_, v| v.expires_at_ms > now);
        cache.insert(
            key,
            CachedSessionToken {
                token,
                expires_at_ms: now.saturating_add(expires_in_ms),
                ttl_ms: expires_in_ms.max(1),
            },
        );
    }

    fn cached_token(
        &self,
        node_id: &str,
        session_id: &str,
        permissions: &[String],
    ) -> Option<(String, u64)> {
        let now = now_ms();
        let key = Self::token_cache_key(node_id, session_id, permissions);
        let cache = self.token_cache.lock().unwrap_or_else(|e| e.into_inner());
        let entry = cache.get(&key)?;
        let remaining = entry.expires_at_ms.saturating_sub(now);
        // 剩余寿命不足 25% 时重新申请，避免刚好在连接过程中过期。
        if remaining.saturating_mul(4) <= entry.ttl_ms {
            return None;
        }
        Some((entry.token.clone(), remaining))
    }

    async fn resolve_peer(&self, peer: &str) -> Result<ResolvedPeer, String> {
        let key = peer.trim();
        let descriptors = self.view.descriptors().await;
        for desc in descriptors {
            let node_id = desc.node_id.to_string();
            if node_id == self.self_id {
                continue;
            }
            let alias = desc
                .agent_capabilities
                .as_ref()
                .map(|c| c.node_alias.clone())
                .or_else(|| desc.alias.clone());
            let matched = node_id.eq_ignore_ascii_case(key)
                || alias
                    .as_deref()
                    .is_some_and(|a| a.eq_ignore_ascii_case(key));
            if matched {
                return Ok(ResolvedPeer {
                    node_id,
                    alias,
                    virtual_ipv4: desc.virtual_ipv4.map(|ip| ip.to_string()),
                });
            }
        }
        Err(format!(
            "未找到在线对端设备 `{peer}`（设备可能离线或未同网）"
        ))
    }
}

struct ResolvedPeer {
    node_id: String,
    alias: Option<String>,
    virtual_ipv4: Option<String>,
}

#[async_trait]
impl RemoteHostBackend for NodeRemoteHostBackend {
    async fn list_peers(&self) -> Vec<RemotePeerView> {
        const DISCOVERY_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(2500);
        let descriptors = self.view.descriptors().await;
        // 先并发向所有在线对端查询 Harness / 会话目录，并给每个查询独立的短超时：
        // 只要网内存在不提供 Host 运行时（例如移动端控制器）或暂时无响应的节点，
        // 串行等待也会把整张设备列表拖到默认 30s 超时。
        let mut handles = Vec::new();
        for desc in descriptors {
            let node_id = desc.node_id.to_string();
            if node_id == self.self_id {
                continue;
            }
            let alias = desc
                .agent_capabilities
                .as_ref()
                .map(|c| c.node_alias.clone())
                .or_else(|| desc.alias.clone());
            let virtual_ipv4 = desc.virtual_ipv4.map(|ip| ip.to_string());
            let next = self.view.next_hop_effective(desc.node_id).await;
            let online = next.is_some() && self.view.is_peer_online(desc.node_id).await;
            let relayed = self.view.is_relayed_link(desc.node_id).await;
            let rtt_ms = self.view.measured_rtt(desc.node_id).await;
            let path_tier = if !online {
                "offline".to_string()
            } else if relayed || next.is_some_and(|n| self.view.is_relay_node(n)) {
                "relay".to_string()
            } else if next == Some(desc.node_id) {
                "direct".to_string()
            } else {
                "peer-relay".to_string()
            };
            let transport = self.transport.clone();
            let self_id = self.self_id.clone();
            handles.push(tokio::spawn(async move {
                let (mesh_gateway_port, harnesses, sessions, error) = if online {
                    let (harnesses_res, sessions_res) = tokio::join!(
                        tokio::time::timeout(
                            DISCOVERY_TIMEOUT,
                            transport.list_remote_harnesses_async(&node_id, &self_id),
                        ),
                        tokio::time::timeout(
                            DISCOVERY_TIMEOUT,
                            transport.list_remote_sessions_async(&node_id, &self_id),
                        ),
                    );
                    let (port, list, err) = match harnesses_res {
                        Ok(Ok(dir)) => (dir.mesh_gateway_port, dir.harnesses, None),
                        Ok(Err(err)) => (None, Vec::new(), Some(err)),
                        Err(_) => (
                            None,
                            Vec::new(),
                            Some("对端未响应（可能不支持远程智能体）".to_string()),
                        ),
                    };
                    let sessions = match sessions_res {
                        Ok(Ok(items)) => items,
                        Ok(Err(_)) | Err(_) => Vec::new(),
                    };
                    (port, list, sessions, err)
                } else {
                    (None, Vec::new(), Vec::new(), Some("设备当前离线".into()))
                };
                RemotePeerView {
                    node_id,
                    alias,
                    virtual_ipv4,
                    online,
                    path_tier: Some(path_tier),
                    rtt_ms,
                    mesh_gateway_port,
                    harnesses,
                    sessions,
                    error,
                }
            }));
        }
        let mut peers = Vec::with_capacity(handles.len());
        for handle in handles {
            if let Ok(peer) = handle.await {
                peers.push(peer);
            }
        }
        peers
    }

    async fn peer_harnesses(&self, peer: &str) -> Result<RemotePeerHarnesses, String> {
        let resolved = self.resolve_peer(peer).await?;
        let directory = tokio::time::timeout(
            std::time::Duration::from_millis(2500),
            self.transport
                .list_remote_harnesses_async(&resolved.node_id, &self.self_id),
        )
        .await
        .map_err(|_| "对端未响应（可能不支持远程智能体）".to_string())??;
        Ok(RemotePeerHarnesses {
            node_id: resolved.node_id,
            alias: resolved.alias,
            virtual_ipv4: resolved.virtual_ipv4,
            directory,
        })
    }

    async fn create_remote_session(
        &self,
        peer: &str,
        params: RemoteSessionCreateParams,
    ) -> Result<RemoteCreatedSession, String> {
        let resolved = self.resolve_peer(peer).await?;
        let created = self
            .transport
            .create_remote_session_async(
                &resolved.node_id,
                &self.self_id,
                &params,
                Some("web-console"),
            )
            .await?;
        if let (Some(token), Some(expires_in_ms)) = (
            created.session_token.as_ref(),
            created.session_token_expires_in_ms,
        ) {
            let permissions = if params.mode.eq_ignore_ascii_case("web") {
                vec!["terminal_read".to_string()]
            } else {
                vec!["terminal_read".to_string(), "terminal_write".to_string()]
            };
            self.cache_token(
                &resolved.node_id,
                &created.session.id,
                &permissions,
                token.clone(),
                expires_in_ms,
            );
            self.cache_token(
                &resolved.node_id,
                &created.session.id,
                &[],
                token.clone(),
                expires_in_ms,
            );
        }
        Ok(created)
    }

    async fn act_remote_session(
        &self,
        peer: &str,
        params: RemoteSessionActionParams,
    ) -> Result<RemoteSessionSummary, String> {
        let resolved = self.resolve_peer(peer).await?;
        self.transport
            .act_remote_session_async(
                &resolved.node_id,
                &self.self_id,
                &params,
                Some("web-console"),
            )
            .await
    }

    async fn connect_target(
        &self,
        peer: &str,
        session_id: &str,
        permissions: &[String],
    ) -> Result<RemoteGatewayTarget, String> {
        let resolved = self.resolve_peer(peer).await?;
        let ip_str = resolved.virtual_ipv4.as_deref().ok_or_else(|| {
            format!("对端设备 `{peer}` 未宣告 Mesh 虚拟 IP，无法建立 Mesh Session 通道")
        })?;
        let virtual_ip: IpAddr = ip_str
            .parse()
            .map_err(|e| format!("对端虚拟 IP `{ip_str}` 无效: {e}"))?;
        let dir = self
            .transport
            .list_remote_harnesses_async(&resolved.node_id, &self.self_id)
            .await?;
        let mesh_gateway_port = dir.mesh_gateway_port.ok_or_else(|| {
            format!("对端设备 `{peer}` 的 Mesh Session 网关未启动（可能运行在无 TUN 模式）")
        })?;
        // Phase 2：优先复用 sessions/create 合并签发的 SessionToken（省一次 RTT / 双审批）。
        let session_token = if let Some((token, _)) =
            self.cached_token(&resolved.node_id, session_id, permissions)
        {
            token
        } else {
            let issued = self
                .transport
                .request_remote_token_async(
                    &resolved.node_id,
                    &self.self_id,
                    session_id,
                    permissions,
                    Some("web-console"),
                )
                .await?;
            self.cache_token(
                &resolved.node_id,
                session_id,
                permissions,
                issued.token.clone(),
                issued.expires_in_ms,
            );
            issued.token
        };
        Ok(RemoteGatewayTarget {
            node_id: resolved.node_id,
            alias: resolved.alias,
            virtual_ip,
            mesh_gateway_port,
            session_token,
        })
    }

    async fn open_remote_web(
        &self,
        peer: &str,
        params: RemoteWebOpenParams,
    ) -> Result<RemoteWebOpenResolved, String> {
        let resolved = self.resolve_peer(peer).await?;
        let ip_str = resolved
            .virtual_ipv4
            .as_deref()
            .ok_or_else(|| format!("对端设备 `{peer}` 未宣告 Mesh 虚拟 IP，无法访问远程 WebUI"))?;
        let virtual_ip: IpAddr = ip_str
            .parse()
            .map_err(|e| format!("对端虚拟 IP `{ip_str}` 无效: {e}"))?;
        let opened = self
            .transport
            .open_remote_web_async(
                &resolved.node_id,
                &self.self_id,
                &params,
                Some("web-console"),
            )
            .await?;

        if opened.access_mode == "mesh_direct" {
            let direct_port = opened
                .direct_port
                .ok_or_else(|| "对端未返回直连端口".to_string())?;
            let host_part = match virtual_ip {
                IpAddr::V4(v4) => format!("{v4}:{direct_port}"),
                IpAddr::V6(v6) => format!("[{v6}]:{direct_port}"),
            };
            let url = format!("http://{host_part}{}", opened.launch_path);
            return Ok(RemoteWebOpenResolved::MeshDirect {
                node_id: resolved.node_id,
                alias: resolved.alias,
                harness_id: params.harness_id,
                url,
                direct_port,
            });
        }

        let proxy_id = opened
            .proxy_id
            .ok_or_else(|| "对端未返回反代 ID".to_string())?;
        let mesh_gateway_port = opened
            .mesh_gateway_port
            .ok_or_else(|| "对端 Mesh Session 网关端口缺失".to_string())?;
        // Phase 2：优先使用 web/open 合并签发的 web_proxy SessionToken；旧对端未返回时回退 tokens/request。
        let (session_token, expires_at_ms) = match (
            opened.session_token.clone(),
            opened.session_token_expires_in_ms,
        ) {
            (Some(token), expires_in_ms) => {
                let ttl = expires_in_ms.unwrap_or(10 * 60 * 1000);
                (token, now_ms() + ttl)
            }
            _ => {
                let issued = self
                    .transport
                    .request_remote_token_async(
                        &resolved.node_id,
                        &self.self_id,
                        &opened.session_id,
                        &["web_proxy".to_string()],
                        Some("web-console"),
                    )
                    .await?;
                (issued.token, now_ms() + issued.expires_in_ms)
            }
        };
        Ok(RemoteWebOpenResolved::Tunnel {
            node_id: resolved.node_id,
            alias: resolved.alias,
            harness_id: params.harness_id,
            session_id: opened.session_id,
            proxy_id,
            virtual_ip,
            mesh_gateway_port,
            session_token,
            expires_at_ms,
            launch_path: opened.launch_path,
            cookie_isolated: opened.cookie_isolated,
        })
    }

    async fn close_remote_web(
        &self,
        peer: &str,
        session_id: &str,
        proxy_id: &str,
    ) -> Result<(), String> {
        let resolved = self.resolve_peer(peer).await?;
        self.transport
            .close_remote_web_async(&resolved.node_id, proxy_id, session_id)
            .await
    }

    async fn renew_remote_web_token(
        &self,
        peer: &str,
        session_id: &str,
    ) -> Result<(String, u64), String> {
        let resolved = self.resolve_peer(peer).await?;
        let issued = self
            .transport
            .request_remote_token_async(
                &resolved.node_id,
                &self.self_id,
                session_id,
                &["web_proxy".to_string()],
                Some("web-console"),
            )
            .await?;
        Ok((issued.token, issued.expires_in_ms))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "agent")]
    #[tokio::test]
    async fn node_harness_host_rejects_local_only_and_creates_shared_session() {
        let dir = mobihop_host::test_support::TempDir::new("node-harness-host");
        let runtime = Arc::new(
            HostRuntime::new(mobihop_host::HostConfig::new("default", dir.path())).unwrap(),
        );
        let port = Arc::new(AtomicU16::new(43210));
        let host = NodeHarnessHost::new(runtime.clone(), port);

        // 默认所有内置 Harness 均为 LocalOnly ⇒ 列表为空，远端创建被拒。
        assert!(host.list_shared().harnesses.is_empty());
        assert_eq!(host.list_shared().mesh_gateway_port, Some(43210));
        let err = host
            .create_session(
                "0102030405060708",
                &RemoteSessionCreateParams {
                    harness_id: "shell".into(),
                    mode: "tui".into(),
                    workspace: None,
                    cols: Some(80),
                    rows: Some(24),
                    max_runtime_ms: None,
                },
            )
            .unwrap_err();
        assert!(err.contains("未开启组网共享"), "{err}");

        // 显式开启 shell 共享后，可见并可创建会话。
        runtime
            .harnesses()
            .update(
                "shell",
                mobihop_host::HarnessUpdateInput {
                    share_scope: Some(ShareScope::MeshShared),
                    ..Default::default()
                },
                runtime.config().workspace_roots.as_slice(),
            )
            .unwrap();
        let dir_view = host.list_shared();
        assert_eq!(dir_view.harnesses.len(), 1);
        assert_eq!(dir_view.harnesses[0].id, "shell");

        let created = host
            .create_session(
                "0102030405060708",
                &RemoteSessionCreateParams {
                    harness_id: "shell".into(),
                    mode: "tui".into(),
                    workspace: None,
                    cols: Some(80),
                    rows: Some(24),
                    max_runtime_ms: None,
                },
            )
            .unwrap();
        assert_eq!(created.mesh_gateway_port, Some(43210));
        assert!(created.session.attachable);

        let terminated = host
            .session_action(
                "0102030405060708",
                &RemoteSessionActionParams {
                    session_id: created.session.id,
                    action: "terminate".into(),
                    holder: None,
                    to: None,
                },
            )
            .unwrap();
        assert_eq!(terminated.state, "terminated");
    }

    #[cfg(feature = "agent")]
    #[tokio::test]
    async fn remote_session_actions_ignore_spoofed_holder_and_require_control_to_terminate() {
        let dir = mobihop_host::test_support::TempDir::new("node-harness-host-p03");
        let runtime = Arc::new(
            HostRuntime::new(mobihop_host::HostConfig::new("default", dir.path())).unwrap(),
        );
        let host = NodeHarnessHost::new(runtime.clone(), Arc::new(AtomicU16::new(43210)));
        runtime
            .harnesses()
            .update(
                "shell",
                mobihop_host::HarnessUpdateInput {
                    share_scope: Some(ShareScope::MeshShared),
                    ..Default::default()
                },
                &[],
            )
            .unwrap();
        let creator = "0102030405060708";
        let attacker = "0909090909090909";
        let created = host
            .create_session(
                creator,
                &RemoteSessionCreateParams {
                    harness_id: "shell".into(),
                    mode: "tui".into(),
                    workspace: None,
                    cols: Some(80),
                    rows: Some(24),
                    max_runtime_ms: None,
                },
            )
            .unwrap();
        // 攻击者伪造 holder=创建者 抢占控制权必须被拒（只认 Noise 认证的 caller_node_id）。
        let err = host
            .session_action(
                attacker,
                &RemoteSessionActionParams {
                    session_id: created.session.id.clone(),
                    action: "claim".into(),
                    holder: Some(creator.into()),
                    to: None,
                },
            )
            .unwrap_err();
        assert!(!err.is_empty());
        // 攻击者伪造 holder=创建者 终止会话必须被拒（terminate 要求真实控制权）。
        let err = host
            .session_action(
                attacker,
                &RemoteSessionActionParams {
                    session_id: created.session.id.clone(),
                    action: "terminate".into(),
                    holder: Some(creator.into()),
                    to: None,
                },
            )
            .unwrap_err();
        assert!(!err.is_empty(), "无控制权的远端不能终止会话");
        // 真正持有控制权的创建者可以终止。
        let done = host
            .session_action(
                creator,
                &RemoteSessionActionParams {
                    session_id: created.session.id.clone(),
                    action: "terminate".into(),
                    holder: None,
                    to: None,
                },
            )
            .unwrap();
        assert_eq!(done.state, "terminated");
    }

    #[test]
    fn loopback_web_target_validation_blocks_ssrf() {
        assert_eq!(
            parse_loopback_http_port("http://127.0.0.1:3080/x").unwrap(),
            3080
        );
        assert_eq!(
            parse_loopback_http_port("http://localhost:4096").unwrap(),
            4096
        );
        assert_eq!(parse_loopback_http_port("http://[::1]:4096").unwrap(), 4096);
        assert_eq!(parse_loopback_http_port("https://127.0.0.1").unwrap(), 443);
        assert!(parse_loopback_http_port("http://169.254.169.254/latest").is_err());
        assert!(parse_loopback_http_port("http://192.168.1.1:8080").is_err());
        assert!(parse_loopback_http_port("file:///etc/passwd").is_err());
        assert!(parse_loopback_http_port("http://user@127.0.0.1:4096").is_err());
        assert!(validate_loopback_web_target("http://127.0.0.1:8080", &[3080], "t").is_err());
        assert!(validate_loopback_web_target("http://127.0.0.1:3080", &[], "t").is_err());
        assert!(validate_loopback_web_target("http://127.0.0.1:3080", &[3080], "t").is_ok());
        assert!(validate_loopback_web_target("http://10.0.0.5:3080", &[3080], "t").is_err());
    }

    #[tokio::test]
    async fn remote_host_backend_errors_gracefully_for_unknown_or_offline_peer() {
        let config: crate::Config = toml::from_str(
            "network_name='fixture'\npsk='fixture'\nlisten='127.0.0.1:0'\nvirtual_ipv4='10.77.0.1/24'\n",
        )
        .unwrap();
        let tunnel = mobihop_crypto::identity::TunnelKey::generate();
        let (router, _) = mobihop_routing::router::Router::new(
            mobihop_crypto::identity::IdentityKey::generate(),
            mobihop_crypto::identity::TunnelKey::from_bytes(tunnel.to_bytes()),
        )
        .unwrap();
        let node_id = router.self_id();
        let (tun_tx, _tun_rx) = tokio::sync::mpsc::channel(1);
        let sessions = mobihop_dataplane::SessionManager::spawn(
            router.clone(),
            tunnel,
            [0u8; 32],
            [0u8; 32],
            tun_tx,
        );
        let state = std::sync::Arc::new(crate::rpc::RpcState {
            router,
            sessions: sessions.clone(),
            config: config.clone(),
            interface: "mhop-test".into(),
            node_id,
            started: std::time::Instant::now(),
            paths: std::sync::Arc::new(std::sync::Mutex::new(crate::path::PathManager::new(
                config.path_config(),
            ))),
            control: None,
            task_health: crate::TaskHealth::default(),
            live_network_name: std::sync::Arc::new(std::sync::Mutex::new(None)),
            self_check: std::sync::Arc::new(std::sync::Mutex::new(None)),
            path_tier_cache: std::sync::Arc::new(std::sync::Mutex::new(None)),
            relay_name_cache: std::sync::Arc::new(std::sync::Mutex::new(None)),
            edge_room: None,
            monitor: std::sync::Arc::new(std::sync::Mutex::new(None)),
            stun: crate::punch_runtime::new_stun_status_handle(),
            wss_configured: std::sync::Arc::new(|| false),
        });
        let (_tx, rx) = tokio::sync::mpsc::channel(4);
        let frame_router = mobihop_agent::transport::FrameRouter::new(rx);
        let transport = DataPlaneTransport::with_router(sessions, frame_router, node_id);
        let backend = NodeRemoteHostBackend::new(transport, state, node_id.to_string());
        assert!(backend.list_peers().await.is_empty());
        let err = backend.peer_harnesses("missing-peer").await.unwrap_err();
        assert!(err.contains("未找到在线对端设备"), "{err}");
    }
}
