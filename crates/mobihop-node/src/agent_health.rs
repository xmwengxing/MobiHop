//! F-1：智能体协同健康检查的节点侧实现。
//!
//! 只读：读配置、读路由表 / 能力宣告、读边缘房间快照、读策略运行时与桥接器状态，
//! 不发起任何调用、不改配置、不产生审批记录。每项给 `status / detail / fix`。

use std::sync::Arc;

use mhop_rpc::agent_health::{AgentHealthBackend, AgentHealthCheck, AgentHealthReport};
use mhop_rpc::server::NodeView;

use crate::config::Config;

/// 体检所需的节点侧依赖（全部是只读句柄）。
pub struct NodeAgentHealth {
    /// 启动时的配置快照（**兜底**；控制台改过的项一律以实时视图为准）。
    pub config: Arc<Config>,
    /// 实时配置视图（沙箱 / 调用方白名单 / 宣告工具都以它为准，避免报旧值）。
    pub store: Option<Arc<dyn mhop_rpc::NodeConfigStore>>,
    pub router: mobihop_routing::Router,
    pub view: Arc<dyn NodeView>,
    /// 授权策略运行时（未配置策略文件时为 `None`）。
    pub authz: Option<Arc<mobihop_agent::authorization::ApprovalRuntime>>,
    /// MCP 桥接器槽（节点内建桥接器创建后才有）。
    pub bridge: Arc<std::sync::OnceLock<Arc<mobihop_agent::mcp::McpBridge>>>,
    /// Host 运行时（远程智能体页依赖它）。
    pub host: Option<Arc<mobihop_host::HostRuntime>>,
    /// E-8：对端身份公钥缓存（空 = 带证书的调用会被拒）。
    pub peer_keys:
        Arc<std::sync::Mutex<std::collections::HashMap<mobihop_proto::NodeId, [u8; 32]>>>,
}

#[async_trait::async_trait]
impl AgentHealthBackend for NodeAgentHealth {
    async fn diagnose(&self) -> Result<AgentHealthReport, mhop_rpc::agent::AgentControlError> {
        let mut checks = Vec::new();
        // 实时沙箱视图：控制台改完立即生效，体检必须读它而不是启动快照。
        let live = self.store.as_ref().and_then(|store| store.sandbox().ok());

        // 1) 本机能力宣告
        let advertised = match &live {
            Some(view) => view.advertised_tools.len(),
            None => self
                .config
                .agent_capabilities
                .as_ref()
                .map(|caps| caps.exposed_tools.len())
                .unwrap_or_else(|| {
                    crate::config_store::builtin_capability_descriptor(
                        self.config.effective_alias().as_deref().unwrap_or("node"),
                    )
                    .exposed_tools
                    .len()
                }),
        };
        checks.push(if advertised == 0 {
            AgentHealthCheck::fail(
                "self.capabilities",
                "本机能力宣告",
                "本机没有宣告任何工具，远端设备看不到你",
                "在节点配置里补 agent_capabilities.exposed_tools，或用 `mobihop up` 自动宣告内置四件套",
            )
        } else {
            AgentHealthCheck::ok(
                "self.capabilities",
                "本机能力宣告",
                format!("已宣告 {advertised} 个工具"),
            )
        });

        // 2) 调用方白名单（是否限制取决于组网信任模式：PersonalMutual 不按此名单拒绝）
        let callers: Vec<String> = match &live {
            Some(view) => view.allowed_callers.clone().unwrap_or_default(),
            None => self.config.agent_allowed_callers.clone(),
        };
        checks.push(if callers.is_empty() {
            AgentHealthCheck::warn(
                "callers.allowlist",
                "允许调用本机工具的调用方",
                "白名单为空：个人同网互信模式下远端按信任与沙箱策略放行；团队/严格模式由可信设备名单或白名单限制",
                "如需限制来源设备，请到「安全 → 访问与 ACL（#security-access，信任模式）」配置可信设备或白名单（热生效）",
            )
        } else {
            AgentHealthCheck::ok(
                "callers.allowlist",
                "允许调用本机工具的调用方",
                format!("已放行 {} 个调用方", callers.len()),
            )
        });

        // 3) 沙箱授权目录
        let dir_count = match &live {
            Some(view) => view.allowed_dirs.len(),
            None => crate::config_store::sandbox_policy(&self.config)
                .allowed_dirs
                .len(),
        };
        checks.push(if dir_count == 0 {
            AgentHealthCheck::warn(
                "sandbox.dirs",
                "沙箱授权目录",
                "没有授权目录：fs_read / fs_write / fs_search 全部会被拒绝",
                "在「安全 → 沙箱」里加上要授权的目录",
            )
        } else {
            AgentHealthCheck::ok(
                "sandbox.dirs",
                "沙箱授权目录",
                format!("已授权 {dir_count} 个目录"),
            )
        });

        // 4) 命令策略
        let (read_only, allow_count) = match &live {
            Some(view) => (
                view.command_read_only.unwrap_or(false),
                view.command_allow_list.clone().unwrap_or_default().len(),
            ),
            None => {
                let policy = crate::config_store::sandbox_policy(&self.config);
                (
                    policy.command_filter.read_only,
                    policy.command_filter.allow_list.len(),
                )
            }
        };
        // 非只读模式且允许列表为空 ⇒ 除高危拦截外没有任何命令能通过；
        // 只读模式本身自带只读命令族，不因 allow_list 为空而整体拒绝。
        checks.push(if !read_only && allow_count == 0 {
            AgentHealthCheck::warn(
                "sandbox.commands",
                "命令策略",
                "命令策略不是只读且允许列表为空：shell_exec 会被全部拒绝",
                "在「安全 → 沙箱」里加允许的命令，或开启只读模式",
            )
        } else {
            AgentHealthCheck::ok(
                "sandbox.commands",
                "命令策略",
                format!("只读={read_only}，允许列表 {allow_count} 条"),
            )
        });

        // 5) 授权策略运行时
        checks.push(match &self.authz {
            None => AgentHealthCheck::ok(
                "policy.runtime",
                "授权策略",
                "未配置 agent-policy.json：不设显式规则闸门，远端调用按组网信任模式与沙箱策略裁决",
            ),
            Some(runtime) => {
                let rules = runtime.policy().rules.len();
                AgentHealthCheck::ok(
                    "policy.runtime",
                    "授权策略",
                    format!("策略已启用（{rules} 条规则）；高危 / 需审批的调用会挂起等人工批准"),
                )
            }
        });

        // 6) 网格里的节点与已宣告智能体能力的节点
        let self_id = self.router.self_id();
        let descriptors = self.router.descriptors().await;
        let remote_node_count = descriptors.iter().filter(|d| d.node_id != self_id).count();
        let caps: Vec<_> = self
            .router
            .agent_capabilities()
            .await
            .into_iter()
            .filter(|(id, _)| *id != self_id)
            .collect();
        checks.push(if caps.is_empty() {
            AgentHealthCheck::warn(
                "mesh.peers",
                "可见的智能体设备",
                format!(
                    "已知 {n} 个远端节点（不含本机），但没有任何远端节点宣告智能体能力",
                    n = remote_node_count
                ),
                "确认对端节点也启用了智能体能力宣告，并且两台设备在同一个网络 / 能互通",
            )
        } else {
            AgentHealthCheck::ok(
                "mesh.peers",
                "可见的智能体设备",
                format!(
                    "已知 {} 个远端节点（不含本机），其中 {} 个宣告了智能体能力",
                    remote_node_count,
                    caps.len()
                ),
            )
        });

        // 7) 边缘房间（今天真机踩到：域名失效 → 设备发现为 0，页面无解释）
        checks.push(match self.view.edge_room() {
            None => AgentHealthCheck::ok(
                "mesh.edge",
                "边缘房间",
                "未配置边缘房间（走直连 / 中继）",
            ),
            Some(snapshot) if snapshot.connected => AgentHealthCheck::ok(
                "mesh.edge",
                "边缘房间",
                format!(
                    "已连接（{}），房间内 {} 个对端",
                    snapshot.endpoint.as_deref().unwrap_or("未记录基址"),
                    snapshot.peers
                ),
            ),
            Some(snapshot) => AgentHealthCheck::warn(
                "mesh.edge",
                "边缘房间",
                format!(
                    "已配置但未连接：{}（最近错误：{}）",
                    snapshot.endpoint.as_deref().unwrap_or("未记录基址"),
                    snapshot.last_error.unwrap_or_else(|| "无".into())
                ),
                "检查边缘房间域名是否还能解析（可用 `nslookup <域名>`），必要时换域名或在 Cloudflare 重新绑定自定义域",
            ),
        });

        // 8) 路径层级
        checks.push(match self.view.agent_path_status() {
            None => AgentHealthCheck::ok("mesh.path", "智能体通道", "本视图不提供智能体通道遥测"),
            Some(path) if path.degraded => AgentHealthCheck::warn(
                "mesh.path",
                "智能体通道",
                format!(
                    "智能体通道已退化：{}",
                    path.degraded_reason.unwrap_or_else(|| "未知原因".into())
                ),
                "看「网络体检」里的链路质量；必要时补中继或边缘房间",
            ),
            Some(path) => AgentHealthCheck::ok(
                "mesh.path",
                "智能体通道",
                format!("路径层级 {}", path.path_tier),
            ),
        });

        // 9) 对端公钥缓存（E-8：空 = 带证书的调用会被拒）
        let key_count = self
            .peer_keys
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len();
        checks.push(if key_count == 0 {
            AgentHealthCheck::warn(
                "identity.peerKeys",
                "对端身份公钥",
                "缓存为空：带智能体证书的跨机调用会被拒绝（证书不可验证）",
                "等 5 秒让描述符刷新；若长期为空，检查是否真的有对端在线",
            )
        } else {
            AgentHealthCheck::ok(
                "identity.peerKeys",
                "对端身份公钥",
                format!("已缓存 {key_count} 个对端的身份公钥"),
            )
        });

        // 10) MCP 桥接器
        checks.push(if self.bridge.get().is_some() {
            AgentHealthCheck::ok(
                "bridge.mcp",
                "MCP 桥接器",
                "已接入（本机 MCP 客户端可调用工具）",
            )
        } else {
            AgentHealthCheck::warn(
                "bridge.mcp",
                "MCP 桥接器",
                "未接入：控制台工具列表为空，本机 MCP 客户端也用不了",
                "用 `mobihop up` 启动节点（内建桥接器），或单独跑 `mobihop mcp-bridge`",
            )
        });

        // 11) Host 运行时（远程智能体页）
        checks.push(if self.host.is_some() {
            AgentHealthCheck::ok(
                "host.runtime",
                "智能体 Host 运行时",
                "可用（远程智能体会话页可创建会话）",
            )
        } else {
            AgentHealthCheck::fail(
                "host.runtime",
                "智能体 Host 运行时",
                "未接入：远程智能体会话页无法创建 / 管理会话",
                "确认节点以带 agent 能力的构建启动，并检查启动日志里 Host 运行时的报错",
            )
        });

        // 12) 动态注册的工具（E-4 插件贡献 / External MCP / Native Companion）
        let dynamic_tools = self
            .bridge
            .get()
            .map(|bridge| bridge.dynamic_tool_names())
            .unwrap_or_default();
        checks.push(AgentHealthCheck::ok(
            "tools.dynamic",
            "动态注册的工具",
            if dynamic_tools.is_empty() {
                "当前 0 个（插件工具需要显式授予 agent.tool 权限）".to_string()
            } else {
                format!("{} 个：{}", dynamic_tools.len(), dynamic_tools.join("、"))
            },
        ));

        Ok(AgentHealthReport::new(checks, now_ms()))
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
