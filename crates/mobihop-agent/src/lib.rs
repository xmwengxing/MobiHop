//! MobiHop AI 智能体 跨设备协同引擎（Harmony H1）。
//!
//! 采用零信任策略基线：默认拒绝、最小权限与显式确认。
//!
//! 组成：
//! - [`sandbox`]：零信任沙箱策略（目录白名单 + 命令过滤）；
//! - [`tools`]：内置跨平台受控工具（`fs_*` / `shell_exec` / `clipboard_sync`）；
//! - [`audit`]：结构化审计日志（调用方 NodeId / 时间戳 / 工具名 / 参数摘要）；
//! - [`registry`]：工具注册表与能力宣告（`<node_alias>__<tool_name>` 命名空间）；
//! - [`identity`]：Agent 独立身份模型（设备 / Agent / 资源 principal，P5.1b）；
//! - [`authorization`]：服务级授权策略模型与远程审批流（P5.1b）；
//! - [`mcp`]：MCP 桥接（JSON-RPC 2.0 stdio / HTTP），工具聚合与跨节点转发。
//!
//! **纪律**：Agent 流量属数据面（`0x07 AgentRpcStream`，E2E 加密，中继只转发密文），
//! **不经过控制面**，且不得阻塞普通数据面。

/// E-8：多 Agent 身份签名（设备为 Agent 签发短期 Ed25519 证书）。
pub mod agent_cert;
pub mod audit;
pub mod authorization;
pub mod identity;
pub mod mcp;
pub mod mcp_http;
pub mod mcp_stdio;
pub mod outbound_guard;
pub mod registry;
pub mod remote;
pub mod sandbox;
pub mod tools;
pub mod transport;
pub mod trust;

pub use audit::{summarize_args, AuditEntry, AuditLog};
pub use authorization::{
    ApprovalRecord, ApprovalRequest, ApprovalRuntime, ApprovalState, ApprovalStore, AuthAction,
    AuthorizationContext, AuthorizationDecision, AuthorizationPolicy, DefaultAction, Effect,
    PolicyError, PolicyRule, RuntimeDecision,
};
pub use identity::{
    AgentBinding, AgentPrincipal, DevicePrincipal, IdentityError, Principal, ResourcePrincipal,
};
pub use mcp::{AgentTransport, LocalToolHandler, McpBridge, RpcId, RpcRequest, RpcResponse};
pub use mcp_http::build_router as build_mcp_http_router;
pub use mcp_http::{
    load_or_create_http_token, mcp_http_token_path, run_http as run_mcp_http, MCP_HTTP_TOKEN_FILE,
};
pub use registry::{ExposedTool, ToolRegistry};
pub use remote::RemoteAgentEndpoint;
pub use sandbox::{
    AllowedDir, CommandFilter, DirMode, SandboxError, SandboxPolicy, ToolPermission,
};
pub use tools::{ToolArgs, ToolExecutor, ToolResult};
pub use transport::DataPlaneTransport;
