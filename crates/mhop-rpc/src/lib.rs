//! M8 本地控制 API（`mhop-rpc`）。
//!
//! 规范：`docs/本地控制接口、系统托盘与按需 GUI 控制台开发规范指令.md` §5.1。
//!
//! 职责：
//! - 在守护进程内提供**仅本地**的 axum 控制服务器（默认 `127.0.0.1:19900`，Bearer Token 鉴权）；
//! - REST `/api/v1/*` + WebSocket `/api/v1/ws`；
//! - 用 `rust-embed` 把前端构建产物内嵌进二进制，使无桌面环境的 Linux 服务器 /
//!   路由器也能直接用浏览器访问完整控制台。
//!
//! 纪律：控制 API **不承载业务隧道流量**（控制面与数据面分离）；Token 绝不入日志。

// 最小构建（`--no-default-features`，关闭 `agent`）不注册 `/api/v1/agent/*` 与本地
// `/api/v1/host/*`，这些处理器（以及 `host::router`）仍会编译但不被引用 —— 统一在此
// 放行 dead_code，避免非 agent 构建被 `-D warnings` 卡住。
#![cfg_attr(not(feature = "agent"), allow(dead_code))]

pub mod acl_control;
pub mod acl_sim;
pub mod agent;
pub mod agent_health;
pub mod agent_sim;
pub mod agent_stats;
pub mod approvals;
pub mod audit_control;
pub mod auth;
pub mod capabilities;
pub mod config;
pub mod diag;
pub mod diag_export;
pub mod doctor;
pub mod events;
mod fsutil;
pub mod host;
pub mod host_browser;
pub mod host_gateway;
/// Phase R-2（ADR-0025）：跨设备 Mesh Session 网关 + 控制端 Local Mesh Bridge。
pub mod host_mesh;
pub mod intent;
pub mod logs;
pub mod mcp_clients;
pub mod model;
pub mod multi;
pub mod paths;
pub mod plugin_admin;
pub mod plugin_catalog;
pub mod plugin_index;
pub mod plugin_npm;
pub mod plugin_ui;
/// Phase R-3（ADR-0025 D3）：控制端本机独立子域 WebUI 隧道（`rh-*.localhost` + host-only Cookie 隔离）。
pub mod remote_web_bridge;
pub use plugin_ui::{NativeCallError, NativeCallHandler};
pub use plugin_ui::{PluginRuntimeHealth, RuntimeHealth};
pub mod plugins;
pub mod policy;
pub mod presets;
pub mod profiles;
pub mod relay_deploy;
pub mod relay_jobs;
pub mod server;
pub mod system;
pub mod trust_control;
pub mod tunnel;
pub mod webhook;
pub mod wol;

pub use agent::{
    default_policy, summarize_result, summarize_task_args, validate_policy, AgentControl,
    AgentControlError, AgentDevice, AgentFuseResult, AgentInventory, AgentPolicy,
    AgentPolicyUpdate, AgentTask, AgentTaskAction, AgentTaskActionRequest, AgentTaskList,
    AgentTaskRequest, AgentTaskState, AgentToolInfo,
};
pub use auth::TokenAuth;
pub use config::{
    ApprovalEntryView, ApprovalInfo, ApprovalPolicyRequest, ApprovalPolicyResult, ConfigStoreError,
    DeviceApproveRequest, DeviceApproveResult, DeviceRevokeRequest, DeviceRevokeResult,
    NodeConfigApplyInfo, NodeConfigIssue, NodeConfigSeed, NodeConfigSnapshot, NodeConfigStore,
    NodeConfigUpdate, NodeConfigValidation, NodeDeviceAdmission, NodeInvite, NodeInviteRequest,
    NodeJoinRequest, NodeJoinResult, RevocationInfo,
};
pub use diag::{collect_files, read_tail, redact, tar_bytes, write_tar, DiagManifest, DiagSection};
pub use diag_export::{
    DiagBackend, DiagExportInfo, DiagExportRequest, DEFAULT_EVENT_LINES, DEFAULT_LOG_LINES,
};
pub use doctor::{
    DoctorAction, DoctorActionKind, DoctorAppliedAction, DoctorBackend, DoctorCheck,
    DoctorCheckDelta, DoctorComparison, DoctorConfigPatch, DoctorError, DoctorFixRequest,
    DoctorFixResult, DoctorGrade, DoctorHistory, DoctorOptimizeRequest, DoctorOptimizeResult,
    DoctorReport, DoctorRisk, DoctorRunRequest, DoctorSeverity, DoctorSummary,
    ManualRecommendation, OptimizationProfile, OptimizationProfileApplyRequest,
    OptimizationProfileApplyResult, OptimizationProfileCatalog, OptimizationProfileKind,
    OptimizationProfileSaveRequest,
};
pub use events::{Event, EventKind, EventLog, Severity};
pub use mhop_plugin::{InstalledPlugin, PluginState, PluginStore, Runtime};
pub use model::{
    AgentPathStatus, AgentTool, ApiErrorBody, BootstrapPeer, BootstrapRelay, BootstrapSnapshot,
    CapabilityFeature, CapabilitySnapshot, CapabilityStatus, ControlStatusSnapshot,
    HandshakeHealth, InboundSelfCheck, McpConfig, MonitoringStatusSnapshot, PeerInfo,
    PmtuPeerStatus, PmtuStatusSnapshot, RelayLimitSnapshot, RouteEntry, RouteRequest,
    SandboxConfig, SandboxDir, StatusSnapshot, StunProbeSnapshot, WsEvent,
};
pub use multi::{
    MultiAddRequest, MultiControl, MultiControlError, MultiInstanceState, MultiManagerState,
    MultiRemoveRequest, MultiStatus, MultiView, MULTI_STATUS_SCHEMA,
};
pub use plugin_catalog::{
    BundledCatalog, BundledEntry, BundledPackage, CatalogItem, PluginCatalogResponse,
};
pub use plugin_ui::{PluginListResponse, PluginSummary, PluginUiSessionResponse};
pub use policy::{
    PathDecision, PathEvidence, PeerTransport, PolicyState, TransportPolicySnapshot,
    TransportPolicyUpdate, TransportSwitch, TransportThresholds, OBSERVE_INTERVAL_MS, POLICY_NOTE,
};
pub use presets::{
    NodePresetApplyRequest, NodePresetCatalog, NodePresetRequest, PresetApplyResult,
    PresetCatalogItem, PresetChange, PresetPreview, PresetStatus,
};
pub use profiles::{
    NetworkProfile, NetworkProfileActivateRequest, NetworkProfileActivateResult,
    NetworkProfileCatalog, NetworkProfileCreateRequest, NetworkProfileUpdateRequest,
    NetworkProfileUpdateResult, OccupiedCidr, ProfileScenario,
};
pub use relay_deploy::{
    CloudflareAccountSummary, CloudflareDeleteWorkerRequest, CloudflareDeleteWorkerResult,
    CloudflareDeployRequest, CloudflareDeployResult, CloudflareZoneSummary, EdgeIpSourceInfo,
    EdgePreferredIpClearRequest, EdgePreferredIpEntry, EdgePreferredIpEntryUpsertRequest,
    EdgePreferredIpPolicy, EdgePreferredIpPolicyUpdateRequest, EdgePreferredIpProbeRequest,
    EdgePreferredIpProbeResult, EdgePreferredIpStoreSnapshot, EdgePreferredOverwriteRule,
    RelayDeployControl, RelayDeployError, RelayDeployParseRequest, RelayDeployParseResult,
    RelayDeployTarget, RelayEndpoint, RelayRegistrySnapshot, SaveCloudflareAccountRequest,
    SaveCloudflareAccountResult, SaveSelfHostedRelayRequest, SavedRelayRecord,
    SelfHostedDeployRequest, SelfHostedDeployResult, SharedRelayInstance,
};
pub use server::{
    build_router, parse_listen, publish, serve, ApiState, InstanceScope, DEFAULT_LISTEN, UI_ASSETS,
};
pub use system::{
    NodeRuntimeRequest, NodeRuntimeStatus, NodeSystemControl, RuntimeAction, ServiceAction,
    ServiceActionRequest, ServiceActionResult, ServiceStatus, SystemError, SystemInfo,
};
pub use webhook::{WebhookEndpoint, WebhookEndpointView, WebhookHub, WebhookPatch, WebhookPayload};
