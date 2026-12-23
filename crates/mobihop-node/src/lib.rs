//! MobiHop 节点守护进程核心：TOML 配置、密钥安全存储、生命周期、本地 RPC 与状态聚合。
//!
//! 数据面流水线由 [`mobihop_dataplane`] 提供；本 crate 负责装配与生命周期。
//! 完整 Path Manager / 网络变化监听 / Exit Node 策略见 M6；控制面客户端见 M7。

pub mod acl_view;
pub mod admission_guard;
pub mod local_acl;
#[cfg(feature = "agent")]
pub mod trust_api;
// Harmony H1 智能体协同（远端工具执行 / MCP 桥接 / 审批）：`agent` feature
// 关闭时不编入，NAS 等最小部署只需组网核心。
#[cfg(feature = "agent")]
pub mod agent;
#[cfg(feature = "agent")]
pub mod agent_health;
#[cfg(feature = "agent")]
pub mod agent_schedule;
#[cfg(feature = "agent")]
pub mod approvals;
#[cfg(feature = "agent")]
pub mod audit_export;
pub mod bootstrap;
pub mod config;
pub mod config_migrate;
pub mod config_store;
pub mod control_client;
pub mod descriptor_seq;
pub mod device_admission;
pub mod diag_backend;
pub mod dns;
pub mod doctor;
pub mod dynamic_routes;
pub mod edge_ips;
pub mod edge_room;
pub mod hostfw;
pub mod instance_lock;
pub mod invite;
pub mod invite_control;
pub mod invite_sessions;
pub mod keystore;
pub mod live;
pub mod monitor;
pub mod multi;
pub mod multi_setup;
pub mod network;
pub mod node;
pub mod official_edge;
pub mod path;
pub mod plugin_events;
#[cfg(all(feature = "agent", feature = "plugin-wasm"))]
pub mod plugin_tools;
pub mod pmtu_runtime;
pub mod portmap;
pub mod profiles;
pub mod punch;
pub mod punch_runtime;
pub mod reconcile;
pub mod relay_capacity;
pub mod relay_deploy;
#[cfg(feature = "remote-client")]
pub mod remote_host;
pub mod rpc;
pub mod selfcheck;
pub mod service;
pub mod system_control;
pub mod task_guard;
pub mod tunnel;
pub mod vip;
pub mod vnet;
pub mod wol;

#[cfg(feature = "agent")]
pub use agent::{AgentContext, AgentHandle};
#[cfg(feature = "agent")]
pub use agent_schedule::{DataPlaneRemoteCall, DeviceSnapshot, NodeAgentControl, RemoteCall};
pub use config::Config;
pub use config_store::FileConfigStore;
pub use doctor::{DoctorHistoryStore, LocalDoctor};
pub use invite::{build_node_invite, build_node_invite_with_used, decode_join_uri, JoinLink};
pub use live::{ConfigLiveApplier, PeerAddresses};
pub use multi::{
    read_status, run_manifest, run_manifest_with_shutdown, status_path_for, DEFAULT_MANIFEST_NAME,
    DEFAULT_STATUS_NAME,
};
pub use node::{
    run, run_multi, run_with_config_path, run_with_options, run_with_shutdown,
    run_with_shutdown_config_path, validate_multi_instances, NodeLaunchOptions, NodeReadyInfo,
};
#[cfg(feature = "agent")]
pub use node::{run_with_agent, run_with_agent_config_path, run_with_shutdown_and_agent};
pub use system_control::LocalSystemControl;
pub use task_guard::{TaskGuard, TaskHealth};
