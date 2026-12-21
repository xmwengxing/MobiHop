//! MobiHop 插件平台 Phase 5 运行时。
//!
//! 与 Wasm 宿主不同，本 crate 不引入 Wasmtime，也不执行任意脚本：
//! - [`DeclarativeRuntime`]：执行 Manifest 声明的 TCP/UDP 静态映射；
//! - [`ExternalService`]：连接已有 MCP/A2A 服务，并把工具注册进 MCP 桥；
//! - [`NativeCompanion`]：启动独立进程，通过 stdin/stdout JSON-RPC 调用。
//!
//! 三者都先经过 [`LoadedPlugin`] 的启用状态、权限与包目录检查。

pub mod declarative;
pub mod error;
pub mod external;
pub mod loaded;
pub mod manager;
pub mod native;
pub mod runtime_set;
pub mod tool;

pub use declarative::DeclarativeRuntime;
pub use error::RuntimeError;
pub use external::{register_external_tools, ExternalCall, ExternalService};
pub use loaded::LoadedPlugin;
pub use manager::{CompanionStatus, NativeCompanionManager};
pub use native::{register_native_tools, NativeCompanion};
pub use runtime_set::{spawn_reconciler, PluginRuntimeSet, ReconcileReport};
pub use tool::RuntimeTool;
