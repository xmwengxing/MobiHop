//! 中继部署接口契约（R8）。
//!
//! 自 Phase 3 起，共享 DTO / trait 移到独立 crate [`mhop_relay_contract`]，
//! 由 Core（`mhop-rpc`）与官方内置插件 Companion（`plugins/relay-deploy`）共用，
//! 避免两端类型漂移。本模块保留原有路径，仅做重导出；与节点配置快照耦合的
//! `apply` / `monitor-secret` 类型仍在 `mhop-rpc` 内定义（它们引用
//! [`crate::config::NodeConfigSnapshot`]）。
//!
//! 安全纪律不变：请求里的 Cloudflare 令牌只进不回；响应里只出现掩码；
//! 写操作一律要 `confirm: true`。

pub use mhop_relay_contract::*;

#[path = "relay_deploy_apply.rs"]
mod apply;
pub use apply::*;
