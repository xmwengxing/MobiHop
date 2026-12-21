//! 设备 / 出口 / 诊断 / Webhook 控制域集成测试合并组。
//!
//! cargo 会把 `tests/*.rs` 每个 top-level 文件编成一个独立测试 target，各自
//! 静态链接一份 mhop-rpc rlib（链接耗时 / 体积的主要来源之一）。本文件按领域
//! 把原独立的测试文件合并为一个 target，各子模块内容与拆分前逐字一致：
//!
//! - [`device_approval_api`]：设备加入审批 API；
//! - [`tunnel_exit_api`]：隧道出口（Exit Node）API；
//! - [`diag_export_api`]：诊断导出 API；
//! - [`webhook_api`]：Webhook 事件推送 API。

#[path = "control/device_approval_api.rs"]
mod device_approval_api;
#[path = "control/diag_export_api.rs"]
mod diag_export_api;
#[path = "control/tunnel_exit_api.rs"]
mod tunnel_exit_api;
#[path = "control/webhook_api.rs"]
mod webhook_api;
