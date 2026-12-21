//! HTTP / 本地服务领域集成测试合并组。
//!
//! cargo 会把 `tests/*.rs` 每个 top-level 文件编成一个独立测试 target，各自
//! 静态链接一份 mobihop-node rlib（链接耗时 / 体积的最大来源）。本文件按领域
//! 把原独立的测试文件合并为一个 target，各子模块内容与拆分前逐字一致：
//!
//! - [`config_http`]：控制 API ↔ `FileConfigStore` 完整链路；
//! - [`doctor_http`]：体检 API 真实 HTTP + 报告落盘；
//! - [`blind_relay`]：ADR-0009 盲中继接线确定性；
//! - [`service_rcd`]：服务 RCD。

#[path = "http/blind_relay.rs"]
mod blind_relay;
#[path = "http/config_http.rs"]
mod config_http;
#[path = "http/doctor_http.rs"]
mod doctor_http;
#[path = "http/service_rcd.rs"]
mod service_rcd;
