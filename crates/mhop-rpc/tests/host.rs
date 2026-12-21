//! 宿主（Host）域集成测试合并组。
//!
//! cargo 会把 `tests/*.rs` 每个 top-level 文件编成一个独立测试 target，各自
//! 静态链接一份 mhop-rpc rlib（链接耗时 / 体积的主要来源之一）。本文件按领域
//! 把原独立的测试文件合并为一个 target，各子模块内容与拆分前逐字一致：
//!
//! - [`host_api`]：宿主控制 API；
//! - [`host_browser`]：宿主浏览器窗口（WEBWINDOW）；
//! - [`host_gateway`]：宿主网关（R5 网关桥接）；
//! - [`agent_api`]：智能体协同 API。

#[path = "host/agent_api.rs"]
mod agent_api;
#[path = "host/host_api.rs"]
mod host_api;
#[path = "host/host_browser.rs"]
mod host_browser;
#[path = "host/host_gateway.rs"]
mod host_gateway;
