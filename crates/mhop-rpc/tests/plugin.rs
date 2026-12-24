//! 插件域集成测试合并组。
//!
//! cargo 会把 `tests/*.rs` 每个 top-level 文件编成一个独立测试 target，各自
//! 静态链接一份 mhop-rpc rlib（链接耗时 / 体积的主要来源之一）。本文件按领域
//! 把原独立的测试文件合并为一个 target，各子模块内容与拆分前逐字一致：
//!
//! - [`plugin_admin`]：插件管理（上传 / 生命周期）API；
//! - [`plugin_api`]：插件通用 API；
//! - [`plugin_catalog`]：插件目录；
//! - [`plugin_index_api`]：静态 HTTPS 插件索引 API；
//! - [`plugin_npm_api`]：npm registry 解析 / 严格签名安装 API；
//! - [`plugin_ui`]：插件 UI（沙箱面板）。

#[path = "plugin/plugin_admin.rs"]
mod plugin_admin;
#[path = "plugin/plugin_api.rs"]
mod plugin_api;
#[path = "plugin/plugin_catalog.rs"]
mod plugin_catalog;
#[path = "plugin/plugin_index_api.rs"]
mod plugin_index_api;
#[path = "plugin/plugin_npm_api.rs"]
mod plugin_npm_api;
#[path = "plugin/plugin_ui.rs"]
mod plugin_ui;
#[path = "plugin/relay_jobs_api.rs"]
mod relay_jobs_api;
