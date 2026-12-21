//! 控制客户端领域集成测试合并组。
//!
//! cargo 会把 `tests/*.rs` 每个 top-level 文件编成一个独立测试 target，各自
//! 静态链接一份 mobihop-node rlib（链接耗时 / 体积的最大来源）。本文件按领域
//! 把原独立的测试文件合并为一个 target，各子模块内容与拆分前逐字一致：
//!
//! - [`control_client`]：控制客户端缓存落盘 / HTTP / 离线降级；
//! - [`production_wiring`]：生产接线（构建路径上的真实依赖组合）；
//! - [`h1_agent_handle`]：Harmony H1 Agent 句柄。

#[path = "control/control_client.rs"]
mod control_client;
#[path = "control/h1_agent_handle.rs"]
mod h1_agent_handle;
#[path = "control/production_wiring.rs"]
mod production_wiring;
