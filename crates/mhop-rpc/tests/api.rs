//! 控制面 API 契约与安全集成测试合并组。
//!
//! cargo 会把 `tests/*.rs` 每个 top-level 文件编成一个独立测试 target，各自
//! 静态链接一份 mhop-rpc rlib（链接耗时 / 体积的主要来源之一）。本文件按领域
//! 把原独立的测试文件合并为一个 target，各子模块内容与拆分前逐字一致：
//!
//! - [`api`]：REST/WS 控制 API 总体契约与权限门；
//! - [`d_p2_06_api_path_contract`]：P2.06 API 路径契约；
//! - [`p1_1_alias_conflict`]：P1.1 别名冲突；
//! - [`p2_7_contract`]：P2.7 契约；
//! - [`topo_direct_contract`]：拓扑 / 直连标记与真实状态一致性契约；
//! - [`security_api`]：安全相关 API。

#[path = "api/api.rs"]
mod api;
#[path = "api/d_p2_06_api_path_contract.rs"]
mod d_p2_06_api_path_contract;
#[path = "api/p1_1_alias_conflict.rs"]
mod p1_1_alias_conflict;
#[path = "api/p2_7_contract.rs"]
mod p2_7_contract;
#[path = "api/security_api.rs"]
mod security_api;
#[path = "api/topo_direct_contract.rs"]
mod topo_direct_contract;
#[path = "api/wol.rs"]
mod wol;

// 最小构建（`--no-default-features`）端点门控契约；默认（agent）构建下该模块编译为空。
#[path = "api/minimal_gate.rs"]
mod minimal_gate;
