//! 路径 / 打洞领域集成测试合并组。
//!
//! cargo 会把 `tests/*.rs` 每个 top-level 文件编成一个独立测试 target，各自
//! 静态链接一份 mobihop-node rlib（链接耗时 / 体积的最大来源）。本文件按领域
//! 把原独立的测试文件合并为一个 target，各子模块内容与拆分前逐字一致：
//!
//! - [`path`]：路径选择与建链基线；
//! - [`link_heal`]：断链自愈；
//! - [`p2_7_path_closed_loop`]：P2.7 路径闭环；
//! - [`p2_7_override_no_mask`]：P2.7 override 地址不遮蔽直连；
//! - [`punch`]：UDP 打洞核心；
//! - [`punch_public_addr_sweep`]：公网地址扫描打洞；
//! - [`p2_7_measured_pipeline`]：P2.7 实测管线；
//! - [`edge_room_punch_signaling`]：经 Edge Room `RoomLink`（非 UDP 链路）送达的
//!   打洞信令（原独立 target 并入本组：与其他 punch 测试同领域、依赖相同，
//!   单独保留只为单条用例多链一份 node rlib，不划算）。

#[path = "path/edge_room_punch_signaling.rs"]
mod edge_room_punch_signaling;
#[path = "path/link_heal.rs"]
mod link_heal;
#[path = "path/p2_7_measured_pipeline.rs"]
mod p2_7_measured_pipeline;
#[path = "path/p2_7_override_no_mask.rs"]
mod p2_7_override_no_mask;
#[path = "path/p2_7_path_closed_loop.rs"]
mod p2_7_path_closed_loop;
#[path = "path/path.rs"]
mod path;
#[path = "path/punch.rs"]
mod punch;
#[path = "path/punch_public_addr_sweep.rs"]
mod punch_public_addr_sweep;
