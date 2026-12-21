//! 网络组建与收敛领域集成测试合并组。
//!
//! cargo 会把 `tests/*.rs` 每个 top-level 文件编成一个独立测试 target，各自
//! 静态链接一份 mobihop-node rlib（链接耗时 / 体积的最大来源）。本文件按领域
//! 把原独立的测试文件合并为一个 target，各子模块内容与拆分前逐字一致：
//!
//! - [`network`]：最小双节点组建/收敛基线；
//! - [`p3_2_alias_dns`]：P3.2 虚拟 IP 别名与 DNS 解析；
//! - [`p2_7_network_events`]：P2.7 网络事件流；
//! - [`reconcile`]：对账/收敛（gossip 与路由状态纠正）。

#[path = "network/external_tun.rs"]
mod external_tun;
#[path = "network/network.rs"]
mod network;
#[path = "network/p2_7_network_events.rs"]
mod p2_7_network_events;
#[path = "network/p3_2_alias_dns.rs"]
mod p3_2_alias_dns;
#[path = "network/reconcile.rs"]
mod reconcile;
