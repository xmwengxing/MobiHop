//! 安全与准入领域集成测试合并组。
//!
//! cargo 会把 `tests/*.rs` 每个 top-level 文件编成一个独立测试 target，各自
//! 静态链接一份 mobihop-node rlib（链接耗时 / 体积的最大来源）。本文件按领域
//! 把原独立的测试文件合并为一个 target，各子模块内容与拆分前逐字一致：
//!
//! - [`security_node`]：节点安全基线（ACL / 凭据 / 防护）；
//! - [`device_revocation`]：ADR-0022 设备吊销端到端；
//! - [`p5_1_tags`]：P5.1 标签；
//! - [`p5_2_audit_export`]：P5.2 审计导出；
//! - [`p5_2_redaction`]：P5.2 脱敏。

#[path = "security/device_revocation.rs"]
mod device_revocation;
#[path = "security/p5_1_tags.rs"]
mod p5_1_tags;
#[path = "security/p5_2_audit_export.rs"]
mod p5_2_audit_export;
#[path = "security/p5_2_redaction.rs"]
mod p5_2_redaction;
#[path = "security/security_node.rs"]
mod security_node;
