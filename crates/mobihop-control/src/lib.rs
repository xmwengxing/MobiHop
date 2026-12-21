//! MobiHop 自托管控制面（M7）。
//!
//! 职责：设备注册 / 授权 / 撤销、IPAM（防重复 / 回收 / 网段冲突检查）、
//! 版本化签名 ACL 签发与下发、审计日志。
//!
//! 架构纪律（综合计划 §3.1 / §5.4）：
//! - **控制面与数据面完全分离**；本服务不承载任何业务流量，
//!   业务隧道的中继也不经过控制服务器；
//! - 控制面失联时节点侧继续使用最后有效配置/ACL，**绝不主动关闭已建立隧道**；
//! - 控制面用**独立** Ed25519 签名密钥签发 ACL，与设备身份 / 隧道 / 会话密钥分离。
//!
//! **存储后端说明**：生产控制面（`mobihop-control`）默认采用内置 SQLite（`SqliteStore`，
//! `rusqlite` bundled，WAL + 显式 schema 迁移与在线备份恢复），`deploy/docker-compose.yml`
//! 通过 Caddy TLS 终结反代并将数据落盘到 `/data` 持久卷；同时保留 `ControlStore` 抽象
//! 及其 `FileStore` / `MemoryStore` 实现供轻量嵌入式场景与单测复用。

pub mod api;
pub mod auth;
pub mod console;
pub mod db;
pub mod ipam;
pub mod service;
pub mod store;

pub use api::build_router;
pub use auth::{AuthConfig, AuthStore, Principal, Role};
pub use console::ConsoleStore;
pub use db::{sqlite_store, SqliteStore, SCHEMA_VERSION};
pub use ipam::{Ipam, Ipv4Pool, Ipv6Pool};
pub use service::{ControlError, ControlService, HealthSnapshot};
pub use store::{
    file_store, memory_store, ControlState, ControlStore, DeviceRecord, FileStore, MemoryStore,
    SharedStore, StoreError, UserRecord,
};

/// 控制面默认 HTTP 端口。
pub const DEFAULT_HTTP_PORT: u16 = 8181;
