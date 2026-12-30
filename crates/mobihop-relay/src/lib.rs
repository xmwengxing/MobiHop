//! MobiHop 专用中继服务器（M6）。
//!
//! # 定位与设计
//!
//! 中继是一个 **无 TUN、仅转发** 的节点 profile：
//!
//! - **无 TUN**：不创建虚拟网卡、不启动 `mobihop-dataplane` 的 `spawn_engine` 流水线，
//!   不读写任何 IP 包；进程只对完整线速帧（32B 头 + 载荷）做准入与转发决策。
//! - **仅转发**：转发路径复用 [`mobihop_routing::Router`] 的零拷贝中继
//!   （`relay_frame` 原地重写 32B 头部、复用载荷分配），本 crate 不重复实现转发逻辑。
//! - **绝不解密**：端到端会话密钥只存在于通信两端（见
//!   [`mobihop_crypto::session::establish_session`]）。中继只调用
//!   [`mobihop_proto::Header::decode`] 解析 32B 头部用于准入与路由，
//!   **不持有、也无法获得**任何会话密钥，因此无法认证或解密过境载荷；
//!   载荷完整性由端节点的 AEAD 负责。
//! - **禁止开放 UDP 代理**：生产路径由 [`admission::RelayAdmission`] 安装到
//!   `Router::set_ingress_filter`，**任何入站帧在处理前先过准入**；业务帧
//!   （`Data` / `Handshake` / `HolePunch` / 未来任何新类型）零豁免地走
//!   [`manager::RelaySessionManager::forward`]，未认证 / 超时 / 超限一律丢弃。
//!
//! # 模块
//!
//! | 模块 | 职责 |
//! | --- | --- |
//! | [`error`] | 统一错误类型（不含令牌原文） |
//! | [`session`] | 单会话状态、认证态、精确滑动配额窗口、tx/rx 计数 |
//! | [`manager`] | 令牌常量时间认证、会话绑定、准入、限速、统计、健康检查 |
//! | [`admission`] | `IngressFilter` 实现：控制帧放行、业务帧强制准入 |
//! | [`mgmt`] | 0x06 RelayMgmt 状态机（纯函数）+ 回帧编码 |
//! | [`keystore`] | 身份 / 隧道密钥持久化 |
//! | [`server`] | `RelayServer` / `run_relay`：真实 UDP 起服与后台任务 |
//! | [`profile`] | 轻量装配原语（带 `CAP_RELAY` 的签名描述符 + Router） |
//!
//! # 生产接线（第二轮已补齐）
//!
//! [`server::RelayServer::start`] 完成：密钥持久化 → `Router::new` →
//! `set_capabilities(CAP_RELAY)` → `set_ingress_filter(RelayAdmission)` →
//! `UdpHub::bind` → seed / 入站链路发现 → RelayMgmt 状态机回帧 → 每 1s `expire()`。
//! [`server::run_relay`] 接受任意停机 future（CLI 用 `ctrl_c`）。
//!
//! # 仍然存在的边界（诚实说明）
//!
//! - 控制帧（`RelayMgmt` / `Gossip` / `Ping`）为解除注册死锁、保证 mesh 收敛必须放行，
//!   但**不豁免限速**：令牌模式与房间 Router 由 [`admission::ControlRateLimiter`] 按源
//!   限速（P5.1 默认 100 pkt/s + 64 KiB/s，可配）；盲中继 0x06 管理帧在 `room::run_pump`
//!   按真实源地址限速，Register 另受 40 次/10s 窗口约束，Discover 受 5s 1 次约束。
//! - 回帧用的 `path_overrides` 表只在 `Disconnect` 时移除；心跳超时摘除的会话会留下
//!   残留覆盖项（仅导致向已无链路的邻居静默丢包，不影响安全）。
//! - **WSS 入站**（P4.1）：令牌模式可用 [`server::RelayServerConfig::ws_listen`] 额外监听
//!   TLS/WebSocket 端口，供 UDP 被阻断的节点主动拨号；链路接入后与 UDP 链路完全同权
//!   （同一 `Router`、同一 `RelayAdmission`）。盲中继支持 UDP 与 TCP（`tcp_listen`），
//!   暂不支持 WSS（房间 pump 按真实入站地址工作）。
//! - Windows 下密钥文件通过 `icacls` 收紧为显式 DACL（当前用户 / Administrators / SYSTEM），
//!   Unix 下为 0600，见 [`keystore`] 模块头。
//! - 令牌摘要为 `BLAKE3(token)`，未绑定 `node_id`；跨节点重放防护可后续加固为
//!   `BLAKE3(token || node_id)`。
//! - 节点侧 RelayMgmt 注册/心跳驱动、PathManager 选路覆盖与 Exit Node 数据面属于
//!   `mobihop-node` 的集成范围，不在本 crate。
//!
//! 时间可注入（[`manager::RelaySessionManager::with_now_ms`] / `advance_ms`）
//! 以保证准入逻辑的确定性单测。

pub mod admission;
pub mod error;
pub mod keystore;
pub mod manager;
pub mod mgmt;
pub mod profile;
pub mod room;
pub mod server;
pub mod session;

pub use admission::{BlindAdmission, RelayAdmission, RoomBroadcast};
pub use error::{RateLimitDimension, RelayError};
pub use keystore::{load_keys, load_or_generate_keys, IDENTITY_FILE, TUNNEL_FILE};
pub use manager::{
    constant_time_eq, token_fingerprint, verify_token, BlindDisposition, RelayConfig, RelayMode,
    RelaySessionManager, RelaySnapshot, RoomSnapshot, MIN_TOKEN_LEN,
};
pub use mgmt::{
    encode_relay_reply, handle_relay_message, handle_relay_message_blind, relay_message_node,
};
pub use profile::{RelayProfile, RELAY_PROFILE};
pub use room::BlindRuntime;
pub use server::{run_relay, RelaySeed, RelayServer, RelayServerConfig, RelayWsListen};
pub use session::{room_tag_prefix, QuotaWindow, RelayAuthState, RelaySession, RoomTag};
