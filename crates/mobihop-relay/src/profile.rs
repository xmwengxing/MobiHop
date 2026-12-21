//! 中继 profile 装配（描述符 + 零拷贝转发引擎）。
//!
//! ## 已实现
//!
//! - 用身份 / 隧道密钥构造并自签 [`NodeDescriptor`]，置 `CAP_RELAY` 能力位；
//!   签发后立即 `verify()` 自校验，再交给 [`Gossip`] 生成可发布快照。
//! - `attach_router` 复用 [`mobihop_routing::Router`] 作为零拷贝转发引擎，并调用
//!   `Router::set_capabilities(CAP_RELAY)` 让 **Router 本地描述符**也发布能力位
//!   （上一轮「描述符与 Router 能力位不统一」的边界已补齐）。
//! - 把 [`RelaySessionManager`] 挂到 profile 上，作为准入 / 限速 / 统计的入口。
//!
//! ## 与真实服务的分工
//!
//! 本模块是**轻量装配原语**；真实 socket 绑定、入站准入钩子、RelayMgmt 驱动与
//! 周期清理都在 [`crate::server::RelayServer`] / [`crate::server::run_relay`]。
//! 若只要一个可发布能力位的 Router（例如嵌入测试），用 `attach_router` 即可；
//! 要起服用 `run_relay`。
//!
//! ## 边界
//!
//! - `attach_router` **不**绑定 socket、**不**安装 `RelayAdmission`，因此单独使用它
//!   不构成「先准入再转发」的中继（那由 `RelayServer::start` 负责）。
//! - 按设计 **无 TUN / 无数据面流水线 / 绝不解密**：不创建虚拟网卡、不读写 IP 包、
//!   不持有端到端会话密钥；`local_rx` 里的完整加密帧由调用方决定如何处理。

use bytes::Bytes;
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::NodeId;
use mobihop_routing::{with_os_capability_bits, Gossip, NodeDescriptor, Router, CAP_RELAY};
use tokio::sync::mpsc;

use crate::error::RelayError;
use crate::manager::{RelayConfig, RelaySessionManager};

/// 节点 profile 标识（无 TUN、仅转发）。
pub const RELAY_PROFILE: &str = "no-tun-forward-only";

fn signed_relay_descriptor(
    identity: &IdentityKey,
    tunnel: &TunnelKey,
) -> Result<NodeDescriptor, RelayError> {
    let mut descriptor = NodeDescriptor::new(identity, tunnel);
    // 直接赋值会清掉描述符自带的 OS 位，须带 OS 位发布（设备列表要显示系统）。
    descriptor.capabilities = with_os_capability_bits(CAP_RELAY);
    descriptor
        .sign(identity)
        .map_err(|e| RelayError::Routing(e.to_string()))?;
    // 自校验：确保发布出去的描述符一定验签通过、node_id 与身份公钥绑定。
    descriptor
        .verify()
        .map_err(|e| RelayError::Routing(e.to_string()))?;
    Ok(descriptor)
}

/// 专用中继 profile。
pub struct RelayProfile {
    descriptor: NodeDescriptor,
    manager: RelaySessionManager,
}

impl RelayProfile {
    /// 生产构造：墙钟时钟。
    pub fn new(
        config: RelayConfig,
        identity: &IdentityKey,
        tunnel: &TunnelKey,
    ) -> Result<Self, RelayError> {
        let descriptor = signed_relay_descriptor(identity, tunnel)?;
        let manager = RelaySessionManager::new(config)?;
        Ok(Self {
            descriptor,
            manager,
        })
    }

    /// 确定性构造：时钟固定在 `now_ms`（单测 / 离线装配）。
    pub fn with_now_ms(
        config: RelayConfig,
        identity: &IdentityKey,
        tunnel: &TunnelKey,
        now_ms: u64,
    ) -> Result<Self, RelayError> {
        let descriptor = signed_relay_descriptor(identity, tunnel)?;
        let manager = RelaySessionManager::with_now_ms(config, now_ms)?;
        Ok(Self {
            descriptor,
            manager,
        })
    }

    pub fn descriptor(&self) -> &NodeDescriptor {
        &self.descriptor
    }

    pub fn node_id(&self) -> NodeId {
        self.descriptor.node_id
    }

    pub fn capabilities(&self) -> u32 {
        self.descriptor.capabilities
    }

    pub fn profile_kind(&self) -> &'static str {
        RELAY_PROFILE
    }

    pub fn manager(&self) -> &RelaySessionManager {
        &self.manager
    }

    pub fn manager_mut(&mut self) -> &mut RelaySessionManager {
        &mut self.manager
    }

    /// 生成可经 Gossip 发布的描述符快照（带 `CAP_RELAY`，已验签）。
    ///
    /// [`Gossip::new`] 会把自身描述符插入 LSDB 并验签，因此这里同时充当
    /// 「描述符可发布性」的校验：伪造 / 篡改 / node_id 不匹配会直接返回错误。
    pub fn publishable_snapshot(&self) -> Result<Vec<NodeDescriptor>, RelayError> {
        let gossip =
            Gossip::new(self.descriptor.clone()).map_err(|e| RelayError::Routing(e.to_string()))?;
        Ok(gossip.snapshot())
    }

    /// 装配零拷贝转发引擎并发布 `CAP_RELAY`（须在 tokio runtime 内调用）。
    ///
    /// 返回 `(Router, 本地交付帧接收端)`：过境帧由 `Router::process_frame` 内部
    /// 零拷贝中继（只读 32B 头、TTL 递减、置 Relayed 标志），**不经过**任何解密；
    /// `local_rx` 收到的是发往本节点的完整加密帧。
    ///
    /// 调用方须传入与 `descriptor` 相同的身份 / 隧道密钥；本 profile 不持久化私钥
    /// （持久化见 [`crate::keystore`]）。
    pub async fn attach_router(
        &self,
        identity: IdentityKey,
        tunnel: TunnelKey,
    ) -> Result<(Router, mpsc::Receiver<Bytes>), RelayError> {
        let (router, data_rx) =
            Router::new(identity, tunnel).map_err(|e| RelayError::Routing(e.to_string()))?;
        router
            .set_capabilities(CAP_RELAY)
            .await
            .map_err(|e| RelayError::Routing(e.to_string()))?;
        Ok((router, data_rx))
    }
}
