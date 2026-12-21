//! 路由层错误。

/// 路由层错误。
#[derive(Debug, thiserror::Error)]
pub enum RoutingError {
    /// 描述符序列化失败。
    #[error("descriptor serialization: {0}")]
    Serialization(String),
    /// 描述符签名无效（伪造）。
    #[error("invalid descriptor signature")]
    BadSignature,
    /// node_id 与身份公钥派生值不符。
    #[error("node_id does not match identity pubkey")]
    NodeIdMismatch,
    /// 描述符 seq 陈旧（不新鲜）。
    #[error("stale descriptor seq")]
    StaleSeq,
    /// 描述符租约过期。
    #[error("descriptor lease expired")]
    Expired,
    /// 协议编解码失败。
    #[error("protocol codec: {0}")]
    Proto(String),
    /// 转发表中无到目的地的路由。
    #[error("no route to destination")]
    NoRoute,
    /// Router 已停机（[`crate::Router::shutdown`] 之后不再接受发送）。
    #[error("router is shut down")]
    Closed,
}
