//! M6 生产接线：Router 入站准入钩子。
//!
//! 专用中继必须「先准入、再转发」，否则会退化为开放 UDP 代理。本 trait 让
//! [`crate::Router`] 在处理任何入站帧（Gossip / Ping / Data / 中继过境帧）之前
//! 调用外部准入策略；返回 `false` 立即丢弃并计数。
//!
//! 未设置 filter 的普通节点行为不变（全部放行），因此不影响 M3/M4/M5 已有语义。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use mobihop_proto::{decode_frame, MessageType, NodeId};

/// 入站帧准入策略。
///
/// `frame` 是完整线速帧（32B 头 + 载荷）。实现应**只读头部**做决策，绝不解密载荷；
/// 中继侧据此实现「未认证节点的业务帧一律拒绝」。
pub trait IngressFilter: Send + Sync {
    fn admit(&self, from: NodeId, frame: &[u8]) -> bool;
}

/// 默认策略：全部放行（未显式设置 filter 时使用）。
#[derive(Clone, Copy, Debug, Default)]
pub struct AllowAllIngress;

impl IngressFilter for AllowAllIngress {
    fn admit(&self, _from: NodeId, _frame: &[u8]) -> bool {
        true
    }
}

/// 按消息类型白名单放行的策略（简单中继准入 / 测试用）。
///
/// 用于验证「只放行控制帧、拒绝业务帧」这类基础策略；生产中继应使用
/// `mobihop-relay` 的会话准入实现（带令牌认证、配额与限速）。
#[derive(Clone, Debug)]
pub struct MessageTypeIngress {
    allowed: Vec<MessageType>,
    pub dropped: Arc<AtomicU64>,
}

impl MessageTypeIngress {
    pub fn new(allowed: Vec<MessageType>) -> Self {
        Self {
            allowed,
            dropped: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

impl IngressFilter for MessageTypeIngress {
    fn admit(&self, _from: NodeId, frame: &[u8]) -> bool {
        let permitted = decode_frame(frame)
            .map(|(header, _)| self.allowed.contains(&header.msg_type))
            .unwrap_or(false);
        if !permitted {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
        permitted
    }
}
