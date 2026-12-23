//! Phase 2：统一设备准入守卫 `PeerAdmissionGuard`。
//!
//! 把历史遗留的四套封禁/吊销路径（`DeviceAdmission` 密码学吊销、控制面
//! `revoked`、`Router::block_peer`、邀请会话 `guest.blocked`）收口到同一处：
//! 任何「吊销 / 断开 / 封禁」都统一执行 **落盘（由 DeviceAdmission / 邀请账本负责）+
//! Router 拒绝 + 摘链 + `SessionManager::drop_session` 清理端到端会话**；
//! 解除封禁前统一检查密码学吊销名单，密码学吊销的设备永远不能被其
//! 他入口（`invite_control::unblock` / `rotate_key` / 审批闸门）重新放行。

use std::sync::Arc;

use mobihop_dataplane::SessionManager;
use mobihop_proto::{NodeId, RevocationList};
use mobihop_routing::Router;

use crate::device_admission::DeviceAdmission;
use crate::invite_sessions::InviteSessionStore;

pub struct PeerAdmissionGuard {
    admission: Arc<DeviceAdmission>,
    router: Router,
    sessions: SessionManager,
}

impl PeerAdmissionGuard {
    pub fn new(admission: Arc<DeviceAdmission>, router: Router, sessions: SessionManager) -> Self {
        Self {
            admission,
            router,
            sessions,
        }
    }

    pub fn admission(&self) -> &Arc<DeviceAdmission> {
        &self.admission
    }

    /// 是否已被密码学吊销（唯一权威判据）。
    pub fn is_revoked(&self, id: NodeId) -> bool {
        self.admission.is_revoked(id)
    }

    /// 本机是否当前封禁该设备（密码学吊销或 Router 拒绝名单）。
    pub fn is_blocked(&self, id: NodeId) -> bool {
        self.admission.is_revoked(id) || self.router.blocked_peers().contains(&id)
    }

    /// 统一执行「拒绝入口 → 摘链 → 清数据面会话」（幂等）。
    pub async fn block_and_cut(&self, id: NodeId) {
        self.router.block_peer(id);
        self.router.evict(id).await;
        self.sessions.drop_session(id).await;
    }

    /// 把当前吊销名单完整同步到 Router 与数据面会话。
    pub async fn enforce_all(&self) {
        for id in self.admission.revoked_peers() {
            self.block_and_cut(id).await;
        }
    }

    /// 签发者吊销一台设备：先落盘（DeviceAdmission::revoke 持久化吊销列表），
    /// 再立即在本机踢出链路与会话。返回新的吊销列表供调用方广播。
    pub async fn revoke(&self, id: NodeId) -> anyhow::Result<RevocationList> {
        // DeviceAdmission::revoke 即使落盘失败也已在内存生效；这里无条件执行封禁，
        // 再把落盘错误如实返回给调用方。
        let res = self.admission.revoke(id);
        self.block_and_cut(id).await;
        res
    }

    /// 解除非密码学封禁（例如已批准的待审批设备）；密码学吊销设备返回 `false`。
    pub fn unblock_if_not_revoked(&self, id: NodeId) -> bool {
        if self.admission.is_revoked(id) {
            return false;
        }
        self.router.unblock_peer(id);
        true
    }

    /// 启动时把邀请账本里仍标记为 `blocked` 的访客重新封禁（防止重启后静默解封）。
    /// 返回本次重新封禁的数量。
    pub fn sync_invite_blocks(&self, invites: &InviteSessionStore) -> usize {
        let Ok(sessions) = invites.list() else {
            return 0;
        };
        let mut restored = 0usize;
        for session in sessions {
            for guest in session.guests {
                if !guest.blocked {
                    continue;
                }
                if let Ok(id) = crate::config::parse_node_id(guest.node_id.trim()) {
                    if !self.admission.is_revoked(id) {
                        self.router.block_peer(id);
                    }
                    restored += 1;
                }
            }
        }
        restored
    }
}
