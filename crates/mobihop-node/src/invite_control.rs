//! N3：邀请会话与「只断开这一台」的节点侧实现。
//!
//! 这里把三件事接在一起：
//! 1. **会话账本**（[`InviteSessionStore`]）负责“哪次临时协助、谁在什么时候进来”；
//! 2. **Router 拒绝策略**（`block_peer` / `evict`）负责本机不再转发、不再接受它的帧；
//! 3. **数据面会话**（`SessionManager::drop_session`）负责立刻清掉端到端会话。
//!
//! 关键语义（ADR-0004）：PSK 是全网共享的，**没有按设备的密码学吊销**。
//! “断开这台”只是本机策略：它换一个入口（别的节点 / 新路由）仍可能回到网络里；
//! 真正让旧成员永久失效的唯一手段是 [`LocalInviteControl::rotate_key`]。

use std::collections::HashMap;
use std::sync::Arc;

use mhop_rpc::config::{
    ConfigStoreError, EndTemporaryResult, InviteGuestInfo, InviteGuestResult, InviteList,
    InviteSessionInfo, NetworkRotateKeyResult, NodeConfigStore, NodeInviteControl,
};
use mobihop_dataplane::SessionManager;
use mobihop_proto::NodeId;
use mobihop_routing::Router;

use crate::config_store::FileConfigStore;
use crate::invite_sessions::{InviteSession, InviteSessionStore};

/// 本机邀请控制：会话账本 + Router 拒绝 + 数据面会话。
pub struct LocalInviteControl {
    store: Arc<FileConfigStore>,
    invites: Arc<InviteSessionStore>,
    router: Router,
    sessions: SessionManager,
    self_id: NodeId,
    /// Phase 2：统一准入守卫；存在时密码学吊销优先于一切本地解封操作。
    admission_guard: Option<Arc<crate::admission_guard::PeerAdmissionGuard>>,
}

impl LocalInviteControl {
    pub fn new(
        store: Arc<FileConfigStore>,
        invites: Arc<InviteSessionStore>,
        router: Router,
        sessions: SessionManager,
        self_id: NodeId,
    ) -> Self {
        Self {
            store,
            invites,
            router,
            sessions,
            self_id,
            admission_guard: None,
        }
    }

    /// Phase 2：接入统一准入守卫（密码学吊销优先）。
    pub fn with_admission_guard(
        mut self,
        guard: Arc<crate::admission_guard::PeerAdmissionGuard>,
    ) -> Self {
        self.admission_guard = Some(guard);
        self
    }

    /// 当前在线节点快照 `(node_id, alias, virtual_ipv4)`。
    ///
    /// 「在线」必须按**活链路**判定，不能只看 LSDB 描述符：受邀方换网/重启后旧描述符
    /// 还会留到租约过期，若把它算进 `known_peers`，新邀请就会漏掉真正刚连上的设备
    /// （真机已踩：会话 `guests` 为空，UI 无法断开）。
    async fn online(&self) -> Vec<(String, String, String)> {
        let descriptors = self.router.descriptors().await;
        let mut out = Vec::new();
        for d in descriptors {
            if d.node_id == self.self_id || !self.router.has_link(d.node_id).await {
                continue;
            }
            out.push((
                d.node_id.to_string(),
                d.alias.unwrap_or_default(),
                d.virtual_ipv4.map(|ip| ip.to_string()).unwrap_or_default(),
            ));
        }
        out
    }

    fn parse_guest(node_id: &str) -> Result<NodeId, ConfigStoreError> {
        let id = crate::config::parse_node_id(node_id.trim())
            .map_err(|e| ConfigStoreError::Invalid(format!("设备 id 不合法：{e}")))?;
        Ok(id)
    }

    /// 把账本会话转成对外视图；`online` 为当前在线节点集合。
    fn view(&self, session: &InviteSession, online: &HashMap<String, bool>) -> InviteSessionInfo {
        let now = now_ms();
        InviteSessionInfo {
            id: session.id.clone(),
            network_name: session.network_name.clone(),
            seed_addr: session.seed_addr.clone(),
            created_at_ms: session.created_at_ms,
            expires_at_ms: session.expires_at_ms,
            revoked: session.revoked,
            active: session.is_active(now),
            guests: session
                .guests
                .iter()
                .map(|g| InviteGuestInfo {
                    node_id: g.node_id.clone(),
                    alias: g.alias.clone(),
                    virtual_ipv4: g.virtual_ipv4.clone(),
                    first_seen_ms: g.first_seen_ms,
                    last_seen_ms: g.last_seen_ms,
                    online: online.get(&g.node_id).copied().unwrap_or(false),
                    blocked: g.blocked,
                })
                .collect(),
        }
    }

    fn session_view(
        &self,
        session: &InviteSession,
        online: &HashMap<String, bool>,
    ) -> InviteSessionInfo {
        self.view(session, online)
    }

    /// 会话必须属于当前生效的网络，避免切档案后误断/误放同 NodeId 的设备。
    fn ensure_current_network(&self, session: &InviteSession) -> Result<(), ConfigStoreError> {
        let current = self.store.read()?.network_name;
        if session.network_name == current {
            return Ok(());
        }
        Err(ConfigStoreError::NotFound(format!(
            "邀请会话 {} 属于网络「{}」，不是当前网络「{}",
            session.id, session.network_name, current
        )))
    }

    /// 真正断开一台：先拒绝入口，再摘链路 / 路由，最后清会话。
    async fn cut_peer(&self, node_id: NodeId) {
        if let Some(guard) = &self.admission_guard {
            guard.block_and_cut(node_id).await;
            return;
        }
        self.router.block_peer(node_id);
        self.router.evict(node_id).await;
        self.sessions.drop_session(node_id).await;
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[async_trait::async_trait]
impl NodeInviteControl for LocalInviteControl {
    async fn list(&self) -> Result<InviteList, ConfigStoreError> {
        let online = self.online().await;
        let network_name = self.store.read()?.network_name;
        self.invites
            .attribute_and_save(&online, &network_name)
            .map_err(ConfigStoreError::Unavailable)?;
        let online_set: HashMap<String, bool> =
            online.into_iter().map(|(id, _, _)| (id, true)).collect();
        let mut sessions = self.invites.list().map_err(ConfigStoreError::Unavailable)?;
        // 只展示当前网络的会话：切换档案后旧网络的记录仍保留在账本里，但不该混进来。
        sessions.retain(|s| s.network_name == network_name);
        sessions.sort_by_key(|s| std::cmp::Reverse(s.created_at_ms));
        Ok(InviteList {
            sessions: sessions.iter().map(|s| self.view(s, &online_set)).collect(),
        })
    }

    async fn revoke(&self, id: &str) -> Result<InviteSessionInfo, ConfigStoreError> {
        let session = self
            .invites
            .revoke(id)
            .map_err(ConfigStoreError::NotFound)?;
        let online = self.online().await;
        let online_set: HashMap<String, bool> =
            online.into_iter().map(|(id, _, _)| (id, true)).collect();
        Ok(self.session_view(&session, &online_set))
    }

    async fn disconnect(
        &self,
        id: &str,
        node_id: &str,
    ) -> Result<InviteGuestResult, ConfigStoreError> {
        let peer = Self::parse_guest(node_id)?;
        let session = self
            .invites
            .get(id)
            .map_err(ConfigStoreError::Unavailable)?
            .ok_or_else(|| ConfigStoreError::NotFound(format!("邀请会话不存在：{id}")))?;
        self.ensure_current_network(&session)?;
        if session.guest(&peer.to_string()).is_none() {
            return Err(ConfigStoreError::NotFound(format!(
                "邀请会话 {id} 里没有设备 {peer}"
            )));
        }
        self.cut_peer(peer).await;
        let session = self
            .invites
            .set_blocked(id, &peer.to_string(), true)
            .map_err(ConfigStoreError::Unavailable)?;
        let _ = self.invites.finish_if_empty(id);
        let online = self.online().await;
        let online_set: HashMap<String, bool> =
            online.into_iter().map(|(id, _, _)| (id, true)).collect();
        Ok(InviteGuestResult {
            session: self.session_view(&session, &online_set),
            node_id: peer.to_string(),
            blocked: true,
            message: format!("已断开 {peer}：本机不再接受或转发它的流量（其它设备不受影响）"),
        })
    }

    async fn unblock(
        &self,
        id: &str,
        node_id: &str,
    ) -> Result<InviteGuestResult, ConfigStoreError> {
        let peer = Self::parse_guest(node_id)?;
        let session = self
            .invites
            .get(id)
            .map_err(ConfigStoreError::Unavailable)?
            .ok_or_else(|| ConfigStoreError::NotFound(format!("邀请会话不存在：{id}")))?;
        self.ensure_current_network(&session)?;
        // Phase 2：密码学吊销是最高优先级封禁，邀请控制不能把它解除。
        if self
            .admission_guard
            .as_ref()
            .is_some_and(|g| g.is_revoked(peer))
        {
            return Err(ConfigStoreError::Invalid(format!(
                "设备 {peer} 已被密码学吊销，不能解除封禁"
            )));
        }
        if let Some(guard) = &self.admission_guard {
            if !guard.unblock_if_not_revoked(peer) {
                return Err(ConfigStoreError::Invalid(format!(
                    "设备 {peer} 已被密码学吊销，不能解除封禁"
                )));
            }
        } else {
            self.router.unblock_peer(peer);
        }
        let session = self
            .invites
            .set_blocked(id, &peer.to_string(), false)
            .map_err(ConfigStoreError::Unavailable)?;
        let online = self.online().await;
        let online_set: HashMap<String, bool> =
            online.into_iter().map(|(id, _, _)| (id, true)).collect();
        Ok(InviteGuestResult {
            session: self.session_view(&session, &online_set),
            node_id: peer.to_string(),
            blocked: false,
            message: format!("已允许 {peer} 再次连接；它下一帧会重新握手"),
        })
    }

    async fn rotate_key(&self) -> Result<NetworkRotateKeyResult, ConfigStoreError> {
        let mut result = self.store.rotate_network_key()?;
        let revoked = self
            .invites
            .revoke_all(&result.network_name)
            .map_err(ConfigStoreError::Unavailable)?;
        // 只有新密钥真的已经生效，旧的本地拒绝名单才失去意义；
        // 若 live apply 失败（运行态仍是旧密钥），保留拒绝名单，避免被断开的成员立刻回来。
        if result.applied {
            for peer in self.router.blocked_peers() {
                // Phase 2：密码学吊销的设备不因轮换密钥而解封。
                if self
                    .admission_guard
                    .as_ref()
                    .is_some_and(|g| g.is_revoked(peer))
                {
                    continue;
                }
                self.router.unblock_peer(peer);
            }
        }
        result.revoked_sessions = result.revoked_sessions.saturating_add(revoked);
        result.message = format!("{}（已作废 {revoked} 个邀请会话）", result.message);
        Ok(result)
    }

    async fn end_temporary(&self) -> Result<EndTemporaryResult, ConfigStoreError> {
        let online = self.online().await;
        let online_set: HashMap<String, bool> =
            online.into_iter().map(|(id, _, _)| (id, true)).collect();
        let sessions = self.invites.list().map_err(ConfigStoreError::Unavailable)?;
        // 只看当前网络：切换档案后旧网络的会话不该误伤新网络里的同名设备。
        let network_name = self.store.read()?.network_name;
        let relevant: Vec<&InviteSession> = sessions
            .iter()
            .filter(|s| s.network_name == network_name)
            .collect();
        let active: Vec<&InviteSession> = relevant
            .iter()
            .copied()
            .filter(|s| s.is_active(now_ms()))
            .collect();
        let session_id = match active.as_slice() {
            [one] => Some(one.id.clone()),
            _ => None,
        };
        let mut disconnected = 0usize;
        // 断开的范围是「当前网络下所有记录过的受邀客」，不限于仍在有效期的会话：
        // 过期或已撤销的链接放进来的设备同样必须离开。
        for session in &relevant {
            for guest in &session.guests {
                if guest.blocked {
                    continue;
                }
                if let Ok(peer) = Self::parse_guest(&guest.node_id) {
                    self.cut_peer(peer).await;
                    let _ = self.invites.set_blocked(&session.id, &guest.node_id, true);
                    disconnected += 1;
                }
            }
            let _ = self.invites.revoke(&session.id);
        }
        let (restored_id, restored_name, _restored) = self.store.end_temporary_network()?;
        let message = match (&restored_id, &restored_name) {
            (Some(_), Some(name)) => format!(
                "已结束临时协助：断开 {disconnected} 台受邀设备，并回滚到「{name}」"
            ),
            _ => format!(
                "已结束临时协助：断开 {disconnected} 台受邀设备；本机没有可回滚的旧网络，当前网络保留"
            ),
        };
        let _ = online_set;
        Ok(EndTemporaryResult {
            session_id,
            disconnected,
            restored_profile_id: restored_id,
            restored_profile_name: restored_name,
            message,
        })
    }
}
