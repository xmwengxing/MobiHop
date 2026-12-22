//! M7 控制面服务层：注册 / 授权 / 撤销 / 心跳 / ACL 签发 / 审计。
//!
//! 安全纪律：
//! - 注册请求由设备身份密钥自签名，验签 + node_id 绑定校验（防冒充）；
//! - 控制面用**独立**签名密钥签发 ACL（与设备身份、隧道密钥、会话密钥分离）；
//! - 私钥 / 令牌绝不写日志、API 响应或审计 detail；
//! - 撤销后 ACL 版本递增，心跳周期 ≤ 10s 保证 30s 内全网生效。

use std::sync::Arc;
use std::time::Duration;

use mobihop_crypto::identity::IdentityKey;
use mobihop_crypto::{sign_acl, verify_register};
use mobihop_proto::{
    AclAction, AclRule, AuditAction, AuditEvent, DeviceStatus, HeartbeatRequest, HeartbeatResponse,
    NodeId, RegisterRequest, RegisterResponse, SignedAcl,
};

use crate::ipam::Ipam;
use crate::store::{ControlState, DeviceRecord, SharedStore, StoreError};

/// 控制面服务错误（映射到 API 状态码）。
#[derive(Debug, thiserror::Error)]
pub enum ControlError {
    #[error("{0}")]
    Store(#[from] StoreError),
    #[error("authentication failed")]
    Auth,
    #[error("not found: {0}")]
    NotFound(NodeId),
    #[error("bad request: {0}")]
    BadRequest(String),
}

/// 当前 ACL 版本计数器与签发密钥。
pub struct AclIssuer {
    key: IdentityKey,
}

impl AclIssuer {
    pub fn new(key: IdentityKey) -> Self {
        Self { key }
    }

    /// 签发新版本 ACL（版本由 state.acl_version 单调递增）。
    ///
    /// P0-5：`peer_tags` 是控制面对设备标签的背书，随签名 ACL 一起下发。
    pub fn issue(
        &self,
        state: &mut ControlState,
        network_id: [u8; 32],
        rules: Vec<AclRule>,
        default_action: AclAction,
        peer_tags: Vec<mobihop_proto::PeerTags>,
        now_ms: u64,
    ) -> SignedAcl {
        state.acl_version = state.acl_version.saturating_add(1);
        let mut acl = SignedAcl {
            version: state.acl_version,
            network_id,
            issued_at_ms: now_ms,
            default_action,
            rules,
            peer_tags,
            issuer_pubkey: [0u8; 32],
            signature: Vec::new(),
            sig_version: None,
            raw_signed_bytes: None,
        };
        if let Err(error) = sign_acl(&self.key, &mut acl) {
            tracing::error!(%error, "签发 ACL 失败：本次 ACL 将不带有效签名");
        }
        state.acl = Some(acl.clone());
        acl
    }
}

/// 控制面核心服务。
pub struct ControlService {
    store: SharedStore,
    ipam: Ipam,
    issuer: AclIssuer,
    network_id: [u8; 32],
    heartbeat_interval: Duration,
}

impl ControlService {
    pub fn new(
        store: SharedStore,
        ipam: Ipam,
        issuer: IdentityKey,
        network_id: [u8; 32],
        heartbeat_interval: Duration,
    ) -> Self {
        Self {
            store,
            ipam,
            issuer: AclIssuer::new(issuer),
            network_id,
            heartbeat_interval,
        }
    }

    pub fn store(&self) -> &SharedStore {
        &self.store
    }

    pub fn heartbeat_interval_ms(&self) -> u64 {
        self.heartbeat_interval.as_millis() as u64
    }

    fn record_audit(
        state: &mut ControlState,
        actor: &str,
        action: AuditAction,
        target: Option<NodeId>,
        detail: &str,
    ) {
        state.audit.push(AuditEvent {
            at_ms: now_ms(),
            actor: actor.to_string(),
            action,
            target,
            detail: detail.to_string(),
        });
    }

    /// 设备注册：验签 → 去重 → 置 `Pending` → 审计。
    pub fn register(&self, req: RegisterRequest) -> Result<RegisterResponse, ControlError> {
        verify_register(&req).map_err(|_| ControlError::Auth)?;
        let now = now_ms();
        let node_id = req.node_id;
        self.store.with_state(&mut |state| {
            if state.devices.contains_key(&node_id.to_string()) {
                return Err(StoreError::DeviceExists(node_id));
            }
            let record = DeviceRecord {
                node_id,
                identity_pubkey: req.identity_pubkey,
                hostname: req.hostname.clone(),
                os_arch: req.os_arch.clone(),
                status: DeviceStatus::Pending,
                virtual_ipv4: None,
                virtual_ipv6: None,
                registered_at_ms: now,
                approved_at_ms: None,
                revoked_at_ms: None,
            };
            state.devices.insert(node_id.to_string(), record);
            Self::record_audit(
                state,
                &req.hostname,
                AuditAction::Register,
                Some(node_id),
                "设备已注册，等待授权",
            );
            Ok(())
        })?;
        Ok(RegisterResponse {
            node_id,
            status: DeviceStatus::Pending,
            virtual_ipv4: None,
            virtual_ipv6: None,
            acl: None,
            heartbeat_interval_ms: self.heartbeat_interval_ms(),
        })
    }

    /// 管理员授权：分配 IP → `Approved` → 审计 → 返回含 ACL 的应答。
    pub fn approve(
        &self,
        node_id: NodeId,
        actor: &str,
        requested_v4: Option<std::net::Ipv4Addr>,
        requested_v6: Option<std::net::Ipv6Addr>,
    ) -> Result<RegisterResponse, ControlError> {
        let now = now_ms();
        let ipam = &self.ipam;
        let key = node_id.to_string();
        self.store.with_state(&mut |state| {
            let (current_status, current_v4, current_v6) = {
                let record = state
                    .devices
                    .get(&key)
                    .ok_or(StoreError::DeviceNotFound(node_id))?;
                (record.status, record.virtual_ipv4, record.virtual_ipv6)
            };
            if current_status == DeviceStatus::Revoked {
                return Err(StoreError::NotApproved(node_id));
            }
            // 幂等保护：已授权设备在未指定新地址（或请求地址与当前一致）时复用既有租约，
            // 避免重复审批耗尽地址池或残留孤儿分配记录。
            let reuse_existing = current_status == DeviceStatus::Approved
                && current_v4.is_some()
                && (requested_v4.is_none() || requested_v4 == current_v4)
                && (requested_v6.is_none() || requested_v6 == current_v6);
            let (v4, v6) = if reuse_existing {
                (current_v4, current_v6)
            } else {
                if current_status == DeviceStatus::Approved {
                    ipam.release(state, node_id);
                }
                ipam.allocate(state, node_id, requested_v4, requested_v6)?
            };
            let record = state
                .devices
                .get_mut(&key)
                .ok_or(StoreError::DeviceNotFound(node_id))?;
            record.status = DeviceStatus::Approved;
            record.virtual_ipv4 = v4;
            record.virtual_ipv6 = v6;
            if record.approved_at_ms.is_none() {
                record.approved_at_ms = Some(now);
            }
            if !reuse_existing {
                Self::record_audit(
                    state,
                    actor,
                    AuditAction::Approve,
                    Some(node_id),
                    "设备已授权",
                );
            }
            Ok(())
        })?;
        // 定向读取授权结果（避免为构造应答再全量加载状态）。
        let record = self
            .store
            .device_record(&key)
            .ok_or(ControlError::NotFound(node_id))?;
        let (acl, _) = self.store.acl_current();
        Ok(RegisterResponse {
            node_id,
            status: record.status,
            virtual_ipv4: record.virtual_ipv4,
            virtual_ipv6: record.virtual_ipv6,
            acl,
            heartbeat_interval_ms: self.heartbeat_interval_ms(),
        })
    }

    /// 撤销设备：回收 IP → `Revoked` → ACL 版本递增 → 审计。
    pub fn revoke(
        &self,
        node_id: NodeId,
        reason: &str,
        actor: &str,
    ) -> Result<DeviceRecord, ControlError> {
        let now = now_ms();
        let issuer = &self.issuer;
        let ipam = &self.ipam;
        // P0-5：必须在 with_state 持锁之前读取标签，避免重入存储锁。
        let peer_tags = self.endorsed_peer_tags();
        self.store.with_state(&mut |state| {
            // 先回收 IP（需要 &mut state），再取设备记录修改。
            ipam.release(state, node_id);
            let record = state
                .devices
                .get_mut(&node_id.to_string())
                .ok_or(StoreError::DeviceNotFound(node_id))?;
            record.status = DeviceStatus::Revoked;
            record.virtual_ipv4 = None;
            record.virtual_ipv6 = None;
            record.revoked_at_ms = Some(now);
            Self::record_audit(state, actor, AuditAction::Revoke, Some(node_id), reason);
            // P1-5：吊销必须同步生成最高优先级 Deny 规则（双向），
            // 只靠节点自己看到 revoked 不够——其它成员继续与它互通就是绕过。
            let mut rules = state
                .acl
                .as_ref()
                .map(|a| a.rules.clone())
                .unwrap_or_default();
            rules.retain(|r| {
                !(r.priority == 0
                    && r.action == AclAction::Deny
                    && (r.src == mobihop_proto::AclEndpoint::Node(node_id)
                        || r.dst == mobihop_proto::AclEndpoint::Node(node_id)))
            });
            let deny_rule = |src: mobihop_proto::AclEndpoint, dst: mobihop_proto::AclEndpoint| {
                mobihop_proto::AclRule {
                    priority: 0,
                    action: AclAction::Deny,
                    src,
                    dst,
                    protocol: mobihop_proto::AclProtocol::Any,
                    dst_port: None,
                    src_tags: Vec::new(),
                }
            };
            rules.insert(
                0,
                deny_rule(
                    mobihop_proto::AclEndpoint::Node(node_id),
                    mobihop_proto::AclEndpoint::Any,
                ),
            );
            rules.insert(
                1,
                deny_rule(
                    mobihop_proto::AclEndpoint::Any,
                    mobihop_proto::AclEndpoint::Node(node_id),
                ),
            );
            let default = state
                .acl
                .as_ref()
                .map(|a| a.default_action)
                .unwrap_or(AclAction::Deny);
            let network_id = self.network_id;
            let _ = issuer.issue(state, network_id, rules, default, peer_tags.clone(), now);
            Ok(())
        })?;
        self.store
            .device_record(&node_id.to_string())
            .ok_or(ControlError::NotFound(node_id))
    }

    /// P0-5：从存储读取管理员分配的设备标签，组装成控制面背书的 `PeerTags`。
    /// 无法解析为 NodeId 的行直接忽略（不背书任何非法 ID）。
    pub fn endorsed_peer_tags(&self) -> Vec<mobihop_proto::PeerTags> {
        self.store
            .device_tags()
            .into_iter()
            .filter_map(|(node_id, tags)| {
                let node_id = crate::store::parse_node_id_str(&node_id)?;
                if tags.is_empty() {
                    return None;
                }
                Some(mobihop_proto::PeerTags { node_id, tags })
            })
            .collect()
    }

    /// 心跳：撤销检查 + 增量 ACL 下发（定向读取，不加载全量状态）。
    pub fn heartbeat(&self, req: HeartbeatRequest) -> Result<HeartbeatResponse, ControlError> {
        let key = req.node_id.to_string();
        let Some(record) = self.store.device_record(&key) else {
            return Err(ControlError::NotFound(req.node_id));
        };
        let (current_acl, acl_version) = self.store.acl_current();
        let revoked = record.status == DeviceStatus::Revoked;
        // ACL 下发判据：**仅当客户端版本与控制面当前版本完全相同时省略**。
        //
        // 不能用「客户端版本 >= 控制面版本就跳过」：控制面数据目录重建 / 回滚后，
        // 其版本号会从头开始（变小），而客户端仍持有旧的高版本号 →
        // 该判据会永久阻止下发 → **节点策略被冻结在旧版本**（真机实测发现）。
        // 客户端侧已实现「版本不同即采纳（控制面为权威）」，故这里只需比较相等性。
        let acl = if revoked || req.acl_version == acl_version {
            None
        } else {
            current_acl
        };
        Ok(HeartbeatResponse {
            acl,
            revoked,
            heartbeat_interval_ms: self.heartbeat_interval_ms(),
            // 迭代 5：远程动作由控制台层（`console`）在心跳后置入，
            // 这里保持空列表，保证 M7 语义不变（旧节点忽略未知字段）。
            commands: Vec::new(),
            accepts_action_report: true,
        })
    }

    /// 发布新 ACL（版本单调递增 + 独立密钥签发 + 审计）。
    pub fn publish_acl(
        &self,
        rules: Vec<AclRule>,
        default_action: AclAction,
        actor: &str,
    ) -> Result<SignedAcl, ControlError> {
        let now = now_ms();
        let issuer = &self.issuer;
        let network_id = self.network_id;
        let peer_tags = self.endorsed_peer_tags();
        self.store.with_state(&mut |state| {
            let acl = issuer.issue(
                state,
                network_id,
                rules.clone(),
                default_action,
                peer_tags.clone(),
                now,
            );
            Self::record_audit(
                state,
                actor,
                AuditAction::AclPublish,
                None,
                &format!("发布 ACL v{}", acl.version),
            );
            Ok(())
        })?;
        Ok(self.current_acl().unwrap_or_else(|| SignedAcl {
            version: 0,
            network_id,
            issued_at_ms: now,
            default_action,
            rules: Vec::new(),
            peer_tags: Vec::new(),
            issuer_pubkey: [0u8; 32],
            signature: Vec::new(),
            sig_version: None,
            raw_signed_bytes: None,
        }))
    }

    /// P0-5：设备标签变更后重签当前 ACL（版本递增），让节点尽快收到新的标签背书。
    pub fn republish_acl_for_tags(&self, actor: &str) -> Result<Option<SignedAcl>, ControlError> {
        let Some(current) = self.current_acl() else {
            return Ok(None);
        };
        let acl = self.publish_acl(current.rules, current.default_action, actor)?;
        Ok(Some(acl))
    }

    /// 当前 ACL（定向读取）。
    pub fn current_acl(&self) -> Option<SignedAcl> {
        self.store.acl_current().0
    }

    /// 设备列表。
    pub fn devices(&self) -> Vec<DeviceRecord> {
        self.store.devices()
    }

    /// 审计事件。
    pub fn audit(&self) -> Vec<AuditEvent> {
        self.store.audit()
    }

    /// 健康快照。
    pub fn health(&self) -> HealthSnapshot {
        let state = self.store.state();
        HealthSnapshot {
            ok: true,
            acl_version: state.acl_version,
            devices: state.devices.len(),
            approved: state
                .devices
                .values()
                .filter(|d| d.status == DeviceStatus::Approved)
                .count(),
            revoked: state
                .devices
                .values()
                .filter(|d| d.status == DeviceStatus::Revoked)
                .count(),
        }
    }
}

/// 健康快照。
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct HealthSnapshot {
    pub ok: bool,
    pub acl_version: u64,
    pub devices: usize,
    pub approved: usize,
    pub revoked: usize,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 共享服务句柄。
pub type SharedService = Arc<ControlService>;
