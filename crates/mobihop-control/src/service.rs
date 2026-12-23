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
    AclAction, AclEndpoint, AclProtocol, AclRule, AuditAction, AuditEvent, DeviceStatus,
    HeartbeatRequest, HeartbeatResponse, NodeId, RegisterRequest, RegisterResponse, SignedAcl,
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
    ///
    /// 签名失败返回 `Err(StoreError::AclSign)`，**不递增版本、不覆盖 `state.acl`**，
    /// 由 `with_state` 回滚保证不留半写状态（绝不发布无有效签名的 ACL）。
    pub fn issue(
        &self,
        state: &mut ControlState,
        network_id: [u8; 32],
        rules: Vec<AclRule>,
        default_action: AclAction,
        peer_tags: Vec<mobihop_proto::PeerTags>,
        now_ms: u64,
    ) -> Result<SignedAcl, StoreError> {
        let next_version = state.acl_version.saturating_add(1);
        let mut acl = SignedAcl {
            version: next_version,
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
        sign_acl(&self.key, &mut acl).map_err(|e| StoreError::AclSign(e.to_string()))?;
        state.acl_version = next_version;
        state.acl = Some(acl.clone());
        Ok(acl)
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
        self.store.with_state(&mut |state| {
            // 先回收 IP（需要 &mut state），再取设备记录修改。
            ipam.release(state, node_id);
            {
                let record = state
                    .devices
                    .get_mut(&node_id.to_string())
                    .ok_or(StoreError::DeviceNotFound(node_id))?;
                record.status = DeviceStatus::Revoked;
                record.virtual_ipv4 = None;
                record.virtual_ipv6 = None;
                record.revoked_at_ms = Some(now);
            }
            // P1-5：吊销必须同步生成最高优先级 Deny 规则（双向），
            // 只靠节点自己看到 revoked 不够——其它成员继续与它互通就是绕过。
            // 在 with_state 内基于最新状态合并全部 Revoked 设备的双向 Deny 并原子签发。
            // 若从未发布过 ACL，节点原本处于直通（未安装 ACL）；吊销只应封禁被吊销节点，
            // 不能顺手把全网其它节点间的通信切到 `default_action = Deny`。
            // 吊销规则本身是显式 Deny，不依赖 default_action 即可命中（含 0x07 节点级门控）。
            let (base_rules, default) = state
                .acl
                .as_ref()
                .map(|a| (a.rules.clone(), a.default_action))
                .unwrap_or((Vec::new(), AclAction::Allow));
            let rules = merge_revocation_rules(state, base_rules);
            let peer_tags = peer_tags_from_state(state);
            let network_id = self.network_id;
            let acl = issuer.issue(state, network_id, rules, default, peer_tags, now)?;
            Self::record_audit(
                state,
                actor,
                AuditAction::Revoke,
                Some(node_id),
                &format!("{reason}；已同步发布吊销 ACL v{}", acl.version),
            );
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
    ///
    /// 当前处于 `Revoked` 状态的设备所对应的双向 `priority=0` 全协议无端口 Deny
    /// 会在签发前自动合并到规则最前面，全量发布不会意外抹掉吊销封禁。
    pub fn publish_acl(
        &self,
        rules: Vec<AclRule>,
        default_action: AclAction,
        actor: &str,
    ) -> Result<SignedAcl, ControlError> {
        let now = now_ms();
        let issuer = &self.issuer;
        let network_id = self.network_id;
        let mut published: Option<SignedAcl> = None;
        self.store.with_state(&mut |state| {
            let merged = merge_revocation_rules(state, rules.clone());
            let peer_tags = peer_tags_from_state(state);
            let acl = issuer.issue(state, network_id, merged, default_action, peer_tags, now)?;
            Self::record_audit(
                state,
                actor,
                AuditAction::AclPublish,
                None,
                &format!("发布 ACL v{}", acl.version),
            );
            published = Some(acl);
            Ok(())
        })?;
        published.ok_or_else(|| {
            ControlError::Store(StoreError::Corrupt("acl publish missing result".into()))
        })
    }

    /// P0-5：设备标签变更后重签当前 ACL（版本递增），让节点尽快收到新的标签背书。
    /// 尚未发布过任何 ACL 时只保留标签，不凭空创建默认拒绝策略（返回 `Ok(None)`）。
    pub fn republish_acl_for_tags(&self, actor: &str) -> Result<Option<SignedAcl>, ControlError> {
        let now = now_ms();
        let issuer = &self.issuer;
        let network_id = self.network_id;
        let mut published: Option<SignedAcl> = None;
        self.store.with_state(&mut |state| {
            let Some((base_rules, default)) = state
                .acl
                .as_ref()
                .map(|a| (a.rules.clone(), a.default_action))
            else {
                return Ok(());
            };
            let rules = merge_revocation_rules(state, base_rules);
            let peer_tags = peer_tags_from_state(state);
            let acl = issuer.issue(state, network_id, rules, default, peer_tags, now)?;
            Self::record_audit(
                state,
                actor,
                AuditAction::AclPublish,
                None,
                &format!("标签变更重签 ACL v{}", acl.version),
            );
            published = Some(acl);
            Ok(())
        })?;
        Ok(published)
    }

    /// 原子地更新设备标签并在同一存储事务内重签当前 ACL（同时更新 `peer_tags` 背书）。
    ///
    /// - 校验标签数量（≤32）与单标签长度（trim 后 1–32 字符），非法返回 `BadRequest`（400）；
    /// - 设备不存在返回 `DeviceNotFound`（404）；
    /// - 标签写入 `ControlState::device_tags`（由 `SqliteStore` 在同一事务内落到 `device_meta.tags`），
    ///   签名失败时整个闭包报错回滚，标签与 ACL 都不会半更新；
    /// - 若从未发布过 ACL，只持久化标签、不新建默认拒绝 ACL（返回 `Ok(None)`）。
    pub fn set_device_tags_and_publish(
        &self,
        node_id: NodeId,
        tags: &[String],
        actor: &str,
    ) -> Result<Option<SignedAcl>, ControlError> {
        if tags.len() > 32 {
            return Err(ControlError::BadRequest("标签最多 32 个".into()));
        }
        let mut normalized = Vec::with_capacity(tags.len());
        for t in tags {
            let trimmed = t.trim();
            if trimmed.is_empty() || trimmed.chars().count() > 32 {
                return Err(ControlError::BadRequest("标签需为 1–32 字符".into()));
            }
            normalized.push(trimmed.to_string());
        }
        let now = now_ms();
        let issuer = &self.issuer;
        let network_id = self.network_id;
        let key = node_id.to_string();
        let mut published: Option<SignedAcl> = None;
        self.store.with_state(&mut |state| {
            if !state.devices.contains_key(&key) {
                return Err(StoreError::DeviceNotFound(node_id));
            }
            if normalized.is_empty() {
                state.device_tags.remove(&key);
            } else {
                state.device_tags.insert(key.clone(), normalized.clone());
            }
            let Some((base_rules, default)) = state
                .acl
                .as_ref()
                .map(|a| (a.rules.clone(), a.default_action))
            else {
                Self::record_audit(
                    state,
                    actor,
                    AuditAction::AclPublish,
                    Some(node_id),
                    "更新设备标签背书（尚未发布 ACL）",
                );
                return Ok(());
            };
            let rules = merge_revocation_rules(state, base_rules);
            let peer_tags = peer_tags_from_state(state);
            let acl = issuer.issue(state, network_id, rules, default, peer_tags, now)?;
            Self::record_audit(
                state,
                actor,
                AuditAction::AclPublish,
                Some(node_id),
                &format!("更新设备标签并签发 ACL v{}（背书标签同步）", acl.version),
            );
            published = Some(acl);
            Ok(())
        })?;
        Ok(published)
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

/// 当前所有处于 `Revoked` 状态的设备 NodeId（排序去重，输出确定性）。
fn revoked_node_ids(state: &ControlState) -> Vec<NodeId> {
    let mut ids: Vec<NodeId> = state
        .devices
        .values()
        .filter(|d| d.status == DeviceStatus::Revoked)
        .map(|d| d.node_id)
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

fn revocation_deny_rule(src: AclEndpoint, dst: AclEndpoint) -> AclRule {
    AclRule {
        priority: 0,
        action: AclAction::Deny,
        src,
        dst,
        protocol: AclProtocol::Any,
        dst_port: None,
        src_tags: Vec::new(),
    }
}

fn revocation_deny_rules(ids: &[NodeId]) -> Vec<AclRule> {
    let mut out = Vec::with_capacity(ids.len() * 2);
    for id in ids {
        out.push(revocation_deny_rule(
            AclEndpoint::Node(*id),
            AclEndpoint::Any,
        ));
        out.push(revocation_deny_rule(
            AclEndpoint::Any,
            AclEndpoint::Node(*id),
        ));
    }
    out
}

/// 判断规则是否是针对某台**当前已吊销**设备的规范物化吊销规则
/// （`priority=0`、双向 `Any` Deny、无端口、无标签条件）。
fn is_materialized_revocation_rule(rule: &AclRule, revoked: &[NodeId]) -> bool {
    if rule.priority != 0
        || rule.action != AclAction::Deny
        || rule.protocol != AclProtocol::Any
        || rule.dst_port.is_some()
        || !rule.src_tags.is_empty()
    {
        return false;
    }
    revoked.iter().any(|id| {
        (rule.src == AclEndpoint::Node(*id) && rule.dst == AclEndpoint::Any)
            || (rule.src == AclEndpoint::Any && rule.dst == AclEndpoint::Node(*id))
    })
}

/// 合并吊销封禁规则：移除当前 Revoked 设备的旧物化规则（幂等、不重复），
/// 并把当前全部 Revoked 设备的双向 `priority=0` 全协议 Deny 放在规则列表**最前面**
/// （即使管理员同 priority=0 写了宽松 Allow，吊销 Deny 仍优先命中）。
///
/// 不触碰非 Revoked 设备的任何规则（包括管理员手写的 priority=0 Deny）。
fn merge_revocation_rules(state: &ControlState, rules: Vec<AclRule>) -> Vec<AclRule> {
    let revoked = revoked_node_ids(state);
    if revoked.is_empty() {
        return rules;
    }
    let mut merged = revocation_deny_rules(&revoked);
    merged.extend(
        rules
            .into_iter()
            .filter(|r| !is_materialized_revocation_rule(r, &revoked)),
    );
    merged
}

/// 从 `ControlState::device_tags`（随 `with_state` 同事务读写，不另取存储锁）构造背书标签。
fn peer_tags_from_state(state: &ControlState) -> Vec<mobihop_proto::PeerTags> {
    crate::store::cleaned_device_tags(&state.device_tags)
        .into_iter()
        .filter_map(|(hex, tags)| {
            let node_id = crate::store::parse_node_id_str(&hex)?;
            Some(mobihop_proto::PeerTags { node_id, tags })
        })
        .collect()
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 共享服务句柄。
pub type SharedService = Arc<ControlService>;
