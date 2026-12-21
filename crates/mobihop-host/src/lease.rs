//! 会话控制租约（G1）：默认单写者，其余只读。
//!
//! 语义（ROADMAP §7.2「控制租约」）：
//! - 每个会话最多一个 **Controller**（可写终端 / 可中断 / 可终止），其余是 **Observer**。
//! - 租约有 TTL，过期自动失效；同一 holder 重复申请是幂等的（续租）。
//! - 控制权转移只能由当前 Controller 发起（`grant_control`），或当前 Controller 租约已经
//!   过期（任何人可以抢占）。这是「单写者」而不是「排队」：请求方只能登记请求，
//!   不能强制夺取仍活着的控制权。
//! - 只读观察者写终端 → `Unauthorized`，调用方必须回错误帧 / 403，并留审计。

use std::collections::HashMap;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::error::{HostError, HostResult};

/// 默认租约时长（60 秒；客户端应周期续租）。
pub const DEFAULT_LEASE_TTL_MS: u64 = 60_000;
/// 租约上限（10 分钟；防止长连接永久占位）。
pub const MAX_LEASE_TTL_MS: u64 = 10 * 60 * 1000;
/// `LEASE_BOUND` 的默认取消宽限期（先 cancel，再给受控进程 10 秒清理）。
pub const DEFAULT_CANCEL_GRACE_MS: u64 = 10_000;
/// ADR-0025（D4）：交互式 TUI 会话默认断线保活的最大运行时长上限（12 小时）。
pub const DEFAULT_TUI_MAX_RUNTIME_MS: u64 = 12 * 60 * 60 * 1000;

/// 失联策略（任务书 §5.1）。
///
/// - [`DisconnectPolicy::LeaseBound`]（默认）：控制租约过期后停止接受新指令，
///   向 Agent 发送 cancel，宽限期结束后由远端 Host **独立**终止受控进程树。
/// - [`DisconnectPolicy::SafeDetached`]：仅对事先批准的任务允许继续在受限工作区
///   运行；租约过期后进入 `suspended`（禁止新远程控制），等待重新接管或达到
///   **最大运行时长**（`max_runtime_ms`，该策略下必填）。
#[derive(Clone, Copy, Debug, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DisconnectPolicy {
    #[default]
    LeaseBound,
    SafeDetached,
}

impl DisconnectPolicy {
    /// 解析配置 / 请求里的策略字面量（大小写、下划线、连字符与驼峰都接受）。
    ///
    /// 任务书用 `LEASE_BOUND` / `SAFE_DETACHED`，前端与配置文件也常写
    /// `leaseBound` / `safe-detached`；这里统一收口，避免「写法不同 → 静默走默认」。
    pub fn parse(raw: &str) -> Option<Self> {
        let normalized: String = raw
            .trim()
            .chars()
            .filter(|c| *c != '_' && *c != '-' && !c.is_whitespace())
            .flat_map(char::to_lowercase)
            .collect();
        match normalized.as_str() {
            "leasebound" => Some(Self::LeaseBound),
            "safedetached" => Some(Self::SafeDetached),
            _ => None,
        }
    }

    /// 配置 / 审计里的稳定字面量。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LeaseBound => "lease_bound",
            Self::SafeDetached => "safe_detached",
        }
    }
}

impl<'de> Deserialize<'de> for DisconnectPolicy {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "unknown disconnectPolicy {raw:?}（可选 LEASE_BOUND / SAFE_DETACHED）"
            ))
        })
    }
}

/// 会话内的角色。
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LeaseRole {
    Controller,
    Observer,
}

/// 一次租约授予。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LeaseGrant {
    pub session_id: String,
    pub holder: String,
    pub role: LeaseRole,
    pub expires_at_ms: u64,
}

/// 租约快照（只读视图）。
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LeaseView {
    pub controller: Option<String>,
    pub controller_expires_at_ms: Option<u64>,
    pub observers: Vec<String>,
    pub pending_requests: Vec<String>,
}

#[derive(Debug, Default)]
struct LeaseState {
    controller: Option<LeaseGrant>,
    observers: HashMap<String, u64>,
    pending: Vec<String>,
    /// 最近一次「因 TTL 到期而失效」的控制器（`take_expired` 取走后清空）。
    ///
    /// 与 `controller` 分开保存：过期租约可能被任意读路径（`view` / 授权判定）
    /// 惰性清理，watchdog 必须仍能看见「曾经有过控制器且它失联了」，不能把
    /// 过期事件和「从未有过控制器」混为一谈。
    expired: Option<LeaseGrant>,
}

/// 会话租约表（进程内；节点重启即清空，属于运行态）。
#[derive(Debug)]
pub struct ControlLeases {
    ttl_ms: u64,
    inner: Mutex<HashMap<String, LeaseState>>,
}

impl ControlLeases {
    pub fn new(ttl_ms: u64) -> Self {
        Self {
            ttl_ms: ttl_ms.clamp(1, MAX_LEASE_TTL_MS),
            inner: Mutex::new(HashMap::new()),
        }
    }

    pub fn ttl_ms(&self) -> u64 {
        self.ttl_ms
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, LeaseState>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 清理过期租约（Controller 过期后会话变为「无人控制」，可被抢占）。
    ///
    /// 过期的 Controller 不直接丢弃，而是存进 `expired` 供 watchdog 取走：
    /// 失联处理必须由 Host 主动执行（cancel → 宽限期 → 终止进程树），
    /// 不能依赖客户端下次访问时才惰性发现。
    fn sweep(state: &mut LeaseState, now_ms: u64) {
        if state
            .controller
            .as_ref()
            .is_some_and(|grant| grant.expires_at_ms <= now_ms)
        {
            if let Some(grant) = state.controller.take() {
                state.expired = Some(grant);
            }
        }
        state.observers.retain(|_, expires| *expires > now_ms);
    }

    /// 申请控制权。空闲（无 Controller 或已过期）时直接授予；已有其他 Controller 时
    /// 返回 `Conflict`，调用方应改用 `request_control`。
    pub fn claim(&self, session_id: &str, holder: &str, now_ms: u64) -> HostResult<LeaseGrant> {
        validate(session_id, holder)?;
        let mut map = self.lock();
        let state = map.entry(session_id.to_string()).or_default();
        Self::sweep(state, now_ms);
        match &state.controller {
            Some(current) if current.holder != holder => Err(HostError::Conflict(format!(
                "会话 {session_id} 已有控制器 {}（单写者；先请求转移或等租约过期）",
                current.holder
            ))),
            _ => {
                let grant = LeaseGrant {
                    session_id: session_id.to_string(),
                    holder: holder.to_string(),
                    role: LeaseRole::Controller,
                    expires_at_ms: now_ms.saturating_add(self.ttl_ms),
                };
                state.controller = Some(grant.clone());
                state.expired = None;
                state.observers.remove(holder);
                state.pending.retain(|h| h != holder);
                Ok(grant)
            }
        }
    }

    /// 以只读观察者加入（Controller 也可以同时是观察者，但此时按 Controller 判定）。
    pub fn observe(&self, session_id: &str, holder: &str, now_ms: u64) -> HostResult<LeaseGrant> {
        validate(session_id, holder)?;
        let mut map = self.lock();
        let state = map.entry(session_id.to_string()).or_default();
        Self::sweep(state, now_ms);
        if let Some(current) = &state.controller {
            if current.holder == holder {
                return Ok(current.clone());
            }
        }
        let expires = now_ms.saturating_add(self.ttl_ms);
        state.observers.insert(holder.to_string(), expires);
        Ok(LeaseGrant {
            session_id: session_id.to_string(),
            holder: holder.to_string(),
            role: LeaseRole::Observer,
            expires_at_ms: expires,
        })
    }

    /// 登记「请求控制权」（只登记，不夺取；由当前 Controller 决定是否转移）。
    pub fn request_control(&self, session_id: &str, holder: &str, now_ms: u64) -> HostResult<()> {
        validate(session_id, holder)?;
        let mut map = self.lock();
        let state = map.entry(session_id.to_string()).or_default();
        Self::sweep(state, now_ms);
        if state
            .controller
            .as_ref()
            .is_some_and(|c| c.holder == holder)
        {
            return Err(HostError::Conflict("已经是控制器".into()));
        }
        if !state.pending.iter().any(|h| h == holder) {
            state.pending.push(holder.to_string());
        }
        Ok(())
    }

    /// 转移控制权：只能由当前 Controller 发起；原 Controller 降级为观察者。
    pub fn grant_control(
        &self,
        session_id: &str,
        by: &str,
        to: &str,
        now_ms: u64,
    ) -> HostResult<LeaseGrant> {
        validate(session_id, to)?;
        let mut map = self.lock();
        let state = map.entry(session_id.to_string()).or_default();
        Self::sweep(state, now_ms);
        match &state.controller {
            Some(current) if current.holder != by => Err(HostError::Unauthorized(format!(
                "只有当前控制器可以转移控制权（当前：{}）",
                current.holder
            ))),
            _ => {
                if let Some(previous) = state.controller.take() {
                    state
                        .observers
                        .insert(previous.holder, now_ms.saturating_add(self.ttl_ms));
                }
                let grant = LeaseGrant {
                    session_id: session_id.to_string(),
                    holder: to.to_string(),
                    role: LeaseRole::Controller,
                    expires_at_ms: now_ms.saturating_add(self.ttl_ms),
                };
                state.controller = Some(grant.clone());
                state.expired = None;
                state.observers.remove(to);
                state.pending.retain(|h| h != to);
                Ok(grant)
            }
        }
    }

    /// 主动释放（断开连接时调用；Controller 释放后会话可被抢占）。
    pub fn release(&self, session_id: &str, holder: &str) {
        let mut map = self.lock();
        if let Some(state) = map.get_mut(session_id) {
            if state
                .controller
                .as_ref()
                .is_some_and(|c| c.holder == holder)
            {
                state.controller = None;
                state.expired = None;
            }
            state.observers.remove(holder);
            state.pending.retain(|h| h != holder);
        }
    }

    /// 写终端前的裁决：必须是**仍然有效**的 Controller。
    pub fn authorize_input(&self, session_id: &str, holder: &str, now_ms: u64) -> HostResult<()> {
        let mut map = self.lock();
        let state = map.entry(session_id.to_string()).or_default();
        Self::sweep(state, now_ms);
        match &state.controller {
            Some(current) if current.holder == holder => Ok(()),
            Some(current) => Err(HostError::Unauthorized(format!(
                "只读观察者不能写终端（当前控制器：{}）",
                current.holder
            ))),
            None => Err(HostError::Unauthorized(
                "会话没有有效控制器，请先申请控制权".into(),
            )),
        }
    }

    /// 读终端前的裁决：Controller 或未过期的 Observer 都可读。
    pub fn authorize_read(
        &self,
        session_id: &str,
        holder: &str,
        now_ms: u64,
    ) -> HostResult<LeaseRole> {
        let mut map = self.lock();
        let state = map.entry(session_id.to_string()).or_default();
        Self::sweep(state, now_ms);
        if let Some(current) = &state.controller {
            if current.holder == holder {
                return Ok(LeaseRole::Controller);
            }
        }
        if state.observers.contains_key(holder) {
            return Ok(LeaseRole::Observer);
        }
        Err(HostError::Unauthorized(
            "没有该会话的读取租约（先 attach）".into(),
        ))
    }

    /// 清理某会话的全部过期租约；返回被清理的会话 ID（供审计）。
    pub fn sweep_expired(&self, now_ms: u64) -> Vec<String> {
        let mut map = self.lock();
        let mut touched = Vec::new();
        for (session, state) in map.iter_mut() {
            let before = usize::from(state.controller.is_some()) + state.observers.len();
            Self::sweep(state, now_ms);
            let after = usize::from(state.controller.is_some()) + state.observers.len();
            if before != after {
                touched.push(session.clone());
            }
        }
        touched
    }

    /// 取走「因 TTL 到期而失效」的控制器（watchdog 专用；每个失效只返回一次）。
    ///
    /// 惰性清理（`view` / `authorize_*`）同样会把过期控制器记入 `expired`，
    /// 因此无论控制面是否有人在查询，远端 Host 的 watchdog 都能看见失联事件。
    /// 返回的 `expires_at_ms` 是**原租约到期时刻**，用于审计与滞回判定。
    pub fn take_expired(&self, now_ms: u64) -> Vec<LeaseGrant> {
        let mut map = self.lock();
        let mut expired = Vec::new();
        for state in map.values_mut() {
            Self::sweep(state, now_ms);
            if let Some(grant) = state.expired.take() {
                expired.push(grant);
            }
        }
        expired.sort_by_key(|grant| (grant.expires_at_ms, grant.session_id.clone()));
        expired
    }

    /// 只读快照（UI / 端点展示）。
    pub fn view(&self, session_id: &str, now_ms: u64) -> LeaseView {
        let mut map = self.lock();
        let state = map.entry(session_id.to_string()).or_default();
        Self::sweep(state, now_ms);
        LeaseView {
            controller: state.controller.as_ref().map(|c| c.holder.clone()),
            controller_expires_at_ms: state.controller.as_ref().map(|c| c.expires_at_ms),
            observers: state.observers.keys().cloned().collect(),
            pending_requests: state.pending.clone(),
        }
    }

    /// 会话结束时清空全部租约。
    pub fn drop_session(&self, session_id: &str) {
        self.lock().remove(session_id);
    }
}

fn validate(session_id: &str, holder: &str) -> HostResult<()> {
    if session_id.trim().is_empty() {
        return Err(HostError::Invalid("sessionId 不能为空".into()));
    }
    if holder.trim().is_empty() {
        return Err(HostError::Invalid("holder 不能为空".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_writer_is_enforced() {
        let leases = ControlLeases::new(1_000);
        let grant = leases.claim("s1", "alice", 100).unwrap();
        assert_eq!(grant.role, LeaseRole::Controller);
        assert!(matches!(
            leases.claim("s1", "bob", 200),
            Err(HostError::Conflict(_))
        ));

        let observer = leases.observe("s1", "bob", 200).unwrap();
        assert_eq!(observer.role, LeaseRole::Observer);
        // 观察者能读、不能写。
        assert_eq!(
            leases.authorize_read("s1", "bob", 300).unwrap(),
            LeaseRole::Observer
        );
        let err = leases.authorize_input("s1", "bob", 300).unwrap_err();
        assert!(matches!(err, HostError::Unauthorized(_)));
        assert!(leases.authorize_input("s1", "alice", 300).is_ok());
    }

    #[test]
    fn lease_expiry_frees_control() {
        let leases = ControlLeases::new(1_000);
        leases.claim("s1", "alice", 100).unwrap();
        // 过期后 bob 可抢占，alice 的写权限失效。
        assert!(matches!(
            leases.claim("s1", "bob", 1_200),
            Ok(LeaseGrant { .. })
        ));
        assert!(leases.authorize_input("s1", "alice", 1_200).is_err());
        assert!(leases.authorize_input("s1", "bob", 1_200).is_ok());
    }

    #[test]
    fn control_can_only_be_transferred_by_controller() {
        let leases = ControlLeases::new(5_000);
        leases.claim("s1", "alice", 100).unwrap();
        leases.observe("s1", "bob", 100).unwrap();
        leases.request_control("s1", "bob", 200).unwrap();
        assert_eq!(leases.view("s1", 200).pending_requests, vec!["bob"]);

        assert!(matches!(
            leases.grant_control("s1", "bob", "bob", 300),
            Err(HostError::Unauthorized(_))
        ));
        let grant = leases.grant_control("s1", "alice", "bob", 300).unwrap();
        assert_eq!(grant.holder, "bob");
        // 原控制器降级为观察者：仍可读，不可写。
        assert!(leases.authorize_input("s1", "alice", 400).is_err());
        assert_eq!(
            leases.authorize_read("s1", "alice", 400).unwrap(),
            LeaseRole::Observer
        );
        assert!(leases.view("s1", 400).pending_requests.is_empty());
    }

    #[test]
    fn expired_controller_is_reported_once_after_lazy_sweep() {
        let leases = ControlLeases::new(1_000);
        leases.claim("s1", "alice", 100).unwrap();
        assert!(leases.view("s1", 1_200).controller.is_none());
        let expired = leases.take_expired(1_200);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].holder, "alice");
        assert_eq!(expired[0].expires_at_ms, 1_100);
        assert!(leases.take_expired(1_300).is_empty());
        leases.claim("s1", "bob", 1_300).unwrap();
        assert!(leases.take_expired(1_400).is_empty());
    }
    #[test]
    fn disconnect_policy_accepts_task_book_spellings() {
        for raw in ["LEASE_BOUND", "lease_bound", "leaseBound", "lease-bound"] {
            assert_eq!(
                DisconnectPolicy::parse(raw),
                Some(DisconnectPolicy::LeaseBound),
                "{raw}"
            );
        }
        for raw in [
            "SAFE_DETACHED",
            "safe_detached",
            "safeDetached",
            "safe-detached",
        ] {
            assert_eq!(
                DisconnectPolicy::parse(raw),
                Some(DisconnectPolicy::SafeDetached),
                "{raw}"
            );
        }
        assert_eq!(DisconnectPolicy::parse("bogus"), None);
        assert_eq!(DisconnectPolicy::default().as_str(), "lease_bound");
        assert_eq!(DisconnectPolicy::SafeDetached.as_str(), "safe_detached");
    }
    #[test]
    fn release_and_drop_session_clear_state() {
        let leases = ControlLeases::new(5_000);
        leases.claim("s1", "alice", 100).unwrap();
        leases.release("s1", "alice");
        assert!(leases.view("s1", 200).controller.is_none());
        leases.observe("s1", "bob", 200).unwrap();
        leases.drop_session("s1");
        assert!(leases.authorize_read("s1", "bob", 300).is_err());
    }
}
