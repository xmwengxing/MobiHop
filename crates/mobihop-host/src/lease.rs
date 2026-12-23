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
/// 单会话观察者租约条目上限（防恶意多连接撑大内存）。
pub const MAX_OBSERVERS_PER_SESSION: usize = 256;
/// 单会话待处理控制权请求上限。
pub const MAX_PENDING_PER_SESSION: usize = 256;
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
    /// P0-13：持有该租约的连接标识（同一 holder 的多个终端连接互不干扰）。
    /// 空串表示旧调用方（HTTP 动作 / 远程节点动作）的 holder 级租约（通配该 holder 任意连接）。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub conn_id: String,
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

#[derive(Clone, Debug, PartialEq, Eq)]
struct PendingRequest {
    holder: String,
    conn_id: String,
    expires_at_ms: u64,
}

#[derive(Debug, Default)]
struct LeaseState {
    controller: Option<LeaseGrant>,
    /// P0-13：Observer 以 `(holder, conn_id)` 为键，单连接断开只释放自己的条目。
    observers: HashMap<(String, String), u64>,
    pending: Vec<PendingRequest>,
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
        // pending 请求有自己的 TTL，不要求请求方必须先成为 Observer（否则未 attach
        // 或控制器尚未批准前的请求会被 250ms watchdog sweep 误删）。
        state.pending.retain(|p| p.expires_at_ms > now_ms);
    }

    fn state_is_empty(state: &LeaseState) -> bool {
        state.controller.is_none()
            && state.observers.is_empty()
            && state.pending.is_empty()
            && state.expired.is_none()
    }

    /// 控制器租约是否匹配 `(holder, conn_id)`：空 conn_id 为 holder 级通配。
    fn controller_matches(grant: &LeaseGrant, holder: &str, conn_id: &str) -> bool {
        grant.holder == holder
            && (conn_id.is_empty() || grant.conn_id.is_empty() || grant.conn_id == conn_id)
    }

    /// 申请控制权。空闲（无 Controller 或已过期）时直接授予；已有其他 Controller 时
    /// 返回 `Conflict`，调用方应改用 `request_control`。
    pub fn claim(&self, session_id: &str, holder: &str, now_ms: u64) -> HostResult<LeaseGrant> {
        self.claim_conn(session_id, holder, "", now_ms)
    }

    /// P0-13：连接级申请控制权（同一 holder 不同 `conn_id` 视为不同持有者）。
    pub fn claim_conn(
        &self,
        session_id: &str,
        holder: &str,
        conn_id: &str,
        now_ms: u64,
    ) -> HostResult<LeaseGrant> {
        validate(session_id, holder)?;
        let mut map = self.lock();
        let state = map.entry(session_id.to_string()).or_default();
        Self::sweep(state, now_ms);
        match &state.controller {
            Some(current) if !Self::controller_matches(current, holder, conn_id) => {
                Err(HostError::Conflict(format!(
                    "会话 {session_id} 已有控制器 {}（单写者；先请求转移或等租约过期）",
                    current.holder
                )))
            }
            _ => {
                // 空 conn_id（旧 holder 级 claim）命中同 holder 已有连接级 controller 时，
                // 保留其原 conn_id 仅续期，不覆写成 "" 制造通配多写者或导致 WS 释放不掉。
                let effective_conn_id = if conn_id.is_empty() {
                    state
                        .controller
                        .as_ref()
                        .map(|c| c.conn_id.clone())
                        .unwrap_or_default()
                } else {
                    conn_id.to_string()
                };
                let grant = LeaseGrant {
                    session_id: session_id.to_string(),
                    holder: holder.to_string(),
                    conn_id: effective_conn_id.clone(),
                    role: LeaseRole::Controller,
                    expires_at_ms: now_ms.saturating_add(self.ttl_ms),
                };
                state.controller = Some(grant.clone());
                state.expired = None;
                state.observers.retain(|(h, c), _| {
                    !(h == holder
                        && (effective_conn_id.is_empty()
                            || c.is_empty()
                            || c == &effective_conn_id))
                });
                state.pending.retain(|p| {
                    !(p.holder == holder
                        && (effective_conn_id.is_empty()
                            || p.conn_id.is_empty()
                            || p.conn_id == effective_conn_id))
                });
                Ok(grant)
            }
        }
    }

    /// P0-13 重连接续：当前无有效 controller、或当前 controller 属于**同一 holder**
    /// （同设备刷新页面/弱网重连的旧连接）时，直接把控制权交给 `(holder, conn_id)` 新连接；
    /// 若 controller 是不同 holder 则返回 `Conflict`（不抢占他人控制权）。
    ///
    /// 供 WS 升级路径在 `claim_conn` 返回 Conflict 或首次建连时调用，避免「新连接先降级
    /// Observer、旧连接后断开清空 controller、心跳又不重夺」导致刷新后永久只读。
    pub fn reconnect_claim_conn(
        &self,
        session_id: &str,
        holder: &str,
        conn_id: &str,
        now_ms: u64,
    ) -> HostResult<LeaseGrant> {
        validate(session_id, holder)?;
        let mut map = self.lock();
        let state = map.entry(session_id.to_string()).or_default();
        Self::sweep(state, now_ms);
        if let Some(current) = &state.controller {
            if current.holder != holder {
                return Err(HostError::Conflict(format!(
                    "会话 {session_id} 已有控制器 {}（重连接续仅限同一 holder）",
                    current.holder
                )));
            }
        }
        let grant = LeaseGrant {
            session_id: session_id.to_string(),
            holder: holder.to_string(),
            conn_id: conn_id.to_string(),
            role: LeaseRole::Controller,
            expires_at_ms: now_ms.saturating_add(self.ttl_ms),
        };
        state.controller = Some(grant.clone());
        state.expired = None;
        if conn_id.is_empty() {
            state.observers.retain(|(h, _), _| h != holder);
            state.pending.retain(|p| p.holder != holder);
        } else {
            state
                .observers
                .remove(&(holder.to_string(), conn_id.to_string()));
            state
                .pending
                .retain(|p| !(p.holder == holder && p.conn_id == conn_id));
        }
        Ok(grant)
    }

    /// 严格判定当前有效 controller 是否就是 `(holder, conn_id)` 这一条连接
    /// （`conn_id` 精确相等，不做空串通配；供心跳续租判断是否归本连接持有）。
    pub fn owns_conn(&self, session_id: &str, holder: &str, conn_id: &str, now_ms: u64) -> bool {
        let mut map = self.lock();
        let Some(state) = map.get_mut(session_id) else {
            return false;
        };
        Self::sweep(state, now_ms);
        state
            .controller
            .as_ref()
            .is_some_and(|c| c.holder == holder && c.conn_id == conn_id)
    }

    /// 以只读观察者加入（Controller 也可以同时是观察者，但此时按 Controller 判定）。
    pub fn observe(&self, session_id: &str, holder: &str, now_ms: u64) -> HostResult<LeaseGrant> {
        self.observe_conn(session_id, holder, "", now_ms)
    }

    /// P0-13：连接级观察者租约。
    pub fn observe_conn(
        &self,
        session_id: &str,
        holder: &str,
        conn_id: &str,
        now_ms: u64,
    ) -> HostResult<LeaseGrant> {
        validate(session_id, holder)?;
        let mut map = self.lock();
        let state = map.entry(session_id.to_string()).or_default();
        Self::sweep(state, now_ms);
        if let Some(current) = &state.controller {
            if Self::controller_matches(current, holder, conn_id) {
                return Ok(current.clone());
            }
        }
        let key = (holder.to_string(), conn_id.to_string());
        if !state.observers.contains_key(&key) && state.observers.len() >= MAX_OBSERVERS_PER_SESSION
        {
            return Err(HostError::Exhausted(format!(
                "会话观察者租约数已达上限（{MAX_OBSERVERS_PER_SESSION}）"
            )));
        }
        let expires = now_ms.saturating_add(self.ttl_ms);
        state.observers.insert(key, expires);
        Ok(LeaseGrant {
            session_id: session_id.to_string(),
            holder: holder.to_string(),
            conn_id: conn_id.to_string(),
            role: LeaseRole::Observer,
            expires_at_ms: expires,
        })
    }

    /// 登记「请求控制权」（只登记，不夺取；由当前 Controller 决定是否转移）。
    pub fn request_control(&self, session_id: &str, holder: &str, now_ms: u64) -> HostResult<()> {
        self.request_control_conn(session_id, holder, "", now_ms)
    }

    /// P0-13：连接级控制权请求。
    pub fn request_control_conn(
        &self,
        session_id: &str,
        holder: &str,
        conn_id: &str,
        now_ms: u64,
    ) -> HostResult<()> {
        validate(session_id, holder)?;
        let mut map = self.lock();
        let state = map.entry(session_id.to_string()).or_default();
        Self::sweep(state, now_ms);
        if state
            .controller
            .as_ref()
            .is_some_and(|c| Self::controller_matches(c, holder, conn_id))
        {
            return Err(HostError::Conflict("已经是控制器".into()));
        }
        let expires = now_ms.saturating_add(self.ttl_ms);
        if let Some(existing) = state
            .pending
            .iter_mut()
            .find(|p| p.holder == holder && p.conn_id == conn_id)
        {
            existing.expires_at_ms = expires;
            return Ok(());
        }
        if state.pending.len() >= MAX_PENDING_PER_SESSION {
            return Err(HostError::Exhausted(format!(
                "会话控制权请求数已达上限（{MAX_PENDING_PER_SESSION}）"
            )));
        }
        state.pending.push(PendingRequest {
            holder: holder.to_string(),
            conn_id: conn_id.to_string(),
            expires_at_ms: expires,
        });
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
                    state.observers.insert(
                        (previous.holder, previous.conn_id),
                        now_ms.saturating_add(self.ttl_ms),
                    );
                }
                // 若 `to` 有连接级 pending 请求，继承其 conn_id（保持连接级精确语义）；
                // 否则若 `to` 已有连接级 observer 条目，沿用其 conn_id 避免造出空串通配 grant。
                let target_conn = state
                    .pending
                    .iter()
                    .find(|p| p.holder == to)
                    .map(|p| p.conn_id.clone())
                    .filter(|c| !c.is_empty())
                    .or_else(|| {
                        state
                            .observers
                            .keys()
                            .find(|(h, c)| h == to && !c.is_empty())
                            .map(|(_, c)| c.clone())
                    })
                    .unwrap_or_default();
                let grant = LeaseGrant {
                    session_id: session_id.to_string(),
                    holder: to.to_string(),
                    conn_id: target_conn.clone(),
                    role: LeaseRole::Controller,
                    expires_at_ms: now_ms.saturating_add(self.ttl_ms),
                };
                state.controller = Some(grant.clone());
                state.expired = None;
                state.observers.retain(|(h, c), _| {
                    !(h == to && (target_conn.is_empty() || c.is_empty() || c == &target_conn))
                });
                state.pending.retain(|p| p.holder != to);
                Ok(grant)
            }
        }
    }

    /// 主动释放（断开连接时调用；Controller 释放后会话可被抢占）。
    pub fn release(&self, session_id: &str, holder: &str) {
        self.release_conn(session_id, holder, "");
    }

    /// P0-13：只释放该 `(holder, conn_id)` 自己的租约，不影响同一 holder 的其它连接。
    /// `conn_id` 为空（旧 HTTP `release`/`detach`）只释放同为 holder 级的租约，
    /// 不清除正在使用的连接级 WS 控制器。
    pub fn release_conn(&self, session_id: &str, holder: &str, conn_id: &str) {
        let mut map = self.lock();
        let mut remove_entry = false;
        if let Some(state) = map.get_mut(session_id) {
            let clears_controller = state.controller.as_ref().is_some_and(|c| {
                if conn_id.is_empty() {
                    c.holder == holder && c.conn_id.is_empty()
                } else {
                    c.holder == holder && c.conn_id == conn_id
                }
            });
            if clears_controller {
                state.controller = None;
                state.expired = None;
            }
            if conn_id.is_empty() {
                state
                    .observers
                    .retain(|(h, c), _| !(h == holder && c.is_empty()));
                state
                    .pending
                    .retain(|p| !(p.holder == holder && p.conn_id.is_empty()));
            } else {
                state
                    .observers
                    .remove(&(holder.to_string(), conn_id.to_string()));
                state
                    .pending
                    .retain(|p| !(p.holder == holder && p.conn_id == conn_id));
            }
            remove_entry = Self::state_is_empty(state);
        }
        if remove_entry {
            map.remove(session_id);
        }
    }

    /// 写终端前的裁决：必须是**仍然有效**的 Controller（holder 级，兼容 HTTP 输入）。
    pub fn authorize_input(&self, session_id: &str, holder: &str, now_ms: u64) -> HostResult<()> {
        self.authorize_input_conn(session_id, holder, "", now_ms)
    }

    /// P0-13：连接级写终端裁决（必须由当前持有控制权的同一连接发起）。
    pub fn authorize_input_conn(
        &self,
        session_id: &str,
        holder: &str,
        conn_id: &str,
        now_ms: u64,
    ) -> HostResult<()> {
        let mut map = self.lock();
        let state = map
            .get_mut(session_id)
            .ok_or_else(|| HostError::Unauthorized("会话没有有效控制器，请先申请控制权".into()))?;
        Self::sweep(state, now_ms);
        match &state.controller {
            Some(current) if Self::controller_matches(current, holder, conn_id) => Ok(()),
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
        let state = map
            .get_mut(session_id)
            .ok_or_else(|| HostError::Unauthorized("没有该会话的读取租约（先 attach）".into()))?;
        Self::sweep(state, now_ms);
        if let Some(current) = &state.controller {
            if current.holder == holder {
                return Ok(LeaseRole::Controller);
            }
        }
        if state.observers.keys().any(|(h, _)| h == holder) {
            return Ok(LeaseRole::Observer);
        }
        Err(HostError::Unauthorized(
            "没有该会话的读取租约（先 attach）".into(),
        ))
    }

    /// P0-13：连接级读取裁决。
    pub fn authorize_read_conn(
        &self,
        session_id: &str,
        holder: &str,
        conn_id: &str,
        now_ms: u64,
    ) -> HostResult<LeaseRole> {
        let mut map = self.lock();
        let state = map
            .get_mut(session_id)
            .ok_or_else(|| HostError::Unauthorized("没有该会话的读取租约（先 attach）".into()))?;
        Self::sweep(state, now_ms);
        if let Some(current) = &state.controller {
            if Self::controller_matches(current, holder, conn_id) {
                return Ok(LeaseRole::Controller);
            }
        }
        let is_observer = if conn_id.is_empty() {
            state.observers.keys().any(|(h, _)| h == holder)
        } else {
            state
                .observers
                .contains_key(&(holder.to_string(), conn_id.to_string()))
        };
        if is_observer {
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
            let before = usize::from(state.controller.is_some())
                + state.observers.len()
                + state.pending.len();
            Self::sweep(state, now_ms);
            let after = usize::from(state.controller.is_some())
                + state.observers.len()
                + state.pending.len();
            if before != after {
                touched.push(session.clone());
            }
        }
        map.retain(|_, state| !Self::state_is_empty(state));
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
        map.retain(|_, state| !Self::state_is_empty(state));
        expired.sort_by_key(|grant| (grant.expires_at_ms, grant.session_id.clone()));
        expired
    }

    /// 只读快照（UI / 端点展示；不存在的会话返回空视图，不插入新条目）。
    pub fn view(&self, session_id: &str, now_ms: u64) -> LeaseView {
        let mut map = self.lock();
        let Some(state) = map.get_mut(session_id) else {
            return LeaseView::default();
        };
        Self::sweep(state, now_ms);
        let mut pending: Vec<String> = Vec::new();
        for p in &state.pending {
            if !pending.contains(&p.holder) {
                pending.push(p.holder.clone());
            }
        }
        let mut observers: Vec<String> = Vec::new();
        for (h, _) in state.observers.keys() {
            if !observers.contains(h) {
                observers.push(h.clone());
            }
        }
        LeaseView {
            controller: state.controller.as_ref().map(|c| c.holder.clone()),
            controller_expires_at_ms: state.controller.as_ref().map(|c| c.expires_at_ms),
            observers,
            pending_requests: pending,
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

    /// P0-13：同一 holder 的多个连接租约互不覆盖；一个连接断开只释放自己的租约。
    #[test]
    fn p13_conn_scoped_release_does_not_drop_other_connection() {
        let leases = ControlLeases::new(60_000);
        // conn1 是控制器，conn2 降级为观察者。
        let g1 = leases.claim_conn("s1", "alice", "conn1", 100).unwrap();
        assert_eq!(g1.conn_id, "conn1");
        assert!(matches!(
            leases.claim_conn("s1", "alice", "conn2", 110),
            Err(HostError::Conflict(_))
        ));
        let o2 = leases.observe_conn("s1", "alice", "conn2", 110).unwrap();
        assert_eq!(o2.role, LeaseRole::Observer);

        // 控制器连接断开（重连/切 tab）不影响 conn2 的观察者租约。
        leases.release_conn("s1", "alice", "conn1");
        leases.release_conn("s1", "alice", "conn1");
        assert_eq!(
            leases
                .authorize_read_conn("s1", "alice", "conn2", 200)
                .unwrap(),
            LeaseRole::Observer
        );
        assert!(leases
            .authorize_input_conn("s1", "alice", "conn2", 200)
            .is_err());

        // conn2 可以接管控制权；随后释放 conn1（已不存在）不能把它清掉。
        leases.claim_conn("s1", "alice", "conn2", 300).unwrap();
        leases.release_conn("s1", "alice", "conn1");
        assert!(leases
            .authorize_input_conn("s1", "alice", "conn2", 400)
            .is_ok());
        assert!(leases
            .authorize_input_conn("s1", "alice", "conn3", 400)
            .is_err());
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

    #[test]
    fn reconnect_claim_conn_lets_same_holder_continue_and_rejects_other_holder() {
        let leases = ControlLeases::new(60_000);
        leases.claim_conn("s1", "alice", "old-conn", 100).unwrap();

        // 同 holder 新连接刷新/重连：直接接续控制器，不降级只读。
        let g = leases
            .reconnect_claim_conn("s1", "alice", "new-conn", 110)
            .unwrap();
        assert_eq!(g.conn_id, "new-conn");
        assert!(leases.owns_conn("s1", "alice", "new-conn", 120));
        assert!(!leases.owns_conn("s1", "alice", "old-conn", 120));
        assert!(leases
            .authorize_input_conn("s1", "alice", "new-conn", 120)
            .is_ok());

        // 旧连接晚到的断开不能误释放新连接控制器。
        leases.release_conn("s1", "alice", "old-conn");
        assert!(leases.owns_conn("s1", "alice", "new-conn", 130));

        // 不同 holder 不能通过 reconnect_claim_conn 抢占。
        assert!(matches!(
            leases.reconnect_claim_conn("s1", "bob", "bob-conn", 140),
            Err(HostError::Conflict(_))
        ));
        assert!(leases.owns_conn("s1", "alice", "new-conn", 150));

        // controller 过期后不同 holder 可以通过 reconnect_claim_conn 接管。
        assert!(leases
            .reconnect_claim_conn("s1", "bob", "bob-conn", 61_000)
            .is_ok());
    }

    #[test]
    fn owns_conn_requires_exact_conn_id_not_holder_wildcard() {
        let leases = ControlLeases::new(60_000);
        leases.claim("s1", "alice", 100).unwrap(); // holder 级 grant，conn_id = ""
        assert!(!leases.owns_conn("s1", "alice", "ws-1", 200));
        assert!(!leases.owns_conn("s1", "bob", "ws-1", 200));
        leases.claim_conn("s1", "alice", "ws-1", 210).unwrap();
        assert!(leases.owns_conn("s1", "alice", "ws-1", 220));
        assert!(!leases.owns_conn("s1", "alice", "ws-2", 220));
    }

    #[test]
    fn holder_level_claim_and_release_preserve_connection_level_controller() {
        let leases = ControlLeases::new(60_000);
        leases.claim_conn("s1", "alice", "ws-conn", 100).unwrap();

        // 同 holder 的 HTTP holder 级 claim 只续期，不覆写为 conn_id="" 通配。
        let renewed = leases.claim("s1", "alice", 150).unwrap();
        assert_eq!(renewed.conn_id, "ws-conn");
        assert!(leases.owns_conn("s1", "alice", "ws-conn", 160));
        assert!(!leases.owns_conn("s1", "alice", "ws-other", 160));

        // HTTP release/detach（空 conn_id）不清掉活跃连接级 WS 控制器。
        leases.release("s1", "alice");
        leases.release_conn("s1", "alice", "");
        assert!(leases.owns_conn("s1", "alice", "ws-conn", 170));

        // 连接级 release_conn 只释放精确匹配的连接。
        leases
            .claim_conn("s1", "alice", "ws-other", 180)
            .unwrap_err();
        leases.release_conn("s1", "alice", "ws-other");
        assert!(leases.owns_conn("s1", "alice", "ws-conn", 190));
        leases.release_conn("s1", "alice", "ws-conn");
        assert!(!leases.owns_conn("s1", "alice", "ws-conn", 200));
    }

    #[test]
    fn pending_requests_survive_without_observer_and_expire_by_ttl() {
        let leases = ControlLeases::new(1_000);
        leases.claim_conn("s1", "alice", "conn-a", 100).unwrap();
        leases
            .request_control_conn("s1", "bob", "conn-b", 150)
            .unwrap();

        // bob 未调用 observe，经过多轮 sweep/take_expired 后请求仍存在。
        leases.sweep_expired(200);
        leases.take_expired(300);
        assert_eq!(leases.view("s1", 400).pending_requests, vec!["bob"]);

        // grant_control 继承 pending 请求的 conn_id。
        let grant = leases.grant_control("s1", "alice", "bob", 500).unwrap();
        assert_eq!(grant.conn_id, "conn-b");
        assert!(leases.owns_conn("s1", "bob", "conn-b", 500));

        // 未处理的 pending 超过自身 TTL 后被清理。
        leases
            .request_control_conn("s2", "carol", "conn-c", 1_000)
            .unwrap();
        leases.sweep_expired(1_999);
        assert_eq!(leases.view("s2", 1_999).pending_requests, vec!["carol"]);
        leases.sweep_expired(2_001);
        assert!(leases.view("s2", 2_001).pending_requests.is_empty());
        // s1 的过期控制器需先由 watchdog 通过 take_expired 取走（记录失联事件）。
        leases.take_expired(2_001);
        assert!(leases.lock().is_empty(), "全空 LeaseState 必须从 map 移除");
    }

    #[test]
    fn read_and_auth_queries_do_not_insert_missing_sessions() {
        let leases = ControlLeases::new(1_000);
        assert!(leases.view("missing-1", 100).controller.is_none());
        assert!(leases.authorize_input("missing-2", "alice", 100).is_err());
        assert!(leases
            .authorize_input_conn("missing-3", "alice", "c1", 100)
            .is_err());
        assert!(leases.authorize_read("missing-4", "alice", 100).is_err());
        assert!(leases
            .authorize_read_conn("missing-5", "alice", "c1", 100)
            .is_err());
        assert!(!leases.owns_conn("missing-6", "alice", "c1", 100));
        assert!(leases.lock().is_empty());
    }
}
