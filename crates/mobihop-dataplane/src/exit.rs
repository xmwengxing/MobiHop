//! Phase G2：出口节点路由（Exit Node Router）。
//!
//! 出口节点把 mesh 内**已授权**设备的非虚拟段流量 NAT 出自己的网络。本模块只做
//! **准入、配额与审计**三件事，真正的转发仍由内核（`ip_forward` + NAT）完成：
//!
//! - 能力声明：`Off`（不提供出口）/ `Direct`（直连出网）/ `Proxy`（经本机代理内核）。
//! - 使用方授权：按**设备（NodeId）+ 实例（instance_id）**发放 [`ExitGrant`]，
//!   超出配额、过期、实例不匹配一律拒绝，并留审计。
//! - 故障策略：`fail_closed`（默认）在代理内核不可用时**断流**，绝不偷偷直连；
//!   `fail_open` 是显式选择的降级（记录审计后放行直连）。
//!
//! 判定入口 [`ExitNodeRouter::admit`] 由会话层在「解密后、写 TUN 前」调用：
//! 出口节点自身不做第二层分流，授权通过即写回 TUN 让内核转发（出口节点上的
//! TUN 就是它的 WAN 出站口）。
//!
//! `instance_id` 从第一天就带上，Phase F 的多实例 PoC 直接复用同一套键。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use ipnet::IpNet;
use mobihop_proto::NodeId;

/// 出口能力。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ExitCapability {
    /// 不提供出口。
    #[default]
    Off,
    /// 直连出网（内核 NAT）。
    Direct,
    /// 经本机代理内核出网（代理不可用时按 [`FailMode`] 处置）。
    Proxy,
}

impl ExitCapability {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Direct => "direct",
            Self::Proxy => "proxy",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" | "none" => Some(Self::Off),
            "direct" => Some(Self::Direct),
            "proxy" => Some(Self::Proxy),
            _ => None,
        }
    }
}

/// 出口故障策略。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FailMode {
    /// 出口不可用时断流（默认；合规优先）。
    #[default]
    Closed,
    /// 显式降级为直连（记录审计；仅用于「可用性优先」的部署）。
    Open,
}

impl FailMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Closed => "fail-closed",
            Self::Open => "fail-open",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "closed" | "fail-closed" => Some(Self::Closed),
            "open" | "fail-open" => Some(Self::Open),
            _ => None,
        }
    }
}

/// 出口策略（节点配置装配）。
#[derive(Clone, Debug, Default)]
pub struct ExitPolicy {
    /// 实例标识（Phase F 复用；默认 `default`）。
    pub instance_id: String,
    pub capability: ExitCapability,
    pub fail_mode: FailMode,
    /// 代理内核的入站地址（`capability = Proxy` 时用于健康探测）。
    pub proxy_endpoint: Option<SocketAddr>,
    /// 新授权的默认字节配额（0 = 不限）。
    pub default_quota_bytes: u64,
    /// 新授权的默认并发流配额（0 = 不限）。
    pub default_quota_flows: u32,
    /// 允许被代理出去的目的段（空 = 除虚拟段外的全部；由调用方传入 `is_exit_destination`）。
    pub exit_cidrs: Vec<IpNet>,
}

/// 出口授权。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitGrant {
    pub node: NodeId,
    pub instance_id: String,
    pub capability: ExitCapability,
    /// 字节配额（0 = 不限）。
    pub bytes_limit: u64,
    /// 并发流配额（0 = 不限）。
    pub flows_limit: u32,
    pub granted_at_ms: u64,
    /// 过期时刻（毫秒；`None` = 不过期）。
    pub expires_at_ms: Option<u64>,
    pub used_bytes: u64,
    pub used_flows: u32,
}

impl ExitGrant {
    fn expired(&self, now_ms: u64) -> bool {
        self.expires_at_ms.is_some_and(|at| now_ms >= at)
    }
}

/// 拒绝原因（审计与 RPC 共用口径）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitDeny {
    /// 本节点不提供出口。
    NotServing,
    /// 该设备没有授权。
    NoGrant,
    /// 授权属于另一个实例。
    InstanceMismatch,
    /// 授权已过期。
    Expired,
    /// 字节配额用尽。
    QuotaBytes,
    /// 并发流配额用尽。
    QuotaFlows,
    /// 代理内核不可用且策略为 fail-closed。
    ProxyUnavailable,
}

impl ExitDeny {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotServing => "not-serving",
            Self::NoGrant => "no-grant",
            Self::InstanceMismatch => "instance-mismatch",
            Self::Expired => "expired",
            Self::QuotaBytes => "quota-bytes",
            Self::QuotaFlows => "quota-flows",
            Self::ProxyUnavailable => "proxy-unavailable",
        }
    }
}

/// 准入结论。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitVerdict {
    Allow,
    Deny(ExitDeny),
}

/// 授权/拒绝操作错误。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExitError {
    /// 本节点不提供出口，不能发放授权。
    NotServing,
    /// 授权的能力与节点能力不一致（例如给 Proxy 节点发 Direct 授权）。
    CapabilityMismatch,
    /// 授权参数非法（instance_id 为空）。
    InvalidGrant(String),
}

impl std::fmt::Display for ExitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotServing => write!(f, "本节点未启用出口能力"),
            Self::CapabilityMismatch => write!(f, "授权能力与出口能力不一致"),
            Self::InvalidGrant(detail) => write!(f, "授权参数非法: {detail}"),
        }
    }
}

impl std::error::Error for ExitError {}

/// 审计事件（节点侧落到 `events.jsonl` / `agent-audit` 同纪律的日志）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitAuditEvent {
    pub at_ms: u64,
    pub kind: &'static str,
    pub node: Option<NodeId>,
    pub detail: String,
}

/// 审计出口（节点实现；测试用内存实现）。
pub trait ExitAudit: Send + Sync {
    fn record(&self, event: &ExitAuditEvent);
}

/// 出口状态快照（RPC / CLI）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExitStatus {
    pub instance_id: String,
    pub capability: &'static str,
    pub fail_mode: &'static str,
    pub proxy_endpoint: Option<String>,
    pub proxy_healthy: bool,
    pub grants: Vec<ExitGrant>,
    pub allowed_packets: u64,
    pub denied_packets: u64,
    pub bytes_served: u64,
}

struct GrantState {
    grant: ExitGrant,
    /// 已计数的「流」：以首包（TCP SYN / UDP 首包）为一次新流，由 `open_flow` 显式增加。
    flows: u32,
    /// fail-open 降级是否已记过审计（每个授权只记一次，避免逐包刷日志）。
    degraded_notified: bool,
}

/// 出口节点路由器：准入 + 配额 + 审计。
pub struct ExitNodeRouter {
    policy: RwLock<ExitPolicy>,
    grants: Mutex<HashMap<NodeId, GrantState>>,
    proxy_healthy: AtomicBool,
    audit: Mutex<Option<Arc<dyn ExitAudit>>>,
    allowed_packets: AtomicU64,
    denied_packets: AtomicU64,
    bytes_served: AtomicU64,
}

impl ExitNodeRouter {
    pub fn new(policy: ExitPolicy) -> Self {
        let healthy = policy.capability != ExitCapability::Proxy;
        Self {
            policy: RwLock::new(policy),
            grants: Mutex::new(HashMap::new()),
            proxy_healthy: AtomicBool::new(healthy),
            audit: Mutex::new(None),
            allowed_packets: AtomicU64::new(0),
            denied_packets: AtomicU64::new(0),
            bytes_served: AtomicU64::new(0),
        }
    }

    pub fn set_audit(&self, audit: Arc<dyn ExitAudit>) {
        *self.audit.lock().unwrap_or_else(|e| e.into_inner()) = Some(audit);
    }

    pub fn policy(&self) -> ExitPolicy {
        self.policy
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 热更新策略（能力 / 故障模式 / 代理端点）。已有授权保留。
    pub fn set_policy(&self, policy: ExitPolicy) {
        let capability = policy.capability;
        *self.policy.write().unwrap_or_else(|e| e.into_inner()) = policy;
        if capability != ExitCapability::Proxy {
            self.proxy_healthy.store(true, Ordering::Relaxed);
        }
    }

    /// 代理内核健康状态（节点健康探针写入；`Proxy` 能力下初始为 `false`）。
    pub fn set_proxy_healthy(&self, healthy: bool) {
        let was = self.proxy_healthy.swap(healthy, Ordering::Relaxed);
        if was != healthy {
            let policy = self.policy();
            if policy.capability == ExitCapability::Proxy && !healthy {
                if policy.fail_mode == FailMode::Closed {
                    self.audit(
                        "fail-closed",
                        None,
                        "代理内核不可用：出口流量按 fail-closed 断流".to_string(),
                    );
                } else {
                    self.audit(
                        "fail-open",
                        None,
                        "代理内核不可用：按 fail-open 降级为直连".to_string(),
                    );
                }
            }
        }
    }

    pub fn proxy_healthy(&self) -> bool {
        self.proxy_healthy.load(Ordering::Relaxed)
    }

    /// 发放授权（同一设备再次授权即覆盖）。
    pub fn authorize(
        &self,
        node: NodeId,
        capability: ExitCapability,
        bytes_limit: u64,
        flows_limit: u32,
        ttl_secs: Option<u64>,
    ) -> Result<ExitGrant, ExitError> {
        let policy = self.policy();
        if policy.capability == ExitCapability::Off {
            return Err(ExitError::NotServing);
        }
        if capability != policy.capability {
            return Err(ExitError::CapabilityMismatch);
        }
        if policy.instance_id.trim().is_empty() {
            return Err(ExitError::InvalidGrant("instance_id 为空".into()));
        }
        let now = now_ms();
        let grant = ExitGrant {
            node,
            instance_id: policy.instance_id.clone(),
            capability,
            bytes_limit,
            flows_limit,
            granted_at_ms: now,
            expires_at_ms: ttl_secs.map(|secs| now + secs.saturating_mul(1000)),
            used_bytes: 0,
            used_flows: 0,
        };
        self.grants
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                node,
                GrantState {
                    grant: grant.clone(),
                    flows: 0,
                    degraded_notified: false,
                },
            );
        self.audit(
            "grant",
            Some(node),
            format!(
                "capability={} bytes_limit={} flows_limit={} ttl_secs={:?}",
                capability.as_str(),
                bytes_limit,
                flows_limit,
                ttl_secs
            ),
        );
        Ok(grant)
    }

    /// 撤销授权（返回此前是否存在）。
    pub fn revoke(&self, node: NodeId) -> bool {
        let removed = self
            .grants
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&node)
            .is_some();
        if removed {
            self.audit("revoke", Some(node), "授权已撤销".to_string());
        }
        removed
    }

    pub fn grants(&self) -> Vec<ExitGrant> {
        let mut grants: Vec<_> = self
            .grants
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|state| {
                let mut grant = state.grant.clone();
                grant.used_flows = state.flows;
                grant
            })
            .collect();
        grants.sort_by_key(|g| g.node);
        grants
    }

    /// 准入判定（**写 TUN 前**调用）。
    ///
    /// `is_exit_destination` 由调用方给出（目的不在虚拟段即为出口流量）；
    /// mesh 内部的入站包**不经过**出口准入，直接放行。
    pub fn admit(&self, peer: NodeId, is_exit_destination: bool) -> ExitVerdict {
        if !is_exit_destination {
            return ExitVerdict::Allow;
        }
        // 热路径（出口节点每个入站包一次）：直接借用读锁下的策略判定，不逐包克隆
        // `ExitPolicy`（含 `String` 字段）；守卫在判定结束后立即释放。
        let verdict = {
            let policy = self.policy.read().unwrap_or_else(|e| e.into_inner());
            // 包级准入**不**卡流配额：已建立的流可以继续发包，配额只约束新流。
            self.evaluate(peer, &policy, false)
        };
        match verdict {
            ExitVerdict::Allow => {
                self.allowed_packets.fetch_add(1, Ordering::Relaxed);
            }
            ExitVerdict::Deny(reason) => {
                self.denied_packets.fetch_add(1, Ordering::Relaxed);
                self.audit(
                    "deny",
                    Some(peer),
                    format!("出口准入被拒: {}", reason.as_str()),
                );
            }
        }
        verdict
    }

    fn evaluate(&self, peer: NodeId, policy: &ExitPolicy, enforce_flow_quota: bool) -> ExitVerdict {
        if policy.capability == ExitCapability::Off {
            return ExitVerdict::Deny(ExitDeny::NotServing);
        }
        let mut degraded = false;
        if policy.capability == ExitCapability::Proxy && !self.proxy_healthy() {
            // fail-closed 是默认：宁可断流也不偷偷直连。
            if policy.fail_mode == FailMode::Closed {
                return ExitVerdict::Deny(ExitDeny::ProxyUnavailable);
            }
            degraded = true;
        }
        let now = now_ms();
        let mut grants = self.grants.lock().unwrap_or_else(|e| e.into_inner());
        let Some(state) = grants.get_mut(&peer) else {
            return ExitVerdict::Deny(ExitDeny::NoGrant);
        };
        if state.grant.instance_id != policy.instance_id {
            return ExitVerdict::Deny(ExitDeny::InstanceMismatch);
        }
        if state.grant.expired(now) {
            return ExitVerdict::Deny(ExitDeny::Expired);
        }
        if state.grant.bytes_limit != 0 && state.grant.used_bytes >= state.grant.bytes_limit {
            return ExitVerdict::Deny(ExitDeny::QuotaBytes);
        }
        if enforce_flow_quota
            && state.grant.flows_limit != 0
            && state.flows >= state.grant.flows_limit
        {
            return ExitVerdict::Deny(ExitDeny::QuotaFlows);
        }
        if degraded && !state.degraded_notified {
            state.degraded_notified = true;
            self.audit(
                "fail-open",
                Some(peer),
                "代理内核不可用：按 fail-open 降级为直连（该授权只记一次）".to_string(),
            );
        }
        ExitVerdict::Allow
    }

    /// 记一次新流（TCP SYN / UDP 首包；调用方负责识别）。
    pub fn open_flow(&self, peer: NodeId) -> ExitVerdict {
        let verdict = {
            let policy = self.policy.read().unwrap_or_else(|e| e.into_inner());
            self.evaluate(peer, &policy, true)
        };
        if verdict == ExitVerdict::Allow {
            let mut grants = self.grants.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(state) = grants.get_mut(&peer) {
                state.flows = state.flows.saturating_add(1);
                state.grant.used_flows = state.flows;
            }
        }
        verdict
    }

    /// 记一次已转发的字节数（准入通过后按包长累加）。
    pub fn record_bytes(&self, peer: NodeId, bytes: u64) {
        self.bytes_served.fetch_add(bytes, Ordering::Relaxed);
        let mut grants = self.grants.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(state) = grants.get_mut(&peer) {
            state.grant.used_bytes = state.grant.used_bytes.saturating_add(bytes);
        }
    }

    pub fn status(&self) -> ExitStatus {
        let policy = self.policy();
        ExitStatus {
            instance_id: policy.instance_id.clone(),
            capability: policy.capability.as_str(),
            fail_mode: policy.fail_mode.as_str(),
            proxy_endpoint: policy.proxy_endpoint.map(|e| e.to_string()),
            proxy_healthy: self.proxy_healthy(),
            grants: self.grants(),
            allowed_packets: self.allowed_packets.load(Ordering::Relaxed),
            denied_packets: self.denied_packets.load(Ordering::Relaxed),
            bytes_served: self.bytes_served.load(Ordering::Relaxed),
        }
    }

    fn audit(&self, kind: &'static str, node: Option<NodeId>, detail: String) {
        let event = ExitAuditEvent {
            at_ms: now_ms(),
            kind,
            node,
            detail,
        };
        tracing::info!(
            kind = event.kind,
            node = ?event.node,
            detail = %event.detail,
            "出口审计"
        );
        let sink = self.audit.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(sink) = sink {
            sink.record(&event);
        }
    }
}

/// 出口节点的入站准入实现：目的不在虚拟段的入站包交给 [`ExitNodeRouter`]。
///
/// 装配在 [`crate::session::SessionManager::set_inbound_gate`] 上；mesh 内部流量
/// 不经过出口授权（出口节点仍要正常收虚拟段内的包）。
pub struct MeshExitGate {
    router: Arc<ExitNodeRouter>,
    mesh_cidrs: Vec<IpNet>,
}

impl MeshExitGate {
    pub fn new(router: Arc<ExitNodeRouter>, mesh_cidrs: Vec<IpNet>) -> Self {
        Self { router, mesh_cidrs }
    }
}

impl crate::session::InboundGate for MeshExitGate {
    fn admit(&self, peer: NodeId, packet: &[u8]) -> bool {
        let Some(dst) = crate::ip::dst_addr(packet) else {
            return false;
        };
        let is_exit = !self.mesh_cidrs.iter().any(|net| net.contains(&dst));
        match self.router.admit(peer, is_exit) {
            ExitVerdict::Allow => {
                if is_exit {
                    self.router.record_bytes(peer, packet.len() as u64);
                }
                true
            }
            ExitVerdict::Deny(_) => false,
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::sync::Mutex as StdMutex;

    fn node(n: u8) -> NodeId {
        let mut bytes = [0u8; 8];
        bytes[0] = n;
        NodeId(bytes)
    }

    fn policy(capability: ExitCapability) -> ExitPolicy {
        ExitPolicy {
            instance_id: "default".into(),
            capability,
            fail_mode: FailMode::Closed,
            proxy_endpoint: Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7893))),
            default_quota_bytes: 0,
            default_quota_flows: 0,
            exit_cidrs: Vec::new(),
        }
    }

    #[derive(Default)]
    struct RecordingAudit {
        events: StdMutex<Vec<ExitAuditEvent>>,
    }

    impl ExitAudit for RecordingAudit {
        fn record(&self, event: &ExitAuditEvent) {
            self.events.lock().unwrap().push(event.clone());
        }
    }

    fn kinds(audit: &Arc<RecordingAudit>) -> Vec<&'static str> {
        audit
            .events
            .lock()
            .unwrap()
            .iter()
            .map(|e| e.kind)
            .collect()
    }

    #[test]
    fn mesh_traffic_is_not_the_exit_routers_business() {
        let router = ExitNodeRouter::new(policy(ExitCapability::Direct));
        assert_eq!(router.admit(node(1), false), ExitVerdict::Allow);
        // 未授权设备也一样：mesh 内入站不归出口准入管。
        assert!(router.grants().is_empty());
    }

    #[test]
    fn off_capability_denies_every_exit_packet() {
        let router = ExitNodeRouter::new(policy(ExitCapability::Off));
        assert_eq!(
            router.admit(node(1), true),
            ExitVerdict::Deny(ExitDeny::NotServing)
        );
        assert!(matches!(
            router.authorize(node(1), ExitCapability::Direct, 0, 0, None),
            Err(ExitError::NotServing)
        ));
    }

    #[test]
    fn unauthorized_device_is_rejected_and_audited() {
        let audit = Arc::new(RecordingAudit::default());
        let router = ExitNodeRouter::new(policy(ExitCapability::Direct));
        router.set_audit(audit.clone());
        assert_eq!(
            router.admit(node(7), true),
            ExitVerdict::Deny(ExitDeny::NoGrant)
        );
        assert_eq!(kinds(&audit), vec!["deny"]);
        assert_eq!(router.status().denied_packets, 1);
    }

    #[test]
    fn grant_allows_and_counts_bytes() {
        let audit = Arc::new(RecordingAudit::default());
        let router = ExitNodeRouter::new(policy(ExitCapability::Direct));
        router.set_audit(audit.clone());
        let grant = router
            .authorize(node(2), ExitCapability::Direct, 1_000, 2, None)
            .unwrap();
        assert_eq!(grant.instance_id, "default");
        assert_eq!(router.admit(node(2), true), ExitVerdict::Allow);
        router.record_bytes(node(2), 400);
        let status = router.status();
        assert_eq!(status.bytes_served, 400);
        assert_eq!(status.grants[0].used_bytes, 400);
        assert_eq!(kinds(&audit), vec!["grant"]);
    }

    #[test]
    fn byte_quota_exhaustion_is_denied() {
        let router = ExitNodeRouter::new(policy(ExitCapability::Direct));
        router
            .authorize(node(2), ExitCapability::Direct, 100, 0, None)
            .unwrap();
        router.record_bytes(node(2), 100);
        assert_eq!(
            router.admit(node(2), true),
            ExitVerdict::Deny(ExitDeny::QuotaBytes)
        );
    }

    #[test]
    fn flow_quota_is_enforced_on_new_flows_only() {
        let router = ExitNodeRouter::new(policy(ExitCapability::Direct));
        router
            .authorize(node(2), ExitCapability::Direct, 0, 1, None)
            .unwrap();
        assert_eq!(router.open_flow(node(2)), ExitVerdict::Allow);
        assert_eq!(
            router.open_flow(node(2)),
            ExitVerdict::Deny(ExitDeny::QuotaFlows)
        );
        // 已建立的流继续发包仍被准入（配额只卡新流）。
        assert_eq!(router.admit(node(2), true), ExitVerdict::Allow);
    }

    #[test]
    fn expired_grant_is_denied() {
        let router = ExitNodeRouter::new(policy(ExitCapability::Direct));
        router
            .authorize(node(3), ExitCapability::Direct, 0, 0, Some(0))
            .unwrap();
        assert_eq!(
            router.admit(node(3), true),
            ExitVerdict::Deny(ExitDeny::Expired)
        );
    }

    #[test]
    fn revoke_stops_further_traffic() {
        let router = ExitNodeRouter::new(policy(ExitCapability::Direct));
        router
            .authorize(node(4), ExitCapability::Direct, 0, 0, None)
            .unwrap();
        assert_eq!(router.admit(node(4), true), ExitVerdict::Allow);
        assert!(router.revoke(node(4)));
        assert_eq!(
            router.admit(node(4), true),
            ExitVerdict::Deny(ExitDeny::NoGrant)
        );
        assert!(!router.revoke(node(4)));
    }

    #[test]
    fn instance_mismatch_is_denied() {
        let router = ExitNodeRouter::new(policy(ExitCapability::Direct));
        router
            .authorize(node(5), ExitCapability::Direct, 0, 0, None)
            .unwrap();
        let mut p = policy(ExitCapability::Direct);
        p.instance_id = "other".into();
        router.set_policy(p);
        assert_eq!(
            router.admit(node(5), true),
            ExitVerdict::Deny(ExitDeny::InstanceMismatch)
        );
    }

    #[test]
    fn proxy_capability_fails_closed_when_kernel_is_down() {
        let audit = Arc::new(RecordingAudit::default());
        let router = ExitNodeRouter::new(policy(ExitCapability::Proxy));
        router.set_audit(audit.clone());
        router
            .authorize(node(6), ExitCapability::Proxy, 0, 0, None)
            .unwrap();
        // 初始未探测到代理内核 ⇒ 不可用。
        assert!(!router.proxy_healthy());
        assert_eq!(
            router.admit(node(6), true),
            ExitVerdict::Deny(ExitDeny::ProxyUnavailable)
        );
        router.set_proxy_healthy(true);
        assert_eq!(router.admit(node(6), true), ExitVerdict::Allow);
        router.set_proxy_healthy(false);
        assert_eq!(
            router.admit(node(6), true),
            ExitVerdict::Deny(ExitDeny::ProxyUnavailable)
        );
        let kinds = kinds(&audit);
        assert!(kinds.contains(&"fail-closed"));
    }

    #[test]
    fn fail_open_allows_degraded_direct_egress() {
        let audit = Arc::new(RecordingAudit::default());
        let mut p = policy(ExitCapability::Proxy);
        p.fail_mode = FailMode::Open;
        let router = ExitNodeRouter::new(p);
        router.set_audit(audit.clone());
        router
            .authorize(node(6), ExitCapability::Proxy, 0, 0, None)
            .unwrap();
        router.set_proxy_healthy(false);
        assert_eq!(router.admit(node(6), true), ExitVerdict::Allow);
        assert!(kinds(&audit).contains(&"fail-open"));
    }

    #[test]
    fn capability_mismatch_is_rejected_on_authorize() {
        let router = ExitNodeRouter::new(policy(ExitCapability::Direct));
        assert_eq!(
            router.authorize(node(1), ExitCapability::Proxy, 0, 0, None),
            Err(ExitError::CapabilityMismatch)
        );
    }

    #[test]
    fn status_reports_policy_and_counters() {
        let mut p = policy(ExitCapability::Direct);
        p.fail_mode = FailMode::Closed;
        let router = ExitNodeRouter::new(p);
        router
            .authorize(node(2), ExitCapability::Direct, 50, 1, None)
            .unwrap();
        router.admit(node(3), true);
        router.admit(node(2), true);
        let status = router.status();
        assert_eq!(status.capability, "direct");
        assert_eq!(status.fail_mode, "fail-closed");
        assert_eq!(status.allowed_packets, 1);
        assert_eq!(status.denied_packets, 1);
        assert_eq!(status.instance_id, "default");
        assert_eq!(status.proxy_endpoint.as_deref(), Some("127.0.0.1:7893"));
    }
}
