//! Phase G2：统一隧道服务（Unified Tunnel Service）与流量分流器（Traffic Dispatcher）。
//!
//! **唯一 TUN 入口**：数据面只有一个 TUN（Windows wintun / Linux `/dev/net/tun`），
//! 插件与代理内核都不得自建第二个 TUN；所有出站包在这里按五类决策分流
//! （ROADMAP §7.3）：
//!
//! | 类别 | 命中条件 | 去向 |
//! |---|---|---|
//! | [`TrafficClass::Mesh`] | 目的在虚拟段（`mesh_cidrs`）且能解析到节点 | mesh 会话 |
//! | [`TrafficClass::AuthorizedSubnet`] | 目的在已授权子网且能解析到网关节点 | mesh 会话 |
//! | [`TrafficClass::ProxyFlow`] | 目的命中 `proxy_cidrs`（或 DNS 策略为 proxy） | Proxy Flow Bridge |
//! | [`TrafficClass::RemoteExit`] | 以上都不命中，且配置了出口节点 | mesh 会话（出口节点再 NAT 出网） |
//! | [`TrafficClass::LocalDirect`] | 目的命中 `local_cidrs` | 本地直连（不归隧道） |
//!
//! 判定顺序固定为：**防环回 → DNS 策略 → 虚拟段 → 已授权子网 → 代理流 → 本地直连 → 远程出口**。
//! 顺序不可交换：虚拟段内解析不到节点时必须**丢弃**而不是退化成「走出口节点」——
//! 否则会把 mesh 内的目标当成公网目标发给自己（环回）或发往出口节点（黑洞）。
//!
//! **防环回**：控制面与节点自身流量（`bypass_cidrs`）永不出隧道。真正的绕过靠平台路由
//! 排除（`platform::configure` 不把控制面地址导入 TUN）；这里命中只说明「它不该出现在
//! TUN 里」，直接丢弃并计数，避免悄悄绕道出口节点形成环。
//!
//! 分流器只做**决策**与计数，不碰 TUN、不建会话：调用方拿到 [`DispatchDecision`] 后
//! 自行发送或丢弃，因此可确定性单测（本文件末尾的测试矩阵覆盖五类 + 四种丢弃原因）。

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;

use ipnet::IpNet;
use mobihop_proto::NodeId;

/// DNS 出口策略（`tunnel_dns_egress`）。
///
/// 只作用于**发往 53 端口**的 TCP/UDP 包；其余流量按普通五类规则分流。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DnsEgress {
    /// 本机解析器（不进隧道；由平台路由保证不进 TUN）。
    #[default]
    Local,
    /// mesh 内的 DNS 服务（按虚拟段规则解析到节点）。
    Mesh,
    /// 代理流（交给 Proxy Flow Bridge）。
    Proxy,
}

impl DnsEgress {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Mesh => "mesh",
            Self::Proxy => "proxy",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "local" => Some(Self::Local),
            "mesh" => Some(Self::Mesh),
            "proxy" => Some(Self::Proxy),
            _ => None,
        }
    }
}

/// 五类分流决策。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TrafficClass {
    Mesh,
    AuthorizedSubnet,
    ProxyFlow,
    RemoteExit,
    LocalDirect,
}

impl TrafficClass {
    /// 全部类别（口径单一来源；索引即计数数组下标）。
    pub const ALL: [Self; 5] = [
        Self::Mesh,
        Self::AuthorizedSubnet,
        Self::ProxyFlow,
        Self::RemoteExit,
        Self::LocalDirect,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mesh => "mesh",
            Self::AuthorizedSubnet => "authorized-subnet",
            Self::ProxyFlow => "proxy-flow",
            Self::RemoteExit => "remote-exit",
            Self::LocalDirect => "local-direct",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Mesh => 0,
            Self::AuthorizedSubnet => 1,
            Self::ProxyFlow => 2,
            Self::RemoteExit => 3,
            Self::LocalDirect => 4,
        }
    }
}

/// 丢弃原因（可观测：`mobihop tunnel status`、事件与日志都要能区分）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DispatchDrop {
    /// 控制面 / 节点自身流量：永不出隧道（防环回）。
    Bypass,
    /// 目的在虚拟段内但解析不到节点。
    UnresolvedMesh,
    /// 命中已授权子网但没有到该子网的节点。
    UnresolvedSubnet,
    /// 需要远程出口但本机未配置出口节点。
    NoExit,
}

impl DispatchDrop {
    pub const ALL: [Self; 4] = [
        Self::Bypass,
        Self::UnresolvedMesh,
        Self::UnresolvedSubnet,
        Self::NoExit,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bypass => "bypass",
            Self::UnresolvedMesh => "unresolved-mesh",
            Self::UnresolvedSubnet => "unresolved-subnet",
            Self::NoExit => "no-exit",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Bypass => 0,
            Self::UnresolvedMesh => 1,
            Self::UnresolvedSubnet => 2,
            Self::NoExit => 3,
        }
    }
}

/// 分流决策结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DispatchDecision {
    /// 经隧道发往 `next`；`class` 说明命中的规则（虚拟段 / 已授权子网 / 远程出口）。
    Tunnel { class: TrafficClass, next: NodeId },
    /// 交给 Proxy Flow Bridge（本机代理流，不进隧道）。
    ProxyFlow,
    /// 本地直连：不归隧道处理。
    LocalDirect,
    /// 丢弃（原因见 [`DispatchDrop`]）。
    Drop(DispatchDrop),
}

/// 分流策略（由节点配置装配；`Dispatcher::set_policy` 可热更新）。
#[derive(Clone, Debug, Default)]
pub struct DispatchPolicy {
    /// 虚拟段（mesh 自身地址空间）。
    pub mesh_cidrs: Vec<IpNet>,
    /// 控制面 / 节点自身流量：永不出隧道。
    pub bypass_cidrs: Vec<IpNet>,
    /// 本地直连段（LAN 等；不归隧道）。
    pub local_cidrs: Vec<IpNet>,
    /// 走 Proxy Flow Bridge 的目的段。
    pub proxy_cidrs: Vec<IpNet>,
    /// 已授权子网（对被本机授权过的子网网关才有效；解析不到节点即丢弃）。
    pub authorized_subnets: Vec<IpNet>,
    /// 远程出口节点（`None` = 不做远程出口）。
    pub exit: Option<NodeId>,
    /// 出口能力所属实例（`instance_id` 从第一天就带，供 Phase F 复用）。
    pub instance_id: String,
    /// DNS 出口策略。
    pub dns_egress: DnsEgress,
    /// 隧道 MTU（MSS 由 [`mss_for_mtu`] 统一推导）。
    pub mtu: u16,
}

impl DispatchPolicy {
    /// MTU 对应的 TCP MSS 上限（IPv4 头 20 + TCP 头 20）。
    ///
    /// 产品路径上所有出口（直连 / 代理 / 远程出口）都用同一口径，避免多层封装时
    /// 出现「某一层忘了 clamp」导致的大包黑洞（M5 的 `mss_clamp` 同源）。
    pub fn mss(&self) -> u16 {
        mss_for_mtu(self.mtu)
    }

    /// 基本合法性（配置层也会校验；这里保证分流器自己不吃错配置）。
    pub fn validate(&self) -> Result<(), String> {
        if self.mtu != 0 && self.mtu < 576 {
            return Err(format!("mtu {} 小于 IPv4 最小重组缓冲 576", self.mtu));
        }
        if self.exit.is_some() && self.instance_id.trim().is_empty() {
            return Err("配置出口节点时 instance_id 不能为空".into());
        }
        for net in self
            .mesh_cidrs
            .iter()
            .chain(&self.bypass_cidrs)
            .chain(&self.local_cidrs)
            .chain(&self.proxy_cidrs)
            .chain(&self.authorized_subnets)
        {
            if net.prefix_len() == 0 && !self.bypass_cidrs.iter().any(|b| b == net) {
                return Err(format!("{net} 是 /0：只允许出现在 bypass_cidrs"));
            }
        }
        Ok(())
    }
}

/// MTU → MSS（下限 536，符合 RFC 879 的最小 MSS）。
pub fn mss_for_mtu(mtu: u16) -> u16 {
    let mtu = if mtu == 0 { 1500 } else { mtu };
    mtu.saturating_sub(40).max(536)
}

/// 分流计数快照（对外字段名即 `as_str()`）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DispatchSnapshot {
    pub classes: BTreeMap<&'static str, u64>,
    pub drops: BTreeMap<&'static str, u64>,
}

/// 分流器：策略 + 计数（无锁读、热路径仅一次 Relaxed 自增）。
pub struct Dispatcher {
    policy: RwLock<DispatchPolicy>,
    classes: [AtomicU64; 5],
    drops: [AtomicU64; 4],
}

impl Dispatcher {
    pub fn new(policy: DispatchPolicy) -> Self {
        Self {
            policy: RwLock::new(policy),
            classes: Default::default(),
            drops: Default::default(),
        }
    }

    /// 热更新策略（控制面下发 / 配置重载）。
    pub fn set_policy(&self, policy: DispatchPolicy) {
        *self.policy.write().unwrap_or_else(|e| e.into_inner()) = policy;
    }

    pub fn policy(&self) -> DispatchPolicy {
        self.policy
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 判定一个出站包的去向。
    ///
    /// `dst_port` 为 `Some(53)` 的 TCP/UDP 包先走 [`DnsEgress`] 策略；
    /// `resolve` 把目的地址解析成节点（通常为 `Router::tables().resolve_ip`，
    /// 不能传 `resolve_or_exit` —— 出口兜底由本函数自己按规则决定）。
    ///
    /// 热路径说明：这里直接在读锁保护下借用策略判定，**不克隆** [`DispatchPolicy`]
    /// （策略含 5 个 `Vec` 与 1 个 `String`，逐包克隆会在 TUN 出站循环里产生每包 6 次堆分配）。
    pub fn decide(
        &self,
        dst: IpAddr,
        dst_port: Option<u16>,
        resolve: &dyn Fn(IpAddr) -> Option<NodeId>,
    ) -> DispatchDecision {
        let decision = {
            let policy = self.policy.read().unwrap_or_else(|e| e.into_inner());
            decide_with(&policy, dst, dst_port, resolve)
        };
        self.record(decision);
        decision
    }

    /// 计数（拆出来便于调用方对「已在别处判定」的决策补记）。
    pub fn record(&self, decision: DispatchDecision) {
        let (class, reason) = match decision {
            DispatchDecision::Tunnel { class, .. } => (Some(class), None),
            DispatchDecision::ProxyFlow => (Some(TrafficClass::ProxyFlow), None),
            DispatchDecision::LocalDirect => (Some(TrafficClass::LocalDirect), None),
            DispatchDecision::Drop(reason) => (None, Some(reason)),
        };
        if let Some(class) = class {
            self.classes[class.index()].fetch_add(1, Ordering::Relaxed);
        }
        if let Some(reason) = reason {
            self.drops[reason.index()].fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn snapshot(&self) -> DispatchSnapshot {
        let classes = TrafficClass::ALL
            .iter()
            .map(|c| (c.as_str(), self.classes[c.index()].load(Ordering::Relaxed)))
            .collect();
        let drops = DispatchDrop::ALL
            .iter()
            .map(|d| (d.as_str(), self.drops[d.index()].load(Ordering::Relaxed)))
            .collect();
        DispatchSnapshot { classes, drops }
    }
}

/// 纯函数形态的判定（无计数器，便于在任意上下文复用与测试）。
pub fn decide_with(
    policy: &DispatchPolicy,
    dst: IpAddr,
    dst_port: Option<u16>,
    resolve: &dyn Fn(IpAddr) -> Option<NodeId>,
) -> DispatchDecision {
    // 1）防环回：控制面 / 自身流量永不出隧道。
    if matches_any(&policy.bypass_cidrs, dst) {
        return DispatchDecision::Drop(DispatchDrop::Bypass);
    }

    // 2）DNS 出口策略：只对 53 端口生效。
    if dst_port == Some(53) {
        match policy.dns_egress {
            DnsEgress::Local => return DispatchDecision::LocalDirect,
            DnsEgress::Proxy => return DispatchDecision::ProxyFlow,
            DnsEgress::Mesh => {
                return match resolve(dst) {
                    Some(next) => DispatchDecision::Tunnel {
                        class: TrafficClass::Mesh,
                        next,
                    },
                    None => DispatchDecision::Drop(DispatchDrop::UnresolvedMesh),
                };
            }
        }
    }

    // 3）虚拟段：解析不到节点必须丢弃，不能拿出口节点兜底。
    if matches_any(&policy.mesh_cidrs, dst) {
        return match resolve(dst) {
            Some(next) => DispatchDecision::Tunnel {
                class: TrafficClass::Mesh,
                next,
            },
            None => DispatchDecision::Drop(DispatchDrop::UnresolvedMesh),
        };
    }

    // 4）已授权子网。
    if matches_any(&policy.authorized_subnets, dst) {
        return match resolve(dst) {
            Some(next) => DispatchDecision::Tunnel {
                class: TrafficClass::AuthorizedSubnet,
                next,
            },
            None => DispatchDecision::Drop(DispatchDrop::UnresolvedSubnet),
        };
    }

    // 5）代理流。
    if matches_any(&policy.proxy_cidrs, dst) {
        return DispatchDecision::ProxyFlow;
    }

    // 6）本地直连。
    if matches_any(&policy.local_cidrs, dst) {
        return DispatchDecision::LocalDirect;
    }

    // 7）远程出口。
    match policy.exit {
        Some(next) => DispatchDecision::Tunnel {
            class: TrafficClass::RemoteExit,
            next,
        },
        None => DispatchDecision::Drop(DispatchDrop::NoExit),
    }
}

fn matches_any(nets: &[IpNet], addr: IpAddr) -> bool {
    nets.iter().any(|net| net.contains(&addr))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::str::FromStr;

    fn net(s: &str) -> IpNet {
        IpNet::from_str(s).unwrap()
    }

    fn node(n: u8) -> NodeId {
        let mut bytes = [0u8; 8];
        bytes[0] = n;
        NodeId(bytes)
    }

    fn policy() -> DispatchPolicy {
        DispatchPolicy {
            mesh_cidrs: vec![net("10.127.0.0/16")],
            bypass_cidrs: vec![net("198.51.100.7/32")],
            local_cidrs: vec![net("192.168.60.0/24")],
            proxy_cidrs: vec![net("203.0.113.0/24")],
            authorized_subnets: vec![net("192.168.60.128/25")],
            exit: Some(node(9)),
            instance_id: "default".into(),
            dns_egress: DnsEgress::Local,
            mtu: 1384,
        }
    }

    fn resolve_known(addr: IpAddr) -> Option<NodeId> {
        match addr {
            IpAddr::V4(v4) if v4.octets()[..2] == [10, 127] => Some(node(1)),
            IpAddr::V4(v4) if v4.octets()[..3] == [192, 168, 60] => Some(node(2)),
            _ => None,
        }
    }

    fn never(_: IpAddr) -> Option<NodeId> {
        None
    }

    #[test]
    fn mesh_destination_goes_to_the_resolved_node() {
        let d = decide_with(
            &policy(),
            IpAddr::V4(Ipv4Addr::new(10, 127, 0, 2)),
            Some(22),
            &resolve_known,
        );
        assert_eq!(
            d,
            DispatchDecision::Tunnel {
                class: TrafficClass::Mesh,
                next: node(1)
            }
        );
    }

    #[test]
    fn unresolved_mesh_destination_is_dropped_not_exited() {
        // 关键回归：虚拟段内解析不到节点时**不能**退化成 RemoteExit（环回 / 黑洞）。
        let d = decide_with(
            &policy(),
            IpAddr::V4(Ipv4Addr::new(10, 127, 9, 9)),
            Some(443),
            &never,
        );
        assert_eq!(d, DispatchDecision::Drop(DispatchDrop::UnresolvedMesh));
    }

    #[test]
    fn control_plane_destination_is_never_tunneled() {
        let d = decide_with(
            &policy(),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
            Some(443),
            &resolve_known,
        );
        assert_eq!(d, DispatchDecision::Drop(DispatchDrop::Bypass));
    }

    #[test]
    fn authorized_subnet_uses_the_subnet_gateway() {
        let d = decide_with(
            &policy(),
            IpAddr::V4(Ipv4Addr::new(192, 168, 60, 200)),
            Some(80),
            &resolve_known,
        );
        assert_eq!(
            d,
            DispatchDecision::Tunnel {
                class: TrafficClass::AuthorizedSubnet,
                next: node(2)
            }
        );
    }

    #[test]
    fn authorized_subnet_without_a_gateway_is_dropped() {
        let d = decide_with(
            &policy(),
            IpAddr::V4(Ipv4Addr::new(192, 168, 60, 200)),
            Some(80),
            &never,
        );
        assert_eq!(d, DispatchDecision::Drop(DispatchDrop::UnresolvedSubnet));
    }

    #[test]
    fn local_cidr_is_not_tunneled() {
        let d = decide_with(
            &policy(),
            IpAddr::V4(Ipv4Addr::new(192, 168, 60, 10)),
            Some(80),
            &never,
        );
        assert_eq!(d, DispatchDecision::LocalDirect);
    }

    #[test]
    fn proxy_cidr_is_handed_to_the_flow_bridge() {
        let d = decide_with(
            &policy(),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
            Some(443),
            &never,
        );
        assert_eq!(d, DispatchDecision::ProxyFlow);
    }

    #[test]
    fn everything_else_falls_back_to_the_exit_node() {
        let d = decide_with(
            &policy(),
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            Some(443),
            &never,
        );
        assert_eq!(
            d,
            DispatchDecision::Tunnel {
                class: TrafficClass::RemoteExit,
                next: node(9)
            }
        );
    }

    #[test]
    fn without_an_exit_node_unmatched_traffic_is_dropped() {
        let mut p = policy();
        p.exit = None;
        let d = decide_with(&p, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), Some(443), &never);
        assert_eq!(d, DispatchDecision::Drop(DispatchDrop::NoExit));
    }

    #[test]
    fn dns_policy_decides_before_classification() {
        let mut p = policy();

        p.dns_egress = DnsEgress::Local;
        assert_eq!(
            decide_with(&p, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), Some(53), &never),
            DispatchDecision::LocalDirect
        );

        p.dns_egress = DnsEgress::Proxy;
        assert_eq!(
            decide_with(&p, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), Some(53), &never),
            DispatchDecision::ProxyFlow
        );

        p.dns_egress = DnsEgress::Mesh;
        assert_eq!(
            decide_with(
                &p,
                IpAddr::V4(Ipv4Addr::new(10, 127, 0, 53)),
                Some(53),
                &resolve_known
            ),
            DispatchDecision::Tunnel {
                class: TrafficClass::Mesh,
                next: node(1)
            }
        );
        assert_eq!(
            decide_with(&p, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), Some(53), &never),
            DispatchDecision::Drop(DispatchDrop::UnresolvedMesh)
        );

        // 非 53 端口不受 DNS 策略影响。
        p.dns_egress = DnsEgress::Proxy;
        assert_eq!(
            decide_with(&p, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), Some(54), &never),
            DispatchDecision::Tunnel {
                class: TrafficClass::RemoteExit,
                next: node(9)
            }
        );
    }

    #[test]
    fn ipv6_destinations_use_the_same_rules() {
        let mut p = policy();
        p.mesh_cidrs = vec![net("fd00:127::/32")];
        p.exit = None;
        let v6 = IpAddr::V6(Ipv6Addr::from_str("fd00:127::2").unwrap());
        assert_eq!(
            decide_with(&p, v6, Some(443), &never),
            DispatchDecision::Drop(DispatchDrop::UnresolvedMesh)
        );
        let other = IpAddr::V6(Ipv6Addr::from_str("2001:db8::1").unwrap());
        assert_eq!(
            decide_with(&p, other, Some(443), &never),
            DispatchDecision::Drop(DispatchDrop::NoExit)
        );
    }

    #[test]
    fn counters_track_every_class_and_drop_reason() {
        let d = Dispatcher::new(policy());
        d.decide(
            IpAddr::V4(Ipv4Addr::new(10, 127, 0, 2)),
            Some(1),
            &resolve_known,
        );
        d.decide(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), Some(1), &never);
        d.decide(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)), Some(1), &never);
        d.decide(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), Some(1), &never);
        let snap = d.snapshot();
        assert_eq!(snap.classes["mesh"], 1);
        assert_eq!(snap.classes["remote-exit"], 1);
        assert_eq!(snap.classes["proxy-flow"], 1);
        assert_eq!(snap.drops["bypass"], 1);
        assert_eq!(snap.classes["authorized-subnet"], 0);
    }

    #[test]
    fn policy_hot_swap_takes_effect() {
        let d = Dispatcher::new(policy());
        assert_eq!(
            d.decide(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), Some(1), &never),
            DispatchDecision::Tunnel {
                class: TrafficClass::RemoteExit,
                next: node(9)
            }
        );
        let mut p = policy();
        p.exit = None;
        d.set_policy(p);
        assert_eq!(
            d.decide(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), Some(1), &never),
            DispatchDecision::Drop(DispatchDrop::NoExit)
        );
    }

    #[test]
    fn mss_follows_mtu_with_a_floor() {
        assert_eq!(mss_for_mtu(1384), 1344);
        assert_eq!(mss_for_mtu(1500), 1460);
        assert_eq!(mss_for_mtu(500), 536);
        assert_eq!(mss_for_mtu(0), 1460);
        assert_eq!(policy().mss(), 1344);
    }

    #[test]
    fn policy_validation_rejects_bad_mtu_and_zero_routes() {
        let mut p = policy();
        p.mtu = 100;
        assert!(p.validate().is_err());
        let mut p = policy();
        p.mesh_cidrs = vec![net("0.0.0.0/0")];
        assert!(p.validate().is_err());
        // /0 只允许出现在 bypass_cidrs。
        let mut p = policy();
        p.bypass_cidrs = vec![net("0.0.0.0/0")];
        assert!(p.validate().is_ok());
        let mut p = policy();
        p.instance_id = "  ".into();
        assert!(p.validate().is_err());
    }
}
