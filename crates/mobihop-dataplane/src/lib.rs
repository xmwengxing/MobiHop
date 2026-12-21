//! MobiHop 数据面：TUN 适配（tappers）、IP 解析、E2E 会话管理、零拷贝 ForwardingEngine。
//!
//! 流水线见 `架构说明` §4；中继复用路由层零拷贝转发，绝不解密过境载荷。
//! 子网代理双模式网关（内核 NAT / 用户态 NAT44）见 M5；ACL 真实执行见 M7。

pub mod acl;
pub mod dispatch;
pub mod engine;
pub mod error;
pub mod exit;
#[cfg(unix)]
pub mod fdtun;
pub mod gateway;
pub mod ip;
pub mod platform;
pub mod pmtu_feedback;
pub mod proxy;
pub mod session;
pub mod sink;
pub mod tun;
#[cfg(target_os = "macos")]
pub mod utun;

#[cfg(target_os = "windows")]
pub mod wintun;

pub use acl::{parse_packet, AclCeiling, AclDecision, AclEngine, AclError, PacketMeta};
pub use dispatch::{
    decide_with, mss_for_mtu, DispatchDecision, DispatchDrop, DispatchPolicy, DispatchSnapshot,
    Dispatcher, DnsEgress, TrafficClass,
};
pub use engine::{
    drop_counters, record_drop, spawn as spawn_engine, spawn_bounded as spawn_engine_bounded,
    spawn_bounded_with_pmtu as spawn_engine_bounded_with_pmtu,
    spawn_with_agent as spawn_engine_with_agent, spawn_with_control as spawn_engine_with_control,
    spawn_with_control_and_agent as spawn_engine_with_control_and_agent, DropReason,
};
pub use error::DataPlaneError;
pub use exit::{
    ExitAudit, ExitAuditEvent, ExitCapability, ExitDeny, ExitError, ExitGrant, ExitNodeRouter,
    ExitPolicy, ExitStatus, ExitVerdict, FailMode, MeshExitGate,
};
#[cfg(unix)]
pub use fdtun::FdTun;
pub use gateway::{
    build_gateway, internet_checksum, GatewayConfig, GatewayMode, KernelNatGateway,
    Nat44Translator, SubnetGateway, UserNatGateway, KERNEL_NAT_TABLE, NAT_SESSION_TTL,
};
pub use pmtu_feedback::{
    build_icmp_ptb, clamp_tcp_mss, icmpv6_checksum, is_tcp_syn_fast, rfc1624_update_u16,
    PmtuFeedbackHandle, PtbRateLimiter,
};
pub use proxy::{Flow, FlowError, FlowProtocol, FlowRequest, ProxyFlowBridge, Socks5Bridge};
pub use session::{
    InboundAgentRpc, InboundGate, PeerSessionInfo, SessionManager, TrafficSnapshot, MAX_PLAINTEXT,
};
pub use sink::{record_sink_drop, sink_drop_counters, FrameSink, SinkKind};
#[cfg(all(feature = "tappers", not(target_os = "android")))]
pub use tun::TappersTun;
pub use tun::{SharedTun, SwappableTun, TunDevice};
#[cfg(target_os = "macos")]
pub use utun::UtunDevice;
