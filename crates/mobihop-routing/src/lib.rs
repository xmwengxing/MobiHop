//! MobiHop 路由层：签名描述符、LSDB（双向边/租约）、Gossip 同步、Dijkstra 与 ArcSwap 转发表。
//!
//! 安全纪律：仅接受签名有效描述符；双向边确认防虚假路由注入；租约过期摘除。
//! 数据面中继零拷贝、绝不解密载荷（端到端加密见 mobihop-crypto）。

pub mod descriptor;
pub mod error;
pub mod fragment;
pub mod gossip;
pub mod ingress;
pub mod lsdb;
pub mod route;
pub mod router;
pub mod table;

pub use descriptor::{
    os_label_from_capabilities, with_os_capability_bits, DescriptorSizes, NatProfile,
    NeighborEntry, NodeDescriptor, SharedRelaySummary, TrimReport, CAP_EXIT_NODE, CAP_OS_ANDROID,
    CAP_OS_IOS, CAP_OS_LINUX, CAP_OS_MACOS, CAP_OS_MASK, CAP_OS_OTHER, CAP_OS_WINDOWS, CAP_RELAY,
    CAP_SUBNET_GATEWAY, DESCRIPTOR_MAX_BYTES, MAX_ANNOUNCED_RELAYS, MAX_PROFILE_ENDPOINTS,
};
pub use error::RoutingError;
pub use fragment::{
    fragment_descriptor, FragmentOutcome, GossipFragment, GossipFragmentAssembler,
    FRAGMENT_CHUNK_BYTES, MAX_FRAGMENTS_PER_DESCRIPTOR,
};
pub use gossip::{Gossip, GossipMessage};
pub use ingress::{AllowAllIngress, IngressFilter, MessageTypeIngress};
pub use lsdb::{Edge, Lsdb};
pub use route::{
    compute_forward_table, compute_routes, edge_cost, edge_cost_quality, RouteDecision,
    LOSS_WEIGHT, RELAY_PENALTY_MS, W_JITTER, W_RTT_MIN, W_RTT_VAR,
};
pub use router::Router;
pub use table::{ForwardingTables, VirtualIpTable};
