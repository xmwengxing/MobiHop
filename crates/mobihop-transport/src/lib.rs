//! MobiHop 传输层：统一链路抽象 `PeerLink` 与 Memory/Udp/Tcp 实现，NAT 穿透见 M4。
//!
//! - [`MemoryNetwork`]/[`MemoryLink`]：种子化损伤（丢包/延迟/抖动乱序/重复）的内存模拟，
//!   M2 路由核心测试资产。
//! - [`UdpLink`]：真实 UDP 链路（M2 回环验证，M3 数据面复用）。
//! - [`UdpHub`]/[`HubLink`]：节点级单 socket 多路分解（M3）。
//! - [`TcpLink`]：流式 TCP 链路，复用 32B 头分帧（M4）。
//! - [`ws`]：WSS 降级传输。普通节点装链前使用 TLS exporter 做 ADR-0019 认证；业务仍走 Noise/E2E。
//! - [`nat`]：NAT1–NAT4 内存模拟、STUN-lite 候选收集、同步打洞与连接状态机（M4）。
//! - [`stun`]：RFC 5389/8489 真实 STUN Binding 客户端、公共服务器池并发探测与
//!   NAT 类型判定（Public/NAT1–NAT4/Unknown，P2.1）。
//! - [`socket_pool`]：对称 NAT 的多 socket 生日悖论打洞池与获胜 socket 的专用直连链路。
//! - [`batch`]：UDP 批量收包（Linux `recvmmsg` / 其它平台非阻塞排空，`MH_UDP_BATCH` 可调）。
//! - 帧为完整线速报文（32B 头 + 载荷）；中继零拷贝转发，绝不解密载荷。

pub mod error;
pub mod hub;
pub mod hub_relay;
pub mod link;
pub mod memory;
pub mod nat;
pub mod offload_linux;
pub mod pmtu;
pub mod protect;
pub mod qos;
pub mod rebinding;
pub mod socket_pool;
pub mod stun;
pub mod tcp;
pub mod udp;
pub mod ws;

pub use error::TransportError;
pub mod batch;

pub use hub::{DirectTrace, DirectTraceKind, HubLink, UdpHub, OBSERVER_CAP};
pub use link::{BoxFuture, LinkTransportKind, PeerLink};
pub use memory::{LinkConfig, MemoryLink, MemoryNetwork};
pub use nat::{
    stun_query, CandidateCollector, ConnEvent, ConnState, ConnectionStateMachine,
    FilteringBehavior, MappingBehavior, NatDevice, NatLab, NatProfile, PunchOutcome, NAT_PROFILES,
    PRIORITIES,
};
pub use pmtu::{
    decode_pmtu_probe, derive_pmtu_probe_key, encode_pmtu_probe_reply, encode_pmtu_probe_request,
    is_pmtu_probe_payload, set_dont_fragment, verify_pmtu_probe, AddrFamily, DplpmtudMachine,
    DplpmtudState, PathKind, PmtuConfig, PmtuKey, PmtuPeerSnapshot, PmtuProbeMsg, PmtuTable,
    ProbeAction, AEAD_TAG_LEN, BASE_PMTU_V4, BASE_PMTU_V6, MAX_PMTU, MIN_PMTU_V4, MIN_PMTU_V6,
    PMTU_KIND_REPLY, PMTU_KIND_REQUEST, PMTU_LADDER, PMTU_MAGIC, PMTU_PROBE_HEADER_LEN,
};
pub use protect::{
    clear_android_socket_protector, protect_raw_fd, set_android_socket_protector, SocketProtector,
};
pub use qos::{
    classify_wire_frame, peer_inbox, peer_inbox_with_config, qos_drops_snapshot, PeerInboxRx,
    PeerInboxTx, QosQueue, QosQueueConfig, DEFAULT_CONTROL_RESERVE_BYTES,
    DEFAULT_INTERACTIVE_HEADROOM_BYTES, DEFAULT_PEER_DATA_BYTES, DEFAULT_PEER_PACKET_CAP,
};
pub use rebinding::{
    decode_rebind_msg, derive_rebinding_key, encode_rebind_frame, is_rebind_payload,
    verify_rebind_msg, RebindMetricsSnapshot, RebindMigration, RebindMsg, RebindingController,
    UnauthSrcHints, MAX_UNAUTH_HINTS, REBIND_DRAIN_MS, REBIND_KIND_CHALLENGE, REBIND_KIND_RESPONSE,
    REBIND_MAGIC, REBIND_MIN_INTERVAL_MS, REBIND_PAYLOAD_LEN, REBIND_TIMEOUT_MS,
};
pub use socket_pool::{
    DedicatedUdpLink, PunchedSocket, UdpSocketPool, DEFAULT_BOTH_SYM_SOCKETS,
    DEFAULT_SYM_TO_CONE_SOCKETS, MAX_POOL_SOCKETS,
};
pub use stun::{
    classify, filtering_target, filtering_verdict, looks_like_stun, BindingRequest, Confidence,
    FilteringVerdict, MappingVerdict, NatAssessment, NatType, ProbePhase, ProbeRound, StunError,
    StunFailure, StunObservation, StunObservations, StunProbeConfig, StunProber,
    DEFAULT_STUN_TIMEOUT, MIN_SERVERS,
};
pub use tcp::TcpLink;
pub use udp::UdpLink;
pub use ws::{
    parse_sha256_fingerprint, probe_tls_latency, validate_wire_frame, ClientWsLink, ServerWsLink,
    WsLink, WsListener, WsUrl, MAX_WIRE_FRAME,
};
