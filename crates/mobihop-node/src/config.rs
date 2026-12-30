//! TOML 节点配置（M3）。
//!
//! 入网 = 网络名 + PSK + Seed（ADR-0004）；虚拟 IP 手工配置。
//! PSK 与网络名经 BLAKE3 KDF 派生（[`mobihop_crypto::kdf`]），配置文件本身含共享密钥，
//! 调用方须限制文件权限（密钥文件另由 [`crate::keystore`] 安全存储）。

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

use ipnet::IpNet;
use mobihop_dataplane::{
    DispatchPolicy, DnsEgress, ExitCapability, ExitPolicy, FailMode, GatewayMode,
};
use mobihop_proto::{AgentCapabilityDescriptor, NodeId};
use serde::Deserialize;

use crate::bootstrap::Endpoint;

/// 默认数据目录名（置于用户主目录下）。
const DEFAULT_DIR_NAME: &str = ".mobihop";

fn home_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    let home = std::env::var_os("USERPROFILE");
    #[cfg(not(target_os = "windows"))]
    let home = std::env::var_os("HOME");
    home.map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// 默认数据目录（用户主目录下 `.mobihop`）。CLI 与配置共用。
pub fn default_data_dir() -> PathBuf {
    home_dir().join(DEFAULT_DIR_NAME)
}

fn default_interface() -> String {
    "mobihop0".to_string()
}

/// 双栈监听默认开启（见 [`Config::listen_dual`]）。
fn default_listen_dual() -> bool {
    true
}

/// TCP 直连回退监听默认开启（见 [`Config::tcp_listen_enabled`]）。
fn default_tcp_listen_enabled() -> bool {
    true
}

fn default_mtu() -> u16 {
    mobihop_dataplane::MAX_PLAINTEXT as u16
}

fn default_pmtu_enabled() -> bool {
    true
}

/// P2.1 / A4：默认公共 STUN 服务器池（`host:port`，探测任务启动时并发异步解析）。
///
/// 国内低时延 IPv4 节点前置（芒果 TV、小米、B站、腾讯 QQ），配合三路全球双栈
/// （IPv4 + IPv6）节点（Cloudflare、Nextcloud:443、Google）；解析采用并发 + 单项超时，
/// 避免单个慢/不可达域名拖垮整轮探测；配置为空数组即关闭主动探测。
fn default_stun_servers() -> Vec<String> {
    vec![
        "stun.hitv.com:3478".to_string(),
        "stun.miwifi.com:3478".to_string(),
        "stun.chat.bilibili.com:3478".to_string(),
        "stun.qq.com:3478".to_string(),
        "stun.cloudflare.com:3478".to_string(),
        "stun.nextcloud.com:443".to_string(),
        "stun.l.google.com:19302".to_string(),
    ]
}

/// 节点配置。
/// P1-1：内置 DNS 的上游转发配置。
///
/// **默认不启用**（`dns_upstream = None`）⇒ 域外查询一律 `NXDOMAIN`，绝不递归公网。
/// 启用后只有 **mesh 域之外** 的查询会被转发；mesh 域内的名字永远由本机 LSDB
/// 应答、绝不外泄。**不读系统 DNS**（不猜 `/etc/resolv.conf` / 网卡 DNS），
/// 避免把「没配」误当成「可以递归」。
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DnsUpstreamConfig {
    /// 默认 nameserver 列表（`IP:端口`）；split 规则都没命中时按顺序尝试。
    #[serde(default)]
    pub nameservers: Vec<SocketAddr>,
}

/// P1-1：split DNS 规则（域名后缀 → 专用 nameserver）。
///
/// 匹配按**最长后缀优先**，且按 label 边界对齐（`example.com` 不匹配
/// `notexample.com`）。规则与 [`DnsUpstreamConfig::nameservers`] 同时存在时，
/// 命中规则优先。
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DnsSplitRule {
    /// 域名后缀（不含前导点；大小写不敏感）。
    pub suffix: String,
    /// 命中该后缀时使用的 nameserver（`IP:端口`）。
    pub nameserver: SocketAddr,
}

///
/// **安全**：`Debug` 实现为**手写脱敏**版本 —— `psk`（全网入网共享密钥）与
/// `relay_token`（中继准入令牌）只输出 `Redacted` 与长度，绝不输出原文。
/// 派生 `Debug` 会把这两个字段明文写进任何 `{:?}` 格式化点（潜在泄露面：
/// 将来某处新增 `tracing::debug!("{config:?}")` 或把它塞进 panic 上下文）。
/// 范式与 `mobihop_relay::RelayConfig` 一致。
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// 网络名（派生 network_id 绑定 Noise prologue）。
    pub network_name: String,
    /// 预共享密钥（派生混入 IKpsk2；M7 前无法按设备撤销，ADR-0004）。
    pub psk: String,
    /// UDP 监听地址。
    pub listen: SocketAddr,
    /// 双栈 UDP 监听（默认开启）。
    ///
    /// `listen` 是未指定地址（`0.0.0.0:P` / `[::]:P`）时实际绑定 `[::]:P` 并关闭
    /// `IPV6_V6ONLY`，一个 socket 同时收发 IPv4 与 IPv6（IPv4 走 v4-mapped）。
    /// 这是公网 IPv6 下「免端口映射直连」的前提；IPv4 对端/中继不受影响。
    ///
    /// 关掉即严格按 `listen` 绑单族（旧行为）。`listen` 是**具体 IP** 时本项不生效 ——
    /// 显式指定地址就表示「只在这个地址上监听」。
    #[serde(default = "default_listen_dual")]
    pub listen_dual: bool,
    /// 可选 TCP 监听地址（直连回退 / UDP 受限场景；如 `0.0.0.0:52018`）。
    ///
    /// 默认由 [`Config::tcp_listen_enabled`] 开启：未显式填写时复用 `listen` 的
    /// 主机与端口，便于维护同一套端口映射/防火墙规则；需要关闭时显式写
    /// `tcp_listen_enabled = false`（WebUI 清空 TCP 监听地址即写入该开关）。
    #[serde(default)]
    pub tcp_listen: Option<SocketAddr>,
    /// TCP 监听总开关（缺省 `true`，兼容旧配置默认启用）。
    ///
    /// 旧配置没有 `tcp_listen` 时也会自动开启；`false` 时忽略 `tcp_listen`。
    #[serde(default = "default_tcp_listen_enabled")]
    pub tcp_listen_enabled: bool,
    /// 虚拟 IPv4（含前缀，如 `10.77.0.1/24`）。
    #[serde(default)]
    pub virtual_ipv4: Option<IpNet>,
    /// 虚拟 IPv6（含前缀）。
    #[serde(default)]
    pub virtual_ipv6: Option<IpNet>,
    /// N1：虚拟 IPv4 由**网络身份**自动派生（`virtual_ipv4_auto = true`）。
    ///
    /// 为 true 时启动阶段按（派生 PSK, 本机 NodeId）重新计算并覆盖 `virtual_ipv4`，
    /// 因此改名 / 换口令后地址会随之变化（重启生效）。写盘时仍保留派生结果，
    /// 保证「自动值可见、可被 WebUI 覆盖」。关闭本项即回到手工地址。
    #[serde(default)]
    pub virtual_ipv4_auto: bool,
    /// Seed 节点（信任锚）。
    #[serde(default)]
    pub seeds: Vec<Seed>,
    /// 数据目录（密钥/RPC socket/wintun.dll）。
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    /// 安装包携带的内置插件目录（可选）。
    ///
    /// 缺省时节点按可执行文件同级 `plugins-bundled/` 查找（Windows 安装目录），
    /// 再回退到 `<exe>/../share/mobihop/plugins-bundled`（Linux deb / macOS pkg）。
    /// 该目录只作为"发现入口"，安装仍走与 CLI 相同的生命周期校验。
    #[serde(default)]
    pub bundled_plugins_dir: Option<PathBuf>,
    /// TUN 接口名。
    #[serde(default = "default_interface")]
    pub interface_name: String,
    /// 额外导入 TUN 的路由（子网代理 M5 / 测试用）。
    #[serde(default)]
    pub routes: Vec<IpNet>,
    /// 隧道 MTU（默认 1384 = MAX_FRAME - AEAD 标签）。
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    /// Phase 1：是否启用每路径 RFC 8899 DPLPMTUD 认证探测（默认开启）。
    #[serde(default = "default_pmtu_enabled")]
    pub pmtu_probe_enabled: bool,
    /// Phase 1：是否启用每对端 TCP SYN/SYN-ACK MSS Clamping 兜底（默认开启）。
    #[serde(default = "default_pmtu_enabled")]
    pub tcp_mss_clamp: bool,
    /// Phase 3：是否允许本机作为低负载 Peer Relay 为同网对端转发（默认关闭，防止普通设备/手机意外耗电耗流量）。
    #[serde(default)]
    pub peer_relay_enabled: bool,
    /// Phase 3：Peer Relay 最大转发速率配额（kbps；`0` = 不额外限制，仅在 `peer_relay_enabled = true` 时生效）。
    #[serde(default)]
    pub peer_relay_max_kbps: u64,
    /// Phase 3：多目标路径偏好（`"balanced"` | `"low_latency"` | `"high_throughput"`，默认均衡）。
    #[serde(default)]
    pub path_preference: Option<String>,
    /// 本机向 mesh 宣告的代理子网 CIDR（M5；非空即作为子网网关）。
    #[serde(default)]
    pub advertise_subnets: Vec<IpNet>,
    /// P5.1：本机**标签**（写入签名描述符 ⇒ 对端无法冒充；ACL 的 `src_tags` 据此匹配）。
    ///
    /// 留空则描述符与加字段前**逐字节一致**（混合版本兼容）；一旦设置，旧节点无法验签
    /// 本机描述符（与 `agent_capabilities` / `alias` 同一 ASSERT）。
    /// 约束见 [`validate_tags`]：≤[`MAX_TAGS`] 个、每个 ≤[`MAX_TAG_LEN`] 字节、仅
    /// `[A-Za-z0-9_.-]`（不区分大小写比较）。
    #[serde(default)]
    pub tags: Vec<String>,
    /// 网关模式：`user-nat`（默认，跨平台）/ `kernel-nat`（仅 Linux）。
    #[serde(default)]
    pub gateway_mode: Option<String>,
    /// 用户态网关 SNAT 源地址（网关在物理 LAN 上的 IPv4）。
    #[serde(default)]
    pub gateway_lan_ip: Option<Ipv4Addr>,
    /// 内核 NAT 的物理 LAN 出接口名（如 `eth0`）。
    #[serde(default)]
    pub gateway_lan_interface: Option<String>,
    /// NAT 类型声明（状态面板展示；**仅为配置声明**，真实判定见 P2.1 主动 STUN 探测）。
    #[serde(default)]
    pub nat_type: Option<String>,
    /// 手工声明的本机**公网可达**地址（`ip:port`）。
    ///
    /// 与 `port_mapping`（UPnP / NAT-PMP / PCP 自动协商）互补：路由器不支持自动协商，
    /// 或你已经在路由器上手工做了端口映射 / DMZ 时，直接把「外网 IP:端口」填进来。
    ///
    /// 与自动协商得到的映射一样按**固定端口**注入打洞候选（不做端口喷洒）：固定映射
    /// 的端口不会因为多打几个目的而变，喷洒只会把探测预算撒到别人不会用的端口上。
    ///
    /// 只接受公网单播（拒绝回环 / 私网 / 链路本地 / 未指定 / 组播 / 端口 0）。
    /// 运营商 CGNAT（`100.64.0.0/10`）下填它没有意义 —— 外部无法主动到达。
    #[serde(default)]
    pub public_addr: Option<SocketAddr>,
    /// P4.4：端口映射协议：`off`（默认）/ `auto` / `upnp` / `natpmp` / `pcp`。
    ///
    /// 仅映射 IPv4；IPv6 没有端口映射语义，走候选/打洞路径。
    /// `auto` 依次尝试 UPnP → NAT-PMP → PCP（后两者需要 `port_mapping_gateway`）。
    #[serde(default)]
    pub port_mapping: Option<String>,
    /// P4.4：映射租约秒数（默认 3600；0 会被提升为 1，因为 NAT-PMP 的 0 表示删除）。
    #[serde(default)]
    pub port_mapping_lease_secs: Option<u32>,
    /// P4.4：NAT-PMP/PCP 网关地址（UPnP 不需要；通常填默认网关 IPv4）。
    #[serde(default)]
    pub port_mapping_gateway: Option<IpAddr>,
    /// P4.1：WSS 监听器（可选）。独立 TCP 端口；TLS 仅伪装层，身份仍由 Noise/E2E 保证。
    ///
    /// **不自动生成证书**：`cert`/`key` 必须是用户自备的 PEM 文件。
    #[serde(default)]
    pub ws_listen: Vec<WsListenConfig>,
    /// N6：Cloudflare 边缘房间（只填域名 / 基址；房间由入网凭据派生）。
    ///
    /// 一条共享 WSS 连接承载房间内所有对端，证书按系统根证书校验。
    /// `None` = 不使用边缘房间。
    #[serde(default)]
    pub edge: Option<EdgeRoomConfig>,
    /// P4.1：开发期逃逸开关 —— WSS 客户端**跳过服务端证书校验**。
    ///
    /// 生产禁用（默认 pinning）；启用时节点启动打 WARN，且仍走 TLS 加密。
    #[serde(default)]
    pub ws_insecure_skip_verify: bool,
    /// PLAT-3：WSS 建链认证总时限（毫秒，默认 5000；范围 2000..=60000）。
    ///
    /// 覆盖 TCP/TLS/WebSocket 握手 + ADR-0019 挑战/响应/确认。高 RTT/丢包链路
    /// （如 200–300ms + 1–3%）上 TLS/TCP 重传可能超过旧硬编码 5s，导致
    /// `认证确认读取失败` 或入站握手被提前掐断。
    #[serde(default)]
    pub ws_auth_timeout_ms: Option<u64>,
    /// PLAT-3：WebSocket 协议层 Ping 心跳间隔（毫秒，默认 15000；0 = 关闭）。
    ///
    /// 与路由层 200ms 活性探测互补：空闲/代理半开时定期发 WS Ping 保活并探测对端。
    #[serde(default)]
    pub ws_ping_interval_ms: Option<u64>,
    /// PLAT-3：WSS 心跳 Pong/收包超时（毫秒，缺省为心跳间隔的 3 倍且 ≥30000；范围 2000..=600000）。
    #[serde(default)]
    pub ws_ping_timeout_ms: Option<u64>,
    /// PLAT-3：路由层邻居活性超时（毫秒，默认 15000；范围 3000..=120000）。
    ///
    /// 连续无帧超过该时长即摘除邻居；高 RTT/丢包或代理链路可调大。
    #[serde(default)]
    pub liveness_timeout_ms: Option<u64>,
    /// P2.1 / A4：公共 STUN 服务器池（`host:port`），用于**主动探测**本机 NAT 类型。
    ///
    /// 默认五家公共端点（国内前置 + 三路双栈）；**空数组 = 关闭主动探测**（`nat_type` 退回配置声明）。
    /// 探测在节点启动后**异步后台**进行，失败/超时只记状态，不阻断组网。
    #[serde(default = "default_stun_servers")]
    pub stun_servers: Vec<String>,
    /// P2.1：单轮 STUN 探测超时（毫秒，默认 1500；范围 100..=30000）。
    #[serde(default)]
    pub stun_probe_timeout_ms: Option<u64>,
    /// M6：多中继配置（主备故障切换候选）。
    #[serde(default)]
    pub relays: Vec<RelayPeer>,
    /// M6：Exit Node 的 NodeId（16 位十六进制）；非 mesh 目的流量经其转发。
    #[serde(default)]
    pub exit_node: Option<String>,
    /// Phase G2：启用统一隧道分流器（五类决策）。未启用时保持 M6 的
    /// 「LPM → Exit Node」两段式。
    #[serde(default)]
    pub unified_tunnel: bool,
    /// Phase G2：控制面 / 节点自身流量段（永不出隧道，防环回）。
    #[serde(default)]
    pub tunnel_bypass_cidrs: Vec<IpNet>,
    /// Phase G2：本地直连段（不归隧道）。
    #[serde(default)]
    pub tunnel_local_cidrs: Vec<IpNet>,
    /// Phase G2：代理流段（交给 Proxy Flow Bridge）。
    #[serde(default)]
    pub tunnel_proxy_cidrs: Vec<IpNet>,
    /// Phase G2：DNS 出口策略（`local` / `mesh` / `proxy`；默认 local）。
    #[serde(default)]
    pub tunnel_dns_egress: Option<String>,
    /// Phase G2：本机出口能力（`off` / `direct` / `proxy`；默认 off）。
    #[serde(default)]
    pub exit_capability: Option<String>,
    /// Phase G2：出口故障策略（`closed` / `open`；默认 closed）。
    #[serde(default)]
    pub exit_fail_mode: Option<String>,
    /// Phase G2：代理内核入站地址（`exit_capability = proxy` 时做健康探测 + 重定向）。
    #[serde(default)]
    pub exit_proxy_endpoint: Option<SocketAddr>,
    /// Phase G2：实例标识（会话 / 隧道 / 出口授权共用；默认 `default`）。
    #[serde(default)]
    pub instance_id: Option<String>,
    /// Phase G2：出口新授权的默认字节配额（0 / 缺省 = 不限）。
    #[serde(default)]
    pub exit_quota_bytes: Option<u64>,
    /// Phase G2：出口新授权的默认并发流配额（0 / 缺省 = 不限）。
    #[serde(default)]
    pub exit_quota_flows: Option<u32>,
    /// M6：接入专用中继的令牌（本节点作为中继客户端，绝不写入日志/RPC）。
    #[serde(default)]
    pub relay_token: Option<String>,
    /// M6：Path Manager 滞回阈值（毫秒）。
    #[serde(default)]
    pub path_hysteresis_ms: Option<f64>,
    /// M6：Path Manager 切换冷却（毫秒）。
    #[serde(default)]
    pub path_switch_cooldown_ms: Option<u64>,
    /// M6：Path Manager 探测超时（毫秒）。
    #[serde(default)]
    pub path_probe_timeout_ms: Option<u64>,
    /// Harmony H1：本机 Agent 能力宣告（`None` = 不宣告）。
    ///
    /// 声明后写入**签名描述符**并经 Gossip 全网同步 —— 其他节点据此在
    /// `tools/list` 聚合里看到本机的工具（综合开发计划 §6.4）。
    ///
    /// ⚠️ **一旦声明，旧版本节点（M1–M8）会丢弃本机描述符**（编码字节不同 ⇒
    /// 验签失败）。未声明时与旧版**逐字节一致** ⇒ 完全互通。详见 ADR-0008。
    #[serde(default)]
    pub agent_capabilities: Option<AgentCapabilityDescriptor>,
    /// M7：控制面 HTTP 地址（`host:port` 或 `http://host:port`）。
    /// 不配置则完全不启用控制面客户端（保持 M0–M6 的去中心化 PSK 入网）。
    #[serde(default)]
    pub control_endpoint: Option<String>,
    /// M7：控制面心跳周期（毫秒，默认 10000；≤ 10s 保证撤销 30s 内生效）。
    #[serde(default)]
    pub control_heartbeat_ms: Option<u64>,
    /// 迭代 5：控制面 `enrollment token`（控制台签发，注册时经请求头发送）。
    ///
    /// 明文只存在于本地配置文件，**不写日志、不落控制面数据库**（控制面只存摘要）。
    #[serde(default)]
    pub control_enrollment_token: Option<String>,
    /// P0-1：钉扎的**控制面签名公钥**（64 位十六进制，32 字节 Ed25519 公钥）。
    ///
    /// 配置后，节点只接受该公钥签发的 ACL 与控制指令（防止任意自签伪造）。
    /// 未配置时采用 TOFU：首次收到签名自洽的 ACL/指令后把其 `issuer_pubkey`
    /// 钉扎并持久化到 `control-state.json`，此后同样强制比对。生产部署建议显式配置。
    #[serde(default)]
    pub control_issuer_pubkey: Option<String>,
    /// ADR-0022 / P0-2：邀请入网时持久化的**网络签发者公钥**（64 位十六进制）。
    ///
    /// 由 `join()` 从邀请链接的 `issuer` 写入。非创建者节点启动时据此构造
    /// `DeviceAdmission::new_trusting(..)`，才能验签网络创建者签发的跨节点吊销列表；
    /// 随档案（profile）隔离保存。创建网络的设备该字段为空，使用自签签发者。
    #[serde(default)]
    pub trusted_issuer_pubkey: Option<String>,
    /// P5.1：**ACL 本地授权上限**（缓解「控制面被攻陷 ⇒ 可签发任意合法 ACL」）。
    ///
    /// `None`（默认）= 启用推荐底线：**禁止 `protocol=Any` 的 Allow 规则**
    /// （这种规则等价于放行全部已知协议，一旦控制面被接管节点即成为开放转发器）。
    /// `Some(false)` = 关闭该检查（保留旧行为，供特殊部署显式选择）。
    #[serde(default)]
    pub acl_forbid_any_allow: Option<bool>,
    /// P5.1：要求 ACL `default_action` 必须是 `Deny`（默认 `false`，避免破坏既有部署）。
    #[serde(default)]
    pub acl_require_default_deny: Option<bool>,
    /// P5.1：Allow 规则数量上限（`None` = 不限）。
    #[serde(default)]
    pub acl_max_allow_rules: Option<usize>,
    /// Seed 信任锚校验等待时长（毫秒，默认 10000）。
    ///
    /// 互为 seed 的节点必须在彼此的校验窗口内上线；顺序启动时先起者会因
    /// 「对端尚未上线」永久退出。调长此值可解耦启动顺序。
    #[serde(default)]
    pub seed_verify_timeout_ms: Option<u64>,
    /// **允许调用本机 Agent 工具**的来源 NodeId 列表（十六进制）。
    ///
    /// **零信任默认**：为空 ⇒ **拒绝一切远端 Agent 调用**。
    /// （对应可行性分析第六部分「最小权限体系」：加入同一虚拟网络**不等于**
    /// 自动获得访问所有 Agent 与文件的能力。）
    #[serde(default)]
    pub agent_allowed_callers: Vec<String>,
    /// Phase 2：三档组网信任模式（`personal_mutual` / `team_governed` /
    /// `strict_zero_trust`）。缺省时自动迁移：存在非空 `agent_allowed_callers`
    /// 或 `agent-policy.json` ⇒ `team_governed`（旧白名单进入可信设备），
    /// 否则全新配置默认 `personal_mutual`。支持热生效。
    #[serde(default)]
    pub mesh_trust_mode: Option<String>,
    /// Phase 2：团队受控共享模式的**可信设备名单**（NodeId 十六进制）。
    #[serde(default)]
    pub agent_trusted_devices: Vec<String>,
    /// 本机 Agent 工具的**授权目录**（路径 → 模式）。
    ///
    /// 为空 ⇒ 远端 Agent 的 `fs_*` 工具**全部被拒**（只读模式默认）。
    #[serde(default)]
    pub agent_allowed_dirs: Vec<String>,
    /// 只收紧上述授权目录的模式，不单独授予任何目录访问权。
    #[serde(default)]
    pub agent_read_only_dirs: Vec<String>,
    /// 内置高危禁令之外的本机命令禁令。
    #[serde(default)]
    pub agent_blocked_commands: Vec<String>,
    /// 本机 Agent 工具的**命令策略**：只读模式开关。
    ///
    /// 默认 `true`（只读）—— 写操作类命令需显式关闭只读模式才允许。
    #[serde(default)]
    pub agent_read_only_commands: Option<bool>,
    /// 本机 Agent 工具的**显式命令白名单**（精确命令名或前缀）。
    ///
    /// 只读模式下它是在 [`read_only_allow_list`] 之外的追加白名单；非只读模式下
    /// **必须**配置白名单才会执行任何 `shell_exec`（否则一律拒绝）。
    /// 高危黑名单仍然优先生效（`rm`、提权、凭据提取等永不执行）。
    #[serde(default)]
    pub agent_command_allow_list: Vec<String>,
    /// E-6：`shell_exec` 子进程超时（毫秒，1000..=600000；缺省 30000）。
    #[serde(default)]
    pub agent_command_timeout_ms: Option<u64>,
    /// E-6：单次工具输出上限（字节，4096..=1048576；缺省 65536）。
    #[serde(default)]
    pub agent_max_output_bytes: Option<usize>,
    /// **Agent 会话默认环境变量**（D-P1-03）。
    ///
    /// 节点以服务账户运行时（Windows 上通常是 SYSTEM），Agent CLI 找不到用户态
    /// 的 HOME / 凭据 / 配置目录，表现为「进程起来了但永远不出结果」。
    /// 这里显式指定会话环境（例如 `HOME` / `USERPROFILE` / `OPENCODE_*`），
    /// 建会话时与请求里的显式 env 合并，**请求里的显式值优先**。
    #[serde(default)]
    pub agent_session_env: BTreeMap<String, String>,
    /// **Agent 会话使用的用户主目录**（D-P1-03）。
    ///
    /// 置为 `HOME` / `USERPROFILE` / `XDG_DATA_HOME` 等；同时被加入允许的
    /// workspace 根目录（否则会话 workspace 会被 C-7 校验拒掉）。
    #[serde(default)]
    pub agent_home: Option<String>,
    /// M7：向控制面申请的固定虚拟 IPv4（可选，由 IPAM 校验冲突）。
    #[serde(default)]
    pub control_requested_ipv4: Option<Ipv4Addr>,
    /// M7：向控制面申请的固定虚拟 IPv6（可选）。
    #[serde(default)]
    pub control_requested_ipv6: Option<Ipv6Addr>,
    /// M8：本地控制 API（嵌入式 Web 控制台）监听地址。
    /// `None` = 不启用；默认 `127.0.0.1:19900`（仅回环，见 mhop-rpc::DEFAULT_LISTEN）。
    #[serde(default)]
    pub local_api_listen: Option<SocketAddr>,
    /// M8：内置 DNS 监听地址（解析 mesh 内虚拟 IP 名字）。
    /// `None` = 不启用；默认 `127.0.0.1:15353`（仅回环）。
    #[serde(default)]
    pub dns_listen: Option<SocketAddr>,
    /// M8：是否把系统 DNS 指向内置 DNS（退出时自动恢复）。
    /// 默认 `false`（不触碰系统设置）。
    #[serde(default)]
    pub dns_configure_system: bool,
    /// P1-1：内置 DNS 的上游转发配置（**默认不启用** ⇒ 域外一律 NXDOMAIN）。
    ///
    /// 启用后只有 **mesh 域之外** 的查询会被转发；mesh 域内的名字永远由本机
    /// LSDB 应答、绝不外泄（见 `dns.rs` 模块文档「上游转发的安全边界」）。
    /// 未配置时**不读系统 DNS**（避免把「没配」误当成「可以递归」）。
    #[serde(default)]
    pub dns_upstream: Option<DnsUpstreamConfig>,
    /// P1-1：split DNS 规则（域名后缀 → 专用 nameserver；最长后缀优先）。
    #[serde(default)]
    pub dns_split: Vec<DnsSplitRule>,
    /// P3.2：本机设备名（DNS 安全字符，见 `validate_alias`）。
    ///
    /// `None` = 未显式配置 ⇒ 用主机名派生（见 [`Config::effective_alias`]）；
    /// 若主机名不可用则**不写入描述符**，DNS 回退 `node_id` 前 8 位。
    /// 同网内唯一性不强制，冲突在 DNS 记录生成时按 node_id 字典序决胜并告警。
    #[serde(default)]
    pub node_alias: Option<String>,
    /// 云监测台：是否开启自动上报。`None` 时兼容旧配置：同时配了 endpoint 与 token 则视为开启。
    #[serde(default)]
    pub monitoring_enabled: Option<bool>,
    /// 云监测台：Worker 心跳上报地址（如 `https://monitor.example.com`）。
    ///
    /// 不配置则完全不启用监测上报（默认关闭，零额外网络流量）。
    #[serde(default)]
    pub monitoring_endpoint: Option<String>,
    /// 云监测台：与 Worker 共享的上报令牌（对应 Worker secret `MONITOR_TOKEN`）。
    /// 明文只存在于本地配置，**不写日志、不落远端数据库**。
    #[serde(default)]
    pub monitoring_token: Option<String>,
    /// 云监测台：心跳周期（毫秒，默认 30000；最低 5000）。
    #[serde(default)]
    pub monitoring_interval_ms: Option<u64>,
}

impl Config {
    /// 生效的 TCP 监听地址。
    ///
    /// - `tcp_listen_enabled = false`：显式关闭，返回 `None`；
    /// - 配置了 `tcp_listen`：使用该地址；
    /// - 未配置（旧配置/默认模板）：复用 `listen` 的 IP 与端口，默认开启。
    pub fn effective_tcp_listen(&self) -> Option<SocketAddr> {
        if !self.tcp_listen_enabled {
            return None;
        }
        Some(
            self.tcp_listen
                .unwrap_or_else(|| SocketAddr::new(self.listen.ip(), self.listen.port())),
        )
    }

    /// 云监测自动上报是否生效（兼容旧配置：未显式设 `monitoring_enabled` 时按 endpoint+token 非空判定）。
    pub fn monitoring_effective_enabled(&self) -> bool {
        let has_creds = self
            .monitoring_endpoint
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            && self
                .monitoring_token
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
        match self.monitoring_enabled {
            Some(flag) => flag && has_creds,
            None => has_creds,
        }
    }

    /// 云监测上报周期（秒，夹到 5..=3600，默认 30）。
    pub fn monitoring_interval_secs(&self) -> u64 {
        (self.monitoring_interval_ms.unwrap_or(30_000) / 1000).clamp(5, 3600)
    }
}

/// 脱敏占位（`Debug` 输出用）。
struct Redacted;

impl std::fmt::Debug for Redacted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Redacted")
    }
}

/// P5.1：单节点最多声明的标签数。
///
/// 上界的存在理由：标签会进签名描述符（随 Gossip 扩散），无界会让描述符与
/// 每轮反熵同步的字节数被单个节点操纵。
pub const MAX_TAGS: usize = 16;
/// 单个标签的最大字节数。
pub const MAX_TAG_LEN: usize = 32;

/// `agent_session_env` 的最大条目数（与 Host 侧 `ProcessSpec` 的 env 上限一致）。
pub const MAX_AGENT_SESSION_ENV_ENTRIES: usize = 64;
/// `agent_session_env` 单个值的最大字节数。
pub const MAX_AGENT_SESSION_ENV_VALUE_LEN: usize = 4096;

/// B-9：单节点最多宣告的工具数（描述符随 Gossip 全网扩散，必须有界）。
pub const MAX_EXPOSED_TOOLS: usize = 32;
/// B-9：单个工具描述的最大字符数（远端展示前还会再截断一次）。
pub const MAX_TOOL_DESCRIPTION_LEN: usize = 256;

/// B-9：校验 `agent_capabilities`（启动与配置写入共用）。
///
/// - `exposed_tools` 数量、工具名与描述长度**严格校验**：这些字段会原样进签名
///   描述符，非法或超大会让本节点从远端联邦里**静默消失**；
/// - `node_alias` **不在这里拒绝**：B-1 发布前会把它统一成本机有效别名，
///   写了别的值只记 warning（避免因为一个不会上线的字段拒绝启动）。
pub fn validate_agent_capabilities(caps: &AgentCapabilityDescriptor) -> anyhow::Result<()> {
    if caps.exposed_tools.len() > MAX_EXPOSED_TOOLS {
        anyhow::bail!(
            "agent_capabilities.exposed_tools 数量 {} 超过上限 {MAX_EXPOSED_TOOLS}",
            caps.exposed_tools.len()
        );
    }
    let mut seen = std::collections::HashSet::new();
    for tool in &caps.exposed_tools {
        if mobihop_proto::agent::sanitize_component(&tool.name).is_none() {
            anyhow::bail!(
                "agent_capabilities 工具名非法（{:?}）：只允许 [A-Za-z0-9_-]、≤64 字符且不含 \"__\"",
                tool.name
            );
        }
        if !seen.insert(tool.name.clone()) {
            anyhow::bail!("agent_capabilities 工具名重复：{}", tool.name);
        }
        let len = tool.description.chars().count();
        if len > MAX_TOOL_DESCRIPTION_LEN {
            anyhow::bail!(
                "agent_capabilities 工具 {} 的描述长度 {len} 超过上限 {MAX_TOOL_DESCRIPTION_LEN}",
                tool.name
            );
        }
    }
    Ok(())
}

/// 校验 Agent 会话环境变量名。
///
/// 允许 `[A-Za-z_][A-Za-z0-9_]*`（POSIX 习惯 + Windows 的常见形态）。
/// 之所以要收窄：`agent_session_env` 最终进子进程的 `env`，
/// 名字里带 `=` / NUL / 换行会让 Windows 与 Linux 的进程创建行为不一致，
/// 甚至绕过白名单语义。
pub fn validate_agent_env_key(key: &str) -> anyhow::Result<()> {
    if key.is_empty() {
        anyhow::bail!("agent_session_env 的变量名不能为空");
    }
    let mut chars = key.chars();
    let first = chars.next().unwrap();
    if !(first.is_ascii_alphabetic() || first == '_') {
        anyhow::bail!("agent_session_env 的变量名 {key:?} 非法（必须以字母或下划线开头）");
    }
    for c in key.chars() {
        if !(c.is_ascii_alphanumeric() || c == '_') {
            anyhow::bail!("agent_session_env 的变量名 {key:?} 非法（只允许字母、数字与下划线）");
        }
    }
    Ok(())
}

/// 校验本机标签：数量 / 长度 / 字符集（`[A-Za-z0-9_.-]`）/ 不允许重复（大小写不敏感）。
///
/// 字符集收窄的理由：标签要进 ACL 策略、日志与 CLI 参数，预留 shell/JSON 元字符
/// 会让"策略里写 `admin; rm -rf`"变成现实风险。
pub fn validate_tags(tags: &[String]) -> Result<(), String> {
    if tags.len() > MAX_TAGS {
        return Err(format!("tags 最多 {MAX_TAGS} 个，实际 {} 个", tags.len()));
    }
    for (i, tag) in tags.iter().enumerate() {
        if tag.is_empty() {
            return Err(format!("tags[{i}] 为空"));
        }
        if tag.len() > MAX_TAG_LEN {
            return Err(format!(
                "tags[{i}] 过长（{} > {MAX_TAG_LEN} 字节）",
                tag.len()
            ));
        }
        if !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        {
            return Err(format!(
                "tags[{i}] 含非法字符（仅允许 [A-Za-z0-9_.-]）：{tag}"
            ));
        }
        if tags[..i].iter().any(|t| t.eq_ignore_ascii_case(tag)) {
            return Err(format!("tags[{i}] 与前面的标签重复（大小写不敏感）：{tag}"));
        }
    }
    Ok(())
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("network_name", &self.network_name)
            // PSK 是全网入网共享密钥（ADR-0004：泄露 = 全网换 PSK），绝不输出原文。
            .field("psk", &Redacted)
            .field("psk_len_bytes", &self.psk.len())
            .field("listen", &self.listen)
            .field("listen_dual", &self.listen_dual)
            .field("tcp_listen", &self.tcp_listen)
            .field("tcp_listen_enabled", &self.tcp_listen_enabled)
            .field("virtual_ipv4", &self.virtual_ipv4)
            .field("virtual_ipv6", &self.virtual_ipv6)
            .field("seed_count", &self.seeds.len())
            .field("data_dir", &self.data_dir)
            .field("interface_name", &self.interface_name)
            .field("routes", &self.routes)
            .field("mtu", &self.mtu)
            .field("advertise_subnets", &self.advertise_subnets)
            .field("gateway_mode", &self.gateway_mode)
            .field("gateway_lan_ip", &self.gateway_lan_ip)
            .field("gateway_lan_interface", &self.gateway_lan_interface)
            .field("nat_type", &self.nat_type)
            .field("public_addr", &self.public_addr)
            .field("ws_listen_count", &self.ws_listen.len())
            .field("edge", &self.edge)
            .field("ws_insecure_skip_verify", &self.ws_insecure_skip_verify)
            .field("ws_auth_timeout_ms", &self.ws_auth_timeout_ms)
            .field("ws_ping_interval_ms", &self.ws_ping_interval_ms)
            .field("ws_ping_timeout_ms", &self.ws_ping_timeout_ms)
            .field("liveness_timeout_ms", &self.liveness_timeout_ms)
            .field("stun_servers", &self.stun_servers)
            .field("stun_probe_timeout_ms", &self.stun_probe_timeout_ms)
            .field("relay_count", &self.relays.len())
            .field("exit_node", &self.exit_node)
            // Phase G2：统一隧道与出口（无敏感字段，全量输出）。
            .field("unified_tunnel", &self.unified_tunnel)
            .field("tunnel_bypass_cidrs", &self.tunnel_bypass_cidrs)
            .field("tunnel_local_cidrs", &self.tunnel_local_cidrs)
            .field("tunnel_proxy_cidrs", &self.tunnel_proxy_cidrs)
            .field("tunnel_dns_egress", &self.tunnel_dns_egress)
            .field("exit_capability", &self.exit_capability)
            .field("exit_fail_mode", &self.exit_fail_mode)
            .field("exit_proxy_endpoint", &self.exit_proxy_endpoint)
            .field("instance_id", &self.instance_id)
            .field("exit_quota_bytes", &self.exit_quota_bytes)
            .field("exit_quota_flows", &self.exit_quota_flows)
            // 中继准入令牌同样只出脱敏值与长度。
            .field("relay_token", &self.relay_token.as_ref().map(|_| Redacted))
            .field(
                "relay_token_len_bytes",
                &self.relay_token.as_ref().map(|t| t.len()),
            )
            .field("path_hysteresis_ms", &self.path_hysteresis_ms)
            .field("path_switch_cooldown_ms", &self.path_switch_cooldown_ms)
            .field("path_probe_timeout_ms", &self.path_probe_timeout_ms)
            .field(
                "control_endpoint",
                &self.control_endpoint.as_ref().map(|_| "<已配置>"),
            )
            .field("control_heartbeat_ms", &self.control_heartbeat_ms)
            // 令牌绝不进 Debug 输出（只暴露是否已配置）。
            .field(
                "control_enrollment_token",
                &self.control_enrollment_token.as_ref().map(|_| "<已配置>"),
            )
            .field(
                "control_issuer_pubkey",
                &self.control_issuer_pubkey.as_ref().map(|_| "<已配置>"),
            )
            .field(
                "trusted_issuer_pubkey",
                &self.trusted_issuer_pubkey.as_ref().map(|_| "<已配置>"),
            )
            .field("control_requested_ipv4", &self.control_requested_ipv4)
            .field("control_requested_ipv6", &self.control_requested_ipv6)
            .field("local_api_listen", &self.local_api_listen)
            .field("dns_listen", &self.dns_listen)
            .field("dns_configure_system", &self.dns_configure_system)
            .field("node_alias", &self.node_alias)
            .finish()
    }
}

impl Config {
    /// PLAT-3：WSS 建链认证总时限（默认 5000ms，范围 2000..=60000）。
    ///
    /// 高 RTT/丢包链路（如 200–300ms + 1–3%）可在 node.toml 显式调大到
    /// 10000–20000ms，避免 TLS/TCP 重传超过旧硬编码 5s。
    pub fn ws_auth_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_millis(
            self.ws_auth_timeout_ms
                .unwrap_or(5_000)
                .clamp(2_000, 60_000),
        )
    }

    /// PLAT-3：WebSocket Ping 心跳间隔；`None` = 关闭（配置 0）。
    pub fn ws_ping_interval(&self) -> Option<std::time::Duration> {
        match self.ws_ping_interval_ms.unwrap_or(15_000) {
            0 => None,
            ms => Some(std::time::Duration::from_millis(ms.clamp(1_000, 300_000))),
        }
    }

    /// PLAT-3：WSS 心跳收包超时（缺省为间隔的 3 倍且 ≥30000ms）。
    pub fn ws_ping_timeout(&self) -> std::time::Duration {
        let interval = self.ws_ping_interval_ms.unwrap_or(15_000).max(1_000);
        let default_ms = interval.saturating_mul(3).max(30_000);
        std::time::Duration::from_millis(
            self.ws_ping_timeout_ms
                .unwrap_or(default_ms)
                .clamp(2_000, 600_000),
        )
    }

    /// PLAT-3：路由层邻居活性超时（默认 15000ms，范围 3000..=120000）。
    pub fn liveness_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_millis(
            self.liveness_timeout_ms
                .unwrap_or(15_000)
                .clamp(3_000, 120_000),
        )
    }

    /// P3.2：有效设备名（显式配置优先，否则用规整后的主机名）。
    ///
    /// `None` = 主机名也不可用 ⇒ 不写入描述符，DNS 回退 `node_id` 前 8 位。
    pub fn effective_alias(&self) -> Option<String> {
        self.node_alias.clone().or_else(default_alias_from_hostname)
    }

    /// B-1：Agent 侧**统一**使用的本机别名。
    ///
    /// 授权策略 target 前缀（`<alias>__<tool>`）、MCP 桥接工具前缀、调度器、
    /// 能力宣告与设备列表显示名全部取这一个值；只有主机名也不可用时才回退
    /// `node-<id8>`（旧实现四处各算各的，其中两处直接用 node-id8）。
    pub fn agent_self_alias(&self, node_id: &str) -> String {
        self.effective_alias().unwrap_or_else(|| {
            let short: String = node_id.chars().take(8).collect();
            if short.is_empty() {
                "node".into()
            } else {
                format!("node-{short}")
            }
        })
    }

    /// P2.1：STUN 探测超时（默认 1.5s；范围 100..=30000ms）。
    pub fn stun_probe_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_millis(
            self.stun_probe_timeout_ms
                .unwrap_or(1_500)
                .clamp(100, 30_000),
        )
    }

    /// M7：控制面心跳周期（默认 10s；≤ 10s 保证撤销 30s 内生效）。
    pub fn control_heartbeat(&self) -> std::time::Duration {
        std::time::Duration::from_millis(self.control_heartbeat_ms.unwrap_or(10_000).max(1_000))
    }

    /// P5.1：本机 ACL 授权上限（**推荐底线默认开启**：禁止 `Any`-Allow）。
    ///
    /// 用 `AclCeiling` 表达，供 `SessionManager::install_acl*` 在校验签名/版本之外
    /// 再做一层「本机不接受什么策略」的检查；超限时节点**保留上一版**策略。
    pub fn acl_ceiling(&self) -> mobihop_dataplane::AclCeiling {
        mobihop_dataplane::AclCeiling {
            forbid_any_allow: self.acl_forbid_any_allow.unwrap_or(true),
            require_default_deny: self.acl_require_default_deny.unwrap_or(false),
            max_allow_rules: self.acl_max_allow_rules,
        }
    }

    /// Seed 信任锚校验的等待时长（默认 10s）。
    ///
    /// **为什么需要可配**：互为 seed 的两个节点必须**在彼此的校验窗口内**上线，
    /// 否则先启动的那个会因「对端尚未上线」而**永久退出**（实测踩到：
    /// 顺序启动 A、B 时，先起的那个 10s 后退出 ⇒ 网格起不来）。
    /// 较长窗口（或**并行启动**）可解耦启动顺序。
    pub fn seed_verify_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_millis(self.seed_verify_timeout_ms.unwrap_or(10_000).max(100))
    }
}

/// M6：一个专用中继对等端。
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayPeer {
    /// 中继到达点：`IP:端口` 或 `域名:端口`（N2）。
    ///
    /// 域名在**配置加载时**解析（3 秒超时、v4 优先、正/负缓存），运行期由
    /// 后台刷新任务重新解析；写回 TOML 时保留用户输入的原样字符串。
    pub addr: Endpoint,
    /// 中继 NodeId（16 位十六进制）。
    ///
    /// **留空 = 启动时自动发现**（盲中继，N2）：节点向 `addr` 发送 `Discover`，
    /// 首次结果写入 `data_dir/bootstrap-pins.json`（TOFU），后续不一致则拒绝自动切换。
    /// 旧配置填了 NodeId 时跳过发现，行为与 N1 完全一致。
    #[serde(default)]
    pub node_id: String,
    /// 优先级（越小越优先，故障切换时按序尝试）。
    #[serde(default)]
    pub priority: u32,
    /// P2.2 / ADR-0009：该中继是否为**零知识公共盲中继**（`mobihop-relay --relay-only`）。
    ///
    /// 为 `true` 时：Register 携带由 PSK 派生的 `room_tag`，`relay_token` 可省略；
    /// 该中继地址同时仍是 Router 的直连邻居（参与房间内 Gossip 分发）。
    #[serde(default)]
    pub blind: bool,
    /// 是否使用 TCP 传输连接此自建中继（UDP 被限速/阻断时开启；需中继侧开启 `--tcp-listen`）。
    #[serde(default)]
    pub tcp: bool,
}

/// 由**派生后的 PSK** 计算盲中继房间标签（ADR-0009）。
///
/// ```text
/// room_tag = BLAKE3_keyed(psk, "mobihop/relay-room/v1")[0..8]
/// ```
///
/// - 输入是 `kdf::psk(network_name, secret)` 的输出（32B），**不是**用户口令原文，
///   也不是网络名，因此中继无法据此枚举网络 / 反推口令（keyed hash 单向性）。
/// - 输出只在内存与 0x06 Register 线格式中出现，**不写配置文件、不进日志明文**
///   （日志最多 DEBUG 级输出前 4 字节）。
/// - PSK / network_name 轮换会改变标签，节点需重新登记（ADR-0009 已记录该代价）。
pub fn relay_room_tag(psk: &[u8; 32]) -> [u8; 8] {
    let digest = blake3::keyed_hash(psk, b"mobihop/relay-room/v1");
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&digest.as_bytes()[..8]);
    tag
}

/// Seed 节点配置。
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Seed {
    /// Seed UDP 到达点：`IP:端口` 或 `域名:端口`（N2，域名同样在加载时解析）。
    pub addr: Endpoint,
    /// Seed NodeId（16 位十六进制）。
    pub node_id: String,
    /// 钉住的 Seed 身份公钥（64 位十六进制，可选信任锚校验）。
    #[serde(default)]
    pub identity_pubkey: Option<String>,
    /// P4.1：该邻居的 WSS 端点（`wss://host:port[/path]`，可选）。
    ///
    /// 声明后：UDP 丢包/抖动超阈值时自动降级到 WSS，并可在 `ws_only` 下直接以 WSS 建链。
    #[serde(default)]
    pub ws: Option<String>,
    /// P4.1：WSS 服务端**叶子证书 SHA-256 指纹**（pinning，默认必须给出）。
    #[serde(default)]
    pub ws_fingerprint: Option<String>,
    /// P4.1：不建立 UDP 链路，直接（且仅）使用 WSS（用于 UDP 被完全阻断的场景/纯 WSS 验收）。
    #[serde(default)]
    pub ws_only: bool,
    /// P4.2：WSS 的**实际 TCP 连接 IP**（Cloudflare 优选 IP；可选）。
    ///
    /// 只影响 TCP 目标；TLS SNI / HTTP `Host` 仍为 `ws` URL 里的原域名。
    /// 必须与 `ws` 同时配置。
    #[serde(default)]
    pub ws_connect_ip: Option<std::net::IpAddr>,
    /// N6：按条目覆盖全局 WSS 证书策略。
    ///
    /// - `None`：沿用 `Config::ws_insecure_skip_verify`（兼容旧配置）；
    /// - `Some(false)`：必须配置 `ws_fingerprint`；
    /// - `Some(true)`：仅该条目跳过证书校验，日志 WARN。
    #[serde(default)]
    pub ws_insecure_skip_verify: Option<bool>,
    /// 是否使用 TCP 直连此 Seed（需对端开启 `tcp_listen`；与 `ws_only` 互斥）。
    #[serde(default)]
    pub tcp: bool,
}

/// 边缘房间地址模式（官方默认线路已下线，仅保留自建边缘）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EdgeMode {
    /// 用户手动填写的自建边缘房间地址。
    Custom,
}

impl EdgeMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "custom" => Some(Self::Custom),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Custom => "custom",
        }
    }
}

/// 固定连接 IP 模式。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EdgeConnectIpMode {
    /// 按边缘域名做标准 DNS 解析。
    AutoDns,
    /// 用户手工填写的固定连接 IP。
    Custom,
}

impl EdgeConnectIpMode {
    /// 解析存储名或 API 名（snake_case / camelCase 均接受，大小写不敏感）。
    ///
    /// 已下线的 `official_auto` / `officialAuto` 一律返回 `None`（由调用方报错拒绝）。
    pub fn parse(raw: &str) -> Option<Self> {
        let normalized = raw.trim().to_ascii_lowercase().replace(['_', '-'], "");
        match normalized.as_str() {
            "autodns" => Some(Self::AutoDns),
            "custom" => Some(Self::Custom),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::AutoDns => "auto_dns",
            Self::Custom => "custom",
        }
    }

    /// 对外 DTO 使用的 camelCase 名称。
    pub fn api_name(self) -> &'static str {
        match self {
            Self::AutoDns => "autoDns",
            Self::Custom => "custom",
        }
    }
}

pub(crate) fn edge_mode_error_message(raw: &str) -> String {
    if raw.trim().eq_ignore_ascii_case("official") {
        "官方默认边缘线路（mode = \"official\"）已下线移除：请改为 mode = \"custom\" 并填写自建 url，或删除 [edge] 配置"
            .to_string()
    } else {
        format!("非法 edge.mode「{raw}」（可用 custom；official 已下线）")
    }
}

pub(crate) fn connect_ip_mode_error_message(raw: &str) -> String {
    let normalized = raw.trim().to_ascii_lowercase().replace(['_', '-'], "");
    if normalized == "officialauto" {
        "官方优选 IP 模式（connect_ip_mode = \"official_auto\" / officialAuto）已下线移除：请改用 auto_dns / autoDns 或 custom"
            .to_string()
    } else {
        format!("非法固定连接 IP 模式「{raw}」（可用 auto_dns / autoDns / custom）")
    }
}

fn deserialize_edge_mode_opt<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    if let Some(ref value) = raw {
        let trimmed = value.trim();
        if !trimmed.is_empty() && EdgeMode::parse(trimmed).is_none() {
            return Err(serde::de::Error::custom(edge_mode_error_message(trimmed)));
        }
    }
    Ok(raw)
}

fn deserialize_connect_ip_mode_opt<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    if let Some(ref value) = raw {
        let trimmed = value.trim();
        if !trimmed.is_empty() && EdgeConnectIpMode::parse(trimmed).is_none() {
            return Err(serde::de::Error::custom(connect_ip_mode_error_message(
                trimmed,
            )));
        }
    }
    Ok(raw)
}
/// N6：Cloudflare 边缘房间配置。
///
/// `url` 可写裸域名（`edge.example.com`）、`https://...` 或 `wss://...`；
/// 程序补全 `wss://` 与 `/mesh/<派生房间>?peer_id=<本机>`，不接受用户手填房间名。
///
/// 仅支持自建边缘模式（`mode = "custom"` 或省略 `mode` 并填写 `url`）。
/// 已下线的 `official` / `official_auto` 在 TOML 反序列化与校验阶段明确报错拒绝。
#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EdgeRoomConfig {
    /// 地址模式：`custom`。缺省按 `url` 非空推为 `custom`。
    #[serde(default, deserialize_with = "deserialize_edge_mode_opt")]
    pub mode: Option<String>,
    /// 边缘基址（只到域名 / 端口，不含路径、`/mesh/` 与查询串）。
    #[serde(default)]
    pub url: String,
    /// 固定连接 IP 模式：`auto_dns` | `custom`。
    /// 缺省按 `connect_ip` 非空推为 `custom`，否则 `auto_dns`。
    #[serde(default, deserialize_with = "deserialize_connect_ip_mode_opt")]
    pub connect_ip_mode: Option<String>,
    /// 可选：TCP 直连 IP（Cloudflare 优选 IP）；SNI / Host 仍用 `url` 的域名。
    /// 仅 `connect_ip_mode = custom` 允许。
    #[serde(default)]
    pub connect_ip: Option<std::net::IpAddr>,
    /// 仅开发 / 自签测试：跳过证书校验。生产必须为 `false`（系统根证书）。
    #[serde(default)]
    pub insecure_skip_verify: bool,
}

impl EdgeRoomConfig {
    /// 生效的边缘模式（缺省按 `url` 非空推 `custom`）。
    pub fn edge_mode(&self) -> EdgeMode {
        self.mode
            .as_deref()
            .and_then(EdgeMode::parse)
            .unwrap_or(EdgeMode::Custom)
    }

    /// 生效的固定连接 IP 模式（缺省按 `connect_ip` 推）。
    pub fn resolved_connect_ip_mode(&self) -> EdgeConnectIpMode {
        self.connect_ip_mode
            .as_deref()
            .and_then(EdgeConnectIpMode::parse)
            .unwrap_or(if self.connect_ip.is_some() {
                EdgeConnectIpMode::Custom
            } else {
                EdgeConnectIpMode::AutoDns
            })
    }
}

impl std::fmt::Debug for EdgeRoomConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 边缘域名与固定连接 IP 不直接经 Debug 明文输出，统一脱敏。
        f.debug_struct("EdgeRoomConfig")
            .field("mode", &self.edge_mode().as_str())
            .field(
                "url",
                &(!self.url.trim().is_empty()).then_some("<redacted>"),
            )
            .field("connect_ip_mode", &self.resolved_connect_ip_mode().as_str())
            .field("connect_ip", &self.connect_ip.map(|_| "<redacted>"))
            .field("insecure_skip_verify", &self.insecure_skip_verify)
            .finish()
    }
}

/// P4.1：WSS 监听配置（独立 TCP 端口；证书由用户自备）。
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WsListenConfig {
    /// 监听地址（如 `0.0.0.0:8443`）。
    pub addr: SocketAddr,
    /// PEM 证书链路径（用户自备；程序不自动生成）。
    pub cert: std::path::PathBuf,
    /// PEM 私钥路径。
    pub key: std::path::PathBuf,
}

impl std::fmt::Debug for WsListenConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsListenConfig")
            .field("addr", &self.addr)
            .field("cert", &self.cert)
            .field("key", &self.key)
            .finish()
    }
}

/// 校验手工声明的公网地址：必须是端口非 0 的公网单播地址。
///
/// 这条检查存在的理由与 `portmap::PortMap::external_is_public` 相同：把一个不可达
/// 地址当反射候选发给对端，会让对端把整个打洞窗口浪费在一个永远打不通的目的上，
/// 症状是「日志显示有公网候选、却永远打不洞」。
fn validate_public_addr(addr: SocketAddr) -> anyhow::Result<()> {
    if addr.port() == 0 {
        anyhow::bail!("端口不能为 0");
    }
    let ip = addr.ip();
    if ip.is_unspecified() {
        anyhow::bail!("不能是未指定地址（0.0.0.0 / ::）");
    }
    if ip.is_loopback() {
        anyhow::bail!("不能是回环地址");
    }
    if ip.is_multicast() {
        anyhow::bail!("不能是组播地址");
    }
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_private() || v4.is_link_local() || v4.is_broadcast() {
                anyhow::bail!("不能是私网 / 链路本地 / 广播地址");
            }
            let octets = v4.octets();
            if octets[0] == 100 && (64..128).contains(&octets[1]) {
                anyhow::bail!("100.64.0.0/10 是运营商 CGNAT 地址，外部无法主动到达");
            }
        }
        IpAddr::V6(v6) => {
            // fe80::/10：链路本地，跨网段不可达。
            if (v6.segments()[0] & 0xffc0) == 0xfe80 {
                anyhow::bail!("不能是链路本地地址（fe80::/10）");
            }
        }
    }
    Ok(())
}

impl Config {
    /// 从 TOML 文件加载。
    pub fn load(path: &std::path::Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("read config {}: {e}", path.display()))?;
        let config: Config = toml::from_str(&text)
            .map_err(|e| anyhow::anyhow!("parse config {}: {e}", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    /// 是否已经具备网络身份（创建或加入过网络）。
    ///
    /// 未入网时节点仍可启动：本地控制 API 可用，但数据面保持暂停，等待面板
    /// 完成「创建网络 / 加入网络」；这也是安装后首次启动的默认状态。
    pub fn is_network_configured(&self) -> bool {
        !self.network_name.is_empty() && !self.psk.is_empty()
    }

    /// 启动期完整校验：仅做静态约束，不修改进程级状态。
    ///
    /// D8-P4：设备名与 STUN 配置都属于实例，启动链直接把它们传给
    /// `Router::new_with_alias` 与 `StunProbeRunner`；校验函数必须保持纯函数，
    /// 否则同进程的多个实例会在校验时互相覆盖。
    pub fn validate(&self) -> anyhow::Result<()> {
        self.validate_static()
    }
    /// P1-1：把配置转换为 `dns.rs` 的上游转发配置（未配置任何 nameserver ⇒ `None`）。
    ///
    /// **不读系统 DNS**：只有显式写了 `dns_upstream` / `dns_split` 才会启用转发。
    pub fn dns_upstream_config(&self) -> Option<crate::dns::UpstreamConfig> {
        let nameservers = self
            .dns_upstream
            .as_ref()
            .map(|u| u.nameservers.clone())
            .unwrap_or_default();
        let split = self
            .dns_split
            .iter()
            .map(|r| crate::dns::SplitDnsRule {
                suffix: r.suffix.clone(),
                nameserver: r.nameserver,
            })
            .collect::<Vec<_>>();
        if nameservers.is_empty() && split.is_empty() {
            return None;
        }
        Some(crate::dns::UpstreamConfig { nameservers, split })
    }

    /// P1-1：校验 `dns_upstream` / `dns_split`。
    fn validate_dns_upstream(&self) -> anyhow::Result<()> {
        if let Some(up) = &self.dns_upstream {
            if up.nameservers.is_empty() {
                anyhow::bail!("dns_upstream.nameservers 不能为空（不配置该段即可关闭转发）");
            }
            for ns in &up.nameservers {
                if ns.port() == 0 {
                    anyhow::bail!("dns_upstream.nameservers 的端口不能为 0：{ns}");
                }
            }
        }
        for (i, rule) in self.dns_split.iter().enumerate() {
            let suffix = rule.suffix.trim().trim_matches('.');
            if suffix.is_empty() {
                anyhow::bail!("dns_split[{i}].suffix 不能为空");
            }
            if suffix.contains(char::is_whitespace) {
                anyhow::bail!("dns_split[{i}].suffix 含空白字符：{:?}", rule.suffix);
            }
            if rule.nameserver.port() == 0 {
                anyhow::bail!(
                    "dns_split[{i}].nameserver 的端口不能为 0：{}",
                    rule.nameserver
                );
            }
        }
        Ok(())
    }

    /// 无副作用的静态合法性校验。
    ///
    /// 控制 API 校验候选配置时必须使用这个版本：校验不得安装设备名 / STUN
    /// 运行态，也不得影响当前正在运行的节点。
    pub fn validate_static(&self) -> anyhow::Result<()> {
        // P1-1：上游转发 / split DNS 配置校验（默认不启用，不读系统 DNS）。
        self.validate_dns_upstream()?;
        // 未入网（idle）是**合法启动态**：安装完成、还没创建/加入网络时，节点仍要
        // 提供本地控制 API，让面板完成引导。网络名与 PSK 必须同时留空或同时填写：
        // 只填一半既连不上任何网络，又会让人误以为「已经入网」。
        if self.network_name.is_empty() != self.psk.is_empty() {
            anyhow::bail!(
                "network_name 与 psk 必须同时留空（未入网）或同时填写；当前 network_name {}、psk {}",
                if self.network_name.is_empty() { "为空" } else { "非空" },
                if self.psk.is_empty() { "为空" } else { "非空" }
            );
        }
        if self.virtual_ipv4.is_none() && self.virtual_ipv6.is_none() && !self.virtual_ipv4_auto {
            anyhow::bail!(
                "至少配置 virtual_ipv4 或 virtual_ipv6（或开启 virtual_ipv4_auto 自动派生）"
            );
        }
        if self.mtu as usize > mobihop_dataplane::MAX_PLAINTEXT {
            anyhow::bail!(
                "mtu {} 超过上限 {}（MAX_FRAME - AEAD 标签）",
                self.mtu,
                mobihop_dataplane::MAX_PLAINTEXT
            );
        }
        for seed in &self.seeds {
            // N2：Seed 地址同样支持 `域名:端口`（在配置加载时解析）。
            crate::bootstrap::parse_host_port(seed.addr.raw())
                .map_err(|e| anyhow::anyhow!("seed.addr 非法: {e}"))?;
            parse_node_id(&seed.node_id).map_err(|e| anyhow::anyhow!("seed.node_id 非法: {e}"))?;
            if let Some(pin) = &seed.identity_pubkey {
                parse_hex_array::<32>(pin)
                    .map_err(|e| anyhow::anyhow!("seed.identity_pubkey 非法: {e}"))?;
            }
            // P4.1 WSS：fail-closed —— 声明 ws 就必须能校验服务端（pinning 或显式 insecure）。
            match &seed.ws {
                Some(url) => {
                    mobihop_transport::ws::WsUrl::parse(url).map_err(|e| {
                        anyhow::anyhow!("seed.ws URL 非法（{url}）: {e}（必须为 wss://host:port）")
                    })?;
                    let insecure = seed
                        .ws_insecure_skip_verify
                        .unwrap_or(self.ws_insecure_skip_verify);
                    if !insecure {
                        let fp = seed.ws_fingerprint.as_deref().ok_or_else(|| {
                            anyhow::anyhow!(
                                "seed.ws 需要 ws_fingerprint（SHA-256 证书指纹）；\
                                 仅开发可在该条目或全局显式开启 ws_insecure_skip_verify"
                            )
                        })?;
                        mobihop_transport::ws::parse_sha256_fingerprint(fp).map_err(|e| {
                            anyhow::anyhow!("seed.ws_fingerprint 非法（{fp}）: {e}")
                        })?;
                    }
                }
                None => {
                    if seed.ws_only {
                        anyhow::bail!("seed.ws_only 需要同时配置 seed.ws（wss:// 端点）");
                    }
                    if seed.ws_fingerprint.is_some() {
                        anyhow::bail!("seed.ws_fingerprint 已配置但缺少 seed.ws");
                    }
                    if seed.ws_connect_ip.is_some() {
                        anyhow::bail!("seed.ws_connect_ip 需要同时配置 seed.ws（wss:// 端点）");
                    }
                    if seed.ws_insecure_skip_verify.is_some() {
                        anyhow::bail!(
                            "seed.ws_insecure_skip_verify 需要同时配置 seed.ws（wss:// 端点）"
                        );
                    }
                }
            }
        }
        for ws in &self.ws_listen {
            if ws.cert.as_os_str().is_empty() || ws.key.as_os_str().is_empty() {
                anyhow::bail!("ws_listen 的 cert/key 不能为空（证书由用户自备，不自动生成）");
            }
        }
        // PLAT-3：WSS 认证/心跳与邻居活性超时边界校验。
        if let Some(v) = self.ws_auth_timeout_ms {
            if !(2_000..=60_000).contains(&v) {
                anyhow::bail!("ws_auth_timeout_ms 超出范围（{v}；允许 2000..=60000）");
            }
        }
        if let Some(v) = self.ws_ping_interval_ms {
            if v != 0 && !(1_000..=300_000).contains(&v) {
                anyhow::bail!("ws_ping_interval_ms 超出范围（{v}；允许 0 或 1000..=300000）");
            }
        }
        if let Some(v) = self.ws_ping_timeout_ms {
            if !(2_000..=600_000).contains(&v) {
                anyhow::bail!("ws_ping_timeout_ms 超出范围（{v}；允许 2000..=600000）");
            }
        }
        if let (Some(interval), Some(timeout)) = (self.ws_ping_interval_ms, self.ws_ping_timeout_ms)
        {
            if interval > 0 && timeout < interval.saturating_mul(2) {
                anyhow::bail!(
                    "ws_ping_timeout_ms（{timeout}）必须至少为 ws_ping_interval_ms（{interval}）的 2 倍"
                );
            }
        }
        if let Some(v) = self.liveness_timeout_ms {
            if !(3_000..=120_000).contains(&v) {
                anyhow::bail!("liveness_timeout_ms 超出范围（{v}；允许 3000..=120000）");
            }
        }
        // D-P1-03（复审 P2-3）：`agent_home` / `agent_session_env` 在**启动期**就校验。
        // 否则非法值要等到建 Agent 会话时才炸，故障点离根因极远
        // （节点起得来、所有 Agent 会话却全建不起来）。
        if let Some(home) = &self.agent_home {
            if home.trim().is_empty() {
                anyhow::bail!("agent_home 不能为空字符串");
            }
            if home.contains('\0') {
                anyhow::bail!("agent_home 不能包含 NUL 字符");
            }
        }
        if self.agent_session_env.len() > MAX_AGENT_SESSION_ENV_ENTRIES {
            anyhow::bail!(
                "agent_session_env 条目过多（{} > {MAX_AGENT_SESSION_ENV_ENTRIES}）",
                self.agent_session_env.len()
            );
        }
        for (key, value) in &self.agent_session_env {
            validate_agent_env_key(key)?;
            if value.len() > MAX_AGENT_SESSION_ENV_VALUE_LEN {
                anyhow::bail!(
                    "agent_session_env[{key}] 过长（{} > {MAX_AGENT_SESSION_ENV_VALUE_LEN} 字节）",
                    value.len()
                );
            }
            if value.contains('\0') {
                anyhow::bail!("agent_session_env[{key}] 不能包含 NUL 字符");
            }
        }
        if let Some(edge) = &self.edge {
            if let Some(raw) = edge
                .mode
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if EdgeMode::parse(raw).is_none() {
                    anyhow::bail!("{}", edge_mode_error_message(raw));
                }
            }
            if let Some(raw) = edge
                .connect_ip_mode
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if EdgeConnectIpMode::parse(raw).is_none() {
                    anyhow::bail!("{}", connect_ip_mode_error_message(raw));
                }
            }
            let base = crate::edge_room::normalize_base_url(&edge.url)
                .map_err(|e| anyhow::anyhow!("edge.url 非法: {e}"))?;
            if base.contains("/mesh/") || base.contains('?') || base.contains('#') {
                anyhow::bail!("edge.url 只填域名 / 基址，不要包含 /mesh/、查询串或片段");
            }
            if edge.resolved_connect_ip_mode() != EdgeConnectIpMode::Custom
                && edge.connect_ip.is_some()
            {
                anyhow::bail!("edge.connect_ip 仅在 edge.connect_ip_mode = custom 时允许配置");
            }
            if edge.resolved_connect_ip_mode() == EdgeConnectIpMode::Custom
                && edge.connect_ip.is_none()
            {
                anyhow::bail!("edge.connect_ip_mode = custom 时必须填写 edge.connect_ip");
            }
        }
        for relay in &self.relays {
            // N2：`域名:端口` 合法；空 node_id 表示盲中继启动时自动发现。
            crate::bootstrap::parse_host_port(relay.addr.raw())
                .map_err(|e| anyhow::anyhow!("relay.addr 非法: {e}"))?;
            if relay.node_id.trim().is_empty() {
                if !relay.blind {
                    anyhow::bail!("非盲中继必须显式填写 node_id（自动发现只支持盲中继）");
                }
            } else {
                parse_node_id(&relay.node_id)
                    .map_err(|e| anyhow::anyhow!("relay.node_id 非法: {e}"))?;
            }
        }
        if let Some(exit) = &self.exit_node {
            parse_node_id(exit).map_err(|e| anyhow::anyhow!("exit_node 非法: {e}"))?;
            if exit == "0000000000000000" {
                anyhow::bail!("exit_node 不能全零（开启统一隧道且无出口时请移除该配置项）");
            }
        }
        // Phase G2：统一隧道 / 出口路由配置。
        if let Some(s) = &self.tunnel_dns_egress {
            if DnsEgress::parse(s).is_none() {
                anyhow::bail!("tunnel_dns_egress 非法: {s}（可用 local / mesh / proxy）");
            }
        }
        if let Some(s) = &self.exit_capability {
            if ExitCapability::parse(s).is_none() {
                anyhow::bail!("exit_capability 非法: {s}（可用 off / direct / proxy）");
            }
        }
        if let Some(s) = &self.exit_fail_mode {
            if FailMode::parse(s).is_none() {
                anyhow::bail!("exit_fail_mode 非法: {s}（可用 closed / open）");
            }
        }
        if self.exit_capability() == ExitCapability::Proxy {
            if self.exit_proxy_endpoint.is_none() {
                anyhow::bail!(
                    "exit_capability = proxy 需要 exit_proxy_endpoint（代理内核入站地址）"
                );
            }
            #[cfg(not(target_os = "linux"))]
            anyhow::bail!("exit_capability = proxy 仅支持 Linux（当前平台不支持出口代理模式）");
        }
        if self.unified_tunnel {
            self.dispatch_policy()
                .validate()
                .map_err(|e| anyhow::anyhow!("统一隧道配置非法: {e}"))?;
        }
        if let Some(h) = self.path_hysteresis_ms {
            if !h.is_finite() || h < 0.0 {
                anyhow::bail!("path_hysteresis_ms 必须为非负有限值");
            }
        }
        if self.path_switch_cooldown_ms == Some(0) || self.path_probe_timeout_ms == Some(0) {
            anyhow::bail!("path_switch_cooldown_ms / path_probe_timeout_ms 必须 > 0");
        }
        if let Some(hb) = self.control_heartbeat_ms {
            if hb == 0 || hb > 30_000 {
                anyhow::bail!("control_heartbeat_ms 必须在 1..=30000（保证撤销 30s 内生效）");
            }
        }
        if let Some(raw) = &self.control_issuer_pubkey {
            if parse_issuer_pubkey_hex(raw).is_none() {
                anyhow::bail!("control_issuer_pubkey 必须是 64 位十六进制（32 字节 Ed25519 公钥）");
            }
        }
        if let Some(raw) = &self.trusted_issuer_pubkey {
            if parse_issuer_pubkey_hex(raw).is_none() {
                anyhow::bail!(
                    "trusted_issuer_pubkey 必须是非空的 64 位十六进制（32 字节 Ed25519 公钥）；未配置时请省略该字段，不允许空串静默回退自签"
                );
            }
        }
        if let Some(timeout) = self.stun_probe_timeout_ms {
            if timeout == 0 || timeout > 30_000 {
                anyhow::bail!("stun_probe_timeout_ms 必须在 1..=30000（毫秒）");
            }
        }
        for server in &self.stun_servers {
            validate_stun_server(server)
                .map_err(|e| anyhow::anyhow!("stun_servers 条目非法: {e}"))?;
        }
        if let Some(addr) = self.public_addr {
            validate_public_addr(addr)
                .map_err(|e| anyhow::anyhow!("public_addr 非法（{addr}）: {e}"))?;
        }
        let port_mapping = self.port_mapping_provider()?;
        if matches!(port_mapping, crate::portmap::Provider::NatPmp)
            && self.port_mapping_gateway.is_none()
        {
            anyhow::bail!("port_mapping = natpmp 需要 port_mapping_gateway");
        }
        if matches!(port_mapping, crate::portmap::Provider::Pcp)
            && self.port_mapping_gateway.is_none()
        {
            anyhow::bail!("port_mapping = pcp 需要 port_mapping_gateway");
        }
        if self.port_mapping_lease_secs.is_some_and(|v| v > 604_800) {
            anyhow::bail!("port_mapping_lease_secs 不能超过 604800（7 天）");
        }
        let mode = self.gateway_mode()?;
        for net in &self.advertise_subnets {
            if net.prefix_len() == 0 {
                anyhow::bail!("advertise_subnets 不允许 /0（会宣告黑洞路由）: {net}");
            }
            if matches!(net, IpNet::V6(_)) {
                anyhow::bail!(
                    "advertise_subnets 目前仅支持 IPv4 子网（IPv6 子网网关尚未实现）: {net}"
                );
            }
        }
        if !self.advertise_subnets.is_empty() {
            match mode {
                GatewayMode::KernelNat if self.gateway_lan_interface.is_none() => {
                    anyhow::bail!("kernel-nat 模式需要配置 gateway_lan_interface");
                }
                GatewayMode::UserNat if self.gateway_lan_ip.is_none() => {
                    anyhow::bail!("user-nat 模式需要配置 gateway_lan_ip（SNAT 源地址）");
                }
                _ => {}
            }
        }
        // P3.2：校验显式配置的设备名（运行态发布只在 `validate` 中做）。
        if let Some(alias) = &self.node_alias {
            mobihop_routing::descriptor::validate_alias(alias)
                .map_err(|e| anyhow::anyhow!("node_alias 非法（{alias}）: {e}"))?;
        }
        // B-9：能力宣告校验 —— 非法 / 超大描述符过去会让节点**静默**从联邦里消失
        // （远端 `sanitize_component` 失败即丢弃，超大描述符直接超 MAX_FRAME）。
        if let Some(caps) = &self.agent_capabilities {
            validate_agent_capabilities(caps)?;
        }
        // E-6：工具执行限额（越界直接拒绝启动，不静默裁剪）。
        if let Some(timeout) = self.agent_command_timeout_ms {
            if !(1_000..=600_000).contains(&timeout) {
                anyhow::bail!("agent_command_timeout_ms 必须在 1000..=600000（当前 {timeout}）");
            }
        }
        if let Some(bytes) = self.agent_max_output_bytes {
            if !(4_096..=1_048_576).contains(&bytes) {
                anyhow::bail!("agent_max_output_bytes 必须在 4096..=1048576（当前 {bytes}）");
            }
        }
        Ok(())
    }

    /// P4.4：解析端口映射协议（未配置 = off）。
    pub fn port_mapping_provider(&self) -> anyhow::Result<crate::portmap::Provider> {
        match self.port_mapping.as_deref() {
            None => Ok(crate::portmap::Provider::Off),
            Some(raw) => crate::portmap::Provider::parse(raw).ok_or_else(|| {
                anyhow::anyhow!("port_mapping 非法: {raw}（可用 off / auto / upnp / natpmp / pcp）")
            }),
        }
    }

    /// P4.4：映射租约（默认 3600 秒）。
    pub fn port_mapping_lease_secs(&self) -> u32 {
        self.port_mapping_lease_secs.unwrap_or(3600)
    }

    /// 是否作为子网网关（宣告了代理子网）。
    pub fn is_gateway(&self) -> bool {
        !self.advertise_subnets.is_empty()
    }

    /// 解析网关模式（默认跨平台用户态 NAT）。
    pub fn gateway_mode(&self) -> anyhow::Result<GatewayMode> {
        match self.gateway_mode.as_deref() {
            None => Ok(GatewayMode::UserNat),
            Some(s) => GatewayMode::parse(s).ok_or_else(|| {
                anyhow::anyhow!("gateway_mode 非法: {s}（可用 user-nat / kernel-nat）")
            }),
        }
    }

    /// M6：由配置构造 Path Manager 参数（未配置项取默认）。
    pub fn path_config(&self) -> crate::path::PathConfig {
        let mut cfg = crate::path::PathConfig::default();
        if let Some(v) = self.path_hysteresis_ms {
            cfg.hysteresis_ms = v;
        }
        if let Some(v) = self.path_switch_cooldown_ms {
            cfg.switch_cooldown_ms = v;
        }
        if let Some(v) = self.path_probe_timeout_ms {
            cfg.probe_timeout_ms = v;
        }
        cfg.preference = crate::path::PathPreference::parse(self.path_preference.as_deref());
        cfg
    }

    /// M6：Exit Node 的 NodeId（已校验合法）。
    pub fn exit_node_id(&self) -> Option<NodeId> {
        self.exit_node
            .as_deref()
            .and_then(|s| parse_node_id(s).ok())
    }

    /// Phase G2：实例标识（会话 / 隧道 / 出口授权共用同一键，Phase F 直接复用）。
    pub fn instance_id(&self) -> String {
        self.instance_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("default")
            .to_string()
    }

    /// Phase G2：DNS 出口策略（非法值已由 `validate` 拦住，这里回落 local）。
    pub fn tunnel_dns_egress(&self) -> DnsEgress {
        self.tunnel_dns_egress
            .as_deref()
            .and_then(DnsEgress::parse)
            .unwrap_or_default()
    }

    /// 当前节点没有消费 ProxyFlow 意图的外部适配器。单独启用代理出口
    /// （exit_capability）不是同一条路径，不应触发这条告警。
    pub(crate) fn proxy_flow_warning(&self) -> Option<&'static str> {
        (self.unified_tunnel
            && (!self.tunnel_proxy_cidrs.is_empty()
                || self.tunnel_dns_egress() == DnsEgress::Proxy))
            .then_some(
                "当前节点没有 ProxyFlow 消费者，匹配代理规则的流量会被丢弃，不会自动改走直连",
            )
    }

    /// Phase G2：本机出口能力（非法值已由 `validate` 拦住，这里回落 off）。
    pub fn exit_capability(&self) -> ExitCapability {
        self.exit_capability
            .as_deref()
            .and_then(ExitCapability::parse)
            .unwrap_or_default()
    }

    /// Phase G2：出口故障策略（默认 fail-closed）。
    pub fn exit_fail_mode(&self) -> FailMode {
        self.exit_fail_mode
            .as_deref()
            .and_then(FailMode::parse)
            .unwrap_or_default()
    }

    /// Phase G2：虚拟段（**不含** `routes`：对端子网属于「已授权子网」类）。
    pub fn virtual_cidrs(&self) -> Vec<IpNet> {
        let mut out = Vec::new();
        if let Some(v4) = self.virtual_ipv4 {
            out.push(v4);
        }
        if let Some(v6) = self.virtual_ipv6 {
            out.push(v6);
        }
        out
    }

    /// Phase G2：分流策略（由配置装配）。
    ///
    /// `authorized_subnets` 取 `routes`：对端 LAN 只能经网关节点到达，与 M5 的
    /// 「已授权子网」语义一致；`exit` 取 `exit_node`。
    pub fn dispatch_policy(&self) -> DispatchPolicy {
        DispatchPolicy {
            mesh_cidrs: self.virtual_cidrs(),
            bypass_cidrs: self.tunnel_bypass_cidrs.clone(),
            local_cidrs: self.tunnel_local_cidrs.clone(),
            proxy_cidrs: self.tunnel_proxy_cidrs.clone(),
            authorized_subnets: self.routes.clone(),
            exit: self.exit_node_id(),
            instance_id: self.instance_id(),
            dns_egress: self.tunnel_dns_egress(),
            mtu: self.mtu,
        }
    }

    /// Phase G2：出口策略（由配置装配）。
    pub fn exit_policy(&self) -> ExitPolicy {
        ExitPolicy {
            instance_id: self.instance_id(),
            capability: self.exit_capability(),
            fail_mode: self.exit_fail_mode(),
            proxy_endpoint: self.exit_proxy_endpoint,
            default_quota_bytes: self.exit_quota_bytes.unwrap_or(0),
            default_quota_flows: self.exit_quota_flows.unwrap_or(0),
            exit_cidrs: Vec::new(),
        }
    }

    /// M6：mesh 内网段（Exit Node 策略用于区分「公网目的」与「mesh 内目的」）。
    pub fn mesh_cidrs(&self) -> Vec<IpNet> {
        let mut out = Vec::new();
        if let Some(v4) = self.virtual_ipv4 {
            out.push(v4);
        }
        if let Some(v6) = self.virtual_ipv6 {
            out.push(v6);
        }
        out.extend(self.routes.iter().copied());
        out
    }

    /// 主虚拟 CIDR（优先 IPv4）。
    pub fn primary_cidr(&self) -> Option<IpNet> {
        self.virtual_ipv4.or(self.virtual_ipv6)
    }

    /// N1：按网络身份派生并写入虚拟 IPv4（仅在 `virtual_ipv4_auto` 打开时生效）。
    ///
    /// 调用点必须在拿到本机 NodeId 之后、平台配置（TUN 地址下发）之前。
    /// 返回派生出的 CIDR，未启用自动派生时返回 `None`。
    pub fn apply_auto_virtual_ipv4(&mut self, psk: &[u8; 32], node_id: &NodeId) -> Option<IpNet> {
        if !self.virtual_ipv4_auto {
            return None;
        }
        let net = crate::vnet::derive_virtual_ipv4(psk, node_id);
        let cidr = IpNet::V4(net);
        self.virtual_ipv4 = Some(cidr);
        Some(cidr)
    }
}

/// P3.2：未配置 `node_alias` 时，把主机名规整成合法设备名。
///
/// 主机名常含大写 / 点 / 下划线（如 `My-PC.local`），直接用作 DNS label 不安全，
/// 故统一小写并把非法字符折叠成 `-`，再 trim 首尾 `-`、截断到上限。
/// 规整后仍不合法则返回 `None`（DNS 回退 `node_id` 前 8 位）。
fn default_alias_from_hostname() -> Option<String> {
    alias_from_hostname(&os_hostname().unwrap_or_default())
}

/// 把原始主机名规整成描述符允许的设备名（`[a-z0-9-]`、≤ `ALIAS_MAX_LEN`）。
///
/// 先去掉域名后缀（`xxx.local` / `xxx.lan` / `xxx.corp.example` 只保留第一段），
/// 折叠大小写、非法字符与连续连字符。主机名全为非 ASCII（例如中文电脑名）时，
/// DNS 兼容的设备名无法直接保留原文，改用稳定的 `device-<hash6>` 兜底，
/// 避免回退到 `node-<id8>` 让用户完全认不出这是哪台设备。
fn alias_from_hostname(raw: &str) -> Option<String> {
    use mobihop_routing::descriptor::{validate_alias, ALIAS_MAX_LEN};

    let raw = raw.trim().trim_end_matches('.');
    let base = raw.split('.').next().unwrap_or(raw).trim();
    if base.is_empty() {
        return None;
    }
    let mut folded = String::new();
    for ch in base.chars() {
        let mapped = if ch.is_ascii_alphanumeric() {
            ch.to_ascii_lowercase()
        } else {
            '-'
        };
        if mapped == '-' && folded.ends_with('-') {
            continue;
        }
        folded.push(mapped);
    }
    let trimmed = folded.trim_matches('-');
    if trimmed.is_empty() {
        // 主机名没有可用 ASCII 字符：用原始主机名哈希生成稳定、可读前缀的占位名。
        let digest = blake3::hash(base.as_bytes()).to_hex();
        let short = format!("device-{}", &digest[..6]);
        return validate_alias(&short).ok().map(|()| short);
    }
    let short: String = trimmed.chars().take(ALIAS_MAX_LEN).collect();
    let short = short.trim_end_matches('-').to_string();
    validate_alias(&short).ok()?;
    Some(short)
}

/// 本机主机名（原始值，未规整）。
///
/// 优先系统 API：
/// - Windows：`GetComputerNameExW`（DNS 主机名）→ `GetComputerNameW`（NetBIOS 名）；
/// - Unix（macOS / Linux / Android）：`libc::gethostname`；
/// - 最后用环境变量（`HOSTNAME` / `COMPUTERNAME`）兜底。
///
/// 旧 macOS 实现既没有系统 API 也没读 `/proc`，launchd 服务环境里环境变量又常缺失，
/// 导致 `effective_alias()` 恒为 `None`，面板/拓扑只能显示 `node-<id8>` 或
/// `网络名·node_id`。旧实现只读环境变量在 Windows 服务里同样会遇到这个问题。
pub fn os_hostname() -> Option<String> {
    #[cfg(windows)]
    {
        if let Some(name) = windows_dns_hostname() {
            return Some(name);
        }
        if let Some(name) = windows_computer_name() {
            return Some(name);
        }
    }
    #[cfg(unix)]
    {
        if let Some(name) = unix_hostname() {
            return Some(name);
        }
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if let Ok(raw) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
            let name = raw.trim();
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
    }
    for key in ["HOSTNAME", "COMPUTERNAME"] {
        if let Ok(value) = std::env::var(key) {
            let value = value.trim();
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

/// Windows：`GetComputerNameExW(ComputerNamePhysicalDnsHostname)`，获取真实 DNS 主机名。
#[cfg(windows)]
fn windows_dns_hostname() -> Option<String> {
    use windows_sys::Win32::System::SystemInformation::{
        ComputerNamePhysicalDnsHostname, GetComputerNameExW,
    };
    let mut len = 0u32;
    unsafe {
        GetComputerNameExW(
            ComputerNamePhysicalDnsHostname,
            std::ptr::null_mut(),
            &mut len,
        );
    }
    if len == 0 || len > 8192 {
        return None;
    }
    let mut buf = vec![0u16; len as usize + 1];
    let mut filled = buf.len() as u32;
    let ok = unsafe {
        GetComputerNameExW(
            ComputerNamePhysicalDnsHostname,
            buf.as_mut_ptr(),
            &mut filled,
        )
    };
    if ok == 0 {
        return None;
    }
    let name = String::from_utf16_lossy(&buf[..(filled as usize).min(buf.len())]);
    let name = name.trim();
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

/// Unix（macOS / Linux / Android）：`gethostname(3)`，服务进程里不依赖环境变量。
#[cfg(unix)]
fn unix_hostname() -> Option<String> {
    let mut buf = [0u8; 256];
    let rc = unsafe {
        libc::gethostname(
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len() as libc::size_t,
        )
    };
    if rc != 0 {
        return None;
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let name = String::from_utf8_lossy(&buf[..end]).trim().to_string();
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

/// Windows：`GetComputerNameW`（服务进程里同样可用，不依赖环境变量）。
#[cfg(windows)]
fn windows_computer_name() -> Option<String> {
    use windows_sys::Win32::System::WindowsProgramming::GetComputerNameW;
    let mut buf = vec![0u16; 512];
    let mut len = buf.len() as u32;
    let ok = unsafe { GetComputerNameW(buf.as_mut_ptr(), &mut len) };
    if ok == 0 {
        // 缓冲不足时 `len` 回填所需长度，扩大后再试一次。
        if len == 0 || len as usize > 8192 {
            return None;
        }
        buf.resize(len as usize, 0);
        let ok = unsafe { GetComputerNameW(buf.as_mut_ptr(), &mut len) };
        if ok == 0 {
            return None;
        }
    }
    let name = String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())]);
    let name = name.trim();
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

/// 解析 16 位十六进制 NodeId。
/// P0-1：解析 64 位十六进制（可带 `0x` 前缀）的 32 字节公钥；非法返回 `None`。
pub fn parse_issuer_pubkey_hex(raw: &str) -> Option<[u8; 32]> {
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex.len() != 64 || !hex.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

pub fn parse_node_id(hex: &str) -> Result<NodeId, String> {
    let bytes = parse_hex_array::<8>(hex)?;
    Ok(NodeId(bytes))
}

/// 解析定长十六进制数组。
pub fn parse_hex_array<const N: usize>(hex: &str) -> Result<[u8; N], String> {
    if hex.len() != N * 2 {
        return Err(format!("期望 {} 位十六进制，实际 {}", N * 2, hex.len()));
    }
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("含非十六进制字符".into());
    }
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| "含非十六进制字符".to_string())?;
    }
    Ok(out)
}

/// 十六进制编码（公钥/标识展示，绝不用于私钥）。
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// P2.1：校验单个 STUN 服务器条目（`host:port`；IPv6 用 `[::1]:3478` 写法）。
fn validate_stun_server(entry: &str) -> Result<(), String> {
    let entry = entry.trim();
    if entry.is_empty() {
        return Err("空条目".to_string());
    }
    let Some((host, port)) = entry.rsplit_once(':') else {
        return Err(format!("缺少端口（期望 host:port）：{entry}"));
    };
    if host.is_empty() {
        return Err(format!("主机为空：{entry}"));
    }
    let port: u16 = port
        .parse()
        .map_err(|_| format!("端口非 0..=65535 的整数：{entry}"))?;
    if port == 0 {
        return Err(format!("端口不能为 0：{entry}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
network_name = "test-net"
psk = "shared-secret"
listen = "0.0.0.0:51820"
virtual_ipv4 = "10.77.0.1/24"
interface_name = "mobihop0"

[[seeds]]
addr = "127.0.0.1:51821"
node_id = "0102030405060708"
"#;

    #[test]
    fn parses_sample_config() {
        let config: Config = toml::from_str(SAMPLE).unwrap();
        config.validate().unwrap();
        assert_eq!(config.network_name, "test-net");
        assert_eq!(config.seeds.len(), 1);
        assert_eq!(config.mtu, mobihop_dataplane::MAX_PLAINTEXT as u16);
        assert_eq!(
            parse_node_id(&config.seeds[0].node_id).unwrap(),
            NodeId([1, 2, 3, 4, 5, 6, 7, 8])
        );
    }

    #[test]
    fn rejects_missing_virtual_ip() {
        let text = SAMPLE.replace("virtual_ipv4 = \"10.77.0.1/24\"\n", "");
        let config: Config = toml::from_str(&text).unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_bad_seed_node_id() {
        let text = SAMPLE.replace("0102030405060708", "zz");
        let config: Config = toml::from_str(&text).unwrap();
        assert!(config.validate().is_err());
    }

    /// D-P1-03：Agent 会话环境与用户主目录可配（服务账户场景）。
    #[test]
    fn parses_agent_session_env_and_home() {
        let text = SAMPLE.replace(
            "[[seeds]]",
            "agent_home = \"/home/tester\"\n\n[agent_session_env]\nHOME = \"/home/tester\"\nOPENCODE_API_KEY = \"secret\"\n\n[[seeds]]",
        );
        let config: Config = toml::from_str(&text).unwrap();
        config.validate().unwrap();
        assert_eq!(config.agent_home.as_deref(), Some("/home/tester"));
        assert_eq!(
            config.agent_session_env.get("HOME").map(String::as_str),
            Some("/home/tester")
        );
        assert_eq!(
            config
                .agent_session_env
                .get("OPENCODE_API_KEY")
                .map(String::as_str),
            Some("secret")
        );
    }

    // ---- N2：域名到达点 + 中继自动发现 ----

    #[test]
    fn relay_domain_parses_and_empty_node_id_is_accepted_for_blind() {
        let text = SAMPLE.replace(
            "[[seeds]]",
            "[[relays]]\naddr = \"localhost:51830\"\nnode_id = \"\"\nblind = true\n\n[[seeds]]",
        );
        let config: Config = toml::from_str(&text).unwrap();
        config.validate().unwrap();
        let relay = &config.relays[0];
        assert_eq!(relay.addr.raw(), "localhost:51830");
        assert_eq!(relay.addr.host_name(), Some("localhost"));
        assert!(relay.addr.socket().is_ipv4(), "域名解析必须 v4 优先");
        assert!(relay.node_id.is_empty());
    }

    #[test]
    fn non_blind_relay_requires_node_id() {
        let text = SAMPLE.replace(
            "[[seeds]]",
            "[[relays]]\naddr = \"127.0.0.1:51830\"\nnode_id = \"\"\nblind = false\n\n[[seeds]]",
        );
        let config: Config = toml::from_str(&text).unwrap();
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("非盲中继"), "错误需可操作：{error}");
    }

    #[test]
    fn relay_addr_rejects_url_and_missing_port() {
        for bad in ["wss://relay.example.com:443", "relay.example.com"] {
            let text = SAMPLE.replace(
                "[[seeds]]",
                &format!("[[relays]]\naddr = \"{bad}\"\nnode_id = \"0102030405060708\"\nblind = true\n\n[[seeds]]"),
            );
            let parsed: Result<Config, _> = toml::from_str(&text);
            // 配置加载阶段就会拒绝非法到达点（错误信息带原因）。
            assert!(parsed.is_err(), "应拒绝 {bad}");
        }
    }
    #[test]
    fn hex_roundtrip() {
        let bytes = [0xde, 0xad, 0xbe, 0xef];
        assert_eq!(hex_encode(&bytes), "deadbeef");
        assert_eq!(parse_hex_array::<4>("deadbeef").unwrap(), bytes);
        assert!(parse_hex_array::<4>("deadbeef0").is_err());
    }

    /// 把新增顶层字段插到 `[[seeds]]` 之前：TOML 中数组表之后的键值会归属该表。
    fn config_with(extra: &str) -> String {
        SAMPLE.replace("[[seeds]]", &format!("{extra}\n[[seeds]]"))
    }

    #[test]
    fn unified_tunnel_defaults_are_off_and_conservative() {
        let config: Config = toml::from_str(SAMPLE).unwrap();
        assert!(!config.unified_tunnel);
        assert_eq!(config.instance_id(), "default");
        assert_eq!(config.exit_capability(), ExitCapability::Off);
        assert_eq!(config.exit_fail_mode(), FailMode::Closed);
        assert_eq!(config.tunnel_dns_egress(), DnsEgress::Local);
        assert!(config.virtual_cidrs().iter().all(|n| n.prefix_len() > 0));
        let policy = config.dispatch_policy();
        assert_eq!(policy.mss(), config.mtu.saturating_sub(40).max(536));
    }

    #[test]
    fn unified_tunnel_config_builds_split_policy() {
        let text = config_with(
            "unified_tunnel = true\n\
             tunnel_bypass_cidrs = [\"198.51.100.7/32\"]\n\
             tunnel_local_cidrs = [\"192.168.60.0/24\"]\n\
             tunnel_proxy_cidrs = [\"203.0.113.0/24\"]\n\
             tunnel_dns_egress = \"proxy\"\n\
             routes = [\"192.168.61.0/24\"]\n",
        );
        let config: Config = toml::from_str(&text).unwrap();
        config.validate().unwrap();
        let policy = config.dispatch_policy();
        assert_eq!(policy.dns_egress, DnsEgress::Proxy);
        assert_eq!(policy.bypass_cidrs.len(), 1);
        assert_eq!(policy.local_cidrs.len(), 1);
        assert_eq!(policy.proxy_cidrs.len(), 1);
        // routes 属于「已授权子网」，不进虚拟段（否则解析不到节点时会被当成 mesh 丢弃）。
        assert_eq!(policy.authorized_subnets.len(), 1);
        assert!(!policy
            .mesh_cidrs
            .iter()
            .any(|n| n.to_string() == "192.168.61.0/24"));
    }

    #[test]
    fn exit_config_requires_proxy_endpoint_and_valid_enums() {
        let bad_dns: Config =
            toml::from_str(&config_with("tunnel_dns_egress = \"nope\"\n")).unwrap();
        assert!(bad_dns.validate().is_err());

        let bad_cap: Config = toml::from_str(&config_with("exit_capability = \"nope\"\n")).unwrap();
        assert!(bad_cap.validate().is_err());

        let bad_mode: Config = toml::from_str(&config_with("exit_fail_mode = \"nope\"\n")).unwrap();
        assert!(bad_mode.validate().is_err());

        let proxy_no_endpoint: Config =
            toml::from_str(&config_with("exit_capability = \"proxy\"\n")).unwrap();
        assert!(proxy_no_endpoint.validate().is_err());

        let good: Config = toml::from_str(&config_with(
            "exit_capability = \"proxy\"\n\
             exit_proxy_endpoint = \"127.0.0.1:7893\"\n\
             exit_fail_mode = \"open\"\n\
             exit_quota_bytes = 1048576\n",
        ))
        .unwrap();
        #[cfg(target_os = "linux")]
        good.validate().unwrap();
        #[cfg(not(target_os = "linux"))]
        {
            let err = good.validate().unwrap_err().to_string();
            assert!(err.contains("仅支持 Linux"), "{err}");
        }
        let policy = good.exit_policy();
        assert_eq!(policy.capability, ExitCapability::Proxy);
        assert_eq!(policy.fail_mode, FailMode::Open);
        assert_eq!(policy.default_quota_bytes, 1_048_576);
        assert_eq!(policy.proxy_endpoint.as_ref().unwrap().port(), 7893);
    }

    #[test]
    fn unified_tunnel_rejects_bad_mtu_and_zero_mesh() {
        let bad_mtu: Config =
            toml::from_str(&config_with("unified_tunnel = true\nmtu = 100\n")).unwrap();
        assert!(bad_mtu.validate().is_err());
        let zero_mesh: Config = toml::from_str(&config_with(
            "unified_tunnel = true\ntunnel_local_cidrs = [\"0.0.0.0/0\"]\n",
        ))
        .unwrap();
        assert!(zero_mesh.validate().is_err());
    }

    #[test]
    fn defaults_to_user_nat_and_not_a_gateway() {
        let config: Config = toml::from_str(SAMPLE).unwrap();
        config.validate().unwrap();
        assert!(!config.is_gateway());
        assert_eq!(
            config.gateway_mode().unwrap(),
            mobihop_dataplane::GatewayMode::UserNat
        );
        assert!(config.advertise_subnets.is_empty());
    }

    #[test]
    fn parses_subnet_gateway_config() {
        let text = config_with(
            "advertise_subnets = [\"192.168.50.0/24\", \"10.9.0.0/16\"]\n\
             gateway_mode = \"user-nat\"\ngateway_lan_ip = \"192.168.50.1\"\n\
             nat_type = \"cone\"\n",
        );
        let config: Config = toml::from_str(&text).unwrap();
        config.validate().unwrap();
        assert!(config.is_gateway());
        assert_eq!(config.advertise_subnets.len(), 2);
        assert_eq!(
            config.gateway_lan_ip.unwrap(),
            std::net::Ipv4Addr::new(192, 168, 50, 1)
        );
        assert_eq!(config.nat_type.as_deref(), Some("cone"));
        assert_eq!(
            config.gateway_mode().unwrap(),
            mobihop_dataplane::GatewayMode::UserNat
        );
    }

    #[test]
    fn rejects_blackhole_subnet_advertisement() {
        let config: Config =
            toml::from_str(&config_with("advertise_subnets = [\"0.0.0.0/0\"]\n")).unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_ipv6_subnet_advertisement_until_gateway_supports_it() {
        let config: Config = toml::from_str(&config_with(
            "advertise_subnets = [\"2001:db8:50::/64\"]\n\
             gateway_mode = \"user-nat\"\ngateway_lan_ip = \"192.168.50.1\"\n",
        ))
        .unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("IPv6"), "错误信息应指出 IPv6 不支持：{err}");
    }

    #[test]
    fn rejects_bad_gateway_mode() {
        let config: Config =
            toml::from_str(&config_with("gateway_mode = \"magic-nat\"\n")).unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_user_nat_without_lan_ip() {
        let config: Config =
            toml::from_str(&config_with("advertise_subnets = [\"192.168.50.0/24\"]\n")).unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_kernel_nat_without_lan_interface() {
        let config: Config = toml::from_str(&config_with(
            "advertise_subnets = [\"192.168.50.0/24\"]\ngateway_mode = \"kernel-nat\"\n",
        ))
        .unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn parses_m6_relay_exit_and_path_config() {
        let text = config_with(
            "exit_node = \"0102030405060708\"\n\
             relay_token = \"s3cr3t\"\n\
             path_hysteresis_ms = 25.5\n\
             path_switch_cooldown_ms = 2000\n\
             path_probe_timeout_ms = 3000\n\
             [[relays]]\n\
             addr = \"127.0.0.1:51999\"\n\
             node_id = \"aabbccddeeff0011\"\n\
             priority = 1\n",
        );
        let config: Config = toml::from_str(&text).unwrap();
        config.validate().unwrap();
        assert_eq!(config.relays.len(), 1);
        assert_eq!(config.relays[0].priority, 1);
        assert_eq!(config.relay_token.as_deref(), Some("s3cr3t"));
        assert_eq!(
            config.exit_node_id(),
            Some(mobihop_proto::NodeId([1, 2, 3, 4, 5, 6, 7, 8]))
        );
        let pc = config.path_config();
        assert_eq!(pc.hysteresis_ms, 25.5);
        assert_eq!(pc.switch_cooldown_ms, 2000);
        assert_eq!(pc.probe_timeout_ms, 3000);
        assert!(!config.mesh_cidrs().is_empty());
        assert_eq!(config.mesh_cidrs()[0].to_string(), "10.77.0.1/24");
    }

    #[test]
    fn path_config_defaults_when_unset() {
        let config: Config = toml::from_str(SAMPLE).unwrap();
        let pc = config.path_config();
        assert_eq!(pc.hysteresis_ms, 10.0);
        assert_eq!(pc.switch_cooldown_ms, 1_000);
        assert_eq!(pc.probe_timeout_ms, 2_000);
        assert!(config.relays.is_empty());
        assert_eq!(config.exit_node_id(), None);
    }

    #[test]
    fn rejects_bad_relay_node_id_and_exit_node() {
        let bad_relay: Config = toml::from_str(&config_with(
            "[[relays]]\naddr = \"127.0.0.1:51999\"\nnode_id = \"zz\"\n",
        ))
        .unwrap();
        assert!(bad_relay.validate().is_err());

        let bad_exit: Config = toml::from_str(&config_with("exit_node = \"zz\"\n")).unwrap();
        assert!(bad_exit.validate().is_err());
    }

    #[test]
    fn rejects_zero_cooldown_and_nonfinite_hysteresis() {
        let zero: Config = toml::from_str(&config_with("path_switch_cooldown_ms = 0\n")).unwrap();
        assert!(zero.validate().is_err());
        let nan: Config = toml::from_str(&config_with("path_hysteresis_ms = nan\n")).unwrap();
        assert!(nan.validate().is_err());
    }

    #[test]
    fn exit_policy_from_config_routes_only_public_destinations() {
        let text = config_with("exit_node = \"0102030405060708\"\n");
        let config: Config = toml::from_str(&text).unwrap();
        config.validate().unwrap();
        let policy =
            crate::path::ExitPolicy::new(config.exit_node_id().unwrap(), config.mesh_cidrs());
        assert_eq!(policy.route_for("10.77.0.9".parse().unwrap()), None);
        assert_eq!(
            policy.route_for("8.8.8.8".parse().unwrap()),
            Some(config.exit_node_id().unwrap())
        );
    }

    // ---- P2.1：公共 STUN 服务器池配置 ----

    #[test]
    fn stun_pool_defaults_to_public_endpoints() {
        let config: Config = toml::from_str(SAMPLE).unwrap();
        config.validate().unwrap();
        assert_eq!(config.stun_servers.len(), 7);
        assert_eq!(config.stun_servers[0], "stun.hitv.com:3478");
        assert!(config
            .stun_servers
            .iter()
            .any(|s| s == "stun.miwifi.com:3478"));
        assert!(config
            .stun_servers
            .iter()
            .any(|s| s == "stun.chat.bilibili.com:3478"));
        assert!(config.stun_servers.iter().any(|s| s == "stun.qq.com:3478"));
        assert!(config
            .stun_servers
            .iter()
            .any(|s| s == "stun.cloudflare.com:3478"));
        assert!(config
            .stun_servers
            .iter()
            .any(|s| s == "stun.nextcloud.com:443"));
        assert!(config
            .stun_servers
            .iter()
            .any(|s| s == "stun.l.google.com:19302"));
        assert_eq!(
            config.stun_probe_timeout(),
            std::time::Duration::from_millis(1_500)
        );
    }

    #[test]
    fn empty_stun_pool_disables_probe() {
        let text = config_with("stun_servers = []\n");
        let config: Config = toml::from_str(&text).unwrap();
        config.validate().unwrap();
        assert!(config.stun_servers.is_empty());
        assert_eq!(
            config.stun_probe_timeout(),
            std::time::Duration::from_millis(1_500)
        );
    }

    #[test]
    fn parses_custom_stun_pool_and_timeout() {
        let text = config_with(
            "stun_servers = [\"192.0.2.1:3478\", \"stun.example.com:19302\"]\n\
             stun_probe_timeout_ms = 2500\n",
        );
        let config: Config = toml::from_str(&text).unwrap();
        config.validate().unwrap();
        assert_eq!(config.stun_servers.len(), 2);
        assert_eq!(
            config.stun_probe_timeout(),
            std::time::Duration::from_millis(2_500)
        );
    }

    #[test]
    fn rejects_bad_stun_server_entries() {
        for bad in [
            "\"\"",
            "\"stun.example.com\"",
            "\"stun.example.com:0\"",
            "\"stun.example.com:99999\"",
            "\":3478\"",
        ] {
            let text = config_with(&format!("stun_servers = [{bad}]\n"));
            let config: Config = toml::from_str(&text).unwrap();
            assert!(config.validate().is_err(), "非法条目必须被拒: {bad}");
        }
    }

    #[test]
    fn rejects_out_of_range_stun_timeout() {
        for bad in [
            "stun_probe_timeout_ms = 0\n",
            "stun_probe_timeout_ms = 30001\n",
        ] {
            let text = config_with(bad);
            let config: Config = toml::from_str(&text).unwrap();
            assert!(config.validate().is_err(), "非法超时必须被拒: {bad}");
        }
    }

    // ---- P2.2 / ADR-0009：盲中继（room_tag）配置 ----

    #[test]
    fn parses_blind_relay_without_token() {
        let text = config_with(
            "[[relays]]\n\
             addr = \"127.0.0.1:51820\"\n\
             node_id = \"aabbccddeeff0011\"\n\
             blind = true\n",
        );
        let config: Config = toml::from_str(&text).unwrap();
        config.validate().unwrap();
        assert_eq!(config.relays.len(), 1);
        assert!(config.relays[0].blind);
        // blind 时 relay_token 可省略：配置里没有任何令牌字段。
        assert!(config.relay_token.is_none());
        // 配置文件里不得出现派生 room_tag 明文（由 PSK 现算）。
        assert!(!text.contains("room_tag"));
    }

    #[test]
    fn blind_defaults_to_false_for_existing_configs() {
        let text = config_with(
            "[[relays]]\n\
             addr = \"127.0.0.1:51999\"\n\
             node_id = \"aabbccddeeff0011\"\n",
        );
        let config: Config = toml::from_str(&text).unwrap();
        assert!(!config.relays[0].blind, "旧配置必须默认非盲中继");
    }

    #[test]
    fn relay_room_tag_is_deterministic_and_psk_bound() {
        let psk = [7u8; 32];
        let tag = relay_room_tag(&psk);
        assert_eq!(tag, relay_room_tag(&psk), "同 PSK 必须得到同一标签");
        assert_ne!(tag, [0u8; 8], "标签不得为全零（全零是非法哨兵）");

        let mut other = psk;
        other[0] ^= 0x01;
        assert_ne!(tag, relay_room_tag(&other), "PSK 不同必须房间不同");

        // 与 ADR 的派生定义逐字节一致：BLAKE3_keyed(psk, "mobihop/relay-room/v1")[0..8]。
        let digest = blake3::keyed_hash(&psk, b"mobihop/relay-room/v1");
        assert_eq!(tag, digest.as_bytes()[..8]);

        // 标签本身不携带口令 / 网络名的任何明文（单向、8 字节）。
        assert_eq!(tag.len(), 8);
    }

    // ---- P4.1：WSS 传输配置（TLS 仅伪装层；pinning 默认 fail-closed） ----

    fn ws_config(extra_seed: &str, extra_top: &str) -> String {
        format!(
            r#"
network_name = "ws-net"
psk = "shared-secret"
listen = "0.0.0.0:51820"
virtual_ipv4 = "10.77.0.1/24"
interface_name = "mobihop0"
{extra_top}
[[seeds]]
addr = "10.0.0.2:51820"
node_id = "aabbccddeeff0011"
{extra_seed}
"#
        )
    }

    const FP: &str = "abababababababababababababababababababababababababababababababab";

    #[test]
    fn parses_wss_listen_and_seed_ws_fields() {
        let text = ws_config(
            "ws = \"wss://10.0.0.2:8443/mesh\"\nws_fingerprint = \"<FP>\"\n",
            "[[ws_listen]]\naddr = \"0.0.0.0:8443\"\ncert = \"cert.pem\"\nkey = \"key.pem\"\n",
        )
        .replace("<FP>", &format!("sha256:{FP}"));
        let config: Config = toml::from_str(&text).unwrap();
        config.validate().unwrap();
        assert_eq!(config.ws_listen.len(), 1);
        assert_eq!(config.ws_listen[0].addr.port(), 8443);
        assert_eq!(
            config.seeds[0].ws.as_deref(),
            Some("wss://10.0.0.2:8443/mesh")
        );
        assert_eq!(
            config.seeds[0].ws_fingerprint.as_deref(),
            Some(format!("sha256:{FP}").as_str())
        );
        assert!(!config.ws_insecure_skip_verify);
    }

    #[test]
    fn wss_timeout_and_heartbeat_defaults_and_overrides() {
        use std::time::Duration;
        let base: Config = toml::from_str(&ws_config("", "")).unwrap();
        base.validate().unwrap();
        assert_eq!(base.ws_auth_timeout(), Duration::from_millis(5_000));
        assert_eq!(base.ws_ping_interval(), Some(Duration::from_millis(15_000)));
        assert_eq!(base.ws_ping_timeout(), Duration::from_millis(45_000));
        assert_eq!(base.liveness_timeout(), Duration::from_millis(15_000));

        let tuned: Config = toml::from_str(&ws_config(
            "",
            "ws_auth_timeout_ms = 20000\nws_ping_interval_ms = 5000\nws_ping_timeout_ms = 20000\nliveness_timeout_ms = 30000\n",
        ))
        .unwrap();
        tuned.validate().unwrap();
        assert_eq!(tuned.ws_auth_timeout(), Duration::from_millis(20_000));
        assert_eq!(tuned.ws_ping_interval(), Some(Duration::from_millis(5_000)));
        assert_eq!(tuned.ws_ping_timeout(), Duration::from_millis(20_000));
        assert_eq!(tuned.liveness_timeout(), Duration::from_millis(30_000));

        let disabled: Config = toml::from_str(&ws_config("", "ws_ping_interval_ms = 0\n")).unwrap();
        disabled.validate().unwrap();
        assert_eq!(disabled.ws_ping_interval(), None);

        // 误配（心跳超时小于间隔 2 倍 / 认证超时过短 / 活性超时过短）必须拒绝。
        for bad in [
            "ws_ping_interval_ms = 60000\nws_ping_timeout_ms = 60000\n",
            "ws_auth_timeout_ms = 100\n",
            "liveness_timeout_ms = 100\n",
            "ws_ping_timeout_ms = 500\n",
        ] {
            let config: Config = toml::from_str(&ws_config("", bad)).unwrap();
            assert!(config.validate().is_err(), "应拒绝非法超时配置: {bad}");
        }
    }

    #[test]
    fn wss_defaults_are_off_for_existing_configs() {
        let config: Config = toml::from_str(SAMPLE).unwrap();
        config.validate().unwrap();
        assert!(config.ws_listen.is_empty());
        assert!(!config.ws_insecure_skip_verify);
        assert!(config.seeds.iter().all(|s| s.ws.is_none() && !s.ws_only));
    }

    #[test]
    fn wss_without_fingerprint_is_rejected_unless_insecure() {
        let ok = toml::from_str::<Config>(
            &ws_config(
                "ws = \"wss://10.0.0.2:8443\"\nws_fingerprint = \"<FP>\"\n",
                "",
            )
            .replace("<FP>", FP),
        )
        .unwrap();
        ok.validate().unwrap();
        // 缺指纹 + 未开 insecure ⇒ 拒绝启动（fail-closed）
        let bad =
            toml::from_str::<Config>(&ws_config("ws = \"wss://10.0.0.2:8443\"\n", "")).unwrap();
        assert!(bad.validate().is_err());
        // 显式 insecure 才放行
        let insecure = toml::from_str::<Config>(&ws_config(
            "ws = \"wss://10.0.0.2:8443\"\n",
            "ws_insecure_skip_verify = true\n",
        ))
        .unwrap();
        insecure.validate().unwrap();
        assert!(insecure.ws_insecure_skip_verify);
    }

    #[test]
    fn wss_per_entry_insecure_overrides_global_only_with_endpoint() {
        // 条目显式跳过：即使没有指纹也放行。
        let per_entry = toml::from_str::<Config>(&ws_config(
            "ws = \"wss://10.0.0.2:8443\"\nws_insecure_skip_verify = true\n",
            "",
        ))
        .unwrap();
        per_entry.validate().unwrap();
        assert_eq!(per_entry.seeds[0].ws_insecure_skip_verify, Some(true));

        // 全局跳过、条目显式要求校验：必须提供指纹（fail-closed）。
        let per_entry_strict = toml::from_str::<Config>(&ws_config(
            "ws = \"wss://10.0.0.2:8443\"\nws_insecure_skip_verify = false\n",
            "ws_insecure_skip_verify = true\n",
        ))
        .unwrap();
        assert!(per_entry_strict.validate().is_err());

        // 没有 WSS 端点时不允许写该字段（避免配置看似生效）。
        let no_endpoint =
            toml::from_str::<Config>(&ws_config("ws_insecure_skip_verify = true\n", "")).unwrap();
        assert!(no_endpoint.validate().is_err());
    }

    #[test]
    fn wss_rejects_plaintext_ws_url_and_bad_inputs() {
        for bad in [
            "ws = \"ws://10.0.0.2:8443\"\nws_fingerprint = \"<FP>\"\n",
            "ws = \"10.0.0.2:8443\"\nws_fingerprint = \"<FP>\"\n",
            "ws = \"wss://10.0.0.2:8443\"\nws_fingerprint = \"deadbeef\"\n",
            "ws_only = true\n",
            "ws_fingerprint = \"<FP>\"\n",
        ] {
            let text = ws_config(bad, "").replace("<FP>", FP);
            let config = toml::from_str::<Config>(&text).unwrap();
            assert!(config.validate().is_err(), "非法 WSS 配置必须被拒: {bad}");
        }
    }

    #[test]
    fn wss_listen_requires_cert_and_key() {
        let text = ws_config(
            "",
            "[[ws_listen]]\naddr = \"0.0.0.0:8443\"\ncert = \"\"\nkey = \"key.pem\"\n",
        );
        let config = toml::from_str::<Config>(&text).unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn ws_only_seed_skips_udp_by_config_semantics() {
        let text = ws_config(
            "ws = \"wss://10.0.0.2:8443\"\nws_fingerprint = \"<FP>\"\nws_only = true\n",
            "",
        )
        .replace("<FP>", FP);
        let config = toml::from_str::<Config>(&text).unwrap();
        config.validate().unwrap();
        assert!(config.seeds[0].ws_only);
    }

    // ---- P4.2：CF 优选 IP（ws_connect_ip） ----

    #[test]
    fn parses_wss_connect_ip_and_defaults_to_none() {
        let text = ws_config(
            "ws = \"wss://edge.example.workers.dev:443/mesh/abcd\"\n\
             ws_fingerprint = \"<FP>\"\n\
             ws_connect_ip = \"198.51.100.7\"\n",
            "",
        )
        .replace("<FP>", FP);
        let config: Config = toml::from_str(&text).unwrap();
        config.validate().unwrap();
        assert_eq!(
            config.seeds[0].ws_connect_ip,
            Some("198.51.100.7".parse::<std::net::IpAddr>().unwrap())
        );
        // 未配置时默认 None（P4.1 行为不变）。
        let plain: Config = toml::from_str(SAMPLE).unwrap();
        assert!(plain.seeds.iter().all(|s| s.ws_connect_ip.is_none()));
    }

    #[test]
    fn ws_connect_ip_requires_ws_endpoint() {
        let text = "network_name = \"n\"\npsk = \"p\"\nlisten = \"0.0.0.0:51820\"\n\
                    virtual_ipv4 = \"10.77.0.1/24\"\ninterface_name = \"mobihop0\"\n\
                    [[seeds]]\naddr = \"10.0.0.2:51820\"\n\
                    node_id = \"aabbccddeeff0011\"\n\
                    ws_connect_ip = \"198.51.100.7\"\n";
        let config: Config = toml::from_str(text).unwrap();
        assert!(
            config.validate().is_err(),
            "ws_connect_ip 缺少 ws 端点时必须拒绝（不能静默忽略）"
        );
    }

    // ---- B-1 / B-9：Agent 别名统一与能力宣告校验 ----

    fn caps(alias: &str, tools: &[(&str, &str)]) -> mobihop_proto::AgentCapabilityDescriptor {
        let mut caps = mobihop_proto::AgentCapabilityDescriptor::new(alias, "windows-x86_64");
        for (name, description) in tools {
            caps = caps.with_tool(mobihop_proto::ExposedTool::new(
                *name,
                *description,
                mobihop_proto::ToolPermission::Read,
            ));
        }
        caps
    }

    /// B-1：Agent 侧别名统一取有效设备名（配置优先，其次主机名），不再各处各算。
    #[test]
    fn agent_self_alias_prefers_configured_alias() {
        let mut config: Config = toml::from_str(SAMPLE).unwrap();
        config.node_alias = Some("home-win11".into());
        assert_eq!(config.agent_self_alias("0011223344556677"), "home-win11");
        // 未配置时回退有效别名（主机名派生或 None → node-id8 兜底）。
        let mut bare: Config = toml::from_str(SAMPLE).unwrap();
        bare.node_alias = None;
        let alias = bare.agent_self_alias("0011223344556677");
        assert_eq!(
            alias,
            bare.effective_alias()
                .unwrap_or_else(|| "node-00112233".into()),
            "未配置 node_alias 时必须与有效别名同源"
        );
    }

    #[test]
    fn alias_from_hostname_strips_domain_and_handles_non_ascii() {
        assert_eq!(
            alias_from_hostname("mac-testdeMac-Pro.local.").as_deref(),
            Some("mac-testdemac-pro")
        );
        assert_eq!(
            alias_from_hostname("TESTHOST.corp.example").as_deref(),
            Some("testhost")
        );
        assert_eq!(
            alias_from_hostname("My__PC--01").as_deref(),
            Some("my-pc-01")
        );
        let derived = alias_from_hostname("我的电脑").expect("非 ASCII 主机名应有稳定兜底别名");
        assert!(derived.starts_with("device-"), "got {derived}");
        assert_eq!(derived, alias_from_hostname("我的电脑").unwrap());
        assert_eq!(alias_from_hostname("   "), None);
    }

    /// B-9：工具数量 / 名称 / 描述长度必须启动即报错，而不是让节点从联邦里静默消失。
    #[test]
    fn agent_capabilities_are_validated() {
        let mut config: Config = toml::from_str(SAMPLE).unwrap();
        config.agent_capabilities = Some(caps("home-win11", &[("fs_read", "读文件")]));
        config.validate().unwrap();

        // 数量超限。
        let many: Vec<(String, String)> = (0..MAX_EXPOSED_TOOLS + 1)
            .map(|i| (format!("tool_{i}"), "d".to_string()))
            .collect();
        let borrowed: Vec<(&str, &str)> = many
            .iter()
            .map(|(name, desc)| (name.as_str(), desc.as_str()))
            .collect();
        config.agent_capabilities = Some(caps("home-win11", &borrowed));
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("超过上限"), "{err}");

        // 非法工具名（含命名空间分隔符 / 非法字符）。
        config.agent_capabilities = Some(caps("home-win11", &[("fs__read", "x")]));
        assert!(config.validate().is_err(), "含 __ 的工具名必须拒绝");
        config.agent_capabilities = Some(caps("home-win11", &[("fs read", "x")]));
        assert!(config.validate().is_err(), "含空格的工具名必须拒绝");

        // 重复工具名。
        config.agent_capabilities = Some(caps("home-win11", &[("fs_read", "a"), ("fs_read", "b")]));
        assert!(config.validate().is_err(), "重复工具名必须拒绝");

        // 描述超长。
        let long = "x".repeat(MAX_TOOL_DESCRIPTION_LEN + 1);
        config.agent_capabilities = Some(caps("home-win11", &[("fs_read", long.as_str())]));
        assert!(config.validate().is_err(), "超长描述必须拒绝");
    }

    /// B-9：`node_alias` 不在这里拒绝 —— B-1 发布前会统一成有效别名，只记 warning。
    #[test]
    fn agent_capabilities_alias_is_not_fatal() {
        let mut config: Config = toml::from_str(SAMPLE).unwrap();
        config.agent_capabilities = Some(caps("Home Box", &[("fs_read", "读文件")]));
        assert!(
            config.validate().is_ok(),
            "配置里的别名不会上线（发布前统一），不得因此拒绝启动"
        );
    }
}
