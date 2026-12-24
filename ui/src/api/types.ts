/**
 * MobiHop 控制台共享类型定义。
 *
 * 该文件是 **前端与 Rust 侧 `mhop-rpc` 之间唯一的契约来源**：
 * - REST 响应体 (`/api/v1/*`) 的形状
 * - WebSocket 推送事件 (`/api/v1/ws`) 的形状
 * - Mock 数据 (`src/mock/`) 与真实 API **共用**这里的类型
 *
 * 字段命名约定（与 `crates/mhop-rpc/src/model.rs` 对齐）：
 * - Rust 侧所有结构体标注 `#[serde(rename_all = "camelCase")]`，因此**线上字段一律 camelCase**
 *   （如 `nodeId` / `virtualIpv4` / `isGateway` / `agentTools` / `allowedDirs` / `blockedCommands`）。
 * - 仅 `node_id` 这类**复合词**在 camelCase 下写作 `nodeId`；`nat_type` → `natType`、
 *   `rtt_ms` → `rttMs`、`tx_bps` → `txBps`、`next_hop` → `nextHop`、`at_ms` → `atMs`、
 *   `request_id` → `requestId`、`node_alias` → `nodeAlias`、`tool_name` → `toolName`、
 *   `args_summary` → `argsSummary`、`peer_state` → `peerState`、`agent_call` → `agentCall`、
 *   `allowed_dirs` → `allowedDirs`、`blocked_commands` → `blockedCommands`、
 *   `virtual_ipv4` → `virtualIpv4`、`virtual_ipv6` → `virtualIpv6`、
 *   `loss_rate` → `lossRate`、`is_gateway` → `isGateway`、`agent_tools` → `agentTools`、
 *   `tx_bps` → `txBps`、`rx_bps` → `rxBps`、`peers_up` → `peersUp`、`peers_down` → `peersDown`。
 * - 可选字段使用 `?`，表示后端可能不返回该字段（例如未打通的节点没有 `rttMs`）。
 */

/** 操作系统 / 架构标识，例如 `windows-x86_64`、`linux-aarch64`、`macos-arm64`。 */
export type OsArch = string;

/** NAT 穿透类型（NAT 穿越结果分类）。 */
export type NatType =
  | 'open'
  | 'cone'
  | 'restricted'
  | 'port-restricted'
  | 'symmetric'
  | 'unknown';

/** 沙箱目录访问模式。Rust 侧只接受 `read-only` / `read-write`，其他值返回 400。 */
export type SandboxDirMode = 'read-only' | 'read-write';

/**
 * 网格中的单个对等节点（Peer）。
 *
 * 数据来源：REST `GET /api/v1/peers` → `{ peers: PeerInfo[] }`。
 */
export interface PeerInfo {
  /** 节点唯一 ID（十六进制短 ID，全网唯一）。 */
  nodeId: string;
  /** 人类可读设备别名，如 `home-win11`。 */
  hostname: string;
  /**
   * P3.2：对端在**签名描述符**里宣告的设备名（DNS 安全字符，如 `home-win11`）；
   * `null`/缺省 = 未宣告，UI 回退到 `hostname`。
   */
  alias?: string | null;
  /**
   * P1-1：该设备名与本网络内**另一台设备**冲突（同名）。
   *
   * DNS 记录按 `nodeId` 字典序决胜，落败者的名字**解析不到** ——
   * 界面必须显式提示并给出改名入口，而不是只在日志里 warn。
   * 缺省 / 旧服务端未提供时按 `false` 处理（不误报）。
   */
  aliasConflict?: boolean;
  /** 操作系统与架构标识。 */
  osArch: OsArch;
  /** 虚拟 IPv4 地址（未分配时缺省）。 */
  virtualIpv4?: string | null;
  /** 虚拟 IPv6 地址（未分配时缺省）。 */
  virtualIpv6?: string | null;
  /** 对端虚拟 IPv4 与本机 TUN 不在同一网段（L2 控制面直连但 L3 ping/业务流量不可达）。 */
  subnetMismatch?: boolean;
  /**
   * 下一跳节点 ID：直连时等于自身，经中继时为中继节点 ID。
   *
   * ⚠️ Rust 侧 `Option<String>` 序列化为 `null`（本机节点即 `null`）。
   */
  nextHop?: string | null;
  /** 是否与本机直连（`false` 表示经中继转发）。 */
  direct: boolean;
  /**
   * 往返时延（毫秒）。
   *
   * ⚠️ P3.3 语义变更：这是**本机实测值**（不再是配置描述符声明值）。
   * Rust 侧 `Option<u32>` 序列化为 `null`（而非省略字段），
   * 因此这里是 `number | null`，UI 必须显式处理 `null`（显示占位，不编造）。
   */
  rttMs?: number | null;
  /**
   * 丢包率（0~1 之间的小数），本机实测平均值。
   *
   * ⚠️ 同 `rttMs`：Rust 侧 `Option<f64>` 序列化为 `null`。
   */
  lossRate?: number | null;
  /**
   * 路径档位（P3.3 新增，可选）：`direct` / `peer-relay` / `relay` / `unknown`。
   * 旧后端无此字段时缺省 → UI 显示「暂无实测数据」。
   */
  pathTier?: string;
  /**
   * 直连模式标签：`UDP` / `UDP6` / `TCP` / `TCP6` / `WSS`(/`WSS6`)。
   * 只非空于「确有直连链路」时（底层传输 + 对端地址族，`6` = IPv6）；
   * 经中继 / 未探测 / 旧后端缺省 → UI 不显示该标签。
   */
  directMode?: string | null;
  /** D-P2-06：该对端最近一次观测到的智能体通道（0x07）实际承载路径。 */
  agentPathTier?: string | null;
  /**
   * **本机出口合计**的直连占比（0~1）。
   *
   * ⚠️ 这是**进程级**计数（`UdpHub::egress_counts()`），**不是逐对端**统计 ——
   * 所有对端行拿到的是同一个值。界面必须标注为「本机出口合计」，
   * 否则会被误读成「到这个对端的直连占比」。
   *
   * ⚠️ 完全没有出口流量时它序列化为 `0.0`（后端不保证可空）：
   * 判断「尚未测量」要用 `lastDirectTxAtMs == null`，不要把 `0.0` 读成「直连占比 0%」。
   */
  directEgressRatio?: number | null;
  /**
   * **本机出口合计**的最近一次直连出口发包时刻（epoch 毫秒）。
   *
   * ⚠️ 同为进程级计数，所有对端行相同。
   * `null` = 本机尚未发生过直连出口（**尚未测量**）；字段缺省 = 旧后端不提供。
   */
  lastDirectTxAtMs?: number | null;
  /** 是否为子网网关节点。 */
  isGateway: boolean;
  /** 该节点暴露的 AI 工具名列表。 */
  agentTools: string[];
  /** NAT 类型（Rust 侧 `Option<String>`，可能为 `null`）。 */
  natType?: NatType | null;
  /** 节点在线状态。 */
  up: boolean;
  /** 上行速率（bit/s）。 */
  txBps?: number | null;
  /** 下行速率（bit/s）。 */
  rxBps?: number | null;
}

/** `GET /api/v1/peers` 响应体。 */
export interface PeersResponse {
  peers: PeerInfo[];
}

/** U-26：盲中继下发的房间容量（HTTP 视图）。 */
export interface RelayLimitSnapshot {
  /** 整房间每滑动窗口的字节上限。 */
  maxBytesPerWindow: number;
  /** 整房间每滑动窗口的包数上限。 */
  maxPacketsPerWindow: number;
  /** 滑动窗口长度（毫秒）。 */
  windowMs: number;
  /** 等效持续速率（bit/s）：`maxBytesPerWindow * 8000 / windowMs`。 */
  maxBps: number;
  /** 本房间累计被中继丢弃的帧数（房间级，不是本机计数）。 */
  rejectedPackets: number;
}

/**
 * K0/K1：数据面 UDP 入口/出口分账快照。
 *
 * 与 `/metrics` 的 `mobihop_udp_rx_*` / `mobihop_udp_egress_total` 同源：
 * 前端不得自行重算桶，也不得在缺字段时补 0。
 */
export interface PathAccounting {
  /** demux 收到的数据报总数。 */
  rxTotal: number;
  /** 判为直连入口的帧数。 */
  directRx: number;
  /** 判为中继入口的帧数；已包含 `relayViaRx`，不要重复相加。 */
  relayRx: number;
  /** 从注册中继地址到达、原本会记成直连收的帧数（`relayRx` 的子集）。 */
  relayViaRx: number;
  /** 路由命中中继腿、但腿已摘除而丢弃的帧数。 */
  legMissingRx: number;
  /** 入站 UDP 探针（测量帧）数。 */
  probeRx: number;
  /** 解不出帧头的入站数据报数。 */
  undecodableRx: number;
  /** 命中尚未被建链顶替的占位条目的帧数。 */
  plainRx: number;
  /** 来自未登记地址、仍能解出帧头的帧数。 */
  unknownRx: number;
  /** 出口发往直连地址的帧数（含探针）。 */
  directTx: number;
  /** 出口真正点对点直达对端的帧数。 */
  egressDirect: number;
  /** 出口走中继腿的帧数。 */
  egressRelay: number;
  /** 出口交给中继节点代转的帧数（K1 起从 `egressDirect` 分出）。 */
  egressTransit: number;
  /** 出口经 WSS 边缘房间发出的帧数（单列一桶；旧后端缺省时按 0 显示）。 */
  egressWsRelay?: number;
  /** 本会命中中继路由、但来源是对端直连地址而改判的帧数。 */
  directRouteBypass: number;
  /** 来自已验证直连候选（非当前出口地址）的入口帧数。 */
  directCandidateHits: number;
  /** 本机作为中继转发出去的帧数（对端经我转发）。 */
  relayForwarded: number;
}

/** `GET /api/v1/status` 的节点状态快照。 */
export interface StatusSnapshot {
  /** 本机节点 ID。 */
  nodeId: string;
  /** 当前网络名。 */
  networkName: string;
  /** 是否已创建/加入网络（false 时本机虚拟地址尚未分配，不应展示默认占位值）。 */
  networkConfigured?: boolean;
  /** 本机实际绑定的 UDP 监听地址（含端口；端口顺延后以实际值为准）。 */
  udpListen?: string | null;
  /** 本机实际绑定的 TCP 直连回退监听地址；null/缺失 = 未启用。 */
  tcpListen?: string | null;
  /** 主动探测判定的 NAT 类型。 */
  natTypeDetected?: string | null;
  /** 配置声明的 NAT 类型。 */
  natTypeDeclared?: string | null;
  /**
   * 当前活跃路径层级（**全网聚合，取最差档位**）。
   *
   * ⚠️ 它是**聚合值**，不是某台对端的直连证据；界面必须如实标注，
   * 避免被误读成「到某一台对端是直连」。
   */
  pathTier?: string | null;
  /** 全网已知节点数（后端新字段；缺失时不显示）。 */
  knownNodes?: number;
  /** 本机已知链路条数（后端新字段；缺失时不显示）。 */
  linkCount?: number;
  /** 被拒绝入网的对端 NodeId 列表（后端新字段；缺失时不显示）。 */
  blockedPeers?: string[];
  /** U-26：盲中继房间容量；`null` = 未经中继 / 令牌中继 / 旧中继未下发。 */
  relayLimit?: RelayLimitSnapshot | null;
  /** K0/K1：入站与出口分账；旧节点可能不返回。 */
  pathAccounting?: PathAccounting | null;
  /** 本机实测平均 RTT（ms）。 */
  rttMs?: number | null;
  /** 本机实测平均丢包率（0..1）。 */
  lossRate?: number | null;
  /** 当前活跃中继名。 */
  relayName?: string | null;
  /** 迭代 1：业务数据面是否启用；false = 已暂停，控制 API 仍在线。 */
  networkEnabled?: boolean;
  /** M3：握手健康度（实测计数）——用于把「连不上」拆成可解释原因。 */
  handshake?: HandshakeHealth | null;
  /** M3：配置里声明的引导节点（Seed）及其链路状态。 */
  bootstrapPeers?: BootstrapPeer[];
  /** 自托管控制面注册状态；未配置控制面时为 null。 */
  control?: ControlStatusSnapshot | null;
  /** N6：Cloudflare 边缘房间状态；未配置时为 null。 */
  edgeRoom?: EdgeRoomSnapshot | null;
  /** N2：中继到达点（域名:端口）的解析与自动发现状态；无中继时为 null。 */
  bootstrap?: BootstrapSnapshot | null;
  /** D-P2-06：智能体通道（0x07）独立路径遥测（与控制面 pathTier 分离）。 */
  agentPath?: AgentPathStatus | null;
  /** 云监测台自动上报运行态（不含任何令牌）。 */
  monitoring?: MonitoringStatusSnapshot | null;
}

/** 云监测台自动上报运行态快照（不含任何上报令牌）。 */
export interface MonitoringStatusSnapshot {
  enabled: boolean;
  endpoint?: string | null;
  intervalSecs: number;
  lastOkMs?: number | null;
  lastError?: string | null;
  consecutiveFailures: number;
}

/** D-P2-06：智能体通道（0x07 AgentRpcStream）独立路径遥测快照。 */
export interface AgentPathStatus {
  pathTier: string;
  viaDirect: number;
  viaRelay: number;
  viaPeerRelay?: number;
  sendFailures?: number;
  timeouts?: number;
  agentRelayDegraded: number;
  degraded: boolean;
  degradedReason?: string | null;
  lastObservedTier?: string | null;
  lastObservedMs?: number | null;
}

/** N2：到达点解析 / 自动发现状态（只含公开信息）。 */
export interface EdgeRoomSnapshot {
  configured: boolean;
  /** 边缘模式：`off` / `official` / `custom`。 */
  mode?: 'off' | 'official' | 'custom';
  /** 归一化后的 wss 端点（不含房间号）。 */
  endpoint?: string | null;
  /** 固定连接 IP 模式：`autoDns` / `officialAuto` / `custom`。 */
  connectIpMode?: 'autoDns' | 'officialAuto' | 'custom';
  /** 当前连接机房代码（如 `HKG`）；非敏感。 */
  colo?: string | null;
  /** 最近一次官方优选实测延迟（ms）。 */
  latencyMs?: number | null;
  /** 最近一次官方优选清单同步时间戳（epoch ms）。 */
  preferredUpdatedAtMs?: number | null;
  connected: boolean;
  peers: number;
  lastError?: string | null;
  lastConnectedMs?: number | null;
  reconnects: number;
}

/** `POST /api/v1/edge/official/refresh` 响应（不含 IP 明文）。 */
export interface OfficialEdgeRefreshResult {
  ok: boolean;
  colo?: string | null;
  latencyMs?: number | null;
  candidateCount: number;
  updatedAtMs: number;
}

export interface BootstrapSnapshot {
  /** TOFU 钉扎文件路径。 */
  pinsFile: string;
  relays: BootstrapRelayStatus[];
}

/** 单个到达点的状态。 */
export interface BootstrapRelayStatus {
  /** 用户输入原样（域名:端口 / IP:端口）。 */
  addr: string;
  /** 当前使用的节点 ID；自动发现前为 null。 */
  nodeId?: string | null;
  /** config = 显式配置；discovered = 本次发现；pinned = 命中钉扎。 */
  source: string;
  /** 最近一次解析到的 IP:端口。 */
  resolved?: string | null;
  /** 最近一次解析完成的 unix 毫秒时间戳。 */
  lastResolvedMs?: number | null;
  /** 该到达点当前不可用的原因；null = 可用。 */
  error?: string | null;
}

/** 自托管控制面注册状态（不含任何凭据）。 */
export interface ControlStatusSnapshot {
  reachable: boolean;
  aclVersion?: number | null;
  deviceStatus?: string | null;
  revoked: boolean;
  lastError: string;
}

/** M3：握手健康计数。 */
export interface HandshakeHealth {
  ok: number;
  rejected: number;
  /** 其中 Noise 层失败（≈ PSK / 网络名不一致）。 */
  noiseFailed: number;
  /** 入站 Init 次数；0 = 对端根本没发握手指令。 */
  initReceived: number;
  timeouts: number;
  pending: number;
  /** D7：成功安装的 X25519 + ML-KEM-768 混合会话数。 */
  pqOk?: number;
  /** D7：对端不支持 PQ 而回退纯 X25519 的次数。 */
  pqFallback?: number;
  /** D7：PQ 协商/解封装/确认失败而拒绝的次数。 */
  pqFailed?: number;
}

/** M3：引导节点（Seed）及其当前链路状态。 */
export interface BootstrapPeer {
  addr: string;
  nodeId: string;
  connected: boolean;
}

/** 节点配置中的一个 Seed（可安全展示；不含秘密）。 */
export interface NodeConfigSeed {
  addr: string;
  nodeId: string;
  identityPubkey?: string | null;
  ws?: string | null;
  wsFingerprint?: string | null;
  wsOnly?: boolean;
  wsConnectIp?: string | null;
  /** N6：按条目覆盖全局 WSS 证书策略；null/省略 = 沿用全局。 */
  wsInsecureSkipVerify?: boolean | null;
  /** 可选：通过 TCP 直连该 Seed（需对端开启 tcpListen）。 */
  tcp?: boolean;
}

/** 配置里的一个中继（盲中继 / 令牌中继；不含令牌）。 */
export interface NodeConfigRelay {
  /** `ip:port`（N2 起支持 `host:port`）。 */
  addr: string;
  /** 16 位十六进制 NodeId。 */
  nodeId: string;
  priority?: number;
  /** 零知识公共盲中继（房间标签由 PSK 派生）。 */
  blind?: boolean;
  /** 可选：使用 TCP 连接此自建中继（UDP 被限速/阻断时开启）。 */
  tcp?: boolean;
}

/** `GET /api/v1/node/config` 的安全视图；永不含 PSK / 中继令牌。 */
export interface NodeConfigSnapshot {
  /** 当前磁盘配置的内容 revision；写操作必须通过 If-Match 携带。 */
  revision: string;
  networkName: string;
  nodeAlias?: string | null;
  listen: string;
  /** 可选节点 TCP 监听地址（直连回退）；null = 关闭。 */
  tcpListen?: string | null;
  virtualIpv4?: string | null;
  virtualIpv6?: string | null;
  /** N1：虚拟 IPv4 由网络身份自动派生（改名 / 换口令后重启生效）。 */
  virtualIpv4Auto: boolean;
  seeds: NodeConfigSeed[];
  /** N1：中继列表（不含令牌）。 */
  relays: NodeConfigRelay[];
  /** 仅表示已配置，不返回原文。 */
  pskConfigured: boolean;
  /** 仅表示已配置，不返回原文。 */
  relayTokenConfigured: boolean;
  updatedAtMs?: number | null;
  rollbackAvailable: boolean;
  /** 最近一次写入的热加载结果；从未写入时缺省 / null。 */
  liveApply?: NodeConfigApplyInfo | null;
  mtu: number;
  portMapping: 'off' | 'auto' | 'upnp' | 'natpmp' | 'pcp';
  portMappingLeaseSecs?: number | null;
  portMappingGateway?: string | null;
  unifiedTunnel: boolean;
  exitCapability?: string | null;
  exitFailMode?: string | null;
  exitProxyEndpoint?: string | null;
  exitQuotaBytes?: number | null;
  exitQuotaFlows?: number | null;
  exitNode?: string | null;
  controlEndpoint?: string | null;
  controlEnrollmentConfigured: boolean;
  /** N6：公共边缘房间地址（不含派生房间号）；null = 未启用。 */
  edgeUrl?: string | null;
  /** N6：边缘域名解析异常时的固定连接 IP。 */
  edgeConnectIp?: string | null;
  /** 边缘模式：`off` / `official` / `custom`。 */
  edgeMode?: 'off' | 'official' | 'custom';
  /** 固定连接 IP 模式：`autoDns` / `officialAuto` / `custom`。 */
  edgeConnectIpMode?: 'autoDns' | 'officialAuto' | 'custom';
  /** 当前构建是否内置官方盲中继（未内置时禁用官方默认并提示自建部署）。 */
  edgeOfficialAvailable?: boolean;
  /** 云监测台自动上报开关。 */
  monitoringEnabled?: boolean;
  /** 云监测台上报地址（不含令牌）。 */
  monitoringEndpoint?: string | null;
  /** 仅表示已配置上报令牌，不返回明文。 */
  monitoringTokenConfigured?: boolean;
  /** 云监测上报周期（秒，默认 30，范围 5..=3600）。 */
  monitoringIntervalSecs?: number;
  /** 静态导入子网/路由 CIDR 列表（node.toml routes）。 */
  staticRoutes?: string[];
  /** 本机向 mesh 宣告的代理子网（仅 IPv4；保存后需重启生效）。 */
  advertiseSubnets?: string[];
  /** 网关模式：user-nat / kernel-nat。 */
  gatewayMode?: string | null;
  /** user-nat 的 LAN SNAT 源地址。 */
  gatewayLanIp?: string | null;
  /** kernel-nat 的 LAN 出接口。 */
  gatewayLanInterface?: string | null;
}

/** 一次配置写入后哪些字段已热加载、哪些仍需重启（不含秘密）。 */
export interface NodeConfigApplyInfo {
  /** 热加载字段是否已在运行中的节点上生效。 */
  appliedLive: boolean;
  requiresRestart: boolean;
  liveFields: string[];
  restartFields: string[];
  /** 面向用户的一句话说明；不含配置内容或凭据。 */
  note: string;
}

/** 一份网络配置档案（安全视图；`psk` 只报是否已配置）。 */
export interface NetworkProfile {
  id: string;
  /** 档案显示名（用户可读，例如「家庭网络」）。 */
  name: string;
  /** 场景 id：`default` 或具网络语义的配方 id。 */
  scenario: string;
  /** 设备图标 id（服务端白名单内的稳定标识）。 */
  icon: string;
  /** `#rrggbb`。 */
  color: string;
  networkName: string;
  /** 本机在该网络中的虚拟 IPv4（CIDR）。 */
  virtualIpv4: string;
  /** N1：该地址由网络身份自动派生。 */
  virtualIpv4Auto: boolean;
  pskConfigured: boolean;
  seedCount: number;
  /** 档案自带的中继数。 */
  relayCount: number;
  /** 档案自带的中继明细（公开端点、无令牌；旧后端/Mock 可缺省）。 */
  relays?: NodeConfigRelay[];
  /** 档案自带的 Seed 明细（公开端点；旧后端/Mock 可缺省）。 */
  seeds?: NodeConfigSeed[];
  /** 档案自带的 WSS 边缘房间地址（可选）。 */
  edgeUrl?: string | null;
  /** 档案自带的边缘模式：`official` / `custom`。 */
  edgeMode?: 'official' | 'custom' | null;
  /** 档案自带的固定连接 IP 模式：`autoDns` / `officialAuto` / `custom`。 */
  edgeConnectIpMode?: 'autoDns' | 'officialAuto' | 'custom' | null;
  /** 档案自带的固定连接 IP（手动边缘模式可选）。 */
  edgeConnectIp?: string | null;
  /** 是否与当前生效配置一致（网络名 + 凭据都相同）。 */
  active: boolean;
  /** 与其它档案 / 本机网段重叠时的说明（历史数据回显用）。 */
  conflict: string | null;
  /** N3：由邀请创建的临时档案（结束临时协助时回滚到之前的网络）。 */
  temporary: boolean;
  /** N3：该档案来自邀请链接。 */
  joinedFromInvite: boolean;
  /** N3：邀请过期时间（epoch 毫秒）；普通档案与永久邀请为 null。 */
  expiresAtMs: number | null;
  createdAtMs: number;
  updatedAtMs: number;
}

/* ------------------------------------------------------------------ */
/* N3：临时协助与断开                                                  */
/* ------------------------------------------------------------------ */

/** 一次临时协助里的一台受邀设备（不含任何凭据）。 */
export interface InviteGuestInfo {
  nodeId: string;
  alias: string;
  virtualIpv4: string;
  firstSeenMs: number;
  lastSeenMs: number;
  online: boolean;
  blocked: boolean;
}

/** 一次临时协助会话。 */
export interface InviteSessionInfo {
  id: string;
  networkName: string;
  seedAddr: string;
  createdAtMs: number;
  /** 过期时间（epoch 毫秒）；`0` 表示永久有效（不是 1970 年）。 */
  expiresAtMs: number;
  revoked: boolean;
  active: boolean;
  guests: InviteGuestInfo[];
}

/** `GET /api/v1/node/invites` 响应。 */
export interface InviteList {
  sessions: InviteSessionInfo[];
}

/** 断开 / 解除断开的响应。 */
export interface InviteGuestResult {
  session: InviteSessionInfo;
  nodeId: string;
  blocked: boolean;
  message: string;
}

/** 轮换网络密钥的结果（不返回新 PSK）。 */
export interface NetworkRotateKeyResult {
  networkName: string;
  revokedSessions: number;
  applied: boolean;
  message: string;
}

/** 结束临时协助的结果。 */
export interface EndTemporaryResult {
  sessionId: string | null;
  disconnected: number;
  restoredProfileId: string | null;
  restoredProfileName: string | null;
  message: string;
}

/** ADR-0022：当前吊销状态（`GET /api/v1/node/devices/revocations`）。 */
export interface RevocationInfo {
  /** 吊销列表版本（`0` = 还没有任何吊销）。 */
  version: number;
  /** 本网络签发者公钥（十六进制）。 */
  issuerPubkey: string;
  /** 已被吊销的设备（十六进制 NodeId，升序）。 */
  revoked: string[];
  /** 本机是否就是签发者（只有签发者能新增吊销）。 */
  isIssuer: boolean;
}

/** ADR-0022：吊销一台设备的结果。 */
export interface DeviceRevokeResult {
  nodeId: string;
  version: number;
  /** 是否已同步到运行态（Router 拒绝 + 摘除）。 */
  enforced: boolean;
  message: string;
}

/**
 * P1-2：`GET /api/v1/node/devices/approvals` 响应。
 *
 * 边界：这是**本机闸门**的账本，不是全网审批。被挡的设备仍可与其它节点互通。
 */
export interface ApprovalInfo {
  /** `auto`（拿到邀请即入网，默认）/ `manual`（新设备需批准）。 */
  policy: 'auto' | 'manual' | string;
  entries: ApprovalEntryView[];
  /** 待批准数量（界面角标用）。 */
  pending: number;
  /** 本机是否为本网络签发者（只有签发者能批准 / 拒绝 / 切换策略）。 */
  isIssuer: boolean;
}

/** 单台设备的审批状态。 */
export interface ApprovalEntryView {
  nodeId: string;
  /** 设备身份公钥（十六进制 64 字符）；签发凭据必须用它。 */
  identityPubkey: string;
  state: 'pending' | 'approved' | string;
  firstSeenMs: number;
  updatedMs: number;
  note?: string | null;
}

/** P1-2：批准一台设备的结果。 */
export interface DeviceApproveResult {
  nodeId: string;
  /** 是否确实发生了状态变化（幂等重复批准为 `false`）。 */
  changed: boolean;
  /** 是否已为本机闸门放行。 */
  enforced: boolean;
  /** 是否已把签发的入网凭据下发给该设备。 */
  credentialSent: boolean;
  message: string;
}

/** P1-2：切换审批策略的结果。 */
export interface ApprovalPolicyResult {
  policy: string;
  message: string;
}

/** 一段已被占用的网段及其来源（`profile` / `current` / `host`）。 */
export interface OccupiedCidr {
  cidr: string;
  source: string;
  label: string;
}

/** 场景选项（默认配置 + 具网络语义的配方）。 */
export interface ProfileScenario {
  id: string;
  name: string;
  hint: string;
  icon: string;
}

/** `GET /api/v1/node/profiles` 响应。 */
export interface NetworkProfileCatalog {
  profiles: NetworkProfile[];
  activeId: string | null;
  /** 当前生效配置的网络名；与任何档案都不匹配时说明配置被外部改过。 */
  currentNetworkName: string | null;
  /** 下一个空闲 /24（创建表单预填）。 */
  suggestedVirtualIpv4: string;
  occupied: OccupiedCidr[];
  scenarios: ProfileScenario[];
}

/** `POST /api/v1/node/profiles` 请求体。 */
export interface NetworkProfileCreateRequest {
  name: string;
  scenario?: string | null;
  icon?: string | null;
  color?: string | null;
  networkName?: string | null;
  psk?: string | null;
  /** 留空 = 按网络身份自动派生虚拟网段。 */
  virtualIpv4?: string | null;
  /** 该网络的中继（随档案保存）。 */
  relays?: NodeConfigRelay[] | null;
  /** 初始 WSS 边缘房间地址（随档案保存）。 */
  edgeUrl?: string | null;
  /** 初始边缘模式（`official` / `custom`）。 */
  edgeMode?: 'official' | 'custom' | null;
  /** 初始固定连接 IP 模式（`autoDns` / `officialAuto` / `custom`）。 */
  edgeConnectIpMode?: 'autoDns' | 'officialAuto' | 'custom' | null;
  /** 初始固定连接 IP（手动边缘模式可选）。 */
  edgeConnectIp?: string | null;
  confirm: boolean;
}

/** `POST /api/v1/node/profiles/{id}/activate` 响应。 */
export interface NetworkProfileActivateResult {
  catalog: NetworkProfileCatalog;
  snapshot: NodeConfigSnapshot;
  apply: NodeConfigApplyInfo;
}

/** `PUT /api/v1/node/profiles/{id}` 请求体：编辑任意档案（未激活也可）。
 *  字段缺省 = 不变；`psk` 空白 = 保持原凭据。 */
export interface NetworkProfileUpdateRequest {
  name?: string;
  icon?: string;
  color?: string;
  networkName?: string;
  psk?: string;
  virtualIpv4?: string;
  virtualIpv4Auto?: boolean;
  edgeUrl?: string;
  edgeMode?: 'official' | 'custom';
  edgeConnectIpMode?: 'autoDns' | 'officialAuto' | 'custom';
  edgeConnectIp?: string;
  relays?: NodeConfigRelay[];
  seeds?: NodeConfigSeed[];
  confirm: boolean;
}

/** `PUT /api/v1/node/profiles/{id}` 响应：未激活档案编辑时 apply/snapshot 缺省。 */
export interface NetworkProfileUpdateResult {
  catalog: NetworkProfileCatalog;
  profile: NetworkProfile;
  apply?: NodeConfigApplyInfo | null;
  snapshot?: NodeConfigSnapshot | null;
}

/** 多网络实例状态（与 Rust `MultiInstanceStatus` 对齐）。 */
export type MultiInstanceState = 'starting' | 'running' | 'stopping' | 'stopped' | 'failed' | 'disabled';
export type MultiManagerState = 'running' | 'stopped' | 'failed';

export interface MultiInstanceStatus {
  id: string;
  label: string;
  configPath: string;
  networkName: string;
  virtualIpv4: string | null;
  state: MultiInstanceState;
  pid: number | null;
  error: string | null;
  startedAtMs: number | null;
  stoppedAtMs: number | null;
}

export interface MultiStatus {
  schema: number;
  manifest: string;
  managerPid: number;
  managerState: MultiManagerState;
  startedAtMs: number;
  updatedAtMs: number;
  instances: MultiInstanceStatus[];
  /** 最近一次清单热加载失败原因；成功或旧服务端不返回时为空。 */
  reloadError?: string;
}

/** 热添加实例请求；`config` 只能指向本机已存在的独立 node.toml。 */
export interface MultiAddRequest {
  id: string;
  name?: string;
  config: string;
  confirm: true;
}

/** 启用多网并发时可选的一份网络档案（不含入网凭据）。 */
export interface MultiSetupProfile {
  id: string;
  name: string;
  networkName: string;
  virtualIpv4: string;
  virtualIpv4Auto: boolean;
  selectable: boolean;
  note?: string;
}

/** `GET /api/v1/multi/setup`：单网卡启用多网并发的本地配置事实。 */
export interface MultiSetupView {
  managed: boolean;
  configPath: string;
  manifestPath: string;
  currentNetworkName: string;
  currentVirtualIpv4?: string;
  currentVirtualIpv4Auto: boolean;
  blockers: string[];
  profiles: MultiSetupProfile[];
}

export interface MultiSetupResult {
  enabled: boolean;
  restartRequired: boolean;
  manifestPath: string;
  instanceIds: string[];
  message: string;
}

/** `POST /api/v1/node/join` 响应（不回显邀请链接与 PSK）。 */
export interface NodeJoinResult {
  snapshot: NodeConfigSnapshot;
  apply: NodeConfigApplyInfo;
  networkName: string;
  seedCount: number;
  relayCount: number;
  edgeRoomCount?: number;
}

/**
 * 由当前配置生成的入网邀请链接。
 *
 * 安全边界：`uri` 的载荷内含网络 PSK，等价于入网凭据；只在用户显式确认后请求，
 * 不写入 localStorage，也不进入日志。
 */
export interface NodeInvite {
  uri: string;
  networkName: string;
  blindRelayCount: number;
  seedCount: number;
  /** WSS 边缘房间数（0 或 1）。 */
  edgeRoomCount?: number;
  /** 邀请链接携带的 WSS 边缘房间地址（非敏感）。 */
  edgeUrl?: string | null;
  /** 官方默认盲中继模式标记（`official`）。 */
  edgeMode?: 'official' | null;
  /** 过期时间（epoch 毫秒）；`null` 表示永久有效。 */
  expiresAtMs: number | null;
  /** 带会话账本的节点会返回 ID；旧链接没有此字段。 */
  sessionId?: string | null;
  /** 面向用户的安全提示；不包含凭据。 */
  warning: string;
}

/** `POST /api/v1/node/config/validate` 与 `PUT /api/v1/node/config` 的请求体。 */
export interface NodeConfigUpdate {
  networkName: string;
  nodeAlias?: string | null;
  listen: string;
  /** 可选节点 TCP 监听地址；空字符串表示关闭。 */
  tcpListen?: string | null;
  virtualIpv4?: string | null;
  /** N1：自动派生开关；缺省保持原值。 */
  virtualIpv4Auto?: boolean | null;
  virtualIpv6?: string | null;
  seeds: NodeConfigSeed[];
  /** N1：中继列表；缺省保持原值，空数组表示清空。 */
  relays?: NodeConfigRelay[] | null;
  /** 写入时必须显式为 true。 */
  confirm: boolean;
  /** 只写字段：null / 缺省表示保持原 PSK。 */
  newPsk?: string | null;
  /** 隧道 MTU；缺省表示保持原值。 */
  mtu?: number | null;
  /** 端口映射协议；缺省表示保持原值。 */
  portMapping?: string | null;
  /** 端口映射租约秒数；缺省表示保持原值。 */
  portMappingLeaseSecs?: number | null;
  /** NAT-PMP / PCP 网关；空字符串表示清除。 */
  portMappingGateway?: string | null;
  /** 自托管控制面地址；空字符串表示清除。 */
  controlEndpoint?: string | null;
  /** 只写 enrollment 凭据；缺省表示保持原值。 */
  controlEnrollmentToken?: string | null;
  /** 只写非盲中继准入令牌；缺省保持原值，修改后需重启生效。 */
  relayToken?: string | null;
  /** N6：边缘房间地址；空字符串清除，缺省保持。 */
  edgeUrl?: string | null;
  /** N6：边缘固定连接 IP；空字符串清除，缺省保持。 */
  edgeConnectIp?: string | null;
  /** 边缘模式：`off` / `official` / `custom`；缺省按旧字段兼容推断。 */
  edgeMode?: 'off' | 'official' | 'custom' | null;
  /** 固定连接 IP 模式：`autoDns` / `officialAuto` / `custom`；缺省兼容推断。 */
  edgeConnectIpMode?: 'autoDns' | 'officialAuto' | 'custom' | null;
  /** P0-6：远端出口节点 ID；空字符串清除，缺省保持。 */
  exitNode?: string | null;
  /** P0-6：本机出口能力（off / direct / proxy）；空字符串等同 off，缺省保持。 */
  exitCapability?: string | null;
  /** 出口故障策略（closed / open）；空字符串清除，缺省保持。 */
  exitFailMode?: string | null;
  /** 代理出口入站地址 host:port；空字符串清除，缺省保持。 */
  exitProxyEndpoint?: string | null;
  /** 出口新授权默认字节配额（0 = 不限，写盘移除键）；缺省保持。 */
  exitQuotaBytes?: number | null;
  /** 出口新授权默认并发流配额（0 = 不限，写盘移除键）；缺省保持。 */
  exitQuotaFlows?: number | null;
  /** 静态导入子网/路由 CIDR 列表；空数组清空，缺省保持。 */
  staticRoutes?: string[] | null;
  /** 本机向 mesh 宣告的代理子网（仅 IPv4）；空数组清空，缺省保持。 */
  advertiseSubnets?: string[] | null;
  /** 网关模式：user-nat / kernel-nat；空字符串清除，缺省保持。 */
  gatewayMode?: string | null;
  /** user-nat 的 LAN 源地址；空字符串清除，缺省保持。 */
  gatewayLanIp?: string | null;
  /** kernel-nat 的 LAN 出接口；空字符串清除，缺省保持。 */
  gatewayLanInterface?: string | null;
  /** 云监测台自动上报开关；缺省保持。 */
  monitoringEnabled?: boolean | null;
  /** 云监测台上报地址；空字符串清除，缺省保持。 */
  monitoringEndpoint?: string | null;
  /** 只写字段：云监测台上报令牌；缺省保持，空字符串清除。 */
  monitoringToken?: string | null;
  /** 云监测上报周期（秒，5..=3600）；缺省保持。 */
  monitoringIntervalSecs?: number | null;
}

/** 单条配置校验错误。 */
export interface NodeConfigIssue {
  field: string;
  message: string;
}

/** 配置校验响应（无效配置仍为 HTTP 200，`valid=false`）。 */
export interface NodeConfigValidation {
  valid: boolean;
  errors: NodeConfigIssue[];
}

/** 一键配置配方状态；`guided` 表示已有独立入口，`planned` 必须置灰。 */
export type PresetStatus = 'supported' | 'guided' | 'planned';

/** `GET /api/v1/node/presets` 的服务端配方目录项。 */
export interface PresetCatalogItem {
  id: string;
  name: string;
  tagline: string;
  scenario: string;
  minutes: string;
  difficulty: string;
  icon: string;
  requires: string[];
  warnings: string[];
  status: PresetStatus;
  reason?: string | null;
  requiresRestart: boolean;
  phase: string;
}

/** `GET /api/v1/node/presets` 响应。 */
export interface NodePresetCatalog {
  presets: PresetCatalogItem[];
}

/** 配方字段差异；`from` 为空表示当前配置未显式设置。 */
export interface PresetChange {
  field: string;
  label: string;
  from?: string | null;
  to: string;
}

/** `POST /api/v1/node/presets/preview` 响应。 */
export interface PresetPreview {
  presetId: string;
  name: string;
  valid: boolean;
  errors: string[];
  changes: PresetChange[];
  warnings: string[];
  requiresRestart: boolean;
  revision: string;
  generatedAtMs: number;
}

/** `POST /api/v1/node/presets/apply` 响应。 */
export interface PresetApplyResult {
  presetId: string;
  name: string;
  snapshot: NodeConfigSnapshot;
  changes: PresetChange[];
  warnings: string[];
  requiresRestart: boolean;
  rollbackAvailable: boolean;
}

/** 体检检查项严重程度；`warning` / `error` 才算“问题”。 */
export type DoctorSeverity = 'ok' | 'info' | 'warning' | 'error';

/** 体检评级（服务端按分数推导，前端不得重算）。 */
export type DoctorGrade = 'excellent' | 'good' | 'fair' | 'poor' | 'critical';

/** 修复动作风险级别；只有 `low` 允许在体检页直接应用。 */
export type DoctorRisk = 'low' | 'medium' | 'high';

/** 修复动作类型；低风险白名单配置补丁、配方或运行态免重启优化，避免体检页变成第二套原始配置入口。 */
export type DoctorActionKind = 'apply_preset' | 'update_safe_config' | 'runtime_action';

/** 低风险白名单配置补丁（由服务端校验并原子写盘）。 */
export interface DoctorConfigPatch {
  listenDual?: boolean | null;
  portMapping?: string | null;
  mtu?: number | null;
  restoreDefaultStun?: boolean;
  pathHysteresisMs?: number | null;
  pathSwitchCooldownMs?: number | null;
}

/** 检查项建议的修复动作。 */
export interface DoctorAction {
  id: string;
  label: string;
  description: string;
  risk: DoctorRisk;
  kind: DoctorActionKind;
  presetId?: string | null;
  patch?: DoctorConfigPatch | null;
  runtimeOp?: string | null;
  requiresRestart: boolean;
}

/** 仅用户可操作的外部环境优化建议（硬件/网线/Wi-Fi/路由器/光猫/防火墙/中继），必须绑定实测证据。 */
export interface ManualRecommendation {
  id: string;
  category: string;
  priority: 'high' | 'medium' | 'low' | string;
  title: string;
  impact: string;
  evidence: string[];
  steps: string[];
}

/** 单个检查项；`evidence` 必须是真实探测或读取结果。 */
export interface DoctorCheck {
  id: string;
  category: string;
  title: string;
  severity: DoctorSeverity;
  summary: string;
  evidence: string[];
  suggestion?: string | null;
  actions: DoctorAction[];
}

/** 报告计数摘要。 */
export interface DoctorSummary {
  ok: number;
  info: number;
  warning: number;
  error: number;
}

/** 单项修复前后变化。 */
export interface DoctorCheckDelta {
  checkId: string;
  title: string;
  before: DoctorSeverity;
  after: DoctorSeverity;
  changed: boolean;
}

/** 修复前后对比。 */
export interface DoctorComparison {
  beforeReportId: string;
  beforeScore: number;
  afterScore: number;
  scoreDelta: number;
  improved: boolean;
  checks: DoctorCheckDelta[];
}

/** 报告里记录的已应用动作。 */
export interface DoctorAppliedAction {
  actionId: string;
  label: string;
  appliedAtMs: number;
  requiresRestart: boolean;
}

/** 共享体检报告；GUI 与 WebUI 读取同一份结构。 */
export interface DoctorReport {
  id: string;
  generatedAtMs: number;
  durationMs: number;
  score: number;
  grade: DoctorGrade;
  checks: DoctorCheck[];
  summary: DoctorSummary;
  platform: string;
  appVersion: string;
  nodeId?: string | null;
  networkName?: string | null;
  comparison?: DoctorComparison | null;
  appliedAction?: DoctorAppliedAction | null;
  manualRecommendations?: ManualRecommendation[];
  note: string;
}

/** `GET /api/v1/doctor/history` 响应。 */
export interface DoctorHistoryResponse {
  reports: DoctorReport[];
}

/** `POST /api/v1/doctor/apply-fix` 响应。 */
export interface DoctorFixResult {
  applied: boolean;
  action: DoctorAction;
  report: DoctorReport;
  comparison: DoctorComparison;
  requiresRestart: boolean;
  revision?: string | null;
  message: string;
}

/** `POST /api/v1/doctor/optimize` 响应（一键批量执行全部低风险优化并自动复测）。 */
export interface DoctorOptimizeResult {
  applied: DoctorAction[];
  skipped: string[];
  report: DoctorReport;
  comparison: DoctorComparison;
  requiresRestart: boolean;
  revision?: string | null;
  message: string;
}

/** 优化场景方案来源。 */
export type OptimizationProfileKind = 'builtin' | 'custom';

/** 声明式网络优化场景方案（仅白名单参数 + 受控运行态动作，不含任何密钥或脚本）。 */
export interface OptimizationProfile {
  id: string;
  name: string;
  description: string;
  scenario: string;
  kind: OptimizationProfileKind;
  risk: DoctorRisk;
  patch?: DoctorConfigPatch | null;
  presetId?: string | null;
  triggerRepunch: boolean;
  requiresRestart: boolean;
  active: boolean;
  createdAtMs: number;
  updatedAtMs: number;
  sourceReportId?: string | null;
}

/** `GET /api/v1/doctor/profiles` 响应。 */
export interface OptimizationProfileCatalog {
  profiles: OptimizationProfile[];
  currentPatch: DoctorConfigPatch;
}

/** `POST /api/v1/doctor/profiles` 请求体。 */
export interface OptimizationProfileSaveRequest {
  name: string;
  description?: string | null;
  scenario?: string | null;
  patch?: DoctorConfigPatch | null;
  triggerRepunch?: boolean;
  sourceReportId?: string | null;
}

/** `POST /api/v1/doctor/profiles/{id}/apply` 响应。 */
export interface OptimizationProfileApplyResult {
  profile: OptimizationProfile;
  report: DoctorReport;
  comparison?: DoctorComparison | null;
  requiresRestart: boolean;
  revision?: string | null;
  message: string;
}

/** 节点运行动作（`POST /api/v1/node/runtime`）。 */
/**智能体任务状态；每种失败都有独立状态，界面必须展示原因。 */
export type AgentTaskState =
  | 'queued'
  | 'awaiting_approval'
  | 'running'
  | 'done'
  | 'failed'
  | 'denied'
  | 'timeout'
  | 'cancelled'
  | 'offline';

/** 可调用工具（来自被调方的能力宣告）。 */
export interface AgentToolInfo {
  name: string;
  description: string;
  /** `read` / `write` / `execute` / `dangerous`。 */
  permission: string;
  requiresApproval: boolean;
}

/** 一台可调用设备。 */
export interface AgentDevice {
  nodeId: string;
  alias?: string | null;
  virtualIpv4?: string | null;
  online: boolean;
  pathTier?: string | null;
  rttMs?: number | null;
  tools: AgentToolInfo[];
  callable: boolean;
  reason?: string | null;
  running: number;
  queued: number;
  lastFailure?: string | null;
  /** E-1：目标节点上可发现的 Host 会话（元数据；不含 argv / 环境 / 令牌）。 */
  remoteSessions?: RemoteSessionInfo[];
}

/** E-1：远端会话摘要。 */
export interface RemoteSessionInfo {
  id: string;
  provider: string;
  state: string;
  interaction: string;
  workspace?: string | null;
  createdAtMs: number;
  attachable: boolean;
}

/** E-2：跨设备令牌签发结果。 */
export interface RemoteTokenView {
  token: string;
  sessionId: string;
  expiresInMs: number;
  permissions: string[];
}

/** 调度策略（只有 WebUI 可写）。 */
export interface AgentPolicy {
  maxConcurrent: number;
  timeoutMs: number;
  retries: number;
  rateLimitPerMin: number;
  dailyBudget: number;
  requireApprovalFor: string[];
  retention: number;
  /** D-2：排队等待并发槽位的最长时间（毫秒）；旧后端不返回时按 200000 处理。 */
  queueTimeoutMs?: number;
  allowedTools: string[];
  deniedTools: string[];
}

/** `GET /api/v1/agent/inventory` 响应。 */
export interface AgentInventory {
  selfAlias: string;
  selfNodeId: string;
  generatedAtMs: number;
  devices: AgentDevice[];
  onlineDevices: number;
  callableDevices: number;
  toolCount: number;
  policy: AgentPolicy;
  note: string;
}

/** F-1：体检单项。 */
export interface AgentHealthCheck {
  id: string;
  /** `ok` / `warn` / `fail`。 */
  status: string;
  title: string;
  detail: string;
  fix?: string;
}

/** F-1：`GET /api/v1/agent/health` 响应。 */
export interface AgentHealthReport {
  ok: boolean;
  generatedAtMs: number;
  checks: AgentHealthCheck[];
  note: string;
}

/** F-2：策略模拟请求。 */
export interface AgentPolicySimRequest {
  callerDevice: string;
  callerAgent?: string;
  target: string;
  action: string;
  targetKind?: string;
  params?: unknown;
}

/** F-2：策略模拟响应。 */
export interface AgentPolicySimResponse {
  policyActive: boolean;
  policyName?: string | null;
  /** `allow` / `deny` / `require-approval`。 */
  decision: string;
  reason: string;
  matchedRule?: {
    id: string;
    effect: string;
    requiresApproval: boolean;
    priority: number;
    target: string;
    action: string;
  } | null;
  candidates: number;
  comparedRules: number;
  defaultAction?: string | null;
  note: string;
}

/** F-6：单维度计数。 */
export interface AgentStatsBucket {
  calls: number;
  done: number;
  denied: number;
  failed: number;
  timed: number;
  totalDurationMs: number;
}

export interface AgentToolStats extends AgentStatsBucket {
  tool: string;
  avgDurationMs?: number | null;
}

export interface AgentCallerStats extends AgentStatsBucket {
  nodeId: string;
  alias: string;
  avgDurationMs?: number | null;
}

/** F-6：`GET /api/v1/agent/stats` 响应。 */
export interface AgentStats {
  window: string;
  generatedAtMs: number;
  scanned: number;
  matched: number;
  skippedLines: number;
  truncated: boolean;
  totals: AgentStatsBucket;
  avgDurationMs?: number | null;
  byTool: AgentToolStats[];
  byCaller: AgentCallerStats[];
  note: string;
}

/** F-4：时间线的一步。 */
export interface AgentCallStep {
  atMs: number;
  /** `bridge-forward` / `remote-execute` / `local-execute` / `pending-approval` / `denied`。 */
  role: string;
  nodeId: string;
  nodeAlias: string;
  tool: string;
  outcome: string;
  durationMs?: number;
  reason?: string;
}

/** F-4：`GET /api/v1/agent/calls/{callId}` 响应。 */
export interface AgentCallTimeline {
  callId: string;
  steps: AgentCallStep[];
  remoteIncluded: boolean;
  remoteError?: string;
  note: string;
}

/** G-5：一个已连接的 MCP 客户端（只读观测）。 */
export interface McpClientSession {
  key: string;
  /** `http` / `stdio` / `control-api`。 */
  transport: string;
  clientName?: string | null;
  clientVersion?: string | null;
  agent?: string | null;
  connectedAtMs: number;
  lastSeenAtMs: number;
  calls: number;
  listCalls: number;
}

/** G-5：`GET /api/v1/agent/mcp/clients` 响应。 */
export interface McpClientSessions {
  clients: McpClientSession[];
  note: string;
}

/** H-9：发现到的一个 MCP 客户端配置。 */
export interface McpDetectedClient {
  id: string;
  label: string;
  path?: string | null;
  exists: boolean;
  configured: boolean;
  injectable: boolean;
  /** `json_mcp_servers` / `json_opencode_mcp` / `toml_mcp_servers`。 */
  configFormat?: string;
  note?: string | null;
  error?: string | null;
}

/** H-9：`GET /api/v1/agent/mcp-clients` 响应。 */
export interface McpClientDiscovery {
  home: string;
  clients: McpDetectedClient[];
  note: string;
}

/** H-9：一键注入结果。 */
export interface McpInjectOutcome {
  /** `created` / `updated` / `unchanged`。 */
  outcome: string;
  path: string;
  backup?: string | null;
}

/** 一条任务。 */
export interface AgentTask {
  id: string;
  targetAlias: string;
  targetNodeId: string;
  tool: string;
  permission: string;
  argsSummary: string;
  state: AgentTaskState;
  createdAtMs: number;
  startedAtMs?: number | null;
  finishedAtMs?: number | null;
  timeoutMs: number;
  attempts: number;
  requiresApproval: boolean;
  resultSummary?: string | null;
  error?: string | null;
}

/** `GET /api/v1/agent/tasks` 响应。 */
export interface AgentTaskList {
  tasks: AgentTask[];
  usedToday: number;
  dailyBudget: number;
  note: string;
}

/** 任务动作。 */
export type AgentTaskActionName = 'approve' | 'deny' | 'cancel';

/** `POST /api/v1/agent/fuse` 响应。 */
export interface AgentFuseResult {
  ok: boolean;
  aborted: number;
  /** 已确认取消的活跃 MCP 远端调用数。 */
  mcpCallsAborted?: number;
}
export type NodeRuntimeAction = 'start' | 'stop' | 'restart';
/** 节点运行状态（`GET /api/v1/node/runtime`）。停止只暂停业务数据面，控制 API 保持在线。 */
export interface NodeRuntimeStatus {
  enabled: boolean;
  state: 'running' | 'paused' | 'restarting';
  supportsRestart: boolean;
  detail?: string | null;
}

/** 系统服务动作（`POST /api/v1/system/service`）。 */
export type ServiceAction = 'install' | 'uninstall' | 'start' | 'stop' | 'restart';

/** 系统服务状态；不包含服务凭据。 */
export interface ServiceStatus {
  supported: boolean;
  installed: boolean;
  running: boolean;
  mode: 'service' | 'foreground' | 'unknown';
  name: string;
  autoStart: boolean;
  detail?: string | null;
}

/** `GET /api/v1/system`：系统页安全信息，路径不含 Token 值。 */
export interface SystemInfo {
  version: string;
  configPath?: string | null;
  dataDir?: string | null;
  tokenPath?: string | null;
  logPath?: string | null;
  runtime: NodeRuntimeStatus;
  service: ServiceStatus;
}

/** 服务控制结果。 */
export interface ServiceActionResult {
  accepted: boolean;
  message: string;
  state: ServiceStatus;
}

/** `GET /api/v1/logs`：服务日志尾部（已脱敏、有界）。 */
export interface LogTail {
  path?: string | null;
  lines: string[];
  lineCount: number;
  truncated: boolean;
  sizeBytes: number;
  updatedAtMs?: number | null;
  note: string;
}

/** `GET /api/v1/logs/level`：当前日志级别与可写性。 */
export interface LogLevelView {
  level?: string | null;
  writable: boolean;
  note: string;
}

/**
 * `POST /api/v1/diag/export` 请求体。
 *
 * 两个上限都可选；省略时沿用 CLI `mobihop diag export` 的默认值
 * （`--log-lines 400` / `--event-lines 4000`），后端再夹到 1..=200000。
 */
export interface DiagExportRequest {
  logLines?: number;
  eventLines?: number;
}

/**
 * `POST /api/v1/diag/export` 的响应。
 *
 * 响应体是**未压缩 ustar 的 tar 字节**（`application/x-tar`），不是 JSON；
 * 这里的元信息来自响应头 `Content-Disposition` 与字节长度，供界面显示文件名与体积。
 */
export interface DiagExportInfo {
  /** 服务端生成的文件名（仅 ASCII 安全字符）。 */
  fileName: string;
  /** 包体字节数。 */
  bytes: number;
  /** 包内文件节名（含 `manifest.json` / `meta.json`）。 */
  sections: string[];
}

/** 出口授权视图。 */
export interface ExitGrantView {
  node: string;
  instanceId: string;
  capability: string;
  bytesLimit: number;
  flowsLimit: number;
  grantedAtMs: number;
  expiresAtMs?: number | null;
  usedBytes: number;
  usedFlows: number;
}

/** `POST /api/v1/tunnel/exit/grants` 请求体。省略项沿用本机出口策略的默认值。 */
export interface ExitGrantRequest {
  node: string;
  capability?: string | null;
  bytesLimit?: number | null;
  flowsLimit?: number | null;
  ttlSecs?: number | null;
}

/** 本机出口能力状态。 */
export interface ExitStatusView {
  instanceId: string;
  capability: string;
  failMode: string;
  proxyEndpoint?: string | null;
  proxyHealthy: boolean;
  grants: ExitGrantView[];
  allowedPackets: number;
  deniedPackets: number;
  bytesServed: number;
}

/** `GET /api/v1/tunnel/status`：统一隧道与出口状态（只读）。 */
export interface TunnelStatusView {
  unified: boolean;
  instanceId: string;
  meshCidrs: string[];
  bypassCidrs: string[];
  localCidrs: string[];
  proxyCidrs: string[];
  authorizedSubnets: string[];
  exitNode?: string | null;
  dnsEgress: string;
  mtu: number;
  mss: number;
  classes: Record<string, number>;
  drops: Record<string, number>;
  exit?: ExitStatusView | null;
  proxyBridge?: string | null;
}

/** 能力状态（与 Rust `CapabilityStatus` 对齐）。 */
export type CapabilityStatus = 'supported' | 'partial' | 'planned' | 'unsupported' | 'verify';

/** 能力适用的界面。 */
export type CapabilitySurface = 'webui' | 'gui' | 'cli' | 'plugin';

/** 单个能力的契约描述。 */
export interface CapabilityFeature {
  /** 面向用户的能力名称。 */
  label: string;
  /** 能力状态。 */
  status: CapabilityStatus;
  /** 当前能力边界说明。 */
  summary: string;
  /** 未实现 / 不提供时的原因。 */
  reason?: string | null;
  /** 计划阶段。 */
  phase?: string | null;
  /** 是否允许写入；false 时所有写操作必须置灰。 */
  writable: boolean;
  /** 适用界面；空数组表示两个界面都不展示。 */
  surfaces: CapabilitySurface[];
}

/** `GET /api/v1/capabilities` 响应。 */
export interface CapabilitiesResponse {
  /** 控制 API 标识。 */
  api: string;
  /** 能力清单 schema 版本。 */
  schemaVersion: number;
  /** 控制面版本号。 */
  version: string;
  /** 控制面运行平台（如 `windows` / `linux` / `macos` / `android`）。 */
  platform?: string;
  /** 能力 ID → 描述。 */
  features: Record<string, CapabilityFeature>;
}

/** 沙箱白名单条目。 */
export interface SandboxAllowedDir {
  /** 允许远端智能体访问的本地绝对路径。 */
  path: string;
  /** 访问模式：只读或读写（Rust 侧严格校验）。 */
  mode: SandboxDirMode;
}

/** 沙箱配置体（`GET`/`PUT /api/v1/agent/sandbox`）。 */
export interface SandboxConfig {
  /** 允许远端智能体读写的本地目录白名单。 */
  allowedDirs: SandboxAllowedDir[];
  /** 命令过滤黑名单（命中即拒绝执行）。 */
  blockedCommands: string[];
  /**
   * B-5：命令只读模式（`null` / 缺省 = 保持当前值）。
   *
   * 只读模式下只允许不产生副作用的命令族；关闭后仍需显式白名单才会执行 `shell_exec`。
   */
  commandReadOnly?: boolean | null;
  /** B-5：显式命令白名单（`null` / 缺省 = 保持当前值）。 */
  commandAllowList?: string[] | null;
  /**
   * B-6：允许调用本机智能体工具的来源 NodeId（十六进制）。
   *
   * `null` / 缺省 = 保持当前值；**空数组 = 拒绝一切远端调用**（零信任默认）。
   */
  allowedCallers?: string[] | null;
  /** B-1：本机有效别名（工具前缀与授权策略 target 前缀共用；只读）。 */
  selfAlias?: string;
  /** B-7：本机当前对外宣告的工具名（只读）。 */
  advertisedTools?: string[];
  /** B-7：宣告来自显式 `agent_capabilities` 配置（否则为自动宣告内置四件套）。 */
  capabilitiesExplicit?: boolean;
  /** B-7：显式宣告内置四件套（`null` / 缺省 = 不改）。 */
  advertiseBuiltinTools?: boolean | null;
}

/** 全网汇聚的联邦工具条目。 */
/** 工具参数的 JSON Schema 子集（用于控制台生成结构化表单）。 */
export interface AgentToolJsonSchema {
  type?: string;
  description?: string;
  properties?: Record<string, AgentToolJsonSchema>;
  required?: string[];
  minimum?: number;
  maximum?: number;
  default?: unknown;
  enum?: unknown[];
}

export interface FederatedTool {
  /** 工具所属节点的别名。 */
  nodeAlias: string;
  /** 工具名（不含 `<nodeAlias>__` 前缀）。 */
  toolName: string;
  /** 工具简述。 */
  description: string;
  /** 权限级别，例如 `read-only` / `read-write` / `execute`。 */
  permission: string;
  /** 工具参数 JSON Schema。 */
  inputSchema?: AgentToolJsonSchema;
}

/** `GET /api/v1/agent/tools` 响应体。 */
export interface AgentToolsResponse {
  tools: FederatedTool[];
  /** 后端说明（H1 接入工具聚合前为空列表）。 */
  note?: string;
}

/** 支持一键生成 MCP 配置的主流智能体客户端。 */
export type McpClient =
  | 'claude-code'
  | 'cursor'
  | 'windsurf'
  | 'cline'
  | 'opencode'
  | 'codex'
  | 'gemini-cli'
  | 'qwen-code';

/** `GET /api/v1/agent/mcp-config?client=...` 响应体。 */
export interface McpConfigResponse {
  /** 可直接粘贴到客户端的配置文件片段。 */
  config: string;
  /** 配置格式标识，例如 `json` / `toml` / `yaml`。 */
  format: string;
  /** 片段不完整时的说明（例如节点未暴露配置路径）。 */
  note?: string;
}

/** 路由类型：`host` 表示单主机，`subnet` 表示 CIDR 子网代理。 */
export type RouteKind = 'host' | 'subnet';

/** 一条路由条目。 */
export interface RouteEntry {
  /** 路由前缀（CIDR 或主机地址/掩码）。 */
  prefix: string;
  /** 目标节点 ID。 */
  nodeId: string;
  /**
   * 下一跳节点 ID（经中继时存在；Rust 侧 `Option<String>` 可能为 `null`）。
   */
  nextHop?: string | null;
  /** 路由种类。 */
  kind: RouteKind;
  /** 只有控制台添加的条目可删；旧节点不声明来源时按只读展示。 */
  source?: 'local' | 'learned' | 'saved';
  /** 该条目是否真正参与本机 Mesh LPM 转发（缺省按 true 兼容旧后端）。 */
  effective?: boolean;
  /** 不生效时被谁覆盖（当前为 `learned`）。 */
  shadowedBy?: string | null;
}

/** `GET /api/v1/routes` 响应体。 */
export interface RoutesResponse {
  routes: RouteEntry[];
  /** 动态路由持久层读取失败等非致命告警（学习路由仍照常返回）。 */
  warnings?: string[];
}

/**
 * `POST /api/v1/routes` 请求体。
 *
 * Rust 侧 `RouteRequest` 只有 `prefix` 与 `nodeId` 两个字段（`kind` 由后端固定为 `subnet`）。
 */
export interface RouteCreateRequest {
  prefix: string;
  nodeId: string;
}

/** Rust 侧写操作（新增 / 删除路由）的统一响应体。 */
export interface RouteMutationResponse {
  ok: boolean;
  persisted?: boolean;
  applied?: boolean;
  effective?: boolean;
  shadowedBy?: string | null;
  note?: string;
}

/**
 * 熔断响应（`POST /api/v1/agent/fuse`）。
 *
 * ⚠️ H1 之前后端没有真实跨机任务执行器，会如实返回 `aborted: 0`（不伪造）。
 */
export interface FuseResponse {
  ok: boolean;
  /** 已中止的任务数。 */
  aborted: number;
}

/* ------------------------------------------------------------------ */
/* WebSocket 事件                                                       */
/* ------------------------------------------------------------------ */

/**
 * 实时吞吐与在线节点统计（1 秒粒度推送）。
 *
 * P3.3 新增的「连接质量」字段全部为**可选**（`serde default`）：
 * 旧后端 / 演示模式 / 未打通时这些字段不存在或为 `null`，前端必须**优雅降级**
 * 为「暂无实测数据」，**绝不编造假数字**。既有 txBps/rxBps/peersUp/peersDown 不变。
 */
export interface WsStatsEvent {
  type: 'stats';
  /** 上行速率（bit/s）。 */
  txBps: number;
  /** 下行速率（bit/s）。 */
  rxBps: number;
  /** 在线节点数。 */
  peersUp: number;
  /** 离线节点数。 */
  peersDown: number;
  /** 主动 STUN 探测判定的 NAT 类型（真实探测值，优先于声明值）。 */
  natTypeDetected?: string | null;
  /** 配置声明的 NAT 类型（仅声明，作为对照）。 */
  natTypeDeclared?: string | null;
  /** 当前路径档位。 */
  pathTier?: 'direct' | 'peer-relay' | 'relay' | 'unknown';
  /** 平均往返时延（毫秒，实测值）。 */
  rttMs?: number | null;
  /** 平均丢包率（0..1，实测值）。 */
  lossRate?: number | null;
  /** 当前使用的中继名（若有）。 */
  relayName?: string | null;
  /** U-26/U-32：盲中继房间限速的等效上限（Mbps）；未经盲中继或旧中继为 null。 */
  relayLimitMbps?: number | null;
  /** T1：按对端 NodeId 拆分的实时上行/下行速率（bit/s）；旧后端或无样本时缺省。 */
  peerRates?: Record<string, { txBps: number; rxBps: number }>;
}

/** 跨机智能体调用事件（审计流）。 */
export interface WsAgentCallEvent {
  type: 'agentCall';
  /** 调用方节点别名。 */
  nodeAlias: string;
  /** 被调用的工具名。 */
  toolName: string;
  /** 参数摘要（脱敏后）。 */
  argsSummary: string;
  /** 事件时间戳（epoch 毫秒）。 */
  atMs: number;
  /** 调用状态。 */
  state: 'running' | 'done' | 'denied';
}

/** 高危命令审批请求。 */
export interface WsApprovalEvent {
  type: 'approval';
  /** 审批请求 ID。 */
  requestId: string;
  /** 发起方节点别名。 */
  nodeAlias: string;
  /** 待执行命令。 */
  command: string;
  /** 事件时间戳（epoch 毫秒）。 */
  atMs: number;
  /**
   * 审批状态：`pending` / `approved` / `denied`。
   *
   * 后端 A-7 起对「决定」也发同一类型事件；旧服务端不发该字段 ⇒ 归一化为 `pending`。
   */
  state: 'pending' | 'approved' | 'denied';
}

/** 节点上下线状态变更。 */
export interface WsPeerStateEvent {
  type: 'peerState';
  /** 节点 ID。 */
  nodeId: string;
  /** 是否在线。 */
  up: boolean;
}

/**
 * 插件生命周期事件（Phase B-2）。
 *
 * 契约：`{"type":"plugin","action":"install|enable|disable|upgrade|remove|revoke",
 * "pluginId":"…","version":"…","state":"enabled","trust":"signed","atMs":42}`。
 * 插件中心据此实时刷新，不必轮询。
 */
export interface WsPluginEvent {
  type: 'plugin';
  /** 动作：install / upgrade / enable / disable / remove / revoke（后端字符串，未知值原样保留）。 */
  action: string;
  pluginId: string;
  version: string;
  /** 变更后的 registry 状态。 */
  state: string;
  /** 变更后的信任级别。 */
  trust: string;
  /** 事件时间戳（epoch 毫秒）。 */
  atMs: number;
}

/** 服务端推送事件联合类型。 */
export type WsEvent =
  | WsStatsEvent
  | WsAgentCallEvent
  | WsApprovalEvent
  | WsPeerStateEvent
  | WsPluginEvent;

/* ------------------------------------------------------------------ */
/* 前端内部使用的视图模型（由 API 数据派生，非后端契约）                 */
/* ------------------------------------------------------------------ */

/** 拓扑图节点的布局坐标（SVG viewBox 坐标）。 */
export interface TopologyNode {
  peer: PeerInfo;
  x: number;
  y: number;
  /** 是否为本机节点。 */
  isLocal: boolean;
}

/**
 * 沙箱审计日志条目。
 *
 * 契约（`server.rs` 的桥接分支映射 `mobihop-agent/src/audit.rs::AuditEntry`；
 * 旧 `model.rs::AuditEntry` 分支只有基础字段）：
 * `{ atMs, nodeAlias, toolName, summary, outcome }`，以及可选
 * `{ callerNodeId, reason, callId, sessionId, durationMs }`。
 * - `summary`：参数摘要 / 命令摘要；
 * - `outcome`：裁决结果 —— `allowed` / `denied` / `done` / `pending-approval` / `error`；
 * - `callId`：Host 请求 ID 或智能体请求 ID，用于跨设备调用链；
 * - `durationMs`：节点侧处理耗时，仅用于排障，不纳入审计哈希链，也不含网络 RTT。
 */
/** 调用主体（与后端统一 Principal 契约一致）。 */
export interface AuditPrincipal {
  kind: string;
  id: string;
  deviceId?: string | null;
}

export interface AuditEntry {
  /** 事件时间戳（epoch 毫秒）。 */
  atMs: number;
  /** 发起方节点 ID（可选；旧服务端不返回）。 */
  callerNodeId?: string;
  /** 统一调用主体（可选；旧审计条目没有）。 */
  principal?: AuditPrincipal | null;
  /** 发起方节点别名。 */
  nodeAlias: string;
  /** 工具名或命令名。 */
  toolName: string;
  /** 摘要（参数摘要 / 命令摘要）。 */
  summary: string;
  /** 裁决结果。 */
  outcome: AuditOutcome;
  /** 拒绝 / 出错原因（可选）。 */
  reason?: string | null;
  /** 调用链 ID：Host 请求 ID /智能体请求 ID（可选）。 */
  callId?: string | null;
  /** 关联会话 ID（可选）。 */
  sessionId?: string | null;
  /** 调用耗时（毫秒，可选；不纳入哈希链）。 */
  durationMs?: number | null;
}

/** 审计裁决结果。 */
export type AuditOutcome =
  | 'allowed'
  | 'denied'
  | 'done'
  | 'pending-approval'
  | 'error'
  | 'forwarded';

/** `GET /api/v1/agent/audit` 响应体。 */
export interface AuditLogResponse {
  entries: AuditEntry[];
}

/**
 * STUN 穿透测试结果。
 *
 * 契约（`crates/mhop-rpc/src/model.rs::StunProbeResponse`）：
 * `{ ok, reflectedAddr, stunServer, elapsedMs }`
 *
 * ⚠️ 当前控制 API **不伪造**反射地址：真实反射地址需由数据面 STUN-lite 产生，
 * 因此在打洞运行时未启用时后端会返回 `ok: false` 且 `reflectedAddr: null`。
 */
export interface StunProbeResult {
  /** 本轮至少有一台映射服务器回包；不代表已与其他设备建立直连。 */
  ok: boolean;
  /** 反射地址（公网 IP:端口）；可能为 `null`。 */
  reflectedAddr?: string | null;
  /** 使用的 STUN 服务器；可能为 `null`。 */
  stunServer?: string | null;
  /** 耗时（毫秒）。 */
  elapsedMs: number;
  /** 新版节点提供本次探测的证据；旧版端点只有占位响应。 */
  measurement?: { state: string; natType?: string | null; serversOk: number; serversTotal: number; mappedVariants: number; observed: string[] } | null;
  note?: string | null;
}

/** 传输协议开关状态。 */
export interface TransportToggles {
  udp: boolean;
  quic: boolean;
  ws: boolean;
}

/**
 * Phase C：降级 / 回切判据（`/api/v1/transport/policy`）。
 *
 * 与后端 `mhop_rpc::policy::TransportThresholds` 一一对应；`defaults=false`
 * 表示本机调过参，展示时必须标明「不是默认值」。
 */
export interface TransportThresholds {
  lossBad: number;
  rttBadMs: number;
  lossGood: number;
  rttGoodMs: number;
  consecutiveBad: number;
  consecutiveGood: number;
  cooldownTicks: number;
}

/**
 * 一次传输档位切换的结构化证据。
 *
 * `samples=0` + `loss=null` 表示链路层跃迁（缺失重建 / 入站采纳），没有本机
 * 实测质量，界面必须如实写“无质量样本”，不得用上一轮数据补齐。
 */
export interface TransportSwitch {
  atMs: number;
  from: 'udp' | 'wss' | string;
  to: 'udp' | 'wss' | string;
  /** `policy_degrade` / `policy_recover` / `link_rebuild` / `link_initial` /
   * `wss_adopted` / `udp_restored`。 */
  code: string;
  detail: string;
  loss: number | null;
  samples: number;
  rttMs: number | null;
  badWindows: number;
  goodWindows: number;
  cooldownTicks: number;
  generation: number;
  thresholds: TransportThresholds;
  elapsedMs: number | null;
}

/** 单个邻居的传输档位（实测，不是配置声明）。 */
export interface PeerTransportState {
  peer: string;
  transport: 'udp' | 'wss' | string;
  reason: string | null;
  sinceMs: number | null;
  loss: number | null;
  samples: number;
  rttMs: number | null;
  badWindows: number;
  goodWindows: number;
  cooldownTicks: number;
  /** 链路当前是否缺失（控制器正在重建；`transport` 是最后一次生效档位）。 */
  linkMissing: boolean;
  lastSwitch: TransportSwitch | null;
  /** 最新在前，后端最多保留 8 条。 */
  switchHistory: TransportSwitch[];
  /** 最近一次切换失败的原因；失败不算切换。 */
  lastError: string | null;
  lastErrorAtMs: number | null;
}

/** 路径层切换的附加证据（不含中继 Token / 凭据）。 */
export interface PathEvidence {
  relay: string | null;
  addr: string | null;
  candidate: string | null;
  dualEntry: boolean | null;
  hasDescriptor: boolean | null;
  configuredPeer: boolean | null;
}

/** 一次路径档位切换（直连 ⇄ 中继）。 */
export interface PathDecision {
  atMs: number;
  peer: string;
  from: 'direct' | 'relay' | string;
  to: 'direct' | 'relay' | string;
  /** `direct_link_lost` / `direct_egress_fallback` / `punch_upgrade`。 */
  code: string;
  detail: string;
  evidence: PathEvidence;
}

/** 传输策略快照。 */
export interface TransportPolicySnapshot {
  thresholds: TransportThresholds;
  defaults: boolean;
  generation: number;
  observeIntervalMs: number;
  note: string;
  peers: PeerTransportState[];
  /** 最近的路径层切换（最新在前，后端最多保留 32 条）。 */
  pathDecisions: PathDecision[];
}

/** 传输策略调参请求（整体替换或恢复默认）。 */
export interface TransportPolicyUpdate {
  thresholds?: TransportThresholds;
  reset?: boolean;
}

/* ------------------------------------------------------------------ */
/* Phase D：ACL 策略模拟与智能体审批                                    */
/* ------------------------------------------------------------------ */

/**
 * ACL 模拟请求。
 *
 * 契约：`POST /api/v1/acl/simulate`。用**本机已安装**的 ACL 做一次只读裁决，
 * 回答「这条流量会不会被阻断、被哪一条规则阻断」。
 */
export interface AclSimRequest {
  /** 对端 NodeId（16 位十六进制）；只影响按节点匹配的规则。 */
  sourceNode?: string;
  sourceIp: string;
  destIp: string;
  /** `tcp` / `udp` / `icmp` / `any` / `other`。 */
  protocol: string;
  destPort?: number;
  /** 对端签名描述符里的标签（按标签匹配的规则用）。 */
  sourceTags?: string[];
}

/** 命中规则的摘要（按 priority 升序的第几条）。 */
export interface AclSimMatch {
  index: number;
  priority: number;
  action: 'allow' | 'deny';
}

/** ACL 模拟结果。 */
export interface AclSimResponse {
  /** `false` = 未安装策略（数据面直通），此时 action 恒为 allow。 */
  installed: boolean;
  aclVersion: number | null;
  action: 'allow' | 'deny';
  reason: string;
  matchedRule: AclSimMatch | null;
  evaluatedRules: number;
  totalRules: number;
  defaultAction: 'allow' | 'deny' | null;
  note: string;
}

/** 审批记录状态。 */
export type ApprovalStateView =
  | 'pending'
  | 'approved'
  | 'denied'
  | 'expired'
  | 'consumed';

/**
 * 审批记录（安全视图：不含工具参数原文）。
 *
 * 契约：`GET /api/v1/agent/approvals` → `{ pending, total, approvals, policyActive, note }`。
 */
export interface ApprovalView {
  id: string;
  state: ApprovalStateView;
  /** `read` / `write` / `execute` / `admin` / `manage`。 */
  action: string;
  callerAgent: string;
  callerDevice: string;
  target: string;
  /** 调用参数的 SHA-256 摘要；不包含参数原文。 */
  paramsDigest?: string;
  requestedAtMs: number;
  expiresAtMs: number;
  reason?: string;
  decidedAtMs?: number;
  decidedBy?: string;
}

export interface ApprovalLeaseView {
  id: string;
  callerDevice: string;
  callerAgent?: string;
  target: string;
  action: string;
  grantedBy: string;
  grantedAtMs: number;
  expiresAtMs: number;
  reason?: string;
}

/** 审批列表。 */
export interface ApprovalList {
  pending: number;
  total: number;
  approvals: ApprovalView[];
  /** Phase 2：当前有效时效租约。 */
  leases?: ApprovalLeaseView[];
  policyActive: boolean;
  note: string;
}

/** Phase 2：三档组网信任模式。 */
export interface TrustModeOption {
  id: string;
  label: string;
  description: string;
}

export interface TrustView {
  mode: string;
  label: string;
  description: string;
  modes: TrustModeOption[];
  trustedDevices: string[];
  explicitAllowlist: string[];
  migratedFromLegacy: boolean;
  hasControlAnchor: boolean;
  editable: boolean;
  note: string;
}

export interface TrustUpdateRequest {
  mode: string;
  trustedDevices?: string[];
  explicitAllowlist?: string[];
}

/** Phase 2：本机数据面 ACL 管理。 */
export interface LocalAclRuleView {
  priority: number;
  action: string;
  src: string;
  dst: string;
  protocol: string;
  dstPort?: number | null;
  srcTags: string[];
}

export interface LocalAclRuleInput {
  priority?: number;
  action: string;
  src?: string | null;
  dst?: string | null;
  protocol: string;
  dstPort?: number | null;
  srcTags?: string[];
}

export interface LocalAclUpdateRequest {
  defaultAction: string;
  rules: LocalAclRuleInput[];
}

export interface LocalAclView {
  installed: boolean;
  source: string;
  editable: boolean;
  controlManaged: boolean;
  version?: number | null;
  defaultAction?: string | null;
  rules: LocalAclRuleView[];
  forbidAnyAllow: boolean;
  requireDefaultDeny: boolean;
  maxAllowRules?: number | null;
  note: string;
}

/** Phase 4：审计哈希链校验报告。 */
export interface AuditChainReport {
  entries: number;
  chained: number;
  legacy: number;
  ok: boolean;
  head: string;
  error?: string;
}

export interface AuditExportBundle {
  filename: string;
  auditLog: string;
  manifest: Record<string, unknown>;
}

/* ------------------------------------------------------------------ */
/* E-5：授权策略（agent-policy.json）                                   */
/* ------------------------------------------------------------------ */

/** 授权动作。 */
export type AuthAction = 'read' | 'write' | 'execute' | 'admin' | 'manage';
/** 规则效果。 */
export type AuthEffect = 'allow' | 'deny';
/** 无匹配规则时的默认动作。 */
export type AuthDefaultAction = 'allow' | 'deny';

/** 单条授权规则（Rust 侧 `PolicyRule`，snake_case 字段名原样透传）。 */
export interface AuthorizationRule {
  id: string;
  caller_agent?: string | null;
  caller_device?: string | null;
  target: string;
  action: AuthAction;
  effect: AuthEffect;
  requires_approval: boolean;
  required_tags: string[];
  priority: number;
}

/** 授权策略（Rust 侧 `AuthorizationPolicy`，字段为 snake_case）。 */
export interface AuthorizationPolicy {
  name: string;
  version: number;
  default_action: AuthDefaultAction;
  rules: AuthorizationRule[];
  require_dual_signature: boolean;
  allow_admin_without_approval: boolean;
}

/** E-5：`GET /api/v1/agent/authorization-policy` 响应。 */
export interface AuthorizationPolicyResponse {
  /** 策略是否已启用（没有 `agent-policy.json` 时为 false）。 */
  enabled: boolean;
  /** 当前策略；未启用时是一份**起始策略**（默认拒绝、无规则），不代表已生效。 */
  policy: AuthorizationPolicy | null;
  /** 是否可以在控制台创建首份策略。 */
  creatable?: boolean;
  /** 未启用时保存只写盘，必须重启节点才生效。 */
  restartRequired?: boolean;
  policyPath?: string | null;
}

/** E-5：`PUT /api/v1/agent/authorization-policy` 响应。 */
export interface AuthorizationPolicySaveResult {
  ok: boolean;
  policy: AuthorizationPolicy;
  /** 本次是否**创建**了首份策略（否则是热更新）。 */
  created?: boolean;
  /** 是否需要重启节点才生效（首份策略为 true）。 */
  restartRequired?: boolean;
  policyPath?: string | null;
}

/* ------------------------------------------------------------------ */
/* Phase 6：插件中心 / 沙箱 UI                                          */
/* ------------------------------------------------------------------ */

/** 插件 Registry 状态（Rust 侧 `PluginState` 的 kebab-case 序列化）。 */
export type PluginState = 'installed' | 'enabled' | 'disabled' | 'revoked';

/** 插件信任级别（未签名本地包 / 已验证签名）。 */
export type PluginTrust = 'unverified' | 'signed';

/** 插件包来源（`origin`），不是信任级别。 */
export type PluginOrigin = 'official' | 'third-party' | 'local' | 'npm';

/**
 * 插件中心列表项。
 *
 * 契约：`GET /api/v1/plugins` → `{ storeAvailable, plugins, note? }`。
 * 这里**不包含**包路径、包哈希或控制面 Token。
 */
export interface PluginSummary {
  id: string;
  name: string;
  version: string;
  description?: string | null;
  author?: string | null;
  pluginType: string;
  runtime: string;
  state: PluginState;
  trust: PluginTrust;
  /** 包来源：安装包内置 / 静态索引 / 本机安装。 */
  origin: PluginOrigin;
  /** Manifest 是否声明了 `[config]`；旧插件为 false，界面不得显示配置控件。 */
  hasConfig: boolean;
  hasUi: boolean;
  uiTitle?: string | null;
  /**
   * Manifest `[ui] window`：「打开界面」方式。
   * embedded=页内面板（缺省）/ standalone=独立宿主窗口 / both=独立优先、失败回退面板。
   * 旧后端与演示数据可能缺省，前端缺省按 embedded 处理。
   */
  windowMode?: 'embedded' | 'standalone' | 'both';
  requestedPermissions: string[];
  grantedPermissions: string[];
  /** 签名公钥指纹（minisign key id，16 位十六进制）；未签名时为 null。 */
  signatureKeyId?: string | null;
  /** Manifest supported_os 是否覆盖当前平台。 */
  platformSupported: boolean;
  /** 包内入口文件是否存在（native/wasm）。 */
  entrypointPresent: boolean;
  /** 当前进程是否承载该运行时类别。 */
  runtimeAttached: boolean;
  /** 运行状态：running / stopped / failed / unsupported / unknown。 */
  runtimeState: 'running' | 'stopped' | 'failed' | 'unsupported' | 'unknown';
  /** 运行状态的可行动说明。 */
  runtimeDetail?: string | null;
  /** 安装时间（毫秒）。 */
  installedAtMs: number;
  /** Manifest 是否声明支持「开机加载」（仅 native-companion 插件可声明）。 */
  bootLoadSupported?: boolean;
  /** 当前「开机加载」开关是否生效（仅 bootLoadSupported=true 时有意义）。 */
  bootLoadEnabled?: boolean;
}

/** 插件配置项允许的类型；新增类型必须同时升级 Manifest schemaVersion。 */
export type PluginConfigValue = string | number | boolean;

/** `type` 的取值。 */
export type PluginConfigItemType = 'enum' | 'boolean' | 'string' | 'number';

/** Manifest `[config].items[]` 的公开视图（camelCase）。 */
export interface PluginConfigItem {
  key: string;
  type: PluginConfigItemType;
  title?: string | null;
  description?: string | null;
  /** 仅 enum 出现；其他类型省略。 */
  options?: string[] | null;
  default: PluginConfigValue;
  minLength?: number | null;
  maxLength?: number | null;
  min?: number | null;
  max?: number | null;
  /** 内部配置项：值仍在 snapshot.values，但通用界面不展示、不编辑。 */
  hidden?: boolean;
}

/** `GET/PUT /api/v1/plugins/{id}/config` 响应。 */
export interface PluginConfigSnapshot {
  pluginId: string;
  schemaVersion: number;
  items: PluginConfigItem[];
  /** 已按 Manifest 默认值补齐的有效值。 */
  values: Record<string, PluginConfigValue>;
  /** 读取时发现并忽略的未知键 / 失效值；界面必须展示，不能静默丢弃。 */
  warnings: string[];
}

/** `GET /api/v1/plugins` 响应。 */
export interface PluginListResponse {
  storeAvailable: boolean;
  plugins: PluginSummary[];
  /** 未接入 PluginStore 时的说明。 */
  note?: string;
}

/** 内置插件目录中的一条（`GET /api/v1/plugins/catalog`）。 */
export interface PluginCatalogItem {
  id: string;
  name: string;
  version: string;
  description?: string | null;
  publisher?: string | null;
  pluginType: string;
  runtime: string;
  permissions: string[];
  /** 索引声明的平台（用于显示"只支持 Windows"）。 */
  platforms: string[];
  /** 当前控制面平台标识。 */
  platform: string;
  platformSupported: boolean;
  packageSha256?: string | null;
  packageSizeBytes: number;
  /** 未签名包在启用时仍需显式放行；目录不宣称已信任。 */
  unsigned: boolean;
  signatureKeyId?: string | null;
  installedVersion?: string | null;
  installedState?: PluginState | null;
  /** `install` / `upgrade` / `current` / `downgrade` / `unsupported`。 */
  action: 'install' | 'upgrade' | 'current' | 'downgrade' | 'unsupported';
}

/** `GET /api/v1/plugins/catalog` 响应。 */
export interface PluginCatalogResponse {
  catalogAvailable: boolean;
  source: 'bundled' | 'none';
  entries: PluginCatalogItem[];
  note?: string;
}

/** 版本历史项（`GET /api/v1/plugins/{id}`）。 */
export interface PluginHistoryItem {
  version: string;
  packageHash: string;
  trust: PluginTrust;
  installedAtMs: number;
}

/** `GET /api/v1/plugins/{id}` 详情（不含包路径）。 */
export interface PluginDetailResponse {
  plugin: PluginSummary;
  entrypoint?: string | null;
  packageHash: string;
  supportedOs: string[];
  history: PluginHistoryItem[];
}

/** 一条生命周期审计记录。 */
export interface PluginAuditItem {
  tsMs: number;
  event: string;
  pluginId: string;
  version: string;
  state: string;
  trust: string;
}

/** `GET /api/v1/plugins/audit` 响应（新→旧）。 */
export interface PluginAuditResponse {
  entries: PluginAuditItem[];
  total: number;
}

/** `POST /api/v1/plugins/enforce` 响应。 */
export interface PluginEnforceResponse {
  revoked: string[];
  skipped: string[];
}

/** 本地可信公钥库中的一把公钥（`GET /api/v1/plugins/trust`）。 */
export interface PluginTrustedKey {
  keyId: string;
  publicKey: string;
  name: string;
  addedAtMs: number;
  revoked: boolean;
  revokedAtMs: number;
}

/** 被点名的插件包构建。 */
export interface PluginRevokedPackage {
  packageHash: string;
  reason: string;
  revokedAtMs: number;
}

/** 插件信任链只读快照；读取失败由 HTTP 503 表示，不伪装成空库。 */
export interface PluginTrustResponse {
  storeAvailable: boolean;
  keys: PluginTrustedKey[];
  revokedPackages: PluginRevokedPackage[];
  note?: string;
}

/** 安装 / 升级 / 启用 / 停用 / 授权变更的响应。 */
export interface PluginMutationResult {
  plugin: PluginSummary;
  /** 服务端提示（未签名警示、签名 key id、被跳过的项等）。 */
  warnings: string[];
}

/** 索引本地化文案（索引 v2）。 */
export interface PluginLocalizedText {
  en: string;
  'zh-CN': string;
}

/** 插件市场索引中的一个发布（v2；v1 旧索引字段较少的由后端补默认值）。 */
export interface PluginIndexEntry {
  id: string;
  name: string;
  version: string;
  description: string;
  publisher: string;
  homepage: string;
  permissions: string[];
  /** bundle 来源的下载地址；npm 来源为空字符串。 */
  packageUrl: string;
  /** bundle 来源的 SHA-256；npm 来源为空字符串（改用 integrity）。 */
  packageSha256: string;
  category?: string | null;
  runtime?: string | null;
  platforms: string[];
  tags: string[];
  descriptionI18n?: PluginLocalizedText | null;
  npm?: { package: string } | null;
  official: boolean;
  signatureKeyId?: string | null;
  action: 'install' | 'upgrade' | 'current' | 'downgrade';
  installedVersion?: string | null;
}

/** `GET /api/v1/plugins/npm/resolve` 响应：安装前预览，仍然不会写入插件仓库。 */
export interface PluginNpmPlatformPackage {
  package: string;
  version: string;
  integrity: string;
  tarball: string;
}

export interface PluginNpmPreview {
  spec: string;
  registry: string;
  package: string;
  version: string;
  tarball: string;
  integrity: string;
  id: string;
  name: string;
  description: string;
  publisher: string;
  homepage: string;
  permissions: string[];
  runtime: string;
  platforms: string[];
  currentPlatform: string;
  platformSupported: boolean;
  minMobihopVersion: string;
  compatible: boolean;
  action: 'install' | 'upgrade' | 'current' | 'downgrade';
  installedVersion?: string | null;
  signatureKeyId?: string | null;
  /** `signed` / `unsigned` / `untrusted-key` / `revoked` / `invalid`。 */
  trust: string;
  trustDetail?: string | null;
  platformPackages: PluginNpmPlatformPackage[];
}

/** `POST /api/v1/plugins/install-from-npm` 请求。 */
export interface PluginNpmInstallRequest {
  spec: string;
  registry?: string;
  /** 审阅过的 SRI；与服务端当前解析结果不一致时返回 409，防 TOCTOU。 */
  expectedIntegrity: string;
}

/** `GET /api/v1/plugin-index?url=...` 响应。 */
export interface PluginIndexResponse {
  source: string;
  name: string;
  plugins: PluginIndexEntry[];
}

/** 从索引安装/升级的请求。 */
export interface PluginIndexInstallRequest {
  sourceUrl: string;
  pluginId: string;
  version?: string;
  expectedPackageSha256?: string;
}

/** `POST /api/v1/plugins/{id}/ui-session` 响应：短期 capability。 */
export interface PluginUiSession {
  session: string;
  url: string;
  expiresAtMs: number;
}

/** 插件 iframe 只允许的 JSON-RPC 请求形状。 */
export interface PluginRpcRequest {
  jsonrpc: '2.0';
  id: string | number;
  method: 'host.call';
  params: {
    api: string;
    args?: unknown;
  };
}

/** 服务端返回的 JSON-RPC 错误。 */
export interface PluginRpcError {
  code: number;
  message: string;
}

/** 服务端返回的 JSON-RPC 响应。 */
export interface PluginRpcResponse {
  jsonrpc: '2.0';
  id: string | number;
  result?: unknown;
  error?: PluginRpcError;
}

/**
 * Phase B：结构化事件类别（与后端 `EventKind` 的 snake_case 序列化一致）。
 *
 * UI 只采样这些类别；后端新增类别时旧前端会忽略，不会崩。
 */
export type ObservabilityEventKind =
  | 'peer_up'
  | 'peer_down'
  | 'transport_degraded'
  | 'transport_recovered'
  | 'relay_healed'
  | 'doctor'
  | 'config'
  | 'node'
  | 'agent'
  | 'plugin'
  | 'wake';

/** 单条事件（`GET /api/v1/events`）。 */
export interface ObservabilityEvent {
  /** 进程内单调序号（重启后接续文件最大值）。 */
  seq: number;
  tsMs: number;
  kind: ObservabilityEventKind;
  severity: 'info' | 'warn' | 'error';
  /** 相关对端 NodeId（十六进制）；与对端无关时缺省。 */
  peer?: string;
  /**
   * 发出事件的网络实例 id。单节点模式缺省；多网络模式下每个实例各写自己的
   * events.jsonl，值等于清单里的实例 id。
   */
  instanceId?: string;
  message: string;
  /** 结构化补充（JSON 字符串，如 `{"tier":"wss"}`）。 */
  detail?: string;
}

/** 事件查询结果。 */
export interface EventsResponse {
  /** 最新的事件在最后。 */
  events: ObservabilityEvent[];
  /** 进程启动以来的总数（含已溢出）。 */
  total: number;
  /** 环形缓冲溢出丢弃数。 */
  dropped: number;
  capacity: number;
  /** 请求里无法识别的类别（后端显式回报，便于发现拼写错误）。 */
  unknownKinds?: string[];
}

/* ------------------------------------------------------------------ */
/* P1-5：事件推送出口（Webhook）                                        */
/* ------------------------------------------------------------------ */

/** 事件级别（与后端 `Severity` 的 lowercase 序列化一致）。 */
export type WebhookSeverity = 'info' | 'warn' | 'error';

/**
 * 一个推送端点（`GET /api/v1/webhooks`）。
 *
 * **密钥永不下发**：后端只给 `secretConfigured` 与 `secretMasked`，
 * 前端不得假定能读到明文（读接口一律掩码）。
 */
export interface WebhookEndpoint {
  id: string;
  name: string;
  url: string;
  /** 订阅的事件类别；空数组 = 全部类别。 */
  kinds: ObservabilityEventKind[];
  /** 最低级别：只推送不低于该级别的事件。 */
  minSeverity: WebhookSeverity;
  enabled: boolean;
  /** 是否已配置密钥（**不含明文**）。 */
  secretConfigured: boolean;
  /** 密钥掩码（只显示前 4 位）；未配置为 null。 */
  secretMasked?: string | null;
}

/** 单个端点的投递统计。 */
export interface WebhookDeliveryStats {
  delivered: number;
  failed: number;
  /** 因内存队列满而丢弃的事件数（绝不反压事件日志）。 */
  droppedQueueFull: number;
  lastError?: string | null;
  lastStatus?: number | null;
  lastAttemptMs?: number | null;
}

/** 端点列表响应。 */
export interface WebhookListResponse {
  endpoints: WebhookEndpoint[];
  /** 按端点 ID 索引的投递统计。 */
  stats: Record<string, WebhookDeliveryStats>;
  /** 累计因队列满丢弃的事件数。 */
  dropped: number;
  /** 当前待投递队列长度。 */
  queued: number;
  /** 队列上限（用于显示「已丢弃 N 条」而不是只给数字）。 */
  queueCapacity: number;
}

/** 新增端点请求（`secret` 只写）。 */
export interface WebhookCreateRequest {
  name: string;
  url: string;
  kinds?: ObservabilityEventKind[];
  minSeverity?: WebhookSeverity;
  enabled?: boolean;
  /** 只写；后端永不回显。 */
  secret?: string;
}

/** 局部更新请求（字段缺省 = 不改；`secret` 传空串 = 清空密钥）。 */
export interface WebhookUpdateRequest {
  name?: string;
  url?: string;
  kinds?: ObservabilityEventKind[];
  minSeverity?: WebhookSeverity;
  enabled?: boolean;
  secret?: string;
}

/* ------------------------------------------------------------------ */
/* R8：中继部署（到达点产出，不写本机配置）                              */
/* ------------------------------------------------------------------ */

/** 部署产出的一段到达点；`configSnippet` 可直接粘贴进 `[[relays]]`。 */
export interface RelayEndpoint {
  /** `cloudflare` / `selfHosted` 等种类标识。 */
  kind: string;
  /** 到达点地址：只填这个就够（如 `relay.example.com` 或 `IP:端口`）。 */
  addr: string;
  /** 是否为公共盲中继（房间标签由 PSK 派生）。 */
  blind: boolean;
  /** 16 位十六进制 NodeId；盲中继发布后为 null（运行时自动发现）。 */
  nodeId?: string | null;
  /** 可直接复制粘贴的 TOML 片段。 */
  configSnippet: string;
  /** 面向用户的一段说明。 */
  note: string;
}

/** `POST /api/v1/relay/deploy/cloudflare` 请求体；令牌只进不回。 */
export interface CloudflareDeployRequest {
  /** 必须为 true，否则后端 400。 */
  confirm: boolean;
  /** 引用已保存的本机 Cloudflare 账号 ID（优先于 apiToken）。 */
  accountRef?: string;
  /** 部署时顺手保存本次输入的令牌为本机账号。 */
  saveAccount?: boolean;
  /** 保存账号时的可读备注名。 */
  accountLabel?: string;
  /** Cloudflare API Token（使用 accountRef 时可省略）。 */
  apiToken?: string;
  /** Cloudflare 账号 ID（32 位 hex；留空时自动识别）。 */
  accountId?: string;
  /** 自定义域名，如 `relay.example.com`。 */
  domain: string;
  /** Worker 名称；缺省 `mobihop-edge-relay`。 */
  workerName?: string;
  /** D1 监控库名称；缺省 `<workerName>-monitor`。 */
  d1Name?: string;
  /** 监控口令；缺省时由服务端生成并在响应里返回一次。 */
  monitorPassword?: string;
  /** 监控令牌；缺省时由服务端生成，只返回掩码。 */
  monitorToken?: string;
  /** 纯信令模式（保留监测台）。 */
  signalingOnly?: boolean;
  /** 显式改绑已绑定到其它 Worker 的自定义域名（仅经确认计划批准）。 */
  overrideExistingOrigin?: boolean;
}

/** `POST /api/v1/relay/deploy/cloudflare` 响应体。 */
export interface CloudflareDeployResult {
  ok: boolean;
  workerName: string;
  domain: string;
  /** 面板地址 `https://<domain>/`。 */
  dashboardUrl: string;
  /** 调试用的 WebSocket 端点（含 network_hash / peer_id）。 */
  wssEndpoint: string;
  d1Name: string;
  d1Uuid: string;
  /** 是否复用了已存在的 D1 数据库。 */
  d1Reused: boolean;
  /** 只在本次返回一次；服务端不保存明文。 */
  monitorPassword?: string;
  signalingOnly?: boolean;
  /** 部署后非秘密核验结果（/health 身份与模式 + WSS 101）。 */
  verification?: {
    healthOk: boolean;
    modeMatched: boolean;
    wss101Ok: boolean;
  };
  /** 掩码；明文不回显。 */
  monitorTokenMasked: string;
  endpoint: RelayEndpoint;
  warnings: string[];
}

/** `POST /api/v1/relay/deploy/self-hosted` 请求体。 */
export interface SelfHostedDeployRequest {
  confirm: boolean;
  /** 云服务器公网地址（域名或 IP）。 */
  publicAddr: string;
  /** 监听端口；缺省 52018。 */
  port?: number;
  /** 是否部署为公共盲中继；缺省 true。 */
  blind?: boolean;
}

/** `POST /api/v1/relay/deploy/self-hosted` 响应体。 */
export interface SelfHostedDeployResult {
  ok: boolean;
  /** 一整段 bash 安装命令，可复制到服务器执行。 */
  installCommand: string;
  /** 提示用户把哪几行输出粘贴回来。 */
  pasteHint: string;
  endpoint: RelayEndpoint;
  warnings: string[];
}

/** `POST /api/v1/relay/deploy/parse` 请求体。 */
export interface RelayDeployParseRequest {
  /** 用户粘贴回来的部署输出（整段）。 */
  output: string;
}

/** `POST /api/v1/relay/deploy/parse` 响应体。 */
export interface RelayDeployParseResult {
  ok: boolean;
  /** 16 位 hex；解析失败时缺省。 */
  nodeId?: string;
  /** `IP:端口`；解析失败时缺省。 */
  addr?: string;
  blind: boolean;
  /** 非盲中继准入令牌（只写回填用，不在界面明文展示）。 */
  relayToken?: string;
  /** 输出声明的 TCP 开关。 */
  tcp?: boolean;
  /** 可直接粘贴的 `[[relays]]` 片段。 */
  configSnippet: string;
  /** 解析结果的说明。 */
  message: string;
}

/** `POST /api/v1/relay/deploy/rollback` 请求体；令牌只进不回。 */
export interface CloudflareRollbackRequest {
  /** 必须为 true，否则后端 400。 */
  confirm: boolean;
  /** 引用已保存的本机 Cloudflare 账号 ID。 */
  accountRef?: string;
  /** Cloudflare API Token（服务端不保存、不回显）。 */
  apiToken?: string;
  /** Cloudflare 账号 ID（32 位 hex）。 */
  accountId?: string;
  /** Worker 名称；缺省 `mobihop-edge-relay`。 */
  workerName?: string;
  /** 要回滚到的版本号；缺省时回滚到「上一个」版本。 */
  versionNumber?: number;
}

/** Worker 的一个历史版本。 */
export interface RelayWorkerVersion {
  id: string;
  number: number;
  /** 是否是当前生效的版本。 */
  active: boolean;
}

/** `POST /api/v1/relay/deploy/rollback` 响应体。 */
export interface CloudflareRollbackResult {
  ok: boolean;
  workerName: string;
  /** 已回滚到的版本号。 */
  rolledBackTo: number;
  /** 已回滚到的版本 UUID。 */
  versionId: string;
  /** 当前可见的历史版本（新的在前）。 */
  versions: RelayWorkerVersion[];
  warnings: string[];
}

/** `POST /api/v1/relay/deploy/instances` 请求体；令牌只进不回。 */
export interface RelayInstancesRequest {
  /** 引用已保存的本机 Cloudflare 账号 ID。 */
  accountRef?: string;
  /** Cloudflare API Token（服务端不保存、不回显）。 */
  apiToken?: string;
  /** Cloudflare 账号 ID（32 位 hex）。 */
  accountId?: string;
}

export interface CloudflareZoneSummary {
  id: string;
  name: string;
}

export interface CloudflareAccountSummary {
  id: string;
  label: string;
  accountId: string;
  accountMasked: string;
  tokenMasked: string;
  zones: CloudflareZoneSummary[];
  lastSyncedAtMs: number;
}

export interface SaveCloudflareAccountRequest {
  confirm: boolean;
  apiToken: string;
  accountId?: string;
  label?: string;
}

export interface SaveCloudflareAccountResult {
  ok: boolean;
  account: CloudflareAccountSummary;
  instances: RelayInstance[];
  warnings: string[];
}

export interface CloudflareDeleteWorkerRequest {
  confirm: boolean;
  accountRef?: string;
  apiToken?: string;
  accountId?: string;
  workerName: string;
}

export interface CloudflareDeleteWorkerResult {
  ok: boolean;
  workerName: string;
  message: string;
  warnings: string[];
}

export interface SavedRelayRecord {
  id: string;
  kind: 'cloudflareEdgeRoom' | 'selfHosted' | string;
  name: string;
  addr: string;
  blind: boolean;
  nodeId?: string | null;
  accountRef?: string | null;
  accountId?: string | null;
  workerName?: string | null;
  domains: string[];
  hasMonitorDb: boolean;
  dashboardUrl?: string | null;
  monitorSecretAvailable: boolean;
  note?: string | null;
  managedByPlugin?: boolean;
  orphaned?: boolean;
  updatedAtMs: number;
}

export interface SaveSelfHostedRelayRequest {
  confirm: boolean;
  name: string;
  addr: string;
  blind?: boolean;
  nodeId?: string | null;
  note?: string | null;
}

export interface SharedRelayInstance {
  kind: 'cloudflareEdgeRoom' | 'selfHosted' | string;
  addr: string;
  label?: string | null;
  hasMonitor: boolean;
  announcedBy: string[];
  activeLocally: boolean;
}

export interface RelayRegistrySnapshot {
  accounts: CloudflareAccountSummary[];
  records: SavedRelayRecord[];
  sharedInstances: SharedRelayInstance[];
}

/** 账号里已存在的一个中继实例。 */
export interface RelayInstance {
  workerName: string;
  /** 该 Worker 已绑定的自定义域。 */
  domains: string[];
  /** 是否有同名 D1 监控库。 */
  hasMonitorDb: boolean;
  /** 是否确认是 MobiHop 中继（本地台账或 `/health` 身份匹配）；未确认的实例不提供一键回滚/删除。 */
  verifiedRelay?: boolean;
}

/** `POST /api/v1/relay/deploy/instances` 响应体。 */
export interface RelayInstancesResult {
  ok: boolean;
  /** 账号 ID（掩码）。 */
  accountMasked: string;
  /** 现存实例。 */
  instances: RelayInstance[];
  warnings: string[];
}

/** `POST /api/v1/relay/deploy/apply` 请求体：把到达点写进本机配置。 */
export interface RelayEndpointApplyRequest {
  /** 必须为 true，否则后端 400。 */
  confirm: boolean;
  /** `cloudflareEdgeRoom`（写 edgeUrl）或 `selfHosted`（写 relays）。 */
  kind: string;
  /** 到达点地址：域名（CF）或 `IP:端口`（自建）。 */
  addr: string;
  /** 中继 NodeId；盲中继留空即可（运行时自动发现）。 */
  nodeId?: string | null;
  /** 是否盲中继；缺省按 kind 推断。 */
  blind?: boolean;
  /** 期望的配置 revision；为空则不检查。 */
  expectedRevision?: string;
  /** 写入 CF 到达点时同步开启云监测台自动上报（读取本机 0600 秘密）。 */
  enableMonitoring?: boolean;
  /** 同步开启云监测时的上报周期（秒）。 */
  monitoringIntervalSecs?: number;
  /** 关联 Worker 名（辅助定位本机秘密文件）。 */
  monitoringWorkerName?: string;
  /** 非盲中继准入令牌（只写，不回显）。 */
  relayToken?: string;
  /** 自建中继是否启用 TCP 传输。 */
  tcp?: boolean;
}

/** `POST /api/v1/relay/deploy/apply` 响应体。 */
export interface RelayEndpointApplyResult {
  ok: boolean;
  /** 实际写入的字段（camelCase）：`edgeUrl` / `relays`。 */
  appliedFields: string[];
  /** 写盘后的配置快照（PSK / 令牌等秘密永不回显）。 */
  config: NodeConfigSnapshot;
  /** 是否需要重启才能生效（到达点本身是热生效的，通常为 false）。 */
  requiresRestart: boolean;
  warnings: string[];
}

export interface RelayMonitorSecretResult {
  endpoint: string;
  monitorToken: string;
  warning: string;
}

// ---- Phase 2：边缘优选 IP 引擎 ----

/** 一条内置优选 IP 候选来源。 */
export interface EdgeIpSourceInfo {
  id: string;
  name: string;
  url: string;
  category: 'ip' | 'domain' | 'api' | string;
  /** 备用镜像链接（主链接失败时的兜底候选）；GitHub raw 的 jsDelivr 镜像由后端派生。 */
  mirrors?: string[];
  /** 运营商标签（电信 / 联通 / 移动 / 三网通用，可选）。 */
  operator?: string | null;
  /** 是否属于默认推荐的 1–3 个少源低噪声源。 */
  recommended?: boolean;
}

/** 优选 IP 清单覆盖规则。 */
export type EdgePreferredOverwriteRule = 'mergeFastest' | 'replace' | 'appendKeepPinned';

/** 优选 IP 清单持久化策略。 */
export interface EdgePreferredIpPolicy {
  maxEntries: number;
  overwriteRule: EdgePreferredOverwriteRule;
}

/** 单条已优选 / 手工保存的边缘连接 IP。 */
export interface EdgePreferredIpEntry {
  ip: string;
  port: number;
  colo?: string | null;
  tcpMs?: number | null;
  httpMs?: number | null;
  /** 阶段三可选多流下行压测稳态吞吐（MiB/s，bytes / 1024² / s，丢弃预热期后的主口径）。 */
  steadyMiBPerSec?: number | null;
  /** 阶段三滑动窗口峰值（MiB/s，诊断参考）。 */
  peakMiBPerSec?: number | null;
  /** 阶段三实收字节数。 */
  speedBytes?: number | null;
  /** 验证目标域名（联合键 targetDomain + port + ip 的一部分；null 为未标注旧数据分区）。 */
  targetDomain?: string | null;
  /** 运营商标签（可选，供筛选）。 */
  operator?: string | null;
  /** `/health` 服务身份核验：`verified`（service 匹配）或 `unknown`（未返回该字段）。 */
  serviceIdentity?: 'verified' | 'unknown' | string | null;
  source: string;
  note?: string | null;
  pinned: boolean;
  testedAtMs: number;
}

/** 本机优选 IP 清单快照。 */
export interface EdgePreferredIpStoreSnapshot {
  updatedAtMs: number;
  policy: EdgePreferredIpPolicy;
  entries: EdgePreferredIpEntry[];
}

/** `POST /api/v1/relay/edge-ips/probe` 请求体。 */
export interface EdgePreferredIpProbeRequest {
  confirm: boolean;
  targetDomain: string;
  port?: number;
  sourceIds?: string[];
  customSourceUrls?: string[];
  customCandidates?: string;
  maxCandidates?: number;
  concurrency?: number;
  tcpTimeoutMs?: number;
  httpTimeoutMs?: number;
  save?: boolean;
  maxEntries?: number;
  overwriteRule?: EdgePreferredOverwriteRule;
  /** 阶段三可选：对通过阶段二的候选串行执行多流下行带宽压测（默认 false）。 */
  speedTest?: boolean;
  speedTopN?: number;
  speedConnections?: number;
  speedDurationMs?: number;
  speedTestUrl?: string;
}

/** `POST /api/v1/relay/edge-ips/probe` 响应体。 */
export interface EdgePreferredIpProbeResult {
  ok: boolean;
  targetDomain: string;
  port: number;
  sourcesFetched: number;
  sourcesFailed: number;
  rawCandidates: number;
  tcpPassed: number;
  httpPassed: number;
  speedTested?: number;
  speedPassed?: number;
  durationMs: number;
  results: EdgePreferredIpEntry[];
  store: EdgePreferredIpStoreSnapshot;
  warnings: string[];
}

/** `PUT /api/v1/relay/edge-ips/policy` 请求体。 */
export interface EdgePreferredIpPolicyUpdateRequest {
  confirm: boolean;
  maxEntries: number;
  overwriteRule: EdgePreferredOverwriteRule;
}

/** `POST /api/v1/relay/edge-ips/entries` 请求体。 */
export interface EdgePreferredIpEntryUpsertRequest {
  confirm: boolean;
  ip: string;
  port?: number;
  targetDomain?: string | null;
  operator?: string | null;
  note?: string | null;
  pinned?: boolean;
}

/** `POST /api/v1/relay/edge-ips/clear` 请求体。 */
export interface EdgePreferredIpClearRequest {
  confirm: boolean;
  keepPinned?: boolean;
}

/* ------------------------------------------------------------------ */
/* 远程开机（Wake-on-LAN）                                              */
/* ------------------------------------------------------------------ */

/** 单项 WoL 检测状态：unknown 不得当作通过。 */
export type WolCheckState = 'enabled' | 'disabled' | 'unsupported' | 'unknown';

/** WoL 检测汇总结论。 */
export type WolOverall = 'ready' | 'needs_attention' | 'unsupported' | 'unknown';

/** 单项检测结果（状态 + 人类可读依据）。 */
export interface WolCheck {
  state: WolCheckState;
  detail: string;
}

/** 网卡级检测摘要（出现在 overview.interfaces[].wol）。 */
export interface WolProbeSummary {
  magicPacket: WolCheckState;
  wakeArmed: WolCheckState;
  fastStartupDisabled: WolCheckState;
  overall: WolOverall;
}

/** 可复制给用户的管理员 / 手动检查命令（仅文本，后端不自动执行）。 */
export interface WolGuideCommands {
  inspect: string;
  fixPowercfg: string;
  fixMagicPacket: string;
  fixFastStartup: string;
}

/** 网卡 WoL 能力探测结果（POST /api/v1/wol/probe）。 */
export interface WolProbeResult {
  interfaceId: string;
  interfaceName: string;
  checkedAtMs: number;
  magicPacket: WolCheck;
  wakeArmed: WolCheck;
  fastStartupDisabled: WolCheck;
  overall: WolOverall;
  sleepStates: string[];
  notes: string[];
  commands: WolGuideCommands;
}

/** 本机可枚举到的网络接口。 */
export interface WolInterface {
  id: string;
  name: string;
  mac: string;
  ipv4: string | null;
  prefix: number;
  broadcast: string;
  up: boolean;
  wired: boolean;
  gateway?: boolean;
  wol?: WolProbeSummary | null;
}

/** 目标（这台电脑）配置视图（不含 secret）。 */
export interface WolTargetState {
  enabled: boolean;
  interfaceId: string;
  interfaceName: string;
  macMasked: string;
  helperNodeId: string;
  grantId?: string | null;
  hasGrant: boolean;
  verifiedAtMs: number | null;
  createdAtMs: number;
}

/** 辅助设备已登记目标视图（不含 hash / secret）。 */
export interface WolHelperRegistrationView {
  targetNodeId: string;
  alias: string;
  macMasked: string;
  sameSubnet: boolean;
  enabled: boolean;
  allowedControllers: string[];
  createdAtMs: number;
  lastWakeAtMs: number | null;
}

/** 本机作为辅助设备的视图。 */
export interface WolHelperState {
  enabled: boolean;
  interfaceName: string | null;
  allowGlobalBroadcast: boolean;
  registrations: WolHelperRegistrationView[];
}

/** 一次唤醒尝试。 */
export interface WolAttempt {
  atMs: number;
  targetNodeId: string;
  helperNodeId?: string | null;
  requestId?: string | null;
  /** sending / waiting / online / timeout / failed */
  result: string;
  detail?: string | null;
  test: boolean;
}

/** 控制器侧已导入的可开机设备视图。 */
export interface WolTargetView {
  targetNodeId: string;
  alias: string;
  macMasked: string;
  helperNodeId: string;
  helperAlias?: string | null;
  helperOnline: boolean;
  online: boolean;
  verified: boolean;
  verifiedAtMs: number | null;
  lastAttempt: WolAttempt | null;
  createdAtMs: number;
}

/** GET /api/v1/wol/overview 响应。 */
export interface WolOverview {
  platform: string;
  canProbe: boolean;
  canSend: boolean;
  interfaces: WolInterface[];
  target?: WolTargetState | null;
  helper: WolHelperState;
  targets: WolTargetView[];
  attempts: WolAttempt[];
  platformNote?: string | null;
}

/** POST /api/v1/wol/grants 响应：开机信息链接只返回一次。 */
export interface WolGrantResponse {
  grantId: string;
  link: string;
  createdAtMs: number;
}

/** POST /api/v1/wol/targets/{nodeId}/wake 响应。 */
export interface WolWakeResponse {
  accepted: boolean;
  targetNodeId: string;
  helperNodeId: string;
  requestId: string;
  packets: number;
  message?: string | null;
}

/** POST /api/v1/wol/test-send 响应。 */
export interface WolTestSendResponse {
  sent: boolean;
  packets: number;
  interface: string;
  broadcast: string;
  macMasked: string;
}

/** GET /api/v1/wol/attempts 响应。 */
export interface WolAttemptsResponse {
  attempts: WolAttempt[];
}

/** POST /api/v1/wol/helper/config 请求。 */
export interface WolHelperConfigRequest {
  enabled: boolean;
  interfaceName?: string | null;
  allowGlobalBroadcast?: boolean;
}
