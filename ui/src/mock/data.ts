/**
 * 开发期 Mock 数据集（`VITE_MHOP_MOCK=1` 时使用）。
 *
 * 所有结构均严格复用 `src/api/types.ts` 的契约类型（**camelCase**，与
 * `crates/mhop-rpc/src/model.rs` 的 `#[serde(rename_all = "camelCase")]` 对齐），
 * 以保证 Mock 与真实后端的字段形状完全一致。
 */

import type {
  AuditEntry,
  AgentDevice,
  AgentPolicy,
  AgentTask,
  DoctorCheck,
  DoctorGrade,
  DoctorReport,
  FederatedTool,
  NodeConfigSnapshot,
  PresetCatalogItem,
  NodeRuntimeStatus,
  ServiceStatus,
  SystemInfo,
  McpClient,
  McpConfigResponse,
  PeerInfo,
  RouteEntry,
  SandboxConfig,
  StatusSnapshot,
  StunProbeResult,
  TransportToggles,
  WolOverview,
} from '../api/types';

/** 本机节点（顶部状态卡数据）。 */
export const LOCAL_PEER: PeerInfo = {
  nodeId: 'a3f1c07e',
  hostname: 'workstation-win11',
  alias: 'workstation-win11',
  osArch: 'windows-x86_64',
  virtualIpv4: '100.64.12.7',
  virtualIpv6: 'fd7a:115c:a1e0::7',
  nextHop: 'a3f1c07e',
  direct: true,
  rttMs: 0,
  lossRate: 0,
  isGateway: true,
  agentTools: ['fs_read', 'fs_search', 'shell_exec', 'clipboard_sync', 'port_tunnel'],
  natType: 'restricted',
  up: true,
  txBps: 184320,
  rxBps: 2411520,
};

/** 本机节点配置文件的安全视图（Mock 使用固定 revision）。 */
export const MOCK_NODE_CONFIG: NodeConfigSnapshot = {
  revision: 'mock-config-r1',
  networkName: 'mobi-mesh',
  nodeAlias: 'workstation-win11',
  listen: '0.0.0.0:51820',
  tcpListen: '0.0.0.0:51820',
  virtualIpv4: '100.64.12.7/24',
  virtualIpv4Auto: false,
  virtualIpv6: 'fd7a:115c:a1e0::7/64',
  seeds: [
    {
      addr: '203.0.113.10:51820',
      nodeId: 'aabbccddeeff0011',
      identityPubkey: null,
      ws: null,
      wsFingerprint: null,
      wsOnly: false,
      wsConnectIp: null,
      wsInsecureSkipVerify: null,
    },
  ],
  relays: [],
  pskConfigured: true,
  relayTokenConfigured: false,
  updatedAtMs: Date.now() - 86_400_000,
  rollbackAvailable: false,
  mtu: 1384,
  portMapping: 'off',
  portMappingLeaseSecs: null,
  portMappingGateway: null,
  unifiedTunnel: false,
  exitCapability: 'off',
  exitNode: null,
  controlEndpoint: null,
  controlEnrollmentConfigured: false,
  edgeUrl: null,
  edgeConnectIp: null,
  edgeMode: 'off',
  edgeConnectIpMode: 'autoDns',
  edgeOfficialAvailable: true,
};

/** Mock 配方目录；真实环境以 `/api/v1/node/presets` 为准。 */
export const MOCK_PRESETS: PresetCatalogItem[] = [
  {
    id: 'quick-join',
    name: '邀请链接入网',
    tagline: '已有邀请时，去「创建或加入网络」粘贴链接',
    scenario:
      '在「网络管理 → 创建或加入网络」粘贴 mobihop://join/v1 邀请；网络名、凭据和虚拟地址由系统解析/生成，配方页不再重复填写。',
    minutes: '约 1 分钟',
    difficulty: '简单',
    icon: 'temporary',
    requires: ['有效的 mobihop://join/v1 邀请链接', '节点已安装并启动'],
    warnings: [
      '邀请链接包含网络 PSK，只通过安全渠道传递',
      '新的临时协助邀请默认 2 小时；断开与撤销在「邀请设备」里操作',
      'CF 边缘低速兜底是专业项，只在完整 WebUI 的网络设置里填写',
    ],
    status: 'guided',
    reason: '入网已有唯一写入口「创建或加入网络」；本项只做入口指引，不创建第二套凭据写入表单',
    requiresRestart: false,
    phase: 'N4',
  },
  {
    id: 'safe-hardening',
    name: '安全加固',
    tagline: '收紧 ACL 与智能体权限，降低被横向利用的风险',
    scenario: '适合准备长期在线的生产节点；可能阻断现有跨设备访问，应用前请先预览。',
    minutes: '约 2 分钟',
    difficulty: '中等',
    icon: 'shield',
    requires: ['已了解现有 ACL /智能体访问关系', '准备在维护窗口重启节点'],
    warnings: [
      '会要求 ACL 默认拒绝，并禁止 Any Allow',
      '会清空远端智能体调用白名单与目录；现有自动化可能失败',
      '配置写入后需重启节点才会生效，不会自动重启',
    ],
    status: 'supported',
    reason: null,
    requiresRestart: true,
    phase: '迭代 2',
  },
  {
    id: 'weak-network',
    name: '弱网 MTU 兼容',
    tagline: '把隧道 MTU 降到 1380，减少大包丢包和偶发断连',
    scenario: '适合移动网络、PPPoE 或经过多层隧道的链路；不改变路由、中继或 NAT 策略。',
    minutes: '约 1 分钟',
    difficulty: '简单',
    icon: 'temporary',
    requires: ['准备重启节点', '确认业务能接受更小的单包载荷'],
    warnings: ['MTU 降低可能略微降低大文件吞吐', '不能保证穿透严格 NAT，也不会替代网络体检'],
    status: 'supported',
    reason: null,
    requiresRestart: true,
    phase: '迭代 2',
  },
  {
    id: 'home-remote',
    name: '家庭远程访问',
    tagline: '在外面访问家里的电脑和 NAS',
    scenario: '需要子网代理、允许中继、DNS 与 ACL 的组合配置。',
    minutes: '约 3 分钟',
    difficulty: '简单',
    icon: 'home',
    requires: ['家庭网关节点', '规划好的家庭子网', 'ACL 默认拒绝策略'],
    warnings: ['宣告家庭子网会扩大可达范围', '对称 NAT 下可能只能走中继'],
    status: 'planned',
    reason: '需要子网代理、DNS 与 ACL 的组合写入；当前配方引擎只开放低风险字段',
    requiresRestart: true,
    phase: '迭代 2',
  },
  {
    id: 'server-gateway',
    name: '服务器 / 分支网关',
    tagline: '让云主机或软路由代理整个子网',
    scenario: '宣告子网、启用网关模式并配置开机自启。',
    minutes: '约 8 分钟',
    difficulty: '中等',
    icon: 'cloud',
    requires: ['root / 管理员权限', '明确的 LAN 子网与出口接口'],
    warnings: ['可能造成路由冲突', '网关模式需要平台支持，配置错误会中断转发'],
    status: 'planned',
    reason: '子网宣告、网关模式与端口映射尚未接入配方写入，需先在真机完成路由冲突检查',
    requiresRestart: true,
    phase: '迭代 2',
  },
];

/** Mock 节点运行状态。 */
export const MOCK_NODE_RUNTIME: NodeRuntimeStatus = {
  enabled: true,
  state: 'running',
  supportsRestart: true,
  detail: null,
};
/** Mock 系统服务状态。 */
export const MOCK_SERVICE_STATUS: ServiceStatus = {
  supported: true,
  installed: false,
  running: false,
  mode: 'foreground',
  name: 'MobiHop',
  autoStart: false,
  detail: 'Mock 数据（未连接真实系统服务管理器）',
};

/** Mock 系统页信息；路径是示例值，不是真实本机路径。 */
export const MOCK_SYSTEM_INFO: SystemInfo = {
  version: 'mock',
  configPath: 'C:/mobihop/mobihop.toml',
  dataDir: 'C:/mobihop/data',
  tokenPath: 'C:/mobihop/data/api-token',
  logPath: 'C:/mobihop/service.log',
  runtime: MOCK_NODE_RUNTIME,
  service: MOCK_SERVICE_STATUS,
};

/** 本机状态快照（`GET /api/v1/status`）。 */
export const MOCK_STATUS: StatusSnapshot = {
  nodeId: LOCAL_PEER.nodeId,
  networkName: 'mobi-mesh',
  natTypeDetected: 'restricted',
  natTypeDeclared: 'restricted',
  pathTier: 'relay',
  rttMs: 14.5,
  lossRate: 0.002,
  relayName: '7f3a9c21',
  relayLimit: {
    maxBytesPerWindow: 1_048_576,
    maxPacketsPerWindow: 1024,
    windowMs: 1000,
    maxBps: 8_388_608,
    rejectedPackets: 12,
  },
  pathAccounting: {
    rxTotal: 1000,
    directRx: 695,
    relayRx: 200,
    relayViaRx: 40,
    legMissingRx: 0,
    probeRx: 3,
    undecodableRx: 2,
    plainRx: 90,
    unknownRx: 10,
    directTx: 650,
    egressDirect: 640,
    egressRelay: 120,
    egressTransit: 33,
    egressWsRelay: 17,
    directRouteBypass: 3,
    directCandidateHits: 5,
    relayForwarded: 7,
  },
  networkEnabled: true,
};

/** 远端节点列表。 */
export const MOCK_PEERS: PeerInfo[] = [
  {
    nodeId: 'b71d9e42',
    hostname: 'home-win11',
    alias: 'home-win11',
    osArch: 'windows-x86_64',
    virtualIpv4: '100.64.12.8',
    virtualIpv6: 'fd7a:115c:a1e0::8',
    nextHop: 'b71d9e42',
    direct: true,
    directMode: 'UDP',
    rttMs: 14,
    lossRate: 0.002,
    isGateway: false,
    agentTools: ['fs_read', 'fs_write', 'shell_exec', 'clipboard_sync'],
    natType: 'port-restricted',
    up: true,
    txBps: 92160,
    rxBps: 655360,
  },
  {
    nodeId: 'c5820ab3',
    hostname: 'office-mac',
    alias: 'office-mac',
    osArch: 'macos-arm64',
    virtualIpv4: '100.64.12.9',
    nextHop: 'd90c7711',
    direct: false,
    rttMs: 87,
    lossRate: 0.031,
    isGateway: false,
    agentTools: ['fs_read', 'shell_exec', 'port_tunnel'],
    natType: 'symmetric',
    up: true,
    txBps: 41980,
    rxBps: 28160,
  },
  {
    nodeId: 'd90c7711',
    hostname: 'relay-tokyo',
    alias: 'relay-tokyo',
    osArch: 'linux-x86_64',
    virtualIpv4: '100.64.12.11',
    nextHop: 'd90c7711',
    direct: true,
    rttMs: 42,
    lossRate: 0.008,
    isGateway: true,
    agentTools: [],
    natType: 'cone',
    up: true,
    txBps: 1048576,
    rxBps: 3145728,
  },
  {
    nodeId: 'e4b63380',
    hostname: 'cloud-ubuntu',
    alias: 'cloud-ubuntu',
    osArch: 'linux-aarch64',
    virtualIpv4: '100.64.12.21',
    nextHop: 'e4b63380',
    direct: true,
    directMode: 'TCP6',
    rttMs: 176,
    lossRate: 0.014,
    isGateway: false,
    agentTools: ['fs_read', 'fs_write', 'fs_search', 'shell_exec', 'clipboard_sync', 'port_tunnel'],
    natType: 'open',
    up: true,
    txBps: 512000,
    rxBps: 896000,
  },
  {
    nodeId: 'f10c2aa9',
    hostname: 'lab-rpi5',
    alias: 'lab-rpi5',
    osArch: 'linux-aarch64',
    virtualIpv4: '100.64.12.33',
    nextHop: 'f10c2aa9',
    direct: true,
    rttMs: 231,
    lossRate: 0.042,
    isGateway: false,
    agentTools: ['fs_read', 'shell_exec'],
    natType: 'unknown',
    up: false,
    txBps: 0,
    rxBps: 0,
  },
];

/** 沙箱初始配置（camelCase，与 Rust 侧 `SandboxConfig` 对齐）。 */
export const MOCK_SANDBOX: SandboxConfig = {
  allowedDirs: [
    { path: 'C:\\Users\\demo\\Projects', mode: 'read-write' },
    { path: 'C:\\Users\\demo\\Documents', mode: 'read-only' },
    { path: 'D:\\Data\\datasets', mode: 'read-only' },
    { path: 'C:\\Users\\demo\\.ssh', mode: 'read-only' },
  ],
  blockedCommands: ['rm -rf', 'format', 'del /f', 'shutdown', 'reg delete', 'curl | sh'],
};

/** 全网联邦工具列表。 */
export const MOCK_AGENT_TOOLS: FederatedTool[] = [
  {
    nodeAlias: 'home_win11',
    toolName: 'fs_read',
    description: '读取远端文件内容（受目录白名单限制）',
    permission: 'read-only',
  },
  {
    nodeAlias: 'home_win11',
    toolName: 'fs_write',
    description: '写入远端文件（受目录白名单限制）',
    permission: 'read-write',
  },
  {
    nodeAlias: 'home_win11',
    toolName: 'shell_exec',
    description: '执行 PowerShell / CMD 命令（受命令黑名单限制）',
    permission: 'execute',
  },
  {
    nodeAlias: 'home_win11',
    toolName: 'clipboard_sync',
    description: '同步远端剪贴板内容',
    permission: 'read-write',
  },
  {
    nodeAlias: 'office_mac',
    toolName: 'fs_read',
    description: '读取 macOS 端文件',
    permission: 'read-only',
  },
  {
    nodeAlias: 'office_mac',
    toolName: 'shell_exec',
    description: '执行 zsh 命令',
    permission: 'execute',
  },
  {
    nodeAlias: 'office_mac',
    toolName: 'port_tunnel',
    description: '拉起远端内网 Web 服务并映射到本地端口',
    permission: 'read-write',
  },
  {
    nodeAlias: 'cloud_ubuntu',
    toolName: 'fs_read',
    description: '读取云端文件',
    permission: 'read-only',
  },
  {
    nodeAlias: 'cloud_ubuntu',
    toolName: 'fs_write',
    description: '写入云端文件',
    permission: 'read-write',
  },
  {
    nodeAlias: 'cloud_ubuntu',
    toolName: 'fs_search',
    description: '在云端高速检索文件',
    permission: 'read-only',
  },
  {
    nodeAlias: 'cloud_ubuntu',
    toolName: 'shell_exec',
    description: '执行 bash 命令',
    permission: 'execute',
  },
  {
    nodeAlias: 'cloud_ubuntu',
    toolName: 'clipboard_sync',
    description: '同步云端剪贴板',
    permission: 'read-write',
  },
  {
    nodeAlias: 'cloud_ubuntu',
    toolName: 'port_tunnel',
    description: '映射云端数据库连接',
    permission: 'read-write',
  },
  {
    nodeAlias: 'lab_rpi5',
    toolName: 'fs_read',
    description: '读取树莓派文件（节点当前离线）',
    permission: 'read-only',
  },
];

/**
 * 历史审计日志。
 *
 * 契约（`GET /api/v1/agent/audit` 的桥接分支）：
 * `{ atMs, nodeAlias, toolName, summary, outcome }`，可选
 * `{ callerNodeId, reason, callId, sessionId, durationMs }`。
 */
export const MOCK_AUDIT_LOG: AuditEntry[] = [
  {
    atMs: Date.now() - 1200,
    callerNodeId: '0011223344556677',
    nodeAlias: 'home_win11',
    toolName: 'host.session.create',
    summary: 'session=default:ses-demo1',
    outcome: 'done',
    callId: 'host-1760000000000-1',
    sessionId: 'default:ses-demo1',
    durationMs: 18,
  },
  {
    atMs: Date.now() - 2600,
    callerNodeId: '0011223344556677',
    nodeAlias: 'home_win11',
    toolName: 'win11__shell_exec',
    summary: 'cmd=hostname',
    outcome: 'pending-approval',
    reason: '等待审批 appr-demo-1',
    callId: '42',
    durationMs: 0,
  },
  {
    atMs: Date.now() - 4000,
    nodeAlias: 'home_win11',
    toolName: 'fs_read',
    summary: 'path=C:\\Users\\demo\\Projects\\notes.md',
    outcome: 'allowed',
    callId: '41',
    durationMs: 3,
  },
  {
    atMs: Date.now() - 9000,
    nodeAlias: 'cloud_ubuntu',
    toolName: 'shell_exec',
    summary: 'cmd=ls -la /srv/data',
    outcome: 'allowed',
  },
  {
    atMs: Date.now() - 16000,
    nodeAlias: 'office_mac',
    toolName: 'fs_write',
    summary: 'path=/Users/shared/out.bin size=2.1MB',
    outcome: 'denied',
  },
  {
    atMs: Date.now() - 27000,
    nodeAlias: 'home_win11',
    toolName: 'shell_exec',
    summary: 'cmd=rm -rf /important',
    outcome: 'denied',
  },
  {
    atMs: Date.now() - 41000,
    nodeAlias: 'cloud_ubuntu',
    toolName: 'fs_search',
    summary: 'query="*.parquet" root=/srv',
    outcome: 'allowed',
  },
  {
    atMs: Date.now() - 58000,
    nodeAlias: 'home_win11',
    toolName: 'clipboard_sync',
    summary: 'mode=read',
    outcome: 'done',
  },
  {
    atMs: Date.now() - 77000,
    nodeAlias: 'cloud_ubuntu',
    toolName: 'port_tunnel',
    summary: 'remote=5432 local=15432',
    outcome: 'done',
  },
  {
    atMs: Date.now() - 96000,
    nodeAlias: 'office_mac',
    toolName: 'fs_read',
    summary: 'path=/Users/shared/README.md',
    outcome: 'allowed',
  },
];

/** 路由表。 */
export const MOCK_ROUTES: RouteEntry[] = [
  {
    prefix: '100.64.12.8/32',
    nodeId: 'b71d9e42',
    nextHop: 'b71d9e42',
    kind: 'host',
    source: 'learned',
    effective: true,
  },
  {
    prefix: '100.64.12.9/32',
    nodeId: 'c5820ab3',
    nextHop: 'd90c7711',
    kind: 'host',
    source: 'learned',
    effective: true,
  },
  {
    prefix: '192.168.7.0/24',
    nodeId: 'b71d9e42',
    nextHop: 'b71d9e42',
    kind: 'subnet',
    source: 'learned',
    effective: true,
  },
  {
    prefix: '10.42.0.0/16',
    nodeId: 'e4b63380',
    nextHop: 'e4b63380',
    kind: 'subnet',
    source: 'learned',
    effective: true,
  },
];

/** 多协议传输开关初始值。 */
export const MOCK_TRANSPORTS: TransportToggles = {
  udp: true,
  quic: false,
  ws: false,
};

/**
 * 各客户端的 MCP 配置片段。
 *
 * 模拟 Rust 侧 `/api/v1/agent/mcp-config` 的返回：
 * 四个客户端统一走本地 stdio 桥（`mobihop mcp-bridge --config <绝对路径>`），
 * 片段里不放明文令牌（A-3）。
 */
const MOCK_STDIO_CONFIG = `{
  "mcpServers": {
    "mobihop": {
      "command": "mobihop",
      "args": [
        "mcp-bridge",
        "--config",
        "C:\\\\ProgramData\\\\MobiHop\\\\node.toml"
      ]
    }
  }
}
`;

export const MOCK_MCP_CONFIGS: Record<McpClient, McpConfigResponse> = {
  'claude-code': { format: 'json', config: MOCK_STDIO_CONFIG },
  cursor: { format: 'json', config: MOCK_STDIO_CONFIG },
  windsurf: { format: 'json', config: MOCK_STDIO_CONFIG },
  cline: { format: 'json', config: MOCK_STDIO_CONFIG },
  opencode: {
    format: 'json',
    config: `{
  "mcp": {
    "mobihop": {
      "type": "local",
      "command": ["mobihop", "mcp-bridge"],
      "enabled": true
    }
  }
}
`,
  },
  codex: {
    format: 'toml',
    config: `[mcp_servers.mobihop]
command = "mobihop"
args = ["mcp-bridge"]
`,
  },
  'gemini-cli': { format: 'json', config: MOCK_STDIO_CONFIG },
  'qwen-code': { format: 'json', config: MOCK_STDIO_CONFIG },
};

/**
 * 生成一次 Mock STUN 探测结果。
 *
 * 与 Rust 侧保持一致：控制面**不伪造**反射地址 —— 真实反射地址需由数据面
 * STUN-lite 打洞运行时产生。因此 Mock 默认返回 `ok: false` + `reflectedAddr: null`。
 */
export function mockStunProbe(elapsed = 0): StunProbeResult {
  return {
    ok: false,
    reflectedAddr: null,
    stunServer: null,
    elapsedMs: elapsed,
    measurement: {state: 'disabled', serversOk: 0, serversTotal: 0, mappedVariants: 0, observed: []},
    note: '演示模式没有发送 STUN 请求。',
  };
}

/** 按检查项计算分数与评级（与 Rust `DoctorReport::score_of` 同一规则）。 */
function doctorScore(checks: DoctorCheck[]): { score: number; grade: DoctorGrade } {
  let score = 100;
  for (const check of checks) {
    if (check.severity === 'warning') score -= 10;
    if (check.severity === 'error') score -= 30;
  }
  score = Math.max(0, Math.min(100, score));
  const grade: DoctorGrade =
    score >= 90 ? 'excellent' : score >= 75 ? 'good' : score >= 60 ? 'fair' : score >= 40 ? 'poor' : 'critical';
  return { score, grade };
}

/**
 * 构造一份 Mock 体检报告。
 *
 * `fixedMtu` 表示“弱网 MTU 修复已应用”；用于验证修复前后对比。
 * 文案必须保留“未测量”的诚实标注 —— Mock 也不能把没做的事说成做过。
 */
export function mockDoctorReport(options: { id?: string; fixedMtu?: boolean } = {}): DoctorReport {
  const fixed = options.fixedMtu === true;
  const checks: DoctorCheck[] = [
    {
      id: 'permission',
      category: 'system',
      title: '系统权限',
      severity: 'ok',
      summary: 'Mock：以管理员权限运行',
      evidence: ['Mock 环境不读取真实 uid / 令牌'],
      suggestion: null,
      actions: [],
    },
    {
      id: 'tun',
      category: 'system',
      title: '虚拟网卡 / TUN',
      severity: 'ok',
      summary: 'Mock：TUN 接口可用',
      evidence: ['接口：mobihop-mock'],
      suggestion: null,
      actions: [],
    },
    {
      id: 'address-overlap',
      category: 'address',
      title: '地址冲突',
      severity: 'ok',
      summary: 'Mock：虚拟网段与 3 个本机地址无重叠',
      evidence: ['虚拟网段：10.77.0.0/24', '本机 IPv4 地址数：3'],
      suggestion: null,
      actions: [],
    },
    {
      id: 'udp-outbound',
      category: 'transport',
      title: 'UDP 出站',
      severity: 'warning',
      summary: 'Mock：STUN 无回包，UDP 出站可能受限',
      evidence: ['有效回包 0 / 解析成功 4，耗时 1500 ms', '结论仅覆盖到 STUN 端点'],
      suggestion: '换一个网络或允许 UDP 出站；严格 NAT / 防火墙环境下需要中继兜底。',
      actions: [],
    },
    {
      id: 'nat-type',
      category: 'nat',
      title: 'NAT 类型',
      severity: 'warning',
      summary: 'Mock：NAT4(Symmetric)，直连打洞困难',
      evidence: ['实测 NAT 类型：NAT4(Symmetric)', '置信度：high'],
      suggestion: '对称 NAT 下优先保留中继路径。',
      actions: [],
    },
    {
      // 与后端 nat_topology_check（P1-4）同构：NAT 行为与 NAT 层数是两个独立结论。
      id: 'nat-topology',
      category: 'nat',
      title: 'NAT 层数 / CGNAT',
      severity: 'warning',
      summary: '运营商级 NAT（CGNAT）：本机端口映射不会生效',
      evidence: [
        '本机地址：192.168.1.10',
        '默认网关：100.64.79.1',
        'STUN 反射地址：8.8.4.4',
        '端口映射：off（未启用）',
      ],
      suggestion:
        '运营商在 NAT，端口映射无解。三条出路，按可行性排序：① 用 IPv6（本机有全局 IPv6 地址时，对端可直接连，无需映射）；② 向运营商申请公网 IP（把光猫改桥接或要求取消 CGNAT）；③ 用中继（盲中继 / 自建中继），接受带宽与延迟代价。',
      actions: [],
    },
    {
      id: 'mtu',
      category: 'quality',
      title: 'MTU',
      severity: fixed ? 'ok' : 'warning',
      summary: fixed ? 'Mock：隧道 MTU 1380 在合理范围内' : 'Mock：隧道 MTU 1200 低于 IPv6 最小 1280',
      evidence: [`配置 mtu = ${fixed ? 1380 : 1200}`, '未做路径 MTU / 分片探测'],
      suggestion: fixed ? null : '应用「弱网 MTU 兼容」把 MTU 调整到 1380。',
      actions: fixed
        ? []
        : [
            {
              id: 'mtu-1380',
              label: '应用弱网 MTU 1380',
              description: '把隧道 MTU 调整为 1380；保存上一版快照，可回滚，重启后生效。',
              risk: 'low',
              kind: 'apply_preset',
              presetId: 'weak-network',
              requiresRestart: true,
            },
          ],
    },
    {
      id: 'dns',
      category: 'connectivity',
      title: 'DNS 解析',
      severity: 'info',
      summary: 'Mock：没有需要解析的主机名',
      evidence: ['seed / 控制面全部为 IP 直连'],
      suggestion: null,
      actions: [],
    },
    {
      id: 'firewall',
      category: 'transport',
      title: '防火墙',
      severity: 'info',
      summary: 'Mock：本机防火墙已启用',
      evidence: ['Windows 防火墙已启用：专用', '只检测是否启用，未读取放行规则'],
      suggestion: '直连不通时为节点 UDP 端口添加放行规则。',
      actions: [],
    },
    {
      id: 'security-posture',
      category: 'security',
      title: '安全基线',
      severity: 'warning',
      summary: 'Mock：ACL 未要求默认拒绝',
      evidence: ['远端智能体调用白名单：1 个来源'],
      suggestion: '在快速面板预览并应用「安全加固」（中等风险，不在体检页自动执行）。',
      actions: [],
    },
    {
      id: 'clock',
      category: 'system',
      title: '时钟偏差',
      severity: 'info',
      summary: 'Mock：未测量时钟偏差',
      evidence: ['未接入 NTP / 认证时间源'],
      suggestion: '依赖证书或令牌时请启用 NTP。',
      actions: [],
    },
  ];
  const { score, grade } = doctorScore(checks);
  return {
    id: options.id ?? 'mock-doctor-r1',
    generatedAtMs: Date.now(),
    durationMs: 420,
    score,
    grade,
    checks,
    summary: {
      ok: checks.filter((c) => c.severity === 'ok').length,
      info: checks.filter((c) => c.severity === 'info').length,
      warning: checks.filter((c) => c.severity === 'warning').length,
      error: checks.filter((c) => c.severity === 'error').length,
    },
    platform: 'windows',
    appVersion: 'mock',
    nodeId: LOCAL_PEER.nodeId,
    networkName: 'mobi-mesh',
    comparison: null,
    appliedAction: fixed
      ? {
          actionId: 'mtu-1380',
          label: '应用弱网 MTU 1380',
          appliedAtMs: Date.now(),
          requiresRestart: true,
        }
      : null,
    manualRecommendations: [
      {
        id: 'mock-manual-router',
        category: 'router',
        priority: 'medium',
        title: '在路由器开启 UPnP / Full Cone NAT 或添加 UDP 51820 端口转发',
        impact: '显著提升跨网打洞成功率，将中继流量升级为低延迟直连',
        evidence: ['Mock：未发现局域网 UPnP IGD，路由器可能未开启 UPnP'],
        steps: [
          '登录路由器管理页，为本机绑定静态 DHCP IP。',
          '在「端口转发 / 虚拟服务器」中新增 UDP 51820 转发到本机。',
        ],
      },
    ],
    note: 'Mock 数据：结构与真实报告一致，但探测结果是构造的，不应当作真实网络结论。',
  };
}

/** Mock 智能体调度策略（与 Rust 默认策略一致）。 */
export const MOCK_AGENT_POLICY: AgentPolicy = {
  maxConcurrent: 2,
  timeoutMs: 30000,
  retries: 0,
  rateLimitPerMin: 30,
  dailyBudget: 200,
  requireApprovalFor: ['write', 'execute'],
  retention: 200,
  allowedTools: [],
  deniedTools: [],
};

/** Mock 智能体设备目录：一台可调用、一台未宣告工具。 */
export const MOCK_AGENT_DEVICES: AgentDevice[] = [
  {
    nodeId: 'b7c2d19f',
    alias: 'lab-ubuntu',
    virtualIpv4: '100.64.12.9',
    online: true,
    pathTier: 'direct',
    rttMs: 3,
    tools: [
      { name: 'fs_read', description: '读取授权目录内的文件', permission: 'read', requiresApproval: false },
      { name: 'fs_search', description: '在授权目录内检索', permission: 'read', requiresApproval: false },
      { name: 'fs_write', description: '写入授权目录内的文件', permission: 'write', requiresApproval: true },
      { name: 'shell_exec', description: '在授权目录内执行受限命令', permission: 'execute', requiresApproval: true },
    ],
    callable: true,
    reason: null,
    running: 0,
    queued: 0,
    lastFailure: null,
  },
  {
    nodeId: 'c9e4a822',
    alias: 'nas-home',
    virtualIpv4: '100.64.12.21',
    online: true,
    pathTier: 'relay',
    rttMs: 42,
    tools: [],
    callable: false,
    reason: '该节点未宣告智能体工具（需在配置中声明 agent_capabilities）',
    running: 0,
    queued: 0,
    lastFailure: null,
  },
];

/** 构造一份 Mock 任务。 */
export function mockAgentTask(overrides: Partial<AgentTask> = {}): AgentTask {
  return {
    id: 't-mock-1',
    targetAlias: 'lab-ubuntu',
    targetNodeId: 'b7c2d19f',
    tool: 'fs_read',
    permission: 'read',
    argsSummary: 'path:18',
    state: 'done',
    createdAtMs: Date.now() - 4000,
    startedAtMs: Date.now() - 3900,
    finishedAtMs: Date.now() - 3800,
    timeoutMs: 30000,
    attempts: 1,
    requiresApproval: false,
    resultSummary: 'Mock：读到 1 个文件（内容不进入任务记录）',
    error: null,
    ...overrides,
  };
}

/** 远程开机（WoL）Mock 总览：与 `WolOverview` 契约一致，供设置页与概览快捷开机使用。 */
export function mockWolOverview(): WolOverview {
  const now = Date.now() - 3_600_000;
  return {
    platform: 'windows',
    canProbe: true,
    canSend: true,
    interfaces: [
      {
        id: 'ethernet-aabbccddeeff',
        name: '以太网',
        mac: 'AA:BB:CC:DD:EE:FF',
        ipv4: '192.168.1.10',
        prefix: 24,
        broadcast: '192.168.1.255',
        up: true,
        wired: true,
        gateway: true,
        wol: {
          magicPacket: 'enabled',
          wakeArmed: 'enabled',
          fastStartupDisabled: 'enabled',
          overall: 'ready',
        },
      },
      {
        id: 'wifi-aabbccddee00',
        name: 'WLAN',
        mac: 'AA:BB:CC:DD:EE:00',
        ipv4: '192.168.1.11',
        prefix: 24,
        broadcast: '192.168.1.255',
        up: true,
        wired: false,
        gateway: false,
        wol: null,
      },
    ],
    target: {
      enabled: true,
      interfaceId: 'ethernet-aabbccddeeff',
      interfaceName: '以太网',
      macMasked: 'AA:BB:**:**:EE:FF',
      helperNodeId: 'd90c7711',
      grantId: 'wake-grant-mock',
      hasGrant: true,
      verifiedAtMs: null,
      createdAtMs: now,
    },
    helper: {
      enabled: true,
      interfaceName: null,
      allowGlobalBroadcast: false,
      registrations: [
        {
          targetNodeId: 'f10c2aa9',
          alias: 'lab-rpi5',
          macMasked: 'AA:BB:**:**:EE:FF',
          sameSubnet: true,
          enabled: true,
          allowedControllers: ['a3f1c07e'],
          createdAtMs: now,
          lastWakeAtMs: null,
        },
      ],
    },
    targets: [
      {
        targetNodeId: 'f10c2aa9',
        alias: 'lab-rpi5',
        macMasked: 'AA:BB:**:**:EE:FF',
        helperNodeId: 'd90c7711',
        helperAlias: 'relay-tokyo',
        helperOnline: true,
        online: false,
        verified: false,
        verifiedAtMs: null,
        lastAttempt: null,
        createdAtMs: now,
      },
    ],
    attempts: [],
    platformNote: null,
  };
}
