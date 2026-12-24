/**
 * 开发期 Mock REST 服务。
 *
 * 把 `src/api/client.ts` 发来的请求路由到 `src/mock/data.ts` 中的数据集，
 * 模拟真实后端的响应延迟与返回结构，保证前端在 Rust 侧未就绪时也能独立开发。
 *
 * 路由与响应体**严格对齐** `crates/mhop-rpc/src/server.rs`：
 * - `GET  /api/v1/peers`             → `{ peers: PeerInfo[] }`
 * - `GET  /api/v1/agent/sandbox`     → `{ allowedDirs, blockedCommands }`
 * - `PUT  /api/v1/agent/sandbox`     → 同上（校验 `mode`）
 * - `GET  /api/v1/agent/tools`       → `{ tools, note }`
 * - `GET  /api/v1/agent/mcp-config`  → `{ config, format }`
 * - `GET  /api/v1/routes`            → `{ routes: RouteEntry[] }`
 * - `POST /api/v1/routes`            → `{ ok: true }`（校验 CIDR）
 * - `DELETE /api/v1/routes/{prefix}` → `{ ok: true }`
 * - `GET  /api/v1/health`            → `{ ok, listen, api }`
 * - `GET  /api/v1/plugins`           → `{ storeAvailable: false, plugins: [] }`
 * - `GET  /api/v1/plugins/trust`     → `{ storeAvailable: false, keys: [], revokedPackages: [] }`
 *
 * 插件 UI 需要真实 PluginStore 与短期 session capability，Mock 模式不伪造 iframe；
 * 插件中心会如实显示“未接入插件仓库”。
 */

import type {
  AclSimRequest,
  AclSimResponse,
  AgentFuseResult,
  AgentInventory,
  AgentPolicy,
  AgentTask,
  AgentToolsResponse,
  DoctorFixResult,
  DoctorReport,
  AuditEntry,
  LogLevelView,
  LogTail,
  TunnelStatusView,
  ExitGrantRequest,
  ExitGrantView,
  McpClient,
  McpConfigResponse,
  NodeConfigApplyInfo,
  NodeConfigIssue,
  NodeConfigSeed,
  NodeConfigSnapshot,
  NodeConfigUpdate,
  NodeConfigValidation,
  NodeInvite,
  NodeJoinResult,
  InviteGuestResult,
  InviteList,
  InviteSessionInfo,
  NetworkRotateKeyResult,
  EndTemporaryResult,
  MultiAddRequest,
  MultiStatus,
  NetworkProfile,
  NetworkProfileCatalog,
  NetworkProfileCreateRequest,
  NodeRuntimeStatus,
  PresetApplyResult,
  PresetCatalogItem,
  CloudflareAccountSummary,
  EdgePreferredIpEntry,
  EdgePreferredIpPolicy,
  EdgePreferredIpStoreSnapshot,
  OfficialEdgeRefreshResult,
  EdgePreferredOverwriteRule,
  RelayEndpointApplyRequest,
  RelayEndpointApplyResult,
  RelayRegistrySnapshot,
  SavedRelayRecord,
  SharedRelayInstance,
  PresetChange,
  PresetPreview,
  PeersResponse,
  PluginListResponse,
  PluginCatalogResponse,
  PluginAuditResponse,
  PluginEnforceResponse,
  PluginTrustResponse,
  RouteCreateRequest,
  RouteMutationResponse,
  RoutesResponse,
  SandboxConfig,
  ServiceAction,
  ServiceActionResult,
  ServiceStatus,
  StunProbeResult,
  ApprovalList,
  ApprovalView,
  LocalAclView,
  TrustView,
  SystemInfo,
  TransportPolicySnapshot,
  TransportThresholds,
  TransportToggles,
} from '../api/types';
import { fallbackCapabilities } from '../api/capabilities';
import { ApiError } from '../api/client';
import type { CapabilitySurface } from '../api/types';
import {
  MOCK_AGENT_TOOLS,
  MOCK_AUDIT_LOG,
  MOCK_MCP_CONFIGS,
  MOCK_NODE_CONFIG,
  MOCK_NODE_RUNTIME,
  MOCK_PRESETS,
  MOCK_PEERS,
  MOCK_ROUTES,
  MOCK_SANDBOX,
  MOCK_SERVICE_STATUS,
  MOCK_STATUS,
  MOCK_SYSTEM_INFO,
  MOCK_TRANSPORTS,
  LOCAL_PEER,
  MOCK_AGENT_DEVICES,
  MOCK_AGENT_POLICY,
  mockAgentTask,
  mockDoctorReport,
  mockStunProbe,
  mockWolOverview,
} from './data';

/** Mock 状态（可变，模拟后端数据库）。 */
const MOCK_DEGRADE_AT = Date.now() - 42_000;
const MOCK_PUNCH_AT = Date.now() - 120_000;
const MOCK_FALLBACK_AT = Date.now() - 300_000;

const state = {
  sandbox: structuredClone(MOCK_SANDBOX) as SandboxConfig,
  routes: structuredClone(MOCK_ROUTES) as RoutesResponse['routes'],
  transports: { ...MOCK_TRANSPORTS } as TransportToggles,
  wol: mockWolOverview(),
  // Phase C：传输策略（演示数据与后端字段完全一致，含一次已发生的降级）。
  transportPolicy: {
    thresholds: {
      lossBad: 0.2,
      rttBadMs: 300,
      lossGood: 0.05,
      rttGoodMs: 150,
      consecutiveBad: 3,
      consecutiveGood: 3,
      cooldownTicks: 10,
    },
    defaults: true,
    generation: 0,
    observeIntervalMs: 1000,
    note: '阈值为默认值，不是承诺；按本机实测采样判定，样本不足时不切换，切换后进入冷却。',
    peers: [
      {
        peer: '0011223344556677',
        transport: 'wss',
        reason: 'UDP 连续 3 窗判差（末窗丢包 31.0% > 20%）',
        sinceMs: MOCK_DEGRADE_AT,
        loss: 0.01,
        samples: 20,
        rttMs: 6,
        badWindows: 0,
        goodWindows: 2,
        cooldownTicks: 0,
        linkMissing: false,
        lastSwitch: {
          atMs: MOCK_DEGRADE_AT,
          from: 'udp',
          to: 'wss',
          code: 'policy_degrade',
          detail: 'UDP 连续 3 窗判差（末窗丢包 31.0% > 20%）',
          loss: 0.31,
          samples: 20,
          rttMs: 6,
          badWindows: 3,
          goodWindows: 0,
          cooldownTicks: 10,
          generation: 0,
          thresholds: {
            lossBad: 0.2,
            rttBadMs: 300,
            lossGood: 0.05,
            rttGoodMs: 150,
            consecutiveBad: 3,
            consecutiveGood: 3,
            cooldownTicks: 10,
          },
          elapsedMs: 12,
        },
        switchHistory: [
          {
            atMs: MOCK_DEGRADE_AT,
            from: 'udp',
            to: 'wss',
            code: 'policy_degrade',
            detail: 'UDP 连续 3 窗判差（末窗丢包 31.0% > 20%）',
            loss: 0.31,
            samples: 20,
            rttMs: 6,
            badWindows: 3,
            goodWindows: 0,
            cooldownTicks: 10,
            generation: 0,
            thresholds: {
              lossBad: 0.2,
              rttBadMs: 300,
              lossGood: 0.05,
              rttGoodMs: 150,
              consecutiveBad: 3,
              consecutiveGood: 3,
              cooldownTicks: 10,
            },
            elapsedMs: 12,
          },
        ],
        lastError: null,
        lastErrorAtMs: null,
      },
      {
        peer: '8899aabbccddeeff',
        transport: 'udp',
        reason: null,
        sinceMs: null,
        loss: null,
        samples: 0,
        rttMs: null,
        badWindows: 0,
        goodWindows: 0,
        cooldownTicks: 0,
        linkMissing: false,
        lastSwitch: null,
        switchHistory: [],
        lastError: null,
        lastErrorAtMs: null,
      },
    ],
    pathDecisions: [
      {
        atMs: MOCK_PUNCH_AT,
        peer: '0011223344556677',
        from: 'relay',
        to: 'direct',
        code: 'punch_upgrade',
        detail: '打洞确认：中继→直连升级完成（双入口，保留中继腿）',
        evidence: {
          relay: null,
          addr: null,
          candidate: '198.51.100.9:51820',
          dualEntry: true,
          hasDescriptor: null,
          configuredPeer: null,
        },
      },
      {
        atMs: MOCK_FALLBACK_AT,
        peer: '0011223344556677',
        from: 'direct',
        to: 'relay',
        code: 'direct_link_lost',
        detail: '直连失效：已回退中继腿',
        evidence: {
          relay: '203.0.113.7:41651',
          addr: '198.51.100.9:51820',
          candidate: null,
          dualEntry: false,
          hasDescriptor: true,
          configuredPeer: false,
        },
      },
    ],
  } as TransportPolicySnapshot,
  peers: structuredClone(MOCK_PEERS) as PeersResponse['peers'],
  nodeConfig: structuredClone(MOCK_NODE_CONFIG) as NodeConfigSnapshot,
  nodeConfigPrevious: null as NodeConfigSnapshot | null,
  nodeConfigSeq: 1,
  // P0-6：出口授权（内存态；与真实后端一致 —— 重启即清空）。
  exitGrants: [] as ExitGrantView[],
  profiles: [] as NetworkProfile[],
  profileSeq: 1,
  inviteSessions: [] as InviteSessionInfo[],
  inviteSeq: 1,
  appliedPresets: new Set<string>(),
  runtime: structuredClone(MOCK_NODE_RUNTIME) as NodeRuntimeStatus,
  service: structuredClone(MOCK_SERVICE_STATUS) as ServiceStatus,
  logLevel: 'info',
  approvalPolicy: 'auto' as 'auto' | 'manual',
  approvalEntries: [] as {
    nodeId: string;
    identityPubkey: string;
    state: 'pending' | 'approved';
    firstSeenMs: number;
    updatedMs: number;
    note?: string | null;
  }[],
  doctorReports: [] as DoctorReport[],
  // P1-5：事件推送端点（Mock 不真的发网络请求；密钥只存不回显）。
  webhooks: [] as {
    id: string;
    name: string;
    url: string;
    kinds: string[];
    minSeverity: 'info' | 'warn' | 'error';
    enabled: boolean;
    secret: string;
    stats: { delivered: number; failed: number; droppedQueueFull: number; lastError: string | null; lastStatus: number | null; lastAttemptMs: number | null };
  }[],
  agentPolicy: structuredClone(MOCK_AGENT_POLICY) as AgentPolicy,
  agentTasks: [mockAgentTask({ id: 't-mock-1', state: 'done' })] as AgentTask[],
  agentTaskSeq: 1,
  doctorFixedMtu: false,
  optProfiles: [] as import('../api/types').OptimizationProfile[],
  optProfileSeq: 1,
  optCurrentPatch: {
    listenDual: true,
    portMapping: 'off',
    mtu: 1384,
    restoreDefaultStun: false,
    pathHysteresisMs: 5,
    pathSwitchCooldownMs: 5000,
  } as import('../api/types').DoctorConfigPatch,
  relayAccounts: [
    {
      id: 'cf-a1b2c3d4e5f6',
      label: '默认 Cloudflare 演示账号',
      accountId: 'a1b2c3d4e5f60708090a0b0c0d0e0f10',
      accountMasked: 'a1b2…0f10（32 位）',
      tokenMasked: 'mock…demo（40 位）',
      zones: [
        { id: 'zone-example', name: 'example.com' },
        { id: 'zone-demo', name: 'mesh.example.net' },
      ],
      lastSyncedAtMs: Date.now() - 60_000,
    },
  ] as CloudflareAccountSummary[],
  relayRecords: [
    {
      id: 'cf-mobihop-edge-relay',
      kind: 'cloudflareEdgeRoom',
      name: 'mobihop-edge-relay',
      addr: 'relay.example.com',
      blind: true,
      nodeId: null,
      accountRef: 'cf-a1b2c3d4e5f6',
      workerName: 'mobihop-edge-relay',
      domains: ['relay.example.com'],
      hasMonitorDb: true,
      dashboardUrl: 'https://relay.example.com',
      monitorSecretAvailable: true,
      note: null,
      updatedAtMs: Date.now() - 30_000,
    },
  ] as SavedRelayRecord[],
  sharedRelays: [
    {
      kind: 'cloudflareEdgeRoom',
      addr: 'edge-shared.example.com',
      label: 'team-edge-relay',
      hasMonitor: true,
      announcedBy: ['office-nas'],
      activeLocally: false,
    },
  ] as SharedRelayInstance[],
  edgeIps: {
    updatedAtMs: Date.now() - 20_000,
    policy: {
      maxEntries: 20,
      overwriteRule: 'mergeFastest' as EdgePreferredOverwriteRule,
    } as EdgePreferredIpPolicy,
    entries: [
      {
        ip: '104.16.132.229',
        port: 443,
        colo: 'HKG',
        tcpMs: 24,
        httpMs: 42,
        targetDomain: 'relay.example.com',
        source: 'bestcf-wetest-ipv4',
        note: '香港优选',
        pinned: true,
        testedAtMs: Date.now() - 20_000,
      },
      {
        ip: '104.16.133.229',
        port: 443,
        colo: 'SIN',
        tcpMs: 39,
        httpMs: 68,
        targetDomain: 'relay.example.com',
        source: 'bestcf-tc1-mini',
        note: null,
        pinned: false,
        testedAtMs: Date.now() - 20_000,
      },
    ] as EdgePreferredIpEntry[],
  } as EdgePreferredIpStoreSnapshot,
};

/** 模拟网络延迟（毫秒），让 loading 状态在开发期可见。 */
function delay(ms = 120): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** 解析请求体 JSON。 */
async function parseBody<T>(init: RequestInit): Promise<T | undefined> {
  if (typeof init.body !== 'string') return undefined;
  try {
    return JSON.parse(init.body) as T;
  } catch {
    return undefined;
  }
}

/** 从 query string 中解析 `surface` 参数。 */
function readSurface(path: string): CapabilitySurface | undefined {
  const idx = path.indexOf('?');
  if (idx < 0) return undefined;
  const raw = (new URLSearchParams(path.slice(idx + 1)).get('surface') ?? '').toLowerCase();
  return raw === 'webui' || raw === 'gui' || raw === 'cli' ? raw : undefined;
}

/** 解析 query string 中 `client` 参数。 */
function readClient(path: string): McpClient {
  const idx = path.indexOf('?');
  if (idx < 0) return 'claude-code';
  const params = new URLSearchParams(path.slice(idx + 1));
  const raw = (params.get('client') ?? 'claude-code').toLowerCase();
  if (
    raw === 'cursor'
    || raw === 'windsurf'
    || raw === 'cline'
    || raw === 'opencode'
    || raw === 'codex'
    || raw === 'gemini-cli'
    || raw === 'qwen-code'
  ) {
    return raw;
  }
  return 'claude-code';
}

/** 读取请求头（大小写不敏感）。 */
function readHeader(init: RequestInit, name: string): string | null {
  return new Headers(init.headers).get(name);
}

/** 去掉 ETag 引号后与 revision 比较。 */
function matchesRevision(init: RequestInit, revision: string): boolean {
  const raw = readHeader(init, 'If-Match')?.trim() ?? '';
  const value = raw.startsWith('W/') ? raw.slice(2) : raw;
  return value.replace(/^"|"$/g, '') === revision;
}

/** Mock 端候选配置校验（真实校验在 Rust 侧）。 */
function validateNodeConfigUpdate(update: NodeConfigUpdate): NodeConfigValidation {
  const errors: NodeConfigIssue[] = [];
  if (!update.networkName?.trim()) {
    errors.push({ field: 'networkName', message: '网络名称不能为空' });
  }
  if (!/^.+:\d{1,5}$/.test(update.listen?.trim() ?? '')) {
    errors.push({ field: 'listen', message: '监听地址必须是 host:port' });
  }
  if (!update.virtualIpv4 && !update.virtualIpv6) {
    errors.push({ field: 'virtualIpv4', message: '至少需要配置一个虚拟地址' });
  }
  if (update.virtualIpv4 && !isValidCidr(update.virtualIpv4)) {
    errors.push({ field: 'virtualIpv4', message: '虚拟 IPv4 必须是 CIDR' });
  }
  if (update.virtualIpv6 && !update.virtualIpv6.includes('/')) {
    errors.push({ field: 'virtualIpv6', message: '虚拟 IPv6 必须是 CIDR' });
  }
  const seen = new Set<string>();
  update.seeds.forEach((seed: NodeConfigSeed, i) => {
    if (!/^.+:\d{1,5}$/.test(seed.addr ?? '')) {
      errors.push({ field: `seeds[${i}].addr`, message: 'Seed 地址必须是 host:port' });
    }
    if (!/^[0-9a-fA-F]{16}$/.test(seed.nodeId ?? '')) {
      errors.push({ field: `seeds[${i}].nodeId`, message: 'Seed 节点 ID 必须是 16 位十六进制' });
    }
    const key = `${seed.addr}\u0000${seed.nodeId}`;
    if (seen.has(key)) errors.push({ field: 'seeds', message: 'Seed 条目重复' });
    seen.add(key);
  });
  if (update.newPsk !== undefined && update.newPsk !== null && update.newPsk === '') {
    errors.push({ field: 'newPsk', message: '新的入网凭据不能为空字符串' });
  }
  if (update.mtu != null && (update.mtu < 576 || update.mtu > 1384)) {
    errors.push({ field: 'mtu', message: 'MTU 必须在 576..=1384 之间' });
  }
  if (
    update.portMapping != null &&
    !['off', 'auto', 'upnp', 'natpmp', 'pcp'].includes(update.portMapping)
  ) {
    errors.push({ field: 'portMapping', message: '端口映射协议必须是 off / auto / upnp / natpmp / pcp' });
  }
  if (update.portMappingLeaseSecs != null && (update.portMappingLeaseSecs === 0 || update.portMappingLeaseSecs > 604800)) {
    errors.push({ field: 'portMappingLeaseSecs', message: '端口映射租约必须在 1..=604800 秒之间' });
  }
  if (update.portMappingGateway?.trim() && !/^\d{1,3}(\.\d{1,3}){3}$/.test(update.portMappingGateway.trim())) {
    errors.push({ field: 'portMappingGateway', message: '端口映射网关必须是 IPv4 或 IPv6 地址' });
  }
  if (update.controlEndpoint?.trim() && !/^https?:\/\/[^/?#@\\\s]+$/i.test(update.controlEndpoint.trim())) {
    errors.push({ field: 'controlEndpoint', message: '控制面地址只支持 http(s) 主机与端口' });
  }
  if (update.controlEnrollmentToken != null && !update.controlEnrollmentToken.trim()) {
    errors.push({ field: 'controlEnrollmentToken', message: 'enrollment 凭据不能为空字符串' });
  }
  if (update.edgeUrl?.trim()) {
    const raw = update.edgeUrl.trim();
    const authority = raw.replace(/^(https|wss):\/\//i, '');
    const badScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw) && !/^(https|wss):\/\//i.test(raw);
    const badPath = authority.replace(/\/$/, '').includes('/');
    if (
      badScheme ||
      badPath ||
      /[?#]/.test(raw) ||
      !/^[^/?#@\s]+(:\d{1,5})?\/?$/i.test(authority)
    ) {
      errors.push({
        field: 'edgeUrl',
        message: '边缘地址只填域名或主机:端口，不支持 http/ws、路径或查询串',
      });
    }
  }
  if (update.edgeConnectIp?.trim() && !/^[0-9a-fA-F:.]+$/.test(update.edgeConnectIp.trim())) {
    errors.push({ field: 'edgeConnectIp', message: '边缘固定连接 IP 必须是 IPv4 或 IPv6' });
  }
  if (update.edgeMode != null && !['off', 'official', 'custom'].includes(update.edgeMode)) {
    errors.push({ field: 'edgeMode', message: '边缘模式必须是 off / official / custom' });
  }
  if (
    update.edgeConnectIpMode != null &&
    !['autoDns', 'officialAuto', 'custom'].includes(update.edgeConnectIpMode)
  ) {
    errors.push({ field: 'edgeConnectIpMode', message: '固定连接 IP 模式必须是 autoDns / officialAuto / custom' });
  }
  if (update.edgeMode === 'official' && update.edgeConnectIpMode === 'custom') {
    errors.push({ field: 'edgeConnectIpMode', message: '官方边缘模式不支持手动固定连接 IP' });
  }
  if (update.edgeMode === 'custom' && update.edgeConnectIpMode === 'officialAuto') {
    errors.push({ field: 'edgeConnectIpMode', message: '手动边缘地址不支持官方优选 IP' });
  }
  // P0-6：出口节点 / 本机出口能力（与 Rust `collect_update_issues` 同一口径）。
  const exitNode = update.exitNode?.trim();
  if (exitNode) {
    // Mock 设备 ID 仍用 8 位演示值，因此这里同时接受 8 / 16 位；真实后端只接受 16 位。
    if (!/^(?:[0-9a-fA-F]{8}|[0-9a-fA-F]{16})$/.test(exitNode)) {
      errors.push({ field: 'exitNode', message: '出口节点 ID 必须是 16 位十六进制' });
    } else if (exitNode === '0000000000000000') {
      errors.push({ field: 'exitNode', message: '出口节点不能全零（不需要出口时请清空该字段）' });
    }
  }
  const exitCapability = update.exitCapability?.trim();
  if (exitCapability && !['off', 'direct', 'proxy'].includes(exitCapability.toLowerCase())) {
    errors.push({ field: 'exitCapability', message: '出口能力必须是 off / direct / proxy' });
  }
  const failMode = update.exitFailMode?.trim().toLowerCase();
  if (failMode && !['closed', 'open', 'fail-closed', 'fail-open'].includes(failMode)) {
    errors.push({ field: 'exitFailMode', message: '出口故障策略必须是 closed / open' });
  }
  if (update.exitProxyEndpoint?.trim() && !/^.+:\d{1,5}$/.test(update.exitProxyEndpoint.trim())) {
    errors.push({ field: 'exitProxyEndpoint', message: '代理出口入站地址必须是 host:port' });
  }
  if (update.exitQuotaBytes != null && (!Number.isSafeInteger(update.exitQuotaBytes) || update.exitQuotaBytes < 0)) {
    errors.push({ field: 'exitQuotaBytes', message: '出口字节配额必须是非负整数' });
  }
  if (update.exitQuotaFlows != null && (!Number.isSafeInteger(update.exitQuotaFlows) || update.exitQuotaFlows < 0)) {
    errors.push({ field: 'exitQuotaFlows', message: '出口并发流配额必须是非负整数' });
  }
  const gatewayMode = update.gatewayMode?.trim().toLowerCase();
  if (gatewayMode && !['user-nat', 'kernel-nat'].includes(gatewayMode)) {
    errors.push({ field: 'gatewayMode', message: '网关模式必须是 user-nat / kernel-nat' });
  }
  if (update.gatewayLanIp?.trim() && !/^\d{1,3}(\.\d{1,3}){3}$/.test(update.gatewayLanIp.trim())) {
    errors.push({ field: 'gatewayLanIp', message: 'user-nat 的 LAN 源地址必须是 IPv4 地址' });
  }
  if (update.gatewayLanInterface?.trim() && /\s/.test(update.gatewayLanInterface.trim())) {
    errors.push({ field: 'gatewayLanInterface', message: 'kernel-nat 的 LAN 出接口名不能包含空白字符' });
  }
  for (const raw of update.staticRoutes ?? []) {
    const value = raw.trim();
    if (!value) continue;
    if (!isValidCidr(value) && !/^[0-9a-fA-F:]+\/\d{1,3}$/.test(value)) {
      errors.push({ field: 'staticRoutes', message: '静态导入路由必须是合法 CIDR' });
    } else if (value.endsWith('/0')) {
      errors.push({ field: 'staticRoutes', message: '静态导入路由不允许 /0（会覆盖默认路由）' });
    }
  }
  for (const raw of update.advertiseSubnets ?? []) {
    const value = raw.trim();
    if (!value) continue;
    if (value.includes(':')) {
      errors.push({ field: 'advertiseSubnets', message: '当前子网网关仅支持 IPv4 宣告子网' });
    } else if (!isValidCidr(value)) {
      errors.push({ field: 'advertiseSubnets', message: '宣告子网必须是合法 IPv4 CIDR' });
    } else if (value.endsWith('/0')) {
      errors.push({ field: 'advertiseSubnets', message: '宣告子网不允许 /0（会宣告黑洞路由）' });
    }
  }
  return { valid: errors.length === 0, errors };
}

/** 校验 CIDR 前缀（与 Rust 侧 `ipnet::IpNet::parse` 近似）。 */
function isValidCidr(prefix: string): boolean {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(prefix.trim());
  if (!m) return false;
  const octets = [m[1], m[2], m[3], m[4]].map((n) => Number(n));
  if (octets.some((n) => n > 255)) return false;
  const bits = Number(m[5]);
  return bits >= 0 && bits <= 32;
}

/** 找到可应用配方；未知或未开放时抛出明确错误。 */
function supportedPreset(presetId: string): PresetCatalogItem {
  const preset = MOCK_PRESETS.find((item) => item.id === presetId);
  if (!preset) throw new Error(`未知配方：${presetId}`);
  if (preset.status !== 'supported') {
    throw new Error(`配方「${preset.name}」当前不可应用：${preset.reason ?? '尚未接入真实配置写入'}`);
  }
  return preset;
}

/** Mock 字段差异；真实差异由节点侧读取 TOML 生成。 */
function mockPresetChanges(presetId: string): PresetChange[] {
  if (state.appliedPresets.has(presetId)) return [];
  if (presetId === 'safe-hardening') {
    return [
      {
        field: 'acl_require_default_deny',
        label: 'ACL 默认拒绝',
        from: null,
        to: 'true',
      },
      {
        field: 'acl_forbid_any_allow',
        label: '禁止 ACL Any Allow',
        from: null,
        to: 'true',
      },
      {
        field: 'acl_max_allow_rules',
        label: 'ACL Allow 规则上限',
        from: null,
        to: '32',
      },
    ];
  }
  return [
    {
      field: 'mtu',
      label: '隧道 MTU',
      from: '1384',
      to: '1380',
    },
  ];
}

/** 应用配方：保存上一版、递增 revision，但**绝不自动重启**。 */
function applyMockPreset(presetId: string, init: RequestInit): PresetApplyResult {
  const preset = supportedPreset(presetId);
  if (!matchesRevision(init, state.nodeConfig.revision)) {
    throw new Error('配置已被修改（revision 不匹配）');
  }
  const changes = mockPresetChanges(preset.id);
  state.appliedPresets.add(preset.id);
  state.nodeConfigPrevious = state.nodeConfig;
  state.nodeConfigSeq += 1;
  state.nodeConfig = {
    ...state.nodeConfig,
    revision: `mock-config-r${state.nodeConfigSeq}`,
    updatedAtMs: Date.now(),
    rollbackAvailable: true,
  };
  return {
    presetId: preset.id,
    name: preset.name,
    snapshot: state.nodeConfig,
    changes,
    warnings: preset.warnings,
    requiresRestart: preset.requiresRestart,
    rollbackAvailable: true,
  };
}

/** Mock 的热加载结果（与真实后端的 `NodeConfigApplyInfo` 同形）。 */
function mockApplyInfo(liveFields: string[], restartFields: string[]): NodeConfigApplyInfo {
  const live = liveFields.length > 0 ? liveFields.join(' / ') : '配置';
  return {
    appliedLive: liveFields.length > 0,
    requiresRestart: restartFields.length > 0,
    liveFields,
    restartFields,
    note:
      restartFields.length === 0
        ? `Mock：${live}已立即生效，无需重启。`
        : `Mock：${live}已立即生效；${restartFields.join(' / ')}需要重启节点后生效。`,
  };
}

/* ------------------------------------------------------------------------ */
/* Phase D：ACL 模拟与审批（演示数据）                                         */
/* ------------------------------------------------------------------------ */

/** 演示用审批队列：一条待审批 + 一条已使用（说明一次性语义）。 */
const mockApprovals: ApprovalView[] = [
  {
    id: 'appr-demo-1',
    state: 'pending',
    action: 'admin',
    callerAgent: 'codex-home',
    callerDevice: '0011223344556677',
    target: 'win11__shell_exec',
    requestedAtMs: Date.now() - 60_000,
    expiresAtMs: Date.now() + 240_000,
    reason: 'rule allow-admin requires approval',
    paramsDigest: '8f14e45fceea167a5a36dedd4bea2543b3f7d9a0e7c2d6a1b4c8f0e3d5a7b9c',
  },
  {
    id: 'appr-demo-0',
    state: 'consumed',
    action: 'execute',
    callerAgent: 'codex-home',
    callerDevice: '0011223344556677',
    target: 'win11__shell_exec',
    requestedAtMs: Date.now() - 600_000,
    expiresAtMs: Date.now() - 300_000,
    reason: 'rule allow-exec requires approval',
    decidedAtMs: Date.now() - 540_000,
    decidedBy: 'local-console',
  },
];

let mockLeases: import('../api/types').ApprovalLeaseView[] = [];

let mockRevocations: import('../api/types').RevocationInfo = {
  version: 0,
  issuerPubkey: '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff',
  revoked: [],
  isIssuer: true,
};

const mockMcpConfigured = new Set<string>(['claude-code']);

const MOCK_MCP_DETECT_SPECS: ReadonlyArray<{
  id: string;
  label: string;
  path: string;
  exists: boolean;
  configFormat: string;
}> = [
  { id: 'claude-code', label: 'Claude Code', path: '/mock/home/.claude.json', exists: true, configFormat: 'json_mcp_servers' },
  { id: 'cursor', label: 'Cursor', path: '/mock/home/.cursor/mcp.json', exists: true, configFormat: 'json_mcp_servers' },
  { id: 'windsurf', label: 'Windsurf', path: '/mock/home/.codeium/windsurf/mcp_config.json', exists: false, configFormat: 'json_mcp_servers' },
  { id: 'cline', label: 'Cline', path: '/mock/home/cline_mcp_settings.json', exists: false, configFormat: 'json_mcp_servers' },
  { id: 'opencode', label: 'OpenCode', path: '/mock/home/.config/opencode/opencode.json', exists: true, configFormat: 'json_opencode_mcp' },
  { id: 'codex', label: 'Codex', path: '/mock/home/.codex/config.toml', exists: true, configFormat: 'toml_mcp_servers' },
  { id: 'gemini-cli', label: 'Gemini CLI', path: '/mock/home/.gemini/settings.json', exists: false, configFormat: 'json_mcp_servers' },
  { id: 'qwen-code', label: 'Qwen Code', path: '/mock/home/.qwen/settings.json', exists: false, configFormat: 'json_mcp_servers' },
];

function mockMcpPathFor(id: string): string {
  return MOCK_MCP_DETECT_SPECS.find((spec) => spec.id === id)?.path ?? `/mock/home/.mcp/${id}.json`;
}

let mockAuthorizationPolicy: import('../api/types').AuthorizationPolicy = {
  name: 'mock-agent-policy',
  version: 1,
  default_action: 'deny',
  rules: [
    {
      id: 'allow-read-fs',
      caller_agent: null,
      caller_device: null,
      target: '*',
      action: 'read',
      effect: 'allow',
      requires_approval: false,
      required_tags: [],
      priority: 10,
    },
    {
      id: 'execute-needs-approval',
      caller_agent: null,
      caller_device: null,
      target: '*',
      action: 'execute',
      effect: 'allow',
      requires_approval: true,
      required_tags: [],
      priority: 20,
    },
  ],
  require_dual_signature: false,
  allow_admin_without_approval: false,
};

let mockTrust: TrustView = {
  mode: 'personal_mutual',
  label: '个人同网互信',
  description: '已加密且未吊销的同网设备可直接访问显式共享的 Harness 与沙箱内只读工具。',
  modes: [
    { id: 'personal_mutual', label: '个人同网互信', description: '同网设备可访问显式共享的只读工具。' },
    { id: 'team_governed', label: '团队受控共享', description: '仅可信设备名单可访问，写入/执行首次审批。' },
    { id: 'strict_zero_trust', label: '严格零信任', description: '仅显式白名单可访问，写入/执行逐次审批。' },
  ],
  trustedDevices: [],
  explicitAllowlist: [],
  migratedFromLegacy: false,
  hasControlAnchor: false,
  editable: true,
  note: 'Mock 信任模式：仅用于界面演示，不改变真实网络行为。',
};

let mockLocalAcl: LocalAclView = {
  installed: true,
  source: 'local',
  editable: true,
  controlManaged: false,
  version: 1,
  defaultAction: 'deny',
  rules: [
    { priority: 0, action: 'deny', src: 'any', dst: 'any', protocol: 'tcp', dstPort: 22, srcTags: [] },
    { priority: 10, action: 'allow', src: 'any', dst: 'any', protocol: 'tcp', dstPort: 443, srcTags: [] },
  ],
  forbidAnyAllow: false,
  requireDefaultDeny: true,
  maxAllowRules: 64,
  note: '纯 P2P 模式：ACL 由本机身份密钥签发并落盘，保存后立即在数据面生效。',
};

/** 演示用 ACL：与 `acl_sim` 的口径一致（命中即停 + 默认拒绝）。 */
function mockAclSimulate(body: AclSimRequest | null): AclSimResponse {
  const protocol = (body?.protocol ?? 'tcp').toLowerCase();
  const port = body?.destPort;
  const denySsh = protocol === 'tcp' && port === 22;
  return {
    installed: true,
    aclVersion: 3,
    action: denySsh ? 'deny' : 'allow',
    reason: denySsh
      ? '阻断：命中第 1 条规则（priority 0）'
      : '放行：命中第 2 条规则（priority 10）',
    matchedRule: denySsh
      ? { index: 1, priority: 0, action: 'deny' }
      : { index: 2, priority: 10, action: 'allow' },
    evaluatedRules: denySsh ? 1 : 2,
    totalRules: 2,
    defaultAction: 'deny',
    note: '模拟使用本机当前已安装的 ACL（控制面下发的那一份），不改计数、不写配置；未安装策略时数据面直通。',
  };
}

/** Mock 档案目录：场景表固定，占用网段由当前档案推导。 */
function mockProfileCatalog(): NetworkProfileCatalog {
  return {
    profiles: state.profiles,
    activeId: state.profiles.find((item) => item.active)?.id ?? null,
    currentNetworkName: state.nodeConfig.networkName,
    suggestedVirtualIpv4: `10.77.${1 + (state.profiles.length % 20)}.1/24`,
    occupied: state.profiles.map((item) => ({
      cidr: item.virtualIpv4,
      source: 'profile',
      label: item.name,
    })),
    scenarios: [
      { id: 'default', name: '默认配置', hint: '只创建网络身份，不套用任何场景配方。', icon: 'laptop' },
      { id: 'home-remote', name: '家庭远程访问', hint: '在外面访问家里的电脑和 NAS。', icon: 'home' },
      { id: 'office-branch', name: '办公分支互联', hint: '把办公室与出差设备连成一个网。', icon: 'office' },
      { id: 'nas-private-cloud', name: 'NAS 私有云', hint: '私有云盘与备份流量走独立网段。', icon: 'nas' },
      { id: 'game-lan', name: '游戏联机', hint: '低延迟直连优先的临时局域网。', icon: 'game' },
      { id: 'dev-lab', name: '开发联调', hint: '开发机与测试机互通的临时网络。', icon: 'code' },
    ],
  };
}

/** D8-P2：多网络实例页面在 Mock 模式下的可增删样本（仅用于前端开发，不代表真实数据面）。 */
const mockMultiStatus: MultiStatus = {
  schema: 1,
  manifest: 'E:\\Projects\\MobiHop\\demo\\multi-instance.toml',
  managerPid: 4242,
  managerState: 'running',
  startedAtMs: Date.now() - 86_400_000,
  updatedAtMs: Date.now() - 2_000,
  instances: [
    {
      id: 'home',
      label: '家庭网络',
      configPath: 'E:\\Projects\\MobiHop\\demo\\home.toml',
      networkName: 'mobi-home-lab',
      virtualIpv4: '10.88.1.1/24',
      state: 'running',
      pid: 4242,
      error: null,
      startedAtMs: Date.now() - 86_400_000,
      stoppedAtMs: null,
    },
    {
      id: 'office',
      label: '办公室',
      configPath: 'E:\\Projects\\MobiHop\\demo\\office.toml',
      networkName: 'mobi-office-lab',
      virtualIpv4: '10.88.2.1/24',
      state: 'failed',
      pid: null,
      error: 'TUN 接口已被占用（mock 样本）',
      startedAtMs: Date.now() - 86_300_000,
      stoppedAtMs: Date.now() - 2_000,
    },
    {
      id: 'lab',
      label: '实验网络',
      configPath: 'E:\\Projects\\MobiHop\\demo\\lab.toml',
      networkName: '',
      virtualIpv4: null,
      state: 'disabled',
      pid: null,
      error: null,
      startedAtMs: null,
      stoppedAtMs: null,
    },
  ],
};

/**
 * Mock 请求处理器。签名与 `src/api/client.ts` 的 `registerMockHandler` 一致。
 */
export async function handleMockRequest(path: string, init: RequestInit): Promise<unknown> {
  const method = (init.method ?? 'GET').toUpperCase();
  const queryIdx = path.indexOf('?');
  const clean = (queryIdx < 0 ? path : path.slice(0, queryIdx)).replace(/\/+$/, '') || '/';
  await delay();

  // 远程开机（Wake-on-LAN）：Mock 契约与 `/api/v1/wol/*` 完全一致。
  if (clean.startsWith('/api/v1/wol')) {
    const now = Date.now();
    const mask = (mac: string) => {
      const compact = mac.replace(/[:-]/g, '').toUpperCase();
      return /^[0-9A-F]{12}$/.test(compact)
        ? `${compact.slice(0, 2)}:${compact.slice(2, 4)}:**:**:${compact.slice(8, 10)}:${compact.slice(10, 12)}`
        : '**';
    };
    if (clean === '/api/v1/wol/overview' && method === 'GET') return structuredClone(state.wol);
    if (clean === '/api/v1/wol/attempts' && method === 'GET') {
      return { attempts: structuredClone(state.wol.attempts) };
    }
    if (clean === '/api/v1/wol/probe' && method === 'POST') {
      const body = await parseBody<{ interfaceId?: string }>(init);
      const iface = state.wol.interfaces.find((item) => item.id === body?.interfaceId);
      if (!iface) throw new Error('未找到网卡');
      return {
        interfaceId: iface.id,
        interfaceName: iface.name,
        checkedAtMs: now,
        magicPacket: { state: 'enabled', detail: '高级属性「Wake on Magic Packet」= Enabled（Mock）' },
        wakeArmed: { state: 'enabled', detail: '已列入 powercfg wake_armed（Mock）' },
        fastStartupDisabled: { state: 'enabled', detail: 'HiberbootEnabled = 0（Mock）' },
        overall: 'ready',
        sleepStates: ['待机 (S3)（Mock）'],
        notes: [],
        commands: {
          inspect: "Get-NetAdapter -Physical | Select-Object Name, MacAddress",
          fixPowercfg: `powercfg /deviceenablewake "${iface.name}"`,
          fixMagicPacket: `Set-NetAdapterAdvancedProperty -Name '${iface.name}' -DisplayName 'Wake on Magic Packet' -DisplayValue 'Enabled'`,
          fixFastStartup: 'reg add "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power" /v HiberbootEnabled /t REG_DWORD /d 0 /f',
        },
      };
    }
    if (clean === '/api/v1/wol/target/enable' && method === 'POST') {
      const body = await parseBody<{ interfaceId?: string; helperNodeId?: string }>(init);
      const iface = state.wol.interfaces.find((item) => item.id === body?.interfaceId);
      if (!iface) throw new Error('未找到网卡');
      if (!body?.helperNodeId) throw new Error('辅助设备节点 ID 非法');
      state.wol.target = {
        enabled: true,
        interfaceId: iface.id,
        interfaceName: iface.name,
        macMasked: mask(iface.mac),
        helperNodeId: body.helperNodeId,
        grantId: null,
        hasGrant: false,
        verifiedAtMs: null,
        createdAtMs: now,
      };
      return structuredClone(state.wol);
    }
    if (clean === '/api/v1/wol/target/disable' && method === 'POST') {
      if (!state.wol.target) throw new Error('尚未配置远程开机目标');
      state.wol.target = { ...state.wol.target, enabled: false, grantId: null, hasGrant: false };
      return structuredClone(state.wol);
    }
    if (clean === '/api/v1/wol/grants' && method === 'POST') {
      if (!state.wol.target) throw new Error('尚未配置远程开机目标');
      if (!state.wol.target.enabled) throw new Error('请先开启「允许通过远程开机启动」');
      const grantId = `wake-grant-mock-${now}`;
      state.wol.target = { ...state.wol.target, grantId, hasGrant: true };
      return {
        grantId,
        link: `mobihop://wake/v1/mock-${now}`,
        createdAtMs: now,
      };
    }
    if (clean.startsWith('/api/v1/wol/grants/') && method === 'DELETE') {
      const id = decodeURIComponent(clean.slice('/api/v1/wol/grants/'.length));
      if (!state.wol.target || state.wol.target.grantId !== id) throw new Error('开机凭据不存在或已失效');
      state.wol.target = { ...state.wol.target, enabled: false, grantId: null, hasGrant: false };
      return structuredClone(state.wol);
    }
    if (clean === '/api/v1/wol/targets' && method === 'POST') {
      const body = await parseBody<{ link?: string }>(init);
      const link = (body?.link ?? '').trim();
      if (!link.startsWith('mobihop://wake/v1/') || link.length > 4096) {
        throw new Error('不是 MobiHop 开机信息链接（应以 mobihop://wake/v1/ 开头）');
      }
      if (state.wol.targets.some((item) => item.targetNodeId === 'f10c2aa9')) {
        throw new Error('该设备已登记为可开机设备（如需更新请先移除）');
      }
      state.wol.targets.push({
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
      });
      return structuredClone(state.wol);
    }
    if (clean.startsWith('/api/v1/wol/targets/') && method === 'DELETE') {
      const nodeId = decodeURIComponent(clean.slice('/api/v1/wol/targets/'.length));
      if (!state.wol.targets.some((item) => item.targetNodeId === nodeId)) throw new Error('未找到可开机设备');
      state.wol.targets = state.wol.targets.filter((item) => item.targetNodeId !== nodeId);
      return structuredClone(state.wol);
    }
    if (/^\/api\/v1\/wol\/targets\/[^/]+\/wake$/.test(clean) && method === 'POST') {
      const nodeId = decodeURIComponent(clean.split('/')[5] ?? '');
      const body = await parseBody<{ test?: boolean }>(init);
      const target = state.wol.targets.find((item) => item.targetNodeId === nodeId);
      if (!target) throw new Error('未找到可开机设备');
      if (target.online) throw new Error('目标已在线，无需唤醒');
      if (!target.helperOnline) throw new Error('辅助设备离线，无法发送唤醒包');
      const requestId = `wake-${now}`;
      const attempt = {
        atMs: now,
        targetNodeId: nodeId,
        helperNodeId: target.helperNodeId,
        requestId,
        result: 'waiting',
        detail: '已发送唤醒包，等待目标上线',
        test: Boolean(body?.test),
      };
      target.lastAttempt = attempt;
      state.wol.attempts.push(attempt);
      return {
        accepted: true,
        targetNodeId: nodeId,
        helperNodeId: target.helperNodeId,
        requestId,
        packets: 6,
        message: '已发送唤醒包，目标尚未上线；这不等于开机成功。',
      };
    }
    if (clean === '/api/v1/wol/test-send' && method === 'POST') {
      const body = await parseBody<{ interfaceId?: string; mac?: string }>(init);
      const iface = state.wol.interfaces.find((item) => item.id === body?.interfaceId) ?? state.wol.interfaces[0];
      const compact = (body?.mac ?? '').replace(/[:-]/g, '');
      if (!/^[0-9A-Fa-f]{12}$/.test(compact) || parseInt(compact.slice(0, 2), 16) & 1) {
        throw new Error('MAC 地址格式非法或为组播地址');
      }
      return { sent: true, packets: 6, interface: iface.name, broadcast: iface.broadcast, macMasked: mask(compact) };
    }
    if (clean === '/api/v1/wol/helper/config' && method === 'POST') {
      const body = await parseBody<{ enabled?: boolean; interfaceName?: string | null; allowGlobalBroadcast?: boolean }>(init);
      state.wol.helper = {
        ...state.wol.helper,
        enabled: Boolean(body?.enabled),
        interfaceName: body?.interfaceName ?? null,
        allowGlobalBroadcast: body?.allowGlobalBroadcast ?? state.wol.helper.allowGlobalBroadcast,
      };
      return structuredClone(state.wol);
    }
    if (/^\/api\/v1\/wol\/helper\/targets\/[^/]+$/.test(clean) && method === 'DELETE') {
      const nodeId = decodeURIComponent(clean.slice('/api/v1/wol/helper/targets/'.length));
      if (!state.wol.helper.registrations.some((item) => item.targetNodeId === nodeId)) throw new Error('未找到登记的目标');
      state.wol.helper.registrations = state.wol.helper.registrations.filter((item) => item.targetNodeId !== nodeId);
      return structuredClone(state.wol);
    }
    if (clean.startsWith('/api/v1/wol/helper/targets/') && clean.includes('/controllers/') && method === 'DELETE') {
      const parts = clean.split('/');
      const nodeId = decodeURIComponent(parts[6] ?? '');
      const controller = decodeURIComponent(parts[8] ?? '');
      const reg = state.wol.helper.registrations.find((item) => item.targetNodeId === nodeId);
      if (!reg || !reg.allowedControllers.includes(controller)) throw new Error('未找到控制器授权');
      reg.allowedControllers = reg.allowedControllers.filter((item) => item !== controller);
      return structuredClone(state.wol);
    }
    if (/^\/api\/v1\/wol\/helper\/controllers\/[^/]+$/.test(clean) && method === 'DELETE') {
      const controller = decodeURIComponent(clean.slice('/api/v1/wol/helper/controllers/'.length));
      let removed = false;
      for (const reg of state.wol.helper.registrations) {
        if (reg.allowedControllers.includes(controller)) {
          reg.allowedControllers = reg.allowedControllers.filter((item) => item !== controller);
          removed = true;
        }
      }
      if (!removed) throw new Error('未找到控制器授权');
      return structuredClone(state.wol);
    }
  }

  // D8-P2/P3：多网络实例状态与热增删（Mock 只模拟控制面，不模拟 TUN / 数据面）。
  if (clean === '/api/v1/multi/setup') {
    if (method === 'GET') {
      return {
        managed: false,
        configPath: '/mock/mobihop/node.toml',
        manifestPath: '/mock/mobihop/multi-instance.toml',
        currentNetworkName: 'mock-home',
        currentVirtualIpv4: '10.77.1.1/24',
        currentVirtualIpv4Auto: false,
        blockers: [],
        profiles: [{
          id: 'mock-office',
          name: '公司网络',
          networkName: 'mock-office-net',
          virtualIpv4: '10.77.2.1/24',
          virtualIpv4Auto: false,
          selectable: true,
        }],
      };
    }
    if (method === 'POST') {
      const body = await parseBody<{ profileId?: string; confirm?: boolean }>(init);
      if (!body?.confirm) throw new Error('启用多网并发必须显式确认（confirm=true）');
      if (!body.profileId?.trim()) throw new Error('请选择第二网络档案');
      return {
        enabled: true,
        restartRequired: true,
        manifestPath: '/mock/mobihop/multi-instance.toml',
        instanceIds: ['primary', body.profileId.trim()],
        message: '已生成多网并发配置；请重启节点以进入多网并发模式。',
      };
    }
  }
  if (clean === '/api/v1/multi/setup/disable' && method === 'POST') {
    const body = await parseBody<{ confirm?: boolean }>(init);
    if (!body?.confirm) throw new Error('退出多网并发必须显式确认（confirm=true）');
    return {
      enabled: false,
      restartRequired: true,
      manifestPath: '/mock/mobihop/multi-instance.toml',
      instanceIds: [],
      message: '已移除多网并发启动标记；请重启节点恢复单网卡主网络。',
    };
  }
  if (clean === '/api/v1/multi/instances') {
    if (method === 'GET') {
      return structuredClone(mockMultiStatus);
    }
    if (method === 'POST') {
      const body = await parseBody<MultiAddRequest>(init);
      if (!body?.confirm) throw new Error('添加多网络实例需要 confirm = true');
      const id = body.id?.trim();
      if (!id) throw new Error('实例 id 不能为空');
      if (mockMultiStatus.instances.some((item) => item.id === id)) {
        throw new Error(`实例 ${id} 已存在`);
      }
      if (!body.config?.trim()) throw new Error('实例配置文件路径不能为空');
      mockMultiStatus.instances.push({
        id,
        label: body.name?.trim() || id,
        configPath: body.config.trim(),
        networkName: '',
        virtualIpv4: null,
        state: 'starting',
        pid: null,
        error: null,
        startedAtMs: Date.now(),
        stoppedAtMs: null,
      });
      mockMultiStatus.updatedAtMs = Date.now();
      return structuredClone(mockMultiStatus);
    }
  }
  if (method === 'DELETE' && clean.startsWith('/api/v1/multi/instances/')) {
    const body = await parseBody<{ confirm?: boolean }>(init);
    if (!body?.confirm) throw new Error('移除多网络实例需要 confirm = true');
    const id = decodeURIComponent(clean.slice('/api/v1/multi/instances/'.length));
    const index = mockMultiStatus.instances.findIndex((item) => item.id === id);
    if (index < 0) throw new Error(`实例 ${id} 不存在`);
    // Mock 没有第二个控制台：当前页面本身就是 home 的控制 API。
    if (id === 'home') throw new Error('不能移除正在服务本次请求的实例（请从另一个实例的控制台操作）');
    const entry = mockMultiStatus.instances[index];
    const enabledCount = mockMultiStatus.instances.filter((item) => item.state !== 'disabled').length;
    if (entry.state !== 'disabled' && enabledCount <= 2) {
      throw new Error('多网络至少需要两个启用实例；请先添加新实例');
    }
    mockMultiStatus.instances.splice(index, 1);
    mockMultiStatus.updatedAtMs = Date.now();
    return structuredClone(mockMultiStatus);
  }

  // POST /api/v1/agent/tasks/{id}/{action}
  if (method === 'POST' && clean.startsWith('/api/v1/agent/tasks/')) {
    const body = await parseBody<{ confirm?: boolean }>(init);
    if (!body?.confirm) throw new Error('任务动作必须显式确认（confirm=true）');
    const rest = clean.slice('/api/v1/agent/tasks/'.length);
    const [rawId, action] = rest.split('/');
    const id = decodeURIComponent(rawId ?? '');
    if (!['approve', 'deny', 'cancel'].includes(action ?? '')) {
      throw new Error(`未知任务动作: ${action}`);
    }
    const index = state.agentTasks.findIndex((task) => task.id === id);
    if (index < 0) throw new Error(`任务不存在: ${id}`);
    const current = state.agentTasks[index];
    const nextState =
      action === 'approve' ? 'queued' : action === 'deny' ? 'denied' : 'cancelled';
    const updated: AgentTask = {
      ...current,
      state: nextState as AgentTask['state'],
      error: action === 'deny' ? '用户拒绝执行' : action === 'cancel' ? '用户取消' : current.error,
      finishedAtMs: action === 'deny' || action === 'cancel' ? Date.now() : null,
    };
    state.agentTasks[index] = updated;
    return updated;
  }

  // Phase 2/4：信任模式与本机 ACL
  if (method === 'GET' && clean === '/api/v1/trust') return mockTrust;
  if (method === 'PUT' && clean === '/api/v1/trust') {
    const body = await parseBody<{ mode?: string; trustedDevices?: string[]; explicitAllowlist?: string[] }>(init);
    const option = mockTrust.modes.find((item) => item.id === body?.mode);
    if (!option) throw new Error(`不支持的信任模式: ${body?.mode ?? '(空)'}`);
    mockTrust = {
      ...mockTrust,
      mode: option.id,
      label: option.label,
      description: option.description,
      trustedDevices: body?.trustedDevices ?? mockTrust.trustedDevices,
      explicitAllowlist: body?.explicitAllowlist ?? mockTrust.explicitAllowlist,
    };
    return mockTrust;
  }
  if (method === 'GET' && clean === '/api/v1/acl/local') return mockLocalAcl;
  if (method === 'PUT' && clean === '/api/v1/acl/local') {
    const body = await parseBody<{ defaultAction?: string; rules?: LocalAclView['rules'] }>(init);
    mockLocalAcl = {
      ...mockLocalAcl,
      installed: true,
      source: 'local',
      version: (mockLocalAcl.version ?? 0) + 1,
      defaultAction: body?.defaultAction === 'allow' ? 'allow' : 'deny',
      rules: body?.rules ?? [],
    };
    return mockLocalAcl;
  }
  if (method === 'DELETE' && clean === '/api/v1/acl/local') {
    mockLocalAcl = {
      ...mockLocalAcl,
      installed: false,
      source: 'none',
      version: null,
      defaultAction: null,
      rules: [],
    };
    return mockLocalAcl;
  }

  // Phase 4：审计校验与签名导出（Mock 显式标注演示，不伪造真实签名）
  if (method === 'GET' && clean === '/api/v1/agent/audit/verify') {
    return {
      entries: MOCK_AUDIT_LOG.length,
      chained: 0,
      legacy: MOCK_AUDIT_LOG.length,
      ok: true,
      head: '',
    };
  }
  if (method === 'GET' && clean === '/api/v1/agent/audit/export') {
    throw new Error('Mock 模式未挂载节点身份私钥，不能生成真实签名审计包');
  }

  // Phase D：ACL 模拟（只读）
  if (method === 'POST' && clean === '/api/v1/acl/simulate') {
    const body = await parseBody<AclSimRequest>(init);
    if (!body?.sourceIp || !body?.destIp) throw new Error('sourceIp / destIp 必填');
    return mockAclSimulate(body);
  }

  // Phase D：审批队列
  if (method === 'GET' && clean === '/api/v1/agent/approvals') {
    const res: ApprovalList = {
      pending: mockApprovals.filter((a) => a.state === 'pending').length,
      total: mockApprovals.length,
      approvals: [...mockApprovals],
      leases: mockLeases.filter((lease) => lease.expiresAtMs > Date.now()),
      policyActive: true,
      note: '审批只对「已启用授权策略」的节点生效：策略文件存在时，高危/需审批的远端工具调用会挂起并等待批准；批准只放行一次。',
    };
    return res;
  }
  if (method === 'GET' && clean === '/api/v1/agent/approvals/leases') {
    return { leases: mockLeases.filter((lease) => lease.expiresAtMs > Date.now()), note: 'Mock 租约：仅用于界面演示。' };
  }
  if (method === 'DELETE' && clean.startsWith('/api/v1/agent/approvals/leases/')) {
    const id = decodeURIComponent(clean.slice('/api/v1/agent/approvals/leases/'.length));
    mockLeases = mockLeases.filter((lease) => lease.id !== id);
    return { id, revoked: true };
  }
  if (method === 'POST' && clean.startsWith('/api/v1/agent/approvals/')) {
    const id = decodeURIComponent(clean.slice('/api/v1/agent/approvals/'.length));
    const body = await parseBody<{ approve?: boolean; by?: string; leaseMs?: number }>(init);
    const index = mockApprovals.findIndex((a) => a.id === id);
    if (index < 0) throw new Error(`找不到审批 ${id}`);
    if (mockApprovals[index].state !== 'pending') {
      throw new Error(`审批 ${id} 已不是挂起状态`);
    }
    const updated: ApprovalView = {
      ...mockApprovals[index],
      state: body?.approve ? 'approved' : 'denied',
      decidedAtMs: Date.now(),
      decidedBy: body?.by ?? 'local-console',
    };
    mockApprovals[index] = updated;
    if (body?.approve && body.leaseMs && body.leaseMs > 0) {
      const now = Date.now();
      mockLeases.push({
        id: `lease-${now}`,
        callerDevice: updated.callerDevice,
        callerAgent: updated.callerAgent,
        target: updated.target,
        action: updated.action,
        grantedBy: updated.decidedBy ?? 'local-console',
        grantedAtMs: now,
        expiresAtMs: now + body.leaseMs,
        reason: updated.reason,
      });
    }
    return updated;
  }

  // Phase 4：中继部署的重型端点（账号管理、注册表写、优选 CRUD/探测、部署/回滚/删除）
  // 已迁移到官方内置插件 com.mobihop.relay-deploy；Core 只保留轻量只读视图与配置写入。
  const relayMoved = () =>
    new ApiError(
      '该中继部署端点已迁移到官方内置插件「中继部署」（com.mobihop.relay-deploy）；请在 WebUI「插件」安装并启用插件后使用插件界面。Core 仅保留 GET /api/v1/relay/registry、GET /api/v1/relay/edge-ips 与 POST /api/v1/relay/deploy/apply。',
      410,
      '',
      'gone',
    );
  // Phase 4：中继部署原生 Companion 作业代理由宿主转发；纯 mock 模式不挂载 Companion。
  if (clean.startsWith('/api/v1/relay-deploy/')) {
    const sub = clean.slice('/api/v1/relay-deploy/'.length);
    if (method === 'POST' && sub === 'approvals') {
      return {
        ok: true,
        approvalId: 'mock-approval-demo',
        tool: 'job_start',
        expiresAtMs: Date.now() + 5 * 60 * 1000,
      };
    }
    throw new ApiError(
      '演示模式未挂载原生 Companion；中继部署作业请在启用 com.mobihop.relay-deploy 插件的在线节点上使用',
      503,
      '',
      'unavailable',
    );
  }
  if (clean.startsWith('/api/v1/relay/accounts')) {
    throw relayMoved();
  }
  if (clean.startsWith('/api/v1/relay/registry')) {
    const rest = clean.slice('/api/v1/relay/registry'.length).replace(/^\//, '');
    if (method === 'GET' && rest === '') {
      const localEdge = (state.nodeConfig.edgeUrl ?? '').replace(/^wss?:\/\//, '').replace(/:443$/, '').toLowerCase();
      const snapshot: RelayRegistrySnapshot = {
        accounts: state.relayAccounts.map((a) => ({ ...a })),
        records: state.relayRecords.map((r) => ({ ...r })),
        sharedInstances: state.sharedRelays.map((s) => ({
          ...s,
          activeLocally:
            s.kind === 'cloudflareEdgeRoom'
              ? localEdge === s.addr.toLowerCase()
              : state.nodeConfig.relays.some((r) => r.addr.toLowerCase() === s.addr.toLowerCase()),
        })),
      };
      return snapshot;
    }
    throw relayMoved();
  }

  // 优化场景方案：GET/POST /api/v1/doctor/profiles、DELETE /{id}、POST /{id}/apply
  if (clean.startsWith('/api/v1/doctor/profiles')) {
    const builtins: import('../api/types').OptimizationProfile[] = [
      {
        id: 'builtin-low-latency',
        name: '低延迟直连优先',
        description: '开启 IPv6 双栈与自动端口映射、标准 1384 MTU、敏捷路径切换并唤醒重打洞。',
        scenario: '适合家用宽带、远程桌面、游戏联机等追求最低延迟与最高直连率的场景。',
        kind: 'builtin',
        risk: 'low',
        patch: { listenDual: true, portMapping: 'auto', mtu: 1384, restoreDefaultStun: true, pathHysteresisMs: 5, pathSwitchCooldownMs: 5000 },
        presetId: null,
        triggerRepunch: true,
        requiresRestart: true,
        active: state.optCurrentPatch.portMapping === 'auto' && state.optCurrentPatch.mtu === 1384,
        createdAtMs: 0,
        updatedAtMs: 0,
        sourceReportId: null,
      },
      {
        id: 'builtin-weak-network',
        name: '弱网 / 热点抗抖动',
        description: '降低隧道 MTU 至 1320 规避移动网分片黑洞，并提高路径滞回与冷却防止乒乓切换。',
        scenario: '适合 4G/5G 手机热点、穿墙 Wi-Fi、跨国或差旅弱网环境。',
        kind: 'builtin',
        risk: 'low',
        patch: { mtu: 1320, pathHysteresisMs: 15, pathSwitchCooldownMs: 15000 },
        presetId: null,
        triggerRepunch: false,
        requiresRestart: true,
        active: state.optCurrentPatch.mtu === 1320 && state.optCurrentPatch.pathHysteresisMs === 15,
        createdAtMs: 0,
        updatedAtMs: 0,
        sourceReportId: null,
      },
      {
        id: 'builtin-cgnat-ipv6',
        name: 'CGNAT / 无公网 IP 推荐',
        description: '启用 IPv6 双栈直连，关闭在运营商大内网下无效的端口映射，保持 1380 兼容 MTU 与默认 STUN。',
        scenario: '适合移动/广电/无公网 IPv4 的运营商 CGNAT 宽带。',
        kind: 'builtin',
        risk: 'low',
        patch: { listenDual: true, portMapping: 'off', mtu: 1380, restoreDefaultStun: true },
        presetId: null,
        triggerRepunch: true,
        requiresRestart: true,
        active: state.optCurrentPatch.portMapping === 'off' && state.optCurrentPatch.mtu === 1380,
        createdAtMs: 0,
        updatedAtMs: 0,
        sourceReportId: null,
      },
      {
        id: 'builtin-safe-hardening',
        name: '生产节点安全加固',
        description: '收紧 ACL 默认拒绝、禁止 Any Allow，并将远端智能体限制为只读命令且清空远端调用白名单。',
        scenario: '适合长期在线的服务器/办公生产节点（中风险：请先预览差异）。',
        kind: 'builtin',
        risk: 'medium',
        patch: null,
        presetId: 'safe-hardening',
        triggerRepunch: false,
        requiresRestart: true,
        active: state.appliedPresets.has('safe-hardening'),
        createdAtMs: 0,
        updatedAtMs: 0,
        sourceReportId: null,
      },
    ];
    const allProfiles = () => [
      ...builtins,
      ...state.optProfiles.map((p) => ({
        ...p,
        active: Boolean(p.patch && p.patch.mtu === state.optCurrentPatch.mtu && (!p.patch.portMapping || p.patch.portMapping === state.optCurrentPatch.portMapping)),
      })),
    ];
    const rest = clean.slice('/api/v1/doctor/profiles'.length).replace(/^\//, '');
    const [rawId, action] = rest.split('/');
    const id = rawId ? decodeURIComponent(rawId) : '';

    if (method === 'GET' && rest === '') {
      return { profiles: allProfiles(), currentPatch: { ...state.optCurrentPatch } };
    }
    if (method === 'POST' && rest === '') {
      const body = await parseBody<import('../api/types').OptimizationProfileSaveRequest & { confirm?: boolean }>(init);
      if (!body?.confirm) throw new Error('保存优化场景方案必须显式确认（confirm=true）');
      const name = (body.name ?? '').trim();
      if (!name) throw new Error('优化方案名称不能为空');
      if (allProfiles().some((p) => p.name === name)) throw new Error(`已存在同名优化方案「${name}」`);
      const now = Date.now();
      const saved: import('../api/types').OptimizationProfile = {
        id: `opt-mock-${state.optProfileSeq++}`,
        name,
        description: body.description?.trim() || '用户保存的网络调优方案（白名单参数，不含任何凭据）。',
        scenario: body.scenario?.trim() || '自定义网络场景',
        kind: 'custom',
        risk: 'low',
        patch: body.patch ?? { ...state.optCurrentPatch },
        presetId: null,
        triggerRepunch: Boolean(body.triggerRepunch),
        requiresRestart: true,
        active: true,
        createdAtMs: now,
        updatedAtMs: now,
        sourceReportId: body.sourceReportId ?? null,
      };
      state.optProfiles = [...state.optProfiles, saved];
      return saved;
    }
    if (method === 'DELETE' && id && !action) {
      if (builtins.some((p) => p.id === id)) throw new Error('内置预设优化场景不允许删除');
      const before = state.optProfiles.length;
      state.optProfiles = state.optProfiles.filter((p) => p.id !== id);
      if (state.optProfiles.length === before) throw new Error(`优化方案不存在: ${id}`);
      return { profiles: allProfiles(), currentPatch: { ...state.optCurrentPatch } };
    }
    if (method === 'POST' && id && action === 'apply') {
      const body = await parseBody<{ confirm?: boolean }>(init);
      if (!body?.confirm) throw new Error('应用优化场景方案必须显式确认（confirm=true）');
      const target = allProfiles().find((p) => p.id === id);
      if (!target) throw new Error(`优化方案不存在: ${id}`);
      if (target.presetId) {
        state.appliedPresets.add(target.presetId);
      } else if (target.patch) {
        state.optCurrentPatch = { ...state.optCurrentPatch, ...target.patch };
        if (target.patch.mtu) state.doctorFixedMtu = true;
      }
      const before = state.doctorReports[state.doctorReports.length - 1] ?? null;
      const report = mockDoctorReport({ id: `mock-doctor-${state.doctorReports.length + 1}`, fixedMtu: true });
      const comparison = before
        ? {
            beforeReportId: before.id,
            beforeScore: before.score,
            afterScore: report.score,
            scoreDelta: report.score - before.score,
            improved: report.score >= before.score,
            checks: before.checks
              .filter((c) => report.checks.some((n) => n.id === c.id))
              .map((c) => {
                const after = report.checks.find((n) => n.id === c.id)!;
                return { checkId: c.id, title: c.title, before: c.severity, after: after.severity, changed: c.severity !== after.severity };
              }),
          }
        : null;
      report.comparison = comparison;
      report.appliedAction = { actionId: `profile:${target.id}`, label: `场景方案：${target.name}`, appliedAtMs: Date.now(), requiresRestart: target.requiresRestart };
      state.doctorReports.push(report);
      return {
        profile: { ...target, active: true },
        report,
        comparison,
        requiresRestart: target.requiresRestart,
        revision: state.nodeConfig.revision,
        message: `Mock：已应用优化方案「${target.name}」并自动复测。`,
      };
    }
  }

  // Phase 4：边缘优选 IP 的重型端点（探测 / 策略 / 条目 CRUD）已迁移到官方内置插件；
  // Core 只保留只读快照（GET /api/v1/relay/edge-ips）。
  if (clean.startsWith('/api/v1/relay/edge-ips')) {
    const rest = clean.slice('/api/v1/relay/edge-ips'.length).replace(/^\//, '');
    if (method === 'GET' && rest === '') {
      return structuredClone(state.edgeIps);
    }
    if (method === 'POST' && rest === 'apply') {
      const body = await parseBody<{ confirm?: boolean; ip?: string; targetDomain?: string; port?: number; expectedRevision?: string }>(init);
      if (!body?.confirm || !body.ip) throw new ApiError('必须确认并提供 IP（confirm=true）', 400, '', 'bad_request');
      if (state.nodeConfig.edgeMode !== 'custom' || !state.nodeConfig.edgeUrl) {
        throw new ApiError('当前不是自建（custom）边缘模式，不能应用固定连接 IP', 400, '', 'bad_request');
      }
      const curHost = state.nodeConfig.edgeUrl.replace(/^\w+:\/\//, '').split('/')[0].toLowerCase();
      const [curDomain, curPortRaw] = curHost.split(':');
      const curPort = Number(curPortRaw) || 443;
      const reqPort = body.port ?? 443;
      if (!body.targetDomain || body.targetDomain.toLowerCase() !== curDomain || reqPort !== curPort) {
        throw new ApiError('该 IP 的验证目标域名/端口与当前边缘目标不一致，禁止跨域套用', 400, '', 'bad_request');
      }
      if (body.expectedRevision && body.expectedRevision !== state.nodeConfig.revision) {
        throw new ApiError('配置已被其他操作修改（revision 不匹配）', 409, '', 'conflict');
      }
      state.nodeConfig = {
        ...state.nodeConfig,
        revision: `mock-config-r${state.nodeConfigSeq + 1}`,
        edgeConnectIp: body.ip,
        edgeConnectIpMode: 'custom',
        updatedAtMs: Date.now(),
      };
      state.nodeConfigSeq += 1;
      const applied: RelayEndpointApplyResult = {
        ok: true,
        appliedFields: ['edgeConnectIp', 'edgeConnectIpMode'],
        config: state.nodeConfig,
        requiresRestart: false,
        warnings: [],
      };
      return applied;
    }
    throw relayMoved();
  }

  // DELETE /api/v1/routes/{prefix}
  // 网络配置档案：/{id} 与 /{id}/activate 需要按路径解析，放在 switch 之前。
  if (clean.startsWith('/api/v1/node/profiles')) {
    const rest = clean.slice('/api/v1/node/profiles'.length).replace(/^\//, '');
    const [rawId, action] = rest.split('/');
    const id = rawId ? decodeURIComponent(rawId) : '';

    if (method === 'POST' && rest === '') {
      const body = await parseBody<NetworkProfileCreateRequest & { confirm?: boolean }>(init);
      if (!body?.confirm) throw new Error('创建网络配置档案必须显式确认（confirm=true）');
      const name = (body.name ?? '').trim();
      if (!name) throw new Error('档案名称不能为空');
      if (state.profiles.some((item) => item.name === name)) {
        throw new Error(`已存在同名档案「${name}」，请换一个名称`);
      }
      const seq = state.profileSeq++;
      const second = 1 + (state.profiles.length % 20);
      const profile: NetworkProfile = {
        id: `mockprofile${seq.toString(16).padStart(5, '0')}`,
        name,
        scenario: body.scenario?.trim() || 'default',
        icon: body.icon?.trim() || 'laptop',
        color: body.color?.trim() || '#22d3ee',
        networkName: body.networkName?.trim() || `mobi-${seq.toString(16)}a1f`,
        virtualIpv4: body.virtualIpv4?.trim() || `10.77.${second}.1/24`,
        virtualIpv4Auto: !body.virtualIpv4?.trim(),
        pskConfigured: true,
        seedCount: 0,
        relayCount: body.relays?.length ?? 0,
        relays: body.relays ?? [],
        seeds: [],
        edgeUrl: body.edgeUrl?.trim() ? (body.edgeUrl.trim().includes('://') ? body.edgeUrl.trim() : `wss://${body.edgeUrl.trim()}`) : null,
        edgeMode: body.edgeMode === 'official' || body.edgeMode === 'custom' ? body.edgeMode : body.edgeUrl?.trim() ? 'custom' : null,
        edgeConnectIpMode: body.edgeConnectIpMode ?? (body.edgeConnectIp?.trim() ? 'custom' : body.edgeUrl?.trim() ? 'autoDns' : null),
        edgeConnectIp: body.edgeMode === 'custom' && body.edgeConnectIp?.trim() ? body.edgeConnectIp.trim() : null,
        active: false,
        conflict: null,
        temporary: false,
        joinedFromInvite: false,
        expiresAtMs: null,
        createdAtMs: Date.now(),
        updatedAtMs: Date.now(),
      };
      state.profiles = [...state.profiles, profile];
      return profile;
    }

    if (method === 'POST' && rest === 'clear-orphan') {
      const body = await parseBody<{ confirm?: boolean }>(init);
      if (!body?.confirm) throw new Error('清理未归档网络配置必须显式确认（confirm=true）');
      state.nodeConfigSeq += 1;
      state.nodeConfig = {
        ...state.nodeConfig,
        revision: `mock-config-r${state.nodeConfigSeq}`,
        networkName: '',
        pskConfigured: false,
        seeds: [],
        relays: [],
        virtualIpv4Auto: false,
        updatedAtMs: Date.now(),
        liveApply: null,
      };
      state.runtime = {
        ...state.runtime,
        enabled: false,
        state: 'paused',
      };
      return mockProfileCatalog();
    }

    if (method === 'DELETE' && rest && id) {
      const target = state.profiles.find((item) => item.id === id);
      if (!target) {
        throw new Error(`网络配置档案 ${id} 不存在`);
      }
      state.profiles = state.profiles.filter((item) => item.id !== id);
      if (target.active) {
        state.nodeConfigSeq += 1;
        state.nodeConfig = {
          ...state.nodeConfig,
          revision: `mock-config-r${state.nodeConfigSeq}`,
          networkName: '',
          pskConfigured: false,
          seeds: [],
          relays: [],
          virtualIpv4Auto: false,
          updatedAtMs: Date.now(),
          liveApply: null,
        };
        state.runtime = {
          ...state.runtime,
          enabled: false,
          state: 'paused',
        };
      }
      return mockProfileCatalog();
    }

    if (method === 'POST' && action === 'activate' && id) {
      const body = await parseBody<{ confirm?: boolean; expectedRevision?: string }>(init);
      if (!body?.confirm) throw new Error('激活网络配置档案必须显式确认（confirm=true）');
      if (body.expectedRevision && body.expectedRevision !== state.nodeConfig.revision) throw new ApiError('配置已被修改（revision 不匹配）', 409);
      const target = state.profiles.find((item) => item.id === id);
      if (!target) throw new Error(`网络配置档案 ${id} 不存在`);
      state.nodeConfigSeq += 1;
      const officialEdge = target.edgeMode === 'official';
      state.nodeConfigPrevious = state.nodeConfig;
      state.nodeConfig = {
        ...state.nodeConfig,
        revision: `mock-config-r${state.nodeConfigSeq}`,
        networkName: target.networkName,
        virtualIpv4: target.virtualIpv4,
        virtualIpv4Auto: target.virtualIpv4Auto,
        edgeMode: officialEdge ? 'official' : target.edgeUrl ? 'custom' : state.nodeConfig.edgeMode,
        edgeUrl: officialEdge ? null : target.edgeUrl ?? state.nodeConfig.edgeUrl,
        edgeConnectIpMode: officialEdge
          ? (target.edgeConnectIpMode === 'autoDns' ? 'autoDns' : 'officialAuto')
          : target.edgeUrl
            ? (target.edgeConnectIp ? 'custom' : 'autoDns')
            : state.nodeConfig.edgeConnectIpMode,
        edgeConnectIp: officialEdge ? null : target.edgeConnectIp ?? null,
        pskConfigured: true,
        updatedAtMs: Date.now(),
        rollbackAvailable: true,
        liveApply: mockApplyInfo(['networkName', 'psk'], ['virtualIpv4']),
      };
      state.profiles = state.profiles.map((item) => ({
        ...item,
        active: item.id === id,
      }));
      return {
        catalog: mockProfileCatalog(),
        snapshot: state.nodeConfig,
        apply: state.nodeConfig.liveApply ?? mockApplyInfo([], []),
      };
    }

    // 编辑档案：未激活也可改；激活档案同步写回当前配置（Mock 热生效说明）。
    if (method === 'PUT' && rest && id && !action) {
      const body = await parseBody<Record<string, unknown> & { confirm?: boolean }>(init);
      if (!body?.confirm) throw new Error('更新网络配置档案必须显式确认（confirm=true）');
      const target = state.profiles.find((item) => item.id === id);
      if (!target) throw new Error(`网络配置档案 ${id} 不存在`);
      const name = typeof body.name === 'string' ? body.name.trim() : '';
      if (body.name !== undefined && !name) throw new Error('档案名称不能为空');
      if (name && state.profiles.some((item) => item.id !== id && item.name === name)) {
        throw new Error(`已存在同名档案「${name}」，请换一个名称`);
      }
      const updated: NetworkProfile = {
        ...target,
        ...(name ? { name } : {}),
        ...(typeof body.networkName === 'string' && body.networkName.trim() ? { networkName: body.networkName.trim() } : {}),
        ...(typeof body.virtualIpv4 === 'string' && body.virtualIpv4.trim() ? { virtualIpv4: body.virtualIpv4.trim(), virtualIpv4Auto: body.virtualIpv4Auto === true ? true : target.active ? target.virtualIpv4Auto : false } : {}),
        ...(typeof body.edgeUrl === 'string' ? { edgeUrl: body.edgeUrl.trim() ? (body.edgeUrl.trim().includes('://') ? body.edgeUrl.trim() : `wss://${body.edgeUrl.trim()}`) : null } : {}),
        ...(body.edgeMode === 'official' || body.edgeMode === 'custom' ? { edgeMode: body.edgeMode } : {}),
        ...(body.edgeConnectIpMode === 'autoDns' || body.edgeConnectIpMode === 'officialAuto' || body.edgeConnectIpMode === 'custom' ? { edgeConnectIpMode: body.edgeConnectIpMode } : {}),
        ...(typeof body.edgeConnectIp === 'string' ? { edgeConnectIp: body.edgeMode === 'official' || !body.edgeConnectIp.trim() ? null : body.edgeConnectIp.trim() } : {}),
        ...(body.edgeMode === 'official' ? { edgeUrl: null, edgeConnectIp: null, edgeConnectIpMode: body.edgeConnectIpMode === 'autoDns' ? 'autoDns' : 'officialAuto' } : {}),
        ...(body.edgeMode === 'custom' && typeof body.edgeConnectIp === 'string' && body.edgeConnectIp.trim() ? { edgeConnectIpMode: 'custom' } : {}),
        ...(Array.isArray(body.relays) ? { relays: body.relays as NetworkProfile['relays'], relayCount: (body.relays as unknown[]).filter((r) => typeof (r as { addr?: unknown })?.addr === 'string' && ((r as { addr: string }).addr.trim())).length } : {}),
        ...(Array.isArray(body.seeds) ? { seeds: body.seeds as NetworkProfile['seeds'], seedCount: (body.seeds as unknown[]).filter((s) => typeof (s as { addr?: unknown })?.addr === 'string' && ((s as { addr: string }).addr.trim())).length } : {}),
        updatedAtMs: Date.now(),
      };
      state.profiles = state.profiles.map((item) => (item.id === id ? updated : item));
      if (!target.active) {
        return { catalog: mockProfileCatalog(), profile: updated };
      }
      state.nodeConfigSeq += 1;
      state.nodeConfig = {
        ...state.nodeConfig,
        revision: `mock-config-r${state.nodeConfigSeq}`,
        networkName: updated.networkName,
        virtualIpv4: updated.virtualIpv4,
        virtualIpv4Auto: updated.virtualIpv4Auto,
        edgeMode: updated.edgeMode === 'official' ? 'official' : updated.edgeUrl ? 'custom' : 'off',
        edgeUrl: updated.edgeMode === 'official' ? null : updated.edgeUrl ?? null,
        edgeConnectIpMode: updated.edgeMode === 'official' ? (updated.edgeConnectIpMode === 'autoDns' ? 'autoDns' : 'officialAuto') : updated.edgeConnectIpMode ?? 'autoDns',
        edgeConnectIp: updated.edgeMode === 'official' ? null : updated.edgeConnectIp ?? null,
        relays: updated.relays ?? [],
        updatedAtMs: Date.now(),
        rollbackAvailable: true,
        liveApply: mockApplyInfo(['networkName', 'psk'], ['virtualIpv4']),
      };
      return {
        catalog: mockProfileCatalog(),
        profile: updated,
        snapshot: state.nodeConfig,
        apply: state.nodeConfig.liveApply ?? mockApplyInfo([], []),
      };
    }

    // 禁用网络：清空当前网络身份并停节点，档案保留（与删除档案不同）。
    if (method === 'POST' && action === 'deactivate' && id) {
      const body = await parseBody<{ confirm?: boolean }>(init);
      if (!body?.confirm) throw new Error('禁用网络必须显式确认（confirm=true）');
      const target = state.profiles.find((item) => item.id === id);
      if (!target) throw new Error(`网络配置档案 ${id} 不存在`);
      if (!target.active) throw new Error('只能禁用当前正在激活的网络档案：该档案目前未生效');
      state.nodeConfigSeq += 1;
      state.nodeConfig = {
        ...state.nodeConfig,
        revision: `mock-config-r${state.nodeConfigSeq}`,
        networkName: '',
        pskConfigured: false,
        seeds: [],
        relays: [],
        virtualIpv4Auto: false,
        updatedAtMs: Date.now(),
        liveApply: null,
      };
      state.runtime = { ...state.runtime, enabled: false, state: 'paused' };
      state.profiles = state.profiles.map((item) => ({ ...item, active: false }));
      return mockProfileCatalog();
    }

    if (method === 'GET' && rest === '') {
      return mockProfileCatalog();
    }
  }

  // N3：临时协助会话与「断开这台」（Mock 内存态，重启即清空）。
  if (clean.startsWith('/api/v1/node/invites')) {
    if (method === 'GET' && clean === '/api/v1/node/invites') {
      const res: InviteList = { sessions: state.inviteSessions };
      return res;
    }
    const rest = clean.slice('/api/v1/node/invites'.length).replace(/^\//, '');
    const [rawId, action] = rest.split('/');
    const id = rawId ? decodeURIComponent(rawId) : '';
    const session = state.inviteSessions.find((item) => item.id === id);
    if (!session) throw new Error(`临时协助会话 ${id} 不存在`);
    if (method === 'DELETE' && action === undefined) {
      session.revoked = true;
      session.active = false;
      return session;
    }
    if (method === 'POST' && (action === 'disconnect' || action === 'unblock')) {
      const body = await parseBody<{ nodeId?: string }>(init);
      const guest = session.guests.find((item) => item.nodeId === body?.nodeId);
      if (!guest) throw new Error(`会话 ${id} 中没有设备 ${body?.nodeId ?? '?'}`);
      const blocked = action === 'disconnect';
      guest.blocked = blocked;
      guest.online = false;
      const res: InviteGuestResult = {
        session,
        nodeId: guest.nodeId,
        blocked,
        message: blocked ? 'Mock：已只断开这台设备。' : 'Mock：已解除断开。',
      };
      return res;
    }
  }

  // N3：轮换密钥与结束临时网络（Mock 只模拟状态迁移，不产生真实密钥）。
  if (method === 'POST' && clean === '/api/v1/node/network/rotate-key') {
    const body = await parseBody<{ confirm?: boolean }>(init);
    if (!body?.confirm) throw new Error('轮换网络密钥必须显式确认（confirm=true）');
    const networkName = state.nodeConfig.networkName;
    let revokedSessions = 0;
    state.inviteSessions = state.inviteSessions.map((item) => {
      if (item.networkName !== networkName || !item.active) return item;
      revokedSessions += 1;
      return { ...item, active: false, revoked: true };
    });
    const res: NetworkRotateKeyResult = {
      networkName,
      revokedSessions,
      applied: true,
      message: 'Mock：已轮换网络密钥；旧凭据设备在数据面失效。',
    };
    return res;
  }

  if (method === 'POST' && clean === '/api/v1/node/network/end-temporary') {
    const body = await parseBody<{ confirm?: boolean }>(init);
    if (!body?.confirm) throw new Error('结束临时网络必须显式确认（confirm=true）');
    const temporary = state.profiles.find((item) => item.temporary);
    if (!temporary) throw new Error('当前没有临时网络');
    const restored = state.profiles.find((item) => !item.temporary) ?? null;
    state.profiles = restored ? state.profiles
      .filter((item) => !item.temporary)
      .map((item) => ({ ...item, active: item.id === restored.id }))
      : state.profiles.map((item) => item.id === temporary.id ? { ...item, temporary: false, expiresAtMs: null } : item);
    state.nodeConfig = {
      ...state.nodeConfig,
      revision: `mock-config-r${state.nodeConfigSeq++}`,
      networkName: restored?.networkName ?? state.nodeConfig.networkName,
      virtualIpv4: restored?.virtualIpv4 ?? state.nodeConfig.virtualIpv4,
      liveApply: restored ? mockApplyInfo(['networkName'], ['virtualIpv4']) : state.nodeConfig.liveApply,
      pskConfigured: true,
      updatedAtMs: Date.now(),
    };
    state.inviteSessions = state.inviteSessions.map((item) =>
      item.networkName === temporary.networkName ? { ...item, active: false, revoked: true } : item,
    );
    const res: EndTemporaryResult = {
      sessionId: null,
      disconnected: 0,
      restoredProfileId: restored?.id ?? null,
      restoredProfileName: restored?.name ?? null,
      message: restored ? `Mock：已结束临时网络并恢复「${restored.name}」。` : 'Mock：已结束临时网络。',
    };
    return res;
  }

  if (method === 'DELETE' && clean.startsWith('/api/v1/routes/')) {
    const prefix = decodeURIComponent(clean.slice('/api/v1/routes/'.length));
    const editable = (r: RoutesResponse['routes'][number]) => r.prefix === prefix && r.source === 'local';
    if (!state.routes.some(editable)) throw new Error('没有该手工路由');
    state.routes = state.routes.filter((r) => !editable(r));
    const res: RouteMutationResponse = {
      ok: true,
      persisted: true,
      applied: true,
      effective: true,
      note: '已移除本机手工路由；其他节点宣告的学习路由不受影响。系统路由未变更。',
    };
    return res;
  }

  // P0-6：撤销出口授权（路径带 node id，不能进 switch）。
  if (method === 'DELETE' && clean.startsWith('/api/v1/tunnel/exit/grants/')) {
    const node = decodeURIComponent(clean.slice('/api/v1/tunnel/exit/grants/'.length));
    const before = state.exitGrants.length;
    state.exitGrants = state.exitGrants.filter((g) => g.node !== node);
    if (state.exitGrants.length === before) {
      throw new ApiError(`设备 ${node} 没有出口授权`, 404);
    }
    return { revoked: true };
  }

  // P1-5：带端点 ID 的路径不能进 switch（与 tunnel/exit/grants 同理）。
  if (clean.startsWith('/api/v1/webhooks/')) {
    const tail = clean.slice('/api/v1/webhooks/'.length);
    const isTest = tail.endsWith('/test');
    const id = decodeURIComponent(isTest ? tail.slice(0, -'/test'.length) : tail);
    const ep = state.webhooks.find((w) => w.id === id);
    if (!ep) throw new ApiError(`端点不存在：${id}`, 404);
    const mask = () => ({
      id: ep.id,
      name: ep.name,
      url: ep.url,
      kinds: ep.kinds,
      minSeverity: ep.minSeverity,
      enabled: ep.enabled,
      secretConfigured: ep.secret.length > 0,
      secretMasked: ep.secret.length > 4 ? `${ep.secret.slice(0, 4)}…` : ep.secret.length > 0 ? '…' : null,
    });
    if (isTest && method === 'POST') {
      // Mock 不发真实网络请求；统计保持 0，不伪造「已送达」。
      ep.stats.lastAttemptMs = Date.now();
      return { queued: true, id };
    }
    if (method === 'GET') return mask();
    if (method === 'PATCH') {
      const body = await parseBody<{
        name?: string; url?: string; kinds?: string[];
        minSeverity?: 'info' | 'warn' | 'error'; enabled?: boolean; secret?: string;
      }>(init);
      if (body?.name !== undefined) ep.name = body.name;
      if (body?.url !== undefined) ep.url = body.url;
      if (body?.kinds !== undefined) ep.kinds = body.kinds;
      if (body?.minSeverity !== undefined) ep.minSeverity = body.minSeverity;
      if (body?.enabled !== undefined) ep.enabled = body.enabled;
      if (body?.secret !== undefined) ep.secret = body.secret;
      return mask();
    }
    if (method === 'DELETE') {
      state.webhooks = state.webhooks.filter((w) => w.id !== id);
      return { deleted: true, id };
    }
  }

  // Phase 6 / P2-5：MCP 客户端发现、注入与移除（Mock 只改内存集合，不触碰真实配置文件）。
  if (method === 'GET' && clean === '/api/v1/agent/mcp-clients') {
    return {
      home: '/mock/home',
      clients: MOCK_MCP_DETECT_SPECS.map((spec) => ({
        id: spec.id,
        label: spec.label,
        path: spec.path,
        exists: spec.exists || mockMcpConfigured.has(spec.id),
        configured: mockMcpConfigured.has(spec.id),
        injectable: true,
        configFormat: spec.configFormat,
        note: null,
        error: null,
      })),
      note: 'Mock：模拟发现本机 MCP 客户端配置（不读写真实文件）。',
    };
  }
  if (clean.startsWith('/api/v1/agent/mcp-clients/')) {
    const rest = clean.slice('/api/v1/agent/mcp-clients/'.length);
    const slash = rest.lastIndexOf('/');
    const clientId = decodeURIComponent(slash >= 0 ? rest.slice(0, slash) : rest);
    const action = slash >= 0 ? rest.slice(slash + 1) : '';
    const spec = MOCK_MCP_DETECT_SPECS.find((item) => item.id === clientId);
    if (!spec || (action !== 'inject' && action !== 'entry')) {
      throw new ApiError(`未知 MCP 客户端或操作：${clientId}/${action}`, 400);
    }
    if (method === 'POST' && action === 'inject') {
      const body = await parseBody<{ confirm?: boolean }>(init);
      if (!body?.confirm) throw new ApiError('写入客户端配置文件必须显式确认（confirm=true）', 400);
      const already = mockMcpConfigured.has(clientId);
      mockMcpConfigured.add(clientId);
      const path = mockMcpPathFor(clientId);
      return {
        outcome: already ? 'unchanged' : spec.exists ? 'updated' : 'created',
        path,
        backup: already ? null : `${path}.bak`,
      };
    }
    if (method === 'DELETE' && action === 'entry') {
      const body = await parseBody<{ confirm?: boolean }>(init);
      if (!body?.confirm) throw new ApiError('修改客户端配置文件必须显式确认（confirm=true）', 400);
      const had = mockMcpConfigured.delete(clientId);
      const path = mockMcpPathFor(clientId);
      return {
        outcome: had ? 'removed' : 'unchanged',
        path,
        backup: had ? `${path}.bak` : null,
      };
    }
  }
  if (method === 'GET' && clean === '/api/v1/agent/mcp/clients') {
    return {
      clients: [
        {
          key: 'mock-mcp-session-1',
          transport: 'http',
          clientName: 'claude-code',
          clientVersion: '1.0.0',
          agent: 'claude',
          connectedAtMs: Date.now() - 60_000,
          lastSeenAtMs: Date.now(),
          calls: 3,
          listCalls: 1,
        },
      ],
      note: 'Mock 只读观测：模拟 1 个已连接的 MCP 客户端会话（不含令牌或参数内容）。',
    };
  }

  // Phase 6 / P2-5：体检、统计（含 byCaller）与 callId 时间线。
  if (method === 'GET' && clean === '/api/v1/agent/health') {
    return {
      ok: true,
      generatedAtMs: Date.now(),
      checks: [
        { id: 'mock-sandbox', status: 'ok', title: '沙箱策略', detail: 'Mock：沙箱配置可读，白名单目录已加载' },
        {
          id: 'mock-mcp-clients',
          status: mockMcpConfigured.size > 0 ? 'ok' : 'warn',
          title: 'MCP 客户端接入',
          detail: `Mock：已配置 ${mockMcpConfigured.size} 个客户端`,
          fix: mockMcpConfigured.size > 0 ? undefined : '在「接入 AI 客户端」页注入至少一个客户端',
        },
      ],
      note: 'Mock 体检结果（演示数据，非真实设备探测）。',
    };
  }
  if (method === 'GET' && clean === '/api/v1/agent/stats') {
    const queryIdx = path.indexOf('?');
    const rawWindow = queryIdx >= 0 ? new URLSearchParams(path.slice(queryIdx + 1)).get('window') : null;
    const window = rawWindow === '1h' || rawWindow === '7d' ? rawWindow : '24h';
    const entries = MOCK_AUDIT_LOG.filter((entry) => !['pending-approval'].includes(entry.outcome));
    const bucketOf = (list: AuditEntry[]) => {
      const timed = list.filter((entry) => typeof entry.durationMs === 'number');
      const totalDurationMs = timed.reduce((sum, entry) => sum + (entry.durationMs ?? 0), 0);
      return {
        calls: list.length,
        done: list.filter((entry) => entry.outcome === 'allowed' || entry.outcome === 'done' || entry.outcome === 'forwarded').length,
        denied: list.filter((entry) => entry.outcome === 'denied').length,
        failed: list.filter((entry) => entry.outcome === 'error').length,
        timed: timed.length,
        totalDurationMs,
      };
    };
    const totals = bucketOf(entries);
    const toolNames = Array.from(new Set(entries.map((entry) => entry.toolName)));
    const aliases = Array.from(new Set(entries.map((entry) => entry.nodeAlias)));
    return {
      window,
      generatedAtMs: Date.now(),
      scanned: MOCK_AUDIT_LOG.length,
      matched: entries.length,
      skippedLines: 0,
      truncated: false,
      totals,
      avgDurationMs: totals.timed > 0 ? Math.round(totals.totalDurationMs / totals.timed) : null,
      byTool: toolNames.map((tool) => {
        const bucket = bucketOf(entries.filter((entry) => entry.toolName === tool));
        return { tool, ...bucket, avgDurationMs: bucket.timed > 0 ? Math.round(bucket.totalDurationMs / bucket.timed) : null };
      }),
      byCaller: aliases.map((alias) => {
        const matchedEntries = entries.filter((entry) => entry.nodeAlias === alias);
        const bucket = bucketOf(matchedEntries);
        return {
          nodeId: matchedEntries[0]?.callerNodeId ?? LOCAL_PEER.nodeId,
          alias,
          ...bucket,
          avgDurationMs: bucket.timed > 0 ? Math.round(bucket.totalDurationMs / bucket.timed) : null,
        };
      }),
      note: 'Mock 统计数据：按内置审计样例聚合，含 byTool 与 byCaller。',
    };
  }
  if (method === 'GET' && clean.startsWith('/api/v1/agent/calls/')) {
    const callId = decodeURIComponent(clean.slice('/api/v1/agent/calls/'.length));
    const matched = MOCK_AUDIT_LOG.filter((entry) => entry.callId === callId);
    return {
      callId,
      steps: matched.map((entry) => ({
        atMs: entry.atMs,
        role: entry.outcome === 'pending-approval' ? 'pending-approval' : entry.outcome === 'denied' ? 'denied' : 'local-execute',
        nodeId: entry.callerNodeId ?? LOCAL_PEER.nodeId,
        nodeAlias: entry.nodeAlias,
        tool: entry.toolName,
        outcome: entry.outcome,
        durationMs: entry.durationMs ?? 0,
        reason: entry.reason ?? undefined,
      })),
      remoteIncluded: false,
      note: matched.length > 0 ? 'Mock 调用时间线（本机审计样例）' : 'Mock：未找到该 callId 的审计记录',
    };
  }

  // Phase 4 / P2-5：授权策略读取、保存与同源模拟。
  if (method === 'GET' && clean === '/api/v1/agent/authorization-policy') {
    return {
      enabled: true,
      policy: structuredClone(mockAuthorizationPolicy),
      creatable: false,
      restartRequired: false,
      policyPath: '/mock/mobihop/agent-policy.json',
    };
  }
  if (method === 'PUT' && clean === '/api/v1/agent/authorization-policy') {
    const body = await parseBody<{ policy?: import('../api/types').AuthorizationPolicy; confirm?: boolean }>(init);
    if (!body?.confirm) throw new ApiError('写入授权策略必须显式确认（confirm=true）', 400);
    if (!body.policy || !Array.isArray(body.policy.rules)) throw new ApiError('缺少有效 policy', 400);
    mockAuthorizationPolicy = {
      ...structuredClone(body.policy),
      version: (mockAuthorizationPolicy.version ?? 1) + 1,
    };
    return {
      ok: true,
      policy: structuredClone(mockAuthorizationPolicy),
      created: false,
      restartRequired: false,
      policyPath: '/mock/mobihop/agent-policy.json',
    };
  }
  if (method === 'POST' && clean === '/api/v1/agent/authorization-policy/simulate') {
    const body = await parseBody<{ callerDevice?: string; target?: string; action?: string }>(init);
    if (!body?.callerDevice || !body.target || !body.action) {
      throw new ApiError('callerDevice / target / action 必填', 400);
    }
    const targetMatches = (pattern: string, value: string) => {
      if (pattern === '*') return true;
      if (pattern.endsWith('*')) return value.startsWith(pattern.slice(0, -1));
      return pattern === value;
    };
    const rules = [...mockAuthorizationPolicy.rules].sort((a, b) => a.priority - b.priority);
    const candidatesList = rules.filter(
      (rule) => (rule.action === body.action || (rule.action as string) === '*') && targetMatches(rule.target, body.target ?? ''),
    );
    const hit = candidatesList[0];
    const defaultAction = mockAuthorizationPolicy.default_action;
    const decision = hit
      ? hit.effect === 'deny'
        ? 'deny'
        : hit.requires_approval
          ? 'require-approval'
          : 'allow'
      : defaultAction;
    return {
      policyActive: true,
      policyName: mockAuthorizationPolicy.name,
      decision,
      reason: hit ? `Mock：命中规则 ${hit.id}` : `Mock：无匹配规则，走默认动作 ${defaultAction}`,
      matchedRule: hit
        ? {
            id: hit.id,
            effect: hit.effect,
            requiresApproval: hit.requires_approval,
            priority: hit.priority,
            target: hit.target,
            action: hit.action,
          }
        : null,
      candidates: candidatesList.length,
      comparedRules: rules.length,
      defaultAction,
      note: 'Mock 模拟裁决（字段与后端 AgentPolicySimResponse 一致，不写入真实审批）。',
    };
  }

  // ADR-0022 / P2-5：设备吊销账本读取与吊销。
  if (method === 'GET' && clean === '/api/v1/node/devices/revocations') {
    return { ...mockRevocations, revoked: [...mockRevocations.revoked].sort() };
  }
  if (method === 'POST' && clean === '/api/v1/node/devices/revoke') {
    const body = await parseBody<{ nodeId?: string; confirm?: boolean }>(init);
    if (!body?.confirm) throw new ApiError('吊销设备必须显式确认（confirm=true）', 400);
    const nodeId = body.nodeId?.trim() ?? '';
    if (!/^[0-9a-fA-F]{16}$/.test(nodeId)) throw new ApiError('nodeId 必须是 16 位十六进制', 400);
    if (nodeId === LOCAL_PEER.nodeId) throw new ApiError('不能吊销本机节点', 400);
    const normalized = nodeId.toLowerCase();
    if (!mockRevocations.revoked.includes(normalized)) {
      mockRevocations = { ...mockRevocations, version: mockRevocations.version + 1, revoked: [...mockRevocations.revoked, normalized] };
    }
    return {
      nodeId: normalized,
      version: mockRevocations.version,
      enforced: true,
      message: `Mock：已吊销 ${normalized}（仅内存模拟，不扩散到真实网络）`,
    };
  }

  switch (`${method} ${clean}`) {
    case 'GET /api/v1/peers': {
      const peers: PeersResponse = { peers: [LOCAL_PEER, ...state.peers] };
      return peers;
    }

    case 'GET /api/v1/health': {
      return { ok: true, listen: '127.0.0.1:19900', api: 'mhop-rpc/1' };
    }

    case 'GET /api/v1/status': {
      const edgeMode = state.nodeConfig.edgeMode ?? 'off';
      const edgeRoom = edgeMode === 'off'
        ? null
        : {
            configured: true,
            mode: edgeMode,
            endpoint: edgeMode === 'official' ? 'official' : state.nodeConfig.edgeUrl ?? null,
            connectIpMode: state.nodeConfig.edgeConnectIpMode ?? 'autoDns',
            colo: edgeMode === 'official' ? 'HKG' : null,
            latencyMs: edgeMode === 'official' ? 28 : null,
            preferredUpdatedAtMs: edgeMode === 'official' ? Date.now() - 3600_000 : null,
            connected: edgeMode === 'official',
            peers: edgeMode === 'official' ? 1 : 0,
            lastError: null,
            lastConnectedMs: edgeMode === 'official' ? Date.now() - 600_000 : null,
            reconnects: 0,
          };
      return {
        ...MOCK_STATUS,
        networkName: state.nodeConfig.networkName,
        networkConfigured: Boolean(state.nodeConfig.networkName),
        udpListen: state.nodeConfig.listen,
        tcpListen: state.nodeConfig.tcpListen ?? null,
        networkEnabled: state.runtime.enabled,
        edgeRoom,
        monitoring: {
          enabled: Boolean(state.nodeConfig.monitoringEnabled),
          endpoint: state.nodeConfig.monitoringEndpoint ?? null,
          intervalSecs: state.nodeConfig.monitoringIntervalSecs ?? 30,
          lastOkMs: state.nodeConfig.monitoringEnabled ? Date.now() - 12_000 : null,
          lastError: null,
          consecutiveFailures: 0,
        },
      };
    }

    case 'GET /api/v1/node/runtime': {
      return state.runtime;
    }

    case 'POST /api/v1/node/invite': {
      const body = await parseBody<{ confirm?: boolean; ttlSecs?: number }>(init);
      if (!body?.confirm) throw new Error('生成邀请链接必须显式确认（confirm=true）');
      const sessionId = `mock-invite-${state.inviteSeq++}`;
      const invite: NodeInvite = {
        uri: 'mobihop://join/v1/eyJ2IjoxLCJuZXR3b3JrX25hbWUiOiJtb2JpLW1lc2giLCJwc2siOiJtb2NrLWludml0ZS1wc2siLCJyZWxheXMiOltdLCJzZWVkcyI6W3siYWRkciI6IjIwMy4wLjExMy4xMDo1MTgyMCIsIm5vZGVfaWQiOiJhYWJiY2NkZGVlZmYwMDExIn1dLCJleHAiOjQxMDI0NDQ4MDB9',
        networkName: state.nodeConfig.networkName,
        blindRelayCount: 0,
        seedCount: state.nodeConfig.seeds.length,
        edgeRoomCount: state.nodeConfig.edgeMode === 'official' || state.nodeConfig.edgeUrl ? 1 : 0,
        edgeUrl: state.nodeConfig.edgeMode === 'custom' ? state.nodeConfig.edgeUrl ?? null : null,
        edgeMode: state.nodeConfig.edgeMode === 'official' ? 'official' : null,
        expiresAtMs: body.ttlSecs === 0 ? null : Date.now() + Math.max(300, Math.min(86_400, body.ttlSecs ?? 7200)) * 1000,
        sessionId,
        warning: 'Mock：真实链接的载荷会包含网络 PSK；仅通过安全渠道传递。',
      };
      state.inviteSessions = [
        {
          id: sessionId,
          networkName: invite.networkName,
          seedAddr: '203.0.113.10:51820',
          createdAtMs: Date.now(),
          expiresAtMs: invite.expiresAtMs ?? 0,
          revoked: false,
          active: true,
          guests: [
            {
              nodeId: 'aabbccddeeff0011',
              alias: '客厅笔记本',
              virtualIpv4: '10.77.0.2/24',
              firstSeenMs: Date.now() - 12_000,
              lastSeenMs: Date.now() - 3_000,
              online: true,
              blocked: false,
            },
          ],
        },
        ...state.inviteSessions,
      ];
      return invite;
    }

    case 'GET /api/v1/node/presets': {
      return { presets: MOCK_PRESETS };
    }

    case 'POST /api/v1/node/presets/preview': {
      const body = await parseBody<{ presetId?: string }>(init);
      if (!body?.presetId) throw new Error('缺少 presetId');
      const preset = supportedPreset(body.presetId);
      const preview: PresetPreview = {
        presetId: preset.id,
        name: preset.name,
        valid: true,
        errors: [],
        changes: mockPresetChanges(preset.id),
        warnings: preset.warnings,
        requiresRestart: preset.requiresRestart,
        revision: state.nodeConfig.revision,
        generatedAtMs: Date.now(),
      };
      return preview;
    }

    case 'POST /api/v1/node/presets/apply': {
      const body = await parseBody<{ presetId?: string; confirm?: boolean }>(init);
      if (!body?.presetId) throw new Error('缺少 presetId');
      if (!body.confirm) throw new Error('应用配方必须显式确认（confirm=true）');
      return applyMockPreset(body.presetId, init);
    }

    case 'POST /api/v1/node/runtime': {
      const body = await parseBody<{ action?: string; confirm?: boolean }>(init);
      if (!body?.confirm) throw new Error('节点运行控制必须显式确认（confirm=true）');
      if (body.action === 'restart') {
        state.runtime = {
          enabled: false,
          state: 'restarting',
          supportsRestart: true,
          detail: 'Mock：模拟重启，1.2 秒后恢复。',
        };
        setTimeout(() => {
          state.runtime = structuredClone(MOCK_NODE_RUNTIME) as NodeRuntimeStatus;
          state.nodeConfig = { ...state.nodeConfig, liveApply: null };
        }, 1200);
      } else if (body.action === 'stop') {
        state.runtime = {
          enabled: false,
          state: 'paused',
          supportsRestart: true,
          detail: '业务流量已暂停；控制 API 保持在线。',
        };
      } else if (body.action === 'start') {
        state.runtime = structuredClone(MOCK_NODE_RUNTIME) as NodeRuntimeStatus;
      } else {
        throw new Error('未知节点运行动作');
      }
      return state.runtime;
    }

    case 'GET /api/v1/system': {
      const info: SystemInfo = {
        ...MOCK_SYSTEM_INFO,
        runtime: state.runtime,
        service: state.service,
      };
      return info;
    }

    case 'POST /api/v1/system/service': {
      const body = await parseBody<{ action?: ServiceAction; confirm?: boolean }>(init);
      if (!body?.confirm) throw new Error('系统服务控制必须显式确认（confirm=true）');
      switch (body.action) {
        case 'install':
          state.service = {
            ...state.service,
            installed: true,
            running: false,
            autoStart: true,
            detail: 'Mock：系统服务已安装',
          };
          break;
        case 'uninstall':
          state.service = structuredClone(MOCK_SERVICE_STATUS) as ServiceStatus;
          break;
        case 'start':
        case 'restart':
          state.service = { ...state.service, running: true, detail: 'Mock：系统服务运行中' };
          break;
        case 'stop':
          state.service = { ...state.service, running: false, detail: 'Mock：系统服务已停止' };
          break;
        default:
          throw new Error('未知系统服务动作');
      }
      const result: ServiceActionResult = {
        accepted: true,
        message: 'Mock：服务动作已接受（未调用真实系统服务管理器）',
        state: state.service,
      };
      return result;
    }

    case 'GET /api/v1/logs': {
      const limit = Number(new URLSearchParams(path.split('?')[1] ?? '').get('limit') ?? 200) || 200;
      const all = [
        '2026-11-28 10:00:01 INFO mobihop_node: 节点已启动（接口 mh0，listen 0.0.0.0:51820）',
        '2026-11-28 10:00:02 INFO mobihop_node: 本地控制 API 已启动 127.0.0.1:19900',
        '2026-11-28 10:00:05 INFO mobihop_routing: 邻居上线 node=b71d9e42 path=direct',
        '2026-11-28 10:00:08 WARN mobihop_transport: 传输降级为 relay，原因=探测超时',
        '2026-11-28 10:00:12 INFO mobihop_node: 授权头 Authorization: Bearer <redacted>',
        '2026-11-28 10:00:15 DEBUG mobihop_dataplane: 入站帧统计 rx=120 tx=118',
      ];
      const lines = all.slice(Math.max(0, all.length - Math.min(limit, all.length)));
      const tail: LogTail = {
        path: MOCK_SYSTEM_INFO.logPath ?? null,
        lines,
        lineCount: lines.length,
        truncated: lines.length < all.length,
        sizeBytes: 4096,
        updatedAtMs: Date.now() - 60_000,
        note: 'Mock 演示日志；真实节点只返回 service.log 尾部并脱敏。',
      };
      return tail;
    }

    /**
     * P1-3：诊断包导出。Mock 只回一个**假 tar**（两个 512 字节块 + 结束块），
     * 让界面的下载链路可走通；内容明确标注为演示，不冒充真实采集结果。
     */
    case 'POST /api/v1/diag/export': {
      const header = new TextEncoder().encode(
        'MOCK mobihop-diag/1 · 演示数据，未采集真实节点 · uploaded=false\n',
      );
      const tar = new Uint8Array(1024);
      tar.set(header.subarray(0, Math.min(header.length, 512)), 0);
      return {
        blob: new Blob([tar], { type: 'application/x-tar' }),
        fileName: 'mobihop-diag-mock.tar',
      };
    }

    /**
     * P1-2：入网审批（本机闸门）。Mock 保留默认 `auto` 策略 —— 与真实后端一致，
     * 否则演示模式会让人误以为「入网默认需要批准」。
     */
    case 'GET /api/v1/node/devices/approvals': {
      return {
        policy: state.approvalPolicy,
        entries: state.approvalEntries,
        pending: state.approvalEntries.filter((entry) => entry.state === 'pending').length,
        isIssuer: true,
      };
    }

    case 'POST /api/v1/node/devices/approve': {
      const body = await parseBody<{ nodeId?: string; identityPubkey?: string }>(init);
      const nodeId = body?.nodeId?.trim();
      const identityPubkey = body?.identityPubkey?.trim();
      if (!nodeId || !identityPubkey) {
        throw new Error('批准设备必须同时提供 nodeId 与 identityPubkey');
      }
      const now = Date.now();
      const existing = state.approvalEntries.find((entry) => entry.nodeId === nodeId);
      const changed = !existing || existing.state !== 'approved';
      if (existing) {
        existing.state = 'approved';
        existing.updatedMs = now;
      } else {
        state.approvalEntries.push({
          nodeId,
          identityPubkey,
          state: 'approved',
          firstSeenMs: now,
          updatedMs: now,
        });
      }
      return {
        nodeId,
        changed,
        enforced: true,
        credentialSent: true,
        message: `Mock：已批准 ${nodeId}（演示数据，未签发真实凭据）`,
      };
    }

    case 'POST /api/v1/node/devices/reject': {
      const body = await parseBody<{ nodeId?: string; confirm?: boolean }>(init);
      if (!body?.confirm) throw new Error('拒绝设备必须显式确认（confirm=true）');
      const nodeId = body.nodeId?.trim();
      if (!nodeId) throw new Error('拒绝设备必须提供 nodeId');
      const before = state.approvalEntries.length;
      state.approvalEntries = state.approvalEntries.filter((entry) => entry.nodeId !== nodeId);
      const removed = state.approvalEntries.length < before;
      return {
        nodeId,
        removed,
        message: removed
          ? 'Mock：已拒绝该设备（本机继续挡住它）'
          : '账本里没有该设备',
      };
    }

    case 'POST /api/v1/node/devices/approval-policy': {
      const body = await parseBody<{ policy?: string }>(init);
      const policy = body?.policy?.trim().toLowerCase();
      if (policy !== 'auto' && policy !== 'manual') {
        throw new Error(`未知审批策略 ${policy}（只接受 auto / manual）`);
      }
      state.approvalPolicy = policy;
      return {
        policy,
        message:
          policy === 'manual'
            ? 'Mock：已切换为人工批准（新设备需批准后才放行）'
            : 'Mock：已切换为自动批准（与既有入网行为一致）',
      };
    }

    case 'GET /api/v1/logs/level': {
      const view: LogLevelView = {
        level: state.logLevel,
        writable: true,
        note: 'Mock：运行时级别切换立即生效。',
      };
      return view;
    }

    case 'PUT /api/v1/logs/level': {
      const body = await parseBody<{ level?: string; confirm?: boolean }>(init);
      if (!body?.confirm) throw new Error('切换日志级别必须显式确认（confirm=true）');
      if (!body.level?.trim()) throw new Error('日志级别不能为空');
      state.logLevel = body.level.trim();
      const view: LogLevelView = {
        level: state.logLevel,
        writable: true,
        note: 'Mock：运行时级别切换立即生效。',
      };
      return view;
    }

    case 'GET /api/v1/tunnel/status': {
      const capability = state.nodeConfig.exitCapability ?? 'off';
      // 与真实后端一致：本机没开出口能力时不返回 `exit` 段（不伪造「已启用」）。
      const serving = capability !== 'off';
      const status: TunnelStatusView = {
        unified: state.nodeConfig.unifiedTunnel,
        instanceId: 'default',
        meshCidrs: ['10.127.0.0/16'],
        bypassCidrs: ['127.0.0.0/8'],
        localCidrs: [],
        proxyCidrs: [],
        authorizedSubnets: ['192.168.50.0/24'],
        exitNode: state.nodeConfig.exitNode,
        dnsEgress: 'local',
        mtu: 1384,
        mss: 1344,
        classes: { mesh: 120, 'authorized-subnet': 3, 'remote-exit': 8, 'local-direct': 4 },
        drops: { 'no-exit': 1 },
        exit: serving ? {
          instanceId: 'default',
          capability,
          failMode: state.nodeConfig.exitFailMode ?? 'closed',
          proxyEndpoint: state.nodeConfig.exitProxyEndpoint ?? null,
          proxyHealthy: false,
          grants: state.exitGrants,
          allowedPackets: 6,
          deniedPackets: 2,
          bytesServed: 2048,
        } : null,
        proxyBridge: null,
      };
      return status;
    }

    case 'POST /api/v1/tunnel/exit/grants': {
      const body = await parseBody<ExitGrantRequest>(init);
      if (!body) throw new Error('请求体必须是合法 JSON');
      const capability = state.nodeConfig.exitCapability ?? 'off';
      if (capability === 'off') {
        throw new ApiError('本节点未启用出口能力（exit_capability = off）', 400);
      }
      const node = body.node?.trim() ?? '';
      if (!/^(?:[0-9a-fA-F]{8}|[0-9a-fA-F]{16})$/.test(node)) {
        throw new ApiError('node 非法：必须是 16 位十六进制', 400);
      }
      const requested = body.capability?.trim().toLowerCase();
      if (requested && requested !== capability) {
        throw new ApiError(
          `capability 非法：${requested}（本机为 ${capability}）`,
          400,
        );
      }
      const now = Date.now();
      const grant: ExitGrantView = {
        node,
        instanceId: 'default',
        capability,
        bytesLimit: body.bytesLimit ?? state.nodeConfig.exitQuotaBytes ?? 0,
        flowsLimit: body.flowsLimit ?? state.nodeConfig.exitQuotaFlows ?? 0,
        grantedAtMs: now,
        expiresAtMs: body.ttlSecs != null ? now + body.ttlSecs * 1000 : null,
        usedBytes: 0,
        usedFlows: 0,
      };
      // 同一设备再次授权即覆盖（与 `ExitNodeRouter::authorize` 一致）。
      state.exitGrants = [...state.exitGrants.filter((g) => g.node !== node), grant];
      return grant;
    }

    case 'GET /api/v1/node/config': {
      return state.nodeConfig;
    }

    case 'POST /api/v1/node/config/validate': {
      const body = await parseBody<NodeConfigUpdate>(init);
      if (!body) throw new Error('请求体必须是合法 JSON');
      return validateNodeConfigUpdate(body);
    }

    case 'PUT /api/v1/node/config': {
      const body = await parseBody<NodeConfigUpdate>(init);
      if (!body) throw new Error('请求体必须是合法 JSON');
      if (!matchesRevision(init, state.nodeConfig.revision)) {
        throw new ApiError('配置已被修改（revision 不匹配）', 409);
      }
      if (!body.confirm) throw new Error('写配置必须显式确认（confirm=true）');
      const validation = validateNodeConfigUpdate(body);
      if (!validation.valid) {
        throw new Error(validation.errors.map((e) => `${e.field}: ${e.message}`).join('；'));
      }
      state.nodeConfigPrevious = state.nodeConfig;
      state.nodeConfigSeq += 1;
      state.appliedPresets.clear();
      const liveFields: string[] = [];
      if (body.networkName.trim() !== state.nodeConfig.networkName) liveFields.push('networkName');
      if (body.newPsk) liveFields.push('psk');
      if (JSON.stringify(body.seeds) !== JSON.stringify(state.nodeConfig.seeds)) {
        liveFields.push('seeds');
      }
      const nextEdgeMode =
        body.edgeMode ?? (body.edgeUrl != null ? (body.edgeUrl.trim() ? 'custom' : 'off') : state.nodeConfig.edgeMode ?? 'off');
      const nextConnectIpMode =
        body.edgeConnectIpMode ??
        (body.edgeConnectIp != null
          ? (body.edgeConnectIp.trim() ? 'custom' : 'autoDns')
          : state.nodeConfig.edgeConnectIpMode ?? 'autoDns');
      if (
        nextEdgeMode !== (state.nodeConfig.edgeMode ?? 'off') ||
        (nextEdgeMode === 'custom' &&
          (body.edgeUrl?.trim() || state.nodeConfig.edgeUrl || null) !== state.nodeConfig.edgeUrl)
      ) {
        liveFields.push('edge');
      }
      const restartFields: string[] = [];
      if (body.listen.trim() !== state.nodeConfig.listen) restartFields.push('listen');
      if (
        body.tcpListen != null &&
        (body.tcpListen.trim() || null) !== (state.nodeConfig.tcpListen ?? null)
      ) {
        restartFields.push('tcpListen');
      }
      if (body.exitNode != null && (body.exitNode.trim() || null) !== state.nodeConfig.exitNode) {
        liveFields.push('exitNode');
      }
      if (
        body.exitCapability != null &&
        (body.exitCapability.trim().toLowerCase() || 'off') !== state.nodeConfig.exitCapability
      ) {
        restartFields.push('exitCapability');
      }
      const nextExitFailMode =
        body.exitFailMode == null
          ? state.nodeConfig.exitFailMode ?? null
          : (() => {
              const raw = body.exitFailMode.trim().toLowerCase();
              if (!raw) return null;
              return raw === 'open' || raw === 'fail-open' ? 'open' : 'closed';
            })();
      const nextExitProxyEndpoint =
        body.exitProxyEndpoint == null
          ? state.nodeConfig.exitProxyEndpoint ?? null
          : body.exitProxyEndpoint.trim() || null;
      const nextExitQuotaBytes =
        body.exitQuotaBytes == null
          ? state.nodeConfig.exitQuotaBytes ?? null
          : body.exitQuotaBytes === 0
            ? null
            : body.exitQuotaBytes;
      const nextExitQuotaFlows =
        body.exitQuotaFlows == null
          ? state.nodeConfig.exitQuotaFlows ?? null
          : body.exitQuotaFlows === 0
            ? null
            : body.exitQuotaFlows;
      if (
        nextExitFailMode !== (state.nodeConfig.exitFailMode ?? null) ||
        nextExitProxyEndpoint !== (state.nodeConfig.exitProxyEndpoint ?? null) ||
        nextExitQuotaBytes !== (state.nodeConfig.exitQuotaBytes ?? null) ||
        nextExitQuotaFlows !== (state.nodeConfig.exitQuotaFlows ?? null)
      ) {
        restartFields.push('exitCapability');
      }
      const normalizeList = (raw?: string[] | null) =>
        [...new Set((raw ?? []).map((item) => item.trim()).filter(Boolean))];
      const nextStaticRoutes =
        body.staticRoutes == null
          ? state.nodeConfig.staticRoutes ?? []
          : normalizeList(body.staticRoutes);
      const nextAdvertiseSubnets =
        body.advertiseSubnets == null
          ? state.nodeConfig.advertiseSubnets ?? []
          : normalizeList(body.advertiseSubnets);
      const nextGatewayMode =
        body.gatewayMode == null
          ? state.nodeConfig.gatewayMode ?? null
          : body.gatewayMode.trim().toLowerCase() || null;
      const nextGatewayLanIp =
        body.gatewayLanIp == null
          ? state.nodeConfig.gatewayLanIp ?? null
          : body.gatewayLanIp.trim() || null;
      const nextGatewayLanInterface =
        body.gatewayLanInterface == null
          ? state.nodeConfig.gatewayLanInterface ?? null
          : body.gatewayLanInterface.trim() || null;
      if (JSON.stringify(nextStaticRoutes) !== JSON.stringify(state.nodeConfig.staticRoutes ?? [])) {
        restartFields.push('routes');
      }
      if (
        JSON.stringify(nextAdvertiseSubnets) !== JSON.stringify(state.nodeConfig.advertiseSubnets ?? []) ||
        nextGatewayMode !== (state.nodeConfig.gatewayMode ?? null) ||
        nextGatewayLanIp !== (state.nodeConfig.gatewayLanIp ?? null) ||
        nextGatewayLanInterface !== (state.nodeConfig.gatewayLanInterface ?? null)
      ) {
        restartFields.push('gateway');
      }
      const auto = body.virtualIpv4 ? false : body.virtualIpv4Auto ?? state.nodeConfig.virtualIpv4Auto;
      const address = body.virtualIpv4?.trim() || state.nodeConfig.virtualIpv4;
      if (address !== state.nodeConfig.virtualIpv4 || auto !== state.nodeConfig.virtualIpv4Auto) {
        restartFields.push('virtualIpv4');
      }
      if ((body.virtualIpv6?.trim() || null) !== state.nodeConfig.virtualIpv6) {
        restartFields.push('virtualIpv6');
      }
      if ((body.nodeAlias?.trim() || null) !== state.nodeConfig.nodeAlias) {
        restartFields.push('nodeAlias');
      }
      if (body.mtu != null && body.mtu !== state.nodeConfig.mtu) restartFields.push('mtu');
      if (
        (body.portMapping ?? state.nodeConfig.portMapping) !== state.nodeConfig.portMapping ||
        (body.portMappingLeaseSecs ?? state.nodeConfig.portMappingLeaseSecs) !== state.nodeConfig.portMappingLeaseSecs ||
        (body.portMappingGateway != null && (body.portMappingGateway.trim() || null) !== (state.nodeConfig.portMappingGateway ?? null))
      ) {
        restartFields.push('portMapping');
      }
      if (body.controlEndpoint != null || body.controlEnrollmentToken) {
        restartFields.push('control');
      }
      state.nodeConfig = {
        ...state.nodeConfig,
        revision: `mock-config-r${state.nodeConfigSeq}`,
        networkName: body.networkName.trim(),
        nodeAlias: body.nodeAlias?.trim() || null,
        listen: body.listen.trim(),
        tcpListen:
          body.tcpListen == null ? state.nodeConfig.tcpListen ?? null : body.tcpListen.trim() || null,
        virtualIpv4: address,
        virtualIpv4Auto: auto,
        virtualIpv6: body.virtualIpv6?.trim() || null,
        seeds: body.seeds,
        relays: body.relays ?? state.nodeConfig.relays,
        pskConfigured: body.newPsk ? true : state.nodeConfig.pskConfigured,
        updatedAtMs: Date.now(),
        rollbackAvailable: true,
        liveApply: mockApplyInfo(liveFields, restartFields),
        mtu: body.mtu ?? state.nodeConfig.mtu,
        portMapping: (body.portMapping as NodeConfigSnapshot['portMapping']) ?? state.nodeConfig.portMapping,
        portMappingLeaseSecs:
          body.portMappingLeaseSecs != null
            ? body.portMappingLeaseSecs
            : state.nodeConfig.portMappingLeaseSecs,
        portMappingGateway:
          body.portMappingGateway == null
            ? state.nodeConfig.portMappingGateway
            : body.portMappingGateway.trim() || null,
        controlEndpoint:
          body.controlEndpoint == null
            ? state.nodeConfig.controlEndpoint
            : body.controlEndpoint.trim() || null,
        controlEnrollmentConfigured: body.controlEnrollmentToken
          ? true
          : state.nodeConfig.controlEnrollmentConfigured,
        edgeMode: nextEdgeMode,
        edgeUrl:
          nextEdgeMode === 'official'
            ? null
            : nextEdgeMode === 'off'
              ? null
              : body.edgeUrl == null
                ? state.nodeConfig.edgeUrl
                : body.edgeUrl.trim() || null,
        edgeConnectIpMode: nextConnectIpMode,
        edgeConnectIp:
          nextEdgeMode !== 'custom' || nextConnectIpMode !== 'custom'
            ? null
            : body.edgeConnectIp == null
              ? state.nodeConfig.edgeConnectIp
              : body.edgeConnectIp.trim() || null,
        // P0-6：出口配置；`undefined` = 保持原值，空串 = 清除。
        exitNode:
          body.exitNode == null ? state.nodeConfig.exitNode : body.exitNode.trim() || null,
        exitCapability:
          body.exitCapability == null
            ? state.nodeConfig.exitCapability
            : body.exitCapability.trim().toLowerCase() || 'off',
        exitFailMode: nextExitFailMode,
        exitProxyEndpoint: nextExitProxyEndpoint,
        exitQuotaBytes: nextExitQuotaBytes,
        exitQuotaFlows: nextExitQuotaFlows,
        staticRoutes: nextStaticRoutes,
        advertiseSubnets: nextAdvertiseSubnets,
        gatewayMode: nextGatewayMode,
        gatewayLanIp: nextGatewayLanIp,
        gatewayLanInterface: nextGatewayLanInterface,
        monitoringEnabled:
          body.monitoringEnabled == null
            ? state.nodeConfig.monitoringEnabled ?? false
            : body.monitoringEnabled,
        monitoringEndpoint:
          body.monitoringEndpoint == null
            ? state.nodeConfig.monitoringEndpoint ?? null
            : body.monitoringEndpoint.trim() || null,
        monitoringTokenConfigured:
          body.monitoringToken == null
            ? state.nodeConfig.monitoringTokenConfigured ?? false
            : body.monitoringToken.trim().length > 0,
        monitoringIntervalSecs:
          body.monitoringIntervalSecs == null
            ? state.nodeConfig.monitoringIntervalSecs ?? 30
            : body.monitoringIntervalSecs,
      };
      return state.nodeConfig;
    }

    case 'POST /api/v1/node/config/rollback': {
      if (!matchesRevision(init, state.nodeConfig.revision)) {
        throw new Error('配置已被修改（revision 不匹配）');
      }
      if (!state.nodeConfigPrevious) throw new Error('没有可回滚的配置快照');
      const restored = state.nodeConfigPrevious;
      state.nodeConfigPrevious = null;
      state.nodeConfigSeq += 1;
      state.appliedPresets.clear();
      state.nodeConfig = {
        ...restored,
        revision: `mock-config-r${state.nodeConfigSeq}`,
        rollbackAvailable: false,
      };
      return state.nodeConfig;
    }

    case 'POST /api/v1/node/join': {
      const body = await parseBody<{ link?: string; confirm?: boolean }>(init);
      if (!body?.confirm) throw new Error('用邀请链接入网必须显式确认（confirm=true）');
      if (!body.link?.trim().startsWith('mobihop://join/v1/')) {
        throw new Error('邀请链接格式不正确：应以 mobihop://join/v1/ 开头');
      }
      state.nodeConfigPrevious = state.nodeConfig;
      state.nodeConfigSeq += 1;
      const apply = mockApplyInfo(
        ['networkName', 'psk', 'seeds'],
        ['virtualIpv4'],
      );
      state.nodeConfig = {
        ...state.nodeConfig,
        revision: `mock-config-r${state.nodeConfigSeq}`,
        networkName: 'joined-net',
        virtualIpv4: '10.77.0.2/24',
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
        pskConfigured: true,
        updatedAtMs: Date.now(),
        rollbackAvailable: true,
        liveApply: apply,
      };
      // 与真实后端一致：邀请入网生成临时档案，当前生效档案随之切换。
      const joinedAt = Date.now();
      state.profiles = state.profiles.map((item) => ({ ...item, active: false }));
      const temporary = state.profiles.find((item) => item.temporary && item.joinedFromInvite);
      if (temporary) {
        Object.assign(temporary, {
          networkName: 'joined-net',
          virtualIpv4: '10.77.0.2/24',
          active: true,
          updatedAtMs: joinedAt,
        });
      } else {
        const seq = state.profileSeq++;
        state.profiles = [
          ...state.profiles,
          {
            id: `mockprofile${seq.toString(16).padStart(5, '0')}`,
            name: 'joined-net',
            scenario: 'default',
            icon: 'home',
            color: '#f59e0b',
            networkName: 'joined-net',
            virtualIpv4: '10.77.0.2/24',
            virtualIpv4Auto: true,
            pskConfigured: true,
            seedCount: 1,
            relayCount: 0,
            active: true,
            conflict: null,
            temporary: true,
            joinedFromInvite: true,
            expiresAtMs: joinedAt + 2 * 60 * 60 * 1000,
            createdAtMs: joinedAt,
            updatedAtMs: joinedAt,
          },
        ];
      }
      const result: NodeJoinResult = {
        snapshot: state.nodeConfig,
        apply,
        networkName: 'joined-net',
        seedCount: 1,
        relayCount: 0,
      };
      return result;
    }

    case 'GET /api/v1/capabilities': {
      const surface = readSurface(path) ?? 'webui';
      const data = fallbackCapabilities(surface);
      // Mock 后端真实实现了配置读写，必须显式声明 writable，否则控件会一直置灰。
      // 离线 fallback（后端不可达）仍保持保守的 writable=false。
      for (const id of [
        'node.config.write',
        'node.identity.write',
        'node.start_stop',
        'profiles.write',
        'service.control',
        'logs.level.write',
        'cloud.registration',
        'config.import_export',
        'presets.apply',
        'doctor.run',
        'doctor.fix',
      ]) {
        const feature = data.features[id];
        if (feature) {
          feature.writable = true;
          feature.reason = null;
        }
      }
      return data;
    }

    case 'GET /api/v1/agent/sandbox': {
      return state.sandbox;
    }

    case 'PUT /api/v1/agent/sandbox': {
      const body = await parseBody<SandboxConfig>(init);
      // 与 Rust 侧一致：mode 只接受 read-only / read-write，否则 400。
      if (body?.allowedDirs?.some((d) => d.mode !== 'read-only' && d.mode !== 'read-write')) {
        throw new Error('非法 mode：应为 read-only / read-write');
      }
      if (body) state.sandbox = body;
      return state.sandbox;
    }

    case 'GET /api/v1/plugin-index': {
      // Phase 4 文档截图演示用：只展示市场条目与双语描述，不伪造安装/信任状态。
      const source = new URLSearchParams(path.split('?')[1] ?? '').get('url') ?? 'https://example.invalid/index.json';
      const entries: import('../api/types').PluginIndexEntry[] = [
        {
          id: 'com.mobihop.file-transfer',
          name: 'File Transfer',
          version: '0.6.2',
          description: 'Official MobiHop file transfer plugin.',
          publisher: 'MobiHop',
          homepage: 'https://github.com/xmwengxing/MobiHop',
          permissions: ['native_rpc', 'network.read', 'device.read'],
          packageUrl: '',
          packageSha256: '',
          category: 'file-transfer',
          runtime: 'native-companion',
          platforms: ['windows', 'linux', 'macos'],
          tags: ['file-transfer', 'p2p'],
          descriptionI18n: {
            en: 'Official MobiHop file transfer plugin.',
            'zh-CN': 'MobiHop 官方文件传输插件。',
          },
          npm: { package: '@mobihop/plugin-file-transfer' },
          official: true,
          signatureKeyId: '8304D000B4C801E9',
          action: 'install',
          installedVersion: null,
        },
        {
          id: 'com.mobihop.relay-deploy',
          name: 'Relay Deploy',
          version: '0.1.0',
          description: 'Official blind relay deployment helper (Cloudflare / VPS / edge IP).',
          publisher: 'MobiHop',
          homepage: 'https://github.com/xmwengxing/MobiHop',
          permissions: ['native_rpc', 'native.data_dir', 'relay.apply', 'network.read', 'device.read'],
          packageUrl: '',
          packageSha256: '',
          category: 'networking',
          runtime: 'native-companion',
          platforms: ['windows', 'linux'],
          tags: ['relay', 'cloudflare'],
          descriptionI18n: {
            en: 'Official blind relay deployment helper (Cloudflare / VPS / edge IP).',
            'zh-CN': '官方盲中继部署助手（Cloudflare / VPS / 优选 IP）。',
          },
          npm: { package: '@mobihop/plugin-relay-deploy' },
          official: true,
          signatureKeyId: '8304D000B4C801E9',
          action: 'install',
          installedVersion: null,
        },
        {
          id: 'com.mobihop.remote-desktop',
          name: 'Remote Desktop',
          version: '0.11.70',
          description: 'Official remote desktop plugin with remote desktop session runtime.',
          publisher: 'MobiHop',
          homepage: 'https://github.com/xmwengxing/MobiHop',
          permissions: ['native_rpc', 'network_read', 'device_read'],
          packageUrl: '',
          packageSha256: '',
          category: 'remote-access',
          runtime: 'native-companion',
          platforms: ['windows', 'linux', 'macos'],
          tags: ['remote-desktop'],
          descriptionI18n: {
            en: 'Official remote desktop plugin with remote desktop session runtime.',
            'zh-CN': 'MobiHop 官方远程桌面插件。',
          },
          npm: { package: '@mobihop/plugin-remote-desktop' },
          official: true,
          signatureKeyId: '8304D000B4C801E9',
          action: 'install',
          installedVersion: null,
        },
      ];
      return { source, name: 'MobiHop Plugins (Mock)', plugins: entries };
    }

    case 'GET /api/v1/plugins/catalog': {
      // Phase 1：Mock 只模拟"安装包携带官方内置包"的目录，不伪造安装结果。
      const catalog: PluginCatalogResponse = {
        catalogAvailable: true,
        source: 'bundled',
        entries: [
          {
            id: 'com.mobihop.file-transfer',
            name: '文件传输',
            version: '0.6.2',
            description: 'Mock 内置插件：本机文件传输（真实安装需构建包）。',
            publisher: 'MobiHop',
            pluginType: 'application-adapter',
            runtime: 'native-companion',
            permissions: ['native_rpc', 'network_read', 'device_read'],
            platforms: ['windows', 'linux'],
            platform: 'windows',
            platformSupported: true,
            packageSha256: null,
            packageSizeBytes: 3_549_184,
            unsigned: true,
            signatureKeyId: null,
            installedVersion: null,
            installedState: null,
            action: 'install',
          },
          {
            id: 'com.mobihop.remote-desktop',
            name: '远程桌面',
            version: '0.11.70',
            description: 'Mock 内置插件：远程桌面（真实安装需构建包）。',
            publisher: 'MobiHop',
            pluginType: 'application-adapter',
            runtime: 'native-companion',
            permissions: ['native_rpc', 'network_read', 'device_read'],
            platforms: ['windows', 'linux', 'macos'],
            platform: 'windows',
            platformSupported: true,
            packageSha256: null,
            packageSizeBytes: 4_746_752,
            unsigned: true,
            signatureKeyId: null,
            installedVersion: null,
            installedState: null,
            action: 'install',
          },
          {
            id: 'com.mobihop.relay-deploy',
            name: '中继部署',
            version: '0.1.0',
            description: 'Mock 内置插件：中继部署与边缘优选（真实安装需构建包）。',
            publisher: 'MobiHop',
            pluginType: 'application-adapter',
            runtime: 'native-companion',
            permissions: ['native_rpc', 'native_data_dir', 'relay_apply', 'network_read', 'device_read'],
            platforms: ['windows'],
            platform: 'windows',
            platformSupported: true,
            packageSha256: null,
            packageSizeBytes: 6_291_456,
            unsigned: true,
            signatureKeyId: null,
            installedVersion: null,
            installedState: null,
            action: 'install',
          },
        ],
      };
      return catalog;
    }

    case 'GET /api/v1/plugins': {
      const plugins: PluginListResponse = {
        storeAvailable: false,
        plugins: [],
        note: 'Mock 模式未接入 PluginStore；请启动 mhopd 并安装插件后查看真实 UI 扩展。',
      };
      return plugins;
    }

    case 'GET /api/v1/plugins/trust': {
      const trust: PluginTrustResponse = {
        storeAvailable: false,
        keys: [],
        revokedPackages: [],
        note: 'Mock 模式未接入本地 PluginStore 信任库；不会伪造可信公钥或撤销记录。',
      };
      return trust;
    }

    case 'GET /api/v1/plugins/audit': {
      const audit: PluginAuditResponse = { entries: [], total: 0 };
      return audit;
    }

    case 'POST /api/v1/plugins/enforce': {
      const enforce: PluginEnforceResponse = { revoked: [], skipped: [] };
      return enforce;
    }

    case 'GET /api/v1/agent/tools': {
      const tools: AgentToolsResponse = {
        tools: MOCK_AGENT_TOOLS,
        note: 'Mock 数据（真实后端在 H1 接入工具聚合前返回空列表）',
      };
      return tools;
    }

    case 'GET /api/v1/agent/mcp-config': {
      const client = readClient(path);
      const config: McpConfigResponse = MOCK_MCP_CONFIGS[client];
      return config;
    }

    case 'GET /api/v1/agent/audit': {
      return { entries: MOCK_AUDIT_LOG as AuditEntry[] };
    }

    case 'POST /api/v1/agent/fuse': {
      let aborted = 0;
      state.agentTasks = state.agentTasks.map((task) => {
        if (['queued', 'awaiting_approval', 'running'].includes(task.state)) {
          aborted += 1;
          return { ...task, state: 'cancelled' as AgentTask['state'], error: '一键熔断：任务被中止' };
        }
        return task;
      });
      const result: AgentFuseResult = { ok: true, aborted, mcpCallsAborted: 0 };
      return result;
    }

    case 'GET /api/v1/routes': {
      const routes: RoutesResponse = { routes: state.routes, warnings: [] };
      return routes;
    }

    case 'POST /api/v1/routes': {
      const body = await parseBody<RouteCreateRequest>(init);
      if (!body || !isValidCidr(body.prefix)) {
        throw new Error(`非法 CIDR: ${body?.prefix ?? '(空)'}`);
      }
      if (body.prefix.trim().endsWith('/0')) {
        throw new Error('不允许添加 /0 默认路由；默认出网请通过「出口节点」配置');
      }
      const target = MOCK_PEERS.find((p) => p.nodeId === body.nodeId);
      if (!target) throw new Error('目标节点不在当前网络或尚未被发现');
      if (target.up === false) throw new Error('目标节点当前离线，无法作为手工路由的下一跳');
      const prefix = body.prefix.trim();
      const shadowed = state.routes.some((r) => r.source !== 'local' && r.prefix === prefix);
      state.routes = [
        ...state.routes.filter((r) => r.prefix !== prefix || r.source !== 'local'),
        {
          prefix,
          nodeId: body.nodeId,
          nextHop: target.nextHop ?? body.nodeId,
          kind: prefix.endsWith('/32') ? 'host' : 'subnet',
          source: 'local',
          effective: !shadowed,
          shadowedBy: shadowed ? 'learned' : null,
        },
      ];
      const res: RouteMutationResponse = {
        ok: true,
        persisted: true,
        applied: !shadowed,
        effective: !shadowed,
        shadowedBy: shadowed ? 'learned' : null,
        note: shadowed
          ? `已保存手工路由 ${prefix}；但同前缀的学习路由优先生效，该手工条目当前未生效。`
          : `已保存并更新本机 Mesh 转发表：${prefix}。系统路由未变更。`,
      };
      return res;
    }

    case 'GET /api/v1/transport': {
      return state.transports;
    }

    case 'GET /api/v1/transport/policy': {
      return state.transportPolicy;
    }

    case 'PUT /api/v1/transport/policy': {
      const body = await parseBody<{ thresholds?: TransportThresholds; reset?: boolean }>(init);
      const current = state.transportPolicy;
      const nextThresholds = body?.reset
        ? {
            lossBad: 0.2,
            rttBadMs: 300,
            lossGood: 0.05,
            rttGoodMs: 150,
            consecutiveBad: 3,
            consecutiveGood: 3,
            cooldownTicks: 10,
          }
        : (body?.thresholds ?? current.thresholds);
      state.transportPolicy = {
        ...current,
        thresholds: nextThresholds,
        defaults: Boolean(body?.reset),
        generation: current.generation + 1,
      };
      return state.transportPolicy;
    }

    case 'PUT /api/v1/transport': {
      throw new Error('不支持全局传输开关；WSS 按邻居或监听端点配置。');
    }

    case 'POST /api/v1/stun/probe': {
      const result: StunProbeResult = mockStunProbe();
      return result;
    }

    case 'GET /api/v1/agent/inventory': {
      const inventory: AgentInventory = {
        selfAlias: 'self-node',
        selfNodeId: LOCAL_PEER.nodeId,
        generatedAtMs: Date.now(),
        devices: structuredClone(MOCK_AGENT_DEVICES),
        onlineDevices: MOCK_AGENT_DEVICES.filter((d) => d.online).length,
        callableDevices: MOCK_AGENT_DEVICES.filter((d) => d.callable).length,
        toolCount: MOCK_AGENT_DEVICES.reduce((sum, d) => sum + d.tools.length, 0),
        policy: state.agentPolicy,
        note: 'Mock 数据：结构与真实接口一致，设备与工具是构造的。',
      };
      return inventory;
    }

    case 'GET /api/v1/agent/policies': {
      return state.agentPolicy;
    }

    case 'PUT /api/v1/agent/policies': {
      const body = await parseBody<{ policy?: AgentPolicy; confirm?: boolean }>(init);
      if (!body?.confirm) throw new Error('更新调度策略必须显式确认（confirm=true）');
      if (!body.policy) throw new Error('缺少 policy');
      state.agentPolicy = { ...body.policy };
      return state.agentPolicy;
    }

    case 'GET /api/v1/agent/tasks': {
      return {
        tasks: state.agentTasks,
        usedToday: state.agentTasks.length,
        dailyBudget: state.agentPolicy.dailyBudget,
        note: 'Mock 任务：结果不来自真实远端执行。',
      };
    }

    case 'POST /api/v1/agent/tasks': {
      const body = await parseBody<{
        target?: string;
        tool?: string;
        arguments?: unknown;
        timeoutMs?: number;
        confirm?: boolean;
      }>(init);
      if (!body?.confirm) throw new Error('创建远程任务必须显式确认（confirm=true）');
      const device = MOCK_AGENT_DEVICES.find(
        (d) => d.alias === body.target || d.nodeId === body.target,
      );
      if (!device) throw new Error(`未知目标: ${body.target}`);
      const tool = device.tools.find((t) => t.name === body.tool);
      if (!tool) throw new Error(`目标 ${device.alias} 未宣告工具 ${body.tool}`);
      state.agentTaskSeq += 1;
      const requiresApproval = tool.requiresApproval;
      const task: AgentTask = mockAgentTask({
        id: `t-mock-${state.agentTaskSeq}`,
        targetAlias: device.alias ?? device.nodeId,
        targetNodeId: device.nodeId,
        tool: tool.name,
        permission: tool.permission,
        argsSummary: Object.keys((body.arguments ?? {}) as Record<string, unknown>)
          .map((key) => `${key}:?`)
          .join(', ') || '-',
        state: requiresApproval ? 'awaiting_approval' : 'queued',
        createdAtMs: Date.now(),
        startedAtMs: null,
        finishedAtMs: null,
        attempts: 0,
        requiresApproval,
        resultSummary: null,
        error: null,
        timeoutMs: body.timeoutMs ?? state.agentPolicy.timeoutMs,
      });
      state.agentTasks = [task, ...state.agentTasks];
      return task;
    }

    // ---------------------------------------------------------------- P1-5
    case 'GET /api/v1/webhooks': {
      return {
        // 密钥永不回显：只给 configured / masked，与后端同构。
        endpoints: state.webhooks.map(({ secret, ...rest }) => ({
          ...rest,
          secretConfigured: secret.length > 0,
          secretMasked: secret.length > 4 ? `${secret.slice(0, 4)}…` : secret.length > 0 ? '…' : null,
        })),
        stats: Object.fromEntries(state.webhooks.map((w) => [w.id, w.stats])),
        dropped: 0,
        queued: 0,
        queueCapacity: 1024,
      };
    }

    case 'POST /api/v1/webhooks': {
      const body = await parseBody<{
        name?: string;
        url?: string;
        kinds?: string[];
        minSeverity?: 'info' | 'warn' | 'error';
        enabled?: boolean;
        secret?: string;
      }>(init);
      if (!body?.name?.trim() || !body?.url?.trim()) throw new Error('名称与 URL 都不能为空');
      // 与后端同一套校验：公网 http 与内网 / 元数据地址必须拒绝。
      if (!/^https:\/\//i.test(body.url) && !/^http:\/\/(localhost|127\.0\.0\.1|\[::1\])/i.test(body.url)) {
        throw new Error('端点必须是 https（http 仅允许回环地址）');
      }
      if (/^https?:\/\/(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|\[::1\])/i.test(body.url)) {
        throw new Error('拒绝指向内网 / 回环 / 链路本地 / 云元数据地址的端点');
      }
      const ep = {
        id: `wh-mock-${state.webhooks.length + 1}`,
        name: body.name.trim(),
        url: body.url.trim(),
        kinds: body.kinds ?? [],
        minSeverity: body.minSeverity ?? ('info' as const),
        enabled: body.enabled ?? true,
        secret: body.secret ?? '',
        stats: { delivered: 0, failed: 0, droppedQueueFull: 0, lastError: null, lastStatus: null, lastAttemptMs: null },
      };
      state.webhooks.push(ep);
      return {
        id: ep.id,
        name: ep.name,
        url: ep.url,
        kinds: ep.kinds,
        minSeverity: ep.minSeverity,
        enabled: ep.enabled,
        secretConfigured: ep.secret.length > 0,
        secretMasked: ep.secret.length > 4 ? `${ep.secret.slice(0, 4)}…` : ep.secret.length > 0 ? '…' : null,
      };
    }

    case 'POST /api/v1/doctor/run': {
      // Mock 体检：结构与真实报告一致，但探测结果是构造的（report.note 已声明）。
      const report = mockDoctorReport({ id: `mock-doctor-${state.doctorReports.length + 1}`, fixedMtu: state.doctorFixedMtu });
      state.doctorReports.push(report);
      return report;
    }

    case 'GET /api/v1/doctor/latest': {
      const latest = state.doctorReports[state.doctorReports.length - 1];
      if (!latest) throw new Error('还没有体检报告');
      return latest;
    }

    case 'GET /api/v1/doctor/history': {
      const limitRaw = new URLSearchParams(path.split('?')[1] ?? '').get('limit');
      const limit = Math.max(1, Math.min(20, Number(limitRaw ?? 10) || 10));
      return { reports: [...state.doctorReports].reverse().slice(0, limit) };
    }

    case 'POST /api/v1/doctor/apply-fix': {
      const body = await parseBody<{
        reportId?: string;
        actionId?: string;
        confirm?: boolean;
        expectedRevision?: string;
      }>(init);
      if (!body?.confirm) throw new Error('一键修复必须显式确认（confirm=true）');
      if (body.expectedRevision && !matchesRevision(init, state.nodeConfig.revision)) {
        throw new Error('配置已被修改（revision 不匹配）');
      }
      // Mock 不走 If-Match 头；expectedRevision 直接与当前 revision 比对。
      if (body.expectedRevision && body.expectedRevision !== state.nodeConfig.revision) {
        throw new Error('配置已被修改（revision 不匹配）');
      }
      const before = state.doctorReports.find((r) => r.id === body.reportId);
      if (!before) throw new Error(`体检报告不存在: ${body.reportId}`);
      const action = before.checks.flatMap((c) => c.actions).find((a) => a.id === body.actionId);
      if (!action) throw new Error(`报告中没有修复动作: ${body.actionId}`);
      if (action.risk !== 'low') throw new Error('该动作不是低风险项');
      if (state.doctorFixedMtu) throw new Error('目标状态已满足，无需再次修复');

      state.doctorFixedMtu = true;
      const applied = applyMockPreset(action.presetId ?? 'weak-network', init);
      const report = mockDoctorReport({ id: `mock-doctor-${state.doctorReports.length + 1}`, fixedMtu: true });
      const comparison = {
        beforeReportId: before.id,
        beforeScore: before.score,
        afterScore: report.score,
        scoreDelta: report.score - before.score,
        improved: report.score >= before.score,
        checks: before.checks
          .filter((c) => report.checks.some((n) => n.id === c.id))
          .map((c) => {
            const after = report.checks.find((n) => n.id === c.id)!;
            return {
              checkId: c.id,
              title: c.title,
              before: c.severity,
              after: after.severity,
              changed: c.severity !== after.severity,
            };
          }),
      };
      report.comparison = comparison;
      report.appliedAction = {
        actionId: action.id,
        label: action.label,
        appliedAtMs: Date.now(),
        requiresRestart: applied.requiresRestart,
      };
      state.doctorReports.push(report);
      const result: DoctorFixResult = {
        applied: true,
        action,
        report,
        comparison,
        requiresRestart: applied.requiresRestart,
        revision: applied.snapshot.revision,
        message: 'Mock：已应用并自动复测；重启节点后生效（不会自动重启）。',
      };
      return result;
    }

    case 'POST /api/v1/doctor/optimize': {
      const body = await parseBody<{
        reportId?: string;
        confirm?: boolean;
        expectedRevision?: string;
      }>(init);
      if (!body?.confirm) throw new Error('一键优化必须显式确认（confirm=true）');
      if (body.expectedRevision && body.expectedRevision !== state.nodeConfig.revision) {
        throw new Error('配置已被修改（revision 不匹配）');
      }
      const before = state.doctorReports.find((r) => r.id === body.reportId);
      if (!before) throw new Error(`体检报告不存在: ${body.reportId}`);
      const lowActions = before.checks
        .flatMap((c) => c.actions)
        .filter((a) => a.risk === 'low');
      if (lowActions.length === 0 || state.doctorFixedMtu) {
        throw new Error('当前报告没有可自动执行的低风险优化项');
      }
      state.doctorFixedMtu = true;
      const applied = applyMockPreset('weak-network', init);
      const report = mockDoctorReport({ id: `mock-doctor-${state.doctorReports.length + 1}`, fixedMtu: true });
      const comparison = {
        beforeReportId: before.id,
        beforeScore: before.score,
        afterScore: report.score,
        scoreDelta: report.score - before.score,
        improved: report.score >= before.score,
        checks: before.checks
          .filter((c) => report.checks.some((n) => n.id === c.id))
          .map((c) => {
            const after = report.checks.find((n) => n.id === c.id)!;
            return {
              checkId: c.id,
              title: c.title,
              before: c.severity,
              after: after.severity,
              changed: c.severity !== after.severity,
            };
          }),
      };
      report.comparison = comparison;
      report.appliedAction = {
        actionId: 'batch-optimize',
        label: `一键优化（${lowActions.length} 项）`,
        appliedAtMs: Date.now(),
        requiresRestart: applied.requiresRestart,
      };
      state.doctorReports.push(report);
      return {
        applied: lowActions,
        skipped: [],
        report,
        comparison,
        requiresRestart: applied.requiresRestart,
        revision: applied.snapshot.revision,
        message: `Mock：已完成 ${lowActions.length} 项低风险优化并自动复测；部分配置需重启节点后生效。`,
      };
    }

    /* R8：中继部署（Mock 产出示范片段与失败分支，不写本机配置） */

    case 'POST /api/v1/relay/deploy/cloudflare':
    case 'POST /api/v1/relay/deploy/self-hosted':
    case 'POST /api/v1/relay/deploy/parse':
    case 'POST /api/v1/relay/deploy/instances':
    case 'POST /api/v1/relay/deploy/rollback':
    case 'POST /api/v1/relay/deploy/delete':
    case 'POST /api/v1/relay/monitor-secret': {
      throw relayMoved();
    }

    case 'POST /api/v1/relay/deploy/apply': {
      const body = await parseBody<Partial<RelayEndpointApplyRequest>>(init);
      if (!body?.confirm) throw new Error('写入到达点必须显式确认（confirm=true）');
      if (!body.addr?.trim()) throw new Error('缺少到达点地址');
      if (
        body.expectedRevision &&
        body.expectedRevision !== state.nodeConfig.revision
      ) {
        throw new Error('配置已被修改（revision 不匹配）');
      }
      const kind = (body.kind ?? '').trim();
      const appliedFields: string[] = [];
      const warnings: string[] = [];
      const blind = body.blind ?? kind === 'selfHosted';
      if (kind === 'cloudflareEdgeRoom') {
        const cleanHost = body.addr.trim().replace(/^wss?:\/\//, '').replace(/^https?:\/\//, '').split('/')[0];
        state.nodeConfig = {
          ...state.nodeConfig,
          revision: `mock-config-r${state.nodeConfigSeq + 1}`,
          edgeMode: 'custom',
          edgeUrl: `wss://${cleanHost}`,
          edgeConnectIpMode: 'autoDns',
          edgeConnectIp: null,
          ...(body.enableMonitoring
            ? {
                monitoringEnabled: true,
                monitoringEndpoint: `https://${cleanHost}`,
                monitoringTokenConfigured: true,
                monitoringIntervalSecs: body.monitoringIntervalSecs ?? 30,
              }
            : {}),
          updatedAtMs: Date.now(),
        };
        state.nodeConfigSeq += 1;
        appliedFields.push('edgeUrl');
        if (body.enableMonitoring) {
          appliedFields.push('monitoringEnabled', 'monitoringEndpoint');
        }
      } else if (kind === 'selfHosted') {
        const addr = body.addr.trim();
        const relays = state.nodeConfig.relays.filter((r) => r.addr !== addr);
        relays.push({
          addr,
          nodeId: body.nodeId ?? '',
          priority: 0,
          blind,
        });
        state.nodeConfig = {
          ...state.nodeConfig,
          revision: `mock-config-r${state.nodeConfigSeq + 1}`,
          relays,
          updatedAtMs: Date.now(),
        };
        state.nodeConfigSeq += 1;
        appliedFields.push('relays');
        if (blind && !body.nodeId) {
          warnings.push('盲中继未填 NodeId：节点启动时会自动发现并写入（TOFU 钉扎）');
        }
      } else {
        throw new Error(`未知的到达点类型 ${kind || '(空)'}（支持 cloudflareEdgeRoom / selfHosted）`);
      }
      const applied: RelayEndpointApplyResult = {
        ok: true,
        appliedFields,
        config: state.nodeConfig,
        requiresRestart: false,
        warnings,
      };
      return applied;
    }

    case 'POST /api/v1/edge/official/refresh': {
      if (state.nodeConfig.edgeMode !== 'official') {
        throw new ApiError('当前节点未启用官方盲中继', 503);
      }
      const result: OfficialEdgeRefreshResult = {
        ok: true,
        colo: 'HKG',
        latencyMs: 28,
        candidateCount: 24,
        updatedAtMs: Date.now(),
      };
      return result;
    }

    default: {
      throw new Error(`Mock 未实现的接口：${method} ${path}`);
    }
  }
}

/** 重置 Mock 状态（开发期 HMR / 测试用）。 */
export function resetMockState(): void {
  state.sandbox = structuredClone(MOCK_SANDBOX);
  state.routes = structuredClone(MOCK_ROUTES);
  state.transports = { ...MOCK_TRANSPORTS };
  state.wol = mockWolOverview();
  state.peers = structuredClone(MOCK_PEERS);
  state.nodeConfig = structuredClone(MOCK_NODE_CONFIG);
  state.nodeConfigPrevious = null;
  state.nodeConfigSeq = 1;
  state.exitGrants = [];
  state.runtime = structuredClone(MOCK_NODE_RUNTIME) as NodeRuntimeStatus;
  state.service = structuredClone(MOCK_SERVICE_STATUS) as ServiceStatus;
  state.logLevel = 'info';
  state.doctorReports = [];
  state.webhooks = [];
  state.agentPolicy = structuredClone(MOCK_AGENT_POLICY) as AgentPolicy;
  state.agentTasks = [mockAgentTask({ id: 't-mock-1', state: 'done' })];
  state.agentTaskSeq = 1;
  state.doctorFixedMtu = false;
  state.optProfiles = [];
  state.optProfileSeq = 1;
  state.relayAccounts = [
    {
      id: 'cf-a1b2c3d4e5f6',
      label: '默认 Cloudflare 演示账号',
      accountId: 'a1b2c3d4e5f60708090a0b0c0d0e0f10',
      accountMasked: 'a1b2…0f10（32 位）',
      tokenMasked: 'mock…demo（40 位）',
      zones: [
        { id: 'zone-example', name: 'example.com' },
        { id: 'zone-demo', name: 'mesh.example.net' },
      ],
      lastSyncedAtMs: Date.now() - 60_000,
    },
  ];
  state.relayRecords = [
    {
      id: 'cf-mobihop-edge-relay',
      kind: 'cloudflareEdgeRoom',
      name: 'mobihop-edge-relay',
      addr: 'relay.example.com',
      blind: true,
      nodeId: null,
      accountRef: 'cf-a1b2c3d4e5f6',
      workerName: 'mobihop-edge-relay',
      domains: ['relay.example.com'],
      hasMonitorDb: true,
      dashboardUrl: 'https://relay.example.com',
      monitorSecretAvailable: true,
      note: null,
      updatedAtMs: Date.now() - 30_000,
    },
  ];
  state.edgeIps = {
    updatedAtMs: Date.now() - 20_000,
    policy: {
      maxEntries: 20,
      overwriteRule: 'mergeFastest',
    },
    entries: [
      {
        ip: '104.16.132.229',
        port: 443,
        colo: 'HKG',
        tcpMs: 24,
        httpMs: 42,
        targetDomain: 'relay.example.com',
        source: 'bestcf-wetest-ipv4',
        note: '香港优选',
        pinned: true,
        testedAtMs: Date.now() - 20_000,
      },
      {
        ip: '104.16.133.229',
        port: 443,
        colo: 'SIN',
        tcpMs: 39,
        httpMs: 68,
        targetDomain: 'relay.example.com',
        source: 'bestcf-tc1-mini',
        note: null,
        pinned: false,
        testedAtMs: Date.now() - 20_000,
      },
    ],
  };
}
