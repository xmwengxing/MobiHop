/**
 * MobiHop 控制台 REST 客户端。
 *
 * 职责：
 * 1. 为所有 REST 请求统一注入 `Authorization: Bearer <token>` 头。
 * 2. 统一错误处理（网络错误 / 非 2xx / 后端返回的错误体）。
 * 3. 在 `VITE_MHOP_MOCK=1` 或 `localStorage.mhop.mock=1` 时，把请求转交给
 *    `src/mock/` 的本地 Mock 实现，**完全不访问后端**。
 *
 * 所有请求/响应类型均来自 `src/api/types.ts`，与 Mock 数据共用同一份契约。
 */

import { apiUrl, getToken, isMockEnabled } from './config';
import { clearNodeRestarting, markNodeRestarting } from './nodeRestart';
import type {
  AclSimRequest,
  AclSimResponse,
  AuditChainReport,
  AuditExportBundle,
  LocalAclUpdateRequest,
  LocalAclView,
  TrustUpdateRequest,
  TrustView,
  AgentToolsResponse,
  ApprovalList,
  ApprovalView,
  AuthorizationPolicy,
  AuthorizationPolicyResponse,
  AuthorizationPolicySaveResult,
  AuditLogResponse,
  CapabilitiesResponse,
  AgentFuseResult,
  AgentInventory,
  AgentPolicy,
  AgentTask,
  AgentTaskActionName,
  AgentTaskList,
  RemoteTokenView,
  AgentHealthReport,
  AgentPolicySimRequest,
  AgentPolicySimResponse,
  AgentStats,
  AgentCallTimeline,
  McpClientSessions,
  McpClientDiscovery,
  McpInjectOutcome,
  CapabilitySurface,
  DoctorFixResult,
  DoctorOptimizeResult,
  OptimizationProfile,
  OptimizationProfileApplyResult,
  OptimizationProfileCatalog,
  OptimizationProfileSaveRequest,
  DeviceRevokeResult,
  ApprovalInfo,
  ApprovalPolicyResult,
  DeviceApproveResult,
  DiagExportRequest,
  WebhookCreateRequest,
  WebhookEndpoint,
  WebhookListResponse,
  WebhookUpdateRequest,
  EndTemporaryResult,
  InviteGuestResult,
  InviteList,
  InviteSessionInfo,
  MultiAddRequest,
  MultiSetupResult,
  MultiSetupView,
  MultiStatus,
  NetworkProfile,
  NetworkProfileActivateResult,
  NetworkProfileCatalog,
  NetworkProfileCreateRequest,
  NetworkProfileUpdateRequest,
  NetworkProfileUpdateResult,
  DoctorHistoryResponse,
  DoctorReport,
  EventsResponse,
  FuseResponse,
  McpClient,
  McpConfigResponse,
  LogLevelView,
  LogTail,
  NodeConfigSnapshot,
  NodeConfigUpdate,
  NodeConfigValidation,
  NetworkRotateKeyResult,
  RevocationInfo,
  NodeInvite,
  NodeJoinResult,
  NodePresetCatalog,
  NodeRuntimeAction,
  NodeRuntimeStatus,
  TunnelStatusView,
  ExitGrantRequest,
  ExitGrantView,
  PresetApplyResult,
  PresetPreview,
  PeersResponse,
  PluginConfigSnapshot,
  PluginConfigValue,
  PluginListResponse,
  PluginTrustResponse,
  PluginRpcRequest,
  PluginRpcResponse,
  PluginUiSession,
  RouteCreateRequest,
  RouteMutationResponse,
  RoutesResponse,
  SandboxConfig,
  ServiceAction,
  ServiceActionResult,
  StatusSnapshot,
  SystemInfo,
  StunProbeResult,
  EdgePreferredIpStoreSnapshot,
  RelayEndpointApplyRequest,
  RelayEndpointApplyResult,
  RelayRegistrySnapshot,
  TransportPolicySnapshot,
  TransportPolicyUpdate,
  TransportToggles,
  WolAttemptsResponse,
  WolGrantResponse,
  WolHelperConfigRequest,
  WolOverview,
  WolProbeResult,
  WolTestSendResponse,
  WolWakeResponse,
} from './types';

/**
 * 后端返回的错误体。
 *
 * 契约（`crates/mhop-rpc/src/model.rs::ApiErrorBody`）：`{ code, message }`，
 * 例如 `{ "code": "unauthorized", "message": "认证失败: invalid bearer token" }`。
 */
interface ApiErrorBody {
  code?: string;
  error?: string;
  message?: string;
}

/** 统一的请求异常。 */
export class ApiError extends Error {
  /** HTTP 状态码（网络错误时为 0）。 */
  readonly status: number;
  /** 原始响应体文本。 */
  readonly body: string;
  /** 机器可读错误码（Rust 侧 `ApiErrorBody.code`：`unauthorized` / `bad_request` / `internal`）。 */
  readonly code: string;

  constructor(message: string, status: number, body = '', code = '') {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.body = body;
    this.code = code;
  }
}

type MockHandler = (path: string, init: RequestInit) => Promise<unknown>;

/** 延迟注入的 Mock 处理器，避免与 `src/mock` 形成静态循环依赖。 */
let mockHandler: MockHandler | null = null;

/**
 * 注册 Mock 请求处理器。由 `src/mock/index.ts` 在模块初始化时调用。
 * 未注册且处于 Mock 模式时，请求会抛出明确错误而不是打到后端。
 */
export function registerMockHandler(handler: MockHandler): void {
  mockHandler = handler;
}

/** 构造带鉴权头的请求头。 */
function buildHeaders(extra?: HeadersInit): Headers {
  const headers = new Headers(extra);
  const token = getToken();
  if (token) headers.set('Authorization', `Bearer ${token}`);
  if (!headers.has('Accept')) headers.set('Accept', 'application/json');
  if (!headers.has('Content-Type') && extra) headers.set('Content-Type', 'application/json');
  return headers;
}

/**
 * 已知的控制面契约端点前缀。
 *
 * Rust 侧的 SPA 回退（`static_asset`）会对**任何**未知路径返回 `index.html`。
 * 因此当某个尚未实现的契约端点被请求时，响应是 HTML 而不是 404。
 * 用这张表区分「端点未实现」与「后端整体不可达」，避免把在线后端误标为演示模式。
 */
const CONTRACT_ENDPOINTS = [
  '/api/v1/capabilities',
  '/api/v1/node/config',
  '/api/v1/node/config/validate',
  '/api/v1/node/config/rollback',
  '/api/v1/node/join',
  '/api/v1/node/invite',
  '/api/v1/node/presets',
  '/api/v1/node/presets/preview',
  '/api/v1/node/presets/apply',
  '/api/v1/node/profiles',
  '/api/v1/node/runtime',
  '/api/v1/system',
  '/api/v1/system/service',
  '/api/v1/logs',
  '/api/v1/logs/level',
  '/api/v1/diag/export',
  '/api/v1/webhooks',
  '/api/v1/node/devices/approvals',
  '/api/v1/node/devices/approve',
  '/api/v1/node/devices/reject',
  '/api/v1/node/devices/approval-policy',
  '/api/v1/node/devices/revocations',
  '/api/v1/node/devices/revoke',
  '/api/v1/tunnel/status',
  '/api/v1/tunnel/exit/grants',
  '/api/v1/status',
  '/api/v1/peers',
  '/api/v1/agent/sandbox',
  '/api/v1/agent/tools',
  '/api/v1/agent/mcp-config',
  '/api/v1/agent/audit',
  '/api/v1/agent/audit/verify',
  '/api/v1/agent/audit/export',
  '/api/v1/acl/local',
  '/api/v1/trust',
  '/api/v1/agent/health',
  '/api/v1/agent/stats',
  '/api/v1/agent/calls',
  '/api/v1/agent/inventory',
  '/api/v1/agent/policies',
  '/api/v1/agent/tasks',
  '/api/v1/agent/authorization-policy',
  '/api/v1/agent/mcp-clients',
  '/api/v1/agent/mcp/clients',
  '/api/v1/agent/fuse',
  '/api/v1/plugins/trust',
  '/api/v1/plugin-index',
  '/api/v1/plugins/install-from-index',
  '/api/v1/plugins/install-from-npm',
  '/api/v1/plugins/npm/resolve',
  '/api/v1/plugins',
  '/api/v1/routes',
  '/api/v1/transport',
  '/api/v1/transport/policy',
  '/api/v1/acl/simulate',
  '/api/v1/agent/approvals',
  '/api/v1/stun/probe',
  '/api/v1/health',
  '/api/v1/relay/deploy/apply',
  '/api/v1/relay/registry',
  '/api/v1/relay/edge-ips',
  '/api/v1/relay/edge-ips/apply',
  '/api/v1/relay-deploy',
  '/api/v1/doctor',
  '/api/v1/wol',
];

/** 判断路径是否属于已知契约端点。 */
function isContractEndpoint(path: string): boolean {
  const clean = path.split('?')[0];
  return CONTRACT_ENDPOINTS.some((p) => clean === p || clean.startsWith(`${p}/`));
}

/**
 * 执行一次 REST 请求，返回解析后的 JSON。
 *
 * 连接失败 / 非 JSON 响应一律抛 `ApiError`，**不再自动切换到演示数据**：0.1.0
 * 的隐式降级会把「控制面没起来」伪装成「一切正常」，用户看到假网络和灰色按钮。
 * 只有显式 Mock（`VITE_MHOP_MOCK=1` / `localStorage.mhop.mock=1`）才走本地数据。
 *
 * 读取请求默认 15 秒超时（本地回环端点正常都是毫秒级）：控制面执行线程被占满时
 * 请求会无限挂起，超时后如实失败而不是让页面永远 loading。写请求默认不设超时
 * （体检/部署等合法长操作不受影响），确有上界的调用方显式传 `timeoutMs`。
 */
async function request<T>(
  method: string,
  path: string,
  body?: unknown,
  extraHeaders?: HeadersInit,
  allowDemoRead = true,
  timeoutMs?: number,
): Promise<T> {
  // 显式 Mock 模式：完全不访问后端。
  if (isMockEnabled()) {
    if (!mockHandler) {
      throw new ApiError('Mock 模式已启用但 Mock 处理器尚未注册', 0);
    }
    const mockHeaders = buildHeaders(extraHeaders);
    const mockBody = body === undefined ? undefined : JSON.stringify(body);
    return (await mockHandler(path, {
      method,
      body: mockBody,
      headers: mockHeaders,
    } as RequestInit)) as T;
  }

  const isRead = method === 'GET';
  // 仅用于区分「已知契约端点在 SPA 回退下返回 HTML」与「响应被别的服务器接管」。
  const spaCanMeanNotImplemented = isRead && allowDemoRead;
  const effectiveTimeoutMs = timeoutMs ?? (isRead ? 15_000 : undefined);
  let timedOut = false;
  const controller = effectiveTimeoutMs ? new AbortController() : null;
  const timer = controller && effectiveTimeoutMs
    ? globalThis.setTimeout(() => { timedOut = true; controller.abort(); }, effectiveTimeoutMs)
    : null;
  const init: RequestInit = {
    method,
    cache: isRead && !allowDemoRead ? 'no-store' : undefined,
    signal: controller?.signal,
    headers: buildHeaders(
      body !== undefined || extraHeaders
        ? { ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}), ...extraHeaders }
        : undefined,
    ),
  };
  if (body !== undefined) init.body = JSON.stringify(body);

  let response: Response;
  try {
    response = await fetch(apiUrl(path), init);
  } catch (err) {
    if (timer) globalThis.clearTimeout(timer);
    if (timedOut) {
      throw new ApiError(
        `控制面请求超时（${path}，${effectiveTimeoutMs}ms 内未返回）。控制面可能正忙或已卡死，请稍后重试，或查看运行日志。`,
        0,
      );
    }
    /**
     * 网络层不可达。
     *
     * 这里只处理**真正的连接失败**（连接被拒 / DNS 失败 / `file://` 协议不支持 fetch）。
     * 跨域被拒（CORS）同样表现为 fetch 抛错，但那是**配置问题**；两者都如实上报，
     * 不降级，否则真实原因会被假数据掩盖。
     */
    const target = apiUrl(path);
    // 不再自动降级到演示数据：那会把「后端没起来」伪装成「一切正常」，
    // 用户看到的是假节点、假流量和一堆无法操作的灰色按钮（真机反馈）。
    // 连接失败必须如实抛给界面，由界面弹出可操作的原因 + 重试 + 日志入口。
    const reason = err instanceof Error ? err.message : String(err);
    throw new ApiError(
      '无法连接控制面（' + target + '）：' + reason +
        '。控制面未启动、正在重启或已崩溃；请稍后重试，或查看运行日志。',
      0,
    );
  }

  const contentType = response.headers.get('content-type') ?? '';
  const text = await response.text().catch((err: unknown) => {
    if (timedOut) {
      throw new ApiError(
        `控制面请求超时（${path}，${effectiveTimeoutMs}ms 内未返回）。控制面可能正忙或已卡死，请稍后重试，或查看运行日志。`,
        0,
      );
    }
    throw err;
  });
  if (timer) globalThis.clearTimeout(timer);

  /**
   * 判断响应是否来自真正的 `mhopd` 控制面。
   *
   * 判据：响应体能被解析成 JSON 对象（Content-Type 为 `application/json`
   * 时直接采信；否则尝试解析正文）。
   *
   * 其他情况（静态托管返回 HTML 404 页 / 空 500 / 纯文本错误页）说明请求被
   * 别的服务器接管了，或者端点尚未实现；下面按路径区分并如实报错。
   */
  let parsedOk = false;
  if (contentType.includes('json')) {
    parsedOk = true;
  } else if (text.length > 0) {
    try {
      JSON.parse(text);
      parsedOk = true;
    } catch {
      parsedOk = false;
    }
  }

  if (!parsedOk) {
    if (response.status === 401 || response.status === 403) {
      throw new ApiError(`控制面拒绝访问（HTTP ${response.status}）`, response.status);
    }
    /**
     * 注意 Rust 侧的 SPA 回退：`static_asset` 对未知路径返回 `index.html`。
     * 因此当某个**尚未实现的契约端点**（如 `/api/v1/transport`）被请求时，
     * 响应会是 HTML 而不是 404。这种情况下**不能**判定整个后端不可达，
     * 否则会把真实在线的后端误标为「演示模式」。
     *
     * 判据：请求路径是已知契约端点 → 视为「端点未实现」，抛出 404 语义的错误，
     * 由调用方（视图）显示「该能力尚未实现」；否则按非 JSON 响应如实报错。
     */
    if (spaCanMeanNotImplemented && isContractEndpoint(path)) {
      throw new ApiError(
        `控制面未实现该端点（HTTP ${response.status}）`,
        404,
        text,
        'not_implemented',
      );
    }
    // 到这里说明响应不是控制面 JSON：可能是反代/静态服务器接管了端口。
    // 如实报错（带 HTTP 状态与片段），不要再降级成演示数据。
    throw new ApiError(
      `控制面返回了非 JSON 响应（HTTP ${response.status}，Content-Type: ${contentType || '无'}）`,
      response.status,
      text,
    );
  }

  if (!response.ok) {
    let detail = text;
    let code = '';
    try {
      const parsed = JSON.parse(text) as ApiErrorBody;
      detail = parsed.message ?? parsed.error ?? text;
      code = parsed.code ?? '';
    } catch {
      /* 保留原始文本 */
    }
    const error = new ApiError(
      detail || `请求失败（HTTP ${response.status}）`,
      response.status,
      text,
      code,
    );
    throw error;
  }

  if (!text && isRead && allowDemoRead) return undefined as T;
  try {
    return JSON.parse(text) as T;
  } catch {
    throw new ApiError('响应不是合法 JSON', response.status, text);
  }
}

/** `GET` 请求。 */
export function apiGet<T>(path: string, headers?: HeadersInit, timeoutMs?: number): Promise<T> {
  return request<T>('GET', path, undefined, headers, true, timeoutMs);
}

/** `PUT` 请求。 */
export function apiPut<T>(path: string, body: unknown, headers?: HeadersInit): Promise<T> {
  return request<T>('PUT', path, body, headers);
}

/** `POST` 请求。 */
export function apiPost<T>(path: string, body?: unknown, headers?: HeadersInit, timeoutMs?: number): Promise<T> {
  return request<T>('POST', path, body, headers, true, timeoutMs);
}

/** `DELETE` 请求。 */
export function apiDelete<T>(path: string, body?: unknown): Promise<T> {
  return request<T>('DELETE', path, body);
}

/** `PATCH` 请求（局部更新；字段缺省 = 不改）。 */
export function apiPatch<T>(path: string, body: unknown): Promise<T> {
  return request<T>('PATCH', path, body);
}

/* ------------------------------------------------------------------ */
/* P1-5：事件推送出口（Webhook）                                        */
/* ------------------------------------------------------------------ */

/** 读取全部推送端点与投递统计（`GET /api/v1/webhooks`）。 */
export function fetchWebhooks(): Promise<WebhookListResponse> {
  return apiGet<WebhookListResponse>('/api/v1/webhooks');
}

/** 新增端点（`POST /api/v1/webhooks`）；`secret` 只写，响应不含明文。 */
export function createWebhook(body: WebhookCreateRequest): Promise<WebhookEndpoint> {
  return apiPost<WebhookEndpoint>('/api/v1/webhooks', body);
}

/** 局部更新端点（`PATCH /api/v1/webhooks/{id}`）；`secret` 传空串表示清空。 */
export function updateWebhook(
  id: string,
  body: WebhookUpdateRequest,
): Promise<WebhookEndpoint> {
  return apiPatch<WebhookEndpoint>(`/api/v1/webhooks/${encodeURIComponent(id)}`, body);
}

/** 删除端点（`DELETE /api/v1/webhooks/{id}`）。 */
export function deleteWebhook(id: string): Promise<{ deleted: boolean; id: string }> {
  return apiDelete<{ deleted: boolean; id: string }>(
    `/api/v1/webhooks/${encodeURIComponent(id)}`,
  );
}

/**
 * 手动触发一次测试投递（`POST /api/v1/webhooks/{id}/test`）。
 *
 * **立即返回**：端点不可达时重试 + 退避可达分钟级，
 * 因此这里只入队不等待结果；结果看 `fetchWebhooks()` 的统计。
 */
export function testWebhook(id: string): Promise<{ queued: boolean; id: string }> {
  return apiPost<{ queued: boolean; id: string }>(
    `/api/v1/webhooks/${encodeURIComponent(id)}/test`,
  );
}

/* ------------------------------------------------------------------ */
/* 业务 API 封装                                                        */
/* ------------------------------------------------------------------ */

/**
 * 拉取全网节点列表。
 *
 * 契约：`GET /api/v1/peers` → `{ peers: PeerInfo[] }`（camelCase 字段）。
 */
export function fetchPeers(): Promise<PeersResponse> {
  return apiGet<PeersResponse>('/api/v1/peers');
}

/**
 * 拉取能力状态目录。
 *
 * 契约：`GET /api/v1/capabilities` → `{ api, schemaVersion, version, features }`。
 * 前端将所有写操作的能力判断交给该接口，未宣告 / 不可写的能力必须置灰。
 */
export function fetchCapabilities(surface?: CapabilitySurface): Promise<CapabilitiesResponse> {
  const suffix = surface ? `?surface=${encodeURIComponent(surface)}` : '';
  return apiGet<CapabilitiesResponse>(`/api/v1/capabilities${suffix}`);
}

/** 拉取节点配置安全视图（`GET /api/v1/node/config`）。 */
export function fetchNodeConfig(): Promise<NodeConfigSnapshot> {
  return request<NodeConfigSnapshot>('GET', '/api/v1/node/config', undefined, undefined, false);
}

/** 只校验候选配置，不写盘（`POST /api/v1/node/config/validate`）。 */
export function validateNodeConfig(update: NodeConfigUpdate): Promise<NodeConfigValidation> {
  return apiPost<NodeConfigValidation>('/api/v1/node/config/validate', update);
}

/**
 * 原子保存节点配置（`PUT /api/v1/node/config`）。
 *
 * `If-Match` 必须携带读取时拿到的 revision；并发修改返回 409。
 */
export function saveNodeConfig(
  update: NodeConfigUpdate,
  revision: string,
): Promise<NodeConfigSnapshot> {
  return apiPut<NodeConfigSnapshot>('/api/v1/node/config', update, { 'If-Match': `"${revision}"` });
}

/**
 * 用邀请链接入网（`POST /api/v1/node/join`）。
 *
 * 网络名 / 凭据 / Seed / 中继来自链接；保存后尽可能热加载，不重启进程。
 */
export function joinNodeNetwork(link: string): Promise<NodeJoinResult> {
  return apiPost<NodeJoinResult>('/api/v1/node/join', { link, confirm: true });
}

/** 回滚到上一版配置快照（`POST /api/v1/node/config/rollback`）。 */
export function rollbackNodeConfig(revision: string): Promise<NodeConfigSnapshot> {
  return apiPost<NodeConfigSnapshot>('/api/v1/node/config/rollback', undefined, {
    'If-Match': `"${revision}"`,
  });
}

/** 读取节点运行状态（业务数据面是否启用 / 是否正在重启）。 */
export function fetchNodeRuntime(): Promise<NodeRuntimeStatus> {
  return request<NodeRuntimeStatus>('GET', '/api/v1/node/runtime', undefined, undefined, false);
}

/** 启动、暂停或重启节点；必须显式确认。重启会短暂断开控制台。 */
export async function setNodeRuntime(action: NodeRuntimeAction): Promise<NodeRuntimeStatus> {
  const expectsRestart = action === 'restart';
  try {
    const next = await apiPost<NodeRuntimeStatus>('/api/v1/node/runtime', { action, confirm: true });
    // 重启已受理：立起跨窗口的「重启中」旗标，界面统一切到加载态。
    if (next.state === 'restarting') markNodeRestarting();
    else if (expectsRestart) clearNodeRestarting();
    return next;
  } catch (error) {
    // HTTP 明确拒绝（未真正重启）→ 撤销旗标并保留错误提示；
    // 网络层断开（status=0）可能是节点已开始重启、响应被掐断，保留旗标等恢复。
    if (expectsRestart) {
      if (error instanceof ApiError && error.status === 0) markNodeRestarting();
      else clearNodeRestarting();
    }
    throw error;
  }
}

/**
 * 生成入网邀请链接；返回值含 PSK，只在用户显式确认后请求。
 *
 * `ttlSecs` 缺省 = 后端默认 2 小时；显式传 `0` = 永久有效（载荷不写 exp）。
 * 其它值由后端夹到 5 分钟–24 小时。
 */
export function createNodeInvite(ttlSecs?: number): Promise<NodeInvite> {
  return apiPost<NodeInvite>(
    '/api/v1/node/invite',
    ttlSecs === undefined ? { confirm: true } : { confirm: true, ttlSecs },
  );
}

/** 读取服务端一键配置目录；目录状态是唯一的授权来源。 */
export function fetchNodePresets(): Promise<NodePresetCatalog> {
  return apiGet<NodePresetCatalog>('/api/v1/node/presets');
}

/** 只生成配方字段差异，不写盘、不重启。 */
export function previewNodePreset(presetId: string): Promise<PresetPreview> {
  return apiPost<PresetPreview>('/api/v1/node/presets/preview', { presetId });
}

/**
 * 快照并原子应用配方。
 *
 * 必须携带预览时读取的 revision；应用后只写入磁盘，**不会自动重启**。
 */
export function applyNodePreset(
  presetId: string,
  revision: string,
): Promise<PresetApplyResult> {
  return apiPost<PresetApplyResult>(
    '/api/v1/node/presets/apply',
    { presetId, confirm: true },
    { 'If-Match': `"${revision}"` },
  );
}

/* ------------------------------------------------------------------ */
/* D8-P1：多网络实例只读状态                                            */
/* ------------------------------------------------------------------ */

/** 读取清单启动的多网络实例聚合状态；未启用时后端返回 503。 */
export function fetchMultiInstances(): Promise<MultiStatus> {
  return apiGet<MultiStatus>('/api/v1/multi/instances');
}

/** 热添加实例：原子改写清单并立即启动；返回最新聚合状态。 */
export function addMultiInstance(request: MultiAddRequest): Promise<MultiStatus> {
  return apiPost<MultiStatus>('/api/v1/multi/instances', request);
}

/** 热移除实例：等待实例停止后改写清单；控制 API 所在实例与不足两个启用实例会被拒绝。 */
export function removeMultiInstance(id: string): Promise<MultiStatus> {
  return apiDelete<MultiStatus>(`/api/v1/multi/instances/${encodeURIComponent(id)}`, { confirm: true });
}

/** 读取启用多网并发前的本地配置与可选档案（不含凭据）。 */
export function fetchMultiSetup(): Promise<MultiSetupView> {
  return apiGet<MultiSetupView>('/api/v1/multi/setup');
}

/** 写入受控多网并发配置与启动标记；需要重启节点后生效。 */
export function enableMultiMode(profileId: string): Promise<MultiSetupResult> {
  return apiPost<MultiSetupResult>('/api/v1/multi/setup', { profileId, confirm: true });
}

/** 退出控制台管理的多网并发；重启后恢复单网卡主网络。 */
export function disableMultiMode(): Promise<MultiSetupResult> {
  return apiPost<MultiSetupResult>('/api/v1/multi/setup/disable', { confirm: true });
}

/* ------------------------------------------------------------------ */
/* 网络配置档案                                                         */
/* ------------------------------------------------------------------ */

/** 读取网络配置档案目录（含场景、建议网段与已占用网段）。 */
export function fetchNetworkProfiles(): Promise<NetworkProfileCatalog> {
  return apiGet<NetworkProfileCatalog>('/api/v1/node/profiles');
}

/**
 * 创建网络配置档案。
 *
 * 缺省的入网凭据与虚拟网段由服务端生成；本函数不回显凭据。
 */
export function createNetworkProfile(
  request: NetworkProfileCreateRequest,
): Promise<NetworkProfile> {
  return apiPost<NetworkProfile>('/api/v1/node/profiles', {
    ...request,
    confirm: true,
  });
}

/** 删除档案（若删的是当前激活档案，会同步清空 `node.toml` 网络身份并停止业务节点）。 */
export function deleteNetworkProfile(id: string): Promise<NetworkProfileCatalog> {
  return apiDelete<NetworkProfileCatalog>(`/api/v1/node/profiles/${encodeURIComponent(id)}`);
}

/** 清理未归属任何档案的孤儿网络配置并停止节点。 */
export function clearOrphanNetwork(): Promise<NetworkProfileCatalog> {
  return apiPost<NetworkProfileCatalog>('/api/v1/node/profiles/clear-orphan', { confirm: true });
}

/**
 * 激活档案：把该档案的网络身份写回 `node.toml`。
 *
 * 只写盘并尽量热加载；虚拟网段变化需要重启节点才生效（返回 `apply` 说明）。
 */
export function activateNetworkProfile(
  id: string,
  expectedRevision?: string | null,
): Promise<NetworkProfileActivateResult> {
  return apiPost<NetworkProfileActivateResult>(
    `/api/v1/node/profiles/${encodeURIComponent(id)}/activate`,
    { confirm: true, ...(expectedRevision ? { expectedRevision } : {}) },
  );
}

/**
 * 编辑一份网络配置档案（未激活档案同样可编辑）。
 *
 * 只改该档案；若它是当前激活档案，服务端同步把网络身份写回生效配置，
 * 响应的 `apply` 说明哪些已热生效、哪些仍需重启。`psk` 留空 = 保持原凭据。
 */
export function updateNetworkProfile(
  id: string,
  request: NetworkProfileUpdateRequest,
): Promise<NetworkProfileUpdateResult> {
  return apiPut<NetworkProfileUpdateResult>(
    `/api/v1/node/profiles/${encodeURIComponent(id)}`,
    { ...request, confirm: true },
  );
}

/**
 * 禁用网络：停止组网并清空本机网络身份（档案保留，可重新激活）。
 * 区别于「暂停业务流量」（只停数据面、身份还在）与「删除档案」（档案销毁）。
 */
export function deactivateNetworkProfile(id: string): Promise<NetworkProfileCatalog> {
  return apiPost<NetworkProfileCatalog>(
    `/api/v1/node/profiles/${encodeURIComponent(id)}/deactivate`,
    { confirm: true },
  );
}

/* ------------------------------------------------------------------ */
/* N3：临时协助与断开                                                  */
/* ------------------------------------------------------------------ */

/** 列出临时协助会话与受邀设备；服务端会把新上线设备归因到最新会话。 */
export function fetchInviteSessions(): Promise<InviteList> {
  return apiGet<InviteList>('/api/v1/node/invites');
}

/** 撤销邀请链接：已连接的设备不因此断开。 */
export function revokeInviteSession(id: string): Promise<InviteSessionInfo> {
  return apiDelete<InviteSessionInfo>(`/api/v1/node/invites/${encodeURIComponent(id)}`);
}

/** 只断开这一台：本机拒绝其帧并摘除链路 / 会话（不影响其它设备）。 */
export function disconnectInviteGuest(
  sessionId: string,
  nodeId: string,
): Promise<InviteGuestResult> {
  return apiPost<InviteGuestResult>(
    `/api/v1/node/invites/${encodeURIComponent(sessionId)}/disconnect`,
    { nodeId },
  );
}

/** 解除断开：允许该设备再次握手。 */
export function unblockInviteGuest(
  sessionId: string,
  nodeId: string,
): Promise<InviteGuestResult> {
  return apiPost<InviteGuestResult>(
    `/api/v1/node/invites/${encodeURIComponent(sessionId)}/unblock`,
    { nodeId },
  );
}

/** 轮换网络密钥：旧邀请与旧设备全部失效（必须二次确认）。 */
export function rotateNetworkKey(): Promise<NetworkRotateKeyResult> {
  return apiPost<NetworkRotateKeyResult>('/api/v1/node/network/rotate-key', {
    confirm: true,
  });
}

/** 结束临时协助：断开受邀设备并回滚到加入前的网络（必须二次确认）。 */
export function endTemporaryNetwork(): Promise<EndTemporaryResult> {
  return apiPost<EndTemporaryResult>('/api/v1/node/network/end-temporary', {
    confirm: true,
  });
}

/** ADR-0022：当前吊销状态（只读）。 */
export function fetchDeviceRevocations(): Promise<RevocationInfo> {
  return apiGet<RevocationInfo>('/api/v1/node/devices/revocations');
}

/**
 * ADR-0022：吊销一台设备（必须二次确认）。
 *
 * 与「断开」的区别：断开只是本机策略；吊销是密码学定点止血 ——
 * 其余节点经扩散采纳后同样拒绝它，且它持同一邀请链接也无法再入网。
 */
export function revokeDevice(nodeId: string): Promise<DeviceRevokeResult> {
  return apiPost<DeviceRevokeResult>('/api/v1/node/devices/revoke', {
    nodeId,
    confirm: true,
  });
}

/** P1-2：当前入网审批状态（只读）。 */
export function fetchDeviceApprovals(): Promise<ApprovalInfo> {
  return apiGet<ApprovalInfo>('/api/v1/node/devices/approvals');
}

/**
 * P1-2：批准一台设备（本机闸门放行 + 签发并下发入网凭据）。
 *
 * `identityPubkey` 必须与 `nodeId` 绑定（`BLAKE3(identity_pubkey)[0..8]`），
 * 否则服务端拒绝 —— 设备不能自称身份。
 */
export function approveDevice(
  nodeId: string,
  identityPubkey: string,
): Promise<DeviceApproveResult> {
  return apiPost<DeviceApproveResult>('/api/v1/node/devices/approve', {
    nodeId,
    identityPubkey,
  });
}

/** P1-2：拒绝一台待批准设备（从账本移除；本机闸门继续挡住它）。 */
export function rejectDevice(nodeId: string): Promise<{ nodeId: string; removed: boolean; message: string }> {
  return apiPost('/api/v1/node/devices/reject', { nodeId, confirm: true });
}

/**
 * P1-2：切换审批策略。
 *
 * `auto` = 拿到邀请链接即入网（默认，保持既有极简体验）；
 * `manual` = 新发现的设备停在「待批准」，需在 WebUI 批准后才放行。
 */
export function setApprovalPolicy(policy: 'auto' | 'manual'): Promise<ApprovalPolicyResult> {
  return apiPost<ApprovalPolicyResult>('/api/v1/node/devices/approval-policy', { policy });
}

/**智能体设备与工具目录（只读；GUI 与 WebUI 共用）。 */
export function fetchAgentInventory(): Promise<AgentInventory> {
  return apiGet<AgentInventory>('/api/v1/agent/inventory');
}

/** 读取智能体调度策略。 */
export function fetchAgentPolicy(): Promise<AgentPolicy> {
  return apiGet<AgentPolicy>('/api/v1/agent/policies');
}

/** 更新调度策略；必须显式确认。 */
export function saveAgentPolicy(policy: AgentPolicy): Promise<AgentPolicy> {
  return apiPut<AgentPolicy>('/api/v1/agent/policies', { policy, confirm: true });
}

/** 任务队列（新→旧）。 */
export function fetchAgentTasks(limit = 50): Promise<AgentTaskList> {
  return apiGet<AgentTaskList>(`/api/v1/agent/tasks?limit=${limit}`);
}

/** 创建远程任务：只允许已注册工具，必须显式确认。 */
export function createAgentTask(request: {
  target: string;
  tool: string;
  arguments?: unknown;
  timeoutMs?: number;
}): Promise<AgentTask> {
  return apiPost<AgentTask>('/api/v1/agent/tasks', { ...request, confirm: true });
}

/** 审批 / 拒绝 / 取消任务；必须显式确认。 */
export function actOnAgentTask(
  taskId: string,
  action: AgentTaskActionName,
): Promise<AgentTask> {
  return apiPost<AgentTask>(`/api/v1/agent/tasks/${encodeURIComponent(taskId)}/${action}`, {
    confirm: true,
  });
}

/** 一键熔断：中止所有排队 / 待审批 / 执行中的任务。 */
export function fuseAgentTasks(): Promise<AgentFuseResult> {
  return apiPost<AgentFuseResult>('/api/v1/agent/fuse', { confirm: true });
}

/** F-1：智能体协同一键体检（只读）。 */
export function fetchAgentHealth(): Promise<AgentHealthReport> {
  return apiGet<AgentHealthReport>('/api/v1/agent/health');
}

/** F-2：授权策略只读模拟（与运行时同一套匹配函数）。 */
export function simulateAgentPolicy(
  request: AgentPolicySimRequest,
): Promise<AgentPolicySimResponse> {
  return apiPost<AgentPolicySimResponse>(
    '/api/v1/agent/authorization-policy/simulate',
    request,
  );
}

/** F-6：工具使用统计（只读；窗口 `1h` / `24h` / `7d`）。 */
export function fetchAgentStats(window: '1h' | '24h' | '7d'): Promise<AgentStats> {
  return apiGet<AgentStats>(`/api/v1/agent/stats?window=${window}`);
}

/** F-4：按 callId 取调用时间线；给了 `remote` 才尝试取回跨机步骤。 */
export function fetchAgentCallTimeline(
  callId: string,
  remote?: string,
): Promise<AgentCallTimeline> {
  const query = remote ? `?remote=${encodeURIComponent(remote)}` : '';
  return apiGet<AgentCallTimeline>(
    `/api/v1/agent/calls/${encodeURIComponent(callId)}${query}`,
  );
}

/** G-5：已连接的 MCP 客户端（只读观测）。 */
export function fetchMcpClients(): Promise<McpClientSessions> {
  return apiGet<McpClientSessions>('/api/v1/agent/mcp/clients');
}

/** H-9：发现本机 MCP 客户端配置（只读）。 */
export function discoverMcpClients(): Promise<McpClientDiscovery> {
  return apiGet<McpClientDiscovery>('/api/v1/agent/mcp-clients');
}

/** H-9：一键注入 `mcpServers.mobihop`（必须显式确认；只改这一个条目 + 写前备份）。 */
export function injectMcpClient(client: string): Promise<McpInjectOutcome> {
  return apiPost<McpInjectOutcome>(
    `/api/v1/agent/mcp-clients/${encodeURIComponent(client)}/inject`,
    { confirm: true },
  );
}

/** Phase 6：移除已注入的 `mobihop` MCP 条目（只删本条目 + 写前备份）。 */
export function removeMcpClient(client: string): Promise<McpInjectOutcome> {
  return apiDelete<McpInjectOutcome>(
    `/api/v1/agent/mcp-clients/${encodeURIComponent(client)}/entry`,
    { confirm: true },
  );
}

/**
 * E-2：向目标节点申请会话接管令牌（目标节点可按授权策略要求人工审批）。
 *
 * 返回的令牌**只显示一次**：它等价于目标节点的短期访问凭据，不进日志、不进审计。
 */
export function requestRemoteToken(params: {
  target: string;
  sessionId: string;
  permissions?: string[];
}): Promise<RemoteTokenView> {
  return apiPost<RemoteTokenView>('/api/v1/agent/remote-token', {
    target: params.target,
    sessionId: params.sessionId,
    permissions: params.permissions ?? ['terminal_read'],
    confirm: true,
  });
}

/** 系统页安全信息：版本、路径与服务状态（不含 Token 值）。 */
export function fetchSystemInfo(): Promise<SystemInfo> {
  return apiGet<SystemInfo>('/api/v1/system');
}

/** 读取服务日志尾部；内容已在节点侧脱敏。 */
export function fetchLogTail(limit = 200): Promise<LogTail> {
  return apiGet<LogTail>(`/api/v1/logs?limit=${limit}`);
}

/** 当前日志级别与是否可在运行时切换。 */
export function fetchLogLevel(): Promise<LogLevelView> {
  return apiGet<LogLevelView>('/api/v1/logs/level');
}

/** 切换运行时日志级别；必须显式确认。 */
export function setLogLevel(level: string): Promise<LogLevelView> {
  return apiPut<LogLevelView>('/api/v1/logs/level', { level, confirm: true });
}

/**
 * 导出诊断包（`POST /api/v1/diag/export`）。
 *
 * 响应体是 **tar 字节**（`application/x-tar` + `Content-Disposition: attachment`），
 * 因此不能走 `request()`（它一律按 JSON 解析）。这里单独走一条二进制通道：
 * - 成功时返回 Blob 与服务端给的文件名，由调用方触发浏览器下载；
 * - 失败时仍按控制面的 `{ code, message }` 错误体解析，抛出 `ApiError`；
 * - 包**只在本机生成并回给浏览器**，不上传任何端点（见 `可观测性说明` §4）。
 *
 * 采集与脱敏与 CLI `mobihop diag export` 共用同一份实现
 * （`crates/mhop-rpc/src/diag.rs::collect_files` / `redact`），因此两侧内容一致。
 */
export async function exportDiagBundle(
  request: DiagExportRequest = {},
): Promise<{ blob: Blob; fileName: string }> {
  const path = '/api/v1/diag/export';

  if (isMockEnabled()) {
    if (!mockHandler) {
      throw new ApiError('Mock 模式已启用但 Mock 处理器尚未注册', 0);
    }
    const mock = (await mockHandler(path, {
      method: 'POST',
      body: JSON.stringify(request),
      headers: buildHeaders({ 'Content-Type': 'application/json' }),
    } as RequestInit)) as { blob: Blob; fileName: string };
    return mock;
  }

  let response: Response;
  try {
    response = await fetch(apiUrl(path), {
      method: 'POST',
      cache: 'no-store',
      headers: buildHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(request),
    });
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    throw new ApiError(
      '无法连接控制面（' + apiUrl(path) + '）：' + reason +
        '。控制面未启动、正在重启或已崩溃；请稍后重试，或查看运行日志。',
      0,
    );
  }

  if (!response.ok) {
    // 错误体是控制面的 JSON；读不了就保留原始文本，绝不把错误当成成功包。
    const text = await response.text();
    let detail = text;
    let code = '';
    try {
      const parsed = JSON.parse(text) as ApiErrorBody;
      detail = parsed.message ?? parsed.error ?? text;
      code = parsed.code ?? '';
    } catch {
      /* 保留原始文本 */
    }
    throw new ApiError(
      detail || `诊断包导出失败（HTTP ${response.status}）`,
      response.status,
      text,
      code,
    );
  }

  const blob = await response.blob();
  return { blob, fileName: fileNameFromDisposition(response.headers.get('content-disposition')) };
}

/**
 * 从 `Content-Disposition` 解析文件名；解析不到时回退到安全默认名。
 *
 * 采用**整体校验**而不是逐字符清洗：只要含路径分隔符、`..` 或非
 * `[A-Za-z0-9._-]` 字符就整段丢弃，回退到默认名。逐字符清洗会把
 * `../../evil.tar` 变成 `....evil.tar` 这种仍然像文件名的残留。
 */
function fileNameFromDisposition(header: string | null): string {
  const fallback = 'mobihop-diag.tar';
  if (!header) return fallback;
  const match = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(header);
  const raw = match?.[1]?.trim();
  if (!raw) return fallback;
  return /^mobihop-diag-[A-Za-z0-9._-]*\.tar$/.test(raw) ? raw : fallback;
}

/** 读取统一隧道与出口状态（只读）。 */
export function fetchTunnelStatus(): Promise<TunnelStatusView> {
  return apiGet<TunnelStatusView>('/api/v1/tunnel/status');
}

/**
 * 发放出口授权（`POST /api/v1/tunnel/exit/grants`）。
 *
 * 契约（`crates/mhop-rpc/src/tunnel.rs`）：`{ node, capability?, bytesLimit?, flowsLimit?, ttlSecs? }`；
 * `capability` 省略时沿用本机出口策略，`bytesLimit` / `flowsLimit` 省略时用策略默认值。
 * 本机未启用出口能力（`exit_capability = off`）时后端返回 400。
 */
export function grantExit(request: ExitGrantRequest): Promise<ExitGrantView> {
  return apiPost<ExitGrantView>('/api/v1/tunnel/exit/grants', request);
}

/**
 * 撤销出口授权（`DELETE /api/v1/tunnel/exit/grants/{node}`）。
 *
 * 该设备没有授权时后端返回 404；撤销后数据面立即拒绝该节点的新流。
 */
export function revokeExit(node: string): Promise<{ revoked: boolean }> {
  return apiDelete<{ revoked: boolean }>(
    `/api/v1/tunnel/exit/grants/${encodeURIComponent(node)}`,
  );
}

/** 执行一次全量网络体检（`POST /api/v1/doctor/run`）。报告只在本机生成。 */
export function runDoctor(): Promise<DoctorReport> {
  return apiPost<DoctorReport>('/api/v1/doctor/run', {});
}

/** 最近一份体检报告；从未体检时返回 404。 */
export function fetchLatestDoctorReport(): Promise<DoctorReport> {
  return apiGet<DoctorReport>('/api/v1/doctor/latest');
}

/** 历史体检报告（新→旧）。 */
export function fetchDoctorHistory(limit = 10): Promise<DoctorHistoryResponse> {
  return apiGet<DoctorHistoryResponse>(`/api/v1/doctor/history?limit=${limit}`);
}

/**
 * 应用低风险修复并自动复测（`POST /api/v1/doctor/apply-fix`）。
 *
 * 携带报告动作对应的 revision 时，服务端会做冲突保护；不会自动重启节点。
 */
export function applyDoctorFix(
  reportId: string,
  actionId: string,
  expectedRevision?: string,
): Promise<DoctorFixResult> {
  return apiPost<DoctorFixResult>('/api/v1/doctor/apply-fix', {
    reportId,
    actionId,
    confirm: true,
    ...(expectedRevision ? { expectedRevision } : {}),
  });
}

/**
 * 一键批量执行当前报告中的全部低风险优化项并自动复测（`POST /api/v1/doctor/optimize`）。
 *
 * GUI 与 WebUI 共用同一端点；不会自动修改中高风险项，也不会自动重启节点。
 */
export function optimizeDoctor(
  reportId: string,
  expectedRevision?: string,
): Promise<DoctorOptimizeResult> {
  return apiPost<DoctorOptimizeResult>('/api/v1/doctor/optimize', {
    reportId,
    confirm: true,
    ...(expectedRevision ? { expectedRevision } : {}),
  });
}

/** 读取内置优化场景与用户自定义优化方案（`GET /api/v1/doctor/profiles`）。 */
export function fetchOptimizationProfiles(): Promise<OptimizationProfileCatalog> {
  return apiGet<OptimizationProfileCatalog>('/api/v1/doctor/profiles');
}

/** 保存当前优化参数或导入的白名单方案（`POST /api/v1/doctor/profiles`）。 */
export function saveOptimizationProfile(
  request: OptimizationProfileSaveRequest,
): Promise<OptimizationProfile> {
  return apiPost<OptimizationProfile>('/api/v1/doctor/profiles', {
    ...request,
    confirm: true,
  });
}

/** 删除一条自定义优化方案（`DELETE /api/v1/doctor/profiles/{id}`）。 */
export function deleteOptimizationProfile(id: string): Promise<OptimizationProfileCatalog> {
  return apiDelete<OptimizationProfileCatalog>(`/api/v1/doctor/profiles/${encodeURIComponent(id)}`);
}

/** 应用并切换至指定优化场景方案并自动复测（`POST /api/v1/doctor/profiles/{id}/apply`）。 */
export function applyOptimizationProfile(
  id: string,
  expectedRevision?: string,
): Promise<OptimizationProfileApplyResult> {
  return apiPost<OptimizationProfileApplyResult>(
    `/api/v1/doctor/profiles/${encodeURIComponent(id)}/apply`,
    {
      confirm: true,
      ...(expectedRevision ? { expectedRevision } : {}),
    },
  );
}

/** 安装 / 卸载 / 启停系统服务；必须显式确认。 */
export function controlService(action: ServiceAction): Promise<ServiceActionResult> {
  return apiPost<ServiceActionResult>('/api/v1/system/service', { action, confirm: true });
}

/** 拉取本机节点状态快照（`GET /api/v1/status`）。 */
/**
 * 拉取结构化事件时间线（`GET /api/v1/events`，Phase B）。
 *
 * 与 `/metrics` 不同，这里给 UI 用；`kind` 为空表示不过滤。
 */
export function fetchEvents(limit = 100, kind?: string): Promise<EventsResponse> {
  const params = new URLSearchParams({ limit: String(limit) });
  if (kind) params.set('kind', kind);
  return apiGet<EventsResponse>(`/api/v1/events?${params.toString()}`);
}

export function fetchStatus(): Promise<StatusSnapshot> {
  return apiGet<StatusSnapshot>('/api/v1/status');
}

/** 拉取本机沙箱配置。 */
export function fetchSandbox(): Promise<SandboxConfig> {
  return apiGet<SandboxConfig>('/api/v1/agent/sandbox');
}

/**
 * 保存本机沙箱配置。
 *
 * 契约：`PUT /api/v1/agent/sandbox`，请求体 `{ allowedDirs, blockedCommands }`。
 * Rust 侧会校验 `mode` 只允许 `read-only` / `read-write`，非法值返回 400。
 */
export function saveSandbox(config: SandboxConfig): Promise<SandboxConfig> {
  return apiPut<SandboxConfig>('/api/v1/agent/sandbox', config);
}

/**
 * 拉取全网汇聚的联邦工具列表。
 *
 * 契约：`GET /api/v1/agent/tools` → `{ tools: FederatedTool[], note?: string }`。
 */
export function fetchAgentTools(): Promise<AgentToolsResponse> {
  return apiGet<AgentToolsResponse>('/api/v1/agent/tools');
}

/**
 * 获取指定客户端的 MCP 接入配置片段。
 *
 * 契约：`GET /api/v1/agent/mcp-config?client=...` → `{ config, format }`。
 * 未知 client 返回 400。
 */
export function fetchMcpConfig(client: McpClient): Promise<McpConfigResponse> {
  return apiGet<McpConfigResponse>(`/api/v1/agent/mcp-config?client=${encodeURIComponent(client)}`);
}

/** 拉取路由表。 */
export function fetchRoutes(): Promise<RoutesResponse> {
  return apiGet<RoutesResponse>('/api/v1/routes');
}

/**
 * 新增路由。
 *
 * 契约：`POST /api/v1/routes`，请求体 `{ prefix, nodeId }` → `{ ok: true }`。
 * Rust 侧会校验 `prefix` 是合法 CIDR，非法返回 400。
 */
export function createRoute(payload: RouteCreateRequest): Promise<RouteMutationResponse> {
  return apiPost<RouteMutationResponse>('/api/v1/routes', payload);
}

/**
 * 删除路由。
 *
 * 契约：`DELETE /api/v1/routes/{prefix}` → `{ ok: true }`。
 * 注意 `prefix` 含 `/`，必须做 URL 编码（Rust 侧用 Axum `Path` 参数解析）。
 */
export function deleteRoute(prefix: string): Promise<RouteMutationResponse> {
  return apiDelete<RouteMutationResponse>(`/api/v1/routes/${encodeURIComponent(prefix)}`);
}

/**
 * 拉取历史审计日志。
 *
 * 契约：`GET /api/v1/agent/audit` → `{ entries: AuditEntry[] }`，
 * 其中 `AuditEntry = { atMs, nodeAlias, toolName, summary, outcome }`。
 */
export function fetchAuditLog(): Promise<AuditLogResponse> {
  return apiGet<AuditLogResponse>('/api/v1/agent/audit');
}

/** Phase 4：一键校验审计 JSONL 的 SHA-256 哈希链。 */
export function verifyAuditHashChain(): Promise<AuditChainReport> {
  return apiGet<AuditChainReport>('/api/v1/agent/audit/verify');
}

/** Phase 4：导出并用节点身份签名审计包。 */
export function exportSignedAudit(): Promise<AuditExportBundle> {
  return apiGet<AuditExportBundle>('/api/v1/agent/audit/export', undefined, 30_000);
}

/** Phase 2：三档组网信任模式。 */
export function fetchTrust(): Promise<TrustView> {
  return apiGet<TrustView>('/api/v1/trust');
}

export function saveTrust(req: TrustUpdateRequest): Promise<TrustView> {
  return apiPut<TrustView>('/api/v1/trust', req);
}

/** Phase 2：本机 ACL 状态与 P2P 编辑。 */
export function fetchLocalAcl(): Promise<LocalAclView> {
  return apiGet<LocalAclView>('/api/v1/acl/local');
}

export function saveLocalAcl(req: LocalAclUpdateRequest): Promise<LocalAclView> {
  return apiPut<LocalAclView>('/api/v1/acl/local', req);
}

export function clearLocalAcl(): Promise<LocalAclView> {
  return apiDelete<LocalAclView>('/api/v1/acl/local');
}

/** Phase 2：带时效租约的审批决定 / 租约管理。 */
export function fetchApprovalLeases(): Promise<{ leases: import('./types').ApprovalLeaseView[]; note: string }> {
  return apiGet('/api/v1/agent/approvals/leases');
}

export function revokeApprovalLease(id: string): Promise<{ id: string; revoked: boolean }> {
  return apiDelete(`/api/v1/agent/approvals/leases/${encodeURIComponent(id)}`);
}

/**
 * 一键熔断正在执行的远程任务。
 *
 * 契约：`POST /api/v1/agent/fuse` → `{ ok, aborted }`。
 * H1 之前后端没有真实跨机任务执行器，会如实返回 `aborted: 0`（不伪造）。
 */
export function fuseRemoteTasks(): Promise<FuseResponse> {
  return apiPost<FuseResponse>('/api/v1/agent/fuse');
}

/**
 * 读取多协议传输开关状态（UDP / QUIC / WS）。
 *
 * 契约：`GET /api/v1/transport` → `{ udp, quic, ws }`。
 */
export function fetchTransports(): Promise<TransportToggles> {
  return apiGet<TransportToggles>('/api/v1/transport');
}

/** Phase C：读取传输策略（阈值 + 每邻居档位 / 原因 / 实测丢包与 RTT）。 */
export function fetchTransportPolicy(): Promise<TransportPolicySnapshot> {
  return apiGet<TransportPolicySnapshot>('/api/v1/transport/policy');
}

/**
 * Phase C：调整传输策略。
 *
 * 整表替换（`thresholds`）或恢复默认（`reset: true`）；后端有区间校验，
 * 非法值返回 400 并带原因，前端原样展示。
 */
export function updateTransportPolicy(
  update: TransportPolicyUpdate,
): Promise<TransportPolicySnapshot> {
  return apiPut<TransportPolicySnapshot>('/api/v1/transport/policy', update);
}

/**
 * Phase D：ACL 策略模拟（只读裁决）。
 *
 * 用本机已安装的 ACL 回答「源→目的→协议/端口/标签」会不会被拦、被哪条规则拦。
 * 未安装策略时后端返回 `installed: false`（数据面直通），不做本地推断。
 */
export function simulateAcl(req: AclSimRequest): Promise<AclSimResponse> {
  return apiPost<AclSimResponse>('/api/v1/acl/simulate', req);
}

/**
 * Phase D：智能体审批队列。
 *
 * 仅在节点配置了 `agent-policy.json` 时可用；未启用时后端返回 503，
 * 调用方据此显示「未启用授权策略」而不是空队列。
 */
export function fetchApprovals(limit = 100): Promise<ApprovalList> {
  return apiGet<ApprovalList>(`/api/v1/agent/approvals?limit=${limit}`);
}

/** Phase D：批准 / 拒绝一条挂起审批（批准只放行一次相同调用）。 */
export function decideApproval(
  id: string,
  approve: boolean,
  by?: string,
  leaseMs?: number,
): Promise<ApprovalView> {
  return apiPost<ApprovalView>(`/api/v1/agent/approvals/${encodeURIComponent(id)}`, {
    approve,
    by,
    ...(leaseMs ? { leaseMs } : {}),
  });
}

/**
 * E-5：读取当前生效的授权策略（`agent-policy.json`）。
 *
 * 未启用策略时后端返回 `enabled: false` + 一份**起始策略** + `creatable/restartRequired`，
 * 界面据此渲染"创建首份策略"（保存只写盘，需重启生效），不会把空策略冒充已生效。
 */
export function fetchAuthorizationPolicy(): Promise<AuthorizationPolicyResponse> {
  return apiGet<AuthorizationPolicyResponse>('/api/v1/agent/authorization-policy');
}

/**
 * E-5：写入授权策略（必须显式 confirm）。
 *
 * 策略已启用 ⇒ 热加载立即生效；**未启用（首份）** ⇒ 只写盘，返回
 * `created: true / restartRequired: true`，界面必须如实提示"重启节点后生效"。
 */
export function saveAuthorizationPolicy(
  policy: AuthorizationPolicy,
): Promise<AuthorizationPolicySaveResult> {
  return apiPut<AuthorizationPolicySaveResult>('/api/v1/agent/authorization-policy', {
    policy,
    confirm: true,
  });
}

/**
 * 更新多协议传输开关状态。
 *
 * 契约：`PUT /api/v1/transport`，请求体/响应体同为 `{ udp, quic, ws }`。
 */
export function saveTransports(toggles: TransportToggles): Promise<TransportToggles> {
  return apiPut<TransportToggles>('/api/v1/transport', toggles);
}

/**
 * 发起一次 STUN 穿透测试。
 *
 * 契约：`POST /api/v1/stun/probe` → `{ ok, reflectedAddr, stunServer, elapsedMs }`。
 *
 * ⚠️ 控制 API **不伪造**反射地址：需数据面 STUN-lite 运行时参与，
 * 否则后端返回 `ok: false` + `reflectedAddr: null`。
 */
export function runStunProbe(): Promise<StunProbeResult> {
  return apiPost<StunProbeResult>('/api/v1/stun/probe');
}

/**
 * 健康检查（探测控制面是否可用）。
 *
 * 契约：`GET /api/v1/health` → `{ ok, listen, api }`（同样需要 Bearer 鉴权）。
 */
export function fetchHealth(): Promise<{ ok: boolean; listen: string; api: string }> {
  return apiGet<{ ok: boolean; listen: string; api: string }>('/api/v1/health');
}

/** 拉取插件中心列表（`GET /api/v1/plugins`）。 */
export function fetchPlugins(): Promise<PluginListResponse> {
  return apiGet<PluginListResponse>('/api/v1/plugins');
}

/**
 * 读取插件配置 schema 与当前有效值（`GET /api/v1/plugins/{id}/config`）。
 *
 * 只有 Manifest 声明了 `[config]` 的插件可用；未声明时后端返回 404。
 */
export function fetchPluginConfig(pluginId: string): Promise<PluginConfigSnapshot> {
  return apiGet<PluginConfigSnapshot>(
    `/api/v1/plugins/${encodeURIComponent(pluginId)}/config`,
  );
}

/**
 * 原子保存插件配置（`PUT /api/v1/plugins/{id}/config`）。
 *
 * 后端按 Manifest 重新校验；前端不做“假成功”，失败时保留原始错误并回滚显示。
 */
export function updatePluginConfig(
  pluginId: string,
  values: Record<string, PluginConfigValue>,
): Promise<PluginConfigSnapshot> {
  return apiPut<PluginConfigSnapshot>(
    `/api/v1/plugins/${encodeURIComponent(pluginId)}/config`,
    { values },
  );
}

/** 读取本地可信公钥与撤销名单；不提供任何信任链写操作。 */
export function fetchPluginTrust(): Promise<PluginTrustResponse> {
  return apiGet<PluginTrustResponse>('/api/v1/plugins/trust');
}

/**
 * 为已启用且包含 UI 的插件创建短期 session。
 *
 * 控制台随后把返回的 `url` 放进 `sandbox="allow-scripts"` iframe；session 只绑定
 * 该插件，不包含控制面 Bearer Token。
 */
export function createPluginUiSession(pluginId: string): Promise<PluginUiSession> {
  return apiPost<PluginUiSession>(`/api/v1/plugins/${encodeURIComponent(pluginId)}/ui-session`);
}

/**
 * 转发插件 iframe 的 `host.call` 到控制面。
 *
 * 控制台使用当前 iframe 的 session + 自己的 Bearer Token 调用；服务端会重新检查
 * 插件状态、session 绑定与插件授权。
 */
export function callPluginHost(
  pluginId: string,
  session: string,
  request: PluginRpcRequest,
): Promise<PluginRpcResponse> {
  // native.call 的工具级上界是 30s（建连类）/5s，外加启动握手；40s 是宿主侧总上界，
  // 超过就如实失败而不是让 iframe 的这次刷新永远等不到回执、继续叠发下一轮。
  return apiPost<PluginRpcResponse>(
    `/api/v1/plugins/${encodeURIComponent(pluginId)}/ui/rpc`,
    { session, request },
    undefined,
    40_000,
  );
}

/* ------------------------------------------------------------------ */
/* 中继部署（Phase 4：重型能力迁移到官方内置插件 com.mobihop.relay-deploy； */
/* Core 仅保留轻量只读视图与配置写入）                                    */
/* ------------------------------------------------------------------ */

/**
 * 把到达点**写进本机配置**（部署 → 回填一次做完）。
 *
 * 写入只发生在配置存储里（与「网络管理」页同一套存储 / 校验 / 回滚逻辑），
 * 本端点不直接改 `node.toml`，也不另开写路径。
 */
export function applyRelayEndpoint(
  req: RelayEndpointApplyRequest,
): Promise<RelayEndpointApplyResult> {
  return apiPost<RelayEndpointApplyResult>('/api/v1/relay/deploy/apply', req);
}

/**
 * 把优选 IP 固定到自建（custom）边缘连接 IP（Core 窄写端点）：
 * 服务端强制校验目标域名与端口与当前 custom `edgeUrl` 完全一致，跨域套用直接返回 400。
 */
export function applyRelayEdgeIp(req: {
  confirm: boolean;
  ip: string;
  targetDomain: string;
  port: number;
  expectedRevision?: string;
}): Promise<RelayEndpointApplyResult> {
  return apiPost<RelayEndpointApplyResult>('/api/v1/relay/edge-ips/apply', req);
}

/**
 * Phase 4：宿主完成原生确认后，为 `job_start`（非只读）或 `plan_execute` 铸造单次 `approvalId`。
 * 请求必须携带控制面 Bearer Token（由 apiPost 注入）；iframe 自身无 Bearer，无法直接调用。
 */
export function mintRelayApproval(body: {
  tool: 'job_start' | 'plan_execute' | string;
  arguments: Record<string, unknown>;
}): Promise<{ ok: boolean; approvalId: string; tool: string; expiresAtMs: number }> {
  return apiPost('/api/v1/relay-deploy/approvals', body);
}

/** Phase 4：宿主顶层用 Bearer 单次揭示一次性凭据句柄（仅在用户主动点击查看密码时调用）。 */
export function revealRelaySecret(
  handle: string,
): Promise<{ ok: boolean; kind: string; label?: string | null; secret: unknown }> {
  return apiPost('/api/v1/relay-deploy/secrets/reveal', { handle });
}

/** Phase 6：宿主用 Bearer 为精确域名生成本机监测凭据的一次性导出句柄（随后由宿主立即揭示并在顶层展示）。 */
export function exportRelayMonitorHandle(req: {
  domain: string;
  workerName?: string;
}): Promise<{ secretHandle: string; expiresAtMs?: number; domain?: string; workerName?: string }> {
  return apiPost('/api/v1/relay-deploy/monitor-export', req);
}

/** 获取中继实例注册表（已保存账号 + 本机管理实例 + 同网设备共享发现的中继）。 */
export function fetchRelayRegistry(): Promise<RelayRegistrySnapshot> {
  return apiGet<RelayRegistrySnapshot>('/api/v1/relay/registry');
}

/** 获取本机持久化的边缘优选 IP 清单与保存策略。 */
export function fetchEdgePreferredIps(): Promise<EdgePreferredIpStoreSnapshot> {
  return apiGet<EdgePreferredIpStoreSnapshot>('/api/v1/relay/edge-ips');
}


/* ------------------------------------------------------------------ */
/* 远程开机（Wake-on-LAN）                                              */
/* ------------------------------------------------------------------ */

/** 读取远程开机总览（网卡、目标、辅助设备、可开机设备与最近尝试）。 */
export function fetchWolOverview(): Promise<WolOverview> {
  return apiGet<WolOverview>('/api/v1/wol/overview');
}

/** 检测指定网卡的 WoL 能力（Windows）。 */
export function probeWol(interfaceId: string): Promise<WolProbeResult> {
  return apiPost<WolProbeResult>('/api/v1/wol/probe', { interfaceId });
}

/** 开启「允许通过远程开机启动」并登记辅助设备。 */
export function enableWolTarget(payload: {
  interfaceId: string;
  helperNodeId: string;
  hardwareConfirmed: boolean;
  alias?: string;
}): Promise<WolOverview> {
  return apiPost<WolOverview>('/api/v1/wol/target/enable', payload);
}

/** 关闭「允许通过远程开机启动」并通知辅助设备撤销。 */
export function disableWolTarget(): Promise<WolOverview> {
  return apiPost<WolOverview>('/api/v1/wol/target/disable');
}

/** 生成开机信息链接（只返回一次；等同允许开机的权限）。 */
export function createWolGrant(): Promise<WolGrantResponse> {
  return apiPost<WolGrantResponse>('/api/v1/wol/grants');
}

/** 撤销开机凭据（旧链接立即失效）。 */
export function revokeWolGrant(id: string): Promise<WolOverview> {
  return apiDelete<WolOverview>(`/api/v1/wol/grants/${encodeURIComponent(id)}`);
}

/** 控制器导入开机信息链接。 */
export function importWolTarget(link: string): Promise<WolOverview> {
  return apiPost<WolOverview>('/api/v1/wol/targets', { link });
}

/** 控制器移除可开机设备并撤销辅助设备授权。 */
export function removeWolTarget(nodeId: string): Promise<WolOverview> {
  return apiDelete<WolOverview>(`/api/v1/wol/targets/${encodeURIComponent(nodeId)}`);
}

/** 发起唤醒（test=true 仅标记用途）。 */
export function wakeWolTarget(nodeId: string, test = false): Promise<WolWakeResponse> {
  return apiPost<WolWakeResponse>(`/api/v1/wol/targets/${encodeURIComponent(nodeId)}/wake`, { test });
}

/** 最近唤醒尝试。 */
export function fetchWolAttempts(): Promise<WolAttemptsResponse> {
  return apiGet<WolAttemptsResponse>('/api/v1/wol/attempts');
}

/** 本机向选定网卡 / MAC 发测试魔术包（仅本地测试，不证明能唤醒）。 */
export function testSendWol(payload: { interfaceId?: string; mac: string }): Promise<WolTestSendResponse> {
  return apiPost<WolTestSendResponse>('/api/v1/wol/test-send', payload);
}

/** 辅助设备开关 / 接口选择 / 允许全局广播。 */
export function updateWolHelperConfig(payload: WolHelperConfigRequest): Promise<WolOverview> {
  return apiPost<WolOverview>('/api/v1/wol/helper/config', payload);
}

/** 辅助设备移除已登记目标（所有控制器授权一并失效）。 */
export function removeWolHelperTarget(nodeId: string): Promise<WolOverview> {
  return apiDelete<WolOverview>(`/api/v1/wol/helper/targets/${encodeURIComponent(nodeId)}`);
}

/** 辅助设备撤销某个控制器的唤醒授权。 */
export function removeWolHelperController(targetNodeId: string, controllerNodeId: string): Promise<WolOverview> {
  return apiDelete<WolOverview>(
    `/api/v1/wol/helper/targets/${encodeURIComponent(targetNodeId)}/controllers/${encodeURIComponent(controllerNodeId)}`,
  );
}

/**
 * 判断错误是否为「端点未实现」（HTTP 404 / 405 / 501）。
 *
 * 用于把「后端尚未提供该能力」与「真实故障」区分开，给出准确的 UI 提示。
 */
export function isNotImplemented(error: unknown): boolean {
  return error instanceof ApiError && (error.status === 404 || error.status === 405 || error.status === 501);
}
