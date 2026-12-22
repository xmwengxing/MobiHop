/**
 * 远程智能体 控制 API 客户端（R6）。
 *
 * 只访问本机控制面的 `/api/v1/host/*` 端点（Bearer 鉴权由 api/config 统一处理），
 * **不直连远程设备的任意本地端口**：
 * - 会话：list / get / create / actions（claim/observe/request-control/grant-control/interrupt/terminate）；
 * - 终端：WebSocket open/data/input/resize/close（base64 原始字节），写需 Session Token + 控制租约；
 * - 反代：list / start / stop；远程 Web UI 经 `gateway` 路由，凭据为 Session Token
 *   （C-6 后可单独授权；本机控制 Bearer 仅附加校验）。
 *
 * 类型镜像 `crates/mhop-rpc/src/host.rs` 与 `crates/mobihop-host` 的 DTO（camelCase）。
 * Mock 模式下返回内置演示数据，不访问后端（与全局 mock 约定一致）。
 */

import { apiUrl, getToken, isMockEnabled, wsBaseUrl } from './config.ts';
import { tokenDigest } from './digest.ts';

/** Host 会话状态（与 mobihop-host::SessionState 对齐）。 */
export type HostSessionState =
  | 'created'
  | 'running'
  | 'exited'
  | 'terminated'
  | 'suspended'
  | 'expired'
  | 'lost';
/** 失联策略（任务书 §5.1）：默认 lease_bound，safe_detached 需最大运行时长。 */
export type HostDisconnectPolicy = 'lease_bound' | 'safe_detached';
/** 交互模式。 */
export type HostInteraction = 'interactive' | 'headless';
/** C-2：子进程 stdin 形态（与 `mobihop_host::StdinMode` 对齐）。 */
export type HostStdinMode = 'piped' | 'null' | 'inherit';
/** 租约角色。 */
export type LeaseRole = 'controller' | 'observer';

export interface LeaseView {
  controller: string | null;
  observers: string[];
  pending: string[];
  expiresAtMs: number | null;
  holderRole: LeaseRole | null;
}

export interface HostSession {
  id: string;
  instanceId: string;
  provider: string;
  installDir: string | null;
  workspace: string | null;
  interaction: HostInteraction;
  state: HostSessionState;
  pid: number | null;
  createdAtMs: number;
  updatedAtMs: number;
  attached: number;
  restored: boolean;
  cols: number | null;
  rows: number | null;
  lease: LeaseView;
  /** 缺省记录（旧后端）按 lease_bound 处理。 */
  disconnectPolicy?: HostDisconnectPolicy;
  maxRuntimeMs?: number | null;
}

/** A1：厂商 12 项能力（如实声明；前端只展示，不推断）。 */
export interface AgentCapabilities {
  tui: boolean;
  nativeWebUi: boolean;
  nativeRpc: boolean;
  nativeHttpApi: boolean;
  sessionCreate: boolean;
  sessionResume: boolean;
  sessionList: boolean;
  streamEvents: boolean;
  approvalEvents: boolean;
  fileOperations: boolean;
  sessionInterrupt: boolean;
  sessionTerminate: boolean;
}

/** A1：厂商目录条目（后端是唯一真源，前端不再硬编码厂商知识）。 */
export interface HostProviderInfo {
  id: string;
  label: string;
  defaultArgv: string[];
  capabilities: AgentCapabilities;
  official: boolean;
  requiresExplicitArgv: boolean;
  note?: string | null;
  /** 是否在节点的 provider 白名单里（false = 不能建会话）。 */
  allowed: boolean;
}

/** A1：安装探测结果（`?probe=true` 才有）。 */
export interface InstallationStatus {
  providerId: string;
  installed: boolean;
  version?: string | null;
  probeCommand: string[];
  error?: string | null;
}

export interface ProviderDirectory {
  providers: HostProviderInfo[];
  installations: InstallationStatus[];
  /** 会话 `cwd` 允许落在的根目录（前端据此校验与提示）。 */
  workspaceRoots?: string[];
}

export interface SessionList {
  sessions: HostSession[];
  maxSessions: number;
  /** C-6：后端允许的 provider 白名单（旧后端不返回时为 `undefined`）。 */
  allowedProviders?: string[];
  /** A1：厂商目录（旧后端不返回时为 `undefined`，前端回退到白名单 id）。 */
  providers?: HostProviderInfo[];
  /** 会话 `cwd` 允许落在的根目录（旧后端不返回时为 `undefined`，前端只提示不拦）。 */
  workspaceRoots?: string[];
}

export interface HostPermissionStr {
  permission: string;
}

export interface IssuedToken {
  token: string;
  sessionId: string;
  expiresInMs: number;
  permissions: string[];
}

export interface WebProxyView {
  id: string;
  label: string | null;
  target: string;
  port: number;
  pathPrefix: string;
  createdAtMs: number;
  requests: number;
  bytesOut: number;
  /**
   * 反代归属的 Host 会话（后端可选返回，W1-B1 网关契约）。
   *
   * 前端必须按它与目标会话**精确匹配**；缺失或与目标会话不一致时不得把
   * 别的会话的反代入口交给当前会话的 Web 窗口（跨会话访问会被网关 403，
   * 且等于把别人会话的入口泄给本会话）。
   */
  ownerSessionId?: string | null;
}

/**
 * 找到某会话自己的反代入口：只认 `ownerSessionId === sessionId` 的条目。
 * 归属缺失（旧后端未返回）或与目标会话不一致时返回 `null`，调用方如实
 * 显示「未登记反代」，不猜测、不借用别人的入口。
 */
export function proxyForSession(proxies: WebProxyView[], sessionId: string): WebProxyView | null {
  return proxies.find((proxy) => proxy.ownerSessionId != null && proxy.ownerSessionId === sessionId) ?? null;
}

export interface CreateSessionInput {
  provider: string;
  argv: string[];
  cwd?: string;
  workspace?: string;
  installDir?: string;
  env?: Record<string, string>;
  interaction?: HostInteraction;
  cols?: number;
  rows?: number;
  /**
   * C-2（U6）：子进程 stdin 形态。
   *
   * **一次性智能体 CLI 必须用 `null`**：默认 `piped` 的 stdin 永不关闭，
   * 子进程会一直等输入而挂起（表现为「创建了会话但永远没输出」）。
   */
  stdinMode?: HostStdinMode;
  /** C-2：失联策略（缺省 = 节点默认 `lease_bound`）。 */
  disconnectPolicy?: HostDisconnectPolicy;
  /** C-2：最大运行时长（毫秒）；`safe_detached` 下必填。 */
  maxRuntimeMs?: number;
}

/** 会话动作（actions 端点）。 */
export type SessionAction =
  | 'attach'
  | 'detach'
  | 'claim'
  | 'observe'
  | 'request-control'
  | 'grant-control'
  | 'interrupt'
  | 'close-stdin'
  | 'terminate';

function authHeaders(): Record<string, string> {
  const token = getToken();
  return token ? { Authorization: `Bearer ${token}` } : {};
}

/** Host 控制 API 的带状态码错误（403 语义见 `describeHostError`）。 */
export class HostApiError extends Error {
  /** HTTP 状态码（网络错误时为 0）。 */
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = 'HostApiError';
    this.status = status;
  }
}

/** 错误场景：不同端点对 403 的用户解释不同。 */
export type HostErrorContext = 'terminal' | 'web' | 'action' | 'create' | 'list';

/**
 * 把 Host API 错误翻译成用户能行动的中文提示。
 *
 * 403 语义（W1-B1 新契约，`mhop_rpc::host_gateway`）：Session Token 与目标
 * 会话/反代绑定不一致、缺少 `web_proxy` / 终端权限、或 Token 过期被撤销，
 * 网关一律拒绝。提示必须引导用户重新申请/重开，而不是只报「HTTP 403」。
 */
export function describeHostError(err: unknown, context: HostErrorContext = 'list'): string {
  const status = err instanceof HostApiError ? err.status : 0;
  const detail = err instanceof Error ? err.message : String(err);
  if (status === 403) {
    switch (context) {
      case 'terminal':
        return '会话权限被拒绝（403）：Session Token 未绑定该会话、缺终端权限或已过期；请刷新会话列表后重新打开终端（写入还需先申请控制租约）。';
      case 'web':
        return '网关拒绝了这次访问（403）：Session Token 与该反代绑定的会话不一致、缺 web_proxy 权限或已过期；请重新打开该会话的 Web 窗口以重新签发 Token。';
      case 'create':
        // C-7（决策 D2）：配置了授权策略后，建会话 / 开反代可能返回「需要人工审批」。
        return detail.includes('审批')
          ? `创建会话需要人工审批（403）：${detail}`
          : '创建会话被拒绝（403）：控制面不允许当前令牌创建 Host 会话；检查 Token 权限后重试。';
      case 'action':
        return '操作被拒绝（403）：控制租约不在当前控制台（其他窗口/设备持有）；先「申请控制」再重试。';
      default:
        return '列表读取被拒绝（403）：Token 权限不足或已过期；请更新控制面令牌后重试。';
    }
  }
  if (status === 401) return `认证失败：控制面令牌无效或已过期（${detail}）。请重新配置 Token。`;
  if (status === 404) {
    return context === 'list'
      ? `会话不存在或已被回收（${detail}）。`
      : `目标会话不存在或已被回收（${detail}）；请刷新会话列表。`;
  }
  if (status === 409) return `状态冲突（${detail}）；刷新后重试（例如租约刚被别人接管）。`;
  if (status === 0) return `无法连接控制面（${detail}）；确认本机节点控制台已启动。`;
  if (status >= 500) return `控制面内部错误（${detail}）；可查看节点日志后重试。`;
  return detail || '请求失败';
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(apiUrl(path), {
    ...init,
    headers: { ...authHeaders(), 'Content-Type': 'application/json', ...(init?.headers ?? {}) },
  });
  if (!response.ok) {
    let message = `HTTP ${response.status}`;
    try {
      const body = (await response.json()) as { message?: string; error?: string };
      message = body.message ?? body.error ?? message;
    } catch {
      /* 使用默认消息 */
    }
    throw new HostApiError(message, response.status);
  }
  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

/** 列出会话。 */
export async function listHostSessions(): Promise<SessionList> {
  if (isMockEnabled()) return mockSessionList();
  return request<SessionList>('/api/v1/host/sessions');
}

/**
 * A1：厂商目录（`probe=true` 时顺带探测本机安装情况，会为每个厂商起一次 `--version`）。
 */
export async function listHostProviders(probe = false): Promise<ProviderDirectory> {
  if (isMockEnabled()) {
    return { providers: [], installations: [] };
  }
  return request<ProviderDirectory>(`/api/v1/host/providers?probe=${probe ? 'true' : 'false'}`);
}

/** 创建会话（argv 数组，不拼 shell）。 */
export async function createHostSession(input: CreateSessionInput): Promise<HostSession> {
  if (isMockEnabled()) throw new Error('Mock 模式不支持创建真实会话');
  return request<HostSession>('/api/v1/host/sessions', {
    method: 'POST',
    body: JSON.stringify(input),
  });
}

/** 会话动作：claim / observe / request-control / grant-control / interrupt / terminate。 */
export async function sessionAction(
  id: string,
  action: SessionAction,
  body: { holder?: string; to?: string } = {},
): Promise<HostSession> {
  if (isMockEnabled()) throw new Error('Mock 模式不支持会话动作');
  return request<HostSession>(
    `/api/v1/host/sessions/${encodeURIComponent(id)}/actions/${action}`,
    { method: 'POST', body: JSON.stringify(body) },
  );
}

/**
 * 删除会话记录（`DELETE /api/v1/host/sessions/{id}`）。
 *
 * 后端对**仍在运行**的会话会先终止进程再删（`SessionManager::remove`），
 * 因此 UI 只对已结束（exited / terminated / expired / lost）的会话提供入口，
 * 运行中的会话仍走「停止」按钮，避免误杀。
 */
export async function removeHostSession(id: string): Promise<void> {
  if (isMockEnabled()) throw new Error('Mock 模式不支持删除会话');
  await request<{ ok: boolean }>(`/api/v1/host/sessions/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

/** 会话是否已结束（终态）。运行中 / 挂起中的会话不提供删除入口。 */
export function isFinishedSession(session: HostSession): boolean {
  return session.state === 'exited' || session.state === 'terminated' || session.state === 'expired' || session.state === 'lost';
}

/** 签发短期 Session Token（用于终端 WS / Web 网关）。 */
export async function issueSessionToken(params: {
  sessionId: string;
  deviceId?: string;
  permissions: string[];
  ttlMs?: number;
}): Promise<IssuedToken> {
  if (isMockEnabled()) throw new Error('Mock 模式不支持签发 Token');
  return request<IssuedToken>('/api/v1/host/tokens', {
    method: 'POST',
    body: JSON.stringify(params),
  });
}

/** 列出反代。 */
export async function listWebProxies(): Promise<WebProxyView[]> {
  if (isMockEnabled()) return [];
  const result = await request<{ proxies: WebProxyView[] }>('/api/v1/host/webproxies');
  return result.proxies ?? [];
}

/** 启动受控回环反代（C-4：可绑定到会话，网关按 `ownerSessionId` 精确匹配）。 */
export async function startWebProxy(
  target: string,
  label?: string,
  ownerSessionId?: string,
): Promise<WebProxyView> {
  if (isMockEnabled()) throw new Error('Mock 模式不支持反代');
  return request<WebProxyView>('/api/v1/host/webproxies', {
    method: 'POST',
    body: JSON.stringify({ target, label, ownerSessionId }),
  });
}

/** 仅区分浏览器控制台的租约持有者；不充当设备身份或授权凭据。每个页面独立，重渲染不更换。 */
let pageHolder: string | undefined;
export function webConsoleHolder(): string {
  if (!pageHolder) {
    const id = crypto.getRandomValues(new Uint8Array(16));
    pageHolder = `web-${Array.from(id, byte => byte.toString(16).padStart(2, '0')).join('')}`;
  }
  return pageHolder;
}

/**
 * 在 URL 构造边界获取摘要，以免调用方把控制 Bearer 当作查询参数传入。
 * 口径（C-6 后）：终端 WS 的凭据是 Session Token（可单独授权）；本机控制 Bearer
 * 摘要仅作可选的附加校验，并非建立连接的必要条件。
 */
export async function terminalWsUrl(sessionId: string, sessionToken: string): Promise<string> {
  const digest = await tokenDigest(getToken());
  if (!digest) throw new Error('缺少本机控制 API 令牌，请先在设置中配置');
  const url = wsBaseUrl(`/api/v1/host/sessions/${encodeURIComponent(sessionId)}/terminal`);
  return `${url}?${new URLSearchParams({ token: digest, sessionToken })}`;
}

/**
 * Web 网关 URL（远程 Web UI 经认证网关，绝不暴露裸端口）。
 * 口径（C-6 后）：凭据是 Session Token（可单独授权）；控制面 Bearer 仅本机控制台
 * 场景的附加校验，不是网关访问的必要条件。
 */
export function gatewayUrl(proxyId: string, sessionToken: string, rest = ''): string {
  const query = new URLSearchParams({ sessionToken });
  const suffix = rest ? `/${rest.replace(/^\/+/, '')}` : '';
  return apiUrl(`/api/v1/host/webproxies/${encodeURIComponent(proxyId)}/gateway${suffix}?${query.toString()}`);
}

/** 浏览器原生 Web 授权（ADR-0018）：独立来源 URL，不含任何令牌。 */
export interface BrowserSession {
  grantId: string;
  proxyId: string;
  sessionId: string;
  origin: string;
  url: string;
  expiresAtMs: number;
}

/** 回环主机名（`*.localhost` 由浏览器强制解析到本机）。 */
export function isLoopbackHostname(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  return h === 'localhost' || h.endsWith('.localhost') || h === '::1' || /^127(\.\d{1,3}){3}$/.test(h);
}

/**
 * 浏览器原生 Web 会话只在「浏览器与节点同机」时可用：授权来源是 `*.localhost`，只会解析到
 * 浏览器本机。控制 API 不是回环地址（远程节点）时禁用并说明，绝不退化为开放裸端口。
 */
export function browserSessionSupport(apiHostname: string): { supported: boolean; reason: string | null } {
  if (isLoopbackHostname(apiHostname)) return { supported: true, reason: null };
  return {
    supported: false,
    reason:
      '远程节点不支持浏览器内嵌 Web 会话：授权来源只在浏览器与节点同机时可达。请在节点本机打开控制台，或使用带 Bearer + Session Token 的网关客户端。',
  };
}

function apiHostname(): string {
  try {
    return new URL(apiUrl('/'), globalThis.location?.href).hostname;
  } catch {
    return '';
  }
}

export function currentBrowserSessionSupport(): { supported: boolean; reason: string | null } {
  return browserSessionSupport(apiHostname());
}

/**
 * 为反代 + 会话申请短时浏览器授权。控制 Bearer 只在请求头、Session Token 只在请求体里；
 * 返回的 URL 不含凭据，可直接交给 iframe / 新标签页。
 */
export async function createBrowserSession(proxyId: string, sessionToken: string, path?: string): Promise<BrowserSession> {
  if (isMockEnabled()) throw new Error('Mock 模式不支持浏览器 Web 会话');
  const support = currentBrowserSessionSupport();
  if (!support.supported) throw new HostApiError(support.reason ?? '不支持', 409);
  return request<BrowserSession>(`/api/v1/host/webproxies/${encodeURIComponent(proxyId)}/browser-sessions`, {
    method: 'POST',
    body: JSON.stringify({ sessionToken, path }),
  });
}

/** 撤销授权（关闭窗口 / 卸载时调用；keepalive 让页面卸载时请求仍能发出）。 */
export async function revokeBrowserSession(proxyId: string, grantId: string): Promise<void> {
  if (isMockEnabled()) return;
  await fetch(apiUrl(`/api/v1/host/webproxies/${encodeURIComponent(proxyId)}/browser-sessions/${encodeURIComponent(grantId)}`), {
    method: 'DELETE',
    headers: authHeaders(),
    keepalive: true,
  }).catch(() => undefined);
}

/**
 * 按实例 id 分组展示（Phase C-4/C-5 如实化口径）。
 *
 * instanceId 是控制面实例名，**不等于真实远端设备**：当前控制面单实例，恒为
 * `default`；缺失或为 `default` 时归入「本机」，不得凭空虚构远端设备分组。
 * 跨设备会话需目标节点经 Session Token 接入后，由后端另行标识。
 */
export function groupByDevice(sessions: HostSession[]): Map<string, HostSession[]> {
  const groups = new Map<string, HostSession[]>();
  for (const session of sessions) {
    const device = session.instanceId && session.instanceId !== 'default' ? session.instanceId : '本机';
    const list = groups.get(device) ?? [];
    list.push(session);
    groups.set(device, list);
  }
  return groups;
}

/**
 * 展示用会话卡片模型（只从真实字段派生，不臆测状态）。
 *
 * Phase C-4/C-5 如实化：不再携带 `waitingApproval` 字段——会话审批由节点
 * agent-policy.json 驱动，当前无原生审批事件源，任何取值都属伪造，故直接删除。
 */
export interface SessionCardModel {
  id: string;
  provider: string;
  workspace: string | null;
  state: HostSessionState;
  attached: number;
  controller: string | null;
}

export function toCardModel(session: HostSession): SessionCardModel {
  return {
    id: session.id,
    provider: session.provider,
    workspace: session.workspace,
    state: session.state,
    attached: session.attached,
    controller: session.lease.controller,
  };
}

// ---- Mock 数据（仅演示骨架，不伪造真实会话） ----
function mockSessionList(): SessionList {
  return {
    sessions: [],
    maxSessions: 16,
  };
}

// ---------------------------------------------------------------------------
// Phase R-1 / R-2 / R-3：本机 Harness 识别中心、跨设备发现、远程 TUI/WebUI
// ---------------------------------------------------------------------------

export type HarnessKind = 'builtin' | 'custom_cli' | 'external_web';
export type ShareScope = 'local_only' | 'mesh_shared';
export type WebAccessMode = 'tunnel' | 'mesh_direct';

export interface ExternalWebSpec {
  url: string;
  accessMode: WebAccessMode;
  launchPath?: string | null;
  note?: string | null;
}

export interface HarnessWebProfile {
  launchArgv: string[];
  defaultPorts: number[];
  requiresCookieIsolation: boolean;
  loopbackOnlyUpstream: boolean;
}

export interface HarnessScanResult {
  harnessId: string;
  installed: boolean;
  resolvedBinary?: string | null;
  version?: string | null;
  probeCommand: string[];
  detectedWebPorts: number[];
  error?: string | null;
  scannedAtMs: number;
}

export interface HarnessView {
  id: string;
  kind: HarnessKind;
  label: string;
  enabled: boolean;
  shareScope: ShareScope;
  tuiArgv: string[];
  webArgv: string[];
  externalWeb?: ExternalWebSpec | null;
  defaultWorkspace?: string | null;
  mcpClientId?: string | null;
  note?: string | null;
  updatedAtMs: number;
  capabilities: AgentCapabilities;
  webProfile?: HarnessWebProfile | null;
  official: boolean;
  requiresExplicitArgv: boolean;
  allowed: boolean;
  scan?: HarnessScanResult | null;
}

export interface HarnessDirectory {
  harnesses: HarnessView[];
  workspaceRoots: string[];
  resolvedHome?: string | null;
}

export interface CustomHarnessInput {
  id?: string;
  kind: HarnessKind;
  label: string;
  enabled?: boolean;
  shareScope?: ShareScope;
  tuiArgv?: string[];
  webArgv?: string[];
  externalWeb?: ExternalWebSpec | null;
  defaultWorkspace?: string | null;
  note?: string | null;
}

export interface HarnessUpdateInput {
  label?: string;
  enabled?: boolean;
  shareScope?: ShareScope;
  tuiArgv?: string[];
  webArgv?: string[];
  externalWeb?: ExternalWebSpec | null;
  defaultWorkspace?: string | null;
  note?: string | null;
}

export interface RemoteHarnessSummary {
  id: string;
  label: string;
  kind: HarnessKind | string;
  tui: boolean;
  webUi: boolean;
  webAccessMode?: WebAccessMode | string | null;
  webPort?: number | null;
  launchPath?: string | null;
  defaultWorkspace?: string | null;
  installed?: boolean | null;
  version?: string | null;
  detectedWebPorts: number[];
  note?: string | null;
}

export interface RemoteSessionSummary {
  id: string;
  provider: string;
  workspace?: string | null;
  interaction: string;
  state: string;
  attachable: boolean;
  /** 会话创建时间（与后端 createdAtMs 契约一致）。 */
  createdAtMs: number;
  /** 兼容旧模拟数据的更新时间（可选）。 */
  updatedAtMs?: number;
}

export interface RemotePeerView {
  nodeId: string;
  alias?: string | null;
  virtualIpv4?: string | null;
  online: boolean;
  pathTier?: string | null;
  rttMs?: number | null;
  meshGatewayPort?: number | null;
  harnesses: RemoteHarnessSummary[];
  sessions: RemoteSessionSummary[];
  error?: string | null;
}

export interface RemoteCreatedSession {
  session: RemoteSessionSummary;
  meshGatewayPort?: number | null;
  proxyId?: string | null;
  launchPath?: string | null;
}

export interface OpenedWebSession {
  accessMode: 'tunnel' | 'mesh_direct' | string;
  grantId?: string | null;
  peer: string;
  alias?: string | null;
  harnessId: string;
  sessionId?: string | null;
  proxyId?: string | null;
  origin?: string | null;
  url: string;
  expiresAtMs?: number | null;
  directPort?: number | null;
  cookieIsolated: boolean;
}

/** 列出本机 Harness 目录（`scan=true` 时并发探测本机已安装 CLI 与回环 WebUI 端口）。 */
export async function listHarnesses(scan = false): Promise<HarnessDirectory> {
  if (isMockEnabled()) {
    return { harnesses: [], workspaceRoots: [], resolvedHome: null };
  }
  return request<HarnessDirectory>(`/api/v1/host/harnesses?scan=${scan ? 'true' : 'false'}`);
}

/** 立即重新扫描本机已安装的 Harness 与回环 WebUI 端口。 */
export async function scanHarnesses(): Promise<HarnessDirectory> {
  if (isMockEnabled()) {
    return { harnesses: [], workspaceRoots: [], resolvedHome: null };
  }
  return request<HarnessDirectory>('/api/v1/host/harnesses/scan', { method: 'POST' });
}

/** 添加自定义 CLI Harness 或外部 WebUI。 */
export async function createHarness(input: CustomHarnessInput): Promise<HarnessView> {
  if (isMockEnabled()) throw new Error('Mock 模式不支持添加自定义智能体');
  return request<HarnessView>('/api/v1/host/harnesses', {
    method: 'POST',
    body: JSON.stringify(input),
  });
}

/** 更新本机 Harness 配置（如启用状态、组网共享范围、默认目录、启动参数）。 */
export async function updateHarness(id: string, input: HarnessUpdateInput): Promise<HarnessView> {
  if (isMockEnabled()) throw new Error('Mock 模式不支持修改智能体配置');
  return request<HarnessView>(`/api/v1/host/harnesses/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(input),
  });
}

/** 删除自定义 Harness（内置项不可删除）。 */
export async function deleteHarness(id: string): Promise<void> {
  if (isMockEnabled()) throw new Error('Mock 模式不支持删除智能体');
  await request<{ ok: boolean }>(`/api/v1/host/harnesses/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

/** 一键打开本机 Harness 的 WebUI（自动托管启动或附着外部 WebUI，返回独立子域或直连 URL）。 */
export async function openLocalHarnessWeb(
  id: string,
  body: { workspace?: string; targetPort?: number; launchPath?: string } = {},
): Promise<OpenedWebSession> {
  if (isMockEnabled()) throw new Error('Mock 模式不支持打开本机 WebUI');
  return request<OpenedWebSession>(`/api/v1/host/harnesses/${encodeURIComponent(id)}/web-sessions`, {
    method: 'POST',
    body: JSON.stringify(body),
  });
}

/** 查询组网内所有在线设备及其已共享的 Harness 与运行中会话。 */
export async function listRemotePeers(): Promise<RemotePeerView[]> {
  if (isMockEnabled()) return [];
  const res = await request<{ peers: RemotePeerView[] }>('/api/v1/host/remote/peers');
  return res.peers ?? [];
}

/** 在远程设备上启动已共享的 Harness 会话（仅传 `harnessId`，不传任意 argv）。 */
export async function createRemoteSession(
  peer: string,
  params: {
    harnessId: string;
    mode?: 'tui' | 'web';
    workspace?: string;
    cols?: number;
    rows?: number;
    maxRuntimeMs?: number;
  },
): Promise<RemoteCreatedSession> {
  if (isMockEnabled()) throw new Error('Mock 模式不支持创建远程会话');
  return request<RemoteCreatedSession>(`/api/v1/host/remote/${encodeURIComponent(peer)}/sessions`, {
    method: 'POST',
    body: JSON.stringify({ mode: 'tui', ...params }),
  });
}

/** 对远程设备的会话执行动作（claim / observe / interrupt / terminate 等）。 */
export async function actRemoteSession(
  peer: string,
  sessionId: string,
  action: 'claim' | 'observe' | 'request-control' | 'grant-control' | 'interrupt' | 'terminate',
  body: { holder?: string; to?: string } = {},
): Promise<RemoteSessionSummary> {
  if (isMockEnabled()) throw new Error('Mock 模式不支持远程会话动作');
  return request<RemoteSessionSummary>(
    `/api/v1/host/remote/${encodeURIComponent(peer)}/sessions/${encodeURIComponent(sessionId)}/actions/${action}`,
    {
      method: 'POST',
      body: JSON.stringify(body),
    },
  );
}

/** 构造远程终端 WebSocket 桥接地址（控制端节点自动经 0x07 申请 SessionToken 并桥接到目标虚拟 IP 网关）。 */
export async function remoteTerminalWsUrl(
  peer: string,
  sessionId: string,
  readOnly = false,
): Promise<string> {
  const digest = await tokenDigest(getToken());
  if (!digest) throw new Error('缺少本机控制 API 令牌，请先在设置中配置');
  const url = wsBaseUrl(
    `/api/v1/host/remote/${encodeURIComponent(peer)}/sessions/${encodeURIComponent(sessionId)}/terminal`,
  );
  const query = new URLSearchParams({ token: digest });
  if (readOnly) query.set('readOnly', 'true');
  return `${url}?${query.toString()}`;
}

/** 打开远程设备的 WebUI（支持独立随机子域安全隧道 `rh-*.localhost` 或 Mesh 虚拟 IP 直连）。 */
export async function openRemoteWebSession(
  peer: string,
  params: { harnessId: string; workspace?: string; targetPort?: number; launchPath?: string },
): Promise<OpenedWebSession> {
  if (isMockEnabled()) throw new Error('Mock 模式不支持打开远程 WebUI');
  return request<OpenedWebSession>(`/api/v1/host/remote/${encodeURIComponent(peer)}/web-sessions`, {
    method: 'POST',
    body: JSON.stringify(params),
  });
}

/** 撤销本机独立子域 WebUI 隧道授权（关闭标签或离页时自动截断上游 SSE/WS）。 */
export async function revokeRemoteWebSession(grantId: string): Promise<void> {
  if (isMockEnabled() || !grantId) return;
  await fetch(apiUrl(`/api/v1/host/remote/web-sessions/${encodeURIComponent(grantId)}`), {
    method: 'DELETE',
    headers: authHeaders(),
    keepalive: true,
  }).catch(() => undefined);
}

/** 判断远程/本机会话状态是否仍处于存活可接续态。 */
export function isActiveSessionState(state: string): boolean {
  return state === 'created' || state === 'running' || state === 'suspended';
}

/** 构造从其他页面（如智能体协同）跳转到远程会话工作台的 hash 片段。 */
export function buildRemoteWorkspaceHash(peer?: string, sessionId?: string): string {
  const parts = ['remote-workspace'];
  if (peer) parts.push(`peer=${encodeURIComponent(peer)}`);
  if (sessionId) parts.push(`session=${encodeURIComponent(sessionId)}`);
  return `#${parts.join('&')}`;
}

/** 解析 `#remote-workspace&peer=...&session=...` 中的跨页直达参数。 */
export function parseRemoteHashIntent(hash: string): { peer?: string; sessionId?: string } | null {
  const raw = hash.replace(/^#/, '');
  const segments = raw.split('&').slice(1);
  if (segments.length === 0) return null;
  let peer: string | undefined;
  let sessionId: string | undefined;
  for (const seg of segments) {
    const eq = seg.indexOf('=');
    if (eq <= 0) continue;
    const key = seg.slice(0, eq).trim().toLowerCase();
    const val = decodeURIComponent(seg.slice(eq + 1).trim());
    if (!val) continue;
    if (key === 'peer') peer = val;
    if (key === 'session') sessionId = val;
  }
  if (!peer && !sessionId) return null;
  return { peer, sessionId };
}
