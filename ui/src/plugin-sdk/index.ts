/**
 * `plugin-sdk` —— MobiHop 插件 UI SDK（协议 v2）。
 *
 * 一个**纯 TypeScript、零 npm 依赖**的小型包：插件 UI（沙箱 iframe）用它与宿主控制台
 * 通信，调用受权限约束的 Host API。安全与协议边界（与 `插件 UI 安全约定` /
 * `PluginCenterView` 一致，不得自行发明协议）：
 *
 * 1. **只**通过 `window.parent.postMessage` 发送 JSON-RPC `host.call`；
 *    不读 cookie、localStorage、location.hash，也不做任何 fetch/XHR；
 * 2. 入站消息必须 `event.source === window.parent`，且 origin 校验：
 *    优先 `expectedParentOrigin`；未提供时依次用 `location.ancestorOrigins`、
 * `document.referrer` 推导父页面 origin 并要求相等。插件资源响应带
 * `Referrer-Policy: no-referrer`，Chromium/WebView2 用 ancestorOrigins；两者都取不到时
 * 只放行「source 是 window.parent」的消息（父窗口仍是唯一信任边界）。
 * 校验失败**静默丢弃**；
 * 3. 握手：收到父窗口 `plugin.hello` 探测时回 `plugin.hello`（`protocolVersion: 2`）；
 *    收到 `host.ready` 即视为已连接、可以调用（父窗口先发 `host.ready` 的兼容路径同样工作）；
 * 4. 协议 v2 心跳：收到 `plugin.ping` 立即回 `plugin.pong`（否则宿主 3 次无应答会拆 iframe）；
 * 5. `call()` 超时（默认 8 秒）以结构化 `PluginRpcCallError` 拒绝；错误响应透传
 *    `code`/`message`；请求 id 递增数字；同一 id 的迟到响应静默忽略。
 *
 * 三个 JSON-RPC 类型与 `ui/src/api/types.ts` 逐字段一致；SDK 保持自包含（可整体拷进插件
 * 包使用），故在此重复声明而不从 `../api/types.ts` 引入。
 *
 * 运行单测：`cd ui && node --experimental-strip-types --test src/plugin-sdk/index.test.ts`
 */

/* ------------------------------------------------------------------ */
/* JSON-RPC 消息类型（与 ui/src/api/types.ts 一致）                      */
/* ------------------------------------------------------------------ */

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

/* ------------------------------------------------------------------ */
/* 可注入的最小宿主接口（默认用浏览器 document/window，测试可传假对象）   */
/* ------------------------------------------------------------------ */

/** `MessageEvent` 的最小形状（只用 source / origin / data）。 */
export interface PluginMessageEventLike {
  source: unknown;
  origin: string;
  data: unknown;
}

/** 父链 origin（仅 Chromium/WebView2 提供；用于推导，不直接放行任意来源）。 */
export interface PluginLocationLike {
 ancestorOrigins?: ArrayLike<string> | null;
}

/** 可接收 `postMessage` 的窗口目标。 */
export interface PluginPostTargetLike {
  postMessage(message: unknown, targetOrigin?: string): void;
}

/** `matchMedia` 的最小形状（`applyMhopTheme` 的 auto 档用）。 */
export interface PluginMediaQueryLike {
  matches: boolean;
}

/** SDK 用到的最小窗口能力；真实的 `window` 结构上兼容。 */
export interface PluginWindowLike {
  parent: PluginPostTargetLike;
  addEventListener(type: 'message', listener: (event: PluginMessageEventLike) => void): void;
  removeEventListener(type: 'message', listener: (event: PluginMessageEventLike) => void): void;
  matchMedia?(query: string): PluginMediaQueryLike;
}

/** SDK 只读 `document.referrer`（推导父页面 origin），不碰 cookie/localStorage。 */
export interface PluginDocumentLike {
  referrer: string;
}

function defaultWindow(): PluginWindowLike {
  const win = (globalThis as unknown as { window?: PluginWindowLike }).window;
  if (!win) {
    throw new Error('MobiHop plugin SDK: 无 window 可用，请显式传入 windowLike');
  }
  return win;
}

function defaultDocument(): PluginDocumentLike {
  const doc = (globalThis as unknown as { document?: PluginDocumentLike }).document;
  // node 测试等无 document 环境：视作 referrer 为空（只接受 origin 'null' 的消息）。
  return doc ?? { referrer: '' };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/* ------------------------------------------------------------------ */
/* Host API 契约（UI 桥只读方法；形状与 crates/mhop-rpc/src/plugin_ui.rs 一致） */
/* ------------------------------------------------------------------ */

/** `get_peer` / `connection_status.get_peer` 的参数。 */
export interface PluginPeerArgs {
  peerId: string;
}

/** `agent.discovery.get_tools` 的参数。 */
export interface PluginAgentArgs {
  agentId: string;
}

/** `network.connection_status.get` 返回：本节点连接状态。 */
export interface PluginConnectionStatus {
  nodeId: string;
  networkName: string;
  natTypeDetected: string | null;
  natTypeDeclared: string | null;
  pathTier: string | null;
  rttMs: number | null;
  lossRate: number | null;
}

/** 对端只读快照（`network.node_discovery.get_peer` / `network.connection_status.get_peer`）。 */
export interface PluginPeerView {
  nodeId: string;
  alias: string | null;
  virtualIpv4: string | null;
  virtualIpv6: string | null;
  pathTier: 'direct' | 'relay' | 'peer-relay' | 'unknown';
  nextHop: string | null;
  isSelf: boolean;
  isRelay: boolean;
  online: boolean;
  rttMs: number | null;
  lossRate: number | null;
  natType: string | null;
}

/** `network.node_discovery.list_peers` 返回（最多 200 条）。 */
export interface PluginPeerList {
  peers: PluginPeerView[];
  truncated: boolean;
}

/** `device.identity.get_node_id` 返回。 */
export interface PluginNodeIdResult {
  nodeId: string;
}

/** `device.identity.get_alias` 返回。 */
export interface PluginAliasResult {
  alias: string | null;
}

/** `device.identity.get_virtual_ip` 返回。 */
export interface PluginVirtualIpResult {
  virtualIp: string | null;
}

/** 联邦智能体工具（`agent.tools.list` / `agent.discovery.get_tools`）。 */
export interface PluginFederatedTool {
  name: string;
  description: string | null;
  permission: string;
  nodeAlias: string;
}

/** `agent.tools.list` 返回；无桥接时为空数组。 */
export interface PluginToolList {
  tools: PluginFederatedTool[];
}

/** 联邦智能体摘要（`agent.discovery.list_agents`）。 */
export interface PluginFederatedAgent{
  id: string;
  toolCount: number;
}

/** `agent.discovery.list_agents` 返回。 */
export interface PluginAgentList {
  agents: PluginFederatedAgent[];
}

/** `agent.discovery.get_tools` 返回。 */
export interface PluginAgentTools {
  agentId: string;
  tools: PluginFederatedTool[];
}

/** `plugin.self.get` 返回：自身公开元数据。 */
export interface PluginSelfInfo {
  id: string;
  name: string;
  version: string;
  state: string;
  requestedPermissions: string[];
  grantedPermissions: string[];
}

/**
 * `plugin.manifest.get` 返回：本插件 Manifest 的 JSON 表示。
 * 字段名与 `mhop-plugin` 的 serde 序列化一致（snake_case）；其余键不在此枚举。
 */
export interface PluginManifestView {
  manifest_version?: number;
  id: string;
  name: string;
  version: string;
  description?: string | null;
  author?: string | null;
  plugin_type?: string;
  runtime?: string;
  entrypoint?: string | null;
  [key: string]: unknown;
}

/**
 * UI 桥 Host API → 参数 / 返回值映射。`args: undefined` 表示无参方法。
 * 未列出的契约方法尚未接入 UI 桥（服务端回 `-32601`），见 `插件 Host API 说明`。
 */
export interface HostApiMap {
  'network.connection_status.get': { args: undefined; result: PluginConnectionStatus };
  'network.connection_status.get_peer': { args: PluginPeerArgs; result: PluginPeerView };
  'network.node_discovery.list_peers': { args: undefined; result: PluginPeerList };
  'network.node_discovery.get_peer': { args: PluginPeerArgs; result: PluginPeerView };
  'device.identity.get_node_id': { args: undefined; result: PluginNodeIdResult };
  'device.identity.get_alias': { args: undefined; result: PluginAliasResult };
  'device.identity.get_virtual_ip': { args: undefined; result: PluginVirtualIpResult };
  'agent.tools.list': { args: undefined; result: PluginToolList };
  'agent.discovery.list_agents': { args: undefined; result: PluginAgentList };
  'agent.discovery.get_tools': { args: PluginAgentArgs; result: PluginAgentTools };
  'plugin.self.get': { args: undefined; result: PluginSelfInfo };
  'plugin.manifest.get': { args: undefined; result: PluginManifestView };
}

/* ------------------------------------------------------------------ */
/* 客户端                                                              */
/* ------------------------------------------------------------------ */

/** 协议版本：2（心跳看门狗 `plugin.ping`/`plugin.pong` 自本版启用）。 */
export const PLUGIN_PROTOCOL_VERSION = 2;

/** 单次 `host.call` 默认超时（毫秒）。 */
export const DEFAULT_CALL_TIMEOUT_MS = 8_000;

/** 结构化错误类别：超时 / 服务端错误响应 / 客户端已关闭。 */
export type PluginRpcErrorKind = 'timeout' | 'rpc' | 'closed';

/** `call()` 拒绝用的结构化 Error：带类别、API 名、请求 id 与服务端错误码。 */
export class PluginRpcCallError extends Error {
  readonly kind: PluginRpcErrorKind;
  readonly api: string;
  readonly requestId: number;
  /** 服务端 JSON-RPC 错误码；非 rpc 类别为 `null`。 */
  readonly code: number | null;

  constructor(
    kind: PluginRpcErrorKind,
    message: string,
    api: string,
    requestId: number,
    code: number | null = null,
  ) {
    super(message);
    this.name = 'PluginRpcCallError';
    this.kind = kind;
    this.api = api;
    this.requestId = requestId;
    this.code = code;
  }
}

/** `PluginUiClient` 构造选项（全部可选；不传即用浏览器真实 document/window）。 */
export interface PluginUiClientOptions {
  /** 允许的父窗口 origin；未提供时按 `location.ancestorOrigins` / `document.referrer` 推导。 */
  expectedParentOrigin?: string;
  /** 单次 `host.call` 超时毫秒，默认 {@link DEFAULT_CALL_TIMEOUT_MS}。 */
  timeoutMs?: number;
  /** 测试注入的窗口（默认 `window`）。 */
  windowLike?: PluginWindowLike;
 /** 测试注入的 location（默认 `window.location`）。 */
 locationLike?: PluginLocationLike;
  /** 测试注入的文档（默认 `document`，只读 `referrer`）。 */
  documentLike?: PluginDocumentLike;
  /** 测试注入的主题根元素（默认 `document.documentElement`）；`host.theme` 写 `data-mhop-theme` 用。 */
  themeRoot?: PluginThemeRootLike | null;
}

interface PendingHostCall {
  api: string;
  requestId: number;
  timer: ReturnType<typeof setTimeout>;
  resolve(value: unknown): void;
  reject(error: PluginRpcCallError): void;
}

interface ReadyWaiter {
  resolve(client: PluginUiClient): void;
  reject(error: PluginRpcCallError): void;
}

/**
 * 插件 UI 客户端：负责来源校验、握手、心跳应答与 `host.call` 请求/响应配对。
 *
 * 用法：
 * ```ts
 * const client = await connectPluginUi();
 * const self = await client.call('plugin.self.get');
 * client.close();
 * ```
 */
export class PluginUiClient {
  private readonly win: PluginWindowLike;
  private readonly parentTarget: PluginPostTargetLike;
  private readonly expectedParentOrigin: string | null;
 private readonly ancestorOriginValue: string | null;
  private readonly referrerOriginValue: string | null;
  private readonly postTargetOrigin: string;
  private readonly timeoutMs: number;
  /** host.theme 的写入目标；缺省取 document.documentElement。 */
  private readonly themeRoot: PluginThemeRootLike | null;
  private readonly pending = new Map<string, PendingHostCall>();
  private readonly messageListener = (event: PluginMessageEventLike): void => {
    this.handleMessage(event);
  };
  private readyWaiters: ReadyWaiter[] = [];
  private nextRequestId = 1;
  private ready = false;
  private closed = false;

  constructor(options: PluginUiClientOptions = {}) {
    this.win = options.windowLike ?? defaultWindow();
    this.parentTarget = this.win.parent;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_CALL_TIMEOUT_MS;
    this.themeRoot = options.themeRoot ?? null;
    this.expectedParentOrigin = options.expectedParentOrigin ?? null;
 this.ancestorOriginValue = ancestorOrigin(options.locationLike ?? (this.win as unknown as { location?: PluginLocationLike }).location);
    this.referrerOriginValue = referrerOrigin(options.documentLike ?? defaultDocument());
    // 出站 targetOrigin：能确定父页面 origin 时钉死它，否则只能用 '*'（如 sandbox 'null'）。
    const pinned = this.expectedParentOrigin ?? this.ancestorOriginValue ?? this.referrerOriginValue;
    this.postTargetOrigin = pinned !== null && pinned !== 'null' ? pinned : '*';
    this.win.addEventListener('message', this.messageListener);
  }

  /** 是否已收到 `host.ready`。 */
  get connected(): boolean {
    return this.ready;
  }

  /** 是否已关闭。 */
  get isClosed(): boolean {
    return this.closed;
  }

  /**
   * 等待宿主握手完成（`host.ready`）。已连接时立即 resolve；
   * 父窗口先发 `host.ready`（兼容路径）同样工作。
   */
  connect(): Promise<PluginUiClient> {
    if (this.closed) {
      return Promise.reject(
        new PluginRpcCallError('closed', 'plugin UI client 已关闭', '', 0),
      );
    }
    if (this.ready) return Promise.resolve(this);
    return new Promise<PluginUiClient>((resolve, reject) => {
      this.readyWaiters.push({ resolve, reject });
    });
  }

  /**
   * 类型安全的 Host API 调用：`api` 与 `args`/返回值由 {@link HostApiMap} 约束。
   * 无参方法直接 `call('plugin.self.get')`。
   */
  call<K extends keyof HostApiMap>(
    api: K,
    ...rest: HostApiMap[K]['args'] extends undefined ? [args?: undefined] : [args: HostApiMap[K]['args']]
  ): Promise<HostApiMap[K]['result']> {
    const args = (rest as unknown[])[0];
    return this.callRaw(String(api), args) as Promise<HostApiMap[K]['result']>;
  }

  /**
   * 无类型约束的调用入口（动态 API 名场景）。未知 API 由服务端拒绝（`-32601`）。
   */
  callRaw(api: string, args?: unknown): Promise<unknown> {
    if (this.closed) {
      return Promise.reject(
        new PluginRpcCallError('closed', `plugin UI client 已关闭（${api}）`, api, 0),
      );
    }
    const requestId = this.nextRequestId++;
    const params: { api: string; args?: unknown } = args === undefined ? { api } : { api, args };
    const request: PluginRpcRequest = { jsonrpc: '2.0', id: requestId, method: 'host.call', params };
    return new Promise<unknown>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(String(requestId));
        reject(
          new PluginRpcCallError(
            'timeout',
            `host.call 超时（${this.timeoutMs} ms）：${api}`,
            api,
            requestId,
          ),
        );
      }, this.timeoutMs);
      this.pending.set(String(requestId), { api, requestId, timer, resolve, reject });
      try {
        this.parentTarget.postMessage(request, this.postTargetOrigin);
      } catch (error) {
        // postMessage 抛错（父窗口已销毁等）：立即清理并按结构化错误拒绝。
        this.pending.delete(String(requestId));
        clearTimeout(timer);
        reject(
          new PluginRpcCallError(
            'rpc',
            `host.call 发送失败：${api}：${errorText(error)}`,
            api,
            requestId,
          ),
        );
      }
    });
  }

  /**
   * 关闭客户端：移除监听、拒绝所有 pending 与未完成的 `connect()`。
   * 协议没有 `plugin.bye`，因此 close() 只做本地清理，不向父窗口发消息。
   */
  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.win.removeEventListener('message', this.messageListener);
    const calls = [...this.pending.values()];
    this.pending.clear();
    for (const entry of calls) {
      clearTimeout(entry.timer);
      entry.reject(
        new PluginRpcCallError('closed', `客户端已关闭，${entry.api} 未收到响应`, entry.api, entry.requestId),
      );
    }
    const waiters = this.readyWaiters;
    this.readyWaiters = [];
    for (const waiter of waiters) {
      waiter.reject(new PluginRpcCallError('closed', '客户端已关闭，未等来 host.ready', '', 0));
    }
  }

  /** 入站消息：来源 / origin 校验失败一律静默丢弃。 */
  private handleMessage(event: PluginMessageEventLike): void {
    if (this.closed) return;
    // ① 必须来自嵌入我们的那个父窗口，不是同页其它窗口。
    if (event.source !== this.win.parent) return;
    // ② origin：expectedParentOrigin 优先，其次 referrer 推导，空 referrer 只收 'null'。
    if (!this.originAllowed(event.origin)) return;
    const data = event.data;
    if (!isRecord(data) || data.jsonrpc !== '2.0') return;
    const method = data.method;
    if (typeof method === 'string') {
      // ③ 握手探测：回执声明协议 v2，宿主随后发 host.ready。
      if (method === 'plugin.hello') {
        this.post({ jsonrpc: '2.0', method: 'plugin.hello', params: { protocolVersion: PLUGIN_PROTOCOL_VERSION } });
        return;
      }
      // ④ 协议 v2 心跳：立即应答，否则宿主看门狗会拆掉 iframe。
      if (method === 'plugin.ping') {
        this.post({ jsonrpc: '2.0', method: 'plugin.pong' });
        return;
      }
      // ⑤ 握手完成：可以开始调用。
      if (method === 'host.ready') {
        this.markReady();
        return;
      }
      // ⑥ 宿主外观变化：写入 data-mhop-theme，让 theme.css 的令牌跟着宿主切。
      //    只接受 light / dark 两个值，其它一律忽略（不猜、不写入任意属性值）。
      if (method === 'host.theme') {
        const theme = isRecord(data.params) ? data.params.theme : undefined;
        if (theme === 'light' || theme === 'dark') {
          const root =
            this.themeRoot ??
            (globalThis as unknown as {
              document?: { documentElement?: PluginThemeRootLike };
            }).document?.documentElement;
          if (root) applyMhopTheme(root, theme, null);
        }
        return;
      }
      // ⑦ 宿主语言变化：同步 documentElement.lang 与 data-mhop-locale，并触发回调。
      if (method === 'host.locale') {
        const locale = isRecord(data.params) ? data.params.locale : undefined;
        if (locale === 'zh-CN' || locale === 'en-US') {
          const root =
            this.themeRoot ??
            (globalThis as unknown as {
              document?: { documentElement?: PluginThemeRootLike & { lang?: string } };
            }).document?.documentElement;
          if (root) {
            try {
              (root as { lang?: string }).lang = locale;
            } catch {
              /* 只读 stub 忽略 */
            }
            root.setAttribute('data-mhop-locale', locale);
          }
        }
        return;
      }
      // 其它方法（含未来的 plugin.bye 等）一律忽略。
      return;
    }
    this.handleResponse(data);
  }

  /** JSON-RPC 响应：只认自己发出的 id；迟到 / 未知 id 静默忽略。 */
  private handleResponse(data: Record<string, unknown>): void {
    const id = data.id;
    if (typeof id !== 'number' && typeof id !== 'string') return;
    const hasError = 'error' in data;
    if (!hasError && !('result' in data)) return;
    const key = String(id);
    const entry = this.pending.get(key);
    if (!entry) return;
    this.pending.delete(key);
    clearTimeout(entry.timer);
    if (hasError) {
      const rpcError = data.error;
      const code = isRecord(rpcError) && typeof rpcError.code === 'number' ? rpcError.code : null;
      const message =
        isRecord(rpcError) && typeof rpcError.message === 'string'
          ? rpcError.message
          : `host.call 失败：${entry.api}`;
      entry.reject(new PluginRpcCallError('rpc', message, entry.api, entry.requestId, code));
      return;
    }
    entry.resolve(data.result);
  }

  /** 出站消息（只有这里调用 `window.parent.postMessage`）。 */
  private post(message: Record<string, unknown>): void {
    if (this.closed) return;
    this.parentTarget.postMessage(message, this.postTargetOrigin);
  }

  private markReady(): void {
    if (this.ready || this.closed) return;
    this.ready = true;
    const waiters = this.readyWaiters;
    this.readyWaiters = [];
    for (const waiter of waiters) waiter.resolve(this);
  }

  private originAllowed(origin: string): boolean {
 if (this.expectedParentOrigin !== null) return origin === this.expectedParentOrigin;
 if (this.ancestorOriginValue !== null) return origin === this.ancestorOriginValue;
 if (this.referrerOriginValue !== null) return origin === this.referrerOriginValue;
 // 都推导不到（Firefox + no-referrer）：父窗口 source 已是唯一信任边界，不再猜 origin。
 return true;
  }
}

/** 取 `window.location.ancestorOrigins[0]`；非 Chromium 或为空返回 null。 */
function ancestorOrigin(locationLike?: PluginLocationLike | null): string | null {
 const origins = locationLike?.ancestorOrigins;
 if (!origins || origins.length === 0) return null;
 const value = origins[0];
 if (typeof value !== 'string') return null;
 const trimmed = value.trim();
 return trimmed !== '' && trimmed !== 'null' ? trimmed : null;
}

/** 从 `document.referrer` 解析父页面 origin；空 / 不可解析返回 `null`。 */
function referrerOrigin(documentLike: PluginDocumentLike): string | null {
  const referrer = (documentLike.referrer ?? '').trim();
  if (!referrer) return null;
  try {
    return new URL(referrer).origin;
  } catch {
    return null;
  }
}

/** 创建客户端并等待 `host.ready` 握手完成。 */
export async function connectPluginUi(options: PluginUiClientOptions = {}): Promise<PluginUiClient> {
  const client = new PluginUiClient(options);
  try {
    return await client.connect();
  } catch (error) {
    client.close();
    throw error;
  }
}

/* ------------------------------------------------------------------ */
/* 主题令牌（配套 theme.css）                                            */
/* ------------------------------------------------------------------ */

/** 主题模式：显式亮 / 显式暗 / 跟随系统（matchMedia）。 */
export type MhopThemeMode = 'light' | 'dark' | 'auto';

/** 可挂 `data-mhop-theme` 的元素（真实 `documentElement` 结构上兼容）。 */
export interface PluginThemeRootLike {
  setAttribute(qualifiedName: string, value: string): void;
  getAttribute(qualifiedName: string): string | null;
  removeAttribute(qualifiedName: string): void;
}

/**
 * 在 `root`（默认 `document.documentElement`）上写入 `data-mhop-theme`，
 * 与 `theme.css` 的 `[data-mhop-theme='dark']` 令牌配套。返回解析后的亮/暗值。
 *
 * @param root 目标元素；缺省取 `document.documentElement`
 * @param theme 缺省 `auto`：用 `matchMedia('(prefers-color-scheme: dark)')` 跟随系统
 * @param windowLike 测试注入的窗口（缺省 `window`）
 */
export function applyMhopTheme(
  root?: PluginThemeRootLike | null,
  theme: MhopThemeMode = 'auto',
  windowLike?: PluginWindowLike | null,
): 'light' | 'dark' {
  const target =
    root ??
    (globalThis as unknown as { document?: { documentElement?: PluginThemeRootLike } }).document
      ?.documentElement;
  if (!target) {
    throw new Error('MobiHop plugin SDK: 无主题根元素可用，请显式传入 root');
  }
  const resolved: 'light' | 'dark' =
    theme === 'auto' ? resolveAutoTheme(windowLike ?? safeDefaultWindow()) : theme;
  target.setAttribute('data-mhop-theme', resolved);
  return resolved;
}

function safeDefaultWindow(): PluginWindowLike | null {
  return (globalThis as unknown as { window?: PluginWindowLike }).window ?? null;
}

function resolveAutoTheme(windowLike: PluginWindowLike | null): 'light' | 'dark' {
  const media = windowLike?.matchMedia?.('(prefers-color-scheme: dark)');
  return media?.matches ? 'dark' : 'light';
}
