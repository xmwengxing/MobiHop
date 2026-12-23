/**
 * `PluginCenterView` —— 插件扩展中心（Phase B-5）。
 *
 * 职责：
 * 1. 展示已安装插件、状态、信任级别、请求/已授予权限；
 * 2. 安装（本机路径 / 浏览器上传目录）、升级、启用、停用、卸载，全部走同一组
 *    Bearer 鉴权的生命周期 API（与 CLI 共用 store 层）；
 * 3. 启用前弹出**权限审阅**：逐条渲染 `requestedPermissions` 并给出风险说明；
 *    未签名插件必须额外勾选风险确认。MobiHop 的授权是全量或无，所以不能部分勾选；
 * 4. 订阅 `plugin` WS 事件实时刷新列表（安装/启停/卸载后立刻可见）；
 * 5. 仅对「已启用 + 有 UI」的插件签发短期 session，在严格沙箱 iframe 中渲染；
 *    剩余寿命不足时自动续期，失效后就地恢复；
 * 6. `host.ready` 只在插件声明 `plugin.hello` 之后发送（3 秒兼容兜底）；
 * 7. 协议 v2 心跳看门狗：连续 3 次 `plugin.ping` 无 `plugin.pong` 即卸载 iframe；
 *    控制台侧与服务端各有一道 20 次/秒（突发 40）的 host.call 预算。
 * 8. 「信任链」页签只读展示本机可信公钥与撤销记录；信任管理始终走本机 CLI。
 * 9. Manifest 声明 `[config]` 时提供配置弹窗，读写与快速面板共用同一端点。
 *
 * 安全边界：iframe **没有** `allow-same-origin`，因此插件无法访问父窗口 DOM、
 * cookie、localStorage；`event.source` 校验比 `postMessage` 的 origin 更强。
 */

import { useCallback, useEffect, useRef, useState } from 'react';
import {
  ArrowUpCircle,
  Download,
  FolderUp,
  Globe2,
  History,
  Loader2,
  MoreHorizontal,
  Play,
  Power,
  Puzzle,
  RefreshCw,
  Search,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Square,
  Store,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import {
  applyRelayEndpoint,
  callPluginHost,
  createPluginUiSession,
  fetchNodeConfig,
  fetchPlugins,
  saveNodeConfig,
} from '../api/client';
import { configDraft, updateFromDraft } from '../api/nodeConfig';
import {
  closeRdWindowNative,
  desktopInvokeAvailable,
  openPluginStandaloneWindow,
  openRdWindowNative,
  openUrlWindowNative,
  openViewerInBrowser,
  resolvePluginWindowMode,
  shellInfo,
} from '../desktop/shell';
import { fetchPluginTrust } from '../api/pluginTrust';
import { apiUrl } from '../api/config';
import { bumpRefreshVersion } from '../api/fallback';
import { readAppliedTheme, subscribeThemeChange } from '../theme/theme';
import { readAppliedLocale, subscribeLocaleChange, useI18n, type Locale } from '../i18n';
import { tPg } from '../i18n/pluginsGui.ts';
import {
  closePluginUiSession,
  disablePlugin,
  enablePlugin,
  enforcePlugins,
  fetchPluginCatalog,
  fetchPluginAudit,
  fetchPluginDetail,
  fetchPluginIndex,
  installBundledPlugin,
  installPlugin,
  installPluginFromIndex,
  installPluginFromNpm,
  isPluginSessionExpired,
  packageFilesFromPicker,
  pluginPermissionInfo,
  pluginWarnings,
  removePlugin,
  renewPluginUiSession,
  resolveNpmPlugin,
  revokePlugin,
  rollbackPlugin,
  setPluginBootLoad,
  updatePluginGrants,
  upgradePlugin,
  type PluginSource,
  type PluginUploadFile,
} from '../api/plugins';
import type {
  PluginAuditItem,
  PluginCatalogItem,
  PluginDetailResponse,
  PluginIndexEntry,
  PluginIndexResponse,
  PluginNpmPreview,
  PluginOrigin,
  PluginRpcRequest,
  PluginRpcResponse,
  PluginSummary,
  PluginUiSession,
} from '../api/types';
import { Modal, Section, StateBanner, useConfirm } from '../components';
import { PluginConfigDialog } from '../components/PluginConfigDialog';
import { useApi } from '../hooks/useApi';
import { useCapabilities } from '../hooks/useCapabilities';
import { useWebSocket } from '../hooks/useWebSocket';

/** 状态徽章样式。 */
const STATE_STYLE: Record<PluginSummary['state'], string> = {
  enabled: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300',
  installed: 'border-amber-500/40 bg-amber-500/10 text-amber-300',
  disabled: 'border-slate-600 bg-slate-800 text-slate-400',
  revoked: 'border-rose-500/40 bg-rose-500/10 text-rose-300',
};

const STATE_LABEL = {
  enabled: 'pg.state.enabled',
  installed: 'pg.state.installedPending',
  disabled: 'pg.state.disabled',
  revoked: 'pg.state.revoked',
} as const satisfies Record<PluginSummary['state'], string>;

/** 风险徽章样式（权限审阅用）。 */
const RISK_STYLE = {
  low: 'border-slate-600 bg-slate-800 text-slate-300',
  medium: 'border-amber-500/40 bg-amber-500/10 text-amber-300',
  high: 'border-rose-500/40 bg-rose-500/10 text-rose-300',
} as const;

const RISK_LABEL = {
  low: 'pg.risk.low',
  medium: 'pg.risk.medium',
  high: 'pg.risk.high',
} as const;

const ORIGIN_LABEL = {
  official: 'pg.origin.official',
  'third-party': 'pg.origin.thirdParty',
  local: 'pg.origin.local',
  npm: 'pg.origin.npm',
} as const satisfies Record<PluginOrigin, string>;

/** 运行健康徽章（与 registry 状态分离：状态=是否授权启用，健康=是否真的在跑）。 */
const HEALTH_LABEL = {
  running: 'pg.health.running',
  stopped: 'pg.health.stopped',
  failed: 'pg.health.failed',
  unsupported: 'pg.health.unsupported',
  unknown: 'pg.health.unknown',
} as const satisfies Record<PluginSummary['runtimeState'], string>;

const HEALTH_STYLE: Record<PluginSummary['runtimeState'], string> = {
  running: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300',
  stopped: 'border-slate-600 bg-slate-800 text-slate-400',
  failed: 'border-rose-500/40 bg-rose-500/10 text-rose-300',
  unsupported: 'border-amber-500/40 bg-amber-500/10 text-amber-300',
  unknown: 'border-slate-600 bg-slate-800 text-slate-400',
};

/** session 剩余寿命低于该值时续期（10 分钟 TTL，留 2 分钟余量）。 */
const RENEW_LEAD_MS = 120_000;

/** 续期检查间隔。 */
const RENEW_TICK_MS = 30_000;

/** 等待插件 `plugin.hello` 的兼容兜底时长。 */
const HELLO_TIMEOUT_MS = 3_000;

/** Host API 预算，与服务端 `UI_RPC_RATE_PER_SEC` / `UI_RPC_BURST` 对齐。 */
const CALL_RATE_PER_SEC = 20;
const CALL_BURST = 40;

/** 单条插件请求的字节上限（与服务端 64 KiB 请求体一致）。 */
const MAX_INBOUND_BYTES = 64 * 1024;

/** 协议 v2 看门狗：每 4 秒 ping 一次，连续 3 次不应答就拆掉 iframe。 */
const PING_INTERVAL_MS = 4_000;
const PING_MISS_LIMIT = 3;

/** 尚未加载到内置目录时的稳定空数组（避免每次渲染新建引用）。 */
const EMPTY_CATALOG: PluginCatalogItem[] = [];

/** 控制台侧令牌桶：先挡一道洪水请求，避免无意义的 RPC 往返。 */
class CallBudget {
  private tokens = CALL_BURST;
  private refilledAt = Date.now();

  tryTake(now = Date.now()): boolean {
    const elapsed = Math.max(0, now - this.refilledAt) / 1000;
    if (elapsed > 0) {
      this.tokens = Math.min(CALL_BURST, this.tokens + elapsed * CALL_RATE_PER_SEC);
      this.refilledAt = now;
    }
    if (this.tokens < 1) return false;
    this.tokens -= 1;
    return true;
  }
}

/**
 * 插件请求宿主开窗的消息（RD21）：插件在沙箱 iframe 内不能自己 `window.open`
 * （无 allow-popups），也不能直接调 Tauri invoke（opaque origin 过不了 ACL），
 * 只能发这条让宿主页代开。两种：
 * - `host.open.viewer`：开远程桌面查看器（params: {mode:'native'|'browser', sessionId, url, title?}
 *   或关窗 {action:'close', sessionId}）；url 只接受回环根地址，与宿主侧校验同口径；
 * - `host.open.plugin`：打开另一插件的独立宿主窗（params: {pluginId}，如 RD 里唤起文件传输）；
 * - `host.open.url`：打开插件本机回环应用页独立窗口（params: {url, title?}），仅接受
 *   `http://127.0.0.1:<port>/?token=<hex>` 或 `/browser?token=<hex>`（与桌面壳同口径）。
 */
interface PluginOpenRequest {
  id: string | number;
  method: 'host.open.viewer' | 'host.open.plugin' | 'host.open.url';
  params: Record<string, unknown>;
}

function pluginOpenRequest(value: unknown): PluginOpenRequest | null {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const raw = value as Record<string, unknown>;
  if (
    raw.method !== 'host.open.viewer' &&
    raw.method !== 'host.open.plugin' &&
    raw.method !== 'host.open.url'
  ) {
    return null;
  }
  if (typeof raw.id !== 'string' && typeof raw.id !== 'number') return null;
  const params = raw.params;
  if (!params || typeof params !== 'object' || Array.isArray(params)) return null;
  return {
    id: raw.id,
    method: raw.method,
    params: params as Record<string, unknown>,
  };
}

/** 只放行 `http://127.0.0.1:<port>/`（与桌面壳 validate_viewer_url 同口径，不接受路径/query）。 */
function validViewerUrl(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const match = /^http:\/\/127\.0\.0\.1:(\d{1,5})\/$/.exec(value);
  if (!match) return null;
  const port = Number(match[1]);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return `http://127.0.0.1:${port}/`;
}

/**
 * H-3：插件本机应用页地址（与桌面壳 `validate_loopback_app_url` 同口径）。
 * 只允许根路径或 `/browser`，查询参数仅 `token`（16–128 位十六进制）。
 */
function validLoopbackAppUrl(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const match = /^http:\/\/127\.0\.0\.1:(\d{1,5})\/(browser)?\?token=([0-9a-fA-F]{16,128})$/.exec(value);
  if (!match) return null;
  const port = Number(match[1]);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  const path = match[2] ? '/browser' : '/';
  return `http://127.0.0.1:${port}${path}?token=${match[3].toLowerCase()}`;
}

/** 当前宿主页是否就是插件的独立窗口（/plugin-window.html）。 */
function isPluginStandaloneHostPage(): boolean {
  return /(^|\/)plugin-window(\.html)?$/.test(window.location.pathname);
}

function isPluginRpcRequest(value: unknown): value is PluginRpcRequest {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const raw = value as Record<string, unknown>;
  if (raw.jsonrpc !== '2.0' || raw.method !== 'host.call') return false;
  if (typeof raw.id !== 'string' && typeof raw.id !== 'number') return false;
  if (!raw.params || typeof raw.params !== 'object' || Array.isArray(raw.params)) return false;
  return typeof (raw.params as Record<string, unknown>).api === 'string';
}

/**
 * 插件的 `plugin.hello` 握手：`{ jsonrpc, method: 'plugin.hello', params?: { protocolVersion } }`。
 * 返回协议版本（缺省按 1）；不是握手消息返回 `null`。
 */
function pluginHelloProtocol(value: unknown): number | null {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const raw = value as Record<string, unknown>;
  if (raw.method !== 'plugin.hello') return null;
  if (raw.jsonrpc !== '2.0' && raw.jsonrpc !== undefined) return null;
  const params = raw.params as Record<string, unknown> | undefined;
  const version = params?.protocolVersion;
  return typeof version === 'number' && Number.isFinite(version) ? version : 1;
}

/** 协议 v2 的心跳应答：`{ jsonrpc: '2.0', method: 'plugin.pong' }`。 */
function isPluginPong(value: unknown): boolean {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const raw = value as Record<string, unknown>;
  return raw.method === 'plugin.pong' && (raw.jsonrpc === '2.0' || raw.jsonrpc === undefined);
}

function rpcErrorResponse(id: string | number, message: string): PluginRpcResponse {
  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32000, message },
  };
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function formatTrustTime(value: number, locale: Locale = readAppliedLocale()): string {
  if (!Number.isFinite(value) || value <= 0) return tPg('pg.trust.notRecorded', undefined, locale);
  const date = new Date(value);
  return Number.isNaN(date.getTime())
    ? tPg('pg.trust.notRecorded', undefined, locale)
    : date.toLocaleString(locale);
}

function copyTrustText(value: string, setError: (message: string | null) => void): void {
  const locale = readAppliedLocale();
  if (!value) {
    setError(tPg('pg.trust.copyEmpty', undefined, locale));
    return;
  }
  if (!navigator.clipboard?.writeText) {
    setError(tPg('pg.trust.copyUnsupported', undefined, locale));
    return;
  }
  void navigator.clipboard.writeText(value).then(
    () => setError(null),
    () =>
      setError(
        locale === 'zh-CN'
          ? '复制失败；请检查浏览器剪贴板权限后手动选择文本复制。'
          : tPg('pg.trust.copyFailed', undefined, locale),
      ),
  );
}

function PluginTrustPanel() {
  const { locale } = useI18n();
  const trust = useApi(() => fetchPluginTrust());
  const [copyError, setCopyError] = useState<string | null>(null);
  const [expanded, setExpanded] = useState<Set<string>>(new Set());

  const toggle = (id: string) => {
    setExpanded((current) => {
      const next = new Set(current);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  let content;
  if (trust.loading) {
    content = <StateBanner kind="loading" message={tPg('pg.trust.loading', undefined, locale)} />;
  } else if (trust.error) {
    content = (
      <div className="space-y-2">
        <StateBanner
          kind="error"
          message={locale === 'zh-CN' ? '信任链读取失败' : tPg('pg.trust.loadFailed', undefined, locale)}
          detail={trust.error}
          onRetry={trust.reload}
        />
        <p className="text-xs text-slate-400">
          {locale === 'zh-CN'
            ? '当前无法判断可信公钥与撤销状态；这不是“空信任库”。'
            : tPg('pg.trust.loadFailedHint', undefined, locale)}
        </p>
      </div>
    );
  } else if (!trust.data?.storeAvailable) {
    content = (
      <StateBanner
        kind="empty"
        message={locale === 'zh-CN' ? '控制面未接入插件信任库' : tPg('pg.trust.storeUnavailable', undefined, locale)}
        detail={trust.data?.note ?? tPg('pg.trust.storeUnavailableFallback', undefined, locale)}
      />
    );
  } else if (trust.data.keys.length === 0 && trust.data.revokedPackages.length === 0) {
    content = (
      <StateBanner
        kind="empty"
        message={locale === 'zh-CN' ? '可信库为空，尚未信任任何公钥' : tPg('pg.trust.emptyTitle', undefined, locale)}
        detail={tPg('pg.trust.emptyDetail', undefined, locale)}
      />
    );
  } else {
    content = (
      <div className="space-y-5">
        <section aria-labelledby="plugin-trusted-keys">
          <div className="mb-2 flex flex-wrap items-baseline justify-between gap-2">
            <h4 id="plugin-trusted-keys" className="text-sm font-semibold text-slate-100">
              {tPg('pg.trust.trustedKeys', undefined, locale)}
            </h4>
            <span className="text-xs text-slate-500">
              {tPg(
                'pg.trust.keysCount',
                {
                  active: trust.data.keys.filter((key) => !key.revoked).length,
                  revoked: trust.data.keys.filter((key) => key.revoked).length,
                },
                locale,
              )}
            </span>
          </div>
          {trust.data.keys.length === 0 ? (
            <p className="rounded-md border border-slate-800 bg-slate-950/50 px-3 py-4 text-xs text-slate-400">
              {tPg('pg.trust.noKeys', undefined, locale)}
            </p>
          ) : (
            <ul className="grid grid-cols-[repeat(1,minmax(0,1fr))] gap-3 xl:grid-cols-[repeat(2,minmax(0,1fr))]">
              {trust.data.keys.map((key) => (
                <li key={key.keyId} className="min-w-0 rounded-lg border border-slate-800 bg-slate-950/50 p-3">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0">
                      <p className="break-words text-sm font-medium text-slate-100">
                        {key.name || tPg('pg.trust.unnamedKey', undefined, locale)}
                      </p>
                      <p className="mt-1 break-all font-mono text-xs text-slate-400">
                        {tPg('pg.trust.keyId', { id: key.keyId }, locale)}
                      </p>
                    </div>
                    <span className={`rounded-md border px-2 py-0.5 text-[10px] ${key.revoked ? 'border-rose-500/40 bg-rose-500/10 text-rose-300' : 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'}`}>
                      {key.revoked ? tPg('pg.trust.keyRevoked', undefined, locale) : tPg('pg.trust.keyActive', undefined, locale)}
                    </span>
                  </div>
                  <dl className="mt-3 space-y-1 text-[11px] text-slate-500">
                    <div><dt className="inline">{tPg('pg.trust.addedAt', undefined, locale)}</dt><dd className="inline text-slate-400">{formatTrustTime(key.addedAtMs, locale)}</dd></div>
                    {key.revoked ? <div><dt className="inline">{tPg('pg.trust.revokedAt', undefined, locale)}</dt><dd className="inline text-slate-400">{formatTrustTime(key.revokedAtMs, locale)}</dd></div> : null}
                  </dl>
                  <button
                    type="button"
                    onClick={() => toggle(key.keyId)}
                    aria-expanded={expanded.has(key.keyId)}
                    aria-controls={`plugin-key-${key.keyId}`}
                    className="mt-2 inline-flex min-h-10 items-center rounded-md border border-slate-700 px-2.5 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
                  >
                    {expanded.has(key.keyId) ? tPg('pg.trust.collapseKey', undefined, locale) : tPg('pg.trust.viewKey', undefined, locale)}
                  </button>
                  {expanded.has(key.keyId) ? (
                    <div id={`plugin-key-${key.keyId}`} className="mt-2 space-y-2">
                      <p className="break-all rounded-md bg-slate-900 p-2 font-mono text-[11px] text-slate-400">{key.publicKey}</p>
                      <button
                        type="button"
                        onClick={() => copyTrustText(key.publicKey, setCopyError)}
                        className="inline-flex min-h-10 items-center rounded-md border border-slate-700 px-2.5 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
                      >
                        {tPg('pg.trust.copyKey', undefined, locale)}
                      </button>
                    </div>
                  ) : null}
                </li>
              ))}
            </ul>
          )}
        </section>
        <section aria-labelledby="plugin-revoked-packages">
          <div className="mb-2 flex flex-wrap items-baseline justify-between gap-2">
            <h4 id="plugin-revoked-packages" className="text-sm font-semibold text-slate-100">
              {tPg('pg.trust.revokedPackages', undefined, locale)}
            </h4>
            <span className="text-xs text-slate-500">
              {tPg('pg.trust.revokedBuilds', { count: trust.data.revokedPackages.length }, locale)}
            </span>
          </div>
          {trust.data.revokedPackages.length === 0 ? (
            <p className="rounded-md border border-slate-800 bg-slate-950/50 px-3 py-4 text-xs text-slate-400">
              {tPg('pg.trust.noRevokedPackages', undefined, locale)}
            </p>
          ) : (
            <ul className="space-y-2">
              {trust.data.revokedPackages.map((entry) => (
                <li key={entry.packageHash} className="min-w-0 rounded-lg border border-slate-800 bg-slate-950/50 p-3">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <p className="min-w-0 break-all font-mono text-xs text-slate-300">{entry.packageHash}</p>
                    <button
                      type="button"
                      onClick={() => copyTrustText(entry.packageHash, setCopyError)}
                      className="inline-flex min-h-10 shrink-0 items-center rounded-md border border-slate-700 px-2.5 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
                    >
                      {tPg('pg.trust.copyHash', undefined, locale)}
                    </button>
                  </div>
                  <p className="mt-2 break-words text-xs text-slate-400">
                    {entry.reason || tPg('pg.trust.noReason', undefined, locale)}
                  </p>
                  <p className="mt-1 text-[11px] text-slate-500">
                    {tPg('pg.trust.revokedAt', undefined, locale)}{formatTrustTime(entry.revokedAtMs, locale)}
                  </p>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    );
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h3 className="text-sm font-semibold text-slate-100">{tPg('pg.trust.title', undefined, locale)}</h3>
          <p className="mt-1 max-w-3xl text-xs leading-relaxed text-slate-400">
            {tPg('pg.trust.desc', undefined, locale)}
          </p>
        </div>
        <button
          type="button"
          onClick={trust.reload}
          disabled={trust.refreshing}
          className="inline-flex min-h-10 items-center gap-1.5 rounded-md border border-slate-700 px-2.5 py-1.5 text-xs text-slate-300 hover:bg-slate-800 disabled:opacity-60"
        >
          <RefreshCw aria-hidden="true" className={`h-3.5 w-3.5 ${trust.refreshing ? 'animate-spin' : ''}`} />
          {tPg('pg.trust.refresh', undefined, locale)}
        </button>
      </div>
      <div className="rounded-md border border-slate-700 bg-slate-800/40 px-3 py-2 text-xs text-slate-400">
        {tPg('pg.trust.cliNoticeBefore', undefined, locale)}
        {' '}<span className="font-mono text-slate-300">mobihop plugin trust …</span>{' '}
        {tPg('pg.trust.cliNoticeAfter', undefined, locale)}
      </div>
      {copyError ? <p role="alert" className="text-xs text-rose-300">{copyError}</p> : null}
      {content}
    </div>
  );
}

/** 单个插件 iframe：会话续期、过期恢复与 `plugin.hello` 握手都在这里（WebUI 插件中心与 GUI 插件列表共用）。 */
export function PluginFrame({
  plugin,
  session,
  onClose,
  onReopen,
  fill = false,
}: {
  plugin: PluginSummary;
  session: PluginUiSession;
  onClose: () => void;
  onReopen: () => void;
  /** 独立宿主窗整窗模式：iframe 占满剩余高度而不是固定 520px（内嵌面板保持缺省）。 */
  fill?: boolean;
}) {
  const frameRef = useRef<HTMLIFrameElement>(null);
  const [bridgeError, setBridgeError] = useState<string | null>(null);
  const [expired, setExpired] = useState(false);
  const [renewing, setRenewing] = useState(false);
  const [expiresAtMs, setExpiresAtMs] = useState(session.expiresAtMs);
  const [handshake, setHandshake] = useState<'pending' | 'hello' | 'compat'>('pending');
  const [unresponsive, setUnresponsive] = useState(false);
  const readySentRef = useRef(false);
  const helloTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const pingTimerRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const budgetRef = useRef(new CallBudget());
  /** 纯浏览器环境下代插件弹出的查看器小窗句柄（按 companion sessionId 跟踪，供关窗请求关闭）。 */
  const browserWindowsRef = useRef(new Map<string, Window>());
  /** 插件声明的协议版本；只有 >= 2 才启用 ping/pong 看门狗（旧插件不误伤）。 */
  const protocolRef = useRef(0);
  const pongCountRef = useRef(0);
  const lastPongCountRef = useRef(0);
  const pingMissesRef = useRef(0);
  /** Phase 3：中继配置应用必须由宿主弹原生确认框后再走 Core 唯一写路径。 */
  const { locale } = useI18n();
  const [confirm, confirmDialog] = useConfirm();

  /** 把宿主外观通知给插件（host.theme）；旧插件忽略未知方法，不会因此坏掉。 */
  const postTheme = useCallback(() => {
    frameRef.current?.contentWindow?.postMessage(
      { jsonrpc: '2.0', method: 'host.theme', params: { theme: readAppliedTheme() } },
      '*',
    );
  }, []);

  /** 把宿主语言通知给插件（host.locale）；旧插件忽略未知方法，不会因此坏掉。 */
  const postLocale = useCallback(() => {
    frameRef.current?.contentWindow?.postMessage(
      { jsonrpc: '2.0', method: 'host.locale', params: { locale: readAppliedLocale() } },
      '*',
    );
  }, []);

  /** 把一条已校验来源的请求转给控制面，再把 JSON-RPC 响应送回当前 iframe。 */
  const forward = useCallback(
    async (request: PluginRpcRequest, frame: Window) => {
      try {
        const response = await callPluginHost(plugin.id, session.session, request);
        frame.postMessage(response, '*');
      } catch (err) {
        const message = errorText(err);
        if (isPluginSessionExpired(err)) {
          // 会话失效不是插件逻辑错误：标记过期并让用户一键恢复，
          // 不要把一个 -32000 错误塞回插件造成「插件坏了」的错觉。
          setExpired(true);
          setBridgeError(tPg('pg.frame.expiredBridge', undefined, readAppliedLocale()));
          return;
        }
        setBridgeError(message);
        frame.postMessage(rpcErrorResponse(request.id, message), '*');
      }
    },
    [plugin.id, session.session],
  );

  /** 处理插件的开窗请求（host.open.viewer / host.open.plugin）：校验后由宿主页代开，回执 opened。 */
  const handleOpenRequest = useCallback(
    async (request: PluginOpenRequest, frame: Window) => {
      const params = request.params;
      const text = (value: unknown) => (typeof value === 'string' ? value : '');
      try {
        if (request.method === 'host.open.url') {
          const url = validLoopbackAppUrl(params.url);
          if (!url) {
            frame.postMessage(rpcErrorResponse(request.id, 'invalid loopback app url'), '*');
            return;
          }
          const title = text(params.title).trim() || undefined;
          // 插件独立窗口内直接让当前窗口进入统一面板，避免再叠一层窗口，
          // 用户点「打开界面」后看到的就是单窗口的双栏文件传输面板。
          if (isPluginStandaloneHostPage()) {
            frame.postMessage(
              { jsonrpc: '2.0', id: request.id, result: { opened: true, navigated: true } },
              '*',
            );
            window.setTimeout(() => { window.location.replace(url); }, 0);
            return;
          }
          let opened = false;
          let reason: string | undefined;
          if (desktopInvokeAvailable()) {
            opened = await openUrlWindowNative(url, title);
            if (!opened) reason = 'native-invoke-failed';
          } else {
            // 纯浏览器（WebUI）：宿主顶层页代开独立小窗；沙箱 iframe 不能自己弹窗。
            const popup = window.open(url, '_blank', 'popup,width=1180,height=820');
            if (popup) popup.opener = null;
            opened = Boolean(popup);
            if (!opened) reason = shellInfo() ? 'invoke-unavailable' : 'popup-null';
          }
          frame.postMessage(
            { jsonrpc: '2.0', id: request.id, result: { opened, reason } },
            '*',
          );
          return;
        }
        if (request.method === 'host.open.plugin') {
          const pluginId = text(params.pluginId).trim();
          if (!/^[a-z0-9][a-z0-9._-]{0,127}$/.test(pluginId)) {
            frame.postMessage(rpcErrorResponse(request.id, 'invalid pluginId'), '*');
            return;
          }
          const opened = await openPluginStandaloneWindow(pluginId);
          const reason = opened
            ? undefined
            : desktopInvokeAvailable()
              ? 'plugin-window-invoke-failed'
              : shellInfo()
                ? 'invoke-unavailable'
                : 'popup-blocked';
          frame.postMessage(
            { jsonrpc: '2.0', id: request.id, result: { opened, reason } },
            '*',
          );
          return;
        }
        const sessionId = text(params.sessionId).trim();
        if (!/^[A-Za-z0-9_-]{1,64}$/.test(sessionId)) {
          frame.postMessage(rpcErrorResponse(request.id, 'invalid sessionId'), '*');
          return;
        }
        if (params.action === 'close') {
          let closed: boolean;
          if (desktopInvokeAvailable()) {
            closed = await closeRdWindowNative(sessionId);
          } else {
            const tracked = browserWindowsRef.current.get(sessionId);
            closed = Boolean(tracked && !tracked.closed);
            tracked?.close();
            browserWindowsRef.current.delete(sessionId);
          }
          frame.postMessage({ jsonrpc: '2.0', id: request.id, result: { closed } }, '*');
          return;
        }
        const url = validViewerUrl(params.url);
        if (!url) {
          frame.postMessage(rpcErrorResponse(request.id, 'invalid viewer url'), '*');
          return;
        }
        if (params.mode === 'browser') {
          const opened = await openViewerInBrowser(url);
          frame.postMessage(
            {
              jsonrpc: '2.0',
              id: request.id,
              result: { opened, reason: opened ? undefined : 'browser-open-failed' },
            },
            '*',
          );
          return;
        }
        if (desktopInvokeAvailable()) {
          const title = text(params.title).trim() || undefined;
          const opened = await openRdWindowNative(sessionId, url, title);
          frame.postMessage(
            {
              jsonrpc: '2.0',
              id: request.id,
              result: { opened, reason: opened ? undefined : 'native-invoke-failed' },
            },
            '*',
          );
          return;
        }
        // 先关同会话的旧弹窗（上次连接的查看器服务已随会话结束释放，留着只会累积白窗）。
        browserWindowsRef.current.get(sessionId)?.close();
        browserWindowsRef.current.delete(sessionId);
        const opened = window.open(url, '_blank', 'popup,width=1360,height=820');
        if (opened) {
          opened.opener = null;
          browserWindowsRef.current.set(sessionId, opened);
        }
        frame.postMessage(
          {
            jsonrpc: '2.0',
            id: request.id,
            result: {
              opened: Boolean(opened),
              reason: opened ? undefined : shellInfo() ? 'invoke-unavailable' : 'popup-null',
            },
          },
          '*',
        );
      } catch (err) {
        frame.postMessage(rpcErrorResponse(request.id, errorText(err)), '*');
      }
    },
    [],
  );

  /**
   * Phase 3：处理 `relay.endpoint.apply` / `relay.edge_ip.apply`。
   *
   * 插件不能直接写节点配置（服务端对这两个 API 一律 -32001）；宿主在这里
   * 弹原生二次确认框，确认后才调用 Core 唯一写路径（`POST /api/v1/relay/deploy/apply`
   * 或 `PUT /api/v1/node/config`，带 revision 乐观锁），并把结果回给插件。
   */
  const handleRelayApply = useCallback(
    async (request: PluginRpcRequest, frame: Window) => {
      const api = request.params.api;
      const args = (request.params.args ?? {}) as Record<string, unknown>;
      const text = (value: unknown) => (typeof value === 'string' ? value.trim() : '');
      const fail = (message: string) => frame.postMessage(rpcErrorResponse(request.id, message), '*');
      // 权限守卫：服务端对这两个 API 一律拒绝（要求宿主确认），这里再按插件已授予
      // 的 `relay.apply` 权限把关，避免未授权插件借宿主确认框诱导写入。
      if (!plugin.grantedPermissions.includes('relay.apply')) {
        fail('permission denied: relay.apply');
        return;
      }
      try {
        if (api === 'relay.endpoint.apply') {
          const curLocale = readAppliedLocale();
          const kind = text(args.kind);
          const addr = text(args.addr);
          if (!kind || !addr) {
            fail(tPg('pg.frame.relayApplyMissingArgs', undefined, curLocale));
            return;
          }
          const ok = await confirm({
            title: tPg('pg.frame.relayConfirmTitle', undefined, curLocale),
            message: (
              <span>
                {tPg('pg.frame.relayConfirmMsgBefore', undefined, curLocale)}{' '}
                <code className="font-mono text-cyan-200">{addr}</code> ({kind}){' '}
                {tPg('pg.frame.relayConfirmMsgAfter', undefined, curLocale)}
              </span>
            ),
            detail: tPg('pg.frame.relayConfirmDetail', undefined, curLocale),
            confirmText: tPg('pg.frame.relayConfirmOk', undefined, curLocale),
            tone: 'danger',
          });
          if (!ok) {
            fail(
              curLocale === 'zh-CN'
                ? '用户取消了中继配置写入'
                : tPg('pg.frame.relayApplyCancelled', undefined, curLocale),
            );
            return;
          }
          const cfg = await fetchNodeConfig();
          const result = await applyRelayEndpoint({
            confirm: true,
            kind,
            addr,
            nodeId: text(args.nodeId) || null,
            blind: typeof args.blind === 'boolean' ? args.blind : undefined,
            expectedRevision: cfg.revision,
            ...(args.enableMonitoring === true
              ? {
                  enableMonitoring: true,
                  monitoringIntervalSecs:
                    typeof args.monitoringIntervalSecs === 'number'
                      ? args.monitoringIntervalSecs
                      : 30,
                  ...(text(args.monitoringWorkerName)
                    ? { monitoringWorkerName: text(args.monitoringWorkerName) }
                    : {}),
                }
              : {}),
          });
          bumpRefreshVersion();
          frame.postMessage({ jsonrpc: '2.0', id: request.id, result }, '*');
          return;
        }
        // relay.edge_ip.apply
        const curLocale = readAppliedLocale();
        const ip = text(args.ip);
        if (!ip) {
          fail(tPg('pg.frame.edgeIpMissingArg', undefined, curLocale));
          return;
        }
        const ok = await confirm({
          title: tPg('pg.frame.edgeIpConfirmTitle', undefined, curLocale),
          message: (
            <span>
              {tPg('pg.frame.edgeIpConfirmMsgBefore', undefined, curLocale)}{' '}
              <code className="font-mono text-cyan-200">{ip}</code>
              {curLocale === 'zh-CN' ? '。' : '.'}
            </span>
          ),
          detail: tPg('pg.frame.edgeIpConfirmDetail', undefined, curLocale),
          confirmText: tPg('pg.frame.edgeIpConfirmOk', undefined, curLocale),
          tone: 'danger',
        });
        if (!ok) {
          fail(tPg('pg.frame.edgeIpCancelled', undefined, curLocale));
          return;
        }
        const cfg = await fetchNodeConfig();
        if ((cfg.edgeMode ?? 'off') !== 'custom' || !cfg.edgeUrl?.trim()) {
          fail(tPg('pg.frame.edgeIpNeedCustom', undefined, curLocale));
          return;
        }
        const next = updateFromDraft({
          ...configDraft(cfg),
          edgeMode: 'custom',
          edgeConnectIpMode: 'custom',
          edgeConnectIp: ip,
        });
        const updated = await saveNodeConfig(next, cfg.revision);
        bumpRefreshVersion();
        frame.postMessage(
          { jsonrpc: '2.0', id: request.id, result: { ok: true, edgeConnectIp: updated.edgeConnectIp ?? ip } },
          '*',
        );
      } catch (err) {
        fail(errorText(err));
      }
    },
    [confirm, plugin.grantedPermissions],
  );

  /** 发送 `host.ready`（每个 iframe 只发一次），协议版本与插件声明保持一致。 */
  const sendReady = useCallback(
    (mode: 'hello' | 'compat', protocolVersion = 1) => {
      if (readySentRef.current) return;
      readySentRef.current = true;
      protocolRef.current = mode === 'hello' ? protocolVersion : 1;
      if (helloTimerRef.current) {
        clearTimeout(helloTimerRef.current);
        helloTimerRef.current = null;
      }
      setHandshake(mode);
      frameRef.current?.contentWindow?.postMessage(
        {
          jsonrpc: '2.0',
          method: 'host.ready',
          params: { pluginId: plugin.id, protocolVersion },
        },
        '*',
      );
      // 握手完成后再补一次外观与语言：插件此时已经在监听入站方法。
      postTheme();
      postLocale();
    },
    [plugin.id, postTheme, postLocale],
  );

  // 宿主切换深/浅色时同步给插件（否则插件界面会与控制台不一致）。
  useEffect(() => {
    postTheme();
    return subscribeThemeChange(postTheme);
  }, [postTheme]);

  // 宿主切换语言时同步给插件（否则插件界面会与控制台不一致）。
  useEffect(() => {
    postLocale();
    return subscribeLocaleChange(postLocale);
  }, [postLocale]);

  useEffect(() => {
    const onMessage = (event: MessageEvent) => {
      const frame = frameRef.current?.contentWindow;
      // ① 必须来自我们当前创建的这个 iframe，而不是同页面其它窗口/插件。
      if (!frame || event.source !== frame) return;
      // ② sandbox 没有 allow-same-origin ⇒ opaque origin 必须是 "null"。
      //    不接受同源普通页面发来的伪造消息。
      if (event.origin !== 'null') return;
      // ③ 协议 v2 心跳应答：只记数，不转发。
      if (isPluginPong(event.data)) {
        pongCountRef.current += 1;
        pingMissesRef.current = 0;
        return;
      }
      // ④ 握手：插件主动声明自己已就绪，之后才发 `host.ready`。
      const version = pluginHelloProtocol(event.data);
      if (version !== null) {
        sendReady('hello', version);
        return;
      }
      // ⑤ 开窗请求（host.open.viewer/plugin）：来源校验与 host.call 相同，参数再逐项校验。
      const openRequest = pluginOpenRequest(event.data);
      if (openRequest) {
        void handleOpenRequest(openRequest, frame);
        return;
      }
      // ⑥ 只接受形状严格受限的 host.call；其它消息直接丢弃。
      if (!isPluginRpcRequest(event.data)) return;
      // ⑥ 单条请求上限，避免把超大对象塞进控制面（服务端也有同值上限）。
      const bytes = new TextEncoder().encode(JSON.stringify(event.data)).length;
      if (bytes > MAX_INBOUND_BYTES) {
        setBridgeError(tPg('pg.frame.oversizedMsg', undefined, readAppliedLocale()));
        frame.postMessage(rpcErrorResponse(event.data.id, 'request exceeds the 64 KiB limit'), '*');
        return;
      }
      // ⑦ 控制台侧令牌桶：插件无节制刷 host.call 时直接丢弃，不打扰控制面。
      if (!budgetRef.current.tryTake()) {
        setBridgeError(tPg('pg.frame.rateLimitedMsg', undefined, readAppliedLocale()));
        frame.postMessage(rpcErrorResponse(event.data.id, 'host.call rate limit exceeded'), '*');
        return;
      }
      // ⑧ Phase 3：中继配置应用由宿主原生二次确认 + Core 唯一写路径处理。
      if (
        event.data.params.api === 'relay.endpoint.apply' ||
        event.data.params.api === 'relay.edge_ip.apply'
      ) {
        void handleRelayApply(event.data, frame);
        return;
      }
      void forward(event.data, frame);
    };
    window.addEventListener('message', onMessage);
    return () => window.removeEventListener('message', onMessage);
  }, [forward, sendReady, handleOpenRequest, handleRelayApply]);

  // 卸载/切插件时吊销 session：面板关掉后 iframe 不应继续占用服务端会话槽。
  useEffect(() => {
    return () => {
      if (helloTimerRef.current) clearTimeout(helloTimerRef.current);
      if (pingTimerRef.current) clearInterval(pingTimerRef.current);
      void closePluginUiSession(plugin.id, session.session).catch(() => {});
    };
  }, [plugin.id, session.session]);

  // 协议 v2 看门狗：连续 3 次 ping 没有 pong ⇒ 判定界面卡死（可能是插件在死循环），
  // 直接卸载 iframe。浏览器没有 CPU/内存硬配额，这是唯一可靠的「停掉它」手段。
  useEffect(() => {
    if (handshake !== 'hello' || protocolRef.current < 2 || unresponsive) return;
    pingMissesRef.current = 0;
    lastPongCountRef.current = pongCountRef.current;
    const timer = setInterval(() => {
      if (pongCountRef.current === lastPongCountRef.current) {
        pingMissesRef.current += 1;
      } else {
        pingMissesRef.current = 0;
        lastPongCountRef.current = pongCountRef.current;
      }
      if (pingMissesRef.current >= PING_MISS_LIMIT) {
        setUnresponsive(true);
        setBridgeError(tPg('pg.frame.unresponsiveMsg', undefined, readAppliedLocale()));
        return;
      }
      frameRef.current?.contentWindow?.postMessage(
        { jsonrpc: '2.0', method: 'plugin.ping', params: { seq: pongCountRef.current } },
        '*',
      );
    }, PING_INTERVAL_MS);
    pingTimerRef.current = timer;
    return () => {
      clearInterval(timer);
      if (pingTimerRef.current === timer) pingTimerRef.current = null;
    };
  }, [handshake, unresponsive]);

  const handleLoad = () => {
    readySentRef.current = false;
    budgetRef.current = new CallBudget();
    protocolRef.current = 0;
    pongCountRef.current = 0;
    lastPongCountRef.current = 0;
    pingMissesRef.current = 0;
    setUnresponsive(false);
    setHandshake('pending');
    // 先问一句 `plugin.hello`：插件回复后立即发 `host.ready`；
    // 不回复的旧插件在 3 秒后按兼容模式继续（否则它们的 UI 会一直等 ready）。
    frameRef.current?.contentWindow?.postMessage(
      { jsonrpc: '2.0', method: 'plugin.hello', params: { pluginId: plugin.id, protocolVersion: 1 } },
      '*',
    );
    if (helloTimerRef.current) clearTimeout(helloTimerRef.current);
    helloTimerRef.current = setTimeout(() => sendReady('compat'), HELLO_TIMEOUT_MS);
  };

  /** 续期：剩余寿命不足时换一个新 session；失败即按过期处理。 */
  const renew = useCallback(async () => {
    if (renewing || expired) return;
    setRenewing(true);
    try {
      const renewed = await renewPluginUiSession(plugin.id, session.session);
      setExpiresAtMs(renewed.expiresAtMs);
      setBridgeError(null);
    } catch (err) {
      setExpired(true);
      setBridgeError(
        isPluginSessionExpired(err)
          ? tPg('pg.frame.expiredRenewMsg', undefined, readAppliedLocale())
          : tPg('pg.frame.renewFailed', { error: errorText(err) }, readAppliedLocale()),
      );
    } finally {
      setRenewing(false);
    }
  }, [expired, plugin.id, renewing, session.session]);

  useEffect(() => {
    if (expired) return;
    const tick = () => {
      if (expiresAtMs - Date.now() <= RENEW_LEAD_MS) void renew();
    };
    tick();
    const timer = setInterval(tick, RENEW_TICK_MS);
    return () => clearInterval(timer);
  }, [expiresAtMs, expired, renew]);

  const remainingMinutes = Math.max(0, Math.round((expiresAtMs - Date.now()) / 60_000));

  return (
    <div className={fill ? 'flex h-full min-h-0 flex-col gap-3' : 'space-y-3'}>
      {confirmDialog}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2">
          <span className="rounded-md bg-gradient-to-r from-cyan-500/20 to-violet-500/20 px-2 py-0.5 font-mono text-xs font-semibold text-cyan-200 ring-1 ring-inset ring-cyan-500/30">
            {plugin.uiTitle || plugin.name}
          </span>
          <span className="truncate font-mono text-[10px] text-slate-500">{plugin.id}</span>
        </div>
        <button
          type="button"
          onClick={onClose}
          className="inline-flex items-center gap-1 rounded-md border border-slate-700 px-2 py-1 text-xs text-slate-300 hover:bg-slate-800"
        >
          <X aria-hidden="true" className="h-3.5 w-3.5" />
          {tPg('pg.frame.closeUi', undefined, locale)}
        </button>
      </div>

      <div
        className={
          fill
            ? 'relative min-h-0 flex-1 overflow-hidden rounded-lg border border-slate-800 bg-slate-950'
            : 'relative overflow-hidden rounded-lg border border-slate-800 bg-slate-950'
        }
      >
        {unresponsive ? null : (
          <iframe
            ref={frameRef}
            title={tPg('pg.frame.iframeTitle', { name: plugin.name }, locale)}
            src={apiUrl(session.url)}
            // 只给脚本能力：没有 allow-same-origin / forms / popups / top-navigation。
            sandbox="allow-scripts"
            // 显式拒绝所有 Permissions Policy 能力（摄像头、麦克风、地理位置等）。
            allow=""
            referrerPolicy="no-referrer"
            onLoad={handleLoad}
            className={fill ? 'h-full w-full border-0 bg-white' : 'h-[520px] w-full border-0 bg-white'}
          />
        )}
        {expired ? (
          <div className="absolute inset-0 flex flex-col items-center justify-center gap-3 bg-slate-950/90 p-6 text-center">
            <ShieldAlert aria-hidden="true" className="h-6 w-6 text-amber-300" />
            <p className="max-w-md text-xs leading-relaxed text-slate-300">
              {tPg('pg.frame.expiredOverlay', undefined, locale)}
            </p>
            <button
              type="button"
              onClick={onReopen}
              className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/20"
            >
              <RefreshCw aria-hidden="true" className="h-3.5 w-3.5" />
              {locale === 'zh-CN' ? '重新打开' : tPg('pg.frame.reopen', undefined, locale)}
            </button>
          </div>
        ) : unresponsive ? (
          <div className="absolute inset-0 flex flex-col items-center justify-center gap-3 bg-slate-950/95 p-6 text-center">
            <ShieldAlert aria-hidden="true" className="h-6 w-6 text-rose-300" />
            <p className="max-w-md text-xs leading-relaxed text-slate-300">
              {tPg('pg.frame.unresponsiveOverlay', undefined, locale)}
            </p>
            <div className="flex gap-2">
              <button
                type="button"
                onClick={onReopen}
                className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/20"
              >
                <RefreshCw aria-hidden="true" className="h-3.5 w-3.5" />
                {locale === 'zh-CN' ? '重新打开' : tPg('pg.frame.reopen', undefined, locale)}
              </button>
              <button
                type="button"
                onClick={onClose}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
              >
                {tPg('pg.frame.closeUi', undefined, locale)}
              </button>
            </div>
          </div>
        ) : null}
      </div>

      {bridgeError ? (
        <p role="alert" className="rounded-md border border-rose-500/30 bg-rose-500/5 px-3 py-2 text-xs text-rose-200">
          <ShieldAlert aria-hidden="true" className="mr-1.5 inline h-3.5 w-3.5" />
          {bridgeError}
        </p>
      ) : null}

      {handshake === 'compat' ? (
        <p className="rounded-md border border-amber-500/30 bg-amber-500/5 px-3 py-2 text-[11px] text-amber-200">
          {tPg('pg.frame.compatBefore', undefined, locale)}{' '}
          <span className="font-mono">plugin.hello</span>{' '}
          {tPg('pg.frame.compatMid', undefined, locale)}
          <span className="font-mono"> host.ready</span>
          {locale === 'zh-CN' ? '。' : '.'}
        </p>
      ) : null}

      <p className="text-[11px] leading-relaxed text-slate-500">
        {tPg('pg.frame.footerBefore', undefined, locale)}{' '}
        <span className="font-mono">sandbox=&quot;allow-scripts&quot;</span>
        {tPg('pg.frame.footerMid1', undefined, locale)}{' '}
        <span className="font-mono">host.call</span>{' '}
        {tPg('pg.frame.footerMid2', { minutes: remainingMinutes }, locale)}
        {renewing ? tPg('pg.frame.footerRenewing', undefined, locale) : ''}
        {tPg('pg.frame.footerAfter', undefined, locale)}
      </p>
    </div>
  );
}

/** 权限审阅对话框：逐条渲染请求权限，未签名必须额外确认。 */
function PermissionReviewDialog({
  plugin,
  mode,
  busy,
  error,
  onCancel,
  onConfirm,
}: {
  plugin: PluginSummary;
  mode: 'enable' | 'grants';
  busy: boolean;
  error: string | null;
  onCancel: () => void;
  onConfirm: (options: {
    grants: string[];
    allowUnsigned: boolean;
    bootLoad?: boolean;
  }) => void;
}) {
  const { locale } = useI18n();
  const requested = plugin.requestedPermissions;
  const [allowed, setAllowed] = useState<string[]>(requested);
  const [ackUnsigned, setAckUnsigned] = useState(false);
  // 「开机加载」只在已启用插件（grants 模式）里可调：未启用时配置没有意义，
  // 开关本身也在启用后才生效。
  const bootLoadConfigurable = mode === 'grants' && plugin.bootLoadSupported === true;
  const [bootLoad, setBootLoad] = useState(plugin.bootLoadEnabled !== false);
  const unsigned = plugin.trust !== 'signed';
  const allAllowed = requested.every((key) => allowed.includes(key));
  // 授权是全量或无：少勾一项后端会直接拒绝，所以这里也不允许提交半套。
  const canConfirm = allAllowed && (!unsigned || ackUnsigned) && !busy;

  const toggle = (key: string) => {
    setAllowed((prev) => (prev.includes(key) ? prev.filter((item) => item !== key) : [...prev, key]));
  };

  return (
    <Modal
      open
      onClose={onCancel}
      title={mode === 'grants' ? tPg('pg.review.titleGrants', undefined, locale) : tPg('pg.review.titleEnable', undefined, locale)}
      description={`${plugin.uiTitle || plugin.name} v${plugin.version} · ${plugin.id}`}
      icon={ShieldCheck}
      size="lg"
      footer={
        <div className="flex flex-wrap items-center justify-end gap-2">
          <button
            type="button"
            onClick={onCancel}
            className="rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
          >
            {tPg('pg.review.cancel', undefined, locale)}
          </button>
          <button
            type="button"
            onClick={() =>
              onConfirm({
                grants: requested,
                allowUnsigned: unsigned && ackUnsigned,
                bootLoad: bootLoadConfigurable ? bootLoad : undefined,
              })
            }
            disabled={!canConfirm}
            className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/20 disabled:cursor-not-allowed disabled:opacity-40"
          >
            {busy ? (
              <Loader2 aria-hidden="true" className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Power aria-hidden="true" className="h-3.5 w-3.5" />
            )}
            {mode === 'grants' ? tPg('pg.review.confirmGrants', undefined, locale) : tPg('pg.review.confirmEnable', undefined, locale)}
          </button>
        </div>
      }
    >
      <div className="space-y-3">
        {unsigned ? (
          <div className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs leading-relaxed text-amber-200">
            <p className="flex items-center gap-1.5 font-medium">
              <ShieldAlert aria-hidden="true" className="h-3.5 w-3.5" />
              {tPg('pg.review.unsignedTitle', undefined, locale)}
            </p>
            <p className="mt-1 text-amber-200/80">
              {tPg('pg.review.unsignedDesc', undefined, locale)}
            </p>
            <label className="mt-2 flex items-start gap-2 text-[11px] text-amber-100">
              <input
                type="checkbox"
                checked={ackUnsigned}
                onChange={(event) => setAckUnsigned(event.target.checked)}
                className="mt-0.5 h-3.5 w-3.5 accent-amber-400"
              />
              {mode === 'grants'
                ? tPg('pg.review.unsignedAckGrants', undefined, locale)
                : tPg('pg.review.unsignedAckEnable', undefined, locale)}
            </label>
          </div>
        ) : (
          <p className="rounded-md border border-emerald-500/30 bg-emerald-500/5 px-3 py-2 text-xs text-emerald-200">
            <ShieldCheck aria-hidden="true" className="mr-1.5 inline h-3.5 w-3.5" />
            {tPg('pg.review.signed', undefined, locale)}
            {plugin.signatureKeyId ? (
              <> (<span className="font-mono">key id {plugin.signatureKeyId}</span>)</>
            ) : null}
            {locale === 'zh-CN' ? '。' : '.'}
          </p>
        )}

        <div>
          <p className="text-[10px] uppercase tracking-wider text-slate-500">
            {tPg('pg.review.requestedCount', { count: requested.length }, locale)}
          </p>
          {requested.length === 0 ? (
            <p className="mt-1 text-xs text-slate-500">{tPg('pg.review.noPermissions', undefined, locale)}</p>
          ) : (
            <ul className="mt-2 space-y-2">
              {requested.map((key) => {
                const info = pluginPermissionInfo(key);
                const checked = allowed.includes(key);
                return (
                  <li
                    key={key}
                    className="rounded-md border border-slate-800 bg-slate-950/60 p-2.5"
                  >
                    <label className="flex items-start gap-2">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggle(key)}
                        className="mt-0.5 h-3.5 w-3.5 accent-cyan-400"
                      />
                      <span className="min-w-0">
                        <span className="flex flex-wrap items-center gap-1.5">
                          <span className="text-xs font-medium text-slate-100">{info.label}</span>
                          <span
                            className={`rounded border px-1 py-0.5 text-[10px] ${RISK_STYLE[info.risk]}`}
                          >
                            {tPg(RISK_LABEL[info.risk], undefined, locale)}
                          </span>
                          <span className="font-mono text-[10px] text-slate-500">{key}</span>
                        </span>
                        <span className="mt-0.5 block text-[11px] leading-relaxed text-slate-400">
                          {info.detail}
                        </span>
                      </span>
                    </label>
                  </li>
                );
              })}
            </ul>
          )}
          {requested.length > 0 && !allAllowed ? (
            <p className="mt-2 rounded-md border border-amber-500/30 bg-amber-500/5 px-2.5 py-2 text-[11px] text-amber-200">
              {locale === 'zh-CN'
                ? 'MobiHop 的插件授权是全量或无：要么允许全部申请权限，要么不启用。少勾的项无法部分授权。'
                : tPg('pg.review.allOrNothing', undefined, locale)}
            </p>
          ) : null}
        </div>

        {bootLoadConfigurable ? (
          <div>
            <p className="text-[10px] uppercase tracking-wider text-slate-500">
              {tPg('pg.review.bootSection', undefined, locale)}
            </p>
            <label className="mt-2 flex cursor-pointer items-start gap-2 rounded-md border border-slate-800 bg-slate-950/60 p-2.5">
              <input
                type="checkbox"
                aria-label={locale === 'zh-CN' ? '开机加载' : tPg('pg.review.bootLabel', undefined, locale)}
                checked={bootLoad}
                disabled={busy}
                onChange={(event) => setBootLoad(event.target.checked)}
                className="mt-0.5 h-3.5 w-3.5 accent-cyan-400 disabled:opacity-40"
              />
              <span className="min-w-0">
                <span className="text-xs font-medium text-slate-100">
                  {tPg('pg.review.bootLabel', undefined, locale)}
                </span>
                <span className="mt-0.5 block text-[11px] leading-relaxed text-slate-400">
                  {bootLoad
                    ? tPg('pg.review.bootOnDesc', undefined, locale)
                    : tPg('pg.review.bootOffDesc', undefined, locale)}
                </span>
              </span>
            </label>
          </div>
        ) : null}

        {error ? (
          <p role="alert" className="rounded-md border border-rose-500/30 bg-rose-500/5 px-3 py-2 text-xs text-rose-200">
            {error}
          </p>
        ) : null}
      </div>
    </Modal>
  );
}

/** 目录选择器：React 没有 `webkitdirectory` 类型，挂载后再设置属性。 */
function DirectoryInput({
  disabled,
  onSelect,
}: {
  disabled?: boolean;
  onSelect: (files: File[]) => void;
}) {
  const ref = useRef<HTMLInputElement>(null);
  useEffect(() => {
    const input = ref.current;
    if (!input) return;
    input.setAttribute('webkitdirectory', '');
    input.setAttribute('directory', '');
  }, []);
  return (
    <input
      ref={ref}
      type="file"
      multiple
      disabled={disabled}
      onChange={(event) => onSelect(Array.from(event.target.files ?? []))}
      className="block w-full cursor-pointer rounded-md border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-300 file:mr-2 file:rounded file:border-0 file:bg-slate-800 file:px-2 file:py-1 file:text-xs file:text-slate-200"
    />
  );
}

/** 多文件选择器（Android WebView 禁用目录选择器时逐个多选包内文件）。 */
function FileUploadInput({
  disabled,
  onSelect,
}: {
  disabled?: boolean;
  onSelect: (files: File[]) => void;
}) {
  return (
    <input
      type="file"
      multiple
      disabled={disabled}
      onChange={(event) => onSelect(Array.from(event.target.files ?? []))}
      className="block w-full cursor-pointer rounded-md border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-300 file:mr-2 file:rounded file:border-0 file:bg-slate-800 file:px-2 file:py-1 file:text-xs file:text-slate-200"
    />
  );
}

/** 安装 / 升级对话框：本机绝对路径或上传整个插件目录。 */
function InstallDialog({
  target,
  isAndroid = false,
  busy,
  error,
  onCancel,
  onSubmit,
}: {
  target: PluginSummary | null;
  isAndroid?: boolean;
  busy: boolean;
  error: string | null;
  onCancel: () => void;
  onSubmit: (source: PluginSource) => void;
}) {
  const { locale } = useI18n();
  const [mode, setMode] = useState<'path' | 'upload'>(() => (isAndroid ? 'upload' : 'path'));
  const [useFolderPicker, setUseFolderPicker] = useState(!isAndroid);
  const [path, setPath] = useState('');
  const [files, setFiles] = useState<PluginUploadFile[] | null>(null);
  const [reading, setReading] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);

  const pickFiles = async (picked: File[]) => {
    if (picked.length === 0) {
      setFiles(null);
      return;
    }
    setReading(true);
    setLocalError(null);
    try {
      setFiles(await packageFilesFromPicker(picked));
    } catch (err) {
      setFiles(null);
      setLocalError(errorText(err));
    } finally {
      setReading(false);
    }
  };

  const canSubmit =
    !busy &&
    !reading &&
    (mode === 'path' ? path.trim().length > 0 : (files?.length ?? 0) > 0);

  return (
    <Modal
      open
      onClose={onCancel}
      title={
        target
          ? tPg('pg.install.titleUpgrade', { name: target.name }, locale)
          : tPg('pg.install.titleInstall', undefined, locale)
      }
      description={
        target
          ? tPg('pg.install.descUpgrade', { id: target.id, version: target.version }, locale)
          : tPg('pg.install.descInstall', undefined, locale)
      }
      icon={target ? Upload : Download}
      size="md"
      footer={
        <div className="flex flex-wrap items-center justify-end gap-2">
          <button
            type="button"
            onClick={onCancel}
            className="rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
          >
            {tPg('pg.install.cancel', undefined, locale)}
          </button>
          <button
            type="button"
            onClick={() =>
              onSubmit(mode === 'path' ? { path: path.trim() } : { files: files ?? [] })
            }
            disabled={!canSubmit}
            className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/20 disabled:cursor-not-allowed disabled:opacity-40"
          >
            {busy ? (
              <Loader2 aria-hidden="true" className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Upload aria-hidden="true" className="h-3.5 w-3.5" />
            )}
            {target
              ? tPg('pg.install.submitUpgrade', undefined, locale)
              : tPg('pg.install.submitInstall', undefined, locale)}
          </button>
        </div>
      }
    >
      <div className="space-y-3">
        {!isAndroid ? (
          <div className="inline-flex rounded-md border border-slate-700 p-0.5">
            {(['path', 'upload'] as const).map((item) => (
              <button
                key={item}
                type="button"
                onClick={() => setMode(item)}
                className={`rounded px-2.5 py-1 text-xs ${
                  mode === item ? 'bg-slate-800 text-slate-100' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {item === 'path'
                  ? tPg('pg.install.modePath', undefined, locale)
                  : tPg('pg.install.modeUpload', undefined, locale)}
              </button>
            ))}
          </div>
        ) : null}

        {mode === 'path' && !isAndroid ? (
          <label className="block text-xs text-slate-400">
            {tPg('pg.install.pathLabelBefore', undefined, locale)}{' '}
            <span className="font-mono">mhop-plugin.toml</span>
            {locale === 'zh-CN' ? '）' : ')'}
            <input
              type="text"
              value={path}
              onChange={(event) => setPath(event.target.value)}
              placeholder="E:\\Projects\\MobiHop\\examples\\plugins\\hello-ui"
              className="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-2 py-1.5 font-mono text-xs text-slate-200 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none"
            />
            <span className="mt-1 block text-[11px] text-slate-500">
              {tPg('pg.install.pathHint', undefined, locale)}
            </span>
          </label>
        ) : (
          <div className="space-y-2 text-xs text-slate-400">
            <p>
              {isAndroid
                ? tPg('pg.install.uploadAndroid', undefined, locale)
                : tPg('pg.install.uploadDesktop', undefined, locale)}
            </p>
            {useFolderPicker ? (
              <DirectoryInput disabled={busy || reading} onSelect={(picked) => void pickFiles(picked)} />
            ) : (
              <FileUploadInput disabled={busy || reading} onSelect={(picked) => void pickFiles(picked)} />
            )}
            {isAndroid ? (
              <button
                type="button"
                onClick={() => setUseFolderPicker((prev) => !prev)}
                className="text-[11px] text-cyan-300 underline hover:text-cyan-200"
              >
                {useFolderPicker
                  ? tPg('pg.install.useMultiFile', undefined, locale)
                  : tPg('pg.install.useFolder', undefined, locale)}
              </button>
            ) : null}
            {reading ? (
              <p className="text-[11px] text-slate-500">{tPg('pg.install.reading', undefined, locale)}</p>
            ) : files ? (
              <p className="text-[11px] text-slate-500">
                {tPg(
                  'pg.install.selectedFiles',
                  {
                    count: files.length,
                    preview: files.slice(0, 4).map((file) => file.path).join(locale === 'zh-CN' ? '、' : ', '),
                    more: files.length > 4 ? ' …' : '',
                  },
                  locale,
                )}
              </p>
            ) : null}
          </div>
        )}

        {localError || error ? (
          <p role="alert" className="rounded-md border border-rose-500/30 bg-rose-500/5 px-3 py-2 text-xs text-rose-200">
            {localError ?? error}
          </p>
        ) : null}
      </div>
    </Modal>
  );
}

/** 官方插件市场索引（与后端 DEFAULT_MARKET_INDEX_URL 保持一致）。 */
const MARKET_DEFAULT_INDEX_URL =
  'https://raw.githubusercontent.com/xmwengxing/mobihop-plugins/main/index.json';

const MARKET_CATEGORIES = [
  'productivity',
  'file-transfer',
  'remote-access',
  'networking',
  'developer-tools',
  'media',
  'security',
  'other',
] as const;

type MarketCategory = (typeof MARKET_CATEGORIES)[number];

const MARKET_CATEGORY_KEYS: Record<MarketCategory, Parameters<typeof tPg>[0]> = {
  productivity: 'pg.market.cat.productivity',
  'file-transfer': 'pg.market.cat.file-transfer',
  'remote-access': 'pg.market.cat.remote-access',
  networking: 'pg.market.cat.networking',
  'developer-tools': 'pg.market.cat.developer-tools',
  media: 'pg.market.cat.media',
  security: 'pg.market.cat.security',
  other: 'pg.market.cat.other',
};

/** 插件扩展中心视图。 */
/** `获取插件` 页签：安装包内置目录 + 双语插件市场模块（索引发现 / npm 直装预览）+ 严格签名安装。 */
function PluginMarketPanel({
  builtin,
  onInstalled,
}: {
  builtin: PluginCatalogItem[];
  onInstalled: (message: string) => void;
}) {
  const { locale } = useI18n();
  const listSep = locale === 'zh-CN' ? '、' : ', ';
  const [confirm, confirmDialog] = useConfirm();
  const [sourceUrl, setSourceUrl] = useState(
    () => localStorage.getItem('mobihop.pluginIndexSource') || MARKET_DEFAULT_INDEX_URL,
  );
  const [catalog, setCatalog] = useState<PluginIndexResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [builtinBusy, setBuiltinBusy] = useState<string | null>(null);
  const [marketQuery, setMarketQuery] = useState('');
  const [marketCategory, setMarketCategory] = useState('all');
  const [marketSource, setMarketSource] = useState<'all' | 'official' | 'community'>('all');
  const [npmSpec, setNpmSpec] = useState('');
  const [npmRegistry, setNpmRegistry] = useState('');
  const [preview, setPreview] = useState<PluginNpmPreview | null>(null);
  const [previewBusy, setPreviewBusy] = useState(false);
  const [npmBusy, setNpmBusy] = useState(false);

  const categoryLabel = (category?: string | null) =>
    category && (MARKET_CATEGORIES as readonly string[]).includes(category)
      ? tPg(MARKET_CATEGORY_KEYS[category as MarketCategory], undefined, locale)
      : (category ?? '');

  const entryDescription = (entry: PluginIndexEntry) => {
    const localized = locale === 'en-US' ? entry.descriptionI18n?.en : entry.descriptionI18n?.['zh-CN'];
    return localized?.trim() || entry.description;
  };

  const trustLabel = (trust: string) => {
    switch (trust) {
      case 'signed':
        return tPg('pg.market.npmTrustSigned', undefined, locale);
      case 'unsigned':
        return tPg('pg.market.npmTrustUnsigned', undefined, locale);
      case 'untrusted-key':
        return tPg('pg.market.npmTrustUntrustedKey', undefined, locale);
      case 'revoked':
        return tPg('pg.market.npmTrustRevoked', undefined, locale);
      default:
        return tPg('pg.market.npmTrustInvalid', undefined, locale);
    }
  };

  const actionLabel = (action: PluginNpmPreview['action']) => {
    switch (action) {
      case 'upgrade':
        return tPg('pg.market.npmActionUpgrade', undefined, locale);
      case 'current':
        return tPg('pg.market.npmActionCurrent', undefined, locale);
      case 'downgrade':
        return tPg('pg.market.npmActionDowngrade', undefined, locale);
      default:
        return tPg('pg.market.npmActionInstall', undefined, locale);
    }
  };

  const installBuiltin = async (entry: PluginCatalogItem) => {
    setBuiltinBusy(entry.id);
    setError(null);
    try {
      const result = await installBundledPlugin(entry.id);
      onInstalled(
        tPg('pg.market.builtinInstalled', { name: result.plugin.name, version: result.plugin.version }, locale),
      );
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBuiltinBusy(null);
    }
  };

  const load = async () => {
    const source = sourceUrl.trim();
    if (!source) {
      setError(tPg('pg.market.indexUrlRequired', undefined, locale));
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const result = await fetchPluginIndex(source);
      setCatalog(result);
      localStorage.setItem('mobihop.pluginIndexSource', source);
    } catch (err) {
      setError(errorText(err));
      setCatalog(null);
    } finally {
      setLoading(false);
    }
  };

  const installBundle = async (entry: PluginIndexEntry) => {
    if (!catalog) return;
    const key = `${entry.id}@${entry.version}`;
    const permissionLabels = entry.permissions
      .map((perm) => pluginPermissionInfo(perm).label)
      .join(listSep);
    const ok = await confirm({
      title: entry.action === 'upgrade'
        ? tPg('pg.market.btnTitleUpgrade', undefined, locale)
        : tPg('pg.market.btnTitleInstall', undefined, locale),
      message: `${entry.name} v${entry.version}`,
      detail: tPg(
        'pg.market.npmConfirmBody',
        {
          id: entry.id,
          keyId: entry.signatureKeyId || tPg('pg.market.unsignedBadge', undefined, locale),
          perms: permissionLabels || tPg('pg.market.permissionsNone', undefined, locale),
        },
        locale,
      ),
      confirmText: entry.action === 'upgrade'
        ? tPg('pg.market.actionUpgrade', undefined, locale)
        : tPg('pg.market.actionInstall', undefined, locale),
      tone: 'primary',
    });
    if (!ok) return;
    setBusy(key);
    setError(null);
    try {
      const result = await installPluginFromIndex({
        sourceUrl: catalog.source,
        pluginId: entry.id,
        version: entry.version,
        expectedPackageSha256: entry.packageSha256,
      });
      const trust =
        result.plugin.trust === 'signed'
          ? tPg('pg.market.trustVerified', undefined, locale)
          : tPg('pg.market.trustUnsigned', undefined, locale);
      onInstalled(
        tPg('pg.market.indexInstalled', { name: result.plugin.name, version: result.plugin.version, trust }, locale),
      );
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(null);
    }
  };

  /** 只解析与预览，不写磁盘；安装按钮必须携带预览时的 integrity 防 TOCTOU。 */
  const resolveNpm = async (rawSpec: string, registryOverride?: string) => {
    const spec = rawSpec.trim();
    if (!spec) {
      setError(tPg('pg.market.npmSpecRequired', undefined, locale));
      return;
    }
    setPreviewBusy(true);
    setError(null);
    setPreview(null);
    try {
      const registry = (registryOverride ?? npmRegistry).trim();
      const result = await resolveNpmPlugin(spec, registry || undefined);
      setPreview(result);
    } catch (err) {
      setError(errorText(err));
    } finally {
      setPreviewBusy(false);
    }
  };

  const installNpm = async () => {
    const current = preview;
    if (!current) return;
    const permissionLabels = current.permissions
      .map((perm) => pluginPermissionInfo(perm).label)
      .join(listSep);
    const ok = await confirm({
      title: tPg(
        'pg.market.npmConfirmTitle',
        { name: current.name, version: current.version },
        locale,
      ),
      message: `${current.id} · npm:${current.package}@${current.version}`,
      detail: tPg(
        'pg.market.npmConfirmBody',
        {
          id: current.id,
          keyId: current.signatureKeyId || tPg('pg.market.unsignedBadge', undefined, locale),
          perms: permissionLabels || tPg('pg.market.permissionsNone', undefined, locale),
        },
        locale,
      ),
      confirmText: tPg('pg.market.npmConfirmOk', undefined, locale),
      tone: 'primary',
    });
    if (!ok) return;
    setNpmBusy(true);
    setError(null);
    try {
      const result = await installPluginFromNpm({
        spec: current.spec,
        registry: current.registry || undefined,
        expectedIntegrity: current.integrity,
      });
      setPreview(null);
      onInstalled(
        tPg('pg.market.npmInstalled', { name: result.plugin.name, version: result.plugin.version }, locale),
      );
    } catch (err) {
      setError(errorText(err));
    } finally {
      setNpmBusy(false);
    }
  };

  const plugins = catalog?.plugins ?? [];
  const filteredPlugins = plugins.filter((entry) => {
    const description = entryDescription(entry);
    const haystack = [
      entry.id,
      entry.name,
      description,
      entry.publisher,
      entry.npm?.package ?? '',
      ...entry.tags,
      ...entry.permissions,
    ]
      .join(' ')
      .toLowerCase();
    const query = marketQuery.trim().toLowerCase();
    if (query && !haystack.includes(query)) return false;
    if (marketCategory !== 'all' && entry.category !== marketCategory) return false;
    if (marketSource === 'official' && !entry.official) return false;
    if (marketSource === 'community' && entry.official) return false;
    return true;
  });
  const previewReady = Boolean(
    preview &&
      preview.trust === 'signed' &&
      preview.platformSupported &&
      preview.compatible &&
      (preview.action === 'install' || preview.action === 'upgrade'),
  );

  const previewCard = preview ? (
    <div
      data-plugin-npm-preview={preview.id}
      className="mt-3 rounded-lg border border-cyan-500/30 bg-cyan-500/5 p-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 className="text-xs font-semibold text-slate-100">{tPg('pg.market.npmPreviewTitle', undefined, locale)}</h4>
        <span className="font-mono text-[10px] text-slate-400">
          {preview.package}@{preview.version}
        </span>
      </div>
      <dl className="mt-2 grid grid-cols-[auto,minmax(0,1fr)] gap-x-3 gap-y-1 text-[11px]">
        <dt className="text-slate-500">{tPg('pg.market.npmPackage', undefined, locale)}</dt>
        <dd className="break-all font-mono text-slate-300">{preview.package}@{preview.version}</dd>
        <dt className="text-slate-500">{tPg('pg.market.npmIntegrity', undefined, locale)}</dt>
        <dd className="break-all font-mono text-emerald-200/90">{preview.integrity}</dd>
        <dt className="text-slate-500">{tPg('pg.market.npmSignature', undefined, locale)}</dt>
        <dd className="break-all font-mono text-slate-300">{preview.signatureKeyId || tPg('pg.market.unsignedBadge', undefined, locale)}</dd>
        <dt className="text-slate-500">{tPg('pg.market.npmTrust', undefined, locale)}</dt>
        <dd className={preview.trust === 'signed' ? 'text-emerald-300' : 'text-amber-200'}>
          {trustLabel(preview.trust)}
          {preview.trustDetail ? <span className="ml-1 text-slate-500">({preview.trustDetail})</span> : null}
        </dd>
        <dt className="text-slate-500">{tPg('pg.market.npmActions', undefined, locale)}</dt>
        <dd className="text-slate-300">{actionLabel(preview.action)}</dd>
        <dt className="text-slate-500">{tPg('pg.market.npmPlatform', undefined, locale)}</dt>
        <dd className={preview.platformSupported ? 'text-slate-300' : 'text-amber-200'}>
          {tPg(
            preview.platformSupported ? 'pg.market.npmPlatformSupported' : 'pg.market.npmPlatformUnsupported',
            {
              current: preview.currentPlatform,
              platforms: preview.platforms.join(listSep) || tPg('pg.market.permissionsNone', undefined, locale),
            },
            locale,
          )}
        </dd>
        <dt className="text-slate-500">MobiHop</dt>
        <dd className={preview.compatible ? 'text-slate-300' : 'text-amber-200'}>
          {preview.compatible
            ? tPg('pg.market.npmCompatible', undefined, locale)
            : tPg('pg.market.npmIncompatible', { version: preview.minMobihopVersion || '?' }, locale)}
        </dd>
        <dt className="text-slate-500">{tPg('pg.market.requestedPerms', { list: '' }, locale).replace(/[:：]\s*$/, '')}</dt>
        <dd className="break-words text-slate-300">
          {preview.permissions.length
            ? preview.permissions.map((perm) => pluginPermissionInfo(perm).label).join(listSep)
            : tPg('pg.market.noExtraPerms', undefined, locale)}
        </dd>
      </dl>
      {preview.description ? (
        <p className="mt-2 text-[11px] leading-relaxed text-slate-400">{preview.description}</p>
      ) : null}
      {preview.platformPackages.length > 0 ? (
        <p className="mt-2 break-all font-mono text-[10px] text-slate-500">
          {tPg('pg.market.npmPlatformPackages', { count: preview.platformPackages.length }, locale)}:{' '}
          {preview.platformPackages.map((pkg) => `${pkg.package}@${pkg.version}`).join(' · ')}
        </p>
      ) : null}
      {preview.trust === 'untrusted-key' && preview.signatureKeyId ? (
        <p className="mt-2 rounded-md border border-amber-500/30 bg-amber-500/5 px-2 py-1 text-[11px] leading-relaxed text-amber-200">
          {tPg('pg.market.npmTrustGuidance', { keyId: preview.signatureKeyId }, locale)}
        </p>
      ) : null}
      {!previewReady ? (
        <p className="mt-2 text-[11px] leading-relaxed text-amber-200">
          {tPg('pg.market.npmInstallBlocked', undefined, locale)}
        </p>
      ) : null}
      <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
        <span className="break-all font-mono text-[10px] text-slate-500">{preview.spec}</span>
        <button
          type="button"
          onClick={() => void installNpm()}
          disabled={!previewReady || npmBusy || previewBusy}
          className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-1.5 text-xs font-medium text-emerald-200 hover:bg-emerald-500/20 disabled:cursor-not-allowed disabled:opacity-40"
        >
          {npmBusy ? (
            <Loader2 aria-hidden="true" className="h-3.5 w-3.5 animate-spin" />
          ) : (
            <Download aria-hidden="true" className="h-3.5 w-3.5" />
          )}
          {tPg('pg.market.npmConfirmOk', undefined, locale)}
        </button>
      </div>
    </div>
  ) : null;

  return (
    <div className="space-y-3">
      {/* 安装包内置插件：展示与安装只在完整控制台；安装后仍需在「已安装」审阅权限。 */}
      <div className="rounded-lg border border-slate-700 bg-slate-900/40 p-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-xs font-semibold text-slate-100">{tPg('pg.market.builtinTitle', undefined, locale)}</h3>
          <span className="text-[11px] text-slate-500">
            {tPg('pg.market.builtinCount', { count: builtin.length }, locale)}
          </span>
        </div>
        {builtin.length === 0 ? (
          <p className="mt-2 text-[11px] leading-relaxed text-slate-500">
            {tPg('pg.market.builtinEmpty', undefined, locale)}
          </p>
        ) : (
          <ul className="mt-3 space-y-2">
            {builtin.map((entry) => {
              const canInstall = entry.action === 'install' || entry.action === 'upgrade';
              const isBusy = builtinBusy === entry.id;
              return (
                <li
                  key={entry.id}
                  data-builtin-plugin-id={entry.id}
                  className="rounded-md border border-slate-800 bg-slate-950/60 p-3"
                >
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-sm font-medium text-slate-100">{entry.name}</span>
                        <span className="rounded border border-slate-700 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                          v{entry.version}
                        </span>
                        <span className="rounded border border-cyan-500/40 bg-cyan-500/10 px-1.5 py-0.5 text-[10px] text-cyan-200">
                          {tPg('pg.market.officialBadge', undefined, locale)}
                        </span>
                        {entry.unsigned ? (
                          <span className="rounded border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 text-[10px] text-amber-200">
                            {tPg('pg.market.unsignedBadge', undefined, locale)}
                          </span>
                        ) : entry.signatureKeyId ? (
                          <span
                            className="rounded border border-emerald-500/40 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] text-emerald-200"
                            title={tPg('pg.market.sigTitle', { keyId: entry.signatureKeyId }, locale)}
                          >
                            {tPg('pg.market.sigBadge', { keyId: entry.signatureKeyId }, locale)}
                          </span>
                        ) : null}
                      </div>
                      <p className="mt-1 break-all font-mono text-[10px] text-slate-500">
                        {entry.id} · {entry.runtime} · {entry.platforms.join(' / ')}
                      </p>
                      {entry.description ? (
                        <p className="mt-1 text-[11px] leading-relaxed text-slate-400">
                          {entry.description}
                        </p>
                      ) : null}
                      <p className="mt-1 break-words text-[11px] text-slate-500">
                        {tPg(
                          'pg.market.permissions',
                          {
                            list: entry.permissions.length
                              ? entry.permissions.join(listSep)
                              : tPg('pg.market.permissionsNone', undefined, locale),
                          },
                          locale,
                        )}
                        {entry.packageSizeBytes ? ` · ${Math.max(1, Math.round(entry.packageSizeBytes / 1024 / 1024))} MB` : ''}
                      </p>
                      {entry.signatureKeyId ? (
                        <p className="mt-1 rounded-md border border-emerald-500/20 bg-emerald-500/5 px-2 py-1 text-[11px] leading-relaxed text-emerald-200/90">
                          {locale === 'zh-CN' ? '首装请核对签名指纹' : tPg('pg.market.firstInstallBefore', undefined, locale)}{' '}
                          <span className="font-mono">{entry.signatureKeyId}</span>
                          {tPg('pg.market.firstInstallMid', undefined, locale)}
                          <span className="font-mono">mobihop plugin trust add</span>
                          {tPg('pg.market.firstInstallAfter', undefined, locale)}
                        </p>
                      ) : null}
                      {!entry.platformSupported ? (
                        <p className="mt-1 text-[11px] text-amber-200">
                          {tPg(
                            'pg.market.platformUnsupported',
                            {
                              platform: entry.platform,
                              platforms: entry.platforms.join(listSep) || tPg('pg.market.permissionsNone', undefined, locale),
                            },
                            locale,
                          )}
                        </p>
                      ) : null}
                    </div>
                    <div className="flex shrink-0 items-center gap-1.5">
                      {entry.action === 'current' ? (
                        <span className="text-[11px] text-slate-500">
                          {tPg('pg.market.installedVersion', { version: entry.installedVersion }, locale)}
                        </span>
                      ) : (
                        <button
                          type="button"
                          onClick={() => void installBuiltin(entry)}
                          disabled={!canInstall || isBusy}
                          title={
                            entry.action === 'unsupported'
                              ? tPg('pg.market.btnTitleUnsupported', undefined, locale)
                              : entry.action === 'downgrade'
                                ? tPg('pg.market.btnTitleDowngrade', undefined, locale)
                                : entry.action === 'upgrade'
                                  ? tPg('pg.market.btnTitleUpgrade', undefined, locale)
                                  : tPg('pg.market.btnTitleInstall', undefined, locale)
                          }
                          className="inline-flex items-center gap-1 rounded-md border border-cyan-500/40 bg-cyan-500/10 px-2.5 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/20 disabled:cursor-not-allowed disabled:opacity-40"
                        >
                          {isBusy ? (
                            <Loader2 aria-hidden="true" className="h-3.5 w-3.5 animate-spin" />
                          ) : (
                            <Download aria-hidden="true" className="h-3.5 w-3.5" />
                          )}
                          {entry.action === 'upgrade'
                            ? tPg('pg.market.actionUpgrade', undefined, locale)
                            : entry.action === 'unsupported'
                              ? tPg('pg.market.actionPlatformUnsupported', undefined, locale)
                              : entry.action === 'downgrade'
                                ? tPg('pg.market.btnTitleDowngrade', undefined, locale)
                                : tPg('pg.market.actionInstall', undefined, locale)}
                        </button>
                      )}
                    </div>
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </div>

      {/* npm 直装：先解析预览（完整性/签名/权限/平台），确认后才安装；严格验签且无未签名旁路。 */}
      <div className="rounded-lg border border-slate-700 bg-slate-900/40 p-3">
        <h3 className="text-xs font-semibold text-slate-100">{tPg('pg.market.npmTitle', undefined, locale)}</h3>
        <p className="mt-1 text-[11px] leading-relaxed text-slate-500">
          {tPg('pg.market.npmHint', undefined, locale)}
        </p>
        <div className="mt-2 grid gap-2 sm:grid-cols-2">
          <div>
            <label className="text-[11px] text-slate-400" htmlFor="plugin-npm-spec">
              {tPg('pg.market.npmSpecLabel', undefined, locale)}
            </label>
            <input
              id="plugin-npm-spec"
              type="text"
              value={npmSpec}
              onChange={(event) => setNpmSpec(event.target.value)}
              placeholder={tPg('pg.market.npmSpecPlaceholder', undefined, locale)}
              spellCheck={false}
              className="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-200 outline-none focus:border-cyan-500/60"
            />
          </div>
          <div>
            <label className="text-[11px] text-slate-400" htmlFor="plugin-npm-registry">
              {tPg('pg.market.npmRegistryLabel', undefined, locale)}
            </label>
            <input
              id="plugin-npm-registry"
              type="text"
              value={npmRegistry}
              onChange={(event) => setNpmRegistry(event.target.value)}
              placeholder={tPg('pg.market.npmRegistryPlaceholder', undefined, locale)}
              spellCheck={false}
              className="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-200 outline-none focus:border-cyan-500/60"
            />
          </div>
        </div>
        <div className="mt-2 flex justify-end">
          <button
            type="button"
            onClick={() => void resolveNpm(npmSpec)}
            disabled={previewBusy || npmBusy}
            className="inline-flex items-center justify-center gap-1.5 rounded-md border border-cyan-500/40 bg-cyan-500/10 px-3 py-2 text-xs font-medium text-cyan-200 hover:bg-cyan-500/20 disabled:opacity-50"
          >
            {previewBusy ? (
              <Loader2 aria-hidden="true" className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Search aria-hidden="true" className="h-3.5 w-3.5" />
            )}
            {tPg('pg.market.npmResolve', undefined, locale)}
          </button>
        </div>
        {previewCard}
      </div>

      {/* 插件市场：索引发现 + 搜索/分类/来源筛选 + bundle/npm 安装。 */}
      <div className="rounded-lg border border-slate-700 bg-slate-900/40 p-3">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div>
            <h3 className="text-xs font-semibold text-slate-100">{tPg('pg.market.marketTitle', undefined, locale)}</h3>
            <p className="mt-1 max-w-3xl text-[11px] leading-relaxed text-slate-500">
              {tPg('pg.market.marketHint', undefined, locale)}
            </p>
          </div>
          {catalog ? (
            <span className="text-[11px] text-slate-500">
              {tPg('pg.market.marketCount', { shown: filteredPlugins.length, total: plugins.length }, locale)}
            </span>
          ) : null}
        </div>
        <label className="mt-3 block text-xs font-medium text-slate-300" htmlFor="plugin-index-url">
          {tPg('pg.market.indexUrlLabel', undefined, locale)}
        </label>
        <div className="mt-2 flex flex-col gap-2 sm:flex-row">
          <input
            id="plugin-index-url"
            type="url"
            value={sourceUrl}
            onChange={(event) => setSourceUrl(event.target.value)}
            placeholder={MARKET_DEFAULT_INDEX_URL}
            spellCheck={false}
            className="min-w-0 flex-1 rounded-md border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-200 outline-none focus:border-cyan-500/60"
          />
          <button
            type="button"
            onClick={() => void load()}
            disabled={loading}
            className="inline-flex items-center justify-center gap-1.5 rounded-md border border-cyan-500/40 bg-cyan-500/10 px-3 py-2 text-xs font-medium text-cyan-200 hover:bg-cyan-500/20 disabled:opacity-50"
          >
            {loading ? (
              <Loader2 aria-hidden="true" className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Globe2 aria-hidden="true" className="h-3.5 w-3.5" />
            )}
            {tPg('pg.market.loadIndex', undefined, locale)}
          </button>
        </div>
        <p className="mt-2 text-[11px] leading-relaxed text-slate-500">
          {tPg('pg.market.marketIndexHint', undefined, locale)}
        </p>
        <div className="mt-3 grid gap-2 sm:grid-cols-[minmax(0,1fr),auto,auto]" role="group" aria-label={tPg('pg.market.marketFiltersAria', undefined, locale)}>
          <div className="relative">
            <Search aria-hidden="true" className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
            <input
              type="search"
              value={marketQuery}
              onChange={(event) => setMarketQuery(event.target.value)}
              placeholder={tPg('pg.market.marketSearchPlaceholder', undefined, locale)}
              aria-label={tPg('pg.market.marketSearchPlaceholder', undefined, locale)}
              className="w-full rounded-md border border-slate-700 bg-slate-950 py-2 pl-8 pr-3 text-xs text-slate-200 outline-none focus:border-cyan-500/60"
            />
          </div>
          <select
            value={marketCategory}
            onChange={(event) => setMarketCategory(event.target.value)}
            aria-label={tPg('pg.market.marketFilterCategory', undefined, locale)}
            className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-2 text-xs text-slate-200 outline-none focus:border-cyan-500/60"
          >
            <option value="all">{tPg('pg.market.marketCatAll', undefined, locale)}</option>
            {MARKET_CATEGORIES.map((category) => (
              <option key={category} value={category}>
                {categoryLabel(category)}
              </option>
            ))}
          </select>
          <select
            value={marketSource}
            onChange={(event) => setMarketSource(event.target.value as 'all' | 'official' | 'community')}
            aria-label={tPg('pg.market.marketFilterSource', undefined, locale)}
            className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-2 text-xs text-slate-200 outline-none focus:border-cyan-500/60"
          >
            <option value="all">{tPg('pg.market.marketFilterSourceAll', undefined, locale)}</option>
            <option value="official">{tPg('pg.market.marketFilterSourceOfficial', undefined, locale)}</option>
            <option value="community">{tPg('pg.market.marketFilterSourceCommunity', undefined, locale)}</option>
          </select>
        </div>
      </div>

      {error ? <StateBanner kind="error" message={tPg('pg.market.indexError', undefined, locale)} detail={error} /> : null}
      {!catalog && !error ? (
        <StateBanner
          kind="empty"
          message={tPg('pg.market.indexNotLoaded', undefined, locale)}
          detail={tPg('pg.market.indexNotLoadedDetail', undefined, locale)}
        />
      ) : null}
      {catalog && plugins.length === 0 ? (
        <StateBanner kind="empty" message={tPg('pg.market.indexEmpty', undefined, locale)} detail={catalog.source} />
      ) : null}
      {catalog && plugins.length > 0 && filteredPlugins.length === 0 ? (
        <StateBanner
          kind="empty"
          message={tPg('pg.market.marketNoMatch', undefined, locale)}
          detail={tPg('pg.market.marketNoMatchDetail', undefined, locale)}
        />
      ) : null}
      {catalog && filteredPlugins.length > 0 ? (
        <ul className="grid grid-cols-[repeat(1,minmax(0,1fr))] gap-3 xl:grid-cols-[repeat(2,minmax(0,1fr))]">
          {filteredPlugins.map((entry) => {
            const key = `${entry.id}@${entry.version}`;
            const canInstall = entry.action === 'install' || entry.action === 'upgrade';
            const permissionLabels = entry.permissions
              .map((perm) => pluginPermissionInfo(perm).label)
              .join(listSep);
            const isNpm = Boolean(entry.npm?.package);
            const description = entryDescription(entry);
            return (
              <li
                key={key}
                data-market-plugin-id={entry.id}
                className="flex flex-col rounded-xl border border-slate-800 bg-slate-950/50 p-4"
              >
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <h3 className="truncate text-sm font-semibold text-slate-100">{entry.name}</h3>
                      <span className="rounded border border-slate-700 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                        v{entry.version}
                      </span>
                      <span
                        className={
                          entry.official
                            ? 'rounded border border-cyan-500/40 bg-cyan-500/10 px-1.5 py-0.5 text-[10px] text-cyan-200'
                            : 'rounded border border-slate-600 bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300'
                        }
                      >
                        {entry.official
                          ? tPg('pg.market.marketOfficialBadge', undefined, locale)
                          : tPg('pg.market.marketCommunityBadge', undefined, locale)}
                      </span>
                      <span className="rounded border border-slate-700 px-1.5 py-0.5 text-[10px] text-slate-400">
                        {isNpm
                          ? tPg('pg.market.marketSourceNpm', undefined, locale)
                          : tPg('pg.market.marketSourceBundle', undefined, locale)}
                      </span>
                      {entry.action === 'upgrade' ? (
                        <span className="inline-flex items-center gap-1 rounded border border-cyan-500/40 bg-cyan-500/10 px-1.5 py-0.5 text-[10px] text-cyan-300">
                          <ArrowUpCircle aria-hidden="true" className="h-3 w-3" />
                          {tPg('pg.market.upgradeable', undefined, locale)}
                        </span>
                      ) : null}
                    </div>
                    <p className="mt-1 break-all font-mono text-[10px] text-slate-500">{entry.id}</p>
                  </div>
                  {entry.publisher ? (
                    <span className="rounded border border-slate-700 px-1.5 py-0.5 text-[10px] text-slate-400">
                      {entry.publisher}
                    </span>
                  ) : null}
                </div>
                {description ? (
                  <p className="mt-2 text-xs leading-relaxed text-slate-400">{description}</p>
                ) : null}
                <p className="mt-1 break-all font-mono text-[10px] text-slate-600">
                  {[entry.category ? categoryLabel(entry.category) : '', entry.runtime ?? '', entry.platforms.join(' / ')]
                    .filter(Boolean)
                    .join(' · ')}
                </p>
                {entry.tags.length > 0 ? (
                  <p className="mt-1 break-words text-[11px] text-slate-500">
                    {tPg('pg.market.marketTags', { list: entry.tags.join(listSep) }, locale)}
                  </p>
                ) : null}
                {entry.npm?.package ? (
                  <p className="mt-1 break-all font-mono text-[10px] text-slate-500">
                    {tPg('pg.market.marketNpmPackage', { pkg: entry.npm.package }, locale)}
                  </p>
                ) : null}
                <p className="mt-2 text-[11px] text-slate-500">
                  {entry.permissions.length > 0
                    ? tPg('pg.market.requestedPerms', { list: permissionLabels }, locale)
                    : tPg('pg.market.noExtraPerms', undefined, locale)}
                </p>
                <p className="mt-1 break-all font-mono text-[10px] text-slate-600" title={entry.signatureKeyId ?? ''}>
                  {isNpm
                    ? `npm:${entry.npm?.package ?? ''}@${entry.version}`
                    : `SHA-256 ${entry.packageSha256.slice(0, 16)}…`}
                  {entry.signatureKeyId ? ` · ${entry.signatureKeyId}` : ''}
                  {entry.installedVersion ? tPg('pg.market.installedSuffix', { version: entry.installedVersion }, locale) : ''}
                </p>
                <div className="mt-auto flex justify-end pt-3">
                  <button
                    type="button"
                    onClick={() => {
                      if (isNpm) {
                        const spec = `npm:${entry.npm?.package ?? ''}@${entry.version}`;
                        setNpmSpec(spec);
                        void resolveNpm(spec);
                      } else {
                        void installBundle(entry);
                      }
                    }}
                    disabled={!canInstall || busy !== null || previewBusy}
                    className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/40 bg-cyan-500/10 px-2.5 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/20 disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    {busy === key || (isNpm && previewBusy) ? (
                      <Loader2 aria-hidden="true" className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <Download aria-hidden="true" className="h-3.5 w-3.5" />
                    )}
                    {entry.action === 'upgrade'
                      ? tPg('pg.market.actionUpgrade', undefined, locale)
                      : entry.action === 'install'
                        ? isNpm
                          ? tPg('pg.market.marketPreviewAction', undefined, locale)
                          : tPg('pg.market.actionInstall', undefined, locale)
                        : entry.action === 'current'
                          ? tPg('pg.market.actionInstalled', undefined, locale)
                          : tPg('pg.market.actionNoDowngrade', undefined, locale)}
                  </button>
                </div>
              </li>
            );
          })}
        </ul>
      ) : null}
      {confirmDialog}
    </div>
  );
}

/** Phase 3：插件详情抽屉（概览 / 权限 / 版本历史+回滚 / 审计 / 撤销）。 */
function PluginDetailDrawer({
  plugin,
  onClose,
  onChanged,
}: {
  plugin: PluginSummary;
  onClose: () => void;
  onChanged: (message: string) => void;
}) {
  const { locale } = useI18n();
  const [detail, setDetail] = useState<PluginDetailResponse | null>(null);
  const [audit, setAudit] = useState<PluginAuditItem[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [confirmAction, setConfirmAction] = useState<'rollback' | 'revoke' | null>(null);
  const [reloadKey, setReloadKey] = useState(0);

  useEffect(() => {
    let alive = true;
    setError(null);
    Promise.all([fetchPluginDetail(plugin.id), fetchPluginAudit(200)])
      .then(([d, a]) => {
        if (!alive) return;
        setDetail(d);
        setAudit(a.entries.filter((entry) => entry.pluginId === plugin.id));
      })
      .catch((err) => {
        if (alive) setError(errorText(err));
      });
    return () => {
      alive = false;
    };
  }, [plugin.id, reloadKey]);

  const run = async (action: 'rollback' | 'revoke') => {
    setBusy(true);
    setError(null);
    try {
      const result =
        action === 'rollback'
          ? await rollbackPlugin(plugin.id)
          : await revokePlugin(plugin.id);
      onChanged(
        action === 'rollback'
          ? tPg('pg.detail.rolledBack', { name: result.plugin.name, version: result.plugin.version }, locale)
          : tPg('pg.detail.revoked', { name: result.plugin.name }, locale),
      );
      setConfirmAction(null);
      if (action === 'revoke') {
        onClose();
      } else {
        setReloadKey((value) => value + 1);
      }
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  const summary = detail?.plugin ?? plugin;
  const canRollback = (detail?.history.length ?? 0) > 0 && summary.state !== 'revoked';

  return (
    <Modal
      open
      onClose={onClose}
      title={summary.uiTitle || summary.name}
      description={`${summary.id} · v${summary.version}`}
      icon={Puzzle}
      size="lg"
      footer={
        <div className="flex flex-wrap items-center justify-end gap-2">
          {confirmAction ? (
            <>
              <span className="text-xs text-amber-200">
                {confirmAction === 'rollback'
                  ? tPg('pg.detail.confirmRollback', undefined, locale)
                  : tPg('pg.detail.confirmRevoke', undefined, locale)}
              </span>
              <button
                type="button"
                onClick={() => setConfirmAction(null)}
                disabled={busy}
                className="rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
              >
                {tPg('pg.detail.cancel', undefined, locale)}
              </button>
              <button
                type="button"
                onClick={() => void run(confirmAction)}
                disabled={busy}
                className="inline-flex items-center gap-1.5 rounded-md border border-rose-500/50 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-200 hover:bg-rose-500/20 disabled:opacity-40"
              >
                {busy ? <Loader2 aria-hidden="true" className="h-3.5 w-3.5 animate-spin" /> : null}
                {tPg('pg.detail.confirm', undefined, locale)}
              </button>
            </>
          ) : (
            <>
              {canRollback ? (
                <button
                  type="button"
                  onClick={() => setConfirmAction('rollback')}
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
                >
                  <History aria-hidden="true" className="h-3.5 w-3.5" />
                  {tPg('pg.detail.rollback', undefined, locale)}
                </button>
              ) : null}
              {summary.state !== 'revoked' ? (
                <button
                  type="button"
                  onClick={() => setConfirmAction('revoke')}
                  className="inline-flex items-center gap-1.5 rounded-md border border-rose-500/40 px-3 py-1.5 text-xs text-rose-300 hover:bg-rose-500/10"
                >
                  <ShieldOff aria-hidden="true" className="h-3.5 w-3.5" />
                  {tPg('pg.detail.revoke', undefined, locale)}
                </button>
              ) : null}
              <button
                type="button"
                onClick={onClose}
                className="rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
              >
                {tPg('pg.detail.close', undefined, locale)}
              </button>
            </>
          )}
        </div>
      }
    >
      {error ? (
        <p role="alert" className="mb-3 rounded-md border border-rose-500/30 bg-rose-500/5 px-3 py-2 text-xs text-rose-200">
          {error}
        </p>
      ) : null}
      {!detail ? (
        <StateBanner kind="loading" message={tPg('pg.detail.loading', undefined, locale)} />
      ) : (
        <div className="space-y-4">
          <dl className="grid grid-cols-2 gap-x-4 gap-y-1.5 text-[11px] text-slate-400 sm:grid-cols-3">
            <div><dt className="text-slate-600">{tPg('pg.detail.state', undefined, locale)}</dt><dd>{tPg(STATE_LABEL[summary.state], undefined, locale)} · {tPg(HEALTH_LABEL[summary.runtimeState], undefined, locale)}</dd></div>
            <div><dt className="text-slate-600">{tPg('pg.detail.trust', undefined, locale)}</dt><dd>{summary.trust === 'signed' ? tPg('pg.detail.signed', undefined, locale) : tPg('pg.detail.unsigned', undefined, locale)}</dd></div>
            <div><dt className="text-slate-600">{tPg('pg.detail.origin', undefined, locale)}</dt><dd>{tPg(ORIGIN_LABEL[summary.origin] ?? 'pg.origin.local', undefined, locale)}</dd></div>
            <div><dt className="text-slate-600">{tPg('pg.detail.runtime', undefined, locale)}</dt><dd className="font-mono">{summary.runtime}</dd></div>
            <div><dt className="text-slate-600">{tPg('pg.detail.platform', undefined, locale)}</dt><dd>{detail.supportedOs.length ? detail.supportedOs.join(' / ') : tPg('pg.detail.allPlatforms', undefined, locale)}</dd></div>
            <div><dt className="text-slate-600">{tPg('pg.detail.entrypoint', undefined, locale)}</dt><dd className="break-all font-mono">{detail.entrypoint ?? '—'}</dd></div>
            <div className="col-span-2 sm:col-span-3"><dt className="text-slate-600">{tPg('pg.detail.packageHash', undefined, locale)}</dt><dd className="break-all font-mono">{detail.packageHash}</dd></div>
          </dl>

          <div>
            <h4 className="text-xs font-semibold text-slate-200">{tPg('pg.detail.permissions', undefined, locale)}</h4>
            <div className="mt-1.5 flex flex-wrap gap-1.5">
              {summary.requestedPermissions.length === 0 ? (
                <span className="text-xs text-slate-600">{tPg('pg.detail.none', undefined, locale)}</span>
              ) : (
                summary.requestedPermissions.map((key) => {
                  const info = pluginPermissionInfo(key);
                  const granted = summary.grantedPermissions.includes(key);
                  return (
                    <span
                      key={key}
                      title={`${info.label} (${info.risk}): ${info.detail}`}
                      className={`rounded border px-1.5 py-0.5 font-mono text-[10px] ${granted ? 'border-emerald-500/30 bg-emerald-500/5 text-emerald-300' : 'border-slate-700 bg-slate-800/40 text-slate-400'}`}
                    >
                      {key}
                    </span>
                  );
                })
              )}
            </div>
          </div>

          <div>
            <h4 className="text-xs font-semibold text-slate-200">
              {locale === 'zh-CN' ? '版本历史' : tPg('pg.detail.history', undefined, locale)}
            </h4>
            {detail.history.length === 0 ? (
              <p className="mt-1 text-[11px] text-slate-600">{tPg('pg.detail.noHistory', undefined, locale)}</p>
            ) : (
              <ul className="mt-1.5 space-y-1">
                {detail.history.map((version) => (
                  <li key={version.version} className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-slate-800 bg-slate-950/60 px-2.5 py-1.5 text-[11px]">
                    <span className="font-mono text-slate-300">v{version.version}</span>
                    <span className="text-slate-500">
                      {version.trust === 'signed'
                        ? tPg('pg.detail.historySigned', undefined, locale)
                        : tPg('pg.detail.historyUnsigned', undefined, locale)}{' '}
                      · {formatTrustTime(version.installedAtMs, locale)}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div>
            <h4 className="text-xs font-semibold text-slate-200">
              {locale === 'zh-CN' ? '审计时间线' : tPg('pg.detail.audit', undefined, locale)}
            </h4>
            {audit.length === 0 ? (
              <p className="mt-1 text-[11px] text-slate-600">{tPg('pg.detail.noAudit', undefined, locale)}</p>
            ) : (
              <ul className="mt-1.5 space-y-1">
                {audit.slice(0, 20).map((entry, index) => (
                  <li key={`${entry.tsMs}-${index}`} className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
                    <span className="font-mono text-slate-300">{entry.event}</span>
                    <span className="text-slate-500">{entry.state} · {formatTrustTime(entry.tsMs, locale)}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      )}
    </Modal>
  );
}

export function PluginCenterView() {
  const { locale } = useI18n();
  const { data: capabilities } = useCapabilities();
  const isAndroid = capabilities?.platform === 'android';
  const query = useApi(() => fetchPlugins());
  const catalogQuery = useApi(() => fetchPluginCatalog());
  const { pluginEvents } = useWebSocket();
  const plugins = query.data?.plugins ?? [];
  const builtinCatalog = catalogQuery.data?.entries ?? EMPTY_CATALOG;
  const storeAvailable = query.data?.storeAvailable ?? false;

  const [active, setActive] = useState<{ plugin: PluginSummary; session: PluginUiSession } | null>(
    null,
  );
  const [opening, setOpening] = useState<string | null>(null);
  const [openError, setOpenError] = useState<string | null>(null);
  const [configTarget, setConfigTarget] = useState<PluginSummary | null>(null);

  const [review, setReview] = useState<{ plugin: PluginSummary; mode: 'enable' | 'grants' } | null>(
    null,
  );
  const [reviewBusy, setReviewBusy] = useState(false);
  const [reviewError, setReviewError] = useState<string | null>(null);
  /** 从「启用并打开」进入权限审阅的插件：刷新到 enabled 状态后继续打开界面。 */
  const [pendingOpenId, setPendingOpenId] = useState<string | null>(null);

  const [installOpen, setInstallOpen] = useState(false);
  const [installTarget, setInstallTarget] = useState<PluginSummary | null>(null);
  const [installBusy, setInstallBusy] = useState(false);
  const [installError, setInstallError] = useState<string | null>(null);

  const [removeTarget, setRemoveTarget] = useState<PluginSummary | null>(null);
  const [removeBusy, setRemoveBusy] = useState(false);
  const [removeError, setRemoveError] = useState<string | null>(null);

  const [busyId, setBusyId] = useState<string | null>(null);
  const [notices, setNotices] = useState<{ kind: 'info' | 'warn'; message: string }[]>([]);
  const [tab, setTab] = useState<'installed' | 'available' | 'trust'>('installed');

  // Phase 3：详情抽屉 + 搜索/筛选 + 信任收敛。
  const [detailTarget, setDetailTarget] = useState<PluginSummary | null>(null);
  const [search, setSearch] = useState('');
  const [stateFilter, setStateFilter] = useState('all');
  const [runtimeFilter, setRuntimeFilter] = useState('all');
  const [originFilter, setOriginFilter] = useState('all');
  const [onlyAbnormal, setOnlyAbnormal] = useState(false);
  const [enforceBusy, setEnforceBusy] = useState(false);

  // Phase 4：从「网络管理 → 编辑档案 → WSS 边缘房间」的监测卡片跳来时定位到中继部署插件（已安装则筛到已安装页，
  // 未安装则落到「获取插件」页并高亮内置卡片）。
  useEffect(() => {
    let focusId: string | null = null;
    try {
      focusId = sessionStorage.getItem('mobihop.focusPlugin');
    } catch {
      focusId = null;
    }
    if (!focusId) return;
    try {
      sessionStorage.removeItem('mobihop.focusPlugin');
    } catch {
      /* ignore */
    }
    const installed = plugins.some((plugin) => plugin.id === focusId);
    const bundled = builtinCatalog.some((entry) => entry.id === focusId);
    if (installed) {
      setTab('installed');
      setSearch(focusId);
    } else if (bundled) {
      setTab('available');
    }
  }, [plugins, builtinCatalog]);

  /** 异常 = 启动失败 / 不可用 / 平台不支持 / 入口缺失 / 已撤销。 */
  const isAbnormal = (plugin: PluginSummary) =>
    plugin.runtimeState === 'failed' ||
    plugin.runtimeState === 'unsupported' ||
    !plugin.platformSupported ||
    !plugin.entrypointPresent ||
    plugin.state === 'revoked';

  const filteredPlugins = plugins.filter((plugin) => {
    if (stateFilter !== 'all' && plugin.state !== stateFilter) return false;
    if (runtimeFilter !== 'all' && plugin.runtime !== runtimeFilter) return false;
    if (originFilter !== 'all' && plugin.origin !== originFilter) return false;
    if (onlyAbnormal && !isAbnormal(plugin)) return false;
    const keyword = search.trim().toLowerCase();
    if (keyword) {
      const haystack = `${plugin.name} ${plugin.id} ${plugin.description ?? ''}`.toLowerCase();
      if (!haystack.includes(keyword)) return false;
    }
    return true;
  });

  const runtimeOptions = Array.from(new Set(plugins.map((plugin) => plugin.runtime)));
  const overview = {
    installed: plugins.length,
    enabled: plugins.filter((plugin) => plugin.state === 'enabled').length,
    running: plugins.filter((plugin) => plugin.runtimeState === 'running').length,
    abnormal: plugins.filter(isAbnormal).length,
  };

  const runEnforce = async () => {
    setEnforceBusy(true);
    try {
      const result = await enforcePlugins();
      setNotices([
        {
          kind: result.revoked.length ? 'warn' : 'info',
          message: result.revoked.length
            ? tPg(
                'pg.center.enforceRevoked',
                {
                  count: result.revoked.length,
                  ids: result.revoked.join(locale === 'zh-CN' ? '、' : ', '),
                },
                locale,
              )
            : tPg('pg.center.enforceNone', undefined, locale),
        },
      ]);
      query.reload();
    } catch (err) {
      setNotices([{ kind: 'warn', message: tPg('pg.center.enforceFailed', { error: errorText(err) }, locale) }]);
    } finally {
      setEnforceBusy(false);
    }
  };

  /** `plugin` 事件驱动实时刷新：安装/启停/卸载后不必手动点刷新。 */
  const eventCount = pluginEvents.length;
  const lastEventAt = pluginEvents[0]?.atMs ?? 0;
  useEffect(() => {
    if (!lastEventAt) return;
    // 合并短时间内的多条事件（一次安装会触发多条），避免连打接口。
    const timer = window.setTimeout(() => query.reload(), 250);
    catalogQuery.reload();
    return () => window.clearTimeout(timer);
  }, [lastEventAt, eventCount, query.reload, catalogQuery.reload]);

  /** 插件被停用 / 卸载 / 撤销后，打开的界面必须立即关闭。 */
  useEffect(() => {
    if (!active) return;
    const fresh = plugins.find((plugin) => plugin.id === active.plugin.id);
    if (!fresh) {
      setActive(null);
      setOpenError(tPg('pg.center.removedClosed', undefined, locale));
      return;
    }
    if (fresh.state !== 'enabled') {
      setActive(null);
      setOpenError(
        tPg('pg.center.stateChangedClosed', { state: tPg(STATE_LABEL[fresh.state], undefined, locale) }, locale),
      );
    }
  }, [plugins, active, locale]);

  const openPlugin = async (plugin: PluginSummary) => {
    // 升级会重置授权并回到「未启用」：不许「打开界面」静默无反应，改为先进入权限审阅，
    // 启用成功后继续打开。安全边界不变，仍由用户逐项确认权限与未签名提示。
    if (plugin.state !== 'enabled') {
      if (plugin.state === 'revoked' || !plugin.hasUi) return;
      setPendingOpenId(plugin.id);
      setReviewError(null);
      setReview({ plugin, mode: 'enable' });
      return;
    }
    // Manifest 声明独立窗时优先开独立宿主窗（浏览器路径须在点击栈内同步开窗，
    // 不能先 await 建会话）；开窗失败回退页内面板，不留假按钮。
    const windowMode = resolvePluginWindowMode(plugin.windowMode);
    if (windowMode !== 'embedded' && (await openPluginStandaloneWindow(plugin.id))) {
      return;
    }
    setOpening(plugin.id);
    setOpenError(null);
    try {
      const session = await createPluginUiSession(plugin.id);
      setActive({ plugin, session });
    } catch (err) {
      setOpenError(errorText(err));
    } finally {
      setOpening(null);
    }
  };

  /** 打开内嵌面板后把它滚进可视区：面板位于插件列表下方，小视口下否则看起来「没反应」。 */
  useEffect(() => {
    if (!active) return;
    const frame = window.requestAnimationFrame(() => {
      document.getElementById('plugin-ui-frame')?.scrollIntoView({
        behavior: 'smooth',
        block: 'start',
      });
    });
    return () => window.cancelAnimationFrame(frame);
  }, [active]);

  /** 「启用并打开」：等列表刷新到 enabled 后再建会话，避免旧快照把刚打开的面板立刻关掉。 */
  useEffect(() => {
    if (!pendingOpenId) return;
    const fresh = plugins.find((plugin) => plugin.id === pendingOpenId);
    if (!fresh) return;
    if (fresh.state === 'revoked' || !fresh.hasUi) {
      setPendingOpenId(null);
      return;
    }
    if (fresh.state !== 'enabled') return;
    setPendingOpenId(null);
    void openPlugin(fresh);
  }, [plugins, pendingOpenId]);

  const submitReview = async ({
    grants,
    allowUnsigned,
    bootLoad,
  }: {
    grants: string[];
    allowUnsigned: boolean;
    bootLoad?: boolean;
  }) => {
    if (!review) return;
    setReviewBusy(true);
    setReviewError(null);
    try {
      const result =
        review.mode === 'enable'
          ? await enablePlugin(review.plugin.id, { grants, allowUnsigned })
          : await updatePluginGrants(review.plugin.id, grants, allowUnsigned);
      const shouldOpen =
        review.mode === 'enable' &&
        pendingOpenId === review.plugin.id &&
        result.plugin.hasUi;
      if (!shouldOpen) setPendingOpenId(null);
      const notices: { kind: 'info' | 'warn'; message: string }[] = pluginWarnings(
        result,
      ).map((message) => ({ kind: 'warn', message }));
      // 「开机加载」是启动行为而非授权，单独走 boot-load 端点：只在用户改动时提交，
      // 避免每次保存权限都多打一次写请求。
      if (bootLoad !== undefined && bootLoad !== (review.plugin.bootLoadEnabled !== false)) {
        try {
          const bootResult = await setPluginBootLoad(review.plugin.id, bootLoad);
          notices.unshift({
            kind: 'info',
            message: tPg(
              bootLoad ? 'pg.center.bootLoadOn' : 'pg.center.bootLoadOff',
              { name: bootResult.plugin.name },
              locale,
            ),
          });
          notices.push(
            ...pluginWarnings(bootResult).map((message) => ({
              kind: 'warn' as const,
              message,
            })),
          );
        } catch (err) {
          notices.unshift({
            kind: 'warn',
            message: tPg('pg.center.bootLoadFailed', { error: errorText(err) }, locale),
          });
        }
      }
      setNotices(notices);
      setReview(null);
      // 插件启用 / 授权变更要跨窗口同步（快速面板与完整控制台各持一份快照）。
      bumpRefreshVersion();
      query.reload();
      // shouldOpen 时保留 pendingOpenId：等查询刷新到 enabled 后由上面的 effect 继续打开。
    } catch (err) {
      setReviewError(errorText(err));
    } finally {
      setReviewBusy(false);
    }
  };

  const disable = async (plugin: PluginSummary) => {
    setBusyId(plugin.id);
    setOpenError(null);
    try {
      const result = await disablePlugin(plugin.id);
      setNotices([
        { kind: 'info', message: tPg('pg.center.disabled', { name: result.plugin.name }, locale) },
        ...pluginWarnings(result).map((message) => ({ kind: 'warn' as const, message })),
      ]);
      // 插件停用要跨窗口同步。
      bumpRefreshVersion();
      query.reload();
    } catch (err) {
      setOpenError(errorText(err));
    } finally {
      setBusyId(null);
    }
  };

  const submitInstall = async (source: PluginSource) => {
    setInstallBusy(true);
    setInstallError(null);
    // 上一次「插件状态变化，界面已关闭」的提示对新装的插件没有意义。
    setOpenError(null);
    try {
      const result = installTarget
        ? await upgradePlugin(installTarget.id, source)
        : await installPlugin(source);
      setNotices([
        {
          kind: 'info',
          message:
            locale === 'zh-CN'
              ? `${result.plugin.name} v${result.plugin.version} 已${installTarget ? '升级' : '安装'}；升级会重置原有授权并回到未启用，请重新审阅权限后点击「启用并打开」。`
              : tPg(
                  installTarget ? 'pg.center.upgraded' : 'pg.center.installed',
                  { name: result.plugin.name, version: result.plugin.version },
                  locale,
                ),
        },
        ...pluginWarnings(result).map((message) => ({ kind: 'warn' as const, message })),
      ]);
      setInstallOpen(false);
      setInstallTarget(null);
      query.reload();
    } catch (err) {
      setInstallError(errorText(err));
    } finally {
      setInstallBusy(false);
    }
  };

  const confirmRemove = async () => {
    if (!removeTarget) return;
    setRemoveBusy(true);
    setRemoveError(null);
    try {
      await removePlugin(removeTarget.id);
      setOpenError(null);
      setNotices([{ kind: 'info', message: tPg('pg.center.removed', { name: removeTarget.name }, locale) }]);
      setRemoveTarget(null);
      query.reload();
    } catch (err) {
      setRemoveError(errorText(err));
    } finally {
      setRemoveBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      <Section
        id="plugin-center"
        title={tPg('pg.center.title', undefined, locale)}
        description={tPg('pg.center.desc', undefined, locale)}
        icon={<Puzzle className="h-4 w-4" />}
        actions={
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => {
                setInstallTarget(null);
                setInstallError(null);
                setInstallOpen(true);
              }}
              disabled={!storeAvailable}
              className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/40 bg-cyan-500/10 px-2.5 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/20 disabled:cursor-not-allowed disabled:opacity-40"
            >
              <Download aria-hidden="true" className="h-3.5 w-3.5" />
              {tPg('pg.center.installBtn', undefined, locale)}
            </button>
            <button
              type="button"
              onClick={query.reload}
              disabled={query.refreshing}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 px-2.5 py-1.5 text-xs text-slate-300 hover:bg-slate-800 disabled:opacity-60"
            >
              <RefreshCw
                aria-hidden="true"
                className={`h-3.5 w-3.5 ${query.refreshing ? 'animate-spin' : ''}`}
              />
              {tPg('pg.center.refresh', undefined, locale)}
            </button>
          </div>
        }
      >
        <div className="mb-3 flex items-center gap-1 border-b border-slate-800">
          {([
            ['installed', tPg('pg.center.tab.installed', { count: plugins.length }, locale)],
            ['available', tPg('pg.center.tab.available', undefined, locale)],
            ['trust', tPg('pg.center.tab.trust', undefined, locale)],
          ] as const).map(([value, label]) => (
            <button
              key={value}
              type="button"
              onClick={() => setTab(value)}
              className={`-mb-px inline-flex min-h-10 items-center gap-1.5 border-b-2 px-3 py-2 text-xs font-medium ${
                tab === value
                  ? 'border-cyan-400 text-cyan-200'
                  : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              {value === 'available' ? (
                <Store aria-hidden="true" className="h-3.5 w-3.5" />
              ) : value === 'trust' ? (
                <ShieldCheck aria-hidden="true" className="h-3.5 w-3.5" />
              ) : null}
              {value === 'trust' ? tPg('pg.center.tab.trust', undefined, locale) : label}
            </button>
          ))}
        </div>

        {notices.length > 0 ? (
          <ul className="mb-3 space-y-1.5">
            {notices.map((notice, index) => (
              <li
                key={`${notice.message}:${index}`}
                className={`rounded-md border px-3 py-2 text-xs ${
                  notice.kind === 'warn'
                    ? 'border-amber-500/30 bg-amber-500/5 text-amber-200'
                    : 'border-slate-700 bg-slate-800/40 text-slate-300'
                }`}
              >
                {notice.kind === 'warn' ? (
                  <ShieldAlert aria-hidden="true" className="mr-1.5 inline h-3.5 w-3.5" />
                ) : null}
                {notice.message}
                <button
                  type="button"
                  onClick={() => setNotices((prev) => prev.filter((_, i) => i !== index))}
                  className="ml-2 text-[11px] text-slate-500 underline hover:text-slate-300"
                >
                  {tPg('pg.center.dismiss', undefined, locale)}
                </button>
              </li>
            ))}
          </ul>
        ) : null}

        {tab === 'installed' && storeAvailable && plugins.length > 0 ? (
          <div className="mb-3 space-y-2">
            <div className="flex flex-wrap gap-2 text-[11px]">
              <span className="rounded-md border border-slate-700 bg-slate-800/40 px-2 py-1 text-slate-300">{tPg('pg.center.statInstalled', { count: overview.installed }, locale)}</span>
              <span className="rounded-md border border-emerald-500/30 bg-emerald-500/5 px-2 py-1 text-emerald-300">{tPg('pg.center.statEnabled', { count: overview.enabled }, locale)}</span>
              <span className="rounded-md border border-cyan-500/30 bg-cyan-500/5 px-2 py-1 text-cyan-300">{tPg('pg.center.statRunning', { count: overview.running }, locale)}</span>
              <span className="rounded-md border border-amber-500/30 bg-amber-500/5 px-2 py-1 text-amber-300">{tPg('pg.center.statAbnormal', { count: overview.abnormal }, locale)}</span>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <label className="relative min-w-40 flex-1">
                <Search aria-hidden="true" className="pointer-events-none absolute left-2 top-2 h-3.5 w-3.5 text-slate-500" />
                <input
                  value={search}
                  onChange={(event) => setSearch(event.target.value)}
                  placeholder={tPg('pg.center.searchPlaceholder', undefined, locale)}
                  aria-label={tPg('pg.center.searchAria', undefined, locale)}
                  className="w-full rounded-md border border-slate-700 bg-slate-950 py-1.5 pl-7 pr-2 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none"
                />
              </label>
              <select value={stateFilter} onChange={(event) => setStateFilter(event.target.value)} aria-label={tPg('pg.center.filterStateAria', undefined, locale)} className="rounded-md border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none">
                <option value="all">{tPg('pg.center.filterStateAll', undefined, locale)}</option>
                <option value="installed">{tPg('pg.state.installed', undefined, locale)}</option>
                <option value="enabled">{tPg('pg.state.enabled', undefined, locale)}</option>
                <option value="disabled">{tPg('pg.state.disabled', undefined, locale)}</option>
                <option value="revoked">{tPg('pg.state.revoked', undefined, locale)}</option>
              </select>
              <select value={runtimeFilter} onChange={(event) => setRuntimeFilter(event.target.value)} aria-label={tPg('pg.center.filterRuntimeAria', undefined, locale)} className="rounded-md border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none">
                <option value="all">{tPg('pg.center.filterRuntimeAll', undefined, locale)}</option>
                {runtimeOptions.map((runtime) => (
                  <option key={runtime} value={runtime}>{runtime}</option>
                ))}
              </select>
              <select value={originFilter} onChange={(event) => setOriginFilter(event.target.value)} aria-label={tPg('pg.center.filterOriginAria', undefined, locale)} className="rounded-md border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none">
                <option value="all">{tPg('pg.center.filterOriginAll', undefined, locale)}</option>
                <option value="official">{tPg('pg.origin.official', undefined, locale)}</option>
                <option value="third-party">{tPg('pg.origin.thirdParty', undefined, locale)}</option>
                <option value="local">{tPg('pg.origin.local', undefined, locale)}</option>
                <option value="npm">{tPg('pg.origin.npm', undefined, locale)}</option>
              </select>
              <label className="flex items-center gap-1 text-[11px] text-slate-400">
                <input type="checkbox" checked={onlyAbnormal} onChange={(event) => setOnlyAbnormal(event.target.checked)} />
                {tPg('pg.center.onlyAbnormal', undefined, locale)}
              </label>
            </div>
          </div>
        ) : null}

        {tab === 'trust' ? (
          <div className="space-y-3">
            <div className="flex justify-end">
              <button
                type="button"
                onClick={() => void runEnforce()}
                disabled={enforceBusy}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 px-2.5 py-1.5 text-xs text-slate-300 hover:bg-slate-800 disabled:opacity-40"
              >
                {enforceBusy ? <Loader2 aria-hidden="true" className="h-3.5 w-3.5 animate-spin" /> : <ShieldCheck aria-hidden="true" className="h-3.5 w-3.5" />}
                {locale === 'zh-CN' ? '按信任库收敛' : tPg('pg.center.enforceBtn', undefined, locale)}
              </button>
            </div>
            <PluginTrustPanel />
          </div>
        ) : tab === 'available' ? (
          <PluginMarketPanel
            builtin={builtinCatalog}
            onInstalled={(message) => {
              setNotices([{ kind: 'info', message }]);
              setTab('installed');
              query.reload();
              catalogQuery.reload();
            }}
          />
        ) : query.loading ? (
          <StateBanner kind="loading" message={tPg('pg.center.loading', undefined, locale)} />
        ) : query.error ? (
          <StateBanner
            kind="error"
            message={tPg('pg.center.loadFailed', undefined, locale)}
            detail={query.error}
            onRetry={query.reload}
          />
        ) : !storeAvailable ? (
          <StateBanner
            kind="empty"
            message={tPg('pg.center.storeUnavailable', undefined, locale)}
            detail={query.data?.note ?? tPg('pg.center.storeUnavailableFallback', undefined, locale)}
          />
        ) : plugins.length === 0 ? (
          <StateBanner
            kind="empty"
            message={tPg('pg.center.emptyTitle', undefined, locale)}
            detail={
              builtinCatalog.length > 0
                ? tPg('pg.center.emptyDetailBuiltin', { count: builtinCatalog.length }, locale)
                : tPg('pg.center.emptyDetailLocal', undefined, locale)
            }
          />
        ) : filteredPlugins.length === 0 ? (
          <StateBanner
            kind="empty"
            message={tPg('pg.center.noMatch', undefined, locale)}
            detail={tPg('pg.center.noMatchDetail', undefined, locale)}
          />
        ) : (
          <ul className="grid grid-cols-[repeat(1,minmax(0,1fr))] gap-3 xl:grid-cols-[repeat(2,minmax(0,1fr))]">
            {filteredPlugins.map((plugin) => {
              const needsEnable = plugin.state !== 'enabled' && plugin.state !== 'revoked';
              const canOpenOrEnable = plugin.hasUi && plugin.state !== 'revoked';
              const isOpening = opening === plugin.id;
              const isBusy = busyId === plugin.id;
              const unsigned = plugin.trust !== 'signed';
              return (
                <li
                  key={plugin.id}
                  data-plugin-id={plugin.id}
                  className="flex flex-col rounded-xl border border-slate-800 bg-slate-950/50 p-4"
                >
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <h3 className="truncate text-sm font-semibold text-slate-100">
                          {plugin.uiTitle || plugin.name}
                        </h3>
                        <span className="rounded border border-slate-700 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                          v{plugin.version}
                        </span>
                      </div>
                      <p className="mt-1 break-all font-mono text-[10px] text-slate-500">
                        {plugin.id}
                      </p>
                    </div>
                    <div className="flex max-w-full flex-wrap items-center justify-end gap-1">
                      <span className="rounded-md border border-slate-700 bg-slate-800/60 px-1.5 py-0.5 text-[10px] text-slate-300">
                        {tPg(ORIGIN_LABEL[plugin.origin] ?? 'pg.origin.local', undefined, locale)}
                      </span>
                      <span
                        className={`rounded-md border px-1.5 py-0.5 text-[10px] ${STATE_STYLE[plugin.state]}`}
                      >
                        {tPg(STATE_LABEL[plugin.state], undefined, locale)}
                      </span>
                      <span
                        className={`inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 text-[10px] ${
                          unsigned
                            ? 'border-amber-500/40 bg-amber-500/10 text-amber-300'
                            : 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                        }`}
                        title={plugin.signatureKeyId ?? undefined}
                      >
                        {unsigned ? (
                          <ShieldAlert aria-hidden="true" className="h-3 w-3" />
                        ) : (
                          <ShieldCheck aria-hidden="true" className="h-3 w-3" />
                        )}
                        {unsigned ? tPg('pg.center.unsigned', undefined, locale) : tPg('pg.center.signed', undefined, locale)}
                      </span>
                      <span
                        data-plugin-health={plugin.id}
                        className={`rounded-md border px-1.5 py-0.5 text-[10px] ${HEALTH_STYLE[plugin.runtimeState]}`}
                        title={plugin.runtimeDetail ?? undefined}
                      >
                        {tPg(HEALTH_LABEL[plugin.runtimeState], undefined, locale)}
                      </span>
                    </div>
                  </div>

                  {plugin.description ? (
                    <p className="mt-2 text-xs leading-relaxed text-slate-400">
                      {plugin.description}
                    </p>
                  ) : null}

                  {plugin.runtimeDetail || !plugin.platformSupported || !plugin.entrypointPresent ? (
                    <p className="mt-2 rounded-md border border-slate-700 bg-slate-800/40 px-2.5 py-1.5 text-[11px] leading-relaxed text-slate-400">
                      {!plugin.platformSupported ? tPg('pg.center.platformUnsupported', undefined, locale) : null}
                      {!plugin.entrypointPresent ? tPg('pg.center.entryMissing', undefined, locale) : null}
                      {plugin.runtimeDetail ? ` ${plugin.runtimeDetail}` : null}
                    </p>
                  ) : null}

                  <dl className="mt-3 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-slate-500">
                    <div className="flex gap-1">
                      <dt>{tPg('pg.center.metaType', undefined, locale)}</dt>
                      <dd className="font-mono text-slate-300">{plugin.pluginType}</dd>
                    </div>
                    <div className="flex gap-1">
                      <dt>{tPg('pg.center.metaRuntime', undefined, locale)}</dt>
                      <dd className="font-mono text-slate-300">{plugin.runtime}</dd>
                    </div>
                    {plugin.signatureKeyId ? (
                      <div className="flex gap-1">
                        <dt>key id</dt>
                        <dd className="font-mono text-slate-300">{plugin.signatureKeyId}</dd>
                      </div>
                    ) : null}
                  </dl>

                  <div className="mt-3">
                    <p className="text-[10px] uppercase tracking-wider text-slate-600">
                      {tPg('pg.center.requestedPerms', undefined, locale)}
                    </p>
                    <div className="mt-1 flex flex-wrap gap-1">
                      {plugin.requestedPermissions.length === 0 ? (
                        <span className="text-xs text-slate-600">{tPg('pg.center.noPerms', undefined, locale)}</span>
                      ) : (
                        plugin.requestedPermissions.map((permission) => {
                          const granted = plugin.grantedPermissions.includes(permission);
                          const info = pluginPermissionInfo(permission);
                          return (
                            <span
                              key={permission}
                              title={`${info.label} (${info.risk}): ${info.detail}`}
                              className={`rounded border px-1.5 py-0.5 font-mono text-[10px] ${
                                granted
                                  ? 'border-emerald-500/30 bg-emerald-500/5 text-emerald-300'
                                  : 'border-slate-700 bg-slate-800/40 text-slate-400'
                              }`}
                            >
                              {permission}
                            </span>
                          );
                        })
                      )}
                    </div>
                  </div>

                  <div className="mt-auto flex flex-wrap items-center justify-between gap-2 pt-3">
                    <span className="inline-flex items-center gap-1 text-[11px] text-slate-600">
                      {plugin.hasUi ? (
                        <>
                          <ShieldCheck aria-hidden="true" className="h-3.5 w-3.5 text-cyan-500" />
                          {tPg('pg.center.sandboxUi', undefined, locale)}
                        </>
                      ) : (
                        tPg('pg.center.noUi', undefined, locale)
                      )}
                    </span>
                    <div className="flex flex-wrap items-center gap-1.5">
                      {plugin.state === 'enabled' ? (
                        <button
                          type="button"
                          onClick={() => void disable(plugin)}
                          disabled={isBusy}
                          className="inline-flex items-center gap-1 rounded-md border border-slate-700 px-2 py-1.5 text-xs text-slate-300 hover:bg-slate-800 disabled:opacity-40"
                        >
                          {isBusy ? (
                            <Loader2 aria-hidden="true" className="h-3.5 w-3.5 animate-spin" />
                          ) : (
                            <Square aria-hidden="true" className="h-3.5 w-3.5" />
                          )}
                          {tPg('pg.center.disable', undefined, locale)}
                        </button>
                      ) : plugin.state === 'revoked' ? (
                        <span className="text-[11px] text-rose-300">{tPg('pg.center.revokedCannotEnable', undefined, locale)}</span>
                      ) : (
                        <button
                          type="button"
                          onClick={() => {
                            setPendingOpenId(null);
                            setReviewError(null);
                            setReview({ plugin, mode: 'enable' });
                          }}
                          className="inline-flex items-center gap-1 rounded-md border border-emerald-500/40 bg-emerald-500/10 px-2 py-1.5 text-xs font-medium text-emerald-200 hover:bg-emerald-500/20"
                        >
                          <Power aria-hidden="true" className="h-3.5 w-3.5" />
                          {tPg('pg.center.enable', undefined, locale)}
                        </button>
                      )}

                      {plugin.hasConfig &&
                      plugin.state !== 'revoked' &&
                      plugin.id !== 'com.mobihop.remote-desktop' ? (
                        <button
                          type="button"
                          onClick={() => setConfigTarget(plugin)}
                          className="inline-flex items-center gap-1 rounded-md border border-slate-700 px-2 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
                        >
                          <Settings2 aria-hidden="true" className="h-3.5 w-3.5" />
                          {tPg('pg.center.config', undefined, locale)}
                        </button>
                      ) : null}

                      {plugin.state === 'enabled' ? (
                        <button
                          type="button"
                          onClick={() => {
                            setReviewError(null);
                            setReview({ plugin, mode: 'grants' });
                          }}
                          className="inline-flex items-center gap-1 rounded-md border border-slate-700 px-2 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
                        >
                          <ShieldCheck aria-hidden="true" className="h-3.5 w-3.5" />
                          {tPg('pg.center.permissions', undefined, locale)}
                        </button>
                      ) : null}

                      <button
                        type="button"
                        onClick={() => void openPlugin(plugin)}
                        disabled={!canOpenOrEnable || isOpening}
                        title={
                          plugin.state === 'revoked'
                            ? tPg('pg.center.openTitleRevoked', undefined, locale)
                            : !plugin.hasUi
                              ? tPg('pg.center.openTitleNoUi', undefined, locale)
                              : needsEnable
                                ? tPg('pg.center.openTitleNeedsEnable', undefined, locale)
                                : tPg('pg.center.openTitleReady', undefined, locale)
                        }
                        className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/40 bg-cyan-500/10 px-2.5 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/20 disabled:cursor-not-allowed disabled:opacity-40"
                      >
                        {isOpening ? (
                          <Loader2 aria-hidden="true" className="h-3.5 w-3.5 animate-spin" />
                        ) : needsEnable ? (
                          <Power aria-hidden="true" className="h-3.5 w-3.5" />
                        ) : (
                          <Play aria-hidden="true" className="h-3.5 w-3.5" />
                        )}
                        {needsEnable
                          ? locale === 'zh-CN'
                            ? '启用并打开'
                            : tPg('pg.center.action.enableAndOpen', undefined, locale)
                          : tPg('pg.center.action.openUi', undefined, locale)}
                      </button>

                      {plugin.state !== 'revoked' ? (
                        <button
                          type="button"
                          onClick={() => {
                            setInstallTarget(plugin);
                            setInstallError(null);
                            setInstallOpen(true);
                          }}
                          className="inline-flex items-center gap-1 rounded-md border border-slate-700 px-2 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
                        >
                          <Upload aria-hidden="true" className="h-3.5 w-3.5" />
                          {tPg('pg.center.upgrade', undefined, locale)}
                        </button>
                      ) : null}

                      <button
                        type="button"
                        onClick={() => {
                          setRemoveError(null);
                          setRemoveTarget(plugin);
                        }}
                        className="inline-flex items-center gap-1 rounded-md border border-rose-500/40 px-2 py-1.5 text-xs text-rose-300 hover:bg-rose-500/10"
                      >
                        <Trash2 aria-hidden="true" className="h-3.5 w-3.5" />
                        {tPg('pg.center.remove', undefined, locale)}
                      </button>

                      <button
                        type="button"
                        onClick={() => setDetailTarget(plugin)}
                        className="inline-flex items-center gap-1 rounded-md border border-slate-700 px-2 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
                      >
                        <MoreHorizontal aria-hidden="true" className="h-3.5 w-3.5" />
                        {tPg('pg.center.details', undefined, locale)}
                      </button>
                    </div>
                  </div>
                </li>
              );
            })}
          </ul>
        )}

        {openError ? (
          <p role="alert" className="mt-3 rounded-md border border-rose-500/30 bg-rose-500/5 px-3 py-2 text-xs text-rose-200">
            <ShieldAlert aria-hidden="true" className="mr-1.5 inline h-3.5 w-3.5" />
            {openError}
          </p>
        ) : null}
      </Section>

      {active ? (
        <Section
          id="plugin-ui-frame"
          title={active.plugin.uiTitle || active.plugin.name}
          description={tPg('pg.center.frameSectionDesc', undefined, locale)}
          icon={<ShieldCheck className="h-4 w-4" />}
          actions={
            <span className="inline-flex items-center gap-1 text-[11px] text-slate-500">
              <FolderUp aria-hidden="true" className="h-3.5 w-3.5" />
              {active.plugin.id}
            </span>
          }
        >
          <PluginFrame
            key={`${active.plugin.id}:${active.session.session}`}
            plugin={active.plugin}
            session={active.session}
            onClose={() => setActive(null)}
            onReopen={() => void openPlugin(active.plugin)}
          />
        </Section>
      ) : null}

      {configTarget ? (
        <PluginConfigDialog plugin={configTarget} onClose={() => setConfigTarget(null)} />
      ) : null}

      {detailTarget ? (
        <PluginDetailDrawer
          plugin={detailTarget}
          onClose={() => setDetailTarget(null)}
          onChanged={(message) => {
            setNotices([{ kind: 'info', message }]);
            query.reload();
          }}
        />
      ) : null}

      {review ? (
        <PermissionReviewDialog
          plugin={review.plugin}
          mode={review.mode}
          busy={reviewBusy}
          error={reviewError}
          onCancel={() => {
            setPendingOpenId(null);
            setReview(null);
            setReviewError(null);
          }}
          onConfirm={(options) => void submitReview(options)}
        />
      ) : null}

      {installOpen ? (
        <InstallDialog
          target={installTarget}
          isAndroid={isAndroid}
          busy={installBusy}
          error={installError}
          onCancel={() => {
            setInstallOpen(false);
            setInstallTarget(null);
          }}
          onSubmit={(source) => void submitInstall(source)}
        />
      ) : null}

      {removeTarget ? (
        <Modal
          open
          onClose={() => setRemoveTarget(null)}
          title={tPg('pg.center.removeTitle', { name: removeTarget.name }, locale)}
          description={`${removeTarget.id} v${removeTarget.version}`}
          icon={Trash2}
          size="sm"
          footer={
            <div className="flex flex-wrap items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setRemoveTarget(null)}
                className="rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
              >
                {tPg('pg.center.removeCancel', undefined, locale)}
              </button>
              <button
                type="button"
                onClick={() => void confirmRemove()}
                disabled={removeBusy}
                className="inline-flex items-center gap-1.5 rounded-md border border-rose-500/50 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-200 hover:bg-rose-500/20 disabled:opacity-40"
              >
                {removeBusy ? (
                  <Loader2 aria-hidden="true" className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Trash2 aria-hidden="true" className="h-3.5 w-3.5" />
                )}
                {tPg('pg.center.removeConfirm', undefined, locale)}
              </button>
            </div>
          }
        >
          <p className="text-xs leading-relaxed text-slate-300">
            {tPg('pg.center.removeBody', undefined, locale)}
          </p>
          {removeError ? (
            <p role="alert" className="mt-2 rounded-md border border-rose-500/30 bg-rose-500/5 px-3 py-2 text-xs text-rose-200">
              {removeError}
            </p>
          ) : null}
        </Modal>
      ) : null}
    </div>
  );
}
