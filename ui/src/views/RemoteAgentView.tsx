/**
 * Phase 5：远程智能体完整控制台（2 页签收敛）。
 *
 * 1. `workspace`（会话工作台，默认）：全网设备树 + 多标签 TUI/WebUI 舞台；
 *    点击智能体默认直接复用默认工作目录启动，自定义目录收进轻量下拉弹窗。
 * 2. `harnesses`（本机智能体与共享）：扫描、共享即时生效可撤销、MCP 只读状态。
 * 3. 审批与审计统一收敛到「安全」模块；旧 `#remote-approvals` 书签自动跳转。
 */

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  ChevronDown,
  ExternalLink,
  FolderOpen,
  Globe2,
  Laptop,
  Maximize2,
  Minimize2,
  MoreVertical,
  PanelLeftClose,
  PanelLeftOpen,
  Plus,
  RefreshCw,
  RotateCw,
  Search,
  Server,
  Square,
  TerminalSquare,
  Trash2,
  X,
} from 'lucide-react';
import { isMockEnabled } from '../api/config';
import {
  actRemoteSession,
  createBrowserSession,
  createHostSession,
  createRemoteSession,
  currentBrowserSessionSupport,
  describeHostError,
  HostApiError,
  isActiveSessionState,
  isFinishedSession,
  issueSessionToken,
  listHarnesses,
  listHostSessions,
  listRemotePeers,
  listWebProxies,
  openLocalHarnessWeb,
  openRemoteWebSession,
  parseRemoteHashIntent,
  proxyForSession,
  remoteTerminalWsUrl,
  removeHostSession,
  revokeBrowserSession,
  revokeRemoteWebSession,
  sessionAction,
  terminalWsUrl,
  webConsoleHolder,
  type HarnessView,
  type HostSession,
  type OpenedWebSession,
  type RemoteHarnessSummary,
  type RemotePeerView,
  type RemoteSessionSummary,
  type WebProxyView,
} from '../api/remoteAgent';
import {
  Modal,
  StateBanner,
  TerminalViewer,
  bufferEarlyFrames,
  useConfirm,
  type TerminalFrame,
} from '../components';
import { isSafeRemoteWebUiUrl, openWebUiExternal } from '../desktop/shell';
import type { UseWebSocketResult } from '../hooks/useWebSocket';
import { peerDisplayName } from '../api/peers';
import { useCapabilities } from '../hooks/useCapabilities';
import { useVisibilityRefresh } from '../hooks/useVisibilityRefresh';
import { useI18n, type MessageParams } from '../i18n';
import { tAgents, type AgentsMessageKey } from '../i18n/agents';
import { LocalHarnessesTab } from './remote/LocalHarnessesTab';

/** 自动轮询间隔（毫秒）。 */
const SESSION_POLL_MS = 5000;

interface RemoteAgentViewProps {
  tab?: string;
  /** 全局 WebSocket 事件，用于刷新设备/会话列表。 */
  socket?: UseWebSocketResult;
}

interface TuiWorkspaceTab {
  kind: 'tui';
  id: string;
  scope: 'local' | 'remote';
  peer: string;
  deviceLabel: string;
  sessionId: string;
  harnessLabel: string;
  workspace: string | null;
}

interface WebWorkspaceTab {
  kind: 'web';
  id: string;
  scope: 'local' | 'remote';
  peer: string;
  deviceLabel: string;
  harnessId: string;
  harnessLabel: string;
  opened: OpenedWebSession;
  workspace?: string | null;
  targetPort?: number;
  /** 若由本机旧反代 `createBrowserSession` 签发，记录 proxyId 以便准确撤销。 */
  legacyProxyId?: string;
}

type WorkspaceTab = TuiWorkspaceTab | WebWorkspaceTab;

/** 活跃 TUI 工作区暴露给顶部操作菜单的状态与动作（中断 / 重连 / 结束会话）。 */
interface TuiPaneActions {
  tabId: string;
  busy: boolean;
  canInterrupt: boolean;
  interrupt: () => void;
  reconnect: () => void;
  terminate: () => void;
}

interface LaunchTarget {
  scope: 'local' | 'remote';
  peer: string;
  deviceLabel: string;
  harnessId: string;
  harnessLabel: string;
  canTui: boolean;
  canWeb: boolean;
  defaultWorkspace: string;
  detectedPort?: number;
  tuiArgv?: string[];
  webAccessMode?: string | null;
}

function stateBadge(
  state: string,
  ta: (key: AgentsMessageKey, params?: MessageParams) => string,
): { label: string; dot: string; pill: string } {
  switch (state) {
    case 'running':
    case 'created':
      return {
        label: ta('remote.state.running'),
        dot: 'bg-emerald-400',
        pill: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200',
      };
    case 'suspended':
      return {
        label: ta('remote.state.suspended'),
        dot: 'bg-amber-400',
        pill: 'border-amber-500/40 bg-amber-500/10 text-amber-200',
      };
    default:
      return {
        label: state === 'exited' ? ta('remote.state.exited') : state === 'terminated' ? ta('remote.state.terminated') : state,
        dot: 'bg-slate-500',
        pill: 'border-slate-700 bg-slate-900 text-slate-400',
      };
  }
}

function shortWorkspace(path?: string | null): string {
  if (!path) return '';
  const parts = path.replaceAll('\\', '/').split('/').filter(Boolean);
  return parts[parts.length - 1] ?? path;
}

function formatPeerPath(
  pathTier: string | null | undefined,
  rttMs: number | null | undefined,
  ta: (key: AgentsMessageKey, params?: MessageParams) => string,
): string {
  const tier =
    pathTier === 'direct'
      ? ta('remote.tier.direct')
      : pathTier === 'relay' || pathTier === 'peer-relay'
        ? ta('remote.tier.relay')
        : pathTier === 'ws-relay'
          ? ta('remote.tier.wsRelay')
          : '';
  const rtt = rttMs != null ? `${rttMs}ms` : '';
  return [rtt, tier].filter(Boolean).join(' · ');
}

function friendlyPeerError(
  raw: string,
  ta: (key: AgentsMessageKey, params?: MessageParams) => string,
): string {
  if (raw.includes('白名单') || raw.includes('allowed_callers') || raw.includes('未授权')) {
    return ta('remote.err.notWhitelisted');
  }
  if (raw.includes('离线') || raw.includes('超时') || raw.includes('timeout')) {
    return ta('remote.err.unreachable');
  }
  return raw;
}

/** 单个 TUI 终端工作区面板（支持本机与远程设备，自动拿控制权，断线可一键重连）。 */
function TerminalTabPane({
  tab,
  active,
  fullscreen,
  sessionState,
  controller,
  onTerminate,
  onActionsChange,
}: {
  tab: TuiWorkspaceTab;
  active: boolean;
  fullscreen: boolean;
  sessionState: string;
  controller: string | null;
  onTerminate: () => Promise<void>;
  onActionsChange: (tabId: string, actions: Omit<TuiPaneActions, 'tabId'> | null) => void;
}) {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const taRef = useRef(ta);
  taRef.current = ta;
  const holder = useMemo(() => webConsoleHolder(), []);
  const [socket, setSocket] = useState<WebSocket | null>(null);
  const [status, setStatus] = useState<'connecting' | 'open' | 'closed' | 'error'>('connecting');
  const [writable, setWritable] = useState(true);
  const [peerController, setPeerController] = useState<string | null>(null);
  const [readOnlyNotice, setReadOnlyNotice] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [reconnectSeq, setReconnectSeq] = useState(0);
  const [busy, setBusy] = useState(false);
  const onTerminateRef = useRef(onTerminate);
  onTerminateRef.current = onTerminate;

  useEffect(() => {
    let disposed = false;
    let ws: WebSocket | null = null;

    async function connect() {
      setStatus('connecting');
      setErrorMsg(null);
      setReadOnlyNotice(null);
      setPeerController(null);
      try {
        if (tab.scope === 'local') {
          let canWrite = true;
          try {
            await sessionAction(tab.sessionId, 'claim', { holder });
          } catch (err) {
            // 若已被另一窗口/设备持有，退回只读观察并给出轻量接管条
            canWrite = false;
            try {
              await sessionAction(tab.sessionId, 'observe', { holder });
            } catch {
              /* 忽略 observe 失败，继续尝试拉流 */
            }
            setReadOnlyNotice(
              err instanceof HostApiError && err.status === 409
                ? taRef.current('remote.readOnlyConflict')
                : taRef.current('remote.readOnlyHint'),
            );
          }
          if (disposed) return;
          setWritable(canWrite);
          const issued = await issueSessionToken({
            sessionId: tab.sessionId,
            // 终端 WS 用 token.deviceId 作为租约 holder；必须与上面 claim 的页面持有者一致，
            // 否则同一个页面会被自己手里的旧租约判成「另一台设备」并降级只读。
            deviceId: holder,
            permissions: canWrite ? ['terminal_read', 'terminal_write'] : ['terminal_read'],
          });
          if (disposed) return;
          const url = await terminalWsUrl(tab.sessionId, issued.token);
          if (disposed) return;
          ws = new WebSocket(url);
          bufferEarlyFrames(ws);
        } else {
          setWritable(true);
          const url = await remoteTerminalWsUrl(tab.peer, tab.sessionId, false);
          if (disposed) return;
          ws = new WebSocket(url);
          bufferEarlyFrames(ws);
        }

        ws.addEventListener('open', () => {
          if (!disposed) setStatus('open');
        });
        ws.addEventListener('close', () => {
          if (!disposed) setStatus((prev) => (prev === 'error' ? 'error' : 'closed'));
        });
        ws.addEventListener('error', () => {
          if (!disposed) {
            setStatus('error');
            setErrorMsg(taRef.current('remote.wsError'));
          }
        });
        setSocket(ws);
      } catch (err) {
        if (!disposed) {
          setStatus('error');
          setErrorMsg(describeHostError(err, 'terminal'));
        }
      }
    }

    void connect();
    return () => {
      disposed = true;
      if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) {
        ws.close();
      }
      setSocket(null);
    };
  }, [tab.scope, tab.peer, tab.sessionId, holder, reconnectSeq]);

  const handleFrame = useCallback((frame: TerminalFrame) => {
    if (typeof frame.writable === 'boolean') {
      setWritable(frame.writable);
    }
    if (typeof frame.controller === 'string' && frame.controller) {
      setPeerController(frame.controller);
    }
    if (frame.type === 'error' && frame.code === 'permission_denied') {
      setWritable(false);
      setReadOnlyNotice(taRef.current('remote.readOnlyDenied'));
    } else if (frame.type === 'close') {
      setStatus('closed');
    }
  }, []);

  async function handleTakeControl() {
    setBusy(true);
    setErrorMsg(null);
    try {
      if (tab.scope === 'local') {
        await sessionAction(tab.sessionId, 'claim', { holder });
      } else {
        // 远程会话的租约持有者是本机节点 ID（由目标端按调用方填充）；
        // 这里不能传随机页面 holder，否则重连时 token 与租约对不上、接管永远无效。
        await actRemoteSession(tab.peer, tab.sessionId, 'claim');
      }
      setWritable(true);
      setReadOnlyNotice(null);
      setReconnectSeq((n) => n + 1);
    } catch (err) {
      setErrorMsg(describeHostError(err, 'action'));
    } finally {
      setBusy(false);
    }
  }

  async function handleInterrupt() {
    setBusy(true);
    setErrorMsg(null);
    try {
      if (tab.scope === 'local') {
        await sessionAction(tab.sessionId, 'interrupt', { holder });
      } else {
        await actRemoteSession(tab.peer, tab.sessionId, 'interrupt');
      }
    } catch (err) {
      setErrorMsg(describeHostError(err, 'action'));
    } finally {
      setBusy(false);
    }
  }

  const badge = stateBadge(sessionState, ta);

  useEffect(() => {
    if (!active) return;
    onActionsChange(tab.id, {
      busy,
      canInterrupt: !busy && status === 'open' && writable,
      interrupt: () => void handleInterrupt(),
      reconnect: () => setReconnectSeq((n) => n + 1),
      terminate: () => void onTerminateRef.current(),
    });
    return () => onActionsChange(tab.id, null);
    // handleInterrupt 的闭包只依赖下方列出的稳定输入；此处避免函数身份变化触发重复注册。
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [active, tab.id, busy, status, writable, onActionsChange]);

  return (
    <div className={active ? 'flex min-h-0 flex-1 flex-col gap-3' : 'hidden'}>
      {errorMsg ? (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
          {errorMsg}
        </div>
      ) : null}

      <TerminalViewer
        socket={socket}
        writable={writable && status === 'open'}
        onFrame={handleFrame}
        className={fullscreen ? 'min-h-0 flex-1' : 'h-[600px]'}
        meta={
          <>
            <span className="font-semibold text-slate-100">{tab.deviceLabel}</span>
            <span className="text-slate-500">/</span>
            <span className="font-medium text-cyan-200">{tab.harnessLabel}</span>
            <span className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-[11px] ${badge.pill}`}>
              <span className={`h-1.5 w-1.5 rounded-full ${badge.dot}`} aria-hidden="true" />
              {status === 'connecting' ? ta('remote.statusConnecting') : status === 'open' ? badge.label : ta('remote.statusDisconnected')}
            </span>
            {tab.workspace ? (
              <span className="max-w-[220px] truncate font-mono text-slate-400" title={tab.workspace}>
                {tab.workspace}
              </span>
            ) : null}
            <span
              className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] ${
                writable
                  ? 'border-cyan-500/40 bg-cyan-500/10 text-cyan-200'
                  : 'border-amber-500/40 bg-amber-500/10 text-amber-200'
              }`}
            >
              {writable
                ? ta('remote.controlHolding')
                : ta('remote.readOnlyObserve', { holder: controller || peerController || ta('remote.unknownHolder') })}
            </span>
            {readOnlyNotice ? (
              <span className="inline-flex flex-wrap items-center gap-1.5 rounded border border-amber-500/40 bg-amber-500/10 px-2 py-0.5 text-[11px] text-amber-200">
                <span>{readOnlyNotice}</span>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleTakeControl()}
                  className="rounded border border-amber-400/50 px-1.5 py-0.5 text-[10px] text-amber-100 hover:border-amber-300 disabled:opacity-50"
                >
                  {ta('remote.takeControl')}
                </button>
              </span>
            ) : null}
          </>
        }
      />

      {fullscreen ? null : (
        <p className="text-xs text-slate-400">
          {ta('remote.tuiKeepaliveHint')}
        </p>
      )}
    </div>
  );
}

function isMobileBrowser(): boolean {
  if (typeof navigator === 'undefined') return false;
  return /Android|iPhone|iPad|iPod|Mobile/i.test(navigator.userAgent);
}

/** 单个 WebUI 工作区面板（支持独立子域安全隧道 `rh-*.localhost` 与 Mesh 虚拟 IP 直连双模式）。 */
function WebTabPane({
  tab,
  active,
  fullscreen,
  isAndroid,
  onReopen,
  onClose,
}: {
  tab: WebWorkspaceTab;
  active: boolean;
  fullscreen: boolean;
  isAndroid: boolean;
  onReopen: () => Promise<void>;
  onClose: () => void;
}) {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const [reopening, setReopening] = useState(false);
  const [embedDirect, setEmbedDirect] = useState(false);
  const [openError, setOpenError] = useState<string | null>(null);
  const isDirect = tab.opened.accessMode === 'mesh_direct';
  const urlSafe = isSafeRemoteWebUiUrl(tab.opened.url);
  const isLocalhostTunnel = !isDirect && /\.localhost(?::|\/|$)/i.test(tab.opened.url);
  const browserTunnelSupport = currentBrowserSessionSupport();
  const mobileTunnelBlocked = urlSafe && isLocalhostTunnel && (isAndroid || isMobileBrowser() || !browserTunnelSupport.supported);

  async function handleReopen() {
    setReopening(true);
    try {
      await onReopen();
    } finally {
      setReopening(false);
    }
  }

  async function handleOpenExternal() {
    setOpenError(null);
    if (mobileTunnelBlocked) {
      setOpenError(
        locale === 'zh-CN'
          ? '当前浏览器与节点不在同一台机器（或为手机端），`*.localhost` 隧道地址只会解析到本机回环，无法在此外链打开。请在节点本机浏览器打开，或改用带 Session Token 的网关客户端。'
          : 'This browser is not on the node host (or is on mobile): *.localhost resolves to the viewer machine loopback, not the node. Open the console on the node host instead.',
      );
      return;
    }
    const ok = await openWebUiExternal(tab.opened.url);
    if (!ok) setOpenError(ta('remote.openExternalFailed'));
  }

  if (!urlSafe) {
    return (
      <div className={active ? 'flex min-h-0 flex-1 flex-col gap-3' : 'hidden'}>
        <div className="flex flex-col items-start gap-3 rounded-xl border border-rose-500/40 bg-rose-500/10 p-6">
          <div className="flex items-center gap-2 text-sm font-semibold text-rose-100">
            <AlertCircle aria-hidden="true" className="h-5 w-5" />
            {ta('remote.webBlockedTitle')}
          </div>
          <p className="text-xs leading-relaxed text-rose-200/90">{ta('remote.webBlockedBody')}</p>
          <p className="break-all rounded-lg border border-rose-500/30 bg-slate-950/60 px-3 py-2 font-mono text-xs text-rose-200">
            {tab.opened.url}
          </p>
          <button type="button" onClick={onClose} className="console-button console-danger">
            {ta('remote.web.closeWindow')}
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className={active ? 'flex min-h-0 flex-1 flex-col gap-3' : 'hidden'}>
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2">
        <div className="flex min-w-0 flex-wrap items-center gap-2 text-xs">
          <span className="font-semibold text-slate-100">{tab.deviceLabel}</span>
          <span className="text-slate-500">/</span>
          <span className="font-medium text-violet-200">{tab.harnessLabel}</span>
          <span className="rounded border border-cyan-500/40 bg-cyan-500/10 px-2 py-0.5 text-[11px] text-cyan-200">
            {isDirect
              ? ta('remote.web.directBadge')
              : tab.opened.cookieIsolated
                ? ta('remote.web.tunnelIsolated')
                : ta('remote.web.tunnel')}
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void handleOpenExternal()}
            className="console-button console-primary"
          >
            <ExternalLink aria-hidden="true" className="h-3.5 w-3.5" />
            {ta('remote.web.openNewTab')}
          </button>
          <button
            type="button"
            disabled={reopening}
            onClick={() => void handleReopen()}
            className="console-button"
          >
            <RotateCw aria-hidden="true" className={`h-3.5 w-3.5 ${reopening ? 'animate-spin' : ''}`} />
            {reopening ? ta('remote.web.reopening') : ta('remote.web.reopen')}
          </button>
          <button type="button" onClick={onClose} className="console-button console-danger">
            {ta('remote.web.closeWindow')}
          </button>
        </div>
      </div>

      {openError ? (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
          {openError}
        </div>
      ) : null}

      {mobileTunnelBlocked ? (
        <div className="flex flex-col items-start gap-3 rounded-xl border border-amber-500/40 bg-amber-500/10 p-6">
          <div className="flex items-center gap-2 text-sm font-semibold text-amber-100">
            <AlertCircle aria-hidden="true" className="h-5 w-5" />
            {ta('remote.web.mobileTunnelTitle')}
          </div>
          <p className="text-xs leading-relaxed text-amber-100/90">{ta('remote.web.mobileTunnelDesc')}</p>
          <p className="text-xs leading-relaxed text-amber-100/90">
            {locale === 'zh-CN'
              ? '原因：独立子域隧道使用 `*.localhost` 作为授权来源，浏览器会把它解析到「运行浏览器的这台设备」而非远端节点。跨设备或非回环控制面访问时该地址不可达，请改用带 Session Token 的网关访问或在节点本机打开。'
              : 'Why: isolated tunnel origins use *.localhost, which browsers resolve to the machine running the browser — not the remote node. Use a Session Token gateway client or open the console on the node itself.'}
          </p>
          <p className="break-all rounded-lg border border-amber-500/30 bg-slate-950/60 px-3 py-2 font-mono text-xs text-amber-100">
            {tab.opened.url}
          </p>
        </div>
      ) : isDirect && !embedDirect ? (
        <div className="flex flex-col items-start gap-3 rounded-xl border border-slate-800 bg-slate-950/60 p-6">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            <Globe2 aria-hidden="true" className="h-5 w-5 text-cyan-300" />
            {ta('remote.web.directTitle')}
          </div>
          <p className="text-xs leading-relaxed text-slate-400">
            {ta('remote.web.directDesc')}
          </p>
          <p className="break-all rounded-lg border border-slate-800 bg-slate-900 px-3 py-2 font-mono text-xs text-cyan-200">
            {tab.opened.url}
          </p>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => void handleOpenExternal()}
              className="console-button console-primary"
            >
              <ExternalLink aria-hidden="true" className="h-4 w-4" />
              {ta('remote.web.openWebNewTab')}
            </button>
            <button
              type="button"
              onClick={() => setEmbedDirect(true)}
              className="console-button"
            >
              {ta('remote.web.embedPreview')}
            </button>
          </div>
        </div>
      ) : (
        <>
          <iframe
            src={tab.opened.url}
            title={`${tab.deviceLabel} - ${tab.harnessLabel} WebUI`}
            sandbox="allow-scripts allow-same-origin allow-forms allow-downloads allow-popups"
            referrerPolicy="no-referrer"
            allow="clipboard-write; fullscreen"
            className={`${fullscreen ? 'min-h-0 flex-1' : 'h-[600px]'} w-full rounded-lg border border-[var(--console-border)] bg-[var(--mhop-embed-bg)]`}
          />
          {fullscreen ? null : (
            <p className="text-xs text-slate-400">
              {ta('remote.web.iframeHint')}
            </p>
          )}
        </>
      )}
    </div>
  );
}

export function RemoteAgentView({ tab = 'workspace', socket }: RemoteAgentViewProps) {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const { data: capabilities } = useCapabilities();
  const isAndroid = capabilities?.platform === 'android';
  const [confirm, confirmDialog] = useConfirm();
  const [sessions, setSessions] = useState<HostSession[]>([]);
  const [proxies, setProxies] = useState<WebProxyView[]>([]);
  const [localHarnesses, setLocalHarnesses] = useState<HarnessView[]>([]);
  const [workspaceRoots, setWorkspaceRoots] = useState<string[]>([]);
  const [remotePeers, setRemotePeers] = useState<RemotePeerView[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [listError, setListError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [directBusyKey, setDirectBusyKey] = useState<string | null>(null);

  // 工作台布局状态
  const [search, setSearch] = useState('');
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [fullscreen, setFullscreen] = useState(false);
  const [openTabs, setOpenTabs] = useState<WorkspaceTab[]>([]);
  const [activeTabId, setActiveTabId] = useState<string | null>(null);
  /** 组网远程设备卡片折叠集合（按 nodeId，默认全部展开）。 */
  const [collapsedPeers, setCollapsedPeers] = useState<Set<string>>(() => new Set());
  /** 活跃 TUI 工作区上报的操作句柄（供标签栏操作菜单调用）。 */
  const [tuiActions, setTuiActions] = useState<TuiPaneActions | null>(null);
  const [sessionMenuOpen, setSessionMenuOpen] = useState(false);
  const sessionMenuRef = useRef<HTMLDivElement>(null);

  const handleTuiActions = useCallback(
    (tabId: string, actions: Omit<TuiPaneActions, 'tabId'> | null) => {
      setTuiActions((prev) => {
        if (!actions) return prev?.tabId === tabId ? null : prev;
        return { tabId, ...actions };
      });
    },
    [],
  );

  const togglePeerCollapsed = useCallback((nodeId: string) => {
    setCollapsedPeers((prev) => {
      const next = new Set(prev);
      if (next.has(nodeId)) next.delete(nodeId);
      else next.add(nodeId);
      return next;
    });
  }, []);

  useEffect(() => {
    setSessionMenuOpen(false);
  }, [activeTabId, fullscreen]);

  useEffect(() => {
    if (!sessionMenuOpen) return;
    const onPointerDown = (event: PointerEvent) => {
      if (sessionMenuRef.current && !sessionMenuRef.current.contains(event.target as Node)) {
        setSessionMenuOpen(false);
      }
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setSessionMenuOpen(false);
    };
    document.addEventListener('pointerdown', onPointerDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('pointerdown', onPointerDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [sessionMenuOpen]);

  // 启动弹窗状态
  const [launchTarget, setLaunchTarget] = useState<LaunchTarget | null>(null);
  const [launchMode, setLaunchMode] = useState<'tui' | 'web'>('tui');
  const [launchWorkspace, setLaunchWorkspace] = useState('');
  const [launchBusy, setLaunchBusy] = useState(false);
  const [launchError, setLaunchError] = useState<string | null>(null);
  const [waitingApproval, setWaitingApproval] = useState(false);
  const launchCancelRef = useRef(false);

  // 记录已处理过的跨页直达 hash，避免轮询重复打开
  const handledHashRef = useRef<string>('');
  const refreshInFlightRef = useRef(false);

  const refreshAll = useCallback(async (quiet = false) => {
    if (refreshInFlightRef.current) return;
    refreshInFlightRef.current = true;
    if (!quiet) setRefreshing(true);
    try {
      const results = await Promise.allSettled([
        isAndroid ? Promise.resolve(null) : listHostSessions(),
        isAndroid
          ? Promise.resolve(null)
          : listHarnesses(false),
        isAndroid ? Promise.resolve(null) : listWebProxies(),
        listRemotePeers(),
      ]);
      const problems: string[] = [];
      const [sesResult, harnessResult, proxyResult, peerResult] = results;
      if (sesResult.status === 'fulfilled') {
        if (sesResult.value) {
          setSessions(sesResult.value.sessions ?? []);
          if (sesResult.value.workspaceRoots) setWorkspaceRoots(sesResult.value.workspaceRoots);
        }
      } else if (!isAndroid) {
        problems.push(describeHostError(sesResult.reason, 'list'));
      }
      if (harnessResult.status === 'fulfilled') {
        if (harnessResult.value) {
          setLocalHarnesses(harnessResult.value.harnesses ?? []);
          if (harnessResult.value.workspaceRoots) setWorkspaceRoots(harnessResult.value.workspaceRoots);
        }
      } else if (!isAndroid) {
        problems.push(describeHostError(harnessResult.reason, 'list'));
      }
      if (proxyResult.status === 'fulfilled') {
        if (proxyResult.value) setProxies(proxyResult.value);
      } else if (!isAndroid) {
        problems.push(describeHostError(proxyResult.reason, 'list'));
      }
      if (peerResult.status === 'fulfilled') {
        setRemotePeers(peerResult.value);
      } else {
        problems.push(describeHostError(peerResult.reason, 'list'));
      }
      // 不再吞掉单条接口失败，也不在轮询时清空用户刚看到的操作错误。
      setListError(problems.length > 0 ? Array.from(new Set(problems)).join('；') : null);
    } finally {
      refreshInFlightRef.current = false;
      setLoading(false);
      setRefreshing(false);
    }
  }, [isAndroid]);

  useEffect(() => {
    void refreshAll(false);
  }, [refreshAll]);

  // 审批与调用记录统一在安全模块，旧页签/旧书签自动跳转。
  useEffect(() => {
    if (tab === 'approvals' && typeof location !== 'undefined') {
      location.hash = 'security-approvals';
    }
  }, [tab]);

  // 定时轮询 + 切回标签页立即刷新
  useEffect(() => {
    if (tab !== 'workspace' || isMockEnabled()) return;
    const timer = window.setInterval(() => {
      if (document.visibilityState === 'visible') void refreshAll(true);
    }, SESSION_POLL_MS);
    return () => window.clearInterval(timer);
  }, [tab, refreshAll]);

  useVisibilityRefresh(() => {
    if (tab === 'workspace' && !isMockEnabled()) void refreshAll(true);
  });

  // 全局 WebSocket 事件到达（节点上下线 / 智能体调用 / 审批）时主动刷新，不依赖下一轮轮询。
  const wsTick = `${socket?.peerStates.map((p) => `${p.nodeId}:${p.up}`).join(',') ?? ''}|${socket?.agentCalls[0]?.atMs ?? ''}|${socket?.approvals[0]?.atMs ?? ''}`;
  const lastWsTickRef = useRef(wsTick);
  useEffect(() => {
    if (lastWsTickRef.current === wsTick) return;
    lastWsTickRef.current = wsTick;
    if (tab === 'workspace' && !isMockEnabled()) void refreshAll(true);
  }, [wsTick, tab, refreshAll]);

  // 注意：隧道授权由后端按 TTL 自动过期，切页或卸载不再统一撤销，
  // 避免用户切去其他控制台页面再回来时 WebUI 标签被误杀（显式关标签才撤销）。

  const openOrFocusTuiTab = useCallback((entry: Omit<TuiWorkspaceTab, 'kind' | 'id'>) => {
    const id = `${entry.scope}:${entry.peer}:tui:${entry.sessionId}`;
    setOpenTabs((prev) => {
      if (prev.some((t) => t.id === id)) return prev;
      return [...prev, { kind: 'tui', id, ...entry }];
    });
    setActiveTabId(id);
  }, []);

  // 处理来自「智能体协同」「快速面板」的跨页直达（#remote-workspace&peer=...&session=...）
  useEffect(() => {
    if (tab !== 'workspace' || loading || typeof location === 'undefined') return;
    const rawHash = location.hash;
    if (!rawHash || rawHash === handledHashRef.current) return;
    const intent = parseRemoteHashIntent(rawHash);
    if (!intent) return;
    if (intent.peer === 'local' && intent.sessionId) {
      handledHashRef.current = rawHash;
      const localMatch = sessions.find((s) => s.id === intent.sessionId);
      const harnessLabel = localMatch
        ? (localHarnesses.find((h) => h.id === localMatch.provider)?.label ?? localMatch.provider)
        : ta('remote.defaultHarness');
      openOrFocusTuiTab({
        scope: 'local',
        peer: 'local',
        deviceLabel: ta('common.local'),
        sessionId: intent.sessionId,
        harnessLabel,
        workspace: localMatch?.workspace ?? null,
      });
    } else if (intent.peer && intent.sessionId) {
      handledHashRef.current = rawHash;
      const peerMatch = remotePeers.find(
        (p) => p.nodeId === intent.peer || p.alias === intent.peer,
      );
      const sesMatch = peerMatch?.sessions.find((s) => s.id === intent.sessionId);
      openOrFocusTuiTab({
        scope: 'remote',
        peer: peerMatch?.nodeId ?? intent.peer,
        deviceLabel: peerMatch ? peerDisplayName(peerMatch) : intent.peer,
        sessionId: intent.sessionId,
        harnessLabel: sesMatch?.provider ?? tAgents('remote.defaultHarness', undefined, locale),
        workspace: sesMatch?.workspace ?? null,
      });
    } else if (intent.peer) {
      handledHashRef.current = rawHash;
      setSearch(intent.peer);
    }
  }, [tab, loading, sessions, localHarnesses, remotePeers, openOrFocusTuiTab, locale]);

  const harnessLabelById = useMemo(() => {
    const map = new Map<string, string>();
    for (const h of localHarnesses) map.set(h.id, h.label);
    return map;
  }, [localHarnesses]);

  const activeLocalSessions = useMemo(
    () => sessions.filter((s) => !isFinishedSession(s)),
    [sessions],
  );
  const finishedLocalSessions = useMemo(
    () => sessions.filter((s) => isFinishedSession(s)),
    [sessions],
  );

  const readyLocalHarnesses = useMemo(
    () =>
      localHarnesses.filter(
        (h) =>
          h.enabled
          && h.allowed
          && (h.kind === 'external_web'
            || h.kind === 'custom_cli'
            || h.scan?.installed === true
            || (h.scan?.detectedWebPorts?.length ?? 0) > 0
            || h.id === 'shell'),
      ),
    [localHarnesses],
  );

  const kw = search.trim().toLowerCase();

  const filteredLocalSessions = useMemo(
    () =>
      activeLocalSessions.filter(
        (s) =>
          !kw
          || '本机'.includes(kw)
          || tAgents('common.local', undefined, locale).toLowerCase().includes(kw)
          || s.provider.toLowerCase().includes(kw)
          || (harnessLabelById.get(s.provider)?.toLowerCase().includes(kw) ?? false)
          || (s.workspace?.toLowerCase().includes(kw) ?? false),
      ),
    [activeLocalSessions, kw, harnessLabelById, locale],
  );

  const filteredLocalHarnesses = useMemo(
    () =>
      readyLocalHarnesses.filter(
        (h) =>
          !kw
          || '本机'.includes(kw)
          || tAgents('common.local', undefined, locale).toLowerCase().includes(kw)
          || h.label.toLowerCase().includes(kw)
          || h.id.toLowerCase().includes(kw),
      ),
    [readyLocalHarnesses, kw, locale],
  );

  const filteredRemotePeers = useMemo(
    () =>
      remotePeers.filter((p) => {
        if (!kw) return true;
        const deviceHit =
          (p.alias?.toLowerCase().includes(kw) ?? false)
          || p.nodeId.toLowerCase().includes(kw)
          || (p.virtualIpv4?.includes(kw) ?? false);
        const harnessHit = p.harnesses.some(
          (h) => h.label.toLowerCase().includes(kw) || h.id.toLowerCase().includes(kw),
        );
        const sessionHit = p.sessions.some(
          (s) => s.provider.toLowerCase().includes(kw) || (s.workspace?.toLowerCase().includes(kw) ?? false),
        );
        return deviceHit || harnessHit || sessionHit;
      }),
    [remotePeers, kw],
  );

  function closeTab(id: string) {
    const target = openTabs.find((t) => t.id === id);
    if (target?.kind === 'web') {
      if (target.legacyProxyId && target.opened.grantId) {
        void revokeBrowserSession(target.legacyProxyId, target.opened.grantId);
      } else if (target.opened.grantId) {
        void revokeRemoteWebSession(target.opened.grantId);
      }
    }
    setOpenTabs((prev) => {
      const next = prev.filter((t) => t.id !== id);
      if (activeTabId === id) {
        setActiveTabId(next[next.length - 1]?.id ?? null);
      }
      return next;
    });
  }

  function openLaunchDialog(target: LaunchTarget, preferredMode?: 'tui' | 'web') {
    setLaunchTarget(target);
    const defaultMode: 'tui' | 'web' =
      preferredMode === 'web' && target.canWeb
        ? 'web'
        : preferredMode === 'tui' && target.canTui
          ? 'tui'
          : target.canTui
            ? 'tui'
            : 'web';
    setLaunchMode(defaultMode);
    setLaunchWorkspace(target.defaultWorkspace);
    setLaunchError(null);
  }

  function localHarnessTarget(h: HarnessView, port?: number): LaunchTarget {
    return {
      scope: 'local',
      peer: 'local',
      deviceLabel: ta('common.local'),
      harnessId: h.id,
      harnessLabel: h.label,
      canTui: h.capabilities.tui && (h.tuiArgv.length > 0 || !h.requiresExplicitArgv),
      canWeb: h.capabilities.nativeWebUi,
      defaultWorkspace: h.defaultWorkspace ?? '',
      detectedPort: port ?? h.scan?.detectedWebPorts?.[0],
      tuiArgv: h.tuiArgv,
      webAccessMode: h.externalWeb?.accessMode ?? null,
    };
  }

  function remoteHarnessTarget(peer: RemotePeerView, h: RemoteHarnessSummary): LaunchTarget {
    return {
      scope: 'remote',
      peer: peer.nodeId,
      deviceLabel: peerDisplayName(peer),
      harnessId: h.id,
      harnessLabel: h.label,
      canTui: h.tui,
      canWeb: h.webUi,
      defaultWorkspace: h.defaultWorkspace ?? '',
      detectedPort: h.detectedWebPorts?.[0] ?? h.webPort ?? undefined,
      webAccessMode: h.webAccessMode ?? null,
    };
  }

  /** 真正执行启动：复用于直接点击（默认目录）和弹窗（自定义目录）。 */
  async function runLaunch(target: LaunchTarget, mode: 'tui' | 'web', workspaceRaw: string) {
    const workspace = workspaceRaw.trim() || undefined;
    if (target.scope === 'local') {
      if (mode === 'tui') {
        const argv = target.tuiArgv && target.tuiArgv.length > 0 ? target.tuiArgv : [target.harnessId];
        const created = await createHostSession({
          provider: target.harnessId,
          argv,
          workspace,
          cwd: workspace,
          interaction: 'interactive',
        });
        if (launchCancelRef.current) {
          await sessionAction(created.id, 'terminate').catch(() => undefined);
          void refreshAll(true);
          return;
        }
        openOrFocusTuiTab({
          scope: 'local',
          peer: 'local',
          deviceLabel: target.deviceLabel,
          sessionId: created.id,
          harnessLabel: target.harnessLabel,
          workspace: created.workspace,
        });
      } else {
        const opened = await openLocalHarnessWeb(target.harnessId, {
          workspace,
          targetPort: target.detectedPort,
        });
        if (launchCancelRef.current) {
          if (opened.grantId) await revokeRemoteWebSession(opened.grantId).catch(() => undefined);
          return;
        }
        const tabId = `local:web:${opened.grantId ?? opened.url}`;
        setOpenTabs((prev) => [
          ...prev.filter((t) => t.id !== tabId),
          {
            kind: 'web',
            id: tabId,
            scope: 'local',
            peer: 'local',
            deviceLabel: target.deviceLabel,
            harnessId: target.harnessId,
            harnessLabel: target.harnessLabel,
            opened,
            workspace: workspace ?? null,
            targetPort: target.detectedPort,
          },
        ]);
        setActiveTabId(tabId);
      }
    } else if (mode === 'tui') {
      const created = await createRemoteSession(target.peer, {
        harnessId: target.harnessId,
        mode: 'tui',
        workspace,
      });
      if (launchCancelRef.current) {
        await actRemoteSession(target.peer, created.session.id, 'terminate').catch(() => undefined);
        void refreshAll(true);
        return;
      }
      openOrFocusTuiTab({
        scope: 'remote',
        peer: target.peer,
        deviceLabel: target.deviceLabel,
        sessionId: created.session.id,
        harnessLabel: target.harnessLabel,
        workspace: created.session.workspace ?? workspace ?? null,
      });
    } else {
      const opened = await openRemoteWebSession(target.peer, {
        harnessId: target.harnessId,
        workspace,
        targetPort: target.detectedPort,
      });
      if (launchCancelRef.current) {
        if (opened.grantId) await revokeRemoteWebSession(opened.grantId).catch(() => undefined);
        return;
      }
      const tabId = `remote:${target.peer}:web:${opened.grantId ?? opened.url}`;
      setOpenTabs((prev) => [
        ...prev.filter((t) => t.id !== tabId),
        {
          kind: 'web',
          id: tabId,
          scope: 'remote',
          peer: target.peer,
          deviceLabel: target.deviceLabel,
          harnessId: target.harnessId,
          harnessLabel: target.harnessLabel,
          opened,
          workspace: workspace ?? null,
          targetPort: target.detectedPort,
        },
      ]);
      setActiveTabId(tabId);
    }
    void refreshAll(true);
  }

  /** 单击智能体默认直接复用默认工作目录启动，不再强制弹窗。 */
  async function directLaunch(target: LaunchTarget, mode: 'tui' | 'web') {
    const key = `${target.scope}:${target.peer}:${target.harnessId}:${mode}`;
    if (directBusyKey) return;
    launchCancelRef.current = false;
    setWaitingApproval(false);
    const waitTimer = window.setTimeout(() => {
      if (!launchCancelRef.current) setWaitingApproval(true);
    }, 3000);
    setDirectBusyKey(key);
    setError(null);
    setNotice(null);
    try {
      await runLaunch(target, mode, target.defaultWorkspace);
      if (launchCancelRef.current) {
        setNotice(locale === 'zh-CN' ? '已取消本次启动等待。' : 'Launch wait cancelled.');
      } else {
        setNotice(
          ta(mode === 'web' ? 'remote.directLaunchedWeb' : 'remote.directLaunchedTui', {
            device: target.deviceLabel,
            harness: target.harnessLabel,
          }),
        );
      }
    } catch (err) {
      if (!launchCancelRef.current) setError(describeHostError(err, mode === 'web' ? 'web' : 'create'));
    } finally {
      window.clearTimeout(waitTimer);
      setWaitingApproval(false);
      setDirectBusyKey(null);
    }
  }

  async function handleConfirmLaunch() {
    if (!launchTarget) return;
    launchCancelRef.current = false;
    setWaitingApproval(false);
    const waitTimer = window.setTimeout(() => {
      if (!launchCancelRef.current) setWaitingApproval(true);
    }, 3000);
    setLaunchBusy(true);
    setLaunchError(null);
    try {
      await runLaunch(launchTarget, launchMode, launchWorkspace);
      if (!launchCancelRef.current) setLaunchTarget(null);
      else setLaunchError(locale === 'zh-CN' ? '已取消启动等待，未打开新工作区。' : 'Launch wait cancelled.');
    } catch (err) {
      if (!launchCancelRef.current) setLaunchError(describeHostError(err, launchMode === 'web' ? 'web' : 'create'));
    } finally {
      window.clearTimeout(waitTimer);
      setWaitingApproval(false);
      setLaunchBusy(false);
    }
  }

  /** 对本机已有归属反代的会话，严格按 `ownerSessionId` 精确匹配打开浏览器 Web 会话。 */
  async function openBoundLocalProxy(session: HostSession) {
    const proxy = proxyForSession(proxies, session.id);
    if (!proxy) return;
    const support = currentBrowserSessionSupport();
    if (!support.supported) {
      setError(support.reason ?? ta('remote.web.unsupportedBrowser'));
      return;
    }
    setError(null);
    try {
      const issued = await issueSessionToken({
        sessionId: session.id,
        permissions: ['web_proxy'],
      });
      const browser = await createBrowserSession(proxy.id, issued.token);
      const tabId = `local:web:${browser.grantId}`;
      setOpenTabs((prev) => [
        ...prev,
        {
          kind: 'web',
          id: tabId,
          scope: 'local',
          peer: 'local',
          deviceLabel: ta('common.local'),
          harnessId: session.provider,
          harnessLabel: harnessLabelById.get(session.provider) ?? session.provider,
          legacyProxyId: proxy.id,
          opened: {
            accessMode: 'tunnel',
            grantId: browser.grantId,
            peer: 'local',
            harnessId: session.provider,
            sessionId: session.id,
            proxyId: proxy.id,
            origin: browser.origin,
            url: browser.url,
            expiresAtMs: browser.expiresAtMs,
            cookieIsolated: false,
          },
        },
      ]);
      setActiveTabId(tabId);
    } catch (err) {
      setError(describeHostError(err, 'web'));
    }
  }

  async function handleTerminateTab(target: TuiWorkspaceTab) {
    const ok = await confirm({
      title: ta('remote.terminateTitle', { device: target.deviceLabel, harness: target.harnessLabel }),
      message: ta('remote.terminateMessage'),
      confirmText: ta('remote.terminate'),
      tone: 'danger',
    });
    if (!ok) return;
    try {
      if (target.scope === 'local') {
        await sessionAction(target.sessionId, 'terminate');
      } else {
        await actRemoteSession(target.peer, target.sessionId, 'terminate');
      }
      closeTab(target.id);
      setNotice(ta('remote.terminated', { harness: target.harnessLabel }));
      void refreshAll(true);
    } catch (err) {
      setError(describeHostError(err, 'action'));
    }
  }

  async function handleCleanupFinished() {
    if (finishedLocalSessions.length === 0) return;
    const ok = await confirm({
      title: ta('remote.cleanupTitle', { count: finishedLocalSessions.length }),
      message: ta('remote.cleanupMessage'),
      confirmText: ta('remote.cleanupConfirm'),
    });
    if (!ok) return;
    setError(null);
    let cleaned = 0;
    for (const session of finishedLocalSessions) {
      if (!isFinishedSession(session)) continue;
      try {
        await removeHostSession(session.id);
        cleaned += 1;
      } catch {
        /* 跳过单条失败 */
      }
    }
    setNotice(ta('remote.cleaned', { count: cleaned }));
    void refreshAll(true);
  }

  async function handleReopenWebTab(target: WebWorkspaceTab) {
    try {
      const reopened =
        target.scope === 'local'
          ? await openLocalHarnessWeb(target.harnessId, {
              workspace: target.workspace ?? undefined,
              targetPort: target.targetPort,
            })
          : await openRemoteWebSession(target.peer, {
              harnessId: target.harnessId,
              workspace: target.workspace ?? undefined,
              targetPort: target.targetPort,
            });
      setOpenTabs((prev) =>
        prev.map((item) =>
          item.id === target.id && item.kind === 'web'
            ? { ...item, opened: reopened, legacyProxyId: undefined }
            : item,
        ),
      );
      // 先成功拿到新授权并替换标签页，再撤销旧授权，避免重开失败时旧窗口也失效。
      const oldGrant = target.opened.grantId;
      if (target.legacyProxyId && oldGrant) {
        await revokeBrowserSession(target.legacyProxyId, oldGrant);
      } else if (oldGrant && oldGrant !== reopened.grantId) {
        await revokeRemoteWebSession(oldGrant);
      }
    } catch (err) {
      setError(describeHostError(err, 'web'));
    }
  }

  function resolveSessionState(t: TuiWorkspaceTab): string {
    if (t.scope === 'local') {
      return sessions.find((s) => s.id === t.sessionId)?.state ?? 'running';
    }
    const peer = remotePeers.find((p) => p.nodeId === t.peer);
    return peer?.sessions.find((s) => s.id === t.sessionId)?.state ?? 'running';
  }

  // 页签 2：本机智能体
  if (tab === 'harnesses') {
    if (isAndroid) {
      return (
        <div className="space-y-4">
          <StateBanner
            kind="empty"
            message={ta('remote.androidNoHostTitle')}
            detail={ta('remote.androidNoHostDetail')}
          />
          <div>
            <a href="#remote-workspace" className="console-button console-primary inline-flex text-xs">
              {ta('remote.backToWorkspace')}
            </a>
          </div>
        </div>
      );
    }
    return (
      <>
        <LocalHarnessesTab
          onOpenLocalTui={(harness) => {
            location.hash = 'remote-workspace';
            void directLaunch(localHarnessTarget(harness), 'tui');
          }}
          onOpenLocalWeb={(harness, port) => {
            location.hash = 'remote-workspace';
            void directLaunch(localHarnessTarget(harness, port), 'web');
          }}
          onCatalogChanged={() => void refreshAll(true)}
        />
        {confirmDialog}
      </>
    );
  }

  const activeTab = openTabs.find((item) => item.id === activeTabId) ?? null;
  const activeTuiActions =
    activeTab?.kind === 'tui' && tuiActions?.tabId === activeTab.id ? tuiActions : null;

  // 页签 1：会话工作台（默认）
  return (
    <div
      className={
        fullscreen
          ? 'fixed inset-0 z-50 flex h-[100dvh] max-h-[100dvh] flex-col gap-3 overflow-hidden bg-[var(--mhop-body-bg)] p-4'
          : 'space-y-4'
      }
    >
      {listError || error ? (
        <StateBanner
          kind="error"
          message={ta('remote.workspaceError')}
          detail={listError || error || undefined}
          onRetry={() => void refreshAll(false)}
        />
      ) : null}
      {notice ? (
        <p
          role="status"
          className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-200"
        >
          {notice}
        </p>
      ) : null}
      {waitingApproval ? (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-100">
          <span>
            {locale === 'zh-CN'
              ? '等待对端审批中…（批准后自动继续执行；也可取消本次等待）'
              : 'Waiting for approval… (resumes automatically once approved; you can cancel waiting)'}
          </span>
          <button
            type="button"
            className="console-button"
            onClick={() => {
              launchCancelRef.current = true;
              setWaitingApproval(false);
            }}
          >
            {locale === 'zh-CN' ? '取消等待' : 'Cancel wait'}
          </button>
        </div>
      ) : null}

      <div
        className={
          fullscreen
            ? 'flex min-h-0 flex-1 flex-col gap-4 md:flex-row'
            : `grid grid-cols-1 gap-4 ${sidebarOpen ? 'lg:grid-cols-[290px_minmax(0,1fr)]' : ''}`
        }
      >
        {/* 左栏：全网设备与会话树 */}
        {sidebarOpen ? (
          <aside
            className={`flex flex-col gap-3 rounded-xl border border-slate-800 bg-slate-950/60 p-3 ${
              fullscreen ? 'w-full shrink-0 overflow-y-auto md:w-[280px] md:max-w-[42vw]' : ''
            }`}
          >
            <div className="flex items-center gap-2">
              <div className="relative flex-1">
                <Search
                  aria-hidden="true"
                  className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400"
                />
                <input
                  type="search"
                  aria-label={ta('remote.searchAria')}
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder={ta('remote.searchPlaceholder')}
                  className="console-input w-full pl-9 text-xs"
                />
              </div>
              <button
                type="button"
                aria-label={ta('remote.refreshAria')}
                onClick={() => void refreshAll(false)}
                disabled={refreshing || isMockEnabled()}
                className="console-button px-2.5"
              >
                <RefreshCw aria-hidden="true" className={`h-4 w-4 ${refreshing ? 'animate-spin' : ''}`} />
              </button>
            </div>

            {loading && localHarnesses.length === 0 && remotePeers.length === 0 ? (
              <p className="py-4 text-center text-xs text-slate-400">{ta('remote.loadingTree')}</p>
            ) : (
              <div className="space-y-4">
                {/* 本机设备 */}
                {isAndroid ? (
                  <section className="space-y-1.5 rounded-lg border border-slate-800/80 bg-slate-950/40 p-2.5">
                    <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
                      <span className="h-2 w-2 rounded-full bg-emerald-400" aria-hidden="true" />
                      <Laptop aria-hidden="true" className="h-3.5 w-3.5 text-cyan-300" />
                      <span>{ta('remote.androidLocalLabel')}</span>
                    </div>
                    <p className="text-[11px] leading-relaxed text-slate-400">
                      {ta('remote.androidLocalHint')}
                    </p>
                  </section>
                ) : (
                  <section className="space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2 text-xs font-semibold text-slate-100">
                        <span className="h-2 w-2 rounded-full bg-emerald-400" aria-hidden="true" />
                        <Laptop aria-hidden="true" className="h-3.5 w-3.5 text-cyan-300" />
                        <span>{ta('common.local')}</span>
                      </div>
                      <a href="#remote-harnesses" className="console-link text-xs">
                        {ta('remote.manage')}
                      </a>
                    </div>

                    {/* 本机运行中会话 */}
                    {filteredLocalSessions.length > 0 ? (
                      <div className="space-y-1">
                        <p className="text-[11px] text-slate-400">{ta('remote.runningSessionsCount', { count: filteredLocalSessions.length })}</p>
                        {filteredLocalSessions.map((session) => {
                          const badge = stateBadge(session.state, ta);
                          const label = harnessLabelById.get(session.provider) ?? session.provider;
                          const boundProxy = proxyForSession(proxies, session.id);
                          return (
                            <div key={session.id} className="flex items-center gap-1">
                              <button
                                type="button"
                                onClick={() =>
                                  openOrFocusTuiTab({
                                    scope: 'local',
                                    peer: 'local',
                                    deviceLabel: ta('common.local'),
                                    sessionId: session.id,
                                    harnessLabel: label,
                                    workspace: session.workspace,
                                  })
                                }
                                className="flex min-h-10 flex-1 items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-900/70 px-2.5 py-2 text-left text-xs text-slate-200 transition-colors hover:border-cyan-500/40"
                              >
                                <span className="flex min-w-0 items-center gap-2">
                                  <span className={`h-2 w-2 shrink-0 rounded-full ${badge.dot}`} aria-hidden="true" />
                                  <span className="truncate font-medium">{label}</span>
                                </span>
                                {session.workspace ? (
                                  <span className="max-w-[90px] truncate font-mono text-[11px] text-slate-400">
                                    {shortWorkspace(session.workspace)}
                                  </span>
                                ) : null}
                              </button>
                              {boundProxy ? (
                                <button
                                  type="button"
                                  aria-label={ta('remote.openWebWindowAria', { label })}
                                  onClick={() => void openBoundLocalProxy(session)}
                                  className="console-button px-2.5"
                                >
                                  <Globe2 aria-hidden="true" className="h-4 w-4 text-violet-300" />
                                </button>
                              ) : null}
                            </div>
                          );
                        })}
                      </div>
                    ) : null}

                    {/* 本机可用智能体 */}
                    <div className="space-y-1">
                      <p className="text-[11px] text-slate-400">{ta('remote.launchLocal')}</p>
                      {filteredLocalHarnesses.length === 0 ? (
                        <a
                          href="#remote-harnesses"
                          className="console-button w-full justify-center text-xs"
                        >
                          <Plus aria-hidden="true" className="h-3.5 w-3.5" />
                          {ta('remote.scanLocalBtn')}
                        </a>
                      ) : (
                        filteredLocalHarnesses.map((h) => {
                          const target = localHarnessTarget(h);
                          const mode: 'tui' | 'web' = target.canTui ? 'tui' : 'web';
                          const key = `${target.scope}:${target.peer}:${target.harnessId}:${mode}`;
                          return (
                            <div key={h.id} className="flex items-stretch gap-1">
                              <button
                                type="button"
                                disabled={isMockEnabled() || directBusyKey !== null}
                                onClick={() => void directLaunch(target, mode)}
                                className="flex min-h-10 flex-1 items-center justify-between gap-2 rounded-lg border border-slate-800/80 bg-slate-950/50 px-2.5 py-2 text-left text-xs text-slate-200 transition-colors hover:border-cyan-500/40 disabled:opacity-50"
                              >
                                <span className="flex min-w-0 items-center gap-2">
                                  {mode === 'web' ? (
                                    <Globe2 aria-hidden="true" className="h-3.5 w-3.5 shrink-0 text-violet-300" />
                                  ) : (
                                    <TerminalSquare aria-hidden="true" className="h-3.5 w-3.5 shrink-0 text-cyan-300" />
                                  )}
                                  <span className="truncate">{h.label}</span>
                                </span>
                                <span className="shrink-0 text-[11px] text-slate-400">
                                  {directBusyKey === key
                                    ? ta('remote.launching')
                                    : mode === 'web'
                                      ? 'WebUI'
                                      : 'TUI'}
                                </span>
                              </button>
                              {target.canTui && target.canWeb ? (
                                <button
                                  type="button"
                                  disabled={isMockEnabled() || directBusyKey !== null}
                                  onClick={() => void directLaunch(target, 'web')}
                                  aria-label={`${ta('remote.modeWeb')} · ${h.label}`}
                                  title={ta('remote.launchWeb')}
                                  className="console-button px-2"
                                >
                                  <Globe2 aria-hidden="true" className="h-3.5 w-3.5 text-violet-300" />
                                </button>
                              ) : null}
                              <button
                                type="button"
                                disabled={isMockEnabled() || directBusyKey !== null}
                                onClick={() => openLaunchDialog(target, mode)}
                                aria-label={`${ta('remote.customWorkspace')} · ${h.label}`}
                                title={ta('remote.customWorkspace')}
                                className="console-button px-2"
                              >
                                <FolderOpen aria-hidden="true" className="h-3.5 w-3.5" />
                              </button>
                            </div>
                          );
                        })
                      )}
                    </div>

                    {finishedLocalSessions.length > 0 ? (
                      <button
                        type="button"
                        onClick={() => void handleCleanupFinished()}
                        className="console-button w-full justify-center text-xs"
                      >
                        <Trash2 aria-hidden="true" className="h-3.5 w-3.5" />
                        {ta('remote.cleanupBtn', { count: finishedLocalSessions.length })}
                      </button>
                    ) : null}
                  </section>
                )}

                {/* 组网远程设备 */}
                <section className="space-y-3 border-t border-slate-800/80 pt-3">
                  <p className="text-xs font-semibold text-slate-300">
                    {ta('remote.peersHeading', { count: filteredRemotePeers.length })}
                  </p>
                  {filteredRemotePeers.length === 0 ? (
                    <p className="rounded-lg border border-slate-800/80 bg-slate-950/40 px-3 py-2.5 text-xs leading-relaxed text-slate-400">
                      {ta('remote.peersEmpty')}
                    </p>
                  ) : (
                    filteredRemotePeers.map((peer) => {
                      const peerLabel = peerDisplayName(peer);
                      const pathMeta = formatPeerPath(peer.pathTier, peer.rttMs, ta);
                      const activeSessions = peer.sessions.filter((s) => isActiveSessionState(s.state));
                      const collapsed = collapsedPeers.has(peer.nodeId);
                      return (
                        <div
                          key={peer.nodeId}
                          className="rounded-lg border border-slate-800/80 bg-slate-950/40"
                        >
                          <button
                            type="button"
                            onClick={() => togglePeerCollapsed(peer.nodeId)}
                            aria-expanded={!collapsed}
                            aria-label={ta(collapsed ? 'remote.expandPeer' : 'remote.collapsePeer', {
                              device: peerLabel,
                            })}
                            className="flex w-full items-start gap-2 rounded-lg p-2.5 text-left transition-colors hover:bg-slate-900/40"
                          >
                            <ChevronDown
                              aria-hidden="true"
                              className={`mt-0.5 h-3.5 w-3.5 shrink-0 text-slate-400 transition-transform ${
                                collapsed ? '-rotate-90' : ''
                              }`}
                            />
                            <div className="min-w-0 flex-1">
                              <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-100">
                                <span
                                  className={`h-2 w-2 shrink-0 rounded-full ${peer.online ? 'bg-emerald-400' : 'bg-slate-500'}`}
                                  aria-hidden="true"
                                />
                                <Server aria-hidden="true" className="h-3.5 w-3.5 shrink-0 text-violet-300" />
                                <span className="truncate">{peerLabel}</span>
                              </div>
                              <p className="mt-0.5 font-mono text-[11px] text-slate-400">
                                {[peer.virtualIpv4, pathMeta].filter(Boolean).join(' · ') || ta('common.online')}
                              </p>
                            </div>
                          </button>

                          {!collapsed ? (
                            <div className="space-y-2 px-2.5 pb-2.5">
                              {peer.error ? (
                            <p className="flex flex-wrap items-start gap-1.5 rounded border border-amber-500/30 bg-amber-500/10 px-2 py-1.5 text-[11px] leading-relaxed text-amber-200">
                              <AlertCircle aria-hidden="true" className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                              <span className="min-w-0 flex-1">
                                {friendlyPeerError(peer.error, ta)}
                                {/审批|approval|permission|denied|forbidden|权限|未共享/i.test(peer.error) ? (
                                  <span className="mt-0.5 block text-[11px] text-amber-100/90">
                                    {locale === 'zh-CN'
                                      ? '这是对端设备的准入/审批限制：需对端机主在对端的「安全中心 → 审批与策略 / 访问与 ACL」批准本设备（NodeId）或调整对端信任模式/共享设置，改本机安全页无法放行对端。'
                                      : 'This is enforced by the remote device: ask the remote owner to approve this device NodeId or adjust trust/sharing on the remote security settings. Changing your local security page cannot bypass it.'}
                                  </span>
                                ) : null}
                              </span>
                              {/白名单|allowed_callers|未授权|allowlist/i.test(peer.error) &&
                              !/对端|remote peer|审批|approval|permission|denied|forbidden/i.test(peer.error) ? (
                                <a href="#security-access" className="console-link shrink-0 text-[11px]">
                                  {ta('remote.goAuthorize')}
                                </a>
                              ) : null}
                            </p>
                          ) : (
                            <>
                              {activeSessions.length > 0 ? (
                                <div className="space-y-1">
                                  <p className="text-[11px] text-slate-400">{ta('remote.runningSessions')}</p>
                                  {activeSessions.map((ses: RemoteSessionSummary) => {
                                    const badge = stateBadge(ses.state, ta);
                                    return (
                                      <button
                                        key={ses.id}
                                        type="button"
                                        onClick={() =>
                                          openOrFocusTuiTab({
                                            scope: 'remote',
                                            peer: peer.nodeId,
                                            deviceLabel: peerLabel,
                                            sessionId: ses.id,
                                            harnessLabel: ses.provider,
                                            workspace: ses.workspace ?? null,
                                          })
                                        }
                                        className="flex min-h-10 w-full items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-900/70 px-2.5 py-2 text-left text-xs text-slate-200 transition-colors hover:border-cyan-500/40"
                                      >
                                        <span className="flex min-w-0 items-center gap-2">
                                          <span className={`h-2 w-2 shrink-0 rounded-full ${badge.dot}`} aria-hidden="true" />
                                          <span className="truncate">{ses.provider}</span>
                                        </span>
                                        {ses.workspace ? (
                                          <span className="max-w-[80px] truncate font-mono text-[11px] text-slate-400">
                                            {shortWorkspace(ses.workspace)}
                                          </span>
                                        ) : null}
                                      </button>
                                    );
                                  })}
                                </div>
                              ) : null}

                              {peer.harnesses.length === 0 ? (
                                <p className="text-[11px] leading-relaxed text-slate-400">
                                  {ta('remote.peerNoShared')}
                                </p>
                              ) : (
                                <div className="space-y-1">
                                  <p className="text-[11px] text-slate-400">{ta('remote.availableHarnesses')}</p>
                                  {peer.harnesses.map((h) => {
                                    const target = remoteHarnessTarget(peer, h);
                                    const mode: 'tui' | 'web' = target.canTui ? 'tui' : 'web';
                                    const key = `${target.scope}:${target.peer}:${target.harnessId}:${mode}`;
                                    return (
                                      <div key={h.id} className="flex items-stretch gap-1">
                                        <button
                                          type="button"
                                          disabled={directBusyKey !== null}
                                          onClick={() => void directLaunch(target, mode)}
                                          className="flex min-h-10 flex-1 items-center justify-between gap-2 rounded-lg border border-slate-800/80 bg-slate-950/60 px-2.5 py-2 text-left text-xs text-slate-200 transition-colors hover:border-cyan-500/40 disabled:opacity-50"
                                        >
                                          <span className="flex min-w-0 items-center gap-2">
                                            {mode === 'web' ? (
                                              <Globe2 aria-hidden="true" className="h-3.5 w-3.5 shrink-0 text-violet-300" />
                                            ) : (
                                              <TerminalSquare aria-hidden="true" className="h-3.5 w-3.5 shrink-0 text-cyan-300" />
                                            )}
                                            <span className="truncate">{h.label}</span>
                                          </span>
                                          <span className="shrink-0 text-[11px] text-slate-400">
                                            {directBusyKey === key
                                              ? ta('remote.launching')
                                              : mode === 'web'
                                                ? 'WebUI'
                                                : 'TUI'}
                                          </span>
                                        </button>
                                        {target.canTui && target.canWeb ? (
                                          <button
                                            type="button"
                                            disabled={directBusyKey !== null}
                                            onClick={() => void directLaunch(target, 'web')}
                                            aria-label={`${ta('remote.modeWeb')} · ${h.label}`}
                                            title={ta('remote.launchWeb')}
                                            className="console-button px-2"
                                          >
                                            <Globe2 aria-hidden="true" className="h-3.5 w-3.5 text-violet-300" />
                                          </button>
                                        ) : null}
                                        <button
                                          type="button"
                                          disabled={directBusyKey !== null}
                                          onClick={() => openLaunchDialog(target, mode)}
                                          aria-label={`${ta('remote.customWorkspace')} · ${h.label}`}
                                          title={ta('remote.customWorkspace')}
                                          className="console-button px-2"
                                        >
                                          <FolderOpen aria-hidden="true" className="h-3.5 w-3.5" />
                                        </button>
                                      </div>
                                    );
                                  })}
                                </div>
                              )}
                            </>
                          )}
                            </div>
                          ) : null}
                        </div>
                      );
                    })
                  )}
                </section>
              </div>
            )}
          </aside>
        ) : null}

        {/* 右栏：多标签终端与 WebUI 舞台（全屏时由外层 flex 约束到可视区，内部 min-h-0 防止溢出/抖动） */}
        <section
          className={`flex min-w-0 flex-1 flex-col gap-3 rounded-xl border border-slate-800 bg-slate-950/60 p-3 ${
            fullscreen ? 'min-h-0 overflow-hidden' : 'min-h-[620px]'
          }`}
        >
          {/* 标签栏 + 视图控制 */}
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-2.5">
            <div className="flex min-w-0 flex-1 flex-wrap items-center gap-1.5">
              <button
                type="button"
                aria-label={sidebarOpen ? ta('remote.collapseSidebar') : ta('remote.expandSidebar')}
                title={sidebarOpen ? ta('remote.collapseSidebar') : ta('remote.expandSidebar')}
                onClick={() => setSidebarOpen((v) => !v)}
                className="console-button px-2.5"
              >
                {sidebarOpen ? (
                  <PanelLeftClose aria-hidden="true" className="h-4 w-4" />
                ) : (
                  <PanelLeftOpen aria-hidden="true" className="h-4 w-4" />
                )}
              </button>

              {openTabs.length === 0 ? (
                <span className="px-2 text-xs text-slate-400">{ta('remote.noTabs')}</span>
              ) : (
                openTabs.map((item) => {
                  const isActive = item.id === activeTabId;
                  return (
                    <div
                      key={item.id}
                      className={`inline-flex items-center rounded-lg border text-xs ${
                        isActive
                          ? 'border-cyan-500/50 bg-cyan-500/15 text-cyan-100'
                          : 'border-slate-800 bg-slate-900/70 text-slate-300'
                      }`}
                    >
                      <button
                        type="button"
                        onClick={() => setActiveTabId(item.id)}
                        className="inline-flex min-h-10 items-center gap-1.5 px-3 py-2"
                      >
                        {item.kind === 'web' ? (
                          <Globe2 aria-hidden="true" className="h-3.5 w-3.5 text-violet-300" />
                        ) : (
                          <TerminalSquare aria-hidden="true" className="h-3.5 w-3.5 text-cyan-300" />
                        )}
                        <span className="max-w-[180px] truncate">
                          [{item.deviceLabel}] {item.harnessLabel}
                        </span>
                      </button>
                      <button
                        type="button"
                        aria-label={ta('remote.closeTabAria', { device: item.deviceLabel, harness: item.harnessLabel })}
                        onClick={() => closeTab(item.id)}
                        className="inline-flex min-h-10 min-w-10 items-center justify-center rounded-r-lg text-slate-400 hover:bg-slate-800 hover:text-slate-100"
                      >
                        <X aria-hidden="true" className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  );
                })
              )}
            </div>

            <div ref={sessionMenuRef} className="relative shrink-0">
              <button
                type="button"
                aria-label={ta('remote.sessionActions')}
                title={ta('remote.sessionActions')}
                aria-haspopup="menu"
                aria-expanded={sessionMenuOpen}
                onClick={() => setSessionMenuOpen((v) => !v)}
                className="console-button px-2.5"
              >
                <MoreVertical aria-hidden="true" className="h-4 w-4" />
              </button>
              {sessionMenuOpen ? (
                <div
                  role="menu"
                  aria-label={ta('remote.sessionActions')}
                  className="absolute right-0 top-full z-30 mt-1 w-56 overflow-hidden rounded-lg border border-slate-700 bg-slate-950/95 p-1 text-xs shadow-xl backdrop-blur"
                >
                  {activeTab?.kind === 'tui' ? (
                    <>
                      <button
                        type="button"
                        role="menuitem"
                        disabled={!activeTuiActions || !activeTuiActions.canInterrupt}
                        onClick={() => {
                          setSessionMenuOpen(false);
                          activeTuiActions?.interrupt();
                        }}
                        className="flex w-full items-center gap-2 rounded px-2.5 py-2 text-left text-slate-200 hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-40"
                      >
                        <AlertCircle aria-hidden="true" className="h-3.5 w-3.5 text-amber-300" />
                        {ta('remote.interrupt')}
                      </button>
                      <button
                        type="button"
                        role="menuitem"
                        disabled={!activeTuiActions || activeTuiActions.busy}
                        onClick={() => {
                          setSessionMenuOpen(false);
                          activeTuiActions?.reconnect();
                        }}
                        className="flex w-full items-center gap-2 rounded px-2.5 py-2 text-left text-slate-200 hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-40"
                      >
                        <RotateCw aria-hidden="true" className="h-3.5 w-3.5 text-cyan-300" />
                        {ta('remote.reconnect')}
                      </button>
                      <button
                        type="button"
                        role="menuitem"
                        disabled={!activeTuiActions || activeTuiActions.busy}
                        onClick={() => {
                          setSessionMenuOpen(false);
                          activeTuiActions?.terminate();
                        }}
                        className="flex w-full items-center gap-2 rounded px-2.5 py-2 text-left text-rose-200 hover:bg-rose-950/40 disabled:cursor-not-allowed disabled:opacity-40"
                      >
                        <Square aria-hidden="true" className="h-3.5 w-3.5 text-rose-300" />
                        {ta('remote.terminate')}
                      </button>
                      <div className="my-1 border-t border-slate-800" />
                    </>
                  ) : null}
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setSessionMenuOpen(false);
                      setFullscreen((v) => !v);
                    }}
                    className="flex w-full items-center gap-2 rounded px-2.5 py-2 text-left text-slate-200 hover:bg-slate-800"
                  >
                    {fullscreen ? (
                      <Minimize2 aria-hidden="true" className="h-3.5 w-3.5 text-slate-300" />
                    ) : (
                      <Maximize2 aria-hidden="true" className="h-3.5 w-3.5 text-slate-300" />
                    )}
                    {fullscreen ? ta('remote.exitFullscreen') : ta('remote.fullscreen')}
                  </button>
                </div>
              ) : null}
            </div>
          </div>

          {/* 空态引导 */}
          {openTabs.length === 0 ? (
            <div className="flex flex-1 flex-col items-center justify-center gap-5 px-4 py-10 text-center">
              <div className="max-w-xl space-y-2">
                <h2 className="text-base font-semibold text-slate-100">
                  {ta('remote.emptyTitle')}
                </h2>
                <p className="text-xs leading-relaxed text-slate-400">
                  {ta('remote.emptyDesc')}
                </p>
              </div>

              <div className="grid w-full max-w-2xl grid-cols-1 gap-3 text-left sm:grid-cols-3">
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3.5">
                  <p className="text-xs font-semibold text-cyan-200">{ta('remote.step1Title')}</p>
                  <p className="mt-1 text-xs leading-relaxed text-slate-400">
                    {ta('remote.step1Desc')}
                  </p>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3.5">
                  <p className="text-xs font-semibold text-cyan-200">{ta('remote.step2Title')}</p>
                  <p className="mt-1 text-xs leading-relaxed text-slate-400">
                    {ta('remote.step2Desc')}
                  </p>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3.5">
                  <p className="text-xs font-semibold text-cyan-200">{ta('remote.step3Title')}</p>
                  <p className="mt-1 text-xs leading-relaxed text-slate-400">
                    {ta('remote.step3Desc')}
                  </p>
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-center gap-3">
                <a href="#remote-harnesses" className="console-button console-primary">
                  <CheckCircle2 aria-hidden="true" className="h-4 w-4" />
                  {ta('remote.manageLocal')}
                </a>
                {readyLocalHarnesses[0] ? (
                  <button
                    type="button"
                    disabled={isMockEnabled() || directBusyKey !== null}
                    onClick={() => {
                      const target = localHarnessTarget(readyLocalHarnesses[0]);
                      void directLaunch(target, target.canTui ? 'tui' : 'web');
                    }}
                    className="console-button"
                  >
                    <Plus aria-hidden="true" className="h-4 w-4" />
                    {ta('remote.quickOpen', { label: readyLocalHarnesses[0].label })}
                  </button>
                ) : null}
              </div>
            </div>
          ) : (
            openTabs.map((item) =>
              item.kind === 'tui' ? (
                <TerminalTabPane
                  key={item.id}
                  tab={item}
                  active={item.id === activeTabId}
                  fullscreen={fullscreen}
                  sessionState={resolveSessionState(item)}
                  controller={
                    item.scope === 'local'
                      ? sessions.find((s) => s.id === item.sessionId)?.lease.controller ?? null
                      : null
                  }
                  onTerminate={() => handleTerminateTab(item)}
                  onActionsChange={handleTuiActions}
                />
              ) : (
                <WebTabPane
                  key={item.id}
                  tab={item}
                  active={item.id === activeTabId}
                  fullscreen={fullscreen}
                  isAndroid={isAndroid}
                  onReopen={() => handleReopenWebTab(item)}
                  onClose={() => closeTab(item.id)}
                />
              ),
            )
          )}
        </section>
      </div>

      {/* 极简启动弹窗（必填项 ≤ 1，全部预填默认值） */}
      <Modal
        open={launchTarget !== null}
        onClose={() => setLaunchTarget(null)}
        title={launchTarget ? ta('remote.launchTitle', { device: launchTarget.deviceLabel, harness: launchTarget.harnessLabel }) : ta('remote.launchFallbackTitle')}
        size="sm"
        footer={
          <>
            <button type="button" className="console-button" onClick={() => setLaunchTarget(null)}>
              {ta('common.cancel')}
            </button>
            <button
              type="submit"
              form="remote-launch-form"
              className="console-button console-primary"
              disabled={launchBusy}
            >
              {launchBusy ? ta('remote.launching') : launchMode === 'web' ? ta('remote.launchWeb') : ta('remote.launchTui')}
            </button>
          </>
        }
      >
        {launchTarget ? (
          <form
            id="remote-launch-form"
            className="space-y-4 text-sm"
            onSubmit={(event) => {
              event.preventDefault();
              if (!launchBusy) void handleConfirmLaunch();
            }}
          >
            {waitingApproval ? (
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-100">
                <span>
                  {locale === 'zh-CN'
                    ? '等待审批中…（批准后自动继续执行）'
                    : 'Waiting for approval… (auto-resumes once approved)'}
                </span>
                <button
                  type="button"
                  className="console-button"
                  onClick={() => {
                    launchCancelRef.current = true;
                    setWaitingApproval(false);
                  }}
                >
                  {locale === 'zh-CN' ? '取消等待' : 'Cancel wait'}
                </button>
              </div>
            ) : null}
            {launchError ? (
              <p className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
                {launchError}
              </p>
            ) : null}

            {launchTarget.canTui && launchTarget.canWeb ? (
              <div className="space-y-1.5">
                <span className="block text-xs text-slate-300">{ta('remote.launchModeLabel')}</span>
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    aria-pressed={launchMode === 'tui'}
                    onClick={() => setLaunchMode('tui')}
                    className={`console-button ${launchMode === 'tui' ? 'console-primary' : ''}`}
                  >
                    <TerminalSquare aria-hidden="true" className="h-4 w-4" />
                    {ta('remote.modeTui')}
                  </button>
                  <button
                    type="button"
                    aria-pressed={launchMode === 'web'}
                    onClick={() => setLaunchMode('web')}
                    className={`console-button ${launchMode === 'web' ? 'console-primary' : ''}`}
                  >
                    <Globe2 aria-hidden="true" className="h-4 w-4" />
                    {ta('remote.modeWeb')}
                  </button>
                </div>
              </div>
            ) : null}

            {launchTarget.webAccessMode !== 'mesh_direct' ? (
              <label className="block space-y-1">
                <span className="flex items-center gap-1 text-xs text-slate-300">
                  <FolderOpen aria-hidden="true" className="h-3.5 w-3.5" />
                  {ta('remote.workspaceLabel')}
                </span>
                <input
                  type="text"
                  className="console-input w-full font-mono text-xs"
                  placeholder={
                    launchTarget.scope === 'local' && workspaceRoots[0]
                      ? workspaceRoots[0]
                      : ta('remote.workspacePlaceholder')
                  }
                  value={launchWorkspace}
                  onChange={(e) => setLaunchWorkspace(e.target.value)}
                />
              </label>
            ) : null}

            <p className="text-xs leading-relaxed text-slate-400">
              {launchMode === 'tui'
                ? ta('remote.launchHintTui')
                : launchTarget.webAccessMode === 'mesh_direct'
                  ? ta('remote.launchHintDirect')
                  : launchTarget.detectedPort
                    ? ta('remote.launchHintTunnelPort', { port: launchTarget.detectedPort })
                    : ta('remote.launchHintTunnelManaged')}
            </p>
          </form>
        ) : null}
      </Modal>

      {confirmDialog}
    </div>
  );
}
