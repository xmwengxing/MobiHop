/**
 * GUI 快速面板「远程会话」：完整控制台「会话工作台」（`RemoteAgentView` workspace）
 * 的单栏适配版。面板窗口锁定 600:760 比例（最小 460 宽），放不下「左设备树 + 右多标签」，
 * 因此这里只保留对快速面板真正有用的入口（少一次跳转、保留完整能力出口）：
 *
 * 保留——
 * - **全部会话平铺列表**（本机 + 组网远端同源端点）：设备/智能体/状态/工作区/更新时间；
 *   运行中可「打开」进单会话终端视图、可「结束」；已结束的本机会话可「删除」记录。
 * - **可用智能体一键启动**：本机 Harness + 在线远端共享 Harness 就地列表，
 *   终端/WebUI 按各自能力直启（工作区用各自默认，不手填路径；必填项 ≤ 1 的纪律）。
 * - **单会话终端视图**：claim/observe 只读接管、中断、重连、结束会话（与工作台同一套动作与租约口径）。
 * - 返回/刷新与 5s 轮询（可见时）。
 *
 * 不保留（深度操作留在完整控制台，页尾给直达链接）——
 * - 多标签页签条、左栏设备树、侧栏折叠与全屏专注、WebUI 内嵌窗口（GUI 改系统浏览器打开）、
 *   反代登记/浏览器会话支持列表、审计与审批卡（审批已在「智能体协同」页）、本机智能体登记页签。
 *
 * 合规：与 WebUI 共用 `api/remoteAgent` 的真实端点，不拼第二套会话逻辑、不伪造结果。
 */

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ArrowLeft, Globe2, RefreshCw, RotateCw, Square, TerminalSquare, Trash2 } from 'lucide-react';
import { isMockEnabled } from '../../api/config';
import { peerDisplayName } from '../../api/peers';
import {
  actRemoteSession,
  buildRemoteWorkspaceHash,
  createHostSession,
  createRemoteSession,
  describeHostError,
  HostApiError,
  isActiveSessionState,
  isFinishedSession,
  issueSessionToken,
  listHarnesses,
  listHostSessions,
  listRemotePeers,
  openLocalHarnessWeb,
  openRemoteWebSession,
  remoteTerminalWsUrl,
  removeHostSession,
  revokeRemoteWebSession,
  sessionAction,
  terminalWsUrl,
  webConsoleHolder,
  type HarnessView,
  type HostSession,
  type RemoteHarnessSummary,
  type RemotePeerView,
} from '../../api/remoteAgent';
import { Section, TerminalViewer, bufferEarlyFrames, useConfirm, type TerminalFrame } from '../../components';
import { crossSurfaceClick, openWebUiExternal } from '../../desktop/shell';
import { SurfaceLink } from '../../components/SurfaceLink';
import { useBackendStatus } from '../../hooks/useBackendStatus';
import { useVisibilityRefresh } from '../../hooks/useVisibilityRefresh';
import { useI18n, type Locale } from '../../i18n';
import { tPg } from '../../i18n/pluginsGui.ts';

const BTN = 'console-button';
const BTN_DANGER = 'console-button console-danger';

const STATE_LABEL = {
  created: 'pg.guiRemote.state.created',
  running: 'pg.guiRemote.state.running',
  suspended: 'pg.guiRemote.state.suspended',
  exited: 'pg.guiRemote.state.exited',
  terminated: 'pg.guiRemote.state.terminated',
  expired: 'pg.guiRemote.state.expired',
  lost: 'pg.guiRemote.state.lost',
} as const;

function stateBadge(state: string, locale: Locale): { label: string; pill: string } {
  const key = STATE_LABEL[state as keyof typeof STATE_LABEL];
  const label = key ? tPg(key, undefined, locale) : state;
  if (state === 'running' || state === 'created') return { label, pill: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200' };
  if (state === 'suspended') return { label, pill: 'border-amber-500/40 bg-amber-500/10 text-amber-200' };
  return { label, pill: 'border-slate-600 bg-slate-800/70 text-slate-300' };
}

function fmtTime(ms: number, locale: Locale): string {
  return ms ? new Date(ms).toLocaleString(locale, { hour12: false }) : '—';
}

interface OpenTarget {
  scope: 'local' | 'remote';
  peer: string;
  deviceLabel: string;
  sessionId: string;
  harnessLabel: string;
  workspace: string | null;
  controller?: string | null;
}

interface SessionRow {
  key: string;
  scope: 'local' | 'remote';
  peer: string;
  deviceLabel: string;
  sessionId: string;
  harnessLabel: string;
  state: string;
  workspace: string | null;
  createdAtMs: number;
  controller?: string | null;
  local?: HostSession;
}

export function GuiRemotePage() {
  const { locale } = useI18n();
  const backend = useBackendStatus();
  const [confirm, confirmDialog] = useConfirm();
  const [sessions, setSessions] = useState<HostSession[]>([]);
  const [remotePeers, setRemotePeers] = useState<RemotePeerView[]>([]);
  const [harnesses, setHarnesses] = useState<HarnessView[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [listError, setListError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [lastExternalWeb, setLastExternalWeb] = useState<{ grantId?: string | null; label: string } | null>(null);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [openTarget, setOpenTarget] = useState<OpenTarget | null>(null);
  const refreshInFlightRef = useRef(false);
  const mock = isMockEnabled();

  const refresh = useCallback(async (quiet = false) => {
    if (refreshInFlightRef.current) return;
    refreshInFlightRef.current = true;
    if (!quiet) setLoading(true);
    try {
      const [sesResult, harnessResult, peerResult] = await Promise.allSettled([
        listHostSessions(),
        listHarnesses(false),
        listRemotePeers(),
      ]);
      const problems: string[] = [];
      if (sesResult.status === 'fulfilled') setSessions(sesResult.value.sessions ?? []);
      else problems.push(describeHostError(sesResult.reason, 'list'));
      if (harnessResult.status === 'fulfilled') setHarnesses(harnessResult.value.harnesses ?? []);
      else problems.push(describeHostError(harnessResult.reason, 'list'));
      if (peerResult.status === 'fulfilled') setRemotePeers(peerResult.value);
      else problems.push(describeHostError(peerResult.reason, 'list'));
      setListError(problems.length > 0 ? Array.from(new Set(problems)).join('；') : null);
    } finally {
      refreshInFlightRef.current = false;
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (backend.online || mock) void refresh(false);
  }, [backend.online, mock, refresh]);

  // 可见时 5s 轮询（与完整工作台同一节奏；面板被遮挡时由 visibility 门禁停掉）。
  useEffect(() => {
    if (mock || !backend.online) return;
    const timer = window.setInterval(() => {
      if (document.visibilityState === 'visible') void refresh(true);
    }, 5000);
    return () => window.clearInterval(timer);
  }, [mock, backend.online, refresh]);

  useVisibilityRefresh(() => {
    if (!mock && backend.online) void refresh(true);
  });

  // 隧道授权由后端按 TTL 自动过期，切页/卸载不再撤销，显式结束会话或关闭入口才释放。

  const rows = useMemo<SessionRow[]>(() => {
    const out: SessionRow[] = sessions.map((s) => ({
      key: `local:${s.id}`,
      scope: 'local',
      peer: 'local',
      deviceLabel: tPg('pg.guiRemote.local', undefined, locale),
      sessionId: s.id,
      harnessLabel: s.provider,
      state: s.state,
      workspace: s.workspace,
      createdAtMs: s.createdAtMs ?? 0,
      controller: s.lease?.controller ?? null,
      local: s,
    }));
    for (const peer of remotePeers) {
      const deviceLabel = peerDisplayName(peer);
      for (const s of peer.sessions ?? []) {
        out.push({
          key: `remote:${peer.nodeId}:${s.id}`,
          scope: 'remote',
          peer: peer.nodeId,
          deviceLabel,
          sessionId: s.id,
          harnessLabel: s.provider,
          state: s.state,
          workspace: s.workspace ?? null,
          createdAtMs: s.createdAtMs ?? s.updatedAtMs ?? 0,
        });
      }
    }
    return out.sort((a, b) => b.createdAtMs - a.createdAtMs);
  }, [sessions, remotePeers, locale]);

  const activeCount = rows.filter((r) => isActiveSessionState(r.state)).length;
  const localLaunchable = harnesses.filter(
    (h) =>
      h.enabled !== false
      && h.allowed !== false
      && (h.kind === 'external_web'
        || h.kind === 'custom_cli'
        || h.scan?.installed === true
        || (h.scan?.detectedWebPorts?.length ?? 0) > 0
        || h.id === 'shell'),
  );
  const onlinePeers = remotePeers.filter((p) => p.online && (p.harnesses?.length ?? 0) > 0);

  async function act(row: SessionRow, action: 'terminate' | 'remove') {
    if (busyKey) return;
    if (action === 'terminate') {
      const ok = await confirm({
        title: tPg('pg.guiRemote.terminateTitle', { device: row.deviceLabel, harness: row.harnessLabel }, locale),
        message: tPg('pg.guiRemote.terminateMsg', undefined, locale),
        confirmText: tPg('pg.guiRemote.terminateConfirm', undefined, locale),
        tone: 'danger',
      });
      if (!ok) return;
    } else {
      const ok = await confirm({
        title: tPg('pg.guiRemote.removeTitle', undefined, locale),
        message: tPg('pg.guiRemote.removeMsg', undefined, locale),
        confirmText: tPg('pg.guiRemote.removeConfirm', undefined, locale),
        tone: 'danger',
      });
      if (!ok) return;
    }
    setBusyKey(row.key);
    setError(null);
    setNotice(null);
    try {
      if (action === 'terminate') {
        if (row.scope === 'local') await sessionAction(row.sessionId, 'terminate');
        else await actRemoteSession(row.peer, row.sessionId, 'terminate');
        setNotice(tPg('pg.guiRemote.terminatedNotice', { device: row.deviceLabel, harness: row.harnessLabel }, locale));
        if (openTarget?.sessionId === row.sessionId) setOpenTarget(null);
      } else {
        await removeHostSession(row.sessionId);
        setNotice(tPg('pg.guiRemote.removedNotice', undefined, locale));
      }
      void refresh(true);
    } catch (err) {
      setError(describeHostError(err, 'action'));
    } finally {
      setBusyKey(null);
    }
  }

  async function launchLocal(h: HarnessView, mode: 'tui' | 'web') {
    const key = `launch-local:${h.id}:${mode}`;
    setBusyKey(key);
    setError(null);
    setNotice(null);
    try {
      if (mode === 'tui') {
        const argv = h.tuiArgv && h.tuiArgv.length > 0 ? h.tuiArgv : [h.id];
        const workspace = h.defaultWorkspace ?? undefined;
        const created = await createHostSession({
          provider: h.id,
          argv,
          workspace,
          cwd: workspace,
          interaction: 'interactive',
        });
        setOpenTarget({
          scope: 'local',
          peer: 'local',
          deviceLabel: tPg('pg.guiRemote.local', undefined, locale),
          sessionId: created.id,
          harnessLabel: h.label,
          workspace: created.workspace,
          controller: created.lease?.controller ?? null,
        });
      } else {
        const opened = await openLocalHarnessWeb(h.id, {
          workspace: h.defaultWorkspace ?? undefined,
          targetPort: h.scan?.detectedWebPorts?.[0],
        });
        const ok = await openWebUiExternal(opened.url);
        if (!ok) {
          if (opened.grantId) await revokeRemoteWebSession(opened.grantId).catch(() => undefined);
          throw new Error(tPg('pg.guiRemote.openExternalFailed', undefined, locale));
        }
        setLastExternalWeb(opened.grantId ? { grantId: opened.grantId, label: h.label } : null);
        setNotice(tPg('pg.guiRemote.openedLocalWeb', { label: h.label }, locale));
      }
      void refresh(true);
    } catch (err) {
      setError(describeHostError(err, mode === 'web' ? 'web' : 'create'));
    } finally {
      setBusyKey(null);
    }
  }

  async function launchRemote(peer: RemotePeerView, h: RemoteHarnessSummary, mode: 'tui' | 'web') {
    const key = `launch-remote:${peer.nodeId}:${h.id}:${mode}`;
    setBusyKey(key);
    setError(null);
    setNotice(null);
    try {
      const workspace = h.defaultWorkspace ?? undefined;
      if (mode === 'tui') {
        const created = await createRemoteSession(peer.nodeId, {
          harnessId: h.id,
          mode: 'tui',
          workspace,
        });
        setOpenTarget({
          scope: 'remote',
          peer: peer.nodeId,
          deviceLabel: peerDisplayName(peer),
          sessionId: created.session.id,
          harnessLabel: h.label,
          workspace: created.session.workspace ?? workspace ?? null,
        });
      } else {
        const opened = await openRemoteWebSession(peer.nodeId, {
          harnessId: h.id,
          workspace,
          targetPort: h.detectedWebPorts?.[0] ?? h.webPort ?? undefined,
        });
        const ok = await openWebUiExternal(opened.url);
        if (!ok) {
          if (opened.grantId) await revokeRemoteWebSession(opened.grantId).catch(() => undefined);
          throw new Error(tPg('pg.guiRemote.openExternalFailed', undefined, locale));
        }
        setLastExternalWeb(opened.grantId ? { grantId: opened.grantId, label: `${peerDisplayName(peer)} · ${h.label}` } : null);
        setNotice(tPg('pg.guiRemote.openedRemoteWeb', { device: peerDisplayName(peer), label: h.label }, locale));
      }
      void refresh(true);
    } catch (err) {
      setError(describeHostError(err, mode === 'web' ? 'web' : 'create'));
    } finally {
      setBusyKey(null);
    }
  }

  if (openTarget) {
    return (
      <div className="space-y-3">
        <GuiTerminalPane
          target={openTarget}
          onBack={() => setOpenTarget(null)}
          onTerminate={() => {
            const row = rows.find((r) => r.sessionId === openTarget.sessionId && r.scope === openTarget.scope);
            if (row) void act(row, 'terminate');
          }}
        />
        {confirmDialog}
      </div>
    );
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-sm text-slate-400">
          {tPg('pg.guiRemote.activeSummaryPrefix', undefined, locale)} <span className="font-medium text-slate-100">{activeCount}</span>{tPg('pg.guiRemote.totalSummaryPrefix', undefined, locale)} <span className="font-medium text-slate-100">{rows.length}</span>
        </p>
        <button type="button" className={BTN} disabled={!backend.online || loading} onClick={() => void refresh(false)}>
          <RefreshCw aria-hidden="true" className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          {tPg('pg.guiRemote.refresh', undefined, locale)}
        </button>
      </div>
      {mock ? <p role="status" className="rounded-lg border border-slate-700 bg-slate-950/40 px-3 py-2 text-xs text-slate-300">{tPg('pg.guiRemote.demoNotice', undefined, locale)}</p> : null}
      {error ? <p role="alert" className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">{error}</p> : null}
      {listError ? (
        <div role="alert" className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
          <span className="min-w-0 flex-1">{listError}</span>
          <button type="button" className={BTN} onClick={() => void refresh(false)}>
            {locale === 'zh-CN' ? '重试加载' : 'Retry'}
          </button>
        </div>
      ) : null}
      {notice ? <p role="status" className="rounded-lg border border-teal-800 bg-teal-950/40 px-3 py-2 text-xs text-teal-100">{notice}</p> : null}
      {lastExternalWeb ? (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-cyan-500/30 bg-cyan-500/5 px-3 py-2 text-xs text-cyan-100">
          <span className="min-w-0 flex-1">
            {locale === 'zh-CN'
              ? `已在系统浏览器打开 ${lastExternalWeb.label} 的 WebUI 授权（按 TTL 自动过期，也可立即撤销）。`
              : `Opened ${lastExternalWeb.label} WebUI in system browser (expires by TTL or revoke now).`}
          </span>
          <span className="flex flex-wrap gap-1.5">
            <button
              type="button"
              className={BTN_DANGER}
              disabled={busyKey !== null}
              onClick={() => {
                const target = lastExternalWeb;
                setLastExternalWeb(null);
                if (target.grantId) {
                  void revokeRemoteWebSession(target.grantId).then(() => {
                    setNotice(locale === 'zh-CN' ? '已撤销该 WebUI 访问授权。' : 'WebUI access grant revoked.');
                  });
                }
              }}
            >
              {locale === 'zh-CN' ? '关闭并撤销授权' : 'Revoke access'}
            </button>
            <button
              type="button"
              className={BTN}
              aria-label={locale === 'zh-CN' ? '收起提示' : 'Dismiss'}
              onClick={() => setLastExternalWeb(null)}
            >
              ×
            </button>
          </span>
        </div>
      ) : null}

      <Section title={tPg('pg.guiRemote.sessionsTitle', undefined, locale)} description={tPg('pg.guiRemote.sessionsDesc', undefined, locale)}>
        {!backend.online && !mock ? (
          <p className="text-sm text-slate-400">{tPg('pg.guiRemote.offlineSessions', undefined, locale)}</p>
        ) : loading && rows.length === 0 ? (
          <p role="status" className="text-sm text-slate-400">{tPg('pg.guiRemote.loadingSessions', undefined, locale)}</p>
        ) : rows.length === 0 ? (
          <p className="text-sm text-slate-400">{tPg('pg.guiRemote.emptySessions', undefined, locale)}</p>
        ) : (
          <ul className="space-y-2">
            {rows.map((row) => {
              const badge = stateBadge(row.state, locale);
              const active = isActiveSessionState(row.state);
              const busy = busyKey === row.key;
              return (
                <li key={row.key} className="rounded-lg border border-slate-700/80 bg-slate-950/40 px-3 py-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="min-w-0">
                      <span className="text-sm font-medium text-slate-100">{row.deviceLabel}</span>
                      <span className="text-slate-500"> / </span>
                      <span className="text-sm text-cyan-200">{row.harnessLabel}</span>
                      <span className={`ml-2 inline-flex rounded border px-1.5 py-0.5 text-[11px] ${badge.pill}`}>{badge.label}</span>
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      <button
                        type="button"
                        className={`${BTN} console-primary`}
                        disabled={!active || busy}
                        onClick={() =>
                          setOpenTarget({
                            scope: row.scope,
                            peer: row.peer,
                            deviceLabel: row.deviceLabel,
                            sessionId: row.sessionId,
                            harnessLabel: row.harnessLabel,
                            workspace: row.workspace,
                            controller: row.controller ?? null,
                          })
                        }
                      >
                        <TerminalSquare aria-hidden="true" className="h-3.5 w-3.5" />{tPg('pg.guiRemote.open', undefined, locale)}
                      </button>
                      {active ? (
                        <button type="button" className={BTN_DANGER} disabled={busy} onClick={() => void act(row, 'terminate')}>
                          <Square aria-hidden="true" className="h-3.5 w-3.5" />{tPg('pg.guiRemote.terminate', undefined, locale)}
                        </button>
                      ) : null}
                      {row.scope === 'local' && row.local && isFinishedSession(row.local) ? (
                        <button type="button" className={BTN} disabled={busy} onClick={() => void act(row, 'remove')} aria-label={tPg('pg.guiRemote.removeAria', { harness: row.harnessLabel }, locale)}>
                          <Trash2 aria-hidden="true" className="h-3.5 w-3.5" />{tPg('pg.guiRemote.remove', undefined, locale)}
                        </button>
                      ) : null}
                    </div>
                  </div>
                  <p className="mt-1 break-all text-[11px] text-slate-500">
                    {row.workspace ? <span className="font-mono" title={row.workspace}>{row.workspace} · </span> : null}
                    {tPg('pg.guiRemote.createdAt', { time: fmtTime(row.createdAtMs, locale) }, locale)}
                  </p>
                </li>
              );
            })}
          </ul>
        )}
      </Section>

      <Section title={tPg('pg.guiRemote.agentsTitle', undefined, locale)} description={mock ? tPg('pg.guiRemote.agentsDescMock', undefined, locale) : tPg('pg.guiRemote.agentsDesc', undefined, locale)}>
        {!backend.online && !mock ? (
          <p className="text-sm text-slate-400">{tPg('pg.guiRemote.offlineAgents', undefined, locale)}</p>
        ) : localLaunchable.length === 0 && onlinePeers.length === 0 ? (
          <p className="text-sm text-slate-400">{tPg('pg.guiRemote.emptyAgents', undefined, locale)}</p>
        ) : (
          <div className="space-y-3">
            {localLaunchable.length > 0 ? (
              <div>
                <h3 className="mb-1.5 text-xs font-semibold text-slate-300">{tPg('pg.guiRemote.local', undefined, locale)}</h3>
                <ul className="space-y-1.5">
                  {localLaunchable.map((h) => {
                    const canTui = h.capabilities?.tui === true && (h.tuiArgv?.length ?? 0) > 0 || (h.capabilities?.tui === true && !h.requiresExplicitArgv);
                    const canWeb = h.capabilities?.nativeWebUi === true;
                    return (
                      <li key={h.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/30 px-2.5 py-2">
                        <span className="min-w-0 text-sm text-slate-200">{h.label}</span>
                        <span className="flex flex-wrap gap-1.5">
                          {canTui ? <button type="button" className={BTN} disabled={busyKey !== null} onClick={() => void launchLocal(h, 'tui')}><TerminalSquare aria-hidden="true" className="h-3.5 w-3.5" />{tPg('pg.guiRemote.terminal', undefined, locale)}</button> : null}
                          {canWeb ? <button type="button" className={BTN} disabled={busyKey !== null} onClick={() => void launchLocal(h, 'web')}><Globe2 aria-hidden="true" className="h-3.5 w-3.5" />WebUI</button> : null}
                          {!canTui && !canWeb ? <span className="text-[11px] text-slate-500">{tPg('pg.guiRemote.noLaunchMode', undefined, locale)}</span> : null}
                        </span>
                      </li>
                    );
                  })}
                </ul>
              </div>
            ) : null}
            {onlinePeers.map((peer) => (
              <div key={peer.nodeId}>
                <h3 className="mb-1.5 text-xs font-semibold text-slate-300">{tPg('pg.guiRemote.remoteSuffix', { name: peerDisplayName(peer) }, locale)}</h3>
                <ul className="space-y-1.5">
                  {(peer.harnesses ?? []).map((h) => (
                    <li key={h.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/30 px-2.5 py-2">
                      <span className="min-w-0 text-sm text-slate-200">{h.label}</span>
                      <span className="flex flex-wrap gap-1.5">
                        {h.tui ? <button type="button" className={BTN} disabled={busyKey !== null} onClick={() => void launchRemote(peer, h, 'tui')}><TerminalSquare aria-hidden="true" className="h-3.5 w-3.5" />{tPg('pg.guiRemote.terminal', undefined, locale)}</button> : null}
                        {h.webUi ? <button type="button" className={BTN} disabled={busyKey !== null} onClick={() => void launchRemote(peer, h, 'web')}><Globe2 aria-hidden="true" className="h-3.5 w-3.5" />WebUI</button> : null}
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        )}
      </Section>

      <p className="text-xs text-slate-400">
        {tPg('pg.guiRemote.footerBefore', undefined, locale)} <SurfaceLink surface="webui" to="remote-workspace" className="console-link">{tPg('pg.guiRemote.footerLink', undefined, locale)}</SurfaceLink>{locale === 'zh-CN' ? '。' : '.'}
      </p>
      {confirmDialog}
    </div>
  );
}

/** 单会话终端视图（快速面板适配：单栏、固定高度、工具行收敛为返回/中断/重连/结束）。 */
function GuiTerminalPane({ target, onBack, onTerminate }: {
  target: OpenTarget;
  onBack: () => void;
  onTerminate: () => void;
}) {
  const { locale } = useI18n();
  const localeRef = useRef(locale);
  localeRef.current = locale;
  const holder = useMemo(() => webConsoleHolder(), []);
  const [socket, setSocket] = useState<WebSocket | null>(null);
  const [status, setStatus] = useState<'connecting' | 'open' | 'closed' | 'error'>('connecting');
  const [writable, setWritable] = useState(true);
  const [peerController, setPeerController] = useState<string | null>(null);
  const [readOnlyNotice, setReadOnlyNotice] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [reconnectSeq, setReconnectSeq] = useState(0);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let disposed = false;
    let ws: WebSocket | null = null;
    async function connect() {
      setStatus('connecting');
      setErrorMsg(null);
      setReadOnlyNotice(null);
      try {
        if (target.scope === 'local') {
          let canWrite = true;
          try {
            await sessionAction(target.sessionId, 'claim', { holder });
          } catch (err) {
            canWrite = false;
            try {
              await sessionAction(target.sessionId, 'observe', { holder });
            } catch {
              /* 拉流继续 */
            }
            setReadOnlyNotice(
              err instanceof HostApiError && err.status === 409
                ? tPg('pg.guiRemote.readOnlyConflict', undefined, localeRef.current)
                : tPg('pg.guiRemote.readOnlyTakeHint', undefined, localeRef.current),
            );
          }
          if (disposed) return;
          setWritable(canWrite);
          const issued = await issueSessionToken({
            sessionId: target.sessionId,
            // 与上方 claim 共用同一 holder，避免终端 WS 被自己的租约降级为只读。
            deviceId: holder,
            permissions: canWrite ? ['terminal_read', 'terminal_write'] : ['terminal_read'],
          });
          if (disposed) return;
          const url = await terminalWsUrl(target.sessionId, issued.token);
          if (disposed) return;
          ws = new WebSocket(url);
          bufferEarlyFrames(ws);
        } else {
          setWritable(true);
          const url = await remoteTerminalWsUrl(target.peer, target.sessionId, false);
          if (disposed) return;
          ws = new WebSocket(url);
          bufferEarlyFrames(ws);
        }
        ws.addEventListener('open', () => { if (!disposed) setStatus('open'); });
        ws.addEventListener('close', () => { if (!disposed) setStatus((prev) => (prev === 'error' ? 'error' : 'closed')); });
        ws.addEventListener('error', () => {
          if (!disposed) {
            setStatus('error');
            setErrorMsg(tPg('pg.guiRemote.connLost', undefined, localeRef.current));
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
      if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) ws.close();
      setSocket(null);
    };
  }, [target.scope, target.peer, target.sessionId, holder, reconnectSeq]);

  const handleFrame = useCallback((frame: TerminalFrame) => {
    if (typeof frame.writable === 'boolean') setWritable(frame.writable);
    if (typeof frame.controller === 'string' && frame.controller) setPeerController(frame.controller);
    if (frame.type === 'error' && frame.code === 'permission_denied') {
      setWritable(false);
      setReadOnlyNotice(tPg('pg.guiRemote.readOnlyConflict', undefined, localeRef.current));
    } else if (frame.type === 'close') {
      setStatus('closed');
    }
  }, []);

  async function takeControl() {
    setBusy(true);
    setErrorMsg(null);
    try {
      if (target.scope === 'local') await sessionAction(target.sessionId, 'claim', { holder });
      else await actRemoteSession(target.peer, target.sessionId, 'claim');
      setWritable(true);
      setReadOnlyNotice(null);
      setReconnectSeq((n) => n + 1);
    } catch (err) {
      setErrorMsg(describeHostError(err, 'action'));
    } finally {
      setBusy(false);
    }
  }

  async function interrupt() {
    setBusy(true);
    setErrorMsg(null);
    try {
      if (target.scope === 'local') await sessionAction(target.sessionId, 'interrupt', { holder });
      else await actRemoteSession(target.peer, target.sessionId, 'interrupt');
    } catch (err) {
      setErrorMsg(describeHostError(err, 'action'));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-2.5 py-2">
        <div className="flex min-w-0 flex-wrap items-center gap-1.5 text-xs">
          <button type="button" className={BTN} onClick={onBack}>
            <ArrowLeft aria-hidden="true" className="h-3.5 w-3.5" />{tPg('pg.guiRemote.backToList', undefined, locale)}
          </button>
          <span className="font-semibold text-slate-100">{target.deviceLabel}</span>
          <span className="text-slate-500">/</span>
          <span className="font-medium text-cyan-200">{target.harnessLabel}</span>
          <span className={`inline-flex rounded border px-1.5 py-0.5 text-[11px] ${status === 'open' ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200' : 'border-slate-600 bg-slate-800/70 text-slate-300'}`}>
            {status === 'connecting' ? tPg('pg.guiRemote.statusConnecting', undefined, locale) : status === 'open' ? tPg('pg.guiRemote.statusOpen', undefined, locale) : tPg('pg.guiRemote.statusClosed', undefined, locale)}
          </span>
          <span className={`inline-flex rounded border px-1.5 py-0.5 text-[11px] ${writable ? 'border-cyan-500/40 bg-cyan-500/10 text-cyan-200' : 'border-amber-500/40 bg-amber-500/10 text-amber-200'}`}>
            {writable
              ? tPg('pg.guiRemote.controlHolding', undefined, locale)
              : tPg('pg.guiRemote.readOnlyObserve', { holder: target.controller || peerController || tPg('pg.guiRemote.unknownHolder', undefined, locale) }, locale)}
          </span>
        </div>
      </div>
      <div className="flex flex-wrap gap-1.5">
        <button type="button" className={BTN} disabled={busy || status !== 'open' || !writable} onClick={() => void interrupt()}>{tPg('pg.guiRemote.interrupt', undefined, locale)}</button>
        <button type="button" className={BTN} disabled={busy} onClick={() => setReconnectSeq((n) => n + 1)}>
          <RotateCw aria-hidden="true" className="h-3.5 w-3.5" />{tPg('pg.guiRemote.reconnect', undefined, locale)}
        </button>
        <button type="button" className={BTN_DANGER} disabled={busy} onClick={onTerminate}>
          <Square aria-hidden="true" className="h-3.5 w-3.5" />{tPg('pg.guiRemote.terminateConfirm', undefined, locale)}
        </button>
        <a
          href={`/#${buildRemoteWorkspaceHash(target.peer, target.sessionId).slice(1)}`}
          onClick={(event) => {
            const href = `/#${buildRemoteWorkspaceHash(target.peer, target.sessionId).slice(1)}`;
            crossSurfaceClick(event, 'full', href);
          }}
          className="console-link self-center"
        >
          {tPg('pg.guiRemote.openInWebui', undefined, locale)}
        </a>
      </div>
      {target.workspace ? <p className="break-all font-mono text-[11px] text-slate-500" title={target.workspace}>{target.workspace}</p> : null}
      {readOnlyNotice ? (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
          <span>{readOnlyNotice}</span>
          <button type="button" className={BTN} disabled={busy} onClick={() => void takeControl()}>{locale === 'zh-CN' ? '接管控制权' : tPg('pg.guiRemote.takeControl', undefined, locale)}</button>
        </div>
      ) : null}
      {errorMsg ? <div role="alert" className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">{errorMsg}</div> : null}
      <TerminalViewer socket={socket} writable={writable && status === 'open'} onFrame={handleFrame} className="h-[420px]" />
      <p className="text-xs text-slate-500">{tPg('pg.guiRemote.backHint', undefined, locale)}</p>
    </div>
  );
}
