import { useEffect, useRef, useState } from 'react';
import { ArrowRight, ShieldAlert } from 'lucide-react';
import { ApiError, fetchAgentInventory, fetchAgentTasks, fetchLatestDoctorReport, fetchStatus, fuseAgentTasks, optimizeDoctor, runDoctor } from '../../api/client';
import { isMockEnabled } from '../../api/config';
import { DOCTOR_SEVERITY_META, MANUAL_CATEGORY_LABEL, MANUAL_PRIORITY_META, comparisonHeadline, formatReportTime, lowRiskActions, problemChecks } from '../../api/doctor';
import { bumpRefreshVersion } from '../../api/fallback';
import { isRelayed, peerDisplayName, peerOsLabel, peerPath, peerPathKind } from '../../api/peers';
import { CopyText, DataFreshness, EventStream, EventTimeline, NetworkPanel, NodeRestartingCard, RelayCapacityCard, RuntimeLogPanel, Section, StateBanner, TopologyCanvas, TopologyMetrics, useConfirm } from '../../components';
import { localListenFromStatus } from '../../components/TopologyCanvas';
import { formatBps } from '../../components/StatusCard';
import { SurfaceLink } from '../../components/SurfaceLink';
import { profileIcon } from '../../data/profileIcons';
import { useApi } from '../../hooks/useApi';
import { useBackendStatus } from '../../hooks/useBackendStatus';
import { useCapabilities } from '../../hooks/useCapabilities';
import { useNetworkProfiles } from '../../hooks/useNetworkProfiles';
import { useNodeRestarting } from '../../hooks/useNodeRestarting';
import { usePeersOverview } from '../../hooks/usePeersOverview';
import { useTopologyPulses } from '../../hooks/useTopologyPulses';
import type { UseWebSocketResult } from '../../hooks/useWebSocket';
import { useI18n, type Locale } from '../../i18n';
import { tPg } from '../../i18n/pluginsGui.ts';
import type { GuiFragment } from '../../navigation';

type SocketProps = { socket: UseWebSocketResult };
const NAT_TYPE_KEYS: Record<string, 'pg.gui.nat.open' | 'pg.gui.nat.restricted' | 'pg.gui.nat.symmetric' | 'pg.gui.nat.unknown'> = {
  open: 'pg.gui.nat.open',
  restricted: 'pg.gui.nat.restricted',
  symmetric: 'pg.gui.nat.symmetric',
  unknown: 'pg.gui.nat.unknown',
};

function natLabel(natType: string | null | undefined, locale: Locale): string {
  const key = NAT_TYPE_KEYS[natType ?? 'unknown'];
  return key ? tPg(key, undefined, locale) : (natType ?? '');
}

function shortMs(value?: number | null): string {
  return value == null ? '—' : `${value.toFixed(1)} ms`;
}

function shortPercent(value?: number | null): string {
  return value == null ? '—' : `${(value * 100).toFixed(1)}%`;
}

async function latestDoctorReport() {
  try { return await fetchLatestDoctorReport(); }
  catch (error) {
    if (error instanceof ApiError && error.status === 404) return null;
    throw error;
  }
}

export function GuiOverviewPage({ socket }: SocketProps) {
  const { locale } = useI18n();
  const backend = useBackendStatus();
  const status = useApi(fetchStatus);
  const peers = usePeersOverview(status.error ? undefined : status.data?.nodeId, backend.online);
  const latest = useApi(latestDoctorReport);
  const profiles = useNetworkProfiles();
  const profile = profiles.catalog?.profiles.find((item) => item.active);
  const accent = profile ? { color: profile.color, icon: profile.icon, glyph: profileIcon(profile.icon).glyph } : undefined;
  const list = backend.online && !peers.query.error ? peers.peers : [];
  const states = new Map(socket.connected ? socket.peerStates.map((event) => [event.nodeId, event.up]) : []);
  const wsPeerRates = socket.connected ? socket.stats?.peerRates : undefined;
  const devices = list
    .map((peer) => {
      const up = states.get(peer.nodeId) ?? peer.up;
      const liveRate = wsPeerRates?.[peer.nodeId];
      return {
        ...peer,
        up,
        txBps: up && liveRate ? liveRate.txBps : peer.txBps,
        rxBps: up && liveRate ? liveRate.rxBps : peer.rxBps,
      };
    })
    .sort((left, right) => {
      const local = Number(right.nodeId === peers.localPeer?.nodeId) - Number(left.nodeId === peers.localPeer?.nodeId);
      return local || Number(right.up) - Number(left.up) || (left.alias ?? left.hostname).localeCompare(right.alias ?? right.hostname, locale);
    });
  const localId = peers.localPeer?.nodeId;
  const miniPulses = useTopologyPulses(devices, backend.online && !isMockEnabled());
  const restarting = useNodeRestarting();
  // 节点重启期间整页显示统一加载态，避免网络/拓扑/设备/体检各卡片分别报错。
  if (restarting) return <div className="space-y-3"><NodeRestartingCard /></div>;
  const online = devices.filter((peer) => peer.up);
  // 直连口径必须与完整控制台一致（`peerPathKind`）：跨网段（L3 不通）对端不算直连。
  const direct = online.filter((peer) => peer.nodeId !== localId && peerPathKind(peer).tier === 'direct').length;
  const relayed = online.filter((peer) => peer.nodeId !== localId && isRelayed(peer)).length;
  const stats = backend.online && socket.connected ? socket.stats : null;
  const totalTx = stats?.txBps ?? peers.localPeer?.txBps ?? null;
  const totalRx = stats?.rxBps ?? peers.localPeer?.rxBps ?? null;
  const relayInfo = backend.online
    ? {
        name: stats?.relayName ?? status.data?.relayName ?? null,
        limitMbps: stats?.relayLimitMbps ?? (status.data?.relayLimit ? status.data.relayLimit.maxBps / 1e6 : null),
        degraded: status.data?.agentPath?.degraded ?? false,
      }
    : null;
  const handshake = status.error || !backend.online ? null : status.data?.handshake;
  const firstConnectionIssue = (status.data?.bootstrapPeers?.length ?? 0) > 0 && online.length <= 1 && handshake?.ok === 0 && handshake.timeouts > 0;
  const report = latest.error || !backend.online ? null : latest.data;

  return <div className="space-y-3">
    <NetworkPanel surface="gui" />
    {handshake?.noiseFailed || firstConnectionIssue ? <p className="console-card text-xs text-amber-100">
      {handshake?.noiseFailed ? tPg('pg.gui.overview.noiseFailed', undefined, locale) : tPg('pg.gui.overview.bootstrapTimeout', undefined, locale)}
      <a className="console-link" href="#doctor">{tPg('pg.gui.overview.viewDoctor', undefined, locale)}</a>
    </p> : null}
    <section className="console-card" aria-labelledby="gui-topology-heading">
      <div className="mb-2 flex min-w-0 flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5">
          <h2 id="gui-topology-heading" className="font-semibold">{tPg('pg.gui.overview.topologyTitle', undefined, locale)}</h2>
          {/* 新鲜度：拓扑数据会静默变旧（后端不可达 / 轮询被隐藏门禁挡住），必须标出来。 */}
          <DataFreshness lastUpdatedAt={peers.query.lastUpdatedAt} stale={peers.query.stale} label={tPg('pg.gui.overview.freshnessLabel', undefined, locale)} />
        </div>
      </div>
      {/* 与完整控制台同一套指标条：只显示值（名称在图标提示/无障碍标签里），
          单行不换行，避免速率数值变大时反复撑高卡片。 */}
      <div className="mb-2">
        <TopologyMetrics
          online={backend.online ? String(online.length) : '—'}
          tiers={localId ? `${direct} / ${relayed}` : '—'}
          quality={`${shortMs(stats?.rttMs ?? status.data?.rttMs)} / ${shortPercent(stats?.lossRate ?? status.data?.lossRate)}`}
          rates={totalTx != null || totalRx != null ? `↑ ${formatBps(totalTx)} ↓ ${formatBps(totalRx)}` : '— / —'}
        />
      </div>
      {devices.length ? <TopologyCanvas mode="mini" peers={devices} localId={localId ?? null} pulses={miniPulses} height={264} relayInfo={relayInfo} localAccent={accent} localListen={status.error ? null : localListenFromStatus(status.data)} networkConfigured={status.data?.networkConfigured} />
        : peers.query.error ? <StateBanner kind="error" message={tPg('pg.gui.overview.topologyError', undefined, locale)} detail={backend.online ? peers.query.error : undefined} />
        : <p className="py-3 text-sm text-slate-400">{backend.online && !peers.query.loading ? tPg('pg.gui.overview.topologyEmpty', undefined, locale) : tPg('pg.gui.overview.topologyWaiting', undefined, locale)}</p>}
    </section>
    <RelayCapacityCard status={backend.online && !status.error ? status.data ?? null : null} compact />
    <section className="console-card" aria-labelledby="gui-devices-heading">
      <h2 id="gui-devices-heading" className="font-semibold">{tPg('pg.gui.overview.devicesTitle', undefined, locale)}</h2>
      {devices.length ? <ul className="mt-1 divide-y divide-slate-700/70">
        {devices.map((peer) => {
          const ip = peer.virtualIpv4 ?? peer.virtualIpv6 ?? (peer.nodeId === localId && status.data?.networkConfigured === false ? tPg('pg.gui.overview.networkUnconfigured', undefined, locale) : undefined);
          const label = peerDisplayName(peer, peer.nodeId === localId ? tPg('pg.gui.overview.localFallback', undefined, locale) : tPg('pg.gui.overview.unnamedDevice', undefined, locale));
          const tier = peerPath(peer);
          const kind = peerPathKind(peer);
          // 跨网段对端：后端报 pathTier="unknown"，**不得**写成「直连」或「中继」。
          const path = peer.nodeId === localId
            ? tPg('pg.gui.overview.pathLocal', undefined, locale)
            : !peer.up
              ? tPg('pg.gui.overview.pathOffline', undefined, locale)
              : !kind.l3Reachable
                ? tPg('pg.gui.overview.pathMismatch', undefined, locale)
                : tier === 'direct'
                  ? (peer.directMode ? tPg('pg.gui.overview.pathDirectMode', { mode: peer.directMode }, locale) : tPg('pg.gui.overview.pathDirect', undefined, locale))
                  : tier === 'peer-relay'
                    ? tPg('pg.gui.overview.pathPeerRelay', undefined, locale)
                    : tier === 'relay'
                      ? tPg('pg.gui.overview.pathRelay', undefined, locale)
                      : tPg('pg.gui.overview.pathPending', undefined, locale);
          const hasRate = peer.nodeId !== localId && peer.up && (peer.txBps != null || peer.rxBps != null);
          return <li key={peer.nodeId} className="flex min-w-0 flex-wrap items-center justify-between gap-1.5 py-2">
            <div className="min-w-0">
              <p className="break-all text-sm font-medium">
                {label}
                {peer.subnetMismatch ? <span className="ml-1.5 rounded border border-amber-500/60 bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-normal text-amber-200">{tPg('pg.gui.overview.subnetMismatchBadge', undefined, locale)}</span> : null}
              </p>
              <p className="text-xs text-slate-400">
                {peerOsLabel(peer)} · {path} · NAT {natLabel(peer.natType, locale)}
                {peer.up && peer.rttMs != null ? ` · ${peer.rttMs} ms` : ''}
                {hasRate ? ` · ↑ ${formatBps(peer.txBps)} / ↓ ${formatBps(peer.rxBps)}` : ''}
              </p>
            </div>
            {ip ? <CopyText value={ip} label={tPg('pg.gui.overview.copyIpAria', { name: label }, locale)} className="text-xs" /> : null}
          </li>;
        })}
      </ul> : <p className="mt-1 text-sm text-slate-400">{backend.online && !peers.query.error ? tPg('pg.gui.overview.waitingDevices', undefined, locale) : tPg('pg.gui.overview.devicesError', undefined, locale)}</p>}
    </section>
    <section className="console-card flex flex-wrap items-center justify-between gap-2">
      <div><h2 className="font-semibold">{tPg('pg.gui.overview.latestDoctor', undefined, locale)}</h2><p className="text-sm text-slate-400">{report ? tPg('pg.gui.overview.latestDoctorSummary', { score: report.score, warning: report.summary.warning, time: formatReportTime(report.generatedAtMs) }, locale) : latest.error || !backend.online ? tPg('pg.gui.overview.latestDoctorError', undefined, locale) : tPg('pg.gui.overview.latestDoctorEmpty', undefined, locale)}</p></div>
      <a href="#doctor" className="console-link">{tPg('pg.gui.overview.openDoctor', undefined, locale)} <ArrowRight size={15} aria-hidden="true" /></a>
    </section>
  </div>;
}

export function GuiNetworkPage({ fragment }: { fragment: GuiFragment }) {
  const { locale } = useI18n();
  const restarting = useNodeRestarting();
  const tab = fragment === 'network-invites' ? 'invites' : 'profiles';
  const openCreate = fragment === 'network-create';
  const subnav = (
    <nav aria-label={tPg('pg.gui.network.subnavAria', undefined, locale)} className="console-subnav console-subnav-static">
      <a href="#network" aria-current={tab === 'profiles' ? 'location' : undefined}>{tPg('pg.gui.network.tabProfiles', undefined, locale)}</a>
      <a href="#network-invites" aria-current={tab === 'invites' ? 'location' : undefined}>{tPg('pg.gui.network.tabInvites', undefined, locale)}</a>
    </nav>
  );
  // 节点重启期间整页显示统一加载态，避免档案 / 状态卡片报错。
  if (restarting) return <>{subnav}<NodeRestartingCard className="mt-3" /></>;
  return <>
    {subnav}
    <NetworkPanel surface="gui" tab={tab} openCreate={openCreate} />
    <div className="mt-2 flex flex-wrap gap-x-2">
      <SurfaceLink surface="webui" to="network-profiles" className="console-link">{tPg('pg.gui.network.advancedLink', undefined, locale)}</SurfaceLink>
      <SurfaceLink surface="webui" to="network-revisions" className="console-link">{tPg('pg.gui.network.revisionsLink', undefined, locale)}</SurfaceLink>
    </div>
  </>;
}

export function GuiLogsPage({ socket, runtime, compact = false, onNavigate }: SocketProps & { runtime: boolean; compact?: boolean; onNavigate?: () => void }) {
  const { locale } = useI18n();
  return <div className="space-y-3">
    <nav aria-label={tPg('pg.gui.logs.subnavAria', undefined, locale)} className="console-subnav">
      <a href="#logs" onClick={onNavigate} aria-current={!runtime ? 'location' : undefined}>{tPg('pg.gui.logs.eventsTab', undefined, locale)}</a>
      <a href="#logs-runtime" onClick={onNavigate} aria-current={runtime ? 'location' : undefined}>{tPg('pg.gui.logs.runtimeTab', undefined, locale)}</a>
    </nav>
    {runtime ? <RuntimeLogPanel limit={120} /> : <>
      <EventTimeline demo={isMockEnabled()} limit={compact ? 12 : 40} />
      {!compact ? <Section title={tPg('pg.gui.logs.liveCallsTitle', undefined, locale)}>
        <EventStream agentCalls={socket.agentCalls} approvals={socket.approvals} />
      </Section> : null}
    </>}
    {compact ? <a href="#logs" onClick={onNavigate} className="console-link">{tPg('pg.gui.logs.openLogs', undefined, locale)}</a>
      : <SurfaceLink surface="webui" to={runtime ? 'diagnostics-logs' : 'diagnostics-events'} className="console-link">{tPg('pg.gui.logs.openFullLogs', undefined, locale)}</SurfaceLink>}
  </div>;
}

export function GuiDoctorPage({ socket }: SocketProps) {
  const { locale } = useI18n();
  const caps = useCapabilities();
  const backend = useBackendStatus();
  const last = useApi(latestDoctorReport);
  const [confirm, confirmDialog] = useConfirm();
  const [busy, setBusy] = useState<'run' | 'opt' | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const canRun = caps.canWrite('doctor.run');
  const canFix = caps.canWrite('doctor.fix');
  const report = last.error || !backend.online ? null : last.data;
  const problems = report ? problemChecks(report, 3) : [];
  const fixes = report ? lowRiskActions(report) : [];
  const anyRestart = fixes.some(({ action }) => action.requiresRestart);
  const manual = report?.manualRecommendations ?? [];
  async function check() {
    if (!canRun || busy !== null) return;
    setBusy('run');
    setError(null);
    setNotice(null);
    try { await runDoctor(); last.reload(); }
    catch (cause) { setError(cause instanceof Error ? cause.message : String(cause)); }
    finally { setBusy(null); }
  }
  async function optimize() {
    if (!report || !canFix || fixes.length === 0 || busy !== null) return;
    const ok = await confirm({
      title: tPg('pg.gui.doctor.confirmTitle', { count: fixes.length }, locale),
      message: fixes.map(({ action }) => `• ${action.label}${action.requiresRestart ? tPg('pg.gui.doctor.requiresRestart', undefined, locale) : tPg('pg.gui.doctor.immediate', undefined, locale)}`).join('\n'),
      detail: tPg('pg.gui.doctor.confirmDetail', undefined, locale),
      confirmText: anyRestart ? tPg('pg.gui.doctor.confirmOkRestart', undefined, locale) : tPg('pg.gui.doctor.confirmOk', undefined, locale),
    });
    if (!ok) return;
    setBusy('opt');
    setError(null);
    setNotice(null);
    try {
      const result = await optimizeDoctor(report.id);
      setNotice(`${result.message} (${comparisonHeadline(result.comparison)})`);
      last.reload();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(null);
    }
  }
  return <div className="space-y-3">
    <Section title={tPg('pg.gui.doctor.title', undefined, locale)} actions={<div className="flex flex-wrap items-center gap-2">
      <button type="button" className="console-button console-primary" onClick={() => void check()} disabled={busy !== null || !canRun}>{busy === 'run' ? tPg('pg.gui.doctor.running', undefined, locale) : tPg('pg.gui.doctor.run', undefined, locale)}</button>
      {fixes.length > 0 ? <button type="button" className="console-button" onClick={() => void optimize()} disabled={busy !== null || !canFix}>{busy === 'opt' ? tPg('pg.gui.doctor.optimizing', undefined, locale) : tPg('pg.gui.doctor.optimize', { restart: anyRestart ? tPg('pg.gui.doctor.optimizeRestartSuffix', undefined, locale) : '' }, locale)}</button> : null}
    </div>}>
      {error || last.error ? <StateBanner kind="error" message={tPg('pg.gui.doctor.unavailable', undefined, locale)} detail={error ?? last.error ?? undefined} /> : null}
      {notice ? <p className="mb-2 rounded border border-emerald-500/30 bg-emerald-500/5 px-2.5 py-1.5 text-xs text-emerald-200" role="status">{notice}</p> : null}
      {report ? <>
        <p className="text-sm">{tPg('pg.gui.doctor.scoreSummary', { score: report.score, error: report.summary.error, warning: report.summary.warning }, locale)}</p>
        <p className="mt-1 text-xs text-slate-400">{formatReportTime(report.generatedAtMs)}{socket.connected && socket.stats?.rttMs != null ? tPg('pg.gui.doctor.rttSuffix', { rtt: socket.stats.rttMs }, locale) : ''}</p>
        {report.comparison ? <p className="mt-2 rounded border border-emerald-500/30 bg-emerald-500/5 px-2 py-1 text-xs text-emerald-200">{tPg('pg.gui.doctor.comparison', { before: report.comparison.beforeScore, after: report.comparison.afterScore, headline: comparisonHeadline(report.comparison) }, locale)}</p> : null}
        <ul className="mt-3 space-y-2 text-sm">{problems.map((item) => <li key={item.id} className="border-t border-slate-700 pt-2">
          <p className="font-medium">{DOCTOR_SEVERITY_META[item.severity].label} · {item.title}</p>
          <p className="text-slate-400">{item.summary}</p>
          {/* 建议即「出路」：CGNAT 下端口映射无解，只给结论不给动作等于让用户白折腾。 */}
          {item.suggestion ? <p className="mt-1 rounded border border-amber-500/20 bg-amber-500/5 px-2 py-1 text-[11px] leading-relaxed text-amber-200/80">{tPg('pg.gui.doctor.suggestionPrefix', { text: item.suggestion }, locale)}</p> : null}
        </li>)}</ul>
        {problems.length === 0 ? <p className="mt-2 text-sm text-slate-400">{tPg('pg.gui.doctor.noProblems', undefined, locale)}</p> : null}
        {fixes.length > 0 ? <div className="mt-3 rounded border border-cyan-500/20 bg-cyan-500/5 px-2.5 py-2 text-xs text-slate-300">
          <p className="font-medium text-cyan-200">{tPg('pg.gui.doctor.fixesTitle', { count: fixes.length }, locale)}</p>
          <ul className="mt-1 space-y-0.5 text-slate-400">{fixes.map(({ action }) => <li key={action.id}>· {action.label}{action.requiresRestart ? tPg('pg.gui.doctor.requiresRestart', undefined, locale) : tPg('pg.gui.doctor.immediate', undefined, locale)}</li>)}</ul>
        </div> : null}
        {manual.length > 0 ? <details className="mt-3 rounded border border-amber-500/20 bg-amber-500/5 px-2.5 py-2 text-xs">
          <summary className="cursor-pointer font-medium text-amber-200">{tPg('pg.gui.doctor.manualSummary', { count: manual.length }, locale)}</summary>
          <ul className="mt-2 space-y-2">{manual.map((rec) => {
            const prio = MANUAL_PRIORITY_META[rec.priority] ?? MANUAL_PRIORITY_META.medium;
            return <li key={rec.id} className="border-t border-slate-700/70 pt-2">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className={`rounded border px-1 py-0.5 text-[10px] ${prio.className}`}>{prio.label}</span>
                <span className="text-slate-400">{MANUAL_CATEGORY_LABEL[rec.category] ?? rec.category}</span>
              </div>
              <p className="mt-1 font-medium text-slate-200">{rec.title}</p>
              <p className="mt-0.5 text-slate-400">{rec.impact}</p>
              {rec.steps[0] ? <p className="mt-1 text-[11px] text-slate-300">{tPg('pg.gui.doctor.firstStep', { step: rec.steps[0] }, locale)}</p> : null}
            </li>;
          })}</ul>
        </details> : null}
      </> : !last.error ? <p className="text-sm text-slate-400">{last.loading ? tPg('pg.gui.doctor.loadingReport', undefined, locale) : tPg('pg.gui.doctor.noReport', undefined, locale)}</p> : null}
      <SurfaceLink surface="webui" to="optimize-doctor" className="console-link mt-2">{tPg('pg.gui.doctor.fullReportLink', undefined, locale)}</SurfaceLink>
    </Section>
    {confirmDialog}
  </div>;
}

export function GuiAgentsPage({ socket }: SocketProps) {
  const { locale } = useI18n();
  const caps = useCapabilities();
  const backend = useBackendStatus();
  const inventory = useApi(fetchAgentInventory);
  const tasks = useApi(() => fetchAgentTasks(20));
  const [confirm, confirmDialog] = useConfirm();
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string>();
  const canFuse = caps.canWrite('agent.fuse');
  // Phase 6：接入 WS 事件自动刷新设备与任务状态。
  const agentsWsTick = `${socket.agentCalls[0]?.atMs ?? ''}|${socket.approvals[0]?.atMs ?? ''}`;
  const lastAgentsWsTickRef = useRef(agentsWsTick);
  useEffect(() => {
    if (lastAgentsWsTickRef.current === agentsWsTick) return;
    lastAgentsWsTickRef.current = agentsWsTick;
    if (!backend.online) return;
    inventory.reload();
    tasks.reload();
  }, [agentsWsTick]);
  async function fuse() {
    if (busy || !canFuse) return;
    setBusy(true);
    try {
      if (!(await confirm({
        title: tPg('pg.gui.agents.fuseTitle', undefined, locale),
        message: tPg('pg.gui.agents.fuseMsg', undefined, locale),
        confirmText: tPg('pg.gui.agents.fuseConfirm', undefined, locale),
        tone: 'danger',
      }))) return;
      const result = await fuseAgentTasks();
      setMessage(result.ok
        ? tPg('pg.gui.agents.fuseDoneWithMcp', { count: result.aborted, mcpCount: result.mcpCallsAborted ?? 0 }, locale)
        : tPg('pg.gui.agents.fuseUnconfirmed', undefined, locale));
      bumpRefreshVersion();
    } catch (cause) { setMessage(cause instanceof Error ? cause.message : String(cause)); }
    finally { setBusy(false); }
  }
  const list = backend.online && !inventory.error ? inventory.data?.devices : null;
  const taskList = backend.online && !tasks.error ? tasks.data?.tasks : null;
  // socket.approvals 新事件在前：按 requestId 取首次出现（最新状态）且 state === 'pending' 的条目去重计数。
  const seenApprovalIds = new Set<string>();
  let pendingWsApprovals = 0;
  if (backend.online) {
    for (const item of socket.approvals) {
      if (seenApprovalIds.has(item.requestId)) continue;
      seenApprovalIds.add(item.requestId);
      if (item.state === 'pending') pendingWsApprovals += 1;
    }
  }
  const pendingCount = (taskList?.filter(({ state }) => state === 'awaiting_approval').length ?? 0)
    + pendingWsApprovals;
  return <div className="space-y-3">
    <Section title={tPg('pg.gui.agents.devicesTitle', undefined, locale)}>
      {list?.length ? <ul className="divide-y divide-slate-700 text-sm">{list.map((device) => <li key={device.nodeId} className="break-all py-2">
        <strong>{device.alias ?? device.nodeId.slice(0, 8)}</strong> · {device.online ? tPg('pg.gui.agents.online', undefined, locale) : tPg('pg.gui.agents.offline', undefined, locale)} · {device.callable ? tPg('pg.gui.agents.callable', undefined, locale) : tPg('pg.gui.agents.notCallable', undefined, locale)}
        <p className="text-xs text-slate-400">{device.reason || tPg('pg.gui.agents.toolCount', { count: device.tools.length }, locale)}</p>
        <ul className="mt-1 list-inside list-disc text-xs">{device.tools.map((tool) => <li key={tool.name}>{tool.name}{tool.requiresApproval ? tPg('pg.gui.agents.requiresApproval', undefined, locale) : ''}</li>)}</ul>
      </li>)}</ul> : <p className="text-sm text-slate-400">{inventory.error ?? (inventory.loading ? tPg('pg.gui.agents.loadingDevices', undefined, locale) : tPg('pg.gui.agents.noDevices', undefined, locale))}</p>}
    </Section>
    <Section title={tPg('pg.gui.agents.tasksTitle', undefined, locale)} actions={<button type="button" className="console-button console-danger" onClick={() => void fuse()} disabled={!canFuse || busy}><ShieldAlert size={15} aria-hidden="true" />{tPg('pg.gui.agents.fuseBtn', undefined, locale)}</button>}>
      {taskList ? <p className="mb-2 text-sm">{tPg('pg.gui.agents.taskSummary', { running: taskList.filter(({ state }) => state === 'running').length, pending: taskList.filter(({ state }) => state === 'awaiting_approval').length }, locale)}</p> : <p className="text-sm text-slate-400">{tasks.error ?? tPg('pg.gui.agents.tasksUnreadable', undefined, locale)}</p>}
      {taskList?.length ? <ul className="mb-3 space-y-1 text-xs text-slate-300">{taskList.filter(({ state }) => state === 'awaiting_approval').slice(0, 5).map((task) => <li key={task.id}>{task.targetAlias} · {task.tool} · {tPg('pg.gui.agents.awaitingApproval', undefined, locale)}</li>)}</ul> : null}
      {message ? <p className="mb-2 text-sm" role="status">{message}</p> : null}
      <EventStream agentCalls={backend.online ? socket.agentCalls.slice(0, 8) : []} approvals={backend.online ? socket.approvals.slice(0, 8) : []} />
      <div className="flex flex-wrap items-center gap-3">
        <SurfaceLink surface="webui" to="agents-tools" className="console-link">{tPg('pg.gui.agents.viewTools', undefined, locale)}</SurfaceLink>
        <SurfaceLink surface="webui" to="agents-mcp" className="console-link">{tPg('pg.gui.agents.viewMcp', undefined, locale)}</SurfaceLink>
        <SurfaceLink surface="webui" to="agents-tasks" className="console-link">{tPg('pg.gui.agents.viewTasks', undefined, locale)}</SurfaceLink>
        <SurfaceLink surface="webui" to="agents-diagnose" className="console-link">{tPg('pg.gui.agents.viewDiagnose', undefined, locale)}</SurfaceLink>
        <SurfaceLink surface="webui" to="security-approvals" className="console-link">
          {tPg('pg.gui.agents.viewApprovals', { count: pendingCount }, locale)}
        </SurfaceLink>
      </div>
    </Section>
    {confirmDialog}
  </div>;
}
