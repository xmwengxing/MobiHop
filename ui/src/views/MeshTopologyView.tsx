import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { fetchAgentInventory, fetchWolOverview, wakeWolTarget } from '../api/client';
import { isMockEnabled } from '../api/config';
import { isRelayed, peerDisplayName, peerOsLabel, peerPath, peerPathKind } from '../api/peers';
import type { AgentDevice, PeerInfo, StatusSnapshot, WolTargetView } from '../api/types';
import { CopyText, DataFreshness, Modal, PeerBadge, Section, StateBanner, ToolBadge, TopologyMetrics } from '../components';
import { formatBps } from '../components/StatusCard';
import { TopologyCanvas, type TopologyEdgeSelection } from '../components/TopologyCanvas';
import { profileIcon } from '../data/profileIcons';
import { useApi } from '../hooks/useApi';
import { useBackendStatus } from '../hooks/useBackendStatus';
import { useNetworkProfiles } from '../hooks/useNetworkProfiles';
import { useNodeRestarting } from '../hooks/useNodeRestarting';
import { usePeersOverview } from '../hooks/usePeersOverview';
import { useTopologyPulses } from '../hooks/useTopologyPulses';
import type { UseWebSocketResult } from '../hooks/useWebSocket';
import { useMockTelemetry } from '../mock/telemetry';
import { useI18n } from '../i18n';
import { tNet, type NetworkKey } from '../i18n/network.ts';

type Filters = { online: boolean; path: 'all' | 'direct' | 'relay'; gateway: boolean; tools: boolean };
const PATH_KEYS: Record<'direct' | 'relay' | 'peer-relay' | 'unknown', NetworkKey> = {
  direct: 'net.topo.path.direct',
  relay: 'net.topo.path.relay',
  'peer-relay': 'net.topo.path.peerRelay',
  unknown: 'net.topo.path.unknown',
};

export function MeshTopologyView({ socket, list, status, aside }: {
  socket: UseWebSocketResult;
  list: boolean;
  status: StatusSnapshot | null;
  aside: ReactNode;
}) {
  const { locale, t } = useI18n();
  const tn = (key: NetworkKey, params?: Record<string, string | number>) => tNet(key, params, locale);
  const missing = tn('net.topo.missing');
  const ms = (value?: number | null) => value == null ? missing : `${value.toFixed(1)} ms`;
  const percent = (value?: number | null) => value == null ? missing : `${(value * 100).toFixed(1)}%`;
  const backend = useBackendStatus();
  const restarting = useNodeRestarting();
  const { query, localPeer, peers } = usePeersOverview(status?.nodeId, backend.online);
  const profiles = useNetworkProfiles();
  const activeProfile = profiles.catalog?.profiles.find((item) => item.active);
  const localAccent = activeProfile
    ? {
        color: activeProfile.color,
        icon: activeProfile.icon,
        glyph: profileIcon(activeProfile.icon).glyph,
      }
    : undefined;
  const inventory = useApi(fetchAgentInventory);
  const wol = useApi(fetchWolOverview);
  const wolTargets = wol.data?.targets;
  const wolPending = Boolean(wolTargets?.some((target) => target.lastAttempt?.result === 'waiting' || target.lastAttempt?.result === 'sending'));
  const [wakingId, setWakingId] = useState<string | null>(null);
  const [wolNotice, setWolNotice] = useState<string | null>(null);
  useEffect(() => {
    if (!wolPending) return;
    const timer = window.setInterval(() => { wol.reload(); query.reload(); }, 3000);
    return () => window.clearInterval(timer);
  }, [wolPending, wol.reload, query.reload]);
  async function wakePeer(nodeId: string) {
    setWakingId(nodeId);
    setWolNotice(null);
    try {
      const response = await wakeWolTarget(nodeId);
      setWolNotice(response.message ?? tn('net.wol.settings.wakeSentDefault'));
      wol.reload();
    } catch (error) {
      setWolNotice(error instanceof Error ? error.message : String(error));
    } finally {
      setWakingId(null);
    }
  }
  const [filters, setFilters] = useState<Filters>({ online: false, path: 'all', gateway: false, tools: false });
  const [layers, setLayers] = useState({ rates: true, relayHub: true, agent: true });
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [selectedEdge, setSelectedEdge] = useState<TopologyEdgeSelection | null>(null);
  const available = backend.online && !query.error && query.data !== null;
  const devices = backend.online && !inventory.error ? inventory.data?.devices : null;
  const merged = useMemo(() => {
    if (!available) return [];
    const states = new Map(socket.connected ? socket.peerStates.map((event) => [event.nodeId, event.up]) : []);
    const wsPeerRates = socket.connected ? socket.stats?.peerRates : undefined;
    return peers.map((peer) => {
      const up = states.has(peer.nodeId) ? states.get(peer.nodeId)! : peer.up;
      const liveRate = wsPeerRates?.[peer.nodeId];
      return {
        ...peer,
        up,
        txBps: up && liveRate ? liveRate.txBps : peer.txBps,
        rxBps: up && liveRate ? liveRate.rxBps : peer.rxBps,
      };
    });
  }, [available, peers, socket.connected, socket.peerStates, socket.stats?.peerRates]);
  const mock = isMockEnabled();
  const mockTelemetry = useMockTelemetry(mock && !list, useMemo(() => merged.map((peer) => peer.nodeId), [merged]));
  const realPulses = useTopologyPulses(merged, backend.online && !mock && !list);
  const selected = merged.find((peer) => peer.nodeId === selectedId);
  const localId = localPeer?.nodeId;
  const local = available ? localPeer : null;
  const online = merged.filter((peer) => peer.up);
  const remotes = online.filter((peer) => peer.nodeId !== localId);
  const mismatchedPeers = remotes.filter((peer) => peer.subnetMismatch);
  // 直连口径与快速面板完全一致（`peerPathKind`）：跨网段（L3 不通）对端一律不算直连，
  // 也不算中继（后端对它报 pathTier="unknown"，任何解读都是编造）。
  const direct = remotes.filter((peer) => peerPathKind(peer).tier === 'direct').length;
  const relay = remotes.filter((peer) => isRelayed(peer)).length;
  const filtered = merged.filter((peer) =>
    (!filters.online || peer.up) &&
    (filters.path === 'all' || (filters.path === 'relay' ? isRelayed(peer) : peerPathKind(peer).tier === 'direct')) &&
    (!filters.gateway || peer.isGateway) &&
    (!filters.tools || peer.agentTools.length > 0 || devices?.some((device) => device.nodeId === peer.nodeId && device.tools.length > 0)),
  );
  const graphDevices = local && !filtered.some((peer) => peer.nodeId === localId) ? [local, ...filtered] : filtered;
  const stats = backend.online && socket.connected ? socket.stats : null;
  const relayInfo = backend.online
    ? {
        name: stats?.relayName ?? status?.relayName ?? null,
        limitMbps: stats?.relayLimitMbps ?? (status?.relayLimit ? status.relayLimit.maxBps / 1e6 : null),
        degraded: status?.agentPath?.degraded ?? false,
      }
    : null;
  // 三个图层开关均作用于已有状态 / 对端 / WS 遥测数据，不额外请求后端接口；
  // 没有可展示内容时禁用并说明原因，避免看起来像装饰按钮。
  const activePulses = mock ? mockTelemetry.pulses : realPulses;
  const hasRateData = merged.some(
    (peer) => peer.nodeId !== localId && peer.up && ((peer.txBps ?? 0) > 0 || (peer.rxBps ?? 0) > 0),
  );
  const hasRelayData = relay > 0;
  const hasAgentData = merged.some(
    (peer) => peer.nodeId !== localId && peer.up && Boolean(peer.agentPathTier),
  ) || activePulses.some((pulse) => pulse.kind === 'agent');

  return <>
    {mismatchedPeers.length > 0 ? (
      <div
        role="alert"
        className="mb-3 rounded-xl border border-amber-500/50 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-100"
      >
        <p className="font-semibold text-amber-200">
          {tn('net.topo.mismatchTitle', { count: mismatchedPeers.length })}
        </p>
        <p className="mt-1 text-amber-100/90">
          {tn('net.topo.mismatchLocal', {
            localIp: local?.virtualIpv4 ?? tn('net.topo.unknownAddr'),
            peers: mismatchedPeers.map((p) => `${peerDisplayName(p, tn('net.topo.unnamedDevice'))} (${p.virtualIpv4 ?? tn('net.topo.noAddr')})`).join(tn('net.topo.listSep')),
          })}{' '}
          <a className="underline text-amber-200 hover:text-white" href="#network-profiles">{tn('net.topo.mismatchNetworkLink')}</a>{' '}
          {tn('net.topo.mismatchSuffix')}
        </p>
      </div>
    ) : null}
    <div className="console-overview-grid">
      <Section id="mesh-topology" title={tn('net.topo.title')} description={list ? tn('net.topo.descList') : tn('net.topo.descGraph')} actions={<>
        {/* 新鲜度：拓扑数据会静默变旧，必须让用户看见「这份数据有多旧」。 */}
        <DataFreshness lastUpdatedAt={query.lastUpdatedAt} stale={query.stale} label={tn('net.topo.freshnessLabel')} />
        <nav className="flex flex-wrap gap-1" aria-label={tn('net.topo.viewSwitchAria')}>
          <a className="console-button" href="#overview" aria-current={!list ? 'location' : undefined}>{tn('net.topo.viewGraph')}</a>
          <a className="console-button" href="#overview-list" aria-current={list ? 'location' : undefined}>{tn('net.topo.viewList')}</a>
        </nav>
      </>}>
        {/* 四项链路指标：只显示值（名称放进图标 title / 无障碍标签），固定单行不换行，
            数值变大时横向滚动而不是撑高卡片。 */}
        <div className="mb-3">
          <TopologyMetrics
            online={available ? String(online.length) : '—'}
            tiers={available && localId ? `${direct} / ${relay}` : '—'}
            quality={`${ms(stats?.rttMs ?? status?.rttMs)} / ${percent(stats?.lossRate ?? status?.lossRate)}`}
            rates={`↑ ${formatBps(stats?.txBps ?? local?.txBps)} ↓ ${formatBps(stats?.rxBps ?? local?.rxBps)}`}
          />
        </div>
        {restarting ? <StateBanner kind="loading" message={tn('net.topo.restarting')} />
          : query.loading && query.data === null ? <StateBanner kind="loading" message={tn('net.topo.loading')} />
          : !available ? <StateBanner kind="error" message={tn('net.topo.loadError')} detail={query.error ?? undefined} onRetry={query.reload} />
          : merged.length === 0 ? <StateBanner kind="empty" message={tn('net.topo.empty')} />
          : <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label={tn('net.topo.filtersAria')}>
                <button className="console-button" type="button" aria-pressed={filters.online} onClick={() => setFilters({ ...filters, online: !filters.online })}>{tn('net.topo.filterOnline')}</button>
                <button className="console-button" type="button" aria-pressed={filters.path === 'direct'} onClick={() => setFilters({ ...filters, path: filters.path === 'direct' ? 'all' : 'direct' })}>{tn('net.topo.filterDirect')}</button>
                <button className="console-button" type="button" aria-pressed={filters.path === 'relay'} onClick={() => setFilters({ ...filters, path: filters.path === 'relay' ? 'all' : 'relay' })}>{tn('net.topo.filterRelay')}</button>
                <button className="console-button" type="button" aria-pressed={filters.gateway} onClick={() => setFilters({ ...filters, gateway: !filters.gateway })}>{tn('net.topo.filterGateway')}</button>
                <button className="console-button" type="button" aria-pressed={filters.tools} onClick={() => setFilters({ ...filters, tools: !filters.tools })}>{tn('net.topo.filterTools')}</button>
                <span className="text-xs text-slate-400">{tn('net.topo.filteredCount', { filtered: filtered.length, total: merged.length })}</span>
              </div>
              {!list ? (
                <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label={tn('net.topo.layersAria')}>
                  <button
                    className="console-button"
                    type="button"
                    aria-pressed={layers.rates}
                    disabled={!hasRateData}
                    title={hasRateData ? tn('net.topo.layerRatesHint') : tn('net.topo.layerRatesEmpty')}
                    onClick={() => setLayers({ ...layers, rates: !layers.rates })}
                  >{tn('net.topo.layerRates')}</button>
                  <button
                    className="console-button"
                    type="button"
                    aria-pressed={layers.relayHub}
                    disabled={!hasRelayData}
                    title={hasRelayData ? tn('net.topo.layerRelayHubHint') : tn('net.topo.layerRelayHubEmpty')}
                    onClick={() => setLayers({ ...layers, relayHub: !layers.relayHub })}
                  >{tn('net.topo.layerRelayHub')}</button>
                  <button
                    className="console-button"
                    type="button"
                    aria-pressed={layers.agent}
                    disabled={!hasAgentData}
                    title={hasAgentData ? tn('net.topo.layerAgentHint') : tn('net.topo.layerAgentEmpty')}
                    onClick={() => setLayers({ ...layers, agent: !layers.agent })}
                  >{tn('net.topo.layerAgent')}</button>
                </div>
              ) : null}
            </div>
            {/* 被拒绝入网的对端与拓扑图无关，仅在存在时提示；不再反复展示已知节点/链路总数。 */}
            {(status?.blockedPeers?.length ?? 0) > 0 ? (
              <p className="text-xs text-slate-400">
                {tn('net.topo.blockedPeers', { count: status?.blockedPeers?.length ?? 0 })}
              </p>
            ) : null}
            {wolNotice ? <p role="status" aria-live="polite" className="rounded-md border border-slate-700 bg-slate-900/50 px-3 py-2 text-xs text-slate-200">{wolNotice}</p> : null}
            {status?.networkConfigured === false ? (
              <StateBanner
                kind="empty"
                message={tn('net.topo.notConfigured')}
                detail={tn('net.topo.notConfiguredDetail')}
              />
            ) : null}
            {!filtered.length ? <StateBanner kind="empty" message={tn('net.topo.noMatch')} />
              : !list ? (
                <TopologyCanvas mode="full"
                  peers={graphDevices}
                  localId={localId ?? null}
                  localAccent={localAccent}
                  localListen={{ udp: status?.udpListen ?? null, tcp: status?.tcpListen ?? null }}
                  networkConfigured={status?.networkConfigured}
                  height="clamp(250px, 42vh, 440px)"
                  pulses={mock ? mockTelemetry.pulses : realPulses}
                  selectedId={selectedEdge?.peer.nodeId ?? selectedId}
                  showRates={layers.rates}
                  showRelayHub={layers.relayHub}
                  showAgentLayer={layers.agent}
                  relayInfo={relayInfo}
                  onSelect={(peer) => {
                    setSelectedEdge(null);
                    setSelectedId(peer.nodeId);
                  }}
                  onSelectEdge={(edge) => {
                    setSelectedId(edge.peer.nodeId);
                    setSelectedEdge(edge);
                  }}
                />
              )
              : <div className="overflow-x-auto" tabIndex={0} role="region" aria-label={tn('net.topo.tableRegionAria')}>
                <table className="w-full min-w-[760px] border-collapse text-left text-xs">
                  <thead><tr className="border-b border-slate-700 text-slate-400">{([
                    'net.topo.col.device',
                    'net.topo.col.v4',
                    'net.topo.col.v6',
                    'net.topo.col.path',
                    'net.topo.col.rtt',
                    'net.topo.col.loss',
                    'net.topo.col.rate',
                    'net.topo.col.tools',
                    'net.topo.col.wol',
                  ] as const).map((key) => <th className="px-2 py-2" scope="col" key={key}>{tn(key)}</th>)}</tr></thead>
                  <tbody>{filtered.map((peer) => {
                    const tools = peer.agentTools.length ? peer.agentTools : devices?.find((device) => device.nodeId === peer.nodeId)?.tools.map((tool) => tool.name) ?? [];
                    const rateText = peer.txBps != null || peer.rxBps != null ? `${formatBps(peer.txBps)} / ${formatBps(peer.rxBps)}` : '—';
                    return <tr key={peer.nodeId} className="table-row-hover border-b border-slate-800">
                      <td className="px-2 py-2"><button type="button" className="break-all text-left font-semibold text-cyan-200 hover:underline" onClick={() => { setSelectedEdge(null); setSelectedId(peer.nodeId); }}>{peerDisplayName(peer, tn('net.topo.unnamedDevice'))}</button>{peer.aliasConflict ? <span className="ml-1.5 inline-flex items-center gap-1 rounded-md border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 text-[10px] font-medium text-amber-300" title={tn('net.topo.aliasConflictTitle')}>{tn('net.topo.aliasConflict')}</span> : null}<p className="text-slate-400">{peerOsLabel(peer)}</p></td>
                      <td className="px-2">{peer.virtualIpv4 ? <CopyText value={peer.virtualIpv4} /> : peer.nodeId === localId && status?.networkConfigured === false ? tn('net.topo.networkUnconfiguredCell') : '—'}</td>
                      <td className="px-2">{peer.virtualIpv6 ? <CopyText value={peer.virtualIpv6} /> : peer.nodeId === localId && status?.networkConfigured === false ? tn('net.topo.networkUnconfiguredCell') : '—'}</td>
                      <td className="px-2"><PeerBadge direct={peer.direct} up={peer.up} nextHop={peer.nextHop} pathTier={peer.pathTier} isLocal={peer.nodeId === localId} subnetMismatch={peer.subnetMismatch} directMode={peer.directMode} /></td>
                      <td className="px-2">{ms(peer.rttMs)}</td><td className="px-2">{percent(peer.lossRate)}</td>
                      <td className="px-2 font-mono text-[11px]">{rateText}</td>
                      <td className="px-2"><div className="flex flex-wrap gap-1">{tools.slice(0, 3).map((tool) => <ToolBadge key={tool} name={tool} />)}{tools.length > 3 ? <span>+{tools.length - 3}</span> : null}{tools.length === 0 ? '—' : null}</div></td>
                      <td className="px-2"><WakeAction
                        isLocal={peer.nodeId === localId}
                        online={peer.up}
                        target={wolTargets?.find((item) => item.targetNodeId === peer.nodeId) ?? null}
                        waking={wakingId === peer.nodeId}
                        onWake={() => void wakePeer(peer.nodeId)}
                        tn={tn}
                      /></td>
                    </tr>;
                  })}</tbody>
                </table>
              </div>}
          </div>}
      </Section>
      {/* 右侧栏只放调用方传入的卡片（完整控制台概览放「中继与路径」）；
          窄于断点时 overview-grid 变单列，自动排到拓扑下方。 */}
      <aside className="min-w-0">{aside}</aside>
    </div>
    <Modal
      open={!!selected}
      onClose={() => {
        setSelectedId(null);
        setSelectedEdge(null);
      }}
      title={selectedEdge ? tn('net.topo.edgeModalTitle', { name: selected ? peerDisplayName(selected, tn('net.topo.unnamedDevice')) : '' }) : selected ? peerDisplayName(selected, tn('net.topo.unnamedDevice')) : tn('net.topo.deviceDetailsTitle')}
      placement="right"
    >
      {selected ? (
        <PeerDetails
          peer={selected}
          isLocal={selected.nodeId === localId}
          edge={selectedEdge}
          device={devices?.find((item) => item.nodeId === selected.nodeId)}
          wolTarget={wolTargets?.find((item) => item.targetNodeId === selected.nodeId) ?? null}
          waking={wakingId === selected.nodeId}
          onWake={() => void wakePeer(selected.nodeId)}
          tn={tn}
          t={t}
          missing={missing}
          ms={ms}
          percent={percent}
        />
      ) : null}
    </Modal>
  </>;
}

function DetailRow({ label, value }: { label: string; value: ReactNode }) {
  return <div className="flex flex-wrap justify-between gap-x-2 gap-y-1"><dt className="text-slate-400">{label}</dt><dd className="min-w-0 break-all text-slate-200">{value}</dd></div>;
}

function PeerDetails({
  peer,
  isLocal,
  edge,
  device,
  wolTarget,
  waking,
  onWake,
  tn,
  t,
  missing,
  ms,
  percent,
}: {
  peer: PeerInfo;
  isLocal: boolean;
  edge?: TopologyEdgeSelection | null;
  device?: AgentDevice;
  wolTarget: WolTargetView | null;
  waking: boolean;
  onWake: () => void;
  tn: (key: NetworkKey, params?: Record<string, string | number>) => string;
  t: ReturnType<typeof useI18n>['t'];
  missing: string;
  ms: (value?: number | null) => string;
  percent: (value?: number | null) => string;
}) {
  const path = peerPath(peer);
  const kind = peerPathKind(peer);
  return <div className="space-y-4 text-sm">
    {!isLocal && peer.subnetMismatch ? (
      <div className="rounded-lg border border-amber-500/50 bg-amber-500/10 p-2.5 text-xs text-amber-100">
        {tn('net.topo.detail.mismatchWarn', { ip: peer.virtualIpv4 ?? tn('net.topo.unknownAddr') })}
      </div>
    ) : null}
    <dl className="space-y-2">
      <DetailRow label={tn('net.topo.detail.nodeId')} value={peer.nodeId} />
      <DetailRow label={tn('net.topo.detail.status')} value={peer.up ? tn('net.topo.detail.online') : tn('net.topo.detail.offline')} />
      <DetailRow label={tn('net.topo.detail.v4')} value={peer.virtualIpv4 ? <CopyText value={peer.virtualIpv4} /> : '—'} />
      <DetailRow label={tn('net.topo.detail.v6')} value={peer.virtualIpv6 ? <CopyText value={peer.virtualIpv6} /> : '—'} />
      {/* 跨网段对端：后端报 pathTier="unknown"，**不得**读成「直连」或「中继」。 */}
      <DetailRow
        label={tn('net.topo.detail.path')}
        value={isLocal ? tn('net.topo.detail.local') : !kind.l3Reachable ? tn('net.topo.l3Blocked') : tn(PATH_KEYS[path])}
      />
      {!isLocal ? (
        <DetailRow
          label={tn('net.topo.detail.l3')}
          value={kind.l3Reachable ? tn('net.topo.detail.l3Ok') : tn('net.topo.detail.l3No')}
        />
      ) : null}
      {edge?.viaLabel ? <DetailRow label={tn('net.topo.detail.via')} value={edge.viaLabel} /> : null}
      {peer.directMode ? <DetailRow label={tn('net.topo.detail.directMode')} value={peer.directMode} /> : null}
      {peer.nextHop ? <DetailRow label={tn('net.topo.detail.nextHop')} value={peer.nextHop} /> : null}
      {peer.agentPathTier ? <DetailRow label={tn('net.topo.detail.agentTier')} value={peer.agentPathTier} /> : null}
      <DetailRow
        label={tn('net.topo.detail.rate')}
        value={peer.txBps != null || peer.rxBps != null ? `${formatBps(peer.txBps)} / ${formatBps(peer.rxBps)}` : missing}
      />
      <DetailRow label={tn('net.topo.detail.nat')} value={peer.natType ?? tn('net.topo.detail.unmeasured')} />
      <DetailRow label={tn('net.topo.detail.rttLoss')} value={`${ms(peer.rttMs)} / ${percent(peer.lossRate)}`} />
      <DetailRow label={tn('net.topo.detail.platform')} value={peerOsLabel(peer)} />
      <DetailRow label={tn('net.topo.detail.gateway')} value={peer.isGateway ? t('common.yes') : t('common.no')} />
    </dl>
    <div className="border-t border-slate-700 pt-3">
      <h3 className="font-semibold">{tn('net.topo.detail.agentHeading')}</h3>
      {device ? <>
        <p className="text-slate-400">{tn('net.topo.detail.agentCounts', {
          state: device.callable ? tn('net.topo.detail.callable') : tn('net.topo.detail.notCallable'),
          reason: device.reason ? `：${device.reason}` : '',
          running: device.running,
          queued: device.queued,
        })}</p>
        <div className="flex flex-wrap gap-1">{device.tools.map((tool) => <ToolBadge key={tool.name} name={tool.name} />)}</div>
        {device.lastFailure ? <p className="break-words text-slate-400">{tn('net.topo.detail.lastFailure', { error: device.lastFailure })}</p> : null}
      </> : <p className="text-slate-400">{tn('net.topo.detail.noTools')}</p>}
    </div>
    {!isLocal ? <div className="border-t border-slate-700 pt-3">
      <h3 className="font-semibold">{tn('net.topo.detail.wolHeading')}</h3>
      {wolTarget ? <>
        <p className="mt-1 text-xs text-slate-400">
          {tn('net.topo.detail.wolHelperMeta', {
            helper: wolTarget.helperAlias ? `${wolTarget.helperAlias}（${wolTarget.helperNodeId}）` : wolTarget.helperNodeId,
            state: wolTarget.helperOnline ? tn('net.topo.detail.online') : tn('net.topo.detail.offline'),
            verified: wolTarget.verified ? tn('net.topo.detail.wolVerified') : tn('net.topo.detail.wolUnverified'),
          })}
        </p>
        <div className="mt-2"><WakeAction isLocal={false} online={peer.up} target={wolTarget} waking={waking} onWake={onWake} tn={tn} /></div>
      </> : peer.up
        ? <p className="mt-1 text-xs text-slate-400">{tn('net.topo.detail.wolOnlineHint')}</p>
        : <a className="console-link mt-1 inline-block" href="#settings-wol">{tn('net.topo.detail.wolConfigure')}</a>}
    </div> : null}
    <a className="console-link" href="#optimize-doctor">{tn('net.topo.detail.doctorLink')}</a>
  </div>;
}

/** 概览离线设备快捷开机入口：已配置 → 开机；未配置且离线 → 配置远程开机。 */
function WakeAction({
  isLocal,
  online,
  target,
  waking,
  onWake,
  tn,
}: {
  isLocal: boolean;
  online: boolean;
  target: WolTargetView | null;
  waking: boolean;
  onWake: () => void;
  tn: (key: NetworkKey, params?: Record<string, string | number>) => string;
}) {
  if (isLocal) return <span className="text-slate-500">—</span>;
  if (!target) {
    return online ? <span className="text-slate-500">—</span> : <a className="console-link" href="#settings-wol">{tn('net.topo.detail.wolConfigure')}</a>;
  }
  const reason = target.online || online
    ? tn('net.topo.wake.reasonOnline')
    : !target.helperOnline
      ? tn('net.wol.settings.reasonHelperOffline')
      : null;
  const waiting = target.lastAttempt?.result === 'waiting' || target.lastAttempt?.result === 'sending';
  return <div className="flex flex-col items-start gap-0.5">
    <button
      type="button"
      className="console-button console-primary"
      disabled={Boolean(reason) || waking}
      title={reason ?? tn('net.wol.settings.wakeTitle')}
      onClick={onWake}
    >
      {waking ? tn('net.topo.wake.waking') : tn('net.wol.settings.wakeBtn')}
    </button>
    {reason ? <span className="text-[11px] text-amber-200">{reason}</span> : null}
    {!reason && waiting ? <span className="text-[11px] text-cyan-200">{tn('net.wol.wake.waiting')}</span> : null}
  </div>;
}
