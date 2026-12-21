import { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  Gauge,
  Layers,
  Plus,
  Radar,
  RefreshCw,
  Route as RouteIcon,
  Trash2,
  Zap,
} from 'lucide-react';
import {
  createRoute,
  deleteRoute,
  fetchNodeConfig,
  fetchPeers,
  fetchRoutes,
  fetchTunnelStatus,
  fetchTransports,
  runStunProbe,
} from '../api/client';
import type {
  NodeConfigSnapshot,
  RouteEntry,
  RouteMutationResponse,
  StunProbeResult,
  TransportToggles,
} from '../api/types';
import { peerDisplayName } from '../api/peers';
import { CapabilityBadge, CopyButton, ExitNodeControlCard, Section, StateBanner, SubnetGatewayCard, TransportPolicyCard, useConfirm } from '../components';
import { useApi } from '../hooks/useApi';
import { useCapabilities } from '../hooks/useCapabilities';
import { useUnsavedChanges } from '../hooks/useUnsavedChanges';
import { useI18n, type Locale } from '../i18n';
import { tNet, type NetworkKey } from '../i18n/network.ts';

/** 已有协议配置的只读说明。 */
const TRANSPORTS: {
  key: keyof TransportToggles;
  labelKey: NetworkKey;
  descKey: NetworkKey;
}[] = [
  {
    key: 'udp',
    labelKey: 'net.routing.transport.udp.label',
    descKey: 'net.routing.transport.udp.desc',
  },
  {
    key: 'ws',
    labelKey: 'net.routing.transport.ws.label',
    descKey: 'net.routing.transport.ws.desc',
  },
];

export function RoutingDoctorView({ tab = 'table' }: { tab?: string }) {
  const { locale, t } = useI18n();
  const tn = (key: NetworkKey, params?: Record<string, string | number>) => tNet(key, params, locale);
  const caps = useCapabilities();
  const [confirm, confirmDialog] = useConfirm();
  const routesQuery = useApi(() => fetchRoutes());
  const peersQuery = useApi(fetchPeers);
  const transportsQuery = useApi(() => fetchTransports());
  const tunnelQuery = useApi(() => fetchTunnelStatus());
  const tunnelConfigQuery = useApi(() => fetchNodeConfig());
  const tunnelConfig = tunnelConfigQuery.error ? null : tunnelConfigQuery.data;
  const tunnel = tunnelQuery.data ?? null;

  // 路由表与设备在线状态每 15 秒自动刷新；输入过程中不会打断用户（仅重新拉取只读数据）。
  useEffect(() => {
    if (tab !== 'table') return;
    const timer = window.setInterval(() => {
      routesQuery.reload();
      peersQuery.reload();
    }, 15_000);
    return () => window.clearInterval(timer);
  }, [tab, routesQuery.reload, peersQuery.reload]);

  /* ---------------- 路由配置 ---------------- */
  const [prefix, setPrefix] = useState('');
  const [nodeId, setNodeId] = useState('');
  const [routeMsg, setRouteMsg] = useState<string | null>(null);
  const [routeErr, setRouteErr] = useState<string | null>(null);

  const [routeBusy, setRouteBusy] = useState(false);
  const canWrite = caps.canWrite('routing.diagnostics') && !!routesQuery.data && !routeBusy;
  useUnsavedChanges(Boolean(prefix.trim()) || routeBusy);

  /** 路由列表与动态路由存储告警。 */
  const routes = useMemo(() => routesQuery.data?.routes ?? [], [routesQuery.data]);
  const routeWarnings = useMemo(() => routesQuery.data?.warnings ?? [], [routesQuery.data]);

  /** 可选目标节点（来自节点列表，在线节点均可选，不限于网关/直连）。 */
  const peers = useMemo(() => peersQuery.data?.peers ?? [], [peersQuery.data]);
  const peerById = useMemo(() => new Map(peers.map((p) => [p.nodeId, p])), [peers]);
  const nodeLabel = (id: string) => {
    const peer = peerById.get(id);
    return peer ? peerDisplayName(peer, id.slice(0, 8)) : id;
  };
  const peerOptionLabel = (peer: (typeof peers)[number]) => {
    const name = peerDisplayName(peer, peer.nodeId.slice(0, 8));
    const flags = [
      peer.isGateway ? tn('net.exit.flagGateway') : '',
      peer.direct ? tn('net.exit.flagDirect') : tn('net.exit.flagRelay'),
      peer.up ? tn('net.exit.flagOnline') : tn('net.exit.flagOffline'),
    ].filter(Boolean);
    return `${name} · ${peer.nodeId.slice(0, 8)}…（${flags.join(' / ')}）`;
  };

  const prefixTrimmed = prefix.trim();
  // 完整 IPv4/IPv6 校验及网络地址规范化由后端负责；前端先拦截格式错误与 /0。
  const prefixShapeValid = /^[^/\s]+\/\d{1,3}$/.test(prefixTrimmed);
  const prefixZero = /\/0$/.test(prefixTrimmed);
  const prefixValid = prefixShapeValid && !prefixZero;
  const prefixConflicts = prefixTrimmed.length > 0 && routes.some((r) => r.source === 'learned' && r.prefix === prefixTrimmed);

  /**
   * 新增路由。
   *
   * 契约（`crates/mhop-rpc/src/server.rs::add_route`）：
   * `POST /api/v1/routes`，请求体仅 `{ prefix, nodeId }`（后端固定 `kind = "subnet"`），
   * 非法 CIDR 返回 400。
   */
  const handleAddRoute = async () => {
    if (!canWrite) return;
    setRouteMsg(null);
    setRouteErr(null);
    if (prefixZero) {
      setRouteErr(tn('net.routing.errNoZero'));
      return;
    }
    if (!prefixValid) {
      setRouteErr(tn('net.routing.errBadCidr'));
      return;
    }
    if (!nodeId.trim()) {
      setRouteErr(tn('net.routing.errNeedPeer'));
      return;
    }
    const targetPeer = peerById.get(nodeId);
    if (targetPeer && !targetPeer.up) {
      setRouteErr(tn('net.routing.errPeerOffline'));
      return;
    }
    if (!(await confirm({
      title: tn('net.routing.addTitle'),
      message: tn('net.routing.addMsg', { prefix: prefixTrimmed, label: nodeLabel(nodeId), id: nodeId }),
      detail: prefixConflicts
        ? tn('net.routing.addDetailConflict')
        : tn('net.routing.addDetailNormal'),
      confirmText: tn('net.routing.addConfirm'),
    }))) return;
    setRouteBusy(true);
    try {
      const result = await createRoute({ prefix: prefixTrimmed, nodeId: nodeId.trim() });
      setRouteMsg(routeOutcome(result, locale));
      if (result.ok) setPrefix('');
      routesQuery.reload();
    } catch (err) {
      setRouteErr(err instanceof Error ? err.message : String(err));
    } finally {
      setRouteBusy(false);
    }
  };

  /** 旧版保存项：用原前缀 + 原目标节点重新走一次添加接口即可重新启用。 */
  const handleReactivateRoute = async (entry: RouteEntry) => {
    if (!canWrite || entry.source !== 'saved') return;
    if (!/^[0-9a-fA-F]{16}$/.test(entry.nodeId)) {
      setRouteErr(tn('net.routing.badSavedId'));
      return;
    }
    if (!(await confirm({
      title: tn('net.routing.reactivateTitle'),
      message: tn('net.routing.reactivateMsg', { prefix: entry.prefix, label: nodeLabel(entry.nodeId), id: entry.nodeId }),
      detail: tn('net.routing.reactivateDetail'),
      confirmText: tn('net.routing.reactivateConfirm'),
    }))) return;
    setRouteBusy(true);
    setRouteMsg(null);
    setRouteErr(null);
    try {
      const result = await createRoute({ prefix: entry.prefix, nodeId: entry.nodeId });
      setRouteMsg(routeOutcome(result, locale));
      routesQuery.reload();
    } catch (err) {
      setRouteErr(err instanceof Error ? err.message : String(err));
    } finally {
      setRouteBusy(false);
    }
  };

  /**
   * 删除路由。
   *
   * 契约：`DELETE /api/v1/routes/{prefix}`（路径参数，`prefix` 含 `/` 需 URL 编码）。
   */
  const handleDeleteRoute = async (entry: RouteEntry) => {
    if (!canWrite || (entry.source !== 'local' && entry.source !== 'saved')) return;
    if (!(await confirm({ title: tn('net.routing.deleteTitle'), message: tn('net.routing.deleteMsg', { prefix: entry.prefix }), confirmText: tn('net.routing.deleteConfirm'), tone: 'danger' }))) return;
    setRouteBusy(true);
    setRouteMsg(null);
    setRouteErr(null);
    try {
      const result = await deleteRoute(entry.prefix);
      setRouteMsg(routeOutcome(result, locale));
      routesQuery.reload();
    } catch (err) {
      setRouteErr(err instanceof Error ? err.message : String(err));
    } finally {
      setRouteBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      {tab === 'table' ? <>
      <Section
        id="routing-cidr"
        title={tn('net.routing.tableTitle')}
        description={tn('net.routing.tableDesc')}
        icon={<RouteIcon className="h-4 w-4" />}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {routeMsg ? <span role="status" className="text-xs text-slate-200">{routeMsg}</span> : null}
            <button
              type="button"
              onClick={() => {
                routesQuery.reload();
                peersQuery.reload();
              }}
              disabled={routesQuery.refreshing}
              className="inline-flex items-center gap-1 rounded-md border border-slate-700 px-2.5 py-1 text-[11px] text-slate-300 hover:border-cyan-500/40 disabled:opacity-50"
            >
              <RefreshCw aria-hidden="true" className={`h-3 w-3 ${routesQuery.refreshing ? 'animate-spin' : ''}`} />
              {t('common.refresh')}
            </button>
          </div>
        }
      >
        <div className="space-y-4">
          {/* 新增路由表单 */}
          <div className="grid grid-cols-1 gap-3 rounded-lg border border-slate-700 bg-slate-950/40 p-3 md:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto] md:items-end">
            <div>
              <label
                htmlFor="route-prefix"
                className="mb-1 block text-[11px] uppercase tracking-wider text-slate-500"
              >
                {tn('net.routing.cidrLabel')}
              </label>
              <input
                id="route-prefix"
                type="text"
                value={prefix}
                onChange={(e) => setPrefix(e.target.value)}
                placeholder="192.168.7.0/24"
                aria-invalid={prefix.length > 0 && !prefixValid}
                className="w-full rounded-md border border-slate-700 bg-slate-950/80 px-2.5 py-1.5 font-mono text-xs text-slate-200 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none"
              />
              {prefixTrimmed && !prefixShapeValid ? (
                <p className="mt-1 text-[10px] text-rose-300">{tn('net.routing.cidrBadHint')}</p>
              ) : prefixZero ? (
                <p className="mt-1 text-[10px] text-rose-300">{tn('net.routing.cidrZeroHint')}</p>
              ) : prefixConflicts ? (
                <p className="mt-1 text-[10px] text-amber-300">{tn('net.routing.cidrConflictHint')}</p>
              ) : (
                <p className="mt-1 text-[10px] text-slate-500">{tn('net.routing.cidrDefaultHint')}</p>
              )}
            </div>
            <div>
              <label
                htmlFor="route-node"
                className="mb-1 block text-[11px] uppercase tracking-wider text-slate-500"
              >
                {tn('net.routing.targetDeviceLabel')}
              </label>
              <select
                id="route-node"
                value={nodeId}
                onChange={(e) => setNodeId(e.target.value)}
                className="w-full rounded-md border border-slate-700 bg-slate-950/80 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none"
              >
                <option value="">{tn('net.exit.selectOnlinePeer')}</option>
                {peers.map((p) => (
                  <option key={p.nodeId} value={p.nodeId} disabled={!p.up}>
                    {peerOptionLabel(p)}
                  </option>
                ))}
              </select>
            </div>
            <button
              type="button"
              onClick={handleAddRoute}
              disabled={!canWrite || !prefixValid || !nodeId || !!peersQuery.error}
              aria-label={tn('net.routing.addAria')}
              className="console-button console-primary"
            >
              <Plus aria-hidden="true" className="h-3.5 w-3.5" />
              {t('common.add')}
            </button>
          </div>
          {peersQuery.error ? <StateBanner kind="error" message={tn('net.routing.peersLoadErr')} detail={peersQuery.error} onRetry={peersQuery.reload} /> : null}
          {routeWarnings.length > 0 ? (
            <StateBanner
              kind="error"
              message={tn('net.routing.degradedTitle')}
              detail={routeWarnings.join(' ')}
              onRetry={routesQuery.reload}
            />
          ) : null}

          {routeErr ? (
            <p role="alert" className="text-xs text-rose-300">
              {routeErr}
            </p>
          ) : null}

          {/* 路由表 */}
          {routesQuery.loading ? (
            <StateBanner kind="loading" message={tn('net.routing.loadingTable')} />
          ) : routesQuery.error ? (
            <StateBanner
              kind="error"
              message={tn('net.routing.loadTableErr')}
              detail={routesQuery.error}
              onRetry={routesQuery.reload}
            />
          ) : routes.length === 0 ? (
            <StateBanner
              kind="empty"
              message={tn('net.routing.emptyTitle')}
              detail={tn('net.routing.emptyDetail')}
            />
          ) : (
            <div className="overflow-x-auto" tabIndex={0} role="region" aria-label={tn('net.routing.tableRegion')}>
              <table className="w-full min-w-[620px] border-collapse text-left">
                <caption className="sr-only">{tn('net.routing.tableCaption')}</caption>
                <thead>
                  <tr className="border-b border-slate-700 text-[11px] uppercase tracking-wider text-slate-500">
                    <th scope="col" className="px-3 py-2 font-medium">
                      {tn('net.routing.col.prefix')}
                    </th>
                    <th scope="col" className="px-3 py-2 font-medium">
                      {tn('net.routing.col.target')}
                    </th>
                    <th scope="col" className="px-3 py-2 font-medium">
                      {tn('net.routing.col.nextHop')}
                    </th>
                    <th scope="col" className="px-3 py-2 font-medium">
                      {tn('net.routing.col.source')}
                    </th>
                    <th scope="col" className="px-3 py-2 text-right font-medium">
                      {tn('net.routing.col.actions')}
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {routes.map((route) => (
                    <tr
                      key={`${route.source}-${route.prefix}-${route.nodeId}`}
                      className="table-row-hover border-b border-slate-800/70 transition-colors last:border-b-0"
                    >
                      <td className="px-3 py-2 font-mono text-xs text-cyan-300">{route.prefix}</td>
                      <td className="px-3 py-2 text-xs text-slate-300">
                        <div>{nodeLabel(route.nodeId)}</div>
                        <div className="font-mono text-[10px] text-slate-500">{route.nodeId}</div>
                      </td>
                      <td className="px-3 py-2 text-xs text-slate-400">
                        {route.nextHop ? (
                          <>
                            <div>{nodeLabel(route.nextHop)}</div>
                            <div className="font-mono text-[10px] text-slate-500">{route.nextHop}</div>
                          </>
                        ) : (
                          <span className="text-slate-600">—</span>
                        )}
                      </td>
                      <td className="px-3 py-2">
                        <div className="flex flex-wrap items-center gap-1">
                          <span className="rounded border border-violet-500/40 bg-violet-500/10 px-1.5 py-0.5 font-mono text-[10px] uppercase text-violet-200">
                            {route.source === 'saved' ? tn('net.routing.srcSaved') : route.source === 'local' ? tn('net.routing.srcLocal') : route.source === 'learned' ? tn('net.routing.srcLearned', { kind: route.kind }) : route.kind}
                          </span>
                          {route.effective === false ? (
                            <span className="rounded border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 text-[10px] text-amber-200">
                              {route.shadowedBy === 'learned'
                                ? tn('net.routing.statusShadowed')
                                : route.source === 'saved'
                                  ? tn('net.routing.statusSavedIdle')
                                  : tn('net.routing.statusInactive')}
                            </span>
                          ) : (
                            <span className="rounded border border-emerald-500/30 bg-emerald-500/5 px-1.5 py-0.5 text-[10px] text-emerald-200">
                              {tn('net.routing.statusActive')}
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="px-3 py-2 text-right">
                        {route.source === 'local' || route.source === 'saved' ? (
                          <div className="flex items-center justify-end gap-1">
                            {route.source === 'saved' ? (
                              <button
                                type="button"
                                disabled={!canWrite}
                                onClick={() => handleReactivateRoute(route)}
                                className="rounded border border-slate-700 px-2 py-1 text-[11px] text-cyan-200 hover:border-cyan-500/40 disabled:opacity-40"
                              >
                                {tn('net.routing.reactivateConfirm')}
                              </button>
                            ) : null}
                            <button
                              type="button"
                              disabled={!canWrite}
                              onClick={() => handleDeleteRoute(route)}
                              aria-label={tn('net.routing.deleteAria', { prefix: route.prefix })}
                              title={tn('net.routing.deleteTitleHint')}
                              className="rounded-md p-1.5 text-slate-500 transition-colors hover:bg-rose-500/10 hover:text-rose-300 disabled:opacity-40"
                            >
                              <Trash2 aria-hidden="true" className="h-4 w-4" />
                            </button>
                          </div>
                        ) : (
                          <span className="text-xs text-slate-500">{tn('net.routing.readOnly')}</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
        <button
          type="button"
          className="console-link mt-2"
          onClick={() => document.getElementById('routing-subnet')?.scrollIntoView({ behavior: 'smooth', block: 'start' })}
        >
          {tn('net.routing.jumpSubnet')}
        </button>
      </Section>
      <SubnetGatewayCard
        config={tunnelConfig}
        loading={tunnelConfigQuery.loading}
        error={tunnelConfigQuery.error}
        canWrite={caps.canWrite('routing.diagnostics') && !tunnelConfigQuery.refreshing}
        onRetry={tunnelConfigQuery.reload}
        onChanged={() => {
          tunnelConfigQuery.reload();
          routesQuery.reload();
        }}
      />
      </> : null}

      {tab === 'exit' ? <Section
        id="routing-exit"
        title={tn('net.routing.exitTitle')}
        description={tn('net.routing.exitDesc')}
        icon={<RouteIcon className="h-4 w-4" />}
        actions={<CapabilityBadge status={caps.get('tunnel.read').status} />}
      >
        {tunnelQuery.loading ? (
          <StateBanner kind="loading" message={tn('net.routing.exitLoading')} />
        ) : tunnelQuery.error ? (
          <div className="space-y-3">
            <StateBanner
              kind="error"
              message={tn('net.routing.exitError')}
              detail={tunnelQuery.error}
              onRetry={tunnelQuery.reload}
            />
            <TunnelDisabledHint config={tunnelConfig} tn={tn} notConfigured={t('common.notConfigured')} />
          </div>
        ) : tunnel ? (
          <div className="space-y-3">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
              <Readout label={tn('net.routing.modeLabel')} value={tunnel.unified ? tn('net.routing.modeUnified') : 'LPM → Exit Node'} />
              <Readout label={tn('net.routing.remoteExit')} value={tunnel.exitNode ?? t('common.notConfigured')} mono />
              <Readout label={tn('net.routing.dnsEgress')} value={tunnel.dnsEgress} mono />
              <Readout label="MTU / MSS" value={`${tunnel.mtu} / ${tunnel.mss}`} mono />
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/40 p-3">
              <p className="text-xs font-medium text-slate-200">{tn('net.routing.rangesTitle')}</p>
              <div className="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
                <Readout label={tn('net.routing.meshCidrs')} value={tunnel.meshCidrs?.join(tn('net.topo.listSep')) || '—'} mono />
                <Readout label={tn('net.routing.bypassCidrs')} value={tunnel.bypassCidrs?.join(tn('net.topo.listSep')) || '—'} mono />
                <Readout label={tn('net.routing.localCidrs')} value={tunnel.localCidrs?.join(tn('net.topo.listSep')) || '—'} mono />
                <Readout label={tn('net.routing.proxyCidrs')} value={tunnel.proxyCidrs?.join(tn('net.topo.listSep')) || '—'} mono />
                <Readout label={tn('net.routing.authorizedSubnets')} value={tunnel.authorizedSubnets?.join(tn('net.topo.listSep')) || '—'} mono />
              </div>
              <p className="mt-2 text-[10px] text-slate-500">
                {tn('net.routing.dropHint')}
              </p>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {Object.entries(tunnel.classes).length > 0 ? (
                Object.entries(tunnel.classes).map(([name, count]) => (
                  <span
                    key={`class-${name}`}
                    className="rounded border border-slate-700 bg-slate-950/60 px-1.5 py-0.5 font-mono text-[10px] text-slate-300"
                  >
                    {name}: {count}
                  </span>
                ))
              ) : (
                <span className="text-[11px] text-slate-500">{tn('net.routing.noClasses')}</span>
              )}
              {Object.entries(tunnel.drops).map(([name, count]) => (
                <span
                  key={`drop-${name}`}
                  className="rounded border border-amber-500/30 bg-amber-500/5 px-1.5 py-0.5 font-mono text-[10px] text-amber-200"
                >
                  {tn('net.routing.dropLabel', { name, count })}
                </span>
              ))}
            </div>
            {tunnel.exit ? (
              <div className="rounded-lg border border-slate-800 bg-slate-950/50 p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-xs font-medium text-slate-200">{tn('net.routing.localExitTitle')}</span>
                  <span className="rounded border border-cyan-500/30 bg-cyan-500/5 px-1.5 py-0.5 font-mono text-[10px] text-cyan-200">
                    {tunnel.exit.capability}
                  </span>
                  <span className="rounded border border-slate-700 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                    fail-mode {tunnel.exit.failMode}
                  </span>
                  <span className="rounded border border-slate-700 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                    proxy {tunnel.exit.proxyHealthy ? tn('net.routing.proxyHealthy') : tunnel.exit.proxyEndpoint ? tn('net.routing.proxyUnreachable') : tn('net.routing.proxyUnset')}
                  </span>
                </div>
                <div className="mt-2 grid grid-cols-2 gap-2 sm:grid-cols-4">
                  <Readout label={tn('net.routing.allowedPackets')} value={`${tunnel.exit.allowedPackets}`} />
                  <Readout label={tn('net.routing.deniedPackets')} value={`${tunnel.exit.deniedPackets}`} />
                  <Readout label={tn('net.routing.bytesServed')} value={`${tunnel.exit.bytesServed}`} />
                  <Readout label={tn('net.routing.grantedPeers')} value={`${tunnel.exit.grants.length}`} />
                </div>
                {/* 授权明细与撤销入口统一放在下方 `ExitNodeControlCard`，避免两处列表不一致。 */}
              </div>
            ) : (
              <div className="rounded-lg border border-dashed border-slate-800 px-3 py-4 text-[11px] text-slate-500">
                {tn('net.routing.exitOffNote')}
              </div>
            )}
            <div className="flex flex-wrap items-center gap-2">
              <CopyButton
                value={JSON.stringify(tunnel, null, 2)}
                text={tn('net.routing.copyExitStatus')}
                label={tn('net.routing.copyExitStatus')}
                size="sm"
              />
              <button
                type="button"
                onClick={tunnelQuery.reload}
                className="rounded-md border border-slate-700 px-2.5 py-1 text-[11px] text-slate-300 hover:border-cyan-500/40"
              >
                {tn('net.routing.refreshStatus')}
              </button>
              {tunnel.proxyBridge ? (
                <span className="text-[10px] text-slate-600">Proxy Flow Bridge: {tunnel.proxyBridge}</span>
              ) : null}
            </div>
            </div>
        ) : (
          <StateBanner kind="empty" message={tn('net.routing.exitEmptyTitle')} detail={tn('net.routing.exitEmptyDetail')} />
        )}
        {/* 受控写入口始终可用：出口能力为 off / 未启用统一隧道时状态接口可能不可用，
            但用户仍需要在这里开启出口能力并配置远端出口，不能只显示只读提示。 */}
        <div className="mt-3">
          <ExitNodeControlCard
            tunnel={tunnel}
            config={tunnelConfig}
            peers={peers}
            canWrite={caps.canWrite('tunnel.read') && !tunnelConfigQuery.refreshing}
            onChanged={() => {
              tunnelQuery.reload();
              tunnelConfigQuery.reload();
            }}
          />
        </div>
      </Section> : null}

      <div hidden={tab !== 'transport'} className={tab === 'transport' ? 'space-y-3' : undefined}>
        <TransportPolicyCard active={tab === 'transport'} />
        {tab === 'transport' ? (
        <Section
          id="routing-transport"
          title={tn('net.routing.transportTitle')}
          description={tn('net.routing.transportDesc')}
          icon={<Layers className="h-4 w-4" />}
        >
          {transportsQuery.loading ? (
            <StateBanner kind="loading" message={tn('net.routing.transportLoading')} />
          ) : transportsQuery.error ? (
            <StateBanner
              kind="error"
              message={tn('net.routing.transportError')}
              detail={transportsQuery.error}
              onRetry={transportsQuery.reload}
            />
          ) : (
            <ul className="space-y-3">
              {TRANSPORTS.map((tr) => (
                <li
                  key={tr.key}
                  className="flex items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2.5"
                >
                  <div><span className="text-sm">{tn(tr.labelKey)}</span><p className="text-xs text-slate-400">{tn(tr.descKey)}</p></div>
                  <span className="text-xs text-slate-400">{!transportsQuery.data ? t('common.unknown') : transportsQuery.data[tr.key] ? tn('net.routing.transportConfigured') : tn('net.routing.transportDisabled')}</span>
                </li>
              ))}
            </ul>
          )}
          <a className="console-link mt-2" href="#optimize-stun">{tn('net.routing.goStun')}</a>
        </Section>) : null}
      </div>
      {confirmDialog}
    </div>
  );
}

function routeOutcome(result: RouteMutationResponse, locale: Locale) {
  const yes = locale === 'en-US' ? 'Yes' : '是';
  const no = locale === 'en-US' ? 'No' : '否';
  const flag = (value?: boolean) => value == null ? tNet('net.routing.flagUnreported', undefined, locale) : value ? yes : no;
  const effective = result.effective ?? result.applied;
  const shadowed = result.shadowedBy
    ? tNet('net.routing.shadowedNote', {
        source: result.shadowedBy === 'learned' ? tNet('net.routing.shadowedLearned', undefined, locale) : result.shadowedBy,
      }, locale)
    : '';
  return tNet('net.routing.outcomeSummary', {
    note: result.note ?? (result.ok ? tNet('net.routing.outcomeAccepted', undefined, locale) : tNet('net.routing.outcomeFailed', undefined, locale)),
    persisted: flag(result.persisted),
    effective: flag(effective),
    shadowed,
  }, locale);
}

export function StunProbePanel() {
  const { locale } = useI18n();
  const tn = (key: NetworkKey) => tNet(key, undefined, locale);
  const canProbe = useCapabilities().canWrite('routing.diagnostics');
  const [probing, setProbing] = useState(false);
  const [probeResult, setProbeResult] = useState<StunProbeResult | null>(null);
  const [probeErr, setProbeErr] = useState<string | null>(null);
  async function handleStunProbe() {
    if (probing || !canProbe) return;
    setProbing(true);
    setProbeErr(null);
    setProbeResult(null);
    try {
      const result = await runStunProbe();
      if (!result.measurement) throw new Error(tn('net.routing.stun.noRecord'));
      setProbeResult(result);
    } catch (error) {
      setProbeErr(error instanceof Error ? error.message : String(error));
    } finally {
      setProbing(false);
    }
  }
  return <Section
          id="routing-stun"
          title={tn('net.routing.stun.title')}
          description={tn('net.routing.stun.desc')}
          icon={<Radar className="h-4 w-4" />}
          actions={
            <button
              type="button"
              onClick={handleStunProbe}
              disabled={probing || !canProbe}
              aria-label={tn('net.routing.stun.aria')}
              className="inline-flex items-center gap-1.5 rounded-md bg-gradient-to-r from-cyan-500/20 to-violet-500/20 px-2.5 py-1.5 text-xs font-medium text-cyan-100 ring-1 ring-inset ring-cyan-500/30 hover:from-cyan-500/30 hover:to-violet-500/30 disabled:cursor-not-allowed disabled:opacity-60"
            >
              <Zap aria-hidden="true" className="h-3.5 w-3.5" />
              {probing ? tn('net.routing.stun.probing') : tn('net.routing.stun.start')}
            </button>
          }
        >
          {probeErr ? (
            <StateBanner kind="error" message={tn('net.routing.stun.failed')} detail={probeErr} />
          ) : probeResult ? (
            <div className="space-y-3">
              <div
                className={`flex items-center gap-2.5 rounded-lg border px-3 py-2.5 ${
                  probeResult.ok
                    ? 'border-emerald-500/30 bg-emerald-500/5'
                    : 'border-amber-500/30 bg-amber-500/5'
                }`}
              >
                <Activity
                  aria-hidden="true"
                  className={`h-4 w-4 shrink-0 ${
                    probeResult.ok ? 'text-emerald-400' : 'text-amber-400'
                  }`}
                />
                <span className={`text-sm ${probeResult.ok ? 'text-emerald-200' : 'text-amber-200'}`}>
                  {probeResult.ok ? tn('net.routing.stun.ok') : tn('net.routing.stun.noReply')}
                </span>
              </div>

              {probeResult.note || !probeResult.reflectedAddr ? (
                <p className="rounded-md border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs leading-relaxed text-slate-400">
                  {probeResult.note ?? tn('net.routing.stun.noConsensus')}
                </p>
              ) : null}

              <dl className="grid grid-cols-[repeat(1,minmax(0,1fr))] gap-2 sm:grid-cols-[repeat(2,minmax(0,1fr))]">
                <div className="rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2">
                  <dt className="text-[11px] uppercase tracking-wider text-slate-500">
                    {tn('net.routing.stun.reflected')}
                  </dt>
                  <dd className="mt-0.5 break-all font-mono text-sm text-cyan-300">
                    {probeResult.reflectedAddr ?? '—'}
                  </dd>
                </div>
                <div className="rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2">
                  <dt className="text-[11px] uppercase tracking-wider text-slate-500">{tn('net.routing.stun.server')}</dt>
                  <dd className="mt-0.5 break-all font-mono text-sm text-slate-300">
                    {probeResult.stunServer ?? '—'}
                  </dd>
                </div>
                <div className="rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2">
                  <dt className="text-[11px] uppercase tracking-wider text-slate-500">{tn('net.routing.stun.elapsed')}</dt>
                  <dd className="mt-0.5 font-mono text-sm text-violet-300">
                    {probeResult.elapsedMs} ms
                  </dd>
                </div>
                <div className="rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2">
                  <dt className="text-[11px] uppercase tracking-wider text-slate-500">{tn('net.routing.stun.replies')}</dt>
                  <dd className="mt-0.5 font-mono text-sm text-slate-200">
                    {probeResult.measurement?.serversOk} / {probeResult.measurement?.serversTotal}
                  </dd>
                </div>
              </dl>
              <p className="text-xs text-slate-400">{tn('net.routing.stun.caveat')}</p>
            </div>
          ) : (
            <div className="flex flex-col items-center gap-2 rounded-lg border border-dashed border-slate-800 px-4 py-10 text-center">
              <Gauge aria-hidden="true" className="h-6 w-6 text-slate-600" />
              <p className="text-sm text-slate-400">{tn('net.routing.stun.idleTitle')}</p>
              <p className="max-w-sm text-xs text-slate-600">
                {tn('net.routing.stun.idleDesc')}
              </p>
            </div>
          )}
        </Section>;
}

function Readout({
  label,
  value,
  mono = false,
}: {
  label: string;
  value: string;
  mono?: boolean;
}) {
  return (
    <div className="rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2">
      <div className="text-[10px] uppercase tracking-wider text-slate-500">{label}</div>
      <div className={`mt-0.5 break-all text-xs text-slate-200 ${mono ? 'font-mono' : ''}`}>{value}</div>
    </div>
  );
}

function TunnelDisabledHint({ config, tn, notConfigured }: { config: NodeConfigSnapshot | null; tn: (key: NetworkKey) => string; notConfigured: string }) {
  return (
    <div className="rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-3 text-[11px] leading-relaxed text-slate-400">
      <p className="font-medium text-slate-300">{tn('net.routing.hint.title')}</p>
      {config ? (
        <ul className="mt-1.5 space-y-1">
          <li>· unified_tunnel = {config.unifiedTunnel ? 'true' : 'false'}</li>
          <li>· exit_capability = {config.exitCapability ?? 'off'}</li>
          <li>· exit_node = {config.exitNode ?? notConfigured}</li>
        </ul>
      ) : (
        <p className="mt-1">{tn('net.routing.hint.noConfig')}</p>
      )}
      <p className="mt-2 text-slate-600">
        {tn('net.routing.hint.note')}
      </p>
    </div>
  );
}
