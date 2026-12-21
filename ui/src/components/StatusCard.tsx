/**
 * `StatusCard` —— 本机节点状态卡。
 *
 * 职责：展示本机节点 ID、虚拟 IPv4/IPv6、NAT 类型、实时上下行速率与连接状态。
 * 数据来源：`MeshTopologyView` 从 `GET /api/v1/peers` 中筛出的本机节点，
 * 速率部分由 WebSocket `stats` 事件实时覆盖。
 */

import { Activity, ArrowDownToLine, ArrowUpFromLine, Globe2, Server, Wifi } from 'lucide-react';
import type { PeerInfo } from '../api/types';
import { peerDisplayName } from '../api/peers';
import { useI18n } from '../i18n';
import { tPg } from '../i18n/pluginsGui.ts';

interface StatusCardProps {
  /** 本机节点（可能为 `null`，表示后端尚未返回）。 */
  local: PeerInfo | null;
  /** WebSocket 实时上行速率（bit/s）。 */
  txBps?: number;
  /** WebSocket 实时下行速率（bit/s）。 */
  rxBps?: number;
  /** WebSocket 连接状态。 */
  connected: boolean;
}

/** 将 bit/s 格式化为易读字符串。 */
export function formatBps(bps?: number | null): string {
  if (bps === undefined || bps === null || Number.isNaN(bps)) return '—';
  const units = ['bps', 'Kbps', 'Mbps', 'Gbps'];
  let value = bps;
  let unit = 0;
  while (value >= 1000 && unit < units.length - 1) {
    value /= 1000;
    unit += 1;
  }
  const digits = value >= 100 || unit === 0 ? 0 : value >= 10 ? 1 : 2;
  return `${value.toFixed(digits)} ${units[unit]}`;
}

/** 单个指标格。 */
function Metric({
  icon,
  label,
  value,
  mono = true,
}: {
  icon: React.ReactNode;
  label: string;
  value: string;
  mono?: boolean;
}) {
  return (
    <div className="min-w-0 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2">
      <div className="flex items-center gap-1.5 text-[11px] uppercase tracking-wider text-slate-500">
        <span aria-hidden="true">{icon}</span>
        {label}
      </div>
      <div
        className={`mt-1 truncate text-sm text-slate-100 ${mono ? 'font-mono text-[13px]' : ''}`}
        title={value}
      >
        {value}
      </div>
    </div>
  );
}

export function StatusCard({ local, txBps, rxBps, connected }: StatusCardProps) {
  const { locale } = useI18n();
  const tx = txBps ?? local?.txBps;
  const rx = rxBps ?? local?.rxBps;

  return (
    <div className="relative overflow-hidden rounded-xl border border-slate-800 bg-slate-900/70 p-4 shadow-lg shadow-black/30 sm:p-5">
      {/* 顶部莫比乌斯渐变装饰条 */}
      <div aria-hidden="true" className="bar-gradient-mobius absolute inset-x-0 top-0 h-0.5" />
      {/* 背景网格 */}
      <div aria-hidden="true" className="bg-grid-pattern pointer-events-none absolute inset-0 opacity-60" />

      <div className="relative flex flex-wrap items-start justify-between gap-4">
        <div className="flex min-w-0 items-start gap-3">
          <span
            aria-hidden="true"
            className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-500/25 to-violet-500/25 text-cyan-300 ring-1 ring-inset ring-cyan-500/30"
          >
            <Server className="h-5 w-5" />
          </span>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="truncate text-base font-semibold text-slate-100">
                {local
                  ? peerDisplayName(local, tPg('pg.status.localDevice', undefined, locale))
                  : tPg('pg.status.localNode', undefined, locale)}
              </h2>
              <span
                className={`inline-flex shrink-0 items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-medium ${
                  connected
                    ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                    : 'border-amber-500/40 bg-amber-500/10 text-amber-300'
                }`}
                title={
                  connected
                    ? tPg('pg.status.streamConnectedTitle', undefined, locale)
                    : tPg('pg.status.streamDisconnectedTitle', undefined, locale)
                }
              >
                <span
                  aria-hidden="true"
                  className={`h-1.5 w-1.5 rounded-full ${
                    connected ? 'animate-pulse bg-emerald-400' : 'bg-amber-400'
                  }`}
                />
                {connected ? tPg('pg.status.connected', undefined, locale) : tPg('pg.status.reconnecting', undefined, locale)}
              </span>
            </div>
            <p className="mt-1 flex flex-wrap items-center gap-x-3 font-mono text-xs text-slate-400">
              <span>
                {tPg('pg.status.nodeId', undefined, locale)} <span className="text-cyan-300">{local?.nodeId ?? '—'}</span>
              </span>
              {local?.osArch ? <span className="text-slate-500">{local.osArch}</span> : null}
            </p>
          </div>
        </div>

        <div className="flex shrink-0 items-center gap-4">
          <div className="text-right">
            <div className="flex items-center justify-end gap-1 text-[11px] uppercase tracking-wider text-slate-500">
              <ArrowUpFromLine aria-hidden="true" className="h-3 w-3" />
              {tPg('pg.status.tx', undefined, locale)}
            </div>
            <div className="font-mono text-sm text-cyan-300">{formatBps(tx)}</div>
          </div>
          <div className="text-right">
            <div className="flex items-center justify-end gap-1 text-[11px] uppercase tracking-wider text-slate-500">
              <ArrowDownToLine aria-hidden="true" className="h-3 w-3" />
              {tPg('pg.status.rx', undefined, locale)}
            </div>
            <div className="font-mono text-sm text-violet-300">{formatBps(rx)}</div>
          </div>
        </div>
      </div>

      <div className="relative mt-4 grid grid-cols-[repeat(2,minmax(0,1fr))] gap-3 sm:grid-cols-[repeat(4,minmax(0,1fr))]">
        <Metric
          icon={<Globe2 className="h-3 w-3" />}
          label={tPg('pg.status.ipv4', undefined, locale)}
          value={local?.virtualIpv4 ?? tPg('pg.status.unassigned', undefined, locale)}
        />
        <Metric
          icon={<Globe2 className="h-3 w-3" />}
          label={tPg('pg.status.ipv6', undefined, locale)}
          value={local?.virtualIpv6 ?? tPg('pg.status.unassigned', undefined, locale)}
        />
        <Metric
          icon={<Activity className="h-3 w-3" />}
          label={tPg('pg.status.natType', undefined, locale)}
          value={local?.natType ?? tPg('pg.status.unknown', undefined, locale)}
        />
        <Metric
          icon={<Wifi className="h-3 w-3" />}
          label={tPg('pg.status.gateway', undefined, locale)}
          value={local?.isGateway ? tPg('pg.status.isGateway', undefined, locale) : tPg('pg.status.notGateway', undefined, locale)}
          mono={false}
        />
      </div>
    </div>
  );
}
