/**
 * P2-2：中继容量与路径分账卡片。
 *
 * - 当前档位 / 中继节点 / 房间上限来自 `GET /api/v1/status`；
 * - UDP 三桶出站分账映射 `/metrics` 的 `mobihop_udp_egress_total{path=...}`，
 *   WSS 边缘房间出口单列 `mobihop_edge_relay_egress_total`（此前完全不计入）；
 * - 缺数据时明确写“未测量 / 未上报”，不以 0 冒充。
 */

import { Gauge, Loader2, RadioTower } from 'lucide-react';
import {
  egressBuckets,
  egressTotal,
  formatFrameCount,
  formatRelayLimitMbps,
  formatRelayWindow,
  rxUnexplained,
  type EgressPath,
} from '../api/pathAccounting';
import type { StatusSnapshot } from '../api/types';
import { Section } from './Section';
import { useNodeRestarting } from '../hooks/useNodeRestarting';
import { useI18n } from '../i18n';
import { tNet, type NetworkKey } from '../i18n/network.ts';

interface RelayCapacityCardProps {
  /** `null` = 节点状态不可读；不要用空对象代替。 */
  status: StatusSnapshot | null;
  /** 快速面板紧凑模式：保留档位、上限与三桶，隐藏技术对账细节。 */
  compact?: boolean;
}

const TIER_META: Record<string, { labelKey: NetworkKey; badge: string; dot: string }> = {
  direct: { labelKey: 'net.relayCap.tier.direct', badge: 'border-cyan-500/40 bg-cyan-500/10 text-cyan-200', dot: 'bg-cyan-400' },
  relay: { labelKey: 'net.relayCap.tier.relay', badge: 'border-violet-500/40 bg-violet-500/10 text-violet-200', dot: 'bg-violet-400' },
  'peer-relay': { labelKey: 'net.relayCap.tier.peerRelay', badge: 'border-fuchsia-500/40 bg-fuchsia-500/10 text-fuchsia-200', dot: 'bg-fuchsia-400' },
  unknown: { labelKey: 'net.relayCap.tier.unknown', badge: 'border-slate-600 bg-slate-800/70 text-slate-300', dot: 'bg-slate-400' },
};

const BUCKET_STYLE: Record<EgressPath, { text: string; bar: string }> = {
  direct: { text: 'text-cyan-300', bar: 'bg-cyan-400' },
  relay: { text: 'text-violet-300', bar: 'bg-violet-400' },
  transit: { text: 'text-amber-300', bar: 'bg-amber-400' },
  'ws-relay': { text: 'text-sky-300', bar: 'bg-sky-400' },
};

function tierMeta(tier?: string | null) {
  return TIER_META[tier ?? 'unknown'] ?? TIER_META.unknown;
}

export function RelayCapacityCard({ status, compact = false }: RelayCapacityCardProps) {
  const { locale } = useI18n();
  const restarting = useNodeRestarting();
  const tn = (key: NetworkKey, params?: Record<string, string | number>) => tNet(key, params, locale);
  const tier = status?.pathTier ?? null;
  const meta = tierMeta(tier);
  const limit = formatRelayLimitMbps(status?.relayLimit, locale);
  const window = formatRelayWindow(status?.relayLimit?.windowMs, locale);
  const usesRelay = tier === 'relay' || tier === 'peer-relay' || !!status?.relayLimit;
  const buckets = egressBuckets(status?.pathAccounting, locale);
  const total = egressTotal(status?.pathAccounting);
  const residual = status?.pathAccounting ? rxUnexplained(status.pathAccounting) : null;

  const tierBadge = (
    <span className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-1 text-xs ${meta.badge}`}>
      <span aria-hidden="true" className={`h-1.5 w-1.5 rounded-full ${meta.dot}`} />
      {tn(meta.labelKey)}
    </span>
  );
  const limitCapsule = status ? (
    <span className={`inline-flex items-center rounded-md border px-2 py-1 ${usesRelay ? 'border-amber-500/40 bg-amber-500/10 text-amber-200' : 'border-slate-700 bg-slate-900/70 text-slate-300'}`}>
      {limit
        ? tn('net.relayCap.limitValue', { limit })
        : tier === 'direct'
          ? tn('net.relayCap.limitDirect')
          : usesRelay
            ? tn('net.relayCap.limitHidden')
            : tn('net.relayCap.limitUnmeasured')}
    </span>
  ) : null;
  const relayCapsule = status?.relayName ? (
    <span className="inline-flex min-w-0 max-w-full items-center gap-1 rounded-md border border-slate-700 bg-slate-900/70 px-2 py-1 text-slate-300">
      <RadioTower aria-hidden="true" className="h-3.5 w-3.5 shrink-0 text-violet-300" />
      <span className="shrink-0">{tn('net.relayCap.relayNode')}</span>
      <span className="truncate font-mono text-[11px] text-violet-200" title={status.relayName}>{status.relayName}</span>
    </span>
  ) : null;

  return (
    <Section
      id={compact ? 'gui-relay-capacity' : 'relay-capacity'}
      className={compact ? undefined : 'h-full'}
      title={tn('net.relayCap.title')}
      hideHeader={compact}
      icon={<Gauge className="h-4 w-4" />}
      info={compact ? undefined : tn('net.relayCap.info')}
      description={compact ? undefined : tn('net.relayCap.desc')}
      actions={compact ? undefined : tierBadge}
    >
      {restarting ? (
        <p role="status" className="flex items-center gap-2 text-sm text-slate-400">
          <Loader2 aria-hidden="true" className="h-4 w-4 animate-spin text-cyan-400" />
          {tn('net.relayCap.restarting')}
        </p>
      ) : !status ? (
        <p className="text-sm text-slate-400">{tn('net.relayCap.unreadable')}</p>
      ) : (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            {/* 紧凑模式没有标题行：路径档位胶囊进正文行首，与中继上限胶囊并排。 */}
            {compact ? tierBadge : null}
            {limitCapsule}
            {relayCapsule}
            {usesRelay && status.relayLimit ? <span className="text-slate-500">{tn('net.relayCap.roomScope')}</span> : null}
          </div>

          {usesRelay && status.relayLimit ? (
            <p className="text-xs leading-relaxed text-slate-400">
              {window ? tn('net.relayCap.windowNamed', { window }) : tn('net.relayCap.windowSliding')}
              {status.relayLimit.maxPacketsPerWindow > 0
                ? tn('net.relayCap.perWindowPackets', { count: formatFrameCount(status.relayLimit.maxPacketsPerWindow, locale) })
                : ''}
              {' · '}{tn('net.relayCap.rateLimitedDrop')}{' '}
              <span className="font-mono text-slate-200">{formatFrameCount(status.relayLimit.rejectedPackets, locale)}</span>{' '}
              {tn('net.relayCap.framesUnit')}
              <span className="text-slate-600">{tn('net.relayCap.roomDropNote')}</span>
            </p>
          ) : null}

          {status.pathAccounting ? (
            <div>
              <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
                <h3 className="text-xs font-semibold tracking-wide text-slate-200">{tn('net.relayCap.egressTitle')}</h3>
                <span className="text-xs text-slate-400">
                  {tn('net.relayCap.totalPrefix')}{' '}
                  <span className="font-mono text-slate-200">{formatFrameCount(total, locale)}</span>{' '}
                  {tn('net.relayCap.framesUnit')}
                </span>
              </div>
              <ul className="mt-2 space-y-2" aria-label={tn('net.relayCap.egressAria')}>
                {buckets.map((bucket) => {
                  const style = BUCKET_STYLE[bucket.path];
                  return (
                    <li key={bucket.path} className="min-w-0">
                      <div className="flex flex-wrap items-baseline justify-between gap-x-2 gap-y-0.5 text-xs">
                        <span className={`font-medium ${style.text}`}>{bucket.label}</span>
                        <span className="font-mono text-slate-200">
                          {formatFrameCount(bucket.frames, locale)} {tn('net.relayCap.framesUnit')}
                          <span className="ml-1 text-slate-500">({(bucket.share * 100).toFixed(1)}%)</span>
                        </span>
                      </div>
                      <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-slate-800" aria-hidden="true">
                        <div className={`h-full rounded-full ${style.bar}`} style={{ width: `${bucket.frames > 0 ? Math.max(bucket.share * 100, 1.5) : 0}%` }} />
                      </div>
                    </li>
                  );
                })}
              </ul>
              {total === 0 ? <p className="mt-2 text-xs text-slate-500">{tn('net.relayCap.zeroFramesNote')}</p> : null}
              {!compact ? (
                <p className="mt-2 break-words text-[11px] leading-relaxed text-slate-500 [overflow-wrap:anywhere]">
                  {tn('net.relayCap.sourcePre')}<code className="break-all rounded bg-slate-800 px-1 py-0.5 font-mono">/metrics</code>{tn('net.relayCap.sourceMid1')}<code className="break-all rounded bg-slate-800 px-1 py-0.5 font-mono">mobihop_udp_egress_total</code>{tn('net.relayCap.sourceMid2')}<code className="break-all rounded bg-slate-800 px-1 py-0.5 font-mono">mobihop_edge_relay_egress_total</code>{tn('net.relayCap.sourceMid3')}
                  {residual === 0
                    ? tn('net.relayCap.residualZero', { rxTotal: formatFrameCount(status.pathAccounting.rxTotal, locale) })
                    : tn('net.relayCap.residualNonZero', { count: formatFrameCount(residual ?? 0, locale) })}
                </p>
              ) : null}
            </div>
          ) : (
            <p className="text-xs text-slate-400">{tn('net.relayCap.unreported')}</p>
          )}
        </div>
      )}
    </Section>
  );
}
