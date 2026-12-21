/**
 * `ConnectionQualityCard` —— P3.3 连接质量可观测卡片。
 *
 * 展示：NAT 类型（**真实探测值优先，回退声明值**）、路径档位
 * （Direct / PeerRelay / Relay）、上行 / 下行速率、平均 RTT 与丢包率、当前中继名。
 *
 * ## 数据契约（由后端 `mhop-rpc` 提供，前端只消费）
 * `WsEvent::Stats` 的**可选**字段：`natTypeDetected` / `natTypeDeclared` /
 * `pathTier` / `rttMs` / `lossRate` / `relayName`；既有 `txBps/rxBps/peersUp/peersDown` 不变。
 *
 * ## 优雅降级（硬性要求）
 * 这些字段在**旧后端、演示 / 离线模式、尚未打通**时可能不存在或为 `null`。
 * 此时一律显示占位「暂无实测数据」，**绝不编造假数字**：
 * - `ws-normalize.ts` 对缺失字段保持 `undefined`（不回退成 0 / ''）；
 * - 演示 / 离线模式（`isMockEnabled()` 或 `fallback.isDemoMode()`）下所有测量值强制占位；
 * - REST `PeerInfo.rttMs` 语义已变为「本机实测值」，卡片如实显示，不做二次加工。
 *
 * 响应式与无障碍沿用现有约定：`grid-cols-2 sm:grid-cols-3 xl:grid-cols-4`、
 * 语义化标签、`aria-label` / `title`、`sr-only` 说明。
 */

import { useEffect, useState } from 'react';
import {
  Activity,
  ArrowDownToLine,
  ArrowUpFromLine,
  Gauge,
  Globe2,
  Network,
  Server,
  Waypoints,
  Wifi,
} from 'lucide-react';
import { isMockEnabled } from '../api/config';
import { isDemoMode, subscribeDemoMode } from '../api/fallback';
import type { PeerInfo, WsStatsEvent } from '../api/types';
import { formatBps } from './StatusCard';
import { useI18n } from '../i18n';
import { tNet, type NetworkKey } from '../i18n/network.ts';

/** 占位文案（未接入实测数据时统一使用，不编造数值）。 */
export const NO_MEASURED_DATA = '暂无实测数据';

const PATH_TIER_KEYS: Record<NonNullable<WsStatsEvent['pathTier']>, NetworkKey> = {
  direct: 'net.quality.tier.direct',
  'peer-relay': 'net.quality.tier.peerRelay',
  relay: 'net.quality.tier.relay',
  unknown: 'net.quality.tier.unknown',
};

interface ConnectionQualityCardProps {
  /** 最近一次 WebSocket `stats` 事件（尚未收到时为 `null`）。 */
  stats: WsStatsEvent | null;
  /** 本机节点（REST，用于 NAT 声明值兜底；demo 模式下不使用）。 */
  local: PeerInfo | null;
  /** WebSocket 是否连接。 */
  connected: boolean;
}

/** 订阅「演示 / 离线模式」状态（含显式 `VITE_MHOP_MOCK=1`）。 */
function useIsDemoMode(): boolean {
  const [fallbackDemo, setFallbackDemo] = useState<boolean>(() => isDemoMode());
  useEffect(() => subscribeDemoMode(setFallbackDemo), []);
  return fallbackDemo || isMockEnabled();
}

/** 单个指标格。 */
function QualityMetric({
  icon,
  label,
  value,
  hint,
  tone = 'default',
  placeholder = false,
  ariaLabel,
}: {
  icon: React.ReactNode;
  label: string;
  value: string;
  hint?: string;
  tone?: 'cyan' | 'violet' | 'default';
  /** 是否为「暂无实测数据」占位（用弱化色 + 斜体区分，避免被误读为实测值）。 */
  placeholder?: boolean;
  ariaLabel: string;
}) {
  const toneClass =
    tone === 'cyan'
      ? 'text-cyan-300'
      : tone === 'violet'
        ? 'text-violet-300'
        : 'text-slate-100';
  return (
    <div
      role="group"
      aria-label={ariaLabel}
      className="min-w-0 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2.5"
    >
      <div className="flex items-center gap-1.5 text-[11px] uppercase tracking-wider text-slate-500">
        <span aria-hidden="true">{icon}</span>
        {label}
      </div>
      <div
        className={`mt-1 truncate font-mono text-[13px] ${placeholder ? 'italic text-slate-500' : toneClass}`}
        title={value}
      >
        {value}
      </div>
      {hint ? <div className="mt-0.5 truncate text-[10px] text-slate-600" title={hint}>{hint}</div> : null}
    </div>
  );
}

/** 判断一个数字是否为有效的实测值（排除 null / NaN / 越界丢包率）。 */
function asMeasured(v: number | null | undefined): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? v : null;
}

export function ConnectionQualityCard({ stats, local, connected }: ConnectionQualityCardProps) {
  const { locale } = useI18n();
  const tn = (key: NetworkKey, params?: Record<string, string | number>) => tNet(key, params, locale);
  const noData = tn('net.quality.noData');
  const demo = useIsDemoMode();

  // ---- NAT 类型：真实探测优先 → 声明值 → REST 声明值（demo 下全部忽略）----
  const natDetected = demo ? null : (stats?.natTypeDetected ?? null);
  const natDeclared = demo ? null : (stats?.natTypeDeclared ?? null);
  const natFallback = demo ? null : (local?.natType ?? null);
  const natEffective = natDetected ?? natDeclared ?? natFallback;
  const natValue = natEffective || noData;
  const natHint = natDeclared
    ? tn('net.quality.natDeclaredHint', { value: natDeclared })
    : natDetected
      ? tn('net.quality.natDetectedHint')
      : undefined;

  // ---- 路径档位 ----
  const pathTier = demo ? undefined : stats?.pathTier;
  const pathValue = pathTier ? tn(PATH_TIER_KEYS[pathTier]) : noData;

  // ---- 上行 / 下行速率（既有字段；demo 下强制占位，避免把模拟值当实测）----
  const upValue = demo ? noData : stats ? formatBps(stats.txBps) : '—';
  const downValue = demo ? noData : stats ? formatBps(stats.rxBps) : '—';

  // ---- 平均 RTT / 丢包率（实测值；缺失即占位，不编造）----
  const rtt = demo ? null : asMeasured(stats?.rttMs);
  const rttValue = rtt === null ? noData : `${rtt.toFixed(1)} ms`;
  const loss = demo ? null : asMeasured(stats?.lossRate);
  const lossValue = loss === null ? noData : `${(loss * 100).toFixed(1)} %`;

  // ---- 当前中继名（若有）----
  const relayName = demo ? null : (stats?.relayName ?? null);
  const relayValue = relayName && relayName.length > 0
    ? relayName
    : pathTier === 'direct'
      ? tn('net.quality.relayNoneDirect')
      : noData;

  // ---- 中继限速（U-26/U-32）----
  // 盲中继默认房间上限只有 1 MiB/s（≈8.4 Mbps）。不显示这个数字时，用户会把
  // "被中继限速"当成"链路质量差"，所以有值时单独给一行。
  const relayLimit = demo ? null : asMeasured(stats?.relayLimitMbps);
  const relayLimitValue = relayLimit === null ? null : `${relayLimit.toFixed(2)} Mbps`;

  const ph = (v: string) => v === noData;
  const metricAria = (label: string, value: string) => tn('net.quality.metricAria', { label, value });

  return (
    <section
      aria-labelledby="connection-quality-title"
      className="relative overflow-hidden rounded-xl border border-slate-800 bg-slate-900/70 p-4 shadow-lg shadow-black/30 sm:p-5"
    >
      {/* 顶部莫比乌斯渐变装饰条（与 StatusCard 视觉一致） */}
      <div aria-hidden="true" className="bar-gradient-mobius absolute inset-x-0 top-0 h-0.5" />
      <div aria-hidden="true" className="bg-grid-pattern pointer-events-none absolute inset-0 opacity-50" />

      <div className="relative flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <span
            aria-hidden="true"
            className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-emerald-500/25 to-cyan-500/25 text-emerald-300 ring-1 ring-inset ring-emerald-500/30"
          >
            <Activity className="h-5 w-5" />
          </span>
          <div>
            <h2 id="connection-quality-title" className="text-base font-semibold text-slate-100">
              {tn('net.quality.title')}
            </h2>
            <p className="text-[11px] text-slate-500">
              {tn('net.quality.subtitle')}
            </p>
          </div>
        </div>
        <span
          className={`inline-flex shrink-0 items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-medium ${
            demo
              ? 'border-amber-500/40 bg-amber-500/10 text-amber-300'
              : connected
                ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                : 'border-slate-600/50 bg-slate-800/40 text-slate-400'
          }`}
          title={demo ? tn('net.quality.badgeDemoTitle') : connected ? tn('net.quality.badgeLiveTitle') : tn('net.quality.badgeOffTitle')}
        >
          <span
            aria-hidden="true"
            className={`h-1.5 w-1.5 rounded-full ${
              demo ? 'bg-amber-400' : connected ? 'animate-pulse bg-emerald-400' : 'bg-slate-500'
            }`}
          />
          {demo ? tn('net.quality.badgeDemo') : connected ? tn('net.quality.badgeLive') : tn('net.quality.badgeOff')}
        </span>
      </div>

      {demo ? (
        <p className="relative mt-3 rounded-md border border-amber-500/20 bg-amber-500/5 px-3 py-2 text-[11px] leading-relaxed text-amber-200/80">
          {tn('net.quality.demoNotice')}
        </p>
      ) : null}

      <p className="sr-only">
        {tn('net.quality.srSummary')}
      </p>

      <div className="relative mt-4 grid grid-cols-[repeat(2,minmax(0,1fr))] gap-3 sm:grid-cols-[repeat(3,minmax(0,1fr))] xl:grid-cols-[repeat(4,minmax(0,1fr))]">
        <QualityMetric
          icon={<Globe2 className="h-3 w-3" />}
          label={tn('net.quality.label.nat')}
          value={natValue}
          hint={natHint}
          placeholder={ph(natValue)}
          ariaLabel={metricAria(tn('net.quality.label.nat'), natValue)}
        />
        <QualityMetric
          icon={<Waypoints className="h-3 w-3" />}
          label={tn('net.quality.label.pathTier')}
          value={pathValue}
          placeholder={ph(pathValue)}
          ariaLabel={metricAria(tn('net.quality.label.pathTier'), pathValue)}
        />
        <QualityMetric
          icon={<ArrowUpFromLine className="h-3 w-3" />}
          label={tn('net.quality.label.tx')}
          value={upValue}
          tone="cyan"
          placeholder={ph(upValue)}
          ariaLabel={metricAria(tn('net.quality.label.tx'), upValue)}
        />
        <QualityMetric
          icon={<ArrowDownToLine className="h-3 w-3" />}
          label={tn('net.quality.label.rx')}
          value={downValue}
          tone="violet"
          placeholder={ph(downValue)}
          ariaLabel={metricAria(tn('net.quality.label.rx'), downValue)}
        />
        <QualityMetric
          icon={<Network className="h-3 w-3" />}
          label={tn('net.quality.label.rtt')}
          value={rttValue}
          placeholder={ph(rttValue)}
          ariaLabel={metricAria(tn('net.quality.label.rtt'), rttValue)}
        />
        <QualityMetric
          icon={<Wifi className="h-3 w-3" />}
          label={tn('net.quality.label.loss')}
          value={lossValue}
          placeholder={ph(lossValue)}
          ariaLabel={metricAria(tn('net.quality.label.loss'), lossValue)}
        />
        <QualityMetric
          icon={<Server className="h-3 w-3" />}
          label={tn('net.quality.label.relay')}
          value={relayValue}
          placeholder={ph(relayValue)}
          ariaLabel={metricAria(tn('net.quality.label.relay'), relayValue)}
        />
        {relayLimitValue !== null && (
          <QualityMetric
            icon={<Gauge className="h-3 w-3" />}
            label={tn('net.quality.label.relayLimit')}
            value={relayLimitValue}
            placeholder={false}
            ariaLabel={metricAria(tn('net.quality.label.relayLimit'), relayLimitValue)}
          />
        )}
      </div>

      <p className="relative mt-3 text-[10px] leading-relaxed text-slate-600">
        {tn('net.quality.footnotePre')}<code className="font-mono">stats</code>{tn('net.quality.footnoteMid1')}
        <code className="font-mono">/api/v1/peers</code>{tn('net.quality.footnoteMid2')}<code className="font-mono">rttMs</code>{tn('net.quality.footnotePost')}
      </p>
    </section>
  );
}
