/**
 * 拓扑卡片顶部的四项链路摘要。
 *
 * 只展示数值（图标 + 值），信息名称收进 `title` / 无障碍标签，避免标题行被
 * 四个字段名 + 不断变化的速率数值挤得换行。整行固定单行高度、不换行、超宽时
 * 横向滚动，因此上行/下行数值变大也不会撑高卡片。
 */

import { Activity, ArrowDownUp, Users, Waypoints } from 'lucide-react';
import { useI18n } from '../i18n';
import { tNet, type NetworkKey } from '../i18n/network.ts';

export interface TopologyMetricsProps {
  /** 在线节点数（含本机）。 */
  online: string;
  /** 直连 / 中继的在线对端数。 */
  tiers: string;
  /** 平均延迟 / 丢包率。 */
  quality: string;
  /** 上行 / 下行速率。 */
  rates: string;
}

export function TopologyMetrics({ online, tiers, quality, rates }: TopologyMetricsProps) {
  const { locale } = useI18n();
  const tn = (key: NetworkKey, params?: Record<string, string | number>) => tNet(key, params, locale);
  const items: { key: string; label: string; value: string; Icon: typeof Users; tone: string }[] = [
    { key: 'online', label: tn('net.topo.onlineLocal'), value: online, Icon: Users, tone: 'text-cyan-300' },
    { key: 'tiers', label: tn('net.topo.directRelay'), value: tiers, Icon: Waypoints, tone: 'text-violet-300' },
    { key: 'quality', label: tn('net.topo.avgRttLoss'), value: quality, Icon: Activity, tone: 'text-emerald-300' },
    { key: 'rates', label: tn('net.topo.upDown'), value: rates, Icon: ArrowDownUp, tone: 'text-sky-300' },
  ];
  return (
    <dl
      className="topology-metrics flex h-8 min-w-0 max-w-full flex-nowrap items-center gap-1.5 overflow-x-auto whitespace-nowrap"
      aria-label={tn('net.topo.metricsAria')}
    >
      {items.map(({ key, label, value, Icon, tone }) => (
        <div
          key={key}
          className="inline-flex h-7 shrink-0 items-center gap-1 rounded-md border border-slate-700/70 bg-slate-900/50 px-2 font-mono text-xs font-semibold tabular-nums text-slate-100"
          title={`${label}：${value}`}
        >
          <dt className="sr-only">{label}</dt>
          <Icon aria-hidden="true" className={`h-3.5 w-3.5 shrink-0 ${tone}`} />
          <dd className="m-0 whitespace-nowrap leading-none">{value}</dd>
        </div>
      ))}
    </dl>
  );
}