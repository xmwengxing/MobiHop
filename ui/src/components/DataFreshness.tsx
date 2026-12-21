/**
 * `DataFreshness` —— 如实展示「这份数据是什么时候的、是不是已经过期」。
 *
 * 为什么需要它：拓扑/链路指标这类数据会静默变旧（后端不可达、页面长时间挂起、
 * 轮询被 `document.hidden` 门禁挡住），界面如果不标新鲜度，用户会把**旧快照**
 * 当成**当前状态**读 —— 这正是「拓扑标记与真实状态不一致」的一类来源。
 *
 * 口径：
 * - `lastUpdatedAt == null` ⇒ 从未成功读到数据 ⇒ **不渲染**（此时界面本就在显示
 *   加载 / 错误态，不需要额外说明）。
 * - 超过 `staleAfterMs` 未成功刷新 ⇒ 标注「已过期」，并用琥珀色提醒。
 * - 只显示相对时间（秒 / 分 / 小时），不显示绝对时刻 —— 用户关心的是「有多旧」。
 */

import { useI18n, type Locale } from '../i18n';
import { tPg } from '../i18n/pluginsGui.ts';

/** 相对时间表述。 */
function formatAge(ageMs: number, locale: Locale): string {
  const seconds = Math.max(0, Math.floor(ageMs / 1000));
  if (seconds < 60) return tPg('pg.freshness.secondsAgo', { count: seconds }, locale);
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return tPg('pg.freshness.minutesAgo', { count: minutes }, locale);
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return tPg('pg.freshness.hoursAgo', { count: hours }, locale);
  return tPg('pg.freshness.daysAgo', { count: Math.floor(hours / 24) }, locale);
}

export function DataFreshness({
  lastUpdatedAt,
  stale,
  className = '',
  /** 无障碍播报用的前缀（例如「拓扑数据」）。 */
  label,
}: {
  /** 最近一次成功加载的时刻（epoch 毫秒）；`null` = 从未成功过。 */
  lastUpdatedAt: number | null;
  /** 是否已过期。 */
  stale: boolean;
  className?: string;
  label?: string;
}) {
  const { locale } = useI18n();
  if (lastUpdatedAt == null) return null;
  const resolvedLabel = label ?? tPg('pg.freshness.defaultLabel', undefined, locale);
  const age = formatAge(Date.now() - lastUpdatedAt, locale);
  return <span
    className={`inline-flex items-center gap-1 text-[11px] ${stale ? 'text-amber-300' : 'text-slate-400'} ${className}`}
    title={
      stale
        ? tPg('pg.freshness.titleStale', { label: resolvedLabel, age }, locale)
        : tPg('pg.freshness.titleFresh', { label: resolvedLabel, age }, locale)
    }
  >
    <span>{tPg('pg.freshness.updatedAt', { age }, locale)}</span>
    {stale ? <span className="rounded border border-amber-500/60 bg-amber-500/15 px-1 py-0.5 text-[10px] text-amber-200">{tPg('pg.freshness.staleBadge', undefined, locale)}</span> : null}
  </span>;
}
