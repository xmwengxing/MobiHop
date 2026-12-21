/**
 * `EventTimeline` —— Phase B 结构化事件时间线。
 *
 * 数据源：`GET /api/v1/events`（与 `/metrics`、`mobihop diag export` 同一份事件日志）。
 * 纪律：
 * - 只展示后端给的事实，不推断原因；
 * - 空态明确说“没有事件”，不填示例数据；
 * - 轮询失败时保留上一次快照并给出错误，不静默清空。
 */

import { useCallback, useEffect, useRef, useState } from 'react';
import { AlertTriangle, Clock, RefreshCw } from 'lucide-react';
import { fetchEvents } from '../api/client';
import type { EventsResponse, ObservabilityEventKind } from '../api/types';
import { useI18n, type MessageParams } from '../i18n';
import { tAgents, type AgentsMessageKey } from '../i18n/agents';

/** 后端 `EventKind` → 词典键。 */
const KIND_LABEL_KEY: Record<ObservabilityEventKind, AgentsMessageKey> = {
  peer_up: 'eventTimeline.kind.peer_up',
  peer_down: 'eventTimeline.kind.peer_down',
  transport_degraded: 'eventTimeline.kind.transport_degraded',
  transport_recovered: 'eventTimeline.kind.transport_recovered',
  relay_healed: 'eventTimeline.kind.relay_healed',
  doctor: 'eventTimeline.kind.doctor',
  config: 'eventTimeline.kind.config',
  node: 'eventTimeline.kind.node',
  agent: 'eventTimeline.kind.agent',
  plugin: 'eventTimeline.kind.plugin',
  wake: 'eventTimeline.kind.wake',
};

/** 过滤下拉项（空值 = 全部）。 */
const FILTER_VALUES: ('' | ObservabilityEventKind)[] = [
  '',
  ...(Object.keys(KIND_LABEL_KEY) as ObservabilityEventKind[]),
];

/** 严重度配色（与诊断视图的琥珀/红/灰一致）。 */
const SEVERITY_STYLE: Record<'info' | 'warn' | 'error', string> = {
  info: 'border-slate-700 text-slate-300',
  warn: 'border-amber-500/40 text-amber-300',
  error: 'border-rose-500/40 text-rose-300',
};

/** 轮询间隔：事件日志是排障用的，5 秒足够，且不会给控制面加压。 */
const POLL_MS = 5000;

export function EventTimeline({
  demo = false,
  limit = 80,
}: {
  /** 演示模式：不请求后端（演示数据是伪造的，会掩盖真实故障）。 */
  demo?: boolean;
  /** 一次取多少条历史事件。 */
  limit?: number;
}) {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const [data, setData] = useState<EventsResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [kind, setKind] = useState<'' | ObservabilityEventKind>('');
  const [loading, setLoading] = useState(false);
  /** 请求代次：筛选切换 / 卸载 / 手动刷新时递增，过期响应一律丢弃。 */
  const requestSeq = useRef(0);

  const load = useCallback(async () => {
    if (demo) return;
    const seq = ++requestSeq.current;
    setLoading(true);
    try {
      const next = await fetchEvents(limit, kind || undefined);
      if (seq !== requestSeq.current) return;
      setData(next);
      setError(null);
    } catch (e) {
      if (seq !== requestSeq.current) return;
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      if (seq === requestSeq.current) setLoading(false);
    }
  }, [demo, kind, limit]);

  useEffect(() => {
    if (demo) return;
    void load();
    const timer = window.setInterval(() => void load(), POLL_MS);
    return () => {
      requestSeq.current += 1;
      window.clearInterval(timer);
    };
  }, [demo, load]);

  const events = data?.events ?? [];
  // 最新的事件在最上面，便于排障时先看刚发生的事。
  const ordered = [...events].reverse();

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <select
          className="rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-200"
          value={kind}
          onChange={(e) => setKind(e.target.value as '' | ObservabilityEventKind)}
          aria-label={ta('eventTimeline.filterAria')}
          disabled={demo}
        >
          {FILTER_VALUES.map((value) => (
            <option key={value || 'all'} value={value}>
              {value ? ta(KIND_LABEL_KEY[value]) : ta('eventTimeline.kind.all')}
            </option>
          ))}
        </select>
        <button
          type="button"
          onClick={() => void load()}
          disabled={demo || loading}
          className="inline-flex items-center gap-1 rounded-md border border-slate-700 px-2 py-1 text-[11px] text-slate-300 hover:border-slate-500 disabled:opacity-50"
        >
          <RefreshCw aria-hidden="true" className={`h-3 w-3 ${loading ? 'animate-spin' : ''}`} />
          {ta('common.refresh')}
        </button>
        {data && (
          <span className="text-[10px] text-slate-500">
            {ta('eventTimeline.stats', { total: data.total, capacity: data.capacity })}
            {data.dropped > 0 && ta('eventTimeline.dropped', { count: data.dropped })}
          </span>
        )}
        {kind && data?.unknownKinds?.length ? (
          <span className="text-[10px] text-amber-300">{ta('eventTimeline.unknownKinds', { kinds: data.unknownKinds.join(', ') })}</span>
        ) : null}
      </div>

      {demo && (
        <p className="rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2 text-[11px] text-slate-500">
          {ta('eventTimeline.demo')}
        </p>
      )}

      {error && (
        <p className="flex items-start gap-1.5 rounded-lg border border-amber-500/30 bg-amber-500/5 px-3 py-2 text-[11px] text-amber-200/90">
          <AlertTriangle aria-hidden="true" className="mt-0.5 h-3 w-3 shrink-0" />
          {ta('eventTimeline.error', { error })}
        </p>
      )}

      {!demo && !error && ordered.length === 0 && (
        <p className="rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2 text-[11px] text-slate-500">
          {ta('eventTimeline.empty')}
        </p>
      )}

      {ordered.length > 0 && (
        <ul className="max-h-80 space-y-1 overflow-y-auto pr-1">
          {ordered.map((event) => (
            <li
              key={event.seq}
              className="flex items-start gap-2 rounded-lg border border-slate-800 bg-slate-950/40 px-2.5 py-1.5"
              title={event.detail}
            >
              <span className="mt-0.5 flex shrink-0 items-center gap-1 font-mono text-[10px] text-slate-500">
                <Clock aria-hidden="true" className="h-3 w-3" />
                {new Date(event.tsMs).toLocaleTimeString(locale)}
              </span>
              <span
                className={`shrink-0 rounded border px-1.5 py-0.5 text-[10px] ${SEVERITY_STYLE[event.severity]}`}
              >
                {KIND_LABEL_KEY[event.kind] ? ta(KIND_LABEL_KEY[event.kind]) : event.kind}
              </span>
              <span className="min-w-0 flex-1 text-[11px] leading-relaxed text-slate-200">
                {event.message}
                {event.peer && (
                  <span className="ml-1 font-mono text-[10px] text-slate-500">
                    [{event.peer.slice(0, 8)}]
                  </span>
                )}
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
