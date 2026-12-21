/**
 * `AgentRpcStream` —— 右侧抽屉里的「实时智能体协同脉冲流」。
 *
 * 数据来源：`GET /api/v1/events?kind=agent`（Phase B 事件环形日志，含审批挂起/放行）。
 * 只读、只展示最近 N 条：真正的操作入口在安全页的审批卡片里。
 */

import { useEffect, useState } from 'react';
import { Bot, RefreshCw } from 'lucide-react';
import { fetchEvents } from '../api/client';
import type { ObservabilityEvent } from '../api/types';
import { useI18n, type MessageParams } from '../i18n';
import { tAgents, type AgentsMessageKey } from '../i18n/agents';

interface AgentRpcStreamProps {
  /** 演示模式：不请求后端（演示数据会掩盖真实故障）。 */
  demo?: boolean;
  /** 取多少条（默认 12）。 */
  limit?: number;
}

const SEVERITY_STYLE: Record<ObservabilityEvent['severity'], string> = {
  info: 'text-cyan-200 border-cyan-500/30 bg-cyan-500/10',
  warn: 'text-amber-200 border-amber-500/35 bg-amber-500/10',
  error: 'text-rose-200 border-rose-500/35 bg-rose-500/10',
};

export function AgentRpcStream({ demo = false, limit = 12 }: AgentRpcStreamProps) {
  const { locale, formatTime: fmtTime } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const [events, setEvents] = useState<ObservabilityEvent[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (demo) return;
    let cancelled = false;
    const load = async () => {
      setLoading(true);
      try {
        const data = await fetchEvents(limit, 'agent');
        if (!cancelled) {
          setEvents([...data.events].reverse());
          setError(null);
        }
      } catch (err) {
        if (!cancelled) setError(err instanceof Error ? err.message : String(err));
      } finally {
        if (!cancelled) setLoading(false);
      }
    };
    void load();
    const timer = window.setInterval(() => void load(), 5000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [demo, limit]);

  if (demo) {
    return (
      <p className="rounded-lg border border-slate-800 bg-[var(--mhop-canvas-bg)] px-3 py-6 text-center text-xs leading-relaxed text-slate-500">
        {ta('rpcStream.demo')}
        <br />
        {ta('rpcStream.demoSub')}
      </p>
    );
  }

  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between text-[10px] uppercase tracking-wider text-slate-500">
        <span>{ta('rpcStream.count', { count: events.length })}</span>
        {loading ? <RefreshCw aria-hidden="true" className="h-3 w-3 animate-spin" /> : null}
      </div>

      {error ? (
        <p className="rounded-lg border border-amber-500/35 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-200">
          {ta('rpcStream.error', { error })}
        </p>
      ) : null}

      {events.length === 0 && !error ? (
        <p className="rounded-lg border border-slate-800 bg-[var(--mhop-canvas-bg)] px-3 py-6 text-center text-xs text-slate-500">
          {ta('rpcStream.empty')}
          <br />
          {ta('rpcStream.emptySub')}
        </p>
      ) : null}

      <ul className="space-y-1.5">
        {events.map((event) => (
          <li
            key={event.seq}
            className={`rounded-lg border px-2.5 py-1.5 text-[11px] leading-snug ${SEVERITY_STYLE[event.severity]}`}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="inline-flex min-w-0 items-center gap-1.5">
                <Bot aria-hidden="true" className="h-3 w-3 shrink-0" />
                <span className="truncate">{event.message}</span>
              </span>
              <span className="shrink-0 font-mono text-[10px] opacity-70">
                {fmtTime(event.tsMs)}
              </span>
            </div>
            {event.peer ? (
              <div className="mt-0.5 truncate font-mono text-[10px] opacity-70">
                peer {event.peer}
              </div>
            ) : null}
          </li>
        ))}
      </ul>
    </div>
  );
}
