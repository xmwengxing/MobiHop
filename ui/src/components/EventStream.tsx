/**
 * `EventStream` —— 实时事件滚动流。
 *
 * 职责：把 WebSocket 推送的 `agent_call` / `approval` 事件渲染成滚动日志，
 * 供 `AgentMeshHubView` 的「实时跨机调用脉冲监控台」使用。
 * 数据来源：`useWebSocket()` 返回的 `agentCalls` 与 `approvals`。
 */

import { useEffect, useRef } from 'react';
import { AlertTriangle, CheckCircle2, Loader2, ShieldX } from 'lucide-react';
import type { WsAgentCallEvent, WsApprovalEvent } from '../api/types';
import { useI18n, type MessageParams } from '../i18n';
import { tAgents, type AgentsMessageKey } from '../i18n/agents';

interface EventStreamProps {
  /**智能体调用事件。 */
  agentCalls: WsAgentCallEvent[];
  /** 审批事件。 */
  approvals: WsApprovalEvent[];
  /** 是否自动滚动到底部。 */
  autoScroll?: boolean;
  /** 滚动区最大高度（Tailwind 类名）。 */
  maxHeightClass?: string;
  /** 空态文案。 */
  emptyText?: string;
}

/** 调用状态对应的图标与配色。 */
function stateMeta(state: WsAgentCallEvent['state']) {
  switch (state) {
    case 'running':
      return { icon: <Loader2 aria-hidden="true" className="h-3.5 w-3.5 animate-spin" />, cls: 'text-cyan-300' };
    case 'done':
      return { icon: <CheckCircle2 aria-hidden="true" className="h-3.5 w-3.5" />, cls: 'text-emerald-300' };
    default:
      return { icon: <ShieldX aria-hidden="true" className="h-3.5 w-3.5" />, cls: 'text-rose-300' };
  }
}

export function EventStream({
  agentCalls,
  approvals,
  autoScroll = true,
  maxHeightClass = 'max-h-72',
  emptyText,
}: EventStreamProps) {
  const { locale, formatTime: fmtTime } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const scrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!autoScroll) return;
    const el = scrollRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [agentCalls, approvals, autoScroll]);

  const total = agentCalls.length + approvals.length;

  return (
    <div
      ref={scrollRef}
      role="log"
      aria-live="polite"
      aria-label={ta('eventStream.aria')}
      className={`${maxHeightClass} overflow-y-auto rounded-lg border border-slate-800 bg-slate-950/70 p-2 font-mono text-xs`}
    >
      {total === 0 ? (
        <p className="px-2 py-6 text-center font-sans text-xs text-slate-500">{emptyText ?? ta('eventStream.emptyDefault')}</p>
      ) : (
        <ul className="space-y-1.5">
          {approvals.map((evt) => {
            // A-7：挂起与已决定是同一类型事件，必须按 state 区分，否则「已批准」
            // 会被继续显示成待办请求。
            const decided = evt.state !== 'pending';
            const label = evt.state === 'approved' ? ta('eventStream.approved') : evt.state === 'denied' ? ta('eventStream.denied') : ta('eventStream.pending');
            return (
              <li
                key={`approval-${evt.requestId}-${evt.state}-${evt.atMs}`}
                className={`flex flex-wrap items-start gap-2 rounded-md border px-2.5 py-1.5 ${
                  decided ? 'border-slate-800 bg-slate-900/40' : 'border-amber-500/30 bg-amber-500/5'
                }`}
              >
                <span className={`shrink-0 ${decided ? 'text-slate-400' : 'text-amber-300'}`}>
                  <AlertTriangle aria-hidden="true" className="h-3.5 w-3.5" />
                </span>
                <span className="shrink-0 text-slate-500">{fmtTime(evt.atMs)}</span>
                <span className={`font-medium ${decided ? 'text-slate-300' : 'text-amber-200'}`}>{label}</span>
                <span className="text-slate-400">{evt.nodeAlias}</span>
                <span className="w-full break-all text-slate-300 sm:w-auto sm:flex-1">{evt.command}</span>
              </li>
            );
          })}
          {agentCalls.map((evt) => {
            const meta = stateMeta(evt.state);
            return (
              <li
                key={`call-${evt.atMs}-${evt.nodeAlias}-${evt.toolName}`}
                className="flex flex-wrap items-start gap-2 rounded-md border border-slate-800 bg-slate-900/40 px-2.5 py-1.5"
              >
                <span className={`shrink-0 ${meta.cls}`}>{meta.icon}</span>
                <span className="shrink-0 text-slate-500">{fmtTime(evt.atMs)}</span>
                <span className="shrink-0 text-violet-300">{evt.nodeAlias}</span>
                <span className="shrink-0 text-cyan-300">__</span>
                <span className="shrink-0 font-medium text-slate-200">{evt.toolName}</span>
                <span className={`shrink-0 ${meta.cls}`}>[{evt.state}]</span>
                <span className="w-full break-all text-slate-500 sm:w-auto sm:flex-1">{evt.argsSummary}</span>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
