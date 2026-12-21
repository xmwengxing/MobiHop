/**
 * P2-1：智能体协同调用链（只读）。
 *
 * 数据来自 `GET /api/v1/agent/audit`：Host 会话操作与远端工具调用共用同一条
 * 带哈希链的审计。`callId` 串联一次调用，`durationMs` 是节点侧耗时；这里**不**
 * 提供任何写操作，审批仍在同一页的授权队列或安全页完成。
 */

import { useMemo, useState } from 'react';
import { Activity, RefreshCw } from 'lucide-react';
import { fetchAuditLog } from '../api/client';
import type { AuditEntry, AuditOutcome } from '../api/types';
import { useApi } from '../hooks/useApi';
import { useI18n, type MessageParams } from '../i18n';
import { tAgents, type AgentsMessageKey } from '../i18n/agents';
import { Section } from './Section';

type Scope = 'all' | 'host' | 'remote' | 'pending';

const SCOPE_LABEL_KEY: Record<Scope, AgentsMessageKey> = {
  all: 'hostAudit.scope.all',
  host: 'hostAudit.scope.host',
  remote: 'hostAudit.scope.remote',
  pending: 'hostAudit.scope.pending',
};

function outcomeMeta(outcome: AuditOutcome): { label: string; className: string } {
  switch (outcome) {
    case 'allowed':
    case 'done':
      return { label: outcome, className: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200' };
    case 'denied':
      return { label: outcome, className: 'border-rose-500/40 bg-rose-500/10 text-rose-200' };
    case 'pending-approval':
      return { label: outcome, className: 'border-amber-500/40 bg-amber-500/10 text-amber-200' };
    default:
      return { label: outcome, className: 'border-slate-600/60 bg-slate-700/30 text-slate-300' };
  }
}

function isHost(entry: AuditEntry): boolean {
  return entry.toolName.startsWith('host.');
}

function matches(entry: AuditEntry, scope: Scope): boolean {
  if (scope === 'host') return isHost(entry);
  if (scope === 'remote') return !isHost(entry);
  if (scope === 'pending') return entry.outcome === 'pending-approval';
  return true;
}

export function HostCallAuditCard() {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const query = useApi(() => fetchAuditLog());
  const [scope, setScope] = useState<Scope>('all');
  /** C-8：按会话 id 过滤（排查「这个会话到底做过什么」）。 */
  const [sessionFilter, setSessionFilter] = useState('');
  const entries = useMemo(
    () =>
      (query.data?.entries ?? [])
        .filter((entry) => matches(entry, scope))
        .filter((entry) => {
          const keyword = sessionFilter.trim().toLowerCase();
          if (!keyword) return true;
          return (entry.sessionId ?? '').toLowerCase().includes(keyword);
        })
        .slice(0, 12),
    [query.data, scope, sessionFilter],
  );
  const total = query.data?.entries.length ?? 0;

  return (
    <Section
      title={ta('hostAudit.title')}
      description={ta('hostAudit.desc')}
      icon={<Activity aria-hidden="true" className="h-4 w-4" />}
      actions={
        <div className="flex flex-wrap items-center gap-2">
          <label className="sr-only" htmlFor="host-audit-scope">
            {ta('hostAudit.scopeAria')}
          </label>
          <select
            id="host-audit-scope"
            value={scope}
            onChange={(event) => setScope(event.target.value as Scope)}
            className="rounded-md border border-slate-600 bg-slate-800/60 px-2 py-1.5 text-xs text-slate-200"
          >
            {(Object.keys(SCOPE_LABEL_KEY) as Scope[]).map((key) => (
              <option key={key} value={key}>
                {ta(SCOPE_LABEL_KEY[key])}
              </option>
            ))}
          </select>
          <label className="sr-only" htmlFor="host-audit-session">
            {ta('hostAudit.sessionAria')}
          </label>
          <input
            id="host-audit-session"
            type="search"
            value={sessionFilter}
            onChange={(event) => setSessionFilter(event.target.value)}
            placeholder={ta('hostAudit.sessionPh')}
            className="w-40 rounded-md border border-slate-600 bg-slate-800/60 px-2 py-1.5 text-xs text-slate-200 placeholder:text-slate-500"
          />
          <button
            type="button"
            onClick={query.reload}
            disabled={query.refreshing}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-600 bg-slate-800/60 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800 disabled:opacity-60"
          >
            <RefreshCw aria-hidden="true" className="h-3.5 w-3.5" />
            {ta('common.refresh')}
          </button>
        </div>
      }
    >
      {query.error ? (
        <p className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
          {ta('hostAudit.error', { error: query.error })}
        </p>
      ) : query.loading ? (
        <p className="text-xs text-slate-400">{ta('hostAudit.loading')}</p>
      ) : entries.length === 0 ? (
        <p className="rounded-md border border-slate-700/60 bg-slate-900/40 px-3 py-4 text-center text-xs text-slate-400">
          {ta('hostAudit.empty')}
        </p>
      ) : (
        <>
          <p className="text-[11px] text-slate-500">
            {ta('hostAudit.stats', { shown: entries.length, total })}
          </p>
          <ul className="mt-2 divide-y divide-slate-800/70" aria-label={ta('hostAudit.title')}>
            {entries.map((entry) => {
              const meta = outcomeMeta(entry.outcome);
              const source = isHost(entry) ? ta('hostAudit.sourceHost') : ta('hostAudit.sourceRemote');
              return (
                <li key={`${entry.atMs}-${entry.callId ?? entry.toolName}-${entry.nodeAlias}`} className="py-2.5">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0">
                      <p className="flex flex-wrap items-center gap-2 text-xs text-slate-200">
                        <span className="rounded border border-slate-600/60 bg-slate-800/50 px-1.5 py-0.5 text-[10px] text-slate-400">
                          {source}
                        </span>
                        <span className="font-mono text-cyan-300">{entry.toolName}</span>
                        <span className="text-slate-500">{entry.nodeAlias || ta('hostAudit.unknownCaller')}</span>
                      </p>
                      <p className="mt-0.5 break-all font-mono text-[11px] text-slate-500">
                        {entry.summary || '—'}
                      </p>
                      <p className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[10px] text-slate-500">
                        <span>call {entry.callId || '—'}</span>
                        {entry.sessionId ? <span>session {entry.sessionId}</span> : null}
                        <span>{new Date(entry.atMs).toLocaleString(locale, { hour12: false })}</span>
                      </p>
                      {entry.reason ? (
                        <p className="mt-1 text-[11px] text-slate-500">{ta('hostAudit.reason', { reason: entry.reason })}</p>
                      ) : null}
                    </div>
                    <div className="flex shrink-0 flex-col items-end gap-1">
                      <span className={`rounded border px-2 py-0.5 font-mono text-[10px] ${meta.className}`}>
                        {meta.label}
                      </span>
                      <span className="font-mono text-[10px] text-slate-500">
                        {typeof entry.durationMs === 'number' ? `${entry.durationMs} ms` : ta('hostAudit.durationMissing')}
                      </span>
                    </div>
                  </div>
                </li>
              );
            })}
          </ul>
        </>
      )}
    </Section>
  );
}
