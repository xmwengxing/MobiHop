/**
 * 全链路统一审计视图（只读）：Host 会话操作与远端工具/MCP 调用共用同一份哈希链审计。
 *
 * 数据来自 `GET /api/v1/agent/audit`；本卡是安全中心的唯一审计表
 * （原 SandboxSecurityView 内的审计表已移除，#remote 亦不再双挂）。
 * 本卡不提供任何写操作，审批在安全 → 审批与策略完成。
 */

import { useEffect, useMemo, useState } from 'react';
import { Activity, ArrowUpRight, RefreshCw } from 'lucide-react';
import { fetchAuditLog } from '../api/client';
import type { AuditEntry } from '../api/types';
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

const OUTCOME_OPTIONS = [
  'all',
  'allowed',
  'done',
  'denied',
  'error',
  'forwarded',
  'pending-approval',
] as const;

function outcomeMeta(outcome: string): { label: string; className: string } {
  switch (outcome) {
    case 'allowed':
    case 'done':
      return { label: outcome, className: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200' };
    case 'denied':
      return { label: outcome, className: 'border-rose-500/40 bg-rose-500/10 text-rose-200' };
    case 'error':
      return { label: outcome, className: 'border-red-500/50 bg-red-500/15 text-red-200' };
    case 'forwarded':
      return { label: outcome, className: 'border-sky-500/40 bg-sky-500/10 text-sky-200' };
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
  const [sessionFilter, setSessionFilter] = useState('');
  const [deviceFilter, setDeviceFilter] = useState('');
  const [agentFilter, setAgentFilter] = useState('');
  const [actionFilter, setActionFilter] = useState('');
  const [outcomeFilter, setOutcomeFilter] = useState<string>('all');
  const [keyword, setKeyword] = useState('');
  const [page, setPage] = useState(1);
  const pageSize = 10;
  const allEntries = useMemo(() => query.data?.entries ?? [], [query.data]);
  const filtered = useMemo(
    () =>
      allEntries
        .filter((entry) => matches(entry, scope))
        .filter((entry) => {
          const kw = sessionFilter.trim().toLowerCase();
          return !kw || (entry.sessionId ?? '').toLowerCase().includes(kw);
        })
        .filter((entry) => {
          const kw = deviceFilter.trim().toLowerCase();
          if (!kw) return true;
          const device = `${entry.principal?.deviceId ?? ''} ${entry.callerNodeId ?? ''} ${entry.nodeAlias ?? ''}`;
          return device.toLowerCase().includes(kw);
        })
        .filter((entry) => {
          const kw = agentFilter.trim().toLowerCase();
          if (!kw) return true;
          const agent = `${entry.principal?.id ?? ''} ${entry.principal?.kind ?? ''} ${entry.callerNodeId ?? ''}`;
          return agent.toLowerCase().includes(kw);
        })
        .filter((entry) => {
          const kw = actionFilter.trim().toLowerCase();
          return !kw || entry.toolName.toLowerCase().includes(kw) || (entry.summary ?? '').toLowerCase().includes(kw);
        })
        .filter((entry) => outcomeFilter === 'all' || entry.outcome === outcomeFilter)
        .filter((entry) => {
          const kw = keyword.trim().toLowerCase();
          if (!kw) return true;
          return (
            entry.nodeAlias.toLowerCase().includes(kw) ||
            entry.toolName.toLowerCase().includes(kw) ||
            (entry.summary ?? '').toLowerCase().includes(kw) ||
            (entry.callId ?? '').toLowerCase().includes(kw) ||
            (entry.reason ?? '').toLowerCase().includes(kw)
          );
        }),
    [allEntries, scope, sessionFilter, deviceFilter, agentFilter, actionFilter, outcomeFilter, keyword],
  );
  const total = allEntries.length;
  const pages = Math.max(1, Math.ceil(filtered.length / pageSize));
  useEffect(() => {
    setPage(1);
  }, [scope, sessionFilter, deviceFilter, agentFilter, actionFilter, outcomeFilter, keyword]);
  useEffect(() => {
    if (page > pages) setPage(pages);
  }, [page, pages]);
  const entries = filtered.slice((page - 1) * pageSize, page * pageSize);
  const hasFilter = Boolean(
    sessionFilter.trim() ||
      deviceFilter.trim() ||
      agentFilter.trim() ||
      actionFilter.trim() ||
      keyword.trim() ||
      outcomeFilter !== 'all' ||
      scope !== 'all',
  );
  function clearFilters() {
    setScope('all');
    setSessionFilter('');
    setDeviceFilter('');
    setAgentFilter('');
    setActionFilter('');
    setOutcomeFilter('all');
    setKeyword('');
  }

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
          <button
            type="button"
            onClick={query.reload}
            disabled={query.refreshing}
            className="console-button"
          >
            <RefreshCw aria-hidden="true" className={`h-3.5 w-3.5 ${query.refreshing ? 'animate-spin' : ''}`} />
            {locale === 'zh-CN' ? '立即刷新' : 'Refresh now'}
          </button>
        </div>
      }
    >
      <div className="mb-2">
        <input
          type="search"
          value={keyword}
          onChange={(event) => setKeyword(event.target.value)}
          placeholder={ta('sandbox.auditSearchPlaceholder')}
          aria-label={ta('sandbox.auditSearchAria')}
          className="w-full rounded-md border border-slate-600 bg-slate-800/60 px-2.5 py-1.5 text-xs text-slate-200 placeholder:text-slate-500"
        />
      </div>
      <div className="mb-2 grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-5">
        <input
          type="search"
          value={deviceFilter}
          onChange={(event) => setDeviceFilter(event.target.value)}
          placeholder={ta('hostAudit.filters.device')}
          aria-label={ta('hostAudit.filters.device')}
          className="rounded-md border border-slate-600 bg-slate-800/60 px-2 py-1.5 text-xs text-slate-200 placeholder:text-slate-500"
        />
        <input
          type="search"
          value={agentFilter}
          onChange={(event) => setAgentFilter(event.target.value)}
          placeholder={ta('hostAudit.filters.agent')}
          aria-label={ta('hostAudit.filters.agent')}
          className="rounded-md border border-slate-600 bg-slate-800/60 px-2 py-1.5 text-xs text-slate-200 placeholder:text-slate-500"
        />
        <input
          type="search"
          value={actionFilter}
          onChange={(event) => setActionFilter(event.target.value)}
          placeholder={ta('hostAudit.filters.action')}
          aria-label={ta('hostAudit.filters.action')}
          className="rounded-md border border-slate-600 bg-slate-800/60 px-2 py-1.5 text-xs text-slate-200 placeholder:text-slate-500"
        />
        <input
          id="host-audit-session"
          type="search"
          value={sessionFilter}
          onChange={(event) => setSessionFilter(event.target.value)}
          placeholder={ta('hostAudit.sessionPh')}
          aria-label={ta('hostAudit.sessionAria')}
          className="rounded-md border border-slate-600 bg-slate-800/60 px-2 py-1.5 text-xs text-slate-200 placeholder:text-slate-500"
        />
        <div className="flex items-center gap-2">
          <select
            value={outcomeFilter}
            onChange={(event) => setOutcomeFilter(event.target.value)}
            aria-label={ta('hostAudit.filters.outcome')}
            className="min-w-0 flex-1 rounded-md border border-slate-600 bg-slate-800/60 px-2 py-1.5 text-xs text-slate-200"
          >
            <option value="all">{ta('hostAudit.filters.all')}</option>
            {OUTCOME_OPTIONS.filter((o) => o !== 'all').map((outcome) => (
              <option key={outcome} value={outcome}>
                {outcome}
              </option>
            ))}
          </select>
          {hasFilter ? (
            <button
              type="button"
              onClick={clearFilters}
              className="shrink-0 text-[11px] text-slate-400 hover:text-slate-200"
            >
              {ta('hostAudit.filters.clear')}
            </button>
          ) : null}
        </div>
      </div>
      {query.error ? (
        <div className="mb-2 rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
          <p>{ta('hostAudit.error', { error: query.error })}</p>
          <button type="button" className="console-link mt-1 text-xs" onClick={query.reload}>
            {ta('common.retry')}
          </button>
        </div>
      ) : null}
      {query.loading && !query.data ? (
        <p className="text-xs text-slate-400">{ta('hostAudit.loading')}</p>
      ) : !query.error && entries.length === 0 ? (
        <p className="rounded-md border border-slate-700/60 bg-slate-900/40 px-3 py-4 text-center text-xs text-slate-400">
          {ta('hostAudit.empty')}
        </p>
      ) : entries.length === 0 ? null : (
        <>
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500">
            <span>{ta('hostAudit.stats', { shown: entries.length, total })}</span>
            <div className="flex items-center gap-2">
              <span>{ta('hostAudit.pageInfo', { page, pages, count: filtered.length })}</span>
              <button
                type="button"
                disabled={page <= 1}
                onClick={() => setPage((value) => Math.max(1, value - 1))}
                className="rounded border border-slate-700 px-2 py-0.5 text-slate-300 disabled:opacity-40"
              >
                {ta('hostAudit.prev')}
              </button>
              <button
                type="button"
                disabled={page >= pages}
                onClick={() => setPage((value) => Math.min(pages, value + 1))}
                className="rounded border border-slate-700 px-2 py-0.5 text-slate-300 disabled:opacity-40"
              >
                {ta('hostAudit.next')}
              </button>
            </div>
          </div>
          <div className="mt-2 overflow-x-auto">
            <ul className="min-w-[680px] divide-y divide-slate-800/70" aria-label={ta('hostAudit.title')}>
              <li className="grid grid-cols-[150px_1.1fr_1.6fr_86px_130px] gap-3 py-2 text-[10px] uppercase tracking-wider text-slate-500">
                <span>{locale === 'zh-CN' ? '时间' : 'Time'}</span>
                <span>{locale === 'zh-CN' ? '主体 / 类别' : 'Subject / Category'}</span>
                <span>{locale === 'zh-CN' ? '动作 / 摘要 / 原因' : 'Action / Summary / Reason'}</span>
                <span>{locale === 'zh-CN' ? '耗时' : 'Duration'}</span>
                <span>{ta('hostAudit.filters.outcome')}</span>
              </li>
              {entries.map((entry, index) => {
                const meta = outcomeMeta(entry.outcome);
                const source = isHost(entry) ? ta('hostAudit.sourceHost') : ta('hostAudit.sourceRemote');
                const category = isHost(entry)
                  ? locale === 'zh-CN' ? '远程会话 / Host' : 'Remote session / Host'
                  : locale === 'zh-CN' ? '工具 / MCP' : 'Tool / MCP';
                return (
                  <li
                    key={`${entry.atMs}-${entry.callId ?? entry.toolName}-${entry.nodeAlias}-${index}`}
                    className="grid grid-cols-[150px_1.1fr_1.6fr_86px_130px] items-start gap-3 py-2.5 text-xs"
                  >
                    <div className="whitespace-nowrap font-mono text-[11px] text-slate-400">
                      {new Date(entry.atMs).toLocaleString(locale, { hour12: false })}
                    </div>
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-1">
                        <span className="rounded border border-slate-600/60 bg-slate-800/50 px-1.5 py-0.5 text-[10px] text-slate-300">
                          {source}
                        </span>
                        <span className="text-[10px] text-slate-500">{category}</span>
                      </div>
                      <p className="break-all text-slate-200">{entry.nodeAlias || ta('hostAudit.unknownCaller')}</p>
                      {entry.principal ? (
                        <p className="break-all font-mono text-[10px] text-slate-500">
                          {entry.principal.kind}:{entry.principal.id}
                          {entry.principal.deviceId ? ` (${entry.principal.deviceId})` : ''}
                        </p>
                      ) : null}
                      {entry.callerNodeId ? (
                        <p className="break-all font-mono text-[10px] text-slate-500">{entry.callerNodeId}</p>
                      ) : null}
                    </div>
                    <div className="min-w-0">
                      <p className="font-mono text-cyan-300">{entry.toolName}</p>
                      <p className="mt-0.5 break-all font-mono text-[11px] text-slate-400">{entry.summary || '—'}</p>
                      {entry.reason ? (
                        <p className="mt-1 break-all text-[11px] text-amber-200/80">{ta('hostAudit.reason', { reason: entry.reason })}</p>
                      ) : null}
                      <p className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[10px] text-slate-500">
                        {entry.callId ? (
                          <a
                            href={`#agents-diagnose&callId=${encodeURIComponent(entry.callId)}`}
                            className="inline-flex items-center gap-1 text-cyan-300 underline decoration-cyan-500/50 underline-offset-2 hover:text-cyan-200"
                            title={locale === 'zh-CN' ? '前往「智能体协同 → 体检与追踪」自动查询并展开该调用链' : 'Trace this callId in Agents → Diagnose & Tracing'}
                          >
                            {locale === 'zh-CN' ? '追踪调用链 →' : 'Trace call →'}
                            <ArrowUpRight aria-hidden="true" className="h-3 w-3" />
                            <span className="text-slate-500">{entry.callId}</span>
                          </a>
                        ) : (
                          <span>call —</span>
                        )}
                        {entry.sessionId ? <span>session {entry.sessionId}</span> : null}
                      </p>
                    </div>
                    <div className="font-mono text-[11px] text-slate-400">
                      {typeof entry.durationMs === 'number' ? `${entry.durationMs} ms` : ta('hostAudit.durationMissing')}
                    </div>
                    <div>
                      <span className={`inline-block rounded border px-1.5 py-0.5 font-mono text-[10px] ${meta.className}`}>
                        {meta.label}
                      </span>
                    </div>
                  </li>
                );
              })}
            </ul>
          </div>
        </>
      )}
    </Section>
  );
}
