/**
 * Phase 4：全局审批通知（SSE/WS 触发刷新 + 定时轮询兜底）与快速批准/拒绝。
 */

import { useCallback, useEffect, useMemo, useState } from 'react';
import { ShieldAlert } from 'lucide-react';
import { decideApproval, fetchApprovals } from '../api/client';
import type { ApprovalList, WsApprovalEvent } from '../api/types';
import { useCapabilities } from '../hooks/useCapabilities';
import { useI18n, type MessageParams } from '../i18n';
import { tAgents, type AgentsMessageKey } from '../i18n/agents';
import { SurfaceLink } from './SurfaceLink';

const POLL_MS = 4_000;

function messageOf(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

export function useApprovalInbox(wsApprovals: Pick<WsApprovalEvent, 'requestId' | 'atMs' | 'state'>[]) {
  const canWrite = useCapabilities().canWrite('agent.approvals');
  const [data, setData] = useState<ApprovalList | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const reload = useCallback(async () => {
    try {
      setData(await fetchApprovals(50));
      setError(null);
    } catch (e) {
      setError(messageOf(e));
    }
  }, []);

  const latestWsKey = wsApprovals[0]
    ? `${wsApprovals[0].requestId}:${wsApprovals[0].atMs}:${wsApprovals[0].state}`
    : '';
  useEffect(() => {
    void reload();
    const timer = window.setInterval(() => {
      if (!document.hidden) void reload();
    }, POLL_MS);
    return () => window.clearInterval(timer);
  }, [reload, latestWsKey]);

  const decide = useCallback(
    async (id: string, approve: boolean, leaseMs?: number) => {
      if (!canWrite || busyId) return false;
      setBusyId(id);
      setError(null);
      try {
        await decideApproval(id, approve, 'global-console', leaseMs);
        await reload();
        return true;
      } catch (e) {
        setError(messageOf(e));
        return false;
      } finally {
        setBusyId(null);
      }
    },
    [canWrite, busyId, reload],
  );

  const pending = useMemo(
    () => (data?.approvals ?? []).filter((item) => item.state === 'pending'),
    [data],
  );
  const leases = data?.leases ?? [];

  return { data, pending, leases, error, busyId, canWrite, reload, decide };
}

export type ApprovalInbox = ReturnType<typeof useApprovalInbox>;

export function ApprovalNotifier({
  inbox,
  surface,
}: {
  inbox: ApprovalInbox;
  surface: 'webui' | 'gui';
}) {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const [dismissed, setDismissed] = useState<string[]>([]);

  const visible = inbox.pending.filter((item) => !dismissed.includes(item.id));
  useEffect(() => {
    // 已处理的 id 不再保留在 dismiss 列表，避免无限增长。
    setDismissed((prev) => prev.filter((id) => inbox.pending.some((item) => item.id === id)));
  }, [inbox.pending]);

  if (visible.length === 0) return null;
  const head = visible[0];
  const busy = inbox.busyId !== null;
  const disabled = !inbox.canWrite || busy;

  return (
    <aside
      role="alert"
      aria-live="assertive"
      className="fixed bottom-4 right-4 z-50 w-[min(380px,calc(100vw-2rem))] rounded-xl border border-amber-500/50 bg-slate-950/95 p-3 shadow-2xl backdrop-blur"
    >
      <header className="flex items-center gap-2">
        <ShieldAlert aria-hidden="true" className="h-4 w-4 text-amber-300" />
        <strong className="text-xs text-amber-100">{ta('notifier.title')}</strong>
        <span className="rounded border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 text-[10px] text-amber-200">
          {ta('notifier.count', { count: visible.length })}
        </span>
      </header>
      <dl className="mt-2 space-y-0.5 text-[11px] text-slate-400">
        <div>
          <dt className="inline text-slate-500">{ta('notifier.target')}: </dt>
          <dd className="inline break-all text-slate-200">{head.target}</dd>
        </div>
        <div>
          <dt className="inline text-slate-500">{ta('notifier.caller')}: </dt>
          <dd className="inline break-all text-slate-300">
            {head.callerAgent} @ {head.callerDevice}
          </dd>
        </div>
        <div className="text-slate-500">
          {head.action}
          {head.reason ? ` · ${head.reason}` : ''}
        </div>
      </dl>
      {inbox.error ? <p className="mt-1 text-[10px] text-rose-300">{inbox.error}</p> : null}
      <div className="mt-2 flex flex-wrap items-center gap-1.5">
        <button
          type="button"
          disabled={disabled}
          onClick={() => void inbox.decide(head.id, true)}
          className="rounded-md border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-1 text-[11px] text-emerald-200 hover:bg-emerald-500/20 disabled:cursor-not-allowed disabled:opacity-50"
        >
          {busy ? ta('notifier.busy') : ta('common.approve')}
        </button>
        <button
          type="button"
          disabled={disabled}
          onClick={() => void inbox.decide(head.id, false)}
          className="rounded-md border border-rose-500/40 bg-rose-500/10 px-2.5 py-1 text-[11px] text-rose-200 hover:bg-rose-500/20 disabled:cursor-not-allowed disabled:opacity-50"
        >
          {ta('common.deny')}
        </button>
        {surface === 'webui' ? (
          <a
            href="#security-approvals"
            onClick={() => setDismissed((prev) => [...prev, head.id])}
            className="console-link text-[11px]"
          >
            {ta('notifier.viewAll')}
          </a>
        ) : (
          <SurfaceLink surface="webui" to="security-approvals" className="console-link text-[11px]">
            {ta('notifier.viewAll')}
          </SurfaceLink>
        )}
        <button
          type="button"
          onClick={() => setDismissed((prev) => [...prev, head.id])}
          className="ml-auto text-[11px] text-slate-500 hover:text-slate-300"
        >
          {ta('notifier.dismiss')}
        </button>
      </div>
    </aside>
  );
}