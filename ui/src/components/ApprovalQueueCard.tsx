/**
 * Phase D（P5.1b 转正）：智能体审批队列卡片。
 *
 * 后端在「配置了 `agent-policy.json`」的节点上，对高危/需审批的远端工具调用挂起并回
 * 审批 id。这里列出队列并允许批准 / 拒绝；**批准只放行一次**相同调用，随后记录变
 * 为 `consumed`（界面上保留痕迹，便于解释“为什么又弹了一次”）。
 *
 * 未启用策略的节点返回 503：卡片如实显示「未启用授权策略」，不渲染空队列冒充可用。
 */

import { useCallback, useEffect, useState } from 'react';
import { Check, RefreshCw, ShieldQuestion, TimerReset, X } from 'lucide-react';
import { decideApproval, fetchApprovals, revokeApprovalLease } from '../api/client';
import type { ApprovalList, ApprovalStateView } from '../api/types';
import { Section } from './Section';
import { useConfirm } from './Modal';
import { useCapabilities } from '../hooks/useCapabilities';
import { useI18n, type MessageParams } from '../i18n';
import { tAgents, type AgentsMessageKey } from '../i18n/agents';

const LEASE_OPTIONS: { id: 'once' | '15' | '30' | 'session'; ms?: number }[] = [
  { id: 'once' },
  { id: '15', ms: 15 * 60 * 1000 },
  { id: '30', ms: 30 * 60 * 1000 },
  { id: 'session', ms: 8 * 60 * 60 * 1000 },
];

const STATE_META: Record<ApprovalStateView, { labelKey: AgentsMessageKey; className: string }> = {
  pending: {
    labelKey: 'approval.state.pending',
    className: 'border-amber-500/40 bg-amber-500/10 text-amber-200',
  },
  approved: {
    labelKey: 'approval.state.approved',
    className: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200',
  },
  denied: {
    labelKey: 'approval.state.denied',
    className: 'border-rose-500/40 bg-rose-500/10 text-rose-200',
  },
  expired: {
    labelKey: 'approval.state.expired',
    className: 'border-slate-600/60 bg-slate-700/30 text-slate-300',
  },
  consumed: {
    labelKey: 'approval.state.consumed',
    className: 'border-cyan-500/40 bg-cyan-500/10 text-cyan-200',
  },
};

export function ApprovalQueueCard() {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const canWrite = useCapabilities().canWrite('agent.approvals');
  const [data, setData] = useState<ApprovalList | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [leaseChoice, setLeaseChoice] = useState<'once' | '15' | '30' | 'session'>('once');
  const [confirm, confirmDialog] = useConfirm();

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setData(await fetchApprovals(50));
    } catch (e) {
      setData(null);
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => {
      if (!document.hidden) void load();
    }, 5_000);
    return () => window.clearInterval(timer);
  }, [load]);

  async function decide(id: string, approve: boolean) {
    if (!canWrite || busyId || loading) return;
    setBusyId(id);
    setError(null);
    try {
      const leaseMs = LEASE_OPTIONS.find((item) => item.id === leaseChoice)?.ms;
      await decideApproval(id, approve, 'webui', leaseMs);
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusyId(null);
    }
  }

  async function revokeLease(id: string) {
    if (!canWrite || busyId) return;
    const ok = await confirm({
      title: ta('approval.revokeLease'),
      message: id,
      confirmText: ta('approval.revokeLease'),
      tone: 'danger',
    });
    if (!ok) return;
    setBusyId(id);
    setError(null);
    try {
      await revokeApprovalLease(id);
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusyId(null);
    }
  }

  const unavailable = error?.includes('未启用') || error?.includes('授权策略');

  return (
    <Section
      title={ta('approval.title')}
      description={ta('approval.desc')}
      actions={
        <button
          type="button"
          onClick={() => void load()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 rounded-md border border-slate-600 bg-slate-800/60 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800 disabled:opacity-60"
        >
          <RefreshCw aria-hidden="true" className="h-3.5 w-3.5" />
          {ta('common.refresh')}
        </button>
      }
    >
      {error && (
        <p
          className={`rounded-md border px-3 py-2 text-xs ${
            unavailable
              ? 'border-slate-600/60 bg-slate-800/40 text-slate-300'
              : 'border-rose-500/40 bg-rose-500/10 text-rose-200'
          }`}
        >
          {unavailable ? ta('approval.unavailablePrefix') : ''}
          {error}
        </p>
      )}

      {/* B-8（U3）：批准后不会自动执行 —— 调用方必须重试一次，界面必须说清楚。 */}
      <p className="mt-2 rounded-md border border-amber-500/30 bg-amber-500/5 px-3 py-2 text-[11px] leading-relaxed text-amber-200/90">
        {ta('approval.retryLead')}<strong>{ta('approval.retryStrong1')}</strong>{ta('approval.retryMid')}<strong>{ta('approval.retryStrong2')}</strong>{ta('approval.retryEnd')}
      </p>

      {!error && data && (
        <>
          <div className="flex flex-wrap items-center gap-3 text-[11px] text-slate-400">
            <span className="inline-flex items-center gap-1">
              <ShieldQuestion aria-hidden="true" className="h-3.5 w-3.5" />
              {ta('approval.pendingCount', { count: data.pending })}
            </span>
            <span>{ta('approval.totalCount', { count: data.total })}</span>
            <span>{data.policyActive ? ta('approval.policyActive') : ta('approval.policyInactive')}</span>
            <label className="ml-auto inline-flex items-center gap-1.5 text-[11px] text-slate-400">
              <TimerReset aria-hidden="true" className="h-3.5 w-3.5" />
              {ta('approval.leaseSelect')}
              <select
                value={leaseChoice}
                onChange={(event) => setLeaseChoice(event.target.value as typeof leaseChoice)}
                disabled={!canWrite}
                className="rounded border border-slate-700 bg-slate-900 px-1.5 py-1 text-[11px] text-slate-200 disabled:opacity-60"
              >
                <option value="once">{ta('approval.leaseOnce')}</option>
                <option value="15">{ta('approval.lease15')}</option>
                <option value="30">{ta('approval.lease30')}</option>
                <option value="session">{ta('approval.leaseSession')}</option>
              </select>
            </label>
          </div>

          {data.approvals.length === 0 ? (
            <p className="mt-2 rounded-md border border-slate-700/60 bg-slate-900/40 px-3 py-4 text-center text-xs text-slate-400">
              {ta('approval.empty')}
            </p>
          ) : (
            <ul className="mt-2 space-y-2">
              {data.approvals.map((a) => {
                const meta = STATE_META[a.state];
                const pending = a.state === 'pending';
                return (
                  <li
                    key={a.id}
                    className="rounded-md border border-slate-700/60 bg-slate-900/40 px-3 py-2"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="min-w-0">
                        <p className="truncate text-xs text-slate-200">
                          {a.target}
                          <span className="ml-2 text-[11px] text-slate-500">{a.action}</span>
                        </p>
                        <p className="mt-0.5 truncate text-[11px] text-slate-500">
                          {ta('approval.idMeta', { agent: a.callerAgent, device: a.callerDevice, id: a.id })}
                        </p>
                      </div>
                      <div className="flex items-center gap-2">
                        <span
                          className={`rounded border px-2 py-0.5 text-[11px] ${meta.className}`}
                        >
                          {ta(meta.labelKey)}
                        </span>
                        {pending && (
                          <>
                            <button
                              type="button"
                              disabled={!canWrite || busyId !== null || loading}
                              onClick={() => void decide(a.id, true)}
                              className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/10 px-2 py-1 text-[11px] text-emerald-200 hover:bg-emerald-500/20 disabled:opacity-60"
                            >
                              <Check aria-hidden="true" className="h-3 w-3" />
                              {ta('common.approve')}
                            </button>
                            <button
                              type="button"
                              disabled={!canWrite || busyId !== null || loading}
                              onClick={() => void decide(a.id, false)}
                              className="inline-flex items-center gap-1 rounded border border-rose-500/40 bg-rose-500/10 px-2 py-1 text-[11px] text-rose-200 hover:bg-rose-500/20 disabled:opacity-60"
                            >
                              <X aria-hidden="true" className="h-3 w-3" />
                              {ta('common.deny')}
                            </button>
                          </>
                        )}
                      </div>
                    </div>
                    {a.reason && (
                      <p className="mt-1 text-[11px] text-slate-500">{ta('approval.reason', { reason: a.reason })}</p>
                    )}
                    {a.paramsDigest && (
                      <p className="mt-0.5 break-all font-mono text-[10px] text-slate-600" title={ta('approval.digestTitle')}>
                        {ta('approval.digest', { digest: a.paramsDigest })}
                      </p>
                    )}
                    {a.decidedBy && (
                      <p className="mt-0.5 text-[11px] text-slate-500">
                        {ta('approval.decidedBy', { by: a.decidedBy })}
                      </p>
                    )}
                  </li>
                );
              })}
            </ul>
          )}
          <div className="mt-4 space-y-2 border-t border-slate-800 pt-3">
            <div>
              <p className="text-xs font-medium text-slate-200">{ta('approval.leasesTitle')}</p>
              <p className="text-[11px] text-slate-500">{ta('approval.leasesDesc')}</p>
            </div>
            {(data.leases ?? []).length === 0 ? (
              <p className="rounded-md border border-dashed border-slate-800 px-3 py-2 text-center text-[11px] text-slate-500">
                {ta('approval.leaseEmpty')}
              </p>
            ) : (
              <ul className="space-y-1.5">
                {(data.leases ?? []).map((lease) => (
                  <li
                    key={lease.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded border border-slate-700/60 bg-slate-900/40 px-2.5 py-1.5 text-[11px]"
                  >
                    <div className="min-w-0">
                      <p className="truncate text-slate-200">
                        {lease.callerAgent ? `${lease.callerAgent} @ ` : ''}
                        {lease.callerDevice} → {lease.target}
                        <span className="ml-2 text-slate-500">{lease.action}</span>
                      </p>
                      <p className="mt-0.5 text-[10px] text-slate-500">
                        {ta('approval.leaseGrantedBy')}: {lease.grantedBy} · {ta('approval.leaseExpires')}:{' '}
                        {new Date(lease.expiresAtMs).toLocaleString()}
                      </p>
                    </div>
                    <button
                      type="button"
                      disabled={!canWrite || busyId !== null}
                      onClick={() => void revokeLease(lease.id)}
                      className="rounded border border-rose-500/40 bg-rose-500/10 px-2 py-1 text-[11px] text-rose-200 hover:bg-rose-500/20 disabled:opacity-50"
                    >
                      {ta('approval.revokeLease')}
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>
          <p className="mt-2 text-[11px] text-slate-500">{data.note}</p>
        </>
      )}
      {confirmDialog}
    </Section>
  );
}
