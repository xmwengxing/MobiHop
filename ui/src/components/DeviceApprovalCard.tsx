/**
 * 完整 WebUI 的「入网审批」队列（P1-2）。
 *
 * 语义边界必须讲清楚，否则会被误读成「全网入网审批」：
 * - 这是**签发者本机的准入闸门**：策略为「人工批准」时，新发现的设备被本机挡住，
 *   批准后本机放行并下发入网凭据。
 * - 被挡的设备**仍可与网络里其它节点互通**（各节点各有自己的闸门，旧节点没有这道闸门）。
 * - **不替代吊销**：吊销是跨节点生效的密码学定点止血；审批只是本机闸门。
 * - **默认策略为「自动批准」**：与既有入网行为一致，不破坏「两台设备 3 分钟互通」。
 *
 * 只在完整 WebUI 提供（专业操作会改变网络准入边界；按「专业开关只进 WebUI」纪律
 * 快速面板不重复入口）。
 */

import { useState } from 'react';
import { ShieldCheck, ShieldQuestion } from 'lucide-react';
import { useDeviceAdmission, type DeviceAdmissionController } from '../hooks/useDeviceAdmission';
import { useI18n, type MessageParams } from '../i18n';
import { tAgents, type AgentsMessageKey } from '../i18n/agents';
import { InfoTip } from './InfoTip';
import { useConfirm } from './Modal';

export function DeviceApprovalCard({ admission: shared }: { admission?: DeviceAdmissionController } = {}) {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const own = useDeviceAdmission(shared === undefined);
  const admission = shared ?? own;
  const [confirm, confirmDialog] = useConfirm();
  const [localError, setLocalError] = useState<string | null>(null);
  const [filter, setFilter] = useState('');

  const info = admission.approvals;
  const isIssuer = info?.isIssuer ?? false;
  const policy = info?.policy ?? 'auto';
  const isManual = policy === 'manual';
  const canAct = admission.canApprove && isIssuer && !admission.pending;
  const entries = info?.entries ?? [];
  const keyword = filter.trim().toLowerCase();
  const matchesFilter = (nodeId: string, note?: string | null) =>
    !keyword || nodeId.toLowerCase().includes(keyword) || (note ?? '').toLowerCase().includes(keyword);
  const pendingEntries = entries.filter((entry) => entry.state === 'pending' && matchesFilter(entry.nodeId, entry.note));
  const approvedEntries = entries.filter((entry) => entry.state === 'approved' && matchesFilter(entry.nodeId, entry.note));

  async function togglePolicy(next: 'auto' | 'manual') {
    setLocalError(null);
    if (next === 'manual') {
      const ok = await confirm({
        title: ta('deviceApproval.manualTitle'),
        message: ta('deviceApproval.manualMessage'),
        detail: ta('deviceApproval.manualDetail'),
        confirmText: ta('deviceApproval.manualConfirm'),
      });
      if (!ok) return;
    }
    await admission.switchPolicy(next);
  }

  async function approve(nodeId: string, identityPubkey: string) {
    setLocalError(null);
    if (!identityPubkey) {
      setLocalError(ta('deviceApproval.missingPubkey'));
      return;
    }
    await admission.approve(nodeId, identityPubkey);
  }

  async function reject(nodeId: string) {
    setLocalError(null);
    const entry = entries.find((item) => item.nodeId === nodeId);
    const ok = await confirm({
      title: ta('deviceApproval.rejectTitle'),
      message: `${ta('deviceApproval.rejectMessage')}\n${entry?.note ? `${entry.note} · ` : ''}NodeId: ${nodeId}`,
      detail: ta('deviceApproval.rejectDetail'),
      confirmText: ta('common.deny'),
      tone: 'danger',
    });
    if (!ok) return;
    await admission.reject(nodeId);
  }

  return (
    <section className="space-y-3 rounded-lg border border-slate-800 bg-slate-950/40 p-3">
      <header className="flex flex-wrap items-center gap-2">
        <ShieldQuestion className="h-4 w-4 text-cyan-300" />
        <h3 className="text-sm font-medium text-slate-100">{ta('deviceApproval.title')}</h3>
        <InfoTip text={ta('deviceApproval.infoTip')} />
        {info && info.pending > 0 ? (
          <span className="rounded border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 text-[10px] text-amber-200">
            {ta('deviceApproval.pendingBadge', { count: info.pending })}
          </span>
        ) : null}
      </header>

      <dl className="grid grid-cols-1 gap-1 text-[11px] text-slate-400 sm:grid-cols-2">
        <div>
          <dt className="inline text-slate-500">{ta('deviceApproval.policyLabel')}</dt>
          <dd className="inline text-slate-200">
            {isManual ? ta('deviceApproval.policyManual') : ta('deviceApproval.policyAuto')}
          </dd>
        </div>
        <div>
          <dt className="inline text-slate-500">{ta('deviceApproval.roleLabel')}</dt>
          <dd className="inline text-slate-200">{isIssuer ? ta('deviceApproval.roleIssuer') : ta('deviceApproval.roleMember')}</dd>
        </div>
      </dl>
      <input
        type="search"
        value={filter}
        onChange={(event) => setFilter(event.target.value)}
        placeholder={ta('deviceApproval.filterPh')}
        aria-label={ta('deviceApproval.filterAria')}
        className="w-full rounded-md border border-slate-700 bg-slate-950/70 px-2.5 py-1.5 text-xs text-slate-200 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none"
      />

      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          onClick={() => void togglePolicy(isManual ? 'auto' : 'manual')}
          disabled={!canAct}
          title={
            !admission.canApprove
              ? ta('deviceApproval.noCapTitle')
              : !isIssuer
                ? ta('deviceApproval.notIssuerTitle')
                : undefined
          }
          className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/40 bg-cyan-500/10 px-2.5 py-1 text-[11px] text-cyan-200 hover:bg-cyan-500/20 disabled:cursor-not-allowed disabled:opacity-45"
        >
          {isManual ? ta('deviceApproval.switchToAuto') : ta('deviceApproval.switchToManual')}
        </button>
        <span className="text-[10px] leading-relaxed text-slate-500">
          {isManual ? ta('deviceApproval.manualHint') : ta('deviceApproval.autoHint')}
        </span>
      </div>

      {admission.error || localError ? (
        <p role="alert" className="text-[11px] text-rose-300">
          {localError ?? admission.error}
        </p>
      ) : null}
      {admission.notice ? (
        <p role="status" className="text-[11px] text-emerald-300">
          {admission.notice}
        </p>
      ) : null}

      {isManual && pendingEntries.length > 0 ? (
        <div>
          <p className="text-[11px] text-amber-200/80">{ta('deviceApproval.pendingHeading', { count: pendingEntries.length })}</p>
          <ul className="mt-1.5 space-y-1.5">
            {pendingEntries.map((entry) => (
              <li
                key={entry.nodeId}
                className="rounded border border-amber-500/25 bg-amber-500/5 px-2.5 py-2"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="break-all font-mono text-[11px] text-slate-200">
                    {entry.nodeId}
                    {entry.note ? (
                      <span className="ml-1.5 font-sans text-slate-400">· {entry.note}</span>
                    ) : null}
                  </span>
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => void approve(entry.nodeId, entry.identityPubkey)}
                      disabled={!canAct}
                      className="inline-flex items-center gap-1 rounded-md border border-emerald-500/40 bg-emerald-500/10 px-2 py-1 text-[11px] text-emerald-200 hover:bg-emerald-500/20 disabled:cursor-not-allowed disabled:opacity-45"
                    >
                      <ShieldCheck className="h-3 w-3" /> {ta('common.approve')}
                    </button>
                    <button
                      type="button"
                      onClick={() => void reject(entry.nodeId)}
                      disabled={!canAct}
                      className="inline-flex items-center gap-1 rounded-md border border-rose-500/40 bg-rose-500/10 px-2 py-1 text-[11px] text-rose-200 hover:bg-rose-500/20 disabled:cursor-not-allowed disabled:opacity-45"
                    >
                      {ta('common.deny')}
                    </button>
                  </div>
                </div>
                <p className="mt-1 break-all font-mono text-[9px] text-slate-500">
                  identity {entry.identityPubkey}
                </p>
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {keyword && pendingEntries.length === 0 && approvedEntries.length === 0 ? (
        <p className="text-[11px] text-slate-500">{ta('deviceApproval.noMatch')}</p>
      ) : null}

      {isManual && pendingEntries.length === 0 && !keyword ? (
        <p className="text-[11px] text-slate-500">
          {ta('deviceApproval.pendingEmpty')}
        </p>
      ) : null}

      {approvedEntries.length > 0 ? (
        <div>
          <p className="text-[11px] text-slate-400">{ta('deviceApproval.approvedHeading', { count: approvedEntries.length })}</p>
          <ul className="mt-1 space-y-1">
            {approvedEntries.map((entry) => (
              <li
                key={entry.nodeId}
                className="break-all font-mono text-[10px] text-slate-400"
              >
                {entry.nodeId}
                {entry.note ? <span className="ml-1.5 font-sans">· {entry.note}</span> : null}
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      <p className="border-t border-slate-800 pt-2 text-[10px] leading-relaxed text-slate-500">
        {ta('deviceApproval.footer')}
      </p>
      {confirmDialog}
    </section>
  );
}
