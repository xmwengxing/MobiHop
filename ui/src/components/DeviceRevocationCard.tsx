/**
 * 完整 WebUI 的「按设备吊销」（ADR-0022）。
 *
 * 与「断开这台」的区别必须讲清楚：
 * - **断开**只是本机策略 —— 它换一个入口（别的节点 / 新路由）仍能回到网络；
 * - **吊销**是密码学定点止血 —— 签发者签发带版本号的签名吊销列表，
 *   本机立即拒绝，其余节点经扩散采纳后同样拒绝，且它持同一邀请链接也无法再入网。
 *   **不需要全网轮换网络密钥**（那会把所有人踢下线）。
 *
 * 只在完整 WebUI 提供（专业操作会改变网络准入边界；按「专业开关只进 WebUI」纪律
 * 快速面板不重复入口）。
 */

import { useEffect, useMemo, useState } from 'react';
import { RefreshCw, ShieldBan } from 'lucide-react';
import { fetchStatus } from '../api/client';
import { useApi } from '../hooks/useApi';
import { useDeviceAdmission, type DeviceAdmissionController } from '../hooks/useDeviceAdmission';
import { usePeersOverview } from '../hooks/usePeersOverview';
import { useI18n, type MessageParams } from '../i18n';
import { tAgents, type AgentsMessageKey } from '../i18n/agents';
import { InfoTip } from './InfoTip';
import { useConfirm } from './Modal';

export function DeviceRevocationCard({ admission: shared }: { admission?: DeviceAdmissionController } = {}) {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const own = useDeviceAdmission(shared === undefined);
  const admission = shared ?? own;
  const peers = usePeersOverview();
  const statusQuery = useApi(() => fetchStatus());
  const [confirm, confirmDialog] = useConfirm();
  const [target, setTarget] = useState('');
  const [localError, setLocalError] = useState<string | null>(null);

  const info = admission.revocations;
  const isIssuer = info?.isIssuer ?? false;
  const canRevoke = admission.canWrite && isIssuer && !admission.pending;
  const revoked = useMemo(() => new Set(info?.revoked ?? []), [info?.revoked]);
  const candidates = useMemo(() => {
    const local = statusQuery.data?.nodeId ?? peers.localPeer?.nodeId;
    return peers.peers.filter((peer) => peer.nodeId !== local && !revoked.has(peer.nodeId));
  }, [peers.peers, peers.localPeer, statusQuery.data?.nodeId, revoked]);

  useEffect(() => {
    // 目标对端下线/被移出网络/已吊销时清理失效选择。
    if (target && !candidates.some((peer) => peer.nodeId === target)) {
      setTarget('');
    }
  }, [target, candidates]);

  async function submit() {
    const nodeId = target.trim();
    if (!nodeId) {
      setLocalError(ta('deviceRevoke.invalidTarget'));
      return;
    }
    if (!candidates.some((peer) => peer.nodeId === nodeId)) {
      setLocalError(ta('deviceRevoke.invalidTarget'));
      return;
    }
    setLocalError(null);
    const targetPeer = candidates.find((peer) => peer.nodeId === nodeId);
    const targetName = targetPeer ? (targetPeer.alias || targetPeer.hostname || targetPeer.nodeId) : nodeId;
    const ok = await confirm({
      title: locale === 'zh-CN' ? `确认吊销设备「${targetName}」？` : `Revoke device "${targetName}"?`,
      message: `${ta('deviceRevoke.confirmMessage')}\nNodeId: ${nodeId}`,
      detail: ta('deviceRevoke.confirmDetail'),
      confirmText: ta('deviceRevoke.confirmText'),
      tone: 'danger',
    });
    if (!ok) return;
    if (await admission.revoke(nodeId)) {
      setTarget('');
    }
  }

  return (
    <section className="space-y-3 rounded-lg border border-slate-800 bg-slate-950/40 p-3">
      <header className="flex flex-wrap items-center gap-2">
        <ShieldBan className="h-4 w-4 text-rose-300" />
        <h3 className="text-sm font-medium text-slate-100">{ta('deviceRevoke.title')}</h3>
        <InfoTip text={ta('deviceRevoke.infoTip')} />
      </header>

      <dl className="grid grid-cols-1 gap-1 text-[11px] text-slate-400 sm:grid-cols-2">
        <div>
          <dt className="inline text-slate-500">{ta('deviceRevoke.versionLabel')}</dt>
          <dd className="inline font-mono text-slate-200">{info?.version ?? '—'}</dd>
        </div>
        <div>
          <dt className="inline text-slate-500">{ta('deviceRevoke.roleLabel')}</dt>
          <dd className="inline text-slate-200">{isIssuer ? ta('deviceRevoke.roleIssuer') : ta('deviceRevoke.roleMember')}</dd>
        </div>
        <div className="sm:col-span-2">
          <dt className="inline text-slate-500">{ta('deviceRevoke.pubkeyLabel')}</dt>
          <dd className="inline break-all font-mono text-slate-300">
            {info?.issuerPubkey ?? '—'}
          </dd>
        </div>
      </dl>

      {info && info.revoked.length > 0 ? (
        <div>
          <p className="text-[11px] text-slate-400">{ta('deviceRevoke.listHeading', { count: info.revoked.length })}</p>
          <ul className="mt-1 space-y-1">
            {info.revoked.map((id) => (
              <li
                key={id}
                className="rounded border border-rose-500/20 bg-rose-500/5 px-2 py-1 font-mono text-[11px] text-rose-200"
              >
                {id}
              </li>
            ))}
          </ul>
        </div>
      ) : (
        <p className="rounded border border-dashed border-slate-800 px-3 py-2 text-center text-[11px] text-slate-500">
          {ta('deviceRevoke.empty')}
        </p>
      )}

      <div className="flex flex-wrap items-end gap-2">
        <label className="min-w-0 flex-1">
          <span className="text-[10px] uppercase tracking-wider text-slate-500">{ta('deviceRevoke.selectLabel')}</span>
          <select
            value={target}
            onChange={(event) => {
              setTarget(event.target.value);
              setLocalError(null);
            }}
            aria-label={ta('deviceRevoke.selectAria')}
            disabled={!canRevoke || candidates.length === 0}
            className="mt-1 w-full rounded-lg border border-slate-800 bg-slate-950/70 px-2.5 py-2 font-mono text-xs text-slate-200 disabled:cursor-not-allowed disabled:opacity-60"
          >
            <option value="">—</option>
            {candidates.map((peer) => (
              <option key={peer.nodeId} value={peer.nodeId}>
                {peer.alias || peer.hostname || peer.nodeId} · {peer.nodeId}
              </option>
            ))}
          </select>
        </label>
        <button
          type="button"
          onClick={() => void peers.query.reload()}
          disabled={peers.query.loading}
          className="inline-flex items-center gap-1 rounded-lg border border-slate-700 px-2.5 py-2 text-xs text-slate-300 hover:border-cyan-500/50 disabled:opacity-60"
        >
          <RefreshCw aria-hidden="true" className="h-3.5 w-3.5" />
          {ta('deviceRevoke.reload')}
        </button>
        <button
          type="button"
          onClick={() => void submit()}
          disabled={!canRevoke}
          title={
            !admission.canWrite
              ? ta('deviceRevoke.noCapTitle')
              : !isIssuer
                ? ta('deviceRevoke.notIssuerTitle')
                : undefined
          }
          className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-medium ${
            canRevoke
              ? 'border-rose-500/40 bg-rose-500/10 text-rose-100 hover:bg-rose-500/20'
              : 'cursor-not-allowed border-slate-700 bg-slate-900 text-slate-500 opacity-60'
          }`}
        >
          <ShieldBan className="h-3.5 w-3.5" />
          {admission.pending ? ta('deviceRevoke.busy') : ta('deviceRevoke.confirmText')}
        </button>
      </div>

      {candidates.length === 0 ? (
        <p className="text-[11px] text-slate-500">{ta('deviceRevoke.noCandidates')}</p>
      ) : null}

      {!isIssuer && info ? (
        <p className="text-[11px] text-slate-500">
          {ta('deviceRevoke.memberNote')}
        </p>
      ) : null}

      {localError || admission.error || admission.notice ? (
        <p
          className={`rounded-lg border px-2.5 py-1.5 text-[11px] ${
            localError || admission.error
              ? 'border-rose-500/30 bg-rose-500/5 text-rose-200'
              : 'border-emerald-500/30 bg-emerald-500/5 text-emerald-200'
          }`}
        >
          {localError ?? admission.error ?? admission.notice}
        </p>
      ) : null}

      {confirmDialog}
    </section>
  );
}
