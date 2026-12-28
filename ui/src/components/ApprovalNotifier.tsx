/**
 * 全局审批通知（WS 触发刷新 + 定时轮询兜底 + 顶栏就地快捷审批）。
 *
 * 聚合两类待审批：
 * - 跨机智能体调用审批（`/api/v1/agent/approvals`，支持一次 / 15m / 30m / 2h 固定租约；严格零信任模式仅一次）；
 * - 手动入网审批（`/api/v1/node/devices/approvals`，按项目约定写入口只在完整 WebUI 开放，
 *   `/gui` 角标同样计数并在就地弹层提示去完整控制台处理）。
 */

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ShieldAlert } from 'lucide-react';
import {
  approveDevice,
  decideApproval,
  fetchApprovals,
  fetchDeviceApprovals,
  fetchTrust,
  rejectDevice,
} from '../api/client';
import { subscribeRefresh } from '../api/fallback';
import { isNodeRestarting } from '../api/nodeRestart';
import type { ApprovalInfo, ApprovalList, WsApprovalEvent } from '../api/types';
import { useCapabilities } from '../hooks/useCapabilities';
import { useNodeRestarting } from '../hooks/useNodeRestarting';
import { useI18n, type MessageParams } from '../i18n';
import { tAgents, type AgentsMessageKey } from '../i18n/agents';
import { SurfaceLink } from './SurfaceLink';

const POLL_MS = 4_000;

const LEASE_15_MS = 15 * 60 * 1000;
const LEASE_30_MS = 30 * 60 * 1000;
const LEASE_2H_MS = 2 * 60 * 60 * 1000;

export type ApprovalInboxKind = 'policy' | 'device';

export interface ApprovalInboxItem {
  id: string;
  kind: ApprovalInboxKind;
  target: string;
  action: string;
  callerAgent: string;
  callerDevice: string;
  reason?: string | null;
  identityPubkey?: string;
}

function messageOf(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

export function useApprovalInbox(wsApprovals: Pick<WsApprovalEvent, 'requestId' | 'atMs' | 'state'>[]) {
  const caps = useCapabilities();
  const canWrite = caps.canWrite('agent.approvals');
  const canApproveDevice = caps.canWrite('device.approval');
  const [data, setData] = useState<ApprovalList | null>(null);
  const [deviceInfo, setDeviceInfo] = useState<ApprovalInfo | null>(null);
  const [trustMode, setTrustMode] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const nodeRestarting = useNodeRestarting();
  const requestSeq = useRef(0);
  const busyRef = useRef<string | null>(null);

  const reload = useCallback(async () => {
    // 节点重启窗口里控制面短暂不可达：不拉取、不清空已展示的审批、
    // 也不把读取失败塞进 error（否则右下角会弹出「审批」错误卡片）。
    if (isNodeRestarting()) return;
    const seq = ++requestSeq.current;
    const [policyRes, deviceRes, trustRes] = await Promise.allSettled([
      fetchApprovals(50),
      fetchDeviceApprovals(),
      fetchTrust(),
    ]);
    // 只采纳最后一次发起的拉取结果，避免慢轮询覆盖 decide 后的新快照。
    if (seq !== requestSeq.current) return;
    if (isNodeRestarting()) return;
    const failures: string[] = [];
    if (policyRes.status === 'fulfilled') setData(policyRes.value);
    else failures.push(messageOf(policyRes.reason));
    if (deviceRes.status === 'fulfilled') setDeviceInfo(deviceRes.value);
    else failures.push(messageOf(deviceRes.reason));
    if (trustRes.status === 'fulfilled') setTrustMode(trustRes.value.mode);
    setError(failures.length > 0 ? failures.join('；') : null);
  }, []);

  // 重启开始后立即撤掉残留的审批读取错误，避免继续显示红色提示。
  useEffect(() => {
    if (nodeRestarting) setError(null);
  }, [nodeRestarting]);

  const latestWsKey = wsApprovals[0]
    ? `${wsApprovals[0].requestId}:${wsApprovals[0].atMs}:${wsApprovals[0].state}`
    : '';
  useEffect(() => {
    void reload();
    const timer = window.setInterval(() => {
      if (!document.hidden) void reload();
    }, POLL_MS);
    const onVisibility = () => {
      if (!document.hidden) void reload();
    };
    document.addEventListener('visibilitychange', onVisibility);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [reload, latestWsKey]);

  // Token 保存或跨窗口写入广播后立刻重拉，不等待下一个 4s 轮询周期。
  useEffect(() => subscribeRefresh(() => {
    void reload();
  }), [reload]);

  const decide = useCallback(
    async (
      id: string,
      approve: boolean,
      leaseMs?: number,
      kind: ApprovalInboxKind = 'policy',
    ): Promise<boolean> => {
      const allowed = kind === 'device' ? canApproveDevice : canWrite;
      if (!allowed || busyRef.current) return false;
      busyRef.current = id;
      setBusyId(id);
      setError(null);
      try {
        if (kind === 'device') {
          if (approve) {
            const identityPubkey = deviceInfo?.entries.find((entry) => entry.nodeId === id)?.identityPubkey;
            if (!identityPubkey) throw new Error('缺少设备身份公钥，无法签发入网凭据');
            await approveDevice(id, identityPubkey);
          } else {
            await rejectDevice(id);
          }
        } else {
          await decideApproval(id, approve, 'global-console', leaseMs);
        }
        // 先从本地视图移除已处理项保证“批完即消失”，再拉取权威快照校准。
        if (kind === 'device') {
          setDeviceInfo((prev) => prev
            ? { ...prev, entries: prev.entries.filter((entry) => entry.nodeId !== id), pending: prev.entries.filter((entry) => entry.nodeId !== id && entry.state === 'pending').length }
            : prev);
        } else {
          setData((prev) => prev
            ? { ...prev, approvals: prev.approvals.filter((item) => item.id !== id), pending: Math.max(0, prev.pending - 1) }
            : prev);
        }
        await reload();
        return true;
      } catch (e) {
        setError(messageOf(e));
        await reload();
        return false;
      } finally {
        busyRef.current = null;
        setBusyId(null);
      }
    },
    [canApproveDevice, canWrite, deviceInfo, reload],
  );

  const pending = useMemo<ApprovalInboxItem[]>(() => {
    const policyItems = (data?.approvals ?? [])
      .filter((item) => item.state === 'pending')
      .map((item) => ({
        id: item.id,
        kind: 'policy' as const,
        target: item.target,
        action: item.action,
        callerAgent: item.callerAgent,
        callerDevice: item.callerDevice,
        reason: item.reason ?? null,
      }));
    const deviceItems = (deviceInfo?.entries ?? [])
      .filter((entry) => entry.state === 'pending')
      .map((entry) => ({
        id: entry.nodeId,
        kind: 'device' as const,
        target: entry.nodeId,
        action: 'admission',
        callerAgent: entry.note || 'device',
        callerDevice: entry.nodeId,
        reason: entry.note ?? null,
        identityPubkey: entry.identityPubkey,
      }));
    return [...policyItems, ...deviceItems];
  }, [data, deviceInfo]);
  const leases = data?.leases ?? [];
  const strictOnceOnly = trustMode === 'strict_zero_trust';

  return { data, pending, leases, error, busyId, canWrite, canApproveDevice, strictOnceOnly, reload, decide };
}

export type ApprovalInbox = ReturnType<typeof useApprovalInbox>;

type ApprovalTa = (key: AgentsMessageKey, params?: MessageParams) => string;

function ItemDetail({ item, ta }: { item: ApprovalInboxItem; ta: ApprovalTa }) {
  return (
    <dl className="mt-1 space-y-0.5 text-[11px] text-slate-400">
      <div className="flex flex-wrap items-center gap-1.5">
        <span className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 text-[10px] text-slate-300">
          {item.kind === 'device' ? ta('notifier.deviceKind') : ta('notifier.policyKind')}
        </span>
      </div>
      <div>
        <dt className="inline text-slate-500">{ta('notifier.target')}: </dt>
        <dd className="inline break-all text-slate-200">{item.target}</dd>
      </div>
      {item.kind !== 'device' ? (
        <>
          <div>
            <dt className="inline text-slate-500">{ta('notifier.caller')}: </dt>
            <dd className="inline break-all text-slate-300">
              {item.callerAgent} @ {item.callerDevice}
            </dd>
          </div>
          <div className="text-slate-500">
            {item.action}
            {item.reason ? ` · ${item.reason}` : ''}
          </div>
        </>
      ) : (
        <div className="text-slate-500">{ta('notifier.deviceNote')}</div>
      )}
    </dl>
  );
}

function ItemActions({
  item,
  inbox,
  surface,
  ta,
  compact,
}: {
  item: ApprovalInboxItem;
  inbox: ApprovalInbox;
  surface: 'webui' | 'gui';
  ta: ApprovalTa;
  compact?: boolean;
}) {
  const busy = inbox.busyId !== null;
  const canDecide = item.kind === 'device'
    ? inbox.canApproveDevice && surface === 'webui'
    : inbox.canWrite;
  const disabled = !canDecide || busy;

  if (item.kind === 'device' && (surface !== 'webui' || !inbox.canApproveDevice)) {
    return (
      <div className="mt-2 flex flex-wrap items-center gap-2 text-[11px]">
        {surface !== 'webui' ? (
          <SurfaceLink surface="webui" to="security-access" className="console-link">
            {ta('notifier.deviceGoWebui')}
          </SurfaceLink>
        ) : (
          <span className="text-slate-500">{ta('notifier.deviceNote')}</span>
        )}
      </div>
    );
  }

  const btnBase = 'rounded-md border px-2 py-1 text-[11px] disabled:cursor-not-allowed disabled:opacity-50';
  return (
    <div className="mt-2 flex flex-wrap items-center gap-1.5">
      <button
        type="button"
        disabled={disabled}
        onClick={() => void inbox.decide(item.id, true, undefined, item.kind)}
        className={`${btnBase} border-emerald-500/40 bg-emerald-500/10 text-emerald-200 hover:bg-emerald-500/20`}
      >
        {busy ? ta('notifier.busy') : ta('notifier.once')}
      </button>
      {item.kind === 'policy' && !inbox.strictOnceOnly ? (
        <>
          <button
            type="button"
            disabled={disabled}
            onClick={() => void inbox.decide(item.id, true, LEASE_15_MS, item.kind)}
            className={`${btnBase} border-emerald-500/40 bg-emerald-500/10 text-emerald-200 hover:bg-emerald-500/20`}
          >
            {ta('notifier.lease15')}
          </button>
          <button
            type="button"
            disabled={disabled}
            onClick={() => void inbox.decide(item.id, true, LEASE_30_MS, item.kind)}
            className={`${btnBase} border-emerald-500/40 bg-emerald-500/10 text-emerald-200 hover:bg-emerald-500/20`}
          >
            {ta('notifier.lease30')}
          </button>
          {!compact ? (
            <button
              type="button"
              disabled={disabled}
              onClick={() => void inbox.decide(item.id, true, LEASE_2H_MS, item.kind)}
              className={`${btnBase} border-emerald-500/40 bg-emerald-500/10 text-emerald-200 hover:bg-emerald-500/20`}
            >
              {ta('notifier.lease2h')}
            </button>
          ) : null}
        </>
      ) : null}
      <button
        type="button"
        disabled={disabled}
        onClick={() => void inbox.decide(item.id, false, undefined, item.kind)}
        className={`${btnBase} border-rose-500/40 bg-rose-500/10 text-rose-200 hover:bg-rose-500/20`}
      >
        {ta('common.deny')}
      </button>
    </div>
  );
}

/** 顶栏铃铛点击打开的就地快捷审批列表（列出全部待审批项，无需跨页跳转）。 */
export function ApprovalQuickList({
  inbox,
  surface,
  onNavigate,
}: {
  inbox: ApprovalInbox;
  surface: 'webui' | 'gui';
  onNavigate?: () => void;
}) {
  const { locale } = useI18n();
  const ta: ApprovalTa = (key, params) => tAgents(key, params, locale);
  return (
    <div className="space-y-3">
      {inbox.error ? (
        <div role="alert" className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
          <p>{inbox.error}</p>
          <button type="button" className="console-link mt-1 text-xs" onClick={() => void inbox.reload()}>
            {ta('common.retry')}
          </button>
        </div>
      ) : null}
      {inbox.pending.length === 0 ? (
        <p className="text-sm text-slate-400">{ta('notifier.noPending')}</p>
      ) : (
        <ul className="space-y-2.5">
          {inbox.pending.map((item) => (
            <li key={`${item.kind}:${item.id}`} className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
              <ItemDetail item={item} ta={ta} />
              <ItemActions item={item} inbox={inbox} surface={surface} ta={ta} />
            </li>
          ))}
        </ul>
      )}
      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 pt-2 text-xs">
        {surface === 'webui' ? (
          <a href="#security-approvals" onClick={onNavigate} className="console-link">
            {ta('notifier.center')}
          </a>
        ) : (
          <SurfaceLink surface="webui" to="security-approvals" className="console-link">
            {ta('notifier.openFullCenter')}
          </SurfaceLink>
        )}
      </div>
    </div>
  );
}

export function ApprovalNotifier({
  inbox,
  surface,
}: {
  inbox: ApprovalInbox;
  surface: 'webui' | 'gui';
}) {
  const { locale } = useI18n();
  const ta: ApprovalTa = (key, params) => tAgents(key, params, locale);
  const restarting = useNodeRestarting();
  const [dismissed, setDismissed] = useState<string[]>([]);

  const visible = inbox.pending.filter((item) => !dismissed.includes(`${item.kind}:${item.id}`));
  useEffect(() => {
    // 已处理的 id 不再保留在 dismiss 列表，避免无限增长。
    setDismissed((prev) => prev.filter((key) => inbox.pending.some((item) => `${item.kind}:${item.id}` === key)));
  }, [inbox.pending]);

  // 没有真实待审批项时不展示通知卡片（读取失败只展示在审批中心，不再以
  // 「审批卡片」的形式在右下角弹出；节点重启期间更是不能弹）。
  if (visible.length === 0) return null;
  const head = visible[0];
  const showError = !restarting && Boolean(inbox.error);

  return (
    <aside
      role="alert"
      aria-live="polite"
      className={`fixed ${surface === 'gui' ? 'bottom-16 right-3 w-[min(360px,calc(100vw-1.5rem))]' : 'bottom-4 right-4 w-[min(380px,calc(100vw-2rem))]'} z-50 rounded-xl border border-amber-500/50 bg-slate-950/95 p-3 shadow-2xl backdrop-blur`}
    >
      <header className="flex items-center gap-2">
        <ShieldAlert aria-hidden="true" className="h-4 w-4 shrink-0 text-amber-300" />
        <strong className="text-xs text-amber-100">{ta('notifier.title')}</strong>
        <span className="rounded border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 text-[10px] text-amber-200">
          {ta('notifier.count', { count: inbox.pending.length })}
        </span>
      </header>
      {head ? (
        <>
          <ItemDetail item={head} ta={ta} />
          <ItemActions item={head} inbox={inbox} surface={surface} ta={ta} compact />
        </>
      ) : null}
      {showError ? <p className="mt-2 break-words text-[10px] text-rose-300">{inbox.error}</p> : null}
      <div className="mt-2 flex flex-wrap items-center gap-2 text-[11px]">
        {surface === 'webui' ? (
          <a
            href="#security-approvals"
            onClick={() => head && setDismissed((prev) => [...prev, `${head.kind}:${head.id}`])}
            className="console-link text-[11px]"
          >
            {ta('notifier.viewAll')}
          </a>
        ) : (
          <SurfaceLink surface="webui" to="security-approvals" className="console-link text-[11px]">
            {ta('notifier.openFullCenter')}
          </SurfaceLink>
        )}
        {head ? (
          <button
            type="button"
            onClick={() => setDismissed((prev) => [...prev, `${head.kind}:${head.id}`])}
            className="ml-auto text-[11px] text-slate-400 hover:text-slate-200"
          >
            {ta('notifier.dismiss')}
          </button>
        ) : null}
      </div>
    </aside>
  );
}
