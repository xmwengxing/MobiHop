/**
 * Phase C：传输策略卡片（`/api/v1/transport/policy`）。
 *
 * 纪律：
 * - **显示实测**：每个邻居的档位、切换原因、丢包 / RTT / 样本数都来自后端；
 *   没有样本时显示「无样本」，不补 0。
 * - **阈值不是承诺**：卡片上常驻口径声明，调过参就必须标出「已自定义」与代次。
 * - **调参有护栏**：非法值由后端 400 拒绝，这里原样展示原因；保存成功后强制
 *   刷新（节点会进入一轮冷却）。
 */

import { useCallback, useEffect, useRef, useState } from 'react';
import { Activity, RefreshCw, RotateCcw, Route as RouteIcon, Save, Waypoints } from 'lucide-react';
import { ApiError, fetchTransportPolicy, updateTransportPolicy } from '../api/client';
import type {
  PathDecision,
  PathEvidence,
  TransportPolicySnapshot,
  TransportSwitch,
  TransportThresholds,
} from '../api/types';
import { useCapabilities } from '../hooks/useCapabilities';
import { useLiveRefresh } from '../hooks/useLiveRefresh';
import { useUnsavedChanges } from '../hooks/useUnsavedChanges';
import { useVisibilityRefresh } from '../hooks/useVisibilityRefresh';
import { useConfirm } from './Modal';
import { Section } from './Section';
import { formatDateTime as coreFormatDateTime, formatTime as coreFormatTime, useI18n, type Locale } from '../i18n';
import { tNet, type NetworkKey } from '../i18n/network.ts';

const FIELDS: Array<{
  key: keyof TransportThresholds;
  labelKey: NetworkKey;
  hintKey: NetworkKey;
  percent?: boolean;
  step?: number;
}> = [
  { key: 'lossBad', labelKey: 'net.transport.field.lossBad.label', hintKey: 'net.transport.field.lossBad.hint', percent: true, step: 1 },
  { key: 'rttBadMs', labelKey: 'net.transport.field.rttBadMs.label', hintKey: 'net.transport.field.rttBadMs.hint', step: 10 },
  { key: 'lossGood', labelKey: 'net.transport.field.lossGood.label', hintKey: 'net.transport.field.lossGood.hint', percent: true, step: 1 },
  { key: 'rttGoodMs', labelKey: 'net.transport.field.rttGoodMs.label', hintKey: 'net.transport.field.rttGoodMs.hint', step: 10 },
  { key: 'consecutiveBad', labelKey: 'net.transport.field.consecutiveBad.label', hintKey: 'net.transport.field.consecutiveBad.hint' },
  { key: 'consecutiveGood', labelKey: 'net.transport.field.consecutiveGood.label', hintKey: 'net.transport.field.consecutiveGood.hint' },
  { key: 'cooldownTicks', labelKey: 'net.transport.field.cooldownTicks.label', hintKey: 'net.transport.field.cooldownTicks.hint' },
];

/** 把阈值格式化成输入框里的字符串（百分比按 0-100 展示）。 */
function toInput(value: number, percent?: boolean): string {
  if (percent) return String(Math.round(value * 1000) / 10);
  return String(value);
}

/** 输入框 → 阈值数值（非法字符串返回 NaN，由前端拦截一次）。 */
function fromInput(raw: string, percent?: boolean): number {
  if (!raw.trim()) return NaN;
  const n = Number(raw);
  if (!Number.isFinite(n)) return NaN;
  return percent ? n / 100 : n;
}

function transportBadge(transport: string, locale: Locale, unknownLabel: string): { label: string; className: string } {
  if (transport === 'wss') {
    return { label: tNet('net.transport.badge.wss', undefined, locale), className: 'border-amber-500/40 bg-amber-500/10 text-amber-200' };
  }
  if (transport === 'udp') {
    return { label: tNet('net.transport.badge.udp', undefined, locale), className: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200' };
  }
  return { label: transport || unknownLabel, className: 'border-slate-700 bg-slate-800/60 text-slate-300' };
}

function formatTime(ms: number | null, locale: Locale): string {
  return coreFormatTime(ms, undefined, locale);
}

/** 历史记录带日期：只给时分秒时，跨天会看不出先后。 */
function formatDateTime(ms: number | null, locale: Locale): string {
  return coreFormatDateTime(ms, undefined, locale);
}

const SWITCH_CODE_KEYS: Record<string, NetworkKey> = {
  policy_degrade: 'net.transport.sw.policy_degrade',
  policy_recover: 'net.transport.sw.policy_recover',
  link_rebuild: 'net.transport.sw.link_rebuild',
  link_initial: 'net.transport.sw.link_initial',
  wss_adopted: 'net.transport.sw.wss_adopted',
  udp_restored: 'net.transport.sw.udp_restored',
};

const PATH_CODE_KEYS: Record<string, NetworkKey> = {
  direct_link_lost: 'net.transport.path.direct_link_lost',
  direct_egress_fallback: 'net.transport.path.direct_egress_fallback',
  punch_upgrade: 'net.transport.path.punch_upgrade',
};

/** 切换证据一行化：只展示后端给的字段，不在这里推断原因。 */
function switchEvidence(sw: TransportSwitch, locale: Locale): string {
  const parts: string[] = [];
  if (sw.samples > 0 && sw.loss !== null) {
    parts.push(tNet('net.transport.ev.lossSamples', { loss: (sw.loss * 100).toFixed(1), samples: sw.samples }, locale));
  } else {
    parts.push(tNet('net.transport.ev.noSamples', undefined, locale));
  }
  if (sw.rttMs !== null) parts.push(`RTT ${sw.rttMs} ms`);
  parts.push(tNet('net.transport.ev.windows', { bad: sw.badWindows, good: sw.goodWindows }, locale));
  parts.push(tNet('net.transport.ev.thresholds', { loss: Math.round(sw.thresholds.lossBad * 100), rtt: sw.thresholds.rttBadMs }, locale));
  if (sw.elapsedMs !== null) parts.push(tNet('net.transport.ev.elapsed', { ms: sw.elapsedMs }, locale));
  parts.push(tNet('net.transport.ev.generation', { gen: sw.generation }, locale));
  return parts.join(' · ');
}

function yesNo(value: boolean | null, yes: string, no: string, unknown: string): string {
  return value === null ? unknown : value ? yes : no;
}

function pathEvidence(ev: PathEvidence, locale: Locale, yes: string, no: string, unknown: string): string {
  const parts: string[] = [];
  if (ev.relay) parts.push(tNet('net.transport.pathEv.relay', { value: ev.relay }, locale));
  if (ev.candidate) parts.push(tNet('net.transport.pathEv.candidate', { value: ev.candidate }, locale));
  if (ev.addr) parts.push(tNet('net.transport.pathEv.addr', { value: ev.addr }, locale));
  if (ev.dualEntry !== null) parts.push(tNet('net.transport.pathEv.dualEntry', { value: yesNo(ev.dualEntry, yes, no, unknown) }, locale));
  if (ev.hasDescriptor !== null) parts.push(tNet('net.transport.pathEv.hasDescriptor', { value: yesNo(ev.hasDescriptor, yes, no, unknown) }, locale));
  if (ev.configuredPeer !== null) parts.push(tNet('net.transport.pathEv.configuredPeer', { value: yesNo(ev.configuredPeer, yes, no, unknown) }, locale));
  return parts.length > 0 ? parts.join(' · ') : tNet('net.transport.pathEv.none', undefined, locale);
}

export function TransportPolicyCard({ active }: { active: boolean }) {
  const { locale, t } = useI18n();
  const tn = (key: NetworkKey, params?: Record<string, string | number>) => tNet(key, params, locale);
  const caps = useCapabilities();
  const [confirm, confirmDialog] = useConfirm();
  const [snapshot, setSnapshot] = useState<TransportPolicySnapshot | null>(null);
  const [draft, setDraft] = useState<{ generation: number; values: Record<string, string> } | null>(null);
  const [busy, setBusy] = useState(false);
  const [readError, setReadError] = useState<string | null>(null);
  const [writeError, setWriteError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const request = useRef(0);
  const saving = useRef(false);
  const values = draft?.values ?? (snapshot ? Object.fromEntries(FIELDS.map((field) => [field.key, toInput(snapshot.thresholds[field.key], field.percent)])) : {});
  const changedElsewhere = !!draft && !!snapshot && draft.generation !== snapshot.generation;
  const canWrite = !!snapshot && !readError && caps.canWrite('transport.policy.write');
  useUnsavedChanges(!!draft || busy);

  const load = useCallback(async () => {
    if (saving.current) return;
    const id = ++request.current;
    try {
      const next = await fetchTransportPolicy();
      if (id !== request.current) return;
      setSnapshot(next);
      setReadError(null);
    } catch (e) {
      if (id === request.current) setReadError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    if (!active) return;
    void load();
    const timer = window.setInterval(() => { if (!document.hidden) void load(); }, 5000);
    return () => { request.current += 1; window.clearInterval(timer); };
  }, [active, load]);

  // 页面隐藏期间轮询停摆，回到可见时补拉一次（否则显示的是隐藏前的旧阈值）。
  useVisibilityRefresh(() => { void load(); }, active);
  // 其它窗口写完阈值 / 用户手动刷新时，本窗口同步一次（策略代次变化要立刻可见）。
  useLiveRefresh(() => { void load(); }, active);

  async function save(reset: boolean) {
      if (!canWrite || saving.current || changedElsewhere || (!reset && !draft)) return;
      if (!(await confirm({ title: reset ? tn('net.transport.confirmResetTitle') : tn('net.transport.confirmApplyTitle'), message: tn('net.transport.confirmMsg'), confirmText: reset ? tn('net.transport.confirmResetBtn') : tn('net.transport.confirmApplyBtn') }))) return;
      saving.current = true;
      request.current += 1;
      setBusy(true);
      setNotice(null);
      setWriteError(null);
      try {
        const latest = await fetchTransportPolicy();
        if (latest.generation !== (draft?.generation ?? snapshot.generation)) {
          setSnapshot(latest);
          throw new Error(tn('net.transport.genChangedErr'));
        }
        if (reset) {
          const next = await updateTransportPolicy({ reset: true });
          setSnapshot(next);
          setNotice(tn('net.transport.resetDone', { gen: next.generation }));
        } else {
          const thresholds = Object.fromEntries(
            FIELDS.map((field) => [field.key, fromInput(values[field.key] ?? '', field.percent)]),
          ) as unknown as TransportThresholds;
          if (Object.values(thresholds).some((v) => Number.isNaN(v))) {
            throw new Error(tn('net.transport.nanErr'));
          }
          const next = await updateTransportPolicy({ thresholds });
          setSnapshot(next);
          setNotice(tn('net.transport.savedDone', { gen: next.generation }));
        }
        setDraft(null);
        setReadError(null);
      } catch (e) {
        // 后端 400 带原因，原样展示（不做本地猜测）。
        setWriteError(e instanceof ApiError ? e.message : e instanceof Error ? e.message : String(e));
      } finally {
        saving.current = false;
        setBusy(false);
      }
  }

  return (
    <Section
      title={tn('net.transport.title')}
      description={tn('net.transport.desc')}
      icon={<Waypoints className="h-4 w-4" />}
      actions={
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => void load()}
            className="inline-flex items-center gap-1 rounded-md border border-slate-800 px-2 py-1 text-[11px] text-slate-400 hover:border-slate-600"
          >
            <RefreshCw aria-hidden="true" className="h-3 w-3" /> {t('common.refresh')}
          </button>
          <button
            type="button"
            onClick={() => void save(true)}
            disabled={!canWrite || busy || changedElsewhere}
            className="inline-flex items-center gap-1 rounded-md border border-slate-700 px-2 py-1 text-[11px] text-slate-300 hover:border-slate-500 disabled:opacity-40"
          >
            <RotateCcw aria-hidden="true" className="h-3 w-3" /> {tn('net.transport.confirmResetBtn')}
          </button>
        </div>
      }
    >
      {snapshot === null ? (
        <p className="text-[11px] text-slate-500">
          {readError ? tn('net.transport.readFailed', { error: readError }) : active ? tn('net.transport.loading') : tn('net.transport.notLoaded')}
        </p>
      ) : (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-2 text-[11px]">
            <span
              className={`rounded border px-1.5 py-0.5 ${
                snapshot.defaults
                  ? 'border-slate-700 bg-slate-800/60 text-slate-300'
                  : 'border-amber-500/40 bg-amber-500/10 text-amber-200'
              }`}
            >
              {snapshot.defaults ? tn('net.transport.isDefault') : tn('net.transport.isCustom')}
            </span>
            <span className="text-slate-500">
              {tn('net.transport.meta', { interval: snapshot.observeIntervalMs, gen: snapshot.generation })}
            </span>
            <span className="text-slate-600">{snapshot.note}</span>
          </div>

          <div className="overflow-x-auto" tabIndex={0} role="region" aria-label={tn('net.transport.tableRegion')}>
            <table className="w-full min-w-[720px] text-left text-[11px]">
              <thead className="text-[10px] uppercase tracking-wider text-slate-500">
                <tr>
                  <th className="py-1 pr-3 font-medium">{tn('net.transport.col.peer')}</th>
                  <th className="py-1 pr-3 font-medium">{tn('net.transport.col.tier')}</th>
                  <th className="py-1 pr-3 font-medium">{tn('net.transport.col.switch')}</th>
                  <th className="py-1 pr-3 font-medium">{tn('net.transport.col.loss')}</th>
                  <th className="py-1 pr-3 font-medium">{tn('net.transport.col.rtt')}</th>
                  <th className="py-1 pr-3 font-medium">{tn('net.transport.col.progress')}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {snapshot.peers.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="py-3 text-slate-500">
                      {tn('net.transport.emptyPeers')}
                    </td>
                  </tr>
                ) : (
                  snapshot.peers.map((peer) => {
                    const badge = transportBadge(peer.transport, locale, t('common.unknown'));
                    const last = peer.lastSwitch;
                    return (
                      <tr key={peer.peer} className="align-top">
                        <td className="py-2 pr-3 font-mono text-slate-300">{peer.peer}</td>
                        <td className="py-2 pr-3">
                          <div className="flex flex-wrap items-center gap-1">
                            <span className={`rounded border px-1.5 py-0.5 ${badge.className}`}>
                              {badge.label}
                            </span>
                            {peer.linkMissing ? (
                              <span className="rounded border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 text-[10px] text-amber-200">
                                {tn('net.transport.linkMissing')}
                              </span>
                            ) : null}
                          </div>
                          <div className="mt-1 text-[10px] text-slate-600">
                            {tn('net.transport.since', { time: formatTime(peer.sinceMs, locale) })}
                          </div>
                        </td>
                        <td className="py-2 pr-3">
                          {last ? (
                            <>
                              <div className="font-medium text-slate-300">
                                {SWITCH_CODE_KEYS[last.code] ? tn(SWITCH_CODE_KEYS[last.code]) : last.code}
                              </div>
                              <div className="text-[10px] text-slate-500">
                                {formatDateTime(last.atMs, locale)} · {last.from} → {last.to}
                              </div>
                              <div className="mt-0.5 text-slate-400">{last.detail}</div>
                              <div className="mt-0.5 text-[10px] leading-relaxed text-slate-500">
                                {switchEvidence(last, locale)}
                              </div>
                              {peer.switchHistory.length > 1 ? (
                                <details className="mt-1">
                                  <summary className="cursor-pointer text-[10px] text-cyan-300/80">
                                    {tn('net.transport.historySummary', { count: peer.switchHistory.length })}
                                  </summary>
                                  <ul className="mt-1 space-y-1">
                                    {peer.switchHistory.slice(1).map((sw) => (
                                      <li
                                        key={`${sw.atMs}-${sw.code}`}
                                        className="rounded border border-slate-800 bg-slate-950/40 px-1.5 py-1"
                                      >
                                        <div className="text-slate-400">
                                          {formatDateTime(sw.atMs, locale)} · {SWITCH_CODE_KEYS[sw.code] ? tn(SWITCH_CODE_KEYS[sw.code]) : sw.code}
                                        </div>
                                        <div className="text-[10px] text-slate-500">
                                          {sw.detail} · {switchEvidence(sw, locale)}
                                        </div>
                                      </li>
                                    ))}
                                  </ul>
                                </details>
                              ) : null}
                            </>
                          ) : (
                            <span className="text-slate-500">{peer.reason ?? tn('net.transport.noSwitchYet')}</span>
                          )}
                          {peer.lastError ? (
                            <p className="mt-1 text-[10px] text-amber-300">
                              {tn('net.transport.lastError', { error: peer.lastError, time: formatDateTime(peer.lastErrorAtMs, locale) })}
                            </p>
                          ) : null}
                        </td>
                        <td className="py-2 pr-3 font-mono text-slate-300">
                          {peer.loss === null ? (
                            <span className="text-slate-600">{tn('net.transport.noSample')}</span>
                          ) : (
                            <>
                              {(peer.loss * 100).toFixed(1)}%
                              <span className="ml-1 text-slate-600">/{peer.samples}</span>
                            </>
                          )}
                        </td>
                        <td className="py-2 pr-3 font-mono text-slate-300">
                          {peer.rttMs === null ? (
                            <span className="text-slate-600">{tn('net.transport.noSample')}</span>
                          ) : (
                            `${peer.rttMs} ms`
                          )}
                        </td>
                        <td className="py-2 pr-3 text-slate-400">
                          {tn('net.transport.progress', { bad: peer.badWindows, good: peer.goodWindows })}
                          {peer.cooldownTicks > 0 ? (
                            <span className="ml-1 text-slate-600">{tn('net.transport.cooldown', { ticks: peer.cooldownTicks })}</span>
                          ) : null}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>

          <div>
            <h4 className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-300">
              <RouteIcon aria-hidden="true" className="h-3.5 w-3.5" /> {tn('net.transport.pathTitle')}
            </h4>
            <p className="mt-1 text-[10px] leading-relaxed text-slate-500">
              {tn('net.transport.pathDesc')}
            </p>
            {snapshot.pathDecisions.length === 0 ? (
              <p className="mt-2 rounded border border-dashed border-slate-800 px-2 py-2 text-[11px] text-slate-500">
                {tn('net.transport.emptyPaths')}
              </p>
            ) : (
              <ul className="mt-2 max-h-80 space-y-1.5 overflow-y-auto pr-1">
                {snapshot.pathDecisions.map((decision: PathDecision) => (
                  <li
                    key={`${decision.atMs}-${decision.peer}-${decision.code}`}
                    className="rounded border border-slate-800 bg-slate-950/40 px-2 py-1.5"
                  >
                    <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                      <span className="rounded border border-cyan-500/30 bg-cyan-500/10 px-1.5 py-0.5 text-[10px] text-cyan-200">
                        {PATH_CODE_KEYS[decision.code] ? tn(PATH_CODE_KEYS[decision.code]) : decision.code}
                      </span>
                      <span className="font-mono text-slate-400">{decision.peer}</span>
                      <span className="text-slate-600">{formatDateTime(decision.atMs, locale)}</span>
                    </div>
                    <div className="mt-0.5 break-all text-slate-400">{decision.detail}</div>
                    <div className="mt-0.5 break-all text-[10px] leading-relaxed text-slate-500">
                      {pathEvidence(decision.evidence, locale, t('common.yes'), t('common.no'), t('common.unknown'))}
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div>
            <h4 className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-300">
              <Activity aria-hidden="true" className="h-3.5 w-3.5" /> {tn('net.transport.tuneTitle')}
            </h4>
            <p className="mt-1 text-[10px] leading-relaxed text-slate-500">
              {tn('net.transport.tuneDesc')}
            </p>
            <div className="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4">
              {FIELDS.map((field) => (
                <label key={field.key} className="block">
                  <span className="text-[10px] uppercase tracking-wider text-slate-500">
                    {tn(field.labelKey)}
                    {field.percent ? tn('net.transport.percentSuffix') : ''}
                  </span>
                  <input
                    type="number"
                    step={field.step ?? 1}
                    value={values[field.key] ?? ''}
                    disabled={!canWrite || busy}
                    onChange={(event) => setDraft({ generation: draft?.generation ?? snapshot.generation, values: { ...values, [field.key]: event.target.value } })}
                    title={tn(field.hintKey)}
                    className="mt-0.5 w-full rounded-md border border-slate-800 bg-slate-950 px-2 py-1 font-mono text-xs text-slate-200 focus:border-cyan-500/50 focus:outline-none"
                  />
                </label>
              ))}
            </div>
            {changedElsewhere ? <p role="alert" className="mt-2 text-xs text-amber-200">{tn('net.transport.draftConflict')}</p> : null}
            <div className="mt-2 flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => void save(false)}
                disabled={!canWrite || busy || !draft || changedElsewhere}
                className="inline-flex items-center gap-1 rounded-md border border-cyan-500/40 bg-cyan-500/10 px-2.5 py-1 text-[11px] text-cyan-200 hover:bg-cyan-500/20 disabled:opacity-40"
              >
                <Save aria-hidden="true" className="h-3 w-3" /> {tn('net.transport.saveBtn')}
              </button>
              {draft ? <button type="button" className="console-button" disabled={busy} onClick={() => { setDraft(null); setWriteError(null); }}>{tn('net.transport.discardBtn')}</button> : null}
            </div>
            {notice ? <p role="status" className="text-xs text-emerald-300">{notice}</p> : null}
            {readError ? <p role="alert" className="text-xs text-amber-200">{tn('net.transport.staleSnapshot', { error: readError })}</p> : null}
            {writeError ? <p role="alert" className="text-xs text-amber-200">{writeError}</p> : null}
          </div>
        </div>
      )}
      {confirmDialog}
    </Section>
  );
}
