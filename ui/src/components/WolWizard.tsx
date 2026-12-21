/**
 * `WolWizard` —— 目标设备（这台电脑）四步配置向导。
 *
 * 步骤：① 选择网卡 → ② 检测 WoL 能力并确认 BIOS / 电源 → ③ 选择同局域网辅助设备 →
 * ④ 允许远程开机并生成开机信息链接（只显示一次）。
 *
 * 纪律：
 * - 状态只来自真实探测；`unknown` 不算通过，必须用户明确勾选确认才可继续；
 * - 写操作全部走 `api/client.ts` 封装，不自行拼配置；
 * - 开机信息链接等同允许开机的权限，页面必须明确提示并支持复制。
 */

import { useEffect, useMemo, useState } from 'react';
import {
  createWolGrant,
  enableWolTarget,
  probeWol,
} from '../api/client';
import type {
  WolCheckState,
  WolGrantResponse,
  WolInterface,
  WolOverall,
  WolOverview,
  WolProbeResult,
} from '../api/types';
import { formatWolTime, maskMac, wolCheckLabel, wolOverallLabel } from '../api/wol';
import { usePeersOverview } from '../hooks/usePeersOverview';
import { CopyButton } from './CopyButton';
import { WolGuide } from './WolGuide';
import { useI18n } from '../i18n';
import { tNet, type NetworkKey } from '../i18n/network.ts';

const CHECK_TONE: Record<WolCheckState, string> = {
  enabled: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200',
  disabled: 'border-amber-500/40 bg-amber-500/10 text-amber-200',
  unsupported: 'border-rose-500/40 bg-rose-500/10 text-rose-200',
  unknown: 'border-slate-600 bg-slate-800/60 text-slate-300',
};

const OVERALL_TONE: Record<WolOverall, string> = {
  ready: CHECK_TONE.enabled,
  needs_attention: CHECK_TONE.disabled,
  unsupported: CHECK_TONE.unsupported,
  unknown: CHECK_TONE.unknown,
};

const STEP_KEYS: readonly NetworkKey[] = [
  'net.wol.wizard.step1',
  'net.wol.wizard.step2',
  'net.wol.wizard.step3',
  'net.wol.wizard.step4',
];

function errorText(error: unknown): string {
  if (error instanceof Error) return error.message;
  return String(error);
}

export function WolWizard({
  overview,
  onGrant,
  onDone,
}: {
  overview: WolOverview;
  onGrant: (grant: WolGrantResponse) => void;
  onDone: () => void;
}) {
  const { locale } = useI18n();
  const tn = (key: NetworkKey, params?: Record<string, string | number>) => tNet(key, params, locale);
  const { peers, localPeer } = usePeersOverview();
  const [step, setStep] = useState(1);
  const selectable = useMemo(
    () => overview.interfaces.filter((item) => Boolean(item.ipv4)),
    [overview.interfaces],
  );
  const [interfaceId, setInterfaceId] = useState(() => {
    const preferred = selectable.find((item) => item.wired && item.up) ?? selectable[0];
    return preferred?.id ?? '';
  });
  const [probe, setProbe] = useState<WolProbeResult | null>(null);
  const [probing, setProbing] = useState(false);
  const [probeError, setProbeError] = useState<string | null>(null);
  const [hardwareConfirmed, setHardwareConfirmed] = useState(false);
  const [helperId, setHelperId] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [grant, setGrant] = useState<WolGrantResponse | null>(null);

  const selected = selectable.find((item) => item.id === interfaceId) ?? null;
  const helpers = useMemo(
    () => peers.filter((peer) => peer.nodeId !== localPeer?.nodeId),
    [peers, localPeer?.nodeId],
  );
  const onlineHelpers = helpers.filter((peer) => peer.up);
  const effectiveHelperId = helperId || onlineHelpers[0]?.nodeId || '';
  const selectedHelper = helpers.find((peer) => peer.nodeId === effectiveHelperId) ?? null;

  async function runProbe(targetId: string) {
    if (!targetId) return;
    setProbing(true);
    setProbeError(null);
    try {
      const result = await probeWol(targetId);
      setProbe(result);
    } catch (err) {
      setProbe(null);
      setProbeError(errorText(err));
    } finally {
      setProbing(false);
    }
  }

  useEffect(() => {
    if (step === 2 && interfaceId && probe?.interfaceId !== interfaceId) {
      void runProbe(interfaceId);
    }
    // 仅在进入第 2 步或切换网卡时触发探测。
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [step, interfaceId]);

  async function submit() {
    if (!selected || !effectiveHelperId) return;
    setBusy(true);
    setError(null);
    try {
      await enableWolTarget({
        interfaceId: selected.id,
        helperNodeId: effectiveHelperId,
        hardwareConfirmed,
      });
      const created = await createWolGrant();
      setGrant(created);
      onGrant(created);
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  const probeReady = probe?.overall === 'ready';
  const canContinueFromProbe = probeReady || hardwareConfirmed;

  return <div className="space-y-3">
    <ol className="flex flex-wrap gap-1.5 text-xs" aria-label={tn('net.wol.wizard.stepsAria')}>
      {STEP_KEYS.map((key, index) => {
        const current = step === index + 1;
        return <li
          key={key}
          aria-current={current ? 'step' : undefined}
          className={`rounded-md border px-2 py-1 ${current ? 'border-cyan-500/50 bg-cyan-500/10 text-cyan-100' : 'border-slate-700 text-slate-400'}`}
        >
          {index + 1}. {tn(key)}
        </li>;
      })}
    </ol>

    {step === 1 ? <div className="space-y-2">
      <p className="text-sm text-slate-300">{tn('net.wol.wizard.selectNicPrompt')}</p>
      {selectable.length === 0 ? <p className="text-sm text-amber-200">{tn('net.wol.wizard.noIpv4Nic')}</p> : null}
      <div role="radiogroup" aria-label={tn('net.wol.wizard.selectNicAria')} className="space-y-1.5">
        {selectable.map((item) => <InterfaceOption
          key={item.id}
          item={item}
          checked={interfaceId === item.id}
          onSelect={() => setInterfaceId(item.id)}
          tn={tn}
        />)}
      </div>
      <div className="flex flex-wrap gap-2 pt-1">
        <button type="button" className="console-button console-primary" disabled={!selected} onClick={() => setStep(2)}>{tn('net.wol.wizard.nextProbe')}</button>
      </div>
    </div> : null}

    {step === 2 ? <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-sm text-slate-300">{tn('net.wol.wizard.nicLabel')}<strong className="text-slate-100">{selected?.name ?? '—'}</strong>（{selected ? maskMac(selected.mac) : '—'}）</p>
        <button type="button" className="console-button" disabled={probing} onClick={() => void runProbe(interfaceId)}>{probing ? tn('net.wol.wizard.probing') : tn('net.wol.wizard.reprobe')}</button>
      </div>
      {probeError ? <p role="alert" className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">{tn('net.wol.wizard.probeFailed', { error: probeError })}</p> : null}
      {probing && !probe ? <p role="status" className="text-xs text-slate-400">{tn('net.wol.wizard.probeRunning')}</p> : null}
      {probe ? <div className="space-y-2">
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <span className={`rounded-md border px-2 py-0.5 text-xs font-medium ${OVERALL_TONE[probe.overall]}`}>{wolOverallLabel(probe.overall, locale)}</span>
          <span className="text-xs text-slate-400">{tn('net.wol.wizard.checkedAt', { time: formatWolTime(probe.checkedAtMs, locale) })}</span>
        </div>
        <ul className="space-y-1.5 text-xs">
          <CheckRow label={tn('net.wol.wizard.check.magicPacket')} state={probe.magicPacket.state} detail={probe.magicPacket.detail} stateLabel={wolCheckLabel(probe.magicPacket.state, locale)} />
          <CheckRow label={tn('net.wol.wizard.check.wakeArmed')} state={probe.wakeArmed.state} detail={probe.wakeArmed.detail} stateLabel={wolCheckLabel(probe.wakeArmed.state, locale)} />
          <CheckRow label={tn('net.wol.wizard.check.fastStartup')} state={probe.fastStartupDisabled.state} detail={probe.fastStartupDisabled.detail} stateLabel={wolCheckLabel(probe.fastStartupDisabled.state, locale)} />
        </ul>
        {probe.notes.length > 0 ? <ul className="list-disc space-y-0.5 pl-5 text-xs text-amber-200">{probe.notes.map((note) => <li key={note}>{note}</li>)}</ul> : null}
        {probe.sleepStates.length > 0 ? <details className="rounded-md border border-slate-800 bg-slate-950/40 px-2 py-1 text-xs text-slate-400">
          <summary className="cursor-pointer text-slate-300">{tn('net.wol.wizard.powercfgRaw')}</summary>
          <pre className="mt-1 max-h-40 overflow-auto whitespace-pre-wrap break-words font-mono text-[11px]">{probe.sleepStates.join('\n')}</pre>
        </details> : null}
        <label className="flex items-start gap-2 rounded-md border border-slate-700 bg-slate-900/40 px-3 py-2 text-xs text-slate-300">
          <input type="checkbox" className="mt-0.5" checked={hardwareConfirmed} onChange={(event) => setHardwareConfirmed(event.target.checked)} />
          <span>{tn('net.wol.wizard.hwConfirm')}</span>
        </label>
        {!canContinueFromProbe ? <p className="text-xs text-amber-200">{tn('net.wol.wizard.probeIncomplete')}</p> : null}
        <WolGuide commands={probe.commands} />
      </div> : null}
      {!probe && !probing ? <WolGuide /> : null}
      <div className="flex flex-wrap gap-2">
        <button type="button" className="console-button" onClick={() => setStep(1)}>{tn('net.wol.wizard.prev')}</button>
        <button type="button" className="console-button console-primary" disabled={!canContinueFromProbe} onClick={() => setStep(3)}>{tn('net.wol.wizard.nextHelper')}</button>
      </div>
    </div> : null}

    {step === 3 ? <div className="space-y-2">
      <p className="text-sm text-slate-300">{tn('net.wol.wizard.selectHelperLead')}<strong className="text-slate-100">{tn('net.wol.wizard.selectHelperBold')}</strong>{tn('net.wol.wizard.selectHelperTail')}</p>
      {helpers.length === 0 ? <p className="text-xs text-amber-200">{tn('net.wol.wizard.noHelpers')}</p> : null}
      <div role="radiogroup" aria-label={tn('net.wol.wizard.selectHelperAria')} className="space-y-1.5">
        {helpers.map((peer) => <label key={peer.nodeId} className={`flex cursor-pointer flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-xs ${effectiveHelperId === peer.nodeId ? 'border-cyan-500/60 bg-cyan-500/10' : 'border-slate-700 bg-slate-900/40'}`}>
          <span className="flex items-center gap-2">
            <input type="radio" name="wol-helper" checked={effectiveHelperId === peer.nodeId} onChange={() => setHelperId(peer.nodeId)} />
            <span className="font-medium text-slate-100">{peer.alias ?? peer.hostname}</span>
            <span className="font-mono text-slate-400">{peer.nodeId}</span>
          </span>
          <span className={peer.up ? 'text-emerald-200' : 'text-amber-200'}>{peer.up ? tn('net.wol.wizard.peerOnline') : tn('net.wol.wizard.peerOfflineUnavailable')}</span>
        </label>)}
      </div>
      <p className="text-xs leading-relaxed text-slate-400">{tn('net.wol.wizard.helperHint')}</p>
      <div className="flex flex-wrap gap-2">
        <button type="button" className="console-button" onClick={() => setStep(2)}>{tn('net.wol.wizard.prev')}</button>
        <button type="button" className="console-button console-primary" disabled={!effectiveHelperId} onClick={() => setStep(4)}>{tn('net.wol.wizard.nextConfirm')}</button>
      </div>
    </div> : null}

    {step === 4 ? <div className="space-y-3">
      <dl className="space-y-1.5 text-xs">
        <Row label={tn('net.wol.wizard.row.nic')} value={selected ? `${selected.name}（${maskMac(selected.mac)}，${selected.ipv4}/${selected.prefix}）` : '—'} />
        <Row label={tn('net.wol.wizard.row.helper')} value={selectedHelper ? `${selectedHelper.alias ?? selectedHelper.hostname}（${selectedHelper.nodeId}，${selectedHelper.up ? tn('net.wol.wizard.peerOnline') : tn('net.wol.wizard.offline')}）` : effectiveHelperId || '—'} />
        <Row label={tn('net.wol.wizard.row.hwConfirm')} value={probeReady ? tn('net.wol.wizard.hwSysPassed') : hardwareConfirmed ? tn('net.wol.wizard.hwUserConfirmed') : tn('net.wol.wizard.hwUnconfirmed')} />
      </dl>
      <p className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs leading-relaxed text-amber-100">
        {tn('net.wol.wizard.grantWarning')}
      </p>
      {error ? <p role="alert" className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">{error}</p> : null}
      {!grant ? <div className="flex flex-wrap gap-2">
        <button type="button" className="console-button" disabled={busy} onClick={() => setStep(3)}>{tn('net.wol.wizard.prev')}</button>
        <button type="button" className="console-button console-primary" disabled={busy} onClick={() => void submit()}>
          {busy ? tn('net.wol.wizard.registering') : tn('net.wol.wizard.enableAndGenerate')}
        </button>
      </div> : <div className="space-y-2" aria-live="polite">
        <p className="text-xs font-medium text-emerald-200">{tn('net.wol.wizard.generatedOnce')}</p>
        <textarea readOnly aria-label={tn('net.wol.wizard.grantLinkAria')} value={grant.link} rows={3} className="w-full break-all rounded-md border border-slate-700 bg-slate-950/60 p-2 font-mono text-[11px] text-slate-200" />
        <div className="flex flex-wrap gap-2">
          <CopyButton value={grant.link} text={tn('net.wol.wizard.copyGrant')} label={tn('net.wol.wizard.copyGrantAria')} />
          <button type="button" className="console-button console-primary" onClick={onDone}>{tn('net.wol.wizard.done')}</button>
        </div>
        <p className="text-xs text-slate-400">{tn('net.wol.wizard.verifyHint')}</p>
      </div>}
    </div> : null}
  </div>;
}

function InterfaceOption({
  item,
  checked,
  onSelect,
  tn,
}: {
  item: WolInterface;
  checked: boolean;
  onSelect: () => void;
  tn: (key: NetworkKey, params?: Record<string, string | number>) => string;
}) {
  return <label className={`flex cursor-pointer flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-xs ${checked ? 'border-cyan-500/60 bg-cyan-500/10' : 'border-slate-700 bg-slate-900/40'}`}>
    <span className="flex min-w-0 flex-wrap items-center gap-2">
      <input type="radio" name="wol-interface" checked={checked} onChange={onSelect} />
      <span className="font-medium text-slate-100">{item.name}</span>
      <span className={item.wired ? 'text-slate-400' : 'text-amber-200'}>{item.wired ? tn('net.wol.wizard.nicWired') : tn('net.wol.wizard.nicWireless')}</span>
      <span className="font-mono text-slate-400">{maskMac(item.mac)}</span>
      <span className="font-mono text-slate-400">{item.ipv4 ? `${item.ipv4}/${item.prefix}` : tn('net.wol.wizard.nicNoIpv4')}</span>
      <span className={item.up ? 'text-emerald-200' : 'text-amber-200'}>{item.up ? tn('net.wol.wizard.nicUp') : tn('net.wol.wizard.nicDown')}</span>
    </span>
    <CopyButton value={item.mac} text={tn('net.wol.wizard.copyMac')} label={tn('net.wol.wizard.copyMacAria', { name: item.name })} size="sm" />
  </label>;
}

function CheckRow({ label, state, detail, stateLabel }: { label: string; state: WolCheckState; detail: string; stateLabel: string }) {
  return <li className="flex flex-wrap items-start justify-between gap-2 rounded-md border border-slate-800 bg-slate-950/40 px-2.5 py-1.5">
    <span className="min-w-0">
      <span className="block text-slate-200">{label}</span>
      <span className="block break-words text-slate-400">{detail}</span>
    </span>
    <span className={`shrink-0 rounded border px-1.5 py-0.5 text-[11px] font-medium ${CHECK_TONE[state]}`}>{stateLabel}</span>
  </li>;
}

function Row({ label, value }: { label: string; value: string }) {
  return <div className="flex flex-wrap justify-between gap-x-3 gap-y-0.5">
    <dt className="text-slate-400">{label}</dt>
    <dd className="min-w-0 break-all text-slate-200">{value}</dd>
  </div>;
}
