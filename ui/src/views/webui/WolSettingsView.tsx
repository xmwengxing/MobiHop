/**
 * 远程开机（Wake-on-LAN）设置页。
 *
 * 三张卡：
 * 1. 这台电脑：向导配置目标网卡 / 检测能力 / 选择辅助设备 / 生成开机信息；
 * 2. 作为辅助设备：允许本机替同局域网目标发唤醒包、管理已登记目标与控制器授权；
 * 3. 我的可开机设备：导入开机信息，查看在线 / 辅助设备 / 最近尝试状态并发起开机。
 *
 * 纪律：状态只来自真实检测与真实上线观察；写操作全部走 `api/client.ts` 封装；
 * 快速面板（GUI）不挂载本页。
 */

import { useEffect, useState } from 'react';
import {
  createWolGrant,
  disableWolTarget,
  fetchWolOverview,
  importWolTarget,
  probeWol,
  removeWolHelperController,
  removeWolHelperTarget,
  removeWolTarget,
  revokeWolGrant,
  updateWolHelperConfig,
  wakeWolTarget,
} from '../../api/client';
import type {
  WolAttempt,
  WolGrantResponse,
  WolHelperRegistrationView,
  WolProbeResult,
  WolTargetView,
} from '../../api/types';
import {
  formatWolTime,
  wolAttemptLabel,
  wolCheckLabel,
  wolOverallLabel,
} from '../../api/wol';
import { CopyButton, Section, StateBanner, ToggleSwitch, useConfirm } from '../../components';
import { WolGuide } from '../../components/WolGuide';
import { WolWizard } from '../../components/WolWizard';
import { useApi } from '../../hooks/useApi';
import { useI18n, type Locale } from '../../i18n';
import { tNet, type NetworkKey } from '../../i18n/network.ts';

function errorText(error: unknown): string {
  if (error instanceof Error) return error.message;
  return String(error);
}

const ATTEMPT_TONE: Record<string, string> = {
  sending: 'border-sky-500/40 bg-sky-500/10 text-sky-200',
  waiting: 'border-cyan-500/40 bg-cyan-500/10 text-cyan-200',
  online: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200',
  timeout: 'border-amber-500/40 bg-amber-500/10 text-amber-200',
  failed: 'border-rose-500/40 bg-rose-500/10 text-rose-200',
};

const TROUBLESHOOTING_KEYS: readonly NetworkKey[] = [
  'net.wol.settings.trouble.1',
  'net.wol.settings.trouble.2',
  'net.wol.settings.trouble.3',
  'net.wol.settings.trouble.4',
  'net.wol.settings.trouble.5',
  'net.wol.settings.trouble.6',
];

export function WolSettingsView() {
  const { locale } = useI18n();
  const tn = (key: NetworkKey, params?: Record<string, string | number>) => tNet(key, params, locale);
  const query = useApi(fetchWolOverview);
  const [confirm, confirmDialog] = useConfirm();
  const overview = query.data;
  const [grant, setGrant] = useState<WolGrantResponse | null>(null);
  const [probe, setProbe] = useState<WolProbeResult | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [importLink, setImportLink] = useState('');
  const [wakingId, setWakingId] = useState<string | null>(null);

  const pendingAttempt = overview?.targets.some(
    (target) => target.lastAttempt?.result === 'waiting' || target.lastAttempt?.result === 'sending',
  ) ?? false;

  useEffect(() => {
    if (!pendingAttempt) return;
    const timer = window.setInterval(() => query.reload(), 3000);
    return () => window.clearInterval(timer);
  }, [pendingAttempt, query.reload]);

  async function runAction(key: string, action: () => Promise<void>) {
    setBusy(key);
    setActionError(null);
    try {
      await action();
    } catch (err) {
      setActionError(errorText(err));
    } finally {
      setBusy(null);
    }
  }

  async function generateGrant(regenerate: boolean) {
    if (regenerate) {
      const ok = await confirm({
        title: tn('net.wol.settings.regenTitle'),
        message: tn('net.wol.settings.regenMsg'),
        confirmText: tn('net.wol.settings.regenConfirm'),
      });
      if (!ok) return;
    }
    await runAction('grant', async () => {
      const created = await createWolGrant();
      setGrant(created);
      setNotice(tn('net.wol.settings.grantCreatedNotice'));
      query.reload();
    });
  }

  async function disableTarget() {
    const ok = await confirm({
      title: tn('net.wol.settings.disableTitle'),
      message: tn('net.wol.settings.disableMsg'),
      confirmText: tn('net.wol.settings.disableConfirm'),
      tone: 'danger',
    });
    if (!ok) return;
    await runAction('disable', async () => {
      await disableWolTarget();
      setGrant(null);
      setProbe(null);
      setNotice(tn('net.wol.settings.disabledNotice'));
      query.reload();
    });
  }

  async function revokeGrant() {
    if (!overview?.target?.grantId) return;
    const ok = await confirm({
      title: tn('net.wol.settings.revokeTitle'),
      message: tn('net.wol.settings.revokeMsg'),
      confirmText: tn('net.wol.settings.revokeConfirm'),
      tone: 'danger',
    });
    if (!ok) return;
    await runAction('revoke', async () => {
      await revokeWolGrant(overview.target?.grantId ?? '');
      setGrant(null);
      setNotice(tn('net.wol.settings.revokedNotice'));
      query.reload();
    });
  }

  async function recheckTarget(interfaceId: string) {
    await runAction('probe', async () => {
      const result = await probeWol(interfaceId);
      setProbe(result);
      setNotice(tn('net.wol.settings.probeDoneNotice', { status: wolOverallLabel(result.overall, locale) }));
      query.reload();
    });
  }

  async function saveHelper(patch: Partial<{ enabled: boolean; interfaceName: string | null; allowGlobalBroadcast: boolean }>) {
    if (!overview) return;
    await runAction('helper', async () => {
      await updateWolHelperConfig({
        enabled: patch.enabled ?? overview.helper.enabled,
        interfaceName: patch.interfaceName !== undefined ? patch.interfaceName : overview.helper.interfaceName,
        allowGlobalBroadcast: patch.allowGlobalBroadcast ?? overview.helper.allowGlobalBroadcast,
      });
      setNotice(tn('net.wol.settings.helperSavedNotice'));
      query.reload();
    });
  }

  async function revokeController(reg: WolHelperRegistrationView, controller: string) {
    const ok = await confirm({
      title: tn('net.wol.settings.revokeCtrlTitle'),
      message: tn('net.wol.settings.revokeCtrlMsg', { controller, alias: reg.alias }),
      confirmText: tn('net.wol.settings.revokeCtrlConfirm'),
      tone: 'danger',
    });
    if (!ok) return;
    await runAction(`ctrl-${controller}`, async () => {
      await removeWolHelperController(reg.targetNodeId, controller);
      setNotice(tn('net.wol.settings.ctrlRevokedNotice'));
      query.reload();
    });
  }

  async function removeHelperTarget(reg: WolHelperRegistrationView) {
    const ok = await confirm({
      title: tn('net.wol.settings.removeHelperTargetTitle'),
      message: tn('net.wol.settings.removeHelperTargetMsg', { alias: reg.alias }),
      confirmText: tn('net.wol.settings.removeHelperTargetConfirm'),
      tone: 'danger',
    });
    if (!ok) return;
    await runAction(`target-${reg.targetNodeId}`, async () => {
      await removeWolHelperTarget(reg.targetNodeId);
      setNotice(tn('net.wol.settings.helperTargetRemovedNotice'));
      query.reload();
    });
  }

  async function importTarget() {
    const link = importLink.trim();
    if (!link) return;
    await runAction('import', async () => {
      await importWolTarget(link);
      setImportLink('');
      setNotice(tn('net.wol.settings.importedNotice'));
      query.reload();
    });
  }

  async function removeTarget(target: WolTargetView) {
    const ok = await confirm({
      title: tn('net.wol.settings.removeTargetTitle'),
      message: tn('net.wol.settings.removeTargetMsg', { alias: target.alias }),
      confirmText: tn('net.wol.settings.removeTargetConfirm'),
      tone: 'danger',
    });
    if (!ok) return;
    await runAction(`remove-${target.targetNodeId}`, async () => {
      await removeWolTarget(target.targetNodeId);
      setNotice(tn('net.wol.settings.targetRemovedNotice'));
      query.reload();
    });
  }

  async function wake(target: WolTargetView, test: boolean) {
    setWakingId(target.targetNodeId);
    setActionError(null);
    try {
      const response = await wakeWolTarget(target.targetNodeId, test);
      setNotice(tn('net.wol.settings.wakeNotice', {
        alias: target.alias,
        message: response.message ?? tn('net.wol.settings.wakeSentDefault'),
      }));
      query.reload();
    } catch (err) {
      setActionError(errorText(err));
    } finally {
      setWakingId(null);
    }
  }

  if (query.loading && !overview) {
    return <div className="space-y-4"><StateBanner kind="loading" message={tn('net.wol.settings.loading')} /></div>;
  }
  if (!overview) {
    return <div className="space-y-4">
      <StateBanner kind="error" message={tn('net.wol.settings.loadError')} detail={query.error ?? undefined} onRetry={query.reload} />
    </div>;
  }

  const isWindows = overview.platform === 'windows';
  const target = overview.target;
  const targetEnabled = Boolean(target?.enabled);

  return <div className="space-y-4">
    <div className="rounded-xl border border-cyan-500/30 bg-cyan-500/5 px-3.5 py-2.5 text-xs leading-relaxed text-slate-300">
      <p className="font-medium text-cyan-100">{tn('net.wol.settings.bannerTitle')}</p>
      <p className="mt-1">{tn('net.wol.settings.bannerBody')}</p>
      {overview.platformNote ? <p className="mt-1 text-amber-200">{overview.platformNote}</p> : null}
    </div>

    {actionError ? <p role="alert" className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">{actionError}</p> : null}
    {notice ? <p role="status" aria-live="polite" className="rounded-lg border border-slate-700 bg-slate-900/50 px-3 py-2 text-xs text-slate-200">{notice}</p> : null}

    {grant ? <Section title={tn('net.wol.settings.grantSectionTitle')} description={tn('net.wol.settings.grantSectionDesc')}>
      <textarea readOnly aria-label={tn('net.wol.wizard.grantLinkAria')} value={grant.link} rows={3} className="w-full break-all rounded-md border border-slate-700 bg-slate-950/60 p-2 font-mono text-[11px] text-slate-200" />
      <div className="mt-2 flex flex-wrap items-center gap-2">
        <CopyButton value={grant.link} text={tn('net.wol.wizard.copyGrant')} label={tn('net.wol.wizard.copyGrantAria')} />
        <span className="text-xs text-slate-400">{tn('net.wol.settings.grantPasteHint')}</span>
      </div>
    </Section> : null}

    <Section title={tn('net.wol.settings.thisPcTitle')} description={tn('net.wol.settings.thisPcDesc')}>
      {targetEnabled && target ? <div className="space-y-3">
        <dl className="space-y-1.5 text-sm">
          <Row label={tn('net.wol.settings.allowWol')} value={tn('net.wol.settings.enabled')} />
          <Row label={tn('net.wol.wizard.row.nic')} value={`${target.interfaceName}（${target.macMasked}）`} />
          <Row label={tn('net.wol.wizard.row.helper')} value={target.helperNodeId} />
          <Row label={tn('net.wol.settings.grantStatus')} value={target.hasGrant ? tn('net.wol.settings.grantGenerated', { id: target.grantId ?? '—' }) : tn('net.wol.settings.grantNone')} />
          <Row
            label={tn('net.wol.settings.verifyStatus')}
            value={target.verifiedAtMs
              ? tn('net.wol.settings.verifiedAt', { time: formatWolTime(target.verifiedAtMs, locale) })
              : tn('net.wol.settings.configuredUnverified')}
          />
        </dl>
        <div className="flex flex-wrap gap-2">
          <button type="button" className="console-button console-primary" disabled={busy === 'grant'} onClick={() => void generateGrant(Boolean(target.hasGrant))}>
            {target.hasGrant ? tn('net.wol.settings.regenTitle') : tn('net.wol.settings.generateGrant')}
          </button>
          <button type="button" className="console-button" disabled={busy === 'probe'} onClick={() => void recheckTarget(target.interfaceId)}>
            {busy === 'probe' ? tn('net.wol.wizard.probing') : tn('net.wol.wizard.reprobe')}
          </button>
          {target.grantId ? <button type="button" className="console-button" disabled={busy === 'revoke'} onClick={() => void revokeGrant()}>{tn('net.wol.settings.revokeTitle')}</button> : null}
          <button type="button" className="console-button" disabled={busy === 'disable'} onClick={() => void disableTarget()}>{tn('net.wol.settings.disableTitle')}</button>
        </div>
        {probe ? <ProbePanel probe={probe} locale={locale} tn={tn} /> : null}
        <WolGuide commands={probe?.commands} />
      </div> : !isWindows || !overview.canProbe ? <div className="space-y-2 text-sm text-slate-300">
        <p>{tn('net.wol.settings.unsupportedPlatform', { platform: overview.platform })}</p>
        <p className="text-xs text-slate-400">{tn('net.wol.settings.unsupportedHint')}</p>
      </div> : <div className="space-y-3">
        <WolWizard overview={overview} onGrant={(created) => { setGrant(created); setNotice(tn('net.wol.settings.enabledNotice')); }} onDone={() => query.reload()} />
        <WolGuide />
      </div>}
    </Section>

    <Section title={tn('net.wol.settings.helperTitle')} description={tn('net.wol.settings.helperDesc')}>
      <div className="space-y-3">
        <ToggleSwitch
          checked={overview.helper.enabled}
          onChange={(next) => void saveHelper({ enabled: next })}
          label={tn('net.wol.settings.helperEnableLabel')}
          textLabel={tn('net.wol.settings.helperEnableText')}
          description={tn('net.wol.settings.helperEnableDesc')}
          disabled={busy === 'helper'}
        />
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <label htmlFor="wol-helper-interface" className="text-slate-300">{tn('net.wol.settings.helperNicLabel')}</label>
          <select
            id="wol-helper-interface"
            className="console-input max-w-full"
            value={overview.helper.interfaceName ?? ''}
            disabled={busy === 'helper'}
            onChange={(event) => void saveHelper({ interfaceName: event.target.value || null })}
          >
            <option value="">{tn('net.wol.settings.helperNicAuto')}</option>
            {overview.interfaces.map((item) => <option key={item.id} value={item.name}>{item.name}{item.ipv4 ? `（${item.ipv4}/${item.prefix}）` : ''}</option>)}
          </select>
        </div>
        <ToggleSwitch
          checked={overview.helper.allowGlobalBroadcast}
          onChange={(next) => void saveHelper({ allowGlobalBroadcast: next })}
          label={tn('net.wol.settings.globalBroadcastLabel')}
          textLabel={tn('net.wol.settings.globalBroadcastText')}
          description={tn('net.wol.settings.globalBroadcastDesc')}
          disabled={busy === 'helper'}
          size="sm"
        />
        <p className="text-xs leading-relaxed text-slate-400">{tn('net.wol.settings.helperTip')}</p>
        {overview.helper.registrations.length === 0 ? <p className="text-sm text-slate-400">{tn('net.wol.settings.noRegistrations')}</p>
          : <ul className="space-y-2">{overview.helper.registrations.map((reg) => <li key={reg.targetNodeId} className="rounded-lg border border-slate-700/70 bg-slate-950/40 p-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="min-w-0">
                <p className="font-semibold text-slate-100">{reg.alias} <span className="font-mono font-normal text-slate-400">{reg.targetNodeId}</span></p>
                <p className="mt-0.5 text-slate-400">{tn('net.wol.settings.regMeta', { mac: reg.macMasked, time: formatWolTime(reg.lastWakeAtMs, locale) })}</p>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <span className={`rounded border px-1.5 py-0.5 text-[11px] ${reg.sameSubnet ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200' : 'border-amber-500/40 bg-amber-500/10 text-amber-200'}`}>
                  {reg.sameSubnet ? tn('net.wol.settings.sameSubnet') : tn('net.wol.settings.diffSubnet')}
                </span>
                <button type="button" className="console-button" disabled={busy === `target-${reg.targetNodeId}`} onClick={() => void removeHelperTarget(reg)}>{tn('net.wol.settings.removeHelperTargetConfirm')}</button>
              </div>
            </div>
            <div className="mt-2 border-t border-slate-800 pt-2">
              <p className="text-slate-400">{tn('net.wol.settings.authorizedCtrls', { count: reg.allowedControllers.length })}</p>
              {reg.allowedControllers.length === 0 ? <p className="mt-1 text-slate-500">{tn('net.wol.settings.noCtrls')}</p>
                : <ul className="mt-1 space-y-1">{reg.allowedControllers.map((controller) => <li key={controller} className="flex flex-wrap items-center justify-between gap-2">
                  <span className="break-all font-mono text-slate-300">{controller}</span>
                  <button type="button" className="console-button" disabled={busy === `ctrl-${controller}`} onClick={() => void revokeController(reg, controller)}>{tn('net.wol.settings.revokeCtrlConfirm')}</button>
                </li>)}</ul>}
            </div>
          </li>)}</ul>}
      </div>
    </Section>

    <Section title={tn('net.wol.settings.targetsTitle')} description={tn('net.wol.settings.targetsDesc')}>
      <div className="space-y-3">
        <div className="space-y-1.5">
          <label htmlFor="wol-import-link" className="block text-xs text-slate-300">{tn('net.wol.settings.importLabel')}</label>
          <textarea
            id="wol-import-link"
            value={importLink}
            onChange={(event) => setImportLink(event.target.value)}
            rows={2}
            placeholder="mobihop://wake/v1/…"
            className="w-full break-all rounded-md border border-slate-700 bg-slate-950/60 p-2 font-mono text-[11px] text-slate-200"
          />
          <div className="flex flex-wrap items-center gap-2">
            <button type="button" className="console-button console-primary" disabled={!importLink.trim() || busy === 'import'} onClick={() => void importTarget()}>
              {busy === 'import' ? tn('net.wol.settings.importing') : tn('net.wol.settings.importBtn')}
            </button>
            <span className="text-xs text-slate-400">{tn('net.wol.settings.importHint')}</span>
          </div>
        </div>

        {overview.targets.length === 0 ? <p className="text-sm text-slate-400">{tn('net.wol.settings.noTargets')}</p>
          : <ul className="space-y-2">{overview.targets.map((item) => <TargetRow
            key={item.targetNodeId}
            target={item}
            waking={wakingId === item.targetNodeId}
            busy={busy}
            onWake={() => void wake(item, false)}
            onTest={() => void wake(item, true)}
            onRemove={() => void removeTarget(item)}
            locale={locale}
            tn={tn}
          />)}</ul>}
        {overview.attempts.length > 0 ? <div className="border-t border-slate-800 pt-3">
          <p className="text-xs font-medium text-slate-300">{tn('net.wol.settings.recentAttempts')}</p>
          <ul className="mt-1.5 space-y-1 text-xs">{overview.attempts.slice(-5).reverse().map((attempt, index) => <AttemptLine key={`${attempt.requestId ?? attempt.atMs}-${index}`} attempt={attempt} locale={locale} tn={tn} />)}</ul>
        </div> : null}
      </div>
    </Section>
    {confirmDialog}
  </div>;
}

function TargetRow({
  target,
  waking,
  busy,
  onWake,
  onTest,
  onRemove,
  locale,
  tn,
}: {
  target: WolTargetView;
  waking: boolean;
  busy: string | null;
  onWake: () => void;
  onTest: () => void;
  onRemove: () => void;
  locale: Locale;
  tn: (key: NetworkKey, params?: Record<string, string | number>) => string;
}) {
  const disabledReason = target.online
    ? tn('net.wol.settings.reasonOnline')
    : !target.helperOnline
      ? tn('net.wol.settings.reasonHelperOffline')
      : null;
  const attempt = target.lastAttempt;
  const timedOut = attempt?.result === 'timeout' || attempt?.result === 'failed';
  return <li className="rounded-lg border border-slate-700/70 bg-slate-950/40 p-3 text-xs">
    <div className="flex flex-wrap items-start justify-between gap-2">
      <div className="min-w-0 space-y-0.5">
        <p className="text-sm font-semibold text-slate-100">{target.alias} <span className="font-mono text-xs font-normal text-slate-400">{target.targetNodeId}</span></p>
        <p className="text-slate-400">{tn('net.wol.settings.targetMeta', {
          mac: target.macMasked,
          helper: target.helperAlias ? `${target.helperAlias}（${target.helperNodeId}）` : target.helperNodeId,
        })}</p>
        <p className="flex flex-wrap gap-1.5 pt-0.5">
          <span className={`rounded border px-1.5 py-0.5 ${target.online ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200' : 'border-slate-600 bg-slate-800/60 text-slate-300'}`}>{target.online ? tn('net.wol.settings.targetOnline') : tn('net.wol.settings.targetOffline')}</span>
          <span className={`rounded border px-1.5 py-0.5 ${target.helperOnline ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200' : 'border-rose-500/40 bg-rose-500/10 text-rose-200'}`}>{target.helperOnline ? tn('net.wol.settings.helperOnline') : tn('net.wol.settings.helperOffline')}</span>
          <span className={`rounded border px-1.5 py-0.5 ${target.verified ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200' : 'border-slate-600 bg-slate-800/60 text-slate-300'}`}>
            {target.verified ? tn('net.wol.settings.verifiedAt', { time: formatWolTime(target.verifiedAtMs, locale) }) : tn('net.wol.settings.unverifiedShort')}
          </span>
        </p>
      </div>
      <div className="flex flex-wrap items-center gap-1.5">
        <button
          type="button"
          className="console-button console-primary"
          disabled={Boolean(disabledReason) || waking}
          title={disabledReason ?? tn('net.wol.settings.wakeTitle')}
          onClick={onWake}
        >
          {waking ? tn('net.wol.settings.sending') : tn('net.wol.settings.wakeBtn')}
        </button>
        <button
          type="button"
          className="console-button"
          disabled={Boolean(disabledReason) || waking}
          title={disabledReason ?? tn('net.wol.settings.testTitle')}
          onClick={onTest}
        >
          {tn('net.wol.settings.testBtn')}
        </button>
        <button type="button" className="console-button" disabled={busy === `remove-${target.targetNodeId}`} onClick={onRemove}>{tn('net.wol.settings.removeBtn')}</button>
      </div>
    </div>
    {disabledReason ? <p className="mt-1.5 text-amber-200">{tn('net.wol.settings.btnDisabled', { reason: disabledReason })}</p> : null}
    <p className="mt-1.5 text-slate-300" aria-live="polite">
      {tn('net.wol.settings.lastAttempt')}{attempt ? <span className={`ml-1 rounded border px-1.5 py-0.5 ${ATTEMPT_TONE[attempt.result] ?? ATTEMPT_TONE.failed}`}>{wolAttemptLabel(attempt.result, locale)}</span> : wolAttemptLabel(null, locale)}
      {attempt ? <span className="ml-1.5 text-slate-400">{formatWolTime(attempt.atMs, locale)}{attempt.detail ? ` · ${attempt.detail}` : ''}</span> : null}
    </p>
    {attempt?.result === 'waiting' || attempt?.result === 'sending' ? <p className="mt-1 text-xs text-cyan-200">{tn('net.wol.settings.waitingHint')}</p> : null}
    {timedOut ? <div className="mt-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-2 text-xs text-amber-100">
      <p className="font-medium">{tn('net.wol.settings.timeoutTitle')}</p>
      <ul className="mt-1 list-disc space-y-0.5 pl-4">{TROUBLESHOOTING_KEYS.map((key) => <li key={key}>{tn(key)}</li>)}</ul>
    </div> : null}
  </li>;
}

function AttemptLine({ attempt, locale, tn }: { attempt: WolAttempt; locale: Locale; tn: (key: NetworkKey) => string }) {
  return <li className="flex flex-wrap items-center gap-1.5 text-slate-400">
    <span className="font-mono">{formatWolTime(attempt.atMs, locale)}</span>
    <span className="break-all font-mono text-slate-500">{attempt.targetNodeId}</span>
    <span className={`rounded border px-1.5 py-0.5 ${ATTEMPT_TONE[attempt.result] ?? ATTEMPT_TONE.failed}`}>{wolAttemptLabel(attempt.result, locale)}</span>
    {attempt.test ? <span className="rounded border border-slate-700 px-1.5 py-0.5">{tn('net.wol.settings.testBtn')}</span> : null}
    {attempt.detail ? <span className="break-words">{attempt.detail}</span> : null}
  </li>;
}

function ProbePanel({ probe, locale, tn }: { probe: WolProbeResult; locale: Locale; tn: (key: NetworkKey, params?: Record<string, string | number>) => string }) {
  return <div className="space-y-2 rounded-lg border border-slate-700/70 bg-slate-950/40 p-3 text-xs">
    <p className="text-slate-200">{tn('net.wol.settings.recentProbe', { nic: probe.interfaceName, overall: wolOverallLabel(probe.overall, locale), time: formatWolTime(probe.checkedAtMs, locale) })}</p>
    <ul className="space-y-1">
      <ProbeLine label={tn('net.wol.settings.probeLine.magicPacket')} state={probe.magicPacket.state} detail={probe.magicPacket.detail} locale={locale} />
      <ProbeLine label={tn('net.wol.settings.probeLine.wakeArmed')} state={probe.wakeArmed.state} detail={probe.wakeArmed.detail} locale={locale} />
      <ProbeLine label={tn('net.wol.settings.probeLine.fastStartup')} state={probe.fastStartupDisabled.state} detail={probe.fastStartupDisabled.detail} locale={locale} />
    </ul>
    {probe.notes.length > 0 ? <ul className="list-disc space-y-0.5 pl-4 text-amber-200">{probe.notes.map((note) => <li key={note}>{note}</li>)}</ul> : null}
  </div>;
}

function ProbeLine({ label, state, detail, locale }: { label: string; state: 'enabled' | 'disabled' | 'unsupported' | 'unknown'; detail: string; locale: Locale }) {
  return <li className="flex flex-wrap items-start justify-between gap-2">
    <span className="min-w-0 text-slate-300">{label}：<span className="text-slate-400">{detail}</span></span>
    <span className="shrink-0 rounded border border-slate-700 px-1.5 py-0.5 text-slate-200">{wolCheckLabel(state, locale)}</span>
  </li>;
}

function Row({ label, value }: { label: string; value: string }) {
  return <div className="flex flex-wrap justify-between gap-x-3 gap-y-0.5">
    <dt className="text-slate-400">{label}</dt>
    <dd className="min-w-0 break-all text-slate-200">{value}</dd>
  </div>;
}
