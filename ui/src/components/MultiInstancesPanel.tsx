import { useCallback, useEffect, useRef, useState } from 'react';
import { Layers, Plus, Power, RefreshCw, ShieldCheck, Trash2 } from 'lucide-react';
import {
  addMultiInstance,
  ApiError,
  disableMultiMode,
  enableMultiMode,
  fetchMultiInstances,
  fetchMultiSetup,
  fetchNodeRuntime,
  removeMultiInstance,
  setNodeRuntime,
} from '../api/client';
import type { MultiInstanceState, MultiSetupView, MultiStatus } from '../api/types';
import { useConfirm } from './Modal';
import { Section } from './Section';
import { StateBanner } from './StateBanner';
import { SurfaceLink } from './SurfaceLink';
import { formatDateTime, useI18n, type Locale } from '../i18n';
import { tNet, type NetworkKey } from '../i18n/network.ts';

const STATE_KEY: Record<MultiInstanceState, NetworkKey> = {
  starting: 'net.multi.state.starting',
  running: 'net.multi.state.running',
  stopping: 'net.multi.state.stopping',
  stopped: 'net.multi.state.stopped',
  failed: 'net.multi.state.failed',
  disabled: 'net.multi.state.disabled',
};

const STATE_TONE: Record<MultiInstanceState, string> = {
  starting: 'border-amber-500/40 bg-amber-500/10 text-amber-200',
  running: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200',
  stopping: 'border-amber-500/40 bg-amber-500/10 text-amber-200',
  stopped: 'border-slate-600 bg-slate-800/60 text-slate-300',
  failed: 'border-rose-500/40 bg-rose-500/10 text-rose-200',
  disabled: 'border-slate-700 bg-slate-900/60 text-slate-400',
};

const MANAGER_KEY: Record<MultiStatus['managerState'], NetworkKey> = {
  running: 'net.multi.mgr.running',
  stopped: 'net.multi.mgr.stopped',
  failed: 'net.multi.mgr.failed',
};

function formatTime(ms: number | null | undefined, locale: Locale): string {
  if (!ms) return '—';
  return formatDateTime(ms, { hour12: false }, locale);
}

function StateBadge({ state, label }: { state: MultiInstanceState; label: string }) {
  return <span className={`inline-flex items-center rounded-full border px-2 py-0.5 text-xs font-medium ${STATE_TONE[state]}`}>{label}</span>;
}

/**
 * 多网络实例页。
 *
 * 单网卡模式：展示“启用多网并发”配置向导——从现有网络档案选择第二个网络，
 * 由后端生成受控实例配置、清单与启动标记，重启后进入真正的多实例 supervisor。
 * 多网并发模式：展示 supervisor 状态并支持热添加/移除实例与清单热加载。
 */
export function MultiInstancesPanel() {
  const { locale, t } = useI18n();
  const tn = (key: NetworkKey, params?: Record<string, string | number>) => tNet(key, params, locale);
  const [status, setStatus] = useState<MultiStatus | null>(null);
  const [setup, setSetup] = useState<MultiSetupView | null>(null);
  const [setupError, setSetupError] = useState<string | null>(null);
  const [selectedProfile, setSelectedProfile] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [unavailable, setUnavailable] = useState<string | null>(null);
  const [switching, setSwitching] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [showAdd, setShowAdd] = useState(false);
  const [newId, setNewId] = useState('');
  const [newName, setNewName] = useState('');
  const [newConfig, setNewConfig] = useState('');
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [confirm, confirmDialog] = useConfirm();
  const mounted = useRef(true);

  const loadSetup = useCallback(async () => {
    try {
      const next = await fetchMultiSetup();
      if (!mounted.current) return;
      setSetup(next);
      setSetupError(null);
    } catch (cause) {
      if (!mounted.current) return;
      setSetupError(cause instanceof Error ? cause.message : String(cause));
    }
  }, []);

  const load = useCallback(async (quiet = false) => {
    if (!quiet) setLoading(true);
    try {
      const next = await fetchMultiInstances();
      if (!mounted.current) return;
      setStatus(next);
      setUnavailable(null);
      setError(null);
    } catch (cause) {
      if (!mounted.current) return;
      if (cause instanceof ApiError && (cause.status === 404 || cause.status === 503)) {
        setStatus(null);
        setUnavailable(cause.message);
        setError(null);
        void loadSetup();
      } else {
        setError(cause instanceof Error ? cause.message : String(cause));
      }
    } finally {
      if (mounted.current && !quiet) setLoading(false);
    }
  }, [loadSetup]);

  useEffect(() => {
    mounted.current = true;
    void load();
    void loadSetup();
    const timer = window.setInterval(() => void load(true), 5000);
    return () => {
      mounted.current = false;
      window.clearInterval(timer);
    };
  }, [load, loadSetup]);

  useEffect(() => {
    if (!setup) return;
    setSelectedProfile((current) => {
      if (setup.profiles.some((profile) => profile.id === current && profile.selectable)) return current;
      return setup.profiles.find((profile) => profile.selectable)?.id ?? '';
    });
  }, [setup]);

  const restartNode = async (successMessage: string): Promise<void> => {
    setNotice(successMessage);
    setSwitching(true);
    try {
      await setNodeRuntime('restart');
    } catch (cause) {
      setSwitching(false);
      setActionError(tn('net.multi.restartFailed', { error: cause instanceof Error ? cause.message : String(cause) }));
      return;
    }
    // 等旧进程退出、新进程重新提供 API（服务模式下可能需要几十秒）。
    const deadline = Date.now() + 90_000;
    await new Promise<void>((resolve) => window.setTimeout(resolve, 1500));
    while (mounted.current && Date.now() < deadline) {
      try {
        const runtime = await fetchNodeRuntime();
        if (runtime.state !== 'restarting') {
          if (mounted.current) setSwitching(false);
          void load(true);
          void loadSetup();
          return;
        }
      } catch {
        // 重启窗口内连接失败是预期情况，继续轮询。
      }
      await new Promise<void>((resolve) => window.setTimeout(resolve, 1500));
    }
    if (mounted.current) {
      setSwitching(false);
      setActionError(tn('net.multi.restartTimeout'));
      void load(true);
      void loadSetup();
    }
  };

  const enable = async () => {
    const profile = setup?.profiles.find((item) => item.id === selectedProfile && item.selectable);
    if (!setup || !profile) {
      setActionError(tn('net.multi.needProfile'));
      return;
    }
    const ok = await confirm({
      title: tn('net.multi.enableTitle'),
      message: tn('net.multi.enableMsg', { primary: setup.currentNetworkName, secondary: profile.name || profile.networkName }),
      detail: tn('net.multi.enableDetail'),
      confirmText: tn('net.multi.enableConfirm'),
    });
    if (!ok) return;
    setBusy(true);
    setActionError(null);
    setNotice(null);
    try {
      const result = await enableMultiMode(profile.id);
      await restartNode(result.message);
    } catch (cause) {
      if (mounted.current) setActionError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      if (mounted.current) setBusy(false);
    }
  };

  const disable = async () => {
    const ok = await confirm({
      title: tn('net.multi.disableTitle'),
      message: tn('net.multi.disableMsg'),
      detail: tn('net.multi.disableDetail'),
      confirmText: tn('net.multi.disableConfirm'),
      tone: 'danger',
    });
    if (!ok) return;
    setBusy(true);
    setActionError(null);
    setNotice(null);
    try {
      const result = await disableMultiMode();
      await restartNode(result.message);
    } catch (cause) {
      if (mounted.current) setActionError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      if (mounted.current) setBusy(false);
    }
  };

  const submitAdd = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const id = newId.trim();
    const config = newConfig.trim();
    if (!id || !config) {
      setActionError(tn('net.multi.addEmpty'));
      return;
    }
    const ok = await confirm({
      title: tn('net.multi.addTitle'),
      message: tn('net.multi.addMsg', { id }),
      detail: tn('net.multi.addDetail'),
      confirmText: tn('net.multi.addConfirm'),
    });
    if (!ok) return;
    setBusy(true);
    setActionError(null);
    try {
      const next = await addMultiInstance({ id, name: newName.trim() || undefined, config, confirm: true });
      if (!mounted.current) return;
      setStatus(next);
      setShowAdd(false);
      setNewId('');
      setNewName('');
      setNewConfig('');
      void load(true);
    } catch (cause) {
      if (mounted.current) setActionError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      if (mounted.current) setBusy(false);
    }
  };

  const remove = async (id: string) => {
    const ok = await confirm({
      title: tn('net.multi.removeTitle'),
      message: tn('net.multi.removeMsg', { id }),
      detail: tn('net.multi.removeDetail'),
      confirmText: tn('net.multi.removeConfirm'),
      tone: 'danger',
    });
    if (!ok) return;
    setBusy(true);
    setActionError(null);
    try {
      const next = await removeMultiInstance(id);
      if (!mounted.current) return;
      setStatus(next);
      void load(true);
    } catch (cause) {
      if (mounted.current) setActionError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      if (mounted.current) setBusy(false);
    }
  };

  const enabledCount = status ? status.instances.filter((instance) => instance.state !== 'disabled').length : 0;
  const selectableProfiles = setup?.profiles.filter((profile) => profile.selectable) ?? [];
  const activeProfile = setup?.profiles.find((profile) => profile.id === selectedProfile) ?? null;
  const canEnable = !!setup && setup.blockers.length === 0 && !!activeProfile && !busy && !switching;

  return <div className="space-y-3">
    <Section
      title={tn('net.multi.title')}
      description={tn('net.multi.desc')}
      icon={<Layers size={18} />}
      actions={<div className="flex flex-wrap items-center gap-2">
        {status ? <button type="button" className="console-button" onClick={() => setShowAdd((value) => !value)} disabled={busy || switching}>
          <Plus aria-hidden="true" className="h-4 w-4" />{showAdd ? tn('net.multi.collapse') : tn('net.multi.addBtn')}
        </button> : null}
        {status && setup?.managed ? <button type="button" className="console-button" onClick={() => void disable()} disabled={busy || switching}>
          <Power aria-hidden="true" className="h-4 w-4" />{tn('net.multi.disableBtn')}
        </button> : null}
        <button type="button" className="console-button" onClick={() => { void load(); void loadSetup(); }} disabled={loading || busy}>
          <RefreshCw aria-hidden="true" className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />{t('common.refresh')}
        </button>
      </div>}
    >
      {switching ? <div role="status" className="flex items-start gap-2 rounded-lg border border-cyan-500/40 bg-cyan-500/5 p-3 text-sm text-cyan-100">
        <RefreshCw aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0 animate-spin" />
        <div>
          <p className="font-medium">{tn('net.multi.switchingTitle')}</p>
          <p className="mt-0.5 text-xs text-cyan-200/75">{tn('net.multi.switchingDesc')}</p>
        </div>
      </div> : null}
      {notice && !actionError ? <div className="flex items-start gap-2 rounded-lg border border-emerald-500/40 bg-emerald-500/5 p-3 text-sm text-emerald-100">
        <ShieldCheck aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0" />
        <p>{notice}</p>
      </div> : null}
      {actionError ? <StateBanner kind="error" message={tn('net.multi.opFailed')} detail={actionError} /> : null}
      {loading && !status && !unavailable ? <StateBanner kind="loading" message={tn('net.multi.loading')} /> : null}
      {error ? <StateBanner kind="error" message={tn('net.multi.loadFailed')} detail={error} onRetry={() => void load()} /> : null}

      {unavailable && setup && !switching ? <div className="space-y-4 rounded-lg border border-slate-700 bg-slate-950/60 p-4">
        {setup.managed ? <div className="space-y-2">
          <p className="font-medium text-slate-100">{tn('net.multi.managedPendingTitle')}</p>
          <p className="text-xs text-slate-400">{tn('net.multi.managedPendingDesc')}</p>
          <div className="flex flex-wrap gap-2">
            <button type="button" className="console-button" onClick={() => void restartNode(tn('net.multi.restartRequested'))} disabled={busy || switching}>
              <RefreshCw aria-hidden="true" className="h-4 w-4" />{tn('net.multi.restartAndApply')}
            </button>
            <button type="button" className="console-button" onClick={() => void loadSetup()} disabled={busy}>{tn('net.multi.refreshConfig')}</button>
          </div>
        </div> : <>
          <div>
            <p className="font-medium text-slate-100">{tn('net.multi.singleModeTitle')}</p>
            <p className="mt-1 text-xs text-slate-400">{unavailable}</p>
          </div>
          <div className="grid gap-2 rounded-lg border border-slate-800 bg-slate-900/50 p-3 text-xs sm:grid-cols-2">
            <div>
              <p className="text-slate-500">{tn('net.multi.primaryNet')}</p>
              <p className="mt-0.5 font-medium text-slate-200">{setup.currentNetworkName || tn('net.multi.notJoined')}</p>
              <p className="mt-0.5 font-mono text-slate-400">{setup.currentVirtualIpv4 ?? tn('net.multi.noVirtualAddr')}{setup.currentVirtualIpv4Auto ? tn('net.multi.autoDerived') : ''}</p>
            </div>
            <div>
              <p className="text-slate-500">{tn('net.multi.primaryConfig')}</p>
              <p className="mt-0.5 break-all font-mono text-slate-300">{setup.configPath}</p>
            </div>
          </div>
          {setup.currentVirtualIpv4Auto ? <p className="rounded border border-cyan-900/60 bg-cyan-950/20 px-3 py-2 text-xs text-cyan-200/85">{tn('net.multi.autoSolidifyWarn')}</p> : null}
          {setup.blockers.length > 0 ? <div role="alert" className="rounded-lg border border-amber-500/40 bg-amber-500/5 p-3 text-sm text-amber-100">
            <p className="font-medium">{tn('net.multi.blockersTitle')}</p>
            <ul className="mt-1 list-disc space-y-1 pl-5 text-xs text-amber-200/85">
              {setup.blockers.map((blocker) => <li key={blocker}>{blocker}</li>)}
            </ul>
            <p className="mt-1.5 text-xs text-amber-200/70">{tn('net.multi.blockersHint')}</p>
          </div> : null}
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label htmlFor="multi-setup-profile" className="text-sm font-medium text-slate-200">{tn('net.multi.selectSecondLabel')}</label>
              <SurfaceLink surface="webui" to="network-profiles" className="console-link text-xs">{tn('net.multi.manageProfiles')}</SurfaceLink>
            </div>
            {setup.profiles.length === 0 ? <div className="rounded-lg border border-dashed border-slate-700 bg-slate-900/30 p-4 text-sm text-slate-300">
              <p>{tn('net.multi.noProfiles')}</p>
              <p className="mt-1 text-xs text-slate-500">{tn('net.multi.noProfilesHint')}</p>
            </div> : <>
              <select
                id="multi-setup-profile"
                className="console-input block w-full text-sm"
                value={selectedProfile}
                onChange={(event) => setSelectedProfile(event.target.value)}
                disabled={busy || switching || selectableProfiles.length === 0}
              >
                {setup.profiles.map((profile) => <option key={profile.id} value={profile.id} disabled={!profile.selectable}>
                  {profile.name || profile.networkName} · {profile.networkName} · {profile.virtualIpv4}{profile.selectable ? '' : tn('net.multi.profileUnavailable', { note: profile.note ?? tn('net.multi.profileIncomplete') })}
                </option>)}
              </select>
              {selectableProfiles.length === 0 ? <div className="rounded-lg border border-amber-500/30 bg-amber-500/5 p-3 text-xs text-amber-200">
                {tn('net.multi.noSelectableProfiles')}
              </div> : null}
              {activeProfile ? <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-400">
                <span>{tn('net.multi.netNameLabel')} <code className="rounded bg-slate-900 px-1.5 py-0.5 font-mono text-slate-300">{activeProfile.networkName}</code></span>
                <span>{tn('net.multi.virtualAddrLabel')} <code className="rounded bg-slate-900 px-1.5 py-0.5 font-mono text-slate-300">{activeProfile.virtualIpv4}</code></span>
                {activeProfile.virtualIpv4Auto ? <span className="text-cyan-300/80">{tn('net.multi.solidifyHint')}</span> : null}
              </div> : null}
            </>}
            <div className="flex flex-wrap items-center gap-2 pt-1">
              <button type="button" className="console-button" onClick={() => void enable()} disabled={!canEnable}>
                <Plus aria-hidden="true" className="h-4 w-4" />{busy ? tn('net.multi.processing') : tn('net.multi.enableBtn')}
              </button>
              <span className="text-xs text-slate-500">{tn('net.multi.enableManifestHint', { manifest: setup.manifestPath })}</span>
            </div>
          </div>
          <details className="text-xs text-slate-500">
            <summary className="cursor-pointer select-none">{tn('net.multi.advSummary')}</summary>
            <div className="mt-2 space-y-1.5 text-slate-400">
              <p>{tn('net.multi.advP1')}</p>
              <p>{tn('net.multi.advP2Pre')}<code className="font-mono">{setup.configPath}</code>{tn('net.multi.advP2Mid')}<code className="font-mono">multi-instances/</code>{tn('net.multi.advP2Post')}</p>
              <p>{tn('net.multi.advP3Pre')}<code className="font-mono">mhop multi --status</code>{tn('net.multi.advP3Post')}</p>
            </div>
          </details>
        </>}
      </div> : null}
      {unavailable && !setup && !switching ? <>
        {setupError ? <StateBanner kind="error" message={tn('net.multi.setupLoadFailed')} detail={setupError} onRetry={() => void loadSetup()} /> : <StateBanner kind="loading" message={tn('net.multi.setupLoading')} />}
        <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-3 text-xs text-slate-400">
          <p className="font-medium text-slate-200">{tn('net.multi.singleModeShort')}</p>
          <p className="mt-1">{unavailable}</p>
        </div>
      </> : null}

      {status?.reloadError ? <div role="alert" className="rounded-lg border border-amber-500/40 bg-amber-500/5 p-3 text-sm text-amber-100">
        <p className="font-medium">{tn('net.multi.reloadErrTitle')}</p>
        <p className="mt-1 break-words font-mono text-xs text-amber-200/80">{status.reloadError}</p>
        <p className="mt-1 text-xs text-amber-200/70">{tn('net.multi.reloadErrHint')}</p>
      </div> : null}
      {status && showAdd ? <form className="grid gap-3 rounded-lg border border-slate-700 bg-slate-950/60 p-4 md:grid-cols-2" onSubmit={(event) => void submitAdd(event)}>
        <label className="text-xs text-slate-400">{tn('net.multi.idLabel')}
          <input className="console-input mt-1 w-full font-mono" value={newId} onChange={(event) => setNewId(event.target.value)} placeholder="lab" autoComplete="off" />
        </label>
        <label className="text-xs text-slate-400">{tn('net.multi.displayNameLabel')}
          <input className="console-input mt-1 w-full" value={newName} onChange={(event) => setNewName(event.target.value)} placeholder={tn('net.multi.displayNamePlaceholder')} autoComplete="off" />
        </label>
        <label className="text-xs text-slate-400 md:col-span-2">{tn('net.multi.configPathLabel')}
          <input className="console-input mt-1 w-full font-mono" value={newConfig} onChange={(event) => setNewConfig(event.target.value)} placeholder={tn('net.multi.configPathPlaceholder')} autoComplete="off" />
        </label>
        <p className="text-xs text-slate-500 md:col-span-2">{tn('net.multi.addValidationHint')}</p>
        <div className="flex gap-2 md:col-span-2">
          <button type="submit" className="console-button" disabled={busy}>{busy ? tn('net.multi.processing') : tn('net.multi.addConfirm')}</button>
          <button type="button" className="console-button" onClick={() => setShowAdd(false)} disabled={busy}>{t('common.cancel')}</button>
        </div>
      </form> : null}
      {status && !switching ? <>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-b border-slate-800 pb-3 text-xs text-slate-400">
          <span className={`font-medium ${status.managerState === 'running' ? 'text-emerald-200' : status.managerState === 'failed' ? 'text-rose-200' : 'text-slate-300'}`}>{tn(MANAGER_KEY[status.managerState])}</span>
          <span>pid {status.managerPid}</span>
          <span>{tn('net.multi.updatedAt', { time: formatTime(status.updatedAtMs, locale) })}</span>
          <span className="break-all">{tn('net.multi.manifest', { path: status.manifest })}</span>
        </div>
        <div className="mt-3 grid gap-3 lg:grid-cols-2">
          {status.instances.map((instance) => <article key={instance.id} className="min-w-0 rounded-lg border border-slate-700 bg-slate-950/50 p-4">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="min-w-0">
                <h3 className="truncate font-medium text-slate-100">{instance.label}</h3>
                <p className="mt-0.5 font-mono text-xs text-slate-500">{instance.id}</p>
              </div>
              <div className="flex items-center gap-2">
                <StateBadge state={instance.state} label={tn(STATE_KEY[instance.state])} />
                <button
                  type="button"
                  className="rounded p-1 text-slate-500 hover:bg-rose-500/10 hover:text-rose-200 disabled:cursor-not-allowed disabled:opacity-40"
                  aria-label={tn('net.multi.removeAria', { id: instance.id })}
                  title={instance.state !== 'disabled' && enabledCount <= 2 ? tn('net.multi.minTwoTitle') : tn('net.multi.removeTitleHint')}
                  disabled={busy || (instance.state !== 'disabled' && enabledCount <= 2)}
                  onClick={() => void remove(instance.id)}
                >
                  <Trash2 aria-hidden="true" className="h-4 w-4" />
                </button>
              </div>
            </div>
            <dl className="mt-3 grid grid-cols-2 gap-x-3 gap-y-2 text-xs">
              <div><dt className="text-slate-500">{tn('net.multi.fieldNetwork')}</dt><dd className="truncate text-slate-300">{instance.networkName || '—'}</dd></div>
              <div><dt className="text-slate-500">{tn('net.multi.fieldVirtualAddr')}</dt><dd className="truncate font-mono text-slate-300">{instance.virtualIpv4 ?? '—'}</dd></div>
              <div><dt className="text-slate-500">PID</dt><dd className="font-mono text-slate-300">{instance.pid ?? '—'}</dd></div>
              <div><dt className="text-slate-500">{tn('net.multi.fieldStarted')}</dt><dd className="text-slate-300">{formatTime(instance.startedAtMs, locale)}</dd></div>
              {instance.stoppedAtMs ? <div><dt className="text-slate-500">{tn('net.multi.fieldStopped')}</dt><dd className="text-slate-300">{formatTime(instance.stoppedAtMs, locale)}</dd></div> : null}
            </dl>
            {instance.error ? <p className="mt-3 rounded border border-rose-900/60 bg-rose-950/30 px-2 py-1.5 text-xs text-rose-200">{instance.error}</p> : null}
            <details className="mt-3 text-xs text-slate-500">
              <summary className="cursor-pointer select-none">{tn('net.multi.configFileSummary')}</summary>
              <p className="mt-1 break-all font-mono text-slate-400">{instance.configPath}</p>
            </details>
          </article>)}
        </div>
        <p className="mt-3 flex items-start gap-2 border-t border-slate-800 pt-3 text-xs text-slate-500">
          <ShieldCheck aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0 text-teal-400" />
          {tn('net.multi.footerNote')}
        </p>
      </> : null}
      {confirmDialog}
    </Section>
  </div>;
}