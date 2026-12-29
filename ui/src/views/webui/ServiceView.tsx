/**
 * WebUI 服务与系统：控制面、服务模式、远程管理、版本与诊断信息。
 *
 * 纪律：
 * - 路径可以显示，Token / PSK / 私钥值永不显示；
 * - 服务安装/卸载必须二次确认，并把真实权限错误原样展示；启停归桌面托盘；
 * - 本页不伪造日志内容，只展示后端确认存在的日志路径。
 */

import { useState } from 'react';
import {
  Cloud,
  Power,
  RefreshCw,
  Save,
  Settings2,
  Terminal,
} from 'lucide-react';
import { ApiError, controlService, fetchNodeConfig, fetchStatus, fetchSystemInfo, saveNodeConfig } from '../../api/client';
import {
  configUpdateFromSnapshot, describeConfigApply,
} from '../../api/nodeConfig';
import type { NodeConfigSnapshot, ServiceAction } from '../../api/types';
import {
  CapabilityBadge,
  CopyButton,
  Section,
  StateBanner,
  useConfirm,
} from '../../components';
import { useApi } from '../../hooks/useApi';
import { useCapabilities } from '../../hooks/useCapabilities';
import { useUnsavedChanges } from '../../hooks/useUnsavedChanges';
import { bumpRefreshVersion } from '../../api/fallback';
import { desktopInvokeAvailable, desktopServiceTransition } from '../../desktop/shell';
import { useI18n } from '../../i18n';
import { tNet, type NetworkKey } from '../../i18n/network.ts';

function errorText(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

export function ServiceView({ tab = 'process' }: { tab?: string }) {
  const { locale, t } = useI18n();
  const tn = (key: NetworkKey, params?: Record<string, string | number>) => tNet(key, params, locale);
  const [confirm, confirmDialog] = useConfirm();
  const caps = useCapabilities();
  const systemQuery = useApi(() => fetchSystemInfo());
  const configQuery = useApi(() => fetchNodeConfig());
  const statusQuery = useApi(() => fetchStatus());
  const [busy, setBusy] = useState<ServiceAction | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [registration, setRegistration] = useState<{ base: NodeConfigSnapshot; endpoint: string; token: string } | null>(null);
  const [cloudBusy, setCloudBusy] = useState(false);
  const [cloudNotice, setCloudNotice] = useState<string | null>(null);
  const [cloudError, setCloudError] = useState<string | null>(null);
  const [conflict, setConflict] = useState(false);

  const hasDesktopBridge = desktopInvokeAvailable();
  const service = caps.get('service.control');
  const logs = caps.get('logs.read');
  const cloud = caps.get('cloud.registration');
  // 服务操作会短暂断开 API；失败时保留上次成功读到的状态，避免整页按钮一起变灰。
  const info = systemQuery.data;
  const current = configQuery.error ? null : configQuery.data;
  const config = registration?.base ?? current;
  const cloudEndpoint = registration?.endpoint ?? config?.controlEndpoint ?? '';
  const cloudToken = registration?.token ?? '';
  const dirty = !!registration && (cloudEndpoint !== (registration.base.controlEndpoint ?? '') || !!cloudToken);
  const changedElsewhere = conflict || (dirty && !!current && current.revision !== config?.revision);
  const control = statusQuery.error ? null : statusQuery.data?.control ?? null;
  const serviceState = info?.service;
  const runtime = info?.runtime;
  const canControl = caps.canWrite('service.control') && busy === null;
  const canRegister = caps.canWrite('cloud.registration') && current !== null && !configQuery.refreshing && !cloudBusy;
  useUnsavedChanges(dirty || cloudBusy);

  function patchRegistration(endpoint: string, token: string) {
    if (!config) return;
    if (endpoint === (config.controlEndpoint ?? '') && !token) setRegistration(null);
    else setRegistration({ base: config, endpoint, token });
    setCloudNotice(null);
  }

  async function handleRegister() {
    if (!config || !canRegister || !dirty || changedElsewhere) return;
    const ok = await confirm({
      title: tn('net.service.regTitle'),
      message: tn('net.service.regMsg'),
      detail: tn('net.service.regDetail'),
      confirmText: tn('net.node.saveRestart'),
    });
    if (!ok) return;
    setCloudBusy(true);
    setCloudError(null);
    setCloudNotice(null);
    try {
      const update = configUpdateFromSnapshot(config);
      if (cloudEndpoint.trim() !== (config.controlEndpoint ?? '')) {
        update.controlEndpoint = cloudEndpoint.trim();
      }
      if (cloudToken.trim()) update.controlEnrollmentToken = cloudToken.trim();
      const saved = await saveNodeConfig(update, config.revision);
      setRegistration(null);
      setConflict(false);
      bumpRefreshVersion();
      setCloudNotice(describeConfigApply(saved.liveApply));
    } catch (err) {
      setCloudError(errorText(err));
      if (err instanceof ApiError && err.status === 409) { setConflict(true); configQuery.reload(); }
    } finally {
      setCloudBusy(false);
    }
  }

  const diagnostics = {
    interface: 'webui',
    api: caps.data?.api ?? null,
    version: info?.version ?? caps.data?.version ?? null,
    runtime: runtime?.state ?? null,
    service: serviceState
      ? {
          installed: serviceState.installed,
          running: serviceState.running,
          mode: serviceState.mode,
          autoStart: serviceState.autoStart,
        }
      : null,
    configPath: info?.configPath ?? null,
    dataDir: info?.dataDir ?? null,
    logPath: info?.logPath ?? null,
    tokenPath: info?.tokenPath ?? null,
  };

  async function handleService(action: ServiceAction) {
    if (!canControl) return;
    const labels: Record<ServiceAction, string> = {
      install: tn('net.service.action.install'),
      uninstall: tn('net.service.action.uninstall'),
      start: tn('net.service.action.start'),
      stop: tn('net.service.action.stop'),
      restart: tn('net.service.action.restart'),
    };
    const first = await confirm({
      title: tn('net.service.confirmTitle', { action: labels[action] }),
      message:
        action === 'uninstall'
          ? tn('net.service.uninstallMsg')
          : tn('net.service.actionMsg', { action: labels[action] }),
      confirmText: labels[action],
      tone: action === 'uninstall' ? 'danger' : 'primary',
    });
    if (!first) return;
    if (action === 'uninstall') {
      const second = await confirm({
        title: tn('net.service.uninstallConfirm2Title'),
        message: tn('net.service.uninstallConfirm2Msg'),
        confirmText: tn('net.service.uninstallConfirm2Btn'),
        tone: 'danger',
      });
      if (!second) return;
    }

    setBusy(action);
    setActionError(null);
    setNotice(null);
    try {
      if ((action === 'install' || action === 'uninstall') && hasDesktopBridge) {
        // 桌面壳：走宿主状态机与托盘共用 UAC / 停旧起新 / 所有权切换，
        // 避免运行在系统服务里的节点自己卸载自身后失去前台回退。
        const result = await desktopServiceTransition(action);
        setNotice(tn(result.installed ? 'net.service.transitionInstalled' : 'net.service.transitionUninstalled'));
        bumpRefreshVersion();
        systemQuery.reload();
        statusQuery.reload();
      } else {
        const result = await controlService(action);
        setNotice(result.message);
        systemQuery.reload();
      }
    } catch (err) {
      setActionError(errorText(err));
      systemQuery.reload();
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="space-y-5">
      {tab !== 'registration' && (systemQuery.loading && !info ? (
        <StateBanner kind="loading" message={tn('net.service.loading')} />
      ) : systemQuery.error && !info ? (
        <StateBanner
          kind="error"
          message={tn('net.service.loadErr')}
          detail={systemQuery.error}
          onRetry={systemQuery.reload}
        />
      ) : null)}

      {systemQuery.error && info ? (
        <StateBanner
          kind="error"
          message={tn('net.service.staleBanner')}
          detail={systemQuery.error}
          onRetry={systemQuery.reload}
        />
      ) : null}

      {actionError ? (
        <StateBanner kind="error" message={tn('net.service.opFailed')} detail={actionError} />
      ) : null}
      {notice ? (
        <div className="rounded-md border border-emerald-500/25 bg-emerald-500/5 px-3 py-2 text-xs text-emerald-100/90">
          {notice}
        </div>
      ) : null}

      {tab === 'process' ? (
          <Section
            title={tn('net.service.modeTitle')}
            description={tn('net.service.modeDesc')}
            icon={<Power className="h-4 w-4" />}
            actions={<CapabilityBadge status={service.status} />}
          >
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <StatusRow
                label={tn('net.service.row.mode')}
                hint={
                  serviceState
                    ? tn('net.service.row.modeHint', {
                        name: serviceState.name,
                        mode: serviceState.mode === 'service' ? tn('net.service.row.modeService') : tn('net.service.row.modeFg'),
                      })
                    : tn('net.service.row.modeUnread')
                }
                enabled={serviceState?.running === true}
                text={!serviceState ? t('common.unreadable') : serviceState.running ? tn('net.service.state.running') : serviceState.installed ? tn('net.service.state.installedStopped') : tn('net.service.state.notInstalled')}
              />
              <StatusRow
                label={tn('net.service.row.autoStart')}
                hint={tn('net.service.row.autoStartHint')}
                enabled={serviceState?.autoStart === true}
                text={!serviceState ? t('common.unreadable') : serviceState.autoStart ? tn('net.service.state.enabled') : tn('net.service.state.disabled')}
              />
              <StatusRow
                label={tn('net.service.row.dataPlane')}
                hint={tn('net.service.row.dataPlaneHint')}
                enabled={runtime?.enabled === true}
                text={runtime?.state === 'running' ? tn('net.service.state.running') : runtime?.state === 'paused' ? tn('net.service.state.paused') : t('common.unknown')}
              />
              <StatusRow
                label={tn('net.service.row.platform')}
                hint={serviceState?.detail ?? tn('net.service.row.platformHint')}
                enabled={serviceState?.supported === true}
                text={!serviceState ? t('common.unreadable') : serviceState.supported ? tn('net.service.state.supported') : tn('net.service.state.unsupported')}
              />
            </div>
            <div className="mt-4 flex flex-wrap gap-2">
              {serviceState?.installed !== true ? (
                <ServiceButton
                  label={tn('net.service.installBtn')}
                  busyLabel={tn('net.service.running')}
                  action="install"
                  busy={busy}
                  disabled={!canControl || !serviceState?.supported || !info?.configPath}
                  title={
                    !info?.configPath
                      ? tn('net.service.installTitleNoCfg')
                      : tn('net.service.installTitle')
                  }
                  onClick={handleService}
                />
              ) : (
                <ServiceButton
                  label={tn('net.service.action.uninstall')}
                  busyLabel={tn('net.service.running')}
                  action="uninstall"
                  busy={busy}
                  disabled={!canControl || (serviceState.mode === 'service' && !hasDesktopBridge)}
                  title={
                    serviceState.mode === 'service'
                      ? hasDesktopBridge
                        ? tn('net.service.uninstallTitleSvcDesktop')
                        : tn('net.service.uninstallTitleSvc')
                      : tn('net.service.uninstallTitle')
                  }
                  onClick={handleService}
                  danger
                />
              )}
            </div>
            <p className="mt-3 text-[11px] leading-relaxed text-slate-500">
              {serviceState?.mode === 'service'
                ? hasDesktopBridge
                  ? tn('net.service.modeNoteSvcDesktop')
                  : tn('net.service.modeNoteSvc')
                : serviceState?.installed === true
                  ? tn('net.service.modeNoteInstalled')
                  : tn('net.service.modeNoteFg')}
            </p>
            <p className="mt-1 text-[11px] leading-relaxed text-slate-500">
              {serviceState?.detail ?? service.reason ?? tn('net.service.stateUnread')}
              {info?.configPath ? tn('net.service.currentCfg', { path: info.configPath }) : tn('net.service.noCfgPath')}
            </p>
            <a className="console-link" href="#network-profiles">{tn('net.service.viewLifecycle')}</a>
            <button type="button" className="console-link" disabled={systemQuery.refreshing} onClick={systemQuery.reload}><RefreshCw size={14} aria-hidden="true" />{tn('net.service.refreshStatus')}</button>
          </Section>
      ) : null}
      {tab === 'system' ? (
          <Section
            title={tn('net.service.sysTitle')}
            description={tn('net.service.sysDesc')}
            icon={<Terminal className="h-4 w-4" />}
            actions={<CapabilityBadge status={logs.status} />}
          >
            <dl className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
              <InfoField label={tn('net.service.field.logPath')} value={info ? info.logPath ?? tn('net.service.notFound') : t('common.unreadable')} mono />
              <InfoField label={tn('net.service.field.dataDir')} value={info?.dataDir ?? '—'} mono />
              <InfoField label={tn('net.service.field.configFile')} value={info?.configPath ?? '—'} mono />
              <InfoField label={tn('net.service.field.tokenFile')} value={info?.tokenPath ?? '—'} mono />
            </dl>
            <div className="mt-3 flex flex-wrap gap-2">
              {info?.logPath ? (
                <CopyButton value={info.logPath} text={tn('net.service.copyLogPath')} label={tn('net.service.copyLogPath')} size="sm" />
              ) : null}
              {info?.tokenPath ? (
                <CopyButton value={info.tokenPath} text={tn('net.service.copyTokenPath')} label={tn('net.service.copyTokenPathAria')} size="sm" />
              ) : null}
              <CopyButton value={JSON.stringify(diagnostics, null, 2)} text={tn('net.service.copyDiag')} label={tn('net.service.copyDiagAria')} size="sm" />
              <a className="console-link" href="#diagnostics-logs">{tn('net.service.viewLogs')}</a>
              <a className="console-link" href="#settings-about">{tn('net.service.viewVersion')}</a>
            </div>
            <p className="mt-3 text-[11px] text-slate-500">{tn('net.service.capStatus', { summary: logs.summary })}</p>
          </Section>
      ) : null}
      {tab === 'registration' ? (
          <Section
            title={tn('net.service.cloudTitle')}
            description={tn('net.service.cloudDesc')}
            icon={<Cloud className="h-4 w-4" />}
            actions={<CapabilityBadge status={cloud.status} />}
          >
            {configQuery.error ? <StateBanner kind="error" message={tn('net.service.cloudLoadErr')} detail={configQuery.error} onRetry={configQuery.reload} /> : null}
            {changedElsewhere ? <StateBanner kind="error" message={tn('net.service.cloudConflict')} detail={tn('net.service.cloudConflictDetail')} /> : null}
            {cloudError ? (
              <div className="mb-3">
                <StateBanner kind="error" message={tn('net.service.cloudSaveErr')} detail={cloudError} />
              </div>
            ) : null}
            {cloudNotice ? (
              <div className="mb-3 rounded-md border border-emerald-500/25 bg-emerald-500/5 px-3 py-2 text-[11px] text-emerald-100/90">
                {cloudNotice}
              </div>
            ) : null}
            <label className="block">
              <span className="text-[11px] uppercase tracking-wider text-slate-500">{tn('net.service.cloudEndpointLabel')}</span>
              <input
                type="url"
                value={cloudEndpoint}
                onChange={(event) => patchRegistration(event.target.value, cloudToken)}
                disabled={!canRegister}
                placeholder="https://console.example.com:8443"
                className="mt-1 w-full rounded-md border border-slate-800 bg-slate-950/70 px-2.5 py-1.5 font-mono text-xs text-slate-200 placeholder:text-slate-600 disabled:cursor-not-allowed disabled:opacity-60"
              />
            </label>
            <label className="mt-3 block">
              <span className="text-[11px] uppercase tracking-wider text-slate-500">
                {tn('net.service.cloudTokenLabel')}
              </span>
              <input
                type="password"
                value={cloudToken}
                onChange={(event) => patchRegistration(cloudEndpoint, event.target.value)}
                autoComplete="new-password"
                disabled={!canRegister}
                placeholder={
                  config?.controlEnrollmentConfigured
                    ? tn('net.service.cloudTokenConfigured')
                    : tn('net.service.cloudTokenPlaceholder')
                }
                className="mt-1 w-full rounded-md border border-slate-800 bg-slate-950/70 px-2.5 py-1.5 font-mono text-xs text-slate-200 placeholder:text-slate-600 disabled:cursor-not-allowed disabled:opacity-60"
              />
            </label>
            <div className="mt-3 space-y-2">
              <StatusRow
                label={tn('net.service.cloudEndpointLabel')}
                hint={tn('net.service.cloudEndpointHint')}
                enabled={Boolean(current?.controlEndpoint)}
                text={current ? current.controlEndpoint ?? t('common.notConfigured') : t('common.unreadable')}
              />
              <StatusRow
                label={tn('net.service.cloudTokenRowLabel')}
                hint={tn('net.service.cloudTokenRowHint')}
                enabled={config?.controlEnrollmentConfigured === true}
                text={!current ? t('common.unreadable') : current.controlEnrollmentConfigured ? t('common.configured') : t('common.notConfigured')}
              />
              <StatusRow
                label={tn('net.service.cloudStatusLabel')}
                hint={
                  control?.lastError ||
                  (config?.controlEndpoint
                    ? tn('net.service.cloudStatusHintSet')
                    : tn('net.service.cloudStatusHintUnset'))
                }
                enabled={control?.reachable === true && !control.revoked}
                text={
                  !current || statusQuery.error ? t('common.unreadable') : !current.controlEndpoint
                    ? t('common.notConfigured')
                    : control == null
                      ? tn('net.service.cloudSavedPending')
                      : control.revoked
                        ? tn('net.service.cloudRevoked')
                        : control.reachable
                          ? (control.deviceStatus ?? tn('net.service.cloudConnected'))
                          : tn('net.service.cloudUnreachable')
                }
              />
              <StatusRow
                label={tn('net.service.cloudDiagLabel')}
                hint={tn('net.service.cloudDiagHint')}
                enabled={control?.reachable === true}
                text={tn('net.service.cloudDiagPolicy')}
              />
            </div>
            <div className="mt-3">
              <button
                type="button"
                onClick={() => void handleRegister()}
                disabled={!canRegister || !dirty || changedElsewhere}
                title={
                  canRegister
                    ? tn('net.service.cloudSaveTitle')
                    : cloud.reason ?? tn('net.service.cloudSaveDenied')
                }
                className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-1.5 text-[11px] text-cyan-100 hover:bg-cyan-500/15 disabled:cursor-not-allowed disabled:opacity-45"
              >
                <Save className="h-3.5 w-3.5" />
                {cloudBusy ? t('common.saving') : tn('net.node.saveRestart')}
              </button>
              {dirty || conflict ? <button type="button" className="console-button ml-2" disabled={cloudBusy} onClick={() => { setRegistration(null); setConflict(false); setCloudError(null); configQuery.reload(); }}>{tn('net.service.cloudDiscardDraft')}</button> : null}
              {current?.liveApply?.requiresRestart ? <a href="#network-profiles" className="console-link">{tn('net.node.viewAndRestart')}</a> : null}
            </div>
            <p className="mt-2 text-[11px] leading-relaxed text-slate-500">{cloud.reason}</p>
          </Section>

      ) : null}
      {confirmDialog}
    </div>
  );
}

function InfoField({ label, value, mono = false }: { label: string; value: string; mono?: boolean }) {
  return (
    <div>
      <dt className="text-[11px] uppercase tracking-wider text-slate-500">{label}</dt>
      <dd className={`mt-0.5 break-all text-sm text-slate-200 ${mono ? 'font-mono text-xs' : ''}`}>{value}</dd>
    </div>
  );
}

function StatusRow({
  label,
  hint,
  enabled,
  text,
}: {
  label: string;
  hint: string;
  enabled: boolean;
  text: string;
}) {
  return (
    <div className="flex items-start justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2.5">
      <div className="min-w-0">
        <div className="text-xs text-slate-300">{label}</div>
        <div className="mt-0.5 text-[11px] leading-relaxed text-slate-600">{hint}</div>
      </div>
      <span
        className={`min-w-0 max-w-[60%] break-all rounded border px-1.5 py-0.5 text-[10px] ${
          enabled
            ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200'
            : 'border-slate-700 bg-slate-900 text-slate-400'
        }`}
      >
        {text}
      </span>
    </div>
  );
}

function ServiceButton({
  label,
  busyLabel,
  action,
  busy,
  disabled,
  title,
  onClick,
  danger = false,
}: {
  label: string;
  busyLabel: string;
  action: ServiceAction;
  busy: ServiceAction | null;
  disabled: boolean;
  title: string;
  onClick: (action: ServiceAction) => void;
  danger?: boolean;
}) {
  return (
    <button
      type="button"
      onClick={() => void onClick(action)}
      disabled={disabled || busy !== null}
      title={title}
      className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-[11px] disabled:cursor-not-allowed disabled:opacity-45 ${
        danger
          ? 'border-rose-500/20 bg-rose-500/5 text-rose-200 hover:bg-rose-500/10'
          : 'border-slate-700 bg-slate-900 text-slate-300 hover:border-cyan-500/40'
      }`}
    >
      <Settings2 aria-hidden="true" className="h-3.5 w-3.5" />
      {busy === action ? busyLabel : label}
    </button>
  );
}
