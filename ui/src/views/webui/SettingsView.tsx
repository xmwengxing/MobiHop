import { useEffect, useState } from 'react';
import { DEFAULT_API_BASE, getApiBase, getToken, isMockEnabled } from '../../api/config';
import { fetchStatus } from '../../api/client';
import { peerDisplayName } from '../../api/peers';
import { CopyButton, Section } from '../../components';
import { SurfaceLink } from '../../components/SurfaceLink';
import { desktopInvokeAvailable, getDesktopAutostart, setDesktopAutostart, type DesktopAutostartState } from '../../desktop/shell';
import { useApi } from '../../hooks/useApi';
import { useBackendStatus } from '../../hooks/useBackendStatus';
import { useCapabilities } from '../../hooks/useCapabilities';
import { usePeersOverview } from '../../hooks/usePeersOverview';
import { useI18n, type LocaleMode } from '../../i18n';
import { useTheme } from '../../theme/useTheme';
import type { ThemeMode } from '../../theme/theme';
import { WolSettingsView } from './WolSettingsView';

const THEME_OPTIONS: readonly {
  mode: ThemeMode;
  labelKey: 'common.theme.system' | 'common.theme.light' | 'common.theme.dark';
  hintKey: 'common.theme.systemHint' | 'common.theme.lightHint' | 'common.theme.darkHint';
}[] = [
  { mode: 'system', labelKey: 'common.theme.system', hintKey: 'common.theme.systemHint' },
  { mode: 'light', labelKey: 'common.theme.light', hintKey: 'common.theme.lightHint' },
  { mode: 'dark', labelKey: 'common.theme.dark', hintKey: 'common.theme.darkHint' },
];

export function SettingsView({ onOpenToken, tab }: { onOpenToken: () => void; tab?: string }) {
  const { t, mode: localeMode, locale, setMode: setLocaleMode } = useI18n();
  const caps = useCapabilities();
  const theme = useTheme();
  const base = getApiBase() || DEFAULT_API_BASE;
  const info = caps.data;

  if (tab === 'wol') return <WolSettingsView />;

  if (tab === 'about') {
    const languageName = locale === 'zh-CN' ? t('common.language.zhCN') : t('common.language.enUS');
    const themeName = theme.resolved === 'light' ? t('common.theme.light') : t('common.theme.dark');
    return <div className="space-y-4">
      <LocalNodeInfo />
      <Section title={t('common.settings.aboutTitle')}>
        <dl className="space-y-2 text-sm">
          <DataRow
            label={t('common.settings.aboutUi')}
            value={t('common.settings.aboutUiValue', {
              surface: t('common.surface.webui'),
              language: languageName,
              theme: themeName,
            })}
          />
          <DataRow label={t('common.settings.aboutVersion')} value={info?.version ?? t('common.unreadable')} />
          <DataRow
            label={t('common.settings.aboutApi')}
            value={info ? t('common.settings.aboutApiValue', { api: info.api, schema: info.schemaVersion }) : t('common.unreadable')}
          />
        </dl>
        <CheckUpdatePlaceholder version={info?.version ?? null} />
        <SurfaceLink surface="gui" className="console-link mt-2">{t('common.surface.openGui')}</SurfaceLink>
      </Section>
    </div>;
  }

  const diagnostics = { apiBase: base, tokenConfigured: Boolean(getToken()), mock: isMockEnabled(), version: info?.version ?? null };
  return <div className="space-y-4">
    <Section title={t('common.settings.title')} description={t('common.settings.desc')}>
      <dl className="space-y-2 text-sm">
        <DataRow label={t('common.settings.apiBase')} value={base} />
        <DataRow label={t('common.settings.accessToken')} value={getToken() ? t('common.token.configuredNoEcho') : t('common.notConfigured')} />
        {isMockEnabled() ? <DataRow label={t('common.settings.dataSource')} value={t('common.settings.mockSource')} /> : null}
      </dl>
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <button type="button" className="console-button console-primary" onClick={onOpenToken}>{t('common.token.configure')}</button>
        <CopyButton value={JSON.stringify(diagnostics, null, 2)} text={t('common.settings.copyAccessInfo')} label={t('common.settings.copyAccessInfoAria')} />
        <a href="#service-registration" className="console-link">{t('common.settings.viewRegistration')}</a>
      </div>
      <AutostartSetting />
    </Section>
    <Section title={t('common.theme.title')} description={t('common.theme.description')}>
      <div className="flex flex-wrap gap-2" role="group" aria-label={t('common.theme.title')}>
        {THEME_OPTIONS.map(({ mode, labelKey, hintKey }) => (
          <button
            key={mode}
            type="button"
            className="console-button"
            aria-pressed={theme.mode === mode}
            title={t(hintKey)}
            onClick={() => theme.setMode(mode)}
          >
            {t(labelKey)}
          </button>
        ))}
      </div>
    </Section>
    <Section title={t('common.language.title')} description={t('common.language.description')}>
      <div className="flex flex-wrap items-center gap-3">
        <label htmlFor="settings-language" className="text-sm text-slate-400">{t('common.language.label')}</label>
        <select
          id="settings-language"
          value={localeMode}
          aria-describedby="settings-language-hint"
          onChange={(event) => setLocaleMode(event.target.value as LocaleMode)}
          className="min-h-10 rounded-md border border-slate-700 bg-slate-950/80 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none"
        >
          <option value="system">{t('common.language.system')}</option>
          <option value="zh-CN">{t('common.language.zhCN')}</option>
          <option value="en-US">{t('common.language.enUS')}</option>
        </select>
        <span id="settings-language-hint" className="text-[11px] text-slate-500">{t('common.language.hint')}</span>
      </div>
    </Section>
  </div>;
}

function AutostartSetting() {
  const { t } = useI18n();
  const bridgeAvailable = desktopInvokeAvailable();
  const [state, setState] = useState<DesktopAutostartState | null>(null);
  const [loading, setLoading] = useState(bridgeAvailable);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!bridgeAvailable) return undefined;
    let cancelled = false;
    setLoading(true);
    getDesktopAutostart()
      .then((next) => {
        if (!cancelled && next) setState(next);
      })
      .catch((err) => {
        if (!cancelled) setError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [bridgeAvailable]);

  async function toggle(next: boolean) {
    if (saving) return;
    setSaving(true);
    setError(null);
    try {
      const updated = await setDesktopAutostart(next);
      if (updated) setState(updated);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      // 失败时回读真实状态，避免开关停在未生效的勾选状态。
      try {
        const current = await getDesktopAutostart();
        if (current) setState(current);
      } catch {
        // 保留原始错误提示即可
      }
    } finally {
      setSaving(false);
    }
  }

  const supported = bridgeAvailable && state?.supported === true;
  const enabled = state?.enabled === true;
  const hint = !bridgeAvailable
    ? t('common.settings.autostartWebHint')
    : loading
      ? t('common.settings.autostartLoading')
      : state && !state.supported
        ? t('common.settings.autostartUnsupported')
        : t('common.settings.autostartHint');

  return (
    <div className="mt-4 rounded-md border border-slate-800 bg-slate-950/40 px-3 py-2.5">
      <label className="flex items-center gap-2 text-sm text-slate-200">
        <input
          id="settings-autostart"
          type="checkbox"
          checked={enabled}
          disabled={!supported || loading || saving}
          aria-describedby="settings-autostart-hint"
          onChange={(event) => void toggle(event.target.checked)}
        />
        <span>{t('common.settings.autostartLabel')}</span>
        {saving ? <span className="text-[11px] text-slate-500">{t('common.settings.autostartSaving')}</span> : null}
      </label>
      <p id="settings-autostart-hint" className="mt-1 text-[11px] leading-relaxed text-slate-500">{hint}</p>
      {error ? (
        <p className="mt-1 text-[11px] text-rose-300">{t('common.settings.autostartError', { error })}</p>
      ) : null}
    </div>
  );
}

function CheckUpdatePlaceholder({ version }: { version: string | null }) {
  const { t } = useI18n();
  const [notice, setNotice] = useState<string | null>(null);
  return <div className="mt-3">
    <button
      type="button"
      className="console-button"
      title={t('common.settings.checkUpdateTitle')}
      onClick={() => setNotice(t('common.settings.checkUpdateNotice', { version: version ?? t('common.unknown') }))}
    >
      {t('common.settings.checkUpdate')}
    </button>
    <p role="status" className="mt-1.5 text-[11px] text-slate-500">
      {notice ?? t('common.settings.checkUpdateHint')}
    </p>
  </div>;
}

function LocalNodeInfo() {
  const { t, formatTime } = useI18n();
  const backend = useBackendStatus();
  const statusQuery = useApi(fetchStatus);
  const status = backend.online && !statusQuery.error ? statusQuery.data : null;
  const { localPeer } = usePeersOverview(status?.nodeId, backend.online);
  const local = backend.online && !statusQuery.error ? localPeer : null;
  const ratio = local?.directEgressRatio ?? null;
  const lastDirectTxAtMs = local?.lastDirectTxAtMs;

  return <Section title={t('common.settings.localNode')} actions={<a className="console-link" href="#network-profiles">{t('common.settings.connSettings')}</a>}>
    <dl className="space-y-2 text-sm">
      <DataRow label={t('common.settings.device')} value={local ? peerDisplayName(local, t('common.settings.localDeviceFallback')) : t('common.unreadable')} />
      <DataRow label={t('common.settings.nodeId')} value={local?.nodeId ?? '—'} />
      <DataRow
        label={t('common.settings.virtualAddr')}
        value={
          [local?.virtualIpv4, local?.virtualIpv6].filter(Boolean).join(' / ') ||
          (status?.networkConfigured === false ? t('common.settings.networkUnconfigured') : t('common.settings.unassigned'))
        }
      />
      <DataRow
        label={t('common.settings.natLabel')}
        value={`${status?.natTypeDetected ?? t('common.settings.notMeasured')} / ${status?.natTypeDeclared ?? local?.natType ?? t('common.settings.notDeclared')}`}
      />
      <DataRow label={t('common.settings.pathTier')} value={[status?.pathTier, status?.relayName].filter(Boolean).join(' / ') || t('common.settings.notMeasured')} />
      <DataRow label={t('common.settings.platformGateway')} value={local ? `${local.osArch} · ${local.isGateway ? t('common.settings.isGateway') : t('common.settings.notGateway')}` : '—'} />
      {status?.relayLimit ? <DataRow label={t('common.settings.relayLimit')} value={`${(status.relayLimit.maxBps / 1e6).toFixed(2)} Mbps`} /> : null}
      {ratio != null ? (
        <DataRow
          label={t('common.settings.directEgressRatio')}
          value={lastDirectTxAtMs == null ? t('common.settings.noMeasurement') : `${(ratio * 100).toFixed(1)}%`}
        />
      ) : null}
      {lastDirectTxAtMs !== undefined ? (
        <DataRow
          label={t('common.settings.lastDirectTx')}
          value={lastDirectTxAtMs == null ? t('common.settings.noMeasurement') : formatTime(lastDirectTxAtMs)}
        />
      ) : null}
    </dl>
    <p className="mt-2 text-xs leading-relaxed text-slate-400">
      {t('common.settings.pathTierNote')}
    </p>
  </Section>;
}

function DataRow({ label, value }: { label: string; value: string }) {
  return <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
    <dt className="text-slate-400">{label}</dt><dd className="min-w-0 break-all">{value}</dd>
  </div>;
}
