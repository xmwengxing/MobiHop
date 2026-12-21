/**
 * 云控制台 SPA（`cloud.html`）。
 *
 * 与本地 WebUI（`/`）完全独立：本应用管理**远端多节点**，通过会话 Cookie 认证；
 * 本地 WebUI 用 Bearer Token 管理**单台本机节点**。两者不共用导航与 API 客户端。
 *
 * 页面（对应开发计划 §3.3）：
 * 登录 / 总览 / 设备 / 设备详情 / 网络 / 接入 / 远程动作 / 告警 / 审计 / 设置。
 */

import { useCallback, useEffect, useState } from 'react';
import type { LucideIcon } from 'lucide-react';
import {
  AlertTriangle,
  Bell,
  Copy,
  Download,
  Globe,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Network,
  Plus,
  RefreshCw,
  ScrollText,
  Server,
  Settings as SettingsIcon,
  Terminal,
  Users,
  X,
} from 'lucide-react';
import { BrandLockup } from '../components/Brand';
import { localeNativeName, useI18n, type Locale, type LocaleMode } from '../i18n';
import { tPg } from '../i18n/pluginsGui.ts';
import * as api from './api';
import type {
  AlertView,
  AuditView,
  CommandView,
  DeviceView,
  EnrollmentToken,
  Me,
  NetworkView,
  Summary,
  UserView,
} from './api';

type ViewId =
  | 'overview'
  | 'devices'
  | 'networks'
  | 'enrollment'
  | 'commands'
  | 'alerts'
  | 'audit'
  | 'settings';

const NAV: {
  id: ViewId;
  labelKey:
    | 'pg.cloud.nav.overview'
    | 'pg.cloud.nav.devices'
    | 'pg.cloud.nav.networks'
    | 'pg.cloud.nav.enrollment'
    | 'pg.cloud.nav.commands'
    | 'pg.cloud.nav.alerts'
    | 'pg.cloud.nav.audit'
    | 'pg.cloud.nav.settings';
  icon: LucideIcon;
}[] = [
  { id: 'overview', labelKey: 'pg.cloud.nav.overview', icon: LayoutDashboard },
  { id: 'devices', labelKey: 'pg.cloud.nav.devices', icon: Server },
  { id: 'networks', labelKey: 'pg.cloud.nav.networks', icon: Network },
  { id: 'enrollment', labelKey: 'pg.cloud.nav.enrollment', icon: KeyRound },
  { id: 'commands', labelKey: 'pg.cloud.nav.commands', icon: Terminal },
  { id: 'alerts', labelKey: 'pg.cloud.nav.alerts', icon: Bell },
  { id: 'audit', labelKey: 'pg.cloud.nav.audit', icon: ScrollText },
  { id: 'settings', labelKey: 'pg.cloud.nav.settings', icon: SettingsIcon },
];

const fmtTime = (ms: number | null | undefined, locale: Locale) =>
  ms ? new Date(ms).toLocaleString(locale, { hour12: false }) : '—';

function CloudLangSelect({ className = '' }: { className?: string }) {
  const { mode, locale, setMode } = useI18n();
  return (
    <label className={`inline-flex items-center gap-1.5 text-xs text-slate-400 ${className}`}>
      <Globe size={13} aria-hidden="true" className="shrink-0" />
      <select
        aria-label={tPg('pg.cloud.lang.aria', undefined, locale)}
        value={mode}
        onChange={(e) => setMode(e.target.value as LocaleMode)}
        className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-300 outline-none hover:text-slate-100 focus:border-sky-500"
      >
        <option value="system">{tPg('pg.cloud.lang.system', undefined, locale)}</option>
        <option value="zh-CN">{localeNativeName('zh-CN')}</option>
        <option value="en-US">{localeNativeName('en-US')}</option>
      </select>
    </label>
  );
}

function Badge({ children, tone }: { children: React.ReactNode; tone?: string }) {
  const colors: Record<string, string> = {
    online: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    degraded: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    offline: 'bg-slate-500/15 text-slate-400 border-slate-500/30',
    high: 'bg-red-500/15 text-red-300 border-red-500/30',
    warning: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    info: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
    done: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    failed: 'bg-red-500/15 text-red-300 border-red-500/30',
    pending: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
    delivered: 'bg-violet-500/15 text-violet-300 border-violet-500/30',
    expired: 'bg-slate-500/15 text-slate-400 border-slate-500/30',
  };
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2 py-0.5 text-xs font-medium ${
        colors[tone || ''] || 'bg-slate-500/15 text-slate-300 border-slate-500/30'
      }`}
    >
      {children}
    </span>
  );
}

function Card({
  title,
  children,
  extra,
}: {
  title?: string;
  children: React.ReactNode;
  extra?: React.ReactNode;
}) {
  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 shadow-sm">
      {title && (
        <header className="mb-4 flex items-center justify-between">
          <h2 className="text-sm font-semibold tracking-wide text-slate-200">{title}</h2>
          {extra}
        </header>
      )}
      {children}
    </section>
  );
}

function Stat({ label, value, tone }: { label: string; value: string | number; tone?: string }) {
  return (
    <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4">
      <div className="text-xs text-slate-400">{label}</div>
      <div className={`mt-1 text-2xl font-semibold ${tone || 'text-slate-100'}`}>{value}</div>
    </div>
  );
}

function LoginView({ onLogin }: { onLogin: (me: Me) => void }) {
  const { locale } = useI18n();
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      onLogin(await api.login(username, password));
    } catch (err) {
      setError(err instanceof Error ? err.message : tPg('pg.cloud.login.failed', undefined, locale));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="relative flex min-h-screen items-center justify-center bg-slate-950 px-4">
      <CloudLangSelect className="absolute right-4 top-4" />
      <div className="w-full max-w-sm">
        <div className="mb-8 text-center">
          <div className="mx-auto mb-4 flex justify-center">
            <BrandLockup markHeight={40} />
          </div>
          <h1 className="text-xl font-semibold text-slate-100">{tPg('pg.cloud.title', undefined, locale)}</h1>
          <p className="mt-1 text-sm text-slate-400">{tPg('pg.cloud.subtitle', undefined, locale)}</p>
        </div>
        <form onSubmit={submit} className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-6">
          <div>
            <label className="mb-1 block text-xs text-slate-400">{tPg('pg.cloud.login.username', undefined, locale)}</label>
            <input
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 outline-none focus:border-sky-500"
              autoComplete="username"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs text-slate-400">{tPg('pg.cloud.login.password', undefined, locale)}</label>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 outline-none focus:border-sky-500"
              autoComplete="current-password"
            />
          </div>
          {error && <p className="text-sm text-red-400">{error}</p>}
          <button
            type="submit"
            disabled={busy}
            className="w-full rounded-lg bg-sky-600 px-4 py-2 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-50"
          >
            {busy ? tPg('pg.cloud.login.submitting', undefined, locale) : tPg('pg.cloud.login.submit', undefined, locale)}
          </button>
          <p className="text-center text-xs text-slate-500">
            {tPg('pg.cloud.login.bootstrapHint', undefined, locale)}
          </p>
        </form>
      </div>
    </div>
  );
}

function ChangePasswordView({ onDone }: { onDone: () => void }) {
  const { locale } = useI18n();
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [error, setError] = useState('');
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    try {
      await api.changePassword(current, next);
      onDone();
    } catch (err) {
      setError(err instanceof Error ? err.message : tPg('pg.cloud.pwd.failed', undefined, locale));
    }
  };
  return (
    <div className="relative flex min-h-screen items-center justify-center bg-slate-950 px-4">
      <CloudLangSelect className="absolute right-4 top-4" />
      <form onSubmit={submit} className="w-full max-w-sm space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-6">
        <h1 className="text-lg font-semibold text-slate-100">{tPg('pg.cloud.pwd.title', undefined, locale)}</h1>
        <p className="text-sm text-slate-400">{tPg('pg.cloud.pwd.desc', undefined, locale)}</p>
        <input
          type="password"
          placeholder={tPg('pg.cloud.pwd.current', undefined, locale)}
          value={current}
          onChange={(e) => setCurrent(e.target.value)}
          className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
        />
        <input
          type="password"
          placeholder={tPg('pg.cloud.pwd.next', undefined, locale)}
          value={next}
          onChange={(e) => setNext(e.target.value)}
          className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
        />
        {error && <p className="text-sm text-red-400">{error}</p>}
        <button className="w-full rounded-lg bg-sky-600 px-4 py-2 text-sm font-medium text-white hover:bg-sky-500">
          {tPg('pg.cloud.pwd.submit', undefined, locale)}
        </button>
      </form>
    </div>
  );
}

function OverviewView() {
  const { locale } = useI18n();
  const [data, setData] = useState<Summary | null>(null);
  const [error, setError] = useState('');
  const load = useCallback(() => {
    api
      .summary()
      .then((next) => {
        setData(next);
        setError('');
      })
      .catch((err) => setError(err.message));
  }, []);
  useEffect(() => {
    load();
    const timer = setInterval(load, 15000);
    return () => clearInterval(timer);
  }, [load]);

  if (error) return <p className="text-red-400">{error}</p>;
  if (!data) return <p className="text-slate-400">{tPg('pg.cloud.loading', undefined, locale)}</p>;
  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <Stat label={tPg('pg.cloud.overview.total', undefined, locale)} value={data.devicesTotal} />
        <Stat label={tPg('pg.cloud.overview.online', undefined, locale)} value={data.devicesOnline} tone="text-emerald-400" />
        <Stat label={tPg('pg.cloud.overview.degraded', undefined, locale)} value={data.devicesDegraded} tone="text-amber-400" />
        <Stat label={tPg('pg.cloud.overview.offline', undefined, locale)} value={data.devicesOffline} tone="text-slate-400" />
        <Stat label={tPg('pg.cloud.overview.pending', undefined, locale)} value={data.devicesPending} tone="text-sky-400" />
        <Stat label={tPg('pg.cloud.overview.revoked', undefined, locale)} value={data.devicesRevoked} tone="text-red-400" />
        <Stat label={tPg('pg.cloud.overview.alertsOpen', undefined, locale)} value={data.alertsOpen} tone={data.alertsHigh ? 'text-red-400' : ''} />
        <Stat label={tPg('pg.cloud.overview.aclVersion', undefined, locale)} value={data.aclVersion} />
      </div>
      <div className="grid gap-5 md:grid-cols-2">
        <Card title={tPg('pg.cloud.overview.versions', undefined, locale)}>
          {Object.keys(data.versionDistribution).length === 0 ? (
            <p className="text-sm text-slate-500">{tPg('pg.cloud.overview.noVersions', undefined, locale)}</p>
          ) : (
            <div className="space-y-2">
              {Object.entries(data.versionDistribution).map(([v, n]) => (
                <div key={v} className="flex items-center justify-between text-sm">
                  <span className="text-slate-300">{v}</span>
                  <span className="text-slate-400">{tPg('pg.cloud.overview.unitCount', { count: n }, locale)}</span>
                </div>
              ))}
            </div>
          )}
        </Card>
        <Card title={tPg('pg.cloud.overview.other', undefined, locale)}>
          <div className="grid grid-cols-2 gap-3 text-sm">
            <div><span className="text-slate-400">{tPg('pg.cloud.overview.networks', undefined, locale)}</span> <span className="ml-2 text-slate-200">{data.networks}</span></div>
            <div><span className="text-slate-400">{tPg('pg.cloud.overview.activeTokens', undefined, locale)}</span> <span className="ml-2 text-slate-200">{data.enrollmentActive}</span></div>
            <div><span className="text-slate-400">{tPg('pg.cloud.overview.pendingCommands', undefined, locale)}</span> <span className="ml-2 text-slate-200">{data.commandsPending}</span></div>
            <div><span className="text-slate-400">{tPg('pg.cloud.overview.sessions', undefined, locale)}</span> <span className="ml-2 text-slate-200">{data.sessions}</span></div>
          </div>
          <p className="mt-4 text-xs text-slate-500">
            {tPg('pg.cloud.overview.refreshedAt', { time: fmtTime(data.generatedAtMs, locale) }, locale)}
          </p>
        </Card>
      </div>
    </div>
  );
}

function DevicesView({
  canWrite,
  onSelect,
  refreshKey,
}: {
  canWrite: boolean;
  onSelect: (nodeId: string) => void;
  refreshKey: number;
}) {
  const { locale } = useI18n();
  const [list, setList] = useState<DeviceView[]>([]);
  const [query, setQuery] = useState('');
  const [status, setStatus] = useState('');
  const [error, setError] = useState('');
  const load = useCallback(() => {
    api
      .devices(status || undefined, query || undefined)
      .then((r) => setList(r.devices))
      .catch((err) => setError(err.message));
  }, [status, query]);
  useEffect(() => {
    load();
  }, [load, refreshKey]);

  const approve = async (nodeId: string) => {
    try {
      await api.approveDevice(nodeId);
      load();
    } catch (err) {
      setError(err instanceof Error ? err.message : tPg('pg.cloud.devices.approveFailed', undefined, locale));
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <input
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder={tPg('pg.cloud.devices.searchPlaceholder', undefined, locale)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
        />
        <select
          value={status}
          onChange={(e) => setStatus(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
        >
          <option value="">{tPg('pg.cloud.devices.allStatuses', undefined, locale)}</option>
          <option value="online">{tPg('pg.cloud.devices.online', undefined, locale)}</option>
          <option value="degraded">{tPg('pg.cloud.devices.degraded', undefined, locale)}</option>
          <option value="offline">{tPg('pg.cloud.devices.offline', undefined, locale)}</option>
          <option value="pending">{tPg('pg.cloud.devices.pending', undefined, locale)}</option>
          <option value="revoked">{tPg('pg.cloud.devices.revoked', undefined, locale)}</option>
        </select>
        <button onClick={load} className="rounded-lg border border-slate-700 px-3 py-2 text-sm text-slate-300 hover:bg-slate-800">
          <RefreshCw size={14} className="inline" /> {tPg('pg.cloud.refresh', undefined, locale)}
        </button>
      </div>
      {error && <p className="text-sm text-red-400">{error}</p>}
      <Card>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="text-xs text-slate-400">
              <tr className="border-b border-slate-800">
                <th className="py-2 pr-4">{tPg('pg.cloud.devices.colDevice', undefined, locale)}</th>
                <th className="py-2 pr-4">{tPg('pg.cloud.devices.colStatus', undefined, locale)}</th>
                <th className="py-2 pr-4">{tPg('pg.cloud.devices.colIp', undefined, locale)}</th>
                <th className="py-2 pr-4">{tPg('pg.cloud.devices.colVersion', undefined, locale)}</th>
                <th className="py-2 pr-4">{tPg('pg.cloud.devices.colHeartbeat', undefined, locale)}</th>
                <th className="py-2 pr-4">{tPg('pg.cloud.devices.colActions', undefined, locale)}</th>
              </tr>
            </thead>
            <tbody>
              {list.map((d) => (
                <tr key={d.nodeId} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                  <td className="py-2 pr-4">
                    <button className="text-sky-400 hover:underline" onClick={() => onSelect(d.nodeId)}>
                      {d.alias || d.hostname}
                    </button>
                    <div className="text-xs text-slate-500">{d.nodeId}</div>
                  </td>
                  <td className="py-2 pr-4">
                    <Badge tone={d.online}>{d.online}</Badge>
                    <span className="ml-1 text-xs text-slate-500">{d.status}</span>
                  </td>
                  <td className="py-2 pr-4 font-mono text-xs text-slate-300">{d.virtualIpv4 || '—'}</td>
                  <td className="py-2 pr-4 text-slate-300">{d.version || '—'}</td>
                  <td className="py-2 pr-4 text-slate-400">{fmtTime(d.lastOkMs, locale)}</td>
                  <td className="py-2 pr-4">
                    {d.status === 'pending' && canWrite && (
                      <button onClick={() => approve(d.nodeId)} className="rounded bg-emerald-600/20 px-2 py-1 text-xs text-emerald-300 hover:bg-emerald-600/30">
                        {tPg('pg.cloud.devices.approve', undefined, locale)}
                      </button>
                    )}
                    <button onClick={() => onSelect(d.nodeId)} className="ml-2 text-xs text-slate-400 hover:text-slate-200">
                      {tPg('pg.cloud.devices.details', undefined, locale)}
                    </button>
                  </td>
                </tr>
              ))}
              {list.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-500">
                    {tPg('pg.cloud.devices.empty', undefined, locale)}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}

function DeviceDetailView({
  nodeId,
  canWrite,
  onBack,
}: {
  nodeId: string;
  canWrite: boolean;
  onBack: () => void;
}) {
  const { locale } = useI18n();
  const [detail, setDetail] = useState<api.DeviceDetail | null>(null);
  const [error, setError] = useState('');
  const [notes, setNotes] = useState('');
  const load = useCallback(() => {
    api
      .deviceDetail(nodeId)
      .then((d) => {
        setDetail(d);
        setNotes(d.device.notes || '');
      })
      .catch((err) => setError(err.message));
  }, [nodeId]);
  useEffect(() => {
    load();
  }, [load]);

  const [dispatching, setDispatching] = useState(false);
  const [receipt, setReceipt] = useState('');
  const canCollect = detail?.device.status === 'approved' && !detail.device.blocked && (detail.supportedActions ?? ['collect_diagnostics']).includes('collect_diagnostics');
  const dispatch = async () => {
    if (!canCollect || dispatching) return;
    setDispatching(true);
    try {
      const queued = await api.createCommand({ nodeId, action: 'collect_diagnostics' });
      setReceipt(tPg('pg.cloud.detail.queuedReceipt', { id: queued.id }, locale));
      setError('');
      load();
    } catch (err) {
      setError(err instanceof Error ? err.message : tPg('pg.cloud.detail.dispatchFailed', undefined, locale));
    } finally {
      setDispatching(false);
    }
  };
  const saveNotes = async () => {
    try {
      await api.patchDevice(nodeId, { notes });
      load();
    } catch (err) {
      setError(err instanceof Error ? err.message : tPg('pg.cloud.detail.saveFailed', undefined, locale));
    }
  };
  const revoke = async () => {
    if (!window.confirm(tPg('pg.cloud.detail.revokeConfirm', { id: nodeId }, locale))) return;
    try {
      await api.revokeDevice(nodeId, tPg('pg.cloud.detail.revokeReason', undefined, locale));
      load();
    } catch (err) {
      setError(err instanceof Error ? err.message : tPg('pg.cloud.detail.revokeFailed', undefined, locale));
    }
  };

  if (error) return <p className="text-red-400">{error}</p>;
  if (!detail) return <p className="text-slate-400">{tPg('pg.cloud.loading', undefined, locale)}</p>;
  const d = detail.device;
  return (
    <div className="space-y-5">
      <button onClick={onBack} className="text-sm text-sky-400 hover:underline">{tPg('pg.cloud.detail.back', undefined, locale)}</button>
      <div className="grid gap-5 md:grid-cols-2">
        <Card title={tPg('pg.cloud.detail.basicInfo', undefined, locale)}>
          <dl className="space-y-2 text-sm">
            <div className="flex justify-between"><dt className="text-slate-400">Node ID</dt><dd className="font-mono text-slate-200">{d.nodeId}</dd></div>
            <div className="flex justify-between"><dt className="text-slate-400">{tPg('pg.cloud.detail.alias', undefined, locale)}</dt><dd className="text-slate-200">{d.alias}</dd></div>
            <div className="flex justify-between"><dt className="text-slate-400">{tPg('pg.cloud.detail.platformArch', undefined, locale)}</dt><dd className="text-slate-200">{d.platform || '—'} / {d.osArch}</dd></div>
            <div className="flex justify-between"><dt className="text-slate-400">{tPg('pg.cloud.detail.version', undefined, locale)}</dt><dd className="text-slate-200">{d.version || '—'}</dd></div>
            <div className="flex justify-between"><dt className="text-slate-400">{tPg('pg.cloud.detail.virtualIp', undefined, locale)}</dt><dd className="font-mono text-slate-200">{d.virtualIpv4 || '—'}</dd></div>
            <div className="flex justify-between"><dt className="text-slate-400">{tPg('pg.cloud.detail.onlineStatus', undefined, locale)}</dt><dd><Badge tone={d.online}>{d.online}</Badge></dd></div>
            <div className="flex justify-between"><dt className="text-slate-400">{tPg('pg.cloud.detail.authStatus', undefined, locale)}</dt><dd><Badge tone={d.status}>{d.status}</Badge></dd></div>
            <div className="flex justify-between"><dt className="text-slate-400">{tPg('pg.cloud.detail.lastIp', undefined, locale)}</dt><dd className="font-mono text-slate-200">{d.lastIp || '—'}</dd></div>
            <div className="flex justify-between"><dt className="text-slate-400">{tPg('pg.cloud.detail.lastHeartbeat', undefined, locale)}</dt><dd className="text-slate-200">{fmtTime(d.lastOkMs, locale)}</dd></div>
            <div className="flex justify-between"><dt className="text-slate-400">{tPg('pg.cloud.detail.aclVersion', undefined, locale)}</dt><dd className="text-slate-200">{detail.aclVersion}</dd></div>
          </dl>
          {canWrite && (
            <div className="mt-4 flex gap-2">
              <input value={notes} onChange={(e) => setNotes(e.target.value)} placeholder={tPg('pg.cloud.detail.notesPlaceholder', undefined, locale)} className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100" />
              <button onClick={saveNotes} className="rounded-lg bg-slate-700 px-3 py-2 text-sm text-slate-100">{tPg('pg.cloud.detail.save', undefined, locale)}</button>
              {d.status !== 'revoked' && (
                <button onClick={revoke} className="rounded-lg bg-red-600/20 px-3 py-2 text-sm text-red-300">{tPg('pg.cloud.detail.revoke', undefined, locale)}</button>
              )}
            </div>
          )}
        </Card>
        <Card title={tPg('pg.cloud.detail.diagTitle', undefined, locale)}>
          <p className="text-sm text-slate-400">
            {tPg('pg.cloud.detail.diagDescBefore', undefined, locale)}{' '}
            <code className="rounded bg-slate-800 px-1">collect_diagnostics</code>{' '}
            {tPg('pg.cloud.detail.diagDescAfter', undefined, locale)}
          </p>
          <div className="mt-3 max-h-64 overflow-auto rounded-lg bg-slate-950 p-3 font-mono text-xs text-slate-300">
            {detail.logs.length === 0 ? (
              <span className="text-slate-600">{tPg('pg.cloud.detail.noLogs', undefined, locale)}</span>
            ) : (
              detail.logs.map((line, i) => <div key={i}>{line}</div>)
            )}
          </div>
          {canWrite && (
            <div className="mt-3 flex gap-2">
              <button disabled={!canCollect || dispatching} onClick={dispatch} className="rounded-lg bg-sky-600 px-3 py-2 text-sm text-white disabled:opacity-50">{tPg('pg.cloud.detail.collectBtn', undefined, locale)}</button>
              <span className="text-xs text-slate-400">{receipt || tPg('pg.cloud.detail.dispatchHint', undefined, locale)}</span>
            </div>
          )}
        </Card>
      </div>
      <Card title={tPg('pg.cloud.detail.deviceCommands', undefined, locale)}>
        <button type="button" onClick={load} className="text-sm text-sky-400">{tPg('pg.cloud.detail.refreshResults', undefined, locale)}</button>
        <CommandTable commands={detail.commands} />
      </Card>
      <Card title={tPg('pg.cloud.detail.relatedAlerts', undefined, locale)}>
        <AlertTable alerts={detail.alerts} />
      </Card>
    </div>
  );
}

const CMD_STATE_KEYS = {
  pending: 'pg.cloud.cmd.state.pending',
  delivered: 'pg.cloud.cmd.state.delivered',
  done: 'pg.cloud.cmd.state.done',
  failed: 'pg.cloud.cmd.state.failed',
  expired: 'pg.cloud.cmd.state.expired',
} as const;

function CommandTable({ commands }: { commands: CommandView[] }) {
  const { locale } = useI18n();
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead className="text-xs text-slate-400">
          <tr className="border-b border-slate-800">
            <th className="py-2 pr-4">{tPg('pg.cloud.cmd.colAction', undefined, locale)}</th>
            <th className="py-2 pr-4">{tPg('pg.cloud.cmd.colState', undefined, locale)}</th>
            <th className="py-2 pr-4">{tPg('pg.cloud.cmd.colIssuedAt', undefined, locale)}</th>
            <th className="py-2 pr-4">{tPg('pg.cloud.cmd.colResult', undefined, locale)}</th>
          </tr>
        </thead>
        <tbody>
          {commands.map((c) => {
            const stateKey = CMD_STATE_KEYS[c.state as keyof typeof CMD_STATE_KEYS];
            return (
              <tr key={c.id} className="border-b border-slate-800/60">
                <td className="py-2 pr-4 text-slate-200">{c.action}<div className="text-xs text-slate-500">{c.id}</div></td>
                <td className="py-2 pr-4"><Badge tone={c.state}>{stateKey ? tPg(stateKey, undefined, locale) : c.state}</Badge></td>
                <td className="py-2 pr-4 text-slate-400">{fmtTime(c.issuedAtMs, locale)}</td>
                <td className="py-2 pr-4 text-slate-400">{c.result ? c.result.slice(0, 120) : '—'}</td>
              </tr>
            );
          })}
          {commands.length === 0 && <tr><td colSpan={4} className="py-6 text-center text-slate-500">{tPg('pg.cloud.cmd.empty', undefined, locale)}</td></tr>}
        </tbody>
      </table>
    </div>
  );
}

function AlertTable({ alerts }: { alerts: AlertView[] }) {
  const { locale } = useI18n();
  return (
    <div className="space-y-2">
      {alerts.map((a) => (
        <div key={a.id} className="flex items-start gap-3 rounded-lg border border-slate-800 p-3">
          <Badge tone={a.severity}>{a.severity}</Badge>
          <div className="flex-1">
            <div className="text-sm text-slate-200">{a.message}</div>
            <div className="text-xs text-slate-500">{a.kind} · {a.nodeId || tPg('pg.cloud.alerts.global', undefined, locale)} · {fmtTime(a.openedAtMs, locale)}</div>
          </div>
          {a.closedAtMs && <Badge>{tPg('pg.cloud.alerts.resolved', undefined, locale)}</Badge>}
        </div>
      ))}
      {alerts.length === 0 && <p className="py-4 text-center text-sm text-slate-500">{tPg('pg.cloud.alerts.empty', undefined, locale)}</p>}
    </div>
  );
}

function NetworksView({ canWrite }: { canWrite: boolean }) {
  const { locale } = useI18n();
  const [list, setList] = useState<NetworkView[]>([]);
  const [name, setName] = useState('');
  const [pool, setPool] = useState('10.77.0.0/24');
  const [acl, setAcl] = useState<unknown>(null);
  const [error, setError] = useState('');
  const load = useCallback(() => {
    api.networks().then((r) => setList(r.networks)).catch((e) => setError(e.message));
    api.currentAcl().then(setAcl).catch(() => setAcl(null));
  }, []);
  useEffect(() => { load(); }, [load]);
  const create = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.createNetwork({ name, ipv4Pool: pool });
      setName('');
      load();
    } catch (err) {
      setError(err instanceof Error ? err.message : tPg('pg.cloud.net.createFailed', undefined, locale));
    }
  };
  return (
    <div className="space-y-5">
      <Card title={tPg('pg.cloud.net.title', undefined, locale)}>
        <div className="space-y-2">
          {list.map((n) => (
            <div key={n.id} className="flex items-center justify-between rounded-lg border border-slate-800 p-3">
              <div>
                <div className="text-sm text-slate-200">{n.name}</div>
                <div className="font-mono text-xs text-slate-500">{n.ipv4Pool} · {tPg('pg.cloud.net.members', { count: n.memberCount }, locale)} · ACL v{n.aclVersion}</div>
              </div>
            </div>
          ))}
          {list.length === 0 && <p className="text-sm text-slate-500">{tPg('pg.cloud.net.empty', undefined, locale)}</p>}
        </div>
      </Card>
      {canWrite && (
        <Card title={tPg('pg.cloud.net.createTitle', undefined, locale)}>
          <form onSubmit={create} className="flex flex-wrap items-end gap-3">
            <div><label className="mb-1 block text-xs text-slate-400">{tPg('pg.cloud.net.name', undefined, locale)}</label><input value={name} onChange={(e) => setName(e.target.value)} className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100" /></div>
            <div><label className="mb-1 block text-xs text-slate-400">{tPg('pg.cloud.net.pool', undefined, locale)}</label><input value={pool} onChange={(e) => setPool(e.target.value)} className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100" /></div>
            <button className="rounded-lg bg-sky-600 px-4 py-2 text-sm text-white">{tPg('pg.cloud.net.create', undefined, locale)}</button>
          </form>
        </Card>
      )}
      <Card title={tPg('pg.cloud.net.aclTitle', undefined, locale)}>
        <pre className="max-h-64 overflow-auto rounded-lg bg-slate-950 p-3 text-xs text-slate-300">
          {acl ? JSON.stringify(acl, null, 2) : tPg('pg.cloud.net.aclEmpty', undefined, locale)}
        </pre>
        <p className="mt-2 text-xs text-slate-500">{tPg('pg.cloud.net.aclHint', undefined, locale)}</p>
      </Card>
      {error && <p className="text-sm text-red-400">{error}</p>}
    </div>
  );
}

function EnrollmentView({ canWrite }: { canWrite: boolean }) {
  const { locale } = useI18n();
  const [list, setList] = useState<EnrollmentToken[]>([]);
  const [created, setCreated] = useState<{ token: string; joinCommand: string } | null>(null);
  const [ttl, setTtl] = useState(60);
  const [uses, setUses] = useState(1);
  const [error, setError] = useState('');
  const load = useCallback(() => {
    api.tokens().then((r) => setList(r.tokens)).catch((e) => setError(e.message));
  }, []);
  useEffect(() => { load(); }, [load]);
  const create = async () => {
    try {
      const t = await api.createToken({ ttlMinutes: ttl, maxUses: uses });
      setCreated({ token: t.token, joinCommand: t.joinCommand });
      load();
    } catch (err) {
      setError(err instanceof Error ? err.message : tPg('pg.cloud.enroll.createFailed', undefined, locale));
    }
  };
  const copy = (text: string) => navigator.clipboard.writeText(text).then(() => setError(tPg('pg.cloud.enroll.copied', undefined, locale)));
  return (
    <div className="space-y-5">
      {created && (
        <Card title={tPg('pg.cloud.enroll.newToken', undefined, locale)}>
          <div className="space-y-2">
            <div className="flex items-center gap-2">
              <code className="flex-1 break-all rounded bg-slate-950 p-2 font-mono text-xs text-emerald-300">{created.token}</code>
              <button onClick={() => copy(created.token)} className="rounded border border-slate-700 px-2 py-1 text-xs text-slate-300"><Copy size={12} /> {tPg('pg.cloud.enroll.copy', undefined, locale)}</button>
            </div>
            <div className="flex items-center gap-2">
              <code className="flex-1 break-all rounded bg-slate-950 p-2 font-mono text-xs text-slate-300">{created.joinCommand}</code>
              <button onClick={() => copy(created.joinCommand)} className="rounded border border-slate-700 px-2 py-1 text-xs text-slate-300"><Copy size={12} /> {tPg('pg.cloud.enroll.copy', undefined, locale)}</button>
            </div>
            <button onClick={() => setCreated(null)} className="text-xs text-slate-500 hover:text-slate-300">{tPg('pg.cloud.enroll.hide', undefined, locale)}</button>
          </div>
        </Card>
      )}
      <Card title={tPg('pg.cloud.enroll.listTitle', undefined, locale)}>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="text-xs text-slate-400"><tr className="border-b border-slate-800"><th className="py-2 pr-4">ID</th><th className="py-2 pr-4">{tPg('pg.cloud.enroll.colExpires', undefined, locale)}</th><th className="py-2 pr-4">{tPg('pg.cloud.enroll.colUses', undefined, locale)}</th><th className="py-2 pr-4">{tPg('pg.cloud.enroll.colStatus', undefined, locale)}</th><th className="py-2 pr-4">{tPg('pg.cloud.enroll.colNote', undefined, locale)}</th></tr></thead>
            <tbody>
              {list.map((t) => (
                <tr key={t.id} className="border-b border-slate-800/60">
                  <td className="py-2 pr-4 font-mono text-xs text-slate-200">{t.id}</td>
                  <td className="py-2 pr-4 text-slate-400">{fmtTime(t.expiresAtMs, locale)}</td>
                  <td className="py-2 pr-4 text-slate-400">{t.usedCount}/{t.maxUses}</td>
                  <td className="py-2 pr-4"><Badge tone={t.revoked || t.expired ? 'offline' : 'online'}>{t.revoked ? tPg('pg.cloud.enroll.revoked', undefined, locale) : t.expired ? tPg('pg.cloud.enroll.expired', undefined, locale) : tPg('pg.cloud.enroll.active', undefined, locale)}</Badge></td>
                  <td className="py-2 pr-4 text-slate-400">{t.note || '—'}</td>
                </tr>
              ))}
              {list.length === 0 && <tr><td colSpan={5} className="py-6 text-center text-slate-500">{tPg('pg.cloud.enroll.empty', undefined, locale)}</td></tr>}
            </tbody>
          </table>
        </div>
      </Card>
      {canWrite && (
        <Card title={tPg('pg.cloud.enroll.issueTitle', undefined, locale)}>
          <div className="flex flex-wrap items-end gap-3">
            <div><label className="mb-1 block text-xs text-slate-400">{tPg('pg.cloud.enroll.ttl', undefined, locale)}</label><input type="number" value={ttl} onChange={(e) => setTtl(Number(e.target.value))} className="w-32 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100" /></div>
            <div><label className="mb-1 block text-xs text-slate-400">{tPg('pg.cloud.enroll.maxUses', undefined, locale)}</label><input type="number" value={uses} onChange={(e) => setUses(Number(e.target.value))} className="w-32 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100" /></div>
            <button onClick={create} className="flex items-center gap-1 rounded-lg bg-sky-600 px-4 py-2 text-sm text-white"><Plus size={14} /> {tPg('pg.cloud.enroll.issueBtn', undefined, locale)}</button>
          </div>
          <p className="mt-3 text-xs text-slate-500">{tPg('pg.cloud.enroll.hint', undefined, locale)}</p>
        </Card>
      )}
      {error && <p className="text-sm text-sky-400">{error}</p>}
    </div>
  );
}

function CommandsView() {
  const { locale } = useI18n();
  const [list, setList] = useState<CommandView[]>([]);
  const [error, setError] = useState('');
  const load = useCallback(() => {
    api
      .commands()
      .then((r) => {
        setList(r.commands);
        setError('');
      })
      .catch((e) => setError(e.message));
  }, []);
  useEffect(() => {
    load();
    const timer = setInterval(load, 10000);
    return () => clearInterval(timer);
  }, [load]);
  return (
    <div className="space-y-4">
      {error && <p className="text-sm text-red-400">{error}</p>}
      <Card title={tPg('pg.cloud.commands.title', undefined, locale)}>
        <CommandTable commands={list} />
      </Card>
    </div>
  );
}

function AlertsView({ canWrite }: { canWrite: boolean }) {
  const { locale } = useI18n();
  const [list, setList] = useState<AlertView[]>([]);
  const [error, setError] = useState('');
  const load = useCallback(() => {
    api.alerts().then((r) => setList(r.alerts)).catch((e) => setError(e.message));
  }, []);
  useEffect(() => { load(); }, [load]);
  const ack = async (id: string) => {
    try {
      await api.ackAlert(id);
      load();
    } catch (err) {
      setError(err instanceof Error ? err.message : tPg('pg.cloud.alerts.ackFailed', undefined, locale));
    }
  };
  return (
    <div className="space-y-4">
      {error && <p className="text-sm text-red-400">{error}</p>}
      <Card title={tPg('pg.cloud.alerts.cardTitle', undefined, locale)}>
        <AlertTable alerts={list} />
        {canWrite && list.some((a) => a.closedAtMs === null && !a.ackedAtMs) && (
          <button onClick={() => Promise.all(list.filter((a) => !a.closedAtMs && !a.ackedAtMs).map((a) => ack(a.id)))} className="mt-3 rounded-lg border border-slate-700 px-3 py-2 text-sm text-slate-300">
            {tPg('pg.cloud.alerts.ackAll', undefined, locale)}
          </button>
        )}
      </Card>
    </div>
  );
}

function AuditViewPage() {
  const { locale } = useI18n();
  const [entries, setEntries] = useState<AuditView[]>([]);
  const [kind, setKind] = useState('all');
  const [error, setError] = useState('');
  const load = useCallback(() => {
    api.audit(200, undefined, kind).then((r) => setEntries(r.entries)).catch((e) => setError(e.message));
  }, [kind]);
  useEffect(() => { load(); }, [load]);
  return (
    <div className="space-y-4">
      <div className="flex items-center gap-3">
        <select value={kind} onChange={(e) => setKind(e.target.value)} className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100">
          <option value="all">{tPg('pg.cloud.audit.all', undefined, locale)}</option>
          <option value="admin">{tPg('pg.cloud.audit.admin', undefined, locale)}</option>
          <option value="node">{tPg('pg.cloud.audit.node', undefined, locale)}</option>
        </select>
        <a href={api.exportAuditUrl(kind)} className="flex items-center gap-1 rounded-lg border border-slate-700 px-3 py-2 text-sm text-slate-300"><Download size={14} /> {tPg('pg.cloud.audit.exportCsv', undefined, locale)}</a>
      </div>
      {error && <p className="text-sm text-red-400">{error}</p>}
      <Card>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="text-xs text-slate-400"><tr className="border-b border-slate-800"><th className="py-2 pr-4">{tPg('pg.cloud.audit.colTime', undefined, locale)}</th><th className="py-2 pr-4">{tPg('pg.cloud.audit.colActor', undefined, locale)}</th><th className="py-2 pr-4">{tPg('pg.cloud.audit.colAction', undefined, locale)}</th><th className="py-2 pr-4">{tPg('pg.cloud.audit.colTarget', undefined, locale)}</th><th className="py-2 pr-4">{tPg('pg.cloud.audit.colDetail', undefined, locale)}</th></tr></thead>
            <tbody>
              {entries.map((e) => (
                <tr key={`${e.kind}-${e.id}`} className="border-b border-slate-800/60">
                  <td className="py-2 pr-4 text-slate-400">{fmtTime(e.atMs, locale)}</td>
                  <td className="py-2 pr-4 text-slate-200">{e.actor}<div className="text-xs text-slate-500">{e.kind}</div></td>
                  <td className="py-2 pr-4 font-mono text-xs text-sky-300">{e.action}</td>
                  <td className="py-2 pr-4 font-mono text-xs text-slate-400">{e.target || '—'}</td>
                  <td className="py-2 pr-4 text-slate-400">{e.detail}</td>
                </tr>
              ))}
              {entries.length === 0 && <tr><td colSpan={5} className="py-6 text-center text-slate-500">{tPg('pg.cloud.audit.empty', undefined, locale)}</td></tr>}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}

function SettingsView({ me }: { me: Me }) {
  const { locale } = useI18n();
  const [users, setUsers] = useState<UserView[]>([]);
  const [newUser, setNewUser] = useState({ username: '', role: 'viewer' });
  const [created, setCreated] = useState<{ username: string; password?: string } | null>(null);
  const [error, setError] = useState('');
  const [backupInfo, setBackupInfo] = useState<{ file: string | null; bytes: number } | null>(null);
  const [backupList, setBackupList] = useState<api.BackupView[]>([]);
  const [restoreInfo, setRestoreInfo] = useState<api.RestoreResult | null>(null);
  const loadBackups = useCallback(() => {
    api.backups().then((r) => setBackupList(r.backups)).catch((e) => setError(e.message));
  }, []);
  const load = useCallback(() => {
    if (me.role === 'admin') {
      api.users().then((r) => setUsers(r.users)).catch((e) => setError(e.message));
      loadBackups();
    }
  }, [me.role, loadBackups]);
  useEffect(() => { load(); }, [load]);
  const addUser = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const r = await api.createUser(newUser);
      setCreated({ username: r.username, password: r.initialPassword });
      setNewUser({ username: '', role: 'viewer' });
      load();
    } catch (err) {
      setError(err instanceof Error ? err.message : tPg('pg.cloud.settings.createFailed', undefined, locale));
    }
  };
  const doBackup = async () => {
    try {
      const r = await api.backup();
      setBackupInfo({ file: r.file, bytes: r.bytes });
      loadBackups();
    } catch (err) {
      setError(err instanceof Error ? err.message : tPg('pg.cloud.settings.backupFailed', undefined, locale));
    }
  };
  const doRestore = async (name: string) => {
    if (!window.confirm(tPg('pg.cloud.settings.restoreConfirm', { name }, locale))) return;
    try {
      const r = await api.restoreBackup(name);
      setRestoreInfo(r);
      setError('');
      loadBackups();
    } catch (err) {
      setError(err instanceof Error ? err.message : tPg('pg.cloud.settings.restoreFailed', undefined, locale));
    }
  };
  return (
    <div className="space-y-5">
      <Card title={tPg('pg.cloud.settings.account', undefined, locale)}>
        <div className="text-sm text-slate-200">{me.username} <Badge tone="info">{me.role}</Badge></div>
      </Card>
      {me.role === 'admin' && (
        <>
          <Card title={tPg('pg.cloud.settings.users', undefined, locale)}>
            <div className="space-y-2">
              {users.map((u) => (
                <div key={u.id} className="flex items-center justify-between rounded-lg border border-slate-800 p-3 text-sm">
                  <div><span className="text-slate-200">{u.username}</span> <Badge tone="info">{u.role}</Badge> {u.disabled && <Badge tone="offline">{tPg('pg.cloud.settings.disabled', undefined, locale)}</Badge>}</div>
                  <div className="text-xs text-slate-500">{tPg('pg.cloud.settings.createdAt', { time: fmtTime(u.createdAtMs, locale) }, locale)}</div>
                </div>
              ))}
            </div>
            <form onSubmit={addUser} className="mt-4 flex flex-wrap items-end gap-3">
              <div><label className="mb-1 block text-xs text-slate-400">{tPg('pg.cloud.settings.username', undefined, locale)}</label><input value={newUser.username} onChange={(e) => setNewUser({ ...newUser, username: e.target.value })} className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100" /></div>
              <div><label className="mb-1 block text-xs text-slate-400">{tPg('pg.cloud.settings.role', undefined, locale)}</label><select value={newUser.role} onChange={(e) => setNewUser({ ...newUser, role: e.target.value })} className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"><option value="viewer">viewer</option><option value="operator">operator</option><option value="admin">admin</option></select></div>
              <button className="rounded-lg bg-sky-600 px-4 py-2 text-sm text-white">{tPg('pg.cloud.settings.createUser', undefined, locale)}</button>
            </form>
            {created && (
              <div className="mt-3 rounded-lg border border-emerald-700/50 bg-emerald-500/5 p-3 text-sm">
                {tPg('pg.cloud.settings.userCreated', { username: created.username }, locale)}
                {created.password && <>{tPg('pg.cloud.settings.initialPassword', undefined, locale)}<code className="ml-1 font-mono text-emerald-300">{created.password}</code></>}
              </div>
            )}
          </Card>
          <Card title={tPg('pg.cloud.settings.backups', undefined, locale)}>
            <button onClick={doBackup} className="rounded-lg border border-slate-700 px-4 py-2 text-sm text-slate-200">{tPg('pg.cloud.settings.backupNow', undefined, locale)}</button>
            {backupInfo && <p className="mt-2 text-sm text-emerald-400">{tPg('pg.cloud.settings.backupDone', { file: backupInfo.file, bytes: backupInfo.bytes }, locale)}</p>}
            <div className="mt-4 space-y-2">
              <div className="text-xs text-slate-400">{tPg('pg.cloud.settings.availableBackups', undefined, locale)}</div>
              {backupList.map((b) => (
                <div key={b.name} className="flex items-center justify-between rounded-lg border border-slate-800 p-2 text-sm">
                  <div>
                    <div className="font-mono text-xs text-slate-200">{b.name}</div>
                    <div className="text-xs text-slate-500">{tPg('pg.cloud.settings.backupMeta', { time: new Date(b.createdAtMs).toLocaleString(locale), devices: b.devices, aclVersion: b.aclVersion, bytes: b.bytes }, locale)}</div>
                  </div>
                  <button onClick={() => doRestore(b.name)} className="rounded border border-red-800/60 px-2 py-1 text-xs text-red-300 hover:bg-red-500/10">{tPg('pg.cloud.settings.restore', undefined, locale)}</button>
                </div>
              ))}
              {backupList.length === 0 && <p className="text-sm text-slate-500">{tPg('pg.cloud.settings.noBackups', undefined, locale)}</p>}
            </div>
            {restoreInfo && (
              <div className="mt-3 rounded-lg border border-amber-700/50 bg-amber-500/5 p-3 text-sm text-amber-300">
                {tPg('pg.cloud.settings.restoredBefore', { from: restoreInfo.restoredFrom, snapshot: restoreInfo.snapshotBefore }, locale)}{' '}
                <strong>{tPg('pg.cloud.settings.restoredRestart', undefined, locale)}</strong>
              </div>
            )}
          </Card>
        </>
      )}
      {error && <p className="text-sm text-red-400">{error}</p>}
    </div>
  );
}

export default function CloudApp() {
  const { locale } = useI18n();
  const [me, setMe] = useState<Me | null>(null);
  const [checking, setChecking] = useState(true);
  const [view, setView] = useState<ViewId>('overview');
  const [detailNode, setDetailNode] = useState<string | null>(null);
  const [refreshKey, setRefreshKey] = useState(0);
  const [error, setError] = useState('');

  useEffect(() => {
    api
      .fetchMe()
      .then(setMe)
      .catch(() => setMe(null))
      .finally(() => setChecking(false));
  }, []);

  const handleLogin = (m: Me) => {
    setMe(m);
    if (m.mustChangePassword) return;
  };
  const doLogout = async () => {
    try { await api.logout(); } catch { /* ignore */ }
    api.setCsrf('');
    setMe(null);
  };

  if (checking) {
    return <div className="flex min-h-screen items-center justify-center bg-slate-950 text-slate-400">{tPg('pg.cloud.loading', undefined, locale)}</div>;
  }
  if (!me) return <LoginView onLogin={handleLogin} />;
  if (me.mustChangePassword) {
    return <ChangePasswordView onDone={async () => setMe(await api.fetchMe())} />;
  }

  const canWrite = me.role !== 'viewer';
  const currentNav = NAV.find((n) => n.id === view);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <aside className="fixed inset-y-0 left-0 z-20 w-60 border-r border-slate-800 bg-slate-900/80 p-4 backdrop-blur">
        <div className="mb-6 flex items-center gap-3 px-2">
          <BrandLockup markHeight={28} />
          <div className="border-l border-slate-800 pl-3 text-xs text-slate-500">{tPg('pg.cloud.title', undefined, locale)}</div>
        </div>
        <nav className="space-y-1">
          {NAV.map((n) => {
            const Icon = n.icon;
            return (
              <button
                key={n.id}
                onClick={() => { setView(n.id); setDetailNode(null); }}
                className={`flex w-full items-center gap-3 rounded-lg px-3 py-2 text-sm transition ${
                  view === n.id ? 'bg-sky-500/15 text-sky-300' : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-200'
                }`}
              >
                <Icon size={17} /> {tPg(n.labelKey, undefined, locale)}
              </button>
            );
          })}
        </nav>
        <div className="absolute inset-x-4 bottom-4">
          <div className="mb-2 flex items-center gap-2 text-xs text-slate-400">
            <Users size={14} /> {me.username} <Badge tone="info">{me.role}</Badge>
          </div>
          <button onClick={doLogout} className="flex items-center gap-2 text-xs text-slate-500 hover:text-slate-300"><LogOut size={14} /> {tPg('pg.cloud.logout', undefined, locale)}</button>
        </div>
      </aside>
      <main className="ml-60 p-6">
        <header className="mb-6 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-slate-300">
            {currentNav && <currentNav.icon size={20} />}
            <h1 className="text-lg font-semibold">{currentNav ? tPg(currentNav.labelKey, undefined, locale) : null}</h1>
          </div>
          <div className="flex items-center gap-2">
            <CloudLangSelect />
            <button onClick={() => setRefreshKey((n) => n + 1)} className="rounded-lg border border-slate-700 px-3 py-2 text-xs text-slate-400 hover:text-slate-200"><RefreshCw size={13} className="inline" /> {tPg('pg.cloud.refresh', undefined, locale)}</button>
          </div>
        </header>
        {error && <div className="mb-4 flex items-center gap-2 rounded-lg border border-red-800 bg-red-500/10 p-3 text-sm text-red-300"><AlertTriangle size={16} /> {error}<button onClick={() => setError('')} className="ml-auto"><X size={14} /></button></div>}
        {view === 'overview' && <OverviewView />}
        {view === 'devices' && (detailNode ? (
          <DeviceDetailView key={detailNode} nodeId={detailNode} canWrite={canWrite} onBack={() => setDetailNode(null)} />
        ) : (
          <DevicesView canWrite={canWrite} onSelect={setDetailNode} refreshKey={refreshKey} />
        ))}
        {view === 'networks' && <NetworksView canWrite={canWrite} />}
        {view === 'enrollment' && <EnrollmentView canWrite={canWrite} />}
        {view === 'commands' && <CommandsView />}
        {view === 'alerts' && <AlertsView canWrite={canWrite} />}
        {view === 'audit' && <AuditViewPage />}
        {view === 'settings' && <SettingsView me={me} />}
      </main>
    </div>
  );
}
