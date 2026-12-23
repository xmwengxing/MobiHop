import { useEffect, useRef, useState } from 'react';
import { Bot, Home, MoreHorizontal, Network, Puzzle, ScrollText, Stethoscope, TerminalSquare, type LucideIcon } from 'lucide-react';
import { getApiBase, getToken } from './api/config';
import { AppHeader, ApprovalNotifier, BackendOfflineBanner, Modal, TokenDialog, WindowResizeHandles, useApprovalInbox } from './components';
import { SurfaceLink } from './components/SurfaceLink';
import { shellInfo } from './desktop/shell';
import { useBackendStatus } from './hooks/useBackendStatus';
import { useWebSocket } from './hooks/useWebSocket';
import { useI18n, type LocaleMode } from './i18n';
import { GUI_VIEWS, guiViewLabelKey, readGuiRoute, type GuiViewId } from './navigation';
import { useTheme } from './theme/useTheme';
import type { ThemeMode } from './theme/theme';
import { GuiAgentsPage, GuiDoctorPage, GuiLogsPage, GuiNetworkPage, GuiOverviewPage } from './views/gui/GuiPages';
import { GuiPluginsPage } from './views/gui/GuiPluginsPage';
import { GuiRemotePage } from './views/gui/GuiRemotePage';

const icons: Record<GuiViewId, LucideIcon> = {
  overview: Home, network: Network, plugins: Puzzle, remote: TerminalSquare, doctor: Stethoscope, agents: Bot, logs: ScrollText,
};

const drawerTabs = [
  ['settings', 'common.drawer.settings'],
  ['logs', 'common.drawer.logs'],
  ['device', 'common.drawer.device'],
] as const;
type DrawerTab = typeof drawerTabs[number][0];

const THEME_OPTIONS: readonly { mode: ThemeMode; labelKey: 'common.theme.system' | 'common.theme.light' | 'common.theme.dark' }[] = [
  { mode: 'system', labelKey: 'common.theme.system' },
  { mode: 'light', labelKey: 'common.theme.light' },
  { mode: 'dark', labelKey: 'common.theme.dark' },
];

export default function GuiApp() {
  const { t, mode: localeMode, locale, setMode: setLocaleMode } = useI18n();
  const [route, setRoute] = useState(readGuiRoute);
  const [drawer, setDrawer] = useState<DrawerTab | null>(null);
  const [tokenOpen, setTokenOpen] = useState(false);
  const theme = useTheme();
  const socket = useWebSocket();
  const approvalInbox = useApprovalInbox(socket.approvals);
  const backend = useBackendStatus();
  const main = useRef<HTMLElement | null>(null);

  useEffect(() => {
    function updateRoute() {
      setRoute(readGuiRoute());
      setDrawer(null);
      main.current?.scrollTo(0, 0);
      requestAnimationFrame(() => main.current?.querySelector<HTMLElement>('h1')?.focus({ preventScroll: true }));
    }
    window.addEventListener('hashchange', updateRoute);
    return () => window.removeEventListener('hashchange', updateRoute);
  }, []);

  const label = t(guiViewLabelKey(route.view));
  const langLabel = locale === 'zh-CN' ? t('common.language.zhCN') : t('common.language.enUS');
  const themeLabel = theme.resolved === 'light' ? t('common.theme.light') : t('common.theme.dark');
  let content;
  switch (route.view) {
    case 'overview': content = <GuiOverviewPage socket={socket} />; break;
    case 'network': content = <GuiNetworkPage fragment={route.fragment} />; break;
    case 'plugins': content = <GuiPluginsPage socket={socket} />; break;
    case 'remote': content = <GuiRemotePage />; break;
    case 'doctor': content = <GuiDoctorPage socket={socket} />; break;
    case 'agents': content = <GuiAgentsPage socket={socket} />; break;
    case 'logs': content = <GuiLogsPage socket={socket} runtime={route.fragment === 'logs-runtime'} />; break;
  }

  return <div className="console-gui-stage">
    <a href="#quick-content" className="console-skip" onClick={(event) => { event.preventDefault(); main.current?.focus(); }}>{t('common.skipToContent')}</a>
    <div className="console-gui" data-desktop={shellInfo() !== null}>
      <WindowResizeHandles />
      <AppHeader surface="gui" status={socket.status} approvalCount={approvalInbox.pending.length} approvalInbox={approvalInbox} />
      <main className="console-gui-main" id="quick-content" tabIndex={-1} ref={main}>
        <BackendOfflineBanner status={backend} className="mb-3" onOpenToken={() => setTokenOpen(true)} onOpenLogs={() => { location.hash = 'logs-runtime'; }} />
        <h1 tabIndex={-1} className="mb-2 w-fit text-[19px] font-semibold">{label}</h1>
        {content}
      </main>
      <nav className="console-gui-nav" aria-label={t('common.header.quickNav')}>
        {GUI_VIEWS.map((entry) => {
          const Icon = icons[entry.id];
          return <a key={entry.id} href={`#${entry.id}`} aria-current={route.view === entry.id ? 'page' : undefined}>
            <Icon size={16} aria-hidden="true" />{t(guiViewLabelKey(entry.id))}
          </a>;
        })}
        <button type="button" aria-haspopup="dialog" aria-label={t('common.header.moreAria')} onClick={() => setDrawer('settings')}>
          <MoreHorizontal size={16} aria-hidden="true" />{t('common.more')}
        </button>
      </nav>
    </div>
    <Modal open={drawer !== null} onClose={() => setDrawer(null)} title={t('common.more')} placement="bottom">
      <div className="mb-3 flex flex-wrap gap-2" role="group" aria-label={t('common.header.drawerAria')}>
        {drawerTabs.map(([id, titleKey]) => <button key={id} type="button" className="console-button" aria-pressed={drawer === id} onClick={() => setDrawer(id)}>{t(titleKey)}</button>)}
      </div>
      {drawer === 'settings' ? <div className="space-y-3">
        <p className="text-sm text-slate-300">{langLabel} · {themeLabel}</p>
        <div className="flex flex-wrap gap-2" role="group" aria-label={t('common.theme.title')}>
          {THEME_OPTIONS.map(({ mode, labelKey }) => (
            <button
              key={mode}
              type="button"
              className="console-button"
              aria-pressed={theme.mode === mode}
              onClick={() => theme.setMode(mode)}
            >
              {t(labelKey)}
            </button>
          ))}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <label htmlFor="gui-language" className="text-xs text-slate-400">{t('common.language.label')}</label>
          <select
            id="gui-language"
            value={localeMode}
            onChange={(event) => setLocaleMode(event.target.value as LocaleMode)}
            className="min-h-10 rounded-md border border-slate-700 bg-slate-950/80 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none"
          >
            <option value="system">{t('common.language.system')}</option>
            <option value="zh-CN">{t('common.language.zhCN')}</option>
            <option value="en-US">{t('common.language.enUS')}</option>
          </select>
        </div>
        <SurfaceLink surface="webui" to="settings" className="console-link">{t('common.drawer.viewFullSettings')}</SurfaceLink>
      </div> : null}
      {drawer === 'logs' ? <GuiLogsPage socket={socket} compact runtime={false} onNavigate={() => setDrawer(null)} /> : null}
      {drawer === 'device' ? <div className="space-y-2">
        <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-2 break-words text-sm">
          <dt className="text-slate-400">{t('common.drawer.apiAddress')}</dt><dd className="font-mono">{getApiBase() || t('common.drawer.sameOriginApi')}</dd>
          <dt className="text-slate-400">{t('common.drawer.eventStream')}</dt><dd>{socket.status === 'open' ? t('common.drawer.connected') : t('common.drawer.disconnected')}</dd>
          <dt className="text-slate-400">{t('common.drawer.onlineDevices')}</dt><dd>{backend.online && socket.connected ? socket.stats?.peersUp ?? '—' : '—'}</dd>
          <dt className="text-slate-400">{t('common.drawer.accessToken')}</dt><dd>{getToken() ? t('common.configured') : t('common.notConfigured')}</dd>
        </dl>
        <button type="button" className="console-button" onClick={() => setTokenOpen(true)}>{t('common.token.configureAlt')}</button>
      </div> : null}
    </Modal>
    <TokenDialog open={tokenOpen} onClose={() => setTokenOpen(false)} onSaved={() => { backend.retry(); socket.reconnect(); }} />
    <ApprovalNotifier inbox={approvalInbox} surface="gui" />
  </div>;
}
