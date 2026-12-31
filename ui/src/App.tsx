import { Suspense, lazy, useEffect, useRef, useState } from 'react';
import {
  Bot, ExternalLink, FileText, LayoutDashboard, ListChecks, Network, Puzzle,
  Route, Server, Settings, ShieldCheck, Stethoscope, TerminalSquare,
  type LucideIcon,
} from 'lucide-react';
import { AppHeader, ApprovalNotifier, BackendOfflineBanner, Modal, TokenDialog, WindowResizeHandles, useApprovalInbox } from './components';
import { ConsoleBrand } from './components/AppHeader';
import { SurfaceLink } from './components/SurfaceLink';
import { useBackendStatus } from './hooks/useBackendStatus';
import { useCapabilities } from './hooks/useCapabilities';
import { ConsoleDrafts } from './hooks/useUnsavedChanges';
import { useWebSocket, type UseWebSocketResult } from './hooks/useWebSocket';
import { useI18n, type MessageKey, type TranslateFn } from './i18n';
import {
  WEB_VIEWS,
  canonicalWebHash,
  findWebFeatures,
  parseWebRoute,
  readWebRoute,
  webGroupKey,
  webPageDescKey,
  webPageInfo,
  webPageLabelKey,
  webTabLabelKey,
  type WebRoute,
  type WebViewId,
} from './navigation';
import { OverviewView } from './views/webui/OverviewView';

const AgentMeshHubView = lazy(() => import('./views/AgentMeshHubView').then((m) => ({ default: m.AgentMeshHubView })));
const PluginCenterView = lazy(() => import('./views/PluginCenterView').then((m) => ({ default: m.PluginCenterView })));
const RemoteAgentView = lazy(() => import('./views/RemoteAgentView').then((m) => ({ default: m.RemoteAgentView })));
const RoutingDoctorView = lazy(() => import('./views/RoutingDoctorView').then((m) => ({ default: m.RoutingDoctorView })));
const CompatMatrixView = lazy(() => import('./views/webui/CompatMatrixView').then((m) => ({ default: m.CompatMatrixView })));
const DiagnosticsView = lazy(() => import('./views/webui/DiagnosticsView').then((m) => ({ default: m.DiagnosticsView })));
const NodeSettingsView = lazy(() => import('./views/webui/NodeSettingsView').then((m) => ({ default: m.NodeSettingsView })));
const SecurityView = lazy(() => import('./views/webui/SecurityView').then((m) => ({ default: m.SecurityView })));
const ServiceView = lazy(() => import('./views/webui/ServiceView').then((m) => ({ default: m.ServiceView })));
const SettingsView = lazy(() => import('./views/webui/SettingsView').then((m) => ({ default: m.SettingsView })));

const icons: Record<WebViewId, LucideIcon> = {
  overview: LayoutDashboard, network: Network, optimize: Stethoscope, routing: Route,
  diagnostics: FileText, security: ShieldCheck, service: Server, agents: Bot, remote: TerminalSquare,
  plugins: Puzzle, settings: Settings, compat: ListChecks,
};

const groupOrder = [...new Set(WEB_VIEWS.map((entry) => webPageInfo(entry.id).groupId))];

function WebNavigation({ route, compact = false, onSelect }: { route: WebRoute; compact?: boolean; onSelect?: () => void }) {
  const { t } = useI18n();
  return <nav className="console-nav" aria-label={t(compact ? 'common.header.compactNav' : 'common.header.mainNav')}>
    {groupOrder.map((groupId) => <div key={groupId} className="console-nav-group">
      <p>{t(webGroupKey(groupId))}</p>
      {WEB_VIEWS.filter((entry) => webPageInfo(entry.id).groupId === groupId).map(({ id }) => {
        const Icon = icons[id];
        return <a key={id} href={`#${id}`} aria-current={route.view === id ? 'page' : undefined} onClick={onSelect}>
          <Icon size={17} aria-hidden="true" />{t(webPageLabelKey(id))}
        </a>;
      })}
    </div>)}
  </nav>;
}

export default function App() {
  const { t } = useI18n();
  const [route, setRoute] = useState(readWebRoute);
  const currentRoute = useRef(route);
  const [, setRawHash] = useState(() => (typeof location === 'undefined' ? '' : location.hash));
  const currentRawHash = useRef(typeof location === 'undefined' ? '' : location.hash);
  const acceptedRawHash = useRef(currentRawHash.current);
  const pendingRawHashRef = useRef<string | null>(null);
  const [drafts] = useState(() => new Set<symbol>());
  const [pendingRoute, setPendingRoute] = useState<WebRoute | null>(null);
  const [menuOpen, setMenuOpen] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const [keyword, setKeyword] = useState('');
  const [tokenOpen, setTokenOpen] = useState(false);
  const socket = useWebSocket();
  const approvalInbox = useApprovalInbox(socket.approvals);
  const backend = useBackendStatus();
  const caps = useCapabilities();
  const main = useRef<HTMLElement | null>(null);
  const androidUnsupportedNotice = caps.data?.platform === 'android'
    ? androidPlatformNotice(route, t)
    : null;
  const page = webPageInfo(route.view);
  const pageLabel = t(webPageLabelKey(route.view));
  const pageDesc = t(webPageDescKey(route.view));
  const groupLabel = t(webGroupKey(page.groupId));
  const searchResults = findWebFeatures(keyword, (key) => t(key as MessageKey));

  function showSearch() {
    setKeyword('');
    setSearchOpen(true);
  }

  function selectRoute(next: WebRoute, nextRawHash?: string) {
    const effectiveRaw = nextRawHash ?? (typeof location !== 'undefined' ? location.hash : '') ?? '';
    currentRawHash.current = effectiveRaw;
    acceptedRawHash.current = effectiveRaw;
    currentRoute.current = next;
    setRoute(next);
    setMenuOpen(false);
    setSearchOpen(false);
    main.current?.scrollTo(0, 0);
    window.requestAnimationFrame(() => {
      const target = main.current?.querySelector<HTMLElement>('nav[data-console-subnav="true"] [aria-current="location"]') ?? main.current?.querySelector<HTMLElement>('h1');
      target?.focus({ preventScroll: true });
    });
  }

  useEffect(() => {
    function applyHash(nextRawInput: string, initial = false) {
      const canonical = canonicalWebHash(nextRawInput);
      const nextRaw = canonical ?? nextRawInput;
      if (canonical && canonical !== nextRawInput) {
        history.replaceState(null, '', nextRaw);
      }
      currentRawHash.current = nextRaw;
      setRawHash(nextRaw);
      const next = parseWebRoute(nextRaw);
      if (next.fragment === currentRoute.current.fragment) {
        acceptedRawHash.current = nextRaw;
        if (initial) currentRoute.current = next;
        return;
      }
      if (next.view !== currentRoute.current.view && drafts.size) {
        pendingRawHashRef.current = nextRaw;
        setMenuOpen(false);
        setSearchOpen(false);
        history.replaceState(null, '', acceptedRawHash.current || `#${currentRoute.current.fragment}`);
        currentRawHash.current = acceptedRawHash.current;
        setRawHash(currentRawHash.current);
        setPendingRoute(next);
        return;
      }
      pendingRawHashRef.current = null;
      selectRoute(next, nextRaw);
    }
    function guardNavigation(event: MouseEvent) {
      if (!drafts.size || event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return;
      const link = event.target instanceof Element ? event.target.closest<HTMLAnchorElement>('a[href^="#"]') : null;
      if (!link || link.target || link.hasAttribute('download')) return;
      const next = parseWebRoute(link.hash);
      if (next.view === currentRoute.current.view) return;
      event.preventDefault();
      pendingRawHashRef.current = link.hash;
      setPendingRoute(next);
    }
    function onHashChange() {
      applyHash(location.hash);
    }
    applyHash(typeof location === 'undefined' ? '' : location.hash, true);
    function onKeyDown(event: KeyboardEvent) {
      if (!(event.ctrlKey || event.metaKey) || event.key.toLowerCase() !== 'k' || document.querySelector('dialog[open]')) return;
      event.preventDefault();
      showSearch();
    }
    const narrow = window.matchMedia('(max-width: 879px)');
    const onResize = () => { if (!narrow.matches) setMenuOpen(false); };
    window.addEventListener('hashchange', onHashChange);
    window.addEventListener('keydown', onKeyDown);
    document.addEventListener('click', guardNavigation);
    narrow.addEventListener('change', onResize);
    return () => {
      window.removeEventListener('hashchange', onHashChange);
      window.removeEventListener('keydown', onKeyDown);
      document.removeEventListener('click', guardNavigation);
      narrow.removeEventListener('change', onResize);
    };
  }, [drafts]);

  const openToken = () => setTokenOpen(true);
  return <ConsoleDrafts.Provider value={drafts}>
    <a href="#console-content" className="console-skip" onClick={(event) => { event.preventDefault(); main.current?.focus(); }}>{t('common.skipToContent')}</a>
    <div className="console-web">
      <WindowResizeHandles />
      <aside className="console-rail">
        <ConsoleBrand label={t('common.surface.webui')} />
        <WebNavigation route={route} />
        <SurfaceLink surface="gui" className="console-link"><ExternalLink size={15} aria-hidden="true" />{t('common.surface.openGui')}</SurfaceLink>
      </aside>
      <div className="console-workspace">
        <AppHeader surface="webui" status={socket.status} breadcrumb={`${groupLabel} / ${pageLabel}`} onMenu={() => setMenuOpen(true)} onSearch={showSearch} approvalCount={approvalInbox.pending.length} approvalInbox={approvalInbox} />
        <main className="console-work" id="console-content" tabIndex={-1} ref={main}>
          <div className="console-content">
            <BackendOfflineBanner status={backend} className="mb-4" onOpenToken={openToken} onOpenLogs={() => { location.hash = 'diagnostics-logs'; }} />
            {androidUnsupportedNotice ? (
              <div role="note" className="console-card mb-4 border-l-4 border-l-cyan-500 text-sm">
                <p className="font-semibold">{t('common.android.noticeTitle')}</p>
                <p className="mt-1 text-xs text-slate-400">{androidUnsupportedNotice}</p>
              </div>
            ) : null}
            <header className="console-page-title">
              <h1 tabIndex={-1}>{pageLabel}</h1>
              <p>{pageDesc}</p>
            </header>
            {page.tabs.length > 0 ? <nav className="console-subnav" data-console-subnav="true" aria-label={t('common.header.subNav')}>
              {page.tabs.map(([id, label]) => <a key={id} href={`#${route.view}-${id}`} aria-current={route.tab === id ? 'location' : undefined}>{t(webTabLabelKey(route.view, id) as MessageKey) || label}</a>)}
            </nav> : null}
            <Suspense fallback={<div className="p-6 text-sm text-slate-400" role="status">{t('common.loading')}</div>}>
              <WebPage route={route} socket={socket} onOpenToken={openToken} />
            </Suspense>
          </div>
        </main>
      </div>
    </div>
    <Modal open={menuOpen} onClose={() => setMenuOpen(false)} title={t('common.header.allEntries')} size="sm">
      <WebNavigation route={route} compact onSelect={() => setMenuOpen(false)} />
      <SurfaceLink surface="gui" className="console-link mt-4"><ExternalLink size={15} aria-hidden="true" />{t('common.surface.openGui')}</SurfaceLink>
    </Modal>
    <Modal open={searchOpen} onClose={() => setSearchOpen(false)} title={t('common.header.search')}>
      <input type="search" aria-label={t('common.header.searchLabel')} data-autofocus autoComplete="off" className="console-input w-full" placeholder={t('common.header.searchPlaceholder')} value={keyword} onChange={(event) => setKeyword(event.target.value)} />
      <div className="console-search-results">
        {searchResults.map(({ label, context, target }) => <a key={target} href={`#${target}`} onClick={() => setSearchOpen(false)}><strong>{label}</strong><span>{context} →</span></a>)}
        {searchResults.length === 0 ? <p className="text-sm text-slate-400">{t('common.header.noSearchMatch')}</p> : null}
      </div>
    </Modal>
    <Modal open={pendingRoute !== null} onClose={() => { pendingRawHashRef.current = null; setPendingRoute(null); }} title={t('common.unsaved.title')} size="sm" footer={<>
      <button type="button" className="console-button" onClick={() => { pendingRawHashRef.current = null; setPendingRoute(null); }}>{t('common.unsaved.keepEditing')}</button>
      <button type="button" className="console-button console-danger" onClick={() => {
        if (!pendingRoute) return;
        const targetRaw = pendingRawHashRef.current || `#${pendingRoute.fragment}`;
        pendingRawHashRef.current = null;
        history.pushState(null, '', targetRaw);
        selectRoute(pendingRoute, targetRaw);
        setPendingRoute(null);
      }}>{t('common.unsaved.discardAndLeave')}</button>
    </>}>{t('common.unsaved.body')}</Modal>
    <TokenDialog open={tokenOpen} onClose={() => setTokenOpen(false)} onSaved={() => { backend.retry(); socket.reconnect(); }} />
    <ApprovalNotifier inbox={approvalInbox} surface="webui" />
  </ConsoleDrafts.Provider>;
}

function androidPlatformNotice(route: WebRoute, t: TranslateFn): string | null {
  switch (route.view) {
    case 'service':
      return t('common.android.service');
    case 'plugins':
      return t('common.android.plugins');
    case 'remote':
      return t('common.android.remote');
    case 'network':
      if (route.tab === 'multi') {
        return t('common.android.multi');
      }
      return null;
    default:
      return null;
  }
}

function WebPage({ route, socket, onOpenToken }: { route: WebRoute; socket: UseWebSocketResult; onOpenToken: () => void }) {
  const { view, tab } = route;
  switch (view) {
    case 'overview': return <OverviewView socket={socket} list={tab === 'list'} />;
    case 'network': return <NodeSettingsView tab={tab} />;
    case 'optimize': return <DiagnosticsView socket={socket} tab={tab ?? 'doctor'} />;
    case 'routing': return <RoutingDoctorView tab={tab} />;
    case 'diagnostics': return <DiagnosticsView socket={socket} tab={tab ?? 'events'} />;
    case 'security': return <SecurityView tab={tab} />;
    case 'service': return <ServiceView tab={tab} />;
    case 'agents': return <AgentMeshHubView socket={socket} tab={tab} />;
    case 'remote': return <RemoteAgentView tab={tab} socket={socket} />;
    case 'plugins': return <PluginCenterView />;
    case 'compat': return <CompatMatrixView />;
    case 'settings': return <SettingsView onOpenToken={onOpenToken} tab={tab} />;
  }
}
