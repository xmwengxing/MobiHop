import { Bell, ExternalLink, Menu, Search } from 'lucide-react';
import { isMockEnabled } from '../api/config';
import { shellInfo } from '../desktop/shell';
import { useBackendStatus } from '../hooks/useBackendStatus';
import { useCapabilities } from '../hooks/useCapabilities';
import type { SocketStatus } from '../hooks/useWebSocket';
import { useI18n } from '../i18n';
import { BrandLockup, BrandMarkSmall } from './Brand';
import { RefreshButton } from './RefreshButton';
import { SurfaceLink } from './SurfaceLink';
import { useWindowDrag, WindowControls } from './WindowChrome';

export function ConsoleBrand({ label }: { label?: string }) {
  const caps = useCapabilities();
  const version = caps.data?.version && caps.data.version !== 'dev' ? caps.data.version : null;
  return <div className="console-brand">
    <BrandLockup markHeight={32} />
    {label ? <small>{label}</small> : null}
    {version ? <span className="console-brand-version" title={`MobiHop v${version}`}>v{version}</span> : null}
  </div>;
}

interface AppHeaderProps {
  surface: 'webui' | 'gui';
  status: SocketStatus;
  breadcrumb?: string;
  onMenu?: () => void;
  onSearch?: () => void;
  approvalCount?: number;
}

export function AppHeader({ surface, status, breadcrumb, onMenu, onSearch, approvalCount = 0 }: AppHeaderProps) {
  const { t } = useI18n();
  const shell = shellInfo();
  const caps = useCapabilities();
  const version = caps.data?.version && caps.data.version !== 'dev' ? caps.data.version : null;
  const drag = useWindowDrag(shell);
  const backend = useBackendStatus();
  const gui = surface === 'gui';
  const mock = isMockEnabled();
  const stateMap = {
    checking: 'common.status.checking',
    online: 'common.status.online',
    unauthorized: 'common.status.unauthorized',
    offline: 'common.status.offline',
  } as const;
  const stateLabel = mock ? t('common.status.mock') : t(stateMap[backend.connection]);
  const streamLabel = t(
    status === 'open'
      ? 'common.stream.open'
      : status === 'closed'
        ? 'common.stream.closed'
        : 'common.stream.reconnecting',
  );
  return <header {...drag} className={`console-topbar ${gui ? 'console-topbar-gui' : ''}`}>
    {gui ? <ConsoleBrand label={t('common.surface.gui')} /> : <>
      <button type="button" className="console-button console-mobile-menu" onClick={onMenu} aria-haspopup="dialog">
        <Menu size={16} aria-hidden="true" /> {t('common.header.menu')}
      </button>
      <span className="console-mobile-brand"><BrandMarkSmall size={26} />{version ? <span className="console-brand-version">v{version}</span> : null}</span>
      <span className="console-breadcrumb">{breadcrumb}</span>
      <button type="button" className="console-button" onClick={onSearch} aria-haspopup="dialog" aria-keyshortcuts="Control+k Meta+k">
        <Search size={16} aria-hidden="true" /> {t('common.header.search')} <kbd>Ctrl K</kbd>
      </button>
    </>}
    <span className="console-status" data-online={backend.online && !mock} title={backend.online && !mock ? streamLabel : undefined}>
      <span aria-hidden="true" />{stateLabel}{backend.online && !mock && status !== 'open' ? ` · ${streamLabel}` : null}
    </span>
    {gui ? <RefreshButton /> : null}
    {approvalCount > 0 ? (
      gui ? (
        <SurfaceLink surface="webui" to="security-approvals" className="console-button relative" aria-label={`${approvalCount}`}>
          <Bell size={15} aria-hidden="true" />
          <span className="absolute -right-1 -top-1 min-w-4 rounded-full bg-amber-500 px-1 text-center text-[10px] font-semibold text-slate-950">{approvalCount}</span>
        </SurfaceLink>
      ) : (
        <a href="#security-approvals" className="console-button relative" aria-label={`${approvalCount}`}>
          <Bell size={15} aria-hidden="true" />
          <span className="absolute -right-1 -top-1 min-w-4 rounded-full bg-amber-500 px-1 text-center text-[10px] font-semibold text-slate-950">{approvalCount}</span>
        </a>
      )
    ) : null}
    {gui ? <SurfaceLink surface="webui" className="console-button"><ExternalLink size={15} aria-hidden="true" />{t('common.surface.openWebui')}</SurfaceLink> : null}
    {shell?.frameless ? <WindowControls mode={gui ? 'panel' : 'full'} /> : null}
  </header>;
}
