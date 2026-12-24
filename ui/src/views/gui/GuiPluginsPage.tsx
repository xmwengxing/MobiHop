import { lazy, Suspense, useEffect, useState } from 'react';
import { Loader2, Play, RefreshCw, ShieldAlert, Square } from 'lucide-react';
import { createPluginUiSession, fetchPlugins } from '../../api/client';
import { bumpRefreshVersion } from '../../api/fallback';
import {
  canOpenPluginUi,
  disablePlugin,
  enablePlugin,
  fetchPluginCatalog,
  pluginWarnings,
} from '../../api/plugins';
import type { PluginCatalogItem, PluginSummary, PluginUiSession } from '../../api/types';
import { Modal, Section, StateBanner } from '../../components';
import { openPluginStandaloneWindow, resolvePluginWindowMode } from '../../desktop/shell';
import { GuiPluginConfig } from './GuiPluginConfig';
import { SurfaceLink } from '../../components/SurfaceLink';
import { useApi } from '../../hooks/useApi';
import type { UseWebSocketResult } from '../../hooks/useWebSocket';
import { useI18n, type Locale } from '../../i18n';
import { tPg } from '../../i18n/pluginsGui.ts';

// 插件 iframe 只会在用户点「打开界面」时加载；避免把完整插件中心的安装/信任链代码
// 预加载进每次启动的快速面板。
const PluginFrame = lazy(() => import('../PluginCenterView').then((module) => ({ default: module.PluginFrame })));

function stateLabel(state: PluginSummary['state'], locale: Locale): string {
  return tPg(`pg.state.${state}`, undefined, locale);
}

const STATE_STYLE: Record<PluginSummary['state'], string> = {
  installed: 'border-slate-700 bg-slate-800/60 text-slate-300',
  enabled: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200',
  disabled: 'border-slate-700 bg-slate-800/60 text-slate-300',
  revoked: 'border-rose-500/40 bg-rose-500/10 text-rose-200',
};

const EMPTY_PLUGINS: PluginSummary[] = [];
const EMPTY_CATALOG: PluginCatalogItem[] = [];

/** 运行健康（只读）：与 registry 状态分离，避免"已启用"被误读成"在运行"。 */
function healthLabel(runtimeState: PluginSummary['runtimeState'], locale: Locale): string {
  return tPg(`pg.health.${runtimeState}`, undefined, locale);
}

type RowError = { id: string; action: 'enable' | 'disable'; message: string };
type ActivePlugin = { plugin: PluginSummary; session: PluginUiSession };
type OpenError = { plugin: PluginSummary; message: string };

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/**
 * 快速面板的插件列表（P2-6 Phase A，Phase B 增加 enum 快速选项）。
 *
 * 做查看、启用/停用、打开沙箱界面，以及 Manifest 声明的 enum 快速选项；
 * 安装/升级/卸载/权限审阅仍在完整控制台。启用时只提交插件已持有的授权，
 * 绝不整包授予，也不替用户勾选新权限；配置写入与 WebUI 共用同一端点。
 */
export function GuiPluginsPage({ socket }: { socket: UseWebSocketResult }) {
  const { locale } = useI18n();
  const query = useApi(fetchPlugins);
  const catalogQuery = useApi(fetchPluginCatalog);
  const plugins = query.data?.plugins ?? EMPTY_PLUGINS;
  const builtin = catalogQuery.data?.entries ?? EMPTY_CATALOG;
  const storeAvailable = query.data?.storeAvailable ?? false;
  const [active, setActive] = useState<ActivePlugin | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [opening, setOpening] = useState<string | null>(null);
  const [rowError, setRowError] = useState<RowError | null>(null);
  const [openError, setOpenError] = useState<OpenError | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  /** 插件生命周期事件到达后刷新列表；合并短时间内的多条事件。 */
  const lastEventAt = socket.pluginEvents[0]?.atMs ?? 0;
  const eventCount = socket.pluginEvents.length;
  useEffect(() => {
    if (!lastEventAt) return;
    const timer = window.setTimeout(() => query.reload(), 250);
    catalogQuery.reload();
    return () => window.clearTimeout(timer);
  }, [lastEventAt, eventCount, query.reload, catalogQuery.reload]);

  /** 插件被停用 / 卸载后，已打开的沙箱界面必须立即关闭。 */
  useEffect(() => {
    if (!active) return;
    const fresh = plugins.find((plugin) => plugin.id === active.plugin.id);
    if (!fresh) {
      setActive(null);
      setOpenError({ plugin: active.plugin, message: tPg('pg.guiPlugins.removedClosed', undefined, locale) });
      return;
    }
    if (fresh.state !== 'enabled') {
      setActive(null);
      setOpenError({
        plugin: fresh,
        message: tPg('pg.guiPlugins.stateChangedClosed', { state: stateLabel(fresh.state, locale) }, locale),
      });
    }
  }, [plugins, active, locale]);

  async function toggle(plugin: PluginSummary) {
    if (busyId || plugin.state === 'revoked') return;
    const disabling = plugin.state === 'enabled';
    setBusyId(plugin.id);
    setRowError(null);
    setOpenError(null);
    setNotice(null);
    try {
      const result = disabling
        ? await disablePlugin(plugin.id)
        : await enablePlugin(plugin.id, { grants: plugin.grantedPermissions });
      const warnings = pluginWarnings(result);
      const sep = locale === 'zh-CN' ? '；' : '; ';
      setNotice(
        tPg(
          disabling ? 'pg.guiPlugins.toggledDisable' : 'pg.guiPlugins.toggledEnable',
          { name: result.plugin.name, warnings: warnings.length ? `${sep}${warnings.join(sep)}` : '' },
          locale,
        ),
      );
      // 插件启停要跨窗口同步：完整控制台的插件页与快速面板各持一份快照。
      bumpRefreshVersion();
      query.reload();
    } catch (error) {
      setRowError({ id: plugin.id, action: disabling ? 'disable' : 'enable', message: errorText(error) });
    } finally {
      setBusyId(null);
    }
  }

  async function open(plugin: PluginSummary) {
    if (!canOpenPluginUi(plugin) || opening) return;
    // 与完整控制台共用同一分发：声明 standalone/both 的插件开独立宿主窗，
    // 失败回退快速面板内的沙箱 Modal。独立窗由新窗自建会话，不经 URL 传 token。
    const windowMode = resolvePluginWindowMode(plugin.windowMode);
    if (windowMode !== 'embedded' && (await openPluginStandaloneWindow(plugin.id))) {
      return;
    }
    setOpening(plugin.id);
    setOpenError(null);
    setRowError(null);
    setNotice(null);
    try {
      const session = await createPluginUiSession(plugin.id);
      setActive({ plugin, session });
    } catch (error) {
      setOpenError({ plugin, message: errorText(error) });
    } finally {
      setOpening(null);
    }
  }

  function listContent() {
    if (query.loading) return <StateBanner kind="loading" message={tPg('pg.guiPlugins.loading', undefined, locale)} />;
    if (query.error) return <StateBanner kind="error" message={tPg('pg.guiPlugins.loadFailed', undefined, locale)} detail={query.error} onRetry={query.reload} />;
    if (!storeAvailable) return <div role="status" className="rounded-lg border border-dashed border-amber-500/40 bg-amber-500/5 px-4 py-6 text-center">
      <ShieldAlert aria-hidden="true" className="mx-auto h-5 w-5 text-amber-300" />
      <p className="mt-2 text-sm font-medium text-amber-100">{tPg('pg.guiPlugins.storeUnavailable', undefined, locale)}</p>
      <p className="mt-1 break-words text-xs text-slate-400">{query.data?.note ?? tPg('pg.guiPlugins.storeUnavailableFallback', undefined, locale)}</p>
      <div className="mt-3 flex flex-wrap justify-center gap-2">
        <button type="button" className="console-button" onClick={query.reload}><RefreshCw aria-hidden="true" className="h-4 w-4" />{tPg('pg.guiPlugins.reload', undefined, locale)}</button>
        <SurfaceLink surface="webui" to="plugins" className="console-button">{tPg('pg.guiPlugins.openFullCenter', undefined, locale)}</SurfaceLink>
      </div>
    </div>;
    if (plugins.length === 0) return <div className="space-y-3">
      <StateBanner
        kind="empty"
        message={tPg('pg.guiPlugins.emptyTitle', undefined, locale)}
        detail={
          builtin.length > 0
            ? tPg('pg.guiPlugins.emptyDetailBuiltin', { count: builtin.length }, locale)
            : tPg('pg.guiPlugins.emptyDetailLocal', undefined, locale)
        }
      />
      {builtin.length > 0 ? (
        <div className="rounded-lg border border-slate-800 bg-slate-950/40 p-3">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-100">{tPg('pg.guiPlugins.builtinTitle', undefined, locale)}</h3>
            <span className="text-[11px] text-slate-500">{tPg('pg.guiPlugins.builtinCount', { count: builtin.length }, locale)}</span>
          </div>
          <ul className="mt-2 space-y-2">
            {builtin.map((entry) => (
              <li
                key={entry.id}
                data-builtin-plugin-id={entry.id}
                className="rounded-md border border-slate-800 bg-slate-900/40 p-2.5"
              >
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-sm font-medium text-slate-100">{entry.name}</span>
                  <span className="text-[11px] text-slate-500">v{entry.version}</span>
                  <span className="rounded border border-cyan-500/40 bg-cyan-500/10 px-1.5 py-0.5 text-[10px] text-cyan-200">
                    {tPg('pg.guiPlugins.officialBadge', undefined, locale)}
                  </span>
                  {entry.unsigned ? (
                    <span className="rounded border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 text-[10px] text-amber-200">
                      {tPg('pg.guiPlugins.unsignedBadge', undefined, locale)}
                    </span>
                  ) : null}
                </div>
                <p className="mt-1 break-words text-[11px] text-slate-500">
                  {entry.platforms.join(' / ')}
                  {entry.platformSupported ? '' : tPg('pg.guiPlugins.platformUnsupportedSuffix', undefined, locale)}
                </p>
                {entry.description ? (
                  <p className="mt-1 break-words text-[11px] leading-relaxed text-slate-400">
                    {entry.description}
                  </p>
                ) : null}
                <SurfaceLink surface="webui" to="plugins" className="console-link mt-1.5 inline-block text-xs">
                  {tPg('pg.guiPlugins.installInWebui', undefined, locale)}
                </SurfaceLink>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
      <div className="flex flex-wrap justify-center gap-2">
        <button type="button" className="console-button" onClick={query.reload}><RefreshCw aria-hidden="true" className="h-4 w-4" />{tPg('pg.guiPlugins.reload', undefined, locale)}</button>
        <SurfaceLink surface="webui" to="plugins" className="console-button">{tPg('pg.guiPlugins.openFullCenter', undefined, locale)}</SurfaceLink>
      </div>
    </div>;

    const listSep = locale === 'zh-CN' ? '、' : ', ';
    const authInWebuiLabel = locale === 'zh-CN' ? '去完整控制台授权' : tPg('pg.guiPlugins.authorizeInWebui', undefined, locale);

    return <ul className="space-y-2">
      {plugins.map((plugin) => {
        const enabled = plugin.state === 'enabled';
        const busy = busyId === plugin.id;
        const isOpening = opening === plugin.id;
        const canOpen = canOpenPluginUi(plugin);
        // Phase 2：快速面板从不发送 allowUnsigned，也不整包授权。只有"已签名且
        // 已持有全部请求权限"的插件才能在这里启用/停用；其余一律引导到完整控制台，
        // 不再渲染一个点了必然失败的"启用"按钮。
        const grantedCovers = plugin.requestedPermissions.every((key) =>
          plugin.grantedPermissions.includes(key),
        );
        const canToggleHere =
          enabled ||
          (plugin.state !== 'revoked' && plugin.trust === 'signed' && grantedCovers);
        return <li key={plugin.id} data-plugin-id={plugin.id} className="rounded-lg border border-slate-800 bg-slate-950/40 p-3">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="min-w-0 break-words text-sm font-semibold text-slate-100">{plugin.name}</h3>
                <span className={`rounded border px-1.5 py-0.5 text-[10px] ${STATE_STYLE[plugin.state]}`}>{stateLabel(plugin.state, locale)}</span>
                <span className="text-[11px] text-slate-500">v{plugin.version}</span>
              </div>
              <p className="mt-1 break-all font-mono text-[10px] text-slate-600">{plugin.id}</p>
              {plugin.description ? <p className="mt-1 break-words text-xs leading-relaxed text-slate-400">{plugin.description}</p> : null}
              <div className="mt-2 flex flex-wrap gap-1.5 text-[10px] text-slate-500">
                <span className="rounded border border-slate-700 px-1.5 py-0.5">{plugin.hasUi ? tPg('pg.guiPlugins.hasUi', undefined, locale) : tPg('pg.guiPlugins.noUi', undefined, locale)}</span>
                <span className="rounded border border-slate-700 px-1.5 py-0.5">{plugin.trust === 'signed' ? tPg('pg.guiPlugins.signed', undefined, locale) : tPg('pg.guiPlugins.unsignedBadge', undefined, locale)}</span>
                <span data-gui-plugin-health={plugin.id} className="rounded border border-slate-700 px-1.5 py-0.5" title={plugin.runtimeDetail ?? undefined}>{healthLabel(plugin.runtimeState, locale)}</span>
              </div>
              {plugin.requestedPermissions.length ? <p className="mt-1 break-words text-[11px] text-slate-500">{tPg('pg.guiPlugins.requestedPerms', undefined, locale)}<span className="font-mono">{plugin.requestedPermissions.join(listSep)}</span></p> : null}
              {plugin.hasConfig && plugin.id !== 'com.mobihop.remote-desktop' && plugin.state !== 'revoked' ? <span className="mt-1 inline-block rounded border border-slate-700 px-1.5 py-0.5 text-[10px] text-slate-500">{tPg('pg.guiPlugins.configurable', undefined, locale)}</span> : null}
            </div>
            <div className="flex w-full flex-wrap items-center gap-2 sm:w-auto">
              {canOpen ? <button type="button" className="console-button" disabled={isOpening || busy} onClick={() => void open(plugin)}>
                {isOpening ? <Loader2 aria-hidden="true" className="h-4 w-4 animate-spin" /> : <Play aria-hidden="true" className="h-4 w-4" />}
                {isOpening ? tPg('pg.guiPlugins.opening', undefined, locale) : tPg('pg.guiPlugins.openUi', undefined, locale)}
              </button> : null}
              {plugin.state === 'revoked' ? <span className="text-[11px] text-rose-200">{tPg('pg.guiPlugins.revokedCannotEnable', undefined, locale)}</span> : canToggleHere ? <button
                type="button"
                role="switch"
                aria-checked={enabled}
                aria-label={tPg(enabled ? 'pg.guiPlugins.toggleAriaDisable' : 'pg.guiPlugins.toggleAriaEnable', { name: plugin.name }, locale)}
                className="console-button"
                disabled={busy}
                onClick={() => void toggle(plugin)}
              >
                {busy ? <Loader2 aria-hidden="true" className="h-4 w-4 animate-spin" /> : enabled ? <Square aria-hidden="true" className="h-4 w-4" /> : <Play aria-hidden="true" className="h-4 w-4" />}
                {enabled ? tPg('pg.guiPlugins.disable', undefined, locale) : tPg('pg.guiPlugins.enable', undefined, locale)}
              </button> : <SurfaceLink surface="webui" to="plugins" className="console-button">{authInWebuiLabel}</SurfaceLink>}
            </div>
          </div>
          {plugin.hasConfig && plugin.id !== 'com.mobihop.remote-desktop' && plugin.state !== 'revoked' ? <GuiPluginConfig plugin={plugin} /> : null}
          {!plugin.hasUi && enabled ? <p className="mt-2 break-words text-[11px] text-slate-500">{tPg('pg.guiPlugins.noUiManageHint', undefined, locale)}</p> : null}
          {rowError && rowError.id === plugin.id ? <div role="alert" className="mt-2 rounded-md border border-rose-500/30 bg-rose-500/5 px-2.5 py-2">
            <p className="break-words text-xs text-rose-200"><span className="font-semibold">{rowError.action === 'enable' ? tPg('pg.guiPlugins.enableFailed', undefined, locale) : tPg('pg.guiPlugins.disableFailed', undefined, locale)}</span>{rowError.message}</p>
            <div className="mt-1.5 flex flex-wrap gap-2">
              {rowError.action === 'enable' ? <SurfaceLink surface="webui" to="plugins" className="console-link text-xs">{authInWebuiLabel}</SurfaceLink> : <button type="button" className="console-link text-xs" onClick={() => void toggle(plugin)}>{tPg('pg.guiPlugins.retry', undefined, locale)}</button>}
            </div>
          </div> : null}
        </li>;
      })}
    </ul>;
  }

  return <div className="space-y-3">
    {notice ? <p role="status" className="console-card break-words text-sm">{notice}</p> : null}
    {openError ? <div role="alert" className="console-card text-sm text-rose-200">
      <p className="font-medium">{tPg('pg.guiPlugins.openFailedTitle', undefined, locale)}</p>
      <p className="mt-1 break-words text-xs text-slate-300">{openError.message}</p>
      <div className="mt-2 flex flex-wrap gap-2">
        <button type="button" className="console-button" onClick={() => void open(openError.plugin)}>{tPg('pg.guiPlugins.retry', undefined, locale)}</button>
        <SurfaceLink surface="webui" to="plugins" className="console-button">{tPg('pg.guiPlugins.viewInWebui', undefined, locale)}</SurfaceLink>
      </div>
    </div> : null}
    <Section title={tPg('pg.guiPlugins.sectionTitle', undefined, locale)} description={tPg('pg.guiPlugins.sectionDesc', undefined, locale)} actions={<span className="text-xs text-slate-500">{tPg('pg.guiPlugins.installedCount', { count: plugins.length }, locale)}</span>}>
      {listContent()}
      <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 pt-3">
        <p className="min-w-0 text-xs text-slate-500">{tPg('pg.guiPlugins.footerHint', undefined, locale)}</p>
        <SurfaceLink surface="webui" to="plugins" className="console-link">{tPg('pg.guiPlugins.openFullCenter', undefined, locale)}</SurfaceLink>
      </div>
    </Section>
    <Modal
      open={active !== null}
      onClose={() => setActive(null)}
      title={active ? active.plugin.uiTitle || active.plugin.name : tPg('pg.guiPlugins.modalTitleFallback', undefined, locale)}
      description={tPg('pg.guiPlugins.modalDesc', undefined, locale)}
      size="lg"
    >
      {active ? <Suspense fallback={<div role="status" className="flex min-h-40 items-center justify-center rounded-lg border border-slate-800 bg-slate-950/50 px-4 text-sm text-slate-400">{tPg('pg.guiPlugins.loadingFrame', undefined, locale)}</div>}>
        <PluginFrame
          key={`${active.plugin.id}:${active.session.session}`}
          plugin={active.plugin}
          session={active.session}
          surface="gui"
          onClose={() => setActive(null)}
          onReopen={() => {
            const plugin = active.plugin;
            setActive(null);
            void open(plugin);
          }}
        />
      </Suspense> : null}
    </Modal>
  </div>;
}
