import { lazy, Suspense, useCallback, useEffect, useState } from 'react';
import { Loader2, ShieldAlert } from 'lucide-react';
import { createPluginUiSession, fetchPlugins } from '../api/client';
import { canOpenPluginUi } from '../api/plugins';
import type { PluginSummary, PluginUiSession } from '../api/types';
import { closeShell, desktopInvokeAvailable, shellInfo } from '../desktop/shell';
import { useI18n } from '../i18n';

const PluginFrame = lazy(() =>
  import('./PluginCenterView').then((module) => ({ default: module.PluginFrame })),
);

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export default function PluginWindowView() {
  const { t } = useI18n();
  const pluginId = new URLSearchParams(location.search).get('plugin') ?? '';
  const [plugin, setPlugin] = useState<PluginSummary | null>(null);
  const [session, setSession] = useState<PluginUiSession | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [closed, setClosed] = useState(false);
  const [reloadKey, setReloadKey] = useState(0);

  const open = useCallback(async () => {
    setError(null);
    setClosed(false);
    try {
      if (!pluginId) throw new Error(t('common.pluginWindow.missingParam'));
      const list = await fetchPlugins();
      const found = list.plugins.find((item) => item.id === pluginId);
      if (!found) throw new Error(t('common.pluginWindow.notFound', { id: pluginId }));
      if (!canOpenPluginUi(found)) {
        throw new Error(
          !found.hasUi
            ? t('common.pluginWindow.noUi', { name: found.name })
            : t('common.pluginWindow.notEnabled', { name: found.name }),
        );
      }
      setPlugin(found);
      setSession(await createPluginUiSession(found.id));
    } catch (err) {
      setError(errorText(err));
      setSession(null);
    }
  }, [pluginId, t]);

  useEffect(() => {
    void open();
  }, [open, reloadKey]);

  const handleClose = useCallback(() => {
    if (desktopInvokeAvailable() || shellInfo()) {
      void closeShell();
    } else {
      window.close();
    }
    setClosed(true);
  }, []);

  if (closed) {
    return (
      <div className="flex h-[var(--mh-app-height)] items-center justify-center bg-slate-950 p-6 text-center">
        <p className="max-w-md text-sm text-slate-300">
          {t('common.pluginWindow.closed')}
        </p>
      </div>
    );
  }

  if (error) {
    return (
      <div className="flex h-[var(--mh-app-height)] items-center justify-center bg-slate-950 p-6">
        <div className="max-w-md space-y-3 text-center">
          <ShieldAlert aria-hidden="true" className="mx-auto h-6 w-6 text-rose-300" />
          <p role="alert" className="text-sm text-rose-200">
            {t('common.pluginWindow.openFailed', { error })}
          </p>
          <button
            type="button"
            onClick={() => setReloadKey((value) => value + 1)}
            className="rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
          >
            {t('common.retry')}
          </button>
        </div>
      </div>
    );
  }

  if (!plugin || !session) {
    return (
      <div className="flex h-[var(--mh-app-height)] items-center justify-center gap-2 bg-slate-950 text-sm text-slate-300">
        <Loader2 aria-hidden="true" className="h-4 w-4 animate-spin" />
        {t('common.pluginWindow.opening')}
      </div>
    );
  }

  return (
    <main className="h-[var(--mh-app-height)] bg-slate-950 p-3 sm:p-4">
      <Suspense
        fallback={
          <div role="status" className="flex h-full items-center justify-center gap-2 text-sm text-slate-300">
            <Loader2 aria-hidden="true" className="h-4 w-4 animate-spin" />
            {t('common.pluginWindow.loading')}
          </div>
        }
      >
        <PluginFrame
          key={`${plugin.id}:${session.session}`}
          plugin={plugin}
          session={session}
          surface="standalone"
          fill
          onClose={handleClose}
          onReopen={() => setReloadKey((value) => value + 1)}
        />
      </Suspense>
    </main>
  );
}
