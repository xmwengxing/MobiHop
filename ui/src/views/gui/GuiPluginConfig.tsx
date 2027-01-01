/**
 * 快速面板的插件选项框（P2-6 Phase B）。
 *
 * 只显示 Manifest 声明的 `enum` 项：一个下拉即可完成切换，写入与 WebUI 共用
 * `PUT /api/v1/plugins/{id}/config`，不在前端拼配置、不伪造保存结果。
 * 旧插件没有 `[config]` 时组件不渲染，因此插件列表不会出现空配置区。
 */
import { useEffect, useState } from 'react';
import { Loader2, RefreshCw, Settings2, ShieldAlert } from 'lucide-react';
import { fetchPluginConfig, updatePluginConfig } from '../../api/client';
import { bumpRefreshVersion } from '../../api/fallback';
import type { PluginConfigSnapshot, PluginConfigValue, PluginSummary } from '../../api/types';
import { useI18n } from '../../i18n';
import { tPg } from '../../i18n/pluginsGui.ts';

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export function GuiPluginConfig({ plugin }: { plugin: PluginSummary }) {
  const { locale } = useI18n();
  const [reloadKey, setReloadKey] = useState(0);
  const [snapshot, setSnapshot] = useState<PluginConfigSnapshot | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    if (!plugin.hasConfig) {
      setLoading(false);
      return;
    }
    let alive = true;
    setLoading(true);
    setLoadError(null);
    setSaveError(null);
    setSaved(false);
    fetchPluginConfig(plugin.id)
      .then((next) => {
        if (alive) setSnapshot(next);
      })
      .catch((error: unknown) => {
        if (alive) setLoadError(errorText(error));
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [plugin.id, plugin.hasConfig, reloadKey]);

  if (!plugin.hasConfig) return null;

  const enumItems = snapshot?.items.filter((item) => item.type === 'enum' && !item.hidden) ?? [];

  async function change(key: string, value: string) {
    if (!snapshot || saving) return;
    setSaving(true);
    setSaveError(null);
    setSaved(false);
    try {
      // 仅提交可见非 hidden 项，避免用挂载时的旧 snapshot 覆盖插件后台刚写入的 hidden 内部状态（如桌面墙收藏）。
      const nextValues: Record<string, PluginConfigValue> = {};
      for (const item of snapshot.items) {
        if (!item.hidden && item.key in snapshot.values) {
          nextValues[item.key] = snapshot.values[item.key];
        }
      }
      nextValues[key] = value;
      const next = await updatePluginConfig(plugin.id, nextValues);
      setSnapshot(next);
      setSaved(true);
      // 插件配置写入要跨窗口同步（另一侧的插件面板也得看到新值）。
      bumpRefreshVersion();
    } catch (error) {
      // 失败时保留旧选中值，只显示后端原文；不伪造成已保存。
      setSaveError(errorText(error));
    } finally {
      setSaving(false);
    }
  }

  return (
    <div
      data-gui-plugin-config={plugin.id}
      className="mt-2 rounded-lg border border-slate-800 bg-slate-900/40 p-2.5"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="inline-flex items-center gap-1.5 text-[11px] font-medium text-slate-300">
          <Settings2 aria-hidden="true" className="h-3.5 w-3.5 text-cyan-400" />
          {tPg('pg.guiConfig.title', undefined, locale)}
          {saved ? <span className="text-emerald-300">{tPg('pg.guiConfig.saved', undefined, locale)}</span> : null}
        </span>
        <button
          type="button"
          onClick={() => setReloadKey((value) => value + 1)}
          disabled={loading || saving}
          className="console-link inline-flex items-center gap-1 text-[11px] disabled:opacity-40"
          title={tPg('pg.guiConfig.refreshTitle', undefined, locale)}
        >
          {loading ? (
            <Loader2 aria-hidden="true" className="h-3 w-3 animate-spin" />
          ) : (
            <RefreshCw aria-hidden="true" className="h-3 w-3" />
          )}
          {tPg('pg.guiConfig.refresh', undefined, locale)}
        </button>
      </div>

      {loading ? (
        <p role="status" className="mt-1.5 text-[11px] text-slate-500">
          {tPg('pg.guiConfig.loading', undefined, locale)}
        </p>
      ) : loadError ? (
        <p role="alert" className="mt-1.5 break-words rounded-md border border-rose-500/30 bg-rose-500/5 px-2 py-1.5 text-[11px] text-rose-200">
          {locale === 'zh-CN' ? '配置读取失败：' : tPg('pg.guiConfig.loadFailedPrefix', undefined, locale)}{loadError}
        </p>
      ) : snapshot ? (
        <div className="mt-1.5 space-y-2">
          {snapshot.warnings.length > 0 ? (
            <div role="alert" className="rounded-md border border-amber-500/30 bg-amber-500/5 px-2 py-1.5 text-[11px] text-amber-200">
              <p className="flex items-center gap-1 font-medium">
                <ShieldAlert aria-hidden="true" className="h-3 w-3" />
                {tPg('pg.guiConfig.confirmTitle', undefined, locale)}
              </p>
              <ul className="mt-0.5 list-disc space-y-0.5 pl-4">
                {snapshot.warnings.map((warning) => (
                  <li key={warning} className="break-words">
                    {warning}
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
          {enumItems.length === 0 ? (
            <p className="text-[11px] text-slate-500">
              {tPg('pg.guiConfig.noQuickItems', undefined, locale)}
            </p>
          ) : (
            enumItems.map((item) => (
              <label key={item.key} className="block text-[11px] text-slate-400">
                <span className="flex flex-wrap items-center gap-1">
                  <span className="text-slate-300">{item.title || item.key}</span>
                  <span className="font-mono text-[10px] text-slate-600">{item.key}</span>
                </span>
                {item.description ? (
                  <span className="mt-0.5 block break-words text-[10px] text-slate-500">
                    {item.description}
                  </span>
                ) : null}
                <span className="relative mt-1 block">
                  <select
                    aria-label={tPg('pg.guiConfig.selectAria', { plugin: plugin.name, item: item.title || item.key }, locale)}
                    value={String(snapshot.values[item.key] ?? item.default)}
                    disabled={saving}
                    onChange={(event) => void change(item.key, event.target.value)}
                    className="w-full min-w-0 rounded-md border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none disabled:opacity-50"
                  >
                    {(item.options ?? []).map((option) => (
                      <option key={option} value={option}>
                        {option}
                      </option>
                    ))}
                  </select>
                  {saving ? (
                    <Loader2
                      aria-hidden="true"
                      className="pointer-events-none absolute right-2 top-2 h-3.5 w-3.5 animate-spin text-cyan-300"
                    />
                  ) : null}
                </span>
              </label>
            ))
          )}
          {saveError ? (
            <p role="alert" className="break-words rounded-md border border-rose-500/30 bg-rose-500/5 px-2 py-1.5 text-[11px] text-rose-200">
              {locale === 'zh-CN' ? '保存失败：' : tPg('pg.guiConfig.saveFailedPrefix', undefined, locale)}{saveError}
            </p>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
