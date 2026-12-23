/**
 * 插件配置编辑器（Phase B）。
 *
 * 契约：`GET/PUT /api/v1/plugins/{id}/config`。前端只负责呈现 Manifest 声明的
 * 非敏感项；值类型、范围与未知键由后端再次校验，保存失败必须显示原文，不能假成功。
 */
import { useEffect, useState } from 'react';
import { Loader2, RefreshCw, Settings2, ShieldAlert } from 'lucide-react';
import { fetchPluginConfig, updatePluginConfig } from '../api/client';
import type {
  PluginConfigItem,
  PluginConfigSnapshot,
  PluginConfigValue,
  PluginSummary,
} from '../api/types';
import { Modal } from './Modal';
import { readAppliedLocale, useI18n, type Locale } from '../i18n';
import { tPg } from '../i18n/pluginsGui.ts';

/** 表单草稿：数字也先按字符串保存，提交时再按 item.type 转换。 */
export type PluginConfigDraft = Record<string, string | boolean>;

export function snapshotToDraft(snapshot: PluginConfigSnapshot): PluginConfigDraft {
  const draft: PluginConfigDraft = {};
  for (const item of snapshot.items) {
    if (item.hidden) continue;
    const value = snapshot.values[item.key] ?? item.default;
    draft[item.key] = typeof value === 'boolean' ? value : String(value);
  }
  return draft;
}

/** 把界面草稿转成 API 值；先做本地可读校验，后端仍是最终裁决。 */
export function draftToValues(
  items: PluginConfigItem[],
  draft: PluginConfigDraft,
  locale: Locale = readAppliedLocale(),
): Record<string, PluginConfigValue> {
  const values: Record<string, PluginConfigValue> = {};
  for (const item of items) {
    const raw = draft[item.key];
    if (item.type === 'boolean') {
      values[item.key] = raw === true;
      continue;
    }
    const text = typeof raw === 'string' ? raw : String(raw ?? '');
    const label = item.title || item.key;
    if (item.type === 'number') {
      const number = text.trim() === '' ? Number.NaN : Number(text);
      if (!Number.isFinite(number)) {
        throw new Error(tPg('pg.config.errNumber', { label }, locale));
      }
      if (item.min != null && number < item.min) {
        throw new Error(tPg('pg.config.errMin', { label, min: item.min }, locale));
      }
      if (item.max != null && number > item.max) {
        throw new Error(tPg('pg.config.errMax', { label, max: item.max }, locale));
      }
      values[item.key] = number;
      continue;
    }
    if (item.type === 'string') {
      const length = [...text].length;
      if (item.minLength != null && length < item.minLength) {
        throw new Error(tPg('pg.config.errMinLength', { label, min: item.minLength }, locale));
      }
      if (item.maxLength != null && length > item.maxLength) {
        throw new Error(tPg('pg.config.errMaxLength', { label, max: item.maxLength }, locale));
      }
    }
    values[item.key] = text;
  }
  return values;
}

/** 组装一次 PUT 的完整有效值包：界面项取草稿，隐藏项沿用当前值，避免保存时被重置为默认值。 */
export function buildPluginConfigValues(
  snapshot: PluginConfigSnapshot,
  draft: PluginConfigDraft,
): Record<string, PluginConfigValue> {
  const visibleItems = snapshot.items.filter((item) => !item.hidden);
  const values = draftToValues(visibleItems, draft);
  for (const item of snapshot.items) {
    if (!item.hidden) continue;
    const existing = snapshot.values[item.key] ?? item.default;
    if (existing !== undefined) values[item.key] = existing;
  }
  return values;
}

export function configDraftIsDirty(
  items: PluginConfigItem[],
  draft: PluginConfigDraft,
  values: Record<string, PluginConfigValue>,
): boolean {
  return items.some((item) => {
    const original = values[item.key] ?? item.default;
    const current = draft[item.key];
    if (item.type === 'boolean') return (current === true) !== (original === true);
    return String(current ?? '') !== String(original);
  });
}

/** 单个配置项控件；WebUI 全量编辑使用。 */
export function PluginConfigField({
  item,
  value,
  disabled,
  onChange,
}: {
  item: PluginConfigItem;
  value: string | boolean | undefined;
  disabled: boolean;
  onChange: (value: string | boolean) => void;
}) {
  const { locale } = useI18n();
  const label = item.title || item.key;
  const text = typeof value === 'string' ? value : '';
  const inputClass =
    'mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-200 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none disabled:opacity-50';
  return (
    <div className="rounded-md border border-slate-800 bg-slate-950/60 p-2.5">
      <div className="flex flex-wrap items-center gap-1.5">
        <label htmlFor={`plugin-config-${item.key}`} className="text-xs font-medium text-slate-100">
          {label}
        </label>
        <span className="font-mono text-[10px] text-slate-500">{item.key}</span>
        <span className="rounded border border-slate-700 px-1 py-0.5 text-[10px] text-slate-400">
          {item.type}
        </span>
      </div>
      {item.description ? (
        <p className="mt-1 text-[11px] leading-relaxed text-slate-400">{item.description}</p>
      ) : null}
      {item.type === 'enum' ? (
        <select
          id={`plugin-config-${item.key}`}
          value={text}
          disabled={disabled}
          onChange={(event) => onChange(event.target.value)}
          className={inputClass}
        >
          {(item.options ?? []).map((option) => (
            <option key={option} value={option}>
              {option}
            </option>
          ))}
        </select>
      ) : item.type === 'boolean' ? (
        <label className="mt-2 flex items-center gap-2 text-xs text-slate-300">
          <input
            id={`plugin-config-${item.key}`}
            type="checkbox"
            checked={value === true}
            disabled={disabled}
            onChange={(event) => onChange(event.target.checked)}
            className="h-3.5 w-3.5 accent-cyan-400"
          />
          {value === true ? tPg('pg.config.boolOn', undefined, locale) : tPg('pg.config.boolOff', undefined, locale)}
        </label>
      ) : item.type === 'number' ? (
        <input
          id={`plugin-config-${item.key}`}
          type="number"
          step="any"
          value={text}
          min={item.min ?? undefined}
          max={item.max ?? undefined}
          disabled={disabled}
          onChange={(event) => onChange(event.target.value)}
          className={inputClass}
        />
      ) : (
        <input
          id={`plugin-config-${item.key}`}
          type="text"
          value={text}
          maxLength={item.maxLength ?? undefined}
          disabled={disabled}
          onChange={(event) => onChange(event.target.value)}
          className={inputClass}
        />
      )}
      {item.type === 'string' ? (
        <p className="mt-1 text-[10px] text-slate-500">
          {tPg('pg.config.charCount', { count: [...text].length, max: item.maxLength ?? '?' }, locale)}
          {item.minLength ? tPg('pg.config.minCharsSuffix', { min: item.minLength }, locale) : ''}
        </p>
      ) : item.type === 'number' && (item.min != null || item.max != null) ? (
        <p className="mt-1 text-[10px] text-slate-500">
          {tPg('pg.config.range', { min: item.min ?? '−∞', max: item.max ?? '+∞' }, locale)}
        </p>
      ) : null}
    </div>
  );
}

/** WebUI 完整配置弹窗：展示全部声明项（enum / boolean / string / number）。 */
export function PluginConfigDialog({
  plugin,
  onClose,
}: {
  plugin: PluginSummary;
  onClose: () => void;
}) {
  const { locale } = useI18n();
  const [reloadKey, setReloadKey] = useState(0);
  const [snapshot, setSnapshot] = useState<PluginConfigSnapshot | null>(null);
  const [draft, setDraft] = useState<PluginConfigDraft>({});
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    let alive = true;
    setLoading(true);
    setLoadError(null);
    setSnapshot(null);
    setSaveError(null);
    setSaved(false);
    fetchPluginConfig(plugin.id)
      .then((next) => {
        if (!alive) return;
        setSnapshot(next);
        setDraft(snapshotToDraft(next));
      })
      .catch((error: unknown) => {
        if (!alive) return;
        setLoadError(error instanceof Error ? error.message : String(error));
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [plugin.id, reloadKey]);

  const visibleItems = snapshot ? snapshot.items.filter((item) => !item.hidden) : [];
  const dirty = snapshot ? configDraftIsDirty(visibleItems, draft, snapshot.values) : false;

  async function save() {
    if (!snapshot || saving) return;
    setSaving(true);
    setSaveError(null);
    setSaved(false);
    try {
      const values = buildPluginConfigValues(snapshot, draft);
      const next = await updatePluginConfig(plugin.id, values);
      setSnapshot(next);
      setDraft(snapshotToDraft(next));
      setSaved(true);
    } catch (error) {
      setSaveError(error instanceof Error ? error.message : String(error));
    } finally {
      setSaving(false);
    }
  }

  return (
    <Modal
      open
      onClose={() => {
        if (!saving) onClose();
      }}
      title={tPg('pg.config.title', { name: plugin.uiTitle || plugin.name }, locale)}
      description={tPg('pg.config.desc', { id: plugin.id }, locale)}
      icon={Settings2}
      size="lg"
      footer={
        <div className="flex flex-wrap items-center justify-end gap-2">
          {saved ? <span className="mr-auto text-[11px] text-emerald-300">{tPg('pg.config.saved', undefined, locale)}</span> : null}
          <button
            type="button"
            onClick={onClose}
            disabled={saving}
            className="rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800 disabled:opacity-40"
          >
            {tPg('pg.config.close', undefined, locale)}
          </button>
          <button
            type="button"
            onClick={() => void save()}
            disabled={!snapshot || !dirty || saving || loading}
            className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/20 disabled:cursor-not-allowed disabled:opacity-40"
          >
            {saving ? (
              <Loader2 aria-hidden="true" className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Settings2 aria-hidden="true" className="h-3.5 w-3.5" />
            )}
            {saving ? tPg('pg.config.saving', undefined, locale) : tPg('pg.config.save', undefined, locale)}
          </button>
        </div>
      }
    >
      {loading ? (
        <div role="status" className="flex min-h-28 items-center justify-center gap-2 text-xs text-slate-400">
          <Loader2 aria-hidden="true" className="h-4 w-4 animate-spin" />
          {tPg('pg.config.loading', undefined, locale)}
        </div>
      ) : loadError ? (
        <div role="alert" className="rounded-md border border-rose-500/30 bg-rose-500/5 px-3 py-2 text-xs text-rose-200">
          <p className="font-medium">{tPg('pg.config.loadFailed', undefined, locale)}</p>
          <p className="mt-1 break-words">{loadError}</p>
          <button
            type="button"
            onClick={() => setReloadKey((value) => value + 1)}
            className="mt-2 inline-flex items-center gap-1 rounded-md border border-rose-500/40 px-2 py-1 text-[11px] text-rose-200 hover:bg-rose-500/10"
          >
            <RefreshCw aria-hidden="true" className="h-3 w-3" />
            {tPg('pg.config.retry', undefined, locale)}
          </button>
        </div>
      ) : snapshot ? (
        <div className="space-y-3">
          {snapshot.warnings.length > 0 ? (
            <div role="alert" className="rounded-md border border-amber-500/30 bg-amber-500/5 px-3 py-2 text-xs text-amber-200">
              <p className="flex items-center gap-1.5 font-medium">
                <ShieldAlert aria-hidden="true" className="h-3.5 w-3.5" />
                {tPg('pg.config.mismatchTitle', undefined, locale)}
              </p>
              <ul className="mt-1 list-disc space-y-0.5 pl-4">
                {snapshot.warnings.map((warning) => (
                  <li key={warning} className="break-words">
                    {warning}
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
          {visibleItems.map((item) => (
            <PluginConfigField
              key={item.key}
              item={item}
              value={draft[item.key]}
              disabled={saving}
              onChange={(value) => {
                setSaved(false);
                setSaveError(null);
                setDraft((current) => ({ ...current, [item.key]: value }));
              }}
            />
          ))}
          {visibleItems.length === 0 ? (
            <p className="text-xs text-slate-400">{tPg('pg.config.empty', undefined, locale)}</p>
          ) : null}
          {saveError ? (
            <p role="alert" className="break-words rounded-md border border-rose-500/30 bg-rose-500/5 px-3 py-2 text-xs text-rose-200">
              {locale === 'zh-CN' ? '保存失败：' : tPg('pg.config.saveFailedPrefix', undefined, locale)}{saveError}
            </p>
          ) : null}
        </div>
      ) : null}
    </Modal>
  );
}
