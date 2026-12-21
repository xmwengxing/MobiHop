import { useCallback, useEffect, useRef, useState } from 'react';
import { CheckCircle2, Download, Plus, ShieldAlert, Sliders, Sparkles, Trash2, Upload } from 'lucide-react';
import {
  applyOptimizationProfile,
  deleteOptimizationProfile,
  fetchOptimizationProfiles,
  previewNodePreset,
  saveOptimizationProfile,
} from '../api/client';
import { DOCTOR_RISK_META, comparisonHeadline, doctorRiskLabel, downloadText } from '../api/doctor';
import { bumpRefreshVersion } from '../api/fallback';
import type {
  DoctorConfigPatch,
  DoctorReport,
  OptimizationProfile,
  OptimizationProfileCatalog,
  PresetPreview,
} from '../api/types';
import { useCapabilities } from '../hooks/useCapabilities';
import { Modal, useConfirm } from './Modal';
import { Section } from './Section';
import { StateBanner } from './StateBanner';
import { useI18n, type Locale } from '../i18n';
import { tNet, type NetworkKey } from '../i18n/network.ts';

function portMapLabel(mode: string, locale: Locale): string {
  if (mode === 'off') return tNet('net.opt.portMap.off', undefined, locale);
  if (mode === 'auto') return tNet('net.opt.portMap.auto', undefined, locale);
  if (mode === 'upnp') return 'UPnP';
  if (mode === 'natpmp') return 'NAT-PMP';
  if (mode === 'pcp') return 'PCP';
  return mode;
}

function patchTags(profile: OptimizationProfile, locale: Locale, onLabel: string, offLabel: string): string[] {
  if (profile.presetId === 'safe-hardening') {
    return [
      tNet('net.opt.tag.hardening.1', undefined, locale),
      tNet('net.opt.tag.hardening.2', undefined, locale),
      tNet('net.opt.tag.hardening.3', undefined, locale),
      tNet('net.opt.tag.hardening.4', undefined, locale),
    ];
  }
  const p = profile.patch;
  if (!p) return [];
  const tags: string[] = [];
  if (p.mtu != null) tags.push(`MTU ${p.mtu}`);
  if (p.listenDual != null) tags.push(tNet('net.opt.tag.dualStack', { state: p.listenDual ? onLabel : offLabel }, locale));
  if (p.portMapping != null) tags.push(tNet('net.opt.tag.portMap', { mode: portMapLabel(p.portMapping, locale) }, locale));
  if (p.restoreDefaultStun) tags.push(tNet('net.opt.tag.restoreStun', undefined, locale));
  if (p.pathHysteresisMs != null) tags.push(tNet('net.opt.tag.hysteresis', { ms: p.pathHysteresisMs }, locale));
  if (p.pathSwitchCooldownMs != null) tags.push(tNet('net.opt.tag.cooldown', { secs: Math.round(p.pathSwitchCooldownMs / 1000) }, locale));
  if (profile.triggerRepunch) tags.push(tNet('net.opt.tag.repunch', undefined, locale));
  return tags;
}

function patchDiffRows(
  current: DoctorConfigPatch | undefined,
  target: DoctorConfigPatch | null | undefined,
  locale: Locale,
  onLabel: string,
  offLabel: string,
): { label: string; from: string; to: string; changed: boolean }[] {
  if (!target) return [];
  const def = tNet('net.opt.diff.default', undefined, locale);
  const rows: { label: string; from: string; to: string; changed: boolean }[] = [];
  if (target.mtu != null) {
    const cur = current?.mtu != null ? String(current.mtu) : def;
    const nxt = String(target.mtu);
    rows.push({ label: tNet('net.opt.diff.mtu', undefined, locale), from: cur, to: nxt, changed: cur !== nxt });
  }
  if (target.listenDual != null) {
    const cur = current?.listenDual == null ? def : current.listenDual ? onLabel : offLabel;
    const nxt = target.listenDual ? onLabel : offLabel;
    rows.push({ label: tNet('net.opt.diff.dualStack', undefined, locale), from: cur, to: nxt, changed: cur !== nxt });
  }
  if (target.portMapping != null) {
    const curRaw = current?.portMapping ?? 'off';
    const cur = portMapLabel(curRaw, locale);
    const nxt = portMapLabel(target.portMapping, locale);
    rows.push({ label: tNet('net.opt.diff.portMap', undefined, locale), from: cur, to: nxt, changed: curRaw !== target.portMapping });
  }
  if (target.restoreDefaultStun) {
    rows.push({
      label: tNet('net.opt.diff.stun', undefined, locale),
      from: tNet('net.opt.diff.currentCfg', undefined, locale),
      to: tNet('net.opt.tag.restoreStun', undefined, locale),
      changed: true,
    });
  }
  if (target.pathHysteresisMs != null) {
    const cur = current?.pathHysteresisMs != null ? `${current.pathHysteresisMs} ms` : '5 ms';
    const nxt = `${target.pathHysteresisMs} ms`;
    rows.push({ label: tNet('net.opt.diff.hysteresis', undefined, locale), from: cur, to: nxt, changed: current?.pathHysteresisMs !== target.pathHysteresisMs });
  }
  if (target.pathSwitchCooldownMs != null) {
    const cur = current?.pathSwitchCooldownMs != null ? `${current.pathSwitchCooldownMs} ms` : '5000 ms';
    const nxt = `${target.pathSwitchCooldownMs} ms`;
    rows.push({ label: tNet('net.opt.diff.cooldown', undefined, locale), from: cur, to: nxt, changed: current?.pathSwitchCooldownMs !== target.pathSwitchCooldownMs });
  }
  return rows;
}

const SECRET_KEY_RE = /(?:psk|token|secret|password|private_?key|credential)/i;

function parseImportedProfile(text: string, locale: Locale): {
  name: string;
  description?: string;
  scenario?: string;
  patch: DoctorConfigPatch;
  triggerRepunch?: boolean;
} {
  const raw = JSON.parse(text) as Record<string, unknown>;
  if (!raw || typeof raw !== 'object') throw new Error(tNet('net.opt.import.notObject', undefined, locale));
  for (const key of Object.keys(raw)) {
    if (SECRET_KEY_RE.test(key)) throw new Error(tNet('net.opt.import.secretField', { key }, locale));
  }
  const patchRaw = (raw.patch ?? raw) as Record<string, unknown>;
  if (!patchRaw || typeof patchRaw !== 'object') throw new Error(tNet('net.opt.import.missingPatch', undefined, locale));
  for (const key of Object.keys(patchRaw)) {
    if (SECRET_KEY_RE.test(key)) throw new Error(tNet('net.opt.import.secretField', { key }, locale));
  }
  const name = typeof raw.name === 'string' ? raw.name.trim() : '';
  if (!name) throw new Error(tNet('net.opt.import.missingName', undefined, locale));
  const patch: DoctorConfigPatch = {};
  if (typeof patchRaw.mtu === 'number') patch.mtu = patchRaw.mtu;
  if (typeof patchRaw.listenDual === 'boolean') patch.listenDual = patchRaw.listenDual;
  if (typeof patchRaw.portMapping === 'string') patch.portMapping = patchRaw.portMapping;
  if (typeof patchRaw.restoreDefaultStun === 'boolean') patch.restoreDefaultStun = patchRaw.restoreDefaultStun;
  if (typeof patchRaw.pathHysteresisMs === 'number') patch.pathHysteresisMs = patchRaw.pathHysteresisMs;
  if (typeof patchRaw.pathSwitchCooldownMs === 'number') patch.pathSwitchCooldownMs = patchRaw.pathSwitchCooldownMs;
  return {
    name,
    description: typeof raw.description === 'string' ? raw.description : undefined,
    scenario: typeof raw.scenario === 'string' ? raw.scenario : undefined,
    patch,
    triggerRepunch: Boolean(raw.triggerRepunch),
  };
}

export function OptimizationProfilesPanel({
  latestReportId,
  onReportUpdated,
}: {
  latestReportId?: string | null;
  onReportUpdated?: (report: DoctorReport) => void;
}) {
  const { locale, t } = useI18n();
  const tn = (key: NetworkKey, params?: Record<string, string | number>) => tNet(key, params, locale);
  const caps = useCapabilities();
  const canWrite = caps.canWrite('doctor.fix');
  const [confirm, confirmDialog] = useConfirm();
  const [catalog, setCatalog] = useState<OptimizationProfileCatalog | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [previewTarget, setPreviewTarget] = useState<OptimizationProfile | null>(null);
  const [presetPreview, setPresetPreview] = useState<PresetPreview | null>(null);
  const [saveOpen, setSaveOpen] = useState(false);
  const [saveName, setSaveName] = useState('');
  const [saveScenario, setSaveScenario] = useState('');
  const [saveDesc, setSaveDesc] = useState('');
  const [saveRepunch, setSaveRepunch] = useState(true);
  const fileInput = useRef<HTMLInputElement | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const next = await fetchOptimizationProfiles();
      setCatalog(next);
      setError(null);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function openPreview(profile: OptimizationProfile) {
    setPreviewTarget(profile);
    setPresetPreview(null);
    if (profile.presetId) {
      try {
        const prev = await previewNodePreset(profile.presetId);
        setPresetPreview(prev);
      } catch {
        /* 预览不可用时展示方案自带说明 */
      }
    }
  }

  async function handleApply(profile: OptimizationProfile) {
    if (!canWrite || busy !== null) return;
    const isMedium = profile.risk !== 'low';
    const ok = await confirm({
      title: tn('net.opt.applyTitle', { name: profile.name }),
      message: profile.description,
      detail: isMedium
        ? tn('net.opt.applyDetailMedium')
        : profile.requiresRestart
          ? tn('net.opt.applyDetailRestart')
          : tn('net.opt.applyDetailLive'),
      confirmText: profile.requiresRestart ? tn('net.opt.applyBtnRestart') : tn('net.opt.applyBtnLive'),
      tone: isMedium ? 'danger' : 'primary',
    });
    if (!ok) return;
    setBusy(`apply:${profile.id}`);
    setError(null);
    setNotice(null);
    try {
      const result = await applyOptimizationProfile(profile.id);
      setPreviewTarget(null);
      const deltaText = result.comparison ? `（${comparisonHeadline(result.comparison, locale)}）` : '';
      setNotice(`${result.message}${deltaText}`);
      onReportUpdated?.(result.report);
      bumpRefreshVersion();
      await load();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(null);
    }
  }

  async function handleSaveCurrent(event: React.FormEvent) {
    event.preventDefault();
    if (!canWrite || !saveName.trim() || busy !== null) return;
    setBusy('save');
    setError(null);
    setNotice(null);
    try {
      const created = await saveOptimizationProfile({
        name: saveName.trim(),
        scenario: saveScenario.trim() || undefined,
        description: saveDesc.trim() || undefined,
        triggerRepunch: saveRepunch,
        sourceReportId: latestReportId ?? undefined,
      });
      setSaveOpen(false);
      setSaveName('');
      setSaveScenario('');
      setSaveDesc('');
      setNotice(tn('net.opt.savedNotice', { name: created.name }));
      await load();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(null);
    }
  }

  async function handleDelete(profile: OptimizationProfile) {
    if (!canWrite || busy !== null) return;
    const ok = await confirm({
      title: tn('net.opt.deleteTitle', { name: profile.name }),
      message: tn('net.opt.deleteMsg'),
      confirmText: tn('net.opt.deleteConfirm'),
      tone: 'danger',
    });
    if (!ok) return;
    setBusy(`del:${profile.id}`);
    setError(null);
    setNotice(null);
    try {
      const next = await deleteOptimizationProfile(profile.id);
      setCatalog(next);
      setNotice(tn('net.opt.deletedNotice', { name: profile.name }));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(null);
    }
  }

  async function handleImport(file: File) {
    if (!canWrite || busy !== null) return;
    setBusy('import');
    setError(null);
    setNotice(null);
    try {
      if (file.size > 256 * 1024) throw new Error(tn('net.opt.import.tooBig'));
      const parsed = parseImportedProfile(await file.text(), locale);
      const saved = await saveOptimizationProfile(parsed);
      setNotice(tn('net.opt.importedNotice', { name: saved.name }));
      await load();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(null);
    }
  }

  function handleExport(profile: OptimizationProfile) {
    const payload = {
      version: 1,
      kind: 'mobihop.optimization-profile',
      name: profile.name,
      scenario: profile.scenario,
      description: profile.description,
      patch: profile.patch ?? {},
      triggerRepunch: profile.triggerRepunch,
    };
    downloadText(`mobihop-opt-${profile.id}.json`, JSON.stringify(payload, null, 2), 'application/json');
  }

  const builtins = catalog?.profiles.filter((p) => p.kind === 'builtin') ?? [];
  const custom = catalog?.profiles.filter((p) => p.kind === 'custom') ?? [];
  const onLabel = t('common.on');
  const offLabel = t('common.off');
  const previewRows = previewTarget ? patchDiffRows(catalog?.currentPatch, previewTarget.patch, locale, onLabel, offLabel) : [];

  return (
    <div className="space-y-4">
      {error ? <StateBanner kind="error" message={tn('net.opt.opFailed')} detail={error} onRetry={() => void load()} /> : null}
      {notice ? (
        <div role="status" className="rounded-xl border border-emerald-500/30 bg-emerald-500/5 px-4 py-3 text-xs text-emerald-100">
          {notice}
        </div>
      ) : null}

      <Section
        title={tn('net.opt.builtinTitle')}
        description={tn('net.opt.builtinDesc')}
        icon={<Sparkles className="h-4 w-4" />}
      >
        {loading && !catalog ? (
          <p className="text-sm text-slate-400">{tn('net.opt.loading')}</p>
        ) : (
          <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
            {builtins.map((profile) => {
              const riskMeta = DOCTOR_RISK_META[profile.risk];
              const tags = patchTags(profile, locale, onLabel, offLabel);
              return (
                <div
                  key={profile.id}
                  className={`rounded-xl border p-3.5 ${
                    profile.active
                      ? 'border-emerald-500/40 bg-emerald-500/5'
                      : 'border-slate-800 bg-slate-950/40'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <h4 className="text-sm font-semibold text-slate-100">{profile.name}</h4>
                      <span className={`rounded border px-1.5 py-0.5 text-[10px] ${riskMeta.className}`}>
                        {doctorRiskLabel(profile.risk, locale)}
                      </span>
                      {profile.active ? (
                        <span className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/10 px-1.5 py-0.5 text-[10px] text-emerald-200">
                          <CheckCircle2 aria-hidden="true" className="h-3 w-3" /> {tn('net.opt.matched')}
                        </span>
                      ) : null}
                    </div>
                  </div>
                  <p className="mt-1 text-xs text-slate-300">{profile.description}</p>
                  <p className="mt-1 text-[11px] text-slate-400">{profile.scenario}</p>
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {tags.map((tag) => (
                      <span key={tag} className="rounded border border-slate-700/80 bg-slate-900/60 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                        {tag}
                      </span>
                    ))}
                  </div>
                  <div className="mt-3 flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      className="console-button"
                      onClick={() => void openPreview(profile)}
                      disabled={busy !== null}
                    >
                      {tn('net.opt.previewBtn')}
                    </button>
                    <button
                      type="button"
                      className="console-button console-primary"
                      disabled={!canWrite || busy !== null}
                      onClick={() => void handleApply(profile)}
                    >
                      {busy === `apply:${profile.id}`
                        ? tn('net.opt.applying')
                        : profile.requiresRestart
                          ? tn('net.opt.applyBtnRestart')
                          : tn('net.opt.applyBtnLive')}
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </Section>

      <Section
        title={tn('net.opt.customTitle')}
        description={tn('net.opt.customDesc')}
        icon={<Sliders className="h-4 w-4" />}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <input
              ref={fileInput}
              type="file"
              accept=".json,application/json"
              className="hidden"
              onChange={(event) => {
                const file = event.target.files?.[0];
                event.target.value = '';
                if (file) void handleImport(file);
              }}
            />
            <button
              type="button"
              className="console-button"
              disabled={!canWrite || busy !== null}
              onClick={() => fileInput.current?.click()}
            >
              <Upload aria-hidden="true" className="h-3.5 w-3.5" /> {tn('net.opt.importBtn')}
            </button>
            <button
              type="button"
              className="console-button console-primary"
              disabled={!canWrite || busy !== null}
              onClick={() => setSaveOpen(true)}
            >
              <Plus aria-hidden="true" className="h-3.5 w-3.5" /> {tn('net.opt.saveCurrentBtn')}
            </button>
          </div>
        }
      >
        {custom.length === 0 ? (
          <div className="rounded-lg border border-dashed border-slate-800 px-4 py-6 text-center text-xs text-slate-400">
            <p>{tn('net.opt.emptyTitle')}</p>
            <p className="mt-1 text-slate-500">
              {tn('net.opt.emptyHint')}
            </p>
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
            {custom.map((profile) => (
              <div
                key={profile.id}
                className={`rounded-xl border p-3.5 ${
                  profile.active
                    ? 'border-cyan-500/40 bg-cyan-500/5'
                    : 'border-slate-800 bg-slate-950/40'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <h4 className="text-sm font-semibold text-slate-100">{profile.name}</h4>
                    {profile.active ? (
                      <span className="inline-flex items-center gap-1 rounded border border-cyan-500/40 bg-cyan-500/10 px-1.5 py-0.5 text-[10px] text-cyan-200">
                        <CheckCircle2 aria-hidden="true" className="h-3 w-3" /> {tn('net.opt.matched')}
                      </span>
                    ) : null}
                  </div>
                  <span className="text-[10px] text-slate-500">{profile.scenario}</span>
                </div>
                <p className="mt-1 text-xs text-slate-300">{profile.description}</p>
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {patchTags(profile, locale, onLabel, offLabel).map((tag) => (
                    <span key={tag} className="rounded border border-slate-700/80 bg-slate-900/60 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                      {tag}
                    </span>
                  ))}
                </div>
                <div className="mt-3 flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    className="console-button console-primary"
                    disabled={!canWrite || busy !== null}
                    onClick={() => void handleApply(profile)}
                  >
                    {busy === `apply:${profile.id}` ? tn('net.opt.switching') : tn('net.opt.switchBtn')}
                  </button>
                  <button
                    type="button"
                    className="console-button"
                    onClick={() => void openPreview(profile)}
                    disabled={busy !== null}
                  >
                    {tn('net.opt.previewBtn')}
                  </button>
                  <button
                    type="button"
                    className="console-button"
                    onClick={() => handleExport(profile)}
                  >
                    <Download aria-hidden="true" className="h-3.5 w-3.5" /> {t('common.export')}
                  </button>
                  <button
                    type="button"
                    className="console-button console-danger"
                    disabled={!canWrite || busy !== null}
                    onClick={() => void handleDelete(profile)}
                  >
                    <Trash2 aria-hidden="true" className="h-3.5 w-3.5" /> {t('common.delete')}
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </Section>

      <Modal
        open={previewTarget !== null}
        onClose={() => setPreviewTarget(null)}
        title={previewTarget ? tn('net.opt.previewTitle', { name: previewTarget.name }) : tn('net.opt.previewBtn')}
      >
        {previewTarget ? (
          <div className="space-y-3 text-sm">
            <p className="text-slate-300">{previewTarget.description}</p>
            <p className="text-xs text-slate-400">{previewTarget.scenario}</p>
            {previewTarget.risk !== 'low' ? (
              <p className="flex items-start gap-1.5 rounded border border-amber-500/30 bg-amber-500/5 p-2 text-xs text-amber-200">
                <ShieldAlert aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0" />
                {tn('net.opt.mediumWarn')}
              </p>
            ) : null}
            {previewTarget.presetId && presetPreview ? (
              presetPreview.changes.length > 0 ? (
                <dl className="grid grid-cols-[minmax(0,1fr)_minmax(0,1fr)] gap-2 rounded border border-slate-800 bg-slate-950/50 p-2.5 text-xs">
                  {presetPreview.changes.map((c) => (
                    <div key={c.field} className="contents">
                      <dt className="text-slate-400">{c.label}</dt>
                      <dd className="font-mono text-slate-200">{c.from ?? tn('net.opt.unset')} → {c.to}</dd>
                    </div>
                  ))}
                </dl>
              ) : (
                <p className="text-xs text-emerald-300">{tn('net.opt.alreadyMatched')}</p>
              )
            ) : (
              <dl className="grid grid-cols-[minmax(0,1fr)_minmax(0,1fr)] gap-2 rounded border border-slate-800 bg-slate-950/50 p-2.5 text-xs">
                {previewRows.map((row) => (
                  <div key={row.label} className="contents">
                    <dt className="text-slate-400">{row.label}</dt>
                    <dd className={`font-mono ${row.changed ? 'text-cyan-200' : 'text-slate-400'}`}>
                      {row.from} → {row.to}
                    </dd>
                  </div>
                ))}
                {previewTarget.triggerRepunch ? (
                  <div className="contents">
                    <dt className="text-slate-400">{tn('net.opt.runtimeAction')}</dt>
                    <dd className="text-emerald-300">{tn('net.opt.repunchDetail')}</dd>
                  </div>
                ) : null}
              </dl>
            )}
            <div className="flex flex-wrap gap-2 pt-1">
              <button
                type="button"
                className="console-button console-primary"
                disabled={!canWrite || busy !== null}
                onClick={() => void handleApply(previewTarget)}
              >
                {previewTarget.requiresRestart ? tn('net.opt.applyBtnRestart') : tn('net.opt.applyBtnLive')}
              </button>
              <button type="button" className="console-button" onClick={() => setPreviewTarget(null)}>
                {t('common.cancel')}
              </button>
            </div>
          </div>
        ) : null}
      </Modal>

      <Modal
        open={saveOpen}
        onClose={() => { if (busy !== 'save') setSaveOpen(false); }}
        title={tn('net.opt.saveModalTitle')}
      >
        <form className="space-y-3 text-sm" onSubmit={(event) => void handleSaveCurrent(event)}>
          <label className="block">
            {tn('net.opt.saveNameLabel')}
            <input
              className="console-input mt-1 block w-full"
              data-autofocus
              required
              maxLength={64}
              value={saveName}
              onChange={(event) => setSaveName(event.target.value)}
              placeholder={tn('net.opt.saveNamePlaceholder')}
            />
          </label>
          <label className="block">
            {tn('net.opt.saveScenarioLabel')}
            <input
              className="console-input mt-1 block w-full"
              maxLength={120}
              value={saveScenario}
              onChange={(event) => setSaveScenario(event.target.value)}
              placeholder={tn('net.opt.saveScenarioPlaceholder')}
            />
          </label>
          <label className="block">
            {tn('net.opt.saveDescLabel')}
            <input
              className="console-input mt-1 block w-full"
              maxLength={200}
              value={saveDesc}
              onChange={(event) => setSaveDesc(event.target.value)}
              placeholder={tn('net.opt.saveDescPlaceholder')}
            />
          </label>
          <label className="flex items-center gap-2 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={saveRepunch}
              onChange={(event) => setSaveRepunch(event.target.checked)}
            />
            {tn('net.opt.saveRepunchLabel')}
          </label>
          {catalog?.currentPatch ? (
            <div className="rounded border border-slate-800 bg-slate-950/50 p-2.5 text-xs text-slate-400">
              <p className="font-medium text-slate-300">{tn('net.opt.saveSnapshotTitle')}</p>
              <p className="mt-1 font-mono text-[11px] text-slate-300">
                {tn('net.opt.saveSnapshotLine', {
                  mtu: catalog.currentPatch.mtu ?? '—',
                  dual: catalog.currentPatch.listenDual ? onLabel : offLabel,
                  pm: catalog.currentPatch.portMapping ?? 'off',
                  hyst: catalog.currentPatch.pathHysteresisMs ?? 5,
                  cool: catalog.currentPatch.pathSwitchCooldownMs ?? 5000,
                })}
              </p>
            </div>
          ) : null}
          <div className="flex flex-wrap gap-2 pt-1">
            <button
              type="submit"
              className="console-button console-primary"
              disabled={!saveName.trim() || busy !== null}
            >
              {busy === 'save' ? t('common.saving') : tn('net.opt.saveBtn')}
            </button>
            <button type="button" className="console-button" onClick={() => setSaveOpen(false)}>
              {t('common.cancel')}
            </button>
          </div>
        </form>
      </Modal>
      {confirmDialog}
    </div>
  );
}
