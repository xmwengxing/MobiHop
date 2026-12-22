/**
 * Phase 4：三档组网信任模式（个人同网互信 / 团队受控共享 / 严格零信任）。
 *
 * 读取与写回均走真实控制 API（`GET/PUT /api/v1/trust`），后端负责写回 node.toml
 * 并热更新运行时；设备候选来自当前网络对端列表。
 */

import { useCallback, useEffect, useMemo, useState } from 'react';
import { RefreshCw, Save, ShieldCheck } from 'lucide-react';
import { fetchTrust, saveTrust } from '../api/client';
import type { TrustView } from '../api/types';
import { usePeersOverview } from '../hooks/usePeersOverview';
import { useI18n, type MessageParams } from '../i18n';
import { tAgents, type AgentsMessageKey } from '../i18n/agents';
import { Section } from './Section';

function messageOf(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

export function TrustModeCard() {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const overview = usePeersOverview();
  const [view, setView] = useState<TrustView | null>(null);
  const [mode, setMode] = useState('');
  const [trusted, setTrusted] = useState<string[]>([]);
  const [allowlist, setAllowlist] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const apply = useCallback((next: TrustView) => {
    setView(next);
    setMode(next.mode);
    setTrusted(next.trustedDevices);
    setAllowlist(next.explicitAllowlist);
  }, []);

  const load = useCallback(async () => {
    setError(null);
    try {
      apply(await fetchTrust());
    } catch (e) {
      setError(messageOf(e));
    }
  }, [apply]);

  useEffect(() => {
    void load();
  }, [load]);

  const candidates = useMemo(() => {
    const local = overview.localPeer?.nodeId;
    return overview.peers.filter((peer) => peer.nodeId !== local);
  }, [overview.peers, overview.localPeer]);

  const toggle = (list: string[], id: string) =>
    list.includes(id) ? list.filter((item) => item !== id) : [...list, id];

  const dirty = Boolean(
    view &&
      (mode !== view.mode ||
        trusted.join(',') !== view.trustedDevices.join(',') ||
        allowlist.join(',') !== view.explicitAllowlist.join(',')),
  );
  const editable = Boolean(view?.editable) && !busy;

  async function submit() {
    if (!view || !editable || !mode) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const next = await saveTrust({
        mode,
        trustedDevices: trusted,
        explicitAllowlist: allowlist,
      });
      apply(next);
      setNotice(ta('trust.saved'));
    } catch (e) {
      setError(`${ta('trust.failed')}：${messageOf(e)}`);
    } finally {
      setBusy(false);
    }
  }

  const hintKey: AgentsMessageKey | null =
    mode === 'personal_mutual'
      ? 'trust.hint.personal'
      : mode === 'team_governed'
        ? 'trust.hint.team'
        : mode === 'strict_zero_trust'
          ? 'trust.hint.strict'
          : null;

  return (
    <Section
      title={ta('trust.title')}
      description={ta('trust.desc')}
      icon={<ShieldCheck aria-hidden="true" className="h-4 w-4" />}
      actions={
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void load()}
            disabled={busy}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-600 bg-slate-800/60 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800 disabled:opacity-60"
          >
            <RefreshCw aria-hidden="true" className="h-3.5 w-3.5" />
            {ta('common.refresh')}
          </button>
          <button
            type="button"
            onClick={() => void submit()}
            disabled={!editable || !dirty}
            className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs text-cyan-200 hover:bg-cyan-500/20 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Save aria-hidden="true" className="h-3.5 w-3.5" />
            {busy ? ta('trust.saving') : ta('trust.save')}
          </button>
        </div>
      }
    >
      {error ? (
        <p role="alert" className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
          {error}
        </p>
      ) : null}
      {notice ? (
        <p role="status" className="rounded-md border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-200">
          {notice}
        </p>
      ) : null}
      {!view && !error ? <p className="text-xs text-slate-500">{ta('common.loading')}</p> : null}
      {view ? (
        <div className="space-y-3">
          <fieldset className="grid gap-2 md:grid-cols-3" disabled={!editable}>
            <legend className="sr-only">{ta('trust.modeLabel')}</legend>
            {view.modes.map((option) => (
              <label
                key={option.id}
                className={`cursor-pointer rounded-lg border p-3 transition-colors ${
                  mode === option.id
                    ? 'border-cyan-500/60 bg-cyan-500/10'
                    : 'border-slate-700/80 bg-slate-950/40 hover:border-slate-600'
                } ${!editable ? 'cursor-not-allowed opacity-70' : ''}`}
              >
                <input
                  type="radio"
                  name="mesh-trust-mode"
                  value={option.id}
                  checked={mode === option.id}
                  onChange={() => setMode(option.id)}
                  className="sr-only"
                />
                <span className="block text-xs font-medium text-slate-100">{option.label}</span>
                <span className="mt-1 block text-[11px] leading-relaxed text-slate-400">{option.description}</span>
              </label>
            ))}
          </fieldset>

          {hintKey ? <p className="text-[11px] text-slate-400">{ta(hintKey)}</p> : null}

          {mode === 'team_governed' || mode === 'strict_zero_trust' ? (
            <div className="space-y-1.5 rounded-lg border border-slate-800 bg-slate-950/40 p-3">
              <p className="text-xs font-medium text-slate-200">
                {mode === 'team_governed' ? ta('trust.trustedDevices') : ta('trust.explicitAllowlist')}
              </p>
              <p className="text-[11px] text-slate-500">{ta('trust.devicesHint')}</p>
              {candidates.length === 0 ? (
                <p className="text-[11px] text-slate-500">{ta('trust.noPeers')}</p>
              ) : (
                <div className="grid gap-1.5 sm:grid-cols-2">
                  {candidates.map((peer) => {
                    const id = peer.nodeId;
                    const list = mode === 'team_governed' ? trusted : allowlist;
                    const setList = mode === 'team_governed' ? setTrusted : setAllowlist;
                    return (
                      <label key={id} className="flex items-center gap-2 rounded border border-slate-800 px-2 py-1.5 text-[11px] text-slate-300">
                        <input
                          type="checkbox"
                          checked={list.includes(id)}
                          disabled={!editable}
                          onChange={() => setList((prev) => toggle(prev, id))}
                        />
                        <span className="min-w-0 flex-1 truncate">{peer.alias || peer.hostname || id}</span>
                        <span className="font-mono text-[9px] text-slate-500">{id.slice(0, 10)}…</span>
                      </label>
                    );
                  })}
                </div>
              )}
            </div>
          ) : null}

          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-slate-800 pt-2 text-[11px] text-slate-500">
            {!view.editable ? <span className="text-amber-300">{ta('trust.readonly')}</span> : null}
            {view.migratedFromLegacy ? <span>{ta('trust.migrated')}</span> : null}
            {view.hasControlAnchor ? <span>{ta('trust.controlAnchor')}</span> : null}
            <span>{view.note}</span>
          </div>
        </div>
      ) : null}
    </Section>
  );
}