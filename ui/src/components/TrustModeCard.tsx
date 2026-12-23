/**
 * Phase 4：三档组网信任模式（个人同网互信 / 团队受控共享 / 严格零信任）。
 *
 * 读取与写回均走真实控制 API（`GET/PUT /api/v1/trust`），后端负责写回 node.toml
 * 并热更新运行时；设备候选来自当前网络对端列表。
 */

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { RefreshCw, Save, ShieldCheck } from 'lucide-react';
import { fetchStatus, fetchTrust, saveTrust } from '../api/client';
import { subscribeRefresh } from '../api/fallback';
import type { TrustView } from '../api/types';
import { useApi } from '../hooks/useApi';
import { usePeersOverview } from '../hooks/usePeersOverview';
import { useUnsavedChanges } from '../hooks/useUnsavedChanges';
import { useI18n, type MessageParams } from '../i18n';
import { tAgents, type AgentsMessageKey } from '../i18n/agents';
import { Section } from './Section';

function messageOf(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

const MATRIX_ROWS: { level: [string, string]; personal: [string, string]; team: [string, string]; strict: [string, string] }[] = [
  {
    level: ['L0 · 发现（harnesses / tools 列表）', 'L0 · Discovery (harnesses / tools list)'],
    personal: ['自动放行（仅返回已共享项）', 'Auto-allowed (shared items only)'],
    team: ['可信设备自动放行', 'Allowed for trusted devices'],
    strict: ['仅白名单设备放行', 'Explicit allowlist only'],
  },
  {
    level: ['L1 · 只读工具 / 终端观摩', 'L1 · Read-only tools / terminal observe'],
    personal: ['自动放行（受沙箱目录约束）', 'Auto-allowed (sandboxed)'],
    team: ['可信设备自动放行', 'Allowed for trusted devices'],
    strict: ['按显式规则放行', 'By explicit policy rules'],
  },
  {
    level: ['L2 · 远程会话（TUI / WebUI）', 'L2 · Remote sessions (TUI / WebUI)'],
    personal: ['已共享 Harness 直接放行', 'Allowed for shared Harness'],
    team: ['首次需审批，可授时效租约', 'Approval on first use + lease'],
    strict: ['每次新建会话强制审批', 'Approval for every session'],
  },
  {
    level: ['L3 · 写入与命令执行', 'L3 · Write & command execution'],
    personal: ['默认沙箱保护或高危审批', 'Sandbox + high-risk approval'],
    team: ['必须审批（支持时效租约）', 'Approval required (lease supported)'],
    strict: ['逐次强制审批', 'Per-call approval'],
  },
  {
    level: ['本机控制台（Local Bearer）', 'Local console (Local Bearer)'],
    personal: ['直接放行', 'Directly allowed'],
    team: ['直接放行（危险操作前端确认）', 'Allowed (confirm on danger)'],
    strict: ['直接放行 / 可选本机复核', 'Allowed / optional review'],
  },
];

export function TrustModeCard() {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const statusQuery = useApi(() => fetchStatus());
  const overview = usePeersOverview(statusQuery.data?.nodeId);
  const [view, setView] = useState<TrustView | null>(null);
  const [mode, setMode] = useState('');
  const [trusted, setTrusted] = useState<string[]>([]);
  const [allowlist, setAllowlist] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [confirmDiscard, setConfirmDiscard] = useState<(() => void) | null>(null);

  const apply = useCallback((next: TrustView) => {
    setView(next);
    setMode(next.mode);
    setTrusted(next.trustedDevices);
    setAllowlist(next.explicitAllowlist);
  }, []);

  const dirty = Boolean(
    view &&
      (mode !== view.mode ||
        [...trusted].sort().join(',') !== [...view.trustedDevices].sort().join(',') ||
        [...allowlist].sort().join(',') !== [...view.explicitAllowlist].sort().join(',')),
  );
  useUnsavedChanges(dirty || busy);
  const dirtyRef = useRef(dirty);
  dirtyRef.current = dirty;

  const load = useCallback(async (force = false) => {
    if (!force && dirtyRef.current) {
      setConfirmDiscard(() => () => {
        setConfirmDiscard(null);
        void load(true);
      });
      return;
    }
    setConfirmDiscard(null);
    setError(null);
    try {
      apply(await fetchTrust());
    } catch (e) {
      setError(messageOf(e));
    }
  }, [apply]);

  useEffect(() => {
    void load(true);
  }, [load]);

  // Token 保存 / 全局刷新信号到达时，在无未保存草稿的前提下自动恢复读取。
  useEffect(() => subscribeRefresh(() => {
    if (!dirtyRef.current) {
      void fetchTrust().then(apply).catch(() => undefined);
    }
  }), [apply]);

  const candidates = useMemo(() => {
    const local = statusQuery.data?.nodeId ?? overview.localPeer?.nodeId;
    return overview.peers.filter((peer) => peer.nodeId !== local);
  }, [overview.peers, overview.localPeer, statusQuery.data?.nodeId]);

  const toggle = (list: string[], id: string) =>
    list.includes(id) ? list.filter((item) => item !== id) : [...list, id];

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

  const activeModeLabel = view?.modes.find((item) => item.id === mode)?.label ?? mode;
  const colKey = mode === 'team_governed' ? 'team' : mode === 'strict_zero_trust' ? 'strict' : 'personal';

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
      {confirmDiscard ? (
        <div role="alert" className="mb-3 flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-100">
          <span>
            {locale === 'zh-CN'
              ? '当前有未保存的信任模式草稿，重新加载会丢弃这些修改。'
              : 'You have unsaved trust-mode changes. Reloading will discard them.'}
          </span>
          <div className="flex items-center gap-2">
            <button type="button" className="console-button" onClick={() => setConfirmDiscard(null)}>
              {ta('common.cancel')}
            </button>
            <button
              type="button"
              className="console-button console-danger"
              onClick={() => confirmDiscard()}
            >
              {locale === 'zh-CN' ? '放弃草稿并刷新' : 'Discard and reload'}
            </button>
          </div>
        </div>
      ) : null}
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

          <div className="overflow-x-auto rounded-lg border border-slate-800/80">
            <table className="w-full min-w-[460px] text-left text-[11px]">
              <thead className="bg-slate-900/70 text-slate-400">
                <tr>
                  <th className="px-2.5 py-1.5 font-medium">{locale === 'zh-CN' ? '权限矩阵' : 'Capability'}</th>
                  <th className="px-2.5 py-1.5 font-medium text-cyan-200">{activeModeLabel}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 text-slate-300">
                {MATRIX_ROWS.map((row) => (
                  <tr key={row.level[0]}>
                    <td className="px-2.5 py-1.5 text-slate-400">{row.level[locale === 'zh-CN' ? 0 : 1]}</td>
                    <td className="px-2.5 py-1.5">{row[colKey][locale === 'zh-CN' ? 0 : 1]}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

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
