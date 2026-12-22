/**
 * Phase 4：本机数据面 ACL 编辑（纯 P2P 模式）与授权上限展示。
 *
 * 控制面管理下只读；保存/移除都走 `/api/v1/acl/local`，写后由后端再返回权威视图。
 */

import { useCallback, useEffect, useState } from 'react';
import { Plus, RefreshCw, Save, Shield, Trash2 } from 'lucide-react';
import { clearLocalAcl, fetchLocalAcl, saveLocalAcl } from '../api/client';
import type { LocalAclView } from '../api/types';
import { useI18n, type MessageParams } from '../i18n';
import { tAgents, type AgentsMessageKey } from '../i18n/agents';
import { useConfirm } from './Modal';
import { Section } from './Section';

type EditRule = {
  priority: number;
  action: string;
  src: string;
  dst: string;
  protocol: string;
  dstPort: string;
  srcTags: string[];
};

function messageOf(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

function fromView(view: LocalAclView): EditRule[] {
  return view.rules.map((rule) => ({
    priority: rule.priority,
    action: rule.action,
    src: rule.src,
    dst: rule.dst,
    protocol: rule.protocol,
    dstPort: rule.dstPort != null ? String(rule.dstPort) : '',
    srcTags: [...rule.srcTags],
  }));
}

export function LocalAclEditorCard() {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const [confirm, confirmDialog] = useConfirm();
  const [view, setView] = useState<LocalAclView | null>(null);
  const [defaultAction, setDefaultAction] = useState('deny');
  const [rules, setRules] = useState<EditRule[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(false);

  const apply = useCallback((next: LocalAclView) => {
    setView(next);
    setDefaultAction(next.defaultAction === 'allow' ? 'allow' : 'deny');
    setRules(fromView(next));
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      apply(await fetchLocalAcl());
    } catch (e) {
      setError(messageOf(e));
    } finally {
      setLoading(false);
    }
  }, [apply]);

  useEffect(() => {
    void load();
  }, [load]);

  const editable = Boolean(view?.editable) && !busy;

  function updateRule(index: number, patch: Partial<EditRule>) {
    setRules((prev) => prev.map((rule, i) => (i === index ? { ...rule, ...patch } : rule)));
  }

  function addRule() {
    setRules((prev) => [
      ...prev,
      {
        priority: prev.length ? Math.max(...prev.map((r) => r.priority)) + 10 : 10,
        action: 'allow',
        src: 'any',
        dst: 'any',
        protocol: 'tcp',
        dstPort: '',
        srcTags: [],
      },
    ]);
  }

  async function submit() {
    if (!view || !editable) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const next = await saveLocalAcl({
        defaultAction,
        rules: rules.map((rule) => {
          const port = rule.dstPort.trim();
          const parsedPort = port ? Number(port) : undefined;
          if (parsedPort !== undefined && (!Number.isInteger(parsedPort) || parsedPort < 0 || parsedPort > 65535)) {
            throw new Error(`${ta('aclLocal.port')}: ${port}`);
          }
          return {
            priority: Number.isFinite(Number(rule.priority)) ? Number(rule.priority) : 0,
            action: rule.action,
            src: rule.src.trim() || 'any',
            dst: rule.dst.trim() || 'any',
            protocol: rule.protocol,
            dstPort: parsedPort,
            srcTags: rule.srcTags.map((t) => t.trim()).filter(Boolean),
          };
        }),
      });
      apply(next);
      setNotice(ta('aclLocal.saved'));
    } catch (e) {
      setError(`${ta('aclLocal.failed')}：${messageOf(e)}`);
    } finally {
      setBusy(false);
    }
  }

  async function clear() {
    if (!view?.editable || busy) return;
    const ok = await confirm({
      title: ta('aclLocal.clearConfirmTitle'),
      message: ta('aclLocal.clearConfirmMsg'),
      confirmText: ta('aclLocal.clear'),
      tone: 'danger',
    });
    if (!ok) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      apply(await clearLocalAcl());
      setNotice(ta('aclLocal.cleared'));
    } catch (e) {
      setError(messageOf(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Section
      title={ta('aclLocal.title')}
      description={ta('aclLocal.desc')}
      icon={<Shield aria-hidden="true" className="h-4 w-4" />}
      actions={
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void load()}
            disabled={loading || busy}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-600 bg-slate-800/60 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800 disabled:opacity-60"
          >
            <RefreshCw aria-hidden="true" className="h-3.5 w-3.5" />
            {ta('common.refresh')}
          </button>
          {view ? (
            <button
              type="button"
              onClick={() => void clear()}
              disabled={!editable || !view.installed}
              className="inline-flex items-center gap-1.5 rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-1.5 text-xs text-rose-200 hover:bg-rose-500/20 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Trash2 aria-hidden="true" className="h-3.5 w-3.5" />
              {ta('aclLocal.clear')}
            </button>
          ) : null}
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
      {loading && !view ? <p className="text-xs text-slate-500">{ta('common.loading')}</p> : null}
      {view ? (
        <div className="space-y-3">
          <dl className="grid grid-cols-2 gap-x-4 gap-y-1 text-[11px] text-slate-400 sm:grid-cols-4">
            <div>
              <dt className="inline text-slate-500">{ta('aclLocal.installed')}: </dt>
              <dd className="inline text-slate-200">{view.installed ? '✓' : '—'}</dd>
            </div>
            <div>
              <dt className="inline text-slate-500">{ta('aclLocal.version')}: </dt>
              <dd className="inline font-mono text-slate-200">{view.version ?? '—'}</dd>
            </div>
            <div>
              <dt className="inline text-slate-500">{ta('aclLocal.source')}: </dt>
              <dd className="inline text-slate-200">{view.source}</dd>
            </div>
            <div>
              <dt className="inline text-slate-500">{ta('aclLocal.defaultAction')}: </dt>
              <dd className="inline text-slate-200">{view.defaultAction ?? '—'}</dd>
            </div>
          </dl>

          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 rounded-md border border-slate-800 bg-slate-950/40 px-3 py-2 text-[11px] text-slate-400">
            <span className="font-medium text-slate-300">{ta('aclLocal.ceiling')}:</span>
            <span>
              {ta('aclLocal.ceilingForbid')}: {view.forbidAnyAllow ? '✓' : '—'}
            </span>
            <span>
              {ta('aclLocal.ceilingDeny')}: {view.requireDefaultDeny ? '✓' : '—'}
            </span>
            <span>
              {ta('aclLocal.ceilingMax')}: {view.maxAllowRules ?? '—'}
            </span>
          </div>

          <p className="text-[11px] text-slate-500">{view.note}</p>

          <div className="flex flex-wrap items-center gap-3">
            <label className="text-[11px] text-slate-400">
              {ta('aclLocal.defaultAction')}:{' '}
              <select
                value={defaultAction}
                disabled={!editable}
                onChange={(e) => setDefaultAction(e.target.value)}
                className="ml-1 rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-200 disabled:opacity-60"
              >
                <option value="deny">deny</option>
                <option value="allow">allow</option>
              </select>
            </label>
            <button
              type="button"
              onClick={addRule}
              disabled={!editable}
              className="inline-flex items-center gap-1 rounded-md border border-slate-600 px-2 py-1 text-[11px] text-slate-200 hover:border-cyan-500/50 disabled:opacity-50"
            >
              <Plus aria-hidden="true" className="h-3 w-3" />
              {ta('aclLocal.add')}
            </button>
            <span className="text-[11px] text-slate-500">
              {ta('aclLocal.rules')}: {rules.length}
            </span>
          </div>

          {rules.length === 0 ? (
            <p className="rounded-md border border-dashed border-slate-800 px-3 py-3 text-center text-[11px] text-slate-500">
              {ta('aclLocal.empty')}
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[760px] text-left text-[11px] text-slate-300">
                <thead className="text-[10px] uppercase tracking-wider text-slate-500">
                  <tr>
                    <th className="pb-1 pr-1">{ta('aclLocal.priority')}</th>
                    <th className="pb-1 pr-1">{ta('aclLocal.action')}</th>
                    <th className="pb-1 pr-1">{ta('aclLocal.src')}</th>
                    <th className="pb-1 pr-1">{ta('aclLocal.dst')}</th>
                    <th className="pb-1 pr-1">{ta('aclLocal.protocol')}</th>
                    <th className="pb-1 pr-1">{ta('aclLocal.port')}</th>
                    <th className="pb-1 pr-1">{ta('aclLocal.tags')}</th>
                    <th className="pb-1" />
                  </tr>
                </thead>
                <tbody>
                  {rules.map((rule, index) => (
                    <tr key={index} className="border-t border-slate-800/70">
                      <td className="py-1 pr-1">
                        <input
                          type="number"
                          value={rule.priority}
                          disabled={!editable}
                          onChange={(e) => updateRule(index, { priority: Number(e.target.value) })}
                          className="w-16 rounded border border-slate-700 bg-slate-900 px-1.5 py-1 text-slate-100 disabled:opacity-60"
                        />
                      </td>
                      <td className="py-1 pr-1">
                        <select
                          value={rule.action}
                          disabled={!editable}
                          onChange={(e) => updateRule(index, { action: e.target.value })}
                          className="rounded border border-slate-700 bg-slate-900 px-1.5 py-1 text-slate-100 disabled:opacity-60"
                        >
                          <option value="allow">allow</option>
                          <option value="deny">deny</option>
                        </select>
                      </td>
                      <td className="py-1 pr-1">
                        <input
                          value={rule.src}
                          disabled={!editable}
                          onChange={(e) => updateRule(index, { src: e.target.value })}
                          className="w-32 rounded border border-slate-700 bg-slate-900 px-1.5 py-1 font-mono text-slate-100 disabled:opacity-60"
                        />
                      </td>
                      <td className="py-1 pr-1">
                        <input
                          value={rule.dst}
                          disabled={!editable}
                          onChange={(e) => updateRule(index, { dst: e.target.value })}
                          className="w-32 rounded border border-slate-700 bg-slate-900 px-1.5 py-1 font-mono text-slate-100 disabled:opacity-60"
                        />
                      </td>
                      <td className="py-1 pr-1">
                        <select
                          value={rule.protocol}
                          disabled={!editable}
                          onChange={(e) => updateRule(index, { protocol: e.target.value })}
                          className="rounded border border-slate-700 bg-slate-900 px-1.5 py-1 text-slate-100 disabled:opacity-60"
                        >
                          {['any', 'tcp', 'udp', 'icmp', 'other'].map((p) => (
                            <option key={p} value={p}>
                              {p}
                            </option>
                          ))}
                        </select>
                      </td>
                      <td className="py-1 pr-1">
                        <input
                          value={rule.dstPort}
                          inputMode="numeric"
                          placeholder="—"
                          disabled={!editable || !['tcp', 'udp'].includes(rule.protocol)}
                          onChange={(e) => updateRule(index, { dstPort: e.target.value })}
                          className="w-16 rounded border border-slate-700 bg-slate-900 px-1.5 py-1 text-slate-100 disabled:opacity-40"
                        />
                      </td>
                      <td className="py-1 pr-1">
                        <input
                          value={rule.srcTags.join(',')}
                          disabled={!editable}
                          onChange={(e) =>
                            updateRule(index, {
                              srcTags: e.target.value.split(',').map((s) => s.trimStart()),
                            })
                          }
                          className="w-32 rounded border border-slate-700 bg-slate-900 px-1.5 py-1 text-slate-100 disabled:opacity-60"
                        />
                      </td>
                      <td className="py-1">
                        <button
                          type="button"
                          aria-label={ta('aclLocal.remove')}
                          disabled={!editable}
                          onClick={() => setRules((prev) => prev.filter((_, i) => i !== index))}
                          className="rounded border border-rose-500/30 p-1 text-rose-300 hover:bg-rose-500/10 disabled:opacity-40"
                        >
                          <Trash2 aria-hidden="true" className="h-3 w-3" />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void submit()}
              disabled={!editable}
              className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs text-cyan-200 hover:bg-cyan-500/20 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Save aria-hidden="true" className="h-3.5 w-3.5" />
              {busy ? ta('aclLocal.saving') : ta('aclLocal.save')}
            </button>
            {!view.editable ? <span className="text-[11px] text-slate-500">{ta('aclLocal.readonly')}</span> : null}
          </div>
        </div>
      ) : null}
      {confirmDialog}
    </Section>
  );
}