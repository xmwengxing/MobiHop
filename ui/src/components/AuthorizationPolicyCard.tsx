/**
 * E-5：授权策略（`agent-policy.json`）编辑器。
 *
 * 背景：授权策略原先只能手改 JSON + 重启节点；这里是唯一的 WebUI 写入口
 * （`PUT /api/v1/agent/authorization-policy`，后端原子写盘 + **热加载**）。
 *
 * 纪律：
 * - 只编辑策略本身，不代替审批队列（批准 / 拒绝仍在 `ApprovalQueueCard`）；
 * - 保存必须显式确认；未启用策略（没有 `agent-policy.json`）时如实显示「未启用」，
 *   不渲染一个空策略冒充已生效；
 * - 规则里的 `required_tags` 目前**不会匹配**（调用方不带标签，需 E-8 身份证书），
 *   界面必须说明，避免用户以为按标签写的规则已生效。
 */

import { useCallback, useEffect, useState } from 'react';
import { Plus, RefreshCw, Save, ShieldQuestion, Trash2 } from 'lucide-react';
import { fetchAuthorizationPolicy, saveAuthorizationPolicy } from '../api/client';
import type { AuthAction, AuthDefaultAction, AuthEffect, AuthorizationPolicy, AuthorizationRule } from '../api/types';
import { Section } from './Section';
import { useCapabilities } from '../hooks/useCapabilities';
import { useI18n, type MessageParams } from '../i18n';
import { tAgents, type AgentsMessageKey } from '../i18n/agents';
import { useConfirm } from './Modal';

const ACTIONS: AuthAction[] = ['read', 'write', 'execute', 'admin', 'manage'];

function emptyRule(index: number): AuthorizationRule {
  return {
    id: `rule-${index + 1}`,
    caller_agent: null,
    caller_device: null,
    target: '*',
    action: 'read',
    effect: 'allow',
    requires_approval: false,
    required_tags: [],
    priority: 0,
  };
}

export function AuthorizationPolicyCard() {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const canWrite = useCapabilities().canWrite('agent.approvals');
  const [confirm, confirmDialog] = useConfirm();
  const [policy, setPolicy] = useState<AuthorizationPolicy | null>(null);
  const [enabled, setEnabled] = useState(true);
  const [policyPath, setPolicyPath] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  const load = useCallback(async () => {
    setError(null);
    try {
      const result = await fetchAuthorizationPolicy();
      setPolicy(result.policy);
      setEnabled(result.enabled);
      setPolicyPath(result.policyPath ?? null);
    } catch (e) {
      setPolicy(null);
      setEnabled(false);
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const patchRule = (index: number, patch: Partial<AuthorizationRule>) => {
    setPolicy((current) =>
      current
        ? { ...current, rules: current.rules.map((rule, i) => (i === index ? { ...rule, ...patch } : rule)) }
        : current,
    );
  };

  const save = async () => {
    if (!policy || !canWrite || busy) return;
    if (
      !(await confirm({
        title: enabled ? ta('authPolicy.confirmEditTitle') : ta('authPolicy.confirmCreateTitle'),
        message: enabled ? ta('authPolicy.confirmEditMessage') : ta('authPolicy.confirmCreateMessage'),
        confirmText: enabled ? ta('authPolicy.confirmEditText') : ta('authPolicy.confirmCreateText'),
      }))
    ) {
      return;
    }
    setBusy(true);
    setNotice(null);
    try {
      const saved = await saveAuthorizationPolicy(policy);
      setPolicy(saved.policy);
      if (saved.restartRequired) {
        setEnabled(false);
        setNotice(
          ta('authPolicy.savedRestart', {
            path: saved.policyPath ? ` ${saved.policyPath}` : ta('authPolicy.defaultPath'),
          }),
        );
      } else {
        setEnabled(true);
        setNotice(ta('authPolicy.savedLive'));
      }
    } catch (e) {
      setNotice(ta('authPolicy.saveFailed', { error: e instanceof Error ? e.message : String(e) }));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Section
      title={ta('authPolicy.title')}
      description={enabled ? ta('authPolicy.descLive') : ta('authPolicy.descInit')}
      icon={<ShieldQuestion aria-hidden="true" className="h-4 w-4" />}
      actions={
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void load()}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-600 bg-slate-800/60 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
          >
            <RefreshCw aria-hidden="true" className="h-3.5 w-3.5" /> {ta('common.refresh')}
          </button>
          <button
            type="button"
            onClick={() => void save()}
            disabled={!canWrite || busy || !policy}
            className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs text-cyan-200 hover:bg-cyan-500/20 disabled:opacity-50"
          >
            <Save aria-hidden="true" className="h-3.5 w-3.5" />{' '}
            {busy ? ta('common.saving') : enabled ? ta('authPolicy.saveLive') : ta('authPolicy.saveRestart')}
          </button>
        </div>
      }
    >
      {!enabled ? (
        <p className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
          {ta('authPolicy.disabledBefore')}
          {policyPath ? ` ${policyPath}` : ta('authPolicy.defaultPath')}{locale === 'en-US' ? ' — ' : '，'}<strong>{ta('authPolicy.disabledStrong')}</strong>
          {ta('authPolicy.disabledAfter')}
        </p>
      ) : null}

      {error ? (
        <p className="mt-2 rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
          {error}
        </p>
      ) : null}

      {notice ? <p role="status" className="mt-2 text-xs text-emerald-300">{notice}</p> : null}

      {policy ? (
        <div className="mt-2 space-y-3 text-xs">
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
            <label className="block">
              <span className="mb-1 block text-[11px] text-slate-400">{ta('authPolicy.nameLabel')}</span>
              <input
                value={policy.name}
                onChange={(e) => setPolicy({ ...policy, name: e.target.value })}
                className="w-full rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-slate-200"
              />
            </label>
            <label className="block">
              <span className="mb-1 block text-[11px] text-slate-400">{ta('authPolicy.versionLabel')}</span>
              <input
                type="number"
                value={policy.version}
                onChange={(e) => setPolicy({ ...policy, version: Number(e.target.value) || 0 })}
                className="w-full rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-slate-200"
              />
            </label>
            <label className="block">
              <span className="mb-1 block text-[11px] text-slate-400">{ta('authPolicy.defaultActionLabel')}</span>
              <select
                value={policy.default_action}
                onChange={(e) => setPolicy({ ...policy, default_action: e.target.value as AuthDefaultAction })}
                className="w-full rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-slate-200"
              >
                <option value="deny">{ta('authPolicy.denyDefault')}</option>
                <option value="allow">allow</option>
              </select>
            </label>
          </div>

          <label className="flex items-center gap-2 rounded border border-slate-800 bg-slate-950/40 px-3 py-2">
            <input
              type="checkbox"
              checked={policy.allow_admin_without_approval}
              onChange={(e) => setPolicy({ ...policy, allow_admin_without_approval: e.target.checked })}
            />
            <span className="text-slate-200">{ta('authPolicy.allowAdminLabel')}</span>
            <span className="text-[11px] text-slate-500">{ta('authPolicy.allowAdminHint')}</span>
          </label>

          <div className="space-y-2">
            {policy.rules.length === 0 ? (
              <p className="rounded border border-dashed border-slate-700 px-3 py-4 text-center text-slate-400">
                {ta('authPolicy.emptyRules')}
              </p>
            ) : null}
            {policy.rules.map((rule, index) => (
              <div key={`${rule.id}-${index}`} className="rounded border border-slate-800 bg-slate-950/40 p-2.5">
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-6">
                  <input
                    value={rule.id}
                    onChange={(e) => patchRule(index, { id: e.target.value })}
                    aria-label={ta('authPolicy.ruleIdAria')}
                    className="rounded border border-slate-700 bg-slate-950 px-2 py-1 font-mono text-slate-200"
                  />
                  <input
                    value={rule.target}
                    onChange={(e) => patchRule(index, { target: e.target.value })}
                    placeholder={ta('authPolicy.targetPh')}
                    aria-label={ta('authPolicy.targetAria')}
                    className="rounded border border-slate-700 bg-slate-950 px-2 py-1 font-mono text-slate-200 sm:col-span-2"
                  />
                  <select
                    value={rule.action}
                    onChange={(e) => patchRule(index, { action: e.target.value as AuthAction })}
                    aria-label={ta('authPolicy.actionAria')}
                    className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-slate-200"
                  >
                    {ACTIONS.map((action) => (
                      <option key={action} value={action}>{action}</option>
                    ))}
                  </select>
                  <select
                    value={rule.effect}
                    onChange={(e) => patchRule(index, { effect: e.target.value as AuthEffect })}
                    aria-label={ta('authPolicy.effectAria')}
                    className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-slate-200"
                  >
                    <option value="allow">allow</option>
                    <option value="deny">deny</option>
                  </select>
                  <button
                    type="button"
                    onClick={() => setPolicy({ ...policy, rules: policy.rules.filter((_, i) => i !== index) })}
                    aria-label={ta('authPolicy.deleteRuleAria', { id: rule.id })}
                    className="rounded p-1 text-slate-500 hover:bg-rose-500/10 hover:text-rose-300"
                  >
                    <Trash2 aria-hidden="true" className="h-4 w-4" />
                  </button>
                </div>
                <div className="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-3">
                  <input
                    value={rule.caller_agent ?? ''}
                    onChange={(e) => patchRule(index, { caller_agent: e.target.value || null })}
                    placeholder={ta('authPolicy.callerAgentPh')}
                    aria-label={ta('authPolicy.callerAgentAria')}
                    className="rounded border border-slate-700 bg-slate-950 px-2 py-1 font-mono text-slate-200"
                  />
                  <input
                    value={rule.caller_device ?? ''}
                    onChange={(e) => patchRule(index, { caller_device: e.target.value || null })}
                    placeholder={ta('authPolicy.callerDevicePh')}
                    aria-label={ta('authPolicy.callerDeviceAria')}
                    className="rounded border border-slate-700 bg-slate-950 px-2 py-1 font-mono text-slate-200"
                  />
                  <label className="flex items-center gap-2 text-slate-300">
                    <input
                      type="checkbox"
                      checked={rule.requires_approval}
                      onChange={(e) => patchRule(index, { requires_approval: e.target.checked })}
                    />
                    {ta('authPolicy.requiresApproval')}
                  </label>
                </div>
              </div>
            ))}
            <button
              type="button"
              onClick={() => setPolicy({ ...policy, rules: [...policy.rules, emptyRule(policy.rules.length)] })}
              className="inline-flex items-center gap-1.5 rounded border border-slate-700 px-2.5 py-1.5 text-slate-200 hover:border-cyan-500/50"
            >
              <Plus aria-hidden="true" className="h-3.5 w-3.5" />{ta('authPolicy.addRule')}
            </button>
          </div>

          <p className="rounded border border-amber-500/30 bg-amber-500/5 px-3 py-2 text-[11px] leading-relaxed text-amber-200/90">
            {ta('authPolicy.noteBefore')}<code className="font-mono">caller_agent</code>{ta('authPolicy.noteMid1')}
            <code className="mx-1">agent-scheduler</code>{ta('authPolicy.noteMid2')}<code className="font-mono">required_tags</code>{ta('authPolicy.noteEnd')}
          </p>
        </div>
      ) : null}
      {confirmDialog}
    </Section>
  );
}
