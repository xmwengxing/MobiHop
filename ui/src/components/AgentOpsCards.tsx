/**
 * Phase F：智能体协同的**排障与可观测**卡片。
 *
 * - `AgentHealthCard`（F-1）：一键体检，回答「为什么看不到远端工具 / 为什么调用被拒」。
 * - `AgentPolicySimCard`（F-2）：授权策略只读模拟，回答「这条调用会怎么判、命中哪条规则」。
 * - `AgentStatsCard`（F-6）：工具使用统计（调用数 / 成功率 / 平均耗时）。
 * - `AgentCallTimelineCard`（F-4）：按 callId 串联调用时间线（可取回跨机步骤）。
 *
 * 纪律：全部**只读**；结果完全来自后端（同一套匹配 / 同一份审计），前端不本地推断。
 */

import { useEffect, useRef, useState } from 'react';
import { Activity, BarChart3, ScanSearch, Search, Stethoscope, Users } from 'lucide-react';
import {
  discoverMcpClients,
  fetchAgentInventory,
  fetchAgentCallTimeline,
  fetchAgentHealth,
  fetchAgentStats,
  fetchMcpClients,
  injectMcpClient,
  removeMcpClient,
  simulateAgentPolicy,
} from '../api/client';
import { useApi } from '../hooks/useApi';
import type {
  AgentCallTimeline,
  AgentHealthReport,
  AgentPolicySimResponse,
  AgentStats,
  McpClientDiscovery,
  McpClientSessions,
  McpDetectedClient,
} from '../api/types';
import { useI18n, type MessageParams } from '../i18n';
import { tAgents, type AgentsMessageKey } from '../i18n/agents';
import { Section, useConfirm } from './index';

const STATUS_CLASS: Record<string, string> = {
  ok: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200',
  warn: 'border-amber-500/40 bg-amber-500/10 text-amber-200',
  fail: 'border-rose-500/40 bg-rose-500/10 text-rose-200',
};

const STATUS_LABEL_KEY: Record<string, AgentsMessageKey> = {
  ok: 'agentOps.status.ok',
  warn: 'agentOps.status.warn',
  fail: 'agentOps.status.fail',
};

const ROLE_LABEL_KEY: Record<string, AgentsMessageKey> = {
  'bridge-forward': 'agentOps.role.bridge-forward',
  'remote-execute': 'agentOps.role.remote-execute',
  'local-execute': 'agentOps.role.local-execute',
  'pending-approval': 'agentOps.role.pending-approval',
  denied: 'agentOps.role.denied',
};

/** 体检项 id → 对应修复/配置入口的站内跳转（精准跳转，不在前端直接执行危险写操作）。 */
function healthFixHref(checkId: string): string | null {
  switch (checkId) {
    case 'self.capabilities':
    case 'tools.dynamic':
      return '#agents-tools';
    case 'callers.allowlist':
      return '#security-access';
    case 'sandbox.dirs':
    case 'sandbox.commands':
      return '#security-sandbox';
    case 'policy.runtime':
      return '#security-approvals';
    case 'mesh.peers':
    case 'identity.peerKeys':
      return '#agents-tools';
    case 'mesh.edge':
      return '#network-profiles';
    case 'mesh.path':
      return '#optimize-doctor';
    case 'bridge.mcp':
      return '#agents-mcp';
    case 'host.runtime':
      return '#remote-workspace';
    default:
      return null;
  }
}

/** F-1：一键体检。 */
export function AgentHealthCard() {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const [report, setReport] = useState<AgentHealthReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function run() {
    setBusy(true);
    setError(null);
    try {
      setReport(await fetchAgentHealth());
    } catch (e) {
      setReport(null);
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  const problems = report?.checks.filter((c) => c.status !== 'ok') ?? [];

  // Phase 6：进入页签自动体检，不需要先手动点一次。
  useEffect(() => {
    void run();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return (
    <Section
      title={ta('agentOps.health.title')}
      description={ta('agentOps.health.desc')}
      actions={
        <button
          type="button"
          onClick={run}
          disabled={busy}
          className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs text-cyan-200 hover:bg-cyan-500/20 disabled:opacity-60"
        >
          <Stethoscope aria-hidden="true" className="h-3.5 w-3.5" />
          {busy ? ta('agentOps.health.busy') : ta('agentOps.health.start')}
        </button>
      }
    >
      {error ? (
        <p className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
          {error}
        </p>
      ) : null}
      {!report && !error ? (
        <p className="text-xs text-slate-500">{ta('agentOps.health.idle')}</p>
      ) : null}
      {report ? (
        <div className="space-y-2">
          <p className="text-xs text-slate-300">
            {report.ok ? ta('agentOps.health.ok') : ta('agentOps.health.fail')}
            {problems.length > 0 ? ta('agentOps.health.problemsSuffix', { count: problems.length }) : ''}
          </p>
          <ul className="space-y-1.5">
            {report.checks.map((check) => (
              <li
                key={check.id}
                className={`rounded-md border px-3 py-2 text-xs ${STATUS_CLASS[check.status] ?? STATUS_CLASS.ok}`}
              >
                <div className="flex items-center gap-2">
                  <span className="rounded border border-current/30 px-1.5 py-0.5 text-[10px]">
                    {STATUS_LABEL_KEY[check.status] ? ta(STATUS_LABEL_KEY[check.status]) : check.status}
                  </span>
                  <span className="font-medium">{check.title}</span>
                </div>
                <p className="mt-1 text-slate-300">{check.detail}</p>
                {check.fix ? (
                  <p className="mt-1 text-[11px] text-slate-400">
                    {ta('agentOps.health.fixPrefix', { fix: check.fix })}
                    {healthFixHref(check.id) ? (
                      <>
                        {' '}
                        <a href={healthFixHref(check.id)!} className="console-link text-[11px]">
                          {locale === 'zh-CN' ? '去处理 →' : 'Fix / review →'}
                        </a>
                      </>
                    ) : null}
                  </p>
                ) : null}
              </li>
            ))}
          </ul>
          <p className="text-[11px] text-slate-500">{report.note}</p>
        </div>
      ) : null}
    </Section>
  );
}

/** F-2：授权策略只读模拟。 */
export function AgentPolicySimCard() {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const inventoryQuery = useApi(() => fetchAgentInventory());
  const devices = inventoryQuery.data?.devices ?? [];
  const [callerDevice, setCallerDevice] = useState('');
  const [callerAgent, setCallerAgent] = useState('');
  const [targetKind, setTargetKind] = useState<'tool' | 'host'>('tool');
  const [target, setTarget] = useState('node-a__fs_write');
  const [action, setAction] = useState('write');
  const [paramsText, setParamsText] = useState('');
  const [result, setResult] = useState<AgentPolicySimResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!callerDevice && devices.length > 0) {
      const preferred = devices.find((d) => d.online) ?? devices[0];
      if (preferred?.nodeId) setCallerDevice(preferred.nodeId);
    }
  }, [callerDevice, devices]);

  async function run() {
    setError(null);
    const effectiveCaller = callerDevice.trim() || devices[0]?.nodeId || '';
    if (!effectiveCaller) {
      setError(locale === 'zh-CN' ? '请填写或选择调用方设备的 16 位十六进制 NodeId。' : 'Enter or select a caller device NodeId (16 hex chars).');
      return;
    }
    if (!target.trim()) {
      setError(locale === 'zh-CN' ? '目标资源不能为空。' : 'Target resource cannot be empty.');
      return;
    }
    let params: unknown;
    if (paramsText.trim()) {
      try {
        params = JSON.parse(paramsText);
      } catch {
        setError(locale === 'zh-CN' ? 'params 不是合法 JSON，请检查括号与引号。' : 'params is not valid JSON. Please check brackets and quotes.');
        return;
      }
    }
    setBusy(true);
    try {
      setResult(
        await simulateAgentPolicy({
          callerDevice: effectiveCaller,
          callerAgent: callerAgent.trim() || undefined,
          target: target.trim(),
          action,
          targetKind,
          ...(params !== undefined ? { params } : {}),
        }),
      );
    } catch (e) {
      setResult(null);
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  const decisionClass = !result?.policyActive
    ? 'border-slate-600/70 bg-slate-800/40 text-slate-200'
    : result.decision === 'allow'
      ? STATUS_CLASS.ok
      : result?.decision === 'require-approval'
        ? STATUS_CLASS.warn
        : STATUS_CLASS.fail;

  return (
    <Section
      title={ta('agentOps.sim.title')}
      description={ta('agentOps.sim.desc')}
      actions={
        <button
          type="button"
          onClick={run}
          disabled={busy}
          className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs text-cyan-200 hover:bg-cyan-500/20 disabled:opacity-60"
        >
          <ScanSearch aria-hidden="true" className="h-3.5 w-3.5" />
          {busy ? ta('agentOps.sim.busy') : ta('agentOps.sim.run')}
        </button>
      }
    >
      <form
        onSubmit={(event) => {
          event.preventDefault();
          void run();
        }}
      >
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
        <Field label={ta('agentOps.sim.callerDevice')}>
          <input
            value={callerDevice}
            onChange={(e) => setCallerDevice(e.target.value)}
            list="agent-sim-caller-devices"
            placeholder={ta('agentOps.sim.callerDevicePh')}
            className="w-full rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-100 placeholder:text-slate-600"
          />
          <datalist id="agent-sim-caller-devices">
            {devices.map((device) => (
              <option key={device.nodeId} value={device.nodeId}>
                {device.alias ?? device.nodeId.slice(0, 8)}
              </option>
            ))}
          </datalist>
        </Field>
        <Field label={ta('agentOps.sim.callerAgent')}>
          <input
            value={callerAgent}
            onChange={(e) => setCallerAgent(e.target.value)}
            placeholder={ta('agentOps.sim.callerAgentPh')}
            className="w-full rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-100 placeholder:text-slate-600"
          />
        </Field>
        <Field label={locale === 'zh-CN' ? '模拟类型（targetKind）' : 'Target kind'}>
          <select
            value={targetKind}
            onChange={(e) => {
              const next = e.target.value as 'tool' | 'host';
              setTargetKind(next);
              if (next === 'host' && !target.startsWith('host.')) {
                setTarget('host.session.create');
                setAction('manage');
              } else if (next === 'tool' && target.startsWith('host.')) {
                setTarget('node-a__fs_write');
                setAction('write');
              }
            }}
            className="w-full rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-100"
          >
            <option value="tool">{locale === 'zh-CN' ? 'MCP 工具（tool）' : 'MCP tool (tool)'}</option>
            <option value="host">{locale === 'zh-CN' ? '远程 Host 操作（host）' : 'Remote Host operation (host)'}</option>
          </select>
        </Field>
      </div>

      <div className="mt-2 grid grid-cols-2 gap-2 sm:grid-cols-3">
        <Field label={ta('agentOps.sim.target')}>
          <input
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            list={targetKind === 'host' ? 'agent-sim-host-targets' : undefined}
            placeholder={ta('agentOps.sim.targetPh')}
            className="w-full rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-100 placeholder:text-slate-600"
          />
          {targetKind === 'host' ? (
            <datalist id="agent-sim-host-targets">
              <option value="host.session.create">host.session.create</option>
              <option value="host.session.control">host.session.control</option>
              <option value="host.webproxy.open">host.webproxy.open</option>
              <option value="host.tokens.request">host.tokens.request</option>
            </datalist>
          ) : null}
        </Field>
        <Field label={ta('agentOps.sim.action')}>
          <select
            value={action}
            onChange={(e) => setAction(e.target.value)}
            className="w-full rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-100"
          >
            {['read', 'write', 'execute', 'admin', 'manage'].map((item) => (
              <option key={item} value={item}>
                {item}
              </option>
            ))}
          </select>
        </Field>
        <Field label="params (JSON)">
          <input
            value={paramsText}
            onChange={(e) => setParamsText(e.target.value)}
            placeholder='{"workspace":"..."}（可选 / optional）'
            className="w-full rounded-md border border-slate-700 bg-slate-900 px-2 py-1 font-mono text-xs text-slate-100 placeholder:text-slate-600"
          />
        </Field>
      </div>
      <button type="submit" className="sr-only">{ta('agentOps.sim.run')}</button>
      </form>

      {error ? (
        <p className="mt-3 rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
          {error}
        </p>
      ) : null}

      {result ? (
        <div className="mt-3 space-y-2">
          <div className={`rounded-md border px-3 py-2 text-xs ${decisionClass}`}>
            <p className="font-medium">
              {!result.policyActive
                ? (locale === 'zh-CN' ? '策略未启用（仅供参考，非真实放行裁决）' : 'Policy disabled (informational only, not an enforcement decision)')
                : result.decision === 'allow'
                ? ta('agentOps.sim.allow')
                : result.decision === 'require-approval'
                  ? ta('agentOps.sim.requireApproval')
                  : ta('agentOps.sim.deny')}
            </p>
            <p className="mt-0.5 text-slate-300">{result.reason}</p>
          </div>
          <dl className="grid grid-cols-2 gap-x-4 gap-y-1 text-[11px] text-slate-400 sm:grid-cols-4">
            <Row
              label={ta('agentOps.sim.policyLabel')}
              value={result.policyActive ? (result.policyName ?? ta('agentOps.sim.policyEnabled')) : ta('agentOps.sim.policyDisabled')}
            />
            <Row
              label={ta('agentOps.sim.matchedRule')}
              value={
                result.matchedRule
                  ? `${result.matchedRule.id} · ${result.matchedRule.effect}${
                      result.matchedRule.requiresApproval ? ta('agentOps.sim.needsApprovalTag') : ''
                    }`
                  : ta('agentOps.sim.noMatch')
              }
            />
            <Row label={ta('agentOps.sim.defaultAction')} value={result.defaultAction ?? '—'} />
            <Row label={ta('agentOps.sim.candidates')} value={`${result.candidates} / ${result.comparedRules}`} />
          </dl>
          <p className="text-[11px] text-slate-500">{result.note}</p>
        </div>
      ) : null}
    </Section>
  );
}

/** F-6：工具使用统计。 */
export function AgentStatsCard() {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const [window, setWindow] = useState<'1h' | '24h' | '7d'>('24h');
  const [stats, setStats] = useState<AgentStats | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function load(next: '1h' | '24h' | '7d' = window) {
    setBusy(true);
    setError(null);
    setWindow(next);
    try {
      setStats(await fetchAgentStats(next));
    } catch (e) {
      setStats(null);
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    void load('24h');
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return (
    <Section
      title={ta('agentOps.stats.title')}
      description={ta('agentOps.stats.desc')}
      actions={
        <div className="flex items-center gap-1">
          {(['1h', '24h', '7d'] as const).map((item) => (
            <button
              key={item}
              type="button"
              onClick={() => void load(item)}
              disabled={busy}
              className={`rounded-md border px-2 py-1 text-xs ${
                window === item
                  ? 'border-cyan-500/40 bg-cyan-500/10 text-cyan-200'
                  : 'border-slate-700 text-slate-300'
              } disabled:opacity-60`}
            >
              {item}
            </button>
          ))}
          <button
            type="button"
            onClick={() => void load()}
            disabled={busy}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 px-2 py-1 text-xs text-slate-200 hover:border-cyan-500/50 disabled:opacity-60"
          >
            <BarChart3 aria-hidden="true" className="h-3.5 w-3.5" />
            {busy ? ta('agentOps.stats.busy') : ta('common.refresh')}
          </button>
        </div>
      }
    >
      {error ? (
        <p className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
          {error}
        </p>
      ) : null}
      {!stats && !error ? <p className="text-xs text-slate-500">{ta('agentOps.stats.idle')}</p> : null}
      {stats ? (
        <div className="space-y-3">
          <dl className="grid grid-cols-2 gap-x-4 gap-y-1 text-[11px] text-slate-400 sm:grid-cols-5">
            <Row label={ta('agentOps.stats.totalCalls')} value={`${stats.totals.calls}`} />
            <Row label={ta('agentOps.stats.done')} value={`${stats.totals.done}`} />
            <Row label={ta('agentOps.stats.denied')} value={`${stats.totals.denied}`} />
            <Row label={ta('agentOps.stats.failed')} value={`${stats.totals.failed}`} />
            <Row
              label={ta('agentOps.stats.avgDuration')}
              value={stats.avgDurationMs != null ? `${stats.avgDurationMs} ms` : '—'}
            />
          </dl>
          {stats.byTool.length > 0 ? (
            <div className="overflow-x-auto">
            <table className="w-full min-w-[520px] text-left text-[11px] text-slate-300">
              <thead className="text-[10px] uppercase tracking-wider text-slate-500">
                <tr>
                  <th className="pb-1">{ta('agentOps.stats.colTool')}</th>
                  <th className="pb-1">{ta('agentOps.stats.colCalls')}</th>
                  <th className="pb-1">{ta('agentOps.stats.done')}</th>
                  <th className="pb-1">{ta('agentOps.stats.denied')}</th>
                  <th className="pb-1">{ta('agentOps.stats.avgDuration')}</th>
                </tr>
              </thead>
              <tbody>
                {stats.byTool.slice(0, 8).map((row) => (
                  <tr key={row.tool} className="border-t border-slate-800/70">
                    <td className="py-1 font-mono">{row.tool}</td>
                    <td className="py-1">{row.calls}</td>
                    <td className="py-1">{row.done}</td>
                    <td className="py-1">{row.denied}</td>
                    <td className="py-1">
                      {row.avgDurationMs != null ? `${row.avgDurationMs} ms` : '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            </div>
          ) : (
            <p className="text-xs text-slate-500">{ta('agentOps.stats.empty')}</p>
          )}
          {stats.byCaller.length > 0 ? (
            <div className="space-y-1.5">
              <h4 className="text-[11px] font-medium text-slate-400">{ta('agentOps.stats.callerHeading')}</h4>
              <div className="overflow-x-auto">
                <table className="w-full min-w-[520px] text-left text-[11px] text-slate-300">
                  <thead className="text-[10px] uppercase tracking-wider text-slate-500">
                    <tr>
                      <th className="pb-1">{ta('agentOps.stats.colCaller')}</th>
                      <th className="pb-1">{ta('agentOps.stats.colCalls')}</th>
                      <th className="pb-1">{ta('agentOps.stats.done')}</th>
                      <th className="pb-1">{ta('agentOps.stats.denied')}</th>
                      <th className="pb-1">{ta('agentOps.stats.avgDuration')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {stats.byCaller.slice(0, 8).map((row) => (
                      <tr key={row.nodeId} className="border-t border-slate-800/70">
                        <td className="py-1">
                          <span className="text-slate-200">{row.alias || row.nodeId.slice(0, 8)}</span>
                          <span className="ml-1 font-mono text-[10px] text-slate-500">{row.nodeId}</span>
                        </td>
                        <td className="py-1">{row.calls}</td>
                        <td className="py-1">{row.done}</td>
                        <td className="py-1">{row.denied}</td>
                        <td className="py-1">
                          {row.avgDurationMs != null ? `${row.avgDurationMs} ms` : '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          ) : null}
          <p className="text-[11px] text-slate-500">
            {stats.note}
            {stats.truncated ? ta('agentOps.stats.truncated') : ''}
            {stats.skippedLines > 0 ? ta('agentOps.stats.skipped', { count: stats.skippedLines }) : ''}
          </p>
        </div>
      ) : null}
    </Section>
  );
}

/** F-4：从 hash 深链读取 callId / remote（`#agents-diagnose&callId=...&remote=...`）。 */
function readTimelineHashParams(): { callId: string; remote: string } {
  if (typeof location === 'undefined') return { callId: '', remote: '' };
  const query = location.hash.split('&').slice(1).join('&');
  if (!query) return { callId: '', remote: '' };
  const params = new URLSearchParams(query);
  return {
    callId: params.get('callId')?.trim() ?? '',
    remote: params.get('remote')?.trim() ?? '',
  };
}

export function AgentCallTimelineCard() {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const initial = readTimelineHashParams();
  const [callId, setCallId] = useState(() => initial.callId);
  const [remote, setRemote] = useState(() => initial.remote);
  const [timeline, setTimeline] = useState<AgentCallTimeline | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function run(target = callId, remoteTarget = remote) {
    if (!target.trim()) return;
    setBusy(true);
    setError(null);
    try {
      setTimeline(await fetchAgentCallTimeline(target.trim(), remoteTarget.trim() || undefined));
    } catch (e) {
      setTimeline(null);
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  // 从安全审计 / 任务深链进入时自动查询一次；hash 变化时同步刷新。
  useEffect(() => {
    const sync = () => {
      const next = readTimelineHashParams();
      if (!next.callId) return;
      setCallId(next.callId);
      setRemote(next.remote);
      void run(next.callId, next.remote);
    };
    sync();
    if (typeof window !== 'undefined') window.addEventListener('hashchange', sync);
    return () => {
      if (typeof window !== 'undefined') window.removeEventListener('hashchange', sync);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return (
    <Section
      title={ta('agentOps.timeline.title')}
      description={ta('agentOps.timeline.desc')}
      actions={
        <button
          type="button"
          onClick={() => void run()}
          disabled={busy || !callId.trim()}
          className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs text-cyan-200 hover:bg-cyan-500/20 disabled:opacity-60"
        >
          <Activity aria-hidden="true" className="h-3.5 w-3.5" />
          {busy ? ta('agentOps.timeline.busy') : ta('agentOps.timeline.query')}
        </button>
      }
    >
      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
        <Field label="callId">
          <input
            value={callId}
            onChange={(e) => setCallId(e.target.value)}
            placeholder={ta('agentOps.timeline.callIdPh')}
            className="w-full rounded-md border border-slate-700 bg-slate-900 px-2 py-1 font-mono text-xs text-slate-100 placeholder:text-slate-600"
          />
        </Field>
        <Field label={ta('agentOps.timeline.remoteLabel')}>
          <input
            value={remote}
            onChange={(e) => setRemote(e.target.value)}
            placeholder={ta('agentOps.timeline.remotePh')}
            className="w-full rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-100 placeholder:text-slate-600"
          />
        </Field>
      </div>

      {error ? (
        <p className="mt-3 rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
          {error}
        </p>
      ) : null}

      {timeline ? (
        <div className="mt-3 space-y-2">
          {timeline.steps.length === 0 ? (
            <p className="text-xs text-slate-500">{ta('agentOps.timeline.empty')}</p>
          ) : (
            <ol className="space-y-1.5">
              {timeline.steps.map((step, index) => (
                <li
                  key={`${step.atMs}-${index}`}
                  className="rounded-md border border-slate-800 bg-slate-950/40 px-3 py-2 text-xs"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="rounded border border-slate-700 px-1.5 py-0.5 text-[10px] text-slate-300">
                      {ROLE_LABEL_KEY[step.role] ? ta(ROLE_LABEL_KEY[step.role]) : step.role}
                    </span>
                    <span className="font-mono text-slate-200">{step.tool}</span>
                    <span className="text-slate-400">{step.outcome}</span>
                    {step.durationMs != null ? (
                      <span className="text-slate-500">{step.durationMs} ms</span>
                    ) : null}
                    <span className="ml-auto font-mono text-[10px] text-slate-500">
                      {new Date(step.atMs).toLocaleTimeString(locale)}
                    </span>
                  </div>
                  <p className="mt-1 text-[10px] text-slate-500">
                    {step.nodeAlias || step.nodeId}
                    {step.reason ? ` · ${step.reason}` : ''}
                  </p>
                </li>
              ))}
            </ol>
          )}
          {timeline.remoteError ? (
            <p className="text-[11px] text-amber-300">{ta('agentOps.timeline.remoteError', { error: timeline.remoteError })}</p>
          ) : null}
          <p className="text-[11px] text-slate-500">{timeline.note}</p>
        </div>
      ) : null}
    </Section>
  );
}

/** G-5：已连接的 MCP 客户端（只读观测）。 */
export function McpClientsCard() {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const [data, setData] = useState<McpClientSessions | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const inFlightRef = useRef(false);

  async function load(quiet = false) {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    if (!quiet) {
      setBusy(true);
      setError(null);
    }
    try {
      setData(await fetchMcpClients());
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      inFlightRef.current = false;
      if (!quiet) setBusy(false);
    }
  }

  // 自动加载并周期刷新已连接客户端与最近调用次数。
  useEffect(() => {
    void load(true);
    const timer = setInterval(() => {
      if (typeof document === 'undefined' || document.visibilityState === 'visible') void load(true);
    }, 15_000);
    return () => clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return (
    <Section
      title={ta('agentOps.mcpClients.title')}
      description={ta('agentOps.mcpClients.desc')}
          actions={
            <button
              type="button"
              onClick={() => void load(false)}
          disabled={busy}
          className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs text-cyan-200 hover:bg-cyan-500/20 disabled:opacity-60"
        >
          <Users aria-hidden="true" className="h-3.5 w-3.5" />
          {busy ? ta('agentOps.mcpClients.busy') : ta('common.refresh')}
        </button>
      }
    >
      {error ? (
        <p className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
          {error}
        </p>
      ) : null}
      {!data && !error ? (
        <p className="text-xs text-slate-500">{ta('agentOps.mcpClients.idle')}</p>
      ) : null}
      {data ? (
        data.clients.length === 0 ? (
          <p className="text-xs text-slate-500">
            {ta('agentOps.mcpClients.empty')}
          </p>
        ) : (
          <div className="space-y-2">
            <div className="overflow-x-auto">
              <table className="w-full min-w-[560px] text-left text-[11px] text-slate-300">
                <thead className="text-[10px] uppercase tracking-wider text-slate-500">
                  <tr>
                    <th className="pb-1">{ta('agentOps.mcpClients.colClient')}</th>
                    <th className="pb-1">{ta('agentOps.mcpClients.colTransport')}</th>
                    <th className="pb-1">{ta('agentOps.mcpClients.colCalls')}</th>
                    <th className="pb-1">{ta('agentOps.mcpClients.colListCalls')}</th>
                    <th className="pb-1">{ta('agentOps.mcpClients.colLastSeen')}</th>
                  </tr>
                </thead>
                <tbody>
                  {data.clients.map((client) => (
                    <tr key={client.key} className="border-t border-slate-800/70">
                      <td className="py-1">
                        {client.clientName ?? ta('agentOps.mcpClients.uninitialized')}
                        {client.clientVersion ? (
                          <span className="ml-1 text-slate-500">v{client.clientVersion}</span>
                        ) : null}
                      </td>
                      <td className="py-1 font-mono">{client.transport}</td>
                      <td className="py-1">{client.calls}</td>
                      <td className="py-1">{client.listCalls}</td>
                      <td className="py-1">{new Date(client.lastSeenAtMs).toLocaleTimeString(locale)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="text-[11px] text-slate-500">{data.note}</p>
          </div>
        )
      ) : null}
    </Section>
  );
}

/** H-9：MCP 客户端自动发现 + 一键注入（只改 `mcpServers.mobihop`，写前备份）。 */
export function McpClientDiscoveryCard() {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const [confirm, confirmDialog] = useConfirm();
  const [data, setData] = useState<McpClientDiscovery | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  async function load() {
    setBusy('load');
    setError(null);
    try {
      setData(await discoverMcpClients());
    } catch (e) {
      setData(null);
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  // 进入页签自动扫描 8 大主流 AI 客户端，无需先手点扫描。
  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function inject(client: McpDetectedClient) {
    if (
      !(await confirm({
        title: ta('agentOps.discovery.confirmTitle', { label: client.label }),
        message: ta('agentOps.discovery.confirmMessage', { path: client.path ?? '' }),
        confirmText: client.configured
          ? ta('agentOps.discovery.confirmUpdateText')
          : ta('agentOps.discovery.confirmText'),
      }))
    ) {
      return;
    }
    setBusy(client.id);
    setError(null);
    setNotice(null);
    try {
      const outcome = await injectMcpClient(client.id);
      setNotice(
        outcome.outcome === 'unchanged'
          ? ta('agentOps.discovery.unchanged', { label: client.label })
          : ta('agentOps.discovery.written', {
              path: outcome.path,
              outcome: outcome.outcome,
              backup: outcome.backup ? ta('agentOps.discovery.backupSuffix', { backup: outcome.backup }) : '',
            }),
      );
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  async function remove(client: McpDetectedClient) {
    if (
      !(await confirm({
        title: ta('agentOps.discovery.removeConfirmTitle', { label: client.label }),
        message: ta('agentOps.discovery.removeConfirmMessage', { path: client.path ?? '' }),
        confirmText: ta('agentOps.discovery.removeConfirmText'),
        tone: 'danger',
      }))
    ) {
      return;
    }
    setBusy(`remove:${client.id}`);
    setError(null);
    setNotice(null);
    try {
      const outcome = await removeMcpClient(client.id);
      setNotice(
        outcome.outcome === 'removed'
          ? ta('agentOps.discovery.removed', {
              label: client.label,
              path: outcome.path,
              backup: outcome.backup ? ta('agentOps.discovery.backupSuffix', { backup: outcome.backup }) : '',
            })
          : ta('agentOps.discovery.removeUnchanged', { label: client.label }),
      );
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  return (
    <Section
      title={ta('agentOps.discovery.title')}
      description={ta('agentOps.discovery.desc')}
      actions={
        <button
          type="button"
          onClick={() => void load()}
          disabled={busy !== null}
          className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs text-cyan-200 hover:bg-cyan-500/20 disabled:opacity-60"
        >
          <Search aria-hidden="true" className="h-3.5 w-3.5" />
          {busy === 'load' ? ta('agentOps.discovery.scanning') : ta('agentOps.discovery.scan')}
        </button>
      }
    >
      {confirmDialog}
      {error ? (
        <p className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
          {error}
        </p>
      ) : null}
      {notice ? (
        <p role="status" className="rounded-md border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-200">
          {notice}
        </p>
      ) : null}
      {!data && !error ? (
        <p className="text-xs text-slate-500">{ta('agentOps.discovery.idle')}</p>
      ) : null}
      {data ? (
        <div className="space-y-2">
          <p className="text-[11px] text-slate-500">{ta('agentOps.discovery.home', { home: data.home })}</p>
          <ul className="space-y-1.5">
            {data.clients.map((client) => (
              <li
                key={client.id}
                className="rounded-md border border-slate-800 bg-slate-950/40 px-3 py-2 text-xs"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium text-slate-200">{client.label}</span>
                  {client.configFormat ? (
                    <span className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                      {client.configFormat === 'toml_mcp_servers'
                        ? 'TOML'
                        : client.configFormat === 'json_opencode_mcp'
                          ? 'OpenCode JSON'
                          : 'JSON'}
                    </span>
                  ) : null}
                  {client.configured ? (
                    <span className="rounded border border-emerald-500/40 px-1.5 py-0.5 text-[10px] text-emerald-200">
                      {ta('agentOps.discovery.configured')}
                    </span>
                  ) : client.exists ? (
                    <span className="rounded border border-amber-500/40 px-1.5 py-0.5 text-[10px] text-amber-200">
                      {ta('agentOps.discovery.unconfigured')}
                    </span>
                  ) : (
                    <span className="rounded border border-slate-700 px-1.5 py-0.5 text-[10px] text-slate-400">
                      {ta('agentOps.discovery.missing')}
                    </span>
                  )}
                  {client.injectable ? (
                    <div className="ml-auto flex flex-wrap items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => void inject(client)}
                        disabled={busy !== null}
                        className="rounded border border-cyan-600/40 px-2 py-0.5 text-[11px] text-cyan-200 hover:bg-cyan-500/10 disabled:opacity-50"
                      >
                        {busy === client.id
                          ? ta('agentOps.discovery.writing')
                          : client.configured
                            ? ta('agentOps.discovery.update')
                            : client.exists
                              ? ta('agentOps.discovery.inject')
                              : ta('agentOps.discovery.deploy')}
                      </button>
                      {client.configured ? (
                        <button
                          type="button"
                          onClick={() => void remove(client)}
                          disabled={busy !== null}
                          className="rounded border border-rose-600/40 px-2 py-0.5 text-[11px] text-rose-200 hover:bg-rose-500/10 disabled:opacity-50"
                        >
                          {busy === `remove:${client.id}`
                            ? ta('agentOps.discovery.removing')
                            : ta('agentOps.discovery.remove')}
                        </button>
                      ) : null}
                    </div>
                  ) : null}
                </div>
                {client.path ? (
                  <p className="mt-1 break-all font-mono text-[10px] text-slate-500">{client.path}</p>
                ) : null}
                {client.note ? <p className="mt-1 text-[10px] text-slate-500">{client.note}</p> : null}
                {client.error ? (
                  <p className="mt-1 text-[10px] text-amber-300">{ta('agentOps.discovery.readError', { error: client.error })}</p>
                ) : null}
              </li>
            ))}
          </ul>
          <p className="text-[11px] text-slate-500">{data.note}</p>
        </div>
      ) : null}
    </Section>
  );
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <label className="block space-y-1">
      <span className="text-[11px] text-slate-400">{label}</span>
      {children}
    </label>
  );
}

function Row({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <dt className="text-slate-500">{label}</dt>
      <dd className="text-slate-200">{value}</dd>
    </div>
  );
}
