/**
 * `AgentMeshHubView` —— 智能体协同中心（四大核心视图之一）。
 *
 * 交互按「先跑通、再微调」组织：
 * 1. 开始使用（`tab=tools`）：三步检查表 + 可调用设备卡片，直接告诉用户还缺哪一步；
 * 2. 接入 AI 客户端（`tab=mcp`）：自动发现并一键写入 MCP 配置，手写配置收进折叠区；
 * 3. 任务与调用（`tab=tasks`）：只要求选设备和工具，JSON 参数与超时按需展开；
 * 4. 高级规则（`tab=policy`）：预设 + 分组表单，解释适用范围；
 * 5. 排障与统计（`tab=diagnose`）：只读诊断卡片。
 *
 * 所有状态与数字均来自真实接口；没有数据时展示原因与下一步入口，不伪造成功。
 */

import { useEffect, useMemo, useState, type ReactNode } from 'react';
import {
  AlertOctagon,
  ArrowRight,
  Ban,
  Braces,
  CheckCircle2,
  Clock3,
  Cpu,
  Flame,
  ListChecks,
  PlayCircle,
  Plug,
  Radio,
  RefreshCw,
  Settings2,
  Shield,
  ShieldCheck,
  Terminal,
  Users,
  Wrench,
  XCircle,
} from 'lucide-react';
import { buildRemoteWorkspaceHash, listHarnesses } from '../api/remoteAgent';
import {
  actOnAgentTask,
  createAgentTask,
  fetchAgentInventory,
  fetchAgentTasks,
  fetchAgentTools,
  fetchMcpConfig,
  fetchSandbox,
  fuseAgentTasks,
  requestRemoteToken,
  saveAgentPolicy,
} from '../api/client';
import type {
  AgentPolicy,
  AgentTask,
  AgentTaskActionName,
  AgentDevice,
  FederatedTool,
  McpClient,
} from '../api/types';
import {
  AgentCallTimelineCard,
  AgentHealthCard,
  AgentStatsCard,
  CopyButton,
  EventStream,
  McpClientDiscoveryCard,
  McpClientsCard,
  SearchInput,
  Section,
  StateBanner,
  ToolBadge,
  useConfirm,
} from '../components';
import { useApi } from '../hooks/useApi';
import { useCapabilities } from '../hooks/useCapabilities';
import { useUnsavedChanges } from '../hooks/useUnsavedChanges';
import type { UseWebSocketResult } from '../hooks/useWebSocket';
import { useI18n, type MessageParams } from '../i18n';
import { tAgents, type AgentsMessageKey } from '../i18n/agents';

/** 任务状态展示元数据（颜色 + 文本，不只靠颜色）。 */
const TASK_STATE_META: Record<
  AgentTask['state'],
  { labelKey: AgentsMessageKey; className: string }
> = {
  queued: { labelKey: 'agentHub.state.queued', className: 'border-sky-500/40 bg-sky-500/10 text-sky-200' },
  awaiting_approval: { labelKey: 'agentHub.state.awaiting_approval', className: 'border-amber-500/40 bg-amber-500/10 text-amber-200' },
  running: { labelKey: 'agentHub.state.running', className: 'border-cyan-500/40 bg-cyan-500/10 text-cyan-200' },
  done: { labelKey: 'agentHub.state.done', className: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200' },
  failed: { labelKey: 'agentHub.state.failed', className: 'border-rose-500/40 bg-rose-500/10 text-rose-200' },
  denied: { labelKey: 'agentHub.state.denied', className: 'border-rose-500/40 bg-rose-500/10 text-rose-200' },
  timeout: { labelKey: 'agentHub.state.timeout', className: 'border-amber-500/40 bg-amber-500/10 text-amber-200' },
  cancelled: { labelKey: 'agentHub.state.cancelled', className: 'border-slate-600 bg-slate-800/60 text-slate-300' },
  offline: { labelKey: 'agentHub.state.offline', className: 'border-slate-600 bg-slate-800/60 text-slate-300' },
};

/** 权限级别词典键。 */
const PERMISSION_LABEL_KEY: Record<string, AgentsMessageKey> = {
  read: 'perm.read',
  write: 'perm.write',
  execute: 'perm.execute',
  dangerous: 'perm.dangerous',
};

/** 支持一键配置的客户端清单（与 Phase R-1 识别中心共享 8 款主流客户端）。 */
const CLIENTS: { id: McpClient; label: string; hintKey: AgentsMessageKey; icon: ReactNode }[] = [
  {
    id: 'claude-code',
    label: 'Claude Code',
    hintKey: 'agentHub.clientHint.claude-code',
    icon: <Braces className="h-4 w-4" />,
  },
  {
    id: 'cursor',
    label: 'Cursor / Cursor Agent CLI',
    hintKey: 'agentHub.clientHint.cursor',
    icon: <Cpu className="h-4 w-4" />,
  },
  {
    id: 'opencode',
    label: 'OpenCode',
    hintKey: 'agentHub.clientHint.opencode',
    icon: <Terminal className="h-4 w-4" />,
  },
  {
    id: 'codex',
    label: 'OpenAI Codex CLI',
    hintKey: 'agentHub.clientHint.codex',
    icon: <Terminal className="h-4 w-4" />,
  },
  {
    id: 'gemini-cli',
    label: 'Gemini CLI',
    hintKey: 'agentHub.clientHint.gemini-cli',
    icon: <Braces className="h-4 w-4" />,
  },
  {
    id: 'qwen-code',
    label: 'Qwen Code',
    hintKey: 'agentHub.clientHint.qwen-code',
    icon: <Braces className="h-4 w-4" />,
  },
  {
    id: 'windsurf',
    label: 'Windsurf',
    hintKey: 'agentHub.clientHint.windsurf',
    icon: <Wrench className="h-4 w-4" />,
  },
  {
    id: 'cline',
    label: 'Cline',
    hintKey: 'agentHub.clientHint.cline',
    icon: <Terminal className="h-4 w-4" />,
  },
];

interface AgentMeshHubViewProps {
  /** WebSocket 实时事件。 */
  socket: UseWebSocketResult;
  tab?: string;
}

/** 单个客户端的配置卡片。 */
function McpConfigCard({ client }: { client: (typeof CLIENTS)[number] }) {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const query = useApi(() => fetchMcpConfig(client.id), [client.id]);
  const format = query.data?.format?.toUpperCase() ?? '—';

  return (
    <article className="flex flex-col rounded-xl border border-slate-800 bg-slate-950/60 p-3 transition-colors hover:border-slate-700">
      <header className="flex items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2">
          <span
            aria-hidden="true"
            className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-gradient-to-br from-cyan-500/20 to-violet-500/20 text-cyan-300"
          >
            {client.icon}
          </span>
          <div className="min-w-0">
            <h3 className="truncate text-sm font-semibold text-slate-100">{client.label}</h3>
            <p className="truncate font-mono text-[10px] text-slate-500">{ta(client.hintKey)}</p>
          </div>
        </div>
        <span className="shrink-0 rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
          {format}
        </span>
      </header>

      <pre className="mt-3 max-h-40 flex-1 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-2.5 font-mono text-[11px] leading-relaxed text-slate-300">
        {query.loading ? ta('common.loading') : (query.data?.config ?? ta('agentHub.mcpCard.noConfig'))}
      </pre>

      <div className="mt-3 flex items-center justify-between gap-2">
        {query.error ? (
          <span className="truncate text-[11px] text-rose-300">{query.error}</span>
        ) : query.data?.note ? (
          <span className="truncate text-[11px] text-amber-300" title={query.data.note}>
            {query.data.note}
          </span>
        ) : (
          <span className="truncate text-[11px] text-slate-600">
            {ta('agentHub.mcpCard.generatedNote')}
          </span>
        )}
        <CopyButton
          value={query.data?.config ?? ''}
          label={ta('agentHub.mcpCard.copyLabel', { client: client.label })}
          text={ta('agentHub.mcpCard.copyText')}
          size="sm"
        />
      </div>
    </article>
  );
}

/** 开始使用页的三步检查卡片。 */
function SetupStep({
  index,
  title,
  description,
  status,
  tone,
  children,
}: {
  index: number;
  title: string;
  description: string;
  status: string;
  tone: 'ok' | 'warn' | 'muted';
  children: ReactNode;
}) {
  const toneClass =
    tone === 'ok'
      ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200'
      : tone === 'warn'
        ? 'border-amber-500/40 bg-amber-500/10 text-amber-200'
        : 'border-slate-700 bg-slate-900 text-slate-400';
  return (
    <article className="flex flex-col gap-3 rounded-xl border border-slate-800 bg-slate-950/60 p-4">
      <div className="flex items-start gap-3">
        <span
          aria-hidden="true"
          className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full border border-cyan-500/40 bg-cyan-500/10 font-mono text-xs font-semibold text-cyan-200"
        >
          {index}
        </span>
        <div className="min-w-0">
          <h3 className="text-sm font-semibold text-slate-100">{title}</h3>
          <p className="mt-1 text-xs leading-relaxed text-slate-400">{description}</p>
        </div>
      </div>
      <p className={`rounded-md border px-2.5 py-1.5 text-[11px] leading-relaxed ${toneClass}`}>
        {status}
      </p>
      <div className="mt-auto flex flex-wrap gap-2">{children}</div>
    </article>
  );
}

/** 设备卡片：把关键状态和下一步动作放在一屏内。 */
function DeviceCard({
  device,
  onRequestToken,
}: {
  device: AgentDevice;
  onRequestToken: (target: string, sessionId: string) => void;
}) {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const label = device.alias || `node-${device.nodeId.slice(0, 8)}`;
  const tools = device.tools ?? [];
  const visibleTools = tools.slice(0, 5);
  return (
    <article className="flex flex-col gap-3 rounded-xl border border-slate-800 bg-slate-950/60 p-4">
      <header className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <span
              aria-hidden="true"
              className={`h-2 w-2 rounded-full ${device.online ? 'bg-emerald-400' : 'bg-slate-500'}`}
            />
            <h3 className="text-sm font-semibold text-slate-100">{label}</h3>
            <span
              className={`rounded border px-1.5 py-0.5 text-[10px] ${
                device.online
                  ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200'
                  : 'border-slate-600 bg-slate-800/60 text-slate-400'
              }`}
            >
              {device.online ? ta('common.online') : ta('common.offline')}
            </span>
          </div>
          <p className="mt-1 font-mono text-[10px] text-slate-500">
            {device.nodeId}
            {device.virtualIpv4 ? ` · ${device.virtualIpv4}` : ''}
            {device.rttMs != null ? ` · ${device.rttMs} ms` : ''}
          </p>
        </div>
        <span
          className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] ${
            device.callable
              ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200'
              : 'border-amber-500/40 bg-amber-500/10 text-amber-200'
          }`}
        >
          {device.callable ? ta('agentHub.device.callable') : ta('agentHub.device.notCallable')}
        </span>
      </header>

      {device.callable ? (
        <p className="text-[11px] text-slate-400">
          {ta('agentHub.device.toolsSummaryBefore')}<strong className="text-slate-200">{tools.length}</strong>{ta('agentHub.device.toolsSummaryAfter', { running: device.running, queued: device.queued })}
        </p>
      ) : device.reason ? (
        <p className="rounded-md border border-amber-500/25 bg-amber-500/5 px-2.5 py-1.5 text-[11px] leading-relaxed text-amber-200/90">
          {device.reason}
        </p>
      ) : null}

      {tools.length > 0 ? (
        <div className="flex flex-wrap gap-1">
          {visibleTools.map((tool) => (
            <span
              key={tool.name}
              title={`${tool.description}${tool.requiresApproval ? ta('agentHub.device.requiresApprovalTitle') : ''}`}
              className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-400"
            >
              {tool.name}
              <span className="ml-1 text-slate-600">{PERMISSION_LABEL_KEY[tool.permission] ? ta(PERMISSION_LABEL_KEY[tool.permission]) : tool.permission}</span>
              {tool.requiresApproval ? <span className="ml-1 text-amber-300">{ta('agentHub.device.approvalTag')}</span> : null}
            </span>
          ))}
          {tools.length > visibleTools.length ? (
            <span className="rounded border border-slate-800 px-1.5 py-0.5 text-[10px] text-slate-500">
              +{tools.length - visibleTools.length}
            </span>
          ) : null}
        </div>
      ) : null}

      {(device.remoteSessions ?? []).length > 0 ? (
        <div className="space-y-1">
          <p className="text-[10px] uppercase tracking-wider text-slate-500">{ta('agentHub.device.sessionsHeading')}</p>
          {(device.remoteSessions ?? []).map((session) => (
            <div key={session.id} className="flex flex-wrap items-center gap-1.5 text-[11px]">
              <span className="font-mono text-slate-300">{session.provider}</span>
              <span className="font-mono text-slate-500">{session.state}</span>
              {session.attachable ? (
                <>
                  <a
                    href={buildRemoteWorkspaceHash(device.nodeId, session.id)}
                    className="inline-flex min-h-9 items-center rounded border border-cyan-500/50 bg-cyan-500/15 px-2 py-1 text-xs text-cyan-200 hover:bg-cyan-500/25"
                  >
                    {ta('agentHub.device.openTerminal')}
                  </a>
                  <button
                    type="button"
                    onClick={() => onRequestToken(label, session.id)}
                    className="inline-flex min-h-9 items-center rounded border border-slate-700 px-2 py-1 text-xs text-slate-300 hover:border-slate-600"
                  >
                    {ta('agentHub.device.requestTokenOnly')}
                  </button>
                </>
              ) : (
                <span className="text-slate-500">{ta('agentHub.device.ended')}</span>
              )}
            </div>
          ))}
        </div>
      ) : null}

      <div className="mt-auto flex flex-wrap gap-2 border-t border-slate-800/80 pt-3">
        {device.callable ? (
          <a href="#agents-tasks" className="console-button console-primary">
            <PlayCircle aria-hidden="true" className="h-3.5 w-3.5" />
            {ta('agentHub.device.launchTask')}
          </a>
        ) : null}
        {device.online ? (
          <a href={buildRemoteWorkspaceHash(device.nodeId)} className="console-button">
            <Terminal aria-hidden="true" className="h-3.5 w-3.5" />
            {ta('agentHub.device.openRemoteTerminal')}
          </a>
        ) : null}
      </div>
    </article>
  );
}

export function AgentMeshHubView({ socket, tab = 'tools' }: AgentMeshHubViewProps) {
  const { locale, formatTime: fmtTime } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const [confirm, confirmDialog] = useConfirm();
  const caps = useCapabilities();
  const [keyword, setKeyword] = useState('');
  const toolsQuery = useApi(() => fetchAgentTools());
  const inventoryQuery = useApi(() => fetchAgentInventory());
  const tasksQuery = useApi(() => fetchAgentTasks(50));
  const sandboxQuery = useApi(() => fetchSandbox());
  const harnessQuery = useApi(() => listHarnesses(false));
  const [fusing, setFusing] = useState(false);
  const [fuseResult, setFuseResult] = useState<string | null>(null);
  const [policyEdit, setPolicyDraft] = useState<AgentPolicy | null>(null);
  const [policyBusy, setPolicyBusy] = useState(false);
  const [policyNotice, setPolicyNotice] = useState<string | null>(null);
  const [taskBusy, setTaskBusy] = useState<string | null>(null);
  const [taskNotice, setTaskNotice] = useState<string | null>(null);
  const [taskTarget, setTaskTarget] = useState('');
  const [taskTool, setTaskTool] = useState('');
  const [taskArgs, setTaskArgs] = useState('{}');
  const [taskTimeout, setTaskTimeout] = useState('');
  const [showTaskAdvanced, setShowTaskAdvanced] = useState(false);
  const [clientId, setClientId] = useState<McpClient>(CLIENTS[0].id);
  const [tokenNotice, setTokenNotice] = useState<string | null>(null);

  /** E-2：向目标节点申请会话接管令牌（目标节点可按授权策略要求审批）。 */
  async function requestToken(target: string, sessionId: string) {
    if (!(await confirm({
      title: ta('agentHub.token.confirmTitle'),
      message: ta('agentHub.token.confirmMessage', { target, sessionId }),
      confirmText: ta('agentHub.token.confirmText'),
    }))) return;
    setTokenNotice(null);
    try {
      const issued = await requestRemoteToken({ target, sessionId, permissions: ['terminal_read'] });
      setTokenNotice(
        ta('agentHub.token.issued', { minutes: Math.round(issued.expiresInMs / 60000), token: issued.token }),
      );
    } catch (err) {
      setTokenNotice(ta('agentHub.token.failed', { error: err instanceof Error ? err.message : String(err) }));
    }
  }

  const tools = useMemo(() => toolsQuery.data?.tools ?? [], [toolsQuery.data]);
  const inventory = inventoryQuery.error ? null : inventoryQuery.data;
  const snapshot = tasksQuery.error ? null : tasksQuery.data;
  const tasks = snapshot?.tasks ?? [];
  const policyDraft = policyEdit ?? inventory?.policy ?? null;
  const scheduleAllowed = caps.canWrite('agent.schedule');
  const canEdit = scheduleAllowed && !!inventory && !inventoryQuery.refreshing && !policyBusy;
  const canAct = scheduleAllowed && !!snapshot && !tasksQuery.refreshing && !taskBusy;
  const canFuse = caps.canWrite('agent.fuse') && !fusing;
  useUnsavedChanges(
    !!policyEdit ||
      policyBusy ||
      taskBusy !== null ||
      (taskArgs !== '{}' && taskArgs.trim() !== '') ||
      !!taskTimeout,
  );
  const callableDevices = inventory?.devices.filter((d) => d.callable) ?? [];
  const awaiting = tasks.filter((t) => t.state === 'awaiting_approval');
  const runningTasks = tasks.filter((t) => t.state === 'running');
  const activeTasks = tasks.filter((t) => ['queued', 'awaiting_approval', 'running'].includes(t.state));
  const terminal = tasks.filter((t) => !['queued', 'awaiting_approval', 'running'].includes(t.state));
  const failedCount = terminal.filter((t) => ['failed', 'denied', 'timeout', 'offline'].includes(t.state)).length;
  const successRate = terminal.length === 0 ? null : Math.round(((terminal.length - failedCount) / terminal.length) * 100);
  const selectedDevice = inventory?.devices.find((d) => (d.alias ?? d.nodeId) === taskTarget);
  const sharedHarnessCount = harnessQuery.data?.harnesses.filter(
    (h) => h.enabled && h.allowed && h.shareScope === 'mesh_shared',
  ).length ?? 0;
  const installedHarnessCount = harnessQuery.data?.harnesses.filter(
    (h) => h.kind === 'external_web' || h.scan?.installed,
  ).length ?? 0;
  const hubHarnessChecked = !harnessQuery.loading && !harnessQuery.error && harnessQuery.data != null;
  const sandboxChecked = !sandboxQuery.loading && !sandboxQuery.error && sandboxQuery.data != null;
  const allowedCallerCount = sandboxQuery.data?.allowedCallers?.length ?? 0;
  const advertisedToolCount = sandboxQuery.data?.advertisedTools?.length ?? 0;

  // 目标设备被移除 / 离线后，清掉失效选择，避免提交时才报错。
  useEffect(() => {
    if (!inventory || !taskTarget) return;
    const device = inventory.devices.find((d) => (d.alias ?? d.nodeId) === taskTarget);
    if (!device || !device.callable) {
      setTaskTarget('');
      setTaskTool('');
      return;
    }
    if (!device.tools.some((tool) => tool.name === taskTool)) {
      setTaskTool(device.tools[0]?.name ?? '');
    }
  }, [inventory, taskTarget, taskTool]);

  /** 切换目标时立即选中第一个工具，减少一次选择。 */
  function chooseTaskTarget(next: string) {
    setTaskTarget(next);
    const device = inventory?.devices.find((d) => (d.alias ?? d.nodeId) === next);
    setTaskTool(device?.tools[0]?.name ?? '');
  }

  const reloadAll = () => {
    inventoryQuery.reload();
    tasksQuery.reload();
    toolsQuery.reload();
    sandboxQuery.reload();
    harnessQuery.reload();
  };

  /** 应用一组易理解的策略预设（保留用户自己的工具白/黑名单）。 */
  function applyPolicyPreset(kind: 'daily' | 'strict') {
    if (!policyDraft) return;
    setPolicyDraft(
      kind === 'strict'
        ? {
            ...policyDraft,
            maxConcurrent: 1,
            timeoutMs: 30000,
            retries: 0,
            rateLimitPerMin: 30,
            dailyBudget: 50,
            requireApprovalFor: ['read', 'write', 'execute', 'dangerous'],
          }
        : {
            ...policyDraft,
            maxConcurrent: 2,
            timeoutMs: 60000,
            retries: 1,
            rateLimitPerMin: 60,
            dailyBudget: 200,
            requireApprovalFor: ['write', 'execute', 'dangerous'],
          },
    );
    setPolicyNotice(ta('agentHub.policy.presetApplied'));
  }

  async function handleSavePolicy() {
    if (!policyEdit || !canEdit) return;
    if (!(await confirm({ title: ta('agentHub.policy.confirmTitle'), message: ta('agentHub.policy.confirmMessage'), confirmText: ta('agentHub.policy.confirmText') }))) return;
    setPolicyBusy(true);
    setPolicyNotice(null);
    try {
      await saveAgentPolicy(policyEdit);
      setPolicyDraft(null);
      setPolicyNotice(ta('agentHub.policy.saved'));
      inventoryQuery.reload();
    } catch (err) {
      setPolicyNotice(ta('agentHub.policy.saveFailed', { error: err instanceof Error ? err.message : String(err) }));
    } finally {
      setPolicyBusy(false);
    }
  }

  async function handleCreateTask() {
    if (!canAct || !taskTarget || !taskTool) return;
    let parsedArgs: unknown = {};
    try {
      parsedArgs = taskArgs.trim() ? JSON.parse(taskArgs) : {};
    } catch {
      setTaskNotice(ta('agentHub.task.invalidJson'));
      return;
    }
    setTaskBusy('create');
    setTaskNotice(null);
    try {
      const task = await createAgentTask({
        target: taskTarget,
        tool: taskTool,
        arguments: parsedArgs,
        ...(taskTimeout.trim() ? { timeoutMs: Number(taskTimeout) } : {}),
      });
      setTaskNotice(
        task.state === 'awaiting_approval'
          ? ta('agentHub.task.createdAwaiting', {
              id: task.id,
              permission: PERMISSION_LABEL_KEY[task.permission] ? ta(PERMISSION_LABEL_KEY[task.permission]) : task.permission,
            })
          : ta('agentHub.task.created', { id: task.id, state: ta(TASK_STATE_META[task.state].labelKey) }),
      );
      tasksQuery.reload();
      inventoryQuery.reload();
      setTaskArgs('');
      setTaskTimeout('');
    } catch (err) {
      setTaskNotice(ta('agentHub.task.createFailed', { error: err instanceof Error ? err.message : String(err) }));
    } finally {
      setTaskBusy(null);
    }
  }

  async function handleTaskAction(task: AgentTask, action: AgentTaskActionName) {
    if (!canAct) return;
    if (action !== 'approve') {
      const ok = await confirm({
        title: ta('agentHub.task.confirmActionTitle', {
          action: action === 'deny' ? ta('common.deny') : ta('common.cancel'),
          id: task.id,
        }),
        message: ta('agentHub.task.confirmActionMessage'),
        confirmText: action === 'deny' ? ta('common.deny') : ta('agentHub.task.confirmCancelText'),
        tone: 'danger',
      });
      if (!ok) return;
    }
    setTaskBusy(task.id);
    setTaskNotice(null);
    try {
      const updated = await actOnAgentTask(task.id, action);
      setTaskNotice(ta('agentHub.task.updated', { id: updated.id, state: ta(TASK_STATE_META[updated.state].labelKey) }));
      tasksQuery.reload();
      inventoryQuery.reload();
    } catch (err) {
      setTaskNotice(ta('agentHub.task.actionFailed', { error: err instanceof Error ? err.message : String(err) }));
    } finally {
      setTaskBusy(null);
    }
  }

  /** 按节点分组（并按搜索关键字过滤）。 */
  const grouped = useMemo(() => {
    const kw = keyword.trim().toLowerCase();
    const filtered: FederatedTool[] = kw
      ? tools.filter(
          (t) =>
            t.nodeAlias.toLowerCase().includes(kw) ||
            t.toolName.toLowerCase().includes(kw) ||
            t.description.toLowerCase().includes(kw),
        )
      : tools;

    const map = new Map<string, FederatedTool[]>();
    for (const tool of filtered) {
      const list = map.get(tool.nodeAlias) ?? [];
      list.push(tool);
      map.set(tool.nodeAlias, list);
    }
    return Array.from(map.entries()).sort(([a], [b]) => a.localeCompare(b));
  }, [tools, keyword]);

  /** 正在执行的远程任务数量（用于熔断按钮的可用性提示）。 */
  const runningCount = socket.agentCalls.filter((c) => c.state === 'running').length;

  /** 一键熔断。 */
  const handleFuse = async () => {
    if (!canFuse) return;
    if (!(await confirm({ title: ta('agentHub.fuse.confirmTitle'), message: ta('agentHub.fuse.confirmMessage'), confirmText: ta('agentHub.fuse.confirmText'), tone: 'danger' }))) return;
    setFusing(true);
    setFuseResult(null);
    try {
      const res = await fuseAgentTasks();
      // 后端如实返回已中止的任务数，不伪造成功。
      setFuseResult(!res.ok ? ta('agentHub.fuse.unconfirmed') :
        res.aborted > 0
          ? ta('agentHub.fuse.aborted', { count: res.aborted })
          : ta('agentHub.fuse.sentEmpty'),
      );
      tasksQuery.reload();
    } catch (err) {
      setFuseResult(err instanceof Error ? err.message : String(err));
    } finally {
      setFusing(false);
    }
  };

  useEffect(() => {
    if (!fuseResult) return;
    const timer = setTimeout(() => setFuseResult(null), 5000);
    return () => clearTimeout(timer);
  }, [fuseResult]);

  /** 开始使用页的第一步状态（本机智能体能否被其他设备发现并授权调用）。 */
  const incomingStatus = (() => {
    if (!hubHarnessChecked && !sandboxChecked) {
      return { tone: 'muted' as const, text: ta('agentHub.status.checkingIncoming') };
    }
    if (harnessQuery.error || sandboxQuery.error) {
      return { tone: 'warn' as const, text: ta('agentHub.status.partialError') };
    }
    if (sharedHarnessCount === 0) {
      return {
        tone: installedHarnessCount > 0 ? ('warn' as const) : ('muted' as const),
        text: installedHarnessCount > 0
          ? ta('agentHub.status.installedUnshared', { count: installedHarnessCount })
          : ta('agentHub.status.noneInstalled'),
      };
    }
    if (allowedCallerCount === 0) {
      return {
        tone: 'warn' as const,
        text: ta('agentHub.status.noAllowedCallers', { count: sharedHarnessCount }),
      };
    }
    return {
      tone: 'ok' as const,
      text: ta('agentHub.status.incomingReady', {
        shared: sharedHarnessCount,
        callers: allowedCallerCount,
        tools: advertisedToolCount || 4,
      }),
    };
  })();

  const outboundStatus = (() => {
    if (!inventory) return { tone: 'muted' as const, text: ta('agentHub.status.loadingDevices') };
    if (callableDevices.length > 0) {
      return { tone: 'ok' as const, text: ta('agentHub.status.callableReady', { devices: callableDevices.length, tools: inventory.toolCount }) };
    }
    if (inventory.onlineDevices > 0) {
      return { tone: 'warn' as const, text: ta('agentHub.status.onlineNoTools', { count: inventory.onlineDevices }) };
    }
    return { tone: 'muted' as const, text: ta('agentHub.status.noOnlineDevices') };
  })();

  return (
    <div className="space-y-5">
      {tab === 'tools' ? (
        <>
          {awaiting.length > 0 ? (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-xs text-amber-100">
              <span className="inline-flex items-center gap-2">
                <Clock3 aria-hidden="true" className="h-4 w-4" />
                {ta('agentHub.tools.awaitingBefore')}<strong>{awaiting.length}</strong>{ta('agentHub.tools.awaitingAfter')}
              </span>
              <a href="#agents-tasks" className="console-button">
                {ta('agentHub.tools.goHandle')}
                <ArrowRight aria-hidden="true" className="h-3.5 w-3.5" />
              </a>
            </div>
          ) : null}

          <Section
            id="agent-overview"
            title={ta('agentHub.tools.setupTitle')}
            description={ta('agentHub.tools.setupDesc')}
            icon={<ListChecks className="h-4 w-4" />}
            actions={
              <button type="button" onClick={reloadAll} className="console-button">
                <RefreshCw aria-hidden="true" className="h-3.5 w-3.5" />
                {ta('common.refresh')}
              </button>
            }
          >
            <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
              <SetupStep
                index={1}
                title={ta('agentHub.tools.step1Title')}
                description={ta('agentHub.tools.step1Desc')}
                status={incomingStatus.text}
                tone={incomingStatus.tone}
              >
                <a href="#remote-harnesses" className="console-button">
                  <Shield aria-hidden="true" className="h-3.5 w-3.5" />
                  {ta('agentHub.tools.step1Scan')}
                </a>
                <a href="#security-sandbox" className="console-button">
                  <Users aria-hidden="true" className="h-3.5 w-3.5" />
                  {ta('agentHub.tools.step1Callers')}
                </a>
              </SetupStep>
              <SetupStep
                index={2}
                title={ta('agentHub.tools.step2Title')}
                description={ta('agentHub.tools.step2Desc')}
                status={ta('agentHub.tools.step2Status')}
                tone="muted"
              >
                <a href="#agents-mcp" className="console-button console-primary">
                  <Plug aria-hidden="true" className="h-3.5 w-3.5" />
                  {ta('agentHub.tools.step2Action')}
                </a>
              </SetupStep>
              <SetupStep
                index={3}
                title={ta('agentHub.tools.step3Title')}
                description={ta('agentHub.tools.step3Desc')}
                status={outboundStatus.text}
                tone={outboundStatus.tone}
              >
                <a href="#agents-tasks" className="console-button console-primary">
                  <PlayCircle aria-hidden="true" className="h-3.5 w-3.5" />
                  {ta('agentHub.tools.step3Action')}
                </a>
                <a href="#remote" className="console-button">
                  <Terminal aria-hidden="true" className="h-3.5 w-3.5" />
                  {ta('agentHub.tools.step3Remote')}
                </a>
              </SetupStep>
            </div>
          </Section>

          <Section
            id="agent-devices"
            title={ta('agentHub.overview.title')}
            description={ta('agentHub.overview.desc')}
            icon={<ShieldCheck className="h-4 w-4" />}
            actions={
              <span className="rounded-md border border-slate-700 bg-slate-900 px-2 py-1 font-mono text-[11px] text-slate-400">
                {ta('agentHub.overview.selfTag', { alias: inventory?.selfAlias ?? '—' })}
              </span>
            }
          >
            {inventoryQuery.error ? (
              <StateBanner
                kind="error"
                message={ta('agentHub.overview.loadFailed')}
                detail={inventoryQuery.error}
                onRetry={inventoryQuery.reload}
              />
            ) : (
              <div className="grid grid-cols-2 gap-3 lg:grid-cols-6">
                <Stat label={ta('agentHub.overview.statOnline')} value={`${inventory?.onlineDevices ?? '—'}`} />
                <Stat label={ta('agentHub.overview.statCallable')} value={`${inventory?.callableDevices ?? '—'}`} hint={ta('agentHub.overview.statCallableHint')} />
                <Stat label={ta('agentHub.overview.statTools')} value={`${inventory?.toolCount ?? '—'}`} />
                <Stat label={ta('agentHub.overview.statActive')} value={snapshot ? `${runningTasks.length + activeTasks.filter((t) => t.state === 'queued').length}` : '—'} />
                <Stat label={ta('agentHub.overview.statAwaiting')} value={snapshot ? `${awaiting.length}` : '—'} />
                <Stat label={ta('agentHub.overview.statSuccessRate')} value={successRate == null ? ta('agentHub.overview.statNoSamples') : `${successRate}%`} hint={ta('agentHub.overview.statFinishedHint')} />
              </div>
            )}
            {inventory?.note ? (
              <p className="mt-3 text-[11px] leading-relaxed text-slate-500">{inventory.note}</p>
            ) : null}
            {runningTasks.length > 0 ? (
              <p className="mt-3 rounded-md border border-cyan-500/30 bg-cyan-500/5 px-3 py-2 text-[11px] text-cyan-100">
                {ta('agentHub.overview.runningBefore', { count: runningTasks.length })}
                <a href="#agents-tasks" className="console-link mx-1">{ta('agentHub.overview.runningLink')}</a>
                {ta('agentHub.overview.runningAfter')}
              </p>
            ) : null}
          </Section>

          <Section
            id="agent-devices-list"
            title={ta('agentHub.devices.title')}
            description={ta('agentHub.devices.desc')}
            icon={<Terminal className="h-4 w-4" />}
          >
            {tokenNotice ? (
              <p role="status" className="mb-3 break-all rounded-md border border-cyan-500/30 bg-cyan-500/5 px-3 py-2 text-[11px] text-cyan-100">
                {tokenNotice}
              </p>
            ) : null}
            {inventoryQuery.loading && !inventory ? (
              <StateBanner kind="loading" message={ta('agentHub.devices.loading')} />
            ) : !inventory || inventory.devices.length === 0 ? (
              <StateBanner
                kind="empty"
                message={ta('agentHub.devices.emptyTitle')}
                detail={ta('agentHub.devices.emptyDetail')}
              />
            ) : (
              <div className="grid grid-cols-1 gap-3 xl:grid-cols-2">
                {inventory.devices.map((device) => (
                  <DeviceCard
                    key={device.nodeId}
                    device={device}
                    onRequestToken={(target, sessionId) => void requestToken(target, sessionId)}
                  />
                ))}
              </div>
            )}
          </Section>
        </>
      ) : null}

      {tab === 'mcp' ? (
        <Section
          id="agent-mcp-config"
          title={ta('agentHub.mcpTab.title')}
          description={ta('agentHub.mcpTab.desc')}
          icon={<Braces className="h-4 w-4" />}
        >
          <ol className="mb-4 space-y-1.5 rounded-lg border border-slate-800 bg-slate-950/50 px-4 py-3 text-xs leading-relaxed text-slate-400">
            <li><strong className="text-slate-200">{ta('agentHub.mcpTab.step1Label')}</strong>{ta('agentHub.mcpTab.step1Body')}</li>
            <li><strong className="text-slate-200">{ta('agentHub.mcpTab.step2Label')}</strong>{ta('agentHub.mcpTab.step2Before')}<code className="font-mono">mobihop</code>{ta('agentHub.mcpTab.step2After')}</li>
            <li><strong className="text-slate-200">{ta('agentHub.mcpTab.step3Label')}</strong>{ta('agentHub.mcpTab.step3Before')}<code className="font-mono">mobihop</code>{ta('agentHub.mcpTab.step3After')}</li>
          </ol>
          <McpClientDiscoveryCard />
          <div className="mt-4">
            <p className="text-[11px] text-slate-500">
              {ta('agentHub.mcpTab.manualHintBefore')}
              <a href="#remote-harnesses" className="console-link mx-1">{ta('agentHub.mcpTab.manualHintLink')}</a>
              {ta('agentHub.mcpTab.manualHintAfter')}
            </p>
          </div>
          <details className="console-card mt-3">
            <summary className="cursor-pointer text-sm font-semibold">{ta('agentHub.mcpTab.manualSummary')}</summary>
            <div className="mt-3">
              <label className="mb-3 block text-sm">
                {ta('agentHub.mcpTab.clientLabel')}
                <select
                  className="console-input mt-1 block max-w-full"
                  value={clientId}
                  onChange={(event) => setClientId(event.target.value as McpClient)}
                >
                  {CLIENTS.map((item) => (
                    <option key={item.id} value={item.id}>{item.label}</option>
                  ))}
                </select>
              </label>
              <McpConfigCard key={clientId} client={CLIENTS.find((item) => item.id === clientId) ?? CLIENTS[0]} />
            </div>
          </details>
          <div className="mt-3"><McpClientsCard /></div>
        </Section>
      ) : null}

      {tab === 'tasks' ? (
        <>
          <Section
            id="agent-tasks"
            title={ta('agentHub.tasksTab.title')}
            description={
              snapshot
                ? ta('agentHub.tasksTab.desc', { used: snapshot.usedToday, budget: snapshot.dailyBudget })
                : ta('agentHub.tasksTab.descUnavailable')
            }
            icon={<PlayCircle className="h-4 w-4" />}
            actions={<button type="button" className="console-button" onClick={tasksQuery.reload}>{ta('agentHub.tasksTab.refresh')}</button>}
          >
            {taskNotice ? (
              <p role="status" className="mb-3 rounded-md border border-sky-500/30 bg-sky-500/5 px-3 py-2 text-[11px] text-sky-100/90">
                {taskNotice}
              </p>
            ) : null}

            {!snapshot ? (
              <StateBanner kind="loading" message={ta('agentHub.tasksTab.loading')} />
            ) : callableDevices.length === 0 ? (
              <StateBanner
                kind="empty"
                message={ta('agentHub.tasksTab.noCallableTitle')}
                detail={ta('agentHub.tasksTab.noCallableDetail')}
              />
            ) : (
              <div className="rounded-xl border border-slate-800 bg-slate-950/40 p-4">
                <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                  <label className="block text-xs text-slate-300">
                    {ta('agentHub.tasksTab.targetDevice')}
                    <select
                      value={taskTarget}
                      onChange={(e) => chooseTaskTarget(e.target.value)}
                      className="console-input mt-1 w-full"
                    >
                      <option value="">{ta('agentHub.tasksTab.selectDevice')}</option>
                      {callableDevices.map((device) => (
                        <option key={device.nodeId} value={device.alias ?? device.nodeId}>
                          {(device.alias ?? `node-${device.nodeId.slice(0, 8)}`) + ta('agentHub.tasksTab.deviceOptionTools', { count: device.tools.length })}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="block text-xs text-slate-300">
                    {ta('agentHub.tasksTab.tool')}
                    <select
                      value={taskTool}
                      onChange={(e) => setTaskTool(e.target.value)}
                      disabled={!taskTarget}
                      className="console-input mt-1 w-full disabled:opacity-50"
                    >
                      <option value="">{taskTarget ? ta('agentHub.tasksTab.selectTool') : ta('agentHub.tasksTab.selectDeviceFirst')}</option>
                      {(selectedDevice?.tools ?? []).map((tool) => (
                        <option key={tool.name} value={tool.name}>
                          {tool.name}{locale === 'en-US' ? ' (' : '（'}{PERMISSION_LABEL_KEY[tool.permission] ? ta(PERMISSION_LABEL_KEY[tool.permission]) : tool.permission}{tool.requiresApproval ? ta('agentHub.tasksTab.needsApprovalSuffix') : ''}{locale === 'en-US' ? ')' : '）'}
                        </option>
                      ))}
                    </select>
                  </label>
                </div>
                {selectedDevice?.tools.find((tool) => tool.name === taskTool)?.description ? (
                  <p className="mt-2 text-[11px] leading-relaxed text-slate-400">
                    {selectedDevice.tools.find((tool) => tool.name === taskTool)?.description}
                  </p>
                ) : null}
                <label className="mt-3 block text-xs text-slate-300">
                  {ta('agentHub.tasksTab.argsLabel')}
                  <textarea
                    value={taskArgs}
                    onChange={(e) => setTaskArgs(e.target.value)}
                    rows={3}
                    className="console-input mt-1 w-full font-mono"
                    placeholder={ta('agentHub.tasksTab.argsPlaceholder')}
                  />
                </label>
                <div className="mt-2">
                  <button
                    type="button"
                    onClick={() => setShowTaskAdvanced((v) => !v)}
                    aria-expanded={showTaskAdvanced}
                    className="text-[11px] text-slate-400 hover:text-slate-200"
                  >
                    {showTaskAdvanced ? ta('agentHub.tasksTab.hideAdvanced') : ta('agentHub.tasksTab.showAdvanced')}
                  </button>
                  {showTaskAdvanced ? (
                    <label className="mt-2 block max-w-xs text-xs text-slate-300">
                      {ta('agentHub.tasksTab.timeoutLabel')}
                      <input
                        value={taskTimeout}
                        onChange={(e) => setTaskTimeout(e.target.value)}
                        inputMode="numeric"
                        className="console-input mt-1 w-full font-mono"
                        placeholder={ta('agentHub.tasksTab.timeoutPlaceholder')}
                      />
                    </label>
                  ) : null}
                </div>
                <div className="mt-3 flex flex-wrap items-center gap-3">
                  <button
                    type="button"
                    onClick={handleCreateTask}
                    disabled={!taskTarget || !taskTool || !canAct}
                    className="console-button console-primary"
                  >
                    <PlayCircle aria-hidden="true" className="h-3.5 w-3.5" />
                    {taskBusy === 'create' ? ta('agentHub.tasksTab.creating') : ta('agentHub.tasksTab.create')}
                  </button>
                  {!scheduleAllowed ? (
                    <span className="text-[11px] text-amber-300">{ta('agentHub.tasksTab.noPermission')}</span>
                  ) : null}
                </div>
              </div>
            )}

            {awaiting.length > 0 ? (
              <div className="mt-4">
                <h3 className="mb-2 text-xs font-semibold text-amber-200">{ta('agentHub.tasksTab.awaitingHeading', { count: awaiting.length })}</h3>
                <ul className="space-y-2">
                  {awaiting.map((task) => renderTask(task))}
                </ul>
              </div>
            ) : null}

            {tasks.length > 0 ? (
              <div className="mt-4">
                <h3 className="mb-2 text-xs font-semibold text-slate-300">
                  {ta('agentHub.tasksTab.allHeading', { count: tasks.length })}
                </h3>
                {tasksQuery.loading ? (
                  <StateBanner kind="loading" message={ta('agentHub.tasksTab.refreshing')} />
                ) : (
                  <ul className="space-y-2">{tasks.map((task) => renderTask(task))}</ul>
                )}
              </div>
            ) : (
              <div className="mt-4">
                <StateBanner
                  kind="empty"
                  message={ta('agentHub.tasksTab.emptyTitle')}
                  detail={ta('agentHub.tasksTab.emptyDetail')}
                />
              </div>
            )}
            {tasksQuery.data?.note ? (
              <p className="mt-2 text-[10px] text-slate-600">{tasksQuery.data.note}</p>
            ) : null}
            <a href="#security-approvals" className="console-link mt-3">
              {ta('agentHub.tasksTab.viewApprovals')}
            </a>
          </Section>

          <Section
            id="agent-pulse-monitor"
            title={ta('agentHub.tasksTab.pulseTitle')}
            description={ta('agentHub.tasksTab.pulseDesc')}
            icon={<Radio className="h-4 w-4" />}
            actions={
              <>
                <span className="rounded-md border border-slate-700 bg-slate-900 px-2 py-1 font-mono text-[11px] text-slate-400">
                  {ta('agentHub.tasksTab.runningCount')}<span className="text-cyan-300">{runningCount}</span>
                </span>
                <button
                  type="button"
                  onClick={handleFuse}
                  disabled={!canFuse}
                  aria-label={ta('agentHub.tasksTab.fuseAria')}
                  className="console-button console-danger"
                >
                  <Flame aria-hidden="true" className="h-3.5 w-3.5" />
                  {fusing ? ta('agentHub.tasksTab.fusing') : ta('agentHub.tasksTab.fuse')}
                </button>
              </>
            }
          >
            {fuseResult ? (
              <p role="status" className="mb-3 rounded-md border border-rose-500/30 bg-rose-500/5 px-3 py-2 text-xs text-rose-200">
                <AlertOctagon aria-hidden="true" className="mr-1.5 inline h-3.5 w-3.5" />
                {fuseResult}
              </p>
            ) : null}
            <EventStream agentCalls={socket.agentCalls} approvals={[]} />
          </Section>
        </>
      ) : null}

      {tab === 'policy' ? (
        <Section
          id="agent-policy"
          title={ta('agentHub.policyTab.title')}
          description={ta('agentHub.policyTab.desc')}
          icon={<Settings2 className="h-4 w-4" />}
          actions={
            <button
              type="button"
              onClick={handleSavePolicy}
              disabled={!policyEdit || !canEdit}
              className="console-button console-primary"
            >
              <CheckCircle2 aria-hidden="true" className="h-3.5 w-3.5" />
              {policyBusy ? ta('common.saving') : ta('agentHub.policyTab.save')}
            </button>
          }
        >
          <details className="mb-4 rounded-lg border border-amber-500/30 bg-amber-500/5 px-3 py-2 text-[11px] leading-relaxed text-amber-200/90">
            <summary className="cursor-pointer font-medium">{ta('agentHub.policyTab.scopeSummary')}</summary>
            <p className="mt-1.5">
              {ta('agentHub.policyTab.scopeLead')}<strong>{ta('agentHub.policyTab.scopeStrong')}</strong>{ta('agentHub.policyTab.scopeMid')}<strong>{ta('agentHub.policyTab.scopeCallee')}</strong>{ta('agentHub.policyTab.scopeOf')}
              <a href="#security-sandbox" className="console-link mx-1">{ta('agentHub.policyTab.scopeSandboxLink')}</a>
              {ta('agentHub.policyTab.scopeAnd')}<a href="#security-approvals" className="console-link mx-1">{ta('agentHub.policyTab.scopeApprovalsLink')}</a>{ta('agentHub.policyTab.scopeEnd')}
            </p>
          </details>

          {policyNotice ? (
            <p role="status" className="mb-3 rounded-md border border-sky-500/30 bg-sky-500/5 px-3 py-2 text-[11px] text-sky-100/90">
              {policyNotice}
            </p>
          ) : null}

          {!policyDraft ? (
            <StateBanner kind="loading" message={ta('agentHub.policyTab.loading')} />
          ) : (
            <fieldset disabled={!canEdit} className="min-w-0 space-y-4">
              <div className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-800 bg-slate-950/50 p-3">
                <span className="text-xs text-slate-400">{ta('agentHub.policyTab.presetsLabel')}</span>
                <button type="button" className="console-button" onClick={() => applyPolicyPreset('daily')}>
                  {ta('agentHub.policyTab.presetDaily')}
                </button>
                <button type="button" className="console-button" onClick={() => applyPolicyPreset('strict')}>
                  {ta('agentHub.policyTab.presetStrict')}
                </button>
                <span className="text-[11px] text-slate-500">{ta('agentHub.policyTab.presetHint')}</span>
              </div>

              <div className="rounded-xl border border-slate-800 bg-slate-950/40 p-4">
                <h3 className="mb-3 text-xs font-semibold text-slate-200">{ta('agentHub.policyTab.limitsHeading')}</h3>
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
                  <PolicyNumber
                    label={ta('agentHub.policyTab.maxConcurrent')}
                    hint={ta('agentHub.policyTab.maxConcurrentHint')}
                    value={policyDraft.maxConcurrent}
                    min={1}
                    max={8}
                    onChange={(v) => setPolicyDraft({ ...policyDraft, maxConcurrent: v })}
                  />
                  <PolicyNumber
                    label={ta('agentHub.policyTab.timeoutMs')}
                    hint={ta('agentHub.policyTab.timeoutMsHint')}
                    value={policyDraft.timeoutMs}
                    min={100}
                    max={120000}
                    step={100}
                    onChange={(v) => setPolicyDraft({ ...policyDraft, timeoutMs: v })}
                  />
                  <PolicyNumber
                    label={ta('agentHub.policyTab.retries')}
                    hint={ta('agentHub.policyTab.retriesHint')}
                    value={policyDraft.retries}
                    min={0}
                    max={3}
                    onChange={(v) => setPolicyDraft({ ...policyDraft, retries: v })}
                  />
                  <PolicyNumber
                    label={ta('agentHub.policyTab.queueTimeoutMs')}
                    hint={ta('agentHub.policyTab.queueTimeoutMsHint')}
                    value={policyDraft.queueTimeoutMs ?? 200000}
                    min={1000}
                    max={600000}
                    step={1000}
                    onChange={(v) => setPolicyDraft({ ...policyDraft, queueTimeoutMs: v })}
                  />
                  <PolicyNumber
                    label={ta('agentHub.policyTab.rateLimitPerMin')}
                    hint={ta('agentHub.policyTab.rateLimitPerMinHint')}
                    value={policyDraft.rateLimitPerMin}
                    min={1}
                    max={600}
                    onChange={(v) => setPolicyDraft({ ...policyDraft, rateLimitPerMin: v })}
                  />
                  <PolicyNumber
                    label={ta('agentHub.policyTab.dailyBudget')}
                    hint={ta('agentHub.policyTab.dailyBudgetHint')}
                    value={policyDraft.dailyBudget}
                    min={1}
                    max={10000}
                    onChange={(v) => setPolicyDraft({ ...policyDraft, dailyBudget: v })}
                  />
                  <PolicyNumber
                    label={ta('agentHub.policyTab.retention')}
                    hint={ta('agentHub.policyTab.retentionHint')}
                    value={policyDraft.retention}
                    min={20}
                    max={1000}
                    onChange={(v) => setPolicyDraft({ ...policyDraft, retention: v })}
                  />
                </div>
              </div>

              <div className="rounded-xl border border-slate-800 bg-slate-950/40 p-4">
                <h3 className="mb-1 text-xs font-semibold text-slate-200">{ta('agentHub.policyTab.approvalHeading')}</h3>
                <p className="mb-3 text-[11px] text-slate-500">{ta('agentHub.policyTab.approvalDesc')}</p>
                <div className="flex flex-wrap gap-2">
                  {['read', 'write', 'execute', 'dangerous'].map((level) => {
                    const checked = policyDraft.requireApprovalFor.includes(level);
                    return (
                      <button
                        key={level}
                        type="button"
                        aria-pressed={checked}
                        onClick={() =>
                          setPolicyDraft({
                            ...policyDraft,
                            requireApprovalFor: checked
                              ? policyDraft.requireApprovalFor.filter((item) => item !== level)
                              : [...policyDraft.requireApprovalFor, level],
                          })
                        }
                        className={`rounded-md border px-2.5 py-1.5 text-xs transition-colors ${
                          checked
                            ? 'border-amber-500/50 bg-amber-500/10 text-amber-200'
                            : 'border-slate-700 text-slate-400 hover:border-slate-600'
                        }`}
                      >
                        {checked ? ta('agentHub.policyTab.approvalRequired') : ta('agentHub.policyTab.approvalNotRequired')}{PERMISSION_LABEL_KEY[level] ? ta(PERMISSION_LABEL_KEY[level]) : level}
                      </button>
                    );
                  })}
                </div>
                <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <PolicyList
                    label={ta('agentHub.policyTab.allowedTools')}
                    hint={ta('agentHub.policyTab.allowedToolsHint')}
                    value={policyDraft.allowedTools}
                    onChange={(toolNames) => setPolicyDraft({ ...policyDraft, allowedTools: toolNames })}
                  />
                  <PolicyList
                    label={ta('agentHub.policyTab.deniedTools')}
                    hint={ta('agentHub.policyTab.deniedToolsHint')}
                    value={policyDraft.deniedTools}
                    onChange={(toolNames) => setPolicyDraft({ ...policyDraft, deniedTools: toolNames })}
                  />
                </div>
              </div>
            </fieldset>
          )}
          {policyEdit ? (
            <button
              type="button"
              className="console-button mt-2"
              disabled={policyBusy}
              onClick={() => { setPolicyDraft(null); setPolicyNotice(null); }}
            >
              {ta('agentHub.policyTab.discard')}
            </button>
          ) : null}
          <a className="console-link mt-3 inline-block" href="#security-sandbox">{ta('agentHub.policyTab.viewSandbox')}</a>
        </Section>
      ) : null}

      {tab === 'diagnose' ? (
        <div className="space-y-3">
          <AgentHealthCard />
          <AgentStatsCard />
          <AgentCallTimelineCard />
        </div>
      ) : null}

      {tab === 'tools' ? (
        <details className="console-card">
          <summary className="cursor-pointer text-sm font-semibold">{ta('agentHub.federated.summary')}</summary>
          <div className="mt-3">
            <Section
              id="agent-federated-tools"
              title={ta('agentHub.federated.title')}
              description={ta('agentHub.federated.desc')}
              icon={<ShieldCheck className="h-4 w-4" />}
              actions={
                <SearchInput
                  value={keyword}
                  onChange={setKeyword}
                  placeholder={ta('agentHub.federated.searchPlaceholder')}
                  label={ta('agentHub.federated.searchLabel')}
                />
              }
            >
              {toolsQuery.loading ? (
                <StateBanner kind="loading" message={ta('agentHub.federated.loading')} />
              ) : toolsQuery.error ? (
                <StateBanner
                  kind="error"
                  message={ta('agentHub.federated.loadFailed')}
                  detail={toolsQuery.error}
                  onRetry={toolsQuery.reload}
                />
              ) : grouped.length === 0 ? (
                <StateBanner
                  kind="empty"
                  message={keyword ? ta('agentHub.federated.emptySearch') : ta('agentHub.federated.emptyNone')}
                  detail={
                    keyword
                      ? ta('agentHub.federated.emptySearchDetail')
                      : (toolsQuery.data?.note ?? ta('agentHub.federated.emptyNoneDetail'))
                  }
                />
              ) : (
                <div className="space-y-4">
                  {grouped.map(([alias, list]) => (
                    <div key={alias}>
                      <div className="mb-2 flex flex-wrap items-center gap-2">
                        <span className="rounded-md bg-gradient-to-r from-cyan-500/20 to-violet-500/20 px-2 py-0.5 font-mono text-xs font-semibold text-cyan-200 ring-1 ring-inset ring-cyan-500/30">
                          {alias}
                        </span>
                        <span className="text-[11px] text-slate-500">
                          {ta('agentHub.federated.prefixLabel', { count: list.length })}
                          <span className="font-mono text-slate-400">{alias}__</span>
                        </span>
                      </div>
                      <ul className="grid grid-cols-1 gap-2 lg:grid-cols-2">
                        {list.map((tool) => (
                          <li
                            key={`${tool.nodeAlias}__${tool.toolName}`}
                            className="flex items-start justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2 transition-colors hover:border-slate-700"
                          >
                            <div className="min-w-0">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <ToolBadge
                                  name={tool.toolName}
                                  prefix={`${tool.nodeAlias}__`}
                                  permission={tool.permission}
                                />
                                <span className="rounded border border-slate-700 px-1.5 py-0.5 font-mono text-[10px] uppercase text-slate-400">
                                  {tool.permission}
                                </span>
                              </div>
                              <p className="mt-1.5 break-words text-xs leading-relaxed text-slate-400">
                                {tool.description}
                              </p>
                            </div>
                          </li>
                        ))}
                      </ul>
                    </div>
                  ))}
                </div>
              )}
            </Section>
          </div>
        </details>
      ) : null}
      {confirmDialog}
    </div>
  );

  /** 单条任务卡片（待审批任务与全部任务共用）。 */
  function renderTask(task: AgentTask) {
    const meta = TASK_STATE_META[task.state];
    const active = ['queued', 'awaiting_approval', 'running'].includes(task.state);
    return (
      <li key={task.id} className="rounded-lg border border-slate-800 bg-slate-950/40 px-3 py-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <span className={`rounded border px-1.5 py-0.5 text-[10px] ${meta.className}`}>{ta(meta.labelKey)}</span>
          <span className="text-xs text-slate-200">{task.targetAlias}</span>
          <span className="font-mono text-[11px] text-cyan-200">{task.tool}</span>
          <span className="rounded border border-slate-700 px-1 py-0.5 text-[10px] text-slate-500">
            {PERMISSION_LABEL_KEY[task.permission] ? ta(PERMISSION_LABEL_KEY[task.permission]) : task.permission}
          </span>
          {task.attempts > 0 ? (
            <span className="text-[10px] text-slate-600">{ta('agentHub.taskRow.attempts', { count: task.attempts })}</span>
          ) : null}
          <span className="ml-auto font-mono text-[10px] text-slate-600">{task.id}</span>
        </div>
        <p className="mt-1 text-[10px] leading-relaxed text-slate-500">
          {ta('agentHub.taskRow.argsPrefix')}<span className="font-mono">{task.argsSummary}</span>{ta('agentHub.taskRow.timeoutSuffix', { ms: task.timeoutMs })}
        </p>
        {task.resultSummary ? (
          <p className="mt-1 break-words rounded border border-emerald-500/20 bg-emerald-500/5 px-2 py-1 text-[10px] text-emerald-200/80">
            {ta('agentHub.taskRow.outputPrefix', { summary: task.resultSummary })}
          </p>
        ) : null}
        {task.error ? (
          <p className="mt-1 break-words rounded border border-rose-500/20 bg-rose-500/5 px-2 py-1 text-[10px] text-rose-200/80">
            {ta('agentHub.taskRow.errorPrefix', { error: task.error })}
          </p>
        ) : null}
        {active ? (
          <div className="mt-2 flex flex-wrap gap-2">
            {task.state === 'awaiting_approval' ? (
              <>
                <button
                  type="button"
                  onClick={() => void handleTaskAction(task, 'approve')}
                  disabled={!canAct || taskBusy !== null}
                  className="console-button console-primary"
                >
                  <CheckCircle2 aria-hidden="true" className="h-3.5 w-3.5" /> {ta('common.approve')}
                </button>
                <button
                  type="button"
                  onClick={() => void handleTaskAction(task, 'deny')}
                  disabled={!canAct || taskBusy !== null}
                  className="console-button"
                >
                  <Ban aria-hidden="true" className="h-3.5 w-3.5" /> {ta('common.deny')}
                </button>
              </>
            ) : null}
            <button
              type="button"
              onClick={() => void handleTaskAction(task, 'cancel')}
              disabled={!canAct || taskBusy !== null}
              className="console-button"
            >
              <XCircle aria-hidden="true" className="h-3.5 w-3.5" /> {ta('common.cancel')}
            </button>
          </div>
        ) : (
          <p className="mt-1 flex items-center gap-1 text-[10px] text-slate-600">
            <Clock3 aria-hidden="true" className="h-3 w-3" />
            {task.finishedAtMs ? ta('agentHub.taskRow.finishedAt', { time: fmtTime(task.finishedAtMs, { hour12: false }) }) : '—'}
          </p>
        )}
      </li>
    );
  }
}

/** 概览统计块。 */
function Stat({ label, value, hint }: { label: string; value: string; hint?: string }) {
  return (
    <div className="rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2.5">
      <div className="text-[10px] uppercase tracking-wider text-slate-500">{label}</div>
      <div className="mt-1 font-mono text-sm text-slate-200">{value}</div>
      {hint ? <div className="mt-0.5 text-[10px] text-slate-600">{hint}</div> : null}
    </div>
  );
}

/** 策略数字输入：输入过程中允许暂时为空，失焦时按上下限与步长归一。 */
function PolicyNumber({
  label,
  hint,
  value,
  min,
  max,
  step = 1,
  onChange,
}: {
  label: string;
  hint: string;
  value: number;
  min: number;
  max: number;
  step?: number;
  onChange: (value: number) => void;
}) {
  const [text, setText] = useState(String(value));
  useEffect(() => {
    setText(String(value));
  }, [value]);

  const commit = () => {
    const parsed = Number(text);
    if (!Number.isFinite(parsed) || text.trim() === '') {
      setText(String(value));
      return;
    }
    const clamped = Math.min(max, Math.max(min, parsed));
    const snapped = step > 1 ? Math.round(clamped / step) * step : Math.round(clamped);
    const next = Math.min(max, Math.max(min, snapped));
    setText(String(next));
    onChange(next);
  };

  return (
    <label className="block">
      <span className="text-[11px] text-slate-400">{label}</span>
      <input
        type="number"
        min={min}
        max={max}
        step={step}
        value={text}
        onChange={(e) => setText(e.target.value)}
        onBlur={commit}
        onKeyDown={(e) => { if (e.key === 'Enter') commit(); }}
        className="mt-1 w-full rounded border border-slate-700 bg-slate-900 px-2 py-1.5 font-mono text-xs text-slate-200"
      />
      <span className="mt-1 block text-[10px] text-slate-500">{hint}</span>
    </label>
  );
}

/** 策略工具列表（一行一个）。 */
function PolicyList({
  label,
  hint,
  value,
  onChange,
}: {
  label: string;
  hint: string;
  value: string[];
  onChange: (value: string[]) => void;
}) {
  return (
    <label className="block">
      <span className="text-[11px] text-slate-400">{label}</span>
      <textarea
        value={value.join('\n')}
        onChange={(e) =>
          onChange(
            e.target.value
              .split('\n')
              .map((line) => line.trim())
              .filter(Boolean),
          )
        }
        rows={3}
        className="mt-1 w-full rounded border border-slate-700 bg-slate-900 px-2 py-1.5 font-mono text-xs text-slate-200"
      />
      <span className="mt-1 block text-[10px] text-slate-500">{hint}</span>
    </label>
  );
}