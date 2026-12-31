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

import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import {
  AlertOctagon,
  ArrowRight,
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
import {
  buildRemoteWorkspaceHash,
  isActiveSessionState,
  listHarnesses,
  listHostSessions,
  listRemotePeers,
  sessionAction,
  actRemoteSession,
} from '../api/remoteAgent';
import {
  actOnAgentTask,
  createAgentTask,
  fetchAgentInventory,
  fetchAgentTasks,
  fetchAgentTools,
  fetchMcpClients,
  fetchMcpConfig,
  fetchSandbox,
  fuseAgentTasks,
  saveAgentPolicy,
  saveSandbox,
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
  CopyButton,
  EventStream,
  SearchInput,
  Section,
  StateBanner,
  ToolBadge,
  useConfirm,
} from '../components';
import {
  AgentCallTimelineCard,
  AgentHealthCard,
  AgentStatsCard,
  McpClientDiscoveryCard,
  McpClientsCard,
} from '../components/AgentOpsCards';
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
function DeviceCard({ device }: { device: AgentDevice }) {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const label = device.alias || `node-${device.nodeId.slice(0, 8)}`;
  const tools = device.tools ?? [];
  const targetParam = encodeURIComponent(device.nodeId);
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
        <ul className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
          {tools.map((tool) => (
            <li
              key={`${device.nodeId}:${tool.name}`}
              className="flex items-start justify-between gap-2 rounded-lg border border-slate-800 bg-slate-900/40 px-2.5 py-1.5"
            >
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-1">
                  <span className="font-mono text-[11px] text-slate-200">{tool.name}</span>
                  <span className="rounded border border-slate-700 px-1 text-[10px] text-slate-400">
                    {PERMISSION_LABEL_KEY[tool.permission] ? ta(PERMISSION_LABEL_KEY[tool.permission]) : tool.permission}
                  </span>
                  {tool.requiresApproval ? <span className="text-[10px] text-amber-300">{ta('agentHub.device.approvalTag')}</span> : null}
                </div>
                {tool.description ? <p className="mt-0.5 text-[10px] leading-relaxed text-slate-500">{tool.description}</p> : null}
              </div>
              <a
                href={`#agents-tasks&targetNodeId=${targetParam}&tool=${encodeURIComponent(tool.name)}`}
                className="shrink-0 rounded border border-cyan-500/40 px-1.5 py-0.5 text-[10px] text-cyan-200 hover:bg-cyan-500/10"
              >
                {ta('agentHub.device.testCall')}
              </a>
            </li>
          ))}
        </ul>
      ) : null}

      {(device.remoteSessions ?? []).length > 0 ? (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800/80 bg-slate-900/30 px-2.5 py-2 text-[11px]">
          <span className="text-slate-400">
            {ta('agentHub.device.sessionsHeading')} ·{' '}
            {(device.remoteSessions ?? []).filter((s) => s.attachable).length}
            {locale === 'zh-CN' ? ' 个可附着会话' : ' attachable sessions'}
          </span>
          <a href={buildRemoteWorkspaceHash(device.nodeId)} className="console-link text-[11px]">
            {locale === 'zh-CN' ? '去远程工作台接管 →' : 'Open in Remote Workspace →'}
          </a>
        </div>
      ) : null}

      <div className="mt-auto flex flex-wrap gap-2 border-t border-slate-800/80 pt-3">
        {device.callable ? (
          <a
            href={`#agents-tasks&targetNodeId=${targetParam}`}
            className="console-button console-primary"
          >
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

/** 读取 #agents-tasks / #agents-diagnose 深链中的预选与抽屉参数。 */
function readAgentHashState(): {
  targetNodeId: string;
  tool: string;
  drawer: string;
  policyHash: boolean;
} {
  if (typeof location === 'undefined') return { targetNodeId: '', tool: '', drawer: '', policyHash: false };
  const [rawKey, ...rest] = location.hash.replace(/^#/, '').split('&');
  const key = (rawKey ?? '').trim().toLowerCase();
  const params = new URLSearchParams(rest.join('&'));
  return {
    targetNodeId: params.get('targetNodeId')?.trim() ?? params.get('target')?.trim() ?? '',
    tool: params.get('tool')?.trim() ?? '',
    drawer: params.get('drawer')?.trim().toLowerCase() ?? '',
    policyHash: key === 'agents-policy' || key === 'agent-policy',
  };
}

const BUILTIN_TOOL_RISK: { name: string; risk: 'read' | 'write' | 'execute'; descriptionKey: AgentsMessageKey }[] = [
  { name: 'fs_read', risk: 'read', descriptionKey: 'agentHub.exposure.builtinRead' },
  { name: 'fs_search', risk: 'read', descriptionKey: 'agentHub.exposure.builtinRead' },
  { name: 'fs_write', risk: 'write', descriptionKey: 'agentHub.exposure.builtinWrite' },
  { name: 'shell_exec', risk: 'execute', descriptionKey: 'agentHub.exposure.builtinExecute' },
];

function riskOfTool(name: string): 'read' | 'write' | 'execute' {
  const lower = name.toLowerCase();
  if (/(read|search|list|stat|find|grep)/.test(lower)) return 'read';
  if (/(exec|shell|cmd|run|terminal)/.test(lower)) return 'execute';
  return 'write';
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
  const mcpClientsQuery = useApi(() => fetchMcpClients());
  const [fusing, setFusing] = useState(false);
  const [fuseResult, setFuseResult] = useState<string | null>(null);
  const [fuseSessions, setFuseSessions] = useState<{ key: string; scope: 'local' | 'remote'; peer: string; id: string; label: string }[]>([]);
  const [sessionBusy, setSessionBusy] = useState<string | null>(null);
  const [policyEdit, setPolicyDraft] = useState<AgentPolicy | null>(null);
  const [policyBusy, setPolicyBusy] = useState(false);
  const [policyNotice, setPolicyNotice] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);
  const [outboundOpen, setOutboundOpen] = useState(() => {
    const h = readAgentHashState();
    return h.policyHash || h.drawer === 'outbound';
  });
  const [taskBusy, setTaskBusy] = useState<string | null>(null);
  const [taskNotice, setTaskNotice] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);
  const [taskTarget, setTaskTarget] = useState('');
  const [taskTool, setTaskTool] = useState('');
  const [taskArgs, setTaskArgs] = useState('{}');
  const [taskTimeout, setTaskTimeout] = useState('');
  const [showTaskAdvanced, setShowTaskAdvanced] = useState(false);
  const [showTaskJson, setShowTaskJson] = useState(false);
  const [clientId, setClientId] = useState<McpClient>(CLIENTS[0].id);
  const [exposeDraft, setExposeDraft] = useState<boolean | null>(null);
  const [exposeSaving, setExposeSaving] = useState(false);
  const [exposeNotice, setExposeNotice] = useState<string | null>(null);
  const [exposeMismatch, setExposeMismatch] = useState(false);
  const [hash, setHash] = useState(() => (typeof location === 'undefined' ? '' : location.hash));
  const refreshingTasksRef = useRef(tasksQuery.refreshing);
  refreshingTasksRef.current = tasksQuery.refreshing;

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
  const selectedDevice = inventory?.devices.find((d) => d.nodeId === taskTarget || (d.alias ?? '') === taskTarget);
  const selectedFederatedTool = tools.find((t) => {
    if (t.toolName !== taskTool) return false;
    const toolNodeId = (t as FederatedTool & { nodeId?: string }).nodeId;
    if (toolNodeId && selectedDevice?.nodeId) return toolNodeId === selectedDevice.nodeId;
    return t.nodeAlias === (selectedDevice?.alias ?? selectedDevice?.nodeId);
  });
  const schemaProps = Object.entries(selectedFederatedTool?.inputSchema?.properties ?? {});
  const requiredFields = new Set(selectedFederatedTool?.inputSchema?.required ?? []);
  const schemaAvailable = schemaProps.length > 0;
  const parsedTaskArgs = useMemo((): Record<string, unknown> => {
    try {
      const parsed = JSON.parse(taskArgs || '{}');
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
        ? (parsed as Record<string, unknown>)
        : {};
    } catch {
      return {};
    }
  }, [taskArgs]);
  const sharedHarnessCount = harnessQuery.data?.harnesses.filter(
    (h) => h.enabled && h.allowed && h.shareScope === 'mesh_shared',
  ).length ?? 0;
  const installedHarnessCount = harnessQuery.data?.harnesses.filter(
    (h) => h.kind === 'external_web' || h.scan?.installed,
  ).length ?? 0;
  const hubHarnessChecked = !harnessQuery.loading && !harnessQuery.error && harnessQuery.data != null;
  const sandboxChecked = !sandboxQuery.loading && !sandboxQuery.error && sandboxQuery.data != null;
  const advertisedToolCount = sandboxQuery.data?.advertisedTools?.length ?? 0;
  const mcpClients = mcpClientsQuery.error ? null : mcpClientsQuery.data;
  const connectedMcpCount = mcpClients?.clients.length ?? 0;
  const selfAlias = inventory?.selfAlias ?? sandboxQuery.data?.selfAlias ?? '';
  const advertisedTools = sandboxQuery.data?.advertisedTools ?? [];
  const localPluginTools = advertisedTools.filter(
    (name) => !BUILTIN_TOOL_RISK.some((item) => item.name === name),
  );
  const builtinExposed = advertisedTools.some((name) => BUILTIN_TOOL_RISK.some((item) => item.name === name));
  const effectiveExpose = exposeDraft ?? builtinExposed;
  const canEditSandbox =
    caps.canWrite('sandbox.policy') && !!sandboxQuery.data && !sandboxQuery.error && !exposeSaving && !sandboxQuery.refreshing;

  useEffect(() => {
    const onHashChange = () => setHash(location.hash);
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  useEffect(() => {
    setExposeDraft(null);
  }, [sandboxQuery.data]);

  // 有排队/执行中任务且在任务页或出站抽屉打开时，每 4s 补一次轮询（WS 断开也能看到终态）。
  useEffect(() => {
    if (activeTasks.length === 0 || (tab !== 'tasks' && !outboundOpen)) return;
    const timer = window.setInterval(() => {
      if (typeof document !== 'undefined' && document.visibilityState !== 'visible') return;
      if (refreshingTasksRef.current) return;
      tasksQuery.reload();
    }, 4000);
    return () => window.clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeTasks.length, tab, outboundOpen]);

  // Phase 6：WS 事件到达时自动刷新任务/设备/客户端状态，减少盲等和轮询。
  const wsTick = `${socket.agentCalls[0]?.atMs ?? ''}|${socket.approvals[0]?.atMs ?? ''}|${socket.peerStates.map((p) => `${p.nodeId}:${p.up}`).join(',')}`;
  const lastWsTickRef = useRef(wsTick);
  useEffect(() => {
    if (lastWsTickRef.current === wsTick) return;
    lastWsTickRef.current = wsTick;
    tasksQuery.reload();
    inventoryQuery.reload();
    mcpClientsQuery.reload();
  }, [wsTick]);

  // 进入 #agents-tasks 后消费深链预选（targetNodeId / tool）与 #agents-policy 抽屉标志。
  // 按 hash 字符串去重：同一次深链只应用一次，后续 inventory 轮询不会覆盖用户手动改选。
  const lastPresetHashRef = useRef<string | null>(null);
  const lastDrawerHashRef = useRef<string | null>(null);
  useEffect(() => {
    const parsed = readAgentHashState();
    if ((parsed.policyHash || parsed.drawer === 'outbound') && lastDrawerHashRef.current !== hash) {
      lastDrawerHashRef.current = hash;
      setOutboundOpen(true);
    }
    if (tab !== 'tasks' || (!parsed.targetNodeId && !parsed.tool)) return;
    if (!inventory || lastPresetHashRef.current === hash) return;
    lastPresetHashRef.current = hash;
    const device = inventory.devices.find(
      (d) => d.nodeId === parsed.targetNodeId || (d.alias ?? '') === parsed.targetNodeId,
    );
    if (device && device.callable) {
      setTaskTarget(device.nodeId);
      const tool = parsed.tool && device.tools.some((item) => item.name === parsed.tool)
        ? parsed.tool
        : (device.tools[0]?.name ?? '');
      setTaskTool(tool);
      setTaskArgs('{}');
    }
  }, [hash, inventory, tab]);

  // 目标设备被移除 / 离线后，清掉失效选择，避免提交时才报错。
  useEffect(() => {
    if (!inventory || !taskTarget) return;
    const device = inventory.devices.find((d) => d.nodeId === taskTarget || (d.alias ?? '') === taskTarget);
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
    const device = inventory?.devices.find((d) => d.nodeId === next || (d.alias ?? '') === next);
    setTaskTarget(device?.nodeId ?? next);
    setTaskTool(device?.tools[0]?.name ?? '');
  }

  const reloadAll = () => {
    inventoryQuery.reload();
    tasksQuery.reload();
    toolsQuery.reload();
    sandboxQuery.reload();
    harnessQuery.reload();
    mcpClientsQuery.reload();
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
    setPolicyNotice({ kind: 'ok', text: ta('agentHub.policy.presetApplied') });
  }

  async function handleSavePolicy() {
    if (!policyEdit || !canEdit) return;
    if (!(await confirm({ title: ta('agentHub.policy.confirmTitle'), message: ta('agentHub.policy.confirmMessage'), confirmText: ta('agentHub.policy.confirmText') }))) return;
    setPolicyBusy(true);
    setPolicyNotice(null);
    try {
      await saveAgentPolicy(policyEdit);
      setPolicyDraft(null);
      setPolicyNotice({ kind: 'ok', text: ta('agentHub.policy.saved') });
      inventoryQuery.reload();
    } catch (err) {
      setPolicyNotice({ kind: 'err', text: ta('agentHub.policy.saveFailed', { error: err instanceof Error ? err.message : String(err) }) });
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
      setTaskNotice({ kind: 'err', text: ta('agentHub.task.invalidJson') });
      return;
    }
    if (!parsedArgs || typeof parsedArgs !== 'object' || Array.isArray(parsedArgs)) {
      setTaskNotice({ kind: 'err', text: ta('agentHub.task.argsNotObject') });
      return;
    }
    const argsObject = parsedArgs as Record<string, unknown>;
    if (selectedFederatedTool?.inputSchema) {
      for (const field of requiredFields) {
        const value = argsObject[field];
        if (value === undefined || value === null || value === '') {
          setTaskNotice({ kind: 'err', text: ta('agentHub.task.requiredField', { field }) });
          return;
        }
      }
      for (const [field, schema] of schemaProps) {
        const value = argsObject[field];
        if (value === undefined || value === null || value === '') continue;
        if (schema.enum?.length && !schema.enum.some((item) => item === value)) {
          setTaskNotice({ kind: 'err', text: locale === 'zh-CN' ? `参数 ${field} 必须是可选枚举值之一：${schema.enum.join(' / ')}` : `Parameter ${field} must be one of: ${schema.enum.join(' / ')}` });
          return;
        }
        if ((schema.type === 'integer' || schema.type === 'number') && (typeof value !== 'number' || Number.isNaN(value))) {
          setTaskNotice({ kind: 'err', text: ta('agentHub.task.invalidNumber', { field }) });
          return;
        }
        if (schema.type === 'integer' && typeof value === 'number' && !Number.isInteger(value)) {
          setTaskNotice({ kind: 'err', text: ta('agentHub.task.invalidInteger', { field }) });
          return;
        }
        if (schema.type === 'boolean' && typeof value !== 'boolean') {
          setTaskNotice({ kind: 'err', text: ta('agentHub.task.invalidBoolean', { field }) });
          return;
        }
        if (schema.type === 'string' && typeof value !== 'string') {
          setTaskNotice({ kind: 'err', text: ta('agentHub.task.invalidString', { field }) });
          return;
        }
      }
    }
    let timeoutMs: number | undefined;
    if (taskTimeout.trim()) {
      timeoutMs = Number(taskTimeout);
      if (!Number.isFinite(timeoutMs) || !Number.isInteger(timeoutMs) || timeoutMs < 1000) {
        setTaskNotice({ kind: 'err', text: ta('agentHub.task.invalidTimeout') });
        return;
      }
    }
    const selectedToolInfo = selectedDevice?.tools.find((tool) => tool.name === taskTool);
    const isHighRisk = selectedToolInfo ? selectedToolInfo.permission !== 'read' || selectedToolInfo.requiresApproval : true;
    if (isHighRisk) {
      const targetLabel = selectedDevice ? (selectedDevice.alias ?? selectedDevice.nodeId) : taskTarget;
      const ok = await confirm({
        title: locale === 'zh-CN' ? '确认发起高风险 / 非只读远程调用' : 'Confirm non-read-only remote task',
        message: locale === 'zh-CN'
          ? `即将在 ${targetLabel}（${selectedDevice?.nodeId ?? taskTarget}）执行工具 ${taskTool}（权限：${selectedToolInfo?.permission ?? 'unknown'}）。`
          : `Run tool ${taskTool} (permission: ${selectedToolInfo?.permission ?? 'unknown'}) on ${targetLabel} (${selectedDevice?.nodeId ?? taskTarget}).`,
        detail: `${locale === 'zh-CN' ? '参数' : 'Args'}: ${JSON.stringify(argsObject).slice(0, 200)}\n${locale === 'zh-CN' ? '超时' : 'Timeout'}: ${timeoutMs ?? 'default'} ms`,
        confirmText: locale === 'zh-CN' ? '确认发起' : 'Run task',
        tone: 'danger',
      });
      if (!ok) return;
    }
    setTaskBusy('create');
    setTaskNotice(null);
    try {
      const task = await createAgentTask({
        target: selectedDevice?.nodeId ?? taskTarget,
        tool: taskTool,
        arguments: argsObject,
        ...(timeoutMs !== undefined ? { timeoutMs } : {}),
      });
      setTaskNotice({
        kind: 'ok',
        text: task.state === 'awaiting_approval'
          ? ta('agentHub.task.createdAwaiting', {
              id: task.id,
              permission: PERMISSION_LABEL_KEY[task.permission] ? ta(PERMISSION_LABEL_KEY[task.permission]) : task.permission,
            })
          : ta('agentHub.task.created', { id: task.id, state: ta(TASK_STATE_META[task.state].labelKey) }),
      });
      tasksQuery.reload();
      inventoryQuery.reload();
      setTaskArgs('{}');
      setTaskTimeout('');
    } catch (err) {
      setTaskNotice({ kind: 'err', text: ta('agentHub.task.createFailed', { error: err instanceof Error ? err.message : String(err) }) });
    } finally {
      setTaskBusy(null);
    }
  }

  function updateSchemaField(field: string, rawValue: string, checked?: boolean) {
    const next = { ...parsedTaskArgs };
    if (checked !== undefined) {
      next[field] = checked;
    } else if (rawValue === '') {
      delete next[field];
    } else {
      const schema = schemaProps.find(([name]) => name === field)?.[1];
      const enumMatch = schema?.enum?.find((item) => String(item) === rawValue);
      if (enumMatch !== undefined) {
        next[field] = enumMatch;
      } else if (schema?.type === 'integer' || schema?.type === 'number') {
        const num = Number(rawValue);
        next[field] = Number.isNaN(num) ? rawValue : num;
      } else if (schema?.type === 'boolean') {
        next[field] = rawValue === 'true';
      } else {
        next[field] = rawValue;
      }
    }
    setTaskArgs(JSON.stringify(next, null, 2));
  }

  async function handleFuse() {
    if (!canFuse) return;
    if (!(await confirm({
      title: ta('agentHub.fuse.confirmTitle'),
      message: ta('agentHub.fuse.confirmMessage'),
      confirmText: ta('agentHub.fuse.confirmText'),
      tone: 'danger',
    }))) return;
    setFusing(true);
    setFuseResult(null);
    setFuseSessions([]);
    try {
      const result = await fuseAgentTasks();
      setFuseResult(ta('agentHub.fuse.done', {
        count: result.aborted,
        mcpCount: result.mcpCallsAborted ?? 0,
      }));
      tasksQuery.reload();
      inventoryQuery.reload();
      void loadFuseSessions();
    } catch (err) {
      setFuseResult(ta('agentHub.fuse.failed', { error: err instanceof Error ? err.message : String(err) }));
    } finally {
      setFusing(false);
    }
  }

  async function loadFuseSessions() {
    const list: { key: string; scope: 'local' | 'remote'; peer: string; id: string; label: string }[] = [];
    try {
      const local = await listHostSessions();
      for (const s of local.sessions ?? []) {
        if (isActiveSessionState(s.state)) {
          list.push({ key: `local:${s.id}`, scope: 'local', peer: 'local', id: s.id, label: `${s.provider} · ${s.id.slice(0, 8)}` });
        }
      }
    } catch {
      /* 另一端失败不影响本端列表 */
    }
    try {
      const peers = await listRemotePeers();
      for (const peer of peers) {
        for (const s of peer.sessions ?? []) {
          if (isActiveSessionState(s.state)) {
            list.push({
              key: `remote:${peer.nodeId}:${s.id}`,
              scope: 'remote',
              peer: peer.nodeId,
              id: s.id,
              label: `${peer.alias || peer.nodeId.slice(0, 8)} · ${s.provider} · ${s.id.slice(0, 8)}`,
            });
          }
        }
      }
    } catch {
      /* ignore */
    }
    setFuseSessions(list);
  }

  async function terminateFuseSession(item: { key: string; scope: 'local' | 'remote'; peer: string; id: string; label: string }) {
    if (!(await confirm({
      title: ta('agentHub.fuse.terminateSessionTitle', { label: item.label }),
      message: ta('agentHub.fuse.terminateSessionMessage'),
      confirmText: ta('agentHub.fuse.terminateSessionConfirm'),
      tone: 'danger',
    }))) return;
    setSessionBusy(item.key);
    try {
      if (item.scope === 'local') await sessionAction(item.id, 'terminate');
      else await actRemoteSession(item.peer, item.id, 'terminate');
      setFuseSessions((prev) => prev.filter((s) => s.key !== item.key));
      setFuseResult(ta('agentHub.fuse.sessionTerminated', { label: item.label }));
      tasksQuery.reload();
    } catch (err) {
      setFuseResult(ta('agentHub.fuse.failed', { error: err instanceof Error ? err.message : String(err) }));
    } finally {
      setSessionBusy(null);
    }
  }

  async function handleToggleExposure(next: boolean) {
    const data = sandboxQuery.data;
    if (!data || !canEditSandbox) return;
    if (!(await confirm({
      title: ta('agentHub.exposure.confirmTitle'),
      message: ta(next ? 'agentHub.exposure.confirmEnable' : 'agentHub.exposure.confirmDisable'),
      confirmText: ta('agentHub.exposure.confirmText'),
      tone: next ? 'primary' : 'danger',
    }))) return;
    setExposeSaving(true);
    setExposeNotice(null);
    setExposeMismatch(false);
    try {
      const saved = await saveSandbox({
        allowedDirs: data.allowedDirs,
        blockedCommands: data.blockedCommands,
        commandReadOnly: data.commandReadOnly ?? null,
        commandAllowList: data.commandAllowList ?? null,
        allowedCallers: data.allowedCallers ?? null,
        advertiseBuiltinTools: next,
      });
      const savedTools = saved.advertisedTools ?? [];
      const actualOn = savedTools.some((name) => BUILTIN_TOOL_RISK.some((item) => item.name === name));
      setExposeDraft(actualOn);
      if (actualOn === next) {
        setExposeNotice(ta(next ? 'agentHub.exposure.enabled' : 'agentHub.exposure.disabled'));
      } else {
        setExposeMismatch(true);
        setExposeNotice(
          locale === 'zh-CN'
            ? `已提交保存，但后端回读的实际宣告工具（${savedTools.join(', ') || '无'}）仍包含内置工具，开关未按预期关闭（若当前后端在 advertiseBuiltinTools=false 时回退自动宣告，则无法仅靠该开关清空内置四件套）。界面已按后端真实返回状态显示。`
            : `Saved, but backend returned advertisedTools=[${savedTools.join(', ') || 'none'}], which still exposes built-in tools. Switch state reflects actual backend state.`,
        );
      }
      sandboxQuery.reload();
      toolsQuery.reload();
    } catch (err) {
      setExposeMismatch(true);
      setExposeNotice(ta('agentHub.exposure.failed', { error: err instanceof Error ? err.message : String(err) }));
    } finally {
      setExposeSaving(false);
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
      setTaskNotice({ kind: 'ok', text: ta('agentHub.task.updated', { id: updated.id, state: ta(TASK_STATE_META[updated.state].labelKey) }) });
      tasksQuery.reload();
      inventoryQuery.reload();
    } catch (err) {
      setTaskNotice({ kind: 'err', text: ta('agentHub.task.actionFailed', { error: err instanceof Error ? err.message : String(err) }) });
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
  const runningCount = runningTasks.length;

  /** 开始使用页的第一步状态（本机智能体能否被其他设备发现并授权调用）。 */
  const incomingStatus = (() => {
    if (!hubHarnessChecked && !sandboxChecked) {
      return { tone: 'muted' as const, text: ta('agentHub.status.checkingIncoming') };
    }
    if (harnessQuery.error || sandboxQuery.error) {
      return { tone: 'warn' as const, text: ta('agentHub.status.partialError') };
    }
    if (sharedHarnessCount === 0 && advertisedToolCount === 0) {
      return {
        tone: installedHarnessCount > 0 ? ('warn' as const) : ('muted' as const),
        text: installedHarnessCount > 0
          ? ta('agentHub.status.installedUnshared', { count: installedHarnessCount })
          : ta('agentHub.status.noneInstalled'),
      };
    }
    if (advertisedToolCount === 0) {
      return {
        tone: 'warn' as const,
        text: ta('agentHub.status.sharedNoExposed', { count: sharedHarnessCount }),
      };
    }
    return {
      tone: 'ok' as const,
      text: ta('agentHub.status.exposureReady', {
        harnesses: sharedHarnessCount,
        tools: advertisedToolCount,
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
              <a href="#security-approvals" className="console-button">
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
                <a href="#security-access" className="console-button">
                  <Users aria-hidden="true" className="h-3.5 w-3.5" />
                  {ta('agentHub.tools.step1Callers')}
                </a>
              </SetupStep>
              <SetupStep
                index={2}
                title={ta('agentHub.tools.step2Title')}
                description={ta('agentHub.tools.step2Desc')}
                status={
                  mcpClientsQuery.loading && !mcpClients
                    ? ta('agentHub.status.mcpChecking')
                    : mcpClientsQuery.error
                      ? ta('agentHub.status.partialError')
                      : connectedMcpCount > 0
                        ? ta('agentHub.status.mcpConnected', { count: connectedMcpCount })
                        : ta('agentHub.status.mcpNone')
                }
                tone={
                  mcpClientsQuery.loading && !mcpClients
                    ? 'muted'
                    : mcpClientsQuery.error
                      ? 'warn'
                      : connectedMcpCount > 0
                        ? 'ok'
                        : 'warn'
                }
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

          {/* Phase 6：本机工具暴露面板（原 security-sandbox 的 advertiseBuiltinTools 归位）。 */}
          <Section
            id="agent-tool-exposure"
            title={ta('agentHub.exposure.title')}
            description={ta('agentHub.exposure.desc', { alias: selfAlias || '—' })}
            icon={<Shield className="h-4 w-4" />}
            actions={
              <span className="rounded-md border border-slate-700 bg-slate-900 px-2 py-1 font-mono text-[11px] text-slate-400">
                {ta('agentHub.exposure.currentCount', { count: advertisedToolCount })}
              </span>
            }
          >
            {sandboxQuery.error ? (
              <StateBanner kind="error" message={ta('agentHub.exposure.loadFailed')} detail={sandboxQuery.error} onRetry={sandboxQuery.reload} />
            ) : (
              <>
                <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2.5">
                  <div className="min-w-0">
                    <p className="text-xs font-medium text-slate-200">{ta('agentHub.exposure.builtinTitle')}</p>
                    <p className="mt-0.5 text-[11px] leading-relaxed text-slate-500">{ta('agentHub.exposure.builtinHint')}</p>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className={`text-[11px] ${(exposeDraft ?? sandboxQuery.data?.capabilitiesExplicit) ? 'text-emerald-300' : 'text-slate-400'}`}>
                      {(exposeDraft ?? sandboxQuery.data?.capabilitiesExplicit)
                        ? ta('agentHub.exposure.statusOn')
                        : ta('agentHub.exposure.statusOff')}
                    </span>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={effectiveExpose}
                      aria-label={ta('agentHub.exposure.builtinTitle')}
                      disabled={!canEditSandbox}
                      onClick={() => void handleToggleExposure(!effectiveExpose)}
                      className={`relative inline-flex h-6 w-11 items-center rounded-full border transition-colors disabled:opacity-50 ${
                        effectiveExpose
                          ? 'border-emerald-500/50 bg-emerald-500/30'
                          : 'border-slate-700 bg-slate-800'
                      }`}
                    >
                      <span
                        className={`inline-block h-4 w-4 rounded-full bg-white transition-transform ${
                          effectiveExpose ? 'translate-x-[22px]' : 'translate-x-1'
                        }`}
                      />
                    </button>
                  </div>
                </div>
                <p className="mt-1.5 text-[10px] text-slate-500">
                  {locale === 'zh-CN'
                    ? '状态按后端实际宣告的 advertisedTools 是否包含内置四件套判定（而非仅看是否显式配置过）。'
                    : 'Switch state is derived from actual advertisedTools containing built-in tools.'}
                </p>
                {exposeNotice ? (
                  <p
                    role={exposeMismatch ? 'alert' : 'status'}
                    className={`mt-2 rounded-md border px-3 py-2 text-[11px] ${
                      exposeMismatch
                        ? 'border-amber-500/40 bg-amber-500/10 text-amber-100'
                        : 'border-cyan-500/30 bg-cyan-500/5 text-cyan-100'
                    }`}
                  >
                    {exposeNotice}
                  </p>
                ) : null}
                <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4">
                  {BUILTIN_TOOL_RISK.map((item) => (
                    <div key={item.name} className="rounded-lg border border-slate-800 bg-slate-900/40 px-3 py-2">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-[11px] text-slate-200">{item.name}</span>
                        <span className={`rounded border px-1.5 py-0.5 text-[10px] ${
                          item.risk === 'read'
                            ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200'
                            : item.risk === 'write'
                              ? 'border-amber-500/40 bg-amber-500/10 text-amber-200'
                              : 'border-rose-500/40 bg-rose-500/10 text-rose-200'
                        }`}>
                          {ta(`agentHub.exposure.risk.${item.risk}` as AgentsMessageKey)}
                        </span>
                      </div>
                      <p className="mt-1 text-[10px] leading-relaxed text-slate-500">{ta(item.descriptionKey)}</p>
                    </div>
                  ))}
                </div>
                {localPluginTools.length > 0 ? (
                  <div className="mt-3">
                    <p className="mb-1.5 text-[11px] font-medium text-slate-400">{ta('agentHub.exposure.pluginHeading')}</p>
                    <div className="flex flex-wrap gap-1.5">
                      {localPluginTools.map((name) => {
                        const risk = riskOfTool(name);
                        return (
                          <span key={name} className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2 py-1 font-mono text-[10px] text-slate-300">
                            {name}
                            <span className={risk === 'read' ? 'text-emerald-300' : risk === 'write' ? 'text-amber-300' : 'text-rose-300'}>
                              {ta(`agentHub.exposure.risk.${risk}` as AgentsMessageKey)}
                            </span>
                          </span>
                        );
                      })}
                    </div>
                  </div>
                ) : null}
                <p className="mt-3 text-[11px] leading-relaxed text-slate-500">{ta('agentHub.exposure.note')}</p>
              </>
            )}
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
                  <DeviceCard key={device.nodeId} device={device} />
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
            actions={
              <>
                <button type="button" className="console-button" onClick={() => setOutboundOpen(true)}>
                  <Settings2 aria-hidden="true" className="h-3.5 w-3.5" />
                  {ta('agentHub.outbound.open')}
                </button>
                <button type="button" className="console-button" onClick={tasksQuery.reload}>{ta('agentHub.tasksTab.refresh')}</button>
              </>
            }
          >
            {taskNotice ? (
              <p
                role={taskNotice.kind === 'err' ? 'alert' : 'status'}
                className={`mb-3 rounded-md border px-3 py-2 text-[11px] ${
                  taskNotice.kind === 'err'
                    ? 'border-rose-500/40 bg-rose-500/10 text-rose-200'
                    : 'border-emerald-500/30 bg-emerald-500/5 text-emerald-100'
                }`}
              >
                {taskNotice.text}
              </p>
            ) : null}

            {tasksQuery.error ? (
              <StateBanner
                kind="error"
                message={ta('agentHub.tasksTab.descUnavailable')}
                detail={tasksQuery.error}
                onRetry={tasksQuery.reload}
              />
            ) : !snapshot ? (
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
                        <option key={device.nodeId} value={device.nodeId}>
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
                {schemaAvailable && !showTaskJson ? (
                  <div className="mt-3 rounded-lg border border-slate-800 bg-slate-900/30 p-3">
                    <p className="mb-2 text-[11px] font-medium text-slate-400">{ta('agentHub.tasksTab.schemaFormHeading')}</p>
                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                      {schemaProps.map(([field, fieldSchema]) => {
                        const value = parsedTaskArgs[field];
                        const required = requiredFields.has(field);
                        const type = fieldSchema.type ?? 'string';
                        return (
                          <label key={field} className="block text-xs text-slate-300">
                            <span className="flex items-center gap-1">
                              <span className="font-mono">{field}</span>
                              {required ? <span className="text-rose-300">*</span> : null}
                              <span className="text-[10px] text-slate-500">{type}</span>
                            </span>
                            {fieldSchema.enum?.length ? (
                              <select
                                value={value === undefined ? '' : String(value)}
                                onChange={(e) => updateSchemaField(field, e.target.value)}
                                className="console-input mt-1 w-full"
                              >
                                <option value="">{ta('agentHub.tasksTab.unset')}</option>
                                {fieldSchema.enum.map((item) => (
                                  <option key={String(item)} value={String(item)}>
                                    {String(item)}
                                  </option>
                                ))}
                              </select>
                            ) : type === 'boolean' ? (
                              <select
                                value={value === undefined ? '' : String(value)}
                                onChange={(e) => updateSchemaField(field, e.target.value)}
                                className="console-input mt-1 w-full"
                              >
                                <option value="">{ta('agentHub.tasksTab.unset')}</option>
                                <option value="true">true</option>
                                <option value="false">false</option>
                              </select>
                            ) : (
                              <input
                                type={type === 'integer' || type === 'number' ? 'number' : 'text'}
                                step={type === 'integer' ? 1 : undefined}
                                value={value === undefined || typeof value === 'object' ? '' : String(value)}
                                onChange={(e) => updateSchemaField(field, e.target.value)}
                                min={fieldSchema.minimum}
                                max={fieldSchema.maximum}
                                placeholder={fieldSchema.description ?? ''}
                                className="console-input mt-1 w-full font-mono"
                              />
                            )}
                            {fieldSchema.description ? (
                              <span className="mt-1 block text-[10px] leading-relaxed text-slate-500">{fieldSchema.description}</span>
                            ) : null}
                          </label>
                        );
                      })}
                    </div>
                  </div>
                ) : (
                  <label className="mt-3 block text-xs text-slate-300">
                    {ta('agentHub.tasksTab.argsLabel')}
                    <textarea
                      value={taskArgs}
                      onChange={(e) => setTaskArgs(e.target.value)}
                      rows={4}
                      className="console-input mt-1 w-full font-mono"
                      placeholder={ta('agentHub.tasksTab.argsPlaceholder')}
                    />
                  </label>
                )}
                <div className="mt-2 flex flex-wrap items-center gap-3">
                  {schemaAvailable ? (
                    <button
                      type="button"
                      onClick={() => setShowTaskJson((v) => !v)}
                      aria-pressed={showTaskJson}
                      className="text-[11px] text-slate-400 hover:text-slate-200"
                    >
                      {showTaskJson ? ta('agentHub.tasksTab.useSchemaForm') : ta('agentHub.tasksTab.useJsonMode')}
                    </button>
                  ) : null}
                  <button
                    type="button"
                    onClick={() => setShowTaskAdvanced((v) => !v)}
                    aria-expanded={showTaskAdvanced}
                    className="text-[11px] text-slate-400 hover:text-slate-200"
                  >
                    {showTaskAdvanced ? ta('agentHub.tasksTab.hideAdvanced') : ta('agentHub.tasksTab.showAdvanced')}
                  </button>
                </div>
                <div className="mt-2">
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
                      <span className="mt-1 block text-[10px] text-slate-500">{ta('agentHub.tasksTab.timeoutHint')}</span>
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
              <div role="status" className="mb-3 space-y-2 rounded-md border border-rose-500/30 bg-rose-500/5 px-3 py-2 text-xs text-rose-200">
                <p>
                  <AlertOctagon aria-hidden="true" className="mr-1.5 inline h-3.5 w-3.5" />
                  {fuseResult}
                </p>
                {fuseSessions.length > 0 ? (
                  <div className="space-y-1.5 border-t border-rose-500/20 pt-2">
                    <p className="text-[11px] text-slate-400">{ta('agentHub.fuse.sessionsOptional')}</p>
                    <ul className="space-y-1">
                      {fuseSessions.map((item) => (
                        <li key={item.key} className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-mono text-[11px] text-slate-200">{item.label}</span>
                          <button
                            type="button"
                            disabled={sessionBusy !== null}
                            onClick={() => void terminateFuseSession(item)}
                            className="rounded border border-rose-500/40 px-2 py-0.5 text-[11px] text-rose-200 hover:bg-rose-500/10 disabled:opacity-50"
                          >
                            {sessionBusy === item.key ? ta('agentHub.fuse.terminating') : ta('agentHub.fuse.terminateSession')}
                          </button>
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : null}
              </div>
            ) : null}
            <EventStream agentCalls={socket.agentCalls} approvals={socket.approvals} />
          </Section>
        </>
      ) : null}

      {outboundOpen ? (
        <div
          className="fixed inset-0 z-50 flex justify-end bg-black/50"
          role="dialog"
          aria-modal="true"
          aria-label={ta('agentHub.outbound.title')}
          onClick={() => setOutboundOpen(false)}
        >
          <aside
            className="h-full w-full max-w-2xl overflow-y-auto border-l border-slate-800 bg-slate-950 p-4 shadow-2xl"
            onClick={(event) => event.stopPropagation()}
          >
        <Section
          id="agent-policy"
          title={ta('agentHub.outbound.title')}
          description={ta('agentHub.outbound.desc')}
          icon={<Settings2 className="h-4 w-4" />}
          actions={
            <>
              <button
                type="button"
                onClick={handleSavePolicy}
                disabled={!policyEdit || !canEdit}
                className="console-button console-primary"
              >
                <CheckCircle2 aria-hidden="true" className="h-3.5 w-3.5" />
                {policyBusy ? ta('common.saving') : ta('agentHub.policyTab.save')}
              </button>
              <button type="button" className="console-button" onClick={() => setOutboundOpen(false)}>
                {ta('agentHub.outbound.close')}
              </button>
            </>
          }
        >
          <details className="mb-4 rounded-lg border border-amber-500/30 bg-amber-500/5 px-3 py-2 text-[11px] leading-relaxed text-amber-200/90">
            <summary className="cursor-pointer font-medium">{ta('agentHub.policyTab.scopeSummary')}</summary>
            <p className="mt-1.5">
              {ta('agentHub.policyTab.scopeLead')}<strong>{ta('agentHub.policyTab.scopeStrong')}</strong>
            </p>
            <p className="mt-1.5">
              {locale === 'zh-CN'
                ? '下方的并发、每分钟限速、超时、重试、日预算与工具黑白名单只约束在本页创建的调度任务。MCP 客户端（如 Codex、OpenCode）发起的跨机调用不读取上述数值，但会经过本机共享出站保护器（当前保护阈值为系统默认：8 并发 / 120 次每分钟 / 失败熔断）。单次调用是否需要人工审批，由被调方的授权策略与沙箱裁决：'
                : 'Concurrency, per-minute rate, timeout, retries, daily budget, and tool allow/deny lists below only apply to tasks created on this page. MCP client calls do not read these values, but pass through the shared outbound guard (currently using system defaults: 8 concurrent / 120 per min / failure circuit breaker). Per-call approval is decided by the callee policy and sandbox: '}
              <a href="#security-sandbox" className="console-link mx-1">{ta('agentHub.policyTab.scopeSandboxLink')}</a>
              {ta('agentHub.policyTab.scopeAnd')}<a href="#security-approvals" className="console-link mx-1">{ta('agentHub.policyTab.scopeApprovalsLink')}</a>
            </p>
          </details>

          {policyNotice ? (
            <p
              role={policyNotice.kind === 'err' ? 'alert' : 'status'}
              className={`mb-3 rounded-md border px-3 py-2 text-[11px] ${
                policyNotice.kind === 'err'
                  ? 'border-rose-500/40 bg-rose-500/10 text-rose-200'
                  : 'border-emerald-500/30 bg-emerald-500/5 text-emerald-100'
              }`}
            >
              {policyNotice.text}
            </p>
          ) : null}

          {inventoryQuery.error ? (
            <StateBanner
              kind="error"
              message={ta('agentHub.outbound.desc')}
              detail={inventoryQuery.error}
              onRetry={inventoryQuery.reload}
            />
          ) : !policyDraft ? (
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
                <p className="mb-3 rounded-md border border-slate-700/60 bg-slate-900/50 px-3 py-2 text-[11px] leading-relaxed text-slate-300">
                  {locale === 'zh-CN'
                    ? '调用是否需要审批由被调方的信任模式与「授权策略」（agent-policy.json / authorization-policy）统一裁决；本调度器的 requireApprovalFor 当前不参与后端裁决，因此不在此提供误导性开关。工具黑白名单（下方）仍会约束本页发起的调度任务。'
                    : 'Per-call approval is enforced by the callee trust mode and authorization policy. The scheduler-level requireApprovalFor field is not evaluated by the backend, so no misleading toggles are shown here. Tool allow/deny lists below still apply to scheduled tasks from this page.'}
                  <a href="#security-approvals" className="console-link ml-2">
                    {locale === 'zh-CN' ? '前往审批与授权策略 →' : 'Open Approvals & Policy →'}
                  </a>
                </p>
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
          </aside>
        </div>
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
              <a href="#security-approvals" className="console-button console-primary">
                <ShieldCheck aria-hidden="true" className="h-3.5 w-3.5" /> {ta('agentHub.tasksTab.viewApprovals')}
              </a>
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
