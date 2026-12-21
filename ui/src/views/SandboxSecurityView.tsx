/**
 * `SandboxSecurityView` —— 零信任沙箱（四大核心视图之一）。
 *
 * 职责：
 * 1. 管理允许远端智能体读写的本地目录白名单，每条独立切换 Read-Only / Read-Write；
 * 2. 管理命令过滤黑名单；
 * 3. B-5：管理命令策略（只读模式 + 显式白名单）—— 原来页面看不到这两项，用户无从判断
 *    「只读模式是否开启、白名单里有什么」；
 * 4. B-6：管理允许调用本机工具的调用方白名单（空 = 拒绝一切远端调用）；
 * 5. B-7：查看本机对外宣告的智能体工具与有效别名，并可显式宣告内置四件套；
 * 6. 查看历史审计日志（表格 + 过滤）。
 *
 * 数据来源：
 * - REST `GET/PUT /api/v1/agent/sandbox`（白名单 + 黑名单 + 命令策略 + 调用方 + 宣告）
 * - REST `GET /api/v1/agent/audit`（历史审计日志）
 */

import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Ban,
  FileKey,
  FolderOpen,
  History,
  Plus,
  RefreshCw,
  Save,
  ScrollText,
  ShieldAlert,
  ShieldCheck,
  Users,
  Trash2,
} from 'lucide-react';
import { fetchAuditLog, fetchSandbox, saveSandbox } from '../api/client';
import type { AuditEntry, SandboxAllowedDir, SandboxDirMode } from '../api/types';
import { Section, StateBanner, ToggleSwitch, useConfirm } from '../components';
import { useApi } from '../hooks/useApi';
import { useCapabilities } from '../hooks/useCapabilities';
import { usePeersOverview } from '../hooks/usePeersOverview';
import { useUnsavedChanges } from '../hooks/useUnsavedChanges';
import { useI18n, type MessageParams } from '../i18n';
import { tAgents, type AgentsMessageKey } from '../i18n/agents';

/** 审计裁决结果筛选选项（对应后端 `AuditEntry.outcome`）。 */
type ResultFilter = 'all' | 'allowed' | 'denied' | 'done' | 'pending-approval';

/** 白名单目录行。 */
function DirRow({
  entry,
  onModeChange,
  onRemove,
}: {
  entry: SandboxAllowedDir;
  onModeChange: (path: string, mode: SandboxDirMode) => void;
  onRemove: (path: string) => void;
}) {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const isWrite = entry.mode === 'read-write';
  return (
    <li className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2.5">
      <div className="flex min-w-0 items-center gap-2.5">
        <span
          aria-hidden="true"
          className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-md ${
            isWrite ? 'bg-violet-500/15 text-violet-300' : 'bg-cyan-500/15 text-cyan-300'
          }`}
        >
          <FolderOpen className="h-4 w-4" />
        </span>
        <div className="min-w-0">
          <p className="break-all font-mono text-xs text-slate-200">{entry.path}</p>
          <p className="text-[11px] text-slate-500">
            {isWrite ? ta('sandbox.dir.rwDesc') : ta('sandbox.dir.roDesc')}
          </p>
        </div>
      </div>

      <div className="flex shrink-0 items-center gap-3">
        <ToggleSwitch
          checked={isWrite}
          onChange={(next) => onModeChange(entry.path, next ? 'read-write' : 'read-only')}
          label={ta('sandbox.dir.toggleLabel', { path: entry.path })}
          tone="violet"
          size="sm"
        />
        <span
          className={`w-20 shrink-0 whitespace-nowrap text-right font-mono text-[11px] ${
            isWrite ? 'text-violet-300' : 'text-cyan-300'
          }`}
        >
          {isWrite ? 'read-write' : 'read-only'}
        </span>
        <button
          type="button"
          onClick={() => onRemove(entry.path)}
          aria-label={ta('sandbox.dir.removeAria', { path: entry.path })}
          className="rounded-md p-1.5 text-slate-500 transition-colors hover:bg-rose-500/10 hover:text-rose-300"
        >
          <Trash2 aria-hidden="true" className="h-4 w-4" />
        </button>
      </div>
    </li>
  );
}

/** 命令黑名单行。 */
function CommandRow({
  command,
  onRemove,
}: {
  command: string;
  onRemove: (command: string) => void;
}) {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  return (
    <li className="flex items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2">
      <code className="break-all font-mono text-xs text-rose-200">{command}</code>
      <button
        type="button"
        onClick={() => onRemove(command)}
        aria-label={ta('sandbox.cmd.removeAria', { cmd: command })}
        className="shrink-0 rounded-md p-1.5 text-slate-500 transition-colors hover:bg-rose-500/10 hover:text-rose-300"
      >
        <Trash2 aria-hidden="true" className="h-4 w-4" />
      </button>
    </li>
  );
}

/** 审计日志表格。 */
function AuditTable({ entries }: { entries: AuditEntry[] }) {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  if (entries.length === 0) {
    return <StateBanner kind="empty" message={ta('sandbox.audit.empty')} />;
  }
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[680px] border-collapse text-left">
        <caption className="sr-only">{ta('sandbox.audit.caption')}</caption>
        <thead>
          <tr className="border-b border-slate-700 text-[11px] uppercase tracking-wider text-slate-500">
            <th scope="col" className="px-3 py-2 font-medium">
              {ta('sandbox.audit.colTime')}
            </th>
            <th scope="col" className="px-3 py-2 font-medium">
              {ta('sandbox.audit.colCaller')}
            </th>
            <th scope="col" className="px-3 py-2 font-medium">
              {ta('sandbox.audit.colTool')}
            </th>
            <th scope="col" className="px-3 py-2 font-medium">
              {ta('sandbox.audit.colSummary')}
            </th>
            <th scope="col" className="px-3 py-2 font-medium">
              {ta('sandbox.audit.colOutcome')}
            </th>
          </tr>
        </thead>
        <tbody>
          {entries.map((entry) => (
            <tr
              key={`${entry.atMs}-${entry.nodeAlias}-${entry.toolName}`}
              className="table-row-hover border-b border-slate-800/70 transition-colors last:border-b-0"
            >
              <td className="whitespace-nowrap px-3 py-2 font-mono text-[11px] text-slate-400">
                {new Date(entry.atMs).toLocaleString(locale, { hour12: false })}
              </td>
              <td className="px-3 py-2 font-mono text-xs text-violet-300">{entry.nodeAlias}</td>
              <td className="px-3 py-2 font-mono text-xs text-cyan-300">{entry.toolName}</td>
              <td className="max-w-[360px] px-3 py-2 font-mono text-[11px] text-slate-400">
                <span className="break-all">{entry.summary || '—'}</span>
              </td>
              <td className="px-3 py-2">
                <span
                  className={`rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase ${
                    entry.outcome === 'allowed' || entry.outcome === 'done'
                      ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                      : entry.outcome === 'denied'
                        ? 'border-rose-500/40 bg-rose-500/10 text-rose-300'
                        : 'border-amber-500/40 bg-amber-500/10 text-amber-300'
                  }`}
                >
                  {entry.outcome}
                </span>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function SandboxSecurityView({ tab }: { tab: string }) {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const caps = useCapabilities();
  const [confirm, confirmDialog] = useConfirm();
  const sandboxQuery = useApi(() => fetchSandbox());
  const auditQuery = useApi(() => fetchAuditLog());
  /** 组网设备列表：调用方白名单优先从真实设备中选择，不让用户手抄 NodeId。 */
  const { peers, localPeer, query: peersQuery } = usePeersOverview();
  const deviceCandidates = useMemo(
    () =>
      peers.filter(
        (peer) =>
          /^[0-9a-fA-F]{16}$/.test(peer.nodeId)
          && peer.nodeId !== localPeer?.nodeId
          && peer.nextHop !== null,
      ),
    [peers, localPeer],
  );
  const callerLabel = useCallback(
    (nodeId: string) => {
      const peer = peers.find((item) => item.nodeId.toLowerCase() === nodeId.toLowerCase());
      if (!peer) return null;
      const name = peer.alias || peer.hostname;
      const vip = peer.virtualIpv4 || tAgents('sandbox.noVip', undefined, locale);
      return locale === 'en-US' ? `${name} (${vip})` : `${name}（${vip}）`;
    },
    [peers, locale],
  );

  /** 本地草稿状态（编辑中，未保存）。 */
  const [dirs, setDirs] = useState<SandboxAllowedDir[]>([]);
  const [blocked, setBlocked] = useState<string[]>([]);
  /** B-5：命令策略草稿（`null` = 未改动，后端保持原值）。 */
  const [commandReadOnly, setCommandReadOnly] = useState<boolean | null>(null);
  const [commandAllowList, setCommandAllowList] = useState<string[] | null>(null);
  /** B-6：调用方白名单草稿（`null` = 未改动）。 */
  const [allowedCallers, setAllowedCallers] = useState<string[] | null>(null);
  /**
   * B-7：显式宣告开关草稿（`null` = 未改动）。
   *
   * **不能**用后端回显的 `capabilitiesExplicit` 初始化：那样每次保存沙箱都会把
   * `advertiseBuiltinTools=true` 发回去，把用户在 TOML 里自定义的工具清单覆盖成
   * 内置四件套。只有用户真的拨动开关才发这个字段。
   */
  const [advertiseDraft, setAdvertiseDraft] = useState<boolean | null>(null);
  const [newPath, setNewPath] = useState('');
  const [newMode, setNewMode] = useState<SandboxDirMode>('read-only');
  const [newCommand, setNewCommand] = useState('');
  const [newAllowCommand, setNewAllowCommand] = useState('');
  const [newCaller, setNewCaller] = useState('');
  const [selectedCaller, setSelectedCaller] = useState('');
  const [showManualCaller, setShowManualCaller] = useState(false);
  const [saving, setSaving] = useState(false);
  const [saveMsg, setSaveMsg] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);
  const [modified, setModified] = useState(false);
  const canWrite = caps.canWrite('sandbox.policy') && !!sandboxQuery.data && !sandboxQuery.error && !sandboxQuery.refreshing && !saving;
  useUnsavedChanges(
    modified ||
      Boolean(selectedCaller || newPath.trim() || newCommand.trim() || newAllowCommand.trim() || newCaller.trim()) ||
      saving,
  );

  /** 审计日志过滤条件。 */
  const [resultFilter, setResultFilter] = useState<ResultFilter>('all');
  const [auditKeyword, setAuditKeyword] = useState('');

  /** 从后端数据初始化草稿。 */
  useEffect(() => {
    if (!sandboxQuery.data || modified) return;
    setDirs(sandboxQuery.data.allowedDirs);
    setBlocked(sandboxQuery.data.blockedCommands);
    setCommandReadOnly(sandboxQuery.data.commandReadOnly ?? null);
    setCommandAllowList(sandboxQuery.data.commandAllowList ?? null);
    setAllowedCallers(sandboxQuery.data.allowedCallers ?? null);
  }, [sandboxQuery.data, modified]);

  /** 保存沙箱配置。 */
  const handleSave = async () => {
    if (!canWrite || !modified || selectedCaller || newPath.trim() || newCommand.trim() || newAllowCommand.trim() || newCaller.trim()) return;
    if (!(await confirm({ title: ta('sandbox.saveConfirmTitle'), message: ta('sandbox.saveConfirmMessage'), confirmText: ta('sandbox.saveConfirmText') }))) return;
    setSaving(true);
    setSaveMsg(null);
    try {
      const saved = await saveSandbox({
        allowedDirs: dirs,
        blockedCommands: blocked,
        commandReadOnly,
        commandAllowList,
        allowedCallers,
        advertiseBuiltinTools: advertiseDraft,
      });
      setDirs(saved.allowedDirs);
      setBlocked(saved.blockedCommands);
      setCommandReadOnly(saved.commandReadOnly ?? null);
      setCommandAllowList(saved.commandAllowList ?? null);
      setAllowedCallers(saved.allowedCallers ?? null);
      setAdvertiseDraft(null);
      setModified(false);
      setSaveMsg({ kind: 'ok', text: ta('sandbox.saved') });
      sandboxQuery.reload();
    } catch (err) {
      setSaveMsg({ kind: 'err', text: err instanceof Error ? err.message : String(err) });
    } finally {
      setSaving(false);
    }
  };

  /** 添加目录白名单。 */
  const handleAddDir = () => {
    const path = newPath.trim();
    if (!path || !canWrite) return;
    if (dirs.some((d) => d.path === path)) {
      setSaveMsg({ kind: 'err', text: ta('sandbox.dupDir') });
      return;
    }
    setDirs([...dirs, { path, mode: newMode }]);
    setModified(true);
    setNewPath('');
  };

  /** 添加命令黑名单。 */
  const handleAddCommand = () => {
    const cmd = newCommand.trim();
    if (!cmd || !canWrite) return;
    if (blocked.includes(cmd)) {
      setSaveMsg({ kind: 'err', text: ta('sandbox.dupBlocked') });
      return;
    }
    setBlocked([...blocked, cmd]);
    setModified(true);
    setNewCommand('');
  };

  /** B-5：添加命令白名单条目。 */
  const handleAddAllowCommand = () => {
    const cmd = newAllowCommand.trim();
    if (!cmd || !canWrite) return;
    const current = commandAllowList ?? [];
    if (current.includes(cmd)) {
      setSaveMsg({ kind: 'err', text: ta('sandbox.dupAllowedCmd') });
      return;
    }
    setCommandAllowList([...current, cmd]);
    setModified(true);
    setNewAllowCommand('');
  };

  /** B-6：从组网设备列表添加调用方。 */
  const handleAddSelectedCaller = () => {
    const raw = selectedCaller.trim();
    if (!raw || !canWrite) return;
    const current = allowedCallers ?? [];
    if (current.some((entry) => entry.toLowerCase() === raw.toLowerCase())) {
      setSaveMsg({ kind: 'err', text: ta('sandbox.dupDeviceCaller') });
      return;
    }
    setAllowedCallers([...current, raw.toLowerCase()]);
    setModified(true);
    setSelectedCaller('');
    setSaveMsg(null);
  };

  /** B-6：手动添加调用方 NodeId（离线 / 尚未入网的设备）。 */
  const handleAddCaller = () => {
    const raw = newCaller.trim();
    if (!raw || !canWrite) return;
    if (!/^[0-9a-fA-F]{16}$/.test(raw)) {
      setSaveMsg({ kind: 'err', text: ta('sandbox.badNodeId') });
      return;
    }
    const current = allowedCallers ?? [];
    if (current.some((entry) => entry.toLowerCase() === raw.toLowerCase())) {
      setSaveMsg({ kind: 'err', text: ta('sandbox.dupCaller') });
      return;
    }
    setAllowedCallers([...current, raw.toLowerCase()]);
    setModified(true);
    setNewCaller('');
    setSaveMsg(null);
  };

  /** 过滤后的审计记录。 */
  const filteredAudit = useMemo(() => {
    const entries = auditQuery.data?.entries ?? [];
    const kw = auditKeyword.trim().toLowerCase();
    return entries.filter((e) => {
      if (resultFilter !== 'all' && e.outcome !== resultFilter) return false;
      if (!kw) return true;
      return (
        e.nodeAlias.toLowerCase().includes(kw) ||
        e.toolName.toLowerCase().includes(kw) ||
        e.summary.toLowerCase().includes(kw)
      );
    });
  }, [auditQuery.data, resultFilter, auditKeyword]);

  return (
    <div className="space-y-5">
      {tab === 'sandbox' ? <>
      <Section
        id="sandbox-dirs"
        title={ta('sandbox.dirsTitle')}
        description={ta('sandbox.dirsDesc')}
        icon={<FileKey className="h-4 w-4" />}
        actions={
          <>
            {saveMsg ? (
              <span
                role="status"
                className={`text-xs ${saveMsg.kind === 'ok' ? 'text-emerald-300' : 'text-rose-300'}`}
              >
                {saveMsg.text}
              </span>
            ) : null}
            <button
              type="button"
              onClick={handleSave}
              disabled={!canWrite || !modified || !!(selectedCaller || newPath.trim() || newCommand.trim() || newAllowCommand.trim() || newCaller.trim())}
              aria-label={ta('sandbox.saveAria')}
              className="inline-flex items-center gap-1.5 rounded-md bg-gradient-to-r from-cyan-500/20 to-violet-500/20 px-2.5 py-1.5 text-xs font-medium text-cyan-100 ring-1 ring-inset ring-cyan-500/30 hover:from-cyan-500/30 hover:to-violet-500/30 disabled:cursor-not-allowed disabled:opacity-60"
            >
              <Save aria-hidden="true" className="h-3.5 w-3.5" />
              {saving ? ta('common.saving') : ta('sandbox.saveBtn')}
            </button>
          </>
        }
      >
        {sandboxQuery.loading ? (
          <StateBanner kind="loading" message={ta('sandbox.loading')} />
        ) : sandboxQuery.error ? (
          <StateBanner
            kind="error"
            message={ta('sandbox.loadFailed')}
            detail={sandboxQuery.error}
            onRetry={sandboxQuery.reload}
          />
        ) : (
          <fieldset className="space-y-4" disabled={!canWrite}>
            {/* 新增目录 */}
            <div className="flex flex-wrap items-end gap-2 rounded-lg border border-dashed border-slate-700 bg-slate-950/40 p-3">
              <div className="min-w-[220px] flex-1">
                <label
                  htmlFor="new-dir-path"
                  className="mb-1 block text-[11px] uppercase tracking-wider text-slate-500"
                >
                  {ta('sandbox.newDirLabel')}
                </label>
                <input
                  id="new-dir-path"
                  type="text"
                  value={newPath}
                  onChange={(e) => setNewPath(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') handleAddDir();
                  }}
                  placeholder="C:\Users\you\Projects"
                  className="w-full rounded-md border border-slate-700 bg-slate-950/80 px-2.5 py-1.5 font-mono text-xs text-slate-200 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none"
                />
              </div>
              <div className="w-36">
                <span className="mb-1 block text-[11px] uppercase tracking-wider text-slate-500">
                  {ta('sandbox.newModeLabel')}
                </span>
                <select
                  value={newMode}
                  onChange={(e) => setNewMode(e.target.value as SandboxDirMode)}
                  aria-label={ta('sandbox.newModeAria')}
                  className="w-full rounded-md border border-slate-700 bg-slate-950/80 px-2 py-1.5 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none"
                >
                  <option value="read-only">read-only</option>
                  <option value="read-write">read-write</option>
                </select>
              </div>
              <button
                type="button"
                onClick={handleAddDir}
                aria-label={ta('sandbox.addDirAria')}
                className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/40 px-2.5 py-1.5 text-xs text-cyan-200 hover:bg-cyan-500/10"
              >
                <Plus aria-hidden="true" className="h-3.5 w-3.5" />
                {ta('common.add')}
              </button>
            </div>

            {dirs.length === 0 ? (
              <StateBanner
                kind="empty"
                message={ta('sandbox.dirsEmpty')}
                detail={ta('sandbox.dirsEmptyDetail')}
              />
            ) : (
              <ul className="space-y-2">
                {dirs.map((entry) => (
                  <DirRow
                    key={entry.path}
                    entry={entry}
                    onModeChange={(path, mode) => { setModified(true); setDirs((prev) => prev.map((entry) => (entry.path === path ? { ...entry, mode } : entry))); }}
                    onRemove={(path) => { setModified(true); setDirs((prev) => prev.filter((entry) => entry.path !== path)); }}
                  />
                ))}
              </ul>
            )}
          </fieldset>
        )}
      </Section>

      <Section
        id="sandbox-commands"
        title={ta('sandbox.blockedTitle')}
        description={ta('sandbox.blockedDesc')}
        icon={<Ban className="h-4 w-4" />}
      >
        <fieldset className="space-y-4" disabled={!canWrite}>
          <div className="flex flex-wrap items-center gap-2 rounded-lg border border-dashed border-slate-700 bg-slate-950/40 p-3">
            <div className="min-w-[220px] flex-1">
              <label
                htmlFor="new-command"
                className="mb-1 block text-[11px] uppercase tracking-wider text-slate-500"
              >
                {ta('sandbox.newBlockedLabel')}
              </label>
              <input
                id="new-command"
                type="text"
                value={newCommand}
                onChange={(e) => setNewCommand(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') handleAddCommand();
                }}
                placeholder="rm -rf"
                className="w-full rounded-md border border-slate-700 bg-slate-950/80 px-2.5 py-1.5 font-mono text-xs text-slate-200 placeholder:text-slate-600 focus:border-rose-500/60 focus:outline-none"
              />
            </div>
            <button
              type="button"
              onClick={handleAddCommand}
              aria-label={ta('sandbox.addBlockedAria')}
              className="inline-flex items-center gap-1.5 rounded-md border border-rose-500/40 px-2.5 py-1.5 text-xs text-rose-200 hover:bg-rose-500/10"
            >
              <Plus aria-hidden="true" className="h-3.5 w-3.5" />
              {ta('common.add')}
            </button>
          </div>

          {blocked.length === 0 ? (
            <StateBanner kind="empty" message={ta('sandbox.blockedEmpty')} detail={ta('sandbox.blockedEmptyDetail')} />
          ) : (
            <ul className="space-y-2">
              {blocked.map((cmd) => (
                <CommandRow
                  key={cmd}
                  command={cmd}
                  onRemove={(command) => { setModified(true); setBlocked((prev) => prev.filter((entry) => entry !== command)); }}
                />
              ))}
            </ul>
          )}
        </fieldset>
      </Section>
      {modified || selectedCaller || newPath || newCommand || newAllowCommand || newCaller ? <button type="button" className="console-button" disabled={saving} onClick={() => { setModified(false); setSelectedCaller(''); setNewPath(''); setNewCommand(''); setNewAllowCommand(''); setNewCaller(''); setAdvertiseDraft(null); setSaveMsg(null); sandboxQuery.reload(); }}>{ta('sandbox.discardDraft')}</button> : null}
      </> : null}

      {tab === 'sandbox' ? <>
      {/* B-5：命令策略（只读模式 + 显式白名单）—— 原先页面完全看不到这两项。 */}
      <Section
        id="sandbox-command-policy"
        title={ta('sandbox.cmdPolicyTitle')}
        description={ta('sandbox.cmdPolicyDesc')}
        icon={<ShieldCheck className="h-4 w-4" />}
      >
        <fieldset className="space-y-3" disabled={!canWrite}>
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2.5">
            <div className="min-w-0">
              <p className="text-xs text-slate-200">{ta('sandbox.cmdReadOnly')}</p>
              <p className="text-[11px] text-slate-500">
                {commandReadOnly === false
                  ? ta('sandbox.cmdReadOnlyOff')
                  : ta('sandbox.cmdReadOnlyOn')}
              </p>
            </div>
            <ToggleSwitch
              checked={commandReadOnly !== false}
              onChange={(next) => { setCommandReadOnly(next); setModified(true); }}
              label={ta('sandbox.cmdReadOnlyLabel')}
              tone="cyan"
              size="sm"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2 rounded-lg border border-dashed border-slate-700 bg-slate-950/40 p-3">
            <div className="min-w-[220px] flex-1">
              <label htmlFor="new-allow-command" className="mb-1 block text-[11px] uppercase tracking-wider text-slate-500">
                {ta('sandbox.newAllowCmdLabel')}
              </label>
              <input
                id="new-allow-command"
                type="text"
                value={newAllowCommand}
                onChange={(e) => setNewAllowCommand(e.target.value)}
                onKeyDown={(e) => { if (e.key === 'Enter') handleAddAllowCommand(); }}
                placeholder="git"
                className="w-full rounded-md border border-slate-700 bg-slate-950/80 px-2.5 py-1.5 font-mono text-xs text-slate-200 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none"
              />
            </div>
            <button
              type="button"
              onClick={handleAddAllowCommand}
              aria-label={ta('sandbox.addAllowCmdAria')}
              className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/40 px-2.5 py-1.5 text-xs text-cyan-200 hover:bg-cyan-500/10"
            >
              <Plus aria-hidden="true" className="h-3.5 w-3.5" />
              {ta('common.add')}
            </button>
          </div>

          {(commandAllowList ?? []).length === 0 ? (
            <StateBanner
              kind="empty"
              message={ta('sandbox.allowCmdEmpty')}
              detail={ta('sandbox.allowCmdEmptyDetail')}
            />
          ) : (
            <ul className="space-y-2">
              {(commandAllowList ?? []).map((cmd) => (
                <li key={cmd} className="flex items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2">
                  <code className="break-all font-mono text-xs text-cyan-200">{cmd}</code>
                  <button
                    type="button"
                    onClick={() => { setModified(true); setCommandAllowList((prev) => (prev ?? []).filter((entry) => entry !== cmd)); }}
                    aria-label={ta('sandbox.removeAllowCmdAria', { cmd })}
                    className="shrink-0 rounded-md p-1.5 text-slate-500 transition-colors hover:bg-rose-500/10 hover:text-rose-300"
                  >
                    <Trash2 aria-hidden="true" className="h-4 w-4" />
                  </button>
                </li>
              ))}
            </ul>
          )}
        </fieldset>
      </Section>

      {/* B-6：调用方白名单 —— 原先只能手改 TOML，且改完要重启。 */}
      <Section
        id="sandbox-callers"
        title={ta('sandbox.callersTitle')}
        description={ta('sandbox.callersDesc')}
        icon={<Users className="h-4 w-4" />}
      >
        <fieldset className="space-y-3" disabled={!canWrite}>
          {/* 主路径：直接从组网设备中勾选，不再要求用户手抄 NodeId。 */}
          <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <div>
                <p className="text-xs font-medium text-slate-200">{ta('sandbox.callersPickTitle')}</p>
                <p className="mt-0.5 text-[11px] text-slate-500">
                  {ta('sandbox.callersPickDesc')}
                </p>
              </div>
              <button
                type="button"
                onClick={peersQuery.reload}
                disabled={peersQuery.loading || peersQuery.refreshing}
                className="console-button text-[11px]"
              >
                <RefreshCw aria-hidden="true" className="h-3.5 w-3.5" />
                {ta('sandbox.refreshDevices')}
              </button>
            </div>
            <div className="flex flex-wrap items-end gap-2">
              <div className="min-w-[240px] flex-1">
                <label htmlFor="caller-device" className="mb-1 block text-[11px] uppercase tracking-wider text-slate-500">
                  {ta('sandbox.meshDeviceLabel')}
                </label>
                <select
                  id="caller-device"
                  value={selectedCaller}
                  onChange={(e) => setSelectedCaller(e.target.value)}
                  className="w-full rounded-md border border-slate-700 bg-slate-950/80 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none"
                >
                  <option value="">
                    {peersQuery.loading
                      ? ta('sandbox.loadingDevices')
                      : deviceCandidates.length === 0
                        ? ta('sandbox.noDeviceCandidates')
                        : ta('sandbox.selectDeviceCount', { count: deviceCandidates.length })}
                  </option>
                  {deviceCandidates.map((peer) => {
                    const id = peer.nodeId.toLowerCase();
                    const included = (allowedCallers ?? []).includes(id);
                    return (
                      <option key={peer.nodeId} value={id} disabled={included && peer.nodeId !== selectedCaller}>
                        {(peer.alias || peer.hostname) + (peer.virtualIpv4 ? ` · ${peer.virtualIpv4}` : '') + (peer.up ? '' : ta('sandbox.deviceOfflineSuffix')) + (included ? ta('sandbox.deviceIncludedSuffix') : '')}
                      </option>
                    );
                  })}
                </select>
              </div>
              <button
                type="button"
                onClick={handleAddSelectedCaller}
                disabled={!selectedCaller}
                aria-label={ta('sandbox.addSelectedCallerAria')}
                className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/40 px-2.5 py-1.5 text-xs text-cyan-200 hover:bg-cyan-500/10 disabled:cursor-not-allowed disabled:opacity-40"
              >
                <Plus aria-hidden="true" className="h-3.5 w-3.5" />
                {ta('sandbox.addCallerBtn')}
              </button>
            </div>
            {selectedCaller ? (
              <p className="mt-2 break-all font-mono text-[11px] text-slate-500">
                NodeId: {selectedCaller}
              </p>
            ) : null}
          </div>

          {/* 次要路径：设备尚未上线或不在当前设备列表时手动输入。 */}
          <div className="rounded-lg border border-dashed border-slate-700 bg-slate-950/40 p-3">
            <button
              type="button"
              onClick={() => setShowManualCaller((v) => !v)}
              aria-expanded={showManualCaller}
              className="text-[11px] font-medium text-slate-400 hover:text-slate-200"
            >
              {showManualCaller ? ta('sandbox.hideManualCaller') : ta('sandbox.showManualCaller')}
            </button>
            {showManualCaller ? (
              <div className="mt-2 flex flex-wrap items-end gap-2">
                <div className="min-w-[220px] flex-1">
                  <label htmlFor="new-caller" className="mb-1 block text-[11px] uppercase tracking-wider text-slate-500">
                    {ta('sandbox.manualCallerLabel')}
                  </label>
                  <input
                    id="new-caller"
                    type="text"
                    value={newCaller}
                    onChange={(e) => setNewCaller(e.target.value)}
                    onKeyDown={(e) => { if (e.key === 'Enter') handleAddCaller(); }}
                    placeholder="aabbccddeeff0011"
                    className="w-full rounded-md border border-slate-700 bg-slate-950/80 px-2.5 py-1.5 font-mono text-xs text-slate-200 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none"
                  />
                </div>
                <button
                  type="button"
                  onClick={handleAddCaller}
                  aria-label={ta('sandbox.addManualCallerAria')}
                  className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/40 px-2.5 py-1.5 text-xs text-cyan-200 hover:bg-cyan-500/10"
                >
                  <Plus aria-hidden="true" className="h-3.5 w-3.5" />
                  {ta('sandbox.manualAddBtn')}
                </button>
              </div>
            ) : null}
          </div>

          {(allowedCallers ?? []).length === 0 ? (
            <StateBanner
              kind="empty"
              message={ta('sandbox.callersEmpty')}
              detail={ta('sandbox.callersEmptyDetail')}
            />
          ) : (
            <ul className="space-y-2">
              {(allowedCallers ?? []).map((caller) => (
                <li key={caller} className="flex items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2">
                  <div className="min-w-0">
                    <code className="break-all font-mono text-xs text-violet-200">{caller}</code>
                    {callerLabel(caller) ? (
                      <p className="mt-0.5 text-[11px] text-slate-400">{callerLabel(caller)}</p>
                    ) : (
                      <p className="mt-0.5 text-[11px] text-slate-500">{ta('sandbox.callerUnknown')}</p>
                    )}
                  </div>
                  <button
                    type="button"
                    onClick={() => { setModified(true); setAllowedCallers((prev) => (prev ?? []).filter((entry) => entry !== caller)); }}
                    aria-label={ta('sandbox.removeCallerAria', { caller })}
                    className="shrink-0 rounded-md p-1.5 text-slate-500 transition-colors hover:bg-rose-500/10 hover:text-rose-300"
                  >
                    <Trash2 aria-hidden="true" className="h-4 w-4" />
                  </button>
                </li>
              ))}
            </ul>
          )}
        </fieldset>
      </Section>

      {/* B-1 / B-7：对外宣告的工具与有效别名（自动化值可追溯）。 */}
      <Section
        id="sandbox-advertise"
        title={ta('sandbox.advertiseTitle')}
        description={ta('sandbox.advertiseDesc', { alias: sandboxQuery.data?.selfAlias || ta('sandbox.loadingPlaceholder') })}
        icon={<FileKey className="h-4 w-4" />}
      >
        <div className="space-y-3">
          <p className="text-xs text-slate-400">
            {ta('sandbox.currentAdvertised')}
            {(sandboxQuery.data?.advertisedTools ?? []).length === 0 ? (
              <span className="ml-1 text-amber-300">{ta('sandbox.noneAdvertised')}</span>
            ) : (
              <span className="ml-1 font-mono text-cyan-300">
                {(sandboxQuery.data?.advertisedTools ?? [])
                  .map((tool) => `${sandboxQuery.data?.selfAlias ?? ta('common.local')}__${tool}`)
                  .join(ta('common.sep'))}
              </span>
            )}
          </p>
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2.5">
            <div className="min-w-0">
              <p className="text-xs text-slate-200">{ta('sandbox.advertiseBuiltinTitle')}</p>
              <p className="text-[11px] text-slate-500">
                {(advertiseDraft ?? sandboxQuery.data?.capabilitiesExplicit)
                  ? ta('sandbox.advertiseBuiltinOn')
                  : ta('sandbox.advertiseBuiltinOff')}
              </p>
            </div>
            <ToggleSwitch
              checked={(advertiseDraft ?? sandboxQuery.data?.capabilitiesExplicit) === true}
              onChange={(next) => { setAdvertiseDraft(next); setModified(true); }}
              label={ta('sandbox.advertiseBuiltinTitle')}
              tone="violet"
              size="sm"
            />
          </div>
          <p className="text-[11px] leading-relaxed text-slate-500">
            {ta('sandbox.advertiseNote')}
          </p>
        </div>
      </Section>
      </> : null}

      {tab === 'audit' ? <Section
        id="sandbox-audit"
        title={ta('sandbox.auditTitle')}
        description={ta('sandbox.auditDesc')}
        icon={<ScrollText className="h-4 w-4" />}
        actions={
          <>
            <div
              role="group"
              aria-label={ta('sandbox.auditFilterAria')}
              className="inline-flex rounded-lg border border-slate-700 bg-slate-900/80 p-0.5"
            >
              {(
                [
                  ['all', 'sandbox.filter.all'],
                  ['allowed', 'sandbox.filter.allowed'],
                  ['denied', 'sandbox.filter.denied'],
                  ['pending-approval', 'sandbox.filter.pending-approval'],
                  ['done', 'sandbox.filter.done'],
                ] as [ResultFilter, AgentsMessageKey][]
              ).map(([value, labelKey]) => (
                <button
                  key={value}
                  type="button"
                  aria-pressed={resultFilter === value}
                  onClick={() => setResultFilter(value)}
                  className={`rounded-md px-2 py-1 text-[11px] font-medium transition-colors ${
                    resultFilter === value
                      ? 'bg-gradient-to-r from-cyan-500/25 to-violet-500/25 text-cyan-200'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {ta(labelKey)}
                </button>
              ))}
            </div>
            <input
              type="search"
              value={auditKeyword}
              onChange={(e) => setAuditKeyword(e.target.value)}
              placeholder={ta('sandbox.auditSearchPlaceholder')}
              aria-label={ta('sandbox.auditSearchAria')}
              className="w-full rounded-md border border-slate-700 bg-slate-950/70 px-2.5 py-1.5 text-xs text-slate-200 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none sm:w-52"
            />
          </>
        }
      >
        {auditQuery.loading ? (
          <StateBanner kind="loading" message={ta('sandbox.auditLoading')} />
        ) : auditQuery.error ? (
          <StateBanner
            kind="error"
            message={ta('sandbox.auditLoadFailed')}
            detail={auditQuery.error}
            onRetry={auditQuery.reload}
          />
        ) : (
          <AuditTable entries={filteredAudit} />
        )}
      </Section> : null}

      <div className="flex items-start gap-2.5 rounded-xl border border-amber-500/30 bg-amber-500/5 px-4 py-3">
        <ShieldAlert aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
        <p className="text-xs leading-relaxed text-amber-200/90">
          <History aria-hidden="true" className="mr-1 inline h-3.5 w-3.5" />
          {ta('sandbox.zeroTrustFooter')}
        </p>
      </div>
      {confirmDialog}
    </div>
  );
}
