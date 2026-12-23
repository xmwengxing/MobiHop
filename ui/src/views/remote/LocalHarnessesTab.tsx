/**
 * Phase R-4：「本机智能体（Harness）」发现、登记、共享与 MCP 协同联动页签。
 *
 * 职责：
 * 1. 一键并发扫描本机已安装的 8 款主流 Harness（OpenCode / DeepSeek Harness /
 *    Claude Code / Codex CLI / Gemini CLI / Pi / Qwen Code / Cursor Agent CLI）
 *    以及通用 Shell / ACP 与本机回环 WebUI 端口；
 * 2. 零信任默认「仅本机可用」，用户显式切换「同网共享」后才对组网内其他设备可见；
 * 3. 支持登记自定义 CLI Harness 与已运行的外部 WebUI（安全隧道 / 网内直连）；
 * 4. 对具备 `mcpClientId` 的 Harness，直接联动 MCP 客户端发现与一键写入，赋能「智能体协同」。
 */

import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  CheckCircle2,
  FolderOpen,
  Globe2,
  Link2,
  Plus,
  RefreshCw,
  Share2,
  Shield,
  TerminalSquare,
  Trash2,
} from 'lucide-react';
import { discoverMcpClients, fetchTrust } from '../../api/client';
import { isMockEnabled } from '../../api/config';
import { subscribeRefresh } from '../../api/fallback';
import {
  createHarness,
  deleteHarness,
  describeHostError,
  listHarnesses,
  scanHarnesses,
  updateHarness,
  type CustomHarnessInput,
  type HarnessView,
  type ShareScope,
  type WebAccessMode,
} from '../../api/remoteAgent';
import type { McpDetectedClient, TrustView } from '../../api/types';
import { Modal, Section, StateBanner, useConfirm } from '../../components';
import { useCapabilities } from '../../hooks/useCapabilities';
import { useI18n, type MessageParams } from '../../i18n';
import { tAgents, type AgentsMessageKey } from '../../i18n/agents';

export interface LocalHarnessesTabProps {
  onOpenLocalTui: (harness: HarnessView) => void;
  onOpenLocalWeb: (harness: HarnessView, port?: number) => void;
  onCatalogChanged?: () => void;
}

/** 将用户输入的命令字符串安全拆分为 argv 数组（支持单双引号，不经 shell 拼接）。 */
function splitArgv(raw: string): string[] {
  const out: string[] = [];
  let current = '';
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (quote) {
      if (ch === quote) quote = null;
      else current += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (current.length > 0) {
        out.push(current);
        current = '';
      }
    } else {
      current += ch;
    }
  }
  if (current.length > 0) out.push(current);
  return out;
}

const KIND_LABEL_KEYS: Record<string, AgentsMessageKey> = {
  builtin: 'harness.kind.builtin',
  custom_cli: 'harness.kind.custom_cli',
  external_web: 'harness.kind.external_web',
};

export function LocalHarnessesTab({
  onOpenLocalTui,
  onOpenLocalWeb,
  onCatalogChanged,
}: LocalHarnessesTabProps) {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const [confirm, confirmDialog] = useConfirm();
  const canWriteShare = useCapabilities().canWrite('remote.agent');
  const [harnesses, setHarnesses] = useState<HarnessView[]>([]);
  const [workspaceRoots, setWorkspaceRoots] = useState<string[]>([]);
  const [resolvedHome, setResolvedHome] = useState<string | null>(null);
  const [mcpMap, setMcpMap] = useState<Map<string, McpDetectedClient>>(new Map());
  const [loading, setLoading] = useState(true);
  const [scanning, setScanning] = useState(false);
  const [sharingAll, setSharingAll] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [trust, setTrust] = useState<TrustView | null>(null);
  const [shareUndo, setShareUndo] = useState<Array<{ id: string; previous: ShareScope; label: string }> | null>(null);
  const [showUninstalled, setShowUninstalled] = useState(false);

  // 添加自定义弹窗状态
  const [addOpen, setAddOpen] = useState(false);
  const [addKind, setAddKind] = useState<'custom_cli' | 'external_web'>('custom_cli');
  const [addLabel, setAddLabel] = useState('');
  const [addCmd, setAddCmd] = useState('');
  const [addWorkspace, setAddWorkspace] = useState('');
  const [addWebUrl, setAddWebUrl] = useState('http://127.0.0.1:3080');
  const [addAccessMode, setAddAccessMode] = useState<WebAccessMode>('tunnel');
  const [addLaunchPath, setAddLaunchPath] = useState('');
  const [addShare, setAddShare] = useState(false);
  const [addNote, setAddNote] = useState('');
  const [addBusy, setAddBusy] = useState(false);
  const [addError, setAddError] = useState<string | null>(null);

  // 工作目录快速编辑弹窗
  const [editTarget, setEditTarget] = useState<HarnessView | null>(null);
  const [editWorkspace, setEditWorkspace] = useState('');
  const [editBusy, setEditBusy] = useState(false);

  const loadMcp = useCallback(async () => {
    try {
      const discovery = await discoverMcpClients();
      const map = new Map<string, McpDetectedClient>();
      for (const item of discovery.clients) {
        map.set(item.id, item);
      }
      setMcpMap(map);
    } catch {
      // MCP 发现失败不阻断本页主流程
    }
  }, []);

  const loadDirectory = useCallback(async (forceScan = false) => {
    if (forceScan) setScanning(true);
    else setLoading(true);
    setError(null);
    try {
      const dir = forceScan ? await scanHarnesses() : await listHarnesses(false);
      setHarnesses(dir.harnesses);
      setWorkspaceRoots(dir.workspaceRoots ?? []);
      setResolvedHome(dir.resolvedHome ?? null);
      if (forceScan) {
        const ready = dir.harnesses.filter(
          (h) => h.kind === 'external_web' || h.scan?.installed,
        );
        const shared = ready.filter((h) => h.shareScope === 'mesh_shared').length;
        setNotice(
          ready.length === 0
            ? ta('harness.scanNone')
            : shared === 0
              ? ta('harness.scanUnshared', { ready: ready.length })
              : ta('harness.scanOk', { ready: ready.length, shared }),
        );
      }
    } catch (err) {
      setError(describeHostError(err, 'list'));
    } finally {
      setLoading(false);
      setScanning(false);
    }
  }, [locale]);

  useEffect(() => {
    void loadDirectory(false);
    void loadMcp();
    void fetchTrust()
      .then((value) => setTrust(value))
      .catch(() => setTrust(null));
  }, [loadDirectory, loadMcp]);

  useEffect(
    () =>
      subscribeRefresh(() => {
        void loadDirectory(false);
        void loadMcp();
        void fetchTrust()
          .then((value) => setTrust(value))
          .catch(() => setTrust(null));
      }),
    [loadDirectory, loadMcp],
  );

  const sortedHarnesses = useMemo(() => {
    const score = (h: HarnessView) => {
      if (h.kind !== 'builtin') return 0;
      if (h.scan?.installed) return 1;
      if ((h.scan?.detectedWebPorts?.length ?? 0) > 0) return 2;
      if (!h.scan) return 3;
      return 4;
    };
    return [...harnesses].sort((a, b) => score(a) - score(b) || a.label.localeCompare(b.label, locale));
  }, [harnesses, locale]);

  const readyHarnesses = useMemo(
    () =>
      sortedHarnesses.filter(
        (h) =>
          h.kind !== 'builtin'
          || h.scan == null
          || h.scan.installed
          || h.scan.detectedWebPorts.length > 0
          || h.shareScope === 'mesh_shared',
      ),
    [sortedHarnesses],
  );
  const uninstalledHarnesses = useMemo(
    () =>
      sortedHarnesses.filter(
        (h) =>
          h.kind === 'builtin'
          && h.scan != null
          && !h.scan.installed
          && h.scan.detectedWebPorts.length === 0
          && h.shareScope !== 'mesh_shared',
      ),
    [sortedHarnesses],
  );

  const sharedCount = harnesses.filter((h) => h.shareScope === 'mesh_shared').length;
  const installedCount = harnesses.filter(
    (h) => h.kind === 'external_web' || h.scan?.installed,
  ).length;
  const shareableUnshared = useMemo(
    () =>
      readyHarnesses.filter(
        (h) =>
          h.shareScope !== 'mesh_shared'
          && h.enabled
          && h.allowed
          && (h.kind === 'external_web' || h.scan?.installed === true),
      ),
    [readyHarnesses],
  );

  async function undoShare() {
    if (!shareUndo || shareUndo.length === 0) return;
    const targets = shareUndo;
    setBusyId(targets.length === 1 ? targets[0].id : 'batch');
    setError(null);
    setNotice(null);
    try {
      for (const item of targets) {
        const updated = await updateHarness(item.id, { shareScope: item.previous });
        setHarnesses((prev) => prev.map((row) => (row.id === updated.id ? updated : row)));
      }
      setShareUndo(null);
      setNotice(ta('harness.shareUndoDone'));
      onCatalogChanged?.();
    } catch (err) {
      setError(describeHostError(err, 'action'));
    } finally {
      setBusyId(null);
    }
  }

  /** 一次把已就绪条目全部设为同网共享（即时生效，可整体撤销）。 */
  async function shareAllReady() {
    if (!canWriteShare) return;
    const targets = shareableUnshared.filter((h) => h.shareScope !== 'mesh_shared');
    if (targets.length === 0) return;
    const names = targets.map((h) => h.label).join('、');
    const ok = await confirm({
      title: locale === 'zh-CN' ? `将 ${targets.length} 个智能体设为同网共享？` : `Share ${targets.length} agents with the mesh?`,
      message: `${locale === 'zh-CN' ? '将共享以下本机智能体' : 'The following local agents will be shared'}: ${names}`,
      detail: locale === 'zh-CN'
        ? '影响：组网内其他已入网设备将能发现并按各自信任模式/白名单调用这些智能体（仍受被调方沙箱与审批约束）。完成后可在页面顶部点击「撤销」整体恢复。'
        : 'Impact: other paired devices on the mesh will discover and (subject to trust mode, allowlist, and sandbox) invoke these agents. You can undo the whole batch from the banner afterwards.',
      confirmText: locale === 'zh-CN' ? '确认全部共享' : 'Share all',
      tone: 'primary',
    });
    if (!ok) return;
    setSharingAll(true);
    setError(null);
    setNotice(null);
    const undoEntries: Array<{ id: string; previous: ShareScope; label: string }> = [];
    let done = 0;
    try {
      for (const harness of targets) {
        if (harness.shareScope === 'mesh_shared') continue;
        const previous = harness.shareScope;
        const updated = await updateHarness(harness.id, { shareScope: 'mesh_shared' });
        undoEntries.push({ id: updated.id, previous, label: updated.label });
        done += 1;
        setHarnesses((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
      }
      setShareUndo(undoEntries);
      setNotice(ta('harness.shareAllDone', { count: done }));
      onCatalogChanged?.();
    } catch (err) {
      if (undoEntries.length > 0) setShareUndo(undoEntries);
      setNotice(done > 0 ? ta('harness.shareAllPartial', { count: done, error: describeHostError(err, 'action') }) : null);
      setError(describeHostError(err, 'action'));
      if (done > 0) onCatalogChanged?.();
    } finally {
      setSharingAll(false);
    }
  }

  async function toggleShare(harness: HarnessView) {
    if (!canWriteShare) return;
    const next: ShareScope = harness.shareScope === 'mesh_shared' ? 'local_only' : 'mesh_shared';
    const previous = harness.shareScope;
    setBusyId(harness.id);
    setError(null);
    setNotice(null);
    try {
      const updated = await updateHarness(harness.id, { shareScope: next });
      setHarnesses((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
      setShareUndo([{ id: updated.id, previous, label: updated.label }]);
      setNotice(
        next === 'mesh_shared'
          ? ta('harness.sharedNotice', { label: updated.label })
          : ta('harness.localOnlyNotice', { label: updated.label }),
      );
      onCatalogChanged?.();
    } catch (err) {
      setError(describeHostError(err, 'action'));
    } finally {
      setBusyId(null);
    }
  }

  async function handleDelete(harness: HarnessView) {
    const ok = await confirm({
      title: ta('harness.deleteTitle', { label: harness.label }),
      message: ta('harness.deleteMessage'),
      confirmText: ta('common.remove'),
      tone: 'danger',
    });
    if (!ok) return;
    setBusyId(harness.id);
    setError(null);
    setNotice(null);
    try {
      await deleteHarness(harness.id);
      setHarnesses((prev) => prev.filter((item) => item.id !== harness.id));
      setNotice(ta('harness.deleted', { label: harness.label }));
      onCatalogChanged?.();
    } catch (err) {
      setError(describeHostError(err, 'action'));
    } finally {
      setBusyId(null);
    }
  }

  async function handleSaveWorkspace() {
    if (!editTarget) return;
    setEditBusy(true);
    setError(null);
    try {
      const trimmed = editWorkspace.trim();
      const updated = await updateHarness(editTarget.id, {
        defaultWorkspace: trimmed.length > 0 ? trimmed : null,
      });
      setHarnesses((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
      setEditTarget(null);
      setNotice(ta('harness.workspaceUpdated', { label: updated.label }));
      onCatalogChanged?.();
    } catch (err) {
      setError(describeHostError(err, 'action'));
    } finally {
      setEditBusy(false);
    }
  }

  async function handleCreateCustom() {
    setAddError(null);
    const label = addLabel.trim();
    if (!label) {
      setAddError(ta('harness.errNameRequired'));
      return;
    }
    const payload: CustomHarnessInput = {
      kind: addKind,
      label,
      enabled: true,
      shareScope: addShare ? 'mesh_shared' : 'local_only',
      note: addNote.trim() || undefined,
    };
    if (addKind === 'custom_cli') {
      const argv = splitArgv(addCmd);
      if (argv.length === 0) {
        setAddError(ta('harness.errCmdRequired'));
        return;
      }
      payload.tuiArgv = argv;
      if (addWorkspace.trim()) payload.defaultWorkspace = addWorkspace.trim();
    } else {
      const url = addWebUrl.trim();
      if (!/^https?:\/\/.+/.test(url)) {
        setAddError(ta('harness.errWebUrl'));
        return;
      }
      payload.externalWeb = {
        url,
        accessMode: addAccessMode,
        launchPath: addLaunchPath.trim() || undefined,
      };
    }

    setAddBusy(true);
    try {
      const created = await createHarness(payload);
      setHarnesses((prev) => [created, ...prev]);
      setAddOpen(false);
      setAddLabel('');
      setAddCmd('');
      setAddWorkspace('');
      setAddLaunchPath('');
      setAddNote('');
      setAddShare(false);
      setNotice(ta('harness.added', { label: created.label }));
      onCatalogChanged?.();
    } catch (err) {
      setAddError(describeHostError(err, 'create'));
    } finally {
      setAddBusy(false);
    }
  }

  function renderHarnessCard(harness: HarnessView) {
    const installed = harness.kind === 'external_web' || harness.scan?.installed === true;
    const scanned = harness.scan != null;
    const isShared = harness.shareScope === 'mesh_shared';
    const mcpClient = harness.mcpClientId ? mcpMap.get(harness.mcpClientId) : undefined;
    const canTui =
      harness.capabilities.tui
      && harness.enabled
      && harness.allowed
      && (harness.tuiArgv.length > 0 || !harness.requiresExplicitArgv);
    const canWeb = harness.capabilities.nativeWebUi && harness.enabled && harness.allowed;
    const detectedPorts = harness.scan?.detectedWebPorts ?? [];
    const busy = busyId === harness.id;

    return (
      <article
        key={harness.id}
        className="flex flex-col justify-between gap-3 rounded-xl border border-slate-800 bg-slate-950/60 p-4 transition-colors hover:border-slate-700"
      >
        <div className="space-y-2.5">
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-sm font-semibold text-slate-100">{harness.label}</h3>
                <span className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 text-[11px] text-slate-400">
                  {KIND_LABEL_KEYS[harness.kind] ? ta(KIND_LABEL_KEYS[harness.kind]) : harness.kind}
                </span>
                {installed ? (
                  <span className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/10 px-1.5 py-0.5 text-[11px] text-emerald-200">
                    <CheckCircle2 aria-hidden="true" className="h-3 w-3" />
                    {harness.scan?.version ? ta('harness.readyVersion', { version: harness.scan.version }) : ta('harness.ready')}
                  </span>
                ) : scanned ? (
                  <span className="rounded border border-slate-700 bg-slate-900/70 px-1.5 py-0.5 text-[11px] text-slate-400">
                    {ta('harness.notDetected')}
                  </span>
                ) : (
                  <span className="rounded border border-slate-700 bg-slate-900/70 px-1.5 py-0.5 text-[11px] text-slate-400">
                    {ta('harness.pendingScan')}
                  </span>
                )}
              </div>
              {harness.note ? (
                <p className="mt-1 text-xs leading-relaxed text-slate-400">{harness.note}</p>
              ) : null}
            </div>

            <button
              type="button"
              disabled={!canWriteShare || busy || isMockEnabled()}
              onClick={() => void toggleShare(harness)}
              aria-pressed={isShared}
              className={`inline-flex min-h-10 items-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-medium transition-colors disabled:opacity-50 ${
                isShared
                  ? 'border-cyan-500/50 bg-cyan-500/15 text-cyan-200 hover:bg-cyan-500/25'
                  : 'border-slate-700 bg-slate-900 text-slate-300 hover:border-slate-600'
              }`}
            >
              {isShared ? (
                <>
                  <Share2 aria-hidden="true" className="h-3.5 w-3.5" />
                  {ta('harness.shared')}
                </>
              ) : (
                <>
                  <Shield aria-hidden="true" className="h-3.5 w-3.5" />
                  {ta('harness.localOnly')}
                </>
              )}
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
            {harness.capabilities.tui ? (
              <span className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-slate-300">
                <TerminalSquare aria-hidden="true" className="h-3 w-3 text-cyan-300" />
                {ta('harness.capTui')}
              </span>
            ) : null}
            {harness.capabilities.nativeWebUi ? (
              <span className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-slate-300">
                <Globe2 aria-hidden="true" className="h-3 w-3 text-violet-300" />
                {harness.externalWeb?.accessMode === 'mesh_direct'
                  ? ta('harness.capWebDirect')
                  : ta('harness.capWebTunnel')}
              </span>
            ) : null}
            {detectedPorts.map((port) => (
              <span
                key={port}
                className="rounded border border-emerald-500/40 bg-emerald-500/10 px-2 py-0.5 font-mono text-emerald-200"
              >
                {ta('harness.listeningPort', { port })}
              </span>
            ))}
            {harness.externalWeb?.url ? (
              <span className="max-w-full truncate rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-slate-400">
                {harness.externalWeb.url}
              </span>
            ) : null}
          </div>

          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-400">
            <span className="inline-flex items-center gap-1">
              <FolderOpen aria-hidden="true" className="h-3.5 w-3.5" />
              {ta('harness.defaultDirLabel')}
              <span className="font-mono text-slate-300">
                {harness.defaultWorkspace || ta('harness.defaultDirEmpty')}
              </span>
            </span>
            {harness.scan?.resolvedBinary ? (
              <span className="truncate font-mono text-[11px] text-slate-400" title={harness.scan.resolvedBinary}>
                {ta('harness.pathLabel', { path: harness.scan.resolvedBinary })}
              </span>
            ) : null}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 border-t border-slate-800/80 pt-3">
          {canTui ? (
            <button
              type="button"
              disabled={busy || isMockEnabled()}
              onClick={() => onOpenLocalTui(harness)}
              className="console-button"
            >
              <TerminalSquare aria-hidden="true" className="h-3.5 w-3.5" />
              {ta('harness.openTui')}
            </button>
          ) : null}
          {canWeb ? (
            <button
              type="button"
              disabled={busy || isMockEnabled()}
              onClick={() => onOpenLocalWeb(harness, detectedPorts[0])}
              className="console-button"
            >
              <Globe2 aria-hidden="true" className="h-3.5 w-3.5" />
              {detectedPorts.length > 0 ? ta('harness.connectWebPort', { port: detectedPorts[0] }) : ta('harness.openWeb')}
            </button>
          ) : null}
          {harness.kind !== 'external_web' ? (
            <button
              type="button"
              disabled={busy || isMockEnabled()}
              onClick={() => {
                setEditTarget(harness);
                setEditWorkspace(harness.defaultWorkspace ?? '');
              }}
              className="console-button"
            >
              <FolderOpen aria-hidden="true" className="h-3.5 w-3.5" />
              {ta('harness.defaultDirBtn')}
            </button>
          ) : null}
          {mcpClient ? (
            mcpClient.configured ? (
              <span className="inline-flex min-h-10 items-center gap-1 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 text-xs text-emerald-200">
                <Link2 aria-hidden="true" className="h-3.5 w-3.5" />
                {ta('harness.mcpConfigured')}
              </span>
            ) : mcpClient.injectable && mcpClient.exists ? (
              <a href="#agents-mcp" className="console-link" title={harness.mcpClientId ?? undefined}>
                {ta('harness.mcpGoConnect')}
              </a>
            ) : (
              <a href="#agents-mcp" className="console-link">
                {ta('harness.mcpViewConfig')}
              </a>
            )
          ) : null}
          {harness.kind !== 'builtin' ? (
            <button
              type="button"
              disabled={busy || isMockEnabled()}
              onClick={() => void handleDelete(harness)}
              className="console-button console-danger ml-auto"
            >
              <Trash2 aria-hidden="true" className="h-3.5 w-3.5" />
              {ta('common.remove')}
            </button>
          ) : null}
        </div>
      </article>
    );
  }

  return (
    <div className="space-y-5">
      <Section
        title={ta('harness.title')}
        description={ta('harness.desc')}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void loadDirectory(true)}
              disabled={scanning || sharingAll || isMockEnabled()}
              className="console-button console-primary"
            >
              <RefreshCw aria-hidden="true" className={`h-4 w-4 ${scanning ? 'animate-spin' : ''}`} />
              {scanning ? ta('harness.scanning') : ta('harness.scanBtn')}
            </button>
            {shareableUnshared.length > 0 ? (
              <button
                type="button"
                onClick={() => void shareAllReady()}
                disabled={!canWriteShare || scanning || sharingAll || busyId !== null || isMockEnabled()}
                className="console-button"
                title={ta('harness.shareAllTitleAttr')}
              >
                <Share2 aria-hidden="true" className="h-4 w-4" />
                {sharingAll ? ta('harness.sharingAll') : ta('harness.shareAllBtn', { count: shareableUnshared.length })}
              </button>
            ) : null}
            <button
              type="button"
              onClick={() => {
                setAddError(null);
                setAddOpen(true);
              }}
              disabled={scanning || sharingAll || isMockEnabled()}
              className="console-button"
            >
              <Plus aria-hidden="true" className="h-4 w-4" />
              {ta('harness.addCustomBtn')}
            </button>
          </div>
        }
      >
        <div className="mb-4 flex flex-wrap items-center gap-2 rounded-lg border border-slate-800 bg-slate-900/50 px-3 py-2 text-xs text-slate-300">
          <span className="inline-flex items-center gap-1.5">
            <span
              className={`h-2 w-2 rounded-full ${sharedCount > 0 ? 'bg-cyan-400' : 'bg-amber-400'}`}
              aria-hidden="true"
            />
            {ta('harness.statusSummary', { ready: installedCount, shared: sharedCount })}
          </span>
          <span className="rounded border border-slate-700 bg-slate-950/60 px-1.5 py-0.5 text-[11px] text-slate-300">
            {ta('harness.trustModeBadge', { mode: trust?.label ?? ta('harness.trustModeUnknown') })}
          </span>
          <span>
            {ta('harness.statReady')}<strong className="text-slate-200">{installedCount}</strong>
          </span>
          <span>
            {ta('harness.statShared')}<strong className={sharedCount > 0 ? 'text-cyan-300' : 'text-amber-300'}>{sharedCount}</strong>
            {installedCount > 0 && sharedCount === 0 ? (
              <span className="ml-1 text-amber-300/90">{ta('harness.statSharedHint')}</span>
            ) : null}
          </span>
          {resolvedHome ? (
            <span className="font-mono text-slate-400">{ta('harness.resolvedHome', { home: resolvedHome })}</span>
          ) : null}
          {workspaceRoots.length > 0 ? (
            <span className="font-mono text-slate-400">
              {ta('harness.workspaceRoots', { roots: workspaceRoots.join(', ') })}
            </span>
          ) : null}
        </div>

        {error ? (
          <div className="mb-4">
            <StateBanner kind="error" message={ta('harness.opError')} detail={error} onRetry={() => void loadDirectory(false)} />
          </div>
        ) : null}
        {notice ? (
          <p
            role="status"
            className="mb-4 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-200"
          >
            <span>{notice}</span>
            {shareUndo && shareUndo.length > 0 ? (
              <button
                type="button"
                onClick={() => void undoShare()}
                disabled={!canWriteShare || busyId !== null || sharingAll}
                className="rounded border border-emerald-400/50 px-2 py-0.5 text-[11px] text-emerald-100 hover:bg-emerald-500/20 disabled:opacity-40"
              >
                {ta('harness.shareUndo')}
              </button>
            ) : null}
          </p>
        ) : null}

        {loading && harnesses.length === 0 ? (
          <StateBanner kind="loading" message={ta('harness.loadingList')} />
        ) : harnesses.length === 0 ? (
          <StateBanner
            kind="empty"
            message={ta('harness.emptyTitle')}
            detail={isMockEnabled() ? ta('harness.emptyMock') : ta('harness.emptyLive')}
          />
        ) : (
          <div className="space-y-5">
            <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
              {readyHarnesses.map(renderHarnessCard)}
            </div>

            {uninstalledHarnesses.length > 0 ? (
              <div className="space-y-3 border-t border-slate-800/80 pt-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="text-xs text-slate-400">
                    {ta('harness.uninstalledNote', { count: uninstalledHarnesses.length })}
                  </p>
                  <button
                    type="button"
                    onClick={() => setShowUninstalled((v) => !v)}
                    className="console-button"
                  >
                    {showUninstalled ? ta('harness.collapseUninstalled') : ta('harness.expandUninstalled', { count: uninstalledHarnesses.length })}
                  </button>
                </div>
                {showUninstalled ? (
                  <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
                    {uninstalledHarnesses.map(renderHarnessCard)}
                  </div>
                ) : null}
              </div>
            ) : null}
          </div>
        )}
      </Section>

      <Modal
        open={addOpen}
        onClose={() => setAddOpen(false)}
        title={ta('harness.addModalTitle')}
        footer={
          <>
            <button type="button" className="console-button" onClick={() => setAddOpen(false)}>
              {ta('common.cancel')}
            </button>
            <button
              type="button"
              className="console-button console-primary"
              disabled={addBusy}
              onClick={() => void handleCreateCustom()}
            >
              {addBusy ? ta('common.saving') : ta('common.save')}
            </button>
          </>
        }
      >
        <div className="space-y-4 text-sm">
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => setAddKind('custom_cli')}
              aria-pressed={addKind === 'custom_cli'}
              className={`console-button ${addKind === 'custom_cli' ? 'console-primary' : ''}`}
            >
              <TerminalSquare aria-hidden="true" className="h-4 w-4" />
              {ta('harness.kindCustomBtn')}
            </button>
            <button
              type="button"
              onClick={() => setAddKind('external_web')}
              aria-pressed={addKind === 'external_web'}
              className={`console-button ${addKind === 'external_web' ? 'console-primary' : ''}`}
            >
              <Globe2 aria-hidden="true" className="h-4 w-4" />
              {ta('harness.kindWebBtn')}
            </button>
          </div>

          {addError ? (
            <p className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
              {addError}
            </p>
          ) : null}

          <label className="block space-y-1">
            <span className="text-xs text-slate-300">{ta('harness.labelField')}</span>
            <input
              type="text"
              className="console-input w-full"
              placeholder={addKind === 'custom_cli' ? ta('harness.labelPlaceholderCli') : ta('harness.labelPlaceholderWeb')}
              value={addLabel}
              onChange={(e) => setAddLabel(e.target.value)}
            />
          </label>

          {addKind === 'custom_cli' ? (
            <>
              <label className="block space-y-1">
                <span className="text-xs text-slate-300">{ta('harness.cmdField')}</span>
                <input
                  type="text"
                  className="console-input w-full font-mono"
                  placeholder={ta('harness.cmdPlaceholder')}
                  value={addCmd}
                  onChange={(e) => setAddCmd(e.target.value)}
                />
              </label>
              <label className="block space-y-1">
                <span className="text-xs text-slate-300">{ta('harness.workspaceField')}</span>
                <input
                  type="text"
                  className="console-input w-full font-mono"
                  placeholder={ta('harness.workspacePlaceholder')}
                  value={addWorkspace}
                  onChange={(e) => setAddWorkspace(e.target.value)}
                />
              </label>
            </>
          ) : (
            <>
              <label className="block space-y-1">
                <span className="text-xs text-slate-300">{ta('harness.webUrlField')}</span>
                <input
                  type="url"
                  className="console-input w-full font-mono"
                  placeholder={ta('harness.webUrlPlaceholder')}
                  value={addWebUrl}
                  onChange={(e) => setAddWebUrl(e.target.value)}
                />
              </label>
              <div className="space-y-1.5">
                <span className="block text-xs text-slate-300">{ta('harness.accessModeLabel')}</span>
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => setAddAccessMode('tunnel')}
                    aria-pressed={addAccessMode === 'tunnel'}
                    className={`console-button ${addAccessMode === 'tunnel' ? 'console-primary' : ''}`}
                  >
                    {ta('harness.accessTunnel')}
                  </button>
                  <button
                    type="button"
                    onClick={() => setAddAccessMode('mesh_direct')}
                    aria-pressed={addAccessMode === 'mesh_direct'}
                    className={`console-button ${addAccessMode === 'mesh_direct' ? 'console-primary' : ''}`}
                  >
                    {ta('harness.accessDirect')}
                  </button>
                </div>
              </div>
              <label className="block space-y-1">
                <span className="text-xs text-slate-300">{ta('harness.launchPathField')}</span>
                <input
                  type="text"
                  className="console-input w-full font-mono"
                  placeholder="/app"
                  value={addLaunchPath}
                  onChange={(e) => setAddLaunchPath(e.target.value)}
                />
              </label>
            </>
          )}

          <label className="block space-y-1">
            <span className="text-xs text-slate-300">{ta('harness.noteField')}</span>
            <input
              type="text"
              className="console-input w-full"
              placeholder={ta('harness.notePlaceholder')}
              value={addNote}
              onChange={(e) => setAddNote(e.target.value)}
            />
          </label>

          <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={addShare}
              onChange={(e) => setAddShare(e.target.checked)}
              className="h-4 w-4 rounded border-slate-600"
            />
            {ta('harness.shareCheckbox')}
          </label>
        </div>
      </Modal>

      <Modal
        open={editTarget !== null}
        onClose={() => setEditTarget(null)}
        title={ta('harness.editModalTitle', { label: editTarget?.label ?? '' })}
        size="sm"
        footer={
          <>
            <button type="button" className="console-button" onClick={() => setEditTarget(null)}>
              {ta('common.cancel')}
            </button>
            <button
              type="submit"
              form="harness-edit-ws-form"
              className="console-button console-primary"
              disabled={editBusy}
            >
              {editBusy ? ta('common.saving') : ta('common.save')}
            </button>
          </>
        }
      >
        <form
          id="harness-edit-ws-form"
          onSubmit={(event) => {
            event.preventDefault();
            if (!editBusy) void handleSaveWorkspace();
          }}
        >
          <label className="block space-y-1.5 text-sm">
            <span className="text-xs text-slate-300">{ta('harness.editWorkspaceField')}</span>
            <input
              type="text"
              className="console-input w-full font-mono"
              placeholder={workspaceRoots[0] ?? ta('harness.editWorkspacePlaceholder')}
              value={editWorkspace}
              onChange={(e) => setEditWorkspace(e.target.value)}
            />
            {workspaceRoots.length > 0 ? (
              <span className="block text-xs text-slate-400">
                {ta('harness.editRootsHint', { roots: workspaceRoots.join(', ') })}
              </span>
            ) : null}
          </label>
        </form>
      </Modal>

      {confirmDialog}
    </div>
  );
}
