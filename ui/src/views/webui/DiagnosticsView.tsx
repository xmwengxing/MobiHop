/**
 * WebUI「网络体检与优化」与「日志与排障」视图：
 * - optimize-doctor：全量网络体检报告、一键低风险优化、外部人工建议、历史与前后对比、为什么走中继；
 * - optimize-profiles：4 个内置优化场景方案 + 用户自定义场景方案（保存 / 切换应用并复测 / 导入导出）；
 * - optimize-stun：STUN 与 UDP 穿透探测；
 * - diagnostics-events：事件时间线、实时事件、最近路径切换（直连 ⇄ 中继）与 Webhook 推送；
 * - diagnostics-logs：运行日志尾部与运行时日志级别切换；
 * - diagnostics-bundle：本机脱敏诊断包导出（不上传任何端点）。
 *
 * 与 GUI 共用同一份后端报告结构（`/api/v1/doctor/*`），不在前端重算分数或评级。
 * 纪律：
 * - 没有测量结果的项以“提示 / 未测量”出现，不以“通过”填充；
 * - 历史与导出只含本机报告，不含 Token / PSK / 配置原文；
 * - 修复只对低风险动作开放入口，中高风险只给建议（或在场景方案里二次确认）。
 */

import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ArrowRight,
  Clock,
  Download,
  FileText,
  Gauge,
  History,
  ListChecks,
  Package,
  Radio,
  RefreshCw,
  Route as RouteIcon,
  ShieldCheck,
  Stethoscope,
  Wrench,
} from 'lucide-react';
import {
  ApiError,
  applyDoctorFix,
  exportDiagBundle,
  fetchDoctorHistory,
  fetchLatestDoctorReport,
  fetchLogLevel,
  fetchLogTail,
  fetchStatus,
  fetchTransportPolicy,
  optimizeDoctor,
  runDoctor,
  setLogLevel,
} from '../../api/client';
import {
  DOCTOR_GRADE_META,
  DOCTOR_RISK_META,
  DOCTOR_SEVERITY_META,
  MANUAL_PRIORITY_META,
  downloadBlob,
  downloadText,
  formatBytes,
  lowRiskActions,
  reportFilename,
  reportToJson,
  reportToMarkdown,
} from '../../api/doctor';
import type {
  DoctorAction,
  DoctorCheck,
  DoctorComparison,
  DoctorGrade,
  DoctorReport,
  DoctorRisk,
  LogLevelView,
  LogTail,
  PathDecision,
  StatusSnapshot,
} from '../../api/types';
import {
  AgentRpcStream,
  CapabilityBadge,
  CopyButton,
  EventStream,
  EventTimeline,
  Modal,
  PageHeader,
  Section,
  StateBanner,
  useConfirm,
} from '../../components';
import { formatBps } from '../../components/StatusCard';
import { useApi } from '../../hooks/useApi';
import { OptimizationProfilesPanel } from '../../components/OptimizationProfilesPanel';
import { WebhookCard } from '../../components/WebhookCard';
import { useBackendStatus } from '../../hooks/useBackendStatus';
import { useCapabilities } from '../../hooks/useCapabilities';
import { useDemoMode } from '../../hooks/useDemoMode';
import { useLiveRefresh } from '../../hooks/useLiveRefresh';
import { useUnsavedChanges } from '../../hooks/useUnsavedChanges';
import { useVisibilityRefresh } from '../../hooks/useVisibilityRefresh';
import type { UseWebSocketResult } from '../../hooks/useWebSocket';
import { useI18n, type MessageParams } from '../../i18n';
import { tAgents, type AgentsMessageKey } from '../../i18n/agents';
import { StunProbePanel } from '../RoutingDoctorView';

type TaFn = (key: AgentsMessageKey, params?: MessageParams) => string;

const SEVERITY_LABEL_KEY: Record<DoctorCheck['severity'], AgentsMessageKey> = {
  error: 'diag.sev.error',
  warning: 'diag.sev.warning',
  info: 'diag.sev.info',
  ok: 'diag.sev.ok',
};

const GRADE_LABEL_KEY: Record<DoctorGrade, AgentsMessageKey> = {
  excellent: 'diag.grade.excellent',
  good: 'diag.grade.good',
  fair: 'diag.grade.fair',
  poor: 'diag.grade.poor',
  critical: 'diag.grade.critical',
};

const RISK_LABEL_KEY: Record<DoctorRisk, AgentsMessageKey> = {
  low: 'diag.risk.low',
  medium: 'diag.risk.medium',
  high: 'diag.risk.high',
};

const CATEGORY_LABEL_KEY: Record<string, AgentsMessageKey> = {
  system: 'diag.cat.system',
  address: 'diag.cat.address',
  connectivity: 'diag.cat.connectivity',
  nat: 'diag.cat.nat',
  transport: 'diag.cat.transport',
  quality: 'diag.cat.quality',
  security: 'diag.cat.security',
};

const MANUAL_CATEGORY_KEY: Record<string, AgentsMessageKey> = {
  hardware: 'diag.manualCat.hardware',
  wifi: 'diag.manualCat.wifi',
  router: 'diag.manualCat.router',
  modem_isp: 'diag.manualCat.modem_isp',
  firewall: 'diag.manualCat.firewall',
  relay: 'diag.manualCat.relay',
};

const MANUAL_PRIORITY_KEY: Record<string, AgentsMessageKey> = {
  high: 'diag.manualPrio.high',
  medium: 'diag.manualPrio.medium',
  low: 'diag.manualPrio.low',
};

function comparisonHeadlineText(comparison: DoctorComparison, ta: TaFn): string {
  if (comparison.scoreDelta > 0) return ta('diag.cmp.up', { delta: comparison.scoreDelta });
  if (comparison.scoreDelta === 0) return ta('diag.cmp.same');
  return ta('diag.cmp.down', { delta: Math.abs(comparison.scoreDelta) });
}

/** 严重度徽章。 */
function SeverityBadge({ severity }: { severity: DoctorCheck['severity'] }) {
  const { locale } = useI18n();
  const ta: TaFn = (key, params) => tAgents(key, params, locale);
  const meta = DOCTOR_SEVERITY_META[severity];
  return (
    <span className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] ${meta.badgeClass}`}>
      <span aria-hidden="true" className={`h-1.5 w-1.5 rounded-full ${meta.dotClass}`} />
      {ta(SEVERITY_LABEL_KEY[severity])}
    </span>
  );
}

/** 单项修复前后变化。 */
function DeltaBadge({ before, after }: { before: DoctorCheck['severity']; after: DoctorCheck['severity'] }) {
  const { locale } = useI18n();
  const ta: TaFn = (key, params) => tAgents(key, params, locale);
  const meta = DOCTOR_SEVERITY_META;
  return (
    <span className="inline-flex items-center gap-1 text-[10px] text-slate-400">
      <span className={meta[before].badgeClass.split(' ').find((c) => c.startsWith('text-'))}>{ta(SEVERITY_LABEL_KEY[before])}</span>
      <ArrowRight aria-hidden="true" className="h-3 w-3" />
      <span className={meta[after].badgeClass.split(' ').find((c) => c.startsWith('text-'))}>{ta(SEVERITY_LABEL_KEY[after])}</span>
    </span>
  );
}

/**
 * “为什么走中继”的解释。
 *
 * 只用报告与 `/api/v1/status` 中**已有**的字段；缺数据时明确写“未知”，不猜原因。
 */
function relayExplanation(
  report: DoctorReport | null,
  status: StatusSnapshot | null,
  ta: TaFn,
): { headline: string; reasons: string[]; unknown: boolean } {
  const reasons: string[] = [];
  let unknown = true;
  const natCheck = report?.checks.find((check) => check.id === 'nat-type');
  const udpCheck = report?.checks.find((check) => check.id === 'udp-outbound');
  const tier = status?.pathTier ?? null;
  const relayName = status?.relayName ?? null;
  const natType = status?.natTypeDetected ?? null;

  if (tier) {
    unknown = false;
    reasons.push(
      tier === 'direct'
        ? ta('diag.relay.direct')
        : tier === 'relay'
          ? ta('diag.relay.relay', { name: relayName ? ta('diag.relay.relayNameSuffix', { name: relayName }) : '' })
          : tier === 'peer-relay'
            ? ta('diag.relay.peerRelay')
            : ta('diag.relay.unknownTier'),
    );
  }
  if (natType) {
    unknown = false;
    reasons.push(ta('diag.relay.natMeasured', { natType }));
    if (/nat4|symmetric/i.test(natType)) {
      reasons.push(ta('diag.relay.natSymmetric'));
    }
  } else {
    reasons.push(ta('diag.relay.natUnknown'));
  }
  if (udpCheck) {
    if (udpCheck.severity === 'warning') {
      reasons.push(ta('diag.relay.udpWarn'));
    } else if (udpCheck.severity === 'ok') {
      reasons.push(ta('diag.relay.udpOk'));
    } else {
      reasons.push(ta('diag.relay.udpUnknown'));
    }
  }
  if (tier === 'direct' && natCheck?.severity === 'warning') {
    reasons.push(ta('diag.relay.directNatWarn'));
  }
  if (!status) {
    reasons.push(ta('diag.relay.noStatus'));
  }
  return {
    headline:
      tier === 'direct'
        ? ta('diag.relay.headlineDirect')
        : tier === 'relay' || tier === 'peer-relay'
          ? ta('diag.relay.headlineRelay')
          : ta('diag.relay.headlineUnknown'),
    reasons,
    unknown,
  };
}

const PATH_CODE_KEY: Record<string, AgentsMessageKey> = {
  direct_link_lost: 'diag.path.direct_link_lost',
  direct_egress_fallback: 'diag.path.direct_egress_fallback',
  punch_upgrade: 'diag.path.punch_upgrade',
};

function pathEvidenceText(evidence: PathDecision['evidence'], ta: TaFn): string {
  const parts: string[] = [];
  if (evidence.relay) parts.push(ta('diag.ev.relay', { value: evidence.relay }));
  if (evidence.candidate) parts.push(ta('diag.ev.candidate', { value: evidence.candidate }));
  if (evidence.addr) parts.push(ta('diag.ev.addr', { value: evidence.addr }));
  if (evidence.dualEntry !== null) parts.push(ta('diag.ev.dualEntry', { value: evidence.dualEntry ? ta('diag.ev.yes') : ta('diag.ev.no') }));
  if (evidence.hasDescriptor !== null) {
    parts.push(ta('diag.ev.hasDescriptor', { value: evidence.hasDescriptor ? ta('diag.ev.yes') : ta('diag.ev.no') }));
  }
  if (evidence.configuredPeer !== null) {
    parts.push(ta('diag.ev.configuredPeer', { value: evidence.configuredPeer ? ta('diag.ev.yes') : ta('diag.ev.no') }));
  }
  return parts.length > 0 ? parts.join(' · ') : ta('diag.ev.empty');
}

export function DiagnosticsView({ socket, tab = 'doctor' }: { socket: UseWebSocketResult; tab?: string }) {
  const { locale, formatDateTime: fmtDateTime } = useI18n();
  const ta: TaFn = useCallback((key, params) => tAgents(key, params, locale), [locale]);
  const [confirm, confirmDialog] = useConfirm();
  const caps = useCapabilities();
  const backend = useBackendStatus();
  const statusQuery = useApi(() => fetchStatus());
  const policyQuery = useApi(() => fetchTransportPolicy());
  const demo = useDemoMode();
  const runCap = caps.get('doctor.run');
  const fixCap = caps.get('doctor.fix');
  const historyCap = caps.get('doctor.history');
  const logs = caps.get('logs.read');
  const logLevelCap = caps.get('logs.level.write');
  const exportCap = caps.get('observability.export');

  const [report, setReport] = useState<DoctorReport | null>(null);
  const [history, setHistory] = useState<DoctorReport[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [historyOpen, setHistoryOpen] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [logTail, setLogTail] = useState<LogTail | null>(null);
  const [logLevel, setLogLevelView] = useState<LogLevelView | null>(null);
  const [logError, setLogError] = useState<string | null>(null);
  const [logLoading, setLogLoading] = useState(false);
  const [logAuto, setLogAuto] = useState(false);
  const [draftLevel, setLevelDraft] = useState<string | null>(null);
  const levelDraft = draftLevel ?? logLevel?.level ?? '';
  const [levelBusy, setLevelBusy] = useState(false);
  const [bundleBusy, setBundleBusy] = useState(false);
  const [bundleError, setBundleError] = useState<string | null>(null);
  const [bundleNotice, setBundleNotice] = useState<string | null>(null);

  const live = socket.status === 'open' && !demo;
  const canRun = caps.canWrite('doctor.run');
  const canFix = caps.canWrite('doctor.fix');
  const canExport = caps.canWrite('observability.export');
  const status = backend.online && !statusQuery.error ? statusQuery.data : null;
  const stats = live && backend.online ? socket.stats : null;
  useUnsavedChanges(draftLevel !== null || levelBusy);

  useEffect(() => {
    const timer = window.setInterval(() => {
      if (!document.hidden) policyQuery.reload();
    }, 5000);
    return () => window.clearInterval(timer);
  }, [policyQuery.reload]);

  // 传输策略轮询在页面隐藏时停摆，回到可见时补拉一次（否则策略代次显示滞后）。
  useVisibilityRefresh(() => policyQuery.reload());

  const loadExisting = useCallback(async () => {
    try {
      const latest = await fetchLatestDoctorReport();
      setReport(latest);
      setSelectedId(latest.id);
    } catch (cause) {
      if (!(cause instanceof ApiError && cause.status === 404)) setError(cause instanceof Error ? cause.message : String(cause));
    }
    try {
      const res = await fetchDoctorHistory(10);
      setHistory(res.reports);
    } catch {
      /* 历史不可用不影响当前报告 */
    }
  }, []);

  useEffect(() => {
    void loadExisting();
  }, [loadExisting]);

  const loadLogs = useCallback(async (silent = false) => {
    if (!silent) setLogLoading(true);
    try {
      const [tail, level] = await Promise.all([fetchLogTail(200), fetchLogLevel()]);
      setLogTail(tail);
      setLogLevelView(level);
      setLogError(null);
    } catch (err) {
      setLogError(err instanceof Error ? err.message : String(err));
    } finally {
      if (!silent) setLogLoading(false);
    }
  }, []);

  useEffect(() => {
    if (tab === 'logs' && backend.online) void loadLogs();
  }, [tab, backend.online, loadLogs]);

  useEffect(() => {
    if (tab !== 'logs' || !logAuto || levelBusy || !backend.online) return;
    const timer = setInterval(() => { if (!document.hidden) void loadLogs(true); }, 5000);
    return () => clearInterval(timer);
  }, [tab, logAuto, loadLogs, levelBusy, backend.online]);

  // 日志尾部不走 useApi（自带轮询），因此单独订阅可见性补拉与跨窗口刷新。
  const logsLive = tab === 'logs' && backend.online;
  useVisibilityRefresh(() => { if (logsLive) void loadLogs(true); }, logsLive);
  useLiveRefresh(() => { if (logsLive) void loadLogs(true); }, logsLive);

  async function handleLevelSwitch() {
    if (logError || !levelDraft || !logLevel?.writable || !caps.canWrite('logs.level.write')) return;
    const ok = await confirm({
      title: ta('diag.logLevel.confirmTitle', { level: levelDraft }),
      message: ta('diag.logLevel.confirmMessage'),
      confirmText: ta('diag.logLevel.confirmText'),
    });
    if (!ok) return;
    setLevelBusy(true);
    setLogError(null);
    try {
      const level = await setLogLevel(levelDraft);
      setLogLevelView(level);
      setLevelDraft(null);
      setNotice(ta('diag.logLevel.switched', { level: level.level ?? levelDraft }));
    } catch (err) {
      setLogError(err instanceof Error ? err.message : String(err));
    } finally {
      setLevelBusy(false);
    }
  }

  async function handleRun() {
    if (!canRun) return;
    setBusy('run');
    setError(null);
    setNotice(null);
    try {
      const next = await runDoctor();
      setReport(next);
      setSelectedId(next.id);
      const res = await fetchDoctorHistory(10);
      setHistory(res.reports);
      setNotice(
        ta('diag.doctor.doneNotice', {
          score: next.score,
          grade: ta(GRADE_LABEL_KEY[next.grade]),
          warning: next.summary.warning,
          error: next.summary.error,
          info: next.summary.info,
        }),
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  }

  async function handleFix(action: DoctorAction) {
    if (!report || !canFix) return;
    const ok = await confirm({
      title: ta('diag.doctor.fixConfirmTitle', { label: action.label }),
      message: action.description,
      detail: ta('diag.doctor.fixConfirmDetail'),
      confirmText: ta('diag.doctor.fixConfirmText'),
    });
    if (!ok) return;
    setBusy(`fix:${action.id}`);
    setError(null);
    setNotice(null);
    try {
      const result = await applyDoctorFix(report.id, action.id);
      setReport(result.report);
      setSelectedId(result.report.id);
      const res = await fetchDoctorHistory(10);
      setHistory(res.reports);
      setNotice(`${result.message} (${comparisonHeadlineText(result.comparison, ta)})`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  }

  async function handleOptimizeAll() {
    if (!report || !canFix || fixes.length === 0) return;
    const anyRestart = fixes.some(({ action }) => action.requiresRestart);
    const ok = await confirm({
      title: ta('diag.doctor.optAllTitle', { count: fixes.length }),
      message: fixes
        .map(({ action }) => `• ${action.label}${action.requiresRestart ? ta('diag.doctor.optAllRestartTag') : ta('diag.doctor.optAllLiveTag')}`)
        .join('\n'),
      detail: ta('diag.doctor.optAllDetail'),
      confirmText: anyRestart ? ta('diag.doctor.optAllConfirmRestart') : ta('diag.doctor.optAllConfirm'),
    });
    if (!ok) return;
    setBusy('optimize-all');
    setError(null);
    setNotice(null);
    try {
      const result = await optimizeDoctor(report.id);
      setReport(result.report);
      setSelectedId(result.report.id);
      const res = await fetchDoctorHistory(10);
      setHistory(res.reports);
      const skippedText = result.skipped.length > 0 ? ta('diag.doctor.skippedSuffix', { count: result.skipped.length }) : '';
      setNotice(`${result.message} (${comparisonHeadlineText(result.comparison, ta)}${skippedText})`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  }

  function selectReport(item: DoctorReport) {
    setReport(item);
    setSelectedId(item.id);
    setNotice(null);
    setError(null);
  }

  /**
   * 导出诊断包：与 CLI `mobihop diag export` 同一份采集与脱敏实现，
   * 包在本机生成后直接回给浏览器，**不上传任何端点**。
   */
  async function handleExportBundle() {
    if (!canExport || bundleBusy) return;
    setBundleBusy(true);
    setBundleError(null);
    setBundleNotice(null);
    try {
      const { blob, fileName } = await exportDiagBundle();
      downloadBlob(fileName, blob);
      setBundleNotice(
        ta('diag.bundle.exported', { fileName, size: formatBytes(blob.size) }),
      );
    } catch (err) {
      setBundleError(err instanceof Error ? err.message : String(err));
    } finally {
      setBundleBusy(false);
    }
  }

  const fixes = report ? lowRiskActions(report) : [];
  const anyFixRequiresRestart = fixes.some(({ action }) => action.requiresRestart);
  const manualRecs = report?.manualRecommendations ?? [];
  const grouped = useMemo(() => {
    if (!report) return [];
    const order = ['system', 'address', 'connectivity', 'nat', 'transport', 'quality', 'security'];
    return order
      .map((category) => ({
        category,
        label: CATEGORY_LABEL_KEY[category] ? ta(CATEGORY_LABEL_KEY[category]) : category,
        checks: report.checks.filter((check) => check.category === category),
      }))
      .filter((group) => group.checks.length > 0);
  }, [report, ta]);
  const relay = useMemo(() => relayExplanation(report, status, ta), [report, status, ta]);
  const historyList = history.length === 0 ? (
    <div className="rounded-lg border border-dashed border-slate-800 px-3 py-6 text-center">
      <p className="text-xs text-slate-400">{ta('diag.history.empty')}</p>
    </div>
  ) : (
    <ul className="max-h-[60vh] space-y-1.5 overflow-y-auto pr-1">
      {history.map((item) => (
        <li key={item.id}>
          <button
            type="button"
            onClick={() => { selectReport(item); setHistoryOpen(false); }}
            className={`w-full rounded-lg border px-2.5 py-2 text-left transition-colors ${
              selectedId === item.id
                ? 'border-cyan-500/40 bg-cyan-500/10'
                : 'border-slate-800 bg-slate-950/40 hover:border-slate-700'
            }`}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-[11px] text-slate-200">{fmtDateTime(item.generatedAtMs)}</span>
              <span className={`text-xs font-semibold ${DOCTOR_GRADE_META[item.grade].className}`}>
                {item.score} · {ta(GRADE_LABEL_KEY[item.grade])}
              </span>
            </div>
            <div className="mt-0.5 flex flex-wrap gap-1.5 text-[9px] text-slate-500">
              <span>{ta('diag.history.warn', { count: item.summary.warning })}</span>
              <span>{ta('diag.history.err', { count: item.summary.error })}</span>
              {item.appliedAction ? <span>{ta('diag.history.applied', { label: item.appliedAction.label })}</span> : null}
            </div>
          </button>
        </li>
      ))}
    </ul>
  );

  return (
    <div className="space-y-5">
      {tab === 'doctor' ? <>
      <PageHeader
        title={ta('diag.doctor.title')}
        description={ta('diag.doctor.desc')}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <a
              href="#optimize-profiles"
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900/60 px-3 py-1.5 text-xs text-slate-200 hover:border-cyan-500/40 hover:text-cyan-200"
            >
              {ta('diag.doctor.manageProfiles')}<ArrowRight aria-hidden="true" className="h-3.5 w-3.5" />
            </a>
            <button
              type="button"
              onClick={handleRun}
              disabled={!canRun || busy !== null}
              title={canRun ? ta('diag.doctor.runTitle') : runCap.reason ?? ta('diag.doctor.runUnavailable')}
              className={`inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs ${
                canRun
                  ? 'border-cyan-500/40 bg-cyan-500/10 text-cyan-200 hover:bg-cyan-500/20'
                  : 'cursor-not-allowed border-slate-800 bg-slate-900 text-slate-500'
              }`}
            >
              <Stethoscope aria-hidden="true" className="h-3.5 w-3.5" />
              {busy === 'run' ? ta('diag.doctor.running') : report ? ta('diag.doctor.rerun') : ta('diag.doctor.start')}
            </button>
          </div>
        }
      />

      {error ? (
        <div className="rounded-xl border border-rose-500/30 bg-rose-500/5 px-4 py-3 text-xs text-rose-100">
          {ta('diag.doctor.failedPrefix', { error })}
        </div>
      ) : null}
      {notice ? (
        <div className="rounded-xl border border-sky-500/30 bg-sky-500/5 px-4 py-3 text-xs text-sky-100/80">{notice}</div>
      ) : null}

      <details className="console-card">
      <summary className="cursor-pointer text-sm font-semibold">{ta('diag.obs.summary')}</summary>
      <Section
        title={ta('diag.obs.title')}
        description={ta('diag.obs.desc')}
        icon={<Gauge className="h-4 w-4" />}
        actions={<CapabilityBadge status={caps.get('overview.read').status} />}
      >
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <Observation label={ta('diag.obs.controlPlane')} value={demo ? ta('diag.obs.demoData') : backend.online ? ta('common.online') : backend.connection === 'unauthorized' ? ta('diag.obs.unauthorized') : ta('diag.obs.unreachable')} tone={backend.online ? 'ok' : 'warn'} />
          <Observation label={ta('diag.obs.eventStream')} value={demo ? 'DEMO' : socket.status} tone={live ? 'ok' : 'warn'} />
          <Observation label={ta('diag.obs.peersUp')} value={`${stats?.peersUp ?? '—'}`} />
          <Observation label={ta('diag.obs.throughput')} value={`${formatBps(stats?.txBps)} / ${formatBps(stats?.rxBps)}`} />
          <Observation label={ta('diag.obs.nat')} value={stats?.natTypeDetected ?? status?.natTypeDetected ?? ta('diag.obs.noData')} />
          <Observation label={ta('diag.obs.path')} value={stats?.pathTier ?? status?.pathTier ?? ta('diag.obs.noData')} />
          <Observation
            label={ta('diag.obs.rtt')}
            value={stats?.rttMs == null ? ta('diag.obs.noData') : `${stats.rttMs} ms`}
          />
          <Observation
            label={ta('diag.obs.loss')}
            value={stats?.lossRate == null ? ta('diag.obs.noData') : `${(stats.lossRate * 100).toFixed(2)}%`}
          />
        </div>
      </Section>
      <p className="text-xs text-slate-400">{caps.data ? ta('diag.obs.capLine', { api: caps.data.api, schema: caps.data.schemaVersion, version: caps.data.version }) : caps.error ?? ta('diag.obs.capUnavailable')}</p>
      </details>

      {report ? (
        <>
          <Section
            title={ta('diag.report.title')}
            description={ta('diag.report.desc', { time: fmtDateTime(report.generatedAtMs), duration: report.durationMs, platform: report.platform, version: report.appVersion })}
            icon={<Stethoscope className="h-4 w-4" />}
            actions={
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => setHistoryOpen(true)}
                  disabled={history.length === 0}
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900/60 px-2.5 py-1 text-[11px] text-slate-300 hover:border-cyan-500/40 hover:text-cyan-200 disabled:cursor-not-allowed disabled:opacity-40"
                >
                  <History aria-hidden="true" className="h-3 w-3" />{ta('diag.report.historyBtn')}{history.length > 0 ? ` (${history.length})` : ''}
                </button>
                <CapabilityBadge status={historyCap.status} label={ta('diag.report.historyBadge')} />
                <button
                  type="button"
                  onClick={() =>
                    downloadText(reportFilename(report, 'json'), reportToJson(report), 'application/json')
                  }
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 px-2.5 py-1 text-[11px] text-slate-300 hover:border-slate-600"
                >
                  <Download aria-hidden="true" className="h-3 w-3" />{ta('diag.report.exportJson')}
                </button>
                <button
                  type="button"
                  onClick={() =>
                    downloadText(reportFilename(report, 'md'), reportToMarkdown(report), 'text/markdown')
                  }
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 px-2.5 py-1 text-[11px] text-slate-300 hover:border-slate-600"
                >
                  <Download aria-hidden="true" className="h-3 w-3" />{ta('diag.report.exportMd')}
                </button>
              </div>
            }
          >
            <div className="flex flex-wrap items-center gap-4">
              <div className={`flex h-20 w-20 flex-col items-center justify-center rounded-full ring-2 ${DOCTOR_GRADE_META[report.grade].ring} bg-slate-950/60`}>
                <span className={`text-2xl font-semibold leading-none ${DOCTOR_GRADE_META[report.grade].className}`}>
                  {report.score}
                </span>
                <span className="mt-0.5 text-[10px] text-slate-500">/ 100</span>
              </div>
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className={`text-sm font-semibold ${DOCTOR_GRADE_META[report.grade].className}`}>
                    {ta(GRADE_LABEL_KEY[report.grade])}
                  </span>
                  <span className="rounded border border-slate-700 px-1.5 py-0.5 text-[10px] text-slate-400">
                    {ta('diag.report.okCount', { count: report.summary.ok })}
                  </span>
                  <span className="rounded border border-sky-500/40 bg-sky-500/10 px-1.5 py-0.5 text-[10px] text-sky-200">
                    {ta('diag.report.infoCount', { count: report.summary.info })}
                  </span>
                  <span className="rounded border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 text-[10px] text-amber-200">
                    {ta('diag.report.warnCount', { count: report.summary.warning })}
                  </span>
                  <span className="rounded border border-rose-500/40 bg-rose-500/10 px-1.5 py-0.5 text-[10px] text-rose-200">
                    {ta('diag.report.errCount', { count: report.summary.error })}
                  </span>
                </div>
                <p className="mt-1 text-[11px] leading-relaxed text-slate-500">{report.note}</p>
                <p className="mt-1 font-mono text-[10px] text-slate-600">
                  {report.id} · {report.nodeId ?? '—'} · {report.networkName ?? '—'}
                </p>
              </div>
            </div>

            {report.comparison ? (
              <div className="mt-4 rounded-xl border border-emerald-500/30 bg-emerald-500/5 p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h4 className="text-xs font-semibold text-emerald-100">
                    {ta('diag.report.compareHeading', { headline: comparisonHeadlineText(report.comparison, ta) })}
                  </h4>
                  <span className="font-mono text-[10px] text-emerald-200/60">
                    {ta('diag.report.compareBefore', { before: report.comparison.beforeScore, after: report.comparison.afterScore, id: report.comparison.beforeReportId })}
                  </span>
                </div>
                {report.appliedAction ? (
                  <p className="mt-1 text-[11px] text-emerald-200/70">
                    {ta('diag.report.appliedPrefix', { label: report.appliedAction.label })}
                    {report.appliedAction.requiresRestart ? ta('diag.report.appliedRestart') : ''}{locale === 'en-US' ? '.' : '。'}
                  </p>
                ) : null}
                <ul className="mt-2 grid grid-cols-1 gap-1 sm:grid-cols-2">
                  {report.comparison.checks
                    .filter((check) => check.changed)
                    .map((check) => (
                      <li key={check.checkId} className="flex items-center justify-between gap-2 rounded border border-slate-800 bg-slate-950/40 px-2 py-1 text-[11px]">
                        <span className="text-slate-300">{check.title}</span>
                        <DeltaBadge before={check.before} after={check.after} />
                      </li>
                    ))}
                  {report.comparison.checks.filter((check) => check.changed).length === 0 ? (
                    <li className="text-[11px] text-slate-500">{ta('diag.report.noDelta')}</li>
                  ) : null}
                </ul>
              </div>
            ) : null}

            {fixes.length > 0 ? (
              <div className="mt-4 rounded-xl border border-cyan-500/30 bg-cyan-500/5 p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h4 className="flex items-center gap-1.5 text-xs font-semibold text-cyan-100">
                    <Wrench aria-hidden="true" className="h-3.5 w-3.5" />{ta('diag.report.lowRiskHeading', { count: fixes.length })}
                  </h4>
                  <button
                    type="button"
                    onClick={handleOptimizeAll}
                    disabled={!canFix || busy !== null}
                    title={canFix ? ta('diag.report.optAllTitleAttr') : fixCap.reason ?? undefined}
                    className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/40 bg-emerald-500/15 px-3 py-1 text-[11px] font-medium text-emerald-200 hover:bg-emerald-500/25 disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    {busy === 'optimize-all'
                      ? ta('diag.report.optimizing')
                      : `${ta('diag.report.optimizeAll')}${anyFixRequiresRestart ? ta('diag.report.someRestart') : ''}`}
                  </button>
                </div>
                <p className="mt-1 text-[11px] text-cyan-200/70">
                  {ta('diag.report.lowRiskDesc')}
                </p>
                <ul className="mt-2 space-y-2">
                  {fixes.map(({ check, action }) => (
                    <li key={action.id} className="flex flex-wrap items-start justify-between gap-2 rounded border border-slate-800 bg-slate-950/40 px-2.5 py-2">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="text-xs text-slate-200">{action.label}</span>
                          <span className={`rounded border px-1 py-0.5 text-[9px] ${DOCTOR_RISK_META[action.risk].className}`}>
                            {ta(RISK_LABEL_KEY[action.risk])}
                          </span>
                          <span className="rounded border border-slate-700 px-1 py-0.5 text-[9px] text-slate-400">
                            {action.requiresRestart ? ta('diag.report.restartRequired') : ta('diag.report.liveEffect')}
                          </span>
                        </div>
                        <p className="mt-0.5 text-[10px] text-slate-500">
                          {ta('diag.report.fromCheck', { title: check.title, desc: action.description })}
                        </p>
                      </div>
                      <button
                        type="button"
                        onClick={() => handleFix(action)}
                        disabled={!canFix || busy !== null}
                        title={canFix ? undefined : fixCap.reason ?? undefined}
                        className="inline-flex items-center gap-1 rounded-md border border-cyan-500/40 bg-cyan-500/10 px-2.5 py-1 text-[11px] text-cyan-200 hover:bg-cyan-500/20 disabled:cursor-not-allowed disabled:opacity-40"
                      >
                        {busy === `fix:${action.id}` ? ta('diag.report.fixing') : ta('diag.report.fixSingle')}
                      </button>
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
          </Section>

          {manualRecs.length > 0 ? (
            <Section
              title={ta('diag.manual.title')}
              description={ta('diag.manual.desc')}
              icon={<ShieldCheck className="h-4 w-4" />}
            >
              <div className="columns-1 gap-3 lg:columns-2">
                {manualRecs.map((rec) => {
                  const prio = MANUAL_PRIORITY_META[rec.priority] ?? MANUAL_PRIORITY_META.medium;
                  const prioKey = MANUAL_PRIORITY_KEY[rec.priority];
                  const catKey = MANUAL_CATEGORY_KEY[rec.category];
                  return (
                    <div
                      key={rec.id}
                      className="mb-3 break-inside-avoid rounded-xl border border-amber-500/25 bg-amber-500/5 p-3"
                    >
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className={`rounded border px-1.5 py-0.5 text-[10px] ${prio.className}`}>
                          {prioKey ? ta(prioKey) : prio.label}
                        </span>
                        <span className="rounded border border-slate-700 bg-slate-900/60 px-1.5 py-0.5 text-[10px] text-slate-300">
                          {catKey ? ta(catKey) : rec.category}
                        </span>
                      </div>
                      <h4 className="mt-1.5 text-sm font-semibold text-slate-100">{rec.title}</h4>
                      <p className="mt-0.5 text-[11px] text-emerald-200/80">{ta('diag.manual.impact', { impact: rec.impact })}</p>
                      {rec.evidence.length > 0 ? (
                        <ul className="mt-1.5 space-y-0.5 rounded border border-slate-800/80 bg-slate-950/40 px-2 py-1.5">
                          {rec.evidence.map((ev) => (
                            <li key={ev} className="text-[10px] text-slate-400">
                              {ta('diag.manual.evidence', { ev })}
                            </li>
                          ))}
                        </ul>
                      ) : null}
                      <ol className="mt-2 list-inside list-decimal space-y-1 text-[11px] leading-relaxed text-slate-300">
                        {rec.steps.map((step) => {
                          const looksLikeCmd = /^(New-NetFirewallRule|sudo\s|firewall-cmd)/i.test(step.trim());
                          return (
                            <li key={step} className="break-words">
                              {looksLikeCmd ? (
                                <span className="mt-1 inline-flex max-w-full flex-wrap items-center gap-1.5 rounded border border-slate-800 bg-slate-950/70 px-2 py-1 font-mono text-[10px] text-cyan-200">
                                  <code className="break-all">{step}</code>
                                  <CopyButton value={step} label={ta('diag.manual.copyCmd')} />
                                </span>
                              ) : (
                                step
                              )}
                            </li>
                          );
                        })}
                      </ol>
                    </div>
                  );
                })}
              </div>
            </Section>
          ) : null}

          <div className="grid grid-cols-1 gap-5 lg:grid-cols-2 lg:items-stretch">
            <Section
              className="h-full"
              title={ta('diag.relayCard.title')}
              description={ta('diag.relayCard.desc')}
              icon={<RouteIcon className="h-4 w-4" />}
              actions={
                <button
                  type="button"
                  onClick={() => {
                    // 拓扑已并入概览页（`#topology` 仍可作旧链接别名解析到概览）。
                    if (typeof location !== 'undefined') location.hash = 'overview';
                  }}
                  className="inline-flex items-center gap-1 rounded-md border border-slate-700 px-2 py-1 text-[11px] text-slate-400 hover:border-slate-600 hover:text-cyan-200"
                >
                  {ta('diag.relayCard.viewTopo')}<ArrowRight aria-hidden="true" className="h-3 w-3" />
                </button>
              }
            >
              <p className="text-xs font-semibold text-slate-200">{relay.headline}</p>
              <ul className="mt-2 space-y-1.5">
                {relay.reasons.map((reason) => (
                  <li key={reason} className="text-[11px] leading-relaxed text-slate-400">
                    · {reason}
                  </li>
                ))}
              </ul>
              {relay.unknown ? (
                <p className="mt-2 rounded border border-amber-500/25 bg-amber-500/5 px-2 py-1.5 text-[10px] text-amber-200/80">
                  {ta('diag.relayCard.incomplete')}
                </p>
              ) : null}
            </Section>

            <Section
              className="h-full"
              title={ta('diag.privacy.title')}
              description={ta('diag.privacy.desc')}
              icon={<ShieldCheck className="h-4 w-4" />}
            >
              <ul className="space-y-1.5 text-[11px] leading-relaxed text-slate-400">
                <li>{ta('diag.privacy.item1Before')}<span className="font-mono">data_dir/doctor</span>{ta('diag.privacy.item1After')}</li>
                <li>{ta('diag.privacy.item2')}</li>
                <li>{ta('diag.privacy.item3')}</li>
                <li>{ta('diag.privacy.item4')}</li>
              </ul>
            </Section>
          </div>

          <Section
            title={ta('diag.checks.title')}
            description={ta('diag.checks.desc')}
            icon={<ListChecks className="h-4 w-4" />}
            actions={
              <button
                type="button"
                onClick={handleRun}
                disabled={!canRun || busy !== null}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-800 px-2 py-1 text-[11px] text-slate-400 hover:border-slate-600 disabled:cursor-not-allowed disabled:opacity-40"
              >
                <RefreshCw aria-hidden="true" className="h-3 w-3" />{ta('diag.checks.refresh')}
              </button>
            }
          >
            <div className="columns-1 gap-4 lg:columns-2">
              {grouped.map((group) => (
                <div key={group.category} className="mb-4 break-inside-avoid">
                  <h4 className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                    {group.label}
                  </h4>
                  <ol className="mt-1.5 space-y-2">
                    {group.checks.map((check) => (
                      <li key={check.id} className="rounded-lg border border-slate-800 bg-slate-950/40 px-3 py-2.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <SeverityBadge severity={check.severity} />
                          <span className="text-sm text-slate-200">{check.title}</span>
                          <span className="font-mono text-[9px] text-slate-600">{check.id}</span>
                        </div>
                        <p className="mt-1 text-[11px] leading-relaxed text-slate-300">{check.summary}</p>
                        {check.evidence.length > 0 ? (
                          <ul className="mt-1 space-y-0.5">
                            {check.evidence.map((item) => (
                              <li key={item} className="text-[10px] leading-relaxed text-slate-500">
                                · {item}
                              </li>
                            ))}
                          </ul>
                        ) : null}
                        {check.suggestion ? (
                          <p className="mt-1.5 rounded border border-amber-500/20 bg-amber-500/5 px-2 py-1 text-[10px] leading-relaxed text-amber-200/80">
                            {ta('diag.checks.suggestion', { text: check.suggestion })}
                          </p>
                        ) : null}
                        {check.actions.length > 0 ? (
                          <div className="mt-1.5 flex flex-wrap gap-1.5">
                            {check.actions.map((action) => (
                              <span
                                key={action.id}
                                className={`rounded border px-1.5 py-0.5 text-[9px] ${DOCTOR_RISK_META[action.risk].className}`}
                                title={action.description}
                              >
                                {action.label} · {DOCTOR_RISK_META[action.risk].auto ? ta('diag.checks.autoFixable') : ta('diag.checks.previewConfirm')}
                              </span>
                            ))}
                          </div>
                        ) : null}
                      </li>
                    ))}
                  </ol>
                </div>
              ))}
            </div>
          </Section>
        </>
      ) : (
        <Section
          title={ta('diag.empty.title')}
          description={ta('diag.empty.desc')}
          icon={<Stethoscope className="h-4 w-4" />}
        >
          <div className="rounded-lg border border-dashed border-slate-800 px-3 py-8 text-center">
            <Stethoscope aria-hidden="true" className="mx-auto h-5 w-5 text-slate-600" />
            <p className="mt-2 text-xs text-slate-400">{ta('diag.empty.body')}</p>
            <p className="mt-0.5 text-[11px] text-slate-600">{ta('diag.empty.hint')}</p>
          </div>
        </Section>
      )}

      <p className="text-xs text-slate-400">{ta('diag.doctor.footer')}</p>
      </> : null}

      {tab === 'profiles' ? (
        <OptimizationProfilesPanel
          latestReportId={report?.id ?? null}
          onReportUpdated={(next) => {
            setReport(next);
            setSelectedId(next.id);
            void loadExisting();
          }}
        />
      ) : null}

      {tab === 'logs' ? <>
        <Section
          title={ta('diag.logs.title')}
          description={ta('diag.logs.desc')}
          icon={<FileText className="h-4 w-4" />}
          actions={<CapabilityBadge status={logs.status} />}
        >
          {logError ? (
            <div className="mb-3">
              <StateBanner kind="error" message={ta('diag.logs.loadFailed')} detail={logError} />
            </div>
          ) : null}
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void loadLogs()}
              disabled={logLoading}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-[11px] text-slate-300 hover:border-cyan-500/40 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <RefreshCw className={`h-3 w-3 ${logLoading ? 'animate-spin' : ''}`} />
              {ta('diag.logs.refresh')}
            </button>
            <label className="inline-flex items-center gap-1.5 text-[11px] text-slate-400">
              <input
                type="checkbox"
                checked={logAuto}
                onChange={(event) => setLogAuto(event.target.checked)}
                className="h-3.5 w-3.5 accent-cyan-500"
              />
              {ta('diag.logs.autoRefresh')}
            </label>
            <span className="min-w-0 break-all text-xs text-slate-400">
              {logTail?.path ?? (logTail ? ta('diag.logs.notFound') : ta('diag.logs.pathUnavailable'))}
              {logTail ? ta('diag.logs.sizeStats', { bytes: logTail.sizeBytes, lines: logTail.lineCount }) : ''}
            </span>
            {logTail && logTail.lines.length > 0 ? (
              <CopyButton
                value={logTail.lines.join('\n')}
                text={ta('diag.logs.copyText')}
                label={ta('diag.logs.copyLabel')}
                size="sm"
              />
            ) : null}
          </div>
          {logTail && (!backend.online || logError) ? <p className="mt-2 text-xs text-amber-200">{ta('diag.logs.stale')}</p> : null}
          {logTail ? (
            <>
              {logTail.lines.length === 0 ? (
                <div className="mt-3 rounded-lg border border-dashed border-slate-800 px-3 py-6 text-center">
                  <p className="text-xs text-slate-400">{ta('diag.logs.empty')}</p>
                  <p className="mt-0.5 text-[11px] text-slate-600">{logTail.note}</p>
                </div>
              ) : (
                <pre className="mt-3 max-h-80 overflow-auto rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-[10px] leading-relaxed text-slate-400 whitespace-pre-wrap break-words">
                  {logTail.lines.join('\n')}
                </pre>
              )}
              <p className="mt-2 text-[10px] leading-relaxed text-slate-600">{logTail.note}</p>
            </>
          ) : (
            <div className="mt-3 rounded-lg border border-dashed border-slate-800 px-3 py-6 text-center text-[11px] text-slate-500">
              {logLoading ? ta('diag.logs.loading') : ta('diag.logs.idle')}
            </div>
          )}
          <div className="mt-4 border-t border-slate-800 pt-3">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-[11px] uppercase tracking-wider text-slate-500">{ta('diag.logs.levelLabel')}</span>
              <select
                aria-label={ta('diag.logs.levelLabel')}
                value={levelDraft}
                onChange={(event) => setLevelDraft(event.target.value)}
                disabled={!logLevel?.writable || !caps.canWrite('logs.level.write') || !!logError || levelBusy}
                className="rounded-md border border-slate-700 bg-slate-950 px-2 py-1 font-mono text-[11px] text-slate-300 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {!logLevel?.level ? <option value="">{ta('diag.logs.levelUnavailable')}</option> : null}
                {['trace', 'debug', 'info', 'warn', 'error'].map((level) => (
                  <option key={level} value={level}>
                    {level}
                  </option>
                ))}
                {logLevel?.level && !['trace', 'debug', 'info', 'warn', 'error'].includes(logLevel.level) ? (
                  <option value={logLevel.level}>{logLevel.level}</option>
                ) : null}
              </select>
              <button
                type="button"
                onClick={() => void handleLevelSwitch()}
                disabled={
                  !logLevel?.writable ||
                  !caps.canWrite('logs.level.write') ||
                  !levelDraft || !!logError ||
                  levelBusy ||
                  levelDraft === logLevel.level
                }
                title={
                  logLevel?.writable
                    ? caps.canWrite('logs.level.write')
                      ? ta('diag.logs.levelLiveTitle')
                      : logLevelCap.reason ?? ta('diag.logs.levelDeniedTitle')
                    : logLevel?.note ?? ta('diag.logs.levelUnsupportedTitle')
                }
                className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-1.5 text-[11px] text-cyan-100 hover:bg-cyan-500/15 disabled:cursor-not-allowed disabled:opacity-45"
              >
                {levelBusy ? ta('diag.logs.switching') : ta('diag.logs.applyLevel')}
              </button>
              <CapabilityBadge status={logLevelCap.status} />
              {draftLevel !== null ? <button type="button" className="console-button" disabled={levelBusy} onClick={() => setLevelDraft(null)}>{ta('diag.logs.discardLevel')}</button> : null}
            </div>
            <p className="mt-2 text-[10px] leading-relaxed text-slate-600">
              {logLevel?.note ?? ta('diag.logs.levelNotRead')}
            </p>
            {notice ? <p role="status" className="mt-2 text-xs text-emerald-300">{notice}</p> : null}
          </div>
        </Section>
      </> : null}
      {tab === 'events' ? <>
        <Section
          title={ta('diag.events.timelineTitle')}
          description={ta('diag.events.timelineDesc')}
          icon={<Clock className="h-4 w-4" />}
        ><EventTimeline demo={demo} /></Section>
        <Section
          title={ta('diag.events.liveTitle')}
          description={ta('diag.events.liveDesc')}
          icon={<Radio className="h-4 w-4" />}
        >
          <EventStream agentCalls={socket.agentCalls} approvals={socket.approvals} />
        </Section>
        {/* D-5：智能体事件历史（持久化环形日志）—— 之前 AgentRpcStream 组件导出但从未挂载。 */}
        <Section
          title={ta('diag.events.agentTitle')}
          description={ta('diag.events.agentDesc')}
          icon={<Radio className="h-4 w-4" />}
        >
          <AgentRpcStream demo={demo} />
        </Section>
        <Section
          title={ta('diag.events.pathTitle')}
          description={ta('diag.events.pathDesc')}
          icon={<RouteIcon className="h-4 w-4" />}
        >
          {!backend.online ? (
            <p className="text-[11px] text-slate-500">{ta('diag.events.offline')}</p>
          ) : policyQuery.error ? (
            <p role="alert" className="text-[11px] text-amber-200">
              {ta('diag.events.pathFailed', { error: policyQuery.error })}
              {policyQuery.data ? ta('diag.events.pathStale') : locale === 'en-US' ? '.' : '。'}
            </p>
          ) : null}
          {backend.online && policyQuery.loading && !policyQuery.data ? (
            <p className="text-[11px] text-slate-500">{ta('diag.events.loading')}</p>
          ) : null}
          {backend.online && policyQuery.data && policyQuery.data.pathDecisions.length === 0 ? (
            <div className="rounded-lg border border-dashed border-slate-800 px-3 py-5 text-center">
              <RouteIcon aria-hidden="true" className="mx-auto h-5 w-5 text-slate-600" />
              <p className="mt-2 text-xs text-slate-400">{ta('diag.events.pathEmpty')}</p>
              <p className="mt-0.5 text-[11px] text-slate-600">
                {ta('diag.events.pathEmptyHint')}
              </p>
            </div>
          ) : null}
          {backend.online && policyQuery.data && policyQuery.data.pathDecisions.length > 0 ? (
            <ul className="max-h-80 space-y-1.5 overflow-y-auto pr-1">
              {policyQuery.data.pathDecisions.map((decision) => (
                <li
                  key={`${decision.atMs}-${decision.peer}-${decision.code}`}
                  className="rounded border border-slate-800 bg-slate-950/40 px-2.5 py-2"
                >
                  <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                    <span className="rounded border border-cyan-500/30 bg-cyan-500/10 px-1.5 py-0.5 text-[10px] text-cyan-200">
                      {PATH_CODE_KEY[decision.code] ? ta(PATH_CODE_KEY[decision.code]) : decision.code}
                    </span>
                    <span className="font-mono text-slate-400">{decision.peer}</span>
                    <span className="text-slate-600">
                      {new Date(decision.atMs).toLocaleString(locale)}
                    </span>
                    <span className="text-slate-600">
                      {decision.from} → {decision.to}
                    </span>
                  </div>
                  <div className="mt-1 break-all text-[11px] text-slate-400">{decision.detail}</div>
                  <div className="mt-0.5 break-all text-[10px] leading-relaxed text-slate-500">
                    {pathEvidenceText(decision.evidence, ta)}
                  </div>
                </li>
              ))}
            </ul>
          ) : null}
        </Section>
        {/* P1-5：事件推送出口只在完整 WebUI（会向外部发数据，专业操作不进快速面板）。 */}
        <WebhookCard />
      </> : null}
      {tab === 'bundle' ? (
        <Section
          title={ta('diag.bundle.title')}
          description={ta('diag.bundle.desc')}
          icon={<Package className="h-4 w-4" />}
          actions={<CapabilityBadge status={exportCap.status} />}
        >
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void handleExportBundle()}
              disabled={!canExport || bundleBusy}
              title={canExport ? ta('diag.bundle.btnTitle') : exportCap.reason ?? ta('diag.bundle.unavailable')}
              className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs text-cyan-200 hover:bg-cyan-500/20 disabled:cursor-not-allowed disabled:opacity-45"
            >
              <Download aria-hidden="true" className="h-3.5 w-3.5" />
              {bundleBusy ? ta('diag.bundle.generating') : ta('diag.bundle.btn')}
            </button>
            <span className="text-[11px] text-slate-500">
              {ta('diag.bundle.cliBefore')}<span className="font-mono">mobihop diag export</span>{ta('diag.bundle.cliAfter')}
            </span>
          </div>
          {bundleError ? (
            <div className="mt-3 rounded-xl border border-rose-500/30 bg-rose-500/5 px-3 py-2 text-xs text-rose-100">
              {ta('diag.bundle.failedPrefix', { error: bundleError })}
            </div>
          ) : null}
          {bundleNotice ? (
            <p role="status" className="mt-3 text-xs text-emerald-300">{bundleNotice}</p>
          ) : null}
          <ul className="mt-3 space-y-1.5 text-[11px] leading-relaxed text-slate-400">
            <li>{ta('diag.bundle.note1')}</li>
            <li>{ta('diag.bundle.note2Before')}<span className="font-mono">&lt;redacted&gt;</span>{ta('diag.bundle.note2After')}</li>
            <li>{ta('diag.bundle.note3')}</li>
            <li>{ta('diag.bundle.note4Before')}<span className="font-mono">service.log</span>{ta('diag.bundle.note4After')}</li>
          </ul>
        </Section>
      ) : null}
      <div hidden={tab !== 'stun'}><StunProbePanel /></div>
      <Modal
        open={historyOpen}
        onClose={() => setHistoryOpen(false)}
        title={ta('diag.history.title')}
        description={ta('diag.history.desc')}
        icon={History}
        size="md"
      >
        {historyList}
      </Modal>
      {confirmDialog}
    </div>
  );
}

function Observation({
  label,
  value,
  tone = 'default',
}: {
  label: string;
  value: string;
  tone?: 'default' | 'ok' | 'warn';
}) {
  const color = tone === 'ok' ? 'text-emerald-300' : tone === 'warn' ? 'text-amber-300' : 'text-slate-200';
  return (
    <div className="rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2.5">
      <div className="text-[10px] uppercase tracking-wider text-slate-500">{label}</div>
      <div className={`mt-1 break-words font-mono text-xs ${color}`}>{value}</div>
    </div>
  );
}
