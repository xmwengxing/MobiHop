/**
 * 网络体检的共享展示辅助（GUI 与 WebUI 共用）。
 *
 * 纪律：
 * - 分数与评级只读服务端字段，前端不重算（避免两个界面给出不同结论）；
 * - 严重度、等级、风险的中文文案集中在这里，两个界面不会各写一套；
 * - 导出只含报告本身，不含 Token / PSK / 配置原文。
 */

import type {
  DoctorAction,
  DoctorCheck,
  DoctorComparison,
  DoctorGrade,
  DoctorReport,
  DoctorRisk,
  DoctorSeverity,
} from './types.ts';
import { formatDateTime, readAppliedLocale, type Locale } from '../i18n/core.ts';
import { tNet, type NetworkKey } from '../i18n/network.ts';

/** Locale-aware severity label. */
export function doctorSeverityLabel(severity: DoctorSeverity, locale: Locale = readAppliedLocale()): string {
  return tNet(`net.doctor.sev.${severity}.label` as NetworkKey, undefined, locale);
}

/** Locale-aware severity description. */
export function doctorSeverityDesc(severity: DoctorSeverity, locale: Locale = readAppliedLocale()): string {
  return tNet(`net.doctor.sev.${severity}.desc` as NetworkKey, undefined, locale);
}

/** Locale-aware grade label. */
export function doctorGradeLabel(grade: DoctorGrade, locale: Locale = readAppliedLocale()): string {
  return tNet(`net.doctor.grade.${grade}` as NetworkKey, undefined, locale);
}

/** Locale-aware risk label. */
export function doctorRiskLabel(risk: DoctorRisk, locale: Locale = readAppliedLocale()): string {
  return tNet(`net.doctor.risk.${risk}` as NetworkKey, undefined, locale);
}

/** Locale-aware check category label (falls back to raw category string). */
export function doctorCategoryLabel(category: string, locale: Locale = readAppliedLocale()): string {
  const key = `net.doctor.cat.${category}`;
  if (category in DOCTOR_CATEGORY_LABEL) return tNet(key as NetworkKey, undefined, locale);
  return category;
}

/** Locale-aware manual recommendation category label (falls back to raw string). */
export function manualCategoryLabel(category: string, locale: Locale = readAppliedLocale()): string {
  const key = `net.doctor.manualCat.${category}`;
  if (category in MANUAL_CATEGORY_LABEL) return tNet(key as NetworkKey, undefined, locale);
  return category;
}

/** Locale-aware manual recommendation priority label (falls back to raw string). */
export function manualPriorityLabel(priority: string, locale: Locale = readAppliedLocale()): string {
  const key = `net.doctor.manualPrio.${priority}`;
  if (priority in MANUAL_PRIORITY_META) return tNet(key as NetworkKey, undefined, locale);
  return priority;
}

/** 严重度展示元数据。 */
export const DOCTOR_SEVERITY_META: Record<
  DoctorSeverity,
  { label: string; description: string; badgeClass: string; dotClass: string; rank: number }
> = {
  error: {
    label: '严重',
    description: '关键能力不可用，必须处理。',
    badgeClass: 'border-rose-500/40 bg-rose-500/10 text-rose-200',
    dotClass: 'bg-rose-400',
    rank: 3,
  },
  warning: {
    label: '警告',
    description: '可能影响连通性或稳定性，建议处理。',
    badgeClass: 'border-amber-500/40 bg-amber-500/10 text-amber-200',
    dotClass: 'bg-amber-400',
    rank: 2,
  },
  info: {
    label: '提示',
    description: '信息项或未测量项，不代表通过。',
    badgeClass: 'border-sky-500/40 bg-sky-500/10 text-sky-200',
    dotClass: 'bg-sky-400',
    rank: 1,
  },
  ok: {
    label: '通过',
    description: '已真实检测且符合预期。',
    badgeClass: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200',
    dotClass: 'bg-emerald-400',
    rank: 0,
  },
};

/** 评级展示元数据（文案与颜色；数值来自服务端）。 */
export const DOCTOR_GRADE_META: Record<DoctorGrade, { label: string; className: string; ring: string }> = {
  excellent: { label: '优秀', className: 'text-emerald-300', ring: 'ring-emerald-500/40' },
  good: { label: '良好', className: 'text-cyan-300', ring: 'ring-cyan-500/40' },
  fair: { label: '一般', className: 'text-sky-300', ring: 'ring-sky-500/40' },
  poor: { label: '较差', className: 'text-amber-300', ring: 'ring-amber-500/40' },
  critical: { label: '危险', className: 'text-rose-300', ring: 'ring-rose-500/40' },
};

/** 风险级别展示元数据。 */
export const DOCTOR_RISK_META: Record<DoctorRisk, { label: string; className: string; auto: boolean }> = {
  low: {
    label: '低风险 · 可自动修复',
    className: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200',
    auto: true,
  },
  medium: {
    label: '中等风险 · 需先预览确认',
    className: 'border-amber-500/40 bg-amber-500/10 text-amber-200',
    auto: false,
  },
  high: {
    label: '高风险 · 仅给建议',
    className: 'border-rose-500/40 bg-rose-500/10 text-rose-200',
    auto: false,
  },
};

/** 检查项分类的中文分组名（未知分类原样显示）。 */
export const DOCTOR_CATEGORY_LABEL: Record<string, string> = {
  system: '系统与权限',
  address: '地址与路由',
  connectivity: '连通性',
  nat: 'NAT 与穿透',
  transport: '传输与防火墙',
  quality: '链路质量',
  security: '安全基线',
};

/** 人工外部优化建议的分类中文名。 */
export const MANUAL_CATEGORY_LABEL: Record<string, string> = {
  hardware: '硬件 / 网线',
  wifi: 'Wi-Fi 无线',
  router: '路由器 / 端口转发',
  modem_isp: '光猫 / 运营商',
  firewall: '本机防火墙',
  relay: '中继部署',
};

/** 人工外部优化建议的优先级样式。 */
export const MANUAL_PRIORITY_META: Record<string, { label: string; className: string }> = {
  high: {
    label: '高优先级',
    className: 'border-rose-500/40 bg-rose-500/10 text-rose-200',
  },
  medium: {
    label: '建议处理',
    className: 'border-amber-500/40 bg-amber-500/10 text-amber-200',
  },
  low: {
    label: '可选',
    className: 'border-sky-500/40 bg-sky-500/10 text-sky-200',
  },
};

/** 严重度降序排列（同严重度保持服务端顺序）。 */
export function sortBySeverity(checks: DoctorCheck[]): DoctorCheck[] {
  return [...checks].sort(
    (a, b) => DOCTOR_SEVERITY_META[b.severity].rank - DOCTOR_SEVERITY_META[a.severity].rank,
  );
}

/** 问题项（warning / error），按严重度降序；GUI 只展示前 3 个。 */
/**
 * 必须始终出现在快速面板里的检查项：它们的结论决定用户下一步**能不能直连**，
 * 被 top-N 截断就等于把「端口映射无解，去用 IPv6 / 中继」这条出路藏起来了。
 *
 * 判定依据来自 `crates/mobihop-node/src/doctor.rs` 的 `nat_topology_check`（P1-4）。
 */
export const MUST_SHOW_CHECK_IDS: ReadonlySet<string> = new Set(['nat-topology']);

/**
 * 问题项（warning / error），按严重度降序；GUI 只展示前 N 个。
 *
 * 截断时先保证 [`MUST_SHOW_CHECK_IDS`] 里的项入选，再按严重度补足剩余名额 ——
 * 同为 warning 时，「NAT 层数 / CGNAT」的优先级高于普通警告。
 */
export function problemChecks(report: DoctorReport, limit?: number): DoctorCheck[] {
  const problems = sortBySeverity(
    report.checks.filter((check) => check.severity === 'warning' || check.severity === 'error'),
  );
  if (limit == null || problems.length <= limit) return problems;
  const mustShow = problems.filter((check) => MUST_SHOW_CHECK_IDS.has(check.id));
  const rest = problems.filter((check) => !MUST_SHOW_CHECK_IDS.has(check.id));
  return [...mustShow, ...rest].slice(0, limit);
}

/** 全部低风险动作（去重，按检查项顺序）。 */
export function lowRiskActions(report: DoctorReport): { check: DoctorCheck; action: DoctorAction }[] {
  const seen = new Set<string>();
  const out: { check: DoctorCheck; action: DoctorAction }[] = [];
  for (const check of report.checks) {
    for (const action of check.actions) {
      if (action.risk !== 'low' || seen.has(action.id)) continue;
      seen.add(action.id);
      out.push({ check, action });
    }
  }
  return out;
}

/** 是否存在任何可自动应用的低风险修复。 */
export function hasLowRiskFix(report: DoctorReport | null): boolean {
  return report ? lowRiskActions(report).length > 0 : false;
}

/** 时间戳 → 本地时间文本（按当前语言，秒级）。 */
export function formatReportTime(ms: number, locale: Locale = readAppliedLocale()): string {
  return formatDateTime(ms, { hour12: false }, locale);
}

/** 对比摘要的一句话结论；不使用“修复成功”这类未被数据支持的措辞。 */
export function comparisonHeadline(comparison: DoctorComparison, locale: Locale = readAppliedLocale()): string {
  if (comparison.scoreDelta > 0) return tNet('net.doctor.delta.up', { delta: comparison.scoreDelta }, locale);
  if (comparison.scoreDelta === 0) return tNet('net.doctor.delta.same', undefined, locale);
  return tNet('net.doctor.delta.down', { delta: Math.abs(comparison.scoreDelta) }, locale);
}

/** 导出为 JSON（只包含报告本身）。 */
export function reportToJson(report: DoctorReport): string {
  return JSON.stringify(report, null, 2);
}

/**
 * 导出为 Markdown，便于贴到工单或远程支持对话。
 *
 * 内容严格来自报告字段；没有测量结果的项会带着“未测量 / 信息”出现。
 */
export function reportToMarkdown(report: DoctorReport, locale: Locale = readAppliedLocale()): string {
  const lines: string[] = [];
  const date = formatReportTime(report.generatedAtMs, locale);
  lines.push(tNet('net.doctor.md.title', undefined, locale));
  lines.push('');
  lines.push(tNet('net.doctor.md.reportId', { id: report.id }, locale));
  lines.push(tNet('net.doctor.md.generatedAt', { date, durationMs: report.durationMs }, locale));
  lines.push(tNet('net.doctor.md.score', { score: report.score, grade: doctorGradeLabel(report.grade, locale) }, locale));
  lines.push(tNet('net.doctor.md.platform', { platform: report.platform, version: report.appVersion }, locale));
  if (report.networkName) lines.push(tNet('net.doctor.md.network', { network: report.networkName }, locale));
  if (report.nodeId) lines.push(tNet('net.doctor.md.node', { node: report.nodeId }, locale));
  lines.push(tNet('net.doctor.md.summary', {
    ok: report.summary.ok,
    info: report.summary.info,
    warning: report.summary.warning,
    error: report.summary.error,
  }, locale));
  lines.push('');
  if (report.comparison) {
    lines.push(tNet('net.doctor.md.comparison', {
      beforeReportId: report.comparison.beforeReportId,
      beforeScore: report.comparison.beforeScore,
      afterScore: report.comparison.afterScore,
      headline: comparisonHeadline(report.comparison, locale),
    }, locale));
    const changed = report.comparison.checks.filter((check) => check.changed);
    for (const check of changed) {
      lines.push(
        `- ${check.title}：${doctorSeverityLabel(check.before, locale)} → ${doctorSeverityLabel(check.after, locale)}`,
      );
    }
    lines.push('');
  }
  lines.push(tNet('net.doctor.md.checksHeading', undefined, locale));
  lines.push('');
  for (const check of report.checks) {
    lines.push(`### ${check.title} · ${doctorSeverityLabel(check.severity, locale)}`);
    lines.push('');
    lines.push(tNet('net.doctor.md.category', { category: doctorCategoryLabel(check.category, locale) }, locale));
    lines.push(tNet('net.doctor.md.finding', { summary: check.summary }, locale));
    for (const evidence of check.evidence) lines.push(tNet('net.doctor.md.evidence', { evidence }, locale));
    if (check.suggestion) lines.push(tNet('net.doctor.md.suggestion', { suggestion: check.suggestion }, locale));
    for (const action of check.actions) {
      lines.push(tNet('net.doctor.md.action', {
        label: action.label,
        risk: doctorRiskLabel(action.risk, locale),
        description: action.description,
      }, locale));
    }
    lines.push('');
  }
  if (report.manualRecommendations && report.manualRecommendations.length > 0) {
    lines.push(tNet('net.doctor.md.manualHeading', undefined, locale));
    lines.push('');
    for (const rec of report.manualRecommendations) {
      const cat = manualCategoryLabel(rec.category, locale);
      const prio = manualPriorityLabel(rec.priority, locale);
      lines.push(`### [${cat} · ${prio}] ${rec.title}`);
      lines.push('');
      lines.push(tNet('net.doctor.md.impact', { impact: rec.impact }, locale));
      for (const ev of rec.evidence) lines.push(tNet('net.doctor.md.measuredEvidence', { evidence: ev }, locale));
      rec.steps.forEach((step, idx) => {
        lines.push(`${idx + 1}. ${step}`);
      });
      lines.push('');
    }
  }
  lines.push(`> ${report.note}`);
  lines.push('');
  return lines.join('\n');
}

/** 触发浏览器下载（CSV/JSON/Markdown 共用）。 */
export function downloadText(filename: string, content: string, mime: string): void {
  if (typeof document === 'undefined') return;
  const blob = new Blob([content], { type: `${mime};charset=utf-8` });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** 触发浏览器下载（二进制内容，例如诊断包 tar）。 */
export function downloadBlob(filename: string, blob: Blob): void {
  if (typeof document === 'undefined') return;
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** 字节数的可读体积（诊断包用）。 */
export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '—';
  if (bytes < 1024) return `${bytes} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(1)} KiB`;
  return `${(kb / 1024).toFixed(1)} MiB`;
}

/** 报告文件名（仅 ASCII 安全字符）。 */
export function reportFilename(report: DoctorReport, ext: string): string {
  const stamp = new Date(report.generatedAtMs).toISOString().replace(/[:.]/g, '-');
  return `mobihop-doctor-${stamp}-${report.score}pt.${ext}`;
}
