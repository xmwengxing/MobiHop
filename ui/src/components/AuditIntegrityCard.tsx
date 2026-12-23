/**
 * Phase 4：审计哈希链校验与签名导出。
 */

import { useState } from 'react';
import { BadgeCheck, Download, FileJson, ShieldAlert } from 'lucide-react';
import { exportSignedAudit, verifyAuditHashChain } from '../api/client';
import type { AuditChainReport, AuditExportBundle } from '../api/types';
import { useI18n, type MessageParams } from '../i18n';
import { tAgents, type AgentsMessageKey } from '../i18n/agents';
import { Section } from './Section';

function messageOf(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

function triggerDownload(filename: string, blob: Blob) {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function bundleNames(filename: string): { logName: string; manifestName: string } {
  const stem = filename.replace(/\.bundle\.json$/i, '').replace(/\.json$/i, '') || 'agent-audit-export';
  const logName = `${stem}.jsonl`;
  // 与后端 audit_export.rs 的 manifest_path(out) 命名约定一致：<out>.manifest.json
  return { logName, manifestName: `${logName}.manifest.json` };
}

export function AuditIntegrityCard() {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const [report, setReport] = useState<AuditChainReport | null>(null);
  const [bundle, setBundle] = useState<AuditExportBundle | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [exporting, setExporting] = useState(false);

  async function verify() {
    setVerifying(true);
    setError(null);
    setNotice(null);
    try {
      setReport(await verifyAuditHashChain());
    } catch (e) {
      setReport(null);
      setError(messageOf(e));
    } finally {
      setVerifying(false);
    }
  }

  function downloadLog(current: AuditExportBundle) {
    // 后端签名的正是 auditLog 原始字节：必须逐字节写入 .jsonl，不能再套一层 JSON。
    triggerDownload(
      bundleNames(current.filename).logName,
      new Blob([current.auditLog], { type: 'application/x-ndjson;charset=utf-8' }),
    );
  }

  function downloadManifest(current: AuditExportBundle) {
    triggerDownload(
      bundleNames(current.filename).manifestName,
      new Blob([JSON.stringify(current.manifest, null, 2)], { type: 'application/json;charset=utf-8' }),
    );
  }

  async function exportBundle() {
    setExporting(true);
    setError(null);
    setNotice(null);
    try {
      const next = await exportSignedAudit();
      setBundle(next);
      downloadLog(next);
      setNotice(`${ta('auditIntegrity.exported')}: ${bundleNames(next.filename).logName}`);
    } catch (e) {
      setBundle(null);
      setError(`${ta('auditIntegrity.exportFailed')}：${messageOf(e)}`);
    } finally {
      setExporting(false);
    }
  }

  return (
    <Section
      title={ta('auditIntegrity.title')}
      description={ta('auditIntegrity.desc')}
      icon={<BadgeCheck aria-hidden="true" className="h-4 w-4" />}
      actions={
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void verify()}
            disabled={verifying}
            className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs text-cyan-200 hover:bg-cyan-500/20 disabled:opacity-60"
          >
            <ShieldAlert aria-hidden="true" className="h-3.5 w-3.5" />
            {verifying ? ta('auditIntegrity.verifying') : ta('auditIntegrity.verify')}
          </button>
          <button
            type="button"
            onClick={() => void exportBundle()}
            disabled={exporting}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-600 bg-slate-800/60 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800 disabled:opacity-60"
          >
            <Download aria-hidden="true" className="h-3.5 w-3.5" />
            {exporting ? ta('auditIntegrity.exporting') : ta('auditIntegrity.export')}
          </button>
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
      {bundle ? (
        <div className="mb-3 space-y-2 rounded-md border border-slate-700/70 bg-slate-900/40 p-3 text-xs">
          <p className="text-slate-300">
            {locale === 'zh-CN'
              ? '签名导出包含两个文件：被签名的原始审计日志（.jsonl）与携带公钥/签名的旁路清单（.manifest.json）。验签时请传入这两个原始文件，缺一不可：'
              : 'A signed export consists of two files: the signed raw audit log (.jsonl) and its sidecar manifest (.manifest.json). Pass both original files to verification:'}
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <button type="button" className="console-button" onClick={() => downloadLog(bundle)}>
              <Download aria-hidden="true" className="h-3.5 w-3.5" />
              {locale === 'zh-CN' ? '下载审计日志 (.jsonl)' : 'Download audit log (.jsonl)'}
            </button>
            <button type="button" className="console-button" onClick={() => downloadManifest(bundle)}>
              <FileJson aria-hidden="true" className="h-3.5 w-3.5" />
              {locale === 'zh-CN' ? '下载签名清单 (.manifest.json)' : 'Download manifest (.manifest.json)'}
            </button>
          </div>
          <p className="break-all font-mono text-[11px] text-slate-500">
            {bundleNames(bundle.filename).logName}
            {' + '}
            {bundleNames(bundle.filename).manifestName}
          </p>
        </div>
      ) : null}
      {!report && !error && !bundle ? <p className="text-xs text-slate-500">{ta('auditIntegrity.empty')}</p> : null}
      {report ? (
        <div className="space-y-2">
          <p
            className={`rounded-md border px-3 py-2 text-xs ${
              report.ok
                ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200'
                : 'border-rose-500/40 bg-rose-500/10 text-rose-200'
            }`}
          >
            {report.ok ? ta('auditIntegrity.verifyOk') : ta('auditIntegrity.verifyFail')}
            {report.error ? `：${report.error}` : ''}
          </p>
          <dl className="grid grid-cols-2 gap-x-4 gap-y-1 text-[11px] text-slate-400 sm:grid-cols-4">
            <div>
              <dt className="inline text-slate-500">{ta('auditIntegrity.entries')}: </dt>
              <dd className="inline text-slate-200">{report.entries}</dd>
            </div>
            <div>
              <dt className="inline text-slate-500">{ta('auditIntegrity.chained')}: </dt>
              <dd className="inline text-slate-200">{report.chained}</dd>
            </div>
            <div>
              <dt className="inline text-slate-500">{ta('auditIntegrity.legacy')}: </dt>
              <dd className="inline text-slate-200">{report.legacy}</dd>
            </div>
            <div className="col-span-2 truncate sm:col-span-1">
              <dt className="inline text-slate-500">{ta('auditIntegrity.head')}: </dt>
              <dd className="inline font-mono text-slate-300" title={report.head}>
                {report.head ? `${report.head.slice(0, 16)}…` : '—'}
              </dd>
            </div>
          </dl>
        </div>
      ) : null}
    </Section>
  );
}
