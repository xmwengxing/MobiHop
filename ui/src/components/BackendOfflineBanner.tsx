/**
 * `BackendOfflineBanner` —— 控制面连不上时的横幅（WebUI / 快速面板共用）。
 *
 * 旧行为是「静默降级到演示数据」，用户看到的是假节点和灰按钮；现在必须明确说
 * 清楚「后端未连接」，给出真实原因、重试按钮与日志入口。
 */

import { PlugZap, RefreshCw, ScrollText } from "lucide-react";
import type { BackendStatus } from "../hooks/useBackendStatus";
import { useNodeRuntime } from '../hooks/useNodeRuntime';
import { useI18n } from '../i18n';

export interface BackendOfflineBannerProps {
  status: BackendStatus;
  onOpenLogs?: () => void;
  onOpenToken?: () => void;
  className?: string;
}

export function BackendOfflineBanner({
  status,
  onOpenLogs,
  onOpenToken,
  className = "",
}: BackendOfflineBannerProps) {
  const { t } = useI18n();
  const unauthorized = status.connection === 'unauthorized';
  const runtime = useNodeRuntime();
  const restarting = !unauthorized && (runtime.pending === 'restart' || runtime.runtime?.state === 'restarting');

  if (restarting) return (
    <div role="status" className={`console-card text-sm ${className}`}>
      <p className="font-semibold">{t('common.offline.restartingTitle')}</p>
      <p className="mt-1 text-xs text-slate-400">{t('common.offline.restartingHint')}</p>
      {onOpenLogs ? <button type="button" className="console-link" onClick={onOpenLogs}>{t('common.offline.openLogs')}</button> : null}
    </div>
  );
  if (!status.checked || status.online) return null;

  return (
    <div
      role="alert"
      aria-live="polite"
      className={`rounded-xl border border-amber-500/35 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-100 ${className}`}
    >
      <div className="flex items-start gap-2">
        <PlugZap aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" />
        <div className="min-w-0 flex-1">
          <p className="font-semibold">{unauthorized ? t('common.offline.unauthorizedTitle') : t('common.status.offline')}</p>
          <p className="mt-0.5 break-words font-mono text-[10px] leading-relaxed text-amber-200/80">
            {status.error ?? t('common.offline.probing')}
          </p>
          <p className="mt-1 text-amber-200/70">
            {unauthorized ? t('common.offline.unauthorizedHint') : t('common.offline.hint')}
          </p>
          <div className="mt-2 flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={status.retry}
              className="inline-flex items-center gap-1 rounded-md border border-amber-400/40 bg-amber-400/10 px-2 py-1 text-amber-100 hover:bg-amber-400/20"
            >
              <RefreshCw aria-hidden="true" className="h-3 w-3" /> {t('common.retry')}
            </button>
            {unauthorized && onOpenToken ? (
              <button type="button" className="console-button" onClick={onOpenToken}>{t('common.token.configureAlt')}</button>
            ) : null}
            {!unauthorized && onOpenLogs ? (
              <button
                type="button"
                onClick={onOpenLogs}
                className="inline-flex items-center gap-1 rounded-md border border-slate-600/60 bg-slate-900/40 px-2 py-1 text-slate-200 hover:text-cyan-200"
              >
                <ScrollText aria-hidden="true" className="h-3 w-3" /> {t('common.offline.openLogs')}
              </button>
            ) : null}
          </div>
        </div>
      </div>
    </div>
  );
}
