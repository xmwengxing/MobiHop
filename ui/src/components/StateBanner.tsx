/**
 * `StateBanner` —— 加载 / 错误 / 空态占位。
 *
 * 职责：统一四个视图中的异步状态展示，避免重复编写。
 */

import { AlertCircle, Inbox, Loader2, RefreshCw } from 'lucide-react';
import { useI18n } from '../i18n';
import { tPg } from '../i18n/pluginsGui.ts';

interface StateBannerProps {
  /** 模式。 */
  kind: 'loading' | 'error' | 'empty';
  /** 主要文案。 */
  message: string;
  /** 补充说明。 */
  detail?: string;
  /** 错误态下的重试回调。 */
  onRetry?: () => void;
}

export function StateBanner({ kind, message, detail, onRetry }: StateBannerProps) {
  const { locale } = useI18n();
  if (kind === 'loading') {
    return (
      <div
        role="status"
        className="flex items-center justify-center gap-2 rounded-lg border border-slate-800 bg-slate-950/50 px-4 py-10 text-sm text-slate-400"
      >
        <Loader2 aria-hidden="true" className="h-4 w-4 animate-spin text-cyan-400" />
        {message}
      </div>
    );
  }

  if (kind === 'error') {
    return (
      <div
        role="alert"
        className="flex flex-col items-center gap-2 rounded-lg border border-rose-500/40 bg-rose-500/5 px-4 py-8 text-center"
      >
        <AlertCircle aria-hidden="true" className="h-5 w-5 text-rose-400" />
        <p className="text-sm font-medium text-rose-200">{message}</p>
        {detail ? <p className="max-w-lg break-words text-xs text-slate-400">{detail}</p> : null}
        {onRetry ? (
          <button
            type="button"
            onClick={onRetry}
            className="mt-1 inline-flex items-center gap-1.5 rounded-md border border-rose-500/40 px-2.5 py-1 text-xs text-rose-200 hover:bg-rose-500/10"
          >
            <RefreshCw aria-hidden="true" className="h-3.5 w-3.5" />
            {tPg('pg.banner.retry', undefined, locale)}
          </button>
        ) : null}
      </div>
    );
  }

  return (
    <div className="flex flex-col items-center gap-2 rounded-lg border border-dashed border-slate-800 px-4 py-10 text-center">
      <Inbox aria-hidden="true" className="h-5 w-5 text-slate-600" />
      <p className="text-sm text-slate-400">{message}</p>
      {detail ? <p className="max-w-lg text-xs text-slate-600">{detail}</p> : null}
    </div>
  );
}
