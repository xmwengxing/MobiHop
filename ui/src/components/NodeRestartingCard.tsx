/**
 * 节点重启期间的统一加载态卡片。
 *
 * 重启时控制面会短暂退出再拉起；概览页、网络管理页用它在原地显示加载状态，
 * 而不是让每张卡片各自报「控制面无法连接 / 读取失败」。
 */

import { Loader2 } from 'lucide-react';
import { useI18n } from '../i18n';

export function NodeRestartingCard({ className = '' }: { className?: string }) {
  const { t } = useI18n();
  return (
    <div
      role="status"
      aria-live="polite"
      className={`console-card flex items-center gap-3 text-sm ${className}`}
    >
      <Loader2 aria-hidden="true" className="h-5 w-5 shrink-0 animate-spin text-cyan-400" />
      <div className="min-w-0">
        <p className="font-semibold text-slate-100">{t('common.offline.restartingTitle')}</p>
        <p className="mt-0.5 text-xs text-slate-400">{t('common.offline.restartingHint')}</p>
      </div>
    </div>
  );
}