/**
 * `DrawerSheet` —— 通用抽屉容器（右侧滑出 / 底部上滑）。
 *
 * WebUI 用它承载「智能体协同脉冲流 + 审批」；GUI 的底部固定横条也用它承载
 * 「设置 / 日志与事件 / 设备与 Token」这类不常用功能。两套界面共用同一个容器，
 * 但**导航条目各管各的**（`navigation.ts` 两组常量），避免用同一导航条件隐藏。
 */

import { useEffect, useRef } from 'react';
import type { ReactNode } from 'react';
import { X } from 'lucide-react';
import { useI18n } from '../i18n';
import { tPg } from '../i18n/pluginsGui.ts';

interface DrawerSheetProps {
  open: boolean;
  onClose: () => void;
  title: string;
  description?: string;
  /** 滑出方向：右侧（WebUI）或底部（GUI 快速舱）。 */
  side?: 'right' | 'bottom';
  children: ReactNode;
  /** 额外 className（作用于面板本体）。 */
  className?: string;
}

export function DrawerSheet({
  open,
  onClose,
  title,
  description,
  side = 'right',
  children,
  className = '',
}: DrawerSheetProps) {
  const { locale } = useI18n();
  const panelRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    panelRef.current?.focus();
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;

  const panelClass =
    side === 'right'
      ? 'absolute inset-y-0 right-0 w-[min(380px,92vw)] border-l'
      : 'absolute inset-x-0 bottom-0 max-h-[78%] rounded-t-2xl border-t';

  return (
    <div className="fixed inset-0 z-50">
      <button
        type="button"
        aria-label={tPg('pg.drawer.closeScrim', undefined, locale)}
        onClick={onClose}
        className="console-scrim absolute inset-0 bg-[var(--mhop-scrim)]"
      />
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-label={title}
        tabIndex={-1}
        className={`flex flex-col border-[var(--color-mhop-border)] bg-[var(--mhop-drawer-bg)] shadow-2xl ${panelClass} ${className}`}
      >
        <header className="flex items-start justify-between gap-3 border-b border-[var(--color-mhop-border)] px-4 py-3">
          <div className="min-w-0">
            <h2 className="text-sm font-semibold text-slate-100">{title}</h2>
            {description ? (
              <p className="mt-0.5 text-[11px] leading-relaxed text-slate-400">{description}</p>
            ) : null}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label={tPg('pg.drawer.closeNamed', { title }, locale)}
            className="rounded-md border border-slate-700 p-1 text-slate-400 transition-colors hover:text-cyan-300"
          >
            <X aria-hidden="true" className="h-3.5 w-3.5" />
          </button>
        </header>
        <div className="min-h-0 flex-1 overflow-y-auto px-4 py-3">{children}</div>
      </div>
    </div>
  );
}
