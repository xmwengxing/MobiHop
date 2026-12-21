/**
 * `Section` —— 通用分区容器。
 *
 * 职责：统一标题栏（图标 + 标题 + 副标题 + 右侧操作区）、内容区样式，
 * 为四个核心视图提供一致的视觉骨架。
 */

import type { ReactNode } from 'react';
import { InfoTip } from './InfoTip';

interface SectionProps {
  /** 分区标题。 */
  title: string;
  /** 隐藏标题行（标题仅作无障碍名保留）；快速面板紧凑卡片用来省纵向空间。 */
  hideHeader?: boolean;
  /** 可选副标题（说明该区块的数据来源或用途）。 */
  description?: string;
  /** 说明气泡；与 `description` 二选一，优先用气泡节省纵向空间。 */
  info?: string;
  /** 标题左侧图标。 */
  icon?: ReactNode;
  /** 标题栏右侧的操作区。 */
  actions?: ReactNode;
  /** 主体内容。 */
  children: ReactNode;
  /** 是否去掉内边距（用于全宽图形区）。 */
  flush?: boolean;
  /** 额外 className。 */
  className?: string;
  /** 标题区 id，用于 `aria-labelledby`。 */
  id?: string;
}

export function Section({
  title,
  hideHeader = false,
  description,
  info,
  icon,
  actions,
  children,
  flush = false,
  className = '',
  id,
}: SectionProps) {
  const headingId = id ? `${id}-heading` : undefined;
  return (
    <section
      id={id}
      aria-labelledby={hideHeader ? undefined : headingId}
      aria-label={hideHeader ? title : undefined}
      className={`min-w-0 rounded-xl border border-[var(--console-border)] bg-mhop-panel ${className}`}
    >
      {hideHeader ? null : (
        <header className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-800 px-4 py-3 sm:px-5">
          <div className="flex min-w-0 max-w-full items-start gap-3">
            {icon ? (
              <span
                aria-hidden="true"
                className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-teal-950/50 text-teal-200"
              >
                {icon}
              </span>
            ) : null}
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-1.5">
                <h2
                  id={headingId}
                  className="text-sm font-semibold tracking-wide text-slate-100 sm:text-base"
                >
                  {title}
                </h2>
                {info ? <InfoTip text={info} /> : null}
              </div>
              {description ? (
                <p className="mt-0.5 text-xs leading-relaxed text-slate-400">{description}</p>
              ) : null}
            </div>
          </div>
          {actions ? (
            <div className="flex w-full min-w-0 flex-wrap items-center gap-2 sm:w-auto">{actions}</div>
          ) : null}
        </header>
      )}
      <div className={flush ? '' : 'p-4 sm:p-5'}>{children}</div>
    </section>
  );
}
