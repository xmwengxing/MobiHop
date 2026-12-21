/**
 * `PageHeader` —— 页面级标题区（两套界面共用）。
 */

import type { ReactNode } from 'react';
import { InfoTip } from './InfoTip';

interface PageHeaderProps {
  /** 小标签，例如“工作台”“快速面板”。 */
  eyebrow?: string;
  title: string;
  description?: string;
  /** 说明气泡：给空间有限的快速面板 / 移动端用；与 `description` 二选一。 */
  info?: string;
  /** 右侧操作区。 */
  actions?: ReactNode;
  /** 标题旁的附加徽章。 */
  badge?: ReactNode;
}

export function PageHeader({
  eyebrow,
  title,
  description,
  info,
  actions,
  badge,
}: PageHeaderProps) {
  return (
    <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
      <div className="min-w-0">
        {eyebrow ? (
          <p className="text-[10px] font-semibold uppercase tracking-[0.18em] text-cyan-400/80">
            {eyebrow}
          </p>
        ) : null}
        <div className="mt-0.5 flex flex-wrap items-center gap-2">
          <h2 className="text-lg font-semibold tracking-tight text-slate-50 sm:text-xl">{title}</h2>
          {info ? <InfoTip text={info} /> : null}
          {badge}
        </div>
        {description ? (
          <p className="mt-0.5 max-w-3xl text-xs leading-relaxed text-slate-400 sm:text-[13px]">
            {description}
          </p>
        ) : null}
      </div>
      {actions ? <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  );
}
