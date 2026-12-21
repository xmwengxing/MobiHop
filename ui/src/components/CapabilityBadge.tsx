/**
 * `CapabilityBadge` —— 能力状态徽章。
 *
 * 始终带文字；颜色只作为辅助，满足“不能只靠颜色传达状态”的界面约束。
 */

import { CAPABILITY_STATUS_META } from '../api/capabilities';
import type { CapabilityStatus } from '../api/types';

interface CapabilityBadgeProps {
  /** 能力状态。 */
  status: CapabilityStatus;
  /** 覆盖默认文案（默认使用状态元数据中的 label）。 */
  label?: string;
  /** 额外说明（用于 title）。 */
  title?: string;
  /** 额外 className。 */
  className?: string;
}

export function CapabilityBadge({ status, label, title, className = '' }: CapabilityBadgeProps) {
  const meta = CAPABILITY_STATUS_META[status];
  return (
    <span
      title={title ?? meta.description}
      className={`inline-flex shrink-0 items-center gap-1 rounded-md border px-1.5 py-0.5 text-[10px] font-medium ${meta.badgeClass} ${className}`}
    >
      <span aria-hidden="true" className={`h-1.5 w-1.5 rounded-full ${meta.dotClass}`} />
      {label ?? meta.label}
    </span>
  );
}
