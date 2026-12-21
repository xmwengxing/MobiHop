/**
 * `ToggleSwitch` —— 通用开关。
 *
 * 职责：提供无障碍的 `role="switch"` 控件，支持 `label` / `description`，
 * 被 `SandboxSecurityView`（目录读写模式）与 `RoutingDoctorView`（传输协议）复用。
 */

import type { ReactNode } from 'react';

interface ToggleSwitchProps {
  /** 开关当前状态。 */
  checked: boolean;
  /** 状态变化回调。 */
  onChange: (next: boolean) => void;
  /** 无障碍标签（图标按钮场景必填）。 */
  label: string;
  /** 可见文本标签（可省略，仅靠 aria-label）。 */
  textLabel?: ReactNode;
  /** 辅助说明。 */
  description?: string;
  /** 是否禁用。 */
  disabled?: boolean;
  /** 强调色：`cyan` | `violet` | `amber` | `rose`。 */
  tone?: 'cyan' | 'violet' | 'amber' | 'rose';
  /** 开关尺寸。 */
  size?: 'sm' | 'md';
}

const TONE_ACTIVE: Record<NonNullable<ToggleSwitchProps['tone']>, string> = {
  cyan: 'bg-cyan-500/80 ring-cyan-400/40',
  violet: 'bg-violet-500/80 ring-violet-400/40',
  amber: 'bg-amber-500/80 ring-amber-400/40',
  rose: 'bg-rose-500/80 ring-rose-400/40',
};

export function ToggleSwitch({
  checked,
  onChange,
  label,
  textLabel,
  description,
  disabled = false,
  tone = 'cyan',
  size = 'md',
}: ToggleSwitchProps) {
  const trackWidth = size === 'sm' ? 'w-10' : 'w-12';
  const knobSize = size === 'sm' ? 'h-4 w-4' : 'h-5 w-5';
  const knobShift = size === 'sm' ? 'translate-x-5' : 'translate-x-6';

  return (
    <div className="flex items-center gap-3">
      {textLabel ? (
        <div className="min-w-0">
          <span className="block text-sm text-slate-200">{textLabel}</span>
          {description ? (
            <span className="block text-xs text-slate-400">{description}</span>
          ) : null}
        </div>
      ) : null}
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        aria-label={label}
        disabled={disabled}
        onClick={() => onChange(!checked)}
        className={`relative inline-flex ${trackWidth} shrink-0 cursor-pointer items-center rounded-full border border-slate-700 transition-colors duration-200 disabled:cursor-not-allowed disabled:opacity-50 ${
          checked
            ? `${TONE_ACTIVE[tone]} border-transparent`
            : 'bg-slate-800 hover:bg-slate-700'
        }`}
      >
        <span
          aria-hidden="true"
          className={`inline-block ${knobSize} transform rounded-full bg-white shadow transition-transform duration-200 ${
            checked ? knobShift : 'translate-x-1'
          }`}
        />
      </button>
    </div>
  );
}
