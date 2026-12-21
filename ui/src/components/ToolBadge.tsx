/**
 * `ToolBadge` —— AI 工具徽章。
 *
 * 职责：展示节点暴露的 AI 工具名（`font-mono` 等宽），并按权限级别着色：
 * - `read-only` → cyan
 * - `read-write` → violet
 * - `execute` → amber
 */

interface ToolBadgeProps {
  /** 工具名（不含节点前缀）。 */
  name: string;
  /** 权限级别。 */
  permission?: string;
  /** 展示前缀（例如联邦工具的 `<node_alias>__`）。 */
  prefix?: string;
  /** 是否展示为强调态。 */
  highlight?: boolean;
}

function toneOf(permission?: string): string {
  switch ((permission ?? '').toLowerCase()) {
    case 'read-write':
    case 'read_write':
    case 'write':
      return 'border-violet-500/40 bg-violet-500/10 text-violet-200';
    case 'execute':
    case 'exec':
    case 'shell':
      return 'border-amber-500/40 bg-amber-500/10 text-amber-200';
    default:
      return 'border-cyan-500/40 bg-cyan-500/10 text-cyan-200';
  }
}

import { useI18n } from '../i18n';
import { tPg } from '../i18n/pluginsGui.ts';

export function ToolBadge({ name, permission, prefix, highlight = false }: ToolBadgeProps) {
  const { locale } = useI18n();
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-[11px] leading-5 ${toneOf(
        permission,
      )} ${highlight ? 'shadow-[0_0_12px_-4px_rgba(34,211,238,0.7)]' : ''}`}
      title={permission ? tPg('pg.tool.permission', { permission }, locale) : undefined}
    >
      {prefix ? <span className="opacity-70">{prefix}</span> : null}
      {name}
    </span>
  );
}
