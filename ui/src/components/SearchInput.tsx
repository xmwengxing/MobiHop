/**
 * `SearchInput` —— 通用搜索框。
 *
 * 职责：带清空按钮的可搜索输入框，被 `AgentMeshHubView`（联邦工具搜索）与
 * `SandboxSecurityView`（审计日志过滤）复用。
 */

import { Search, X } from 'lucide-react';
import { useId } from 'react';
import { useI18n } from '../i18n';
import { tPg } from '../i18n/pluginsGui.ts';

interface SearchInputProps {
  /** 搜索词。 */
  value: string;
  /** 变化回调。 */
  onChange: (next: string) => void;
  /** 占位文案。 */
  placeholder?: string;
  /** 无障碍标签。 */
  label?: string;
}

export function SearchInput({
  value,
  onChange,
  placeholder,
  label,
}: SearchInputProps) {
  const { locale } = useI18n();
  const id = useId();
  const resolvedPlaceholder = placeholder ?? tPg('pg.search.placeholder', undefined, locale);
  const resolvedLabel = label ?? tPg('pg.search.label', undefined, locale);
  return (
    <div className="relative w-full sm:w-64">
      <label htmlFor={id} className="sr-only">
        {resolvedLabel}
      </label>
      <Search
        aria-hidden="true"
        className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500"
      />
      <input
        id={id}
        type="search"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={resolvedPlaceholder}
        className="w-full rounded-md border border-slate-700 bg-slate-950/70 py-1.5 pl-8 pr-8 text-xs text-slate-200 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none"
      />
      {value ? (
        <button
          type="button"
          aria-label={tPg('pg.search.clear', undefined, locale)}
          onClick={() => onChange('')}
          className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-0.5 text-slate-500 hover:text-slate-200"
        >
          <X aria-hidden="true" className="h-3.5 w-3.5" />
        </button>
      ) : null}
    </div>
  );
}
