/**
 * 单行点击复制组件：IP、URI、链接等。成功时显示勾选图标，不占额外布局宽度。
 * 只做复制反馈，不改变调用方的排版与数据流。
 */
import { useEffect, useRef, useState } from 'react';
import { Check, Copy, X } from 'lucide-react';
import { copyText } from './CopyButton';
import { useI18n } from '../i18n';
import { tPg } from '../i18n/pluginsGui.ts';

interface CopyTextProps {
  /** 待复制内容。 */
  value: string;
  /** 无障碍标签；省略时使用「复制 <value>」。 */
  label?: string;
  /** 可选额外 className。 */
  className?: string;
}

/** 复制成功后反馈保持时间（毫秒）。 */
const COPY_FEEDBACK_MS = 1800;

export function CopyText({ value, label, className = '' }: CopyTextProps) {
  const { locale } = useI18n();
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle');
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(
    () => () => {
      if (timerRef.current) clearTimeout(timerRef.current);
    },
    [],
  );

  async function handleCopy() {
    const ok = await copyText(value);
    setState(ok ? 'copied' : 'failed');
    if (timerRef.current) clearTimeout(timerRef.current);
    timerRef.current = setTimeout(() => setState('idle'), COPY_FEEDBACK_MS);
  }

  return (
    <button
      type="button"
      onClick={handleCopy}
      title={
        state === 'failed'
          ? tPg('pg.copyText.failedTitle', undefined, locale)
          : tPg('pg.copyText.clickTitle', { value }, locale)
      }
      aria-label={
        state === 'copied'
          ? tPg('pg.copyText.copiedAria', { label: label ?? tPg('pg.copyText.defaultLabel', { value }, locale) }, locale)
          : (label ?? tPg('pg.copyText.defaultLabel', { value }, locale))
      }
      className={`group relative inline-flex max-w-full cursor-copy items-center gap-1 rounded bg-transparent py-0.5 text-left font-mono text-slate-400 transition-colors hover:text-cyan-200 focus-visible:text-cyan-200 ${className}`}
    >
      <span className="truncate">{value}</span>
      {state === 'copied' ? (
        <Check className="h-3 w-3 shrink-0 text-emerald-400" aria-hidden="true" />
      ) : state === 'failed' ? (
        <X className="h-3 w-3 shrink-0 text-rose-400" aria-hidden="true" />
      ) : (
        <Copy className="h-3 w-3 shrink-0 opacity-40 transition-opacity group-hover:opacity-75 group-focus-visible:opacity-75" aria-hidden="true" />
      )}
      <span role="status" aria-live="polite" className="sr-only">
        {state === 'copied'
          ? tPg('pg.copyText.copied', undefined, locale)
          : state === 'failed'
            ? tPg('pg.copyText.failed', undefined, locale)
            : ''}
      </span>
    </button>
  );
}
