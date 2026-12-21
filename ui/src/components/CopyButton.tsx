/**
 * `CopyButton` —— 一键复制按钮。
 *
 * 职责：把配置片段复制到剪贴板并给出短暂反馈；
 * 被 `AgentMeshHubView` 的 MCP 配置卡片复用。
 */

import { useEffect, useRef, useState } from 'react';
import { Check, Copy } from 'lucide-react';
import { useI18n } from '../i18n';
import { tPg } from '../i18n/pluginsGui.ts';

interface CopyButtonProps {
  /** 待复制文本。 */
  value: string;
  /** 无障碍标签。 */
  label?: string;
  /** 按钮文案。 */
  text?: string;
  /** 按钮尺寸。 */
  size?: 'sm' | 'md';
}

/** 降级复制方案（部分环境无 `navigator.clipboard`）。 */
function fallbackCopy(text: string): boolean {
  const previous = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  const container = Array.from(document.querySelectorAll('dialog[open]')).at(-1) ?? document.body;
  const area = document.createElement('textarea');
  try {
    area.value = text;
    area.style.position = 'fixed';
    area.style.opacity = '0';
    area.readOnly = true;
    container.appendChild(area);
    area.select();
    return document.execCommand('copy');
  } catch {
    return false;
  } finally {
    area.remove();
    previous?.focus({ preventScroll: true });
  }
}

/** 复制文本：优先 Clipboard API，失败时降级到隐藏 textarea；返回是否成功。 */
export async function copyText(value: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(value);
      return true;
    }
  } catch {
    /* 继续走降级方案 */
  }
  return fallbackCopy(value);
}

export function CopyButton({
  value,
  label,
  text,
  size = 'md',
}: CopyButtonProps) {
  const { locale } = useI18n();
  const resolvedLabel = label ?? tPg('pg.copy.defaultLabel', undefined, locale);
  const resolvedText = text ?? tPg('pg.copy.defaultText', undefined, locale);
  const [result, setResult] = useState<'copied' | 'failed' | null>(null);
  const copied = result === 'copied';
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(
    () => () => {
      if (timerRef.current) clearTimeout(timerRef.current);
    },
    [],
  );

  const handleCopy = async () => {
    setResult(await copyText(value) ? 'copied' : 'failed');
    if (timerRef.current) clearTimeout(timerRef.current);
    timerRef.current = setTimeout(() => setResult(null), 1800);
  };

  const pad = size === 'sm' ? 'px-2 py-1 text-[11px]' : 'px-2.5 py-1.5 text-xs';

  return (
    <button
      type="button"
      onClick={handleCopy}
      aria-label={resolvedLabel}
      className={`inline-flex items-center gap-1.5 rounded-md font-medium transition-colors ${pad} ${
        copied
          ? 'bg-emerald-500/15 text-emerald-300 ring-1 ring-inset ring-emerald-500/40'
          : 'bg-gradient-to-r from-cyan-500/15 to-violet-500/15 text-cyan-200 ring-1 ring-inset ring-cyan-500/30 hover:from-cyan-500/25 hover:to-violet-500/25'
      }`}
    >
      {copied ? (
        <Check aria-hidden="true" className="h-3.5 w-3.5" />
      ) : (
        <Copy aria-hidden="true" className="h-3.5 w-3.5" />
      )}
      {copied
        ? tPg('pg.copy.copied', undefined, locale)
        : result === 'failed'
          ? tPg('pg.copy.failed', undefined, locale)
          : resolvedText}
    </button>
  );
}
