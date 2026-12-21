/**
 * `InfoTip` —— 可点击 / 可悬浮的说明气泡。
 *
 * 快速面板和移动端都没有空间常驻大段解释文字：标题旁的感叹号点一下才展开，
 * 桌面端鼠标悬浮也能看到。气泡是纯展示，不接收指针事件，避免“移进去就消失”。
 */

import { useEffect, useId, useRef, useState } from 'react';
import { Info } from 'lucide-react';
import { useI18n } from '../i18n';
import { tPg } from '../i18n/pluginsGui.ts';

export function InfoTip({
  text,
  label,
  side = 'left',
  className = '',
}: {
  text: string;
  /** 无障碍名称前缀；最终会拼上说明正文。 */
  label?: string;
  /** 气泡对齐方向：靠近右边缘时用 `right`。 */
  side?: 'left' | 'right';
  className?: string;
}) {
  const { locale } = useI18n();
  const resolvedLabel = label ?? tPg('pg.infoTip.defaultLabel', undefined, locale);
  const id = useId();
  const rootRef = useRef<HTMLSpanElement | null>(null);
  const [pinned, setPinned] = useState(false);
  const [hovered, setHovered] = useState(false);
  const [above, setAbove] = useState(false);
  const open = pinned || hovered;

  /** 靠近视口底部时向上展开，避免气泡落在可视区外。 */
  function updatePlacement() {
    const rect = rootRef.current?.getBoundingClientRect();
    if (!rect || typeof window === 'undefined') return;
    setAbove(window.innerHeight - rect.bottom < 220 && rect.top > 220);
  }

  useEffect(() => {
    if (!open) return;
    const onViewportChange = () => updatePlacement();
    window.addEventListener('scroll', onViewportChange, true);
    window.addEventListener('resize', onViewportChange);
    return () => {
      window.removeEventListener('scroll', onViewportChange, true);
      window.removeEventListener('resize', onViewportChange);
    };
  }, [open]);

  useEffect(() => {
    if (!pinned) return;
    const onPointerDown = (event: PointerEvent) => {
      if (!rootRef.current?.contains(event.target as Node)) setPinned(false);
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setPinned(false);
    };
    document.addEventListener('pointerdown', onPointerDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('pointerdown', onPointerDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [pinned]);

  return (
    <span
      ref={rootRef}
      className={`relative inline-flex shrink-0 align-middle ${className}`}
      onMouseEnter={() => { updatePlacement(); setHovered(true); }}
      onMouseLeave={() => setHovered(false)}
    >
      <button
        type="button"
        aria-label={tPg('pg.infoTip.ariaLabel', { label: resolvedLabel, text }, locale)}
        aria-expanded={open}
        aria-describedby={open ? id : undefined}
        onClick={() => { updatePlacement(); setPinned((value) => !value); }}
        onFocus={updatePlacement}
        className="relative inline-flex h-5 w-5 items-center justify-center rounded-full border border-slate-700/80 bg-slate-900/80 text-slate-500 transition-colors after:absolute after:-inset-2 after:content-[''] hover:border-cyan-500/40 hover:text-cyan-300 focus-visible:text-cyan-300"
      >
        <Info aria-hidden="true" className="h-3 w-3" />
      </button>
      {open ? (
        <span
          id={id}
          role="tooltip"
          className={`pointer-events-none absolute z-50 w-64 max-w-[min(18rem,calc(100vw-2rem))] rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-2 text-left text-[11px] font-normal normal-case leading-relaxed tracking-normal text-slate-200 shadow-xl shadow-black/50 ${
            above ? 'bottom-full mb-1.5' : 'top-full mt-1.5'
          } ${side === 'right' ? 'right-0' : 'left-0'}`}
        >
          {text}
        </span>
      ) : null}
    </span>
  );
}
