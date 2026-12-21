/**
 * `RefreshButton` —— 顶栏的「立即刷新」。
 *
 * 点击后：
 * 1. 广播刷新信号：本窗口所有 `useApi` 数据、以及自带轮询的面板（拓扑脉冲、传输
 *    策略、日志尾部…）立即重新拉取；
 * 2. 通过 `BroadcastChannel` 通知**其它窗口**（快速面板 ↔ 完整控制台）一起刷新，
 *    不再各等各的轮询。
 *
 * 这是**功能性**控件，不依赖桌面宿主 IPC，因此在浏览器里同样有效、也应当渲染——
 * 与 `WindowControls` 那类「宿主不在就是假按钮」的窗口控件不同（后者在
 * `shellInfo()` 为 `null` 时必须整体不渲染）。
 *
 * 反馈：图标旋转 + 文案变化（刷新 → 刷新中… → 已刷新），并用 `aria-live` 播报，
 * 让「点了有反应」这件事在视觉与听觉上都成立。
 */

import { useEffect, useRef, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { broadcastRefresh } from '../api/liveSync';
import { useI18n } from '../i18n';
import { tPg } from '../i18n/pluginsGui.ts';

type RefreshState = 'idle' | 'busy' | 'done';

const SPIN_MS = 700;
const DONE_MS = 1800;

export function RefreshButton({ className = '' }: { className?: string }) {
  const { locale } = useI18n();
  const [state, setState] = useState<RefreshState>('idle');
  const timers = useRef<number[]>([]);

  useEffect(() => () => {
    for (const id of timers.current) window.clearTimeout(id);
    timers.current = [];
  }, []);

  function refresh() {
    if (state === 'busy') return;
    for (const id of timers.current) window.clearTimeout(id);
    timers.current = [];
    setState('busy');
    broadcastRefresh('manual');
    timers.current.push(window.setTimeout(() => setState('done'), SPIN_MS));
    timers.current.push(window.setTimeout(() => setState('idle'), SPIN_MS + DONE_MS));
  }

  const label =
    state === 'busy'
      ? tPg('pg.refresh.busy', undefined, locale)
      : state === 'done'
        ? tPg('pg.refresh.done', undefined, locale)
        : tPg('pg.refresh.idle', undefined, locale);
  const ariaLabel = tPg('pg.refresh.aria', undefined, locale);

  return <button
    type="button"
    className={`console-button ${className}`}
    onClick={refresh}
    disabled={state === 'busy'}
    aria-label={ariaLabel}
    title={
      state === 'busy'
        ? tPg('pg.refresh.titleBusy', undefined, locale)
        : state === 'done'
          ? tPg('pg.refresh.titleDone', undefined, locale)
          : ariaLabel
    }
  >
    <RefreshCw aria-hidden="true" className={`h-4 w-4 ${state === 'busy' ? 'animate-spin' : ''}`} />
    <span aria-hidden="true">{label}</span>
    <span role="status" aria-live="polite" className="sr-only">
      {state === 'busy'
        ? tPg('pg.refresh.titleBusy', undefined, locale)
        : state === 'done'
          ? tPg('pg.refresh.srDone', undefined, locale)
          : ''}
    </span>
  </button>;
}
