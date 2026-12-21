/**
 * 自绘窗口标题栏控件（**仅**无边框桌面窗口用）。
 *
 * 现状：桌面端默认用**系统标题栏**（`crates/mhop-desktop/src/shell.rs` 的
 * `FRAMELESS_WINDOWS = false`），注入信息里的 `frameless` 为 `false`，本文件所有
 * 控件都返回 `null`——最小化 / 最大化 / 关闭 / 拖动 / 贴边缩放全部交给 Windows。
 *
 * 为什么放弃自绘：自绘标题栏的每个动作都要走 Tauri IPC，而 Tauri v2 对远程页面
 * （`http://127.0.0.1:19900`）默认**零权限**；权限一缺失，前端 try/catch 吞掉拒绝，
 * 用户看到的就是「标题栏点了没反应、窗口也拖不动」。无边框窗口没有系统按钮可退，
 * 等于把最基本的窗口操作全押在 IPC 上。系统标题栏没有这个风险。
 *
 * 代码保留的原因：把 `FRAMELESS_WINDOWS` 改回 `true`（并保留
 * `capabilities/default.json` 里已配好的窗口权限）即可恢复自绘外观；那时：
 * - 快速面板（竖版）**没有最大化**：系统最大化会把它拉成横条 + 两侧空白，那个位置
 *   放的是「打开完整控制台」——要看大图就去 WebUI 最大化；
 * - 完整控制台保留系统最大化 / 还原。
 *
 * 约束：
 * - 只有 `shellInfo()?.frameless` 为真时才渲染；浏览器里保持浏览器自己的标题栏，
 *   否则会出现「点了没反应」的假按钮。
 * - 所有按钮都走宿主 IPC（capability 在 `crates/mhop-desktop/capabilities/default.json`）。
 * - 拖动用宿主 `startDragging()` 而不是 `-webkit-app-region: drag`：后者会让
 *   子元素无法接收点击，还得逐个 `no-drag` 打补丁。
 * - 按钮区一律 `data-no-drag`，避免按下时进入拖动状态。
 */

import { useCallback, useEffect, useState } from 'react';
import { Copy, Maximize2, Minus, Square, X } from 'lucide-react';
import {
  closeShell,
  minimizeShell,
  shellInfo,
  shellMaximized,
  openShellWindow,
  startShellDrag,
  startShellResize,
  toggleShellMaximize,
  type DesktopShellInfo,
  type ResizeDirection,
} from '../desktop/shell';
import { useI18n } from '../i18n';
import { tPg } from '../i18n/pluginsGui.ts';

/** 无边框窗口的 8 个缩放热区（边框宽度 5px，靠光标提示可发现）。 */
const RESIZE_HANDLES: { dir: ResizeDirection; className: string }[] = [
  { dir: 'North', className: 'left-2 right-2 top-0 h-[5px] cursor-ns-resize' },
  { dir: 'South', className: 'left-2 right-2 bottom-0 h-[5px] cursor-ns-resize' },
  { dir: 'West', className: 'top-2 bottom-2 left-0 w-[5px] cursor-ew-resize' },
  { dir: 'East', className: 'top-2 bottom-2 right-0 w-[5px] cursor-ew-resize' },
  { dir: 'NorthWest', className: 'left-0 top-0 h-3 w-3 cursor-nwse-resize' },
  { dir: 'NorthEast', className: 'right-0 top-0 h-3 w-3 cursor-nesw-resize' },
  { dir: 'SouthWest', className: 'bottom-0 left-0 h-3 w-3 cursor-nesw-resize' },
  { dir: 'SouthEast', className: 'bottom-0 right-0 h-3 w-3 cursor-nwse-resize' },
];

/** 无边框窗口的缩放热区（仅在自绘窗口里渲染；系统标题栏自带边框）。 */
export function WindowResizeHandles() {
  if (!shellInfo()?.frameless) return null;
  return (
    <div aria-hidden="true" className="pointer-events-none fixed inset-0 z-[60]">
      {RESIZE_HANDLES.map((handle) => (
        <div
          key={handle.dir}
          className={`pointer-events-auto absolute ${handle.className}`}
          onMouseDown={(event) => {
            if (event.button !== 0) return;
            event.preventDefault();
            void startShellResize(handle.dir);
          }}
        />
      ))}
    </div>
  );
}

/**
 * 自绘标题栏的窗口按钮。
 *
 * - `mode="panel"`（快速面板）：最小化 / **打开完整控制台** / 关闭；
 * - `mode="full"`（完整控制台）：最小化 / 最大化·还原 / 关闭。
 */
export function WindowControls({
  mode = 'full',
  className = '',
}: {
  mode?: 'panel' | 'full';
  className?: string;
}) {
  const { locale } = useI18n();
  const info = shellInfo();
  const [maximized, setMaximized] = useState(false);

  useEffect(() => {
    if (!info?.frameless || mode === 'panel') return;
    let alive = true;
    void shellMaximized().then((value) => {
      if (alive) setMaximized(value);
    });
    return () => {
      alive = false;
    };
  }, [info?.label, mode]);

  const onToggle = useCallback(async () => {
    if (!info) return;
    setMaximized(await toggleShellMaximize());
  }, [info?.label]);

  if (!info?.frameless) return null;

  return (
    <div className={`flex shrink-0 items-center gap-0.5 ${className}`} data-no-drag="true">
      <TitleBarButton label={tPg('pg.win.minimize', undefined, locale)} onClick={() => void minimizeShell()}>
        <Minus aria-hidden="true" className="h-3.5 w-3.5" />
      </TitleBarButton>
      {mode === 'panel' ? (
        <TitleBarButton
          label={tPg('pg.win.openFull', undefined, locale)}
          onClick={() => void openShellWindow('full')}
        >
          <Maximize2 aria-hidden="true" className="h-3.5 w-3.5" />
        </TitleBarButton>
      ) : (
        <TitleBarButton
          label={tPg(maximized ? 'pg.win.restore' : 'pg.win.maximize', undefined, locale)}
          onClick={() => void onToggle()}
        >
          {maximized ? (
            <Copy aria-hidden="true" className="h-3.5 w-3.5" />
          ) : (
            <Square aria-hidden="true" className="h-3.5 w-3.5" />
          )}
        </TitleBarButton>
      )}
      <TitleBarButton label={tPg('pg.win.close', undefined, locale)} tone="danger" onClick={() => void closeShell()}>
        <X aria-hidden="true" className="h-3.5 w-3.5" />
      </TitleBarButton>
    </div>
  );
}

function TitleBarButton({
  label,
  onClick,
  tone = 'normal',
  children,
}: {
  label: string;
  onClick: () => void;
  tone?: 'normal' | 'danger';
  children: React.ReactNode;
}) {
  const hover =
    tone === 'danger'
      ? 'hover:bg-rose-500/90 hover:text-white'
      : 'hover:bg-white/10 hover:text-slate-100';
  return (
    <button
      type="button"
      aria-label={label}
      title={label}
      data-no-drag="true"
      onClick={onClick}
      className={`flex h-6 w-7 items-center justify-center rounded text-slate-400 transition-colors ${hover}`}
    >
      {children}
    </button>
  );
}

/**
 * 自绘标题栏的「按住拖动」处理器。
 *
 * - 只在桌面壳里生效；
 * - 按钮 / 链接 / 输入框等可交互元素上不拖（否则一按就带着窗口跑）；
 * - 完整控制台双击 = 最大化 / 还原（和系统标题栏一致）；快速面板没有最大化，
 *   双击不做任何事（避免把竖版面板拉成横条）。
 */
export function useWindowDrag(info: DesktopShellInfo | null) {
  return {
    onMouseDown: (event: React.MouseEvent<HTMLElement>) => {
      // 系统标题栏已经在窗口顶部，页面里再挂拖动没有意义。
      if (!info?.frameless || event.button !== 0) return;
      const target = event.target as HTMLElement | null;
      if (target?.closest('button,a,input,select,textarea,[data-no-drag]')) return;
      event.preventDefault();
      if (event.detail === 2) {
        if (!info.quickPanel) void toggleShellMaximize();
        return;
      }
      void startShellDrag();
    },
  };
}
