/**
 * 终端查看器：xterm.js 承载原生 TUI 字节流（R6）。
 *
 * 纪律：
 * - 渲染只在浏览器进行，不把终端逻辑塞进 PTY Backend；
 * - 原始字节 base64 ↔ 终端字节（data/input 帧同编码）；
 * - DSR/DA 查询由服务端应答，客户端不模拟终端；
 * - 写输入需要 Session Token 含 terminal_write **且**持有 Controller 租约；
 *   observer 只读，输入被禁用；
 * - 断线重连先拿回放缓冲（open 帧），不需要客户端补应答。
 * - OSC 52 剪贴板序列在客户端解析；移动端提供底部快捷按键。
 */

import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react';
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import '@xterm/xterm/css/xterm.css';
import { useI18n, type MessageParams } from '../i18n';
import { tAgents, type AgentsMessageKey } from '../i18n/agents';
import { Osc52Parser, createClipboardWriteQueue } from '../api/osc52';

export interface TerminalFrame {
  type: 'open' | 'data' | 'input' | 'resize' | 'close' | 'heartbeat' | 'error';
  data?: string; // base64（data/input）
  cols?: number;
  rows?: number;
  exitCode?: number;
  code?: string;
  message?: string;
  /** 可选：服务端在 open 帧或状态帧下发的当前连接写权限 / 控制权持有者。 */
  writable?: boolean;
  controller?: string | null;
}

function decodeBase64(value: string): Uint8Array {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function encodeBase64(bytes: Uint8Array): string {
  let binary = '';
  bytes.forEach((b) => {
    binary += String.fromCharCode(b);
  });
  return btoa(binary);
}

export interface TerminalViewerHandle {
  sendInput: (data: string) => void;
  resize: (cols: number, rows: number) => void;
  clear: () => void;
}

/**
 * 在 WebSocket 创建后立刻调用：在 React 把 socket 传给 TerminalViewer 之前
 * 暂存服务端最早到达的帧（open + 历史回放），防止重连时因监听挂载晚于首批帧而黑屏。
 * TerminalViewer 挂载监听后会取出并清空缓冲。
 */
const earlyFrames = new WeakMap<WebSocket, string[]>();

export function bufferEarlyFrames(ws: WebSocket): void {
  const frames: string[] = [];
  earlyFrames.set(ws, frames);
  ws.addEventListener('message', (event) => {
    const pending = earlyFrames.get(ws);
    if (pending) pending.push(String(event.data));
  });
}

interface Props {
  /** 已建立的 WebSocket（由父组件创建并鉴权）。 */
  socket: WebSocket | null;
  /** 是否可写（Controller + terminal_write）。 */
  writable: boolean;
  /** 容器自定义尺寸样式（默认 h-72）。 */
  className?: string;
  /** 底部状态栏左侧附加信息（设备 / Harness、连接与控制状态等），由父组件组合。 */
  meta?: ReactNode;
  onFrame?: (frame: TerminalFrame) => void;
  onHandle?: (handle: TerminalViewerHandle | null) => void;
}

export function TerminalViewer({ socket, writable, className, meta, onFrame, onHandle }: Props) {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const taRef = useRef(ta);
  taRef.current = ta;
  const hostRef = useRef<HTMLDivElement>(null);
  /** 真正挂载 xterm 的内层容器：无 padding / border，尺寸与可见内容区完全一致。 */
  const mountRef = useRef<HTMLDivElement>(null);
  const termRef = useRef<Terminal | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const handleRef = useRef<TerminalViewerHandle | null>(null);
  const socketRef = useRef<WebSocket | null>(socket);
  socketRef.current = socket;
  const frameCb = useRef(onFrame);
  frameCb.current = onFrame;
  const oscParserRef = useRef(new Osc52Parser());
  const decoderRef = useRef(new TextDecoder());
  const noticeTimerRef = useRef<number | null>(null);
  const [clipboardNotice, setClipboardNotice] = useState<string | null>(null);
  const [shortcutsOpen, setShortcutsOpen] = useState(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return false;
    return window.matchMedia('(pointer: coarse)').matches;
  });
  /** 最近一次已发送给某个 WebSocket 的尺寸，避免同一尺寸反复 resize 造成 TUI 抖动。 */
  const lastResizeRef = useRef<{ socket: WebSocket; cols: number; rows: number } | null>(null);
  const rafRef = useRef<number | null>(null);
  const pendingForceRef = useRef(false);

  const showClipboardNotice = useCallback((message: string) => {
    setClipboardNotice(message);
    if (noticeTimerRef.current !== null) window.clearTimeout(noticeTimerRef.current);
    noticeTimerRef.current = window.setTimeout(() => {
      setClipboardNotice(null);
      noticeTimerRef.current = null;
    }, 2600);
  }, []);

  const copyFromTerminal = useCallback(
    async (text: string) => {
      try {
        if (navigator.clipboard?.writeText) {
          await navigator.clipboard.writeText(text);
        } else {
          throw new Error('clipboard unavailable');
        }
        showClipboardNotice(taRef.current('terminal.clipboardCopied'));
      } catch {
        try {
          const area = document.createElement('textarea');
          area.value = text;
          area.setAttribute('readonly', '');
          area.style.position = 'fixed';
          area.style.opacity = '0';
          document.body.appendChild(area);
          area.select();
          const ok = document.execCommand('copy');
          document.body.removeChild(area);
          showClipboardNotice(taRef.current(ok ? 'terminal.clipboardCopied' : 'terminal.clipboardDenied'));
        } catch {
          showClipboardNotice(taRef.current('terminal.clipboardDenied'));
        }
      }
    },
    [showClipboardNotice],
  );
  const clipboardWriterRef = useRef(copyFromTerminal);
  clipboardWriterRef.current = copyFromTerminal;

  /** 按容器真实尺寸 fit，并仅在 cols/rows 变化（或 force）时向服务端发 resize 帧。 */
  const fitAndSync = useCallback((force = false) => {
    const term = termRef.current;
    const fit = fitRef.current;
    const host = hostRef.current;
    if (!term || !fit || !host) return;
    const rect = host.getBoundingClientRect();
    // 容器隐藏（标签页切走 / 全屏过渡中）时大小不可靠，跳过 fit，等可见后的 ResizeObserver。
    if (rect.width < 40 || rect.height < 30) return;
    try {
      fit.fit();
    } catch {
      return;
    }
    if (term.cols <= 0 || term.rows <= 0) return;
    const ws = socketRef.current;
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    const last = lastResizeRef.current;
    if (!force && last && last.socket === ws && last.cols === term.cols && last.rows === term.rows) {
      return;
    }
    lastResizeRef.current = { socket: ws, cols: term.cols, rows: term.rows };
    ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows } satisfies TerminalFrame));
  }, []);

  /** 合并同一帧内的多次尺寸变化（ResizeObserver / 全屏切换 / 重连 open 事件）。 */
  const scheduleFit = useCallback(
    (force = false) => {
      if (force) pendingForceRef.current = true;
      if (rafRef.current != null) return;
      rafRef.current = requestAnimationFrame(() => {
        rafRef.current = null;
        const shouldForce = pendingForceRef.current;
        pendingForceRef.current = false;
        fitAndSync(shouldForce);
      });
    },
    [fitAndSync],
  );

  // 初始化 xterm 实例（一次）。
  useEffect(() => {
    const host = hostRef.current;
    const mount = mountRef.current;
    if (!host || !mount || termRef.current) return;
    const term = new Terminal({
      convertEol: false, // 终端输出是原始字节流，不做换行转换
      cursorBlink: true,
      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
      fontSize: 13,
      scrollback: 5000,
      disableStdin: !writable,
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    // 挂载到无 padding / border 的内层容器：FitAddon 读取的是父元素整盒尺寸（且只扣除
    // 终端自身 padding），若直接挂在带 p-2 / border 的外层，算出的行数会比可见内容区多，
    // 终端底部被 overflow-hidden 裁掉最后一行。
    term.open(mount);
    termRef.current = term;
    fitRef.current = fit;

    // alt-screen（全屏 TUI，无 scrollback）且未开启鼠标上报时返回 false：
    // xterm 在调用 preventDefault/stopPropagation 之前直接跳过滚轮处理，让事件自然冒泡并触发浏览器原生外层页面滚动。
    term.attachCustomWheelEventHandler(() => {
      return !(term.buffer.active.type === 'alternate' && term.modes.mouseTrackingMode === 'none');
    });
    // 主缓冲区：xterm 先处理自身 scrollback（内部手动更新 scrollTop），冒泡到 host 时若终端已消费则阻止外层页面跟滚；
    // 滚到顶/底释放给外层页面滚动。
    const onWheel = (event: WheelEvent) => {
      if (event.defaultPrevented) return;
      if (term.buffer.active.type === 'alternate' && term.modes.mouseTrackingMode === 'none') return;
      const scroller = host.querySelector('.xterm-viewport') as HTMLElement | null;
      if (!scroller || scroller.scrollHeight <= scroller.clientHeight + 1) {
        // 没有滚动内容时不拦截，避免终端吞掉外层页面滚动。
        return;
      }
      const atTop = scroller.scrollTop <= 0;
      const atBottom = scroller.scrollTop + scroller.clientHeight >= scroller.scrollHeight - 1;
      const canConsume = event.deltaY < 0 ? !atTop : !atBottom;
      if (!canConsume) return;
      event.preventDefault();
      event.stopPropagation();
    };
    host.addEventListener('wheel', onWheel, { passive: false });

    handleRef.current = {
      sendInput: (data: string) => {
        const ws = socketRef.current;
        if (!ws || ws.readyState !== WebSocket.OPEN) return;
        ws.send(JSON.stringify({ type: 'input', data: encodeBase64(new TextEncoder().encode(data)) } satisfies TerminalFrame));
      },
      resize: (cols: number, rows: number) => {
        const ws = socketRef.current;
        if (!ws || ws.readyState !== WebSocket.OPEN) return;
        ws.send(JSON.stringify({ type: 'resize', cols, rows } satisfies TerminalFrame));
      },
      clear: () => term.clear(),
    };
    onHandle?.(handleRef.current);

    // 初次布局完成后再 fit（避免挂载当帧容器尺寸尚未稳定）。
    scheduleFit(false);

    let observer: ResizeObserver | null = null;
    if (typeof ResizeObserver !== 'undefined' && hostRef.current) {
      observer = new ResizeObserver(() => scheduleFit(false));
      observer.observe(hostRef.current);
    }

    return () => {
      host.removeEventListener('wheel', onWheel, { capture: false });
      observer?.disconnect();
      if (rafRef.current != null) {
        cancelAnimationFrame(rafRef.current);
        rafRef.current = null;
      }
      term.dispose();
      termRef.current = null;
      fitRef.current = null;
      onHandle?.(null);
    };
    // writable/socket 变化时通过下方 effect 更新，不重建终端实例。
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    return () => {
      if (noticeTimerRef.current !== null) window.clearTimeout(noticeTimerRef.current);
    };
  }, []);

  // 写权限 / socket 变化时更新输入回调；连接打开后同步当前尺寸。
  useEffect(() => {
    const term = termRef.current;
    if (term) term.options.disableStdin = !writable;
    if (handleRef.current) {
      handleRef.current.sendInput = (data: string) => {
        if (!writable || !socket || socket.readyState !== WebSocket.OPEN) return;
        socket.send(JSON.stringify({ type: 'input', data: encodeBase64(new TextEncoder().encode(data)) } satisfies TerminalFrame));
      };
    }
    if (!socket) return;
    lastResizeRef.current = null;
    const syncSize = () => scheduleFit(true);
    if (socket.readyState === WebSocket.OPEN) syncSize();
    socket.addEventListener('open', syncSize);
    return () => socket.removeEventListener('open', syncSize);
  }, [writable, socket, scheduleFit]);

  // 全屏 / 布局 class 变化后重新按容器尺寸适配。
  useEffect(() => {
    scheduleFit(false);
  }, [className, scheduleFit]);

  // 自定义键输入 → 终端帧（Ctrl / Alt 组合键由 xterm onData 透传）。
  useEffect(() => {
    const term = termRef.current;
    if (!term) return;
    const sub = term.onData((data) => handleRef.current?.sendInput(data));
    return () => sub.dispose();
  }, [writable]);

  // 接收服务端帧：open 回放 / data 字节 / close / error。
  useEffect(() => {
    if (!socket) return;
    const term = termRef.current;
    const enqueueCopy = createClipboardWriteQueue((text) => clipboardWriterRef.current(text));
    const onMessage = (event: MessageEvent<string>) => {
      // 忽略已被替换的旧 socket 迟到消息（重连时避免把上一连接的状态写进终端）。
      if (socketRef.current !== socket) return;
      let frame: TerminalFrame;
      try {
        frame = JSON.parse(event.data) as TerminalFrame;
      } catch {
        return;
      }
      frameCb.current?.(frame);
      if (!term) return;
      switch (frame.type) {
        case 'open':
          // 每次（重）连接都从服务端的 open + 历史回放重新开始：先复位终端，
          // 避免旧 alternate-screen/滚动状态叠加回放字节导致黑屏或错位。
          term.reset();
          oscParserRef.current.reset();
          decoderRef.current = new TextDecoder();
          if (frame.cols && frame.rows) {
            const rect = hostRef.current?.getBoundingClientRect();
            if (!rect || rect.width < 40 || rect.height < 30) {
              term.resize(frame.cols, frame.rows);
            }
          }
          scheduleFit(true);
          break;
        case 'data': {
          if (!frame.data) break;
          const decoded = decoderRef.current.decode(decodeBase64(frame.data), { stream: true });
          const parsed = oscParserRef.current.feed(decoded);
          if (parsed.visible) term.write(parsed.visible);
          for (const text of parsed.copies) enqueueCopy(text);
          break;
        }
        case 'close':
          term.writeln(`\r\n${taRef.current('terminal.closed', { exitCode: frame.exitCode ?? '-' })}`);
          break;
        case 'error':
          term.writeln(`\r\n${taRef.current('terminal.error', { code: frame.code ?? '', message: frame.message ?? '' })}`);
          break;
        default:
          break;
      }
    };
    socket.addEventListener('message', onMessage);
    const buffered = earlyFrames.get(socket);
    if (buffered) {
      earlyFrames.delete(socket);
      for (const raw of buffered) {
        onMessage({ data: raw } as MessageEvent<string>);
      }
    }
    return () => socket.removeEventListener('message', onMessage);
  }, [socket, scheduleFit, copyFromTerminal]);

  type ShortcutCursor = 'up' | 'down' | 'left' | 'right';
  const shortcuts: Array<{ key: string; labelKey: AgentsMessageKey; data: string; cursor?: ShortcutCursor }> = [
    { key: 'esc', labelKey: 'terminal.scEsc', data: '\x1b' },
    { key: 'ctrl-c', labelKey: 'terminal.scCtrlC', data: '\x03' },
    { key: 'tab', labelKey: 'terminal.scTab', data: '\t' },
    { key: 'up', labelKey: 'terminal.scUp', data: '\x1b[A', cursor: 'up' },
    { key: 'down', labelKey: 'terminal.scDown', data: '\x1b[B', cursor: 'down' },
    { key: 'left', labelKey: 'terminal.scLeft', data: '\x1b[D', cursor: 'left' },
    { key: 'right', labelKey: 'terminal.scRight', data: '\x1b[C', cursor: 'right' },
    { key: 'yes', labelKey: 'terminal.scYes', data: 'y\r' },
    { key: 'no', labelKey: 'terminal.scNo', data: 'n\r' },
  ];

  function sendShortcut(item: { data: string; cursor?: ShortcutCursor }) {
    if (!writable) return;
    let data = item.data;
    if (item.cursor) {
      const appCursor = termRef.current?.modes.applicationCursorKeysMode ?? false;
      const sequences: Record<ShortcutCursor, [string, string]> = {
        up: ['\x1b[A', '\x1bOA'],
        down: ['\x1b[B', '\x1bOB'],
        left: ['\x1b[D', '\x1bOD'],
        right: ['\x1b[C', '\x1bOC'],
      };
      data = sequences[item.cursor][appCursor ? 1 : 0];
    }
    handleRef.current?.sendInput(data);
    termRef.current?.focus();
  }

  return (
    <div
      className={`${className ?? 'h-72'} flex w-full flex-col overflow-hidden rounded-lg border border-[var(--console-border)] bg-[var(--mhop-terminal-bg)]`}
      aria-label={ta('terminal.aria')}
    >
      <div ref={hostRef} className="flex min-h-0 min-w-0 flex-1 p-2">
        {/* 内层是 xterm 的唯一父级，尺寸严格等于内容区，避免终端画布溢出被裁切。 */}
        <div ref={mountRef} className="min-h-0 min-w-0 flex-1 overflow-hidden" />
      </div>
      <div className="relative flex flex-wrap items-center gap-x-2 gap-y-1 border-t border-[var(--console-border)] bg-black/20 px-2 py-1.5">
        {meta ? (
          <div className="flex min-w-0 flex-1 flex-wrap items-center gap-x-2 gap-y-1 text-[11px]">
            {meta}
          </div>
        ) : null}
        {clipboardNotice ? (
          <span role="status" className="shrink-0 text-[11px] text-cyan-300">
            {clipboardNotice}
          </span>
        ) : null}
        <button
          type="button"
          onClick={() => setShortcutsOpen((value) => !value)}
          className="shrink-0 rounded border border-slate-700 px-2 py-1 text-[11px] text-slate-300 hover:border-slate-500"
          aria-expanded={shortcutsOpen}
        >
          {shortcutsOpen ? ta('terminal.hideShortcuts') : ta('terminal.showShortcuts')}
        </button>
        {shortcutsOpen ? (
          <div
            role="group"
            aria-label={ta('terminal.showShortcuts')}
            className="absolute bottom-full left-0 right-0 z-20 mb-1.5 flex max-h-40 flex-wrap gap-1.5 overflow-y-auto rounded-lg border border-slate-700 bg-slate-950/95 p-2 shadow-xl backdrop-blur"
          >
            {shortcuts.map((item) => (
              <button
                key={item.key}
                type="button"
                disabled={!writable}
                onClick={() => sendShortcut(item)}
                className="min-w-10 rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-200 hover:border-cyan-500/60 disabled:opacity-40"
                title={ta(item.labelKey)}
              >
                {ta(item.labelKey)}
              </button>
            ))}
          </div>
        ) : null}
      </div>
    </div>
  );
}
