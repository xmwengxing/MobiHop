import { WEB_ROUTES } from '../navigation';

/**
 * 桌面外壳（Tauri）能力桥。
 *
 * `/gui` 与 `/` 这两份前端同时跑在三种环境里：
 * 1. 桌面端 WebView（默认**系统标题栏**；`frameless` 为真时才自绘）；
 * 2. 普通浏览器（`http://127.0.0.1:19900/gui`，走浏览器自己的窗口装饰）；
 * 3. Mock / 开发预览（无宿主，按钮一律不渲染）。
 *
 * 因此这里**不假设**宿主一定存在：
 * - `shellInfo()` 只认桌面端注入的 `window.__MHOP_DESKTOP_SHELL__`（Rust 侧
 *   `initialization_script` 写入），浏览器里返回 `null`，标题栏控件就不渲染；
 * - 调试态允许 `?shell=desktop` 伪装成桌面壳，用来在浏览器里检查标题栏外观
 *   （此时宿主调用会失败并被吞掉，不会影响页面）。
 *
 * 纪律：所有宿主调用都 try/catch，**窗口控件失效不能影响页面功能**。
 */

/** Rust 侧注入的桌面壳信息（字段名与 `crates/mhop-desktop/src/shell.rs` 对齐）。 */
export interface DesktopShellInfo {
  /** 窗口标签：`console`（快速面板）/ `console-full`（完整 WebUI）。 */
  label: string;
  /** 是否快速面板（需要固定长宽比、自定义最大化）。 */
  quickPanel: boolean;
  /** 快速面板的目标长宽比（宽 / 高）；非快速面板为 0。 */
  ratio: number;
  /**
   * 是否无边框（自绘标题栏）。桌面端默认 `false`：用系统标题栏，窗口按钮与拖动
   * 完全由 Windows 提供，不依赖 IPC 权限。
   */
  frameless: boolean;
}

/** Tauri 窗口 API 的最小可用子集（避免把 @tauri-apps/api 打进前端包）。 */
interface HostWindow {
  minimize?: () => Promise<void>;
  close?: () => Promise<void>;
  isMaximized?: () => Promise<boolean>;
  maximize?: () => Promise<void>;
  unmaximize?: () => Promise<void>;
  setSize?: (size: unknown) => Promise<void>;
  innerSize?: () => Promise<{ width: number; height: number }>;
  scaleFactor?: () => Promise<number>;
  center?: () => Promise<void>;
  startDragging?: () => Promise<void>;
  startResizeDragging?: (direction: ResizeDirection) => Promise<void>;
}

/** 与 Tauri `ResizeDirection` 的字符串表示一致。 */
export type ResizeDirection =
  | 'East'
  | 'North'
  | 'NorthEast'
  | 'NorthWest'
  | 'South'
  | 'SouthEast'
  | 'SouthWest'
  | 'West';

interface TauriGlobal {
  window?: {
    getCurrentWindow?: () => HostWindow;
  };
  /** Tauri v2 也把 WebviewWindow 暴露在这一组（`getCurrentWebviewWindow`）。 */
  webviewWindow?: {
    getCurrentWebviewWindow?: () => HostWindow;
  };
  dpi?: {
    LogicalSize?: new (width: number, height: number) => unknown;
  };
}

function tauri(): TauriGlobal | null {
  if (typeof window === 'undefined') return null;
  const global = (window as unknown as { __TAURI__?: TauriGlobal }).__TAURI__;
  return global ?? null;
}

/** 当前是否运行在桌面端窗口里；不是则返回 `null`。 */
export function shellInfo(): DesktopShellInfo | null {
  if (typeof window === 'undefined') return null;
  const injected = (window as unknown as { __MHOP_DESKTOP_SHELL__?: unknown })
    .__MHOP_DESKTOP_SHELL__;
  if (injected && typeof injected === 'object') {
    const info = injected as Partial<DesktopShellInfo>;
    if (typeof info.label === 'string') {
      return {
        label: info.label,
        quickPanel: info.quickPanel === true,
        ratio: typeof info.ratio === 'number' && info.ratio > 0 ? info.ratio : 0,
        frameless: info.frameless === true,
      };
    }
  }
  // 浏览器调试钩子：`/gui?shell=desktop` 只影响标题栏渲染，不产生宿主副作用。
  if (typeof location !== 'undefined') {
    const query = new URLSearchParams(location.search);
    if (query.get('shell') === 'desktop') {
      const quickPanel = query.get('panel') !== '0';
      return {
        label: quickPanel ? 'console' : 'console-full',
        quickPanel,
        ratio: quickPanel ? 600 / 760 : 0,
        // 浏览器调试：`?frameless=1` 可以预览自绘标题栏外观（宿主调用会失败被吞掉）。
        frameless: query.get('frameless') === '1',
      };
    }
  }
  return null;
}

/** 宿主是否真的能操作窗口（浏览器里伪装桌面壳时为 `false`）。 */
export function hostAvailable(): boolean {
  return Boolean(tauri()?.window?.getCurrentWindow);
}

/**
 * 取当前窗口句柄。
 *
 * 两种全局形状都试：`__TAURI__.window.getCurrentWindow()` 与
 * `__TAURI__.webviewWindow.getCurrentWebviewWindow()`——它们暴露同一组窗口方法。
 * 两条都拿不到说明宿主没注入或权限被拒，此时具体调用会各自记录错误，
 * 而不是整栏静默失效。
 */
function hostWindow(): HostWindow | null {
  const global = tauri();
  try {
    const viaWindow = global?.window?.getCurrentWindow?.();
    if (viaWindow) return viaWindow;
  } catch (err) {
    logHostError('window.getCurrentWindow', err);
  }
  try {
    return global?.webviewWindow?.getCurrentWebviewWindow?.() ?? null;
  } catch (err) {
    logHostError('webviewWindow.getCurrentWebviewWindow', err);
    return null;
  }
}

/** 最小化到任务栏。 */
export async function minimizeShell(): Promise<void> {
  try {
    await hostWindow()?.minimize?.();
  } catch (err) {
    logHostError('minimize', err);
  }
}

/**
 * 关闭窗口。
 *
 * 快速面板的关闭**不是退出程序**：Rust 侧拦截 `CloseRequested`，销毁 WebView
 * 并保留托盘（再次从托盘打开时会重建窗口）。
 */
export async function closeShell(): Promise<void> {
  try {
    await hostWindow()?.close?.();
  } catch (err) {
    logHostError('close', err);
  }
}

/** 当前窗口是否处于系统最大化状态（只有完整控制台会用到）。 */
export async function shellMaximized(): Promise<boolean> {
  try {
    return (await hostWindow()?.isMaximized?.()) ?? false;
  } catch (err) {
    logHostError('isMaximized', err);
    return false;
  }
}

/**
 * 切换系统最大化（完整控制台用）。
 *
 * 快速面板**没有**最大化：它是竖版面板，系统最大化会变成「横条 + 两侧空白」，
 * 按比例铺满又和窗口的比例锁定打架。面板标题栏的那个位置放的是「打开完整
 * 控制台」——专业配置去 WebUI 里最大化看，语义更直白。
 *
 * 返回切换后的状态，调用方据此切换图标。
 */
export async function toggleShellMaximize(): Promise<boolean> {
  const win = hostWindow();
  if (!win) return false;
  try {
    const maximized = (await win.isMaximized?.()) ?? false;
    if (maximized) {
      await win.unmaximize?.();
      return false;
    }
    await win.maximize?.();
    return (await win.isMaximized?.()) ?? true;
  } catch (err) {
    logHostError('maximize', err);
    return false;
  }
}

/** 开始拖动窗口（自绘标题栏的按下事件）。 */
export async function startShellDrag(): Promise<void> {
  try {
    await hostWindow()?.startDragging?.();
  } catch (err) {
    logHostError('startDragging', err);
  }
}

/** 从某条边 / 角开始缩放（无边框窗口没有系统边框，靠 8 个热区代劳）。 */
export async function startShellResize(direction: ResizeDirection): Promise<void> {
  try {
    await hostWindow()?.startResizeDragging?.(direction);
  } catch (err) {
    logHostError('startResizeDragging', err);
  }
}

/**
 * 在页面底部显示一条非阻塞错误提示。
 *
 * 不用 window.alert：Tauri/WebView2 下它是原生模态框，可能被主窗口挡住，
 * 既看不到原因，又会阻塞渲染进程。DOM 提示不阻塞，权限/宿主异常时
 * 至少能让用户看到「为什么没打开」。
 */
function notifyHostFailure(message: string): void {
  if (typeof document === 'undefined') return;
  const id = 'mh-shell-error';
  document.getElementById(id)?.remove();
  const el = document.createElement('div');
  el.id = id;
  el.setAttribute('role', 'alert');
  el.textContent = message;
  el.style.cssText = [
    'position:fixed',
    'left:50%',
    'bottom:16px',
    'transform:translateX(-50%)',
    'z-index:9999',
    'max-width:min(92vw,420px)',
    'padding:10px 14px',
    'border-radius:8px',
    'border:1px solid rgba(248,113,113,.5)',
    'background:#1f1720',
    'color:#fecaca',
    'font:12px/1.5 system-ui',
    'box-shadow:0 8px 24px rgba(0,0,0,.4)',
  ].join(';');
  const dialogs = document.querySelectorAll<HTMLDialogElement>('dialog[open]');
  (dialogs[dialogs.length - 1] ?? document.body).appendChild(el);
  window.setTimeout(() => el.remove(), 5000);
}

/**
 * 跨界面锚点的统一 onClick：桌面壳里**开另一个窗口**，而不是把当前窗口换成另一个界面
 * （快速面板被换成完整台、或反之，都会破坏桌面壳约定）；
 * 普通浏览器里没有壳，不拦截，走锚点自身的 href 同窗导航。
 *
 * 用法：`<a href="/#diagnostics" onClick={(e) => crossSurfaceClick(e, 'full', '/#diagnostics')}>`。
 * 宿主调用失败时保留当前窗口，由 openShellWindow 提示错误。
 */
export function crossSurfaceClick(
  event: { preventDefault: () => void },
  kind: 'panel' | 'full',
  browserHref: string,
): void {
  if (!shellInfo()) return;
  event.preventDefault();
  const fragment = browserHref.startsWith('/#') ? browserHref.slice(2) : undefined;
  void openShellWindow(kind, fragment);
}

/**
 * 打开另一个控制台窗口，而不是在当前窗口里导航。
 *
 * 两个界面各有自己的窗口（快速面板 / 完整控制台），互相切换时**不该**把当前窗口
 * 换成另一份界面：那样用户就同时丢了面板。宿主不可用时返回 `false`，调用方退回
 * 普通链接导航（浏览器里就是这么用的）。
 */
/** 校验远程 WebUI 入口地址（仅无凭据的 http/https）。 */
export function isSafeRemoteWebUiUrl(raw: string): boolean {
  try {
    const url = new URL(raw.trim());
    return (
      (url.protocol === 'http:' || url.protocol === 'https:')
      && Boolean(url.hostname)
      && !url.username
      && !url.password
      && url.port !== '0'
    );
  } catch {
    return false;
  }
}

/**
 * 在桌面壳里用系统默认浏览器打开远程智能体 WebUI（桌面端走原生命令，
 * 浏览器端回退到新标签页）。
 */
export async function openWebUiExternal(raw: string): Promise<boolean> {
  const trimmed = raw.trim();
  if (!isSafeRemoteWebUiUrl(trimmed)) return false;
  const invoke = (
    window as unknown as {
      __TAURI__?: { core?: { invoke?: (cmd: string, args?: unknown) => Promise<unknown> } };
    }
  ).__TAURI__?.core?.invoke;
  if (invoke) {
    try {
      await invoke('mh_open_webui_in_browser', { url: trimmed });
      return true;
    } catch (err) {
      logHostError('mh_open_webui_in_browser', err);
      return false;
    }
  }
  if (typeof window === 'undefined') return false;
  // 不使用带 noopener 的 window.open 特性串（那会按规范固定返回 null，无法区分拦截）；
  // 显式打开后手动清空 opener，window.open 返回 null 时如实判定为「可能被拦截」。
  const opened = window.open(trimmed, '_blank');
  if (!opened) return false;
  try {
    opened.opener = null;
  } catch {
    // 跨源句柄的 opener 清理失败不阻断已打开的窗口。
  }
  return true;
}

/** 预开外部 WebUI 句柄：在按钮点击的同步调用栈创建，异步拿到 URL 后再提交地址。 */
export interface ExternalWebOpenHandle {
  open: (url: string) => Promise<boolean>;
  cancel: () => void;
}

/**
 * 在按钮同步 onClick 里先调 `beginExternalWebOpen()`，等 `await` 接口拿到 URL 后调
 * `await handle.open(url)`（失败或异常时调 `handle.cancel()` 回收预开的 about:blank）。
 * 这样即使远程冷启动超过浏览器 transient user activation 窗口也不会被弹窗拦截。
 * Tauri 桌面壳无需预开窗口，直接走原生 `mh_open_webui_in_browser`。
 */
export function beginExternalWebOpen(): ExternalWebOpenHandle {
  if (tauriInvoke()) {
    return {
      open: (url: string) => openWebUiExternal(url),
      cancel() { /* 桌面壳未预开窗口 */ },
    };
  }
  let preWindow: Window | null = null;
  if (typeof window !== 'undefined' && typeof window.open === 'function') {
    try {
      preWindow = window.open('about:blank', '_blank');
    } catch {
      preWindow = null;
    }
    if (preWindow) {
      try {
        preWindow.opener = null;
      } catch {
        // 忽略 opener 清理异常
      }
    }
  }
  const closePre = () => {
    if (preWindow && !preWindow.closed) {
      try {
        preWindow.close();
      } catch {
        // 忽略已关闭窗口
      }
    }
    preWindow = null;
  };
  return {
    async open(url: string) {
      const trimmed = url.trim();
      if (!isSafeRemoteWebUiUrl(trimmed)) {
        closePre();
        return false;
      }
      if (tauriInvoke()) {
        closePre();
        return openWebUiExternal(trimmed);
      }
      if (preWindow && !preWindow.closed) {
        try {
          const targetWin = preWindow;
          preWindow = null;
          targetWin.location.href = trimmed;
          try {
            targetWin.focus();
          } catch {
            // 聚焦失败不影响导航
          }
          return true;
        } catch {
          preWindow = null;
        }
      }
      preWindow = null;
      return openWebUiExternal(trimmed);
    },
    cancel: closePre,
  };
}

export async function openShellWindow(
  kind: 'panel' | 'full',
  hash?: string,
): Promise<boolean> {
  const invoke = (
    window as unknown as {
      __TAURI__?: { core?: { invoke?: (cmd: string, args?: unknown) => Promise<unknown> } };
    }
  ).__TAURI__?.core?.invoke;
  if (!invoke) {
    if (shellInfo()) notifyHostFailure('桌面窗口接口不可用，当前窗口已保留。');
    return false;
  }
  const command = kind === 'panel' ? 'mh_open_quick_panel' : 'mh_open_full_console';
  try {
    const fragment = hash?.replace(/^#/, '');
    const base = fragment?.split('&')[0];
    if (kind === 'full' && base && WEB_ROUTES.has(base)) {
      // 桌面壳带上锚点：新窗口直接落到目标页，已存在的窗口切换 hash；
      // 深链参数（如 &peer=&session=）原样交给完整控制台。
      await invoke('mh_open_full_console_at', { hash: fragment });
      return true;
    }
    await invoke(command);
    return true;
  } catch (err) {
    logHostError(command, err);
    notifyHostFailure('无法打开新的控制台窗口，请稍后重试。');
    return false;
  }
}

/** Manifest `[ui] window` 的前端归一化：缺省与未知值都按 embedded（页内面板）。 */
export type PluginWindowMode = 'embedded' | 'standalone' | 'both';

export function resolvePluginWindowMode(mode: string | null | undefined): PluginWindowMode {
  return mode === 'standalone' || mode === 'both' ? mode : 'embedded';
}

/** 当前页面是否拿得到 Tauri IPC（桌面壳内的真实信号，比注入标记更可靠）。 */
export function desktopInvokeAvailable(): boolean {
  return Boolean(tauriInvoke());
}

function tauriInvoke():
  | ((cmd: string, args?: unknown) => Promise<unknown>)
  | undefined {
  return (
    window as unknown as {
      __TAURI__?: { core?: { invoke?: (cmd: string, args?: unknown) => Promise<unknown> } };
    }
  ).__TAURI__?.core?.invoke;
}

/**
 * 打开插件独立宿主窗口（Manifest `[ui] window = standalone|both` 时用）。
 *
 * - 桌面壳：调宿主命令 `mh_open_plugin_window` 开独立 Tauri 窗（已开则聚焦），
 *   不替换当前控制台窗口；
 * - 纯浏览器：`window.open` 新标签打开 `/plugin-window.html` 宿主页；**必须在点击
 *   调用栈里同步执行**（本函数在浏览器路径上无 await 先行），且不把 session token
 *   拼进 URL——新窗自己调 `createPluginUiSession` 建会话。
 *
 * 返回是否已打开；失败返回 false，由调用方回退页内面板（both）或保持现状并提示。
 */
export async function openPluginStandaloneWindow(pluginId: string): Promise<boolean> {
  // 桌面判定看 invoke 是否可用（Tauri 必然注入），不能只看 shellInfo：
  // 独立插件窗等后建窗口的注入标记一旦缺席，误走浏览器分支会在 WebView2 里
  // 变成白屏弹窗（window.open 被宿主接管且不回窗口句柄）。
  const invoke = tauriInvoke();
  if (invoke) {
    try {
      await invoke('mh_open_plugin_window', { pluginId });
      return true;
    } catch (err) {
      logHostError('mh_open_plugin_window', err);
      notifyHostFailure('无法打开插件独立窗口，改为页内面板。');
      return false;
    }
  }
  if (shellInfo()) {
    notifyHostFailure('桌面窗口接口不可用，当前窗口已保留。');
    return false;
  }
  const opened = window.open(
    `/plugin-window.html?plugin=${encodeURIComponent(pluginId)}`,
    '_blank',
  );
  if (opened) opened.opener = null;
  return Boolean(opened);
}

/**
 * 在浏览器里打开远程桌面查看器地址（控制方本机回环 viewer_url）。
 *
 * 桌面壳走宿主命令（只接受回环根 URL 的校验，见 rd_window），纯浏览器由当前顶层页
 * `window.open`——开窗必须从顶层页发起，沙箱 iframe 内直接 open 会被拦截。
 */
export async function openViewerInBrowser(url: string): Promise<boolean> {
  const invoke = tauriInvoke();
  if (invoke) {
    try {
      await invoke('mh_open_viewer_in_browser', { url });
      return true;
    } catch (err) {
      logHostError('mh_open_viewer_in_browser', err);
      notifyHostFailure('无法在浏览器中打开远程桌面窗口。');
      return false;
    }
  }
  if (shellInfo()) {
    notifyHostFailure('桌面窗口接口不可用。');
    return false;
  }
  const opened = window.open(url, '_blank');
  if (opened) opened.opener = null;
  return Boolean(opened);
}

/**
 * 在桌面壳原生窗口里打开远程桌面查看器（`mh_open_rd_window`）；
 * 纯浏览器里退化为独立弹出小窗。开窗必须从宿主顶层页发起（沙箱 iframe 内
 * `window.open` 会被 sandbox 拦截），由 PluginFrame 的 `host.open.viewer` 转发到这里。
 */
export async function openRdWindowNative(
  sessionId: string,
  url: string,
  title?: string,
): Promise<boolean> {
  const invoke = tauriInvoke();
  if (invoke) {
    try {
      await invoke('mh_open_rd_window', { sessionId, url, title: title ?? null });
      return true;
    } catch (err) {
      logHostError('mh_open_rd_window', err);
      notifyHostFailure('无法打开远程桌面窗口。');
      return false;
    }
  }
  if (shellInfo()) {
    notifyHostFailure('桌面窗口接口不可用。');
    return false;
  }
  const opened = window.open(url, '_blank', 'popup,width=1360,height=820');
  return Boolean(opened);
}

/** 关闭桌面壳原生远程桌面窗口（浏览器里由调用方关自己跟踪的弹出窗句柄）。 */
export async function closeRdWindowNative(sessionId: string): Promise<boolean> {
  const invoke = tauriInvoke();
  if (!invoke) {
    if (shellInfo()) notifyHostFailure('桌面窗口接口不可用。');
    return false;
  }
  try {
    await invoke('mh_close_rd_window', { sessionId });
    return true;
  } catch (err) {
    logHostError('mh_close_rd_window', err);
    return false;
  }
}

/**
 * H-3：在桌面壳内打开插件本机应用页的独立窗口（`mh_open_url_window`）。
 * 仅接受宿主页校验过的回环地址（面板 / 双栏浏览器）；纯浏览器环境返回 false，
 * 由调用方退回 `window.open` 或系统浏览器。
 */
export async function openUrlWindowNative(url: string, title?: string): Promise<boolean> {
  const invoke = tauriInvoke();
  if (!invoke) return false;
  try {
    await invoke('mh_open_url_window', { url, title: title ?? null });
    return true;
  } catch (err) {
    logHostError('mh_open_url_window', err);
    return false;
  }
}

/** 同步当前界面语言到桌面端原生托盘菜单（浏览器里静默跳过）。 */
export async function setDesktopLocale(locale: 'zh-CN' | 'en-US'): Promise<boolean> {
  const invoke = tauriInvoke();
  if (!invoke) return false;
  try {
    await invoke('mh_set_locale', { locale });
    return true;
  } catch (err) {
    logHostError('mh_set_locale', err);
    return false;
  }
}

/** 桌面端当前用户开机启动状态（浏览器环境不适用）。 */
export interface DesktopAutostartState {
  supported: boolean;
  enabled: boolean;
}

/** 读取桌面端开机启动状态；纯浏览器返回 null。 */
export async function getDesktopAutostart(): Promise<DesktopAutostartState | null> {
  const invoke = tauriInvoke();
  if (!invoke) return null;
  try {
    return (await invoke('mh_get_autostart')) as DesktopAutostartState;
  } catch (err) {
    logHostError('mh_get_autostart', err);
    throw err instanceof Error ? err : new Error(String(err));
  }
}

/** 切换桌面端开机启动状态；纯浏览器返回 null。 */
export async function setDesktopAutostart(enabled: boolean): Promise<DesktopAutostartState | null> {
  const invoke = tauriInvoke();
  if (!invoke) return null;
  try {
    return (await invoke('mh_set_autostart', { enabled })) as DesktopAutostartState;
  } catch (err) {
    logHostError('mh_set_autostart', err);
    throw err instanceof Error ? err : new Error(String(err));
  }
}

/** 桌面端完整控制台安装/卸载后台服务的返回值。 */
export interface DesktopServiceTransitionResult {
  owner: 'service' | 'foreground' | 'none';
  installed: boolean;
}

/**
 * 桌面壳内通过 Tauri IPC 安装或卸载后台服务。
 * 与托盘菜单共用宿主状态机，避免在系统服务进程内直接卸载自身。
 */
export async function desktopServiceTransition(
  action: 'install' | 'uninstall',
): Promise<DesktopServiceTransitionResult> {
  const invoke = tauriInvoke();
  if (!invoke) throw new Error('仅在桌面端支持切换后台服务');
  return (await invoke('mh_service_transition', { action })) as DesktopServiceTransitionResult;
}

function logHostError(action: string, err: unknown): void {
  // 浏览器预览里宿主调用必然失败，属预期；桌面端里失败则意味着 capability
  // 权限没配好（Tauri v2 会直接拒绝 invoke）——用 error 级别，便于一眼看出。
  console.error(`[mhop] 桌面窗口操作失败：${action}（检查 capabilities/default.json 权限）`, err);
}
