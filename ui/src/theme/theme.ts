/**
 * 控制台主题（深色 / 浅色 / 跟随系统）。
 *
 * 为什么在令牌层切换：Tailwind v4 的颜色工具类全部编译成
 * `var(--color-<色板>-<档位>)`（带透明度的走 `color-mix(in oklab, var(--color-…) N%, transparent)`），
 * 所以**只需要重定义色板变量**，全站上千处 `slate-* / cyan-* / rose-* …` 就能整体翻转，
 * 不必逐个组件改类名，也不会出现「半深半浅」。
 *
 * 三条纪律：
 * 1. **默认跟随系统**，用户显式选择才写 `localStorage`（`mhop.theme`）；
 * 2. 状态只写 `document.documentElement` 的 `data-theme`（`light` / `dark`），
 *    CSS 侧按属性选择器覆盖，**不依赖** JS 是否已经加载；
 * 3. 存储不可用（隐私模式 / 禁用存储）时静默降级为「跟随系统」，不抛错。
 */

/** 用户可选的三档：`system` 不写存储，永远跟随 `prefers-color-scheme`。 */
export type ThemeMode = 'system' | 'light' | 'dark';
/** 解析后的实际外观。 */
export type ResolvedTheme = 'light' | 'dark';

/** `localStorage` 键名；与 `api/config.ts` 的 `mhop.*` 命名空间保持一致。 */
export const THEME_STORAGE_KEY = 'mhop.theme';

/** 写入 `documentElement` 的属性名；CSS 侧 `[data-theme='light']` 与之配套。 */
export const THEME_ATTRIBUTE = 'data-theme';

const MODES: readonly ThemeMode[] = ['system', 'light', 'dark'];

/** `matchMedia` 的最小形状（便于单测注入）。 */
export interface MediaQueryLike {
  matches: boolean;
  addEventListener?: (type: 'change', listener: (event: { matches: boolean }) => void) => void;
  removeEventListener?: (type: 'change', listener: (event: { matches: boolean }) => void) => void;
}

/** 可注入的窗口形状（单测用；缺省取真实 `window`）。 */
export interface ThemeWindowLike {
  matchMedia?: (query: string) => MediaQueryLike;
}

function defaultWindow(): ThemeWindowLike | null {
  return (globalThis as unknown as { window?: ThemeWindowLike }).window ?? null;
}

function storage(): Storage | null {
  try {
    return typeof localStorage === 'undefined' ? null : localStorage;
  } catch {
    return null;
  }
}

/** 读取用户选择；未选 / 存储不可用 / 值非法一律回落 `system`。 */
export function readThemeMode(): ThemeMode {
  try {
    const raw = storage()?.getItem(THEME_STORAGE_KEY)?.trim().toLowerCase();
    return (MODES as readonly string[]).includes(raw ?? '') ? (raw as ThemeMode) : 'system';
  } catch {
    return 'system';
  }
}

/** 写入用户选择；`system` 等价于清除（回到「跟随系统」）。 */
export function writeThemeMode(mode: ThemeMode): void {
  try {
    const store = storage();
    if (!store) return;
    if (mode === 'system') store.removeItem(THEME_STORAGE_KEY);
    else store.setItem(THEME_STORAGE_KEY, mode);
  } catch {
    /* 存储失败时本次会话内仍按内存态生效 */
  }
}

/** 系统当前偏好；`matchMedia` 不可用时按深色（与历史默认一致）。 */
export function systemTheme(windowLike: ThemeWindowLike | null = defaultWindow()): ResolvedTheme {
  try {
    return windowLike?.matchMedia?.('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
  } catch {
    return 'dark';
  }
}

/** 把用户选择解析成实际外观。 */
export function resolveTheme(
  mode: ThemeMode,
  windowLike: ThemeWindowLike | null = defaultWindow(),
): ResolvedTheme {
  return mode === 'system' ? systemTheme(windowLike) : mode;
}

/** 把解析结果写到根元素（只写属性，不动 class，CSS 侧按属性选择器生效）。 */
export function applyTheme(resolved: ResolvedTheme, root?: { setAttribute: (name: string, value: string) => void } | null): void {
  const target =
    root ??
    (globalThis as unknown as { document?: { documentElement?: { setAttribute: (name: string, value: string) => void } } })
      .document?.documentElement;
  target?.setAttribute(THEME_ATTRIBUTE, resolved);
}

/** 一步到位：读选择 → 解析 → 写入根元素。 */
export function initTheme(windowLike: ThemeWindowLike | null = defaultWindow()): ResolvedTheme {
  const resolved = resolveTheme(readThemeMode(), windowLike);
  applyTheme(resolved);
  return resolved;
}

/**
 * 读取当前页面实际生效的主题：优先 `documentElement[data-theme]`（可能是其它
 * `useTheme` 实例或 `initTheme` 写入的），没有有效属性时按用户选择/系统偏好解析。
 *
 * 供跨组件同步与 iframe 桥接使用：不能依赖某一个 `useTheme` 实例的本地 state，
 * 否则其它组件切换主题后，这个实例仍会读到旧外观。
 */
export function readAppliedTheme(): ResolvedTheme {
  try {
    const root = (globalThis as unknown as {
      document?: { documentElement?: { getAttribute?: (n: string) => string | null } };
    });
    const applied = root.document?.documentElement?.getAttribute?.(THEME_ATTRIBUTE);
    if (applied === 'light' || applied === 'dark') return applied;
  } catch {
    /* 读取 DOM 失败时回落到偏好解析 */
  }
  return resolveTheme(readThemeMode());
}

/**
 * 读取当前主题下的一个 CSS 变量（供 Canvas 2D 这类**不能走 CSS 变量**的绘制代码用）。
 *
 * 为什么需要：Canvas 的 `fillStyle` / `strokeStyle` 只接受颜色字符串，不解析
 * `var(--x)`；拓扑图的网格线、节点填充、文字颜色全部是 JS 硬编码的深色值。
 * 浅色主题下必须从令牌读真值，否则会出现「白底上画深色文字 + 深色网格」。
 *
 * 读不到时返回 `fallback`（调用方保留深色原值，避免无样式的空白画布）。
 */
export function readThemeToken(name: string, fallback: string): string {
  try {
    const root = (globalThis as unknown as {
      document?: { documentElement?: { getAttribute?: (n: string) => string | null } };
      getComputedStyle?: (el: unknown) => { getPropertyValue: (n: string) => string };
    });
    const element = root.document?.documentElement;
    if (!element || !root.getComputedStyle) return fallback;
    const value = root.getComputedStyle(element).getPropertyValue(name).trim();
    return value || fallback;
  } catch {
    return fallback;
  }
}

/**
 * 订阅主题变化（`data-theme` 属性变化）；返回取消函数。
 *
 * Canvas 这类需要重绘的消费者用它触发一帧重画 —— 切换主题时 CSS 变量立刻变了，
 * 但已经画在画布上的像素不会自己更新。
 */
export function subscribeThemeChange(onChange: () => void): () => void {
  const root = (globalThis as unknown as {
    document?: { documentElement?: { setAttribute: (n: string, v: string) => void } };
    MutationObserver?: new (cb: () => void) => { observe: (el: unknown, opts: unknown) => void; disconnect: () => void };
  });
  const element = root.document?.documentElement;
  const Observer = root.MutationObserver;
  if (!element || !Observer) return () => {};
  const observer = new Observer(onChange);
  observer.observe(element, { attributes: true, attributeFilter: [THEME_ATTRIBUTE] });
  return () => observer.disconnect();
}

/**
 * 订阅系统偏好变化；返回取消函数。
 *
 * 只有「跟随系统」档才需要它 —— 显式选中深/浅色时系统变化不应覆盖用户选择。
 */
export function subscribeSystemTheme(
  onChange: (resolved: ResolvedTheme) => void,
  windowLike: ThemeWindowLike | null = defaultWindow(),
): () => void {
  const media = windowLike?.matchMedia?.('(prefers-color-scheme: light)');
  if (!media?.addEventListener) return () => {};
  const listener = (event: { matches: boolean }) => onChange(event.matches ? 'light' : 'dark');
  media.addEventListener('change', listener);
  return () => media.removeEventListener?.('change', listener);
}
