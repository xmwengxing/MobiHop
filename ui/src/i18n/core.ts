/**
 * 控制台多语言核心（zh-CN / en-US / 跟随系统）。
 *
 * 与 `theme/theme.ts` 保持同一套工程纪律：
 * 1. 默认跟随浏览器/系统语言，未匹配 `zh*` 时回退 `en-US`（D3 决策）；
 * 2. 用户显式选择写入 `localStorage`（`mhop.locale`），`system` 清除存储；
 * 3. 解析结果同步到 `document.documentElement.lang` 与 `data-locale`；
 * 4. 在 Node 单测或隐私模式下无 `window` / `localStorage` 时静默降级，不抛错。
 */

export type Locale = 'zh-CN' | 'en-US';
export type LocaleMode = 'system' | Locale;
export type MessageParams = Record<string, string | number | boolean | null | undefined>;
export type MessageDict = Record<string, string>;

export const LOCALE_STORAGE_KEY = 'mhop.locale';
export const LOCALE_ATTRIBUTE = 'data-locale';
export const SUPPORTED_LOCALES: readonly Locale[] = ['zh-CN', 'en-US'];

const LOCALE_MODES: readonly LocaleMode[] = ['system', 'zh-CN', 'en-US'];

export interface LocaleNavigatorLike {
  language?: string;
  languages?: readonly string[];
}

function defaultNavigator(): LocaleNavigatorLike | null {
  try {
    return (globalThis as unknown as { navigator?: LocaleNavigatorLike }).navigator ?? null;
  } catch {
    return null;
  }
}

function storage(): Storage | null {
  try {
    return typeof localStorage === 'undefined' ? null : localStorage;
  } catch {
    return null;
  }
}

function isLocale(value: string): value is Locale {
  return (SUPPORTED_LOCALES as readonly string[]).includes(value);
}

/** 规范化任意 BCP-47 字符串；`zh*` 映射 `zh-CN`，其余返回 `null`。 */
export function normalizeLocaleTag(raw?: string | null): Locale | null {
  if (!raw) return null;
  const tag = raw.trim().toLowerCase();
  if (!tag) return null;
  if (tag === 'zh-cn' || tag === 'zh' || tag.startsWith('zh-')) return 'zh-CN';
  if (tag === 'en-us' || tag === 'en' || tag.startsWith('en-')) return 'en-US';
  return null;
}

/** 读取用户语言模式；未选 / 存储不可用 / 非法值一律回退 `system`。 */
export function readLocaleMode(): LocaleMode {
  try {
    const raw = storage()?.getItem(LOCALE_STORAGE_KEY)?.trim();
    if (!raw) return 'system';
    const exact = LOCALE_MODES.find((item) => item.toLowerCase() === raw.toLowerCase());
    if (exact) return exact;
    return normalizeLocaleTag(raw) ?? 'system';
  } catch {
    return 'system';
  }
}

/** 写入用户语言模式；`system` 等价于清除存储，回到跟随系统。 */
export function writeLocaleMode(mode: LocaleMode): void {
  try {
    const store = storage();
    if (!store) return;
    if (mode === 'system') store.removeItem(LOCALE_STORAGE_KEY);
    else store.setItem(LOCALE_STORAGE_KEY, mode);
  } catch {
    /* 存储失败时本次会话仍按内存态生效 */
  }
}

/** 解析系统/浏览器首选语言；匹配不到 `zh*` 时回退 `en-US`。 */
export function systemLocale(nav: LocaleNavigatorLike | null = defaultNavigator()): Locale {
  const candidates = [...(nav?.languages ?? []), nav?.language].filter(
    (item): item is string => typeof item === 'string' && item.trim().length > 0,
  );
  for (const tag of candidates) {
    const matched = normalizeLocaleTag(tag);
    if (matched) return matched;
  }
  return 'en-US';
}

/** 把用户模式解析成实际语言。 */
export function resolveLocale(
  mode: LocaleMode,
  nav: LocaleNavigatorLike | null = defaultNavigator(),
): Locale {
  return mode === 'system' ? systemLocale(nav) : mode;
}

/** 写入 `document.documentElement` 的 `lang` 与 `data-locale`。 */
export function applyLocale(
  resolved: Locale,
  root?: { setAttribute: (name: string, value: string) => void; lang?: string } | null,
): void {
  const target =
    root ??
    (globalThis as unknown as {
      document?: {
        documentElement?: { setAttribute: (name: string, value: string) => void; lang?: string };
      };
    }).document?.documentElement;
  if (!target) return;
  try {
    target.lang = resolved;
  } catch {
    /* 部分测试 stub 的 lang 为只读 */
  }
  target.setAttribute(LOCALE_ATTRIBUTE, resolved);
}

/** 一步到位：读取存储 → 解析 → 写入根元素。 */
export function initLocale(nav: LocaleNavigatorLike | null = defaultNavigator()): Locale {
  const resolved = resolveLocale(readLocaleMode(), nav);
  applyLocale(resolved);
  return resolved;
}

/**
 * 读取当前实际生效的语言：优先 `documentElement[data-locale]`，
 * 若未挂载 DOM（如纯 Node 单测）则按存储/浏览器语言解析。
 */
export function readAppliedLocale(): Locale {
  try {
    const root = (globalThis as unknown as {
      document?: { documentElement?: { getAttribute?: (name: string) => string | null; lang?: string } };
    }).document?.documentElement;
    const applied = root?.getAttribute?.(LOCALE_ATTRIBUTE);
    if (applied && isLocale(applied)) return applied;
  } catch {
    /* 读取 DOM 失败时回落到偏好解析 */
  }
  return resolveLocale(readLocaleMode());
}

/** 订阅 `data-locale` 与跨标签页 `storage` 变化；返回取消函数。 */
export function subscribeLocaleChange(onChange: (resolved: Locale) => void): () => void {
  const g = globalThis as unknown as {
    document?: { documentElement?: unknown };
    window?: {
      addEventListener?: (type: string, listener: (event: StorageEvent) => void) => void;
      removeEventListener?: (type: string, listener: (event: StorageEvent) => void) => void;
    };
    MutationObserver?: new (cb: () => void) => {
      observe: (el: unknown, opts: unknown) => void;
      disconnect: () => void;
    };
  };
  const cleanups: (() => void)[] = [];
  const element = g.document?.documentElement;
  const Observer = g.MutationObserver;
  if (element && Observer) {
    const observer = new Observer(() => onChange(readAppliedLocale()));
    observer.observe(element, { attributes: true, attributeFilter: [LOCALE_ATTRIBUTE] });
    cleanups.push(() => observer.disconnect());
  }
  const win = g.window;
  if (win?.addEventListener && win?.removeEventListener) {
    const listener = (event: StorageEvent) => {
      if (event.key !== LOCALE_STORAGE_KEY && event.key !== null) return;
      const next = resolveLocale(readLocaleMode());
      applyLocale(next);
      onChange(next);
    };
    win.addEventListener('storage', listener);
    cleanups.push(() => win.removeEventListener?.('storage', listener));
  }
  return () => {
    for (const stop of cleanups) stop();
  };
}

/** 占位符插值：`{name}` → `params.name`；缺失键保持原样便于排障。 */
export function interpolate(template: string, params?: MessageParams): string {
  if (!params) return template;
  return template.replace(/\{([A-Za-z0-9_.-]+)\}/g, (whole, key: string) => {
    const value = params[key];
    return value === undefined || value === null ? whole : String(value);
  });
}

let activeCatalogs: Partial<Record<Locale, MessageDict>> = {};

/** 注册双语字典（由 `locales/index.ts` 启动时调用一次）。 */
export function registerLocaleCatalogs(catalogs: Record<Locale, MessageDict>): void {
  activeCatalogs = catalogs;
}

/** 按指定语言查表并插值；英文缺失时回退中文，再回退 key。 */
export function translateFor(locale: Locale, key: string, params?: MessageParams): string {
  const dict = activeCatalogs[locale];
  const fallback = activeCatalogs['zh-CN'];
  const raw = dict?.[key] ?? fallback?.[key] ?? key;
  return interpolate(raw, params);
}

/** 按当前生效语言翻译（供非 React 工具函数使用）。 */
export function translate(key: string, params?: MessageParams): string {
  return translateFor(readAppliedLocale(), key, params);
}

/** 按当前语言格式化日期时间。 */
export function formatDateTime(
  ms: number | null | undefined,
  options?: Intl.DateTimeFormatOptions,
  locale: Locale = readAppliedLocale(),
): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return '—';
  try {
    return new Intl.DateTimeFormat(locale, options ?? {
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    }).format(new Date(ms));
  } catch {
    return new Date(ms).toISOString();
  }
}

/** 按当前语言格式化时间。 */
export function formatTime(
  ms: number | null | undefined,
  options?: Intl.DateTimeFormatOptions,
  locale: Locale = readAppliedLocale(),
): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return '—';
  try {
    return new Intl.DateTimeFormat(locale, options ?? {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    }).format(new Date(ms));
  } catch {
    return new Date(ms).toISOString().slice(11, 19);
  }
}

/** 按当前语言格式化数字。 */
export function formatNumber(
  value: number,
  options?: Intl.NumberFormatOptions,
  locale: Locale = readAppliedLocale(),
): string {
  if (!Number.isFinite(value)) return '—';
  try {
    return new Intl.NumberFormat(locale, options).format(value);
  } catch {
    return String(value);
  }
}

/** 创建模块级类型安全翻译器，可在 React 组件与纯 TS 工具函数中复用。 */
export function makeModuleTranslator<T extends Record<string, string>>(
  zh: T,
  en: Record<keyof T, string>,
) {
  return (
    key: keyof T,
    params?: MessageParams,
    locale: Locale = readAppliedLocale(),
  ): string => {
    const dict = locale === 'en-US' ? en : zh;
    return interpolate(dict[key] ?? zh[key] ?? String(key), params);
  };
}

/** 语言自身显示名（不随界面语言翻译，便于用户在陌生语言下找回自己认识的语言）。 */
export function localeNativeName(locale: Locale): string {
  return locale === 'zh-CN' ? '简体中文' : 'English';
}
