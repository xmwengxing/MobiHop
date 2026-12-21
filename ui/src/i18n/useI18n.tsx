/**
 * React 多语言上下文与 Hook（WebUI / 快速面板 / 独立插件窗 / 云控制台共用）。
 */

import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import {
  applyLocale,
  formatDateTime as coreFormatDateTime,
  formatNumber as coreFormatNumber,
  formatTime as coreFormatTime,
  readAppliedLocale,
  readLocaleMode,
  resolveLocale,
  subscribeLocaleChange,
  translateFor,
  writeLocaleMode,
  type Locale,
  type LocaleMode,
  type MessageParams,
} from './core';
import './locales';
import type { MessageKey } from './locales';

export type TranslateFn = (key: MessageKey, params?: MessageParams) => string;

export interface I18nState {
  mode: LocaleMode;
  locale: Locale;
  setMode: (mode: LocaleMode) => void;
  t: TranslateFn;
  formatDateTime: (ms: number | null | undefined, options?: Intl.DateTimeFormatOptions) => string;
  formatTime: (ms: number | null | undefined, options?: Intl.DateTimeFormatOptions) => string;
  formatNumber: (value: number, options?: Intl.NumberFormatOptions) => string;
}

const I18nContext = createContext<I18nState | null>(null);

/** 可选桌面壳回调：切换语言时同步原生托盘菜单（浏览器里静默跳过）。 */
let desktopLocaleSync: ((locale: Locale) => void) | null = null;
export function registerDesktopLocaleSync(fn: ((locale: Locale) => void) | null): void {
  desktopLocaleSync = fn;
}

function makeState(
  mode: LocaleMode,
  locale: Locale,
  setMode: (next: LocaleMode) => void,
): I18nState {
  return {
    mode,
    locale,
    setMode,
    t: (key, params) => translateFor(locale, key, params),
    formatDateTime: (ms, options) => coreFormatDateTime(ms, options, locale),
    formatTime: (ms, options) => coreFormatTime(ms, options, locale),
    formatNumber: (value, options) => coreFormatNumber(value, options, locale),
  };
}

export function I18nProvider({ children }: { children: ReactNode }) {
  const [mode, setModeState] = useState<LocaleMode>(readLocaleMode);
  const [locale, setLocale] = useState<Locale>(() => resolveLocale(readLocaleMode()));

  useEffect(() => {
    const next = resolveLocale(mode);
    applyLocale(next);
    setLocale(next);
    desktopLocaleSync?.(next);
  }, [mode]);

  useEffect(() => {
    return subscribeLocaleChange((next) => {
      setModeState(readLocaleMode());
      setLocale((prev) => (prev === next ? prev : next));
    });
  }, []);

  const setMode = useCallback((next: LocaleMode) => {
    writeLocaleMode(next);
    const resolved = resolveLocale(next);
    applyLocale(resolved);
    setModeState(next);
    setLocale(resolved);
    desktopLocaleSync?.(resolved);
  }, []);

  const value = useMemo(() => makeState(mode, locale, setMode), [mode, locale, setMode]);
  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nState {
  const ctx = useContext(I18nContext);
  if (ctx) return ctx;
  const fallbackMode = readLocaleMode();
  const fallbackLocale = readAppliedLocale();
  return makeState(fallbackMode, fallbackLocale, (next) => {
    writeLocaleMode(next);
    const resolved = resolveLocale(next);
    applyLocale(resolved);
    desktopLocaleSync?.(resolved);
  });
}

/** 供非 React 模块（纯函数 / 格式化 / 静态表）按当前语言翻译。 */
export function t(key: MessageKey, params?: MessageParams): string {
  return translateFor(readAppliedLocale(), key, params);
}
