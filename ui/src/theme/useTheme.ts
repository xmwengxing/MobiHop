/**
 * 主题状态 Hook（WebUI / 快速面板共用）。
 *
 * 语义：`mode` 是用户选择（跟随系统 / 浅色 / 深色），`resolved` 是实际外观。
 * 只有 `mode === 'system'` 时才订阅系统偏好变化 —— 显式选中某一档后，
 * 系统切换不应覆盖用户的选择。
 */

import { useCallback, useEffect, useState } from 'react';
import {
  applyTheme,
  readAppliedTheme,
  readThemeMode,
  resolveTheme,
  subscribeSystemTheme,
  subscribeThemeChange,
  writeThemeMode,
  type ResolvedTheme,
  type ThemeMode,
} from './theme';

export interface ThemeState {
  /** 用户选择。 */
  mode: ThemeMode;
  /** 实际外观（已写入 `documentElement[data-theme]`）。 */
  resolved: ResolvedTheme;
  /** 切换用户选择；`system` 会清除存储，回到跟随系统。 */
  setMode: (mode: ThemeMode) => void;
}

export function useTheme(): ThemeState {
  const [mode, setModeState] = useState<ThemeMode>(readThemeMode);
  const [resolved, setResolved] = useState<ResolvedTheme>(() => resolveTheme(readThemeMode()));

  // 写 DOM 与本地状态：两者必须同源，避免「界面已切、变量没切」。
  useEffect(() => {
    const next = resolveTheme(mode);
    applyTheme(next);
    setResolved(next);
  }, [mode]);

  // 仅「跟随系统」档订阅系统偏好；显式档不订阅。
  useEffect(() => {
    if (mode !== 'system') return;
    return subscribeSystemTheme((next) => {
      applyTheme(next);
      setResolved(next);
    });
  }, [mode]);

  // 其它 useTheme 实例或 initTheme 改写 data-theme 时同步本实例的 resolved，
  // 避免多个实例（例如快速面板与插件宿主 iframe）各持一份过期外观。
  useEffect(() => {
    const sync = () => {
      const next = readAppliedTheme();
      setResolved((prev) => (prev === next ? prev : next));
    };
    return subscribeThemeChange(sync);
  }, []);

  const setMode = useCallback((next: ThemeMode) => {
    writeThemeMode(next);
    setModeState(next);
  }, []);

  return { mode, resolved, setMode };
}
