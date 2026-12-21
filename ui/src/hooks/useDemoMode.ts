/**
 * `useDemoMode` —— 订阅“当前是否显示演示数据”。
 *
 * 只表示显式 `VITE_MHOP_MOCK=1` / `localStorage.mhop.mock=1`：控制面不可达时
 * 不再自动降级为演示数据（否则用户会把编造的网络当成真实状态）。顶栏、概览和
 * 诊断用它区分「真的连上了 mhopd」与「开发用 Mock」。
 */

import { useEffect, useState } from 'react';
import { isMockEnabled } from '../api/config';
import { isDemoMode, subscribeDemoMode } from '../api/fallback';

/** 当前是否显示本地演示数据（仅显式 Mock；离线不再自动降级）。 */
export function useDemoMode(): boolean {
  const [demo, setDemo] = useState<boolean>(() => isDemoMode());
  useEffect(() => subscribeDemoMode(setDemo), []);
  return isMockEnabled() || demo;
}
