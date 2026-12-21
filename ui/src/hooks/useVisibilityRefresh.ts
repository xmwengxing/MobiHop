/**
 * `useVisibilityRefresh` —— 页面回到可见时立即补拉一次。
 *
 * 为什么需要它：多个轮询都带 `document.hidden` 门禁（隐藏期间完全不刷新，省流量）。
 * 门禁本身是对的，但**隐藏期间攒下的状态差必须在下一次可见时补齐**，否则用户切回
 * 窗口看到的还是旧快照（典型症状：窗口最小化时节点被别人停了，切回来仍显示运行中）。
 *
 * 因此这里不是「去掉门禁」（那会让后台标签页白烧流量），而是「门禁照旧 + 回到可见
 * 立刻补拉一次」。
 */

import { useEffect, useRef } from 'react';

/**
 * 注册 `visibilitychange` 监听：文档重新可见时调用一次 `onVisible`。
 *
 * @param onVisible 回到可见时的补拉动作（函数身份变化不会重新注册监听）。
 * @param active 是否启用（关掉时不注册监听）。
 */
export function useVisibilityRefresh(onVisible: () => void, active = true): void {
  const handler = useRef(onVisible);
  handler.current = onVisible;

  useEffect(() => {
    if (!active || typeof document === 'undefined') return;
    const onChange = () => {
      if (document.visibilityState === 'visible') handler.current();
    };
    document.addEventListener('visibilitychange', onChange);
    return () => document.removeEventListener('visibilitychange', onChange);
  }, [active]);
}
