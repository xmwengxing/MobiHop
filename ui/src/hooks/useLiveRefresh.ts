/**
 * `useLiveRefresh` —— 订阅「该重新拉数据了」的实时同步信号。
 *
 * 与 `useApi` 的区别：`useApi` 自带全局刷新订阅（写操作、手动刷新、跨窗口广播都会
 * 触发它重新拉取），而**自带轮询、不走 `useApi`** 的面板（拓扑脉冲、传输策略、日志
 * 尾部等）需要单独订阅，否则跨窗口写入后它们仍显示旧值。
 *
 * @see ../api/liveSync.ts
 */

import { useEffect, useRef } from 'react';
import { subscribeLiveRefresh, type RefreshReason } from '../api/liveSync';

/**
 * 订阅刷新信号。
 *
 * @param onRefresh 收到信号时的重新拉取动作（函数身份变化不会重新订阅）。
 * @param active 是否启用。
 */
export function useLiveRefresh(onRefresh: (reason: RefreshReason) => void, active = true): void {
  const handler = useRef(onRefresh);
  handler.current = onRefresh;

  useEffect(() => {
    if (!active) return;
    return subscribeLiveRefresh((reason) => handler.current(reason));
  }, [active]);
}
