import { useSyncExternalStore } from 'react';
import { isNodeRestarting, subscribeNodeRestart } from '../api/nodeRestart';

/** 订阅「节点正在重启」状态；重启窗口内各页面用它显示加载态而不是错误。 */
export function useNodeRestarting(): boolean {
  return useSyncExternalStore(subscribeNodeRestart, isNodeRestarting, () => false);
}