/**
 * 「离线演示模式」状态存储。
 *
 * 历史背景：0.1.0 在控制面不可达时会把读取**自动降级**到 Mock 数据，并广播
 * 「演示模式已启用」。这掩盖了「服务没起来」的真实故障：用户看到满屏编造数据，
 * 却不知道组网根本没工作（真机反馈）。0.1.1 起不再自动降级：连接失败一律抛
 * ApiError，由全局横幅提示「控制面未连接」并给出重试 / 日志入口。
 *
 * 注意：
 * - `VITE_MHOP_MOCK=1`（或 `localStorage.mhop.mock=1`）是**显式** Mock 模式，
 *   只用于前端开发/截图，生产构建不会自动进入；
 * - 本模块保留为显式 Mock 的状态位，不再有「后端失败 → 自动打开」的路径。
 */

import { broadcastRefresh, subscribeLiveRefresh } from './liveSync';

/** 是否处于演示（Mock 降级）模式。 */
let active = false;

/** 变更订阅者。 */
const listeners = new Set<(value: boolean) => void>();

/**
 * 全局刷新信号。
 *
 * 用户点击「重新连接」时递增，触发所有 `useApi` 钩子重新拉取数据，
 * 使「从演示模式切回真实后端」能够立即生效。
 */
let refreshVersion = 0;

/** 设置演示模式状态并通知订阅者。 */
export function setDemoMode(value: boolean): void {
  if (active === value) return;
  active = value;
  for (const listener of listeners) listener(active);
}

/** 读取演示模式状态。 */
export function isDemoMode(): boolean {
  return active;
}

/** 订阅演示模式变更，返回取消订阅函数。 */
export function subscribeDemoMode(listener: (value: boolean) => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

/**
 * 递增全局刷新信号，通知所有订阅者重新拉取数据。
 *
 * 同时**跨窗口广播**（`BroadcastChannel`）：桌面端的快速面板与完整控制台是两个独立
 * 窗口，一侧写完配置后另一侧必须立刻看到，不能各等各的轮询（窗口被遮挡时轮询还会
 * 被 `document.hidden` 门禁停掉）。
 */
export function bumpRefreshVersion(): void {
  refreshVersion += 1;
  broadcastRefresh('mutation');
}

/** 读取当前刷新信号版本号。 */
export function getRefreshVersion(): number {
  return refreshVersion;
}

/**
 * 订阅刷新信号，返回取消订阅函数。
 *
 * 触发来源：本窗口的写操作 / 手动刷新，以及**其它窗口**广播过来的刷新。
 */
export function subscribeRefresh(listener: () => void): () => void {
  return subscribeLiveRefresh(() => listener());
}
