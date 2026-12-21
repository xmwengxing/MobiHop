/**
 * Mock 模块入口。
 *
 * 在应用启动时调用 `installMock()`：
 * - 注册 Mock REST 处理器（拦截 `src/api/client.ts` 的全部请求）
 * - 标记 Mock WebSocket 工厂（供 `useWebSocket` 使用）
 *
 * 只有在 Mock 模式（`VITE_MHOP_MOCK=1` 或 `localStorage.mhop.mock=1`）下才会生效。
 */

import { registerMockHandler } from '../api/client';
import { isMockEnabled } from '../api/config';
import { handleMockRequest } from './handler';
import { createMockSocket, type SocketLike } from './websocket';

export type { SocketLike } from './websocket';

/** Mock socket 工厂引用（`useWebSocket` 使用）。 */
let socketFactory: (() => SocketLike) | null = null;

/**
 * 安装 Mock 数据源。幂等，可重复调用。
 *
 * - 处理器**总是**注册：`api/client.ts` 只在「显式 Mock 模式」下调用它；
 *   真实后端不可达时一律抛 `ApiError`，不再隐式读取降级。
 * - socket 工厂只在**显式 Mock 模式**下启用；真实后端不可达时 WS 保持退避
 *   重连，绝不注入演示事件（ISS-P0-07，见 `hooks/useWebSocket.ts`）。
 */
export function installMock(): void {
  registerMockHandler(handleMockRequest);
  if (!isMockEnabled()) return;
  socketFactory = createMockSocket;
}

/**
 * 获取 Mock socket 工厂。
 *
 * 返回工厂（是否使用由调用方决定）：`useWebSocket` 仅在**显式 Mock 模式**下
 * 使用它；真实控制台的 WS 永远连真实后端（ISS-P0-07）。
 */
export function getMockSocketFactory(): (() => SocketLike) | null {
  return socketFactory ?? createMockSocket;
}
