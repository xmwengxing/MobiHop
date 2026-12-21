/**
 * 开发期 Mock WebSocket 事件源。
 *
 * 模拟 Rust 侧 `/api/v1/ws` 的 1 秒粒度推送：
 * - `stats`：吞吐速率与在线节点统计
 * - `agent_call`：跨机智能体调用事件
 * - `approval`：高危命令审批请求
 * - `peer_state`：节点上下线
 *
 * 通过 `src/hooks/useWebSocket.ts` 的 `createMockSocket` 接口暴露，
 * 与真实 `WebSocket` 保持相同的 `onmessage` / `onopen` / `onclose` 语义。
 */

import type { WsEvent } from '../api/types';

/** Mock socket 需要的最小 WebSocket 接口。 */
export interface SocketLike {
  onopen: ((ev: unknown) => void) | null;
  onclose: ((ev: unknown) => void) | null;
  onerror: ((ev: unknown) => void) | null;
  onmessage: ((ev: { data: string }) => void) | null;
  close(): void;
  readyState: number;
}

/** 随机取一个元素。 */
function pick<T>(list: readonly T[]): T {
  return list[Math.floor(Math.random() * list.length)];
}

/** 随机生成智能体调用事件。 */
function randomAgentCall(now: number): WsEvent {
  const nodes = ['home_win11', 'office_mac', 'cloud_ubuntu'] as const;
  const tools = ['fs_read', 'fs_write', 'shell_exec', 'fs_search', 'clipboard_sync', 'port_tunnel'];
  const roll = Math.random();
  const state: 'running' | 'done' | 'denied' = roll < 0.2 ? 'running' : roll < 0.85 ? 'done' : 'denied';
  return {
    type: 'agentCall',
    nodeAlias: pick(nodes),
    toolName: pick(tools),
    argsSummary:
      pick([
        'path=/srv/datasets/train.parquet',
        'cmd=grep -rn "TODO" .',
        'query="*.csv" root=/data',
        'mode=read',
        'remote=8080 local=18080',
      ]) ?? '',
    atMs: now,
    state,
  };
}

/** 随机生成审批事件。 */
function randomApproval(now: number): WsEvent {
  return {
    type: 'approval',
    requestId: `req-${now.toString(36)}-${Math.floor(Math.random() * 1e4)}`,
    nodeAlias: pick(['home_win11', 'office_mac', 'cloud_ubuntu'] as const),
    command: pick([
      'Remove-Item -Recurse C:\\Windows\\Temp',
      'sudo systemctl restart mobihop',
      'docker system prune -af',
      'Set-ExecutionPolicy Bypass',
    ]) ?? '',
    atMs: now,
    state: 'pending',
  };
}

/**
 * 创建一个 Mock WebSocket。
 *
 * 行为：
 * - 立即触发 `onopen`（异步）。
 * - 每 1000ms 推送一条 `stats` 事件。
 * - 每 1.8~4.2s 随机推送一条 `agent_call` 或 `approval` 事件。
 * - 每 ~25s 随机推送一次 `peer_state` 变更。
 */
export function createMockSocket(): SocketLike {
  let timer: ReturnType<typeof setInterval> | null = null;
  let closed = false;

  const socket: SocketLike = {
    onopen: null,
    onclose: null,
    onerror: null,
    onmessage: null,
    readyState: 1,
    close() {
      closed = true;
      if (timer) clearInterval(timer);
      timer = null;
      socket.readyState = 3;
    },
  };

  const emit = (event: WsEvent) => {
    if (closed) return;
    socket.onmessage?.({ data: JSON.stringify(event) });
  };

  // 异步触发 open，模拟真实网络时序
  setTimeout(() => {
    if (!closed) socket.onopen?.({});
  }, 60);

  // stats 心跳（1 秒粒度）
  timer = setInterval(() => {
    if (closed) return;
    emit({
      type: 'stats',
      txBps: Math.round(60_000 + Math.random() * 1_400_000),
      rxBps: Math.round(180_000 + Math.random() * 5_600_000),
      peersUp: 4,
      peersDown: 1,
    });
  }, 1000);

  // 业务事件流
  setTimeout(function tick() {
    if (closed) return;
    const now = Date.now();
    emit(Math.random() < 0.78 ? randomAgentCall(now) : randomApproval(now));
    setTimeout(tick, 1800 + Math.random() * 2400);
  }, 1400);

  // 节点上下线
  setTimeout(function tick() {
    if (closed) return;
    emit({ type: 'peerState', nodeId: 'f10c2aa9', up: Math.random() < 0.5 });
    setTimeout(tick, 24_000 + Math.random() * 12_000);
  }, 8000);

  return socket;
}
