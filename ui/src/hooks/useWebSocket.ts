/**
 * `useWebSocket` —— 控制台实时事件流 hook。
 *
 * 职责：
 * 1. 连接 Rust 侧 `/api/v1/ws`（浏览器 WebSocket 无法自定义请求头，
 *    因此把 Bearer Token 的 SHA-256 摘要通过 `?token=` 查询参数传递，明文绝不进 URL）；
 * 2. 断线自动重连，采用 **指数退避**（基础间隔 1s → 2s → 4s → 8s → 16s，基础上限 30s，
 *    另加 0–25% 抖动，最坏约 37.5s）+ **无上限持续重试**；
 * 3. 维护最近事件缓冲（`agent_call` / `approval`）与实时统计。
 *
 * Mock 事件源（ISS-P0-07）：只在**显式** Mock 模式（`VITE_MHOP_MOCK=1` 或
 * `localStorage.mhop.mock=1`）下使用。真实后端连接失败时**绝不**自动切换到
 * Mock 事件源——那会把演示事件注入可能已经恢复 HTTP 数据的控制台，造成
 * 「真实状态 + 伪造流量」混显；正确的做法是保持退避重连，等控制面真正可达。
 */

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { getToken, isMockEnabled, wsUrl } from '../api/config';
import { tokenDigest } from '../api/digest';
import { bumpRefreshVersion, setDemoMode } from '../api/fallback';
import { normalizeWsEvent } from '../api/ws-normalize';
import type {
  WsAgentCallEvent,
  WsApprovalEvent,
  WsEvent,
  WsPeerStateEvent,
  WsPluginEvent,
  WsStatsEvent,
} from '../api/types';
import { getMockSocketFactory, type SocketLike } from '../mock';

/** WebSocket 连接状态。 */
export type SocketStatus = 'connecting' | 'open' | 'reconnecting' | 'closed';

/** `useWebSocket` 返回值。 */
export interface UseWebSocketResult {
  /** 连接状态。 */
  status: SocketStatus;
  /** 最近一次吞吐统计（尚未收到时为 `null`）。 */
  stats: WsStatsEvent | null;
  /** 最近的智能体调用事件（按时间倒序，最新在前）。 */
  agentCalls: WsAgentCallEvent[];
  /** 最近的审批请求（按时间倒序）。 */
  approvals: WsApprovalEvent[];
  /** 最近一次收到的 peer 上下线事件。 */
  peerStates: WsPeerStateEvent[];
  /** 最近的插件生命周期事件（按时间倒序）；插件中心据此实时刷新。 */
  pluginEvents: WsPluginEvent[];
  /** 当前是否已连接。 */
  connected: boolean;
  /** 手动触发一次重连。 */
  reconnect: () => void;
}

/** 事件缓冲上限，避免长时间运行后内存无限增长。 */
const MAX_BUFFER = 200;

/** 指数退避参数。 */
const BACKOFF_BASE_MS = 1_000;
const BACKOFF_MAX_MS = 30_000;

/** 计算第 `attempt` 次重连的等待时长（指数退避 + 抖动）。 */
function backoffDelay(attempt: number): number {
  const raw = Math.min(BACKOFF_BASE_MS * 2 ** Math.max(0, attempt - 1), BACKOFF_MAX_MS);
  const jitter = raw * 0.25 * Math.random();
  return Math.round(raw + jitter);
}

/**
 * 订阅控制面实时事件。
 */
export function useWebSocket(): UseWebSocketResult {
  const [status, setStatus] = useState<SocketStatus>('connecting');
  const [stats, setStats] = useState<WsStatsEvent | null>(null);
  const [agentCalls, setAgentCalls] = useState<WsAgentCallEvent[]>([]);
  const [approvals, setApprovals] = useState<WsApprovalEvent[]>([]);
  const [peerStates, setPeerStates] = useState<WsPeerStateEvent[]>([]);
  const [pluginEvents, setPluginEvents] = useState<WsPluginEvent[]>([]);

  /** 当前 socket 实例。 */
  const socketRef = useRef<WebSocket | SocketLike | null>(null);
  /** 重连尝试次数。 */
  const attemptRef = useRef(0);
  /** 重连定时器。 */
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  /** 组件是否仍挂载。 */
  const aliveRef = useRef(true);
  /** 当前 effect 内的真实连接函数（手动重连时复用）。 */
  const connectRef = useRef<(() => void) | null>(null);
  const connectionAttempt = useRef(0);

  /** 手动重连：关闭现有连接并立即重试真实连接（同时清除隐式演示降级）。 */
  const reconnect = useCallback(() => {
    if (timerRef.current) {
      clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    attemptRef.current = 0;
    setDemoMode(false);
    // 广播刷新信号：所有 `useApi` 钩子重新拉取数据（切回真实后端）。
    bumpRefreshVersion();
    // 先摘掉旧 socket 的回调，避免 close 触发 scheduleReconnect 与手动重连并发。
    const previous = socketRef.current;
    if (previous) {
      previous.onopen = null;
      previous.onmessage = null;
      previous.onerror = null;
      previous.onclose = null;
      try {
        previous.close();
      } catch {
        /* 忽略关闭异常 */
      }
    }
    socketRef.current = null;
    // 清空旧连接留下的事件，避免重建后仍显示上一次会话的智能体调用/审批。
    setAgentCalls([]);
    setApprovals([]);
    setPeerStates([]);
    setPluginEvents([]);
    setStats(null);
    setStatus('connecting');
    // Token 保存后必须立即用新凭据重建真实连接，而不是等下一次退避重连。
    connectRef.current?.();
  }, []);

  useEffect(() => {
    aliveRef.current = true;
    let disposed = false;

    /** 处理单条服务端事件。 */
    const handleEvent = (event: WsEvent) => {
      if (!aliveRef.current) return;
      switch (event.type) {
        case 'stats':
          setStats(event);
          break;
        case 'agentCall':
          setAgentCalls((prev) => [event, ...prev].slice(0, MAX_BUFFER));
          break;
        case 'approval':
          setApprovals((prev) => [event, ...prev].slice(0, MAX_BUFFER));
          break;
        case 'peerState':
          setPeerStates((prev) => [event, ...prev].slice(0, MAX_BUFFER));
          break;
        case 'plugin':
          setPluginEvents((prev) => [event, ...prev].slice(0, MAX_BUFFER));
          break;
        default:
          break;
      }
    };

    /** 建立连接。 */
    const connect = async () => {
      if (disposed || !aliveRef.current) return;
      const attempt = ++connectionAttempt.current;

      // 显式 Mock 模式：直接使用本地事件源。
      const mockFactory = isMockEnabled() ? getMockSocketFactory() : null;
      let socket: WebSocket | SocketLike;

      if (mockFactory) {
        socket = mockFactory();
      } else {
        /**
         * 鉴权：浏览器 WS 不能自定义请求头，只能用查询参数。
         * Rust 侧**只接受 Token 的 SHA-256 摘要**（明文 Token 绝不进 URL），
         * 摘要算法见 `mhop_rpc::auth::token_digest`。
         */
        const digest = await tokenDigest(getToken());
        if (disposed || !aliveRef.current || attempt !== connectionAttempt.current) return;
        try {
          socket = new WebSocket(wsUrl(digest ?? ''));
        } catch {
          scheduleReconnect();
          return;
        }
      }

      socketRef.current = socket;
      setStatus(attemptRef.current === 0 ? 'connecting' : 'reconnecting');

      socket.onopen = () => {
        if (!aliveRef.current) return;
        attemptRef.current = 0;
        setStatus('open');
      };

      socket.onmessage = (ev: { data: string }) => {
        if (!aliveRef.current) return;
        // 规范化 WS 原始帧（后端 WS 内层字段是 snake_case，见 api/ws-normalize.ts）。
        const parsed = normalizeWsEvent(String(ev.data));
        if (parsed) handleEvent(parsed);
      };

      socket.onerror = () => {
        // onclose 会紧随其后，统一在 onclose 中处理重连
      };

      socket.onclose = () => {
        if (!aliveRef.current || disposed) return;
        socketRef.current = null;
        setStats(null);
        setPeerStates([]);
        scheduleReconnect();
      };
    };

    // 暴露给 reconnect()：保存 Token 后必须能立即重建真实连接。
    connectRef.current = () => {
      void connect();
    };

    /**
     * 安排一次重连（指数退避 + 抖动）。
     *
     * ISS-P0-07：这里**只重试真实连接**，不再退到 Mock 事件源。后端不可达期间，
     * REST 请求会如实报错、顶栏显示「控制面未连接」，绝不注入假事件流；
     * 假事件流一旦注入，真实连接恢复后也无法可靠地把它从 WS 缓冲里撤回。
     * 用户点「重新连接」可随时立即重试。
     */
    const scheduleReconnect = () => {
      if (disposed || !aliveRef.current) return;
      attemptRef.current += 1;
      setStatus('reconnecting');
      const delay = backoffDelay(attemptRef.current);
      timerRef.current = setTimeout(connect, delay);
    };

    connect();

    return () => {
      disposed = true;
      aliveRef.current = false;
      if (timerRef.current) {
        clearTimeout(timerRef.current);
        timerRef.current = null;
      }
      try {
        socketRef.current?.close();
      } catch {
        /* 忽略 */
      }
      socketRef.current = null;
      connectRef.current = null;
      setStatus('closed');
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return useMemo(
    () => ({
      status,
      stats,
      agentCalls,
      approvals,
      peerStates,
    pluginEvents,
      connected: status === 'open',
      reconnect,
    }),
    [status, stats, agentCalls, approvals, peerStates, pluginEvents, reconnect],
  );
}
