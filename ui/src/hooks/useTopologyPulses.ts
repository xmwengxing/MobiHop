/**
 * `useTopologyPulses` —— 真实数据下的拓扑流光来源。
 *
 * 两条独立的、**有据可查**的来源：
 * 1. **智能体 RPC 脉冲（紫）**：轮询 `GET /api/v1/events?kind=agent`，事件自带
 *    `peer`（对端 NodeId）才画这条线——不认识的节点不乱连线；
 * 2. **流量脉冲（青）**：复用概览的 `GET /api/v1/peers` 流量快照。
 *    节点当前只提供本机速率，因此在本机节点上呈现，不推断对端流量。
 *
 * 演示/Mock 模式下由 `mock/telemetry` 接管，本 hook 返回空数组（不伪造真实事件）。
 */

import { useEffect, useRef, useState } from 'react';
import { fetchEvents } from '../api/client';
import { collectAgentPulses } from '../api/topologyPulses';
import type { PeerInfo } from '../api/types';
import type { TopologyPulse } from '../components/TopologyCanvas';
import { useLiveRefresh } from './useLiveRefresh';
import { useVisibilityRefresh } from './useVisibilityRefresh';

/** 事件轮询周期。 */
const POLL_MS = 5000;

/** 单个节点的脉冲上限（避免长时间运行累积）。 */
const MAX_PULSES = 60;

export function useTopologyPulses(peers: PeerInfo[], enabled: boolean): TopologyPulse[] {
  const [agentPulses, setAgentPulses] = useState<TopologyPulse[]>([]);
  const [trafficPulses, setTrafficPulses] = useState<TopologyPulse[]>([]);
  const lastSeqRef = useRef(0);
  const prevTrafficRef = useRef(new Map<string, PeerInfo>());
  /** 最近一次轮询动作（供可见性补拉 / 跨窗口刷新复用）。 */
  const pollRef = useRef<() => void>(() => {});

  useEffect(() => {
    if (!enabled) {
      setAgentPulses([]);
      lastSeqRef.current = 0;
      return;
    }

    let cancelled = false;
    let inFlight = false;

    const poll = async () => {
      // 后端慢于轮询周期时不要叠加请求：一次只允许一个在途轮询（含可见性/刷新补拉）。
      if (inFlight) return;
      inFlight = true;
      try {
        const events = await fetchEvents(30, 'agent');
        if (cancelled) return;
        const { lastSeq, pulses } = collectAgentPulses(events.events, lastSeqRef.current, Date.now());
        lastSeqRef.current = lastSeq;
        if (pulses.length) {
          setAgentPulses(
            pulses.slice(-MAX_PULSES).map((pulse) => ({
              id: `evt-${pulse.seq}`,
              to: pulse.to,
              kind: 'agent' as const,
              bornAt: pulse.bornAt,
            })),
          );
        }
      } catch {
        /* 事件端点不可用（离线/演示）时静默跳过：脉冲不是必需信息 */
      } finally {
        inFlight = false;
      }
    };

    void poll();
    pollRef.current = () => { void poll(); };
    const timer = window.setInterval(() => { if (!document.hidden) void poll(); }, POLL_MS);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [enabled]);

  // 页面隐藏期间轮询停摆，回到可见时补拉一次事件（否则脉冲长期空白）。
  useVisibilityRefresh(() => pollRef.current(), enabled);
  // 其它窗口写完配置 / 用户手动刷新时，本窗口的事件流也要跟上。
  useLiveRefresh(() => pollRef.current(), enabled);

  useEffect(() => {
    if (!enabled) {
      prevTrafficRef.current = new Map();
      setTrafficPulses([]);
      return;
    }
    const bornAt = Date.now();
    const next: TopologyPulse[] = [];
    for (const peer of peers) {
      const prev = prevTrafficRef.current.get(peer.nodeId);
      if (!peer.up || !prev) continue;
      const moreTx = peer.txBps != null && prev.txBps != null && peer.txBps > prev.txBps;
      const moreRx = peer.rxBps != null && prev.rxBps != null && peer.rxBps > prev.rxBps;
      if (moreTx || moreRx) next.push({ id: `traffic-${peer.nodeId}-${bornAt}`, to: peer.nodeId, kind: 'traffic', bornAt });
    }
    prevTrafficRef.current = new Map(peers.map((peer) => [peer.nodeId, peer]));
    if (next.length) setTrafficPulses(next.slice(-MAX_PULSES));
  }, [enabled, peers]);

  if (!enabled) return [];
  const known = new Set(peers.map((p) => p.nodeId));
  return [...agentPulses, ...trafficPulses].filter((pulse) => known.has(pulse.to));
}
