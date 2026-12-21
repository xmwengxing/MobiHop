/**
 * 演示模式遥测引擎（外部归档《MobiHop UI原型设计建议》 §3）。
 *
 * 在没接上真实 `mhopd` 时，用它产出可预览的拓扑动效：4 台异构设备的
 * 动态 RTT 抖动 + 每 3 秒一次跨机 MCP 工具调用脉冲。
 *
 * **只在演示/Mock 模式启用**：真实模式下脉冲必须来自真实事件，否则动效会掩盖故障。
 */

import { useEffect, useRef, useState } from 'react';
import type { TopologyPulse } from '../components/TopologyCanvas';

/** 原型里的 4 台示例设备（别名 + 节点 ID 前缀）。 */
export const MOCK_DEVICES = [
  { nodeId: 'mock-work-win11', alias: 'work-win11' },
  { nodeId: 'mock-home-4090', alias: 'home-4090' },
  { nodeId: 'mock-cloud-ubuntu', alias: 'cloud-ubuntu' },
  { nodeId: 'mock-nas-box', alias: 'nas-box' },
] as const;

/** 遥测状态：脉冲列表 + 每个节点的模拟 RTT。 */
export interface MockTelemetry {
  pulses: TopologyPulse[];
  /** nodeId → 模拟 RTT（毫秒）；用于演示面板展示抖动。 */
  rtt: Record<string, number>;
  /** 最近一次智能体调用的可读描述。 */
  latestRpc: string | null;
  /** 累计脉冲数（演示面板计数）。 */
  pulseCount: number;
}

/** 基线的模拟 RTT（毫秒）。 */
const BASE_RTT: Record<string, number> = {
  'mock-work-win11': 4,
  'mock-home-4090': 6,
  'mock-cloud-ubuntu': 24,
  'mock-nas-box': 11,
};

/**
 * 启动演示遥测（`enabled=false` 时立刻停止并清空，不占定时器）。
 *
 * @param enabled 是否处于演示/Mock 模式
 * @param targets 真实拓扑里的节点 ID（演示数据里的设备名和真实 peers 不一定同名，
 *   不传则退化为内置的 4 台示例设备 ID）
 * @param intervalMs 脉冲生成周期（默认 3000ms，与原型一致）
 */
export function useMockTelemetry(
  enabled: boolean,
  targets: string[] = [],
  intervalMs = 3000,
): MockTelemetry {
  const [state, setState] = useState<MockTelemetry>({
    pulses: [],
    rtt: { ...BASE_RTT },
    latestRpc: null,
    pulseCount: 0,
  });
  const seqRef = useRef(0);

  useEffect(() => {
    if (!enabled) {
      setState({ pulses: [], rtt: {}, latestRpc: null, pulseCount: 0 });
      return;
    }
    const pool = targets.length > 0 ? targets : MOCK_DEVICES.map((d) => d.nodeId);
    const tick = () => {
      const now = Date.now();
      seqRef.current += 1;
      const seq = seqRef.current;
      const deviceId = pool[seq % pool.length];
      const trafficId = pool[(seq + 1) % pool.length];
      const device = MOCK_DEVICES.find((d) => d.nodeId === deviceId);
      const pulses: TopologyPulse[] = [
        { id: `mock-agent-${seq}`, to: deviceId, kind: 'agent', bornAt: now },
        { id: `mock-traffic-${seq}`, to: trafficId, kind: 'traffic', bornAt: now },
      ];
      setState((prev) => ({
        pulses: [...prev.pulses, ...pulses].filter((p) => now - p.bornAt < 4000).slice(-40),
        rtt: Object.fromEntries(
          MOCK_DEVICES.map((d) => {
            const base = BASE_RTT[d.nodeId] ?? 10;
            const jitter = Math.sin((now % 20_000) / 1000 + base) * base * 0.35;
            return [d.nodeId, Math.max(1, Math.round(base + jitter))];
          }),
        ),
        latestRpc: `Cursor → @${device?.alias ?? deviceId}/fs_read (${Math.max(3, Math.round(BASE_RTT[deviceId] ?? 8))}ms)`,
        pulseCount: prev.pulseCount + pulses.length,
      }));
    };
    tick();
    const timer = window.setInterval(tick, intervalMs);
    return () => window.clearInterval(timer);
  }, [enabled, intervalMs, targets]);

  return state;
}
