/**
 * 拓扑智能体脉冲的纯数据筛选（无 React 依赖，便于单测）。
 *
 * 事件环形日志在节点重建事件文件/切换控制面后 `seq` 可能从头计数；
 * 若只做「`seq > lastSeq`」，新日志会一直被视为旧事件而永久不再产生脉冲。
 * 因此检测到返回批次的 `seq` 最大值小于已见值时，按序号回退重置后再处理。
 */

export interface AgentPulseEventLike {
  seq: number;
  peer?: string | null;
}

export interface AgentPulsePoint {
  seq: number;
  to: string;
  bornAt: number;
}

export interface AgentPulseSelection {
  lastSeq: number;
  pulses: AgentPulsePoint[];
}

/** 从事件列表挑出尚未产生脉冲的新事件，并返回更新后的最大序号。 */
export function collectAgentPulses(
  events: readonly AgentPulseEventLike[],
  seenSeq: number,
  bornAt: number,
): AgentPulseSelection {
  let seen = seenSeq;
  if (events.length > 0) {
    let maxSeq = 0;
    for (const event of events) {
      if (event.seq > maxSeq) maxSeq = event.seq;
    }
    if (maxSeq < seen) seen = 0;
  }
  let lastSeq = seen;
  const pulses: AgentPulsePoint[] = [];
  for (const event of events) {
    if (event.seq <= lastSeq) continue;
    lastSeq = Math.max(lastSeq, event.seq);
    if (event.peer) pulses.push({ seq: event.seq, to: event.peer, bornAt });
  }
  return { lastSeq, pulses };
}