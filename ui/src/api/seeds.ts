/**
 * Seed 列表合并（ISS-P1-14）。
 *
 * 背景：快速面板「网络管理 → 手动填写」保存配置时，早期实现把 `config.seeds`
 * 直接替换成新填的一条，已有引导节点被静默丢弃（多 Seed 组网会悄悄退化成单 Seed）。
 * 现在统一走这里：**保留原有列表**，新条目追加在末尾，按 `addr + nodeId` 去重。
 */

/** 去重所需的最小 Seed 字段（与 `types.ts` 中 Seed 形状的 `addr` / `nodeId` 对齐）。 */
export interface SeedSpec {
  addr: string;
  nodeId: string;
}

export interface AppendSeedResult<T extends SeedSpec> {
  /** 合并后的完整列表（原顺序在前，新增在后）。 */
  seeds: T[];
  /** 实际新增的条数（0 表示与原有完全重复，列表未变化）。 */
  added: number;
  /** 因重复被跳过的输入条数。 */
  duplicates: number;
}

/** Seed 的去重键：地址与节点 ID 都一致才算同一条。 */
function seedKey(seed: SeedSpec): string {
  return `${seed.addr.trim().toLowerCase()}|${seed.nodeId.trim().toLowerCase()}`;
}

/**
 * 把一条新的 Seed 并入已有列表：保留原有条目，末尾追加，重复输入不覆盖原配置。
 *
 * 输入应已去空白；空 `addr` 或 `nodeId` 由调用方先校验，这里不再判空。
 */
export function appendSeed<T extends SeedSpec>(
  existing: readonly T[],
  addr: string,
  nodeId: string,
): AppendSeedResult<T> {
  const merged: T[] = [...existing];
  const key = seedKey({ addr, nodeId });
  if (merged.some((seed) => seedKey(seed) === key)) {
    return { seeds: merged, added: 0, duplicates: 1 };
  }
  // 通过 unknown 中转：调用方的列表元素是完整 Seed 形状，这里只补齐去重字段。
  const next = { addr: addr.trim(), nodeId: nodeId.trim() } as unknown as T;
  merged.push(next);
  return { seeds: merged, added: 1, duplicates: 0 };
}
