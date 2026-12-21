/**
 * P2-2：把后端 `PathAccounting` 翻译成用户可读的三桶分账。
 *
 * 纪律：
 * - 只读 `GET /api/v1/status` 的字段，不在前端重算后端分类；
 * - `egressDirect` / `egressRelay` / `egressTransit` 是互斥的三桶，直接求和；
 * - `relayViaRx` 已含在 `relayRx` 里，入站残差不得再减一次；
 * - 缺数据返回空数组 / null，不以 0 冒充测量结果。
 */

import type { PathAccounting, RelayLimitSnapshot } from './types.ts';
import { formatNumber, readAppliedLocale, type Locale } from '../i18n/core.ts';
import { tNet, type NetworkKey } from '../i18n/network.ts';

/** 出站分桶的稳定标识（前三桶与 `/metrics` 的 path 标签一致；ws-relay 单列）。 */
export type EgressPath = 'direct' | 'relay' | 'transit' | 'ws-relay';

export interface EgressBucket {
  path: EgressPath;
  label: string;
  /** 累计帧数。 */
  frames: number;
  /** 占三桶总量的比例，0..1；总量为 0 时为 0。 */
  share: number;
}

const EGRESS_META: ReadonlyArray<{ path: EgressPath; key: NetworkKey }> = [
  { path: 'direct', key: 'net.pathAccounting.direct' },
  { path: 'relay', key: 'net.pathAccounting.relay' },
  { path: 'transit', key: 'net.pathAccounting.transit' },
  { path: 'ws-relay', key: 'net.pathAccounting.wsRelay' },
];

/** 出站分桶；总和为 0 时各桶仍是真实计数（通常全为 0），由调用方决定是否显示“尚无流量”。 */
export function egressBuckets(
  accounting?: PathAccounting | null,
  locale: Locale = readAppliedLocale(),
): EgressBucket[] {
  const direct = accounting?.egressDirect ?? 0;
  const relay = accounting?.egressRelay ?? 0;
  const transit = accounting?.egressTransit ?? 0;
  const wsRelay = accounting?.egressWsRelay ?? 0;
  const total = direct + relay + transit + wsRelay;
  const values: Record<EgressPath, number> = { direct, relay, transit, 'ws-relay': wsRelay };
  return EGRESS_META.map(({ path, key }) => ({
    path,
    label: tNet(key, undefined, locale),
    frames: values[path],
    share: total > 0 ? values[path] / total : 0,
  }));
}

/** 全部分桶总帧数。 */
export function egressTotal(accounting?: PathAccounting | null): number {
  return (accounting?.egressDirect ?? 0) + (accounting?.egressRelay ?? 0) + (accounting?.egressTransit ?? 0) + (accounting?.egressWsRelay ?? 0);
}

/**
 * 入站分账残差（七类之和与 `rxTotal` 的差）。
 *
 * `relayViaRx` 是 `relayRx` 的子集，**不参与**求和；健康时返回 0。
 * 收包瞬间可能有几帧尚未分类，短暂非 0 不代表丢包。
 */
export function rxUnexplained(accounting: PathAccounting): number {
  const classified =
    accounting.directRx +
    accounting.relayRx +
    accounting.legMissingRx +
    accounting.probeRx +
    accounting.undecodableRx +
    accounting.plainRx +
    accounting.unknownRx;
  return accounting.rxTotal - classified;
}

/** 帧数格式化：保留精确整数，避免把 1,234 显示成 1.2k 后无法对账。 */
export function formatFrameCount(frames: number, locale: Locale = readAppliedLocale()): string {
  if (!Number.isFinite(frames)) return '—';
  return formatNumber(frames, { maximumFractionDigits: 0 }, locale);
}

/** 中继等效上限（Mbps）；`maxBps <= 0` 或缺失时返回 null（不伪造 0 Mbps）。 */
export function formatRelayLimitMbps(
  limit?: RelayLimitSnapshot | null,
  locale: Locale = readAppliedLocale(),
): string | null {
  if (!limit || !Number.isFinite(limit.maxBps) || limit.maxBps <= 0) return null;
  const mbps = limit.maxBps / 1_000_000;
  return `${formatNumber(mbps, { maximumFractionDigits: 2 }, locale)} Mbps`;
}

/** 滑动窗口的人类可读长度。 */
export function formatRelayWindow(
  windowMs?: number | null,
  locale: Locale = readAppliedLocale(),
): string | null {
  if (windowMs === undefined || windowMs === null || !Number.isFinite(windowMs) || windowMs <= 0) return null;
  if (windowMs % 1000 === 0) return tNet('net.pathAccounting.windowSec', { count: windowMs / 1000 }, locale);
  return tNet('net.pathAccounting.windowMs', { count: windowMs }, locale);
}
