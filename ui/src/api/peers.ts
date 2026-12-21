/**
 * 对端路径口径的**唯一**判定处。
 *
 * 背景（历史 bug）：GUI 快速面板统计「直连」时**没有**排除 `subnetMismatch`，
 * 而完整控制台统计时**排除**了 —— 同一台跨网段（L3 不通）对端，
 * 快速面板算「直连」、完整控制台不算。两个界面读同一份 `/api/v1/peers`，
 * 口径必须由同一个函数给出，否则「拓扑标记」与「真实状态」必然对不上。
 *
 * 口径定义：
 * - **控制面档位**（`peerPath`）：后端上报的路径档位（直连 / 对等中继 / 专用中继 / 待探测），
 *   只描述控制面怎么连上的。
 * - **L3 可达**（`l3Reachable`）：对端虚拟地址是否落在本机 TUN 的虚拟网段内。
 *   跨网段时控制面能测到 RTT，但业务流量根本不会进隧道 ⇒ **不算直连**。
 *
 * ⚠️ 跨网段对端的**先决判定**：后端对跨网段对端报 `pathTier="unknown"` 且
 * `nextHop=<该对端>`。
 *
 * ⚠️ 同形态的第二个坑：**对端不可达**时后端同样报 `pathTier="unknown"`（`server.rs` 的
 * `!online` 分支），而 `nextHop` 仍可能是陈旧转发表里的下一跳。早期实现把
 * 「unknown + 有 nextHop」兜底成 `relay`，于是**掉线的对端被显示成「中继」**
 * ——它根本没走中继。因此 `peerPath()` 现在对**显式 `unknown`** 直接返回 `unknown`，
 * 只有后端**没给** `pathTier`（老版本）时才用 `nextHop` 兜底。
 */

import { readAppliedLocale } from '../i18n/core.ts';
import type { PeerInfo } from './types';

/** 路径档位（与后端 `pathTier` 取值一致）。 */
export type PeerPathTier = 'direct' | 'peer-relay' | 'relay' | 'unknown';

/** 对端路径的判定结果。 */
export interface PeerPathKind {
  /**
   * **有效**路径档位：跨网段（`subnetMismatch`）的对端一律为 `unknown`
   * （既不算直连，也不算中继 —— 后端对它报的就是 `pathTier="unknown"`），
   * 界面必须按「跨网段 · L3 不通」解释。
   */
  tier: PeerPathTier;
  /** L3（虚拟网段）是否可达：`false` 表示控制面通但业务流量不通。 */
  l3Reachable: boolean;
}

/**
 * 控制面路径档位（**不含** L3 判定）。
 *
 * 保留这个函数是为了兼容既有调用点：它只回答「控制面怎么连上的」。
 * 需要判断「是否算直连 / 中继」时必须改用 {@link peerPathKind}。
 */
export function peerPath(peer: Pick<PeerInfo, 'pathTier' | 'direct' | 'nextHop'>): PeerPathTier {
  if (peer.pathTier === 'relay' || peer.pathTier === 'peer-relay') return peer.pathTier;
  if (peer.pathTier === 'direct' || peer.direct) return 'direct';
  // 后端**明确**报 unknown（对端不可达 / 跨网段）时，绝不能用 nextHop 兜底成「中继」：
  // 那只是陈旧转发表里的下一跳，不是真实路径。掉线对端显示成中继会直接误导用户。
  if (peer.pathTier === 'unknown') return 'unknown';
  // 仅当后端没有给 pathTier（老版本）时，才用 nextHop 做兼容兜底。
  if (peer.nextHop) return 'relay';
  return 'unknown';
}

/**
 * 对端的有效路径判定（**直连 / 中继计数的唯一口径**）。
 *
 * 先判 `subnetMismatch`：跨网段对端一律返回 `unknown` + `l3Reachable=false`，
 * 既不计入直连，也不计入中继（后端对它报 `pathTier="unknown"`，
 * 任何「直连」或「中继」的解读都是编造）。
 */
export function peerPathKind(
  peer: Pick<PeerInfo, 'pathTier' | 'direct' | 'nextHop' | 'subnetMismatch'>,
): PeerPathKind {
  if (peer.subnetMismatch) return { tier: 'unknown', l3Reachable: false };
  return { tier: peerPath(peer), l3Reachable: true };
}

/** 是否经中继转发（跨网段对端不算中继：它的档位不可信）。 */
export function isRelayed(peer: PeerInfo) {
  const { tier } = peerPathKind(peer);
  return tier === 'relay' || tier === 'peer-relay';
}

const OS_LABELS: Record<string, string> = {
  windows: 'Windows',
  linux: 'Linux',
  macos: 'macOS',
  android: 'Android',
  ios: 'iOS',
  other: '其它系统',
  unknown: '系统未知',
};

/**
 * 设备系统标签（设备列表里设备名下方显示的那一行）。
 *
 * 数据源：本机由后端填 `os-arch`（如 `windows-x86_64`）；远端由其签名描述符的
 * 操作系统能力位得出（仅系统名）；老节点未宣告时显示「系统未知」而不是节点 ID。
 */
export function peerOsLabel(peer: Pick<PeerInfo, 'osArch'>): string {
  const isEn = readAppliedLocale() === 'en-US';
  const raw = (peer.osArch ?? '').trim();
  if (!raw || raw === 'unknown') return isEn ? 'Unknown OS' : OS_LABELS.unknown;
  const [osToken, arch] = raw.split('-');
  const lower = osToken.toLowerCase();
  const label =
    lower === 'other'
      ? isEn
        ? 'Other OS'
        : OS_LABELS.other
      : lower === 'unknown'
        ? isEn
          ? 'Unknown OS'
          : OS_LABELS.unknown
        : OS_LABELS[lower] ?? osToken;
  return arch ? `${label} · ${arch}` : label;
}

/**
 * 设备展示名：优先描述符宣告的 alias，其次真实主机名；`node-<id8>` 与旧版
 * 「网络名·node_id」占位串不再直接展示，改为调用方给的兜底文案。
 */
export function peerDisplayName(
  peer: { alias?: string | null; hostname?: string | null; nodeId?: string },
  fallback?: string,
): string {
  const defaultFallback = fallback ?? (readAppliedLocale() === 'en-US' ? 'Unnamed device' : '未命名设备');
  const alias = peer.alias?.trim();
  if (alias) return alias;
  const hostname = peer.hostname?.trim();
  if (
    hostname &&
    hostname !== 'unknown' &&
    !/^node-[0-9a-f]{6,}$/i.test(hostname) &&
    !/^[^·]+·[0-9a-f]{8}$/i.test(hostname)
  ) {
    return hostname;
  }
  return defaultFallback;
}
