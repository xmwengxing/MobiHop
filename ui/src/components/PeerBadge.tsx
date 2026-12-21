/**
 * `PeerBadge` —— 节点连通状态徽章。
 *
 * 职责：区分「直连（cyan）」与「经中继（violet）」，并展示在线/离线状态。
 * 数据来源：`PeerInfo.direct` 与 `PeerInfo.up`。
 */

import { AlertTriangle, Radio, Route, WifiOff } from 'lucide-react';
import { useI18n } from '../i18n';
import { tPg } from '../i18n/pluginsGui.ts';

interface PeerBadgeProps {
  /** 是否直连。 */
  direct: boolean;
  /** 是否在线。 */
  up: boolean;
  /** 经中继时的中继节点 ID（Rust 侧可能为 `null`）。 */
  nextHop?: string | null;
  pathTier?: string | null;
  /** 紧凑模式（仅图标 + 短标签）。 */
  compact?: boolean;
  /**
   * 是否为本机节点。
   *
   * Rust 侧 `direct = next_hop == Some(node_id)`；本机节点 `next_hop` 为 `None`，
   * 因此 `direct` 也是 `false` —— 若不区分，会把本机误标成「经中继」。
   */
  isLocal?: boolean;
  /** 对端虚拟 IPv4 与本机 TUN 网段不一致（L2 已通但 L3 不可达）。 */
  subnetMismatch?: boolean;
  /** 直连模式标签（UDP/UDP6/TCP/TCP6/WSS…，旧后端/经中继时缺省）。 */
  directMode?: string | null;
}

export function PeerBadge({ direct, up, nextHop, pathTier, compact = false, isLocal = false, subnetMismatch = false, directMode }: PeerBadgeProps) {
  const { locale } = useI18n();
  if (!up) {
    return (
      <span
        className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800/70 px-2 py-0.5 text-xs font-medium text-slate-400"
        title={tPg('pg.peer.offlineTitle', undefined, locale)}
      >
        <WifiOff aria-hidden="true" className="h-3.5 w-3.5" />
        {!compact ? tPg('pg.peer.offline', undefined, locale) : null}
      </span>
    );
  }

  if (isLocal) {
    return (
      <span
        className="inline-flex items-center gap-1 rounded-md border border-fuchsia-500/40 bg-fuchsia-500/10 px-2 py-0.5 text-xs font-medium text-fuchsia-300"
        title={tPg('pg.peer.localTitle', undefined, locale)}
      >
        <Radio aria-hidden="true" className="h-3.5 w-3.5" />
        {!compact ? tPg('pg.peer.local', undefined, locale) : null}
      </span>
    );
  }

  if (subnetMismatch) {
    return (
      <span
        className="inline-flex items-center gap-1 rounded-md border border-amber-500/50 bg-amber-500/15 px-2 py-0.5 text-xs font-medium text-amber-200"
        title={tPg('pg.peer.mismatchTitle', undefined, locale)}
      >
        <AlertTriangle aria-hidden="true" className="h-3.5 w-3.5" />
        {!compact ? tPg('pg.peer.mismatch', undefined, locale) : null}
      </span>
    );
  }

  if (direct) {
    return (
      <span
        className="inline-flex items-center gap-1 rounded-md border border-cyan-500/40 bg-cyan-500/10 px-2 py-0.5 text-xs font-medium text-cyan-300"
        title={
          directMode
            ? tPg('pg.peer.directModeTitle', { mode: directMode }, locale)
            : tPg('pg.peer.directTitle', undefined, locale)
        }
      >
        <Radio aria-hidden="true" className="h-3.5 w-3.5" />
        {compact
          ? (directMode ?? null)
          : directMode
            ? locale === 'zh-CN'
              ? `直连 · ${directMode}`
              : tPg('pg.peer.directMode', { mode: directMode }, locale)
            : tPg('pg.peer.direct', undefined, locale)}
      </span>
    );
  }

  if (!nextHop && pathTier !== 'relay' && pathTier !== 'peer-relay') {
    return <span className="text-xs text-slate-400">{tPg('pg.peer.pending', undefined, locale)}</span>;
  }
  return (
    <span
      className="inline-flex items-center gap-1 rounded-md border border-violet-500/40 bg-violet-500/10 px-2 py-0.5 text-xs font-medium text-violet-300"
      title={
        nextHop
          ? tPg('pg.peer.relayHopTitle', { hop: nextHop }, locale)
          : tPg('pg.peer.relayTitle', undefined, locale)
      }
    >
      <Route aria-hidden="true" className="h-3.5 w-3.5" />
      {!compact ? (pathTier === 'peer-relay' ? tPg('pg.peer.peerRelay', undefined, locale) : tPg('pg.peer.relay', undefined, locale)) : null}
      {nextHop && !compact ? <span className="font-mono text-[10px] opacity-80">{nextHop}</span> : null}
    </span>
  );
}
