/**
 * `usePeersOverview` —— 拉取节点列表并识别本机节点。
 *
 * WebUI / GUI 的多个页面都需要“本机 + 对端”的只读摘要；集中在这里，
 * 识别规则与拓扑视图保持一致，避免每个页面各写一份。
 */

import { useEffect, useMemo, useRef } from 'react';
import { fetchPeers } from '../api/client';
import type { PeerInfo } from '../api/types';
import { useApi } from './useApi';
import { useVisibilityRefresh } from './useVisibilityRefresh';

const LOCAL_NODE_KEY = 'mhop.nodeId';

function readCachedNodeId(): string {
  try {
    return localStorage.getItem(LOCAL_NODE_KEY) ?? '';
  } catch {
    return '';
  }
}

export interface PeersOverview {
  query: ReturnType<typeof useApi<{ peers: PeerInfo[] }>>;
  peers: PeerInfo[];
  localPeer: PeerInfo | null;
  peersUp: number;
}

/** 读取节点列表并推导本机节点。 */
export function usePeersOverview(localId?: string, refresh = false): PeersOverview {
  const query = useApi<{ peers: PeerInfo[] }>(() => fetchPeers());
  const { reload } = query;
  // 上一轮拉取未完成时不叠发：控制面慢/卡死时每 5s 再发一份只会把请求队列越堆越长。
  const busyRef = useRef(false);
  useEffect(() => {
    busyRef.current = query.loading || query.refreshing;
  }, [query.loading, query.refreshing]);
  useEffect(() => {
    if (!refresh) return;
    const timer = window.setInterval(() => { if (!document.hidden && !busyRef.current) reload(); }, 5000);
    return () => window.clearInterval(timer);
  }, [refresh, reload]);

  // 轮询在页面隐藏时停摆（省流量），因此回到可见时必须立刻补拉一次，
  // 否则切回窗口看到的仍是隐藏期间的旧快照。
  useVisibilityRefresh(reload, refresh);

  const peers = useMemo(() => query.data?.peers ?? [], [query.data]);

  const localPeer = useMemo(() => {
    if (localId) return peers.find((peer) => peer.nodeId === localId) ?? null;
    if (peers.length === 0) return null;
    const cached = readCachedNodeId();
    return (
      peers.find((p) => p.hostname.includes('·')) ??
      peers.find((p) => cached && p.nodeId === cached) ??
      peers.find((p) => p.osArch && p.osArch !== 'unknown' && !p.nextHop) ??
      null
    );
  }, [peers, localId]);

  const peersUp = useMemo(() => peers.filter((p) => p.up).length, [peers]);

  return { query, peers, localPeer, peersUp };
}
