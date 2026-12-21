/**
 * `useCapabilities` —— 能力状态上下文。
 *
 * 整个控制台只请求一次 `/api/v1/capabilities`，各视图通过 context 读取，
 * 避免每个页面重复拉取、出现状态不一致。
 *
 * 纪律：写操作只有在控制面明确返回 `writable: true` 时才允许；
 * 控制面不可达时 UI 仍展示只读骨架，但 `canWrite` 始终为 false。
 */

import {
  createContext,
  useCallback,
  useContext,
  useMemo,
  type ReactNode,
} from 'react';
import {
  capabilityOf,
  fallbackCapabilities,
  filterCapabilities,
  summarizeCapabilities,
} from '../api/capabilities';
import { fetchCapabilities } from '../api/client';
import type {
  CapabilitiesResponse,
  CapabilityFeature,
  CapabilityStatus,
  CapabilitySurface,
} from '../api/types';
import { useApi } from './useApi';
import { BackendConnection, useBackendProbe } from './useBackendStatus';

/** Context 暴露的只读能力视图。 */
export interface CapabilitiesContextValue {
  /** 控制面返回的能力快照；未加载 / 失败时为 `null`（页面仍可使用 fallback 展示）。 */
  data: CapabilitiesResponse | null;
  /** 是否正在首次加载。 */
  loading: boolean;
  /** 加载错误；有错误时写操作一律禁用。 */
  error: string | null;
  /** 手动重试。 */
  reload: () => void;
  /** 读取能力；未宣告时返回保守的 `verify` 占位。 */
  get: (id: string) => CapabilityFeature;
  /** 是否允许写操作（必须由控制面明确授权）。 */
  canWrite: (id: string) => boolean;
  /** 按状态统计。 */
  summary: Record<CapabilityStatus, number>;
  /** 当前界面。 */
  surface: CapabilitySurface;
}

const CapabilitiesContext = createContext<CapabilitiesContextValue | null>(null);

/** 包裹应用，按当前界面加载一次能力目录。 */
export function CapabilitiesProvider({
  children,
  surface,
}: {
  children: ReactNode;
  surface: CapabilitySurface;
}) {
  const backend = useBackendProbe();
  const query = useApi(async () => ({ snapshot: await fetchCapabilities(surface), generation: backend.generation }), [surface, backend.generation]);
  const snapshot = query.data?.generation === backend.generation && backend.online && !query.error
    ? query.data.snapshot
    : null;

  /** 服务端未按 surface 过滤时，前端再做一次防御性过滤。 */
  const data = useMemo(() => {
    if (snapshot) return filterCapabilities(snapshot, surface);
    return fallbackCapabilities(surface);
  }, [snapshot, surface]);

  const get = useCallback((id: string) => capabilityOf(data, id), [data]);

  /**
   * 是否允许写操作（必须由控制面明确授权）。
   *
   * ⚠️ **后台刷新能力目录不收回写权限**。
   *
   * 能力目录是一份「快照」，刷新期间上一份快照仍然是控制面最后一次明确表态的事实；
   * 若每次刷新都把写权限打成 `false`，控制台就会出现一段**短暂只读**窗口：
   * 配置编辑页会在那一瞬禁用输入框并**静默丢弃用户刚敲下的字符**
   * （不报错、不提示），写按钮也会无端地闪烁一下。
   *
   * 真正该收回写权限的只有两种情况，二者都不由「正在刷新」决定：
   * 1. 控制面不可达 / 未返回能力目录（`snapshot === null`）；
   * 2. 新快照里该能力不再可写（`writable !== true`）。
   */
  const canWrite = useCallback(
    (id: string) => snapshot !== null && data.features[id]?.writable === true,
    [data, snapshot],
  );

  const summary = useMemo(() => summarizeCapabilities(data), [data]);

  const value = useMemo<CapabilitiesContextValue>(
    () => ({
      data: snapshot,
      loading: query.loading,
      error: query.error,
      reload: query.reload,
      get,
      canWrite,
      summary,
      surface,
    }),
    [snapshot, query.loading, query.error, query.reload, get, canWrite, summary, surface],
  );

  return <BackendConnection.Provider value={backend}>
    <CapabilitiesContext.Provider value={value}>{children}</CapabilitiesContext.Provider>
  </BackendConnection.Provider>;
}

/** 读取能力上下文；必须在 `CapabilitiesProvider` 内使用。 */
export function useCapabilities(): CapabilitiesContextValue {
  const ctx = useContext(CapabilitiesContext);
  if (!ctx) {
    throw new Error('useCapabilities 必须在 CapabilitiesProvider 内使用');
  }
  return ctx;
}
