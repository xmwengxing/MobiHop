/**
 * `useApi` —— 通用 REST 数据获取 hook。
 *
 * 职责：
 * 1. 封装加载 / 成功 / 错误三态；
 * 2. 提供 `reload()` 手动刷新；
 * 3. 组件卸载后丢弃过期的异步结果，避免竞态导致的 setState 警告；
 * 4. 暴露**数据新鲜度**（`lastUpdatedAt` / `ageMs` / `stale`），
 *    让界面能如实告诉用户「这份数据是什么时候的、是不是已经过期」。
 */

import { useCallback, useEffect, useRef, useState } from 'react';
import { ApiError } from '../api/client';
import { subscribeRefresh } from '../api/fallback';
import { isNodeRestarting } from '../api/nodeRestart';

/**
 * 默认过期阈值：距上次成功加载超过该时长即视为「已过期」。
 *
 * 取 30 秒：轮询型接口（对端列表，5 秒一次）正常情况下远小于该值；
 * 而一次性接口在后端不可达时会持续变旧，界面必须把这种「陈旧」显式说出来，
 * 而不是让用户以为看到的仍是当前状态。
 */
export const STALE_AFTER_MS = 30_000;

/** `useApi` 返回值。 */
export interface UseApiResult<T> {
  /** 当前数据（未加载完成时为 `null`）。 */
  data: T | null;
  /** 是否正在首次加载。 */
  loading: boolean;
  /** 是否正在后台刷新（已有数据时的加载）。 */
  refreshing: boolean;
  /** 错误信息（失败时）。 */
  error: string | null;
  /** 原始错误对象（用于判断 HTTP 状态码等结构化信息）。 */
  errorObject: unknown;
  /** 手动重新拉取。 */
  reload: () => void;
  /** 最近一次**成功**加载的时刻（epoch 毫秒）；从未成功过为 `null`。 */
  lastUpdatedAt: number | null;
  /**
   * 距上次成功加载过去了多久（毫秒）；从未成功过为 `null`。
   *
   * ⚠️ 只有开启 `options.freshness` 的调用方才**随秒级时钟滚动**；
   * 未开启时它在每次成功加载时结算一次（用于「是否已过期」的判断）。
   */
  ageMs: number | null;
  /** 数据是否已过期（超过 `staleAfterMs` 未成功刷新）。 */
  stale: boolean;
}

/** `useApi` 的可选配置。 */
export interface UseApiOptions {
  /** 过期阈值（毫秒）；缺省用 {@link STALE_AFTER_MS}。 */
  staleAfterMs?: number;
  /**
   * 是否开启**秒级时钟**（让 `ageMs` / `stale` 随时间滚动）。
   *
   * 缺省关闭：时钟会让**使用本 hook 的组件每秒重渲染一次**，
   * 而绝大多数页面并不展示新鲜度 —— 无谓的重渲染会挤占主线程，
   * 放大别处的时序敏感问题（例如配置编辑页在能力目录刷新瞬间禁用输入）。
   *
   * ⚠️ 界面上的「更新于 N 秒前 / 已过期」由展示组件自己计时（`DataFreshness`），
   * **不需要**打开本开关；只有需要在组件里读「实时秒数」时才打开。
   */
  freshness?: boolean;
}

/**
 * 执行一次异步请求并维护加载状态。
 *
 * @param fetcher 异步请求函数（通常直接传 `api/client.ts` 中的函数）
 * @param deps 依赖数组，变化时自动重新请求
 * @param options 可选配置（过期阈值 / 是否开启秒级时钟）
 */
export function useApi<T>(
  fetcher: () => Promise<T>,
  deps: unknown[] = [],
  options: UseApiOptions = {},
): UseApiResult<T> {
  const staleAfterMs = options.staleAfterMs ?? STALE_AFTER_MS;
  const freshness = options.freshness ?? false;
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [errorObject, setErrorObject] = useState<unknown>(null);
  const [tick, setTick] = useState(0);
  /** 最近一次成功加载的时刻。 */
  const [lastUpdatedAt, setLastUpdatedAt] = useState<number | null>(null);
  /** 当前时刻（成功加载时结算；开启 `freshness` 时按秒滚动）。 */
  const [now, setNow] = useState(() => Date.now());

  /** 是否已挂载，用于丢弃过期响应。 */
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  /** 把 `fetcher` 保存到 ref，避免因函数身份变化触发重复请求。 */
  const fetcherRef = useRef(fetcher);
  fetcherRef.current = fetcher;

  useEffect(() => {
    let cancelled = false;
    setLoading((prev) => prev || data === null);
    setRefreshing(data !== null);

    fetcherRef
      .current()
      .then((result) => {
        if (cancelled || !mounted.current) return;
        setData(result);
        setError(null);
        setErrorObject(null);
        setLoading(false);
        setRefreshing(false);
        setLastUpdatedAt(Date.now());
        setNow(Date.now());
      })
      .catch((err: unknown) => {
        if (cancelled || !mounted.current) return;
        // 节点重启窗口里控制面短暂不可达是预期现象：保留上一次数据，
        // 不把这次失败写成卡片错误；重启页面由重启加载态接管。
        if (isNodeRestarting()) {
          setError(null);
          setErrorObject(null);
          setLoading(false);
          setRefreshing(false);
          return;
        }
        const message =
          err instanceof ApiError
            ? err.message
            : err instanceof Error
              ? err.message
              : String(err);
        setError(message);
        setErrorObject(err);
        setLoading(false);
        setRefreshing(false);
      });

    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, tick]);

  const reload = useCallback(() => setTick((t) => t + 1), []);

  /**
   * 订阅全局刷新信号。
   *
   * 用户点击顶栏「重新连接」时会广播该信号，使所有视图立即重新拉取数据
   * （例如从演示模式切回真实 `mhopd`）。
   */
  useEffect(() => subscribeRefresh(() => setTick((t) => t + 1)), []);

  /**
   * 秒级心跳：**只有打开了 `freshness` 且已经有数据**时才启动。
   *
   * 没有数据时界面本来就在显示加载 / 错误态，不需要滚动的秒数；
   * 没有打开 `freshness` 的调用方不展示新鲜度，也不该为此每秒重渲染。
   */
  const hasData = data !== null;
  useEffect(() => {
    if (!hasData || !freshness) return;
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [hasData, freshness]);

  const ageMs = lastUpdatedAt == null ? null : Math.max(0, now - lastUpdatedAt);
  const stale = ageMs != null && ageMs > staleAfterMs;

  return { data, loading, refreshing, error, errorObject, reload, lastUpdatedAt, ageMs, stale };
}
