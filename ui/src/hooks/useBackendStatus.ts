import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { apiUrl, getToken, isMockEnabled } from '../api/config';
import { bumpRefreshVersion } from '../api/fallback';
import { isNodeRestarting } from '../api/nodeRestart';
import { useNodeRestarting } from './useNodeRestarting';

type Connection = 'checking' | 'online' | 'unauthorized' | 'offline';

export interface BackendStatus {
  connection: Connection;
  online: boolean;
  checked: boolean;
  error: string | null;
  generation: number;
  retry: () => void;
  /** 是否处于节点重启窗口（控制面短暂退出，不代表故障）。 */
  restarting: boolean;
}

export const BackendConnection = createContext<BackendStatus | null>(null);

export function useBackendStatus() {
  const status = useContext(BackendConnection);
  if (!status) throw new Error('缺少控制面状态上下文');
  return status;
}

export function useBackendProbe(): BackendStatus {
  const mock = isMockEnabled();
  const restarting = useNodeRestarting();
  const [connection, setConnection] = useState<Connection>(mock ? 'online' : 'checking');
  const [error, setError] = useState<string | null>(null);
  const [generation, setGeneration] = useState(0);
  const [probeVersion, setProbeVersion] = useState(0);
  const wasOnline = useRef(mock);

  useEffect(() => {
    if (mock) return;
    let active: AbortController | null = null;
    let disposed = false;

    async function probe() {
      if (active) return;
      const request = new AbortController();
      active = request;
      const timeout = window.setTimeout(() => request.abort(), 3000);
      const token = getToken();
      let denied = false;
      try {
        const response = await fetch(apiUrl('/api/v1/health'), {
          headers: token ? { Accept: 'application/json', Authorization: `Bearer ${token}` } : { Accept: 'application/json' },
          cache: 'no-store',
          signal: request.signal,
        });
        denied = response.status === 401 || response.status === 403;
        if (!response.ok) throw new Error(`控制面返回 HTTP ${response.status}`);
        const health = await response.json();
        if (health?.ok !== true || health.api !== 'mhop-rpc/1') throw new Error('此地址未返回 MobiHop 控制面状态');
        if (disposed || token !== getToken()) return;
        if (!wasOnline.current) {
          wasOnline.current = true;
          setGeneration((current) => current + 1);
          bumpRefreshVersion();
        }
        setConnection('online');
        setError(null);
      } catch (cause) {
        if (disposed || token !== getToken()) return;
        // 重启窗口内控制面短暂不可达：保持原状态，不弹「控制面未连接」告警。
        if (isNodeRestarting()) return;
        wasOnline.current = false;
        setConnection(denied ? 'unauthorized' : 'offline');
        setError(request.signal.aborted ? '控制面 3 秒内没有响应' : cause instanceof Error ? cause.message : String(cause));
      } finally {
        window.clearTimeout(timeout);
        active = null;
      }
    }

    void probe();
    const timer = window.setInterval(probe, 5000);
    return () => {
      disposed = true;
      active?.abort();
      window.clearInterval(timer);
    };
  }, [mock, probeVersion, restarting]);

  const retry = useCallback(() => {
    if (mock) return;
    wasOnline.current = false;
    setConnection('checking');
    setProbeVersion((current) => current + 1);
  }, [mock]);

  return {
    connection,
    online: connection === 'online' || (restarting && connection !== 'unauthorized'),
    checked: connection !== 'checking',
    error,
    generation,
    retry,
    restarting,
  };
}
