import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from 'react';
import { fetchNodeRuntime, setNodeRuntime } from '../api/client';
import { bumpRefreshVersion } from '../api/fallback';
import type { NodeRuntimeAction, NodeRuntimeStatus } from '../api/types';
import { useApi } from './useApi';
import { useCapabilities } from './useCapabilities';

const RESTART_POLL_MS = 2000;

function useRuntimeController(canWrite: boolean) {
  const revision = useRef(0);
  const inFlight = useRef(false);
  const wasRestarting = useRef(false);
  const [actionResult, setActionResult] = useState<NodeRuntimeStatus | null>(null);
  const [pending, setPending] = useState<NodeRuntimeAction | null>(null);
  const query = useApi(async () => {
    const requestedRevision = revision.current;
    return { status: await fetchNodeRuntime(), revision: requestedRevision };
  });
  const runtime = query.data?.revision === revision.current ? query.data.status : actionResult;
  const restarting = runtime?.state === 'restarting';

  useEffect(() => {
    if (!restarting || query.loading || query.refreshing) return;
    const timer = window.setTimeout(query.reload, RESTART_POLL_MS);
    return () => window.clearTimeout(timer);
  }, [restarting, query.loading, query.refreshing, query.data, query.errorObject, query.reload]);

  useEffect(() => {
    if (restarting) wasRestarting.current = true;
    else if (runtime && !query.error && wasRestarting.current) {
      wasRestarting.current = false;
      bumpRefreshVersion();
    }
  }, [restarting, runtime, query.error]);

  function canAct(action: NodeRuntimeAction): boolean {
    if (!canWrite || !runtime || restarting || pending || query.refreshing || query.error) return false;
    if (action === 'restart') return runtime.supportsRestart;
    return action === 'start' ? !runtime.enabled : runtime.enabled;
  }

  async function run(action: NodeRuntimeAction): Promise<boolean> {
    if (inFlight.current || !canAct(action)) return false;
    inFlight.current = true;
    revision.current += 1;
    setActionResult(runtime);
    setPending(action);
    try {
      const next = await setNodeRuntime(action);
      setActionResult(next);
      if (action !== 'restart' && next.state === 'restarting') {
        throw new Error('节点正在重启，未确认本次启停操作。');
      }
      const expectedState = action === 'start' ? 'running' : action === 'stop' ? 'paused' : 'restarting';
      if (next.state !== expectedState) throw new Error('控制面返回的状态未确认本次操作。');
      // 启停是必须跨窗口同步的写操作：广播后另一个窗口（快速面板 ↔ 完整控制台）
      // 立刻重新拉取，而不是各等各的轮询（窗口被遮挡时轮询还会被门禁停掉）。
      bumpRefreshVersion();
      return true;
    } catch (err) {
      setActionResult((current) => current?.state === 'restarting' ? current : null);
      throw err;
    } finally {
      revision.current += 1;
      inFlight.current = false;
      setPending(null);
      query.reload();
    }
  }

  return { runtime, pending, query, canAct, run };
}

const RuntimeContext = createContext<ReturnType<typeof useRuntimeController> | null>(null);

export function NodeRuntimeProvider({ children }: { children: ReactNode }) {
  const caps = useCapabilities();
  const runtime = useRuntimeController(caps.canWrite('node.start_stop'));
  return <RuntimeContext.Provider value={runtime}>{children}</RuntimeContext.Provider>;
}

export function useNodeRuntime() {
  const runtime = useContext(RuntimeContext);
  if (!runtime) throw new Error('缺少节点运行状态上下文');
  return runtime;
}
