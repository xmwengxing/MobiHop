import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from 'react';
import { fetchNodeRuntime, setNodeRuntime } from '../api/client';
import { bumpRefreshVersion } from '../api/fallback';
import { clearNodeRestarting, getNodeRestartSince, markNodeRestarting } from '../api/nodeRestart';
import type { NodeRuntimeAction, NodeRuntimeStatus } from '../api/types';
import { useApi } from './useApi';
import { useCapabilities } from './useCapabilities';
import { useNodeRestarting } from './useNodeRestarting';

const RESTART_POLL_MS = 2000;
/** 重启受理后至少等这么久才允许用一次成功查询清除旗标（避开退出前的旧快照）。 */
const RESTART_SETTLE_MS = 500;

function useRuntimeController(canWrite: boolean) {
  const revision = useRef(0);
  const inFlight = useRef(false);
  const wasRestarting = useRef(false);
  const [actionResult, setActionResult] = useState<NodeRuntimeStatus | null>(null);
  const [pending, setPending] = useState<NodeRuntimeAction | null>(null);
  const nodeRestarting = useNodeRestarting();
  const query = useApi(async () => {
    const requestedRevision = revision.current;
    const startedAt = Date.now();
    return { status: await fetchNodeRuntime(), revision: requestedRevision, startedAt };
  });
  const runtime = query.data?.revision === revision.current ? query.data.status : actionResult;
  // 只有查询成功返回的 restarting 才当作服务端事实；查询失败时 actionResult
  // 可能是重启前留下的旧快照，不能让它永久压住真实的离线错误。
  const serverRestarting = runtime?.state === 'restarting' && !query.error;
  const restarting = pending === 'restart' || nodeRestarting || serverRestarting;

  useEffect(() => {
    if (serverRestarting) markNodeRestarting();
  }, [serverRestarting]);

  useEffect(() => {
    if (!nodeRestarting || pending !== null) return;
    // 只认「重启受理之后发起、且确实成功」的运行时查询：旧快照（可能仍写着
    // 重启前的 running）不能把旗标撤掉，否则会出现刚显示加载又弹错误的闪回。
    const since = getNodeRestartSince();
    if (since <= 0 || query.error || !query.data) return;
    if (query.data.revision !== revision.current) return;
    if (query.data.status.state === 'restarting') return;
    if (query.data.startedAt < since + RESTART_SETTLE_MS) return;
    clearNodeRestarting();
  }, [nodeRestarting, pending, query.data, query.error]);

  useEffect(() => {
    if (!restarting || pending !== null || query.loading || query.refreshing) return;
    const timer = window.setTimeout(query.reload, RESTART_POLL_MS);
    return () => window.clearTimeout(timer);
  }, [restarting, pending, query.loading, query.refreshing, query.data, query.errorObject, query.reload]);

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

  return { runtime, pending, query, canAct, run, restarting };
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
