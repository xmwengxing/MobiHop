/**
 * 节点重启窗口状态（跨页面 / 跨窗口共享）。
 *
 * 重启节点时控制面会短暂退出再拉起（通常几秒）。在这段时间里所有 REST 请求
 * 都会失败；如果不加区分，界面会把「重启中的正常断线」误报成控制面无法连接、
 * 卡片加载失败、审批列表读取失败。这里记录一个带过期时间的「重启中」标记：
 *
 * - 发起重启（`setNodeRuntime('restart')`）时写入，成功后由运行时状态确认清除；
 * - 其它窗口通过 `BroadcastChannel` / `localStorage` 同步，快速面板与完整控制台
 *   不会出现「一边显示重启加载、一边显示连接失败」；
 * - `RESTART_TRACK_MS` 后自动过期，重启失败或节点真挂了会回到真实的离线错误，
 *   不会永远停在假加载态。
 */

/** 标记跨窗口同步的存储键。 */
export const RESTART_STORAGE_KEY = 'mhop.node.restarting';
/** 跨窗口广播频道。 */
export const RESTART_CHANNEL = 'mhop.node.restart';
/** 重启标记最长有效期（毫秒）；超时后回到真实错误态。 */
export const RESTART_TRACK_MS = 120_000;

type Listener = () => void;

const listeners = new Set<Listener>();
let activeSince = readStored();
let expiryTimer: ReturnType<typeof setTimeout> | null = null;
let bridge: BroadcastChannel | null | undefined;
let storageBound = false;

function nowMs(): number {
  return Date.now();
}

function live(ts: number): boolean {
  return Number.isFinite(ts) && ts > 0 && nowMs() - ts < RESTART_TRACK_MS;
}

function readStored(): number {
  if (typeof localStorage === 'undefined') return 0;
  try {
    const raw = localStorage.getItem(RESTART_STORAGE_KEY);
    const ts = raw ? Number(raw) : 0;
    return live(ts) ? ts : 0;
  } catch {
    return 0;
  }
}

function writeStored(ts: number): void {
  if (typeof localStorage === 'undefined') return;
  try {
    if (ts > 0) localStorage.setItem(RESTART_STORAGE_KEY, String(ts));
    else localStorage.removeItem(RESTART_STORAGE_KEY);
  } catch {
    /* 隐私模式 / 配额用尽：仅保留本窗口内存状态 */
  }
}

function notify(): void {
  for (const listener of [...listeners]) {
    try {
      listener();
    } catch (err) {
      console.error('[mhop] 重启状态监听器异常', err);
    }
  }
}

function scheduleExpiry(): void {
  if (expiryTimer !== null) {
    clearTimeout(expiryTimer);
    expiryTimer = null;
  }
  if (activeSince <= 0) return;
  const remaining = Math.max(0, RESTART_TRACK_MS - (nowMs() - activeSince));
  const timer = setTimeout(() => {
    expiryTimer = null;
    if (activeSince > 0 && !live(activeSince)) {
      activeSince = 0;
      writeStored(0);
      notify();
    }
  }, remaining + 50) as unknown as { unref?: () => void };
  // Node 单测环境里不要让定时器拖住进程退出。
  timer.unref?.();
  expiryTimer = timer as unknown as ReturnType<typeof setTimeout>;
}

function ensureBridge(): BroadcastChannel | null {
  if (typeof window === 'undefined') return null;
  if (!storageBound && typeof globalThis.addEventListener === 'function') {
    storageBound = true;
    globalThis.addEventListener('storage', (event: StorageEvent) => {
      if (event.key !== RESTART_STORAGE_KEY) return;
      adopt(event.newValue ? Number(event.newValue) : 0);
    });
  }
  if (bridge !== undefined) return bridge;
  bridge = null;
  if (typeof BroadcastChannel === 'undefined') return null;
  try {
    const channel = new BroadcastChannel(RESTART_CHANNEL);
    channel.onmessage = (event: MessageEvent) => {
      const data = event.data as { ts?: unknown } | null;
      adopt(typeof data?.ts === 'number' ? data.ts : 0);
    };
    bridge = channel;
  } catch {
    bridge = null;
  }
  return bridge;
}

/** 接收其它窗口的变更（不再回播，避免广播回环）。 */
function adopt(raw: number): void {
  const next = live(raw) ? raw : 0;
  if (next === activeSince) return;
  activeSince = next;
  scheduleExpiry();
  notify();
}

function apply(ts: number, propagate: boolean): void {
  const next = live(ts) ? ts : 0;
  if (next === activeSince) {
    if (next > 0) scheduleExpiry();
    return;
  }
  activeSince = next;
  scheduleExpiry();
  if (propagate && typeof window !== 'undefined') {
    writeStored(next);
    try {
      ensureBridge()?.postMessage({ ts: next });
    } catch {
      /* 通道已关闭：忽略，storage 事件兜底仍会送达 */
    }
  }
  notify();
}

/** 标记节点进入重启过程（可重复调用，刷新起始时间）。 */
export function markNodeRestarting(): void {
  apply(nowMs(), true);
}

/** 清除重启标记（控制面确认恢复或操作被拒绝）。 */
export function clearNodeRestarting(): void {
  apply(0, true);
}

/** 当前是否处于节点重启窗口。 */
export function isNodeRestarting(): boolean {
  if (activeSince > 0 && !live(activeSince)) {
    activeSince = 0;
    return false;
  }
  return activeSince > 0;
}

/** 重启窗口的起始时间戳（毫秒）；未在重启时为 0。 */
export function getNodeRestartSince(): number {
  return isNodeRestarting() ? activeSince : 0;
}

/** 订阅重启状态变化，返回取消订阅函数。 */
export function subscribeNodeRestart(listener: Listener): () => void {
  listeners.add(listener);
  ensureBridge();
  if (activeSince > 0) scheduleExpiry();
  return () => {
    listeners.delete(listener);
  };
}

/** 仅供单测重置模块状态。 */
export function resetNodeRestartForTests(): void {
  if (expiryTimer !== null) {
    clearTimeout(expiryTimer);
    expiryTimer = null;
  }
  activeSince = 0;
  writeStored(0);
}