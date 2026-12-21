/**
 * 实时同步总线 —— 「该重新拉数据了」的本地信号 + 跨窗口广播。
 *
 * 背景：桌面端 `/gui`（快速面板）与 `/`（完整控制台）是**两个独立窗口**（不是同一
 * 页面的两个标签），各自持有一份数据快照。在快速面板点「停止节点」后，完整控制台的
 * 「网络管理」仍然显示「运行中」——两个窗口之间没有任何通道，完整控制台只能等自己
 * 的下一次轮询；而轮询又带 `document.hidden` 门禁，窗口被遮挡 / 最小化时干脆不跑。
 *
 * 这里把「该重新拉数据了」这件事广播出去（`BroadcastChannel`，频道 `mhop.refresh`）：
 * 任何窗口在**写操作完成**或**用户手动刷新**后广播，其它窗口立即重新拉取自己的数据。
 *
 * 降级顺序：
 * 1. `BroadcastChannel` —— 同源跨窗口（浏览器标签页、Tauri 的两个独立窗口）；
 * 2. `localStorage` 的 `storage` 事件 —— `BroadcastChannel` 不可用或跨 WebView 不通时；
 * 3. 都不可用时退化为「只有本窗口生效」，不影响任何功能（只是回到旧的滞后表现）。
 *
 * 去重：两条通道可能同时送达同一次广播，用一次性 token 判定，保证只触发一次刷新。
 */

/** 刷新来源（只用于区分来源，当前不改变行为）。 */
export type RefreshReason = 'manual' | 'mutation' | 'remote';

/** 跨窗口广播频道名。 */
export const REFRESH_CHANNEL = 'mhop.refresh';

/** `localStorage` 兜底通道的键名。 */
export const REFRESH_STORAGE_KEY = 'mhop.refresh.signal';

/** 本地刷新监听者。 */
const listeners = new Set<(reason: RefreshReason) => void>();

/** 广播通道：`undefined` = 还没试过，`null` = 当前环境不可用。 */
let channel: BroadcastChannel | null | undefined;

/** `storage` 兜底监听是否已挂上（只挂一次）。 */
let storageBound = false;

/** 已处理过的广播 token（两条通道去重）。 */
const seenTokens = new Set<string>();

/** 广播 token 计数器（同毫秒内也不会重复）。 */
let tokenSeq = 0;

/**
 * 远端刷新的合并窗口（毫秒）。
 *
 * 一次用户动作常会连着写好几处（建档案 → 激活 → 启停），短时间内会连发多条广播。
 * 远端窗口据此合并成一次刷新：把触发点往后推一点，等最后一条广播到齐再拉数据——
 * 既避免重复拉取，又保证看到的是最终状态（丢广播会停在中间状态）。
 */
const REMOTE_COALESCE_MS = 40;

/** 待触发的远端刷新定时器。 */
let remoteTimer: ReturnType<typeof setTimeout> | null = null;

/** `localStorage` 是否可用（隐私模式 / 配额用尽时会抛）。 */
function storageUsable(): boolean {
  try {
    return typeof localStorage !== 'undefined' && localStorage !== null;
  } catch {
    return false;
  }
}

/** 触发本地监听者（单个监听者出错不影响其它监听者）。 */
function emit(reason: RefreshReason): void {
  for (const listener of [...listeners]) {
    try {
      listener(reason);
    } catch (err) {
      console.error('[mhop] 刷新监听器异常', err);
    }
  }
}

/**
 * 认领一次广播 token。
 *
 * @returns `true` = 首次见到，应当处理；`false` = 另一条通道已处理过，忽略。
 */
function claimToken(token: string): boolean {
  if (!token) return true;
  if (seenTokens.has(token)) return false;
  seenTokens.add(token);
  if (seenTokens.size > 64) {
    const oldest = seenTokens.values().next().value;
    if (oldest !== undefined) seenTokens.delete(oldest);
  }
  return true;
}

/** 收到远端广播：合并短时间内的多条，延迟一点再刷新（见 `REMOTE_COALESCE_MS`）。 */
function scheduleRemoteRefresh(): void {
  if (remoteTimer !== null) clearTimeout(remoteTimer);
  remoteTimer = setTimeout(() => {
    remoteTimer = null;
    emit('remote');
  }, REMOTE_COALESCE_MS);
}

/** 建立（或复用）广播通道，并挂上 `storage` 兜底监听。 */
function ensureBridge(): BroadcastChannel | null {
  // 用 `globalThis` 而不是 `window`：浏览器里两者等价，Node（单测）里则跳过
  // `storage` 兜底，只保留 `BroadcastChannel` 主通道。
  if (typeof globalThis === 'undefined') return null;

  if (!storageBound && storageUsable() && typeof globalThis.addEventListener === 'function') {
    storageBound = true;
    globalThis.addEventListener('storage', (event: StorageEvent) => {
      if (event.key !== REFRESH_STORAGE_KEY) return;
      const token = event.newValue ?? '';
      if (!claimToken(token)) return;
      scheduleRemoteRefresh();
    });
  }

  if (channel !== undefined) return channel;
  channel = null;
  if (typeof BroadcastChannel === 'undefined') return null;
  try {
    const bridge = new BroadcastChannel(REFRESH_CHANNEL);
    bridge.onmessage = (event: MessageEvent) => {
      const data = event.data as { token?: unknown } | null;
      const token = typeof data?.token === 'string' ? data.token : '';
      if (!claimToken(token)) return;
      scheduleRemoteRefresh();
    };
    channel = bridge;
  } catch {
    channel = null;
  }
  return channel;
}

/**
 * 广播一次刷新：本窗口立即生效，其它窗口收到后重新拉取数据。
 *
 * @param reason 刷新来源。
 */
export function broadcastRefresh(reason: RefreshReason = 'manual'): void {
  tokenSeq += 1;
  const token = `${Date.now().toString(36)}-${tokenSeq.toString(36)}`;
  emit(reason);
  const bridge = ensureBridge();
  try {
    bridge?.postMessage({ reason, token });
  } catch {
    /* 通道已关闭：忽略，localStorage 兜底仍会送达 */
  }
  if (storageUsable()) {
    try {
      localStorage.setItem(REFRESH_STORAGE_KEY, token);
    } catch {
      /* 隐私模式 / 配额用尽：忽略 */
    }
  }
}

/**
 * 订阅刷新信号（本窗口的广播 + 其它窗口的广播）。
 *
 * @returns 取消订阅函数。
 */
export function subscribeLiveRefresh(listener: (reason: RefreshReason) => void): () => void {
  listeners.add(listener);
  ensureBridge();
  return () => {
    listeners.delete(listener);
  };
}

/**
 * 关闭广播通道（释放底层句柄）。
 *
 * 浏览器里页面卸载时不需要显式调用（窗口关闭会一并回收）；单测与「重新挂载」场景
 * 需要它——否则 `BroadcastChannel` 的活跃句柄会让宿主进程无法退出。
 */
export function closeLiveSync(): void {
  if (remoteTimer !== null) {
    clearTimeout(remoteTimer);
    remoteTimer = null;
  }
  try {
    channel?.close();
  } catch {
    /* 已关闭 */
  }
  channel = undefined;
}
