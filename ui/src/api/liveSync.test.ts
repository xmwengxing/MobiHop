/**
 * `liveSync.ts` 跨窗口同步单测（node --experimental-strip-types，无浏览器依赖）。
 *
 * 钉住「快速面板 ↔ 完整控制台」实时同步的契约：
 * 1. 广播后**本窗口**立刻收到（写操作后本地数据立即刷新）；
 * 2. 广播后**其它窗口**也收到（两个模块实例 = 两个窗口）；
 * 3. 同一个 token 重复送达只触发一次（两条通道去重，不能刷新两遍）。
 *
 * 「另一个窗口」用同一文件的第二个模块实例模拟（Node ESM 按 query 串区分实例），
 * 底层通道就是真实的 `BroadcastChannel`——与浏览器里桌面端两个窗口的机制一致。
 *
 * 运行：node --experimental-strip-types src/api/liveSync.test.ts
 */

import { broadcastRefresh, closeLiveSync, subscribeLiveRefresh, REFRESH_CHANNEL, type RefreshReason } from './liveSync.ts';

function assert(cond: boolean, msg: string): void {
  if (!cond) throw new Error(`FAIL: ${msg}`);
}

/** 等一小段时间，让 BroadcastChannel 的投递与远端合并窗口落地。 */
function settle(ms = 150): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * 另一个「窗口」：同文件的独立模块实例（独立监听集合 + 独立通道）。
 *
 * 用变量写法动态导入，绕开 TypeScript 对 query 串路径的静态解析——Node ESM 按
 * query 串区分模块实例，正好用来模拟「两个窗口各自一份模块状态」。
 */
const otherSpecifier = './liveSync.ts?window=2';
const other = (await import(otherSpecifier)) as typeof import('./liveSync.ts');

const local: RefreshReason[] = [];
const remote: RefreshReason[] = [];
const unsubscribeLocal = subscribeLiveRefresh((reason) => local.push(reason));
const unsubscribeRemote = other.subscribeLiveRefresh((reason: RefreshReason) => remote.push(reason));

// ① 本窗口广播 → 本窗口立即收到。
broadcastRefresh('manual');
assert(local.length === 1 && local[0] === 'manual', '本窗口广播后本地订阅者立即收到 manual');

// ② 另一个窗口收到（跨窗口同步的核心）。
await settle();
assert(remote.length === 1 && remote[0] === 'remote', '另一个窗口收到广播并标记为 remote');

// ③ 写操作广播同理。
broadcastRefresh('mutation');
await settle();
assert(local.length === 2 && local[1] === 'mutation', '本窗口收到 mutation');
assert(remote.length === 2 && remote[1] === 'remote', '另一个窗口收到 mutation');

// ④ 同一个 token 重复送达只触发一次（两条通道可能同时送达同一次广播）。
const raw = new BroadcastChannel(REFRESH_CHANNEL);
const before = remote.length;
raw.postMessage({ reason: 'remote', token: 'token-dedupe-1' });
await settle();
assert(remote.length === before + 1, '首次收到新 token 时触发一次');
raw.postMessage({ reason: 'remote', token: 'token-dedupe-1' });
await settle();
assert(remote.length === before + 1, '同一 token 重复送达被去重，不重复刷新');
raw.postMessage({ reason: 'remote', token: 'token-dedupe-2' });
await settle();
assert(remote.length === before + 2, '新 token 仍然触发');
raw.close();

// ⑤ 一次用户动作里的连续多条广播，远端只刷新一次（合并窗口）。
const beforeBurst = remote.length;
const beforeLocal = local.length;
broadcastRefresh('mutation');
broadcastRefresh('mutation');
broadcastRefresh('mutation');
await settle();
assert(remote.length === beforeBurst + 1, '连续多条广播在远端合并成一次刷新');
assert(local.length === beforeLocal + 3, '本窗口仍然立即收到每一条广播');

// ⑥ 取消订阅后不再收到。
const localBefore = local.length;
const remoteBefore = remote.length;
unsubscribeLocal();
unsubscribeRemote();
broadcastRefresh('manual');
await settle();
assert(local.length === localBefore, '取消订阅后本窗口不再收到刷新信号');
assert(remote.length === remoteBefore, '取消订阅后另一个窗口也不再收到刷新信号');

// 释放通道句柄，否则进程不会退出。
closeLiveSync();
other.closeLiveSync();

console.log('liveSync cross-window tests: 6 passed');
