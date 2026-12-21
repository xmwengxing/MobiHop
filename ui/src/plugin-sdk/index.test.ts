/**
 * `plugin-sdk/index.ts` 纯逻辑单测（node:test + node:assert/strict，无 jsdom / 无浏览器）。
 *
 * 用假 window/document 覆盖：host.call 请求形状、hello/ping 处理、错误 origin/source 丢弃、
 * 超时、迟到响应忽略、错误响应拒绝、close() 清理与主题令牌。
 *
 * 运行：`cd ui && node --experimental-strip-types --test src/plugin-sdk/index.test.ts`
 */

import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  DEFAULT_CALL_TIMEOUT_MS,
  PLUGIN_PROTOCOL_VERSION,
  PluginRpcCallError,
  PluginUiClient,
  applyMhopTheme,
  connectPluginUi,
  type PluginDocumentLike,
  type PluginMessageEventLike,
  type PluginThemeRootLike,
  type PluginWindowLike,
} from './index.ts';

const PARENT_ORIGIN = 'http://localhost:5173';

/** 假宿主窗口：记录出站消息、可手动派发入站消息。 */
function makeHarness(options: { referrer?: string; dark?: boolean; ancestorOrigins?: string[] } = {}) {
 const sent: Array<{ message: unknown; targetOrigin?: string }> = [];
 const listeners = new Set<(event: PluginMessageEventLike) => void>();
 const parentTarget = {
 postMessage(message: unknown, targetOrigin?: string): void {
 sent.push(targetOrigin === undefined ? { message } : { message, targetOrigin });
 },
 };
 const win: PluginWindowLike = {
 parent: parentTarget,
 addEventListener: (type, listener) => {
 if (type === 'message') listeners.add(listener);
 },
 removeEventListener: (type, listener) => {
 if (type === 'message') listeners.delete(listener);
 },
 matchMedia: () => ({ matches: options.dark ?? false }),
 };
 if (options.ancestorOrigins) {
 (win as unknown as { location?: { ancestorOrigins?: string[] } }).location = {
 ancestorOrigins: options.ancestorOrigins,
 };
 }
 const doc: PluginDocumentLike = { referrer: options.referrer ?? '' };
 const emit = (data: unknown, opts: { origin?: string; source?: unknown } = {}): void => {
 const event: PluginMessageEventLike = {
 source: 'source' in opts ? opts.source : parentTarget,
 origin: opts.origin ?? 'null',
 data,
 };
 for (const listener of [...listeners]) listener(event);
 };
 return { win, doc, sent, emit, listeners, parentTarget };
 }

/** 单条 host.call 的出站消息文本（用于形状断言）。 */
function sentAt(h: ReturnType<typeof makeHarness>, index: number): unknown {
  assert.ok(index < h.sent.length, `第 ${index + 1} 条出站消息不存在`);
  return h.sent[index].message;
}

test('host.call：请求形状 + 递增数字 id + args 可选', async () => {
  const h = makeHarness({ referrer: 'http://localhost:5173/gui' });
  const client = new PluginUiClient({ windowLike: h.win, documentLike: h.doc, timeoutMs: 500 });

  const p1 = client.call('network.connection_status.get');
  const p2 = client.call('network.node_discovery.get_peer', { peerId: 'ab' });

  // ① 无参调用：params 只有 api，id 从 1 递增。
  assert.deepEqual(sentAt(h, 0), {
    jsonrpc: '2.0',
    id: 1,
    method: 'host.call',
    params: { api: 'network.connection_status.get' },
  });
  // ② 带参调用：args 原样放入 params，id 递增且不复用。
  assert.deepEqual(sentAt(h, 1), {
    jsonrpc: '2.0',
    id: 2,
    method: 'host.call',
    params: { api: 'network.node_discovery.get_peer', args: { peerId: 'ab' } },
  });

  // ③ 响应按 id 配对，result 透传。
  h.emit({ jsonrpc: '2.0', id: 1, result: { nodeId: 'n1', networkName: 'demo' } }, { origin: PARENT_ORIGIN });
  h.emit({ jsonrpc: '2.0', id: 2, result: { nodeId: 'n2' } }, { origin: PARENT_ORIGIN });
  assert.deepEqual(await p1, { nodeId: 'n1', networkName: 'demo' });
  assert.deepEqual(await p2, { nodeId: 'n2' });

  client.close();
});

test('握手：plugin.hello 回执 protocolVersion=2，host.ready 后 connect 解连', async () => {
  const h = makeHarness({ referrer: 'http://localhost:5173/gui' });
  const connecting = connectPluginUi({ windowLike: h.win, documentLike: h.doc });

  // 宿主探测（PluginCenterView 在 iframe load 后先问一句 plugin.hello）。
  h.emit({ jsonrpc: '2.0', method: 'plugin.hello', params: { pluginId: 'demo.ui', protocolVersion: 1 } }, { origin: PARENT_ORIGIN });
  assert.deepEqual(sentAt(h, 0), {
    jsonrpc: '2.0',
    method: 'plugin.hello',
    params: { protocolVersion: PLUGIN_PROTOCOL_VERSION },
  });

  // host.ready 到达后 resolve 并返回同一客户端。
  h.emit(
    { jsonrpc: '2.0', method: 'host.ready', params: { pluginId: 'demo.ui', protocolVersion: 2 } },
    { origin: PARENT_ORIGIN },
  );
  const client = await connecting;
  assert.equal(client.connected, true);

  // 已连接后再次收到 hello 仍按协议回执（宿主幂等）。
  h.emit({ jsonrpc: '2.0', method: 'plugin.hello' }, { origin: PARENT_ORIGIN });
  assert.deepEqual(sentAt(h, 1), {
    jsonrpc: '2.0',
    method: 'plugin.hello',
    params: { protocolVersion: 2 },
  });

  client.close();
});

test('心跳：plugin.ping 立即回 plugin.pong；host.ready 先发的兼容路径也能连上', async () => {
  const h = makeHarness({ referrer: 'http://localhost:5173/gui' });
  const client = new PluginUiClient({ windowLike: h.win, documentLike: h.doc });

  // 兼容路径：父窗口不探测 hello、直接发 host.ready。
  h.emit({ jsonrpc: '2.0', method: 'host.ready', params: { pluginId: 'demo.ui', protocolVersion: 1 } }, { origin: PARENT_ORIGIN });
  const connected = await client.connect();
  assert.equal(connected, client);

  // 协议 v2 心跳：必须立刻 pong，否则宿主 3 次无应答就拆 iframe。
  h.emit({ jsonrpc: '2.0', method: 'plugin.ping', params: { seq: 0 } }, { origin: PARENT_ORIGIN });
  assert.deepEqual(sentAt(h, 0), { jsonrpc: '2.0', method: 'plugin.pong' });

  client.close();
});

test('来源校验：错误 origin / 非父窗口 source 静默丢弃', () => {
  // ① 显式 expectedParentOrigin：别的 origin 一律丢弃。
  const strict = makeHarness({ referrer: 'http://localhost:5173/gui' });
  const a = new PluginUiClient({
    windowLike: strict.win,
    documentLike: strict.doc,
    expectedParentOrigin: PARENT_ORIGIN,
  });
  strict.emit({ jsonrpc: '2.0', method: 'plugin.ping' }, { origin: 'https://evil.example' });
  strict.emit({ jsonrpc: '2.0', method: 'plugin.ping' }, { origin: 'null' });
  assert.equal(strict.sent.length, 0, '非 expectedParentOrigin 的消息被丢弃');
  // 同源但 source 不是 window.parent：同样丢弃（伪造窗口消息）。
  strict.emit({ jsonrpc: '2.0', method: 'plugin.ping' }, { origin: PARENT_ORIGIN, source: {} });
  assert.equal(strict.sent.length, 0, '非父窗口 source 的消息被丢弃');
  strict.emit({ jsonrpc: '2.0', method: 'plugin.ping' }, { origin: PARENT_ORIGIN });
  assert.deepEqual(sentAt(strict, 0), { jsonrpc: '2.0', method: 'plugin.pong' });
  a.close();

  // ② 未提供 expectedParentOrigin：用 document.referrer 推导父页面 origin。
  const derived = makeHarness({ referrer: 'http://localhost:5173/gui?tab=plugins' });
  const b = new PluginUiClient({ windowLike: derived.win, documentLike: derived.doc });
  derived.emit({ jsonrpc: '2.0', method: 'plugin.ping' }, { origin: 'https://localhost:5173' });
  derived.emit({ jsonrpc: '2.0', method: 'plugin.ping' }, { origin: 'null' });
  assert.equal(derived.sent.length, 0, 'referrer 推导的 origin 不匹配即丢弃');
  derived.emit({ jsonrpc: '2.0', method: 'plugin.ping' }, { origin: PARENT_ORIGIN });
  assert.deepEqual(sentAt(derived, 0), { jsonrpc: '2.0', method: 'plugin.pong' });
  b.close();

// ③ ancestorOrigins 优先于 referrer（插件响应 Referrer-Policy: no-referrer）。
const ancestor = makeHarness({ referrer: '', ancestorOrigins: [PARENT_ORIGIN] });
const c = new PluginUiClient({ windowLike: ancestor.win, documentLike: ancestor.doc });
ancestor.emit({ jsonrpc: '2.0', method: 'plugin.ping' }, { origin: 'https://evil.example' });
assert.equal(ancestor.sent.length, 0, 'ancestorOrigins 不匹配即丢弃');
ancestor.emit({ jsonrpc: '2.0', method: 'plugin.ping' }, { origin: PARENT_ORIGIN });
assert.deepEqual(sentAt(ancestor, 0), { jsonrpc: '2.0', method: 'plugin.pong' });
c.close();

// ④ 两者都推导不到（Firefox + no-referrer）：仍要求 source === window.parent。
const opaque = makeHarness({ referrer: '' });
const d = new PluginUiClient({ windowLike: opaque.win, documentLike: opaque.doc });
opaque.emit({ jsonrpc: '2.0', method: 'plugin.ping' }, { origin: 'https://evil.example' });
assert.deepEqual(sentAt(opaque, 0), { jsonrpc: '2.0', method: 'plugin.pong' }, '父窗口 source 是剩余信任边界');
opaque.emit({ jsonrpc: '2.0', method: 'plugin.ping' }, { origin: PARENT_ORIGIN, source: {} });
assert.equal(opaque.sent.length, 1, '非父窗口 source 仍丢弃');
d.close();
});

test('超时：默认 8 秒，超时以结构化 Error 拒绝', async () => {
  assert.equal(DEFAULT_CALL_TIMEOUT_MS, 8_000, '默认超时为 8 秒');
  const h = makeHarness({ referrer: 'http://localhost:5173/gui' });
  const client = new PluginUiClient({ windowLike: h.win, documentLike: h.doc, timeoutMs: 20 });

  await assert.rejects(client.call('device.identity.get_node_id'), (error: unknown) => {
    assert.ok(error instanceof PluginRpcCallError, '拒绝值是结构化 PluginRpcCallError');
    assert.ok(error instanceof Error, '同时也是 Error');
    assert.equal(error.kind, 'timeout');
    assert.equal(error.api, 'device.identity.get_node_id');
    assert.equal(error.requestId, 1);
    assert.equal(error.code, null);
    assert.match(error.message, /超时/);
    return true;
  });
  client.close();
});

test('迟到响应：超时后同 id 的响应忽略，未知 id 的响应不触发任何动作', async () => {
  const h = makeHarness({ referrer: 'http://localhost:5173/gui' });
  const client = new PluginUiClient({ windowLike: h.win, documentLike: h.doc, timeoutMs: 20 });

  const late = client.call('device.identity.get_alias');
  await assert.rejects(late, PluginRpcCallError);
  const sentAfterTimeout = h.sent.length;

  // 迟到响应（id=1 已被清理）：不得触发任何出站消息，也不得抛错。
  h.emit({ jsonrpc: '2.0', id: 1, result: { alias: 'late' } }, { origin: PARENT_ORIGIN });
  // 未知 id 的响应：同样静默忽略。
  h.emit({ jsonrpc: '2.0', id: 999, result: { alias: 'ghost' } }, { origin: PARENT_ORIGIN });
  assert.equal(h.sent.length, sentAfterTimeout, '迟到/未知响应不产生新消息');

  // id 不复用：新请求用新 id，且只被自己的响应 resolve。
  const fresh = client.call('device.identity.get_alias');
  assert.deepEqual(sentAt(h, 1), {
    jsonrpc: '2.0',
    id: 2,
    method: 'host.call',
    params: { api: 'device.identity.get_alias' },
  });
  h.emit({ jsonrpc: '2.0', id: 1, result: { alias: 'stale' } }, { origin: PARENT_ORIGIN });
  h.emit({ jsonrpc: '2.0', id: 2, result: { alias: 'fresh' } }, { origin: PARENT_ORIGIN });
  assert.deepEqual(await fresh, { alias: 'fresh' });
  client.close();
});

test('错误响应：以结构化 Error 拒绝并透传 code/message', async () => {
  const h = makeHarness({ referrer: 'http://localhost:5173/gui' });
  const client = new PluginUiClient({ windowLike: h.win, documentLike: h.doc, timeoutMs: 500 });

  const denied = client.call('network.connection_status.get');
  h.emit(
    { jsonrpc: '2.0', id: 1, error: { code: -32003, message: 'permission denied: network.read' } },
    { origin: PARENT_ORIGIN },
  );
  await assert.rejects(denied, (error: unknown) => {
    assert.ok(error instanceof PluginRpcCallError);
    assert.equal(error.kind, 'rpc');
    assert.equal(error.code, -32003);
    assert.equal(error.message, 'permission denied: network.read');
    assert.equal(error.api, 'network.connection_status.get');
    return true;
  });
  client.close();
});

test('close()：移除监听、拒绝 pending、不发 plugin.bye', async () => {
  const h = makeHarness({ referrer: 'http://localhost:5173/gui' });
  const client = new PluginUiClient({ windowLike: h.win, documentLike: h.doc, timeoutMs: 500 });

  const pending = client.call('agent.tools.list');
  client.close();
  await assert.rejects(pending, (error: unknown) => {
    assert.ok(error instanceof PluginRpcCallError);
    assert.equal(error.kind, 'closed');
    return true;
  });
  assert.equal(h.listeners.size, 0, 'message 监听已移除');
  assert.equal(h.sent.length, 1, 'close() 只留已发的 host.call，不发 plugin.bye 等额外消息');

  // 关闭后事件不再处理、新调用直接拒绝。
  h.emit({ jsonrpc: '2.0', method: 'plugin.ping' }, { origin: PARENT_ORIGIN });
  assert.equal(h.sent.length, 1);
  await assert.rejects(client.call('plugin.self.get'), PluginRpcCallError);
  await assert.rejects(client.connect(), PluginRpcCallError);
});

test('applyMhopTheme：dark / light / auto(matchMedia)', () => {
  const attrs = new Map<string, string>();
  const root: PluginThemeRootLike = {
    setAttribute: (name, value) => {
      attrs.set(name, value);
    },
    getAttribute: (name) => attrs.get(name) ?? null,
    removeAttribute: (name) => {
      attrs.delete(name);
    },
  };
  const dark = makeHarness({ dark: true });
  const light = makeHarness({ dark: false });

  assert.equal(applyMhopTheme(root, 'dark', dark.win), 'dark');
  assert.equal(attrs.get('data-mhop-theme'), 'dark');
  assert.equal(applyMhopTheme(root, 'light', dark.win), 'light');
  assert.equal(attrs.get('data-mhop-theme'), 'light');
  // auto 走 matchMedia('(prefers-color-scheme: dark)')。
  assert.equal(applyMhopTheme(root, 'auto', dark.win), 'dark');
  assert.equal(attrs.get('data-mhop-theme'), 'dark');
  assert.equal(applyMhopTheme(root, undefined, light.win), 'light');
  assert.equal(attrs.get('data-mhop-theme'), 'light');
});

// 客户端在 node 环境（无 window）构造时必须要求显式注入，而不是读全局。
test('无 window 注入时构造函数报可读错误', () => {
  assert.throws(
    () => new PluginUiClient({ documentLike: { referrer: '' } }),
    (error: unknown) => error instanceof Error && /windowLike/.test(error.message),
  );
});

test('host.theme：宿主外观变化写入 data-mhop-theme，非法值一律忽略', () => {
  // P1-6：沙箱 iframe 没有 allow-same-origin，宿主无法直接改插件 DOM，
  // 只能 postMessage 通知；插件侧必须自己写入属性，theme.css 的令牌才会跟着切。
  const attrs = new Map<string, string>();
  const themeRoot: PluginThemeRootLike = {
    setAttribute: (name, value) => {
      attrs.set(name, value);
    },
    getAttribute: (name) => attrs.get(name) ?? null,
    removeAttribute: (name) => {
      attrs.delete(name);
    },
  };
  const h = makeHarness({ referrer: `${PARENT_ORIGIN}/gui` });
  const client = new PluginUiClient({
    windowLike: h.win,
    documentLike: h.doc,
    themeRoot,
    timeoutMs: 500,
  });

  const theme = (value: unknown) =>
    h.emit({ jsonrpc: '2.0', method: 'host.theme', params: { theme: value } }, { origin: PARENT_ORIGIN });

  theme('light');
  assert.equal(attrs.get('data-mhop-theme'), 'light');
  theme('dark');
  assert.equal(attrs.get('data-mhop-theme'), 'dark');

  // 非法值必须被忽略（不能写进属性，也不能抛错打断插件）。
  for (const bad of ['blue', '', null, undefined, 42, { nested: true }, ['light']]) {
    theme(bad);
    assert.equal(attrs.get('data-mhop-theme'), 'dark', `非法主题值 ${JSON.stringify(bad)} 不得生效`);
  }
  // 缺 params 同样忽略。
  h.emit({ jsonrpc: '2.0', method: 'host.theme' }, { origin: PARENT_ORIGIN });
  assert.equal(attrs.get('data-mhop-theme'), 'dark');

  // 来源校验必须先于主题写入：错误 origin 的伪造消息不得改外观。
  h.emit({ jsonrpc: '2.0', method: 'host.theme', params: { theme: 'light' } }, { origin: 'https://evil.example' });
  assert.equal(attrs.get('data-mhop-theme'), 'dark', '非父窗口 origin 不得改主题');

  client.close();
});
