import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { afterEach, test } from 'node:test';
import * as client from '../src/api/remoteAgent.ts';

// 只检验 URL 与租约标识，不创建连接；所有值均为测试夹具。
const original = new Map(['localStorage', 'location'].map(key => [key, Object.getOwnPropertyDescriptor(globalThis, key)]));
afterEach(() => {
  for (const [key, descriptor] of original) {
    if (descriptor) Object.defineProperty(globalThis, key, descriptor);
    else delete globalThis[key];
  }
});

function browser(page, apiBase = '', token = 'sample-control') {
  const values = new Map([['mhop.apiBase', apiBase], ['mhop.token', token]]);
  Object.defineProperty(globalThis, 'location', { configurable: true, value: new URL(page) });
  Object.defineProperty(globalThis, 'localStorage', { configurable: true, value: { getItem: key => values.get(key) ?? null } });
}

test('终端握手使用配置的 API 路径和控制令牌摘要，保留单独的会话凭据', async () => {
  browser('https://console.example.test/', 'https://control.example.test/prefix/');
  const url = new URL(await client.terminalWsUrl('default:session/1', 'scoped+ticket'));
  assert.equal(url.origin, 'wss://control.example.test');
  assert.equal(url.pathname, '/prefix/api/v1/host/sessions/default%3Asession%2F1/terminal');
  assert.equal(url.searchParams.get('token'), createHash('sha256').update('sample-control').digest('hex'));
  assert.equal(url.searchParams.get('sessionToken'), 'scoped+ticket');
  assert.ok(!url.href.includes('sample-control'));
});

test('未配置 API 时终端沿用页面来源，file 页面回到本机控制服务', async () => {
  for (const [page, expected] of [['https://console.example.test/gui', 'wss://console.example.test'], ['file:///app/index.html', 'ws://127.0.0.1:19900']]) {
    browser(page);
    const url = new URL(await client.terminalWsUrl('s1', 'scoped-ticket'));
    assert.equal(url.origin, expected);
    assert.equal(url.pathname, '/api/v1/host/sessions/s1/terminal');
  }
});

test('缺少控制令牌时不生成终端 URL', async () => {
  browser('http://127.0.0.1/', '', '');
  await assert.rejects(() => client.terminalWsUrl('s1', 'scoped-ticket'), /令牌/);
});

test('同一控制台共享一个租约标识，不同页面实例分别持有', async () => {
  const otherPage = await import('../src/api/remoteAgent.ts?other-page');
  assert.equal(client.webConsoleHolder(), client.webConsoleHolder());
  assert.notEqual(client.webConsoleHolder(), otherPage.webConsoleHolder());
});

test('远程终端桥接 URL 走本机控制 API 代理端点并携带令牌摘要与只读标志', async () => {
  browser('https://console.example.test/', 'https://control.example.test/prefix/');
  const rw = new URL(await client.remoteTerminalWsUrl('ubuntu-lab', 'default:ses-7'));
  assert.equal(rw.origin, 'wss://control.example.test');
  assert.equal(rw.pathname, '/prefix/api/v1/host/remote/ubuntu-lab/sessions/default%3Ases-7/terminal');
  assert.equal(rw.searchParams.get('token'), createHash('sha256').update('sample-control').digest('hex'));
  assert.equal(rw.searchParams.get('readOnly'), null);

  const ro = new URL(await client.remoteTerminalWsUrl('ubuntu-lab', 'default:ses-7', true));
  assert.equal(ro.searchParams.get('readOnly'), 'true');
});
