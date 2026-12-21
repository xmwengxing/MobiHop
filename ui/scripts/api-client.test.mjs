import assert from 'node:assert/strict';
import { after, beforeEach, test } from 'node:test';
import { createServer } from 'vite';

const vite = await createServer({
  configFile: false,
  envFile: false,
  optimizeDeps: { noDiscovery: true, include: [] },
  server: { middlewareMode: true, hmr: false, watch: null },
});
after(() => vite.close());

const api = await vite.ssrLoadModule('/src/api/client.ts');
const fallback = await vite.ssrLoadModule('/src/api/fallback.ts');

const storage = new Map();
Object.defineProperty(globalThis, 'localStorage', {
  configurable: true,
  value: { getItem(key) { return storage.get(key) ?? null; } },
});

const mockCalls = [];
const mockRuntime = { state: 'running', enabled: true, supportsRestart: true };
api.registerMockHandler(async (path, init) => {
  mockCalls.push({ path, method: init.method });
  return mockRuntime;
});

beforeEach(() => {
  storage.clear();
  storage.set('mhop.mock', '0');
  mockCalls.length = 0;
  fallback.setDemoMode(false);
  globalThis.fetch = async () => { throw new TypeError('fetch failed'); };
});

test('a failed connection does not simulate create, join, or runtime actions', async () => {
  const connectionError = { name: 'ApiError', status: 0, message: /fetch failed/ };
  await assert.rejects(api.createNetworkProfile({ name: 'test', confirm: true }), connectionError);
  await assert.rejects(api.joinNodeNetwork('mobihop://join/v1/example'), connectionError);
  await assert.rejects(api.setNodeRuntime('start'), connectionError);
  await assert.rejects(api.apiPut('/api/v1/node/config', {}), connectionError);
  await assert.rejects(api.apiDelete('/api/v1/routes/example'), connectionError);
  assert.deepEqual(mockCalls, []);
});

test('profile activation carries the revision in the request body consumed by the node', async () => {
  globalThis.fetch = async (url, init) => {
    assert.equal(url, '/api/v1/node/profiles/stored/activate');
    assert.deepEqual(JSON.parse(init.body), { confirm: true, expectedRevision: 'saved-revision' });
    return Response.json({ code: 'conflict', message: 'revision changed' }, { status: 409 });
  };
  await assert.rejects(api.activateNetworkProfile('stored', 'saved-revision'), { status: 409 });
});

test('multi setup endpoints read setup and send explicit confirmation for enable/disable', async () => {
  globalThis.fetch = async (url, init) => {
    if (url === '/api/v1/multi/setup' && init.method === 'GET') {
      return Response.json({ managed: false, blockers: [], profiles: [] });
    }
    if (url === '/api/v1/multi/setup' && init.method === 'POST') {
      assert.deepEqual(JSON.parse(init.body), { profileId: 'office', confirm: true });
      return Response.json({ enabled: true, restartRequired: true, manifestPath: '/tmp/m.toml', instanceIds: ['primary', 'office'], message: 'ok' });
    }
    if (url === '/api/v1/multi/setup/disable' && init.method === 'POST') {
      assert.deepEqual(JSON.parse(init.body), { confirm: true });
      return Response.json({ enabled: false, restartRequired: true, manifestPath: '/tmp/m.toml', instanceIds: [], message: 'ok' });
    }
    throw new Error(`unexpected request ${init.method} ${url}`);
  };
  assert.equal((await api.fetchMultiSetup()).managed, false);
  assert.equal((await api.enableMultiMode('office')).enabled, true);
  assert.equal((await api.disableMultiMode()).enabled, false);
});

test('plain 401/403 errors are never misclassified as an unimplemented endpoint', async () => {
  for (const status of [401, 403]) {
    globalThis.fetch = async () => new Response('Denied', { status });
    await assert.rejects(api.fetchCapabilities('webui'), { status });
  }
});

test('read-only failures surface as ApiError instead of silently switching to demo data', async () => {
  await assert.rejects(api.fetchNodeRuntime(), { name: 'ApiError', status: 0 });
  await assert.rejects(api.fetchStatus(), { name: 'ApiError', status: 0 });
  // 0.1.0 会在这里偷偷调用 Mock 并把界面标成「演示数据」，用户完全不知道后端没起来。
  assert.deepEqual(mockCalls, []);
  assert.equal(fallback.isDemoMode(), false);
});

test('mutations report real non-JSON HTTP failures rather than Mock or a synthetic 404', async () => {
  globalThis.fetch = async () => new Response('<html>Bad gateway</html>', { status: 502 });
  await assert.rejects(api.createNetworkProfile({ name: 'test', confirm: true }), {
    name: 'ApiError',
    status: 502,
  });
  await assert.rejects(api.apiPost('/api/v1/missing', {}), { name: 'ApiError', status: 502 });
  globalThis.fetch = async () => new Response('<html>SPA fallback</html>');
  await assert.rejects(api.joinNodeNetwork('mobihop://join/v1/example'), { name: 'ApiError' });
  assert.deepEqual(mockCalls, []);
});

test('an empty JSON mutation response does not report success', async () => {
  globalThis.fetch = async () => new Response('', { headers: { 'Content-Type': 'application/json' } });
  await assert.rejects(api.setNodeRuntime('restart'), { name: 'ApiError' });
  assert.deepEqual(mockCalls, []);
});

test('mutations preserve a backend conflict and return genuine successful JSON', async () => {
  const conflict = { code: 'conflict', message: 'Node is restarting' };
  globalThis.fetch = async () => Response.json(conflict, { status: 409 });
  await assert.rejects(api.setNodeRuntime('stop'), { name: 'ApiError', status: 409, ...conflict });
  const restarting = { state: 'restarting', enabled: false, supportsRestart: true };
  globalThis.fetch = async () => Response.json(restarting);
  assert.deepEqual(await api.setNodeRuntime('restart'), restarting);
  assert.deepEqual(mockCalls, []);
});

test('explicit Mock mode still supports mutations without contacting the backend', async () => {
  storage.set('mhop.mock', '1');
  let fetchCalls = 0;
  globalThis.fetch = async () => {
    fetchCalls += 1;
    throw new TypeError('unexpected fetch');
  };
  assert.deepEqual(await api.setNodeRuntime('start'), mockRuntime);
  assert.deepEqual(mockCalls, [{ path: '/api/v1/node/runtime', method: 'POST' }]);
  assert.equal(fetchCalls, 0);
});


test('插件配置读写走真实端点，PUT 体只有 values，失败保留状态码', async () => {
  const snapshot = { pluginId: 'com.example.hello', schemaVersion: 1, items: [], values: { mode: 'fast' }, warnings: [] };
  globalThis.fetch = async (url, init) => {
    assert.equal(url, '/api/v1/plugins/com.example%2Fhello/config', '插件 id 必须编码后再拼路径');
    assert.equal(init.method, 'PUT');
    assert.deepEqual(JSON.parse(init.body), { values: { mode: 'safe' } });
    return Response.json(snapshot);
  };
  assert.deepEqual(await api.updatePluginConfig('com.example/hello', { mode: 'safe' }), snapshot);
  globalThis.fetch = async (url, init) => {
    assert.equal(url, '/api/v1/plugins/com.example%2Fhello/config');
    assert.equal(init.method, 'GET');
    return Response.json(snapshot);
  };
  assert.deepEqual(await api.fetchPluginConfig('com.example/hello'), snapshot);
  globalThis.fetch = async () => Response.json({ code: 'config_invalid', message: 'unknown config key' }, { status: 400 });
  await assert.rejects(api.updatePluginConfig('com.example/hello', { mode: 'bad' }), { name: 'ApiError', status: 400, message: 'unknown config key' });
  assert.deepEqual(mockCalls, []);
});

test('诊断包导出走二进制通道：tar 不被当 JSON 解析，错误体仍抛 ApiError', async () => {
  const tar = new Uint8Array([0x75, 0x73, 0x74, 0x61, 0x72, 0x00, 0x30, 0x30]);
  globalThis.fetch = async (url, init) => {
    assert.equal(url, '/api/v1/diag/export');
    assert.equal(init.method, 'POST');
    assert.deepEqual(JSON.parse(init.body), {});
    return new Response(tar, {
      headers: {
        'Content-Type': 'application/x-tar',
        'Content-Disposition': 'attachment; filename="mobihop-diag-aabb-1700000000.tar"',
      },
    });
  };
  const { blob, fileName } = await api.exportDiagBundle();
  assert.equal(fileName, 'mobihop-diag-aabb-1700000000.tar');
  assert.equal(blob.size, tar.length);
  assert.equal(blob.type, 'application/x-tar');
  assert.deepEqual(mockCalls, []);
});

test('诊断包导出失败时抛 ApiError，而不是把错误页当成 tar 下载', async () => {
  globalThis.fetch = async () =>
    Response.json({ code: 'unauthorized', message: '认证失败' }, { status: 401 });
  await assert.rejects(api.exportDiagBundle(), {
    name: 'ApiError',
    status: 401,
    message: '认证失败',
  });
  // 响应头里的文件名只接受 ASCII 安全字符，其余回退到默认名。
  globalThis.fetch = async () =>
    new Response(new Uint8Array([1, 2]), {
      headers: { 'Content-Disposition': 'attachment; filename="../../evil.tar"' },
    });
  assert.equal((await api.exportDiagBundle()).fileName, 'mobihop-diag.tar');
  assert.deepEqual(mockCalls, []);
});
