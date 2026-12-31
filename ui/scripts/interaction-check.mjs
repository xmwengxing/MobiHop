import assert from 'node:assert/strict';
import { createServer as createHttpServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname } from 'node:path';
import { createServer as createViteServer } from 'vite';
import { GUI_VIEWS, WEB_ROUTES, WEB_VIEWS, webPageInfo } from '../src/navigation.ts';
import { launchChrome, newPage, sleep, waitFor } from './browser-driver.mjs';

const ui = new URL('../', import.meta.url);
const vite = await createViteServer({ configFile: false, envFile: false, server: { middlewareMode: true, hmr: false, watch: null } });
const { handleMockRequest } = await vite.ssrLoadModule('/src/mock/handler.ts');
const payloads = [];
let health = 200;
let capabilityError = 0;
let seedless = false;
let failActivation = false;
let refuseJoin = false;
let configConflict = false;
let bootstrapped = true;
let topologySample = false;
let trafficIncrease = 0;
let multiUnavailable = false;
let trustState = 'unavailable';
let trustReads = 0;
let pluginState = 'unavailable';
let pluginRows = [];
let catalogState = 'none';
const pluginConfigItems = [
  { key: 'mode', type: 'enum', title: '运行模式', description: '快速或安全模式。', options: ['fast', 'safe'], default: 'fast' },
  { key: 'verbose', type: 'boolean', title: '详细日志', default: false },
  { key: 'label', type: 'string', title: '显示名称', minLength: 1, maxLength: 16, default: 'hello' },
  { key: 'retry', type: 'number', title: '重试次数', min: 0, max: 10, default: 2 },
];
let pluginConfigValues = {};
function resetPluginRows() {
  pluginConfigValues = { mode: 'fast', verbose: false, label: 'hello', retry: 2 };
  pluginRows = [
    { id: 'hello-ui', name: 'Hello 界面', version: '1.2.3', description: '已启用、带沙箱界面的插件。', pluginType: 'wasm', runtime: 'wasm', state: 'enabled', trust: 'signed', origin: 'local', hasConfig: true, hasUi: true, uiTitle: 'Hello 界面', requestedPermissions: [], grantedPermissions: [], signatureKeyId: 'A1B2C3D4E5F60718', platformSupported: true, entrypointPresent: true, runtimeAttached: true, runtimeState: 'running', runtimeDetail: null, installedAtMs: 1762000000000 },
    { id: 'disabled-ui', name: '待启用界面', version: '0.1.0', description: '已安装、尚未启用的沙箱界面。', pluginType: 'wasm', runtime: 'wasm', state: 'installed', trust: 'signed', origin: 'local', hasConfig: false, hasUi: true, uiTitle: '待启用界面', requestedPermissions: [], grantedPermissions: [], signatureKeyId: 'A1B2C3D4E5F60718', platformSupported: true, entrypointPresent: true, runtimeAttached: true, runtimeState: 'stopped', runtimeDetail: null, installedAtMs: 1762000000000 },
    { id: 'no-ui', name: '无界面插件', version: '2.0.0', description: '只有后台能力，没有沙箱界面。', pluginType: 'wasm', runtime: 'wasm', state: 'enabled', trust: 'signed', origin: 'local', hasConfig: false, hasUi: false, requestedPermissions: [], grantedPermissions: [], signatureKeyId: 'A1B2C3D4E5F60718', platformSupported: true, entrypointPresent: true, runtimeAttached: true, runtimeState: 'running', runtimeDetail: null, installedAtMs: 1762000000000 },
    { id: 'needs-grant', name: '需要授权插件', version: '0.1.0', description: '申请了尚未授予的权限。', pluginType: 'wasm', runtime: 'wasm', state: 'installed', trust: 'signed', origin: 'local', hasConfig: false, hasUi: false, requestedPermissions: ['network.read'], grantedPermissions: [], signatureKeyId: 'A1B2C3D4E5F60718', platformSupported: true, entrypointPresent: true, runtimeAttached: true, runtimeState: 'stopped', runtimeDetail: null, installedAtMs: 1762000000000 },
    { id: 'unsigned-ui', name: '未签名插件', version: '0.1.0', description: '本地未签名包，只能人工确认后启用。', pluginType: 'wasm', runtime: 'wasm', state: 'installed', trust: 'unverified', origin: 'local', hasConfig: false, hasUi: false, requestedPermissions: [], grantedPermissions: [], platformSupported: true, entrypointPresent: true, runtimeAttached: true, runtimeState: 'stopped', runtimeDetail: null, installedAtMs: 1762000000000 },
    { id: 'wasm-unsupported', name: 'Wasm 预览插件', version: '0.1.0', description: '当前构建未包含 Wasm 运行时。', pluginType: 'agent-connector', runtime: 'wasm-component', state: 'enabled', trust: 'unverified', origin: 'official', hasConfig: false, hasUi: false, requestedPermissions: ['agent.read'], grantedPermissions: ['agent.read'], platformSupported: true, entrypointPresent: true, runtimeAttached: false, runtimeState: 'unsupported', runtimeDetail: '当前构建未包含 Wasm 运行时（plugin-wasm）', installedAtMs: 1762000000000 },
  ];
}
resetPluginRows();
const trustPayload = {
  storeAvailable: true,
  keys: [
    { keyId: 'A1B2C3D4E5F60718', publicKey: 'RWQ fixture public key payload', name: '验收发布者', addedAtMs: 1_762_000_000_000, revoked: false, revokedAtMs: 0 },
    { keyId: '0011223344556677', publicKey: 'RWQ revoked fixture payload', name: '旧发布者', addedAtMs: 1_760_000_000_000, revoked: true, revokedAtMs: 1_761_000_000_000 },
  ],
  revokedPackages: [{ packageHash: 'f'.repeat(64), reason: '验收撤销构建', revokedAtMs: 1_761_500_000_000 }],
};
const baseConfig = await handleMockRequest('/api/v1/node/config', { method: 'GET' });
const mockPolicy = await handleMockRequest('/api/v1/transport/policy', { method: 'GET' });
const { LOCAL_PEER } = await vite.ssrLoadModule('/src/mock/data.ts');
const { peers: mockPeers } = await handleMockRequest('/api/v1/peers', { method: 'GET' });
const samplePeer = mockPeers.find((peer) => peer.up && peer.nodeId !== LOCAL_PEER.nodeId);
const server = createHttpServer(async (req, res) => {
  const url = new URL(req.url, 'http://127.0.0.1');
  const path = url.pathname;
  const method = req.method ?? 'GET';
  const respond = (body, status = 200) => { res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }); res.end(JSON.stringify(body)); };
  try {
    if (path === '/plugin-fixture.html') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end('<!doctype html><html lang="zh-CN"><body style="margin:0;padding:24px;background:#0f172a;color:#e2e8f0;font-family:system-ui"><h1>插件界面夹具</h1><p>sandbox iframe fixture</p></body></html>');
      return;
    }
    if (!path.startsWith('/api/')) {
      const name = /^\/(gui|mini)\/?$/.test(path) ? 'gui.html' : /^\/(full)?\/?$/.test(path) ? 'index.html' : path.slice(1);
      if (!/^(?:index\.html|gui\.html|assets\/[\w.-]+)$/.test(name)) { res.writeHead(404).end(); return; }
      const files = { '.html': 'text/html; charset=utf-8', '.css': 'text/css', '.js': 'text/javascript' };
      const data = await readFile(new URL(`dist/${name}`, ui));
      res.writeHead(200, { 'Content-Type': files[extname(name)] ?? 'application/octet-stream' }).end(data);
      return;
    }
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks).toString();
    if (method !== 'GET') payloads.push({ path, method, body: body ? JSON.parse(body) : null, match: req.headers['if-match'] });
    if (health === 0) { req.socket.destroy(); return; }
    if (health !== 200) { respond({ message: 'fixture requires authorization' }, health); return; }
    if (path === '/api/v1/plugins') {
      if (method !== 'GET') { respond({ message: '插件列表只允许 GET' }, 405); return; }
      if (pluginState === 'error') { respond({ message: '插件列表读取失败 fixture' }, 503); return; }
      if (pluginState === 'unavailable') { respond({ storeAvailable: false, plugins: [], note: '验收：控制面未接入插件仓库' }); return; }
      respond({ storeAvailable: true, plugins: pluginState === 'empty' ? [] : pluginRows });
      return;
    }
    if (path === '/api/v1/plugins/catalog') {
      if (catalogState === 'none') {
        respond({ catalogAvailable: false, source: 'none', entries: [], note: '验收：当前发行未携带内置插件目录' });
        return;
      }
      respond({
        catalogAvailable: true,
        source: 'bundled',
        entries: [
          {
            id: 'com.mobihop.file-transfer', name: '文件传输', version: '0.5.1',
            description: '验收内置插件', publisher: 'MobiHop', pluginType: 'application-adapter',
            runtime: 'native-companion', permissions: ['native_rpc', 'network_read'],
            platforms: ['windows', 'linux'], platform: 'windows', platformSupported: true,
            packageSha256: null, packageSizeBytes: 3549184, unsigned: true, signatureKeyId: null,
            installedVersion: null, installedState: null, action: 'install',
          },
          {
            id: 'com.mobihop.remote-desktop', name: '远程桌面', version: '0.5.1',
            description: '验收内置插件', publisher: 'MobiHop', pluginType: 'application-adapter',
            runtime: 'native-companion', permissions: ['native_rpc'],
            platforms: ['windows'], platform: 'windows', platformSupported: true,
            packageSha256: null, packageSizeBytes: 4746752, unsigned: true, signatureKeyId: null,
            installedVersion: null, installedState: null, action: 'install',
          },
          {
            id: 'com.mobihop.relay-deploy', name: '中继部署', version: '0.1.0',
            description: '验收内置插件', publisher: 'MobiHop', pluginType: 'application-adapter',
            runtime: 'native-companion', permissions: ['native_rpc', 'native_data_dir', 'relay_apply'],
            platforms: ['windows'], platform: 'windows', platformSupported: true,
            packageSha256: null, packageSizeBytes: 6291456, unsigned: true, signatureKeyId: null,
            installedVersion: null, installedState: null, action: 'install',
          },
        ],
      });
      return;
    }
    // Phase 3：审计 / 收敛 / 回滚 / 撤销 / 详情夹具。
    if (path === '/api/v1/plugins/audit') {
      respond({ entries: [{ tsMs: Date.now(), event: 'enable', pluginId: 'hello-ui', version: '1.2.3', state: 'enabled', trust: 'signed' }], total: 1 });
      return;
    }
    if (path === '/api/v1/plugins/enforce' && method === 'POST') {
      respond({ revoked: [], skipped: [] });
      return;
    }
    const adminAction = path.match(/^\/api\/v1\/plugins\/([^/]+)\/(rollback|revoke)$/);
    if (adminAction && method === 'POST') {
      const plugin = pluginRows.find((entry) => entry.id === decodeURIComponent(adminAction[1]));
      if (!plugin) { respond({ message: '插件不存在 fixture' }, 404); return; }
      const parsed = body ? JSON.parse(body) : {};
      if (!parsed.confirm) { respond({ message: 'requires confirm=true' }, 400); return; }
      if (adminAction[2] === 'revoke') { plugin.state = 'revoked'; plugin.grantedPermissions = []; }
      else { plugin.version = '0.9.0'; }
      respond({ plugin, warnings: [] });
      return;
    }
    const detailMatch = path.match(/^\/api\/v1\/plugins\/([^/]+)$/);
    if (detailMatch && method === 'GET') {
      const plugin = pluginRows.find((entry) => entry.id === decodeURIComponent(detailMatch[1]));
      // 非已知插件（如 trust）落到后续路由处理。
      if (plugin) {
        respond({
          plugin,
          entrypoint: 'plugin.wasm',
          packageHash: 'b'.repeat(64),
          supportedOs: ['windows', 'linux', 'macos'],
          history: [{ version: '0.9.0', packageHash: 'a'.repeat(64), trust: 'signed', installedAtMs: 1761000000000 }],
        });
        return;
      }
    }
    const pluginMutation = path.match(/^\/api\/v1\/plugins\/([^/]+)\/(enable|disable)$/);
    if (pluginMutation) {
      const plugin = pluginRows.find((entry) => entry.id === decodeURIComponent(pluginMutation[1]));
      if (!plugin) { respond({ message: '插件不存在 fixture' }, 404); return; }
      if (method !== 'POST') { respond({ message: '插件操作只允许 POST' }, 405); return; }
      const parsed = body ? JSON.parse(body) : {};
      if (pluginMutation[2] === 'disable') {
        plugin.state = 'disabled';
        respond({ plugin, warnings: [] });
        return;
      }
      if (parsed.allowUnsigned === true) { respond({ message: 'GUI 不得绕过未签名确认' }, 400); return; }
      if (parsed.grantAll === true || Array.isArray(parsed.grantKeys)) { respond({ message: 'GUI 不得整包授予权限' }, 400); return; }
      if (plugin.trust !== 'signed') { respond({ message: `plugin ${plugin.id} is unsigned/unverified; pass --allow-unsigned for local development` }, 409); return; }
      const missing = plugin.requestedPermissions.filter((permission) => !(parsed.grants ?? []).includes(permission));
      if (missing.length) { respond({ message: `required permissions were not granted: ${missing.join(', ')}` }, 409); return; }
      plugin.state = 'enabled';
      respond({ plugin, warnings: [] });
      return;
    }
    const pluginSession = path.match(/^\/api\/v1\/plugins\/([^/]+)\/ui-session(?:\/([^/]+)\/(renew|close))?$/);
    if (pluginSession) {
      const plugin = pluginRows.find((entry) => entry.id === decodeURIComponent(pluginSession[1]));
      if (!plugin) { respond({ message: '插件不存在 fixture' }, 404); return; }
      if (pluginSession[3] === 'close') { respond({ closed: true }); return; }
      if (plugin.state !== 'enabled' || !plugin.hasUi) { respond({ message: '插件未启用或没有沙箱界面' }, 409); return; }
      const session = `fixture-session-${plugin.id}`;
      respond({ session, url: `/plugin-fixture.html?plugin=${encodeURIComponent(plugin.id)}`, expiresAtMs: Date.now() + 3_600_000 });
      return;
    }
    const pluginConfig = path.match(/^\/api\/v1\/plugins\/([^/]+)\/config$/);
    if (pluginConfig) {
      const plugin = pluginRows.find((entry) => entry.id === decodeURIComponent(pluginConfig[1]));
      if (!plugin) { respond({ message: '插件不存在 fixture' }, 404); return; }
      if (!plugin.hasConfig) { respond({ message: 'plugin has no config' }, 404); return; }
      if (method === 'GET') {
        respond({ pluginId: plugin.id, schemaVersion: 1, items: pluginConfigItems, values: pluginConfigValues, warnings: [] });
        return;
      }
      if (method !== 'PUT') { respond({ message: '配置只允许 GET/PUT' }, 405); return; }
      const parsed = body ? JSON.parse(body) : {};
      if (!parsed.values || typeof parsed.values !== 'object') { respond({ message: 'values is required' }, 400); return; }
      const next = { ...pluginConfigValues };
      for (const [key, value] of Object.entries(parsed.values)) {
        const item = pluginConfigItems.find((entry) => entry.key === key);
        if (!item) { respond({ message: `unknown config key: ${key}` }, 400); return; }
        if (item.type === 'enum' && !item.options.includes(value)) { respond({ message: `invalid enum value for ${key}` }, 400); return; }
        if (item.type === 'boolean' && typeof value !== 'boolean') { respond({ message: `invalid boolean value for ${key}` }, 400); return; }
        if (item.type === 'number' && (typeof value !== 'number' || !Number.isFinite(value) || value < item.min || value > item.max)) { respond({ message: `invalid number value for ${key}` }, 400); return; }
        if (item.type === 'string' && (typeof value !== 'string' || value.length < item.minLength || value.length > item.maxLength)) { respond({ message: `invalid string value for ${key}` }, 400); return; }
        next[key] = value;
      }
      pluginConfigValues = next;
      respond({ pluginId: plugin.id, schemaVersion: 1, items: pluginConfigItems, values: pluginConfigValues, warnings: [] });
      return;
    }
    if (path === '/api/v1/plugins/trust') {
      trustReads++;
      if (method !== 'GET') { respond({ message: '信任链只允许 GET' }, 405); return; }
      if (trustState === 'error') { respond({ message: 'trust store is corrupt fixture' }, 503); return; }
      respond(trustState === 'unavailable' ? { storeAvailable: false, keys: [], revokedPackages: [], note: '验收：控制面未接入插件信任库' } : trustState === 'empty' ? { storeAvailable: true, keys: [], revokedPackages: [] } : trustPayload);
      return;
    }
    if (path === '/api/v1/capabilities' && capabilityError) { respond({ message: 'capability fixture unavailable' }, capabilityError); return; }
    if (topologySample && path === '/api/v1/peers') {
      const { peers } = await handleMockRequest(path, { method });
      trafficIncrease += 50000;
      respond({ peers: peers.map((peer) => peer.nodeId === LOCAL_PEER.nodeId ? { ...peer, txBps: (peer.txBps ?? 0) + trafficIncrease } : peer) });
      return;
    }
    if (path === '/api/v1/events' && url.searchParams.get('kind') === 'agent') {
      const events = topologySample ? [{ seq: 987654, tsMs: Date.now(), kind: 'agent', severity: 'info', peer: samplePeer.nodeId, message: 'fixture' }] : [];
      respond({ events, total: events.length, dropped: 0, capacity: 1024 });
      return;
    }
    if (path === '/api/v1/node/config' && method === 'GET' && !bootstrapped) {
      respond({ ...baseConfig, networkName: '', pskConfigured: false, virtualIpv4: null, seeds: [], relays: [], liveApply: null });
      return;
    }
    if (path === '/api/v1/node/runtime' && method === 'GET' && !bootstrapped) { respond({ enabled: false, state: 'paused', supportsRestart: true }); return; }
    if (path === '/api/v1/node/profiles' && method === 'GET' && !bootstrapped) {
      const catalog = await handleMockRequest(path, { method });
      respond({ ...catalog, profiles: catalog.profiles.filter((entry) => !entry.active), activeId: null, currentNetworkName: null }); return;
    }
    if (path.endsWith('/activate') && failActivation) { respond({ message: 'activation conflict fixture' }, 409); return; }
    if (path === '/api/v1/node/config' && method === 'PUT' && configConflict) { respond({ message: 'revision conflict fixture' }, 409); return; }
    if (path === '/api/v1/node/join' && refuseJoin) { respond({ message: '邀请已过期' }, 400); return; }
    if (path === '/api/v1/node/join' && method === 'POST') bootstrapped = true;
    if (path === '/api/v1/node/config' && method === 'GET' && seedless) { respond({ ...await handleMockRequest(path, { method }), seeds: [], relays: [], edgeUrl: 'relay.example.invalid' }); return; }
    if (path === '/api/v1/tunnel/status') { respond({ message: '当前未启用隧道与出口' }, 503); return; }
    if (path === '/api/v1/doctor/latest') {
      try { respond(await handleMockRequest(path, { method })); }
      catch { respond({ message: '还没有报告' }, 404); }
      return;
    }
    if (path === '/api/v1/multi/instances' && multiUnavailable) { respond({ message: '当前不是多网络实例模式（fixture）' }, 503); return; }
    const next = await handleMockRequest(`${path}${url.search}`, { method, headers: req.headers, body });
    respond(next);
  } catch (error) { respond({ message: error.message }, error.status || 400); }
});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const origin = `http://127.0.0.1:${server.address().port}`;
const browser = await launchChrome().catch(async (error) => { server.closeAllConnections(); server.close(); await vite.close(); throw error; });
const page = await newPage(browser.endpoint);
const errors = [];
page.on('Runtime.exceptionThrown', (event) => errors.push(event.exceptionDetails.exception?.description ?? event.exceptionDetails.text));
const has = (text) => `document.body.innerText.includes(${JSON.stringify(text)})`;
const heading = (text) => `(document.querySelector('main h1')?.textContent === ${JSON.stringify(text)} || document.querySelector('.console-gui-nav a[aria-current="page"]')?.textContent.trim() === ${JSON.stringify(text)})`;
const visible = (selector) => `!!document.querySelector(${JSON.stringify(selector)})?.getClientRects().length`;
const enabled = (text) => `[...document.querySelectorAll('button')].some(el=>el.getClientRects().length && !el.matches(':disabled') && [el.textContent.trim(),el.getAttribute('aria-label')].includes(${JSON.stringify(text)}))`;
const required = () => page.evaluate(`[...document.querySelectorAll('input[required],textarea[required],select[required]')].filter(el=>el.getClientRects().length).length`);
const namedDialog = (title) => page.until(`[...document.querySelectorAll('dialog[open]')].at(-1)?.querySelector('h2')?.textContent === ${JSON.stringify(title)}`, title);
async function click(text, selector) { await waitFor(() => page.click(text, selector), `点击 ${text}`); }
async function go(fragment, label) {
  await page.evaluate(`location.hash = ${JSON.stringify(fragment)}`);
  if (label) await page.until(heading(label), label);
}
async function noOverflow(label, selector = '.console-work') {
  await page.until(`document.querySelector(${JSON.stringify(selector)}) !== null`, label);
  const overflow = await page.evaluate(`(() => {const work=document.querySelector(${JSON.stringify(selector)}); return Math.max(document.documentElement.scrollWidth - innerWidth, work.scrollWidth - work.clientWidth);})()`);
  assert.ok(overflow <= 1, `${label} 溢出 ${overflow}px`);
}
function done(label) { console.log(`PASS ${label}`); }

try {
  await page.call('Page.addScriptToEvaluateOnNewDocument', { source: `(() => {
    const context = CanvasRenderingContext2D.prototype;
    const { arc, fill, clearRect } = context;
    const observation = window.topologyTrace = { frames: 0, arcs: {}, points: {} };
    const circle = new WeakMap();
    context.clearRect = function (...args) { observation.frames++; return clearRect.apply(this, args); };
    context.arc = function (...args) { circle.set(this, args.slice(0, 3)); return arc.apply(this, args); };
    context.fill = function (...args) {
      const color = this.fillStyle;
      if (['#e879f9', '#06b6d4', '#c084fc'].includes(color) && circle.has(this)) {
        observation.arcs[color] = circle.get(this);
        if (color !== '#e879f9') {
          const point = circle.get(this).slice(0, 2).map(Math.round).join(',');
          const points = observation.points[color] ??= [];
          if (points.length < 12 && !points.includes(point)) points.push(point);
        }
      }
      return fill.apply(this, args);
    };
  })()` });
  await page.resize(1440, 900, 2);
  await page.call('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-reduced-motion', value: 'reduce' }] });
  await page.nav(origin);
  await page.until(`!!document.querySelector('canvas') && ${has('控制面在线')}`, '概览画布与控制面');
  const canvas = await page.evaluate(`(() => {const canvas = document.querySelector('canvas'); return {width:canvas.width,css:canvas.clientWidth,height:canvas.clientHeight};})()`);
  assert.equal(canvas.width, canvas.css * 2);
  assert.ok(canvas.height >= 215 && canvas.height < 400);
  assert.equal(await page.evaluate(`typeof window.__MHOP_DESKTOP_SHELL__`), 'undefined');
  await page.until(`!!window.topologyTrace.arcs['#e879f9']`, '真实画布已绘制本机节点');
  const coords = await page.evaluate(`(() => {
    const canvas = document.querySelector('canvas');
    const bounds = canvas.getBoundingClientRect();
    const [x, y] = topologyTrace.arcs['#e879f9'];
    return { x: bounds.left + x, y: bounds.top + y, localX: x };
  })()`);
  await page.call('Input.dispatchMouseEvent', { type: 'mousePressed', x: coords.x, y: coords.y, button: 'left', buttons: 1, clickCount: 1 });
  await page.call('Input.dispatchMouseEvent', { type: 'mouseMoved', x: coords.x + 44, y: coords.y + 12, button: 'left', buttons: 1 });
  await page.call('Input.dispatchMouseEvent', { type: 'mouseReleased', x: coords.x + 44, y: coords.y + 12, button: 'left', clickCount: 1 });
  await page.until(`topologyTrace.arcs['#e879f9'][0] > ${coords.localX + 35}`, '拖拽改变拓扑坐标');
  assert.equal(await page.evaluate(visible('dialog[open]')), false);
  await click('在线', '[aria-label="拓扑筛选"] button');
  await page.until(`document.querySelector('canvas')?.getAttribute('aria-label') === '节点拓扑图：${mockPeers.filter((peer) => peer.up).length} 个节点'`, '在线筛选改变画布节点集');
  await click('在线', '[aria-label="拓扑筛选"] button');
  topologySample = true;
  await page.until(`Boolean(topologyTrace.arcs['#06b6d4'] && topologyTrace.arcs['#c084fc'])`, '以 REST 流量增量和智能体事件绘制两种脉冲', 12000)
    .catch(async (error) => { throw new Error(`${error.message}：${JSON.stringify(await page.evaluate('topologyTrace'))}`); });
  await sleep(200);
  assert.deepEqual(await page.evaluate(`Object.values(topologyTrace.points).map(points=>points.length)`), [1, 1]);
  topologySample = false;
  await page.evaluate(`Object.defineProperties(document,{hidden:{configurable:true,value:true},visibilityState:{configurable:true,value:'hidden'}}); document.dispatchEvent(new Event('visibilitychange'));`);
  const hiddenFrames = await page.evaluate(`topologyTrace.frames`);
  await sleep(250);
  assert.equal(await page.evaluate(`topologyTrace.frames`), hiddenFrames);
  await page.evaluate(`delete document.hidden; delete document.visibilityState; document.dispatchEvent(new Event('visibilitychange'));`);
  await page.call('Emulation.setEmulatedMedia', { features: [] });
  await page.until(`topologyTrace.frames > ${hiddenFrames}`, '回到前台恢复拓扑');
  done('Full Canvas 的 DPI、拖拽、筛选、双脉冲及减少动态/后台停帧');

  // P2-2：中继容量公示 + 出站分账（UDP 三桶 + WSS 边缘房间单列桶）。数字与 /metrics 同源（Mock = Rust 夹具）。
  await page.until(has('中继与路径'), '中继与路径卡片');
  assert.ok(await page.evaluate(has('当前经中继')), '应显示当前经中继');
  assert.ok(await page.evaluate(has('中继上限 8.39 Mbps')), '应显示中继上限 Mbps');
  assert.ok(await page.evaluate(has('7f3a9c21')), '应显示中继节点 ID');
  assert.ok(await page.evaluate(has('累计 810 帧')), '四桶总量应为 810（640+120+33+WSS 17）');
  assert.ok(await page.evaluate(has('入站七类分账残差 0 帧')), '入站分账应闭合');
  const relayBuckets = await page.evaluate(`[...document.querySelectorAll('[aria-label="出站流量按路径分账"] li')].map((li) => li.innerText.replace(/\\s+/g, ' ').trim())`);
  assert.equal(relayBuckets.length, 4);
  assert.ok(relayBuckets[0].includes('直连') && relayBuckets[0].includes('640'), relayBuckets[0]);
  assert.ok(relayBuckets[1].includes('中继') && relayBuckets[1].includes('120'), relayBuckets[1]);
  assert.ok(relayBuckets[2].includes('中继代转') && relayBuckets[2].includes('33'), relayBuckets[2]);
  assert.ok(relayBuckets[3].includes('边缘房间') && relayBuckets[3].includes('17'), relayBuckets[3]);
  done('中继档位/上限/出站分账（含 WSS 桶）与 /metrics 同源数字');

  // Phase R-4 + P2-1：远程智能体三页签（会话工作台 → 本机智能体 → 审批与记录）全链路检查。
  await go('remote', '远程智能体');
  await page.until(has('在一个工作台统一管理全网设备的智能体会话'), '远程智能体 会话工作台空态引导');
  await page.until(has('管理本机智能体'), '远程智能体 跳转本机智能体按钮');
  await click('本机智能体', '.console-subnav a');
  await page.until(has('本机智能体发现与共享'), '远程智能体 本机智能体页签');
  await page.until(has('扫描本机智能体'), '远程智能体 扫描按钮');
  await click('审批与记录', '.console-subnav a');
  await page.until(has('智能体 / Host 授权审批'), '远程智能体 审批队列');
  await page.until(has('待审批 1 条'), '远程智能体 待审批数量');
  await page.until(has('appr-demo-1'), '远程智能体 审批编号');
  await page.until(has('智能体协同调用链'), '远程智能体 调用链');
  await page.until(has('host.session.create'), '调用链应包含 Host 会话');
  await page.until(has('host-1760000000000-1'), '调用链应显示 callId');
  await page.until(has('18 ms'), '调用链应显示耗时');
  await click('批准');
  await page.until(has('已批准（待消费）'), '批准后状态');
  done('远程智能体 三页签（工作台/本机智能体/审批与调用链）');

  // 远程开机（WoL）：设置页三张卡 + 概览离线设备快捷开机入口（Mock 数据）。
  await go('settings-wol', '设置');
  await page.until(has('这台电脑'), '远程开机 目标卡');
  await page.until(has('作为辅助设备'), '远程开机 辅助设备卡');
  await page.until(has('我的可开机设备'), '远程开机 控制器卡');
  await page.until(has('已配置，未实测'), '远程开机 未实测状态');
  await page.until(has('目标关机后 MobiHop 也会停止'), '远程开机 关键说明文案');
  await page.until(has('辅助设备在线'), '远程开机 辅助设备在线状态');
  await page.evaluate(`(() => { const btns=[...document.querySelectorAll('button')].filter(el=>el.textContent.trim()==='开机' && el.getClientRects().length); btns.at(-1)?.click(); })()`);
  await page.until(has('这不等于开机成功'), '远程开机 发起唤醒后的真实提示');
  await page.until(has('已发送，等待目标上线'), '远程开机 等待上线状态');
  await go('overview-list', '概览');
  await page.until(has('远程开机'), '概览设备列表 远程开机列');
  await page.until(enabled('开机'), '概览离线设备 开机按钮');
  done('远程开机设置页三卡与概览离线设备开机入口');

  for (const [width, height] of [[1440,900],[1280,800],[1000,640],[900,700],[880,700],[879,700],[768,650],[390,844],[360,640]]) {
    await page.resize(width, height);
    assert.equal(await page.evaluate(visible('.console-rail')), width >= 880);
    assert.equal(await page.evaluate(visible('.console-mobile-menu')), width < 880);
    await noOverflow(`WebUI ${width}`);
  }
  for (const { id, label } of WEB_VIEWS) {
    await click('菜单'); await namedDialog('全部入口');
    assert.equal(await page.evaluate(`document.querySelector('dialog[open] nav').querySelectorAll('a').length`), 12);
    await click(label, '[aria-label="完整控制台窄屏导航"] a');
    await page.until(heading(label), label);
    await noOverflow(`${id} @360`);
    for (const [tab, tabLabel] of webPageInfo(id).tabs) {
      await click(tabLabel, '.console-subnav a');
      await page.until(`document.querySelector('.console-subnav [aria-current="location"]')?.getAttribute('href') === '#${id}-${tab}'`, tabLabel);
      assert.ok(WEB_ROUTES.has(`${id}-${tab}`));
      await noOverflow(`${id}-${tab} @360`);
    }
  }
  done('WebUI 12 个一级入口、31 个页内入口、9 套视口');

  // D8-P2：多网络实例页支持热增删；不提供按实例启停，避免与清单管理双写。
  await go('network-multi', '网络管理');
  await page.until(has('supervisor 运行中'), '多网络 supervisor 状态');
  await page.until(has('家庭网络'), '多网络实例列表');
  await page.until(has('TUN 接口已被占用（mock 样本）'), '失败实例错误');
  assert.ok(await page.evaluate(has('实验网络')), '应展示禁用实例');
  assert.ok(await page.evaluate(has('添加实例')), '应提供热添加入口');
  assert.equal(await page.evaluate(`[...document.querySelectorAll('button')].some(el => /启动实例|停止实例/.test(el.textContent))`), false, '不提供按实例启停');
  await click('添加实例');
  await page.until(has('实例配置文件路径'), '热添加表单');
  assert.ok(await page.evaluate(has('添加并启动')), '表单应有确认按钮');
  await click('取消');
  done('多网络实例页展示 supervisor/实例并提供热添加表单');

  multiUnavailable = true;
  await page.nav(`${origin}/#network-multi`);
  await page.until(heading('网络管理'), '网络管理');
  await page.until(has('当前节点不是多网络实例模式'), '503 明确提示未启用');
  await page.until(has('当前不是多网络实例模式（fixture）'), '503 原始原因');
  assert.equal(await page.evaluate(has('supervisor 运行中')), false, '503 时不得显示陈旧成功状态');
  multiUnavailable = false;
  await click('刷新');
  await page.until(has('supervisor 运行中'), '恢复后刷新');
  done('多网络实例 503 明确提示未启用，不伪造空列表');

  catalogState = 'ready';
  await page.nav(`${origin}/#plugins`);
  await page.until(heading('插件'), '插件中心');
  await click('获取插件');
  await page.until(has('安装包内置插件'), 'WebUI 获取插件页签展示内置目录');
  assert.ok(
    (await page.evaluate(`document.querySelectorAll('[data-builtin-plugin-id]').length`)) >= 2,
    'WebUI 获取插件页签至少列出两个官方内置插件',
  );
  assert.ok(await page.evaluate(has('官方内置')), '内置插件必须标注来源');
  const writesBeforeTrust = payloads.length;
  await click('信任链');
  for (const [state, expected] of [
    ['unavailable', '控制面未接入插件信任库'],
    ['empty', '可信库为空，尚未信任任何公钥'],
    ['error', '信任链读取失败'],
  ]) {
    trustState = state;
    await click('刷新信任链');
    await page.until(has(expected), `信任链 ${state}`);
    if (state === 'error') {
      assert.ok(await page.evaluate(has('这不是“空信任库”')));
      await click('重试');
      await page.until(has('信任链读取失败'), '503 后保持错误态');
    }
  }
  trustState = 'populated';
  const readsBeforeRetry = trustReads;
  await click('刷新信任链');
  await page.until(has('验收发布者'), '刷新后展示真实快照');
  assert.ok(trustReads > readsBeforeRetry);
  for (const text of ['活动中', '已撤销', 'A1B2C3D4E5F60718', '旧发布者', trustPayload.revokedPackages[0].packageHash, '验收撤销构建', '撤销时间：']) {
    assert.ok(await page.evaluate(has(text)), `信任链缺少 ${text}`);
  }
  assert.ok(await page.evaluate(`[...document.querySelectorAll('button')].some(el=>el.textContent.trim() === '查看公钥')`));
  assert.equal(await page.evaluate(`document.body.innerText.includes(${JSON.stringify(trustPayload.keys[0].publicKey)})`), false, '公钥默认收起');
  await click('查看公钥');
  await page.until(has(trustPayload.keys[0].publicKey), '展开公钥');
  assert.ok(await page.evaluate(has(trustPayload.keys[0].publicKey)), '展开后公钥完整可见');
  assert.equal(await page.evaluate(`[...document.querySelectorAll('button')].find(el=>el.textContent.trim() === '收起公钥').getAttribute('aria-expanded')`), 'true');
  await click('收起公钥');
  assert.equal(await page.evaluate(`document.body.innerText.includes(${JSON.stringify(trustPayload.keys[0].publicKey)})`), false);
  await page.evaluate(`Object.defineProperty(navigator, 'clipboard', { configurable: true, value: undefined })`);
  await click('复制哈希');
  await page.until(has('当前环境不支持剪贴板 API；请检查页面权限或手动选择文本复制。'), '剪贴板 API 缺失可见');
  await page.evaluate(`Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: () => Promise.reject(new Error('denied')) } })`);
  await click('复制哈希');
  await page.until(has('复制失败；请检查浏览器剪贴板权限后手动选择文本复制。'), '剪贴板拒绝可见');
  await click('查看公钥');
  await page.evaluate(`Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: (text) => { window.copiedTrustText = text; return Promise.resolve(); } } })`);
  await click('复制公钥');
  await page.until(`window.copiedTrustText === ${JSON.stringify(trustPayload.keys[0].publicKey)}`, '公钥复制内容准确');
  assert.equal(payloads.length, writesBeforeTrust, '信任链页面不得发出任何写请求');
  await page.resize(360, 640);
  await noOverflow('信任链 @360');
  await page.resize(1440, 900, 2);
  trustState = 'unavailable';
  done('信任链未接入/空库/503/有记录四态、展开收起、复制与只读边界');

  // 修复：插件安装/升级后回到未启用，「打开界面」不得是禁用的假按钮：
  // 改为「启用并打开」，审阅权限并启用成功后自动打开面板。
  pluginState = 'ready';
  resetPluginRows();
  await page.nav(`${origin}/?pending-open=1#plugins`);
  await page.until(heading('插件'), '插件中心');
  await page.until(has('待启用界面'), '未启用插件夹具');
  const pendingRowText = await page.evaluate(`document.querySelector('[data-plugin-id="disabled-ui"]')?.innerText ?? ''`);
  assert.match(pendingRowText, /启用并打开/, '未启用插件应提供启用并打开入口');
  const pendingEnableStart = payloads.length;
  await click('启用并打开', '[data-plugin-id="disabled-ui"] button');
  await namedDialog('审阅并启用插件');
  await click('授权并启用', 'dialog[open] button');
  await page.until(visible('#plugin-ui-frame'), '启用成功后自动打开插件界面');
  assert.ok(payloads.slice(pendingEnableStart).some((entry) => entry.path === '/api/v1/plugins/disabled-ui/enable'), '必须走权限审阅后的 enable');
  assert.ok(payloads.slice(pendingEnableStart).some((entry) => entry.path === '/api/v1/plugins/disabled-ui/ui-session'), '启用后必须签发 UI session');
  await click('关闭界面', '#plugin-ui-frame button');
  await page.until(`!document.querySelector('#plugin-ui-frame')`, '关闭插件界面');
  done('升级/安装后未启用：启用并打开闭环与自动滚动定位');

  // P2-6 Phase B：WebUI 完整配置编辑器（四类控件）与同一端点的写入。
  pluginState = 'ready';
  resetPluginRows();
  await page.nav(`${origin}/?plugin-config=1#plugins`);
  await page.until(heading('插件'), '插件中心');
  await page.until(has('Hello 界面'), '插件配置夹具');
  await click('配置', '[data-plugin-id="hello-ui"] button');
  await namedDialog('配置 Hello 界面');
  await page.until(visible('dialog[open] #plugin-config-mode'), '插件配置表单加载');
  await page.fill('dialog[open] #plugin-config-mode', 'safe');
  await page.evaluate(`document.querySelector('dialog[open] #plugin-config-verbose').click()`);
  await page.fill('dialog[open] #plugin-config-label', 'acceptance');
  await page.fill('dialog[open] #plugin-config-retry', '5');
  await page.resize(360, 640);
  await noOverflow('WebUI 插件配置 @360', 'dialog[open]');
  const configStart = payloads.length;
  await click('保存配置', 'dialog[open] button');
  await page.until(has('已保存到节点'), '插件配置保存成功');
  const configWrite = payloads.slice(configStart).find((entry) => entry.path === '/api/v1/plugins/hello-ui/config');
  assert.deepEqual(configWrite?.body, { values: { mode: 'safe', verbose: true, label: 'acceptance', retry: 5 } }, '完整配置必须提交全部有效值');
  await page.key('Escape');
  await page.until(`!document.querySelector('dialog[open]')`, '关闭配置弹窗');
  await page.resize(1440, 900, 2);
  done('WebUI 插件配置四类控件、保存与 360 宽布局');

  // Phase 3：概览条 / 搜索筛选 / 详情抽屉（历史+回滚+审计）/ 信任收敛。
  pluginState = 'ready';
  resetPluginRows();
  await page.nav(`${origin}/#plugins`);
  await page.until(heading('插件'), '插件中心');
  await page.until(has('Hello 界面'), '插件列表夹具');
  assert.ok(await page.evaluate(has('已安装')) && await page.evaluate(has('运行中')), '概览条必须展示安装/运行计数');
  await page.fill('input[aria-label="搜索插件"]', 'Hello');
  await page.until(`document.querySelectorAll('[data-plugin-id]').length === 1`, '搜索只保留匹配插件');
  await page.fill('input[aria-label="搜索插件"]', 'zzz-none');
  await page.until(has('没有匹配的插件'), '无匹配必须有独立空态');
  await page.fill('input[aria-label="搜索插件"]', '');
  await page.until(`document.querySelectorAll('[data-plugin-id]').length > 1`, '清空搜索恢复列表');
  await click('详情', '[data-plugin-id="hello-ui"] button');
  await namedDialog('Hello 界面');
  await page.until(has('版本历史'), '详情抽屉展示版本历史');
  await page.until(has('审计时间线'), '详情抽屉展示审计时间线');
  await page.until(visible('dialog[open]'), '详情抽屉打开');
  const rollbackStart = payloads.length;
  await click('回滚到上一版本', 'dialog[open] button');
  await page.until(has('确认回滚到上一历史版本'), '回滚需二次确认');
  await click('确认', 'dialog[open] button');
  await page.until(has('已回滚到'), '回滚成功提示');
  assert.ok(payloads.slice(rollbackStart).some((entry) => entry.path === '/api/v1/plugins/hello-ui/rollback' && entry.body?.confirm === true), '回滚必须带 confirm');
  await page.key('Escape');
  await page.until(`!document.querySelector('dialog[open]')`, '关闭详情抽屉');
  await click('信任链');
  const enforceStart = payloads.length;
  await click('按信任库收敛');
  await page.until(has('没有需要撤销的插件'), '收敛完成提示');
  assert.ok(payloads.slice(enforceStart).some((entry) => entry.path === '/api/v1/plugins/enforce'), '收敛必须调用 enforce 端点');
  done('WebUI 插件概览条/搜索筛选/详情抽屉回滚审计/信任收敛');

  await go('mesh-list', '概览');
  await page.until(visible('table[ class ] tbody button'), '旧书签打开设备列表');
  await page.evaluate(`new Promise((resolve)=>requestAnimationFrame(()=>requestAnimationFrame(resolve)))`);
  await page.evaluate(`document.querySelector('tbody button').focus()`);
  assert.equal(await page.evaluate(`document.activeElement?.matches('tbody button')`), true);
  await page.key('Enter');
  await page.until(visible('dialog[open]'), '键盘进入设备详情');
  await page.key('Escape');
  await page.until('document.activeElement?.matches("tbody button")', '返回设备名焦点');
  await click('拓扑图');
  await page.until(visible('canvas'), '切回拓扑');
  await page.evaluate('history.back()');
  await page.until(visible('tbody button'), '历史返回保留列表意图');
  await go('diagnostics', '日志与排障');
  await page.until(has('最近路径切换（直连 ⇄ 中继）'), '日志与排障页路径切换区块');
  await page.until(has('打洞成功 → 直连'), '路径切换原因与证据');
  await go('diagnostics-stun', '网络体检与优化');
  await click('发起 STUN 穿透测试');
  await page.until(has('共识映射地址'), 'STUN 有测量记录');
  await go('scenarios', '网络体检与优化');
  await page.until(has('内置网络优化场景'), '旧 scenarios 书签落到优化场景方案');
  await page.until(has('低延迟直连优先'), '内置低延迟直连优先场景');
  await page.until(has('生产节点安全加固'), '内置安全加固场景');
  await click('保存当前配置为方案');
  await namedDialog('保存当前调优参数为场景方案');
  await page.fill('dialog[open] input[required]', '公司 Wi-Fi 调优');
  await click('保存方案', 'dialog[open] button');
  await page.until(has('已保存自定义优化方案「公司 Wi-Fi 调优」'), '自定义方案保存成功');
  await page.until(has('公司 Wi-Fi 调优'), '自定义方案列表展示');
  await go('sandbox', '安全');
  await page.until(has('远端可访问目录白名单'), '旧沙箱链接');
  await go('security-audit');
  await page.until(has('历史审计日志'), '审计独立入口');
  await go('routing-exit');
  await page.until(has('当前未启用隧道与出口'), '出口 503 原因');
  done('旧书签、历史、拓扑键盘详情、STUN、只读出口');

  await page.evaluate(`document.querySelector('[aria-keyshortcuts]').focus()`);
  await page.key('k', 2);
  await namedDialog('查找功能');
  assert.equal(await page.evaluate(`document.activeElement?.type`), 'search');
  await page.fill('dialog[open] input[type=search]', 'MTU');
  await page.until(`document.querySelector('.console-search-results a')?.getAttribute('href') === '#network-profiles'`, 'MTU 定位');
  await click('网络配置档案', '.console-search-results a strong');
  await page.until(`location.hash === '#network-profiles'`, '搜索仅定位设置');
  // 清空档案，验证未创建网络时不渲染「当前网络连接与到达点设置」及任何配置输入框。
  await page.evaluate(`fetch('/api/v1/node/profiles').then((response) => response.json()).then(async (catalog) => {
    for (const profile of catalog.profiles) await fetch('/api/v1/node/profiles/' + encodeURIComponent(profile.id), { method: 'DELETE' });
  })`);
  // 查询参数强制整页重载，避免只改 hash 时保留删除前的 React 缓存。
  await page.nav(`${origin}/?profiles-empty=1#network-profiles`);
  await page.until(has('还没有保存的档案'), '无档案空态');
  await page.until(`${has('还没有保存的档案')} && !${has('连接与到达点设置')}`, '无档案时收起连接设置');
  assert.equal(await page.evaluate(`!!document.querySelector('input[name=mtu]')`), false, '无档案时不得显示配置输入框');
  await click('创建网络');
  await namedDialog('创建网络');
  await page.fill('dialog[open] input[required]', '网络管理验收网络');
  const createLabel = await page.evaluate(`[...document.querySelectorAll('dialog[open] button[type=submit]')].at(-1).textContent.trim()`);
  await click(createLabel);
  await page.until(has('当前激活档案「网络管理验收网络」的连接与到达点设置'), '创建并激活后显示连接设置');
  assert.equal(await page.evaluate(has('参与组网认证')), false, '字段说明不常驻在输入框下方');
  assert.equal(await page.evaluate(`!!document.querySelector('a[href="#relay-edge-ips"]')`), false, '中继卡片不显示优选清单跳转');
  await page.evaluate(`document.querySelector('button[aria-label^="网络标识 说明"]')?.click()`);
  await page.until(has('参与组网认证'), '字段名旁气泡展示说明');
  // 删除当前激活档案必须同步停节点、清空网络，不能留下仍在运行的孤儿网络。
  await click('删除档案');
  await namedDialog('删除当前激活档案「网络管理验收网络」？');
  await click('删除并停止节点');
  await page.until(has('已删除当前激活档案：节点已停止并清空入网配置。'), '删除激活档案后停节点');
  await page.until(has('还没有可运行的网络'), '删除后回到未组网状态');
  await page.until(`!${has('连接与到达点设置')}`, '删除后收起连接设置');
  assert.equal(await page.evaluate(has('历史遗留孤儿配置')), false, '删除不得留下孤儿网络');
  await click('创建网络');
  await namedDialog('创建网络');
  await page.fill('dialog[open] input[required]', '网络管理验收网络');
  const recreateLabel = await page.evaluate(`[...document.querySelectorAll('dialog[open] button[type=submit]')].at(-1).textContent.trim()`);
  await click(recreateLabel);
  await page.until(has('当前激活档案「网络管理验收网络」的连接与到达点设置'), '重新创建后恢复连接设置');
  await click('高级网络与系统参数（可选，默认折叠）', 'summary span');
  const mtu = 'input[name=mtu]';
  await page.until(`!document.querySelector('${mtu}')?.disabled && !!document.querySelector('${mtu}')`, '可编辑 MTU');
  await page.fill(mtu, '1320');
  await page.until(has('中继与到达点'), '到达点表单同页显示');
  await click('配置版本', '.console-subnav a');
  await page.until(has('配置版本与快照'), '切换页签保留草稿');
  await click('网络配置档案', '.console-subnav a');
  await page.until(`document.querySelector('${mtu}')?.value === '1320'`, '页内切换保留草稿');
  configConflict = true;
  await click('保存（需重启）'); await namedDialog('保存（需重启）'); await click('保存（需重启）');
  await page.until(has('节点配置已被其他操作修改，草稿已保留'), '409 冲突保护');
  assert.equal(await page.evaluate(`document.querySelector('${mtu}').value`), '1320');
  assert.ok(payloads.some((entry) => entry.method === 'PUT' && entry.path === '/api/v1/node/config' && entry.match && entry.body.mtu === 1320));
  assert.equal(await page.evaluate(enabled('保存（需重启）')), false);
  configConflict = false;
  await page.resize(360, 640);
  const navigateAway = async () => { await click('菜单'); await click('概览', '[aria-label="完整控制台窄屏导航"] a'); await namedDialog('有未保存的修改'); };
  await navigateAway(); await click('继续编辑');
  assert.equal(await page.evaluate('location.hash'), '#network-profiles');
  await navigateAway(); await click('放弃修改并离开');
  await page.until(heading('概览'), '主动放弃草稿');
  await go('network-revisions', '网络管理');
  await page.until(enabled('导入为草稿'), '配置导入入口');
  const versioned = { version: 1, kind: 'mobihop.node-config', config: {
    networkName: baseConfig.networkName, listen: baseConfig.listen, seeds: baseConfig.seeds,
    virtualIpv4: baseConfig.virtualIpv4, virtualIpv4Auto: baseConfig.virtualIpv4Auto, virtualIpv6: baseConfig.virtualIpv6,
    nodeAlias: baseConfig.nodeAlias, portMapping: baseConfig.portMapping, mtu: 1320,
  } };
  async function importDocument(doc) {
    await page.evaluate(`(() => {
      const field = document.querySelector('input[type=file]');
      const files = new DataTransfer();
      files.items.add(new File([${JSON.stringify(JSON.stringify(doc))}], 'mobihop-config.json', { type: 'application/json' }));
      field.files = files.files;
      field.dispatchEvent(new Event('change', { bubbles: true }));
    })()`);
  }
  const configWritesBeforeImport = payloads.length;
  await importDocument({ ...versioned, config: { ...versioned.config, psk: 'test-only' } });
  await page.until(has('导入文件包含不允许的秘密字段'), '导入拒绝秘密字段');
  await importDocument(versioned);
  await page.until(has('已载入配置草稿'), '导入为本地草稿');
  assert.equal(payloads.length, configWritesBeforeImport);
  await click('校验配置'); await page.until(has('校验通过，尚未写入'), '校验不落盘');
  await click('保存（需重启）'); await namedDialog('保存（需重启）'); await click('保存（需重启）');
  await page.until(has('配置已保存'), '保存后显示重启影响');
  assert.ok(await page.evaluate(`/待重启：[^\\n]*MTU/.test(document.body.innerText)`), '保存后应提示 MTU 待重启');
  await click('回滚到上一版本'); await namedDialog('恢复上一版配置？'); await click('回滚');
  await page.until(has('已恢复上一版'), '回滚成功');
  assert.ok(payloads.some(({ path, match }) => path === '/api/v1/node/config/rollback' && match));
  done('脱敏导入、校验、待重启提示及带修订号回滚');

  await go('routing-transport', '路由与子网');
  await page.until(`document.querySelector('input[title="窗口丢包率高于此值算「差」"]')?.value === '${mockPolicy.thresholds.lossBad * 100}'`, '传输策略阈值');
  const loss = 'input[title="窗口丢包率高于此值算「差」"]';
  await page.fill(loss, '29');
  await sleep(5300);
  assert.equal(await page.evaluate(`document.querySelector(${JSON.stringify(loss)}).value`), '29');
  await click('出口状态', '.console-subnav a'); await click('传输策略', '.console-subnav a');
  assert.equal(await page.evaluate(`document.querySelector(${JSON.stringify(loss)}).value`), '29');
  await page.until(has('质量劣化 → WSS'), '档位切换证据');
  await page.until(has('末窗丢包 31.0%'), '判定所用实测值');
  await page.until(has('打洞成功 → 直连'), '路径层切换记录');
  await click('放弃阈值草稿');
  done('搜索、带修订号保存、409 不覆盖、离页确认、阈值轮询保留草稿');

  // Phase 4：中继部署收口到官方内置插件（com.mobihop.relay-deploy）；旧书签兼容落到插件中心。
  await go('relay', '插件');
  await page.until(has('插件扩展中心'), '旧中继部署书签落到插件中心');
  await go('relay-edge-ips', '插件');
  await page.until(has('插件扩展中心'), '旧边缘优选书签落到插件中心');
  await go('relay-deploy', '插件');
  await page.until(has('插件扩展中心'), '旧部署方式书签落到插件中心');
  // 网络管理仍开箱即用：到达点卡片、实例选用、固定连接 IP 下拉都还在。
  await go('network-profiles', '网络管理');
  await click('中继与到达点', 'summary span');
  await page.until(visible('select[aria-label="边缘房间模式"]'), '展开中继与到达点后显示边缘模式');
  await page.until(has('前往插件中心安装中继部署'), '未启用插件时给出安装引导');
  await page.until(has('从已部署 / 同网共享的边缘中继快速选用'), '已部署实例下拉仍可用');
  done('中继部署收口插件中心：旧书签兼容、网络管理到达点开箱即用与智能引导');


  await page.nav(`${origin}/mini`);
  await page.resize(600, 760);
  await page.until(heading('概览'), '/mini 保留');
  await page.until(visible('canvas'), '快速面板 Canvas');
  await page.until(has('中继上限 8.39 Mbps'), 'GUI 中继上限');
  assert.ok(await page.evaluate(has('当前经中继')), 'GUI 应显示当前经中继');
  assert.ok(await page.evaluate(has('中继代转')), 'GUI 应显示三桶分账');
  assert.equal(await page.evaluate(`document.querySelectorAll('.console-gui-nav a').length`), 6);
  for (const [width, height] of [[600,760],[460,583]]) {
    await page.resize(width, height);
    for (const { label } of GUI_VIEWS) {
      await click(label, '.console-gui-nav a'); await page.until(heading(label), label); await noOverflow(`GUI ${label} @${width}`, '.console-gui-main');
      assert.equal(
        await page.evaluate(`document.documentElement.scrollHeight <= innerHeight + 1 && document.body.scrollHeight <= innerHeight + 1`),
        true,
        `GUI ${label} @${width} 不应出现页面级第二根滚动条`,
      );
    }
  }
  await click('打开设置与更多'); await namedDialog('更多');
  for (const title of ['设备与 Token', '设置']) {
    await click(title, 'dialog[open] button');
    assert.equal(await page.evaluate(`document.querySelector('dialog[open] [aria-pressed=true]')?.textContent`), title);
  }
  assert.equal(await page.evaluate(`[...document.querySelectorAll('dialog[open] button')].some((el) => el.textContent?.trim() === '日志与事件')`), false, '更多抽屉不再重复日志与事件入口');
  await page.key('Escape');
  await page.until(`document.activeElement?.getAttribute('aria-label') === '打开设置与更多'`, '关闭抽屉恢复焦点');
  await click('网络管理', '.console-gui-nav a');
  await page.until(`document.querySelector('a[href="/#network-profiles"]') !== null`, '快速面板专业跳转');
  await page.evaluate(`window.__MHOP_DESKTOP_SHELL__ = {mode:'panel',label:'console',frameless:false};window.__TAURI__={core:{invoke:(command,args)=>{window.testInvocation={command,args};return Promise.resolve()}}}`);
  await click('查看专业连接设置与到达点');
  assert.deepEqual(await page.evaluate('window.testInvocation'), { command: 'mh_open_full_console_at', args: { hash: 'network-profiles' } });
  assert.equal(await page.evaluate('location.pathname'), '/mini');
  await page.evaluate(`window.__TAURI__.core.invoke = () => Promise.reject(new Error('desktop test unavailable'))`);
  await click('打开设置与更多'); await namedDialog('更多'); await click('查看完整设置');
  await page.until(`!!document.querySelector('dialog[open] #mh-shell-error[role="alert"]')`, '跨端开窗失败保留当前窗口、在抽屉内提示');
  assert.equal(await page.evaluate('location.pathname'), '/mini');
  await page.key('Escape');
  done('GUI 6 个入口、2 个抽屉、两套尺寸与桌面目标片段');

  // P2-6 Phase A：GUI 插件列表的真实状态夹具、启停 API 与按条件打开沙箱界面。
  catalogState = 'ready';
  pluginState = 'unavailable';
  await page.resize(360, 640);
  await page.nav(`${origin}/gui#plugins`);
  await page.until(heading('插件列表'), 'GUI 插件列表');
  assert.deepEqual(
    await page.evaluate(`[...document.querySelectorAll('.console-gui-nav a')].map((el) => el.textContent.trim())`),
    ['概览', '网络管理', '插件列表', '远程会话', '智能体协同', '日志与事件'],
  );
  await page.until(has('控制面未接入插件仓库'), '插件仓库未接入状态');
  await noOverflow('GUI 插件仓库未接入 @360', '.console-gui-main');
  pluginState = 'empty';
  await click('重新读取');
  await page.until(has('还没有安装插件'), '插件空列表状态');
  await page.until(has('官方内置插件'), 'GUI 空列表展示内置插件');
  assert.ok(
    (await page.evaluate(`document.querySelectorAll('[data-builtin-plugin-id]').length`)) >= 2,
    'GUI 空列表至少列出两个官方内置插件',
  );
  assert.ok(await page.evaluate(has('未签名')), '内置插件必须标注未签名');
  await noOverflow('GUI 插件空列表 @360', '.console-gui-main');
  pluginState = 'error';
  await click('重新读取');
  await page.until(has('插件列表加载失败'), '插件读取失败状态');
  await page.until(has('插件列表读取失败 fixture'), '插件读取失败保留原始原因');
  await noOverflow('GUI 插件读取失败 @360', '.console-gui-main');
  pluginState = 'ready';
  resetPluginRows();
  await click('重试');
  await page.until(has('Hello 界面'), '插件列表夹具');
  const pluginRowText = (id) => page.evaluate(`document.querySelector('[data-plugin-id="${id}"]')?.innerText ?? ''`);
  assert.match(await pluginRowText('hello-ui'), /已启用/);
  assert.match(await pluginRowText('hello-ui'), /打开界面/);
  assert.doesNotMatch(await pluginRowText('disabled-ui'), /打开界面/);
  assert.doesNotMatch(await pluginRowText('no-ui'), /打开界面/);
  assert.ok(await page.evaluate(has('此插件没有沙箱界面')), '无界面插件应明确说明');
  await page.until(visible('[data-plugin-id="hello-ui"] [data-gui-plugin-config]'), 'GUI 插件快速设置');
  assert.equal(await page.evaluate(`document.querySelector('[data-plugin-id="hello-ui"] [data-gui-plugin-config] select')?.value`), 'fast');
  const guiConfigStart = payloads.length;
  await page.fill('[data-plugin-id="hello-ui"] [data-gui-plugin-config] select', 'safe');
  await page.until(`document.querySelector('[data-plugin-id="hello-ui"]')?.innerText.includes('已保存')`, 'GUI 插件配置保存成功');
  assert.deepEqual(
    payloads.slice(guiConfigStart).find((entry) => entry.path === '/api/v1/plugins/hello-ui/config')?.body,
    { values: { mode: 'safe', verbose: false, label: 'hello', retry: 2 } },
    'GUI 只切换 enum，但必须提交完整有效值包',
  );
  assert.equal(await page.evaluate(`document.querySelector('[data-plugin-id="hello-ui"] [data-gui-plugin-config] select')?.value`), 'safe');
  await noOverflow('GUI 插件列表 @360', '.console-gui-main');
  const enableStart = payloads.length;
  await click('启用', '[data-plugin-id="disabled-ui"] button');
  await page.until(has('待启用界面 已启用'), 'GUI 启用插件成功');
  await page.until(`document.querySelector('[data-plugin-id="disabled-ui"]')?.innerText.includes('打开界面')`, '启用后出现打开按钮');
  const enableWrite = payloads.slice(enableStart).find((entry) => entry.path === '/api/v1/plugins/disabled-ui/enable');
  assert.deepEqual(enableWrite?.body, { grants: [] }, 'GUI 只能提交已授予权限，不能整包授权');
  await click('打开界面', '[data-plugin-id="disabled-ui"] button');
  await namedDialog('待启用界面');
  await page.until(visible('dialog[open] iframe'), 'GUI 插件沙箱 iframe');
  assert.match(await page.evaluate(`document.querySelector('dialog[open] iframe')?.getAttribute('src') ?? ''`), /plugin-fixture\.html/);
  await noOverflow('GUI 插件界面 @360', '.console-gui-main');
  await page.key('Escape');
  await page.until(`!document.querySelector('dialog[open]')`, '关闭插件沙箱');
  await click('停用', '[data-plugin-id="disabled-ui"] button');
  await page.until(has('待启用界面 已停用'), 'GUI 停用插件成功');
  await page.until(`!document.querySelector('[data-plugin-id="disabled-ui"]')?.innerText.includes('打开界面')`, '停用后移除打开按钮');
  // Phase 2：需授权/未签名插件不再渲染必然失败的"启用"按钮，改为完整控制台入口，且不发请求。
  const needsGrantStart = payloads.length;
  assert.ok(await page.evaluate(`[...document.querySelectorAll('[data-plugin-id="needs-grant"] a')].some((el) => el.textContent.trim() === '去完整控制台授权' && el.getAttribute('href') === '/#plugins')`), '需授权插件必须给完整控制台授权入口');
  assert.equal(await page.evaluate(`[...document.querySelectorAll('[data-plugin-id="needs-grant"] button')].some((el) => el.textContent.trim() === '启用')`), false, '需授权插件不得渲染启用按钮');
  assert.equal(payloads.slice(needsGrantStart).some((entry) => entry.path === '/api/v1/plugins/needs-grant/enable'), false, 'GUI 不得对需授权插件发必然失败的 enable');
  const unsignedStart = payloads.length;
  assert.ok(await page.evaluate(`[...document.querySelectorAll('[data-plugin-id="unsigned-ui"] a')].some((el) => el.textContent.trim() === '去完整控制台授权')`), '未签名插件给完整控制台入口');
  assert.equal(payloads.slice(unsignedStart).some((entry) => entry.path === '/api/v1/plugins/unsigned-ui/enable'), false, 'GUI 不得对未签名插件发 enable（不携带 allowUnsigned）');
  // 运行健康徽章：与 registry 状态分离，避免"已启用"被误读成"在运行"。
  assert.match(await pluginRowText('hello-ui'), /运行中/, '已启用且在跑的插件显示运行中');
  assert.match(await pluginRowText('wasm-unsupported'), /不可用/, '无 Wasm 宿主的插件显示不可用');
  done('GUI 插件列表空/不可达/失败/卸载态、启停、按条件打开沙箱与开关语义/健康徽章');

  const requestsBefore = payloads.length;
  bootstrapped = false;
  failActivation = true;
  await page.nav(`${origin}/gui`);
  await page.until(enabled('创建网络'), '未组网开始操作');
  const actions = await page.evaluate(`Array.from(document.querySelector('[aria-label="当前网络和快速操作"]').querySelectorAll('button'),el=>el.textContent.trim())`);
  assert.deepEqual(actions, ['创建网络', '加入网络']);
  await click('创建网络'); await namedDialog('创建网络');
  assert.equal(await required(), 1);
  await page.until(visible('select[aria-label="从已部署实例选用 WSS 边缘房间地址"]'), '创建弹窗拉取已部署 WSS 实例');
  assert.ok(await page.evaluate(`document.querySelector('select[aria-label="从已部署实例选用 WSS 边缘房间地址"]')?.options.length > 1`), '已部署的 CF 盲中继应出现在下拉中');
  assert.equal(await page.evaluate(`document.querySelector('input[name=create-relay-tcp]')?.checked`), true, '创建网络默认勾选支持 TCP');
  await page.fill('dialog[open] input[required]', '验收网络');
  await click('创建并启动');
  await page.until(has('尚未切换'), '保留已创建档案');
  assert.equal(payloads.slice(requestsBefore).filter((entry) => entry.path === '/api/v1/node/profiles').length, 1);
  failActivation = false;
  refuseJoin = true;
  await click('加入网络'); await namedDialog('加入网络');
  assert.equal(await required(), 1);
  await page.fill('dialog[open] textarea', 'mobihop://join/v1/fixture');
  await click('继续'); await namedDialog('加入这个网络？'); await click('加入并应用');
  await page.until(has('邀请已过期'), '邀请失败反馈');
  assert.equal(await page.evaluate(`document.querySelector('dialog[open] textarea').value`), 'mobihop://join/v1/fixture');
  refuseJoin = false;
  await click('继续'); await namedDialog('加入这个网络？'); await click('加入并应用');
  await page.until(has('正在重启'), '加入后自动重启应用新网段');
  await click('网络管理', '.console-gui-nav a');
  await page.until(enabled('邀请设备'), '跨页恢复节点状态');
  await click('邀请设备'); await namedDialog('邀请设备');
  await click('生成邀请链接'); await namedDialog('生成邀请链接？'); await click('生成');
  await page.until(enabled('复制邀请链接'), '获得邀请结果');
  await click('二维码'); await namedDialog('邀请二维码');
  await page.key('Escape'); await namedDialog('邀请设备');
  await click('断开这台'); await namedDialog('断开这台设备？'); await click('断开这台');
  await page.until(has('已断开'), '单台断开');
  await click('撤销邀请记录'); await namedDialog('撤销这条邀请记录？');
  assert.ok(await page.evaluate(has('不会使已发送的链接失效')));
  await click('撤销记录');
  await page.until(has('已撤销邀请记录'), '仅撤销邀请记录');
  await page.key('Escape');
  await click('入网与邀请', '.console-subnav a');
  await click('结束临时协助'); await namedDialog('结束临时协助？'); await click('结束临时协助');
  await page.until(has('已结束临时网络'), '临时档案恢复');
  await click('重启以应用配置'); await click('重启节点');
  await page.until(has('正在重启'), '应用恢复后的档案');
  await page.until(has('节点已恢复，业务运行中'), '重启成功后撤下等待状态');
  await click('概览', '.console-gui-nav a');
  await click('暂停业务流量'); await namedDialog('停止业务流量？'); await click('暂停业务流量');
  await page.until(enabled('恢复业务流量'), '暂停保留控制面');
  // GUI 概览页首屏该位置是「禁用网络」而非「邀请设备」（邀请仍在网络管理页）。
  assert.equal(await page.evaluate(enabled('禁用网络')), true, 'GUI 概览暂停态应有可用的禁用网络按钮');
  assert.equal(await page.evaluate(`[...document.querySelectorAll('button')].some((el) => el.textContent.trim() === '邀请设备')`), false, 'GUI 概览页不应再出现邀请设备按钮');
  seedless = true;
  await page.nav(`${origin}/gui?arrival=wss#network`);
  await page.until(enabled('恢复业务流量'), '有 WSS 到达点');
  await click('恢复业务流量');
  await page.until(enabled('邀请设备'), 'WSS 到达点启动（无误报警）');
  assert.equal(await page.evaluate(has('没有配置公网到达点')), false);
  done('新手动作、激活失败、加入重试、重启、邀请管理、临时恢复、启停');

  health = 401;
  await page.until(has('控制面在线，访问未授权'), '401 与离线区分');
  assert.equal(await page.evaluate(enabled('邀请设备')), false);
  await click('配置访问令牌');
  await page.until(visible('dialog[open]'), '打开同一 Token 对话框');
  await page.key('Escape');
  health = 403;
  await click('重试'); await page.until(has('HTTP 403'), '403 拒绝');
  health = 0;
  await click('重试'); await page.until(has('控制面未连接'), '连接丢失');
  assert.equal(await page.evaluate(has('演示数据')), false);
  assert.equal(await page.evaluate(visible('canvas')), false);
  health = 200;
  capabilityError = 503;
  await click('重试'); await page.until(has('控制面在线'), '读健康恢复');
  assert.equal(await page.evaluate(enabled('邀请设备')), false);
  capabilityError = 0;
  health = 401;
  await page.until(has('访问未授权'), '再次断开后重载能力');
  health = 200;
  await click('重试'); await page.until(enabled('邀请设备'), '新能力快照允许写');
  done('HTTP 401/403/503、离线无 Mock、恢复不使用陈旧权限');

  await page.nav(`${origin}/full#overview`);
  await page.until(heading('概览'), '/full 兼容');
  await page.evaluate(`localStorage.setItem('mhop.mock','1')`);
  const beforeMock = payloads.length;
  await page.nav(`${origin}/gui`);
  await page.until(has('演示数据'), '显式 Mock');
  await click('远程会话', '.console-gui-nav a');
  await page.until(heading('远程会话'), '显式 Mock 远程会话');
  await page.until(has('暂无会话'), '显式 Mock 会话空态（不伪造会话）');
  // 体检页仍可达（概览「查看体检」深链），只是不再占一级导航。
  await page.nav(`${origin}/gui#doctor`);
  await click('一键体检');
  await page.until(has('分 ·'), '显式 Mock 体检');
  assert.equal(payloads.length, beforeMock);
  assert.deepEqual(errors, [], '浏览器没有未处理的 JS 异常');
  done('双入口及显式 Mock 不访问真实写入');
} catch (error) {
  const headings = await page.evaluate(`Array.from(document.querySelectorAll('main h1, main h2, dialog[open] h2, [role="alert"]'), el=>el.getAttribute('role') === 'alert' ? 'alert' : el.textContent).filter(Boolean)`).catch(() => []);
  console.error('当前页面：', headings.join(' / '));
  throw error;
} finally {
  try { await page.dispose(); await browser.stop(); }
  finally { server.closeAllConnections(); await new Promise((resolve) => server.close(resolve)); await vite.close(); }
}
