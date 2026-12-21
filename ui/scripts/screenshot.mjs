/**
 * 开发期截图脚本：用无头 Chrome（CDP 精确设备视口）抓取四大视图。
 *
 * 仅用于本地视觉验证，不参与生产构建。
 * 用法：node scripts/screenshot.mjs [baseUrl] [outDir]
 */
import { spawn } from 'node:child_process';
import { mkdirSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const CHROME = 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const baseUrl = process.argv[2] ?? 'http://127.0.0.1:4173/';
const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const outDir = path.resolve(scriptDir, '..', process.argv[3] ?? 'screenshots');
/**
 * Chrome 用户配置目录放在**仓库之外**（系统临时目录）。
 * 若放在 `ui/` 内，Vite dev server 的文件监听会因 Chrome 写入大量文件而崩溃。
 */
const profileDir = path.join(os.tmpdir(), 'mhop-ui-chrome-profile');

/** 可选：注入 localStorage（用于设置 Token / Mock 开关）。 */
const inject = process.argv[4] ? JSON.parse(process.argv[4]) : null;

mkdirSync(outDir, { recursive: true });

/** 四大视图 + 断点组合。 */
const shots = [
  { name: '01-mesh-graph', view: 'mesh', width: 1440, height: 1100 },
  { name: '02-mesh-list', view: 'mesh-list', width: 1440, height: 1100 },
  { name: '03-agent-hub', view: 'agent', width: 1440, height: 1500 },
  { name: '04-sandbox', view: 'sandbox', width: 1440, height: 1600 },
  { name: '05-routing', view: 'routing', width: 1440, height: 1400 },
  { name: '06-mobile-mesh', view: 'mesh', width: 390, height: 1300 },
  { name: '07-tablet-agent', view: 'agent', width: 1024, height: 1300 },
];

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** 启动无头 Chrome 并返回 CDP 端口。 */
async function launchChrome() {
  const port = 9300 + Math.floor(Math.random() * 400);
  const child = spawn(
    CHROME,
    [
      '--headless=new',
      '--disable-gpu',
      '--no-sandbox',
      '--hide-scrollbars',
      `--user-data-dir=${profileDir}`,
      `--remote-debugging-port=${port}`,
      'about:blank',
    ],
    { stdio: 'ignore' },
  );
  // 等待调试端口就绪
  for (let i = 0; i < 40; i += 1) {
    await sleep(250);
    try {
      const r = await fetch(`http://127.0.0.1:${port}/json/version`);
      if (r.ok) return { child, port };
    } catch {
      /* 继续等待 */
    }
  }
  child.kill();
  throw new Error('Chrome 调试端口未就绪');
}

/** 创建一个 CDP 会话。 */
async function connect(port, url) {
  const res = await fetch(`http://127.0.0.1:${port}/json/new?${encodeURIComponent(url)}`, {
    method: 'PUT',
  });
  const target = await res.json();
  const ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((r) => ws.addEventListener('open', r, { once: true }));
  let id = 0;
  const pending = new Map();
  ws.addEventListener('message', (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.id && pending.has(msg.id)) {
      pending.get(msg.id)(msg);
      pending.delete(msg.id);
    }
  });
  const call = (method, params = {}) =>
    new Promise((resolve) => {
      const mid = ++id;
      pending.set(mid, resolve);
      ws.send(JSON.stringify({ id: mid, method, params }));
    });
  return { call, close: () => ws.close() };
}

const { child, port } = await launchChrome();

try {
  for (const shot of shots) {
    const session = await connect(port, 'about:blank');
    await session.call('Page.enable');
    await session.call('Runtime.enable');
    // 注入 localStorage（Token / Mock 开关）后再导航。
    if (inject) {
      await session.call('Page.addScriptToEvaluateOnNewDocument', {
        source: `try {
          const data = ${JSON.stringify(inject)};
          for (const [k, v] of Object.entries(data)) localStorage.setItem(k, v);
        } catch (e) {}`,
      });
    }
    await session.call('Emulation.setDeviceMetricsOverride', {
      width: shot.width,
      height: shot.height,
      deviceScaleFactor: 1,
      mobile: shot.width < 768,
    });
    await session.call('Page.navigate', { url: `${baseUrl}#${shot.view}` });
    // 等待 React 渲染 + Mock 数据加载 + WebSocket 降级 + 事件流首帧
    await sleep(4200);
    const result = await session.call('Page.captureScreenshot', {
      format: 'png',
      captureBeyondViewport: true,
    });
    const out = path.join(outDir, `${shot.name}.png`);
    const { writeFileSync } = await import('node:fs');
    writeFileSync(out, Buffer.from(result.result.data, 'base64'));
    session.close();
    console.log(`OK   ${out}`);
  }
} catch (err) {
  console.error('FAIL', err.message);
} finally {
  child.kill();
}
