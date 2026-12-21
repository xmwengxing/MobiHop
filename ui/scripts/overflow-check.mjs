/**
 * 开发期调试脚本：用 Chrome DevTools Protocol 找出造成横向溢出的元素。
 *
 * 用法：node scripts/overflow-check.mjs <url> [width]
 */
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const CHROME = 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const url = process.argv[2] ?? 'http://127.0.0.1:4173/#mesh';
const width = Number(process.argv[3] ?? 390);
const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const port = 9333;

const child = spawn(
  CHROME,
  [
    '--headless=new',
    '--disable-gpu',
    '--no-sandbox',
    `--window-size=${width},1200`,
    `--user-data-dir=${path.join(scriptDir, '..', '.chrome-debug-profile')}`,
    `--remote-debugging-port=${port}`,
    'about:blank',
  ],
  { stdio: 'ignore' },
);

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
await sleep(1500);

async function cdp(method, params = {}, sessionId) {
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
  const call = (m, p) =>
    new Promise((resolve) => {
      const mid = ++id;
      pending.set(mid, resolve);
      ws.send(JSON.stringify({ id: mid, method: m, params: p }));
    });
  await call('Runtime.enable');
  // 强制设备视口宽度，精确模拟移动端。
  await call('Emulation.setDeviceMetricsOverride', {
    width,
    height: 1200,
    deviceScaleFactor: 1,
    mobile: width < 768,
  });
  await call('Page.enable');
  await call('Page.navigate', { url });
  await sleep(3000);
  const probe = `(() => {
    const vw = document.documentElement.clientWidth;
    const out = [];
    for (const el of document.querySelectorAll('*')) {
      const r = el.getBoundingClientRect();
      if (r.width === 0 || r.height === 0) continue;
      if (r.right > vw + 1) {
        out.push({
          tag: el.tagName.toLowerCase(),
          cls: (typeof el.className === 'string' ? el.className : '').slice(0, 160),
          left: Math.round(r.left), right: Math.round(r.right), w: Math.round(r.width),
        });
      }
    }
    return JSON.stringify({ vw, scrollW: document.documentElement.scrollWidth, bodyScrollW: document.body.scrollWidth, offenders: out.slice(0, 30) }, null, 2);
  })()`;
  const result = await call('Runtime.evaluate', {
    expression: probe,
    returnByValue: true,
  });
  ws.close();
  return result.result?.result?.value;
}

try {
  const out = await cdp();
  console.log(out);
} catch (err) {
  console.error('ERR', err.message);
} finally {
  child.kill();
}
