import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

export async function waitFor(check, label, timeout = 8000) {
  const until = Date.now() + timeout;
  let detail;
  do {
    try {
      const result = await check();
      if (result) return result;
    } catch (error) { detail = error.message; }
    await sleep(75);
  } while (Date.now() < until);
  throw new Error(`超时：${label}${detail ? `（${detail}）` : ''}`);
}

export async function launchChrome() {
  const chrome = process.env.CHROME_PATH ?? (process.platform === 'win32'
    ? join(process.env.ProgramFiles ?? 'C:\\Program Files', 'Google', 'Chrome', 'Application', 'chrome.exe')
    : 'google-chrome');
  const profile = mkdtempSync(join(tmpdir(), 'mhop-ui-cdp-'));
  const child = spawn(chrome, [
    '--headless=new', '--disable-gpu', '--disable-background-networking', '--no-first-run',
    `--user-data-dir=${profile}`, '--remote-debugging-port=0', 'about:blank',
  ], { stdio: 'ignore', windowsHide: true });
  let launchError;
  child.on('error', (error) => { launchError = error; });
  const closed = new Promise((resolve) => child.once('close', resolve));
  const stop = async () => {
    let requested = false;
    try {
      const port = Number(readFileSync(join(profile, 'DevToolsActivePort'), 'utf8').split('\n')[0]);
      const version = await fetch(`http://127.0.0.1:${port}/json/version`, { signal: AbortSignal.timeout(1000) });
      const { webSocketDebuggerUrl } = await version.json();
      const socket = new WebSocket(webSocketDebuggerUrl);
      await new Promise((resolve, reject) => { socket.onopen = resolve; socket.onerror = reject; });
      socket.send(JSON.stringify({ id: 1, method: 'Browser.close' }));
      requested = true;
      await new Promise((resolve) => socket.addEventListener('close', resolve, { once: true }));
    } catch { /* Browser may already have closed. */ }
    if (!requested && child.exitCode === null && child.pid) child.kill();
    await closed;
    rmSync(profile, { recursive: true, force: true, maxRetries: 12, retryDelay: 100 });
  };
  try {
    const file = join(profile, 'DevToolsActivePort');
    const port = await waitFor(() => {
      if (launchError || (child.exitCode !== null && child.exitCode !== 0)) throw new Error(launchError?.message ?? `Chrome 退出 ${child.exitCode}`);
      return existsSync(file) && Number(readFileSync(file, 'utf8').split('\n')[0]);
    }, 'Chrome CDP 就绪');
    return { endpoint: `http://127.0.0.1:${port}`, stop };
  } catch (error) { await stop(); throw error; }
}

export async function connectTarget(webSocketDebuggerUrl) {
  const socket = new WebSocket(webSocketDebuggerUrl);
  const pending = new Map();
  const events = new Map();
  let nextId = 0;
  await new Promise((resolve, reject) => {
    socket.addEventListener('open', resolve, { once: true });
    socket.addEventListener('error', () => reject(new Error('无法连接浏览器 CDP')), { once: true });
  });
  socket.addEventListener('message', (message) => {
    const data = JSON.parse(message.data);
    if (data.id) {
      const request = pending.get(data.id);
      if (!request) return;
      pending.delete(data.id);
      clearTimeout(request.timer);
      if (data.error) request.reject(new Error(data.error.message));
      else request.resolve(data.result);
    } else {
      for (const listener of events.get(data.method) ?? []) listener(data.params);
    }
  });
  socket.addEventListener('close', () => {
    for (const request of pending.values()) { clearTimeout(request.timer); request.reject(new Error('CDP 已断开')); }
    pending.clear();
  });

  const call = (method, params = {}) => new Promise((resolve, reject) => {
    const id = ++nextId;
    const timer = setTimeout(() => { pending.delete(id); reject(new Error(`CDP 操作超时：${method}`)); }, 15000);
    pending.set(id, { resolve, reject, timer });
    socket.send(JSON.stringify({ id, method, params }));
  });
  const evaluate = async (expression) => {
    const result = await call('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    if (result.exceptionDetails) throw new Error(result.exceptionDetails.exception?.description ?? result.exceptionDetails.text);
    return result.result.value;
  };
  function on(method, listener) {
    if (!events.has(method)) events.set(method, new Set());
    events.get(method).add(listener);
  }
  async function nav(url) {
    const result = await call('Page.navigate', { url });
    if (result.errorText) throw new Error(result.errorText);
  }
  const resize = (width, height, deviceScaleFactor = 1) => call('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor, mobile: false });
  const until = (expression, label = expression, timeout) => waitFor(() => evaluate(expression), label, timeout);
  async function click(text, selector = 'button,a,summary') {
    return evaluate(`(() => { const items = [...document.querySelectorAll(${JSON.stringify(selector)})]; const dialog = [...document.querySelectorAll('dialog[open]')].at(-1); const item = items.find(el => (!dialog || dialog.contains(el)) && el.getClientRects().length && !el.matches(':disabled') && (el.textContent.trim() === ${JSON.stringify(text)} || el.getAttribute('aria-label') === ${JSON.stringify(text)})); if(!item) return false; item.focus(); item.click(); return true; })()`);
  }
  function fill(selector, value) {
    return evaluate(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); if(!el || el.disabled) return false; const property = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(el), 'value'); property.set.call(el, ${JSON.stringify(value)}); el.dispatchEvent(new Event(el.tagName === 'SELECT' ? 'change' : 'input', { bubbles: true })); return true; })()`);
  }
  async function key(keyName, modifiers = 0) {
    const letter = keyName.length === 1;
    const virtualKey = letter ? keyName.toUpperCase().charCodeAt(0) : keyName === 'Escape' ? 27 : keyName === 'Enter' ? 13 : 9;
    const params = { key: keyName, code: letter ? `Key${keyName.toUpperCase()}` : keyName, modifiers, windowsVirtualKeyCode: virtualKey };
    await call('Input.dispatchKeyEvent', { type: 'rawKeyDown', ...params });
    if (keyName === 'Enter') await call('Input.dispatchKeyEvent', { type: 'char', text: '\r', unmodifiedText: '\r', ...params });
    await call('Input.dispatchKeyEvent', { type: 'keyUp', ...params });
  }
  await call('Page.enable');
  await call('Runtime.enable');
  return { call, evaluate, on, nav, until, resize, click, fill, key, close: () => socket.close() };
}

export async function newPage(endpoint) {
  const response = await fetch(`${endpoint}/json/new?about:blank`, { method: 'PUT' });
  if (!response.ok) throw new Error(`CDP 无法创建目标：${response.status}`);
  const target = await response.json();
  const page = await connectTarget(target.webSocketDebuggerUrl);
  await page.call('Page.bringToFront');
  return { ...page, dispose: async () => { page.close(); await fetch(`${endpoint}/json/close/${target.id}`).catch(() => {}); } };
}
