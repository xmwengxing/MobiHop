/**
 * 开发期验证脚本：在**非安全上下文**中验证纯 JS SHA-256 降级路径。
 *
 * 背景：`crypto.subtle` 仅在安全上下文可用（https / 127.0.0.1 / localhost）。
 * 当 `mhopd` 监听局域网 IP + 明文 HTTP 时，浏览器会禁用 `crypto.subtle`，
 * 前端必须回退到 `src/api/sha256.ts` 的纯 JS 实现，否则 WS 摘要算不出 → 握手 401。
 *
 * 验证方式：用 CDP 在页面中**删除** `crypto.subtle`（模拟非安全上下文），
 * 再调用 `tokenDigest()`，检查结果是否与 Node 原生 crypto 一致。
 *
 * 用法：node scripts/fallback-check.mjs <baseUrl> [token]
 */
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const CHROME = 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const baseUrl = process.argv[2] ?? 'http://127.0.0.1:5179/';
const token = process.argv[3] ?? 'dev-token-123';
const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const profileDir = path.join(os.tmpdir(), 'mhop-ui-fallback-profile');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function launchChrome() {
  const p = 9900 + Math.floor(Math.random() * 90);
  const child = spawn(
    CHROME,
    [
      '--headless=new',
      '--disable-gpu',
      '--no-sandbox',
      `--user-data-dir=${profileDir}`,
      `--remote-debugging-port=${p}`,
      'about:blank',
    ],
    { stdio: 'ignore' },
  );
  for (let i = 0; i < 40; i += 1) {
    await sleep(250);
    try {
      const r = await fetch(`http://127.0.0.1:${p}/json/version`);
      if (r.ok) return { child, port: p };
    } catch {
      /* 等待 */
    }
  }
  child.kill();
  throw new Error('Chrome 未就绪');
}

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

let failures = 0;
const check = (label, ok, detail = '') => {
  console.log(`${ok ? '✓' : '✗'} ${label}${detail ? ` — ${detail}` : ''}`);
  if (!ok) failures += 1;
};

const { child, port } = await launchChrome();
try {
  const s = await connect(port, baseUrl);
  await s.call('Page.enable');
  await s.call('Runtime.enable');
  await s.call('Page.navigate', { url: baseUrl });
  await sleep(2500);

  const evaluate = async (expr) => {
    const r = await s.call('Runtime.evaluate', { expression: expr, returnByValue: true, awaitPromise: true });
    return r.result?.result?.value;
  };

  // 1) 安全上下文：crypto.subtle 可用
  const nativeAvailable = await evaluate(`typeof crypto?.subtle?.digest === 'function'`);
  check('当前上下文 crypto.subtle 可用（127.0.0.1 属安全上下文）', nativeAvailable === true);

  // 2) 模拟非安全上下文：删除 crypto.subtle，走纯 JS 降级
  const fallbackResult = await evaluate(`(async () => {
    // 备份并禁用原生实现
    const original = crypto.subtle;
    try {
      Object.defineProperty(crypto, 'subtle', { value: undefined, configurable: true });
    } catch (e) {
      return { error: 'cannot disable: ' + e.message };
    }
    const disabled = typeof crypto?.subtle?.digest === 'function';

    // 动态导入前端模块，走 digest.ts 的降级分支
    const mod = await import('/src/api/digest.ts');
    const sha = await import('/src/api/sha256.ts');
    const digest = await mod.tokenDigest(${JSON.stringify(token)});
    const hex = sha.sha256Hex(${JSON.stringify(token)});
    const native = await original.digest('SHA-256', new TextEncoder().encode(${JSON.stringify(token)}))
      .then(b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2,'0')).join(''));

    // 还原
    Object.defineProperty(crypto, 'subtle', { value: original, configurable: true });

    return { disabled, digest, hex, native };
  })()`);

  check('可模拟非安全上下文（禁用 crypto.subtle）', fallbackResult?.disabled === false);
  check(
    'tokenDigest() 在无 crypto.subtle 时仍返回正确摘要',
    fallbackResult?.digest === fallbackResult?.native,
    `fallback=${fallbackResult?.digest?.slice(0, 16)}… native=${fallbackResult?.native?.slice(0, 16)}…`,
  );
  check(
    '纯 JS sha256Hex() 与原生一致',
    fallbackResult?.hex === fallbackResult?.native,
  );

  // 3) 与 Node 原生 crypto 交叉验证
  const nodeDigest = crypto.createHash('sha256').update(token.trim(), 'utf8').digest('hex');
  check(
    '浏览器纯 JS 摘要 == Node 原生 crypto 摘要（== Rust sha2）',
    fallbackResult?.digest === nodeDigest,
    nodeDigest.slice(0, 16) + '…',
  );

  s.close();
} catch (err) {
  console.error('ERR', err.message);
  failures += 1;
} finally {
  child.kill();
}

console.log(failures === 0 ? '\n✅ 纯 JS SHA-256 降级路径验证通过' : `\n❌ ${failures} 项失败`);
process.exit(failures === 0 ? 0 : 1);
