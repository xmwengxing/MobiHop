#!/usr/bin/env node
/**
 * 浏览器原生 Web Session（ADR-0018）真实浏览器验收驱动。
 *
 * 流程：
 *  1. 以 `MHOP_BROWSER_VERIFY=1 cargo test -p mobihop-host -j 2 --locked --offline
 *     --test webproxy_browser_real real_browser_serve -- --nocapture --ignored`
 *     拉起服务端（真实反代监听器 + 两个授权；夹具标 `#[ignore]`，默认
 *     `cargo test` 不执行也不计为通过），
 *     会话数据以 base64 单行传给本脚本（日志不出现明文授权主机名）；
 *  2. 启动本机已安装的 Edge/Chromium（`--headless=new` + **临时 user-data-dir**，
 *     不读用户 profile、不降级任何浏览器安全设置）+ `--remote-debugging-port=0`；
 *  3. 用原生 WebSocket 驱动 CDP：
 *     - 在 about:blank 页对**本机回环**参考 WS 服务器探测浏览器 WS 能力——这只是
 *       **诊断信息**，不等同于同源页面内的 WS 能力（跨源 / LNA 规则不同）：
 *       页面内 WS 成功即独立记 PASS；页面内 WS 失败且探测也失败才记 UNTESTED；
 *       页面内 WS 失败但探测正常是 FAIL（反代 WS 隧道问题）；
 *     - 导航到短时授权（场景 2 先行）：SSE 到期被**服务端**截断（夹具的
 *       EventSource 绝不主动 close，error 事件 + 最后事件时间戳 + 计数冻结
 *       才是断流证明）+ 后续请求 410；
 *     - 导航到长时授权（场景 1）：页面、根相对资源、SSE、WS（能力允许时）、
 *       Origin 改写正证、Set-Cookie 丢弃、强制 no-store、SW 注册被拒、
 *       上游日志无授权主机名泄漏（无过滤扫描全部记录）；
 *  4. 结束后关闭 stdin / 结束 Edge 与 cargo 进程。
 *
 * 所有测试夹具只使用 127.0.0.1 回环。控制台输出一律经 scrub() 脱敏，
 * 不出现可鉴权的授权主机名 / URL。临时文件只在 target/mh-tmp/ 下。
 *
 * 用法：node tools/browser-web-session-verify.mjs
 * 环境变量：MH_BROWSER 指定浏览器可执行文件；MH_BROWSER_HEADED=1 有头（诊断用）；
 *   MH_BROWSER_NOPROXY=1 给浏览器加 --no-proxy-server（诊断：绕过本机系统代理）。
 */

import { spawn, execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const TMP_ROOT = path.join(ROOT, 'target', 'mh-tmp');

const failures = [];
const untested = [];
let passedCount = 0;
/** 控制台脱敏：任何输出里都不出现授权主机名（bg-<hex>.localhost[:port]）。 */
function scrub(text) {
  return String(text).replace(/bg-[0-9a-fA-F]+\.localhost(:\d+)?/g, 'bg-<redacted>');
}
function log(...args) {
  console.log(...args.map((a) => (typeof a === 'string' ? scrub(a) : a)));
}
function check(name, cond, detail = '') {
  const ok = !!cond;
  if (ok) passedCount++;
  log(`  ${ok ? 'PASS' : 'FAIL'}  ${name}${ok ? '' : ` :: ${scrub(detail)}`}`);
  if (!ok) failures.push(name);
}
function markUntested(name, reason) {
  log(`  SKIP  ${name} :: ${scrub(reason)}`);
  untested.push(`${name}: ${reason}`);
}

function findBrowser() {
  if (process.env.MH_BROWSER && fs.existsSync(process.env.MH_BROWSER)) return process.env.MH_BROWSER;
  const candidates = [
    'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
    'C:/Program Files/Microsoft/Edge/Application/msedge.exe',
    'C:/Program Files/Google/Chrome/Application/chrome.exe',
    'C:/Program Files (x86)/Google/Chrome/Application/chrome.exe',
  ];
  return candidates.find((p) => fs.existsSync(p)) ?? null;
}

/** 本机回环参考 WS 服务器：握手 + 掩码解帧回显（用于探测浏览器 WS 能力）。 */
function startLoopbackWsServer() {
  const server = net.createServer((socket) => {
    let buffer = Buffer.alloc(0);
    let established = false;
    socket.on('data', (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      if (!established) {
        const end = buffer.indexOf('\r\n\r\n');
        if (end < 0) return;
        const head = buffer.slice(0, end).toString('latin1');
        buffer = buffer.slice(end + 4);
        const key = /sec-websocket-key: (.*)/i.exec(head)?.[1]?.trim() ?? '';
        const accept = crypto
          .createHash('sha1')
          // RFC 6455 §1.3 GUID：258EAFA5-…（曾误写 258EAFA9-…，浏览器会合法拒绝）
          .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
          .digest('base64');
        socket.write(
          'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' +
            accept +
            '\r\n\r\n',
        );
        established = true;
      }
      while (buffer.length >= 2) {
        const len0 = buffer[1] & 0x7f;
        let off = 2;
        let len = len0;
        if (len0 === 126) {
          if (buffer.length < 4) return;
          len = buffer.readUInt16BE(2);
          off = 4;
        } else if (len0 === 127) {
          if (buffer.length < 10) return;
          len = Number(buffer.readBigUInt64BE(2));
          off = 10;
        }
        const masked = (buffer[1] & 0x80) !== 0;
        const maskEnd = off + (masked ? 4 : 0);
        if (buffer.length < maskEnd + len) return;
        const payload = Buffer.from(buffer.slice(maskEnd, maskEnd + len));
        if (masked) {
          const mask = buffer.slice(off, off + 4);
          for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4];
        }
        const opcode = buffer[0] & 0x0f;
        buffer = buffer.slice(maskEnd + len);
        if (opcode === 0x8) { socket.end(); return; }
        const outOpcode = opcode === 0x9 ? 0xA : opcode;
        const out = Buffer.alloc(2 + payload.length);
        out[0] = 0x80 | outOpcode;
        out[1] = payload.length;
        payload.copy(out, 2);
        socket.write(out);
      }
    });
  });
  // 只绑回环。
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server)));
}

/** 拉起服务端半边并解码 base64 会话数据（不在日志回显）。 */
async function startServer() {
  fs.mkdirSync(path.join(TMP_ROOT, 'tmp'), { recursive: true });
  const child = spawn(
    'cargo',
    [
      'test', '-p', 'mobihop-host', '-j', '2', '--locked', '--offline',
      '--test', 'webproxy_browser_real', 'real_browser_serve',
      '--', '--nocapture', '--ignored',
    ],
    {
      cwd: ROOT,
      env: { ...process.env, MHOP_BROWSER_VERIFY: '1', TMP: path.join(TMP_ROOT, 'tmp'), TEMP: path.join(TMP_ROOT, 'tmp') },
      stdio: ['pipe', 'pipe', 'inherit'],
    },
  );
  const session = await new Promise((resolve, reject) => {
    let buffer = '';
    const timer = setTimeout(() => reject(new Error('等待服务端会话数据超时')), 180_000);
    child.stdout.on('data', (chunk) => {
      buffer += chunk.toString();
      const line = buffer.split('\n').find((l) => l.startsWith('MHOP_BROWSER_SESSION '));
      if (line) {
        clearTimeout(timer);
        resolve(JSON.parse(Buffer.from(line.slice('MHOP_BROWSER_SESSION '.length).trim(), 'base64').toString('utf8')));
      }
    });
    child.on('exit', (code) => reject(new Error(`cargo test 提前退出：${code}`)));
  });
  return { child, session };
}

class Cdp {
  constructor(ws) {
    this.ws = ws;
    this.nextId = 0;
    this.pending = new Map();
    this.listeners = new Map();
    ws.addEventListener('message', (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        msg.error ? reject(new Error(JSON.stringify(msg.error))) : resolve(msg.result);
      } else if (msg.method) {
        for (const h of this.listeners.get(msg.method) ?? []) h(msg);
      }
    });
  }
  send(method, params = {}, sessionId) {
    return new Promise((resolve, reject) => {
      const id = ++this.nextId;
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params, sessionId }));
    });
  }
  on(method, fn) {
    if (!this.listeners.has(method)) this.listeners.set(method, []);
    this.listeners.get(method).push(fn);
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function connectCdp(port, devtoolsPath) {
  const wsUrl = `ws://127.0.0.1:${port}${devtoolsPath}`;
  const ws = new WebSocket(wsUrl);
  await new Promise((resolve, reject) => {
    ws.addEventListener('open', resolve);
    ws.addEventListener('error', () => reject(new Error(`CDP 连接失败: ${wsUrl}`)));
  });
  return new Cdp(ws);
}

async function evalIn(cdp, sessionId, expression, awaitPromise = true) {
  const r = await cdp.send(
    'Runtime.evaluate',
    { expression, awaitPromise, returnByValue: true },
    sessionId,
  );
  if (r.exceptionDetails) throw new Error(`页面求值失败: ${scrub(JSON.stringify(r.exceptionDetails))}`);
  return r.result?.value;
}

async function navigate(cdp, sessionId, url) {
  const loaded = new Promise((resolve) => {
    const h = (msg) => {
      if (msg.sessionId === sessionId) resolve();
    };
    cdp.on('Page.loadEventFired', h);
    setTimeout(resolve, 15_000);
  });
  await cdp.send('Page.navigate', { url }, sessionId);
  await loaded;
  for (let i = 0; i < 50; i++) {
    if ((await evalIn(cdp, sessionId, 'document.readyState', false)) === 'complete') break;
    await sleep(200);
  }
}

/** 浏览器 WS 能力探测：about:blank 页对本机回环参考 WS 服务器发一次握手。 */
async function probeBrowserWs(cdp, sessionId, refPort) {
  const result = await evalIn(
    cdp,
    sessionId,
    `new Promise((res) => {
      try {
        const w = new WebSocket('ws://127.0.0.1:${refPort}/');
        w.onopen = () => { res('open'); w.close(); };
        w.onerror = () => res('error');
        setTimeout(() => res('timeout'), 3000);
      } catch (e) { res('throw'); }
    })`,
  );
  return result;
}

/** 泄漏扫描：无过滤覆盖上游全部记录。夹具页面只发同源（根相对）请求，
 * 到达上游的每一条都必然经反代转发；不做任何按 Origin 等头的预先筛选，
 * 避免把待证的泄漏（如 Origin / Referer 里的授权主机名）排除在扫描外。 */
function scanLeak(entries) {
  const hits = [];
  for (const e of entries) {
    const text = JSON.stringify(e).toLowerCase();
    if (text.includes('bg-')) hits.push(e);
  }
  return hits;
}

async function main() {
  const browserPath = findBrowser();
  if (!browserPath) {
    console.error('未找到 Edge/Chromium（可用 MH_BROWSER 环境变量指定可执行文件路径）');
    process.exit(2);
  }
  log(`浏览器: ${path.basename(browserPath)}`);
  fs.mkdirSync(TMP_ROOT, { recursive: true });
  const profile = path.join(TMP_ROOT, `browser-verify-${process.pid}`);
  fs.mkdirSync(profile, { recursive: true });

  const refServer = await startLoopbackWsServer();
  const refPort = refServer.address().port;
  const { child, session } = await startServer();
  const longUrl = session.long.url;
  const shortUrl = session.short.url;
  log(`反代端口: ${session.proxyPort}，上游: ${session.upstream}（全部 127.0.0.1 回环）`);

  // 浏览器一律不读取用户 profile，不降级安全设置；临时 profile 放 target/mh-tmp。
  const headed = !!process.env.MH_BROWSER_HEADED;
  const browser = spawn(browserPath, [
    ...(headed ? [] : ['--headless=new']),
    ...(process.env.MH_BROWSER_NOPROXY === '1' ? ['--no-proxy-server'] : []),
    '--remote-debugging-port=0',
    `--user-data-dir=${profile}`,
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-extensions',
    '--disable-gpu',
    '--noerrdialogs',
    'about:blank',
  ], { stdio: 'ignore' });

  const killBrowser = () => {
    try { execFileSync('taskkill', ['/PID', String(browser.pid), '/T', '/F'], { stdio: 'ignore' }); } catch { /* 已退出 */ }
  };
  const killServer = () => {
    try { child.stdin.end(); } catch { /* */ }
    try { execFileSync('taskkill', ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore' }); } catch { /* */ }
  };
  process.on('exit', () => { killBrowser(); killServer(); });
  process.on('SIGINT', () => { killBrowser(); killServer(); process.exit(130); });

  let portFile = null;
  for (let i = 0; i < 100; i++) {
    const f = path.join(profile, 'DevToolsActivePort');
    if (fs.existsSync(f)) { portFile = fs.readFileSync(f, 'utf8').trim().split('\n'); break; }
    if (browser.exitCode !== null) throw new Error(`浏览器提前退出（code=${browser.exitCode}）`);
    await sleep(100);
  }
  if (!portFile) throw new Error('DevToolsActivePort 未生成');
  const cdpPort = Number(portFile[0]);
  const cdp = await connectCdp(cdpPort, portFile[1]);

  const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
  const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
  await cdp.send('Page.enable', {}, sessionId);
  await cdp.send('Runtime.enable', {}, sessionId);
  const consoleErrors = [];
  cdp.on('Runtime.exceptionThrown', (msg) => {
    if (msg.sessionId === sessionId) consoleErrors.push(scrub(msg.params?.exceptionDetails?.exception?.description ?? 'exception'));
  });

  // ── 浏览器 WS 能力探测（本机回环参考服务器，与被测反代无关）─────────
  // 仅作诊断：跨源 about:blank 的探测结果不等同于同源页面内的 WS 能力。
  const browserWsOk = (await probeBrowserWs(cdp, sessionId, refPort)) === 'open';
  log(`浏览器 WS 能力探测（诊断，about:blank 跨源参考服务器）: ${browserWsOk ? '可握手' : '被拦截'}`);
  refServer.close();

  // ── 场景 2 先行：短时授权从服务端创建起在倒计时 ──────────────────
  // 夹具的 EventSource 绝不主动 close()：持久流只能由服务端断开。
  // 断流证明 = error 事件出现在到期时刻 + 最后一个事件早于到期 + 截断后计数冻结。
  const expiryMs = session.short.expiresAtMs;
  const remainingMs = expiryMs - Date.now();
  if (remainingMs < 6_000) throw new Error(`短时授权剩余窗口过短（${remainingMs}ms），增大 MHOP_BROWSER_SHORT_TTL_MS 重试`);
  log(`\n场景 2（先行）：短时授权到期（剩余 ${Math.round(remainingMs / 1000)}s），SSE 被服务端截断 + 后续请求 410`);
  await navigate(cdp, sessionId, shortUrl);
  await sleep(1_200);
  const pre = await evalIn(cdp, sessionId, 'JSON.stringify(window.__SSE)').then((s) => JSON.parse(s));
  check('到期前 SSE 持续供流（夹具不主动 close）', pre.count >= 3 && !pre.error && Date.now() - pre.lastAt < 2_000, JSON.stringify(pre));
  const waitToExpiry = Math.max(0, expiryMs - Date.now() + 300);
  await sleep(waitToExpiry + 500);
  const cut = await evalIn(cdp, sessionId, 'JSON.stringify(window.__SSE)').then((s) => JSON.parse(s));
  check('到期后 SSE error 事件出现（服务端截断持久流）', cut.error === true, JSON.stringify(cut));
  check('最后一个 SSE 事件早于到期时刻（到期后服务端不再供流）', cut.lastAt > 0 && cut.lastAt < expiryMs + 500, `lastAt=${cut.lastAt} expiry=${expiryMs}`);
  check('error 发生在到期时刻/之后', cut.errorAt >= expiryMs - 1_000, `errorAt=${cut.errorAt} expiry=${expiryMs}`);
  // 截断后 EventSource 会自动重连；重连被 410 拒绝，计数应保持冻结。
  const frozenCount = cut.count;
  await sleep(4_000);
  const frozen = await evalIn(cdp, sessionId, 'JSON.stringify(window.__SSE)').then((s) => JSON.parse(s));
  check('截断后计数冻结（重连被 410 拒绝，无新事件）', frozen.count === frozenCount && frozen.error === true, `frozen=${frozen.count} afterCut=${frozenCount}`);
  const after = await evalIn(cdp, sessionId, `(async () => JSON.stringify({
    gone: await fetch('/').then((x) => x.status),
    text: await fetch('/').then((x) => x.text()),
  }))()`).then((s) => JSON.parse(s));
  check('到期后同源请求 410（no-store 保证无缓存复用）', after.gone === 410, `status=${after.gone}`);
  check('410 提示不含授权主机名、不含凭据', !after.text.includes('bg-') && !after.text.toLowerCase().includes('token'), JSON.stringify(after.text).slice(0, 160));

  // ── 场景 1：长时授权 ──────────────────────────────────────────────
  log('\n场景 1：页面 / 根相对资源 / SSE / WS / 隔离头（长时授权）');
  await navigate(cdp, sessionId, longUrl);
  for (let i = 0; i < 60; i++) {
    if (await evalIn(cdp, sessionId, 'window.__DONE === true', false)) break;
    await sleep(250);
  }
  const r = await evalIn(cdp, sessionId, 'JSON.stringify(window.__results)').then((s) => JSON.parse(s));
  if (!r) throw new Error(`页面未完成场景脚本（__results 为空，console 异常: ${consoleErrors.join('; ') || '无'}）`);

  check('页面 JS 加载并完成', r.appJs === true);
  check('根相对 <script> 子资源（/assets/app.js）', r.appJs === true);
  check('根相对 <img> 子资源（/img.png）', r.img === true);
  check('SSE ≥ 3 个事件', r.sse === true, `sse=${JSON.stringify(r.sse)}`);
  // WS 判定：页面内 WS 是权威证据，与跨源探测独立。成功即 PASS（不管探测结果）。
  if (r.ws === 'hello') {
    check('WS 回显 hello（经反代升级隧道；页面内同源 WS 独立认可）', true);
  } else if (!browserWsOk) {
    markUntested('WS 回显 hello（经反代升级隧道）', `回环参考服务器探测也被拦截（本机对浏览器 WS 有环境级拦截），页面内结果=${scrub(JSON.stringify(r.ws))}`);
  } else {
    check('WS 回显 hello（经反代升级隧道）', false, `参考 WS 正常但页面内同源 WS 失败（反代 WS 隧道问题）: ws=${JSON.stringify(r.ws)} console=${consoleErrors.join(' | ').slice(0, 300)}`);
  }
  check('同源 POST 的 Origin 被改写为上游源（正证，非只靠负向扫描）', r.originEcho === `http://${session.upstream}`, `originEcho=${scrub(JSON.stringify(r.originEcho))}`);
  check('SSE 在就绪后仍在持续供流（持久流未被动过手脚）', r.sseCount > 3, `sseCount=${r.sseCount}`);
  check('上游 Set-Cookie 被丢弃（document.cookie 为空）', r.cookie === '', `cookie=${JSON.stringify(r.cookie)}`);
  check('响应强制 no-store（覆盖上游 max-age）', r.cacheControl === 'no-store', `cache-control=${r.cacheControl}`);
  check('首页响应 no-store', r.homeCache === 'no-store', `homeCache=${r.homeCache}`);
  check('Service-Worker-Allowed 响应头被丢弃', r.swAllowed === null, `swAllowed=${r.swAllowed}`);
  check('Referrer-Policy: no-referrer', r.referrerPolicy === 'no-referrer', `referrer-policy=${r.referrerPolicy}`);
  check('service worker 注册被拒（未 registered）', typeof r.sw === 'string' && !r.sw.includes('registered'), `sw=${scrub(r.sw)}`);

  const entries = r.upstream ?? [];
  check('上游收到过页面请求（记录非空）', entries.length > 0, `entries=${entries.length}`);
  // 夹具页面只发同源请求，上游记录里的每一条都必然经反代转发，无过滤全量扫描。
  check('上游全部记录无授权主机名泄漏（无 bg-，含路径/头/值）', scanLeak(entries).length === 0, JSON.stringify(scanLeak(entries)).slice(0, 300));
  check('上游 Host 头 = 上游地址（不含授权主机名）',
    entries.every((e) => (e.headers?.host ?? '') === session.upstream),
    JSON.stringify(entries.map((e) => e.headers?.host)).slice(0, 200));
  check('无 service worker 注册请求到达上游',
    entries.every((e) => !Object.keys(e.headers ?? {}).some((h) => h === 'service-worker')),
    JSON.stringify(entries.filter((e) => e.headers?.['service-worker'])).slice(0, 200));
  check('无 Referer/Origin/Cookie 泄漏授权主机名（无过滤覆盖全部记录）',
    entries.every((e) => {
      const h = e.headers ?? {};
      return ![h.referer, h.origin, h.cookie].some((v) => typeof v === 'string' && v.includes('bg-'));
    }),
    JSON.stringify(entries.map((e) => [e.path, e.headers?.referer, e.headers?.origin])).slice(0, 400));

  cdp.ws.close();
  killBrowser();
  killServer();
  refServer.close();

  // 结论措辞：存在未测项时绝不报告「全部通过」（未执行不统计为真通过）。
  if (failures.length === 0 && untested.length === 0) {
    log(`\n结果：全部通过（${passedCount} 项，无未测项）`);
  } else if (failures.length === 0) {
    log(`\n结果：除未测项外全部通过，但**不作为全部通过**；未测 ${untested.length} 项：`);
    for (const u of untested) log(`  UNTESTED  ${u}`);
  } else {
    log(`\n结果：${failures.length} 项失败${untested.length ? `；另有未测 ${untested.length} 项` : ''}`);
    for (const u of untested) log(`  UNTESTED  ${u}`);
  }
  if (failures.length) {
    console.error(`失败项：${scrub(failures.join(' | '))}`);
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(`验收脚本异常: ${scrub(err?.stack ?? err)}`);
  process.exit(1);
});
