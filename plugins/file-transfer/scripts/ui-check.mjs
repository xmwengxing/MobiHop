// Phase 4/5 UI verification: drives the unified panel page in headless Chrome over CDP.
// Requires Node 22 (built-in WebSocket) and a local Chrome/Edge; no npm dependencies.
// Usage: node scripts/ui-check.mjs
import { spawn } from "node:child_process";
import { createServer } from "node:net";
import { existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = resolve(__dirname, "..");
const exe = resolve(root, "companion/target/release/mobihop-transfer.exe");
const work = resolve(root, "target/bench/ui-check");
const outDir = resolve(root, "target/bench");
const chromeCandidates = [
  process.env.CHROME_PATH,
  "C:/Program Files/Google/Chrome/Application/chrome.exe",
  "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
].filter(Boolean);
const chromePath = chromeCandidates.find((p) => existsSync(p));
const procs = [];
let passed = 0, failed = 0;

function check(name, ok, detail = "") {
  if (ok) { passed++; console.log(`PASS  ${name}`); }
  else { failed++; console.log(`FAIL  ${name}  ${detail}`); }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function freePort() {
  return new Promise((res, rej) => {
    const s = createServer();
    s.listen(0, "127.0.0.1", () => { const p = s.address().port; s.close(() => res(p)); });
    s.on("error", rej);
  });
}
async function api(base, token, method, path, body) {
  const headers = { "X-MobiHop-Token": token };
  if (body !== undefined) headers["content-type"] = "application/json";
  const resp = await fetch(base + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await resp.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* keep text */ }
  return { status: resp.status, json, text };
}
async function startDaemon(listener, panel, dir, log) {
  mkdirSync(dir, { recursive: true });
  const child = spawn(exe, ["daemon", "--bind", `127.0.0.1:${listener}`, "--dir", dir, "--panel-port", String(panel)], {
    stdio: ["ignore", "pipe", "pipe"]
  });
  procs.push(child);
  let err = "";
  child.stderr.on("data", (d) => { err += d.toString(); });
  const marker = resolve(dir, "daemon.json");
  for (let i = 0; i < 80; i++) {
    if (child.exitCode !== null) throw new Error(`daemon exited: ${err}`);
    if (existsSync(marker)) {
      try {
        const record = await import("node:fs").then((fs) => JSON.parse(fs.readFileSync(marker, "utf8")));
        const r = await fetch(record.url);
        if (r.ok) return record;
      } catch { /* retry */ }
    }
    await sleep(150);
  }
  throw new Error(`daemon not ready: ${dir} ${err}`);
}
function tokenFromUrl(url) {
  return decodeURIComponent(new URL(url).searchParams.get("token") || "");
}
function baseFromUrl(url) {
  const u = new URL(url);
  return `${u.protocol}//${u.host}`;
}

class Cdp {
  constructor(ws) { this.ws = ws; this.seq = 0; this.pending = new Map(); this.events = []; }
  static async connect(wsUrl) {
    const ws = new WebSocket(wsUrl);
    await new Promise((res, rej) => { ws.addEventListener("open", res, { once: true }); ws.addEventListener("error", rej, { once: true }); });
    const cdp = new Cdp(ws);
    ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.id && cdp.pending.has(msg.id)) {
        const { resolve, reject } = cdp.pending.get(msg.id);
        cdp.pending.delete(msg.id);
        if (msg.error) reject(new Error(msg.error.message)); else resolve(msg.result);
      } else if (msg.method) {
        cdp.events.push(msg);
      }
    });
    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Log.enable");
    return cdp;
  }
  send(method, params = {}) {
    const id = ++this.seq;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  async eval(expression) {
    const res = await this.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
    if (res.exceptionDetails) throw new Error(res.exceptionDetails.exception?.description || res.exceptionDetails.text || "eval failed");
    return res.result?.value;
  }
  async viewport(width, height) {
    await this.send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: false });
  }
  async navigate(url) {
    this.events = [];
    await this.send("Page.navigate", { url });
    for (let i = 0; i < 100; i++) {
      const ready = await this.eval("document.readyState").catch(() => "");
      if (ready === "complete") break;
      await sleep(80);
    }
    await sleep(400);
  }
  async waitFor(expression, timeoutMs = 10000) {
    const deadline = Date.now() + timeoutMs;
    let last;
    while (Date.now() < deadline) {
      try { last = await this.eval(expression); if (last) return last; } catch (e) { last = String(e); }
      await sleep(120);
    }
    throw new Error(`waitFor timeout: ${expression} (last=${JSON.stringify(last)})`);
  }
  async screenshot(file) {
    const res = await this.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
    writeFileSync(file, Buffer.from(res.data, "base64"));
  }
  errors() {
    const list = [];
    for (const ev of this.events) {
      if (ev.method === "Runtime.exceptionThrown") list.push(ev.params.exceptionDetails?.exception?.description || ev.params.exceptionDetails?.text || "exception");
      else if (ev.method === "Log.entryAdded" && ev.params.entry?.level === "error") list.push(ev.params.entry.text);
      else if (ev.method === "Runtime.consoleAPICalled" && ev.params.type === "error") list.push(ev.params.args.map((a) => a.value || a.description || "").join(" "));
    }
    return list;
  }
}

if (!existsSync(exe)) throw new Error(`missing release companion: ${exe}`);
if (!chromePath) throw new Error("no Chrome/Edge found; set CHROME_PATH");
if (existsSync(work)) rmSync(work, { recursive: true, force: true });
mkdirSync(work, { recursive: true });
mkdirSync(outDir, { recursive: true });
const listener1 = await freePort(), panel1 = await freePort();
const listener2 = await freePort(), panel2 = await freePort();
const dir1 = resolve(work, "a"), dir2 = resolve(work, "b");
const chromePort = await freePort();
let chromeProc = null;
let cdp = null;

try {
  const daemon1 = await startDaemon(listener1, panel1, dir1, "a");
  const daemon2 = await startDaemon(listener2, panel2, dir2, "b");
  const base1 = baseFromUrl(daemon1.url), base2 = baseFromUrl(daemon2.url);
  const token1 = tokenFromUrl(daemon1.url), token2 = tokenFromUrl(daemon2.url);
  const all = { autoAccept: "all", sync: { enabled: false, folder: "", peerIp: "", peerPort: 0, intervalSecs: 5 } };
  await api(base1, token1, "POST", "/api/settings", all);
  await api(base2, token2, "POST", "/api/settings", all);

  // Seed directories and history.
  writeFileSync(resolve(dir1, "local-file.txt"), "local content");
  writeFileSync(resolve(dir2, "remote-file.txt"), "remote content for browser UI");
  mkdirSync(resolve(dir2, "sub"), { recursive: true });
  mkdirSync(resolve(work, "extra-root"), { recursive: true });
  writeFileSync(resolve(dir2, "sub", "nested.txt"), "nested");
  const seedFile = resolve(work, "seed.txt");
  writeFileSync(seedFile, "seed history");
  await fetch(`${base1}/api/send?peerIp=127.0.0.1&peerPort=${listener2}&name=seed.txt`, {
    method: "POST",
    headers: { "X-MobiHop-Token": token1, "content-type": "application/octet-stream" },
    body: "seed history"
  });

  const panelUrl = daemon1.url;
  chromeProc = spawn(chromePath, [
    "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
    "--remote-debugging-port=" + chromePort, "--user-data-dir=" + resolve(work, "chrome-profile"),
    "about:blank"
  ], { stdio: "ignore" });
  let wsUrl = "";
  for (let i = 0; i < 80; i++) {
    try {
      const list = await fetch(`http://127.0.0.1:${chromePort}/json/list`).then((r) => r.json());
      const page = list.find((t) => t.type === "page" && t.webSocketDebuggerUrl);
      if (page) { wsUrl = page.webSocketDebuggerUrl; break; }
    } catch { /* retry */ }
    await sleep(200);
  }
  if (!wsUrl) throw new Error("chrome devtools not ready");
  cdp = await Cdp.connect(wsUrl);

  // ---- Unified page: default dual-pane browse tab, no nested entry/pair token ----
  await cdp.viewport(1280, 800);
  await cdp.navigate(panelUrl);
  await cdp.waitFor("document.querySelector('#localList') && document.getElementById('localList').textContent.includes('local-file.txt')", 15000);
  const panelInfo = await cdp.eval(`(() => {
    const ids = ['self-ip','listen-state','incoming-count','sync-overview','metrics-overview','dropzone','queue','history','localList','remoteList','connect'];
    const present = ids.every((id) => !!document.getElementById(id));
    const browseSelected = document.getElementById('tab-btn-browse').getAttribute('aria-selected') === 'true';
    const browseVisible = !document.getElementById('tab-browse').classList.contains('hidden');
    return {
      present,
      browseSelected,
      browseVisible,
      hasPairToken: !!document.querySelector('#pair-token') || !!document.querySelector('[name=remoteToken]'),
      tabs: [...document.querySelectorAll('.tabs button')].map((b) => b.textContent.trim()),
      histInfo: document.getElementById('hist-page-info').textContent,
      overflow: document.documentElement.scrollWidth - window.innerWidth
    };
  })()`);
  check("unified page loads dual-pane browse by default without console errors", panelInfo.present && panelInfo.browseSelected && panelInfo.browseVisible && !panelInfo.hasPairToken && cdp.errors().length === 0, JSON.stringify({ panelInfo, errors: cdp.errors() }));
  check("unified page has all four tabs and no pair-token UI", panelInfo.tabs.length === 4 && panelInfo.tabs[0].includes('文件浏览'), JSON.stringify(panelInfo.tabs));
  check("panel fits 1280x800 without horizontal overflow", panelInfo.overflow <= 1, `overflow=${panelInfo.overflow}`);
  await cdp.screenshot(resolve(outDir, "ui-panel-1280.png"));

  await cdp.viewport(600, 760);
  await sleep(250);
  let overflow = await cdp.eval("document.documentElement.scrollWidth - window.innerWidth");
  check("panel fits 600x760 without horizontal overflow", overflow <= 1, `overflow=${overflow}`);
  await cdp.screenshot(resolve(outDir, "ui-panel-600.png"));

  // Synthetic drop -> real /api/send through the unified page transfer tab.
  await cdp.viewport(1280, 800);
  await cdp.eval(`(() => {
    document.getElementById('tab-btn-transfer').click();
    const set = (id, value) => { const el = document.getElementById(id); el.value = value; el.dispatchEvent(new Event('input', { bubbles: true })); el.dispatchEvent(new Event('change', { bubbles: true })); };
    set('peer-ip', '127.0.0.1');
    set('peer-port', '${listener2}');
    const dz = document.getElementById('dropzone');
    const dt = new DataTransfer();
    dt.items.add(new File([new Uint8Array(2048).fill(7)], 'ui-drop.txt', { type: 'application/octet-stream' }));
    dz.dispatchEvent(new DragEvent('dragover', { dataTransfer: dt, bubbles: true, cancelable: true }));
    dz.dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
    return true;
  })()`);
  await cdp.waitFor("document.getElementById('queue').textContent.includes('已完成')", 15000);
  const dropInfo = await cdp.eval(`({ queue: document.getElementById('queue').textContent, status: document.getElementById('send-status').textContent })`);
  let receiverHasDrop = false;
  for (let i = 0; i < 30; i++) {
    const data = await api(base2, token2, "GET", "/api/browse/local?path=&limit=500");
    if ((data.json.entries || []).some((e) => e.name === "ui-drop.txt")) { receiverHasDrop = true; break; }
    await sleep(150);
  }
  check("panel drag-drop queue sends file and reports completion", receiverHasDrop && dropInfo.queue.includes("已完成") && cdp.errors().length === 0, JSON.stringify({ dropInfo, receiverHasDrop, errors: cdp.errors() }));
  const historyOk = await cdp.eval(`document.getElementById('history').textContent.includes('ui-drop.txt')`);
  check("panel history refreshes with sent file", historyOk);
  await sleep(300);
  await cdp.screenshot(resolve(outDir, "ui-panel-1280-sent.png"));

  // ---- Unified page browse tab: connect, list, breadcrumb, pull, responsive ----
  await cdp.viewport(1280, 800);
  await cdp.eval(`(() => {
    document.getElementById('tab-btn-browse').click();
    const set = (id, value) => { const el = document.getElementById(id); el.value = value; el.dispatchEvent(new Event('input', { bubbles: true })); el.dispatchEvent(new Event('change', { bubbles: true })); };
    set('peer-ip', '127.0.0.1');
    set('peer-port', '${listener2}');
    document.getElementById('connect').click();
    return true;
  })()`);
  await cdp.waitFor("document.getElementById('remoteList').textContent.includes('remote-file.txt')", 15000);
  const browserInfo = await cdp.eval(`(() => ({
    remote: document.getElementById('remoteList').textContent,
    local: document.getElementById('localList').textContent,
    overflow: document.documentElement.scrollWidth - window.innerWidth,
    crumb: document.getElementById('remoteCrumb').textContent
  }))()`);
  check("browser connects and lists local/remote files without console errors", browserInfo.remote.includes("remote-file.txt") && browserInfo.local.includes("local-file.txt") && browserInfo.remote.includes("sub") && cdp.errors().length === 0, JSON.stringify({ browserInfo, errors: cdp.errors() }));
  check("browser fits 1280x800 without horizontal overflow", browserInfo.overflow <= 1, `overflow=${browserInfo.overflow}`);
  await cdp.screenshot(resolve(outDir, "ui-browser-1280.png"));

  await cdp.eval(`(() => { const rows = [...document.querySelectorAll('#remoteList tr.dir')]; const row = rows.find((r) => r.textContent.includes('sub')); row.click(); return true; })()`);
  await cdp.waitFor("document.getElementById('remoteList').textContent.includes('nested.txt')", 10000);
  const crumbNested = await cdp.eval("document.getElementById('remoteCrumb').textContent");
  check("browser enters directory and updates breadcrumb", crumbNested.includes("sub") && crumbNested.includes("nested") === false, `crumb=${crumbNested}`);
  await cdp.eval(`(() => { const btn = [...document.querySelectorAll('#remoteCrumb .crumb')].find((b) => b.textContent === '共享目录'); btn.click(); return true; })()`);
  await cdp.waitFor("document.getElementById('remoteList').textContent.includes('remote-file.txt')", 10000);

  // Pull via UI button and wait for task completion.
  await cdp.eval(`(() => { const btn = [...document.querySelectorAll('#remoteList button')].find((b) => (b.getAttribute('aria-label') || '').includes('拉取 remote-file.txt')); btn.click(); return true; })()`);
  await cdp.waitFor("document.getElementById('remoteStatus').textContent.includes('已拉取') || document.getElementById('remoteStatus').textContent.includes('失败')", 15000);
  const pullStatus = await cdp.eval("document.getElementById('remoteStatus').textContent");
  let pulled = false;
  for (let i = 0; i < 20; i++) {
    const data = await api(base1, token1, "GET", "/api/browse/local?path=&limit=500");
    if ((data.json.entries || []).some((e) => e.name === "remote-file.txt")) { pulled = true; break; }
    await sleep(100);
  }
  check("browser pull button transfers file into local share", pulled && pullStatus.includes("已拉取") && cdp.errors().length === 0, JSON.stringify({ pullStatus, pulled, errors: cdp.errors() }));

  await cdp.viewport(600, 760);
  await sleep(300);
  overflow = await cdp.eval("Math.max(document.documentElement.scrollWidth, document.body.scrollWidth) - window.innerWidth");
  check("browser fits 600x760 without horizontal overflow", overflow <= 1, `overflow=${overflow}`);
  await cdp.screenshot(resolve(outDir, "ui-browser-600.png"));
  await cdp.viewport(1280, 800);
  await sleep(200);

  // ---- Phase 1/2/3 UI: tree, context menu target picker, rename/mkdir, disk permissions ----
  const treeInfo = await cdp.eval(`(() => ({
    local: document.getElementById('localTree').textContent,
    remote: document.getElementById('remoteTree').textContent
  }))()`);
  check("dual-pane directory trees render roots and nested folders", treeInfo.local.includes("共享目录") && treeInfo.remote.includes("共享目录") && treeInfo.remote.includes("sub"), JSON.stringify(treeInfo));

  await cdp.eval(`(() => {
    window.prompt = () => 'renamed-remote.txt';
    const row = [...document.querySelectorAll('#remoteList tr')].find((r) => r.textContent.includes('remote-file.txt'));
    row.dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, cancelable: true, clientX: 300, clientY: 300 }));
    const item = [...document.querySelectorAll('#ctxMenu button')].find((b) => b.textContent.includes('重命名'));
    if (!item) return false;
    item.click();
    return true;
  })()`);
  await cdp.waitFor("document.getElementById('remoteList').textContent.includes('renamed-remote.txt')", 15000);
  await cdp.eval(`(() => { window.prompt = () => 'ui-created-dir'; document.getElementById('localMkdir').click(); return true; })()`);
  await cdp.waitFor("document.getElementById('localList').textContent.includes('ui-created-dir')", 15000);
  check("local new-folder action works from toolbar", true);

  const menuOpened = await cdp.eval(`(() => {
    const row = [...document.querySelectorAll('#localList tr')].find((r) => r.textContent.includes('local-file.txt'));
    if (!row) return false;
    row.dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, cancelable: true, clientX: 300, clientY: 300 }));
    const menu = document.getElementById('ctxMenu');
    const send = [...menu.querySelectorAll('button')].find((b) => b.textContent.includes('发送到对端目录'));
    if (!send || menu.classList.contains('hidden')) return false;
    send.click();
    return true;
  })()`);
  await cdp.waitFor("!document.getElementById('pickerMask').classList.contains('hidden') && document.getElementById('pickerList').textContent.length > 0", 10000);
  const pickerInfo = await cdp.eval(`({ visible: !document.getElementById('pickerMask').classList.contains('hidden'), title: document.getElementById('pickerTitle').textContent, list: document.getElementById('pickerList').textContent })`);
  check("context menu sends to peer directory through target picker", menuOpened && pickerInfo.visible && pickerInfo.title.includes("选择对端接收目录") && pickerInfo.list.includes("sub"), JSON.stringify({ menuOpened, pickerInfo }));
  await cdp.eval("document.getElementById('pickerCancel').click()");

  await cdp.eval("document.getElementById('tab-btn-sync').click()");
  await cdp.waitFor("document.getElementById('rootList').textContent.includes('共享目录')", 10000);
  await cdp.eval(`(() => {
    const set = (id, value) => { const el = document.getElementById(id); el.value = value; el.dispatchEvent(new Event('input', { bubbles: true })); el.dispatchEvent(new Event('change', { bubbles: true })); };
    set('root-path-input', ${JSON.stringify(resolve(work, "extra-root"))});
    set('root-name-input', '测试盘');
    document.getElementById('new-root-write').checked = true;
    document.getElementById('new-root-write').dispatchEvent(new Event('change', { bubbles: true }));
    document.getElementById('btn-add-root').click();
    return true;
  })()`);
  await cdp.waitFor("document.getElementById('roots-status').textContent.includes('已添加')", 10000);
  const rootsData = await api(base1, token1, "GET", "/api/roots");
  const addedRoot = (rootsData.json.roots || []).find((r) => r.name === "测试盘");
  check("settings page adds disk root with read/write permissions", !!addedRoot && addedRoot.write === true && addedRoot.delete === false, JSON.stringify({ addedRoot, status: await cdp.eval("document.getElementById('roots-status').textContent") }));

  await cdp.eval(`(() => {
    document.getElementById('access-delete').checked = true;
    document.getElementById('access-peers').value = '127.0.0.1';
    document.getElementById('conflict-policy').value = 'skip';
    document.getElementById('btn-save-access').click();
    return true;
  })()`);
  await cdp.waitFor("document.getElementById('settings-status').textContent.length > 0", 10000);
  let policySaved = false;
  for (let i = 0; i < 30; i++) {
    const data = await api(base1, token1, "GET", "/api/roots");
    if (data.json.conflictPolicy === "skip" && data.json.remoteAccess?.allowDelete === true && (data.json.remoteAccess?.allowedPeers || []).includes("127.0.0.1")) { policySaved = true; break; }
    await sleep(100);
  }
  check("settings page saves remote access policy and conflict policy", policySaved && cdp.errors().length === 0, JSON.stringify({ policySaved, errors: cdp.errors() }));

  await api(base1, token1, "POST", "/api/daemon/stop", {});
  await api(base2, token2, "POST", "/api/daemon/stop", {});
} catch (error) {
  failed++;
  console.log("FAIL  ui-check aborted: " + (error && error.stack || error));
} finally {
  try { if (cdp) cdp.ws.close(); } catch { /* ignore */ }
  try { if (chromeProc && chromeProc.exitCode === null) chromeProc.kill(); } catch { /* ignore */ }
  for (const p of procs) { try { if (p.exitCode === null) p.kill(); } catch { /* ignore */ } }
}
console.log(`RESULT: ${passed} PASS / ${failed} FAIL`);
process.exit(failed > 0 ? 1 : 0);