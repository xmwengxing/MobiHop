#!/usr/bin/env node
/**
 * 生成 / 校验双语文档截图（docs/assets/screenshots/{zh,en}/）。
 *
 * 用法：
 *   node ui/scripts/capture-docs-screenshots.mjs            # 重新生成中英全部截图与 manifest
 *   node ui/scripts/capture-docs-screenshots.mjs --locale zh-CN
 *   node ui/scripts/capture-docs-screenshots.mjs --verify   # 只校验现有产物，不启动 Chrome
 *
 * 依赖：已构建的 ui/dist（先在 ui/ 下执行 npm run build）、本机 Chrome。
 * Mock 模式（localStorage mhop.mock=1）下启动本地静态服务；不连接真实后端。
 */
import { createServer } from 'node:http';
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, extname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { launchChrome, newPage, sleep } from './browser-driver.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const UI_DIR = resolve(HERE, '..');
const REPO = resolve(UI_DIR, '..');
const DIST = join(UI_DIR, 'dist');
const OUT_ROOT = join(REPO, 'docs', 'assets', 'screenshots');
const MANIFEST = join(OUT_ROOT, 'manifest.json');

const DESKTOP = { width: 1440, height: 960 };
const MOBILE = { width: 390, height: 1200 };
const QUICK = { width: 460, height: 760 };
const PLUGIN_TABS = {
  zh: { available: '获取插件', trust: '信任链' },
  en: { available: 'Get plugins', trust: 'Trust chain' },
};

/** 每个语言 28 张；顺序即 manifest 顺序。 */
const SHOTS = [
  { id: '01-overview-topology', section: 'overview', route: '/#overview', viewport: DESKTOP, theme: 'dark' },
  { id: '02-overview-topology-light', section: 'overview', route: '/#overview', viewport: DESKTOP, theme: 'light' },
  { id: '03-overview-devices', section: 'overview', route: '/#overview-list', viewport: DESKTOP },
  { id: '04-network-profiles', section: 'network', route: '/#network-profiles', viewport: DESKTOP },
  { id: '05-network-invites', section: 'network', route: '/#network-invites', viewport: DESKTOP },
  { id: '06-optimize-doctor', section: 'optimize', route: '/#optimize-doctor', viewport: DESKTOP },
  { id: '07-optimize-profiles', section: 'optimize', route: '/#optimize-profiles', viewport: DESKTOP },
  { id: '08-optimize-stun', section: 'optimize', route: '/#optimize-stun', viewport: DESKTOP },
  { id: '09-routing-table', section: 'routing', route: '/#routing-table', viewport: DESKTOP },
  { id: '10-routing-exit', section: 'routing', route: '/#routing-exit', viewport: DESKTOP },
  { id: '11-routing-transport', section: 'routing', route: '/#routing-transport', viewport: DESKTOP },
  { id: '12-agents-tools', section: 'agents', route: '/#agents-tools', viewport: DESKTOP },
  { id: '13-agents-mcp', section: 'agents', route: '/#agents-mcp', viewport: DESKTOP },
  { id: '14-agents-tasks', section: 'agents', route: '/#agents-tasks', viewport: DESKTOP },
  { id: '15-remote-workspace', section: 'remote', route: '/#remote-workspace', viewport: DESKTOP },
  { id: '16-plugins-installed', section: 'plugins', route: '/#plugins', viewport: DESKTOP },
  { id: '17-plugins-market', section: 'plugins', route: '/#plugins', viewport: DESKTOP, action: 'available' },
  { id: '18-plugins-trust', section: 'plugins', route: '/#plugins', viewport: DESKTOP, action: 'trust' },
  { id: '19-security-access', section: 'security', route: '/#security-access', viewport: DESKTOP },
  { id: '20-diagnostics-events', section: 'diagnostics', route: '/#diagnostics-events', viewport: DESKTOP },
  { id: '21-diagnostics-bundle', section: 'diagnostics', route: '/#diagnostics-bundle', viewport: DESKTOP },
  { id: '22-service-process', section: 'service', route: '/#service-process', viewport: DESKTOP },
  { id: '23-settings-wol', section: 'settings', route: '/#settings-wol', viewport: DESKTOP },
  { id: '24-compat', section: 'compat', route: '/#compat', viewport: DESKTOP },
  { id: '25-overview-mobile', section: 'overview', route: '/#overview', viewport: MOBILE },
  { id: '26-gui-overview', section: 'gui', route: '/gui.html#overview', viewport: QUICK },
  { id: '27-gui-network', section: 'gui', route: '/gui.html#network', viewport: QUICK },
  { id: '28-gui-plugins', section: 'gui', route: '/gui.html#plugins', viewport: QUICK },
  { id: '29-settings-access', section: 'settings', route: '/#settings-access', viewport: DESKTOP },
];
const LOCALES = [
  { code: 'zh-CN', dir: 'zh' },
  { code: 'en-US', dir: 'en' },
];

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.webp': 'image/webp',
  '.woff2': 'font/woff2',
  '.ico': 'image/x-icon',
};

function argValue(name) {
  const index = process.argv.indexOf(name);
  return index >= 0 ? process.argv[index + 1] : undefined;
}

function assertDistFresh() {
  if (!existsSync(join(DIST, 'index.html')) || !existsSync(join(DIST, 'assets'))) {
    throw new Error('未找到 ui/dist 构建产物，请先在 ui/ 下执行 npm run build');
  }
}

function startStaticServer() {
  const server = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      res.writeHead(405).end();
      return;
    }
    const pathname = decodeURIComponent(url.pathname);
    const file = resolve(DIST, `.${pathname === '/' ? '/index.html' : pathname}`);
    if (!file.startsWith(DIST + sep)) {
      res.writeHead(403).end();
      return;
    }
    if (!existsSync(file) || !statSync(file).isFile()) {
      res.writeHead(404).end('not found');
      return;
    }
    const body = readFileSync(file);
    res.writeHead(200, {
      'content-type': MIME[extname(file).toLowerCase()] ?? 'application/octet-stream',
      'content-length': body.length,
      'cache-control': 'no-store',
    });
    res.end(req.method === 'HEAD' ? undefined : body);
  });
  return new Promise((resolveServer, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      resolveServer({ server, origin: `http://127.0.0.1:${address.port}` });
    });
  });
}

function escapeHtml(value) {
  return String(value).replace(/[<>&"]/g, (char) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;' })[char]);
}

async function captureShot({ browser, origin, locale, shot }) {
  const page = await newPage(browser.endpoint);
  try {
    await page.call('Emulation.setDeviceMetricsOverride', {
      width: shot.viewport.width,
      height: shot.viewport.height,
      deviceScaleFactor: 1,
      mobile: false,
    });
    const bootstrap = `
      localStorage.setItem('mhop.mock', '1');
      localStorage.setItem('mhop.locale', ${JSON.stringify(locale.code)});
      localStorage.setItem('mhop.theme', ${JSON.stringify(shot.theme ?? 'dark')});
    `;
    await page.call('Page.addScriptToEvaluateOnNewDocument', { source: bootstrap });
    await page.nav(`${origin}${shot.route}`);
    await page.until('document.readyState === "complete"', '页面加载完成', 12000);
    await page.until('!!document.querySelector(".console-shell, main, #app .app-shell, .app-shell, .console-layout")', '应用挂载', 12000);
    await sleep(900);
    if (shot.action) {
      const label = PLUGIN_TABS[locale.dir][shot.action];
      const clicked = await page.evaluate(`(() => {
        const buttons = [...document.querySelectorAll('button')];
        const target = buttons.find((el) => el.getClientRects().length && el.textContent.trim() === ${JSON.stringify(label)});
        if (!target) return false;
        target.focus();
        target.click();
        return true;
      })()`);
      if (!clicked) throw new Error(`未找到插件中心页签按钮：${label}`);
      await sleep(500);
      if (shot.action === 'available') {
        const loadLabel = locale.dir === 'zh' ? '读取索引' : 'Load index';
        await page.evaluate(`(() => {
          const target = [...document.querySelectorAll('button')].find((el) => el.getClientRects().length && el.textContent.trim() === ${JSON.stringify(loadLabel)});
          if (target) target.click();
        })()`);
        await sleep(900);
        await page.evaluate(`(() => {
          const title = ${JSON.stringify(locale.dir === 'zh' ? '插件市场' : 'Plugin marketplace')};
          const headings = [...document.querySelectorAll('h2,h3,h4,strong,div')];
          const el = headings.find((node) => node.textContent.trim() === title && node.getClientRects().length);
          if (el) el.scrollIntoView({ block: 'start' });
        })()`);
        await sleep(300);
      }
    }
    // 等待骨架/加载态消失（若存在），避免截到加载中。
    await sleep(450);
    const { data } = await page.call('Page.captureScreenshot', {
      format: 'webp',
      quality: 78,
      fromSurface: true,
      captureBeyondViewport: false,
    });
    const buffer = Buffer.from(data, 'base64');
    const outDir = join(OUT_ROOT, locale.dir);
    mkdirSync(outDir, { recursive: true });
    const file = `${shot.id}.webp`;
    writeFileSync(join(outDir, file), buffer);
    return { bytes: buffer.length };
  } finally {
    await page.dispose();
  }
}

function buildManifest(entries) {
  return {
    schema: 1,
    generator: 'ui/scripts/capture-docs-screenshots.mjs',
    mode: 'mock',
    locales: LOCALES.map((locale) => ({ code: locale.code, dir: locale.dir })),
    viewports: { desktop: DESKTOP, mobile: MOBILE, quickConsole: QUICK },
    shots: entries,
  };
}

async function generate(onlyLocale) {
  assertDistFresh();
  const chosen = onlyLocale ? LOCALES.filter((locale) => locale.code === onlyLocale || locale.dir === onlyLocale) : LOCALES;
  if (!chosen.length) throw new Error(`未知 --locale：${onlyLocale}（可选 zh-CN / en-US）`);
  mkdirSync(OUT_ROOT, { recursive: true });
  for (const locale of chosen) {
    const dir = join(OUT_ROOT, locale.dir);
    if (existsSync(dir)) rmSync(dir, { recursive: true, force: true });
    mkdirSync(dir, { recursive: true });
  }

  // 保留另一种语言在已有 manifest 中的条目（指定 --locale 增量更新时）。
  const previous = existsSync(MANIFEST) ? JSON.parse(readFileSync(MANIFEST, 'utf8')) : null;
  const entries = new Map();
  for (const entry of previous?.shots ?? []) {
    if (LOCALES.some((locale) => locale.dir === entry.localeDir) && existsSync(join(OUT_ROOT, entry.file))) {
      entries.set(`${entry.localeDir}/${entry.id}`, entry);
    }
  }

  const { server, origin } = await startStaticServer();
  let browser;
  try {
    browser = await launchChrome();
    for (const locale of chosen) {
      for (const shot of SHOTS) {
        const { bytes } = await captureShot({ browser, origin, locale, shot });
        const entry = {
          id: shot.id,
          locale: locale.code,
          localeDir: locale.dir,
          file: `${locale.dir}/${shot.id}.webp`,
          section: shot.section,
          route: shot.route,
          theme: shot.theme ?? 'dark',
          viewport: shot.viewport,
          action: shot.action ?? null,
          bytes,
        };
        entries.set(`${locale.dir}/${shot.id}`, entry);
        console.log(`  ✓ ${entry.file} (${(bytes / 1024).toFixed(1)} KB)`);
      }
    }
  } finally {
    if (browser) await browser.stop();
    await new Promise((done) => server.close(done));
  }

  const order = new Map(LOCALES.flatMap((locale) => SHOTS.map((shot, index) => [`${locale.dir}/${shot.id}`, index + LOCALES.findIndex((l) => l.dir === locale.dir) * SHOTS.length])));
  const sorted = [...entries.values()].sort((a, b) => order.get(`${a.localeDir}/${a.id}`) - order.get(`${b.localeDir}/${b.id}`));
  const manifest = buildManifest(sorted);
  writeFileSync(MANIFEST, `${JSON.stringify(manifest, null, 2)}\n`);
  console.log(`已写入 ${MANIFEST}（${sorted.length} 张）`);
}

function verify() {
  const errors = [];
  if (!existsSync(MANIFEST)) throw new Error('缺少 docs/assets/screenshots/manifest.json，请先运行生成');
  const manifest = JSON.parse(readFileSync(MANIFEST, 'utf8'));
  const shots = Array.isArray(manifest.shots) ? manifest.shots : [];
  const expectedFiles = new Set();

  for (const locale of LOCALES) {
    const rows = shots.filter((shot) => shot.localeDir === locale.dir);
    if (rows.length < 16) errors.push(`${locale.dir} 截图组不足 16：${rows.length}`);
    for (const shot of SHOTS) {
      const row = rows.find((item) => item.id === shot.id);
      if (!row) {
        errors.push(`${locale.dir} 缺少截图：${shot.id}`);
        continue;
      }
      if (row.locale !== locale.code) errors.push(`${row.file} locale 字段错误：${row.locale}`);
      if (row.route !== shot.route) errors.push(`${row.file} route 与预期不符：${row.route}`);
      if (!row.viewport || row.viewport.width !== shot.viewport.width || row.viewport.height !== shot.viewport.height) {
        errors.push(`${row.file} viewport 与预期不符`);
      }
    }
  }

  for (const row of shots) {
    const file = join(OUT_ROOT, row.file);
    expectedFiles.add(row.file.replaceAll('/', sep));
    if (!existsSync(file)) {
      errors.push(`缺少文件：${row.file}`);
      continue;
    }
    const buffer = readFileSync(file);
    const size = buffer.length;
    if (size < 6 || buffer.toString('ascii', 0, 4) !== 'RIFF' || buffer.toString('ascii', 8, 12) !== 'WEBP') {
      errors.push(`${row.file} 不是有效 WebP`);
    }
    if (size < 3 * 1024) errors.push(`${row.file} 体积过小（${size} B），疑似空白图`);
    if (size > 400 * 1024) errors.push(`${row.file} 体积超过 400 KB（${(size / 1024).toFixed(1)} KB）`);
    if (row.bytes !== size) errors.push(`${row.file} manifest bytes 字段过期（${row.bytes} != ${size}）`);
  }

  for (const locale of LOCALES) {
    const dir = join(OUT_ROOT, locale.dir);
    if (!existsSync(dir)) {
      errors.push(`缺少目录：${locale.dir}`);
      continue;
    }
    for (const name of readdirSync(dir)) {
      if (!expectedFiles.has(join(locale.dir, name))) errors.push(`未登记的截图文件：${locale.dir}/${name}`);
    }
  }

  if (errors.length) {
    console.error(`文档截图校验失败（${errors.length} 项）：`);
    for (const error of errors) console.error(`  - ${error}`);
    process.exit(1);
  }
  const locales = LOCALES.map((locale) => `${locale.dir}=${shots.filter((shot) => shot.localeDir === locale.dir).length}`).join(', ');
  const total = shots.reduce((sum, shot) => sum + (shot.bytes ?? 0), 0);
  console.log(`✓ 文档截图校验通过：${shots.length} 张（${locales}），合计 ${(total / 1024 / 1024).toFixed(2)} MB，单张均 ≤ 400 KB`);
}

if (process.argv.includes('--verify')) {
  verify();
} else {
  await generate(argValue('--locale'));
}